use crate::db::DbPool;
use crate::routes::helpers::extract_client_ip;
use crate::state::StatusLiveStore;
use anyhow::{anyhow, bail, Result};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Extension, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use flyx_common::crypto::{
    constant_time_eq, validate_token, verify_ws_auth_mac, ws_aad, ws_auth_key_id, AesCrypto,
    ReplayGuard, WS_DIR_AGENT_TO_PANEL, WS_DIR_PANEL_TO_AGENT, WS_REPLAY_WINDOW_MS,
};
use flyx_common::protocol::{
    BroadcastMessage, CommandResponse, EncryptedMessage, KernelStatus, NftForwardCollectResponse,
    SystemInfo, WsCommand,
};
use futures_util::{SinkExt, StreamExt};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, RwLock as StdRwLock};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio::time::{interval, timeout, Duration, Instant};
use tracing::{debug, info, warn};
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    #[serde(rename = "type", default)]
    pub conn_type: String,
    #[serde(default)]
    pub ticket: String,
}

struct NodeSession {
    #[allow(dead_code)]
    node_id: i64,
    crypto: AesCrypto,
    tx: mpsc::Sender<Message>,
}

struct AdminSession {
    #[allow(dead_code)]
    id: String,
    tx: mpsc::Sender<Message>,
}

pub type OnNodeOnlineFn = Arc<dyn Fn(i64) + Send + Sync>;
pub type OnTelemetryFn =
    Arc<dyn Fn(i64, Option<NftForwardCollectResponse>, Option<KernelStatus>) + Send + Sync>;

type PendingCommandMap = Arc<Mutex<HashMap<String, (i64, oneshot::Sender<CommandResponse>)>>>;

/// M15 per-node token bucket. Legit agents send telemetry every ~10s and
/// SystemInfo every ~2s; buckets allow several times that and drop the
/// rest before any DB work happens.
#[derive(Clone, Copy)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn try_consume(&mut self, capacity: f64, refill_per_sec: f64) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

const TELEMETRY_BUCKET_CAPACITY: f64 = 6.0;
const TELEMETRY_REFILL_PER_SEC: f64 = 0.5; // 1 per 2s, 5x legit rate
const METRIC_BUCKET_CAPACITY: f64 = 10.0;
const METRIC_REFILL_PER_SEC: f64 = 2.0; // 4x legit rate
const MAX_TELEMETRY_ARRAY: usize = 8192;
const BROADCAST_MIN_INTERVAL_MS: i64 = 5_000;
const REPLAY_CLEANUP_INTERVAL_MS: i64 = 60_000;

pub struct WsHub {
    db: DbPool,
    #[allow(dead_code)]
    jwt_secret: String,
    #[allow(dead_code)]
    live_store: Arc<StatusLiveStore>,
    nodes: RwLock<HashMap<i64, NodeSession>>,
    admins: RwLock<HashMap<String, AdminSession>>,
    pending: PendingCommandMap,
    replay_guards: Mutex<HashMap<i64, Arc<Mutex<ReplayGuard>>>>,
    used_v2_handshakes: Mutex<HashMap<(i64, i64, String), Instant>>,
    node_status_mu: Mutex<()>,
    last_host_version: RwLock<HashMap<i64, (String, String)>>,
    last_metric: RwLock<HashMap<i64, String>>,
    last_metric_obj: RwLock<HashMap<i64, String>>,
    last_metric_db_ts: RwLock<HashMap<i64, i64>>,
    on_node_online: StdRwLock<Option<OnNodeOnlineFn>>,
    on_telemetry: StdRwLock<Option<OnTelemetryFn>>,
    telemetry_buckets: Mutex<HashMap<i64, TokenBucket>>,
    metric_buckets: Mutex<HashMap<i64, TokenBucket>>,
    telemetry_locks: Mutex<HashMap<i64, Arc<Mutex<()>>>>,
    last_broadcast_ts: RwLock<HashMap<i64, i64>>,
    last_replay_cleanup_ms: std::sync::atomic::AtomicI64,
}

impl WsHub {
    pub fn new(db: DbPool, jwt_secret: String, live_store: Arc<StatusLiveStore>) -> Self {
        Self {
            db,
            jwt_secret,
            live_store,
            nodes: RwLock::new(HashMap::new()),
            admins: RwLock::new(HashMap::new()),
            pending: Arc::new(Mutex::new(HashMap::new())),
            replay_guards: Mutex::new(HashMap::new()),
            used_v2_handshakes: Mutex::new(HashMap::new()),
            node_status_mu: Mutex::new(()),
            last_host_version: RwLock::new(HashMap::new()),
            last_metric: RwLock::new(HashMap::new()),
            last_metric_obj: RwLock::new(HashMap::new()),
            last_metric_db_ts: RwLock::new(HashMap::new()),
            on_node_online: StdRwLock::new(None),
            on_telemetry: StdRwLock::new(None),
            telemetry_buckets: Mutex::new(HashMap::new()),
            metric_buckets: Mutex::new(HashMap::new()),
            telemetry_locks: Mutex::new(HashMap::new()),
            last_broadcast_ts: RwLock::new(HashMap::new()),
            last_replay_cleanup_ms: std::sync::atomic::AtomicI64::new(0),
        }
    }

    pub fn set_hooks(&self, online: OnNodeOnlineFn, telemetry: OnTelemetryFn) {
        if let Ok(mut g) = self.on_node_online.write() {
            *g = Some(online);
        }
        if let Ok(mut g) = self.on_telemetry.write() {
            *g = Some(telemetry);
        }
    }

    pub async fn is_node_online(&self, node_id: i64) -> bool {
        self.nodes.read().await.contains_key(&node_id)
    }

    pub async fn online_node_ids(&self) -> Vec<i64> {
        self.nodes.read().await.keys().copied().collect()
    }

    pub async fn fail_pending_for_node(&self, node_id: i64) {
        let mut pending = self.pending.lock().await;
        pending.retain(|_, (nid, _)| *nid != node_id);
    }

    pub async fn evict_node(&self, node_id: i64) {
        self.nodes.write().await.remove(&node_id);
        self.last_metric.write().await.remove(&node_id);
        self.last_metric_obj.write().await.remove(&node_id);
        self.last_metric_db_ts.write().await.remove(&node_id);
        self.last_host_version.write().await.remove(&node_id);
        self.replay_guards.lock().await.remove(&node_id);
        self.telemetry_buckets.lock().await.remove(&node_id);
        self.metric_buckets.lock().await.remove(&node_id);
        self.telemetry_locks.lock().await.remove(&node_id);
        self.last_broadcast_ts.write().await.remove(&node_id);
        self.fail_pending_for_node(node_id).await;
    }

    async fn consume_bucket(
        &self,
        buckets: &Mutex<HashMap<i64, TokenBucket>>,
        node_id: i64,
        capacity: f64,
        refill_per_sec: f64,
    ) -> bool {
        let mut map = buckets.lock().await;
        // Bound map growth from churned node ids.
        if map.len() > 4096 && !map.contains_key(&node_id) {
            return false;
        }
        map.entry(node_id)
            .or_insert(TokenBucket {
                tokens: capacity,
                last_refill: Instant::now(),
            })
            .try_consume(capacity, refill_per_sec)
    }

    async fn telemetry_lock(&self, node_id: i64) -> Arc<Mutex<()>> {
        self.telemetry_locks
            .lock()
            .await
            .entry(node_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// M15: replay-table cleanup at most once a minute globally, instead
    /// of a DELETE on every message. The INSERT OR IGNORE (primary-key
    /// lookup) remains per message, which is what enforces replay
    /// rejection across restarts.
    fn maybe_cleanup_replay_tables(&self, conn: &rusqlite::Connection) {
        let wall_ms = Utc::now().timestamp_millis();
        // Atomic claim so this future stays Send across the caller's await
        // points (a rusqlite Connection reference is held by the caller).
        let last = self
            .last_replay_cleanup_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        if wall_ms - last < REPLAY_CLEANUP_INTERVAL_MS
            || self
                .last_replay_cleanup_ms
                .compare_exchange(
                    last,
                    wall_ms,
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_err()
        {
            return;
        }
        let cutoff = wall_ms - WS_REPLAY_WINDOW_MS * 2;
        let _ = conn.execute(
            "DELETE FROM ws_handshake_replay WHERE seen_at < ?1",
            params![cutoff],
        );
        let _ = conn.execute(
            "DELETE FROM ws_message_replay WHERE seen_at < ?1",
            params![cutoff],
        );
    }

    async fn check_and_record_v2_handshake(
        &self,
        node_id: i64,
        ts_ms: i64,
        mac_lower: &str,
    ) -> bool {
        let now = Instant::now();
        let ttl = Duration::from_millis(WS_REPLAY_WINDOW_MS as u64);
        let key = (node_id, ts_ms, mac_lower.to_string());
        {
            let mut guard = self.used_v2_handshakes.lock().await;
            guard.retain(|_, seen_at| now.duration_since(*seen_at) <= ttl);
            if guard.contains_key(&key) {
                return false;
            }
        }

        // Persist the handshake record so a replay is still rejected after a
        // panel restart (the in-memory set alone would be empty again).
        let wall_ms = Utc::now().timestamp_millis();
        let Ok(conn) = self.db.get() else {
            return false;
        };
        self.maybe_cleanup_replay_tables(&conn);
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO ws_handshake_replay (node_id, ts_ms, mac, seen_at) VALUES (?1, ?2, ?3, ?4)",
                params![node_id, ts_ms, mac_lower, wall_ms],
            )
            .unwrap_or(0);
        if inserted == 0 {
            return false;
        }

        let mut guard = self.used_v2_handshakes.lock().await;
        if guard.len() >= 4096 {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, seen_at)| *seen_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(key, now);
        true
    }

    /// Persists a successful message-replay check. Called after the in-memory
    /// ReplayGuard accepted the nonce; keeps replay rejection effective across
    /// panel restarts and evictions.
    pub async fn check_and_record_message_nonce(&self, node_id: i64, nonce: &[u8; 12]) -> bool {
        let wall_ms = Utc::now().timestamp_millis();
        let Ok(conn) = self.db.get() else {
            return false;
        };
        self.maybe_cleanup_replay_tables(&conn);
        conn.execute(
            "INSERT OR IGNORE INTO ws_message_replay (node_id, nonce, seen_at) VALUES (?1, ?2, ?3)",
            params![node_id, &nonce[..], wall_ms],
        )
        .unwrap_or(0)
            > 0
    }

    pub async fn send_command(
        &self,
        node_id: i64,
        cmd_type: &str,
        data: serde_json::Value,
        wait_timeout: Duration,
    ) -> Result<CommandResponse> {
        let (tx, crypto) = {
            let guard = self.nodes.read().await;
            let sess = guard
                .get(&node_id)
                .ok_or_else(|| anyhow!("服务器当前离线，无法下发指令"))?;
            (sess.tx.clone(), sess.crypto.clone())
        };

        let req_id = Uuid::new_v4().to_string();
        let cmd = WsCommand {
            r#type: cmd_type.to_string(),
            data,
            request_id: Some(req_id.clone()),
        };
        let raw = serde_json::to_vec(&cmd)?;
        let timestamp = Utc::now().timestamp_millis();
        let enc = crypto.encrypt_with_aad(&raw, &ws_aad(WS_DIR_PANEL_TO_AGENT, timestamp))?;
        let env = EncryptedMessage {
            encrypted: true,
            data: enc,
            timestamp,
        };
        let payload = serde_json::to_string(&env)?;

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            // Bound pending state: a hung agent + repeated admin
            // actions must not grow this map (and its waiters)
            // without limit. Per-node cap keeps one bad node from
            // starving commands to the rest.
            let mut pending = self.pending.lock().await;
            let per_node = pending.values().filter(|(nid, _)| *nid == node_id).count();
            if pending.len() >= 1024 || per_node >= 128 {
                bail!("节点待处理指令过多，请稍后再试");
            }
            pending.insert(req_id.clone(), (node_id, resp_tx));
        }
        let mut guard = PendingCommandGuard {
            pending: self.pending.clone(),
            req_id: Some(req_id),
        };

        if tx.send(Message::Text(payload.into())).await.is_err() {
            bail!("发送 WebSocket 消息失败");
        }

        match timeout(wait_timeout, resp_rx).await {
            Ok(Ok(resp)) => {
                guard.req_id = None;
                Ok(resp)
            }
            Ok(Err(_)) => bail!("等待节点响应被中断"),
            Err(_) => bail!("等待节点响应超时"),
        }
    }

    pub async fn broadcast_to_admins(&self, msg: &BroadcastMessage) {
        let Ok(json) = serde_json::to_string(msg) else {
            return;
        };
        let sessions: Vec<mpsc::Sender<Message>> = {
            self.admins
                .read()
                .await
                .values()
                .map(|a| a.tx.clone())
                .collect()
        };
        for tx in sessions {
            let _ = tx.try_send(Message::Text(json.clone().into()));
        }
    }
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    Query(q): Query<WsQuery>,
    State(state): State<crate::state::AppState>,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state.check_rate_limit_ns("ws_ip", &client_ip, 60, 60).await {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }

    if q.conn_type == "1" {
        let is_v2 = headers
            .get("x-ws-kdf")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().eq_ignore_ascii_case("v2"))
            .unwrap_or(false);
        if !is_v2 {
            warn!("rejecting agent connection without v2 HMAC+KDF handshake");
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }

        let challenge_raw = headers
            .get("x-node-challenge")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if challenge_raw.len() != 64
            || !challenge_raw.bytes().all(|b| b.is_ascii_hexdigit())
        {
            warn!("rejecting agent connection without a valid one-time challenge");
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
        let challenge = challenge_raw.to_ascii_lowercase();
        if !state.consume_ws_challenge(&challenge).await {
            warn!("rejecting agent connection with an unknown or expired challenge");
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }

        let key_id = headers
            .get("x-node-key-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let ts_raw = headers
            .get("x-node-auth-ts")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let mac = headers
            .get("x-node-auth")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let Ok(ts_ms) = ts_raw.parse::<i64>() else {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        };
        if (Utc::now().timestamp_millis() - ts_ms).abs() > WS_REPLAY_WINDOW_MS
            || key_id.len() != 64
            || !key_id.bytes().all(|b| b.is_ascii_hexdigit())
            || mac.len() != 64
            || !mac.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
        let key_id_lower = key_id.to_ascii_lowercase();
        let mac_lower = mac.to_ascii_lowercase();
        let matched: Option<(i64, String)> = {
            let Ok(conn) = state.db.get() else {
                return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response();
            };
            let indexed: Vec<(i64, String)> = conn
                .prepare("SELECT id, secret FROM node WHERE key_id = ?1")
                .ok()
                .and_then(|mut s| {
                    s.query_map(params![&key_id_lower], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    })
                    .ok()
                    .map(|it| it.flatten().collect())
                })
                .unwrap_or_default();
            let found = indexed.into_iter().find(|(_, sec)| {
                constant_time_eq(ws_auth_key_id(sec).as_bytes(), key_id_lower.as_bytes())
                    && verify_ws_auth_mac(sec, ts_ms, &challenge, &mac_lower)
            });
            if found.is_some() {
                found
            } else {
                let unindexed: Vec<(i64, String)> = conn
                    .prepare("SELECT id, secret FROM node WHERE key_id = ''")
                    .ok()
                    .and_then(|mut s| {
                        s.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                            .ok()
                            .map(|it| it.flatten().collect())
                    })
                    .unwrap_or_default();
                let found_fallback = unindexed.into_iter().find(|(_, sec)| {
                    constant_time_eq(ws_auth_key_id(sec).as_bytes(), key_id_lower.as_bytes())
                        && verify_ws_auth_mac(sec, ts_ms, &challenge, &mac_lower)
                });
                if let Some((nid, _)) = &found_fallback {
                    let _ = conn.execute(
                        "UPDATE node SET key_id = ?1 WHERE id = ?2",
                        params![&key_id_lower, nid],
                    );
                }
                found_fallback
            }
        };
        let Some((node_id, secret)) = matched else {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        };
        if !state
            .ws
            .check_and_record_v2_handshake(node_id, ts_ms, &mac_lower)
            .await
        {
            warn!(node_id, "rejecting replayed v2 websocket handshake");
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
        return ws
            .max_message_size(4 << 20)
            .max_frame_size(1 << 20)
            .on_upgrade(move |socket| handle_node_ws(socket, state, node_id, secret));
    }

    if q.conn_type == "0" {
        // Admin WebSockets must use a short-lived, single-use ticket. Long-lived
        // JWTs (including a `?secret=` query token) must never be accepted here.
        if q.ticket.trim().is_empty() {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
        let Some((ticket_uid, ticket_token)) = state.consume_ws_ticket(q.ticket.trim()).await
        else {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        };
        let Some(claims) = validate_token(&ticket_token, &state.jwt_secret) else {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        };
        if claims.role_id != 0 {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
        let Ok(uid) = claims.sub.parse::<i64>() else {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        };
        if uid != ticket_uid
            || !matches!(
                crate::middleware::check_user_auth_state(&state, uid, &claims),
                Some(ts) if ts > 0
            )
        {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
        return ws
            .max_message_size(64 << 10)
            .max_frame_size(64 << 10)
            .on_upgrade(move |socket| handle_admin_ws(socket, state, ticket_token));
    }

    (StatusCode::BAD_REQUEST, "bad request").into_response()
}

struct PendingCommandGuard {
    pending: PendingCommandMap,
    req_id: Option<String>,
}

impl Drop for PendingCommandGuard {
    fn drop(&mut self) {
        if let Some(id) = self.req_id.take() {
            if let Ok(mut g) = self.pending.try_lock() {
                g.remove(&id);
            } else {
                let pending = self.pending.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        pending.lock().await.remove(&id);
                    });
                }
            }
        }
    }
}

async fn handle_admin_ws(socket: WebSocket, state: crate::state::AppState, token: String) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::channel::<Message>(128);
    let session_id = Uuid::new_v4().to_string();

    {
        let mut admins = state.ws.admins.write().await;
        if admins.len() >= 256 {
            // Bounded admin-session state; excess connections close.
            return;
        }
        admins.insert(
            session_id.clone(),
            AdminSession {
                id: session_id.clone(),
                tx: tx.clone(),
            },
        );
    }

    let write_task = tokio::spawn(async move {
        let mut ping_tick = interval(Duration::from_secs(30));
        ping_tick.tick().await;
        loop {
            tokio::select! {
                _ = ping_tick.tick() => {
                    if sender.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                opt = rx.recv() => {
                    let Some(msg) = opt else {
                        break;
                    };
                    if sender.send(msg).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Replay last metrics via async send after write_task starts so >64 online nodes are never dropped
    {
        let cached: Vec<String> = state
            .ws
            .last_metric
            .read()
            .await
            .values()
            .cloned()
            .collect();
        for msg in cached {
            if timeout(Duration::from_secs(2), tx.send(Message::Text(msg.into())))
                .await
                .is_err()
            {
                break;
            }
        }
        let cached_obj: Vec<String> = state
            .ws
            .last_metric_obj
            .read()
            .await
            .values()
            .cloned()
            .collect();
        for msg in cached_obj {
            if timeout(Duration::from_secs(2), tx.send(Message::Text(msg.into())))
                .await
                .is_err()
            {
                break;
            }
        }
    }

    let mut auth_tick = interval(Duration::from_secs(30));
    auth_tick.tick().await;
    let mut idle_deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(idle_deadline) => break,
            _ = auth_tick.tick() => {
                let valid = validate_token(&token, &state.jwt_secret)
                    .and_then(|c| c.sub.parse::<i64>().ok().map(|uid| (uid, c)))
                    .is_some_and(|(uid, c)| {
                        c.role_id == 0
                            && matches!(
                                crate::middleware::check_user_auth_state(&state, uid, &c),
                                Some(ts) if ts > 0
                            )
                    });
                if !valid {
                    let _ = tx.try_send(Message::Close(None));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    break;
                }
            }
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {
                        idle_deadline = tokio::time::Instant::now() + Duration::from_secs(120);
                    }
                }
            }
        }
    }

    state.ws.admins.write().await.remove(&session_id);
    write_task.abort();
}

async fn handle_node_ws(
    socket: WebSocket,
    state: crate::state::AppState,
    node_id: i64,
    secret: String,
) {
    let Ok(crypto) = AesCrypto::new_ws_v2(&secret) else {
        return;
    };
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::channel::<Message>(64);

    let session_tx = tx.clone();
    {
        let _status_guard = state.ws.node_status_mu.lock().await;
        let previous = state.ws.nodes.write().await.insert(
            node_id,
            NodeSession {
                node_id,
                crypto: crypto.clone(),
                tx: tx.clone(),
            },
        );
        if let Some(previous) = previous {
            warn!(
                node_id,
                "replacing an already-online agent session for this node"
            );
            let _ = previous.tx.try_send(Message::Close(None));
            state.ws.fail_pending_for_node(node_id).await;
        }

        // Mark node online in DB and notify admins
        if let Ok(conn) = state.db.get() {
            let now = Utc::now().timestamp_millis();
            let _ = conn.execute(
                "UPDATE node SET status = 1, updated_time = ?1 WHERE id = ?2",
                params![now, node_id],
            );
        }
        state
            .ws
            .broadcast_to_admins(&BroadcastMessage {
                id: node_id,
                r#type: "status".to_string(),
                data: serde_json::json!(1),
            })
            .await;
    }

    info!(node_id, "agent connected");

    if let Some(hook) = state.ws.on_node_online.read().ok().and_then(|g| g.clone()) {
        tokio::spawn(async move {
            hook(node_id);
        });
    }

    let write_task = tokio::spawn(async move {
        let mut ping_tick = interval(Duration::from_secs(30));
        ping_tick.tick().await;
        loop {
            tokio::select! {
                _ = ping_tick.tick() => {
                    if sender.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                opt = rx.recv() => {
                    let Some(msg) = opt else {
                        break;
                    };
                    if sender.send(msg).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let replay_guard = {
        let mut guards = state.ws.replay_guards.lock().await;
        guards
            .entry(node_id)
            .or_insert_with(|| Arc::new(Mutex::new(ReplayGuard::new(4096))))
            .clone()
    };
    while let Ok(Some(Ok(msg))) = timeout(Duration::from_secs(90), receiver.next()).await {
        let is_current_session = state
            .ws
            .nodes
            .read()
            .await
            .get(&node_id)
            .is_some_and(|session| session.tx.same_channel(&session_tx));
        if !is_current_session {
            warn!(
                node_id,
                "closing a superseded agent session that no longer owns the node"
            );
            break;
        }
        match msg {
            Message::Text(text) => {
                process_node_message(&state, node_id, &crypto, &replay_guard, &text).await;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    // Remove only if still this session, under status transition lock
    let went_offline = {
        let _status_guard = state.ws.node_status_mu.lock().await;
        {
            let mut nodes = state.ws.nodes.write().await;
            if let Some(cur) = nodes.get(&node_id) {
                if cur.tx.same_channel(&tx) {
                    nodes.remove(&node_id);
                }
            }
        }
        let still_online = state.ws.is_node_online(node_id).await;
        if !still_online {
            if let Ok(conn) = state.db.get() {
                let now = Utc::now().timestamp_millis();
                let _ = conn.execute(
                    "UPDATE node SET status = 0, updated_time = ?1 WHERE id = ?2",
                    params![now, node_id],
                );
            }
            true
        } else {
            false
        }
    };
    write_task.abort();

    if went_offline {
        state.ws.fail_pending_for_node(node_id).await;
        state
            .ws
            .broadcast_to_admins(&BroadcastMessage {
                id: node_id,
                r#type: "status".to_string(),
                data: serde_json::json!(0),
            })
            .await;
        info!(node_id, "agent disconnected");
    }
}

async fn process_node_message(
    state: &crate::state::AppState,
    node_id: i64,
    crypto: &AesCrypto,
    replay_guard: &Mutex<ReplayGuard>,
    raw: &str,
) {
    let enc = match serde_json::from_str::<EncryptedMessage>(raw) {
        Ok(e) if e.encrypted => e,
        _ => {
            warn!(node_id, "rejecting unencrypted agent message");
            return;
        }
    };
    let aad = ws_aad(WS_DIR_AGENT_TO_PANEL, enc.timestamp);
    let (plain_bytes, nonce) = match crypto.decrypt_with_aad(&enc.data, &aad) {
        Ok(res) => res,
        Err(e) => {
            warn!(node_id, %e, "failed to decrypt agent message");
            return;
        }
    };
    {
        let mut rg = replay_guard.lock().await;
        if let Err(e) = rg.check_and_record(enc.timestamp, nonce) {
            warn!(node_id, %e, "rejecting replayed or stale agent message");
            return;
        }
    }
    if !state.ws.check_and_record_message_nonce(node_id, &nonce).await {
        warn!(node_id, "rejecting replayed agent message (persistent replay log)");
        return;
    }
    let Ok(plaintext) = String::from_utf8(plain_bytes) else {
        return;
    };

    let Ok(val) = serde_json::from_str::<serde_json::Value>(&plaintext) else {
        return;
    };

    // 1. CommandResponse with requestId
    if let Some(req_id) = val.get("requestId").and_then(|v| v.as_str()) {
        if !req_id.is_empty() {
            if let Ok(resp) = serde_json::from_value::<CommandResponse>(val.clone()) {
                let mut pending = state.ws.pending.lock().await;
                if pending.get(req_id).map(|(nid, _)| *nid) == Some(node_id) {
                    if let Some((_, tx)) = pending.remove(req_id) {
                        let _ = tx.send(resp);
                    }
                    return;
                }
            }
            debug!(node_id, req_id, "dropping late or unmatched command response");
            return;
        }
    }

    // 2. AgentTelemetry (nftCounters + kernelStatus)
    if val.get("type").and_then(|v| v.as_str()) == Some("AgentTelemetry") {
        // M15: per-node rate limit before any DB work.
        if !state
            .ws
            .consume_bucket(
                &state.ws.telemetry_buckets,
                node_id,
                TELEMETRY_BUCKET_CAPACITY,
                TELEMETRY_REFILL_PER_SEC,
            )
            .await
        {
            warn!(node_id, "dropping rate-limited agent telemetry");
            return;
        }
        // Bound array sizes on the raw JSON before deserializing clones.
        let oversized = [
            val.pointer("/nftCounters/samples"),
            val.pointer("/kernelStatus/counters"),
            val.pointer("/kernelStatus/users"),
            val.pointer("/kernelStatus/userIps"),
        ]
        .iter()
        .any(|a| a.and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) > MAX_TELEMETRY_ARRAY)
            || val
                .pointer("/kernelStatus/kernels")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0)
                > 64;
        if oversized {
            warn!(node_id, "dropping oversized agent telemetry");
            return;
        }
        let nft_counters = val
            .get("nftCounters")
            .and_then(|v| serde_json::from_value::<NftForwardCollectResponse>(v.clone()).ok());
        let kernel_status = val
            .get("kernelStatus")
            .and_then(|v| serde_json::from_value::<KernelStatus>(v.clone()).ok());

        if let Some(hook) = state.ws.on_telemetry.read().ok().and_then(|g| g.clone()) {
            // M15: DB ingest runs off the WS receive loop (which also
            // carries command responses), serialized per node so counter
            // baselines cannot be processed out of order. The token
            // bucket above bounds how many such tasks can queue.
            let lock = state.ws.telemetry_lock(node_id).await;
            tokio::spawn(async move {
                let _guard = lock.lock().await;
                let _ = tokio::task::spawn_blocking(move || {
                    hook(node_id, nft_counters, kernel_status);
                })
                .await;
            });
        }
        return;
    }

    // 3. SystemInfo metrics (must not be a typed message and must contain telemetry keys)
    if val.get("type").is_some()
        || (val.get("uptime").is_none()
            && val.get("cpu_usage").is_none()
            && val.get("memory_usage").is_none())
    {
        return;
    }
    if let Ok(mut info) = serde_json::from_value::<SystemInfo>(val) {
        if !state
            .ws
            .consume_bucket(
                &state.ws.metric_buckets,
                node_id,
                METRIC_BUCKET_CAPACITY,
                METRIC_REFILL_PER_SEC,
            )
            .await
        {
            return;
        }
        // Cap agent-controlled strings before DB/broadcast (M15).
        if let Some(host) = info.host.as_mut() {
            for field in [
                &mut host.os,
                &mut host.kernel,
                &mut host.arch,
                &mut host.cpu_name,
                &mut host.virtualization,
            ] {
                *field = field.chars().take(128).collect();
            }
        }
        if let Some(ver) = info.agent_version.as_mut() {
            *ver = ver.chars().take(64).collect();
        }
        // Same off-loop, per-node-serialized handling as telemetry.
        let lock = state.ws.telemetry_lock(node_id).await;
        let st = state.clone();
        tokio::spawn(async move {
            let _guard = lock.lock().await;
            process_system_info(&st, node_id, info).await;
        });
        return;
    }
}

async fn process_system_info(state: &crate::state::AppState, node_id: i64, info: SystemInfo) {
        state.live_store.set(node_id, info.clone()).await;

        let now = Utc::now().timestamp_millis();
        let cached_last_ts = state.ws.last_metric_db_ts.read().await.get(&node_id).copied();
        let host_sig = info
            .host
            .as_ref()
            .map(|h| format!("{}|{}|{}|{}|{}", h.os, h.kernel, h.arch, h.cpu_name, h.virtualization))
            .unwrap_or_default();
        let ver_sig = info.agent_version.clone().unwrap_or_default();
        let (host_changed, ver_changed) = {
            let prev = state.ws.last_host_version.read().await.get(&node_id).cloned();
            match prev {
                Some((ph, pv)) => (!host_sig.is_empty() && ph != host_sig, !ver_sig.is_empty() && pv != ver_sig),
                None => (!host_sig.is_empty(), !ver_sig.is_empty()),
            }
        };
        let mut recorded_metric_ts: Option<i64> = None;

        if let Ok(mut conn) = state.db.get() {
            if let Ok(tx) = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
                let now_sec = Utc::now().timestamp();
                let bucket = (now_sec / 600) * 600;
                let cur_in = info.bytes_received as i64;
                let cur_out = info.bytes_transmitted as i64;
                let cur_uptime = info.uptime as i64;
                let prev_base: Option<(i64, i64, i64)> = tx
                    .query_row(
                        "SELECT in_bytes, out_bytes, uptime FROM node_traffic_baseline WHERE node_id = ?1",
                        params![node_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .ok()
                    .flatten();
                if let Some((prev_in, prev_out, prev_uptime)) = prev_base {
                    let (d_in, d_out) = if cur_uptime < prev_uptime {
                        (cur_in.max(0), cur_out.max(0))
                    } else {
                        (
                            cur_in.saturating_sub(prev_in).max(0),
                            cur_out.saturating_sub(prev_out).max(0),
                        )
                    };
                    if d_in > 0 || d_out > 0 {
                        let _ = tx.execute(
                            "INSERT INTO node_traffic_sample (node_id, bucket, in_bytes, out_bytes)
                             VALUES (?1, ?2, ?3, ?4)
                             ON CONFLICT(node_id, bucket) DO UPDATE SET
                                in_bytes = in_bytes + excluded.in_bytes,
                                out_bytes = out_bytes + excluded.out_bytes",
                            params![node_id, bucket, d_in, d_out],
                        );
                    }
                }
                let _ = tx.execute(
                    "INSERT INTO node_traffic_baseline (node_id, in_bytes, out_bytes, uptime, timestamp)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(node_id) DO UPDATE SET
                        in_bytes = excluded.in_bytes,
                        out_bytes = excluded.out_bytes,
                        uptime = excluded.uptime,
                        timestamp = excluded.timestamp",
                    params![node_id, cur_in, cur_out, cur_uptime, now],
                );

                if host_changed {
                    if let Some(host) = &info.host {
                        let _ = tx.execute(
                            "UPDATE node SET host_os = ?1, host_kernel = ?2, host_arch = ?3, host_cpu_name = ?4, host_virtualization = ?5, updated_time = ?6 WHERE id = ?7",
                            params![
                                host.os,
                                host.kernel,
                                host.arch,
                                host.cpu_name,
                                host.virtualization,
                                now,
                                node_id
                            ],
                        );
                    }
                }
                if ver_changed {
                    if let Some(ver) = &info.agent_version {
                        let _ = tx.execute(
                            "UPDATE node SET version = ?1 WHERE id = ?2",
                            params![ver, node_id],
                        );
                    }
                }
                let last_ts = match cached_last_ts {
                    Some(ts) => ts,
                    None => tx
                        .query_row(
                            "SELECT COALESCE(MAX(timestamp), 0) FROM node_metric WHERE node_id = ?1",
                            params![node_id],
                            |r| r.get(0),
                        )
                        .unwrap_or(0),
                };
                if now - last_ts >= 15_000 {
                    let swap_usage = if info.swap_total > 0 {
                        (info.swap_used.min(info.swap_total) as f64 / info.swap_total as f64)
                            * 100.0
                    } else {
                        0.0
                    };
                    let _ = tx.execute(
                        "INSERT INTO node_metric (node_id, timestamp, cpu_usage, memory_usage, disk_usage, net_in_bytes, net_out_bytes, net_in_speed, net_out_speed, load1, load5, load15, tcp_conns, udp_conns, uptime, swap_usage, process_count)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                        params![
                            node_id,
                            now,
                            info.cpu_usage,
                            info.memory_usage,
                            info.disk_usage,
                            info.bytes_received as i64,
                            info.bytes_transmitted as i64,
                            info.net_in_speed,
                            info.net_out_speed,
                            info.load1,
                            info.load5,
                            info.load15,
                            info.tcp_conns,
                            info.udp_conns,
                            info.uptime as i64,
                            swap_usage,
                            info.process_count.max(0)
                        ],
                    );
                    recorded_metric_ts = Some(now);
                } else if cached_last_ts.is_none() {
                    recorded_metric_ts = Some(last_ts);
                }
                let _ = tx.commit();
            }
        }
        if host_changed || ver_changed {
            state
                .ws
                .last_host_version
                .write()
                .await
                .insert(node_id, (host_sig, ver_sig));
        }
        if let Some(ts) = recorded_metric_ts {
            state.ws.last_metric_db_ts.write().await.insert(node_id, ts);
        }

        if let Ok(info_str) = serde_json::to_string(&info) {
            let bcast = BroadcastMessage {
                id: node_id,
                r#type: "info".to_string(),
                data: serde_json::Value::String(info_str),
            };
            if let Ok(raw_bcast) = serde_json::to_string(&bcast) {
                state.ws.last_metric.write().await.insert(node_id, raw_bcast);
            }
            // M15: coalesce admin broadcasts to at most one per interval
            // per node; caches above always hold the latest values.
            let should_broadcast = {
                let mut last = state.ws.last_broadcast_ts.write().await;
                let prev = last.get(&node_id).copied().unwrap_or(0);
                if now - prev >= BROADCAST_MIN_INTERVAL_MS {
                    last.insert(node_id, now);
                    true
                } else {
                    false
                }
            };
            if should_broadcast {
                state.ws.broadcast_to_admins(&bcast).await;
            }

            let metric_bcast = BroadcastMessage {
                id: node_id,
                r#type: "metric".to_string(),
                data: serde_json::json!({
                    "nodeId": node_id,
                    "timestamp": Utc::now().timestamp_millis(),
                    "cpuUsage": info.cpu_usage,
                    "memoryUsage": info.memory_usage,
                    "diskUsage": info.disk_usage,
                    "netInBytes": info.bytes_received,
                    "netOutBytes": info.bytes_transmitted,
                    "netInSpeed": info.net_in_speed,
                    "netOutSpeed": info.net_out_speed,
                    "load1": info.load1,
                    "load5": info.load5,
                    "load15": info.load15,
                    "tcpConns": info.tcp_conns,
                    "udpConns": info.udp_conns,
                    "uptime": info.uptime,
                    "cpuCores": info.cpu_cores,
                    "memUsed": info.mem_used,
                    "memTotal": info.mem_total,
                    "diskUsed": info.disk_used,
                    "diskTotal": info.disk_total,
                    "swapUsed": info.swap_used,
                    "swapTotal": info.swap_total,
                    "processCount": info.process_count,
                }),
            };
            if let Ok(raw_metric) = serde_json::to_string(&metric_bcast) {
                state.ws.last_metric_obj.write().await.insert(node_id, raw_metric);
            }
            if should_broadcast {
                state.ws.broadcast_to_admins(&metric_bcast).await;
            }
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_burst_then_refill() {
        let mut bucket = TokenBucket {
            tokens: TELEMETRY_BUCKET_CAPACITY,
            last_refill: Instant::now(),
        };
        // Burst capacity is available immediately.
        for _ in 0..TELEMETRY_BUCKET_CAPACITY as usize {
            assert!(bucket.try_consume(TELEMETRY_BUCKET_CAPACITY, TELEMETRY_REFILL_PER_SEC));
        }
        // Then empty until refill accrues.
        assert!(!bucket.try_consume(TELEMETRY_BUCKET_CAPACITY, TELEMETRY_REFILL_PER_SEC));
        // Simulate 4 seconds passing: 2 tokens at 0.5/s.
        bucket.last_refill = Instant::now() - Duration::from_secs(4);
        assert!(bucket.try_consume(TELEMETRY_BUCKET_CAPACITY, TELEMETRY_REFILL_PER_SEC));
        assert!(bucket.try_consume(TELEMETRY_BUCKET_CAPACITY, TELEMETRY_REFILL_PER_SEC));
        assert!(!bucket.try_consume(TELEMETRY_BUCKET_CAPACITY, TELEMETRY_REFILL_PER_SEC));
    }

    #[test]
    fn token_bucket_never_exceeds_capacity() {
        let mut bucket = TokenBucket {
            tokens: 0.0,
            last_refill: Instant::now() - Duration::from_secs(3600),
        };
        assert!(bucket.try_consume(METRIC_BUCKET_CAPACITY, METRIC_REFILL_PER_SEC));
        assert!(bucket.tokens <= METRIC_BUCKET_CAPACITY);
    }
}
