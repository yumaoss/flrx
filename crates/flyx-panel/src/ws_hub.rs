use crate::db::{record_audit, DbPool};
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
    /// Connection source as resolved by `extract_client_ip`
    /// (trusted-proxy aware): a loopback source is one signal that
    /// the agent runs on the panel machine itself. Behind an
    /// unconfigured reverse proxy every agent looks loopback, so
    /// consumers must treat multiple loopback sources as ambiguous
    /// rather than guessing (see upgrade_batch panel detection).
    source_ip: String,
}

struct AdminSession {
    #[allow(dead_code)]
    id: String,
    tx: mpsc::Sender<Message>,
}

pub type OnNodeOnlineFn = Arc<dyn Fn(i64) + Send + Sync>;
/// Telemetry hook: `(node_id, session_secret, nft_counters,
/// kernel_status)`. The secret the session authenticated with
/// travels with the report so ingest can verify the session
/// identity is still current before recording anything.
pub type OnTelemetryFn = Arc<
    dyn Fn(i64, String, Option<NftForwardCollectResponse>, Option<KernelStatus>) + Send + Sync,
>;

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
/// How long to wait for a restarted agent to reconnect and report
/// its version before judging the upgrade by the last known state.
/// The agent watchdog alone can take ~45s before rolling back.
const AGENT_RESTART_CONFIRM_TIMEOUT: Duration = Duration::from_secs(180);

/// An agent upgrade/rollback whose binary is installed and whose
/// restart was dispatched ("restarting", 90%). The progress only
/// reaches a terminal state when the agent reconnects and reports
/// its version, or when this confirmation window expires.
struct PendingAgentRestart {
    /// Version the agent should report after restarting; `None`
    /// for a rollback from an old agent that does not report the
    /// backup version (any version change then confirms).
    target_version: Option<String>,
    previous_version: Option<String>,
    saw_disconnect: bool,
    deadline: Instant,
    /// False while the upgrade command is still downloading /
    /// installing (registration is armed before dispatch): version
    /// reports must not confirm a restart that cannot have
    /// happened yet, and the confirmation window only starts at
    /// dispatch success (`rearm_agent_restart`).
    dispatched: bool,
    /// Confirmation-window extensions while still undispatched
    /// (download budget exceeds one window).
    extensions: u32,
    /// Awaitable terminal verdicts for orchestrators (the
    /// upgrade-all batch runner) that must not proceed to the next
    /// node until this restart is confirmed or has timed out. The
    /// admin broadcast remains the UI-facing signal; waiters get
    /// the same verdict exactly once.
    waiters: Vec<oneshot::Sender<AgentRestartVerdict>>,
}

/// Terminal outcome of an agent restart confirmation.
#[derive(Debug, Clone)]
pub struct AgentRestartVerdict {
    pub success: bool,
    pub message: String,
    /// Version the agent last reported, when known.
    pub reported_version: Option<String>,
}

impl PendingAgentRestart {
    fn notify_waiters(&mut self, verdict: AgentRestartVerdict) {
        for waiter in self.waiters.drain(..) {
            let _ = waiter.send(verdict.clone());
        }
    }
}

fn normalize_agent_version(version: &str) -> String {
    version.trim().trim_start_matches('v').to_string()
}

/// Terminal verdict for a pending restart, if one can be reached.
/// Early confirmation requires an observed disconnect first, so
/// telemetry from the still-running old process (e.g. a same-version
/// reinstall) cannot confirm a restart that has not happened yet.
/// On timeout the verdict falls back to the actual reported version
/// and online state instead of leaving the progress at 90% forever.
fn agent_restart_verdict(
    pending: &PendingAgentRestart,
    reported_version: Option<&str>,
    online: bool,
    timed_out: bool,
) -> Option<(&'static str, i64, String)> {
    let reported = reported_version
        .map(normalize_agent_version)
        .filter(|v| !v.is_empty());
    let target = pending
        .target_version
        .as_deref()
        .map(normalize_agent_version)
        .filter(|v| !v.is_empty());
    let previous = pending
        .previous_version
        .as_deref()
        .map(normalize_agent_version)
        .filter(|v| !v.is_empty());
    let reached_target = match (&target, &reported) {
        (Some(t), Some(r)) => t == r,
        (None, Some(r)) => previous.as_deref() != Some(r.as_str()),
        _ => false,
    };
    if reached_target && (pending.saw_disconnect || timed_out) {
        let version = reported.unwrap_or_default();
        let message = if target.is_some() {
            format!("已升级到 v{version}，agent 已重连")
        } else {
            format!("已回退，agent 已重连，当前版本 v{version}")
        };
        return Some(("done", 100, message));
    }
    if !timed_out {
        return None;
    }
    let message = if !online {
        "agent 重启确认超时且未重连，请检查节点服务状态".to_string()
    } else if let (Some(t), Some(r)) = (&target, &reported) {
        format!("agent 重启确认超时，当前上报版本 v{r}，未达到目标版本 v{t}")
    } else if let Some(r) = &reported {
        format!("agent 重启确认超时，当前上报版本 v{r} 未发生变化")
    } else {
        "agent 重启确认超时，未能确认当前版本，请刷新节点状态".to_string()
    };
    Some(("failed", 0, message))
}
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
    pending_agent_restarts: Mutex<HashMap<i64, PendingAgentRestart>>,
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
            pending_agent_restarts: Mutex::new(HashMap::new()),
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

    /// Test-only: register a session whose receiver the caller
    /// controls (dropping it makes `send_command` fail at the
    /// transport layer, like a dead socket).
    #[cfg(test)]
    pub(crate) async fn insert_test_session(
        &self,
        node_id: i64,
        secret: &str,
    ) -> mpsc::Receiver<Message> {
        self.insert_test_session_with_source(node_id, secret, "127.0.0.1")
            .await
    }

    #[cfg(test)]
    pub(crate) async fn insert_test_session_with_source(
        &self,
        node_id: i64,
        secret: &str,
        source_ip: &str,
    ) -> mpsc::Receiver<Message> {
        let (tx, rx) = mpsc::channel::<Message>(4);
        self.nodes.write().await.insert(
            node_id,
            NodeSession {
                node_id,
                crypto: AesCrypto::new_ws_v2(secret).expect("test secret"),
                tx,
                source_ip: source_ip.to_string(),
            },
        );
        rx
    }

    /// Test-only: complete the oldest pending command for
    /// `node_id` with `resp`, as if the agent answered it.
    /// Returns false when no command is pending yet (callers
    /// poll while the command task runs).
    #[cfg(test)]
    pub(crate) async fn complete_test_command(
        &self,
        node_id: i64,
        resp: CommandResponse,
    ) -> bool {
        let mut pending = self.pending.lock().await;
        let req_id = pending
            .iter()
            .find(|(_, (nid, _))| *nid == node_id)
            .map(|(id, _)| id.clone());
        match req_id.and_then(|id| pending.remove(&id)) {
            Some((_, tx)) => tx.send(resp).is_ok(),
            None => false,
        }
    }

    pub async fn online_node_ids(&self) -> Vec<i64> {
        self.nodes.read().await.keys().copied().collect()
    }

    /// Online node id -> connection source IP (trusted-proxy
    /// resolved). Used only to identify a possible panel-machine
    /// agent for upgrade ordering; never exposed to clients.
    pub async fn online_node_sources(&self) -> HashMap<i64, String> {
        self.nodes
            .read()
            .await
            .iter()
            .map(|(id, sess)| (*id, sess.source_ip.clone()))
            .collect()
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
        if let Some(mut pending) = self.pending_agent_restarts.lock().await.remove(&node_id) {
            // An orchestrator awaiting this restart must learn the
            // session was revoked (secret rotation / mode switch /
            // deletion) instead of hanging until its own timeout.
            pending.notify_waiters(AgentRestartVerdict {
                success: false,
                message: "节点会话已被吊销（密钥轮换/模式切换/删除），重启确认中断".to_string(),
                reported_version: None,
            });
        }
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
        drop(conn);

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

    async fn broadcast_upgrade_progress(
        &self,
        node_id: i64,
        stage: &str,
        percent: i64,
        message: &str,
        version: Option<&str>,
    ) {
        self.broadcast_to_admins(&BroadcastMessage {
            id: node_id,
            r#type: "upgrade_progress".to_string(),
            data: serde_json::json!({
                "message": message,
                "data": { "stage": stage, "percent": percent, "version": version },
            }),
        })
        .await;
    }

    /// Register an upgrade/rollback awaiting the agent's restart,
    /// and guarantee a terminal progress broadcast: either the
    /// reconnected agent reports the target version, or the
    /// confirmation timeout judges by the last known version/online
    /// state. Without this the UI progress stayed at 90% forever.
    /// Returns a receiver for the same terminal verdict, for
    /// orchestrators that must wait for it, plus the registration
    /// deadline as a token for `cancel_agent_restart` /
    /// `rearm_agent_restart`; callers that only need the broadcast
    /// may drop both.
    ///
    /// `dispatched=false` arms the registration before the upgrade
    /// command is sent (closing the race where a fast restart or
    /// a session eviction lands before registration and the
    /// verdict is missed until timeout); the caller must then
    /// `rearm_agent_restart` on dispatch success or
    /// `cancel_agent_restart` on dispatch failure.
    pub async fn expect_agent_restart(
        self: &Arc<Self>,
        node_id: i64,
        target_version: Option<String>,
        previous_version: Option<String>,
        dispatched: bool,
    ) -> (oneshot::Receiver<AgentRestartVerdict>, Instant) {
        let deadline = Instant::now() + AGENT_RESTART_CONFIRM_TIMEOUT;
        let (waiter_tx, waiter_rx) = oneshot::channel();
        let replaced = self.pending_agent_restarts.lock().await.insert(
            node_id,
            PendingAgentRestart {
                target_version,
                previous_version,
                saw_disconnect: false,
                deadline,
                dispatched,
                extensions: 0,
                waiters: vec![waiter_tx],
            },
        );
        if let Some(mut replaced) = replaced {
            // A newer upgrade/rollback superseded the old
            // registration; its waiters must not hang or later
            // receive the new registration's verdict.
            replaced.notify_waiters(AgentRestartVerdict {
                success: false,
                message: "重启确认已被新的升级/回退取代".to_string(),
                reported_version: None,
            });
        }
        self.clone().spawn_restart_timer(node_id, deadline);
        (waiter_rx, deadline)
    }

    fn spawn_restart_timer(self: Arc<Self>, node_id: i64, deadline: Instant) {
        let hub = self;
        tokio::spawn(async move {
            tokio::time::sleep(AGENT_RESTART_CONFIRM_TIMEOUT).await;
            let pending = {
                let mut guard = hub.pending_agent_restarts.lock().await;
                match guard.get_mut(&node_id) {
                    // A newer upgrade replaced this registration; its
                    // own timer owns the verdict.
                    Some(p) if p.deadline == deadline => {
                        if !p.dispatched && p.extensions < 3 {
                            // Still downloading/installing (command
                            // budget is longer than one confirmation
                            // window): extend instead of failing a
                            // restart that has not been dispatched.
                            p.extensions += 1;
                            p.deadline = Instant::now() + AGENT_RESTART_CONFIRM_TIMEOUT;
                            let next = p.deadline;
                            drop(guard);
                            hub.clone().spawn_restart_timer(node_id, next);
                            return;
                        }
                        guard.remove(&node_id)
                    }
                    _ => None,
                }
            };
            let Some(mut pending) = pending else { return };
            let online = hub.is_node_online(node_id).await;
            let reported: Option<String> = hub.db.get().ok().and_then(|conn| {
                conn.query_row(
                    "SELECT version FROM node WHERE id = ?1",
                    params![node_id],
                    |r| r.get::<_, Option<String>>(0),
                )
                .ok()
                .flatten()
            });
            if let Some((stage, percent, message)) =
                agent_restart_verdict(&pending, reported.as_deref(), online, true)
            {
                pending.notify_waiters(AgentRestartVerdict {
                    success: stage == "done",
                    message: message.clone(),
                    reported_version: reported.clone(),
                });
                hub.broadcast_upgrade_progress(
                    node_id,
                    stage,
                    percent,
                    &message,
                    reported.as_deref(),
                )
                .await;
            }
        });
    }

    /// Mark a pre-armed registration dispatched (upgrade command
    /// answered success, agent is restarting): start the
    /// confirmation window now, and immediately judge if the
    /// agent already reconnected reporting the target version.
    pub async fn rearm_agent_restart(
        self: &Arc<Self>,
        node_id: i64,
        deadline: Instant,
    ) -> Instant {
        let new_deadline = Instant::now() + AGENT_RESTART_CONFIRM_TIMEOUT;
        let rearmed = {
            let mut guard = self.pending_agent_restarts.lock().await;
            match guard.get_mut(&node_id) {
                Some(p) if p.deadline == deadline => {
                    p.dispatched = true;
                    p.deadline = new_deadline;
                    true
                }
                _ => false,
            }
        };
        if !rearmed {
            return deadline;
        }
        self.clone().spawn_restart_timer(node_id, new_deadline);
        // The agent may already have restarted and reported the
        // target version between dispatch and this rearm; that
        // report was ignored while undispatched, so judge now
        // from the persisted version.
        let reported: Option<String> = self.db.get().ok().and_then(|conn| {
            conn.query_row(
                "SELECT version FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten()
        });
        if let Some(reported) = reported {
            if self.is_node_online(node_id).await {
                self.note_agent_version(node_id, &reported).await;
            }
        }
        new_deadline
    }

    /// Withdraw a registration made before dispatch when the
    /// dispatch itself failed, so a later version report cannot
    /// broadcast a spurious terminal verdict. Only removes the
    /// registration if it is still the one `deadline` identifies.
    pub async fn cancel_agent_restart(&self, node_id: i64, deadline: Instant) {
        let mut guard = self.pending_agent_restarts.lock().await;
        if guard.get(&node_id).is_some_and(|p| p.deadline == deadline) {
            if let Some(mut pending) = guard.remove(&node_id) {
                pending.notify_waiters(AgentRestartVerdict {
                    success: false,
                    message: "升级下发失败，重启确认已取消".to_string(),
                    reported_version: None,
                });
            }
        }
    }

    /// Feed a version report from the agent's telemetry into any
    /// pending restart confirmation for the node.
    async fn note_agent_version(&self, node_id: i64, version: &str) {
        let (verdict, mut pending) = {
            let mut guard = self.pending_agent_restarts.lock().await;
            let Some(pending) = guard.get(&node_id) else {
                return;
            };
            if !pending.dispatched {
                // Upgrade still downloading/installing: this report
                // is the old process and cannot confirm a restart.
                return;
            }
            match agent_restart_verdict(pending, Some(version), true, false) {
                Some(verdict) => {
                    let pending = guard.remove(&node_id).expect("checked above");
                    (verdict, pending)
                }
                None => return,
            }
        };
        let (stage, percent, message) = verdict;
        pending.notify_waiters(AgentRestartVerdict {
            success: stage == "done",
            message: message.clone(),
            reported_version: Some(version.to_string()),
        });
        self.broadcast_upgrade_progress(node_id, stage, percent, &message, Some(version))
            .await;
    }

    async fn note_agent_disconnect(&self, node_id: i64) {
        if let Some(pending) = self.pending_agent_restarts.lock().await.get_mut(&node_id) {
            pending.saw_disconnect = true;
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
                .prepare("SELECT id, secret FROM node WHERE key_id = ?1 AND COALESCE(forward_mode, 'agent') != 'external'")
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
                    .prepare("SELECT id, secret FROM node WHERE key_id = '' AND COALESCE(forward_mode, 'agent') != 'external'")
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
        if let Some((node_id, secret)) = matched {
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
                .on_upgrade(move |socket| {
                    handle_node_ws(socket, state, node_id, secret, client_ip)
                });
        }
        // No live node matches: the agent may belong to a deleted
        // node whose uninstall is still pending. Authenticate it
        // against the tombstone and run a dedicated session that
        // only dispatches UninstallAgent — never the normal node
        // session (no online hooks, telemetry, or config sync for
        // a node the panel has forgotten).
        let tombstone = state.db.get().ok().and_then(|conn| {
            crate::pending_uninstall::lookup_by_key_id(
                &conn,
                &state.master_key,
                &state.jwt_secret,
                &key_id_lower,
            )
        });
        if let Some(tombstone) = tombstone.filter(|t| {
            constant_time_eq(ws_auth_key_id(&t.secret).as_bytes(), key_id_lower.as_bytes())
                && verify_ws_auth_mac(&t.secret, ts_ms, &challenge, &mac_lower)
        }) {
            if !state
                .ws
                .check_and_record_v2_handshake(tombstone.node_id, ts_ms, &mac_lower)
                .await
            {
                warn!(
                    node_id = tombstone.node_id,
                    "rejecting replayed v2 websocket handshake (pending uninstall)"
                );
                return (StatusCode::FORBIDDEN, "forbidden").into_response();
            }
            let node_id = tombstone.node_id;
            let secret = tombstone.secret;
            let last_attempt_time = tombstone.last_attempt_time;
            return ws
                .max_message_size(4 << 20)
                .max_frame_size(1 << 20)
                .on_upgrade(move |socket| {
                    handle_pending_uninstall_ws(socket, state, node_id, secret, last_attempt_time)
                });
        }
        // Old agent detached by delete-without-uninstall / external
        // switch / secret rotation: authenticate against the
        // teardown tombstone and run only the cleanup sequence so
        // its stale nft/firewall/kernel/mux state cannot survive.
        let teardown = state.db.get().ok().and_then(|conn| {
            let t = crate::pending_teardown::lookup_by_key_id(
                &conn,
                &state.master_key,
                &state.jwt_secret,
                &key_id_lower,
            )?;
            if crate::pending_teardown::should_dispatch(&conn, t.node_id, &key_id_lower) {
                Some(t)
            } else {
                None
            }
        });
        let Some(teardown) = teardown.filter(|t| {
            constant_time_eq(ws_auth_key_id(&t.secret).as_bytes(), key_id_lower.as_bytes())
                && verify_ws_auth_mac(&t.secret, ts_ms, &challenge, &mac_lower)
        }) else {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        };
        if !state
            .ws
            .check_and_record_v2_handshake(teardown.node_id, ts_ms, &mac_lower)
            .await
        {
            warn!(
                node_id = teardown.node_id,
                "rejecting replayed v2 websocket handshake (pending teardown)"
            );
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
        let node_id = teardown.node_id;
        let secret = teardown.secret;
        let kernel_types = teardown.kernel_types;
        let last_attempt_time = teardown.last_attempt_time;
        return ws
            .max_message_size(4 << 20)
            .max_frame_size(1 << 20)
            .on_upgrade(move |socket| {
                handle_pending_teardown_ws(
                    socket,
                    state,
                    node_id,
                    secret,
                    kernel_types,
                    last_attempt_time,
                )
            });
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

/// Minimum spacing between pending-uninstall attempts for one
/// tombstone. A persistently failing uninstall (e.g. tune
/// restore error) must not be retried on the agent's ~2s
/// reconnect cadence; the connection is held (draining
/// telemetry) until the spacing elapses, then the command is
/// dispatched on that same connection.
const PENDING_UNINSTALL_MIN_INTERVAL_MS: i64 = 30_000;
const PENDING_UNINSTALL_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

async fn handle_pending_uninstall_ws(
    socket: WebSocket,
    state: crate::state::AppState,
    node_id: i64,
    secret: String,
    last_attempt_time: i64,
) {
    let Ok(crypto) = AesCrypto::new_ws_v2(&secret) else {
        return;
    };
    let (mut sender, mut receiver) = socket.split();
    info!(node_id, "agent reconnected with a pending uninstall");

    let wait_ms =
        last_attempt_time + PENDING_UNINSTALL_MIN_INTERVAL_MS - Utc::now().timestamp_millis();
    if wait_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(wait_ms as u64);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match timeout(remaining, receiver.next()).await {
                Err(_) => break,
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return,
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    // Recheck right before dispatch: during the spacing wait the
    // operator may have resurrected the node (backup import),
    // rotated its secret, or switched it to external — each
    // clears the tombstone — or a live node may match the secret
    // again. Dispatching anyway would uninstall a kept agent.
    // A DB failure also aborts (fail closed); the tombstone, if
    // still present, retries on the next reconnect.
    let key_id = ws_auth_key_id(&secret);
    let still_pending = state
        .db
        .get()
        .map(|conn| {
            crate::pending_uninstall::still_pending_without_live_node(&conn, node_id, &key_id)
        })
        .unwrap_or(false);
    if !still_pending {
        info!(
            node_id,
            "pending uninstall superseded or unverifiable; not dispatching UninstallAgent"
        );
        return;
    }

    if let Ok(conn) = state.db.get() {
        crate::pending_uninstall::mark_attempt(&conn, node_id);
    }
    let fail = |state: &crate::state::AppState, error: &str| {
        warn!(node_id, error, "pending agent uninstall not completed; will retry on next reconnect");
        if let Ok(conn) = state.db.get() {
            crate::pending_uninstall::note_failure(&conn, node_id, error);
        }
    };

    let req_id = Uuid::new_v4().to_string();
    let cmd = WsCommand {
        r#type: "UninstallAgent".to_string(),
        data: serde_json::json!({}),
        request_id: Some(req_id.clone()),
    };
    let payload = (|| -> Result<String> {
        let raw = serde_json::to_vec(&cmd)?;
        let timestamp = Utc::now().timestamp_millis();
        let enc = crypto.encrypt_with_aad(&raw, &ws_aad(WS_DIR_PANEL_TO_AGENT, timestamp))?;
        Ok(serde_json::to_string(&EncryptedMessage {
            encrypted: true,
            data: enc,
            timestamp,
        })?)
    })();
    let payload = match payload {
        Ok(p) => p,
        Err(e) => {
            fail(&state, &format!("构造卸载指令失败: {e}"));
            return;
        }
    };
    if sender.send(Message::Text(payload.into())).await.is_err() {
        fail(&state, "下发卸载指令失败（连接已断开）");
        return;
    }

    let mut replay_guard = ReplayGuard::new(64);
    let deadline = Instant::now() + PENDING_UNINSTALL_RESPONSE_TIMEOUT;
    let outcome: Result<CommandResponse, String> = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break Err("等待 agent 卸载响应超时".to_string());
        }
        let msg = match timeout(remaining, receiver.next()).await {
            Err(_) => break Err("等待 agent 卸载响应超时".to_string()),
            Ok(Some(Ok(m))) => m,
            Ok(_) => break Err("agent 在卸载响应前断开连接".to_string()),
        };
        let Message::Text(text) = msg else {
            continue;
        };
        let Ok(enc) = serde_json::from_str::<EncryptedMessage>(&text) else {
            continue;
        };
        if !enc.encrypted {
            continue;
        }
        let aad = ws_aad(WS_DIR_AGENT_TO_PANEL, enc.timestamp);
        let Ok((plain, nonce)) = crypto.decrypt_with_aad(&enc.data, &aad) else {
            continue;
        };
        if replay_guard.check_and_record(enc.timestamp, nonce).is_err() {
            continue;
        }
        if !state.ws.check_and_record_message_nonce(node_id, &nonce).await {
            continue;
        }
        // Telemetry / SystemInfo frames are ignored; only the
        // uninstall response (matched by request id) settles it.
        let Ok(resp) = serde_json::from_slice::<CommandResponse>(&plain) else {
            continue;
        };
        if resp.request_id.as_deref() == Some(req_id.as_str()) {
            break Ok(resp);
        }
    };

    match outcome {
        Ok(resp) if resp.success => {
            let tune_partial = resp
                .data
                .as_ref()
                .and_then(|d| d.get("partial"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if tune_partial {
                warn!(
                    node_id,
                    "pending agent uninstall done, but tune restore was partial; check sysctl values on that host"
                );
            }
            if let Ok(conn) = state.db.get() {
                crate::pending_uninstall::clear(&conn, node_id);
                record_audit(
                    &conn,
                    0,
                    "system",
                    "node.pending_uninstall_done",
                    "",
                    &format!("node_id={node_id} tune_partial={tune_partial}"),
                );
            }
            info!(node_id, "pending agent uninstall completed");
        }
        Ok(resp) => fail(&state, &resp.message),
        Err(e) => fail(&state, &e),
    }
    let _ = sender.send(Message::Close(None)).await;
}

const PENDING_TEARDOWN_MIN_INTERVAL_MS: i64 = 30_000;
const PENDING_TEARDOWN_RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);

async fn handle_pending_teardown_ws(
    socket: WebSocket,
    state: crate::state::AppState,
    node_id: i64,
    secret: String,
    kernel_types: Vec<String>,
    last_attempt_time: i64,
) {
    let Ok(crypto) = AesCrypto::new_ws_v2(&secret) else {
        return;
    };
    let (mut sender, mut receiver) = socket.split();
    info!(node_id, "old agent reconnected with a pending teardown");

    let wait_ms =
        last_attempt_time + PENDING_TEARDOWN_MIN_INTERVAL_MS - Utc::now().timestamp_millis();
    if wait_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(wait_ms as u64);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match timeout(remaining, receiver.next()).await {
                Err(_) => break,
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return,
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    let key_id = ws_auth_key_id(&secret);
    let still_pending = state
        .db
        .get()
        .map(|conn| crate::pending_teardown::should_dispatch(&conn, node_id, &key_id))
        .unwrap_or(false);
    if !still_pending {
        info!(
            node_id,
            "pending teardown superseded or unverifiable; not dispatching cleanup"
        );
        return;
    }
    if let Ok(conn) = state.db.get() {
        crate::pending_teardown::mark_attempt(&conn, node_id);
    }

    let mux_off = serde_json::json!({
        "enabled": false,
        "listen": "",
        "port": 0,
        "routes": [],
        "fallbackTarget": "",
        "fallbackProxy": false,
        "hash": ""
    });
    let mut commands: Vec<(&str, serde_json::Value)> = vec![
        ("NftForwardClear", serde_json::json!({})),
        ("FirewallClear", serde_json::json!({})),
        ("KernelMuxApply", mux_off),
    ];
    for ktype in &kernel_types {
        commands.push((
            "KernelControl",
            serde_json::json!({ "type": ktype, "action": "stop" }),
        ));
    }

    let mut replay_guard = ReplayGuard::new(128);
    let mut errors: Vec<String> = Vec::new();
    'cmds: for (cmd_type, data) in commands {
        let req_id = Uuid::new_v4().to_string();
        let cmd = WsCommand {
            r#type: cmd_type.to_string(),
            data,
            request_id: Some(req_id.clone()),
        };
        let payload = (|| -> Result<String> {
            let raw = serde_json::to_vec(&cmd)?;
            let timestamp = Utc::now().timestamp_millis();
            let enc = crypto.encrypt_with_aad(&raw, &ws_aad(WS_DIR_PANEL_TO_AGENT, timestamp))?;
            Ok(serde_json::to_string(&EncryptedMessage {
                encrypted: true,
                data: enc,
                timestamp,
            })?)
        })();
        let payload = match payload {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("{cmd_type}: 构造指令失败: {e}"));
                continue;
            }
        };
        if sender.send(Message::Text(payload.into())).await.is_err() {
            errors.push(format!("{cmd_type}: 下发失败（连接已断开）"));
            break;
        }
        let deadline = Instant::now() + PENDING_TEARDOWN_RESPONSE_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                errors.push(format!("{cmd_type}: 等待响应超时"));
                break 'cmds;
            }
            let msg = match timeout(remaining, receiver.next()).await {
                Err(_) => {
                    errors.push(format!("{cmd_type}: 等待响应超时"));
                    break 'cmds;
                }
                Ok(Some(Ok(m))) => m,
                Ok(_) => {
                    errors.push(format!("{cmd_type}: agent 在响应前断开连接"));
                    break 'cmds;
                }
            };
            let Message::Text(text) = msg else {
                continue;
            };
            let Ok(enc) = serde_json::from_str::<EncryptedMessage>(&text) else {
                continue;
            };
            if !enc.encrypted {
                continue;
            }
            let aad = ws_aad(WS_DIR_AGENT_TO_PANEL, enc.timestamp);
            let Ok((plain, nonce)) = crypto.decrypt_with_aad(&enc.data, &aad) else {
                continue;
            };
            if replay_guard.check_and_record(enc.timestamp, nonce).is_err() {
                continue;
            }
            if !state.ws.check_and_record_message_nonce(node_id, &nonce).await {
                continue;
            }
            let Ok(resp) = serde_json::from_slice::<CommandResponse>(&plain) else {
                continue;
            };
            if resp.request_id.as_deref() != Some(req_id.as_str()) {
                continue;
            }
            if resp.success {
                if cmd_type == "KernelControl"
                    && resp
                        .data
                        .as_ref()
                        .and_then(|d| d.get("running"))
                        .and_then(|v| v.as_bool())
                        == Some(true)
                {
                    errors.push(format!("{cmd_type}: agent 回报内核仍在运行"));
                }
            } else if cmd_type == "KernelControl" && resp.message.contains("尚未配置") {
                // Kernel already absent on the agent: nothing to stop.
            } else {
                errors.push(format!("{cmd_type}: {}", resp.message));
            }
            break;
        }
    }

    if errors.is_empty() {
        if let Ok(conn) = state.db.get() {
            crate::pending_teardown::clear(&conn, node_id);
            record_audit(
                &conn,
                0,
                "system",
                "node.pending_teardown_done",
                "",
                &format!("node_id={node_id}"),
            );
        }
        info!(node_id, "pending agent teardown completed");
    } else {
        let joined = errors.join("；");
        warn!(
            node_id,
            error = %joined,
            "pending agent teardown incomplete; will retry on next reconnect"
        );
        if let Ok(conn) = state.db.get() {
            crate::pending_teardown::note_failure(&conn, node_id, &joined);
        }
    }
    let _ = sender.send(Message::Close(None)).await;
}

async fn handle_node_ws(
    socket: WebSocket,
    state: crate::state::AppState,
    node_id: i64,
    secret: String,
    source_ip: String,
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
                source_ip,
            },
        );
        if let Some(previous) = previous {
            warn!(
                node_id,
                "replacing an already-online agent session for this node"
            );
            let _ = previous.tx.try_send(Message::Close(None));
            state.ws.fail_pending_for_node(node_id).await;
            // The restarted agent reconnected over the old session:
            // that counts as the disconnect half of the confirmation.
            state.ws.note_agent_disconnect(node_id).await;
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

    // If the admin enabled `allow_private_targets` for this node in the panel
    // (e.g. while offline or prior to an agent upgrade), push `true` on connect
    // without ever downgrading a manually configured local `true`.
    let panel_allow_private: bool = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT COALESCE(allow_private_targets, 0) FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, i64>(0),
            )
            .ok()
        })
        .unwrap_or(0)
        != 0;
    if panel_allow_private {
        let st_priv = state.clone();
        tokio::spawn(async move {
            match st_priv
                .ws
                .send_command(
                    node_id,
                    "SetAllowPrivateTargets",
                    serde_json::json!({ "allowPrivateTargets": true }),
                    Duration::from_secs(10),
                )
                .await
            {
                Ok(resp) if !resp.success => tracing::warn!(
                    node_id,
                    message = %resp.message,
                    "agent rejected panel allow_private_targets enable (requires local approval)"
                ),
                Err(e) => tracing::warn!(
                    node_id,
                    error = %e,
                    "failed to push panel allow_private_targets enable"
                ),
                _ => {}
            }
        });
    }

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
                process_node_message(&state, node_id, &secret, &crypto, &replay_guard, &text)
                    .await;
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
        state.ws.note_agent_disconnect(node_id).await;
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
    session_secret: &str,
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
            let session_secret = session_secret.to_string();
            tokio::spawn(async move {
                let _guard = lock.lock().await;
                let _ = tokio::task::spawn_blocking(move || {
                    hook(node_id, session_secret, nft_counters, kernel_status);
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
        if let Some(version) = info.agent_version.as_deref().filter(|v| !v.trim().is_empty()) {
            state.ws.note_agent_version(node_id, version).await;
        }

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
        let db = state.db.clone();
        let info_for_db = info.clone();
        let recorded_metric_ts: Option<i64> = tokio::task::spawn_blocking(move || {
            let mut recorded: Option<i64> = None;
            if let Ok(mut conn) = db.get() {
                if let Ok(tx) =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                {
                    let now_sec = Utc::now().timestamp();
                    let bucket = (now_sec / 600) * 600;
                    let cur_in = info_for_db.bytes_received as i64;
                    let cur_out = info_for_db.bytes_transmitted as i64;
                    let cur_uptime = info_for_db.uptime as i64;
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
                        if let Some(host) = &info_for_db.host {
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
                        if let Some(ver) = &info_for_db.agent_version {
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
                        let swap_usage = if info_for_db.swap_total > 0 {
                            (info_for_db.swap_used.min(info_for_db.swap_total) as f64
                                / info_for_db.swap_total as f64)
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
                                info_for_db.cpu_usage,
                                info_for_db.memory_usage,
                                info_for_db.disk_usage,
                                info_for_db.bytes_received as i64,
                                info_for_db.bytes_transmitted as i64,
                                info_for_db.net_in_speed,
                                info_for_db.net_out_speed,
                                info_for_db.load1,
                                info_for_db.load5,
                                info_for_db.load15,
                                info_for_db.tcp_conns,
                                info_for_db.udp_conns,
                                info_for_db.uptime as i64,
                                swap_usage,
                                info_for_db.process_count.max(0)
                            ],
                        );
                        recorded = Some(now);
                    } else if cached_last_ts.is_none() {
                        recorded = Some(last_ts);
                    }
                    let _ = tx.commit();
                }
            }
            recorded
        })
        .await
        .ok()
        .flatten();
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

    fn pending_restart(
        target: Option<&str>,
        previous: Option<&str>,
        saw_disconnect: bool,
    ) -> PendingAgentRestart {
        PendingAgentRestart {
            target_version: target.map(str::to_string),
            previous_version: previous.map(str::to_string),
            saw_disconnect,
            deadline: Instant::now(),
            dispatched: true,
            extensions: 0,
            waiters: Vec::new(),
        }
    }

    #[test]
    fn agent_restart_confirms_only_after_disconnect_and_target_version() {
        // Old process still reporting (same-version reinstall): no verdict.
        let pending = pending_restart(Some("4.1.11"), Some("4.1.11"), false);
        assert!(agent_restart_verdict(&pending, Some("4.1.11"), true, false).is_none());
        // Reconnected reporting the target: done at 100%.
        let pending = pending_restart(Some("4.1.11"), Some("4.1.10"), true);
        let (stage, percent, _) =
            agent_restart_verdict(&pending, Some("v4.1.11"), true, false).unwrap();
        assert_eq!((stage, percent), ("done", 100));
        // Reconnected but watchdog rolled it back: keep waiting, the
        // timeout will judge instead of confirming the wrong version.
        assert!(agent_restart_verdict(&pending, Some("4.1.10"), true, false).is_none());
    }

    #[test]
    fn agent_restart_timeout_judges_by_actual_version_and_online_state() {
        let pending = pending_restart(Some("4.1.11"), Some("4.1.10"), false);
        // Never disconnected but reports the target: success.
        let (stage, percent, _) =
            agent_restart_verdict(&pending, Some("4.1.11"), true, true).unwrap();
        assert_eq!((stage, percent), ("done", 100));
        // Online on the old version: failed, not stuck at 90%.
        let (stage, percent, message) =
            agent_restart_verdict(&pending, Some("4.1.10"), true, true).unwrap();
        assert_eq!((stage, percent), ("failed", 0));
        assert!(message.contains("4.1.10") && message.contains("4.1.11"));
        // Never came back: failed.
        let (stage, _, message) =
            agent_restart_verdict(&pending, Some("4.1.10"), false, true).unwrap();
        assert_eq!(stage, "failed");
        assert!(message.contains("未重连"));
    }

    #[test]
    fn agent_rollback_confirms_on_version_change() {
        // Old agent: no target known, any change after disconnect confirms.
        let pending = pending_restart(None, Some("4.1.11"), true);
        let (stage, percent, _) =
            agent_restart_verdict(&pending, Some("4.1.10"), true, false).unwrap();
        assert_eq!((stage, percent), ("done", 100));
        assert!(agent_restart_verdict(&pending, Some("4.1.11"), true, false).is_none());
        let (stage, _, _) =
            agent_restart_verdict(&pending, Some("4.1.11"), true, true).unwrap();
        assert_eq!(stage, "failed");
    }

    #[tokio::test]
    async fn restart_waiter_gets_terminal_verdict_and_replacement_fails_old() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let hub = Arc::new(WsHub::new(
            pool,
            jwt,
            Arc::new(StatusLiveStore::default()),
        ));
        // Replaced registration: the first waiter fails immediately
        // instead of hanging or receiving the second verdict.
        let (first, _) = hub
            .expect_agent_restart(7, Some("4.2.0".into()), Some("4.1.0".into()), true)
            .await;
        let (second, _) = hub
            .expect_agent_restart(7, Some("4.2.0".into()), Some("4.1.0".into()), true)
            .await;
        let verdict = first.await.unwrap();
        assert!(!verdict.success && verdict.message.contains("取代"));
        // Disconnect + target version report confirms the second.
        hub.note_agent_disconnect(7).await;
        hub.note_agent_version(7, "4.2.0").await;
        let verdict = second.await.unwrap();
        assert!(verdict.success);
        assert_eq!(verdict.reported_version.as_deref(), Some("4.2.0"));
        // Eviction also resolves a waiter (secret rotation mid-batch).
        let (third, _) = hub
            .expect_agent_restart(8, Some("4.2.0".into()), Some("4.1.0".into()), true)
            .await;
        hub.evict_node(8).await;
        let verdict = third.await.unwrap();
        assert!(!verdict.success && verdict.message.contains("吊销"));
    }

    #[tokio::test]
    async fn prearmed_restart_ignores_old_reports_until_rearm() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        {
            let conn = pool.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, version, created_time)
                 VALUES (9, 'n', 'secret-9', '192.0.2.1', '4.2.0', 0)",
                [],
            )
            .unwrap();
        }
        let hub = Arc::new(WsHub::new(
            pool,
            jwt,
            Arc::new(StatusLiveStore::default()),
        ));
        let _rx = hub.insert_test_session(9, "secret-9").await;
        // Armed before dispatch: a same-version report from the
        // still-running old process must not confirm.
        let (waiter, deadline) = hub
            .expect_agent_restart(9, Some("4.2.0".into()), Some("4.2.0".into()), false)
            .await;
        hub.note_agent_disconnect(9).await;
        hub.note_agent_version(9, "4.2.0").await;
        // Dispatch succeeds and the agent already reconnected
        // reporting the target: rearm judges immediately.
        hub.clone().rearm_agent_restart(9, deadline).await;
        let verdict = waiter.await.unwrap();
        assert!(verdict.success, "{}", verdict.message);
        // Cancel withdraws a pre-armed registration.
        let (waiter, deadline) = hub
            .expect_agent_restart(9, Some("4.3.0".into()), Some("4.2.0".into()), false)
            .await;
        hub.cancel_agent_restart(9, deadline).await;
        let verdict = waiter.await.unwrap();
        assert!(!verdict.success && verdict.message.contains("取消"));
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
