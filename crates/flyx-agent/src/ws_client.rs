use crate::config::{validate_ws_url, AgentConfig, AGENT_VERSION};
use crate::firewall::FirewallManager;
use crate::kernel::KernelManager;
use crate::metrics::MetricsCollector;
use crate::nft_forward::NftForwardManager;
use crate::{probe, tune, upgrade};
use chrono::Utc;
use flyx_common::crypto::{
    ws_aad, ws_auth_key_id, ws_auth_mac, AesCrypto, ReplayGuard, WS_DIR_AGENT_TO_PANEL,
    WS_DIR_PANEL_TO_AGENT,
};
use flyx_common::firewall::{
    FirewallConfirmRequest, FirewallPlan, FirewallRollbackRequest, FirewallTakeoverRequest,
};
use flyx_common::protocol::{
    AgentUpgradeRequest, CommandResponse, EncryptedMessage, KernelApplyRequest,
    KernelControlRequest, MuxConfig,
    NftBlockRequest, NftForwardPlan, PingRequest, ServiceCheckRequest, SystemInfo,
    TracerouteRequest, TuneApplyRequest, WsCommand,
};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{interval, sleep, sleep_until, timeout, Duration, Instant, MissedTickBehavior};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{
        client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig, Message,
    },
};
use tracing::{debug, error, info, warn};

/// Root script for the non-root uninstall path. Disables the
/// early-boot firewall unit as well as the agent unit: the
/// fragment is already deleted by `firewall.clear()`, but a
/// still-enabled flyx-fw-early.service would resurrect any
/// fragment a later install writes before the operator
/// re-enables the firewall (FW-01).
pub(crate) const UNINSTALL_ROOT_SCRIPT: &str = r#"set -eu
u="$1"
case "$u" in
  *.service) ;;
  *) exit 2 ;;
esac
systemctl disable flyx-fw-early.service 2>/dev/null || true
systemctl disable flyx-agent-rootd.service 2>/dev/null || true
# Give the daemon time to return its response before stopping the
# agent (and, via PartOf, itself).
sleep 1
systemctl disable --now "$u"
"#;

async fn collect_metrics_blocking(
    metrics: Arc<std::sync::Mutex<MetricsCollector>>,
    include_facts: bool,
) -> Option<SystemInfo> {
    tokio::task::spawn_blocking(move || {
        metrics
            .lock()
            .ok()
            .map(|mut m| m.collect(include_facts, AGENT_VERSION))
    })
    .await
    .ok()
    .flatten()
}

fn parse_replay_nonces(raw: &str) -> Vec<[u8; 12]> {
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.len() != 24 {
                return None;
            }
            let bytes = hex::decode(trimmed).ok()?;
            if bytes.len() != 12 {
                return None;
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&bytes);
            Some(nonce)
        })
        .collect()
}

fn load_replay_guard(path: &Path) -> ReplayGuard {
    let mut guard = ReplayGuard::new(REPLAY_GUARD_CAPACITY);
    let Ok(raw) = std::fs::read_to_string(path) else {
        return guard;
    };
    guard.restore_nonces(parse_replay_nonces(&raw));
    guard
}

/// Append-only replay journal. The previous implementation rewrote
/// the whole nonce set (up to 4096 lines, ~100 KiB) with fsync on
/// every panel message — pure write amplification on the data-dir
/// filesystem. Now each accepted nonce is one 25-byte append +
/// sync_data (same durability: a crash cannot resurrect a replay
/// window), and the file is compacted back to the live set only
/// once it grows past twice the guard capacity.
struct ReplayPersister {
    path: PathBuf,
    mu: Mutex<ReplayJournalState>,
}

struct ReplayJournalState {
    /// Lines currently in the journal file (approx; counted at open
    /// and incremented per append).
    lines: usize,
    /// Nonces already journaled, in order, so save() can append
    /// only the delta since the last call.
    journaled: std::collections::VecDeque<[u8; 12]>,
}

const REPLAY_GUARD_CAPACITY: usize = 4096;
const REPLAY_COMPACT_LINES: usize = REPLAY_GUARD_CAPACITY * 2;

impl ReplayPersister {
    fn new(path: PathBuf) -> Self {
        // Seed `journaled` from the existing file on startup so the first
        // accepted panel message after a restart only appends the new nonce
        // instead of re-appending up to REPLAY_GUARD_CAPACITY loaded nonces.
        let (lines, journaled) = match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let lines = raw.lines().count();
                let mut seen = std::collections::HashSet::new();
                let mut q = std::collections::VecDeque::new();
                for n in parse_replay_nonces(&raw) {
                    if seen.insert(n) {
                        q.push_back(n);
                        while q.len() > REPLAY_GUARD_CAPACITY {
                            if let Some(evicted) = q.pop_front() {
                                seen.remove(&evicted);
                            }
                        }
                    }
                }
                (lines, q)
            }
            Err(_) => (0, std::collections::VecDeque::new()),
        };
        Self {
            path,
            mu: Mutex::new(ReplayJournalState { lines, journaled }),
        }
    }

    async fn save(&self, guard: &Mutex<ReplayGuard>) {
        let mut state = self.mu.lock().await;
        let nonces = guard.lock().await.export_nonces();
        // Delta = nonces after the last journaled one. The guard is
        // a FIFO capped at REPLAY_GUARD_CAPACITY, so the journaled
        // tail is a prefix of `nonces` unless eviction raced ahead;
        // in that case fall back to appending everything not seen.
        let delta: Vec<[u8; 12]> = match state.journaled.back() {
            Some(last) => match nonces.iter().rposition(|n| n == last) {
                Some(pos) => nonces[pos + 1..].to_vec(),
                None => nonces
                    .iter()
                    .copied()
                    .filter(|n| !state.journaled.contains(n))
                    .collect(),
            },
            None => nonces.clone(),
        };
        if delta.is_empty() && state.lines < REPLAY_COMPACT_LINES {
            return;
        }
        if state.lines + delta.len() >= REPLAY_COMPACT_LINES {
            // Compact: rewrite with exactly the live set off the async loop.
            let mut out = String::new();
            for nonce in &nonces {
                out.push_str(&hex::encode(nonce));
                out.push('\n');
            }
            let path = self.path.clone();
            let res = tokio::task::spawn_blocking(move || {
                crate::config::write_file_atomic(&path, out.as_bytes())
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    state.lines = nonces.len();
                    state.journaled = nonces.into_iter().collect();
                }
                Ok(Err(e)) => warn!(%e, "failed to compact agent replay journal"),
                Err(e) => warn!(%e, "replay journal compact task panicked"),
            }
            return;
        }
        let mut out = String::new();
        for nonce in &delta {
            out.push_str(&hex::encode(nonce));
            out.push('\n');
        }
        let path = self.path.clone();
        let appended = tokio::task::spawn_blocking(move || {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .and_then(|mut f| {
                    f.write_all(out.as_bytes())?;
                    f.sync_data()
                })
        })
        .await;
        match appended {
            Ok(Ok(())) => {
                state.lines += delta.len();
                for nonce in delta {
                    state.journaled.push_back(nonce);
                    while state.journaled.len() > REPLAY_GUARD_CAPACITY {
                        state.journaled.pop_front();
                    }
                }
            }
            Ok(Err(e)) => warn!(%e, "failed to persist agent replay guard"),
            Err(e) => warn!(%e, "replay journal append task panicked"),
        }
    }
}

async fn fetch_ws_challenge(cfg: &AgentConfig) -> Option<String> {
    let base = cfg.http_base_url().ok()?;
    let url = format!("{base}/api/v1/open_api/agent/challenge");
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("flyx-agent/", env!("CARGO_PKG_VERSION")))
        .build()
        .ok()?;
    let mut resp = timeout(Duration::from_secs(15), client.get(&url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    // Capped streamed read: the challenge body is tiny; anything
    // larger is not our panel.
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > 16 * 1024 {
                    return None;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    let body: serde_json::Value = serde_json::from_slice(&buf).ok()?;
    if body.get("code").and_then(|v| v.as_i64()) != Some(0) {
        return None;
    }
    let challenge = body.get("data")?.get("challenge")?.as_str()?;
    if challenge.len() != 64 || !challenge.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(challenge.to_ascii_lowercase())
}


/// M17: command classification for pool isolation. Control commands
/// (state-changing: nft apply/block/clear, kernel apply/control, mux,
/// tune, uninstall) must never be crowded out by diagnostics. Unknown
/// commands get the least-privilege probe pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandClass {
    /// Serial lane for nft forward state & lifecycle (apply/block/clear/upgrade/uninstall).
    ControlNft,
    /// Dedicated serial lane for host firewall confirm/rollback/apply so a long
    /// AgentUpgrade can never starve FirewallConfirm past its 60s rollback timer.
    ControlFirewall,
    /// Serial lane for kernel state (apply/control/mux).
    ControlKernel,
    /// Serial lane for system tuning changes.
    ControlTune,
    /// Diagnostics/reads: independent bounded pool, shed load first.
    Probe,
}

/// Terminal uninstall in progress: reject any subsequent
/// mutation/control command (especially FirewallApply on its
/// separate lane) so rules/state cannot be resurrected after
/// teardown.
static UNINSTALLING: AtomicBool = AtomicBool::new(false);

fn classify_command(cmd_type: &str) -> CommandClass {
    match cmd_type {
        "NftForwardApply" | "NftForwardSetBlocked" | "NftForwardClear" | "UninstallAgent"
        | "AgentUpgrade" | "AgentRollback" | "SetAllowPrivateTargets" => CommandClass::ControlNft,
        "FirewallApply" | "FirewallConfirm" | "FirewallRollback"
        | "FirewallTakeoverExternal" | "FirewallClear" => CommandClass::ControlFirewall,
        "KernelApply" | "KernelControl" | "KernelMuxApply" => CommandClass::ControlKernel,
        "TuneApply" | "TuneStart" | "TuneRestore" | "TuneCancel" => CommandClass::ControlTune,
        _ => CommandClass::Probe,
    }
}

/// Per-command execution timeout. KernelApply may download a kernel
/// binary, hence the generous bound; probes are shed quickly.
fn command_timeout(cmd_type: &str) -> Duration {
    match cmd_type {
        "ping" => Duration::from_secs(5),
        "KernelApply" | "AgentUpgrade" => Duration::from_secs(600),
        "AgentRollback" => Duration::from_secs(120),
        "KernelControl" => Duration::from_secs(120),
        "NftForwardApply" | "KernelMuxApply" | "FirewallApply" | "FirewallTakeoverExternal" => {
            Duration::from_secs(60)
        }
        "Traceroute" => Duration::from_secs(120),
        "ServiceMonitorCheck" => Duration::from_secs(60),
        // iperf may first download the pinned binary (bounded by
        // the 120s HTTP client timeout), then run up to 30s.
        "IperfPrepare" | "IperfServerStart" => Duration::from_secs(180),
        "IperfClient" => Duration::from_secs(240),
        "IperfServerStop" => Duration::from_secs(15),
        "TuneApply" | "TuneStart" | "TuneRestore" => Duration::from_secs(60),
        _ => Duration::from_secs(30),
    }
}

fn response_type(cmd_type: &str) -> String {
    match cmd_type {
        "ping" => "pong".into(),
        "info_request" => "info_response".into(),
        other => format!("{other}Response"),
    }
}

const PROBE_POOL_SIZE: usize = 16;
const CONTROL_QUEUE_SIZE: usize = 64;

struct QueuedCommand {
    /// Agent-local monotonic receive sequence (M17): lane workers are
    /// FIFO, so same-resource control commands execute in receive order
    /// and can never reorder-overwrite each other.
    seq: u64,
    cmd: WsCommand,
}

/// Run a probe future with a timeout; on expiry the future is dropped
/// (probes are read-only diagnostics, cancellation-safe) and the caller
/// replies with an error instead of leaving the panel waiting.
async fn run_probe_with_timeout<F>(fut: F, limit: Duration) -> Option<CommandResponse>
where
    F: std::future::Future<Output = CommandResponse>,
{
    timeout(limit, fut).await.ok()
}

/// Run a control future: if it exceeds the limit we report a timeout
/// error to the panel immediately, but keep awaiting the operation to
/// completion before the lane proceeds. Cancelling e.g. an nft apply
/// mid-flight could leave half-applied state while claiming failure;
/// instead the operation finishes (state converges to the commanded
/// one), serial order is preserved, and the panel's retry/reconcile
/// observes the true state. The timeout response therefore says the
/// outcome is unknown, never that it succeeded.
async fn run_control_with_timeout<F, T>(
    fut: F,
    limit: Duration,
    on_timeout: T,
) -> (CommandResponse, bool)
where
    F: std::future::Future<Output = CommandResponse>,
    T: FnOnce(),
{
    tokio::pin!(fut);
    match timeout(limit, &mut fut).await {
        Ok(resp) => (resp, false),
        Err(_) => {
            on_timeout();
            (fut.await, true)
        }
    }
}

pub async fn run_agent(
    cfg: AgentConfig,
    nft: Arc<NftForwardManager>,
    firewall: Arc<FirewallManager>,
    kernel: Arc<KernelManager>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let crypto = match AesCrypto::new_ws_v2(&cfg.secret) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            error!(%e, "invalid agent secret");
            return;
        }
    };

    upgrade::set_data_dir(cfg.data_dir.clone());
    // Panel-channel upgrade endpoint base, derived from the agent's
    // own config (same origin as the WS connection) — never from a
    // panel-supplied URL. None only if the scheme config is invalid,
    // in which case a panelDownload command is refused explicitly.
    let panel_http_base: Option<Arc<str>> = cfg.http_base_url().ok().map(Arc::from);
    let metrics = Arc::new(std::sync::Mutex::new(MetricsCollector::new()));

    // Separate background supervisor and DNS refresh tasks so slow DNS never stalls kernel supervision
    let sup_handle = {
        let kernel_bg = kernel.clone();
        let mut sd = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut sup_tick = interval(Duration::from_secs(5));
            sup_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() { break; }
                    }
                    _ = sup_tick.tick() => {
                        if *sd.borrow() { break; }
                        kernel_bg.supervise_tick().await;
                    }
                }
            }
        })
    };
    let dns_handle = {
        let nft_bg = nft.clone();
        let firewall_bg = firewall.clone();
        let kernel_bg = kernel.clone();
        let mut sd = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut dns_tick = interval(Duration::from_secs(60));
            dns_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() { break; }
                    }
                    _ = dns_tick.tick() => {
                        if *sd.borrow() { break; }
                        nft_bg.refresh_dns_if_changed().await;
                        // Periodic reconciliation of every FLYX
                        // nft table, even while the panel is
                        // disconnected: host firewall (heal a
                        // flushed flyx_fw, delete a residual table
                        // with no confirmed plan), forward + quota
                        // tables, and the kernel table. The
                        // forward/kernel heals previously only ran
                        // on panel-driven counter collects, so an
                        // external flush during a panel outage
                        // stayed down until reconnect.
                        firewall_bg.reconcile_periodic().await;
                        nft_bg.reconcile_periodic().await;
                        kernel_bg.reconcile_kernel_nft_periodic().await;
                    }
                }
            }
        })
    };

    let mut backoff_secs = 2u64;
    let replay_path = cfg.data_dir.join("ws-replay.txt");
    let replay_guard = Arc::new(Mutex::new(load_replay_guard(&replay_path)));
    let replay_persister = Arc::new(ReplayPersister::new(replay_path));
    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let url = match cfg.ws_url() {
            Ok(u) => u,
            Err(e) => {
                error!(%e, "invalid websocket configuration");
                break;
            }
        };
        // M24 defense in depth: config load already gates this, re-check
        // before every (re)connect with the shared rule.
        if let Err(reason) = validate_ws_url(&url, cfg.allow_insecure_ws) {
            error!(
                panel = %cfg.addr,
                %reason,
                "refusing plaintext ws:// connection to non-loopback host without --allow-insecure-ws"
            );
            break;
        }
        if url.starts_with("ws://") {
            warn!(panel = %cfg.addr, "connecting over plaintext ws://; use wss:// in production");
        }
        info!(panel = %cfg.addr, scheme = %cfg.scheme, "connecting to flyx panel");

        let challenge = fetch_ws_challenge(&cfg).await;
        let req_opt = match challenge {
            Some(challenge) => match url.into_client_request() {
                Ok(mut req) => {
                    let auth_ts = Utc::now().timestamp_millis();
                    let key_id = ws_auth_key_id(&cfg.secret);
                    let auth_mac = ws_auth_mac(&cfg.secret, auth_ts, &challenge);
                    match (
                        HeaderValue::from_str(&key_id),
                        HeaderValue::from_str(&auth_ts.to_string()),
                        HeaderValue::from_str(&auth_mac),
                        HeaderValue::from_str(&challenge),
                    ) {
                        (Ok(kid_hv), Ok(ts_hv), Ok(mac_hv), Ok(challenge_hv)) => {
                            req.headers_mut().insert("x-ws-kdf", HeaderValue::from_static("v2"));
                            req.headers_mut().insert("x-node-key-id", kid_hv);
                            req.headers_mut().insert("x-node-auth-ts", ts_hv);
                            req.headers_mut().insert("x-node-auth", mac_hv);
                            req.headers_mut().insert("x-node-challenge", challenge_hv);
                            Some(req)
                        }
                        _ => {
                            error!("failed to construct websocket auth headers");
                            break;
                        }
                    }
                }
                Err(e) => {
                    warn!(%e, "invalid websocket request url");
                    None
                }
            },
            None => {
                warn!("failed to fetch a one-time websocket challenge from the panel");
                None
            }
        };

        if let Some(req) = req_opt {
            let ws_cfg = WebSocketConfig {
                max_message_size: Some(4 << 20),
                max_frame_size: Some(1 << 20),
                ..WebSocketConfig::default()
            };
            let connect_outcome = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    None
                }
                res = timeout(Duration::from_secs(15), connect_async_with_config(req, Some(ws_cfg), false)) => Some(res),
            };

            if *shutdown_rx.borrow() {
                break;
            }

            if let Some(Ok(Ok((ws_stream, _)))) = connect_outcome {
                info!("connected to flyx panel");
                backoff_secs = 2;
                let (mut write, mut read) = ws_stream.split();
                let (out_tx, mut out_rx) = mpsc::channel::<Message>(64);

                // M17: per-connection command routing. Probes use an
                // independent semaphore pool; control commands go to
                // bounded FIFO lanes (one serial worker per resource),
                // so diagnostics can never crowd out block/apply/clear
                // and same-resource control commands cannot reorder.
                let probe_sem = Arc::new(Semaphore::new(PROBE_POOL_SIZE));
                let conn_alive = Arc::new(AtomicBool::new(true));
                let cmd_seq = Arc::new(AtomicU64::new(0));
                let ws_probe_notify = Arc::new(Notify::new());
                let mut fast_reconnect = false;
                let (nft_lane_tx, nft_lane_rx) = mpsc::channel::<QueuedCommand>(CONTROL_QUEUE_SIZE);
                let (fw_lane_tx, fw_lane_rx) = mpsc::channel::<QueuedCommand>(CONTROL_QUEUE_SIZE);
                let (kernel_lane_tx, kernel_lane_rx) =
                    mpsc::channel::<QueuedCommand>(CONTROL_QUEUE_SIZE);
                let (tune_lane_tx, tune_lane_rx) =
                    mpsc::channel::<QueuedCommand>(CONTROL_QUEUE_SIZE);
                for lane_rx in [nft_lane_rx, fw_lane_rx, kernel_lane_rx, tune_lane_rx] {
                    spawn_control_lane(
                        lane_rx,
                        nft.clone(),
                        firewall.clone(),
                        kernel.clone(),
                        metrics.clone(),
                        crypto.clone(),
                        out_tx.clone(),
                        conn_alive.clone(),
                        panel_http_base.clone(),
                        ws_probe_notify.clone(),
                    );
                }

                // Send initial metrics + host facts right away
                if let Some(info_payload) = collect_metrics_blocking(metrics.clone(), true).await {
                    if let Ok(text) = encrypt_json(&crypto, &info_payload) {
                        let _ = out_tx.send(Message::Text(text)).await;
                    }
                }

                // Writer task with 30s keepalive Ping
                let write_task = tokio::spawn(async move {
                    let mut ping_tick = interval(Duration::from_secs(30));
                    ping_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
                    ping_tick.tick().await;
                    loop {
                        tokio::select! {
                            _ = ping_tick.tick() => {
                                match timeout(Duration::from_secs(15), write.send(Message::Ping(Vec::new()))).await {
                                    Ok(Ok(())) => {}
                                    _ => break,
                                }
                            }
                            opt = out_rx.recv() => {
                                let Some(msg) = opt else {
                                    break;
                                };
                                let is_close = matches!(msg, Message::Close(_));
                                match timeout(Duration::from_secs(15), write.send(msg)).await {
                                    Ok(Ok(())) if !is_close => {}
                                    _ => break,
                                }
                            }
                        }
                    }
                });

                // Periodic telemetry ticker (skip initial t=0 tick since we just collected above)
                let mut metrics_tick = interval(Duration::from_secs(2));
                metrics_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
                metrics_tick.tick().await;
                let mut counter_tick = interval(Duration::from_secs(10));
                counter_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
                counter_tick.tick().await;
                let counter_inflight = Arc::new(AtomicBool::new(false));
                let mut idle_deadline = Instant::now() + Duration::from_secs(90);
                let mut fast_probe_pending = false;

                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                let _ = out_tx.try_send(Message::Close(None));
                                sleep(Duration::from_millis(50)).await;
                                break;
                            }
                        }
                        _ = ws_probe_notify.notified() => {
                            // Fast post-FirewallApply liveness probe: if applying
                            // table inet flyx_fw blackholed this pre-existing TCP
                            // socket (cold nf_conntrack), detect missing Pong in 3s
                            // and reconnect immediately instead of waiting ~26s for
                            // kernel TCP ETIMEDOUT.
                            let _ = out_tx.try_send(Message::Ping(b"fw-probe".to_vec()));
                            fast_probe_pending = true;
                            idle_deadline = idle_deadline.min(Instant::now() + Duration::from_secs(3));
                        }
                        _ = sleep_until(idle_deadline) => {
                            if fast_probe_pending {
                                warn!("post-firewall websocket liveness probe timed out; reconnecting cleanly");
                                fast_reconnect = true;
                            } else {
                                warn!("panel websocket read idle timeout");
                            }
                            break;
                        }
                        _ = metrics_tick.tick() => {
                            if let Some(info_payload) = collect_metrics_blocking(metrics.clone(), false).await {
                                if let Ok(text) = encrypt_json(&crypto, &info_payload) {
                                    match out_tx.try_send(Message::Text(text)) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Full(_)) => {
                                            debug!("dropping metrics telemetry frame because ws send queue is full");
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                                    }
                                }
                            }
                        }
                        _ = counter_tick.tick() => {
                            if counter_inflight.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                                let inflight = counter_inflight.clone();
                                let nft_c = nft.clone();
                                let kernel_c = kernel.clone();
                                let cr = crypto.clone();
                                let tx = out_tx.clone();
                                tokio::spawn(async move {
                                    let nft_counters = nft_c.collect_counters().await;
                                    let k_status = kernel_c.status().await;
                                    let report = json!({
                                        "type": "AgentTelemetry",
                                        "nftCounters": nft_counters,
                                        "kernelStatus": k_status,
                                    });
                                    if let Ok(text) = encrypt_json(&cr, &report) {
                                        match tx.try_send(Message::Text(text)) {
                                            Ok(()) => {}
                                            Err(mpsc::error::TrySendError::Full(_)) => {
                                                debug!("dropping counter telemetry frame because ws send queue is full");
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => {}
                                        }
                                    }
                                    inflight.store(false, Ordering::SeqCst);
                                });
                            }
                        }
                        msg_opt = read.next() => {
                            match msg_opt {
                                Some(Ok(Message::Text(txt))) => {
                                    idle_deadline = Instant::now() + Duration::from_secs(90);
                                    // M17: authenticate/decrypt/replay-check
                                    // BEFORE occupying any pool permit, so
                                    // unauthenticated frames cannot exhaust
                                    // the command pools.
                                    let Some(cmd) = authenticate_text(
                                        &txt, &crypto, &replay_guard, &replay_persister,
                                    ).await else {
                                        continue;
                                    };
                                    let seq = cmd_seq.fetch_add(1, Ordering::SeqCst) + 1;
                                    match classify_command(&cmd.r#type) {
                                        CommandClass::Probe => {
                                            match probe_sem.clone().try_acquire_owned() {
                                                Ok(permit) => {
                                                    spawn_probe(cmd, permit, nft.clone(), firewall.clone(), kernel.clone(), metrics.clone(), crypto.clone(), out_tx.clone(), panel_http_base.clone());
                                                }
                                                Err(_) => {
                                                    // Shed load with an explicit
                                                    // error, never a silent drop
                                                    // that leaves the panel waiting.
                                                    warn!(seq, cmd = %cmd.r#type, "probe pool full, rejecting diagnostic command");
                                                    send_error_reply(&crypto, &out_tx, &cmd, "agent 诊断命令池已满，请稍后重试");
                                                }
                                            }
                                        }
                                        class => {
                                            let lane = match class {
                                                CommandClass::ControlNft => &nft_lane_tx,
                                                CommandClass::ControlFirewall => &fw_lane_tx,
                                                CommandClass::ControlKernel => &kernel_lane_tx,
                                                _ => &tune_lane_tx,
                                            };
                                            if let Err(e) = lane.try_send(QueuedCommand { seq, cmd }) {
                                                let cmd = e.into_inner().cmd;
                                                warn!(seq, cmd = %cmd.r#type, "control queue full, rejecting command");
                                                send_error_reply(&crypto, &out_tx, &cmd, "agent 控制命令队列已满，请稍后重试");
                                            }
                                        }
                                    }
                                }
                                Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {
                                    fast_probe_pending = false;
                                    idle_deadline = Instant::now() + Duration::from_secs(90);
                                }
                                Some(Ok(Message::Close(_))) | None => {
                                    warn!("panel websocket closed");
                                    break;
                                }
                                Some(Err(e)) => {
                                    warn!(%e, "panel websocket read error");
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                // Queued-but-not-started control commands from this
                // connection are skipped by lane workers; the panel
                // resyncs desired state after reconnecting.
                conn_alive.store(false, Ordering::SeqCst);
                write_task.abort();
                if fast_reconnect {
                    backoff_secs = 0;
                }
            } else if let Some(Ok(Err(e))) = connect_outcome {
                warn!(%e, "websocket connect failed");
            } else if let Some(Err(_)) = connect_outcome {
                warn!("websocket connect timed out");
            }
        }

        if *shutdown_rx.borrow() {
            break;
        }
        let jitter: u64 = if backoff_secs == 0 {
            200
        } else {
            rand::thread_rng().gen_range(0..=1000)
        };
        let wait = Duration::from_secs(backoff_secs) + Duration::from_millis(jitter);
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = sleep(wait) => {}
        }
        backoff_secs = if backoff_secs == 0 { 2 } else { (backoff_secs * 2).min(30) };
    }
    if !*shutdown_rx.borrow() {
        sup_handle.abort();
        dns_handle.abort();
    }
    let _ = tokio::join!(sup_handle, dns_handle);
}

/// Authenticate one panel frame: envelope, decryption, replay guard,
/// JSON parse. Runs before any pool permit is taken (M17).
async fn authenticate_text(
    raw: &str,
    crypto: &AesCrypto,
    replay_guard: &Mutex<ReplayGuard>,
    replay_persister: &ReplayPersister,
) -> Option<WsCommand> {
    let enc = match serde_json::from_str::<EncryptedMessage>(raw) {
        Ok(e) if e.encrypted => e,
        _ => {
            warn!("rejecting unencrypted panel message");
            return None;
        }
    };
    let aad = ws_aad(WS_DIR_PANEL_TO_AGENT, enc.timestamp);
    let (plain_bytes, nonce) = match crypto.decrypt_with_aad(&enc.data, &aad) {
        Ok(res) => res,
        Err(e) => {
            warn!(%e, "failed to decrypt command");
            return None;
        }
    };
    if let Err(e) = replay_guard.lock().await.check_and_record(enc.timestamp, nonce) {
        warn!(%e, "rejecting replayed or stale panel command");
        return None;
    }
    replay_persister.save(replay_guard).await;
    let plaintext = String::from_utf8(plain_bytes).ok()?;
    match serde_json::from_str::<WsCommand>(&plaintext) {
        Ok(c) => Some(c),
        Err(e) => {
            warn!(%e, "invalid ws command json");
            None
        }
    }
}

fn send_error_reply(
    crypto: &AesCrypto,
    out_tx: &mpsc::Sender<Message>,
    cmd: &WsCommand,
    message: &str,
) {
    let resp = err_resp(
        response_type(&cmd.r#type),
        message.to_string(),
        cmd.request_id.clone(),
    );
    if let Ok(text) = encrypt_json(crypto, &resp) {
        let _ = out_tx.try_send(Message::Text(text));
    }
}

async fn reply_response(
    crypto: &AesCrypto,
    out_tx: &mpsc::Sender<Message>,
    mut resp: CommandResponse,
    req_id: Option<String>,
) {
    if resp.request_id.is_none() {
        resp.request_id = req_id;
    }
    if let Ok(text) = encrypt_json(crypto, &resp) {
        let _ = out_tx.send(Message::Text(text)).await;
    }
}

fn spawn_probe(
    cmd: WsCommand,
    permit: OwnedSemaphorePermit,
    nft: Arc<NftForwardManager>,
    firewall: Arc<FirewallManager>,
    kernel: Arc<KernelManager>,
    metrics: Arc<std::sync::Mutex<MetricsCollector>>,
    crypto: Arc<AesCrypto>,
    out_tx: mpsc::Sender<Message>,
    panel_http_base: Option<Arc<str>>,
) {
    tokio::spawn(async move {
        let _permit = permit;
        let req_id = cmd.request_id.clone();
        let limit = command_timeout(&cmd.r#type);
        let cmd_type = cmd.r#type.clone();
        match run_probe_with_timeout(
            dispatch_command(
                cmd,
                &nft,
                &firewall,
                &kernel,
                &metrics,
                panel_http_base.as_deref(),
            ),
            limit,
        )
        .await
        {
            Some(resp) => reply_response(&crypto, &out_tx, resp, req_id).await,
            None => {
                warn!(cmd = %cmd_type, "probe command timed out");
                let resp = err_resp(
                    response_type(&cmd_type),
                    format!("命令执行超时（{}s）", limit.as_secs()),
                    req_id,
                );
                reply_response(&crypto, &out_tx, resp, None).await;
            }
        }
    });
}

/// One serial FIFO worker per control resource lane (M17).
#[allow(clippy::too_many_arguments)]
fn spawn_control_lane(
    mut rx: mpsc::Receiver<QueuedCommand>,
    nft: Arc<NftForwardManager>,
    firewall: Arc<FirewallManager>,
    kernel: Arc<KernelManager>,
    metrics: Arc<std::sync::Mutex<MetricsCollector>>,
    crypto: Arc<AesCrypto>,
    out_tx: mpsc::Sender<Message>,
    conn_alive: Arc<AtomicBool>,
    panel_http_base: Option<Arc<str>>,
    ws_probe_notify: Arc<Notify>,
) {
    tokio::spawn(async move {
        let mut last_seq = 0u64;
        while let Some(queued) = rx.recv().await {
            debug_assert!(queued.seq > last_seq);
            last_seq = queued.seq;
            if !conn_alive.load(Ordering::SeqCst) {
                warn!(
                    seq = queued.seq,
                    cmd = %queued.cmd.r#type,
                    "skipping queued control command from disconnected session"
                );
                continue;
            }
            let cmd = queued.cmd;
            let req_id = cmd.request_id.clone();
            let limit = command_timeout(&cmd.r#type);
            let cmd_type = cmd.r#type.clone();
            let timeout_crypto = crypto.clone();
            let timeout_tx = out_tx.clone();
            let timeout_req_id = req_id.clone();
            let timeout_cmd_type = cmd_type.clone();
            let (resp, timed_out) = run_control_with_timeout(
                dispatch_command(
                    cmd,
                    &nft,
                    &firewall,
                    &kernel,
                    &metrics,
                    panel_http_base.as_deref(),
                ),
                limit,
                move || {
                    warn!(cmd = %timeout_cmd_type, "control command exceeded timeout; operation continues to completion");
                    let resp = err_resp(
                        response_type(&timeout_cmd_type),
                        format!(
                            "命令执行超时（{}s），结果未知，操作仍在后台完成，请以对账状态为准",
                            limit.as_secs()
                        ),
                        timeout_req_id,
                    );
                    if let Ok(text) = encrypt_json(&timeout_crypto, &resp) {
                        let _ = timeout_tx.try_send(Message::Text(text));
                    }
                },
            )
            .await;
            // If the timeout reply already went out, do not send the
            // late result as a second response for the same request.
            let should_probe_ws = cmd_type == "FirewallApply" && resp.success;
            if !timed_out {
                reply_response(&crypto, &out_tx, resp, req_id).await;
            }
            if should_probe_ws {
                ws_probe_notify.notify_one();
            }
        }
    });
}

async fn dispatch_command(
    cmd: WsCommand,
    nft: &NftForwardManager,
    firewall: &FirewallManager,
    kernel: &KernelManager,
    metrics: &Arc<std::sync::Mutex<MetricsCollector>>,
    panel_http_base: Option<&str>,
) -> CommandResponse {
    let cmd_type = cmd.r#type.as_str();
    if UNINSTALLING.load(Ordering::SeqCst) && cmd_type != "UninstallAgent" {
        return err_resp(
            format!("{cmd_type}Response"),
            "agent 正在卸载，已拒绝后续命令",
            cmd.request_id,
        );
    }
    match cmd_type {
        "ping" => CommandResponse {
            r#type: "pong".into(),
            success: true,
            message: "pong".into(),
            data: None,
            request_id: cmd.request_id,
        },
        "info_request" => {
            let info = collect_metrics_blocking(metrics.clone(), true).await;
            CommandResponse {
                r#type: "info_response".into(),
                success: info.is_some(),
                message: "ok".into(),
                data: info.and_then(|i| serde_json::to_value(i).ok()),
                request_id: cmd.request_id,
            }
        }
        "NftForwardTest" => match nft.probe().await {
            Ok(()) => ok_resp("NftForwardTestResponse", "nftables 校验通过", Some(json!({"available": true})), cmd.request_id),
            Err(e) => err_resp("NftForwardTestResponse", e.to_string(), cmd.request_id),
        },
        "NftForwardApply" => match serde_json::from_value::<NftForwardPlan>(cmd.data) {
            Ok(plan) => match nft.apply_plan(plan).await {
                Ok(()) => ok_resp("NftForwardApplyResponse", "nftables 规则已应用", None, cmd.request_id),
                Err(e) => err_resp("NftForwardApplyResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("NftForwardApplyResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "NftForwardSetBlocked" => match serde_json::from_value::<NftBlockRequest>(cmd.data) {
            Ok(req) => match nft.set_blocked(req.port, req.blocked).await {
                Ok(()) => ok_resp("NftForwardSetBlockedResponse", "已更新端口阻断状态", None, cmd.request_id),
                Err(e) => err_resp("NftForwardSetBlockedResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("NftForwardSetBlockedResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "NftForwardClear" => match nft.clear().await {
            Ok(()) => ok_resp("NftForwardClearResponse", "已清理 nftables 规则", None, cmd.request_id),
            Err(e) => err_resp("NftForwardClearResponse", e.to_string(), cmd.request_id),
        },
        "NftForwardCollect" => {
            let res = nft.collect_counters().await;
            ok_resp("NftForwardCollectResponse", "ok", serde_json::to_value(res).ok(), cmd.request_id)
        }
        "SetAllowPrivateTargets" => {
            let Some(allow) = cmd
                .data
                .get("allowPrivateTargets")
                .or_else(|| cmd.data.get("allow_private_targets"))
                .and_then(|v| v.as_bool())
            else {
                return err_resp(
                    "SetAllowPrivateTargetsResponse",
                    "参数错误: 缺少 allowPrivateTargets 布尔值",
                    cmd.request_id,
                );
            };
            match crate::config::set_allow_private_targets_from_panel(allow) {
                Ok(()) => {
                    nft.set_allow_private_targets(allow);
                    info!(
                        allow_private_targets = allow,
                        "updated allow_private_targets runtime policy via panel request"
                    );
                    ok_resp(
                        "SetAllowPrivateTargetsResponse",
                        if allow {
                            "已开启内网转发与探测（代理内核主动出站内网仍默认拦截）"
                        } else {
                            "已关闭内网转发与探测"
                        },
                        Some(json!({ "allowPrivateTargets": allow })),
                        cmd.request_id,
                    )
                }
                Err(e) => err_resp("SetAllowPrivateTargetsResponse", e.to_string(), cmd.request_id),
            }
        }
        "FirewallStatus" => {
            let probe = firewall.probe_host().await;
            ok_resp("FirewallStatusResponse", "ok", serde_json::to_value(probe).ok(), cmd.request_id)
        }
        "FirewallApply" => match serde_json::from_value::<FirewallPlan>(cmd.data) {
            Ok(plan) => match firewall.apply_plan(plan).await {
                Ok(res) => ok_resp(
                    "FirewallApplyResponse",
                    if res.pending_confirm {
                        "防火墙规则已临时应用，请在倒计时内确认保留"
                    } else {
                        "防火墙规则已应用"
                    },
                    serde_json::to_value(res).ok(),
                    cmd.request_id,
                ),
                Err(e) => err_resp("FirewallApplyResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("FirewallApplyResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "FirewallConfirm" => match serde_json::from_value::<FirewallConfirmRequest>(cmd.data) {
            Ok(req) => match firewall.confirm(&req.token).await {
                Ok(confirmed_cfg) => ok_resp(
                    "FirewallConfirmResponse",
                    "防火墙配置已确认并持久化",
                    Some(json!({ "confirmed": true, "config": confirmed_cfg })),
                    cmd.request_id,
                ),
                Err(e) => err_resp("FirewallConfirmResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("FirewallConfirmResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "FirewallRollback" => match serde_json::from_value::<FirewallRollbackRequest>(cmd.data) {
            // A malformed payload must not degrade to a
            // token-less rollback of whatever change is pending.
            Ok(req) => match firewall.rollback(req.token.as_deref()).await {
                Ok(rolled) => ok_resp(
                    "FirewallRollbackResponse",
                    if rolled { "已回滚防火墙变更" } else { "当前无待确认变更" },
                    Some(json!({ "rolledBack": rolled })),
                    cmd.request_id,
                ),
                Err(e) => err_resp("FirewallRollbackResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp(
                "FirewallRollbackResponse",
                format!("参数错误: {e}"),
                cmd.request_id,
            ),
        },
        "FirewallTakeoverExternal" => match serde_json::from_value::<FirewallTakeoverRequest>(cmd.data) {
            Ok(req) => match firewall.takeover_external(&req.target).await {
                Ok(probe) => ok_resp(
                    "FirewallTakeoverExternalResponse",
                    format!("已安全停用 {}，当前由 FLYX 防火墙接管", req.target),
                    serde_json::to_value(probe).ok(),
                    cmd.request_id,
                ),
                Err(e) => err_resp("FirewallTakeoverExternalResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("FirewallTakeoverExternalResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "FirewallClear" => match firewall.clear().await {
            Ok(()) => ok_resp("FirewallClearResponse", "已清理宿主防火墙规则", None, cmd.request_id),
            Err(e) => err_resp("FirewallClearResponse", e.to_string(), cmd.request_id),
        },
        "KernelApply" => match serde_json::from_value::<KernelApplyRequest>(cmd.data) {
            Ok(req) => match kernel.apply(req).await {
                Ok(state) => ok_resp("KernelApplyResponse", "内核配置已应用", serde_json::to_value(state).ok(), cmd.request_id),
                Err(e) => err_resp("KernelApplyResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("KernelApplyResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "KernelControl" => match serde_json::from_value::<KernelControlRequest>(cmd.data) {
            Ok(req) => match kernel.control(req).await {
                Ok(state) => ok_resp("KernelControlResponse", "操作完成", serde_json::to_value(state).ok(), cmd.request_id),
                Err(e) => err_resp("KernelControlResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("KernelControlResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "GenerateVlessEncryption" => match kernel.generate_vless_encryption().await {
            Ok((decryption, encryption)) => ok_resp(
                "GenerateVlessEncryptionResponse",
                "ok",
                Some(json!({ "decryption": decryption, "encryption": encryption })),
                cmd.request_id,
            ),
            Err(e) => err_resp("GenerateVlessEncryptionResponse", e.to_string(), cmd.request_id),
        },
        "KernelStatus" => {
            let st = kernel.status().await;
            ok_resp("KernelStatusResponse", "ok", serde_json::to_value(st).ok(), cmd.request_id)
        }
        "KernelMuxApply" => match serde_json::from_value::<MuxConfig>(cmd.data) {
            Ok(cfg) => {
                let st = kernel.apply_mux(cfg).await;
                let ok = st.error.is_empty();
                let msg = if ok { "SNI 复用已应用".into() } else { st.error.clone() };
                CommandResponse {
                    r#type: "KernelMuxApplyResponse".into(),
                    success: ok,
                    message: msg,
                    data: serde_json::to_value(st).ok(),
                    request_id: cmd.request_id,
                }
            }
            Err(e) => err_resp("KernelMuxApplyResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "TcpPing" => match serde_json::from_value::<PingRequest>(cmd.data) {
            Ok(req) => ok_resp("TcpPingResponse", "ok", Some(probe::tcp_ping(req).await), cmd.request_id),
            Err(e) => err_resp("TcpPingResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "UdpPing" => match serde_json::from_value::<PingRequest>(cmd.data) {
            Ok(req) => ok_resp("UdpPingResponse", "ok", Some(probe::udp_ping(req).await), cmd.request_id),
            Err(e) => err_resp("UdpPingResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "Traceroute" => match serde_json::from_value::<TracerouteRequest>(cmd.data) {
            Ok(req) => ok_resp("TracerouteResponse", "ok", Some(probe::traceroute(req).await), cmd.request_id),
            Err(e) => err_resp("TracerouteResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "ServiceMonitorCheck" => match serde_json::from_value::<ServiceCheckRequest>(cmd.data) {
            Ok(req) => ok_resp("ServiceMonitorCheckResponse", "ok", Some(probe::service_monitor_check(req).await), cmd.request_id),
            Err(e) => err_resp("ServiceMonitorCheckResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "TuneStatus" => ok_resp("TuneStatusResponse", "ok", Some(tune::get_tune_status()), cmd.request_id),
        "TuneApply" | "TuneStart" => match serde_json::from_value::<TuneApplyRequest>(cmd.data) {
            // A malformed payload must not degrade to the
            // default (empty-profile) tune and report success:
            // the operator's requested profile/sysctl would
            // silently not be what got applied.
            Ok(req) => match tune::apply_tune(req).await {
                Ok(v) => ok_resp("TuneApplyResponse", "内核参数已应用", Some(v), cmd.request_id),
                Err(e) => err_resp("TuneApplyResponse", e, cmd.request_id),
            },
            Err(e) => err_resp(
                "TuneApplyResponse",
                format!("参数错误: {e}"),
                cmd.request_id,
            ),
        },
        "TuneRestore" => match tune::restore_tune().await {
            Ok(v) => ok_resp("TuneRestoreResponse", "已恢复默认内核参数", Some(v), cmd.request_id),
            Err(e) => err_resp("TuneRestoreResponse", e, cmd.request_id),
        },
        "TuneCancel" => ok_resp("TuneCancelResponse", "ok", None, cmd.request_id),
        "AgentUpgrade" => match serde_json::from_value::<AgentUpgradeRequest>(cmd.data) {
            Ok(req) => {
                // Panel channel: base URL from the agent's own config
                // only; the panel supplies just token + pinned hash.
                let panel = match (req.panel_download, panel_http_base) {
                    (Some(pd), Some(base)) => Some(upgrade::PanelDownload {
                        base_url: base.to_string(),
                        token: pd.token,
                        sha256: pd.sha256,
                    }),
                    (Some(_), None) => {
                        return err_resp(
                            "AgentUpgradeResponse",
                            "面板要求走面板通道升级，但 agent 无法从自身配置推导面板 HTTP 地址（scheme 配置无效），已拒绝",
                            cmd.request_id,
                        )
                    }
                    (None, _) => None,
                };
                match upgrade::upgrade_agent_with_options(&req.version, req.allow_downgrade, panel)
                    .await
                {
                    Ok(out) => ok_resp(
                        "AgentUpgradeResponse",
                        out.message,
                        Some(json!({ "version": out.version, "staged": out.staged })),
                        cmd.request_id,
                    ),
                    Err(e) => err_resp("AgentUpgradeResponse", e.to_string(), cmd.request_id),
                }
            }
            Err(e) => err_resp("AgentUpgradeResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "AgentRollback" => match upgrade::rollback_agent().await {
            Ok(out) => ok_resp(
                "AgentRollbackResponse",
                out.message,
                Some(json!({ "version": out.version, "staged": out.staged })),
                cmd.request_id,
            ),
            Err(e) => err_resp("AgentRollbackResponse", e.to_string(), cmd.request_id),
        },
        "LocalInboundCheck" => {
            let port = cmd
                .data
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(0);
            let timeout_ms = cmd
                .data
                .get("timeout")
                .and_then(|v| v.as_u64())
                .unwrap_or(2000)
                .clamp(200, 5000);
            if !kernel.has_managed_port(port).await {
                return err_resp(
                    "LocalInboundCheckResponse",
                    "端口不属于当前托管内核，拒绝回环探测",
                    cmd.request_id,
                );
            }
            let dur = Duration::from_millis(timeout_ms);
            let ok_v4 = matches!(
                tokio::time::timeout(dur, tokio::net::TcpStream::connect(("127.0.0.1", port))).await,
                Ok(Ok(_))
            );
            let ok = if ok_v4 {
                true
            } else {
                matches!(
                    tokio::time::timeout(dur, tokio::net::TcpStream::connect(("::1", port))).await,
                    Ok(Ok(_))
                )
            };
            ok_resp(
                "LocalInboundCheckResponse",
                if ok { "ok" } else { "connect failed" },
                Some(json!({ "success": ok, "port": port })),
                cmd.request_id,
            )
        }
        "IperfPrepare" => match serde_json::from_value::<flyx_common::iperf::IperfPrepareRequest>(cmd.data) {
            Ok(req) => match crate::iperf::manager().prepare(kernel, req).await {
                Ok(v) => ok_resp("IperfPrepareResponse", "iperf3 托管二进制已就绪", Some(v), cmd.request_id),
                Err(e) => err_resp("IperfPrepareResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("IperfPrepareResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "IperfServerStart" => match serde_json::from_value::<flyx_common::iperf::IperfServerRequest>(cmd.data) {
            Ok(req) => match crate::iperf::manager().start_server(kernel, req).await {
                Ok(v) => ok_resp("IperfServerStartResponse", "iperf 一次性 server 已启动", Some(v), cmd.request_id),
                Err(e) => err_resp("IperfServerStartResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("IperfServerStartResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "IperfServerStop" => {
            let task_id = cmd.data.get("taskId").and_then(|v| v.as_i64()).unwrap_or(0);
            let stopped = crate::iperf::manager().stop_server(task_id).await;
            ok_resp(
                "IperfServerStopResponse",
                if stopped { "iperf server 已停止" } else { "无运行中的 iperf server" },
                Some(json!({ "stopped": stopped })),
                cmd.request_id,
            )
        }
        "IperfClient" => match serde_json::from_value::<flyx_common::iperf::IperfClientRequest>(cmd.data) {
            Ok(req) => match crate::iperf::manager().run_client(kernel, req).await {
                Ok(result) => ok_resp("IperfClientResponse", "ok", serde_json::to_value(result).ok(), cmd.request_id),
                Err(e) => err_resp("IperfClientResponse", e.to_string(), cmd.request_id),
            },
            Err(e) => err_resp("IperfClientResponse", format!("参数错误: {e}"), cmd.request_id),
        },
        "UninstallAgent" => {
            // From here on reject any other command on every lane.
            UNINSTALLING.store(true, Ordering::SeqCst);
            // Restore kernel tuning first (runtime values +
            // truncating 99-flyx-tune.conf via the shared restore
            // path): if that fails, abort before anything else is
            // torn down so tuned sysctls are not stranded with no
            // agent left to restore them.
            let tune_status = match tune::restore_tune().await {
                Ok(v) => v,
                Err(e) => {
                    UNINSTALLING.store(false, Ordering::SeqCst);
                    return err_resp(
                        "UninstallAgentResponse",
                        format!("卸载已中止：恢复内核调优失败: {e}"),
                        cmd.request_id,
                    );
                }
            };
            // Abort uninstall if any nft table cannot be removed:
            // uninstalling anyway would strand drop/DNAT/guard rules
            // with no agent left to clean them up.
            if let Err(e) = nft.clear().await {
                UNINSTALLING.store(false, Ordering::SeqCst);
                return err_resp(
                    "UninstallAgentResponse",
                    format!("卸载已中止：清理转发 nft 表失败: {e}"),
                    cmd.request_id,
                );
            }
            if let Err(e) = firewall.clear().await {
                UNINSTALLING.store(false, Ordering::SeqCst);
                return err_resp(
                    "UninstallAgentResponse",
                    format!("卸载已中止：清理宿主防火墙失败: {e}"),
                    cmd.request_id,
                );
            }
            if let Err(e) = kernel.clear_nft().await {
                UNINSTALLING.store(false, Ordering::SeqCst);
                return err_resp(
                    "UninstallAgentResponse",
                    format!("卸载已中止：清理内核 nft 表失败: {e}"),
                    cmd.request_id,
                );
            }
            kernel.stop_all().await;
            tokio::spawn(async {
                sleep(Duration::from_millis(500)).await;
                let unit = crate::root_helper::systemd_unit()
                    .unwrap_or_else(|| "flyx-agent.service".to_string());
                let is_root = unsafe { libc::geteuid() } == 0;
                if !is_root {
                    if crate::root_helper::spawn_root_op(
                        crate::root_helper::RootOp::Uninstall,
                        "flyx-agent-uninstall",
                        [unit.as_str()],
                    )
                    .is_ok()
                    {
                        sleep(Duration::from_secs(2)).await;
                        std::process::exit(0);
                    }
                }
                if let Ok(mut c) =
                    crate::privs::helper_tokio("systemctl", crate::privs::MASK_NONE)
                {
                    let _ = c
                        .args(["disable", "flyx-fw-early.service"])
                        .output()
                        .await;
                }
                if let Ok(mut c) =
                    crate::privs::helper_tokio("systemctl", crate::privs::MASK_NONE)
                {
                    let _ = c
                        .args(["disable", "--now", &unit])
                        .output()
                        .await;
                }
                std::process::exit(0);
            });
            let tune_note = if tune_status
                .get("partial")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                "（内核调优为部分恢复，详见调优状态）"
            } else {
                ""
            };
            ok_resp(
                "UninstallAgentResponse",
                format!("正在卸载 agent{tune_note}"),
                Some(tune_status),
                cmd.request_id,
            )
        }
        other => err_resp(
            format!("{other}Response"),
            format!("当前 agent 版本不支持命令: {other}（请先升级 agent 到与面板相同的版本）"),
            cmd.request_id,
        ),
    }
}

fn ok_resp(
    typ: impl Into<String>,
    msg: impl Into<String>,
    data: Option<serde_json::Value>,
    request_id: Option<String>,
) -> CommandResponse {
    CommandResponse {
        r#type: typ.into(),
        success: true,
        message: msg.into(),
        data,
        request_id,
    }
}

fn err_resp(
    typ: impl Into<String>,
    msg: impl Into<String>,
    request_id: Option<String>,
) -> CommandResponse {
    CommandResponse {
        r#type: typ.into(),
        success: false,
        message: msg.into(),
        data: None,
        request_id,
    }
}

fn encrypt_json<T: serde::Serialize>(crypto: &AesCrypto, value: &T) -> anyhow::Result<String> {
    let raw = serde_json::to_vec(value)?;
    let timestamp = Utc::now().timestamp_millis();
    let enc = crypto.encrypt_with_aad(&raw, &ws_aad(WS_DIR_AGENT_TO_PANEL, timestamp))?;
    let envelope = EncryptedMessage {
        encrypted: true,
        data: enc,
        timestamp,
    };
    Ok(serde_json::to_string(&envelope)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn uninstall_script_disables_early_firewall_unit() {
        assert!(
            UNINSTALL_ROOT_SCRIPT
                .contains("systemctl disable flyx-fw-early.service"),
            "{UNINSTALL_ROOT_SCRIPT}"
        );
        assert!(
            UNINSTALL_ROOT_SCRIPT
                .contains("systemctl disable flyx-agent-rootd.service"),
            "{UNINSTALL_ROOT_SCRIPT}"
        );
    }

    #[test]
    fn command_classification_isolates_control() {
        assert_eq!(classify_command("NftForwardSetBlocked"), CommandClass::ControlNft);
        assert_eq!(classify_command("NftForwardApply"), CommandClass::ControlNft);
        assert_eq!(classify_command("NftForwardClear"), CommandClass::ControlNft);
        assert_eq!(classify_command("FirewallApply"), CommandClass::ControlFirewall);
        assert_eq!(classify_command("FirewallConfirm"), CommandClass::ControlFirewall);
        assert_eq!(classify_command("FirewallRollback"), CommandClass::ControlFirewall);
        assert_eq!(classify_command("FirewallTakeoverExternal"), CommandClass::ControlFirewall);
        assert_eq!(classify_command("FirewallClear"), CommandClass::ControlFirewall);
        assert_eq!(classify_command("UninstallAgent"), CommandClass::ControlNft);
        assert_eq!(classify_command("KernelApply"), CommandClass::ControlKernel);
        assert_eq!(classify_command("KernelControl"), CommandClass::ControlKernel);
        assert_eq!(classify_command("KernelMuxApply"), CommandClass::ControlKernel);
        assert_eq!(classify_command("TuneApply"), CommandClass::ControlTune);
        for probe in ["TcpPing", "UdpPing", "Traceroute", "ServiceMonitorCheck",
                      "NftForwardTest", "FirewallStatus", "KernelStatus", "NftForwardCollect",
                      "info_request", "ping", "SomethingUnknown"] {
            assert_eq!(classify_command(probe), CommandClass::Probe, "{probe}");
        }
        assert!(command_timeout("KernelApply") > command_timeout("TcpPing"));
        assert_eq!(response_type("TcpPing"), "TcpPingResponse");
        assert_eq!(response_type("info_request"), "info_response");
    }

    #[tokio::test]
    async fn malformed_tune_and_rollback_payloads_error_not_default() {
        // Parse failure must not degrade to the default request:
        // TuneApply would apply the empty-profile tune and report
        // success, FirewallRollback would roll back token-less.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "flyx-agent-parse-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let nft = NftForwardManager::new(&dir);
        let firewall = FirewallManager::new(&dir);
        let kernel = KernelManager::new(&dir, None);
        let metrics = Arc::new(std::sync::Mutex::new(MetricsCollector::new()));
        for (cmd_type, data, resp_type) in [
            ("TuneApply", json!({ "profile": 123 }), "TuneApplyResponse"),
            (
                "TuneApply",
                json!({ "profile": "relay", "sysctl": { "net.core.somaxconn": 4096 } }),
                "TuneApplyResponse",
            ),
            (
                "FirewallRollback",
                json!({ "token": 123 }),
                "FirewallRollbackResponse",
            ),
        ] {
            let resp = dispatch_command(
                WsCommand {
                    r#type: cmd_type.into(),
                    data,
                    request_id: Some("r-parse".into()),
                },
                &nft,
                &firewall,
                &kernel,
                &metrics,
                None,
            )
            .await;
            assert!(!resp.success, "{cmd_type} malformed must fail: {resp:?}");
            assert_eq!(resp.r#type, resp_type);
            assert!(resp.message.contains("参数错误"), "{resp:?}");
        }
        // A well-formed token-less rollback still parses (panel
        // sends {} when no token is known) and reports no pending
        // change instead of a parameter error.
        let resp = dispatch_command(
            WsCommand {
                r#type: "FirewallRollback".into(),
                data: json!({}),
                request_id: None,
            },
            &nft,
            &firewall,
            &kernel,
            &metrics,
            None,
        )
        .await;
        assert!(resp.success, "{resp:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn probe_pool_exhaustion_does_not_block_control_lane() {
        let probe_sem = Arc::new(Semaphore::new(2));
        let _p1 = probe_sem.clone().try_acquire_owned().unwrap();
        let _p2 = probe_sem.clone().try_acquire_owned().unwrap();
        assert!(probe_sem.clone().try_acquire_owned().is_err());
        // Control lane is a separate bounded queue: still accepts work.
        let (lane_tx, mut lane_rx) = mpsc::channel::<QueuedCommand>(CONTROL_QUEUE_SIZE);
        let cmd = WsCommand {
            r#type: "NftForwardSetBlocked".into(),
            data: json!({}),
            request_id: Some("r1".into()),
        };
        assert!(lane_tx.try_send(QueuedCommand { seq: 1, cmd }).is_ok());
        let queued = lane_rx.recv().await.unwrap();
        assert_eq!(queued.seq, 1);
        assert_eq!(queued.cmd.r#type, "NftForwardSetBlocked");
    }

    #[tokio::test]
    async fn probe_timeout_returns_none_for_error_reply() {
        let slow = async {
            sleep(Duration::from_secs(5)).await;
            ok_resp("TcpPingResponse", "ok", None, None)
        };
        assert!(run_probe_with_timeout(slow, Duration::from_millis(20)).await.is_none());
        let fast = async { ok_resp("TcpPingResponse", "ok", None, None) };
        assert!(run_probe_with_timeout(fast, Duration::from_secs(1)).await.is_some());
    }

    #[tokio::test]
    async fn control_timeout_reports_but_waits_for_completion() {
        let completed = Arc::new(AtomicBool::new(false));
        let completed_c = completed.clone();
        let reported = Arc::new(AtomicBool::new(false));
        let reported_c = reported.clone();
        let fut = async move {
            sleep(Duration::from_millis(80)).await;
            completed_c.store(true, Ordering::SeqCst);
            ok_resp("NftForwardApplyResponse", "ok", None, None)
        };
        let (resp, timed_out) = run_control_with_timeout(
            fut,
            Duration::from_millis(20),
            move || reported_c.store(true, Ordering::SeqCst),
        )
        .await;
        assert!(timed_out);
        assert!(reported.load(Ordering::SeqCst));
        // Operation was not cancelled: it ran to completion before the
        // lane would proceed to the next control command.
        assert!(completed.load(Ordering::SeqCst));
        assert!(resp.success);
    }

    #[tokio::test]
    async fn agent_replay_guard_persists_across_restart() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "flyx-agent-replay-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ws-replay.txt");
        let guard = Arc::new(Mutex::new(ReplayGuard::new(4096)));
        assert!(guard
            .lock()
            .await
            .check_and_record(Utc::now().timestamp_millis(), [7u8; 12])
            .is_ok());

        let persister = ReplayPersister::new(path.clone());
        persister.save(&guard).await;
        let loaded = load_replay_guard(&path);
        assert!(loaded.export_nonces().contains(&[7u8; 12]));

        // Append-only: a second save with one new nonce adds exactly
        // one line, and a no-op save adds none.
        assert!(guard
            .lock()
            .await
            .check_and_record(Utc::now().timestamp_millis(), [8u8; 12])
            .is_ok());
        persister.save(&guard).await;
        persister.save(&guard).await;
        let raw = std::fs::read_to_string(&path).unwrap();
        assert_eq!(raw.lines().count(), 2, "journal must append deltas only: {raw}");
        let loaded = load_replay_guard(&path);
        assert!(loaded.export_nonces().contains(&[7u8; 12]));
        assert!(loaded.export_nonces().contains(&[8u8; 12]));

        // Simulated restart: a fresh ReplayPersister seeded from disk
        // must NOT re-append the 2 existing nonces on the first new message.
        let restarted_guard = Arc::new(Mutex::new(loaded));
        let restarted_persister = ReplayPersister::new(path.clone());
        assert!(restarted_guard
            .lock()
            .await
            .check_and_record(Utc::now().timestamp_millis(), [9u8; 12])
            .is_ok());
        restarted_persister.save(&restarted_guard).await;
        let raw_after_restart = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            raw_after_restart.lines().count(),
            3,
            "restarted persister must append only the 1 new nonce: {raw_after_restart}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
