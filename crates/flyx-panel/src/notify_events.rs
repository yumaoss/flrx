//! Notification event evaluators (everything except `link_anomaly`,
//! which lives with the topology sampler in jobs.rs).
//!
//! Evaluated once a minute from the background job loop, plus a
//! 10s node-offline check so the 90s threshold is not rounded up to
//! the next minute tick. Stateful events (offline / inbound /
//! latency / kernel) keep in-memory state machines in the same
//! style as link_anomaly: consecutive-sample streaks, recovery
//! notices, 30min re-fire cooldown. Once-only events (node expiry,
//! subscription quota/expiry, daily report) persist markers in
//! vite_config so a panel restart does not re-send them.
//!
//! `route_change` and `backup_failed` have no evaluator: there is
//! no periodic return-route classification (only a manual
//! traceroute endpoint with no CN2/163 labelling) and no Gist
//! backup implementation (only a stub status endpoint) to observe.
//! Inventing either would fabricate alerts, so the frontend should
//! drop those two events until the underlying features exist.

use crate::db::{get_config_value, set_config_value};
use crate::notify::{event_enabled, send_notify};
use crate::routes::monitor::{configured_latency_targets, probe_single_node_latency};
use crate::state::AppState;
use chrono::{Datelike, Timelike, Utc};
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Mutex;
use tokio::time::Duration;

const DAY_MS: i64 = 86_400_000;
/// Node must be continuously offline this long before alerting
/// (frontend copy: 断开超过 90 秒才提醒）.
const OFFLINE_ALERT_MS: i64 = 90_000;
/// Inbound / latency probing cadence. With the streaks below this
/// matches the frontend copy: inbound 2 failures ≈ 6min, latency
/// 3 bad samples ≈ 9min.
const PROBE_INTERVAL_MS: i64 = 180_000;
/// Counted latency samples must be at least this far apart, so the
/// topology sampler's 60s fixed-ingress probes do not turn the
/// 3-sample streak into a 3-minute alert.
const LATENCY_MIN_SAMPLE_GAP_MS: i64 = 150_000;
const INBOUND_BAD_ROUNDS: u32 = 2;
const LATENCY_BAD_ROUNDS: u32 = 3;
const LATENCY_OK_ROUNDS: u32 = 2;
/// Kernel error must persist across this many minute evaluations
/// (sync/restart transients settle within one).
const KERNEL_BAD_ROUNDS: u32 = 2;
const ALERT_COOLDOWN_MS: i64 = 30 * 60 * 1000;
const MAX_PROBES_PER_ROUND: usize = 200;

fn fmt_time(now_ms: i64) -> String {
    let tz = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
    chrono::DateTime::from_timestamp_millis(now_ms)
        .map(|t| t.with_timezone(&tz).format("%Y-%m-%d %H:%M:%S UTC+8").to_string())
        .unwrap_or_default()
}

/// Names come from admin-entered fields; keep them single-line and
/// bounded so a notice stays readable. Never includes addresses.
fn clean_name(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(64)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned.to_string()
    }
}

fn fmt_bytes(bytes: i64) -> String {
    let b = bytes.max(0) as f64;
    if b >= 1_073_741_824.0 {
        format!("{:.2} GiB", b / 1_073_741_824.0)
    } else if b >= 1_048_576.0 {
        format!("{:.1} MiB", b / 1_048_576.0)
    } else if b >= 1024.0 {
        format!("{:.1} KiB", b / 1024.0)
    } else {
        format!("{} B", bytes.max(0))
    }
}

/// Per-node opt-out from `node.notify_events` (JSON object of
/// event -> bool). Absent/invalid means enabled; only an explicit
/// `false` disables, matching the node form's semantics.
fn node_event_enabled(raw: &str, event_key: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(raw) else {
        return true;
    };
    v.get(event_key).and_then(|x| x.as_bool()) != Some(false)
}

fn dispatch(state: &AppState, event_key: &'static str, text: String) {
    let st = state.clone();
    tokio::spawn(async move {
        send_notify(&st, event_key, &text).await;
    });
}

struct NodeRow {
    id: i64,
    name: String,
    notify_events: String,
    expiry_time: i64,
}

fn load_nodes(state: &AppState) -> Vec<NodeRow> {
    state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT id, name, COALESCE(notify_events, ''), COALESCE(expiry_time, 0)
                 FROM node ORDER BY inx ASC, id ASC",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| {
                    Ok(NodeRow {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        notify_events: r.get(2)?,
                        expiry_time: r.get(3)?,
                    })
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
        })
        .unwrap_or_default()
}

fn global_enabled(state: &AppState, event_key: &str) -> bool {
    state
        .db
        .get()
        .map(|conn| event_enabled(&conn, event_key))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Shared streak state machine (inbound / latency / kernel).
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct StreakState {
    bad_streak: u32,
    ok_streak: u32,
    alerting: bool,
    last_anomaly_ms: i64,
    last_counted_ts: i64,
}

#[derive(Debug, PartialEq, Eq)]
enum StreakAction {
    Anomaly,
    Recovery,
}

/// One counted sample. Samples that are not newer than the last
/// counted one, or closer than `min_gap_ms`, do not advance the
/// streaks (the same history row re-evaluated every minute, or
/// higher-cadence probes feeding the same series).
fn advance_streak(
    st: &mut StreakState,
    bad: bool,
    sample_ts: i64,
    now_ms: i64,
    bad_needed: u32,
    ok_needed: u32,
    min_gap_ms: i64,
) -> Option<StreakAction> {
    if sample_ts <= st.last_counted_ts
        || (st.last_counted_ts > 0 && sample_ts - st.last_counted_ts < min_gap_ms)
    {
        return None;
    }
    st.last_counted_ts = sample_ts;
    if bad {
        st.bad_streak += 1;
        st.ok_streak = 0;
        if !st.alerting
            && st.bad_streak >= bad_needed
            && now_ms - st.last_anomaly_ms >= ALERT_COOLDOWN_MS
        {
            st.alerting = true;
            st.last_anomaly_ms = now_ms;
            st.bad_streak = 0;
            return Some(StreakAction::Anomaly);
        }
    } else {
        st.ok_streak += 1;
        st.bad_streak = 0;
        if st.alerting && st.ok_streak >= ok_needed {
            st.alerting = false;
            st.ok_streak = 0;
            return Some(StreakAction::Recovery);
        }
    }
    None
}

static INBOUND_STATES: Mutex<Option<HashMap<i64, StreakState>>> = Mutex::new(None);
static LATENCY_STATES: Mutex<Option<HashMap<String, StreakState>>> = Mutex::new(None);
static KERNEL_STATES: Mutex<Option<HashMap<String, StreakState>>> = Mutex::new(None);

fn claim_due(last: &AtomicI64, now_ms: i64, interval_ms: i64) -> bool {
    loop {
        let prev = last.load(Ordering::SeqCst);
        if prev != 0 && now_ms - prev < interval_ms {
            return false;
        }
        if last
            .compare_exchange(prev, now_ms, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return true;
        }
    }
}

// ---------------------------------------------------------------------------
// node_offline
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct OfflineState {
    offline_since: Option<i64>,
    alerting: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum OfflineAction {
    Offline,
    Recovery,
}

/// First observation of an already-offline node (panel restart,
/// newly added node) starts the 90s clock then, so restarts and
/// upgrades do not alert for nodes that were already down.
fn advance_offline(st: &mut OfflineState, online: bool, now_ms: i64) -> Option<OfflineAction> {
    if online {
        let was_alerting = st.alerting;
        st.offline_since = None;
        st.alerting = false;
        if was_alerting {
            return Some(OfflineAction::Recovery);
        }
        return None;
    }
    let since = *st.offline_since.get_or_insert(now_ms);
    if !st.alerting && now_ms - since >= OFFLINE_ALERT_MS {
        st.alerting = true;
        return Some(OfflineAction::Offline);
    }
    None
}

static OFFLINE_STATES: Mutex<Option<HashMap<i64, OfflineState>>> = Mutex::new(None);

pub async fn evaluate_node_offline(state: &AppState) {
    if !global_enabled(state, "node_offline") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    let nodes = load_nodes(state);
    let mut notices: Vec<String> = Vec::new();
    {
        let mut guard = OFFLINE_STATES.lock().unwrap_or_else(|e| e.into_inner());
        let states = guard.get_or_insert_with(HashMap::new);
        let ids: HashSet<i64> = nodes.iter().map(|n| n.id).collect();
        states.retain(|id, _| ids.contains(id));
        for node in &nodes {
            if !node_event_enabled(&node.notify_events, "node_offline") {
                states.remove(&node.id);
                continue;
            }
            let st = states.entry(node.id).or_default();
            let name = clean_name(&node.name, "未命名服务器");
            match advance_offline(st, online.contains(&node.id), now) {
                Some(OfflineAction::Offline) => notices.push(format!(
                    "⚠️ 服务器掉线\n{name} 已断开超过 90 秒\n时间: {}",
                    fmt_time(now)
                )),
                Some(OfflineAction::Recovery) => notices.push(format!(
                    "✅ 服务器恢复\n{name} 已重新连接\n时间: {}",
                    fmt_time(now)
                )),
                None => {}
            }
        }
    }
    for text in notices {
        dispatch(state, "node_offline", text);
    }
}

// ---------------------------------------------------------------------------
// kernel_error: node_kernel.status transitions to "error" (agent
// telemetry sets it when a kernel process exits or fails to apply;
// sync failures set it too). Raw last_error is not sent — it can
// embed addresses/paths.
// ---------------------------------------------------------------------------

fn kernel_display_name(kernel_type: &str) -> &str {
    match kernel_type {
        "xray" => "Xray",
        "singbox" => "sing-box",
        "snell" => "Snell",
        "mieru" => "Mieru",
        other => other,
    }
}

async fn evaluate_kernel_errors(state: &AppState) {
    if !global_enabled(state, "kernel_error") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    // (node_id, node_name, notify_events, kernel_type, status)
    let rows: Vec<(i64, String, String, String, String)> = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT k.node_id, COALESCE(n.name, ''), COALESCE(n.notify_events, ''),
                        k.kernel_type, k.status
                 FROM node_kernel k JOIN node n ON n.id = k.node_id
                 WHERE k.enabled = 1",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
        })
        .unwrap_or_default();

    let mut notices: Vec<String> = Vec::new();
    {
        let mut guard = KERNEL_STATES.lock().unwrap_or_else(|e| e.into_inner());
        let states = guard.get_or_insert_with(HashMap::new);
        let keys: HashSet<String> = rows
            .iter()
            .map(|(nid, _, _, ktype, _)| format!("{nid}:{ktype}"))
            .collect();
        states.retain(|k, _| keys.contains(k));
        for (node_id, node_name, notify_events, kernel_type, status) in &rows {
            // Offline node: status is stale telemetry; node_offline
            // already covers it.
            if !online.contains(node_id) {
                continue;
            }
            let key = format!("{node_id}:{kernel_type}");
            if !node_event_enabled(notify_events, "kernel_error") {
                states.remove(&key);
                continue;
            }
            // "stopped"/"pending" are neither error nor recovery:
            // a stopped kernel may be mid-sync or intentionally
            // idle (no active inbounds), so they never advance.
            let bad = match status.as_str() {
                "error" => true,
                "running" => false,
                _ => continue,
            };
            let st = states.entry(key).or_default();
            let label = format!(
                "{} · {} 内核",
                clean_name(node_name, "未命名服务器"),
                kernel_display_name(kernel_type)
            );
            match advance_streak(st, bad, now, now, KERNEL_BAD_ROUNDS, 1, 50_000) {
                Some(StreakAction::Anomaly) => notices.push(format!(
                    "⚠️ 内核运行出错\n{label} 处于错误状态\n时间: {}",
                    fmt_time(now)
                )),
                Some(StreakAction::Recovery) => notices.push(format!(
                    "✅ 内核已恢复\n{label} 恢复运行\n时间: {}",
                    fmt_time(now)
                )),
                None => {}
            }
        }
    }
    for text in notices {
        dispatch(state, "kernel_error", text);
    }
}

// ---------------------------------------------------------------------------
// inbound_down: agent-side TCP connect to the inbound's effective
// listen address/port (loopback behind the SNI mux). This proves
// the kernel is actually listening; it does not prove external
// reachability through firewalls. UDP-only protocols
// (hysteria2/tuic/wireguard, mieru-udp) have no honest connect
// probe — agent UdpPing only checks socket creation — so they are
// covered by kernel_error only. Inbounds whose kernel is not
// running are skipped to avoid duplicating kernel_error.
// ---------------------------------------------------------------------------

fn inbound_probe_target(
    protocol: &str,
    transport_json: &str,
    listen: &str,
    mux_port: i64,
    port: i64,
) -> Option<(String, u16)> {
    if matches!(protocol, "hysteria2" | "tuic" | "wireguard") {
        return None;
    }
    let transport_type = serde_json::from_str::<Value>(transport_json)
        .ok()
        .and_then(|v| {
            v.get("type")
                .and_then(|t| t.as_str())
                .map(|s| s.to_ascii_lowercase())
        })
        .unwrap_or_default();
    if transport_type == "udp" {
        return None;
    }
    let eff_port = if mux_port > 0 { mux_port } else { port };
    if !(1..=65535).contains(&eff_port) {
        return None;
    }
    let host = if mux_port > 0 {
        "127.0.0.1".to_string()
    } else {
        let listen = listen.trim().trim_start_matches('[').trim_end_matches(']');
        if listen.is_empty() || listen == "::" || listen == "0.0.0.0" {
            "127.0.0.1".to_string()
        } else {
            listen.to_string()
        }
    };
    Some((host, eff_port as u16))
}

static LAST_INBOUND_PROBE_MS: AtomicI64 = AtomicI64::new(0);

async fn evaluate_inbound_down(state: &AppState) {
    if !global_enabled(state, "inbound_down") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    if !claim_due(&LAST_INBOUND_PROBE_MS, now, PROBE_INTERVAL_MS) {
        return;
    }
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    // (inbound_id, inbound_name, protocol, listen, port, mux_port,
    //  transport, node_id, node_name, notify_events, kernel_status)
    type InboundRow = (i64, String, String, String, i64, i64, String, i64, String, String, String);
    let rows: Vec<InboundRow> = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT ib.id, ib.name, ib.protocol, ib.listen, ib.port, ib.mux_port,
                        ib.transport, ib.node_id, COALESCE(n.name, ''),
                        COALESCE(n.notify_events, ''), k.status
                 FROM node_inbound ib
                 JOIN node n ON n.id = ib.node_id
                 JOIN node_kernel k ON k.id = ib.kernel_id
                 WHERE ib.enabled = 1 AND k.enabled = 1",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
        })
        .unwrap_or_default();

    {
        let mut guard = INBOUND_STATES.lock().unwrap_or_else(|e| e.into_inner());
        let states = guard.get_or_insert_with(HashMap::new);
        let ids: HashSet<i64> = rows.iter().map(|r| r.0).collect();
        states.retain(|id, _| ids.contains(id));
    }

    let mut probed = 0usize;
    for (id, name, protocol, listen, port, mux_port, transport, node_id, node_name, notify_events, kernel_status) in rows {
        if probed >= MAX_PROBES_PER_ROUND {
            break;
        }
        if !online.contains(&node_id) || kernel_status != "running" {
            continue;
        }
        if !node_event_enabled(&notify_events, "inbound_down") {
            let mut guard = INBOUND_STATES.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(states) = guard.as_mut() {
                states.remove(&id);
            }
            continue;
        }
        let Some((host, eff_port)) =
            inbound_probe_target(&protocol, &transport, &listen, mux_port, port)
        else {
            continue;
        };
        probed += 1;
        let ok = match state
            .ws
            .send_command(
                node_id,
                "TcpPing",
                json!({ "ip": host, "port": eff_port, "count": 1, "timeout": 2000, "allowPrivate": true }),
                Duration::from_secs(5),
            )
            .await
        {
            Ok(r) if r.success => r
                .data
                .as_ref()
                .and_then(|d| d.get("success"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            _ => false,
        };
        let label = format!(
            "{} · {}（{} {}）",
            clean_name(&node_name, "未命名服务器"),
            clean_name(&name, "未命名入站"),
            protocol,
            eff_port
        );
        let action = {
            let mut guard = INBOUND_STATES.lock().unwrap_or_else(|e| e.into_inner());
            let states = guard.get_or_insert_with(HashMap::new);
            let st = states.entry(id).or_default();
            advance_streak(st, !ok, now, now, INBOUND_BAD_ROUNDS, 1, PROBE_INTERVAL_MS - 30_000)
        };
        match action {
            Some(StreakAction::Anomaly) => dispatch(
                state,
                "inbound_down",
                format!(
                    "⚠️ 节点连不上\n{label} 连续两次监听探测失败\n时间: {}",
                    fmt_time(now)
                ),
            ),
            Some(StreakAction::Recovery) => dispatch(
                state,
                "inbound_down",
                format!(
                    "✅ 节点已恢复\n{label} 监听探测恢复\n时间: {}",
                    fmt_time(now)
                ),
            ),
            None => {}
        }
    }
}

// ---------------------------------------------------------------------------
// latency_bad: configured latency test points, thresholds from the
// notify settings (notify_latency_loss_pct, default 20;
// notify_latency_ms optional — empty means loss-only, per the
// settings UI copy). Probing rides a 3min cadence for every online
// node with configured points; the topology fixed-ingress probes
// (60s, entry nodes) feed the same history and are de-duplicated
// by the minimum counted-sample gap.
// ---------------------------------------------------------------------------

fn parse_latency_thresholds(loss_raw: Option<&str>, ms_raw: Option<&str>) -> (f64, Option<f64>) {
    let loss = loss_raw
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(1.0, 100.0))
        .unwrap_or(20.0);
    let ms = ms_raw
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0);
    (loss, ms)
}

fn latency_is_bad(ok: bool, latency_ms: f64, loss_pct: f64, loss_thr: f64, ms_thr: Option<f64>) -> bool {
    !ok || loss_pct > loss_thr || ms_thr.is_some_and(|t| latency_ms > t)
}

static LAST_LATENCY_PROBE_MS: AtomicI64 = AtomicI64::new(0);

async fn evaluate_latency_bad(state: &AppState) {
    if !global_enabled(state, "latency_bad") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    let nodes = load_nodes(state);
    let node_by_id: HashMap<i64, &NodeRow> = nodes.iter().map(|n| (n.id, n)).collect();

    // Configured point names per node; unconfigured nodes (default
    // Cloudflare/Google pool) are neither probed nor alerted on.
    let mut configured: HashMap<i64, Vec<String>> = HashMap::new();
    for node in &nodes {
        if let Some(targets) = configured_latency_targets(state, node.id) {
            let names: Vec<String> = targets
                .iter()
                .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect();
            if !names.is_empty() {
                configured.insert(node.id, names);
            }
        }
    }
    if configured.is_empty() {
        return;
    }

    if claim_due(&LAST_LATENCY_PROBE_MS, now, PROBE_INTERVAL_MS) {
        let mut probed_points = 0usize;
        for node in &nodes {
            if probed_points >= MAX_PROBES_PER_ROUND {
                break;
            }
            let Some(names) = configured.get(&node.id) else {
                continue;
            };
            if !online.contains(&node.id) {
                continue;
            }
            probed_points += names.len();
            probe_single_node_latency(state, node.id).await;
        }
    }

    let (loss_thr, ms_thr) = state
        .db
        .get()
        .map(|conn| {
            parse_latency_thresholds(
                get_config_value(&conn, "notify_latency_loss_pct").as_deref(),
                get_config_value(&conn, "notify_latency_ms").as_deref(),
            )
        })
        .unwrap_or((20.0, None));

    // (node_id, point_name, latency_ms, loss_pct, ok, checked_at)
    let samples: Vec<(i64, String, f64, f64, bool, i64)> = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT node_id, point_name, latency_ms, loss_pct, ok, checked_at
                 FROM node_latency_history
                 WHERE checked_at >= ?1 ORDER BY checked_at ASC",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map(params![now - 30 * 60 * 1000], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get::<_, i64>(4)? != 0,
                        r.get(5)?,
                    ))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
        })
        .unwrap_or_default();

    let mut notices: Vec<String> = Vec::new();
    {
        let mut guard = LATENCY_STATES.lock().unwrap_or_else(|e| e.into_inner());
        let states = guard.get_or_insert_with(HashMap::new);
        let keys: HashSet<String> = configured
            .iter()
            .flat_map(|(nid, names)| names.iter().map(move |n| format!("{nid}:{n}")))
            .collect();
        states.retain(|k, _| keys.contains(k));
        for (node_id, point_name, latency_ms, loss_pct, ok, checked_at) in samples {
            if !online.contains(&node_id) {
                continue;
            }
            let Some(names) = configured.get(&node_id) else {
                continue;
            };
            if !names.iter().any(|n| n == &point_name) {
                continue;
            }
            let Some(node) = node_by_id.get(&node_id) else {
                continue;
            };
            let key = format!("{node_id}:{point_name}");
            if !node_event_enabled(&node.notify_events, "latency_bad") {
                states.remove(&key);
                continue;
            }
            let bad = latency_is_bad(ok, latency_ms, loss_pct, loss_thr, ms_thr);
            let st = states.entry(key).or_default();
            let label = format!(
                "{} · {}",
                clean_name(&node.name, "未命名服务器"),
                clean_name(&point_name, "测试点")
            );
            match advance_streak(
                st,
                bad,
                checked_at,
                now,
                LATENCY_BAD_ROUNDS,
                LATENCY_OK_ROUNDS,
                LATENCY_MIN_SAMPLE_GAP_MS,
            ) {
                Some(StreakAction::Anomaly) => notices.push(format!(
                    "⚠️ 延迟 / 丢包异常\n{label}\n延迟: {:.1} ms，丢包: {:.0}%（连续 3 次超阈值）\n时间: {}",
                    latency_ms,
                    loss_pct,
                    fmt_time(now)
                )),
                Some(StreakAction::Recovery) => notices.push(format!(
                    "✅ 延迟 / 丢包恢复\n{label}\n延迟: {:.1} ms，丢包: {:.0}%\n时间: {}",
                    latency_ms,
                    loss_pct,
                    fmt_time(now)
                )),
                None => {}
            }
        }
    }
    for text in notices {
        dispatch(state, "latency_bad", text);
    }
}

// ---------------------------------------------------------------------------
// node_expiry / user_quota: once-only markers in vite_config.
// Markers are only written when the event is globally enabled, so
// turning notifications on inside the window still alerts once.
// ---------------------------------------------------------------------------

fn expiry_due(expiry_ms: i64, now_ms: i64) -> bool {
    expiry_ms > now_ms && expiry_ms - now_ms <= 3 * DAY_MS
}

fn days_until(expiry_ms: i64, now_ms: i64) -> i64 {
    ((expiry_ms - now_ms) as f64 / DAY_MS as f64).ceil().max(1.0) as i64
}

const NODE_EXPIRY_MARKER_KEY: &str = "notify_sent_node_expiry";

async fn evaluate_node_expiry(state: &AppState) {
    if !global_enabled(state, "node_expiry") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    let nodes = load_nodes(state);
    let mut notices: Vec<String> = Vec::new();
    if let Ok(conn) = state.db.get() {
        let mut markers: HashMap<String, i64> = get_config_value(&conn, NODE_EXPIRY_MARKER_KEY)
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let mut changed = false;
        let ids: HashSet<String> = nodes.iter().map(|n| n.id.to_string()).collect();
        let before = markers.len();
        markers.retain(|k, _| ids.contains(k));
        changed |= markers.len() != before;
        for node in &nodes {
            let key = node.id.to_string();
            if !expiry_due(node.expiry_time, now) {
                // Renewed / cleared / already past: drop the marker
                // so the next expiry window alerts again.
                if markers.remove(&key).is_some() {
                    changed = true;
                }
                continue;
            }
            if !node_event_enabled(&node.notify_events, "node_expiry") {
                continue;
            }
            if markers.get(&key) != Some(&node.expiry_time) {
                markers.insert(key, node.expiry_time);
                changed = true;
                notices.push(format!(
                    "⏰ 服务器即将到期\n{} 将在 {} 到期（约 {} 天）\n时间: {}",
                    clean_name(&node.name, "未命名服务器"),
                    fmt_time(node.expiry_time),
                    days_until(node.expiry_time, now),
                    fmt_time(now)
                ));
            }
        }
        if changed {
            let _ = set_config_value(
                &conn,
                NODE_EXPIRY_MARKER_KEY,
                &serde_json::to_string(&markers).unwrap_or_else(|_| "{}".into()),
            );
        }
    }
    for text in notices {
        dispatch(state, "node_expiry", text);
    }
}

/// Highest quota tier reached: 0, 90 or 100 (percent of limit).
fn quota_tier(used: i64, limit: i64) -> i64 {
    if limit <= 0 || used <= 0 {
        return 0;
    }
    let used = used as i128;
    let limit = limit as i128;
    if used >= limit {
        100
    } else if used * 100 >= limit * 90 {
        90
    } else {
        0
    }
}

const USER_QUOTA_MARKER_KEY: &str = "notify_sent_user_quota";

async fn evaluate_user_quota(state: &AppState) {
    if !global_enabled(state, "user_quota") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    // (id, name, expire_time, upload, download, limit, traffic_since)
    let subs: Vec<(i64, String, i64, i64, i64, i64, i64)> = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT id, name, expire_time, upload_bytes, download_bytes,
                        traffic_limit, traffic_since
                 FROM subscription WHERE enabled = 1",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
        })
        .unwrap_or_default();

    let mut notices: Vec<String> = Vec::new();
    if let Ok(conn) = state.db.get() {
        let mut markers: Value = get_config_value(&conn, USER_QUOTA_MARKER_KEY)
            .and_then(|s| serde_json::from_str(&s).ok())
            .filter(|v: &Value| v.is_object())
            .unwrap_or_else(|| json!({}));
        let mut changed = false;
        let ids: HashSet<String> = subs.iter().map(|s| s.0.to_string()).collect();
        if let Some(obj) = markers.as_object_mut() {
            let before = obj.len();
            obj.retain(|k, _| ids.contains(k));
            changed |= obj.len() != before;
        }
        for (id, name, expire_time, upload, download, limit, traffic_since) in &subs {
            let key = id.to_string();
            let entry = markers
                .as_object_mut()
                .unwrap()
                .entry(key)
                .or_insert_with(|| json!({}));
            if !entry.is_object() {
                *entry = json!({});
                changed = true;
            }
            // A traffic reset (traffic_since moves) re-arms the
            // quota tiers for the new cycle.
            if entry.get("cycle").and_then(|v| v.as_i64()) != Some(*traffic_since) {
                entry["cycle"] = json!(traffic_since);
                entry["tiers"] = json!([]);
                changed = true;
            }
            let used = upload.saturating_add(*download);
            let tier = quota_tier(used, *limit);
            let mut tiers: Vec<i64> = entry
                .get("tiers")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|v| v.as_i64()).collect())
                .unwrap_or_default();
            // Usage dropped back below a tier (reset / limit raised):
            // re-arm that tier.
            let before = tiers.len();
            tiers.retain(|t| *t <= tier);
            if tiers.len() != before {
                changed = true;
            }
            if tier > 0 && !tiers.contains(&tier) {
                // Jumping straight to 100% sends one notice, and
                // marks 90 as sent too.
                if tier == 100 && !tiers.contains(&90) {
                    tiers.push(90);
                }
                tiers.push(tier);
                changed = true;
                let pct = if *limit > 0 {
                    used as f64 * 100.0 / *limit as f64
                } else {
                    0.0
                };
                notices.push(format!(
                    "{} 分享订阅流量{}\n{} 已用 {} / {}（{:.1}%）\n时间: {}",
                    if tier >= 100 { "⚠️" } else { "⏰" },
                    if tier >= 100 { "已用完" } else { "已达 90%" },
                    clean_name(name, "未命名订阅"),
                    fmt_bytes(used),
                    fmt_bytes(*limit),
                    pct,
                    fmt_time(now)
                ));
            }
            entry["tiers"] = json!(tiers);

            if expiry_due(*expire_time, now) {
                if entry.get("expire").and_then(|v| v.as_i64()) != Some(*expire_time) {
                    entry["expire"] = json!(expire_time);
                    changed = true;
                    notices.push(format!(
                        "⏰ 分享订阅即将到期\n{} 将在 {} 到期（约 {} 天）\n时间: {}",
                        clean_name(name, "未命名订阅"),
                        fmt_time(*expire_time),
                        days_until(*expire_time, now),
                        fmt_time(now)
                    ));
                }
            } else if entry.get("expire").is_some() {
                if let Some(obj) = entry.as_object_mut() {
                    obj.remove("expire");
                    changed = true;
                }
            }
        }
        if changed {
            let _ = set_config_value(&conn, USER_QUOTA_MARKER_KEY, &markers.to_string());
        }
    }
    for text in notices {
        dispatch(state, "user_quota", text);
    }
}

// ---------------------------------------------------------------------------
// daily_report: notify_daily_hour (default 9), UTC+8 — the same
// fixed offset the rest of the panel's notices use. Sent once per
// day at/after the configured hour; the date marker persists
// across restarts.
// ---------------------------------------------------------------------------

fn parse_daily_hour(raw: Option<&str>) -> u32 {
    raw.and_then(|s| s.trim().parse::<i64>().ok())
        .map(|h| h.clamp(0, 23) as u32)
        .unwrap_or(9)
}

/// Some(date) when the daily report is due: at/after `hour` UTC+8
/// and not yet sent on that date.
fn daily_due_date(now_ms: i64, hour: u32, last_sent_date: Option<&str>) -> Option<String> {
    let tz = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
    let local = chrono::DateTime::from_timestamp_millis(now_ms)?.with_timezone(&tz);
    if local.hour() < hour {
        return None;
    }
    let date = format!("{:04}-{:02}-{:02}", local.year(), local.month(), local.day());
    if last_sent_date == Some(date.as_str()) {
        return None;
    }
    Some(date)
}

const DAILY_MARKER_KEY: &str = "notify_daily_last_date";

async fn evaluate_daily_report(state: &AppState, online: &HashSet<i64>) {
    if !global_enabled(state, "daily_report") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    // Load nodes before holding a pooled connection (the in-memory
    // test pool has max_size 1).
    let nodes = load_nodes(state);
    let Ok(conn) = state.db.get() else {
        return;
    };
    let hour = parse_daily_hour(get_config_value(&conn, "notify_daily_hour").as_deref());
    let last = get_config_value(&conn, DAILY_MARKER_KEY);
    let Some(date) = daily_due_date(now, hour, last.as_deref()) else {
        return;
    };
    let total = nodes.len();
    let online_count = nodes.iter().filter(|n| online.contains(&n.id)).count();
    let offline_names: Vec<String> = nodes
        .iter()
        .filter(|n| !online.contains(&n.id))
        .take(5)
        .map(|n| clean_name(&n.name, "未命名服务器"))
        .collect();

    let kernel_errors: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM node_kernel WHERE enabled = 1 AND status = 'error'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    // Links whose latest sample (within the freshness window) is a
    // failure or has loss — same口径 as the topology page's stale
    // handling, without baseline elevation.
    let mut latest_link: HashMap<String, (bool, f64)> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT link_key, success, loss_pct FROM link_measurement
         WHERE timestamp >= ?1 ORDER BY timestamp ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![now - 90_000], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, f64>(2)?))
        }) {
            for row in rows.flatten() {
                latest_link.insert(row.0, (row.1, row.2));
            }
        }
    }
    let abnormal_links = latest_link
        .values()
        .filter(|(success, loss)| !success || *loss > 0.0)
        .count();

    let now_sec = now / 1000;
    let (traffic_in, traffic_out): (i64, i64) = conn
        .query_row(
            "SELECT COALESCE(SUM(in_bytes), 0), COALESCE(SUM(out_bytes), 0)
             FROM node_traffic_sample WHERE bucket >= ?1",
            params![now_sec - 86_400],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0));

    let (sub_total, sub_warn): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN
                        (traffic_limit > 0 AND (upload_bytes + download_bytes) * 100.0 >= traffic_limit * 90.0)
                        OR (expire_time > ?1 AND expire_time - ?1 <= ?2)
                    THEN 1 ELSE 0 END), 0)
             FROM subscription WHERE enabled = 1",
            params![now, 3 * DAY_MS],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0));

    // Mark before dispatch: a failed send does not retry today
    // (same once-only semantics as expiry/quota markers).
    let _ = set_config_value(&conn, DAILY_MARKER_KEY, &date);
    drop(conn);

    let mut text = format!(
        "📊 每日汇总（{date}）\n服务器: 在线 {online_count}/{total}\n异常链路: {abnormal_links} 段，内核错误: {kernel_errors} 个\n近 24 小时流量: 入 {} / 出 {}\n分享订阅: {sub_total} 个（流量/到期预警 {sub_warn} 个）",
        fmt_bytes(traffic_in),
        fmt_bytes(traffic_out),
    );
    if !offline_names.is_empty() {
        text.push_str(&format!("\n离线服务器: {}", offline_names.join("、")));
    }
    text.push_str(&format!("\n时间: {}", fmt_time(now)));
    dispatch(state, "daily_report", text);
}

// ---------------------------------------------------------------------------

static EVALUATING: AtomicBool = AtomicBool::new(false);

/// Minute-tick entry point. A slow round (serial inbound/latency
/// probing) skips overlapping evaluations instead of piling up.
pub async fn evaluate_notify_events(state: &AppState) {
    if EVALUATING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    evaluate_node_offline(state).await;
    evaluate_kernel_errors(state).await;
    evaluate_node_expiry(state).await;
    evaluate_user_quota(state).await;
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    evaluate_daily_report(state, &online).await;
    evaluate_inbound_down(state).await;
    evaluate_latency_bad(state).await;
    EVALUATING.store(false, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_event_opt_out_parsing() {
        assert!(node_event_enabled("", "node_offline"));
        assert!(node_event_enabled("not json", "node_offline"));
        assert!(node_event_enabled("{}", "node_offline"));
        assert!(node_event_enabled(r#"{"node_offline":true}"#, "node_offline"));
        assert!(!node_event_enabled(r#"{"node_offline":false}"#, "node_offline"));
        assert!(node_event_enabled(r#"{"node_offline":false}"#, "kernel_error"));
    }

    #[test]
    fn offline_state_machine() {
        let mut st = OfflineState::default();
        let t0 = 1_000_000i64;
        // Online: nothing. Drop: 90s grace, then one alert.
        assert_eq!(advance_offline(&mut st, true, t0), None);
        assert_eq!(advance_offline(&mut st, false, t0 + 10_000), None);
        assert_eq!(advance_offline(&mut st, false, t0 + 99_000), None);
        assert_eq!(
            advance_offline(&mut st, false, t0 + 100_000),
            Some(OfflineAction::Offline)
        );
        // Still offline: no repeat. Back online: recovery once.
        assert_eq!(advance_offline(&mut st, false, t0 + 200_000), None);
        assert_eq!(
            advance_offline(&mut st, true, t0 + 210_000),
            Some(OfflineAction::Recovery)
        );
        assert_eq!(advance_offline(&mut st, true, t0 + 220_000), None);
        // Short flap under 90s never alerts, and does not leave a
        // stale offline_since behind.
        assert_eq!(advance_offline(&mut st, false, t0 + 300_000), None);
        assert_eq!(advance_offline(&mut st, true, t0 + 330_000), None);
        assert_eq!(advance_offline(&mut st, false, t0 + 340_000), None);
        assert_eq!(advance_offline(&mut st, false, t0 + 420_000), None);
        assert_eq!(
            advance_offline(&mut st, false, t0 + 430_000),
            Some(OfflineAction::Offline)
        );
        // First observation already offline (panel restart) also
        // gets the 90s grace.
        let mut fresh = OfflineState::default();
        assert_eq!(advance_offline(&mut fresh, false, t0), None);
        assert_eq!(advance_offline(&mut fresh, false, t0 + 89_000), None);
        assert_eq!(
            advance_offline(&mut fresh, false, t0 + 90_000),
            Some(OfflineAction::Offline)
        );
    }

    #[test]
    fn streak_state_machine() {
        let mut st = StreakState::default();
        let t0 = 10_000_000i64;
        // 2 bad needed (inbound), min gap 150s.
        assert_eq!(advance_streak(&mut st, true, t0, t0, 2, 1, 150_000), None);
        // Same / too-close sample does not count.
        assert_eq!(advance_streak(&mut st, true, t0, t0, 2, 1, 150_000), None);
        assert_eq!(
            advance_streak(&mut st, true, t0 + 60_000, t0 + 60_000, 2, 1, 150_000),
            None
        );
        assert_eq!(
            advance_streak(&mut st, true, t0 + 180_000, t0 + 180_000, 2, 1, 150_000),
            Some(StreakAction::Anomaly)
        );
        // Recovery on first ok; re-alert inside cooldown suppressed
        // until it passes, then fires while still bad.
        assert_eq!(
            advance_streak(&mut st, false, t0 + 360_000, t0 + 360_000, 2, 1, 150_000),
            Some(StreakAction::Recovery)
        );
        assert_eq!(
            advance_streak(&mut st, true, t0 + 540_000, t0 + 540_000, 2, 1, 150_000),
            None
        );
        assert_eq!(
            advance_streak(&mut st, true, t0 + 720_000, t0 + 720_000, 2, 1, 150_000),
            None
        );
        let after = t0 + 180_000 + ALERT_COOLDOWN_MS + 180_000;
        assert_eq!(
            advance_streak(&mut st, true, after, after, 2, 1, 150_000),
            Some(StreakAction::Anomaly)
        );
        // An ok sample resets the bad streak (latency 3-needed).
        let mut st2 = StreakState::default();
        for i in 0..2 {
            let ts = t0 + i * 180_000;
            assert_eq!(advance_streak(&mut st2, true, ts, ts, 3, 2, 150_000), None);
        }
        let ts = t0 + 360_000;
        assert_eq!(advance_streak(&mut st2, false, ts, ts, 3, 2, 150_000), None);
        for i in 0..2 {
            let ts = t0 + 540_000 + i * 180_000;
            assert_eq!(advance_streak(&mut st2, true, ts, ts, 3, 2, 150_000), None);
        }
    }

    #[test]
    fn latency_thresholds_and_badness() {
        assert_eq!(parse_latency_thresholds(None, None), (20.0, None));
        assert_eq!(parse_latency_thresholds(Some(""), Some("")), (20.0, None));
        assert_eq!(
            parse_latency_thresholds(Some("10"), Some("300")),
            (10.0, Some(300.0))
        );
        assert_eq!(parse_latency_thresholds(Some("999"), Some("-5")), (100.0, None));
        assert_eq!(parse_latency_thresholds(Some("junk"), Some("0")), (20.0, None));

        assert!(!latency_is_bad(true, 100.0, 20.0, 20.0, None));
        assert!(latency_is_bad(true, 100.0, 20.1, 20.0, None));
        assert!(latency_is_bad(false, 0.0, 100.0, 20.0, None));
        // No ms threshold configured: high latency alone is not bad.
        assert!(!latency_is_bad(true, 900.0, 0.0, 20.0, None));
        assert!(latency_is_bad(true, 301.0, 0.0, 20.0, Some(300.0)));
        assert!(!latency_is_bad(true, 300.0, 0.0, 20.0, Some(300.0)));
    }

    #[test]
    fn inbound_probe_target_rules() {
        // TCP protocols probe the effective listen address.
        assert_eq!(
            inbound_probe_target("vless", r#"{"type":"ws"}"#, "::", 0, 443),
            Some(("127.0.0.1".into(), 443))
        );
        assert_eq!(
            inbound_probe_target("trojan", "{}", "0.0.0.0", 0, 8443),
            Some(("127.0.0.1".into(), 8443))
        );
        assert_eq!(
            inbound_probe_target("shadowsocks", "{}", "192.0.2.10", 0, 8388),
            Some(("192.0.2.10".into(), 8388))
        );
        // Behind the SNI mux: loopback on the mux target port.
        assert_eq!(
            inbound_probe_target("vless", "{}", "::", 10443, 443),
            Some(("127.0.0.1".into(), 10443))
        );
        // UDP-only: no honest connect probe.
        assert_eq!(inbound_probe_target("hysteria2", "{}", "::", 0, 443), None);
        assert_eq!(inbound_probe_target("tuic", "{}", "::", 0, 443), None);
        assert_eq!(inbound_probe_target("wireguard", "{}", "::", 0, 51820), None);
        assert_eq!(
            inbound_probe_target("mieru", r#"{"type":"udp"}"#, "::", 0, 8964),
            None
        );
        assert_eq!(
            inbound_probe_target("mieru", r#"{"type":"tcp"}"#, "::", 0, 8964),
            Some(("127.0.0.1".into(), 8964))
        );
        // Invalid ports never probe.
        assert_eq!(inbound_probe_target("vless", "{}", "::", 0, 0), None);
        assert_eq!(inbound_probe_target("vless", "{}", "::", 0, 70000), None);
    }

    #[test]
    fn expiry_and_quota_tiers() {
        let now = 1_700_000_000_000i64;
        assert!(!expiry_due(0, now));
        assert!(!expiry_due(now - 1, now));
        assert!(expiry_due(now + DAY_MS, now));
        assert!(expiry_due(now + 3 * DAY_MS, now));
        assert!(!expiry_due(now + 3 * DAY_MS + 1, now));
        assert_eq!(days_until(now + DAY_MS / 2, now), 1);
        assert_eq!(days_until(now + 2 * DAY_MS + 1, now), 3);

        assert_eq!(quota_tier(0, 100), 0);
        assert_eq!(quota_tier(89, 100), 0);
        assert_eq!(quota_tier(90, 100), 90);
        assert_eq!(quota_tier(99, 100), 90);
        assert_eq!(quota_tier(100, 100), 100);
        assert_eq!(quota_tier(150, 100), 100);
        assert_eq!(quota_tier(100, 0), 0);
        // Large byte counts do not overflow.
        assert_eq!(quota_tier(i64::MAX / 2, i64::MAX / 2), 100);
    }

    #[test]
    fn daily_report_due_rules() {
        assert_eq!(parse_daily_hour(None), 9);
        assert_eq!(parse_daily_hour(Some("")), 9);
        assert_eq!(parse_daily_hour(Some("0")), 0);
        assert_eq!(parse_daily_hour(Some("23")), 23);
        assert_eq!(parse_daily_hour(Some("99")), 23);
        assert_eq!(parse_daily_hour(Some("junk")), 9);

        // 2026-12-16 09:00 UTC+8 = 01:00 UTC.
        let nine_am_cst = chrono::DateTime::parse_from_rfc3339("2026-12-16T01:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            daily_due_date(nine_am_cst - 60_000, 9, None),
            None,
            "before the configured hour"
        );
        assert_eq!(
            daily_due_date(nine_am_cst, 9, None).as_deref(),
            Some("2026-12-16")
        );
        assert_eq!(
            daily_due_date(nine_am_cst + 3_600_000, 9, Some("2026-12-16")),
            None,
            "already sent today"
        );
        assert_eq!(
            daily_due_date(nine_am_cst + DAY_MS, 9, Some("2026-12-16")).as_deref(),
            Some("2026-12-17")
        );
        // Panel down at the hour: still due later the same day.
        assert_eq!(
            daily_due_date(nine_am_cst + 10 * 3_600_000, 9, Some("2026-12-15")).as_deref(),
            Some("2026-12-16")
        );
    }
}
