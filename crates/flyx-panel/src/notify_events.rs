//! Notification event evaluators.
//!
//! Evaluated once a minute from the background job loop, plus a
//! 10s node-offline check so the 90s threshold is not rounded up to
//! the next minute tick. Stateful events (offline / inbound /
//! latency / kernel) keep in-memory state machines in the same
//! style: consecutive-sample streaks, recovery
//! notices, 30min re-fire cooldown. Once-only events (node expiry,
//! subscription quota/expiry, daily report) persist markers in
//! vite_config so a panel restart does not re-send them.
//!
//! `route_change` probes each node's return path once a day via the
//! agent Traceroute command and compares the hop-path hash with the
//! last successful baseline (a differing path is re-probed once
//! before alerting, so ECMP jitter does not spam). It does not
//! classify carriers (no CN2/163 labelling). `backup_failed` is
//! fired by the Gist auto-backup job in gist_backup.rs.

use crate::db::{get_config_value, set_config_value};
use crate::notify::{event_enabled, node_event_enabled, send_notify};
use crate::routes::monitor::{configured_probe_points, probe_node_latency_points};
use crate::state::AppState;
use chrono::{Datelike, Offset, Timelike, Utc};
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
/// 60s background test-point probes do not turn the 3-sample
/// streak into a 3-minute alert.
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
    fmt_time_tz(now_ms, default_notify_tz())
}

fn default_notify_tz() -> chrono::FixedOffset {
    chrono::FixedOffset::east_opt(8 * 3600).unwrap()
}

/// Notification timezone from `notify_timezone`. Empty/unset keeps
/// the historical UTC+8 default so existing installs do not shift.
/// Accepted: fixed offsets (`UTC+8`, `UTC-5:30`, `+08:00`, `+8`),
/// `UTC`/`GMT`, a few no-DST IANA aliases, and `local`/`server`/
/// `system` for the panel host's current offset. Anything else
/// falls back to UTC+8 rather than guessing a DST rule.
fn parse_notify_tz(raw: Option<&str>) -> chrono::FixedOffset {
    let Some(raw) = raw.map(|v| v.trim()).filter(|v| !v.is_empty()) else {
        return default_notify_tz();
    };
    match raw.to_ascii_lowercase().as_str() {
        "local" | "server" | "system" => return *chrono::Local::now().offset(),
        "utc" | "gmt" | "z" => return chrono::FixedOffset::east_opt(0).unwrap(),
        "asia/shanghai" | "asia/chongqing" | "asia/hong_kong" | "asia/taipei"
        | "asia/singapore" | "asia/kuala_lumpur" | "asia/manila" => {
            return default_notify_tz()
        }
        "asia/tokyo" | "asia/seoul" => {
            return chrono::FixedOffset::east_opt(9 * 3600).unwrap()
        }
        _ => {}
    }
    let body = raw
        .strip_prefix("UTC")
        .or_else(|| raw.strip_prefix("utc"))
        .or_else(|| raw.strip_prefix("GMT"))
        .or_else(|| raw.strip_prefix("gmt"))
        .unwrap_or(raw)
        .trim();
    let (sign, rest) = match body.strip_prefix('-') {
        Some(r) => (-1i32, r),
        None => (1i32, body.strip_prefix('+').unwrap_or(body)),
    };
    let (hours, minutes) = match rest.split_once(':') {
        Some((h, m)) => (h.parse::<i32>(), m.parse::<i32>()),
        None if rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit()) => {
            (rest[..2].parse::<i32>(), rest[2..].parse::<i32>())
        }
        None => (rest.parse::<i32>(), Ok(0)),
    };
    if let (Ok(h), Ok(m)) = (hours, minutes) {
        if (0..=14).contains(&h) && (0..60).contains(&m) && h * 60 + m <= 14 * 60 {
            if let Some(tz) = chrono::FixedOffset::east_opt(sign * (h * 3600 + m * 60)) {
                return tz;
            }
        }
    }
    default_notify_tz()
}

fn tz_label(tz: chrono::FixedOffset) -> String {
    let secs = tz.local_minus_utc();
    let sign = if secs < 0 { '-' } else { '+' };
    let abs = secs.abs();
    if abs % 3600 == 0 {
        format!("UTC{sign}{}", abs / 3600)
    } else {
        format!("UTC{sign}{}:{:02}", abs / 3600, (abs % 3600) / 60)
    }
}

fn fmt_time_tz(now_ms: i64, tz: chrono::FixedOffset) -> String {
    chrono::DateTime::from_timestamp_millis(now_ms)
        .map(|t| {
            format!(
                "{} {}",
                t.with_timezone(&tz).format("%Y-%m-%d %H:%M:%S"),
                tz_label(tz)
            )
        })
        .unwrap_or_default()
}

fn date_in_tz(now_ms: i64, tz: chrono::FixedOffset) -> String {
    chrono::DateTime::from_timestamp_millis(now_ms)
        .map(|t| {
            let local = t.with_timezone(&tz);
            format!("{:04}-{:02}-{:02}", local.year(), local.month(), local.day())
        })
        .unwrap_or_default()
}

fn notify_tz(state: &AppState) -> chrono::FixedOffset {
    state
        .db
        .get()
        .ok()
        .map(|conn| parse_notify_tz(get_config_value(&conn, "notify_timezone").as_deref()))
        .unwrap_or_else(default_notify_tz)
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
    external: bool,
}

fn load_nodes(state: &AppState) -> Vec<NodeRow> {
    state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT id, name, COALESCE(notify_events, ''), COALESCE(expiry_time, 0),
                        COALESCE(forward_mode, 'agent')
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
                        external: r.get::<_, String>(4)? == "external",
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
static FIREWALL_STATES: Mutex<Option<HashMap<i64, StreakState>>> = Mutex::new(None);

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
            if node.external || !node_event_enabled(&node.notify_events, "node_offline") {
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
// firewall_error: a confirmed host firewall whose last_error is a
// failure (startup restore failed, background sync failing, no
// nftables permission) may be fail-open. Two consecutive minute
// evaluations before alerting (reconcile retries every 5min and
// may self-heal), recovery notice when it clears. Raw last_error
// is not sent — it can embed addresses/paths.
// ---------------------------------------------------------------------------

async fn evaluate_firewall_errors(state: &AppState) {
    if !global_enabled(state, "firewall_error") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    let rows: Vec<(i64, String, String, String)> = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT fw.node_id, COALESCE(n.name, ''), COALESCE(n.notify_events, ''),
                        COALESCE(fw.last_error, '')
                 FROM node_firewall fw JOIN node n ON n.id = fw.node_id
                 WHERE fw.enabled = 1 AND fw.confirmed = 1",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
        })
        .unwrap_or_default();
    let mut notices: Vec<String> = Vec::new();
    {
        let mut guard = FIREWALL_STATES.lock().unwrap_or_else(|e| e.into_inner());
        let states = guard.get_or_insert_with(HashMap::new);
        let ids: HashSet<i64> = rows.iter().map(|r| r.0).collect();
        states.retain(|id, _| ids.contains(id));
        for (node_id, node_name, notify_events, last_error) in &rows {
            if !online.contains(node_id) {
                continue;
            }
            if !node_event_enabled(notify_events, "firewall_error") {
                states.remove(node_id);
                continue;
            }
            let bad = crate::routes::firewall::firewall_last_error_is_failure(last_error);
            let st = states.entry(*node_id).or_default();
            let label = clean_name(node_name, "未命名服务器");
            match advance_streak(st, bad, now, now, KERNEL_BAD_ROUNDS, 1, 50_000) {
                Some(StreakAction::Anomaly) => notices.push(format!(
                    "⚠️ 宿主机防火墙异常\n{label} 已确认防火墙恢复/同步失败，可能处于 fail-open（未受保护）状态，请打开节点防火墙页检查\n时间: {}",
                    fmt_time(now)
                )),
                Some(StreakAction::Recovery) => notices.push(format!(
                    "✅ 宿主机防火墙已恢复\n{label} 防火墙同步恢复正常\n时间: {}",
                    fmt_time(now)
                )),
                None => {}
            }
        }
    }
    for text in notices {
        dispatch(state, "firewall_error", text);
    }
}

// ---------------------------------------------------------------------------
// kernel_deprecation: agent-parsed kernel-log deprecation warnings
// (node_kernel.deprecation_warnings). Notify once per
// (kernel, feature, kernel version): the notified keys persist in
// node_kernel.deprecation_notified, so panel/agent restarts and
// kernel restarts never re-notify; a kernel version change may
// notify again. Warnings that disappear stay in the notified set
// (bounded) so a flapping warning does not spam.
// ---------------------------------------------------------------------------

fn deprecation_notify_plan(
    warnings_json: &str,
    notified_json: &str,
    kernel_version: &str,
) -> (Vec<(String, String, String)>, String) {
    // Returns (new warnings as (feature, deprecated_in, removed_in),
    // updated notified-keys JSON).
    let warnings: Vec<Value> = serde_json::from_str(warnings_json).unwrap_or_default();
    let mut notified: Vec<String> = serde_json::from_str(notified_json).unwrap_or_default();
    let version = kernel_version.trim().trim_start_matches('v');
    let mut fresh = Vec::new();
    for w in &warnings {
        let feature = w.get("feature").and_then(|v| v.as_str()).unwrap_or("").trim();
        if feature.is_empty() {
            continue;
        }
        let key = format!("{version}|{}", feature.to_ascii_lowercase());
        if notified.iter().any(|k| k == &key) {
            continue;
        }
        notified.push(key);
        fresh.push((
            feature.to_string(),
            w.get("deprecatedIn")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            w.get("removedIn")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ));
    }
    // Bound the persisted set: keep the most recent 100 keys.
    if notified.len() > 100 {
        notified.drain(..notified.len() - 100);
    }
    (fresh, Value::Array(notified.into_iter().map(Value::String).collect()).to_string())
}

fn evaluate_kernel_deprecations(state: &AppState) {
    if !global_enabled(state, "kernel_deprecation") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    // (kernel_id, node_name, notify_events, kernel_type, version,
    //  warnings_json, notified_json)
    let rows: Vec<(i64, String, String, String, String, String, String)> = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT k.id, COALESCE(n.name, ''), COALESCE(n.notify_events, ''),
                        k.kernel_type,
                        CASE WHEN k.installed_version != '' THEN k.installed_version ELSE k.version END,
                        COALESCE(k.deprecation_warnings, ''),
                        COALESCE(k.deprecation_notified, '')
                 FROM node_kernel k JOIN node n ON n.id = k.node_id
                 WHERE k.enabled = 1 AND COALESCE(k.deprecation_warnings, '') != ''",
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
                    ))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
        })
        .unwrap_or_default();
    for (kernel_id, node_name, notify_events, kernel_type, version, warnings, notified) in rows {
        if !node_event_enabled(&notify_events, "kernel_deprecation") {
            continue;
        }
        let (fresh, updated_notified) =
            deprecation_notify_plan(&warnings, &notified, &version);
        if fresh.is_empty() {
            continue;
        }
        // Persist the notified keys before dispatching: a crash
        // between the two must not re-notify (at-most-once is the
        // right side for a warning that stays visible in the UI).
        let persisted = state.db.get().ok().is_some_and(|conn| {
            conn.execute(
                "UPDATE node_kernel SET deprecation_notified = ?1 WHERE id = ?2",
                params![updated_notified, kernel_id],
            )
            .is_ok_and(|n| n == 1)
        });
        if !persisted {
            continue;
        }
        let label = format!(
            "{} · {} 内核{}",
            clean_name(&node_name, "未命名服务器"),
            kernel_display_name(&kernel_type),
            if version.trim().is_empty() {
                String::new()
            } else {
                format!(" {}", version.trim())
            }
        );
        let mut lines = vec![format!("⚠️ 内核弃用警告\n{label} 日志出现弃用警告：")];
        for (feature, deprecated_in, removed_in) in &fresh {
            let mut line = format!("- {feature}");
            if !deprecated_in.is_empty() {
                line.push_str(&format!("（{deprecated_in} 起弃用"));
                if !removed_in.is_empty() {
                    line.push_str(&format!("，{removed_in} 移除"));
                }
                line.push('）');
            } else if !removed_in.is_empty() {
                line.push_str(&format!("（{removed_in} 移除）"));
            }
            lines.push(line);
        }
        lines.push(format!(
            "升级内核前请先迁移相关配置，详情见内核页\n时间: {}",
            fmt_time(now)
        ));
        dispatch(state, "kernel_deprecation", lines.join("\n"));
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
        let is_loopback = host == "127.0.0.1" || host == "::1";
        let (cmd_type, cmd_payload) = if is_loopback {
            (
                "LocalInboundCheck",
                json!({ "port": eff_port, "timeout": 2000 }),
            )
        } else {
            (
                "TcpPing",
                json!({ "ip": host, "port": eff_port, "count": 1, "timeout": 2000, "allowPrivate": true }),
            )
        };
        let ok = match state
            .ws
            .send_command(node_id, cmd_type, cmd_payload, Duration::from_secs(5))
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
// node with configured points; the 60s background test-point
// probes feed the same history and are de-duplicated by the
// minimum counted-sample gap.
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

    // Configured probe points per node; unconfigured nodes (default
    // Cloudflare/Google pool) are neither probed nor alerted on.
    let mut configured: HashMap<i64, Vec<crate::probe_point::ProbePoint>> = HashMap::new();
    for node in &nodes {
        if let Some(points) = configured_probe_points(state, node.id) {
            if !points.is_empty() {
                configured.insert(node.id, points);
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
            let Some(points) = configured.get(&node.id) else {
                continue;
            };
            if !online.contains(&node.id) {
                continue;
            }
            probed_points += points.len();
            probe_node_latency_points(state, node.id, points).await;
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

    // (node_id, point_id, point_name, latency_ms, loss_pct, ok, checked_at)
    let samples: Vec<(i64, Option<i64>, String, f64, f64, bool, i64)> = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.prepare(
                "SELECT node_id, point_id, point_name, latency_ms, loss_pct, ok, checked_at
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
                        r.get(4)?,
                        r.get::<_, i64>(5)? != 0,
                        r.get(6)?,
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
            .flat_map(|(nid, points)| {
                points.iter().map(move |p| format!("{nid}:id:{}", p.id))
            })
            .collect();
        states.retain(|k, _| keys.contains(k));
        for (node_id, point_id, point_name, latency_ms, loss_pct, ok, checked_at) in samples {
            if !online.contains(&node_id) {
                continue;
            }
            let Some(points) = configured.get(&node_id) else {
                continue;
            };
            // Identity is point_id; legacy NULL rows match by name
            // (only when that name is unambiguous among configured).
            let matched = match point_id {
                Some(pid) => points.iter().find(|p| p.id == pid),
                None => {
                    let mut by_name = points.iter().filter(|p| p.name == point_name);
                    match (by_name.next(), by_name.next()) {
                        (Some(p), None) => Some(p),
                        _ => None,
                    }
                }
            };
            let Some(point) = matched else {
                continue;
            };
            let point_name = point.name.clone();
            let Some(node) = node_by_id.get(&node_id) else {
                continue;
            };
            let key = format!("{node_id}:id:{}", point.id);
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
                    "{} 订阅流量{}\n{} 已用 {} / {}（{:.1}%）\n时间: {}",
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
                        "⏰ 订阅即将到期\n{} 将在 {} 到期（约 {} 天）\n时间: {}",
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
// route_change: once a day per node, traceroute from the node to a
// domestic target (default 223.5.5.5, `notify_route_change_target`
// overrides) via the agent, hash the hop path, compare with the
// last successful baseline. A differing path is re-probed once
// before alerting so ECMP jitter does not spam; the confirmed path
// becomes the new baseline. No carrier classification (CN2/163
// labelling is not attempted). Offline nodes are skipped (recorded,
// retried later the same day); probe failures are recorded and
// retried the next day. State persists in vite_config.
// ---------------------------------------------------------------------------

const ROUTE_CHANGE_STATE_KEY: &str = "notify_route_change_state";
const ROUTE_CHANGE_DEFAULT_TARGET: &str = "223.5.5.5";
const ROUTE_CHANGE_MAX_PROBES_PER_ROUND: usize = 20;

static ROUTE_CHANGE_PROBING: AtomicBool = AtomicBool::new(false);

fn valid_route_target(raw: &str) -> bool {
    let t = raw.trim().trim_start_matches('[').trim_end_matches(']');
    !t.is_empty()
        && t.len() <= 253
        && (t.parse::<std::net::IpAddr>().is_ok()
            || (!t.starts_with('-')
                && !t.starts_with('.')
                && t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')))
}

/// Hop IPs from an agent Traceroute response, normalized for path
/// comparison: unanswered hops (`*`/empty) dropped, consecutive
/// duplicates collapsed.
fn normalize_route_hops(data: &Value) -> Vec<String> {
    let mut hops: Vec<String> = Vec::new();
    if let Some(arr) = data.get("hops").and_then(|v| v.as_array()) {
        for h in arr {
            let ip = h.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim();
            if ip.is_empty() || ip == "*" || ip.parse::<std::net::IpAddr>().is_err() {
                continue;
            }
            if hops.last().map(|p: &String| p.as_str()) != Some(ip) {
                hops.push(ip.to_string());
            }
        }
    }
    hops
}

fn route_path_hash(hops: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(hops.join(">").as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum RouteDecision {
    /// No usable baseline yet: store silently.
    Baseline,
    Unchanged,
    /// First probe differed but the confirm probe matched the
    /// baseline: transient jitter, keep the baseline.
    Transient,
    /// Confirm probe still differs: alert, new baseline.
    Changed,
}

fn route_decision(prev: Option<&str>, first: &str, confirm: Option<&str>) -> RouteDecision {
    match prev {
        None => RouteDecision::Baseline,
        Some(p) if p == first => RouteDecision::Unchanged,
        Some(p) => match confirm {
            Some(c) if c == p => RouteDecision::Transient,
            Some(_) => RouteDecision::Changed,
            // Unconfirmed difference never alerts; caller keeps the
            // old baseline and retries tomorrow.
            None => RouteDecision::Transient,
        },
    }
}

async fn probe_route_once(state: &AppState, node_id: i64, target: &str) -> Result<Vec<String>, String> {
    let is_ipv6 = target
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false);
    let resp = state
        .ws
        .send_command(
            node_id,
            "Traceroute",
            json!({ "ip": target, "hops": 24, "ipv6": is_ipv6, "allowPrivate": true }),
            Duration::from_secs(25),
        )
        .await
        .map_err(|e| clean_name(&e.to_string(), "探测失败"))?;
    if !resp.success {
        return Err(clean_name(&resp.message, "探测失败"));
    }
    let data = resp.data.unwrap_or_else(|| json!({}));
    let hops = normalize_route_hops(&data);
    if hops.len() < 2 {
        let err = data
            .get("error")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("路径跳点不足，无法比对");
        return Err(clean_name(err, "路径跳点不足，无法比对"));
    }
    Ok(hops)
}

fn load_route_state(state: &AppState) -> serde_json::Map<String, Value> {
    state
        .db
        .get()
        .ok()
        .and_then(|conn| get_config_value(&conn, ROUTE_CHANGE_STATE_KEY))
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save_route_state(state: &AppState, map: &serde_json::Map<String, Value>) {
    if let Ok(conn) = state.db.get() {
        let _ = set_config_value(
            &conn,
            ROUTE_CHANGE_STATE_KEY,
            &Value::Object(map.clone()).to_string(),
        );
    }
}

/// Minute-tick entry: cheap checks inline, probing in a background
/// task (serial traceroutes must not block other evaluators).
fn evaluate_route_change(state: &AppState) {
    if !global_enabled(state, "route_change") {
        return;
    }
    if ROUTE_CHANGE_PROBING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let st = state.clone();
    tokio::spawn(async move {
        route_change_round(&st).await;
        ROUTE_CHANGE_PROBING.store(false, Ordering::SeqCst);
    });
}

async fn route_change_round(state: &AppState) {
    if !global_enabled(state, "route_change") {
        return;
    }
    let now = Utc::now().timestamp_millis();
    let tz = notify_tz(state);
    let today = date_in_tz(now, tz);
    let target = state
        .db
        .get()
        .ok()
        .and_then(|conn| get_config_value(&conn, "notify_route_change_target"))
        .map(|v| v.trim().to_string())
        .filter(|v| valid_route_target(v))
        .unwrap_or_else(|| ROUTE_CHANGE_DEFAULT_TARGET.to_string());
    let nodes = load_nodes(state);
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    let mut map = load_route_state(state);
    // Prune entries for deleted nodes.
    let live: HashSet<String> = nodes.iter().map(|n| n.id.to_string()).collect();
    map.retain(|k, _| live.contains(k));

    let mut probed = 0usize;
    for node in &nodes {
        if !node_event_enabled(&node.notify_events, "route_change") {
            continue;
        }
        let key = node.id.to_string();
        let prev = map
            .get(&key)
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        if prev.get("attemptedDate").and_then(|v| v.as_str()) == Some(today.as_str()) {
            continue;
        }
        if !online.contains(&node.id) {
            // Honest skip, recorded once a day; retried on later
            // ticks today if the node comes back.
            if prev.get("skipDate").and_then(|v| v.as_str()) != Some(today.as_str()) {
                let mut entry = prev.clone();
                entry["skipDate"] = json!(today);
                entry["status"] = json!("skipped_offline");
                entry["updatedAt"] = json!(now);
                map.insert(key, entry);
                save_route_state(state, &map);
            }
            continue;
        }
        if probed >= ROUTE_CHANGE_MAX_PROBES_PER_ROUND {
            break;
        }
        probed += 1;
        let name = clean_name(&node.name, "未命名服务器");
        // A target change invalidates the old baseline.
        let prev_hash = if prev.get("target").and_then(|v| v.as_str()) == Some(target.as_str()) {
            prev.get("hash").and_then(|v| v.as_str()).map(|s| s.to_string())
        } else {
            None
        };
        let prev_hops = prev.get("hops").and_then(|v| v.as_i64()).unwrap_or(0);

        let first = probe_route_once(state, node.id, &target).await;
        let (entry, notice) = match first {
            Err(err) => (
                json!({
                    "hash": prev_hash.clone().unwrap_or_default(),
                    "hops": prev_hops,
                    "target": target,
                    "attemptedDate": today,
                    "status": "failed",
                    "error": err,
                    "updatedAt": now,
                }),
                None,
            ),
            Ok(hops) => {
                let hash = route_path_hash(&hops);
                match route_decision(prev_hash.as_deref(), &hash, None) {
                    RouteDecision::Baseline | RouteDecision::Unchanged => (
                        json!({
                            "hash": hash, "hops": hops.len(), "target": target,
                            "attemptedDate": today, "checkedDate": today,
                            "status": "ok", "error": "", "updatedAt": now,
                        }),
                        None,
                    ),
                    _ => {
                        // Differed: confirm once before alerting.
                        match probe_route_once(state, node.id, &target).await {
                            Ok(confirm_hops) => {
                                let confirm_hash = route_path_hash(&confirm_hops);
                                match route_decision(
                                    prev_hash.as_deref(),
                                    &hash,
                                    Some(&confirm_hash),
                                ) {
                                    RouteDecision::Changed => {
                                        let text = format!(
                                            "🔀 回程线路变化\n服务器: {name}\n探测目标: {target}\n路径: {} 跳 → {} 跳（路径哈希 {} → {}）\n时间: {}",
                                            prev_hops,
                                            confirm_hops.len(),
                                            prev_hash.as_deref().unwrap_or("").chars().take(8).collect::<String>(),
                                            confirm_hash.chars().take(8).collect::<String>(),
                                            fmt_time_tz(now, tz),
                                        );
                                        (
                                            json!({
                                                "hash": confirm_hash, "hops": confirm_hops.len(),
                                                "target": target, "attemptedDate": today,
                                                "checkedDate": today, "status": "changed",
                                                "error": "", "updatedAt": now,
                                            }),
                                            Some(text),
                                        )
                                    }
                                    _ => (
                                        json!({
                                            "hash": prev_hash.clone().unwrap_or_default(),
                                            "hops": prev_hops, "target": target,
                                            "attemptedDate": today, "checkedDate": today,
                                            "status": "ok", "error": "", "updatedAt": now,
                                        }),
                                        None,
                                    ),
                                }
                            }
                            Err(err) => (
                                json!({
                                    "hash": prev_hash.clone().unwrap_or_default(),
                                    "hops": prev_hops, "target": target,
                                    "attemptedDate": today, "status": "unconfirmed",
                                    "error": err, "updatedAt": now,
                                }),
                                None,
                            ),
                        }
                    }
                }
            }
        };
        map.insert(key, entry);
        save_route_state(state, &map);
        if let Some(text) = notice {
            dispatch(state, "route_change", text);
        }
    }
}

// ---------------------------------------------------------------------------
// daily_report: notify_daily_hour (default 9) in the notification
// timezone (`notify_timezone`, default UTC+8 for compatibility;
// `local` = panel host offset). Sent once per day at/after the
// configured hour; the date marker persists across restarts.
// ---------------------------------------------------------------------------

fn parse_daily_hour(raw: Option<&str>) -> u32 {
    raw.and_then(|s| s.trim().parse::<i64>().ok())
        .map(|h| h.clamp(0, 23) as u32)
        .unwrap_or(9)
}

/// Some(date) when the daily report is due: at/after `hour` in
/// `tz` and not yet sent on that date.
fn daily_due_date(
    now_ms: i64,
    hour: u32,
    last_sent_date: Option<&str>,
    tz: chrono::FixedOffset,
) -> Option<String> {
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
    let tz = parse_notify_tz(get_config_value(&conn, "notify_timezone").as_deref());
    let last = get_config_value(&conn, DAILY_MARKER_KEY);
    let Some(date) = daily_due_date(now, hour, last.as_deref(), tz) else {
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
        "📊 每日汇总（{date}）\n服务器: 在线 {online_count}/{total}\n内核错误: {kernel_errors} 个\n近 24 小时流量: 入 {} / 出 {}\n分享订阅: {sub_total} 个（流量/到期预警 {sub_warn} 个）",
        fmt_bytes(traffic_in),
        fmt_bytes(traffic_out),
    );
    if !offline_names.is_empty() {
        text.push_str(&format!("\n离线服务器: {}", offline_names.join("、")));
    }
    text.push_str(&format!("\n时间: {}", fmt_time_tz(now, tz)));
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
    evaluate_firewall_errors(state).await;
    evaluate_kernel_deprecations(state);
    evaluate_node_expiry(state).await;
    evaluate_user_quota(state).await;
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    evaluate_daily_report(state, &online).await;
    evaluate_route_change(state);
    evaluate_inbound_down(state).await;
    evaluate_latency_bad(state).await;
    EVALUATING.store(false, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deprecation_notify_once_per_version() {
        let warnings = r#"[{"feature":"legacy DNS servers","deprecatedIn":"1.12.0","removedIn":"1.14.0","message":"x"}]"#;
        let (fresh, notified) = deprecation_notify_plan(warnings, "", "1.13.0");
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].0, "legacy DNS servers");
        // Same version again: no re-notify (restart-safe).
        let (fresh2, notified2) = deprecation_notify_plan(warnings, &notified, "1.13.0");
        assert!(fresh2.is_empty());
        assert_eq!(notified, notified2);
        // Version change may notify again.
        let (fresh3, _) = deprecation_notify_plan(warnings, &notified, "1.14.0");
        assert_eq!(fresh3.len(), 1);
        // Garbage JSON is empty, never a panic/spam source.
        let (fresh4, _) = deprecation_notify_plan("not json", "also not", "1.14.0");
        assert!(fresh4.is_empty());
    }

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
    fn notify_timezone_parsing() {
        // Default / invalid keep the historical UTC+8.
        assert_eq!(parse_notify_tz(None).local_minus_utc(), 8 * 3600);
        assert_eq!(parse_notify_tz(Some("")).local_minus_utc(), 8 * 3600);
        assert_eq!(parse_notify_tz(Some("Mars/Olympus")).local_minus_utc(), 8 * 3600);
        assert_eq!(parse_notify_tz(Some("Asia/Shanghai")).local_minus_utc(), 8 * 3600);
        assert_eq!(parse_notify_tz(Some("UTC")).local_minus_utc(), 0);
        assert_eq!(parse_notify_tz(Some("UTC+9")).local_minus_utc(), 9 * 3600);
        assert_eq!(parse_notify_tz(Some("UTC-5:30")).local_minus_utc(), -(5 * 3600 + 1800));
        assert_eq!(parse_notify_tz(Some("+08:00")).local_minus_utc(), 8 * 3600);
        assert_eq!(parse_notify_tz(Some("-0500")).local_minus_utc(), -5 * 3600);
        assert_eq!(parse_notify_tz(Some("UTC+99")).local_minus_utc(), 8 * 3600);
        assert_eq!(tz_label(parse_notify_tz(Some("UTC-5:30"))), "UTC-5:30");
        assert_eq!(tz_label(parse_notify_tz(None)), "UTC+8");
        // Daily due honours the configured offset: 01:00Z is 09:00
        // at UTC+8 but 10:00 at UTC+9 (previous date at UTC-5).
        let t = chrono::DateTime::parse_from_rfc3339("2026-12-16T01:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            daily_due_date(t, 9, None, parse_notify_tz(Some("UTC+9"))).as_deref(),
            Some("2026-12-16")
        );
        assert_eq!(daily_due_date(t, 9, None, parse_notify_tz(Some("UTC-5"))).as_deref(), Some("2026-12-15"));
        assert_eq!(date_in_tz(t, parse_notify_tz(Some("UTC-5"))), "2026-12-15");
    }

    #[test]
    fn route_change_path_hash_and_decision() {
        let data = json!({"hops": [
            {"hop": 1, "ip": "10.0.0.1"},
            {"hop": 2, "ip": "*"},
            {"hop": 3, "ip": "59.43.1.1"},
            {"hop": 4, "ip": "59.43.1.1"},
            {"hop": 5, "ip": "223.5.5.5"},
        ]});
        let hops = normalize_route_hops(&data);
        assert_eq!(hops, vec!["10.0.0.1", "59.43.1.1", "223.5.5.5"]);
        let h1 = route_path_hash(&hops);
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, route_path_hash(&hops.clone()));
        let other = route_path_hash(&["10.0.0.1".into(), "202.97.1.1".into(), "223.5.5.5".into()]);
        assert_ne!(h1, other);

        assert_eq!(route_decision(None, &h1, None), RouteDecision::Baseline);
        assert_eq!(route_decision(Some(&h1), &h1, None), RouteDecision::Unchanged);
        // Differed then confirm matched baseline: transient.
        assert_eq!(
            route_decision(Some(&h1), &other, Some(&h1)),
            RouteDecision::Transient
        );
        // Differed and confirm still differs: changed.
        assert_eq!(
            route_decision(Some(&h1), &other, Some(&other)),
            RouteDecision::Changed
        );
        // Unconfirmed never alerts.
        assert_eq!(
            route_decision(Some(&h1), &other, None),
            RouteDecision::Transient
        );

        assert!(valid_route_target("223.5.5.5"));
        assert!(valid_route_target("dns.example.com"));
        assert!(!valid_route_target("-oProxyCommand=x"));
        assert!(!valid_route_target(""));
        assert!(!valid_route_target("a b"));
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
            daily_due_date(nine_am_cst - 60_000, 9, None, default_notify_tz()),
            None,
            "before the configured hour"
        );
        assert_eq!(
            daily_due_date(nine_am_cst, 9, None, default_notify_tz()).as_deref(),
            Some("2026-12-16")
        );
        assert_eq!(
            daily_due_date(nine_am_cst + 3_600_000, 9, Some("2026-12-16"), default_notify_tz()),
            None,
            "already sent today"
        );
        assert_eq!(
            daily_due_date(nine_am_cst + DAY_MS, 9, Some("2026-12-16"), default_notify_tz()).as_deref(),
            Some("2026-12-17")
        );
        // Panel down at the hour: still due later the same day.
        assert_eq!(
            daily_due_date(nine_am_cst + 10 * 3_600_000, 9, Some("2026-12-15"), default_notify_tz()).as_deref(),
            Some("2026-12-16")
        );
    }
}
