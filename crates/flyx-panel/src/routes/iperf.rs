//! Managed one-shot iperf3 bandwidth tests between two agent
//! nodes (route B). The panel orchestrates:
//!
//!   pending -> (firewall temp managed-port sync, source-IP only)
//!           -> IperfServerStart on target (random high port,
//!              --one-off, TTL)         [server_ready]
//!           -> IperfClient on source   [running]
//!           -> done | failed | timeout | cancelled
//!
//! Terminal state is only ever confirmed by the client result (or
//! its explicit failure); cleanup always stops the server and
//! re-syncs the target firewall after marking the task terminal,
//! which reclaims the temporary opening (collect_managed_ports
//! only includes active tasks). Results are history only and never
//! count toward user/node traffic quotas. Admin only; one test
//! per node at a time (source or target busy is refused by name).

use super::helpers::{bool_field, err_code, err_msg, i64_field, ok, str_field, ApiResult};
use super::node::{audit_node_action, is_version_downgrade, normalize_release_version};
use crate::middleware::AuthUser;
use crate::state::AppState;
use axum::{
    extract::{Extension, State},
    Json,
};
use chrono::Utc;
use flyx_common::iperf::{
    iperf3_download_spec, iperf3_pinned_sha256, validate_iperf_target, IperfClientRequest,
    IperfParams, IperfResult, IperfServerRequest, IPERF_PORT_RANGE_END, IPERF_PORT_RANGE_START,
    IPERF_SERVER_MAX_TTL_SECS,
};
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use tokio::time::Duration;
use tracing::warn;

const ACTIVE_STATUSES: [&str; 3] = ["pending", "server_ready", "running"];
/// Runner heartbeat cadence / stale bound. The runner touches
/// `updated_time` every [`HEARTBEAT_INTERVAL`]; an active task
/// whose heartbeat is older than this has no live runner (panel
/// restart / runner death) and is reclaimed. Keying off the
/// heartbeat — not `created_time` — means a legitimate long task
/// (two 200s binary prepares + server-start retries + 260s
/// client can exceed 10 minutes) is never mistaken for a leftover.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const HEARTBEAT_STALE_MS: i64 = 180 * 1000;
/// Absolute cap even with a live heartbeat, sized from the sum
/// of every phase timeout so a legitimate worst case is never
/// reclaimed mid-flight: panel-cache downloads (600s per file,
/// up to 2 archs x 2 nodes when both are download-via-panel
/// with unknown arch = 2400s) + prepare (2 x 200s) + firewall
/// syncs (3 x (15s probe + 30s apply), plus nft-lock waits) +
/// server-start retries (3 x 200s) + client (260s) + stop
/// (15s) ~= 64 minutes. 75 minutes leaves lock/DB margin while
/// still catching a runner stuck despite heartbeating (the
/// heartbeat task is independent of `run_inner`).
const ABSOLUTE_MAX_ACTIVE_MS: i64 = 75 * 60 * 1000;

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn require_admin(auth: &AuthUser) -> Result<(), ApiResult> {
    if auth.role_id != 0 {
        return Err(err_code(403, "仅管理员可进行带宽测试"));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct NodeInfo {
    id: i64,
    name: String,
    version: String,
    external: bool,
    download_via_panel: bool,
    allow_private_targets: bool,
    host_arch: String,
    ips: Vec<IpAddr>,
}

fn parse_ip_literals(raws: &[&str]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for raw in raws {
        for tok in raw.split(|c: char| c == ',' || c == '\n' || c == ';' || c.is_whitespace()) {
            let clean = tok.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

fn load_node(conn: &Connection, node_id: i64) -> Option<NodeInfo> {
    conn.query_row(
        "SELECT id, name, COALESCE(version, ''), COALESCE(forward_mode, 'agent') = 'external',
                COALESCE(download_via_panel, 0), COALESCE(allow_private_targets, 0),
                COALESCE(host_arch, ''), COALESCE(server_ip, ''), COALESCE(server_ip_v4, ''),
                COALESCE(server_ip_v6, ''), COALESCE(extra_ips, '')
         FROM node WHERE id = ?1",
        params![node_id],
        |r| {
            Ok(NodeInfo {
                id: r.get(0)?,
                name: r.get(1)?,
                version: r.get(2)?,
                external: r.get::<_, i64>(3)? != 0,
                download_via_panel: r.get::<_, i64>(4)? != 0,
                allow_private_targets: r.get::<_, i64>(5)? != 0,
                host_arch: r.get(6)?,
                ips: parse_ip_literals(&[
                    &r.get::<_, String>(7)?,
                    &r.get::<_, String>(8)?,
                    &r.get::<_, String>(9)?,
                    &r.get::<_, String>(10)?,
                ]),
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

/// Agent version gate: iperf commands exist only from the panel's
/// own release line onward. Older/unknown agents are refused with
/// an explicit upgrade instruction instead of an unknown-command
/// failure mid-test.
fn agent_version_gate(node: &NodeInfo, panel_version: &str) -> Result<(), String> {
    let Some(agent) = normalize_release_version(&node.version) else {
        return Err(format!(
            "服务器「{}」agent 版本未知（{}），无法确认支持带宽测试，请先升级 agent 到 v{}",
            node.name,
            if node.version.trim().is_empty() { "未上报" } else { node.version.trim() },
            panel_version.trim().trim_start_matches('v')
        ));
    };
    let Some(panel) = normalize_release_version(panel_version) else {
        return Ok(());
    };
    if is_version_downgrade(&agent, &panel) {
        return Err(format!(
            "服务器「{}」agent v{agent} 过旧，不支持带宽测试，请先升级 agent 到 v{panel}",
            node.name
        ));
    }
    Ok(())
}

async fn node_eligibility(state: &AppState, node: &NodeInfo) -> Option<String> {
    if node.external {
        return Some(format!("服务器「{}」是外部/引用节点，没有 agent，不能进行带宽测试", node.name));
    }
    if let Err(reason) = agent_version_gate(node, &state.cfg.version) {
        return Some(reason);
    }
    if !state.ws.is_node_online(node.id).await {
        return Some(format!("服务器「{}」当前离线", node.name));
    }
    None
}

/// Pick the target address for the requested stack. `auto`
/// prefers IPv4 only when BOTH ends have it, else IPv6 when both
/// have it — picking a target family the source cannot originate
/// from would strand the test (and whitelist the wrong family).
/// Explicit ipv4/ipv6 picks that family on the target; the source
/// whitelist check then refuses if the source lacks it.
fn choose_target_host(
    source_ips: &[IpAddr],
    target_ips: &[IpAddr],
    ip_version: &str,
) -> Option<IpAddr> {
    let first = |ips: &[IpAddr], v6: bool| {
        ips.iter().find(|ip| ip.is_ipv6() == v6).copied()
    };
    match ip_version {
        "ipv4" => first(target_ips, false),
        "ipv6" => first(target_ips, true),
        _ => {
            if first(source_ips, false).is_some() && first(target_ips, false).is_some() {
                first(target_ips, false)
            } else if first(source_ips, true).is_some() && first(target_ips, true).is_some() {
                first(target_ips, true)
            } else {
                None
            }
        }
    }
}

/// Source whitelist for the temporary firewall opening: only the
/// chosen target family (the other family's addresses can never
/// be the test egress for this literal and would widen the rule),
/// deduplicated, order-stable.
fn whitelist_for_family(source_ips: &[IpAddr], target_ip: IpAddr) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ip in source_ips {
        if ip.is_ipv6() == target_ip.is_ipv6() && !out.contains(&ip.to_string()) {
            out.push(ip.to_string());
        }
    }
    out
}

/// Is this active task a leftover with no live runner?
/// Heartbeat first: a fresh heartbeat means a live runner and is
/// stale only past the absolute cap (sized above the sum of all
/// phase timeouts, so legitimate panel-cache downloads /
/// prepares / retries / client are never reclaimed). Rows
/// without a heartbeat (pre-heartbeat build) fall back to
/// per-status age bounds from creation.
fn is_stale_task(status: &str, created_time: i64, updated_time: Option<i64>, now: i64) -> bool {
    if !ACTIVE_STATUSES.contains(&status) {
        return false;
    }
    if now - created_time > ABSOLUTE_MAX_ACTIVE_MS {
        return true;
    }
    match updated_time {
        Some(updated) => now - updated > HEARTBEAT_STALE_MS,
        None => {
            let bound_ms = match status {
                // Legacy rows only (no heartbeat column value):
                // startup reconcile already fails every persisted
                // active task, so this only bounds rows a
                // pre-heartbeat build left in a live panel.
                "pending" => 15 * 60 * 1000,
                // Server up, client dispatch is immediate.
                "server_ready" => 3 * 60 * 1000,
                // Client command timeout is 260s.
                _ => 6 * 60 * 1000,
            };
            now - created_time > bound_ms
        }
    }
}

/// Synchronously mark the given active tasks failed; returns
/// (task_id, target_id) for rows actually transitioned.
fn mark_active_tasks_failed(
    state: &AppState,
    task_ids: &[i64],
    error: &str,
) -> Vec<(i64, i64)> {
    let mut targets: Vec<(i64, i64)> = Vec::new();
    if let Ok(conn) = state.db.get() {
        for &task_id in task_ids {
            let target_id: Option<i64> = conn
                .query_row(
                    "SELECT target_node_id FROM iperf_task WHERE id = ?1",
                    params![task_id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()
                .ok()
                .flatten();
            let changed = conn
                .execute(
                    "UPDATE iperf_task SET status = 'failed', error = ?1,
                        finished_time = ?2, updated_time = ?2
                     WHERE id = ?3 AND status IN ('pending', 'server_ready', 'running')",
                    params![error, now_ms(), task_id],
                )
                .unwrap_or(0);
            if changed == 1 {
                if let Some(target_id) = target_id {
                    targets.push((task_id, target_id));
                }
            }
        }
    }
    targets
}

/// Append a reclaim outcome note to a terminal task's error
/// text (deduped, capped like the other task text fields).
fn append_task_error_note(state: &AppState, task_id: i64, note: &str) {
    if let Ok(conn) = state.db.get() {
        let existing: String = conn
            .query_row(
                "SELECT error FROM iperf_task WHERE id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .unwrap_or_default();
        if existing.contains(note) {
            return;
        }
        let merged = if existing.trim().is_empty() {
            note.to_string()
        } else {
            format!("{existing}；{note}")
        };
        let _ = conn.execute(
            "UPDATE iperf_task SET error = ?1 WHERE id = ?2",
            params![merged.chars().take(1024).collect::<String>(), task_id],
        );
    }
}

/// Reclaim transitioned tasks' temporary firewall openings (stop
/// server best-effort, then firewall sync — collect no longer
/// includes terminal tasks). The sync outcome is never
/// swallowed: a skipped/failed sync leaves the opening on the
/// agent until the next successful sync, and the task text says
/// exactly that instead of claiming the opening was reclaimed.
async fn reclaim_task_openings(state: &AppState, targets: &[(i64, i64)]) {
    for &(task_id, target_id) in targets {
        let stop_note = match state
            .ws
            .send_command(
                target_id,
                "IperfServerStop",
                json!({ "taskId": task_id }),
                Duration::from_secs(15),
            )
            .await
        {
            Ok(resp) if resp.success => None,
            Ok(resp) => Some(format!(
                "停止一次性 server 指令未被确认（{}），server 将在空闲/时长上限内自行退出",
                resp.message
            )),
            Err(e) => Some(format!(
                "停止一次性 server 指令未送达（{e}），server 将在空闲/时长上限内自行退出"
            )),
        };
        let reclaim_note = match super::firewall::sync_node_firewall_if_confirmed(
            state, target_id,
        )
        .await
        {
            Ok(super::firewall::FirewallSyncOutcome::Applied) => {
                "目标机临时防火墙放行已回收".to_string()
            }
            Ok(super::firewall::FirewallSyncOutcome::Skipped(reason)) => {
                warn!(
                    task_id,
                    target_id,
                    %reason,
                    "iperf stale/startup reclaim sync skipped"
                );
                format!(
                    "临时防火墙放行回收同步被跳过（{reason}），未回收，将在目标机下次防火墙同步时回收"
                )
            }
            Err(e) => {
                warn!(
                    task_id,
                    target_id,
                    %e,
                    "iperf stale/startup reclaim sync failed"
                );
                format!(
                    "临时防火墙放行回收同步失败（{e}），未回收，将在目标机下次防火墙同步时回收"
                )
            }
        };
        append_task_error_note(state, task_id, &reclaim_note);
        if let Some(note) = stop_note {
            append_task_error_note(state, task_id, &note);
        }
    }
}

/// Reclaim active tasks whose runner is gone (heartbeat stale).
/// Called before busy checks / list reads; panel startup uses
/// [`reconcile_iperf_on_startup`] instead, which needs no waiting.
async fn reconcile_stale_tasks(state: &AppState) {
    let now = now_ms();
    let stale: Vec<i64> = {
        let Ok(conn) = state.db.get() else { return };
        let mut ids = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, status, created_time, updated_time FROM iperf_task
             WHERE status IN ('pending', 'server_ready', 'running')",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ))
            }) {
                for (id, status, created, updated) in rows.flatten() {
                    if is_stale_task(&status, created, updated, now) {
                        ids.push(id);
                    }
                }
            }
        }
        ids
    };
    if !stale.is_empty() {
        let targets = mark_active_tasks_failed(
            state,
            &stale,
            "任务心跳超时未完成（面板可能已重启），已标记失败",
        );
        reclaim_task_openings(state, &targets).await;
    }
}

/// Panel startup: every persisted active task is a leftover (its
/// runner lived in the previous process). Mark them failed
/// synchronously and reclaim firewall openings in the background
/// instead of waiting for the first meta/list/create call.
pub fn reconcile_iperf_on_startup(state: &AppState) {
    let active: Vec<i64> = {
        let Ok(conn) = state.db.get() else { return };
        let ids = conn
            .prepare(
                "SELECT id FROM iperf_task
                 WHERE status IN ('pending', 'server_ready', 'running') ORDER BY id ASC",
            )
            .and_then(|mut stmt| {
                stmt.query_map([], |r| r.get::<_, i64>(0))
                    .map(|rows| rows.flatten().collect::<Vec<i64>>())
            })
            .unwrap_or_default();
        ids
    };
    if active.is_empty() {
        return;
    }
    // Mark failed synchronously (before serving) so busy checks
    // never see a ghost task; stop/sync reclaim follows async.
    let targets = mark_active_tasks_failed(
        state,
        &active,
        "面板重启时任务未完成，已标记失败",
    );
    if targets.is_empty() {
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let state = state.clone();
        handle.spawn(async move {
            reclaim_task_openings(&state, &targets).await;
        });
    } else {
        // No runtime to reclaim on: say so on the task instead
        // of leaving the opening's fate unstated.
        for &(task_id, _) in &targets {
            append_task_error_note(
                state,
                task_id,
                "临时防火墙放行未回收（无可用运行时执行回收同步），将在目标机下次防火墙同步时回收",
            );
        }
    }
}

/// The active task (if any) involving either node, for the busy
/// refusal. Returns (task_id, busy_node_name, role).
fn busy_task(
    conn: &Connection,
    source_id: i64,
    target_id: i64,
) -> Option<(i64, String, &'static str)> {
    conn.query_row(
        "SELECT id, source_node_id, source_name, target_node_id, target_name FROM iperf_task
         WHERE status IN ('pending', 'server_ready', 'running')
           AND (source_node_id IN (?1, ?2) OR target_node_id IN (?1, ?2))
         ORDER BY id ASC LIMIT 1",
        params![source_id, target_id],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
            ))
        },
    )
    .optional()
    .ok()
    .flatten()
    .map(|(id, src_id, src_name, tgt_id, tgt_name)| {
        if src_id == source_id || src_id == target_id {
            (id, src_name, "源")
        } else {
            let _ = tgt_id;
            (id, tgt_name, "目标")
        }
    })
}

/// Random high port avoiding the target's known inbound/forward/
/// mux ports and other active tasks' ports. A bind race is still
/// possible (unknown local service); the runner retries with a
/// fresh port when the agent reports the port taken.
fn allocate_port(conn: &Connection, target_id: i64) -> u16 {
    let mut used: HashSet<i64> = HashSet::new();
    for sql in [
        "SELECT port FROM node_inbound WHERE node_id = ?1",
        "SELECT port FROM forward_port WHERE node_id = ?1",
        "SELECT port FROM node_port_mux WHERE node_id = ?1",
        "SELECT port FROM iperf_task WHERE status IN ('pending', 'server_ready', 'running')",
    ] {
        let bind: &[&dyn rusqlite::ToSql] = if sql.contains("?1") {
            &[&target_id]
        } else {
            &[]
        };
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(rows) = stmt.query_map(bind, |r| r.get::<_, i64>(0)) {
                used.extend(rows.flatten());
            }
        }
    }
    let mut rng = rand::thread_rng();
    for _ in 0..64 {
        let port = rng.gen_range(IPERF_PORT_RANGE_START..=IPERF_PORT_RANGE_END);
        if !used.contains(&(port as i64)) {
            return port;
        }
    }
    IPERF_PORT_RANGE_START
}

fn task_json(conn: &Connection, task_id: i64) -> Option<Value> {
    conn.query_row(
        "SELECT id, source_node_id, target_node_id, source_name, target_name, direction,
                protocol, duration_secs, parallel, udp_bandwidth_mbps, ip_version, target_host,
                port, status, error, warning, sent_mbps, received_mbps, sent_bytes,
                received_bytes, retransmits, jitter_ms, lost_percent, lost_packets, packets,
                cancel_requested, created_by_name, created_time, started_time, finished_time,
                COALESCE(confirm_unprotected, 0)
         FROM iperf_task WHERE id = ?1",
        params![task_id],
        |r| {
            let direction: String = r.get(5)?;
            let sent_mbps: Option<f64> = r.get(16)?;
            let received_mbps: Option<f64> = r.get(17)?;
            // Headline up/down for the tested direction: receiver
            // goodput. The other direction was not tested.
            let (up_mbps, down_mbps) = match direction.as_str() {
                "download" => (None, received_mbps),
                _ => (received_mbps, None),
            };
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "sourceNodeId": r.get::<_, i64>(1)?,
                "targetNodeId": r.get::<_, i64>(2)?,
                "sourceName": r.get::<_, String>(3)?,
                "targetName": r.get::<_, String>(4)?,
                "direction": direction,
                "protocol": r.get::<_, String>(6)?,
                "durationSecs": r.get::<_, i64>(7)?,
                "parallel": r.get::<_, i64>(8)?,
                "udpBandwidthMbps": r.get::<_, i64>(9)?,
                "ipVersion": r.get::<_, String>(10)?,
                "targetHost": r.get::<_, String>(11)?,
                "port": r.get::<_, i64>(12)?,
                "status": r.get::<_, String>(13)?,
                "error": r.get::<_, String>(14)?,
                "warning": r.get::<_, String>(15)?,
                "sentMbps": sent_mbps,
                "receivedMbps": received_mbps,
                "upMbps": up_mbps,
                "downMbps": down_mbps,
                "sentBytes": r.get::<_, Option<i64>>(18)?,
                "receivedBytes": r.get::<_, Option<i64>>(19)?,
                "retransmits": r.get::<_, Option<i64>>(20)?,
                "jitterMs": r.get::<_, Option<f64>>(21)?,
                "lostPercent": r.get::<_, Option<f64>>(22)?,
                "lostPackets": r.get::<_, Option<i64>>(23)?,
                "packets": r.get::<_, Option<i64>>(24)?,
                "cancelRequested": r.get::<_, i64>(25)? != 0,
                "createdByName": r.get::<_, String>(26)?,
                "createdTime": r.get::<_, i64>(27)?,
                "startedTime": r.get::<_, Option<i64>>(28)?,
                "finishedTime": r.get::<_, Option<i64>>(29)?,
                "confirmUnprotected": r.get::<_, i64>(30)? != 0,
            }))
        },
    )
    .optional()
    .ok()
    .flatten()
}

fn set_task_status(state: &AppState, task_id: i64, status: &str) {
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE iperf_task SET status = ?1, updated_time = ?2
             WHERE id = ?3 AND status IN ('pending', 'server_ready', 'running')",
            params![status, now_ms(), task_id],
        );
    }
}

/// Runner heartbeat: touch `updated_time` while the task runs so
/// stale回收 (and the firewall collect freshness bound) can tell
/// a legitimate long prepare/client phase from a dead runner.
async fn heartbeat_task(state: AppState, task_id: i64) {
    loop {
        tokio::time::sleep(HEARTBEAT_INTERVAL).await;
        let alive = state.db.get().ok().is_some_and(|conn| {
            conn.execute(
                "UPDATE iperf_task SET updated_time = ?1
                 WHERE id = ?2 AND status IN ('pending', 'server_ready', 'running')",
                params![now_ms(), task_id],
            )
            .map(|n| n == 1)
            .unwrap_or(false)
        });
        if !alive {
            break;
        }
    }
}

fn append_task_warning(state: &AppState, task_id: i64, warning: &str) {
    if warning.trim().is_empty() {
        return;
    }
    if let Ok(conn) = state.db.get() {
        let existing: String = conn
            .query_row(
                "SELECT warning FROM iperf_task WHERE id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .unwrap_or_default();
        let merged = if existing.trim().is_empty() {
            warning.to_string()
        } else if existing.contains(warning) {
            existing
        } else {
            format!("{existing}；{warning}")
        };
        let _ = conn.execute(
            "UPDATE iperf_task SET warning = ?1 WHERE id = ?2",
            params![merged.chars().take(1024).collect::<String>(), task_id],
        );
    }
}

fn task_cancel_requested(state: &AppState, task_id: i64) -> bool {
    state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT cancel_requested FROM iperf_task WHERE id = ?1",
                params![task_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
        })
        .is_some_and(|v| v != 0)
}

/// Whether the target's host firewall will actually restrict the
/// temporary port to the source IPs.
enum FirewallProtection {
    /// Enabled + confirmed + drop policy: sync applies the
    /// source-restricted opening; a sync failure must fail the
    /// task before the server starts.
    Protected,
    /// Not restricting (disabled / unconfirmed / accept policy):
    /// the test may proceed, but the random one-shot port is
    /// reachable from anywhere during its short window.
    Unprotected(String),
    /// Interactive firewall change awaiting confirmation: the
    /// background sync would skip, so the opening would silently
    /// not apply. Refuse until the admin confirms/rolls back.
    Blocked(String),
}

fn firewall_protection(state: &AppState, target_id: i64) -> FirewallProtection {
    let Ok(conn) = state.db.get() else {
        return FirewallProtection::Unprotected("无法读取目标机防火墙状态".into());
    };
    let row: Option<(i64, i64, String, String, i64)> = conn
        .query_row(
            "SELECT enabled, confirmed, config_json, COALESCE(pending_config_json, ''),
                    COALESCE(pending_expires_at, 0)
             FROM node_firewall WHERE node_id = ?1",
            params![target_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((enabled, confirmed, cfg_json, pending_json, pending_expires)) = row else {
        return FirewallProtection::Unprotected(
            "目标机未启用 FLYX 宿主防火墙，测试端口在一次性窗口内（随机高端口、单客户端、≤60 秒）对公网开放"
                .into(),
        );
    };
    let pending_live = !pending_json.trim().is_empty()
        && !(pending_expires > 0 && now_ms() > pending_expires + 5_000);
    if pending_live {
        return FirewallProtection::Blocked(
            "目标机有待确认的防火墙变更，请先在防火墙页确认或回滚后再进行带宽测试".into(),
        );
    }
    let cfg: flyx_common::firewall::FirewallConfig =
        serde_json::from_str(&cfg_json).unwrap_or_default();
    if enabled == 0 || !cfg.enabled {
        return FirewallProtection::Unprotected(
            "目标机 FLYX 宿主防火墙未启用，测试端口在一次性窗口内（随机高端口、单客户端、≤60 秒）对公网开放"
                .into(),
        );
    }
    if confirmed == 0 {
        return FirewallProtection::Unprotected(
            "目标机防火墙配置未经确认，后台同步不会下发临时放行规则，测试端口在一次性窗口内对公网开放；建议先在防火墙页应用并确认"
                .into(),
        );
    }
    if cfg.input_policy != "drop" {
        return FirewallProtection::Unprotected(
            "目标机防火墙入站默认策略为 accept，临时规则无法限制来源，测试端口在一次性窗口内对公网开放"
                .into(),
        );
    }
    FirewallProtection::Protected
}

/// Gate one protection assessment against the confirmation
/// persisted on the task row. The create-time check alone is
/// not enough: the target firewall can become unprotected
/// (disabled / unconfirmed / accept) between create and server
/// start — including during the long prepare phase — and the
/// admin never confirmed THAT exposure.
fn check_protection(
    state: &AppState,
    target_id: i64,
    confirm_unprotected: bool,
) -> Result<FirewallProtection, String> {
    match firewall_protection(state, target_id) {
        FirewallProtection::Blocked(reason) => Err(reason),
        FirewallProtection::Unprotected(warning) if !confirm_unprotected => Err(format!(
            "目标机防火墙在任务创建后变为未保护状态，且发起时未确认未保护暴露，未启动测试 server：{warning}"
        )),
        other => Ok(other),
    }
}

/// Assess protection, sync the temporary opening, and report
/// whether the opening actually landed on the agent. Under a
/// Protected assessment a skipped sync (state flipped between
/// assessment and sync: unconfirmed / pending / offline) is a
/// failure, never a silent proceed — the server would listen
/// without the source-restricted opening the admin was promised.
/// Under a confirmed-Unprotected assessment a skip/error only
/// warns (connectivity does not depend on the opening).
async fn ensure_firewall_opening(
    state: &AppState,
    task_id: i64,
    target_id: i64,
    confirm_unprotected: bool,
) -> Result<bool, String> {
    let protection = check_protection(state, target_id, confirm_unprotected)?;
    let protected = matches!(protection, FirewallProtection::Protected);
    if let FirewallProtection::Unprotected(warning) = &protection {
        append_task_warning(state, task_id, warning);
    }
    match super::firewall::sync_node_firewall_if_confirmed(state, target_id).await {
        Ok(super::firewall::FirewallSyncOutcome::Applied) => Ok(true),
        Ok(super::firewall::FirewallSyncOutcome::Skipped(reason)) => {
            if protected {
                Err(format!(
                    "目标机防火墙临时放行同步被跳过（{reason}），未启动测试 server"
                ))
            } else {
                append_task_warning(
                    state,
                    task_id,
                    &format!("目标机防火墙同步跳过（{reason}，不影响本次测试连通性判断）"),
                );
                Ok(false)
            }
        }
        Err(e) => {
            if protected {
                Err(format!(
                    "目标机防火墙临时放行同步失败，未启动测试 server: {e}"
                ))
            } else {
                append_task_warning(
                    state,
                    task_id,
                    &format!("目标机防火墙同步失败（不影响本次测试连通性判断）: {e}"),
                );
                Ok(false)
            }
        }
    }
}

/// Download spec for one node, with panel-cache tokens filled for
/// `download_via_panel` nodes (file cached + hash-verified on the
/// panel first; the agent still verifies the compiled-in pin).
async fn download_spec_for_node(
    state: &AppState,
    node: &NodeInfo,
) -> Result<flyx_common::protocol::KernelDownload, String> {
    let mut spec = iperf3_download_spec(&state.cfg.version);
    if !node.download_via_panel {
        return Ok(spec);
    }
    let archs: Vec<&str> = match node.host_arch.trim() {
        "x86_64" | "amd64" => vec!["amd64"],
        "aarch64" | "arm64" => vec!["arm64"],
        _ => vec!["amd64", "arm64"],
    };
    let now = Utc::now().timestamp();
    for arch in archs {
        let sha = iperf3_pinned_sha256(arch).unwrap_or_default();
        let url = spec.url.replace("{ARCH}", arch);
        crate::kernel_cache::ensure_kernel_file_cached(state, &url, sha)
            .await
            .map_err(|e| {
                format!(
                    "面板缓存 iperf3 产物失败（服务器「{}」架构 {arch}），未下发测试指令: {e}",
                    node.name
                )
            })?;
        let token = crate::kernel_cache::issue_kernel_file_token(
            &state.jwt_secret,
            node.id,
            sha,
            now,
        );
        spec.panel_tokens.insert(arch.to_string(), token);
    }
    Ok(spec)
}

enum Outcome {
    Done(IperfResult),
    Failed(String),
    Timeout(String),
    Cancelled,
}

async fn run_inner(state: &AppState, task_id: i64) -> Outcome {
    // Load the task + nodes.
    let (source_id, target_id, mut params, target_host, source_ips, mut port, confirm_unprotected) = {
        let Ok(conn) = state.db.get() else {
            return Outcome::Failed("面板数据库不可用".into());
        };
        let row = conn
            .query_row(
                "SELECT source_node_id, target_node_id, direction, protocol, duration_secs,
                        parallel, udp_bandwidth_mbps, ip_version, target_host, source_ips, port,
                        COALESCE(confirm_unprotected, 0)
                 FROM iperf_task WHERE id = ?1",
                params![task_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        IperfParams {
                            direction: r.get(2)?,
                            protocol: r.get(3)?,
                            duration_secs: r.get::<_, i64>(4)? as u32,
                            parallel: r.get::<_, i64>(5)? as u32,
                            udp_bandwidth_mbps: r.get::<_, i64>(6)? as u32,
                            ip_version: r.get(7)?,
                        },
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, i64>(10)? as u16,
                        r.get::<_, i64>(11)? != 0,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let Some((s, t, p, host, ips_json, port, confirm_unprotected)) = row else {
            return Outcome::Failed("带宽测试任务不存在".into());
        };
        let ips: Vec<String> = serde_json::from_str(&ips_json).unwrap_or_default();
        (s, t, p, host, ips, port, confirm_unprotected)
    };
    // Bind/connect exactly the chosen literal's family: `auto`
    // must not widen the one-shot server to dual-stack when the
    // client connects to one specific address.
    params.ip_version = if target_host.contains(':') {
        "ipv6".into()
    } else {
        "ipv4".into()
    };
    let (source, target) = {
        let Ok(conn) = state.db.get() else {
            return Outcome::Failed("面板数据库不可用".into());
        };
        match (load_node(&conn, source_id), load_node(&conn, target_id)) {
            (Some(s), Some(t)) => (s, t),
            _ => return Outcome::Failed("源/目标服务器已被删除".into()),
        }
    };
    if task_cancel_requested(state, task_id) {
        return Outcome::Cancelled;
    }
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE iperf_task SET started_time = ?1 WHERE id = ?2",
            params![now_ms(), task_id],
        );
    }

    // 1. Firewall protection assessment (no opening yet), gated
    //    on the confirmation persisted at create: a target that
    //    became unprotected after create fails here instead of
    //    exposing the one-shot port unconfirmed.
    match check_protection(state, target_id, confirm_unprotected) {
        Ok(FirewallProtection::Unprotected(warning)) => {
            append_task_warning(state, task_id, &warning)
        }
        Ok(FirewallProtection::Protected) => {}
        Ok(FirewallProtection::Blocked(reason)) => return Outcome::Failed(reason),
        Err(reason) => return Outcome::Failed(reason),
    }

    // 2. Download specs (panel-cache tokens for restricted
    //    nodes), then pre-warm the pinned binary on BOTH agents:
    //    a slow first download must not eat into the one-shot
    //    server's exposure window or TTL.
    let target_spec = match download_spec_for_node(state, &target).await {
        Ok(s) => s,
        Err(e) => return Outcome::Failed(e),
    };
    let source_spec = match download_spec_for_node(state, &source).await {
        Ok(s) => s,
        Err(e) => return Outcome::Failed(e),
    };
    for (node, spec) in [(&target, &target_spec), (&source, &source_spec)] {
        let req = flyx_common::iperf::IperfPrepareRequest {
            download: spec.clone(),
        };
        let payload = match serde_json::to_value(&req) {
            Ok(v) => v,
            Err(e) => return Outcome::Failed(format!("序列化 iperf prepare 请求失败: {e}")),
        };
        match state
            .ws
            .send_command(node.id, "IperfPrepare", payload, Duration::from_secs(200))
            .await
        {
            Ok(resp) if resp.success => {}
            Ok(resp) => {
                return Outcome::Failed(format!(
                    "服务器「{}」准备 iperf3 二进制失败: {}",
                    node.name, resp.message
                ))
            }
            Err(e) => {
                return Outcome::Failed(format!(
                    "服务器「{}」准备 iperf3 二进制失败: {e}",
                    node.name
                ))
            }
        }
    }
    if task_cancel_requested(state, task_id) {
        return Outcome::Cancelled;
    }

    // 3. Temporary firewall opening (source IPs only) BEFORE the
    //    server listens, as late as possible. Protection is
    //    re-assessed here (prepare can take minutes; the firewall
    //    may have been disabled/unconfirmed meanwhile) and a
    //    skipped sync under Protected fails the task.
    let mut opening_applied =
        match ensure_firewall_opening(state, task_id, target_id, confirm_unprotected).await {
            Ok(applied) => applied,
            Err(reason) => return Outcome::Failed(reason),
        };
    if task_cancel_requested(state, task_id) {
        return Outcome::Cancelled;
    }

    // 4. One-shot server on the target, retrying a fresh random
    //    port when the allocated one is taken locally.
    let ttl_secs = (params.duration_secs + 20).min(IPERF_SERVER_MAX_TTL_SECS);
    let mut server_started = false;
    let mut last_server_error = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            port = {
                let Ok(conn) = state.db.get() else {
                    return Outcome::Failed("面板数据库不可用".into());
                };
                let p = allocate_port(&conn, target_id);
                let _ = conn.execute(
                    "UPDATE iperf_task SET port = ?1 WHERE id = ?2",
                    params![p as i64, task_id],
                );
                p
            };
            // Re-sync so the opening follows the new port (and
            // the old port's opening is reclaimed), re-gating
            // protection for the new attempt.
            opening_applied = match ensure_firewall_opening(
                state,
                task_id,
                target_id,
                confirm_unprotected,
            )
            .await
            {
                Ok(applied) => applied,
                Err(reason) => return Outcome::Failed(reason),
            };
        }
        // Final recheck immediately before the server listens:
        // protection may have flipped since the opening sync.
        // Became unprotected without confirmation (or blocked)
        // -> fail before start; became Protected while the
        // opening never landed -> sync now and require it.
        match check_protection(state, target_id, confirm_unprotected) {
            Ok(FirewallProtection::Protected) if !opening_applied => {
                opening_applied = match ensure_firewall_opening(
                    state,
                    task_id,
                    target_id,
                    confirm_unprotected,
                )
                .await
                {
                    Ok(applied) => applied,
                    Err(reason) => return Outcome::Failed(reason),
                };
                match check_protection(state, target_id, confirm_unprotected) {
                    Ok(FirewallProtection::Unprotected(warning)) => {
                        append_task_warning(state, task_id, &warning)
                    }
                    Ok(_) => {}
                    Err(reason) => return Outcome::Failed(reason),
                }
            }
            Ok(FirewallProtection::Unprotected(warning)) => {
                append_task_warning(state, task_id, &warning)
            }
            Ok(_) => {}
            Err(reason) => return Outcome::Failed(reason),
        }
        let req = IperfServerRequest {
            task_id,
            port,
            ttl_secs,
            ip_version: params.ip_version.clone(),
            expected_source_ips: source_ips.clone(),
            max_duration_secs: params.server_max_duration_secs(),
            max_bitrate_mbps: params.server_bitrate_limit_mbps(),
            download: target_spec.clone(),
        };
        let payload = match serde_json::to_value(&req) {
            Ok(v) => v,
            Err(e) => return Outcome::Failed(format!("序列化 iperf server 请求失败: {e}")),
        };
        match state
            .ws
            .send_command(target_id, "IperfServerStart", payload, Duration::from_secs(200))
            .await
        {
            Ok(resp) if resp.success => {
                server_started = true;
                break;
            }
            Ok(resp) => {
                last_server_error = resp.message;
                if last_server_error.contains("端口可能被占用")
                    || last_server_error.contains("Address in use")
                {
                    continue;
                }
                break;
            }
            Err(e) => {
                last_server_error = e.to_string();
                break;
            }
        }
    }
    if !server_started {
        if task_cancel_requested(state, task_id) {
            return Outcome::Cancelled;
        }
        return Outcome::Failed(format!("目标机 iperf server 启动失败: {last_server_error}"));
    }
    set_task_status(state, task_id, "server_ready");
    if task_cancel_requested(state, task_id) {
        return Outcome::Cancelled;
    }

    // 5. Client on the source; its result confirms the terminal
    //    state.
    set_task_status(state, task_id, "running");
    let req = IperfClientRequest {
        task_id,
        target_host: target_host.clone(),
        target_port: port,
        params: params.clone(),
        allow_private: source.allow_private_targets,
        download: source_spec,
    };
    let payload = match serde_json::to_value(&req) {
        Ok(v) => v,
        Err(e) => return Outcome::Failed(format!("序列化 iperf client 请求失败: {e}")),
    };
    match state
        .ws
        .send_command(source_id, "IperfClient", payload, Duration::from_secs(260))
        .await
    {
        Ok(resp) if resp.success => {
            match resp
                .data
                .and_then(|d| serde_json::from_value::<IperfResult>(d).ok())
            {
                Some(result) => Outcome::Done(result),
                None => Outcome::Failed("源服务器返回的 iperf 结果无法解析".into()),
            }
        }
        Ok(resp) => {
            if task_cancel_requested(state, task_id) {
                Outcome::Cancelled
            } else if resp.message.contains("超时") {
                Outcome::Timeout(resp.message)
            } else {
                Outcome::Failed(resp.message)
            }
        }
        Err(e) => {
            if task_cancel_requested(state, task_id) {
                Outcome::Cancelled
            } else if e.to_string().contains("超时") {
                Outcome::Timeout(format!("等待源服务器 iperf 结果超时: {e}"))
            } else {
                Outcome::Failed(format!("源服务器 iperf client 执行失败: {e}"))
            }
        }
    }
}

/// Runner: execute, then ALWAYS stop the server and reclaim the
/// temporary firewall opening (terminal status first, so the
/// collect no longer includes the task, then sync).
async fn run_task(state: AppState, task_id: i64) {
    let heartbeat = tokio::spawn(heartbeat_task(state.clone(), task_id));
    let outcome = run_inner(&state, task_id).await;
    heartbeat.abort();
    let target_id: Option<i64> = state.db.get().ok().and_then(|conn| {
        conn.query_row(
            "SELECT target_node_id FROM iperf_task WHERE id = ?1",
            params![task_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten()
    });
    // Stop the one-shot server first (best effort; its TTL and
    // one-off exit are the backstops).
    if let Some(target_id) = target_id {
        let _ = state
            .ws
            .send_command(
                target_id,
                "IperfServerStop",
                json!({ "taskId": task_id }),
                Duration::from_secs(15),
            )
            .await;
    }
    if let Ok(conn) = state.db.get() {
        let now = now_ms();
        match &outcome {
            Outcome::Done(result) => {
                let _ = conn.execute(
                    "UPDATE iperf_task SET status = 'done', error = '',
                        sent_mbps = ?1, received_mbps = ?2, sent_bytes = ?3,
                        received_bytes = ?4, retransmits = ?5, jitter_ms = ?6,
                        lost_percent = ?7, lost_packets = ?8, packets = ?9,
                        finished_time = ?10, updated_time = ?10
                     WHERE id = ?11 AND status IN ('pending', 'server_ready', 'running')",
                    params![
                        result.sent_mbps,
                        result.received_mbps,
                        result.sent_bytes as i64,
                        result.received_bytes as i64,
                        result.retransmits.map(|v| v as i64),
                        result.jitter_ms,
                        result.lost_percent,
                        result.lost_packets.map(|v| v as i64),
                        result.packets.map(|v| v as i64),
                        now,
                        task_id
                    ],
                );
            }
            Outcome::Failed(error) => {
                let _ = conn.execute(
                    "UPDATE iperf_task SET status = 'failed', error = ?1, finished_time = ?2, updated_time = ?2
                     WHERE id = ?3 AND status IN ('pending', 'server_ready', 'running')",
                    params![error.chars().take(1024).collect::<String>(), now, task_id],
                );
            }
            Outcome::Timeout(error) => {
                let _ = conn.execute(
                    "UPDATE iperf_task SET status = 'timeout', error = ?1, finished_time = ?2, updated_time = ?2
                     WHERE id = ?3 AND status IN ('pending', 'server_ready', 'running')",
                    params![error.chars().take(1024).collect::<String>(), now, task_id],
                );
            }
            Outcome::Cancelled => {
                let _ = conn.execute(
                    "UPDATE iperf_task SET status = 'cancelled',
                        error = '管理员取消了本次带宽测试', finished_time = ?1, updated_time = ?1
                     WHERE id = ?2 AND status IN ('pending', 'server_ready', 'running')",
                    params![now, task_id],
                );
            }
        }
    }
    // Reclaim the temporary firewall opening now that the task is
    // terminal (collect excludes it). A sync failure leaves the
    // rule until the next successful sync / freshness expiry;
    // surface that on the task instead of hiding it.
    if let Some(target_id) = target_id {
        // A skipped reclaim under a Protected assessment leaves
        // the applied opening on the agent until the next sync;
        // surface it like a failure. Under Unprotected there was
        // no opening to reclaim, so a skip is expected.
        let reclaim_error = match super::firewall::sync_node_firewall_if_confirmed(
            &state, target_id,
        )
        .await
        {
            Ok(super::firewall::FirewallSyncOutcome::Applied) => None,
            Ok(super::firewall::FirewallSyncOutcome::Skipped(reason)) => {
                if matches!(
                    firewall_protection(&state, target_id),
                    FirewallProtection::Protected
                ) {
                    Some(format!("同步被跳过（{reason}）"))
                } else {
                    None
                }
            }
            Err(e) => Some(e.to_string()),
        };
        if let Some(e) = reclaim_error {
            warn!(task_id, target_id, %e, "iperf temp firewall reclaim sync failed");
            append_task_warning(
                &state,
                task_id,
                &format!(
                    "临时防火墙放行回收同步失败（{e}），将在目标机下次防火墙同步时回收；任务已终态，放行规则随下次同步失效"
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// API handlers (admin only)
// ---------------------------------------------------------------------------

/// POST /api/v1/node/iperf/meta — panel/min version, per-node
/// eligibility, and currently active tasks for the UI precheck.
pub async fn iperf_meta(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(_req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    reconcile_stale_tasks(&state).await;
    let nodes: Vec<NodeInfo> = {
        let Ok(conn) = state.db.get() else {
            return err_msg("面板数据库不可用");
        };
        let ids: Vec<i64> = conn
            .prepare("SELECT id FROM node ORDER BY inx ASC, id ASC")
            .and_then(|mut stmt| {
                stmt.query_map([], |r| r.get::<_, i64>(0))
                    .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default();
        ids.iter().filter_map(|id| load_node(&conn, *id)).collect()
    };
    let mut node_json = Vec::new();
    for node in &nodes {
        let reason = node_eligibility(&state, node).await;
        // Target firewall-protection state, so the UI can warn +
        // require explicit confirmation before starting against
        // an unprotected target (and refuse a blocked one) instead
        // of implying the port is always source-restricted.
        let (protection, protection_warning) = match firewall_protection(&state, node.id) {
            FirewallProtection::Protected => ("protected", String::new()),
            FirewallProtection::Unprotected(w) => ("unprotected", w),
            FirewallProtection::Blocked(w) => ("blocked", w),
        };
        node_json.push(json!({
            "id": node.id,
            "name": node.name,
            "version": node.version,
            "online": state.ws.is_node_online(node.id).await,
            "external": node.external,
            "eligible": reason.is_none(),
            "reason": reason.unwrap_or_default(),
            "hasIpv4": node.ips.iter().any(|ip| ip.is_ipv4()),
            "hasIpv6": node.ips.iter().any(|ip| ip.is_ipv6()),
            "firewallProtection": protection,
            "firewallWarning": protection_warning,
        }));
    }
    let active: Vec<Value> = {
        let Ok(conn) = state.db.get() else {
            return err_msg("面板数据库不可用");
        };
        let ids: Vec<i64> = conn
            .prepare(
                "SELECT id FROM iperf_task WHERE status IN ('pending', 'server_ready', 'running') ORDER BY id ASC",
            )
            .and_then(|mut stmt| {
                stmt.query_map([], |r| r.get::<_, i64>(0))
                    .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default();
        ids.iter().filter_map(|id| task_json(&conn, *id)).collect()
    };
    ok(json!({
        "panelVersion": state.cfg.version,
        "iperfVersion": flyx_common::iperf::IPERF3_VERSION,
        "nodes": node_json,
        "activeTasks": active,
    }))
}

/// POST /api/v1/node/iperf/create {sourceNodeId, targetNodeId,
/// direction, protocol, durationSecs, parallel, udpBandwidthMbps,
/// ipVersion}
pub async fn iperf_create(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    let source_id = i64_field(&req, &["sourceNodeId", "source_node_id"], 0);
    let target_id = i64_field(&req, &["targetNodeId", "target_node_id"], 0);
    if source_id <= 0 || target_id <= 0 {
        return err_msg("请选择源服务器和目标服务器");
    }
    if source_id == target_id {
        return err_msg("源服务器和目标服务器不能是同一台（同机回环测不出带宽）");
    }
    let params = IperfParams {
        direction: {
            let v = str_field(&req, &["direction"]);
            if v.is_empty() { "upload".into() } else { v }
        },
        duration_secs: i64_field(&req, &["durationSecs", "duration_secs"], 10) as u32,
        parallel: i64_field(&req, &["parallel"], 1) as u32,
        protocol: {
            let v = str_field(&req, &["protocol"]);
            if v.is_empty() { "tcp".into() } else { v }
        },
        udp_bandwidth_mbps: i64_field(&req, &["udpBandwidthMbps", "udp_bandwidth_mbps"], 100)
            as u32,
        ip_version: {
            let v = str_field(&req, &["ipVersion", "ip_version"]);
            if v.is_empty() { "auto".into() } else { v }
        },
    };
    if let Err(e) = params.validate() {
        return err_msg(e.to_string());
    }
    reconcile_stale_tasks(&state).await;
    let (source, target) = {
        let Ok(conn) = state.db.get() else {
            return err_msg("面板数据库不可用");
        };
        match (load_node(&conn, source_id), load_node(&conn, target_id)) {
            (Some(s), Some(t)) => (s, t),
            _ => return err_msg("源/目标服务器不存在"),
        }
    };
    for node in [&source, &target] {
        if let Some(reason) = node_eligibility(&state, node).await {
            return err_msg(reason);
        }
    }
    // Source addresses first (registered + the public connection
    // source the panel sees, usually the test egress too): `auto`
    // target-family choice and the firewall whitelist both depend
    // on which families the source actually has.
    let mut source_ip_addrs: Vec<IpAddr> = source.ips.clone();
    if let Some(seen) = state.ws.online_node_sources().await.get(&source_id) {
        if let Ok(ip) = seen.trim().parse::<IpAddr>() {
            let public = !ip.is_loopback()
                && !flyx_common::netsec::is_private_ip(ip)
                && !flyx_common::netsec::is_always_forbidden_ip(ip);
            if public && !source_ip_addrs.contains(&ip) {
                source_ip_addrs.push(ip);
            }
        }
    }
    if source_ip_addrs.is_empty() {
        return err_msg(format!(
            "源服务器「{}」没有登记 IP，无法为目标机防火墙生成来源白名单，请先在服务器设置中填写 IP",
            source.name
        ));
    }
    // Target address + netsec policy (panel intent = source
    // node's allow_private_targets flag; the agent re-checks its
    // local policy before exec).
    let Some(target_ip) = choose_target_host(&source_ip_addrs, &target.ips, &params.ip_version)
    else {
        return err_msg(if params.ip_version == "auto" {
            format!(
                "源服务器「{}」与目标服务器「{}」没有共同的 IP 协议族（源登记: {}；目标登记: {}），无法进行带宽测试，请检查两端 IP 登记",
                source.name,
                target.name,
                source_ip_addrs
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                target
                    .ips
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else {
            format!(
                "目标服务器「{}」没有可用的{}地址登记，请先在服务器设置中填写 IP",
                target.name,
                match params.ip_version.as_str() {
                    "ipv4" => " IPv4 ",
                    "ipv6" => " IPv6 ",
                    _ => " ",
                }
            )
        });
    };
    if let Err(e) = validate_iperf_target(
        &target_ip.to_string(),
        source.allow_private_targets,
        // Panel-side precheck only; the agent enforces its local
        // policy for real. Passing true here avoids refusing a
        // private target the agent would allow when the panel
        // intent flag is on.
        true,
    ) {
        return err_msg(e.to_string());
    }
    // Whitelist only the chosen family, and fail early (before
    // task creation) when it is empty or over the firewall
    // per-rule source cap instead of surfacing at sync time.
    let source_ips = whitelist_for_family(&source_ip_addrs, target_ip);
    if source_ips.is_empty() {
        return err_msg(format!(
            "源服务器「{}」没有{}地址，无法连接目标 {} 并生成来源白名单，请检查源服务器 IP 登记或改选 IP 版本",
            source.name,
            if target_ip.is_ipv6() { " IPv6 " } else { " IPv4 " },
            target_ip
        ));
    }
    if source_ips.len() > flyx_common::firewall::MAX_FIREWALL_SOURCES_PER_RULE {
        return err_msg(format!(
            "源服务器「{}」的{}地址有 {} 个，超过防火墙单条规则来源上限 {}，请精简源服务器 IP 登记后再测",
            source.name,
            if target_ip.is_ipv6() { "IPv6" } else { "IPv4" },
            source_ips.len(),
            flyx_common::firewall::MAX_FIREWALL_SOURCES_PER_RULE
        ));
    }
    // Protection gate, re-checked at create (meta may be stale):
    // blocked refuses; unprotected requires the admin's explicit
    // confirmation that the random one-shot port will be publicly
    // reachable during its short window. The confirmation is
    // persisted on the task row: the runner re-gates protection
    // right before the server starts, so a target that becomes
    // unprotected after create (without this confirmation) fails
    // instead of exposing the port.
    let confirm_unprotected =
        bool_field(&req, &["confirmUnprotected", "confirm_unprotected"], false);
    match firewall_protection(&state, target_id) {
        FirewallProtection::Blocked(reason) => return err_msg(reason),
        FirewallProtection::Unprotected(warning) => {
            if !confirm_unprotected {
                return err_msg(format!(
                    "{warning}。如确认仍要发起，请在界面勾选未保护确认后重试（confirmUnprotected=true）"
                ));
            }
        }
        FirewallProtection::Protected => {}
    }
    let task_id = {
        let Ok(conn) = state.db.get() else {
            return err_msg("面板数据库不可用");
        };
        // Busy check + insert under one write transaction so two
        // concurrent creates cannot both pass the busy check.
        if conn.execute_batch("BEGIN IMMEDIATE").is_err() {
            return err_msg("面板数据库繁忙，请稍后重试");
        }
        if let Some((busy_id, busy_name, role)) = busy_task(&conn, source_id, target_id) {
            let _ = conn.execute_batch("ROLLBACK");
            return err_msg(format!(
                "服务器「{busy_name}」正在作为{role}进行带宽测试（任务 #{busy_id}），同一台服务器同时只能测一次，请等待结束"
            ));
        }
        let port = allocate_port(&conn, target_id);
        match conn.execute(
            "INSERT INTO iperf_task (source_node_id, target_node_id, source_name, target_name,
                direction, protocol, duration_secs, parallel, udp_bandwidth_mbps, ip_version,
                target_host, source_ips, port, status, created_by_id, created_by_name, created_time,
                updated_time, confirm_unprotected)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'pending', ?14, ?15, ?16, ?16, ?17)",
            params![
                source_id,
                target_id,
                source.name,
                target.name,
                params.direction,
                params.protocol,
                params.duration_secs as i64,
                params.parallel as i64,
                params.udp_bandwidth_mbps as i64,
                params.ip_version,
                target_ip.to_string(),
                serde_json::to_string(&source_ips).unwrap_or_else(|_| "[]".into()),
                port as i64,
                auth.user_id,
                auth.username,
                now_ms(),
                confirm_unprotected as i64
            ],
        ) {
            Ok(_) => {
                let id = conn.last_insert_rowid();
                if conn.execute_batch("COMMIT").is_err() {
                    let _ = conn.execute_batch("ROLLBACK");
                    return err_msg("创建带宽测试任务失败: 提交事务失败");
                }
                id
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return err_msg(format!("创建带宽测试任务失败: {e}"));
            }
        }
    };
    audit_node_action(
        &state,
        &auth,
        "node.iperf_created",
        format!(
            "task_id={task_id} source={}({source_id}) target={}({target_id}) direction={} protocol={} duration={}s parallel={} udp_mbps={} ip_version={} confirm_unprotected={confirm_unprotected}",
            source.name, target.name, params.direction, params.protocol,
            params.duration_secs, params.parallel, params.udp_bandwidth_mbps, params.ip_version
        ),
    );
    let runner_state = state.clone();
    tokio::spawn(async move {
        run_task(runner_state, task_id).await;
    });
    match state.db.get().ok().and_then(|conn| task_json(&conn, task_id)) {
        Some(task) => ok(task),
        None => err_msg("带宽测试任务已创建但状态读取失败"),
    }
}

/// POST /api/v1/node/iperf/list {nodeId?, limit?} — history,
/// newest first; nodeId filters to tasks involving that node.
pub async fn iperf_list(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    reconcile_stale_tasks(&state).await;
    let node_id = i64_field(&req, &["nodeId", "node_id"], 0);
    let limit = i64_field(&req, &["limit"], 30).clamp(1, 100);
    let Ok(conn) = state.db.get() else {
        return err_msg("面板数据库不可用");
    };
    let ids: Vec<i64> = if node_id > 0 {
        conn.prepare(
            "SELECT id FROM iperf_task WHERE source_node_id = ?1 OR target_node_id = ?1
             ORDER BY id DESC LIMIT ?2",
        )
        .and_then(|mut stmt| {
            stmt.query_map(params![node_id, limit], |r| r.get::<_, i64>(0))
                .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default()
    } else {
        conn.prepare("SELECT id FROM iperf_task ORDER BY id DESC LIMIT ?1")
            .and_then(|mut stmt| {
                stmt.query_map(params![limit], |r| r.get::<_, i64>(0))
                    .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default()
    };
    let tasks: Vec<Value> = ids.iter().filter_map(|id| task_json(&conn, *id)).collect();
    ok(json!({ "tasks": tasks }))
}

/// POST /api/v1/node/iperf/status {id}
pub async fn iperf_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    let task_id = i64_field(&req, &["id", "taskId"], 0);
    if task_id <= 0 {
        return err_msg("任务ID不能为空");
    }
    reconcile_stale_tasks(&state).await;
    match state.db.get().ok().and_then(|conn| task_json(&conn, task_id)) {
        Some(task) => ok(task),
        None => err_msg("带宽测试任务不存在"),
    }
}

/// POST /api/v1/node/iperf/cancel {id} — flags the task and stops
/// the target's one-shot server; the runner then confirms the
/// cancelled terminal state and reclaims the firewall opening.
pub async fn iperf_cancel(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    let task_id = i64_field(&req, &["id", "taskId"], 0);
    if task_id <= 0 {
        return err_msg("任务ID不能为空");
    }
    reconcile_stale_tasks(&state).await;
    let target_id: Option<i64> = {
        let Ok(conn) = state.db.get() else {
            return err_msg("面板数据库不可用");
        };
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT status, target_node_id FROM iperf_task WHERE id = ?1",
                params![task_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        match row {
            None => return err_msg("带宽测试任务不存在"),
            Some((status, _)) if !ACTIVE_STATUSES.contains(&status.as_str()) => {
                return err_msg(format!("任务已处于终态（{status}），不能取消"));
            }
            Some((_, target_id)) => {
                let _ = conn.execute(
                    "UPDATE iperf_task SET cancel_requested = 1 WHERE id = ?1",
                    params![task_id],
                );
                Some(target_id)
            }
        }
    };
    audit_node_action(
        &state,
        &auth,
        "node.iperf_cancel_requested",
        format!("task_id={task_id}"),
    );
    if let Some(target_id) = target_id {
        let _ = state
            .ws
            .send_command(
                target_id,
                "IperfServerStop",
                json!({ "taskId": task_id }),
                Duration::from_secs(15),
            )
            .await;
    }
    match state.db.get().ok().and_then(|conn| task_json(&conn, task_id)) {
        Some(task) => ok(task),
        None => err_msg("带宽测试任务不存在"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flyx_common::protocol::CommandResponse;

    fn test_state() -> AppState {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: "test-jwt-secret".into(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.3.29".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        AppState::new(cfg, pool, jwt)
    }

    fn admin() -> AuthUser {
        AuthUser { user_id: 1, username: "admin".into(), role_id: 0 }
    }

    fn insert_node(state: &AppState, id: i64, name: &str, version: &str, ip: &str) {
        let conn = state.db.get().unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, version, created_time, forward_mode)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 'agent')",
            params![id, name, format!("secret-{id}"), ip, version],
        )
        .unwrap();
    }

    async fn complete_command(state: &AppState, node_id: i64, success: bool, data: Option<Value>, message: &str) {
        for _ in 0..400 {
            let resp = CommandResponse {
                r#type: "IperfResponse".into(),
                success,
                message: message.into(),
                data: data.clone(),
                request_id: None,
            };
            if state.ws.complete_test_command(node_id, resp).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no pending command for node {node_id}");
    }

    /// Drain a test session's outbound channel: it holds only 4
    /// messages, and an undrained channel blocks send_command.
    fn drain_session(mut rx: tokio::sync::mpsc::Receiver<axum::extract::ws::Message>) {
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
    }

    async fn wait_task_status(state: &AppState, task_id: i64, want: &str) -> Value {
        for _ in 0..400 {
            let task = {
                let conn = state.db.get().unwrap();
                task_json(&conn, task_id).unwrap()
            };
            if task["status"].as_str() == Some(want) {
                return task;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("task {task_id} never reached {want}");
    }

    #[test]
    fn choose_target_and_version_gate() {
        let ips = parse_ip_literals(&["203.0.113.9", "2001:db8::9"]);
        let src4 = parse_ip_literals(&["198.51.100.1"]);
        let src6 = parse_ip_literals(&["2001:db8::1"]);
        let src_both = parse_ip_literals(&["198.51.100.1", "2001:db8::1"]);
        // auto: IPv4 only when both ends have it; a v6-only
        // source must not be handed a v4 target.
        assert_eq!(
            choose_target_host(&src_both, &ips, "auto").unwrap().to_string(),
            "203.0.113.9"
        );
        assert_eq!(
            choose_target_host(&src6, &ips, "auto").unwrap().to_string(),
            "2001:db8::9"
        );
        assert_eq!(
            choose_target_host(&src4, &ips, "auto").unwrap().to_string(),
            "203.0.113.9"
        );
        // No common family: explicit None (create errors by name).
        assert!(choose_target_host(&src6, &ips[..1], "auto").is_none());
        assert!(choose_target_host(&src4, &ips[1..], "auto").is_none());
        assert_eq!(
            choose_target_host(&src_both, &ips, "ipv6").unwrap().to_string(),
            "2001:db8::9"
        );
        assert!(choose_target_host(&src_both, &ips[1..], "ipv4").is_none());
        // Whitelist is filtered to the chosen family + deduped.
        let mixed = parse_ip_literals(&["198.51.100.1", "2001:db8::1", "198.51.100.2"]);
        assert_eq!(
            whitelist_for_family(&mixed, "203.0.113.9".parse().unwrap()),
            vec!["198.51.100.1".to_string(), "198.51.100.2".to_string()]
        );
        assert_eq!(
            whitelist_for_family(&mixed, "2001:db8::9".parse().unwrap()),
            vec!["2001:db8::1".to_string()]
        );
        let node = |version: &str| NodeInfo {
            id: 1,
            name: "n".into(),
            version: version.into(),
            external: false,
            download_via_panel: false,
            allow_private_targets: false,
            host_arch: String::new(),
            ips: vec![],
        };
        assert!(agent_version_gate(&node("4.3.29"), "4.3.29").is_ok());
        assert!(agent_version_gate(&node("4.4.0"), "4.3.29").is_ok());
        let err = agent_version_gate(&node("4.3.28"), "4.3.29").unwrap_err();
        assert!(err.contains("请先升级 agent"), "{err}");
        assert!(agent_version_gate(&node(""), "4.3.29").is_err());
    }

    #[tokio::test]
    async fn orchestration_done_busy_and_firewall_reclaim() {
        let state = test_state();
        insert_node(&state, 1, "src", "4.3.29", "198.51.100.1");
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        insert_node(&state, 3, "old", "4.3.28", "203.0.113.3");
        drain_session(state.ws.insert_test_session_with_source(1, "secret-1", "198.51.100.1").await);
        drain_session(state.ws.insert_test_session_with_source(2, "secret-2", "203.0.113.2").await);
        drain_session(state.ws.insert_test_session_with_source(3, "secret-3", "203.0.113.3").await);

        // Non-admin refused; old agent refused with upgrade hint;
        // same-node refused.
        let resp = iperf_create(
            State(state.clone()),
            Extension(AuthUser { user_id: 2, username: "u".into(), role_id: 1 }),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2})),
        )
        .await;
        assert_eq!(resp.0.code, 403);
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 3})),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert!(resp.0.msg.contains("请先升级 agent"), "{}", resp.0.msg);
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 1})),
        )
        .await;
        assert_ne!(resp.0.code, 0);

        // Happy path: create, busy refusal while active, then
        // server_ready -> running -> done via client result.
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5, "confirmUnprotected": true})),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let task = resp.0.data.unwrap();
        let task_id = task["id"].as_i64().unwrap();
        let port = task["port"].as_i64().unwrap();
        assert!((32000..=60000).contains(&port));

        // While active, the temp managed-port is collected for
        // the target with only the source IP allowed.
        {
            let conn = state.db.get().unwrap();
            let (ports, _) =
                crate::routes::firewall::collect_managed_ports_for_node(&conn, 2).unwrap();
            let temp: Vec<_> = ports
                .iter()
                .filter(|p| p.port == port.to_string())
                .collect();
            assert_eq!(temp.len(), 1, "{ports:?}");
            assert_eq!(temp[0].protocol, "both");
            assert_eq!(temp[0].allow_sources, vec!["198.51.100.1".to_string()]);
        }
        // Busy: same target again refused by name.
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 2, "targetNodeId": 1, "confirmUnprotected": true})),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert!(resp.0.msg.contains("正在作为"), "{}", resp.0.msg);

        // Runner: IperfPrepare -> target + source, IperfServerStart
        // -> target, IperfClient -> source, cleanup stop -> target.
        complete_command(&state, 2, true, Some(json!({})), "ok").await;
        complete_command(&state, 1, true, Some(json!({})), "ok").await;
        complete_command(&state, 2, true, Some(json!({"port": port})), "ok").await;
        complete_command(
            &state,
            1,
            true,
            Some(json!({
                "sentMbps": 950.0, "receivedMbps": 940.0,
                "sentBytes": 593750000, "receivedBytes": 587500000,
                "retransmits": 3
            })),
            "ok",
        )
        .await;
        complete_command(&state, 2, true, Some(json!({"stopped": true})), "ok").await;
        let task = wait_task_status(&state, task_id, "done").await;
        assert_eq!(task["upMbps"], 940.0);
        assert_eq!(task["downMbps"], Value::Null);
        assert_eq!(task["retransmits"], 3);
        // Firewall opening reclaimed after terminal status.
        {
            let conn = state.db.get().unwrap();
            let (ports, _) =
                crate::routes::firewall::collect_managed_ports_for_node(&conn, 2).unwrap();
            assert!(
                ports.iter().all(|p| p.port != port.to_string()),
                "temp port must be reclaimed: {ports:?}"
            );
        }

        // Failure path also reclaims: client error -> failed.
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5, "confirmUnprotected": true})),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let task2 = resp.0.data.unwrap()["id"].as_i64().unwrap();
        complete_command(&state, 2, true, Some(json!({})), "ok").await;
        complete_command(&state, 1, true, Some(json!({})), "ok").await;
        complete_command(&state, 2, true, Some(json!({})), "ok").await;
        complete_command(&state, 1, false, None, "iperf3 测试失败: unable to connect").await;
        complete_command(&state, 2, true, Some(json!({"stopped": false})), "ok").await;
        let task = wait_task_status(&state, task2, "failed").await;
        assert!(task["error"].as_str().unwrap().contains("unable to connect"));
        {
            let conn = state.db.get().unwrap();
            let (ports, _) =
                crate::routes::firewall::collect_managed_ports_for_node(&conn, 2).unwrap();
            assert!(ports.iter().all(|p| p.allow_sources.is_empty()), "{ports:?}");
        }
    }

    #[test]
    fn stale_uses_heartbeat_not_creation_age() {
        let now = 10_000_000_000i64;
        let min = 60_000i64;
        // Legitimate long task: created 14 min ago, heartbeat
        // fresh -> never stale in any active status.
        for status in ACTIVE_STATUSES {
            assert!(
                !is_stale_task(status, now - 14 * min, Some(now - 5_000), now),
                "{status}"
            );
        }
        // Dead runner: heartbeat older than the bound -> stale.
        assert!(is_stale_task("pending", now - 14 * min, Some(now - 4 * min), now));
        assert!(is_stale_task("running", now - 5 * min, Some(now - 4 * min), now));
        // Legitimate worst case (panel-cache downloads 4x600s +
        // prepares + server retries + client ~= 64 min) with a
        // live heartbeat is never reclaimed...
        assert!(!is_stale_task("pending", now - 64 * min, Some(now), now));
        assert!(!is_stale_task("running", now - 40 * min, Some(now - 5_000), now));
        // ...but the absolute cap (75 min, above the phase sum)
        // still beats a live heartbeat.
        assert!(is_stale_task("pending", now - 76 * min, Some(now), now));
        // Legacy rows without heartbeat: per-status bounds.
        assert!(!is_stale_task("pending", now - 14 * min, None, now));
        assert!(is_stale_task("pending", now - 16 * min, None, now));
        assert!(is_stale_task("server_ready", now - 4 * min, None, now));
        assert!(!is_stale_task("running", now - 5 * min, None, now));
        assert!(is_stale_task("running", now - 7 * min, None, now));
        // Terminal rows are never stale.
        assert!(!is_stale_task("done", now - 100 * min, None, now));
    }

    #[tokio::test]
    async fn unprotected_target_requires_confirmation_and_meta_reports_it() {
        let state = test_state();
        insert_node(&state, 1, "src", "4.3.29", "198.51.100.1");
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        drain_session(state.ws.insert_test_session_with_source(1, "secret-1", "198.51.100.1").await);
        drain_session(state.ws.insert_test_session_with_source(2, "secret-2", "203.0.113.2").await);
        // Meta exposes the protection state (no firewall row =
        // unprotected) with its warning.
        let resp = iperf_meta(State(state.clone()), Extension(admin()), Json(json!({}))).await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let nodes = resp.0.data.unwrap()["nodes"].clone();
        let tgt = nodes
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == 2)
            .unwrap()
            .clone();
        assert_eq!(tgt["firewallProtection"], "unprotected");
        assert!(
            tgt["firewallWarning"].as_str().unwrap().contains("对公网开放"),
            "{tgt}"
        );
        // Without explicit confirmation the create is refused
        // before any task row exists.
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5})),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert!(resp.0.msg.contains("confirmUnprotected"), "{}", resp.0.msg);
        {
            let conn = state.db.get().unwrap();
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM iperf_task", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0);
        }
        // With confirmation it proceeds (then cancel-cleanup via
        // completing the runner commands as failed prepare).
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5,
                        "confirmUnprotected": true})),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let task_id = resp.0.data.unwrap()["id"].as_i64().unwrap();
        complete_command(&state, 2, false, None, "prepare boom").await;
        complete_command(&state, 2, true, Some(json!({"stopped": false})), "ok").await;
        let task = wait_task_status(&state, task_id, "failed").await;
        assert!(
            task["warning"].as_str().unwrap().contains("对公网开放"),
            "{task}"
        );
    }

    #[tokio::test]
    async fn startup_reconcile_fails_active_and_reclaims() {
        let state = test_state();
        insert_node(&state, 1, "src", "4.3.29", "198.51.100.1");
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        drain_session(state.ws.insert_test_session_with_source(2, "secret-2", "203.0.113.2").await);
        let now = now_ms();
        let task_id = {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO iperf_task (source_node_id, target_node_id, source_name, target_name,
                    target_host, source_ips, port, status, created_time, updated_time)
                 VALUES (1, 2, 'src', 'tgt', '203.0.113.2', '[\"198.51.100.1\"]', 40001,
                         'running', ?1, ?1)",
                params![now],
            )
            .unwrap();
            conn.last_insert_rowid()
        };
        // Even a fresh-heartbeat active task is a leftover at
        // startup: marked failed synchronously.
        reconcile_iperf_on_startup(&state);
        {
            let conn = state.db.get().unwrap();
            let task = task_json(&conn, task_id).unwrap();
            assert_eq!(task["status"], "failed", "{task}");
            assert!(task["error"].as_str().unwrap().contains("面板重启"), "{task}");
            // Opening no longer collected for the target.
            let (ports, _) =
                crate::routes::firewall::collect_managed_ports_for_node(&conn, 2).unwrap();
            assert!(ports.iter().all(|p| p.port != "40001"), "{ports:?}");
        }
        // Background reclaim stops the server on the target.
        complete_command(&state, 2, true, Some(json!({"stopped": true})), "ok").await;
        // No confirmed firewall on the target: the reclaim sync
        // is skipped, and the task text must say the opening was
        // NOT reclaimed instead of claiming it was.
        let mut error = String::new();
        for _ in 0..400 {
            let conn = state.db.get().unwrap();
            let task = task_json(&conn, task_id).unwrap();
            error = task["error"].as_str().unwrap_or_default().to_string();
            if error.contains("未回收") {
                break;
            }
            drop(conn);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(error.contains("回收同步被跳过"), "{error}");
        assert!(error.contains("未回收"), "{error}");
        assert!(!error.contains("临时防火墙放行已回收"), "{error}");
    }

    #[tokio::test]
    async fn stale_reclaim_reports_skip_and_applied_honestly() {
        // Offline target: stale reclaim sync is skipped; the
        // task must not claim the opening was reclaimed.
        let state = test_state();
        insert_node(&state, 1, "src", "4.3.29", "198.51.100.1");
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        let now = now_ms();
        let insert_task = |state: &AppState, port: i64, updated: i64| -> i64 {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO iperf_task (source_node_id, target_node_id, source_name, target_name,
                    target_host, source_ips, port, status, created_time, updated_time)
                 VALUES (1, 2, 'src', 'tgt', '203.0.113.2', '[\"198.51.100.1\"]', ?1,
                         'running', ?2, ?3)",
                params![port, now - 10 * 60_000, updated],
            )
            .unwrap();
            conn.last_insert_rowid()
        };
        let stale_id = insert_task(&state, 40002, now - 10 * 60_000);
        reconcile_stale_tasks(&state).await;
        {
            let conn = state.db.get().unwrap();
            let task = task_json(&conn, stale_id).unwrap();
            assert_eq!(task["status"], "failed", "{task}");
            let error = task["error"].as_str().unwrap();
            assert!(error.contains("心跳超时"), "{error}");
            assert!(error.contains("回收同步被跳过"), "{error}");
            assert!(error.contains("未回收"), "{error}");
            assert!(!error.contains("临时防火墙放行已回收"), "{error}");
        }

        // Online target with a confirmed firewall whose sync
        // applies: only then does the text say reclaimed.
        insert_protected_firewall(&state, 2);
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "UPDATE node_firewall SET config_json = '{\"enabled\":true,\"inputPolicy\":\"accept\"}'
                 WHERE node_id = 2",
                [],
            )
            .unwrap();
        }
        drain_session(state.ws.insert_test_session_with_source(2, "secret-2", "203.0.113.2").await);
        let stale_id = insert_task(&state, 40003, now - 10 * 60_000);
        let reclaim_state = state.clone();
        let reclaim = tokio::spawn(async move {
            reconcile_stale_tasks(&reclaim_state).await;
        });
        // Stop, then FirewallStatus, then FirewallApply.
        complete_command(&state, 2, true, Some(json!({"stopped": true})), "ok").await;
        complete_command(&state, 2, true, Some(json!({})), "ok").await;
        complete_command(&state, 2, true, Some(json!({})), "ok").await;
        reclaim.await.unwrap();
        let conn = state.db.get().unwrap();
        let task = task_json(&conn, stale_id).unwrap();
        assert_eq!(task["status"], "failed", "{task}");
        let error = task["error"].as_str().unwrap();
        assert!(error.contains("临时防火墙放行已回收"), "{error}");
        assert!(!error.contains("未回收"), "{error}");
    }

    #[tokio::test]
    async fn whitelist_over_limit_and_family_mismatch_fail_early() {
        let state = test_state();
        insert_node(&state, 1, "src", "4.3.29", "198.51.100.1");
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        drain_session(state.ws.insert_test_session_with_source(1, "secret-1", "198.51.100.1").await);
        drain_session(state.ws.insert_test_session_with_source(2, "secret-2", "203.0.113.2").await);
        // 65 same-family source addresses: over the firewall
        // per-rule cap, refused at create before any task row.
        {
            let conn = state.db.get().unwrap();
            let extra: Vec<String> = (2..=65).map(|i| format!("198.51.101.{i}")).collect();
            conn.execute(
                "UPDATE node SET extra_ips = ?1 WHERE id = 1",
                params![extra.join(",")],
            )
            .unwrap();
        }
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5,
                        "confirmUnprotected": true})),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert!(resp.0.msg.contains("超过防火墙单条规则来源上限"), "{}", resp.0.msg);
        // Explicit ipv6 against a v4-only source/target pair:
        // family mismatch is named, not a silent fallback.
        {
            let conn = state.db.get().unwrap();
            conn.execute("UPDATE node SET extra_ips = '' WHERE id = 1", []).unwrap();
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM iperf_task", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0);
        }
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5,
                        "ipVersion": "ipv6", "confirmUnprotected": true})),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert!(resp.0.msg.contains("IPv6"), "{}", resp.0.msg);
    }

    #[test]
    fn firewall_collect_keys_freshness_off_heartbeat() {
        let state = test_state();
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        let now = now_ms();
        let conn = state.db.get().unwrap();
        // Created 14 min ago but heartbeat fresh (legit long
        // prepare): opening still collected.
        conn.execute(
            "INSERT INTO iperf_task (source_node_id, target_node_id, target_host, source_ips,
                port, status, created_time, updated_time)
             VALUES (1, 2, '203.0.113.2', '[\"198.51.100.1\"]', 40001, 'pending', ?1, ?2)",
            params![now - 14 * 60 * 1000, now],
        )
        .unwrap();
        // Heartbeat stale: opening drops on collect.
        conn.execute(
            "INSERT INTO iperf_task (source_node_id, target_node_id, target_host, source_ips,
                port, status, created_time, updated_time)
             VALUES (1, 2, '203.0.113.2', '[\"198.51.100.1\"]', 40002, 'pending', ?1, ?1)",
            params![now - 14 * 60 * 1000],
        )
        .unwrap();
        let (ports, _) =
            crate::routes::firewall::collect_managed_ports_for_node(&conn, 2).unwrap();
        assert!(ports.iter().any(|p| p.port == "40001"), "{ports:?}");
        assert!(ports.iter().all(|p| p.port != "40002"), "{ports:?}");
    }

    #[tokio::test]
    async fn cancel_marks_cancelled_and_reclaims() {
        let state = test_state();
        insert_node(&state, 1, "src", "4.3.29", "198.51.100.1");
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        drain_session(state.ws.insert_test_session_with_source(1, "secret-1", "198.51.100.1").await);
        drain_session(state.ws.insert_test_session_with_source(2, "secret-2", "203.0.113.2").await);
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 30, "confirmUnprotected": true})),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let task_id = resp.0.data.unwrap()["id"].as_i64().unwrap();
        complete_command(&state, 2, true, Some(json!({})), "ok").await;
        complete_command(&state, 1, true, Some(json!({})), "ok").await;
        complete_command(&state, 2, true, Some(json!({})), "ok").await;
        // Cancel while client in flight: cancel handler sends
        // IperfServerStop to target; client then errors; runner
        // confirms cancelled and sends its own cleanup stop.
        let cancel_state = state.clone();
        let cancel = tokio::spawn(async move {
            iperf_cancel(
                State(cancel_state),
                Extension(admin()),
                Json(json!({"id": task_id})),
            )
            .await
        });
        complete_command(&state, 2, true, Some(json!({"stopped": true})), "ok").await;
        let resp = cancel.await.unwrap();
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        complete_command(&state, 1, false, None, "iperf3 测试失败: server stopped").await;
        complete_command(&state, 2, true, Some(json!({"stopped": false})), "ok").await;
        let task = wait_task_status(&state, task_id, "cancelled").await;
        assert!(task["error"].as_str().unwrap().contains("取消"));
    }
    fn insert_protected_firewall(state: &AppState, node_id: i64) {
        let conn = state.db.get().unwrap();
        conn.execute(
            "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json,
                pending_config_json, last_applied_hash, last_error, updated_time)
             VALUES (?1, 1, 1, '{\"enabled\":true,\"input_policy\":\"drop\"}', '', '', '', 0)",
            params![node_id],
        )
        .unwrap();
    }

    #[tokio::test]
    async fn became_unprotected_after_create_fails_before_server_start() {
        let state = test_state();
        insert_node(&state, 1, "src", "4.3.29", "198.51.100.1");
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        insert_protected_firewall(&state, 2);
        drain_session(state.ws.insert_test_session_with_source(1, "secret-1", "198.51.100.1").await);
        drain_session(state.ws.insert_test_session_with_source(2, "secret-2", "203.0.113.2").await);
        // Protected at create: no confirmation needed or given,
        // and the row persists confirm_unprotected = false.
        let resp = iperf_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5})),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let task = resp.0.data.unwrap();
        let task_id = task["id"].as_i64().unwrap();
        assert_eq!(task["confirmUnprotected"], false, "{task}");
        // Prepare target, then the firewall is disabled while the
        // source prepares: protection flips to unprotected with
        // no confirmation on the row.
        complete_command(&state, 2, true, Some(json!({})), "ok").await;
        {
            let conn = state.db.get().unwrap();
            conn.execute("UPDATE node_firewall SET enabled = 0 WHERE node_id = 2", [])
                .unwrap();
        }
        complete_command(&state, 1, true, Some(json!({})), "ok").await;
        // Runner must fail BEFORE IperfServerStart; the only
        // further target command is the cleanup stop.
        complete_command(&state, 2, true, Some(json!({"stopped": false})), "ok").await;
        let task = wait_task_status(&state, task_id, "failed").await;
        assert!(
            task["error"].as_str().unwrap().contains("未确认未保护暴露"),
            "{task}"
        );
        assert!(
            task["error"].as_str().unwrap().contains("未启动测试 server"),
            "{task}"
        );
    }

    #[tokio::test]
    async fn ensure_opening_protected_skip_is_failure() {
        let state = test_state();
        insert_node(&state, 2, "tgt", "4.3.29", "203.0.113.2");
        insert_protected_firewall(&state, 2);
        // Protected assessment but node offline: sync skips, and
        // that must fail rather than proceed without the opening.
        let err = ensure_firewall_opening(&state, 1, 2, false)
            .await
            .unwrap_err();
        assert!(err.contains("同步被跳过"), "{err}");
        // Unprotected + confirmed + skip: proceeds, opening not
        // applied.
        {
            let conn = state.db.get().unwrap();
            conn.execute("UPDATE node_firewall SET enabled = 0 WHERE node_id = 2", [])
                .unwrap();
        }
        assert!(!ensure_firewall_opening(&state, 1, 2, true).await.unwrap());
        // Unprotected without confirmation: refused outright.
        let err = ensure_firewall_opening(&state, 1, 2, false)
            .await
            .unwrap_err();
        assert!(err.contains("未确认未保护暴露"), "{err}");
    }

}
