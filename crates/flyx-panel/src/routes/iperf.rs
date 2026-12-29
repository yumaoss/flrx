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

use super::helpers::{err_code, err_msg, i64_field, ok, str_field, ApiResult};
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
/// Active tasks older than this are panel-restart leftovers.
const STALE_ACTIVE_MS: i64 = 10 * 60 * 1000;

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
/// (dual-stack) prefers IPv4 when the target has one, else IPv6;
/// the client then runs without -4/-6 against that literal.
fn choose_target_host(ips: &[IpAddr], ip_version: &str) -> Option<IpAddr> {
    match ip_version {
        "ipv4" => ips.iter().find(|ip| ip.is_ipv4()).copied(),
        "ipv6" => ips.iter().find(|ip| ip.is_ipv6()).copied(),
        _ => ips
            .iter()
            .find(|ip| ip.is_ipv4())
            .or_else(|| ips.first())
            .copied(),
    }
}

/// Mark stale active tasks failed (panel restart mid-task) and
/// re-sync their targets' firewalls so any temporary opening is
/// reclaimed. Called before busy checks / list reads.
async fn reconcile_stale_tasks(state: &AppState) {
    let targets: Vec<i64> = {
        let Ok(conn) = state.db.get() else { return };
        let cutoff = now_ms() - STALE_ACTIVE_MS;
        let mut targets = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, target_node_id FROM iperf_task
             WHERE status IN ('pending', 'server_ready', 'running') AND created_time < ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![cutoff], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            }) {
                for row in rows.flatten() {
                    let _ = conn.execute(
                        "UPDATE iperf_task SET status = 'failed',
                            error = '任务超时未完成（面板可能已重启），已标记失败；目标机临时防火墙放行已回收',
                            finished_time = ?1 WHERE id = ?2 AND status IN ('pending', 'server_ready', 'running')",
                        params![now_ms(), row.0],
                    );
                    targets.push(row.1);
                }
            }
        }
        targets
    };
    for target_id in targets {
        let _ = super::firewall::sync_node_firewall_if_confirmed(state, target_id).await;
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
                cancel_requested, created_by_name, created_time, started_time, finished_time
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
            "UPDATE iperf_task SET status = ?1 WHERE id = ?2 AND status IN ('pending', 'server_ready', 'running')",
            params![status, task_id],
        );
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
    let (source_id, target_id, params, target_host, source_ips, mut port) = {
        let Ok(conn) = state.db.get() else {
            return Outcome::Failed("面板数据库不可用".into());
        };
        let row = conn
            .query_row(
                "SELECT source_node_id, target_node_id, direction, protocol, duration_secs,
                        parallel, udp_bandwidth_mbps, ip_version, target_host, source_ips, port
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
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let Some((s, t, p, host, ips_json, port)) = row else {
            return Outcome::Failed("带宽测试任务不存在".into());
        };
        let ips: Vec<String> = serde_json::from_str(&ips_json).unwrap_or_default();
        (s, t, p, host, ips, port)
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

    // 1. Firewall protection assessment (no opening yet).
    let protection = firewall_protection(state, target_id);
    match &protection {
        FirewallProtection::Blocked(reason) => return Outcome::Failed(reason.clone()),
        FirewallProtection::Unprotected(warning) => {
            append_task_warning(state, task_id, warning)
        }
        FirewallProtection::Protected => {}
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
    //    server listens, as late as possible.
    if let Err(e) = super::firewall::sync_node_firewall_if_confirmed(state, target_id).await {
        if matches!(protection, FirewallProtection::Protected) {
            return Outcome::Failed(format!(
                "目标机防火墙临时放行同步失败，未启动测试 server: {e}"
            ));
        }
        append_task_warning(
            state,
            task_id,
            &format!("目标机防火墙同步失败（不影响本次测试连通性判断）: {e}"),
        );
    }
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
            // the old port's opening is reclaimed).
            if let Err(e) =
                super::firewall::sync_node_firewall_if_confirmed(state, target_id).await
            {
                if matches!(protection, FirewallProtection::Protected) {
                    return Outcome::Failed(format!(
                        "换端口后目标机防火墙临时放行同步失败，未启动测试 server: {e}"
                    ));
                }
            }
        }
        let req = IperfServerRequest {
            task_id,
            port,
            ttl_secs,
            ip_version: params.ip_version.clone(),
            expected_source_ips: source_ips.clone(),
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
    let outcome = run_inner(&state, task_id).await;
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
                        finished_time = ?10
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
                    "UPDATE iperf_task SET status = 'failed', error = ?1, finished_time = ?2
                     WHERE id = ?3 AND status IN ('pending', 'server_ready', 'running')",
                    params![error.chars().take(1024).collect::<String>(), now, task_id],
                );
            }
            Outcome::Timeout(error) => {
                let _ = conn.execute(
                    "UPDATE iperf_task SET status = 'timeout', error = ?1, finished_time = ?2
                     WHERE id = ?3 AND status IN ('pending', 'server_ready', 'running')",
                    params![error.chars().take(1024).collect::<String>(), now, task_id],
                );
            }
            Outcome::Cancelled => {
                let _ = conn.execute(
                    "UPDATE iperf_task SET status = 'cancelled',
                        error = '管理员取消了本次带宽测试', finished_time = ?1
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
        if let Err(e) = super::firewall::sync_node_firewall_if_confirmed(&state, target_id).await
        {
            warn!(task_id, target_id, %e, "iperf temp firewall reclaim sync failed");
            append_task_warning(
                &state,
                task_id,
                &format!(
                    "临时防火墙放行回收同步失败（{e}），将在目标机下次防火墙同步时回收，任务端口最迟 10 分钟后自动失效"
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
    // Target address + netsec policy (panel intent = source
    // node's allow_private_targets flag; the agent re-checks its
    // local policy before exec).
    let Some(target_ip) = choose_target_host(&target.ips, &params.ip_version) else {
        return err_msg(format!(
            "目标服务器「{}」没有可用的{}地址登记，请先在服务器设置中填写 IP",
            target.name,
            match params.ip_version.as_str() {
                "ipv4" => " IPv4 ",
                "ipv6" => " IPv6 ",
                _ => " ",
            }
        ));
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
    // Source IPs for the temporary firewall opening: registered
    // addresses plus the connection source the panel sees (when
    // public), which is usually the test egress address too.
    let mut source_ips: Vec<String> = source.ips.iter().map(|ip| ip.to_string()).collect();
    if let Some(seen) = state.ws.online_node_sources().await.get(&source_id) {
        if let Ok(ip) = seen.trim().parse::<IpAddr>() {
            let public = !ip.is_loopback()
                && !flyx_common::netsec::is_private_ip(ip)
                && !flyx_common::netsec::is_always_forbidden_ip(ip);
            if public && !source_ips.contains(&ip.to_string()) {
                source_ips.push(ip.to_string());
            }
        }
    }
    if source_ips.is_empty() {
        return err_msg(format!(
            "源服务器「{}」没有登记 IP，无法为目标机防火墙生成来源白名单，请先在服务器设置中填写 IP",
            source.name
        ));
    }
    if let FirewallProtection::Blocked(reason) = firewall_protection(&state, target_id) {
        return err_msg(reason);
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
                target_host, source_ips, port, status, created_by_id, created_by_name, created_time)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'pending', ?14, ?15, ?16)",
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
                now_ms()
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
            "task_id={task_id} source={}({source_id}) target={}({target_id}) direction={} protocol={} duration={}s parallel={} udp_mbps={} ip_version={}",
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
        assert_eq!(choose_target_host(&ips, "auto").unwrap().to_string(), "203.0.113.9");
        assert_eq!(choose_target_host(&ips, "ipv6").unwrap().to_string(), "2001:db8::9");
        assert!(choose_target_host(&ips[1..], "ipv4").is_none());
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
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5})),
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
            Json(json!({"sourceNodeId": 2, "targetNodeId": 1})),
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
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 5})),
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
            Json(json!({"sourceNodeId": 1, "targetNodeId": 2, "durationSecs": 30})),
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
}
