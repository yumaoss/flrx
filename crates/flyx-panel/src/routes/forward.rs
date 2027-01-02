use crate::kernel::render::inbound_port_occupancy;
use crate::middleware::AuthUser;
use crate::nft_sync::{collect_node_nft_counters, reconcile_forward_port_block, sync_node_nft_forwards};
use crate::routes::helpers::{
    compute_flow_limit_bytes, diagnosis_stream_error, err_code, err_msg, i64_field, i64_vec_field,
    ndjson_response, ok, ok_empty, parse_port_ranges, port_in_ranges, resolve_public_host_port,
    str_field, ApiResult, DiagnosisEmitter,
};
use crate::state::AppState;
use axum::{
    extract::{Extension, State},
    Json,
};
use chrono::Utc;
use flyx_common::nft::parse_multi_target;
use flyx_common::protocol::normalized_strategy;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use tokio::time::Duration;
use tracing::warn;


/// Well-known service ports a non-admin user may not claim as a forward
/// entry port: DNAT on these would hijack the node's own services
/// (SSH/MySQL/panel/...) for anyone connecting. Admins are exempt (they
/// own the node), and auto-allocation skips these for everyone. This is
/// in addition to the admin-configured per-node port range
/// (`node.port`, default 1000-65535), which is checked separately.
pub(crate) const RESERVED_ENTRY_PORTS: &[u16] = &[
    22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587, 631, 636,
    993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2181, 2375, 2376, 3128, 3306, 3389, 4369,
    5432, 5601, 5672, 5900, 5984, 6000, 6365, 6379, 6443, 8000, 8080, 8081, 8443, 8888, 9000,
    9090, 9200, 9300, 11211, 15672, 27017, 51820,
];

pub(crate) fn is_reserved_entry_port(port: u16) -> bool {
    port < 1024 || RESERVED_ENTRY_PORTS.contains(&port)
}

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        other => other,
    }
}

/// Does `candidate` belong to the node's declared address set? Entries may
/// be plain IPs or CIDRs (extra_ips is free-form admin text split on
/// commas/semicolons/whitespace/newlines).
pub(crate) fn ip_in_node_address_set(candidate: &str, declared: &[String]) -> bool {
    let Ok(want) = candidate.trim().trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() else {
        return false;
    };
    let want = normalize_ip(want);
    for entry in declared {
        for part in entry.split([',', ';', '\n', ' ', '\t']) {
            let part = part.trim().trim_start_matches('[').trim_end_matches(']');
            if part.is_empty() {
                continue;
            }
            if let Ok(ip) = part.parse::<std::net::IpAddr>() {
                if normalize_ip(ip) == want {
                    return true;
                }
            } else if let Some((net, prefix)) = part.split_once('/') {
                if let (Ok(net_ip), Ok(prefix)) =
                    (net.trim().parse::<std::net::IpAddr>(), prefix.trim().parse::<u32>())
                {
                    if cidr_contains(normalize_ip(net_ip), prefix, want) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn cidr_contains(net: std::net::IpAddr, prefix: u32, ip: std::net::IpAddr) -> bool {
    match (net, ip) {
        (std::net::IpAddr::V4(n), std::net::IpAddr::V4(i)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(n) & mask) == (u32::from(i) & mask)
        }
        (std::net::IpAddr::V6(n), std::net::IpAddr::V6(i)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(n) & mask) == (u128::from(i) & mask)
        }
        _ => false,
    }
}

/// Entry-node declared addresses: server_ip / v4 / v6 / extra_ips plus the
/// tunnel hop's connect_ip.
fn entry_node_addresses(conn: &rusqlite::Connection, tunnel_id: i64) -> Option<(i64, Vec<String>)> {
    let hops = load_tunnel_hops(conn, tunnel_id);
    let entry = hops.first()?;
    let row: Option<(String, Option<String>, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT server_ip, server_ip_v4, server_ip_v6, extra_ips FROM node WHERE id = ?1",
            params![entry.node_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .ok()
        .flatten();
    let mut declared = vec![entry.connect_ip.clone()];
    if let Some((a, b, c, d)) = row {
        declared.push(a);
        declared.extend([b, c, d].into_iter().flatten());
    }
    Some((entry.node_id, declared))
}

/// M12 validation for non-admin forward writes. `existing_port`/
/// `existing_in_ip` grandfather the forward's current values on update so
/// legacy rules stay editable.
fn parse_listening_ports(raw: &str) -> HashSet<u16> {
    raw.split(',')
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .collect()
}

fn validate_entry_binding(
    conn: &rusqlite::Connection,
    tunnel_id: i64,
    requested_port: i64,
    in_ip: &str,
    existing_port: i64,
    existing_in_ip: &str,
) -> Result<(), String> {
    let entry = entry_node_addresses(conn, tunnel_id);
    if requested_port > 0
        && requested_port != existing_port
        && requested_port <= 65535
        && is_reserved_entry_port(requested_port as u16)
    {
        return Err(format!(
            "端口 {requested_port} 为系统/服务保留端口，普通用户不可占用，请更换或留空自动分配"
        ));
    }
    if requested_port > 0 && requested_port != existing_port && requested_port <= 65535 {
        if let Some((node_id, _)) = &entry {
            let raw: String = conn
                .query_row(
                    "SELECT COALESCE(listen_ports, '') FROM node WHERE id = ?1",
                    params![node_id],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten()
                .unwrap_or_default();
            if parse_listening_ports(&raw).contains(&(requested_port as u16)) {
                return Err(format!(
                    "端口 {requested_port} 已被节点上的监听服务占用，请更换或留空自动分配"
                ));
            }
        }
    }
    let ip = in_ip.trim();
    if !ip.is_empty() && ip != existing_in_ip.trim() {
        let Some((_nid, declared)) = entry else {
            return Err("隧道缺少入口服务器配置".into());
        };
        if !ip_in_node_address_set(ip, &declared) {
            return Err("入口 IP 不属于该入口节点，请留空或填写节点已登记的 IP".into());
        }
    }
    Ok(())
}

/// M16: per-user write rate limit. Admins exempt.
async fn check_forward_write_rate(state: &AppState, auth: &AuthUser) -> Option<ApiResult> {
    if auth.role_id == 0 {
        return None;
    }
    if state
        .check_rate_limit_ns("fwd_write", &auth.user_id.to_string(), 30, 60)
        .await
    {
        None
    } else {
        Some(err_code(429, "转发操作过于频繁，请稍后重试"))
    }
}

async fn check_forward_batch_rate(state: &AppState, auth: &AuthUser) -> Option<ApiResult> {
    if auth.role_id == 0 {
        return None;
    }
    if state
        .check_rate_limit_ns("fwd_batch", &auth.user_id.to_string(), 6, 60)
        .await
    {
        None
    } else {
        Some(err_code(429, "批量转发操作过于频繁，请稍后重试"))
    }
}

/// M16: debounce per-node nft syncs. Each schedule bumps the node's
/// generation; only the last schedule inside the window actually syncs,
/// and because sync rebuilds from DB state the final state is never lost.
/// Admin writes sync immediately (and surface errors) as before.
fn schedule_node_sync(state: &AppState, node_id: i64) {
    let generation = {
        let mut map = state
            .nft_runtime
            .node_sync_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(node_id).or_insert(0);
        *entry += 1;
        *entry
    };
    let st = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let is_latest = {
            let mut map = st
                .nft_runtime
                .node_sync_debounce
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.get(&node_id) == Some(&generation) {
                map.remove(&node_id);
                true
            } else {
                false
            }
        };
        if is_latest && st.ws.is_node_online(node_id).await {
            if let Err(err) = sync_node_nft_forwards(&st, node_id).await {
                tracing::warn!(node_id, %err, "debounced nft sync failed");
            }
        }
    });
}

/// Sync affected nodes: immediately for admins (errors returned), debounced
/// for regular users (errors logged by the background sync).
async fn sync_nodes_after_write(
    state: &AppState,
    auth: &AuthUser,
    nodes: impl IntoIterator<Item = i64>,
) -> Vec<String> {
    let mut errs = Vec::new();
    for nid in nodes {
        if nid <= 0 {
            continue;
        }
        if auth.role_id == 0 {
            if state.ws.is_node_online(nid).await {
                if let Err(e) = sync_node_nft_forwards(state, nid).await {
                    errs.push(format!("节点#{nid}: {e}"));
                }
            }
        } else {
            schedule_node_sync(state, nid);
        }
    }
    errs
}

#[derive(Debug, Clone)]
pub(crate) struct TunnelHop {
    pub node_id: i64,
    pub chain_type: i32,
    pub inx: i64,
    pub connect_ip: String,
    pub port_spec: String,
    pub node_name: String,
    pub external: bool,
    pub probe_port: u16,
}

/// Pick a hop's connect address honoring the tunnel ip_preference
/// ("" auto / "v4" / "v6"). An explicitly configured connect_ip always
/// wins (admin pinned it); otherwise the preferred family's address
/// is used, falling back to the other family, then server_ip (which
/// may be a domain). Auto keeps the historical v4-first order.
pub(crate) fn pick_connect_ip(
    ip_preference: &str,
    explicit: &str,
    server_ip: &str,
    server_ip_v4: &str,
    server_ip_v6: &str,
) -> String {
    let explicit = explicit.trim();
    if !explicit.is_empty() {
        return explicit.to_string();
    }
    let v4 = server_ip_v4.trim();
    let v6 = server_ip_v6.trim();
    let base = server_ip.trim();
    let base_is_v6 = base
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false);
    let candidates: [&str; 3] = match ip_preference.trim() {
        "v6" => [v6, if base_is_v6 { base } else { "" }, v4],
        "v4" => [v4, if base_is_v6 { "" } else { base }, v6],
        _ => [v4, base, v6],
    };
    for c in candidates {
        if !c.is_empty() {
            return c.to_string();
        }
    }
    base.to_string()
}

pub(crate) fn load_tunnel_hops(conn: &rusqlite::Connection, tunnel_id: i64) -> Vec<TunnelHop> {
    let ip_preference: String = conn
        .query_row(
            "SELECT COALESCE(ip_preference, '') FROM tunnel WHERE id = ?1",
            params![tunnel_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut stmt = match conn.prepare(
        "SELECT ct.node_id, CAST(ct.chain_type AS INTEGER), COALESCE(ct.inx, 0),
                COALESCE(ct.connect_ip, ''), COALESCE(n.server_ip, ''),
                COALESCE(n.server_ip_v4, ''), COALESCE(n.server_ip_v6, ''),
                COALESCE(n.port, '1-65535'), COALESCE(n.name, ''),
                COALESCE(n.forward_mode, 'agent'), COALESCE(n.probe_port, 0)
         FROM chain_tunnel ct
         JOIN node n ON n.id = ct.node_id
         WHERE ct.tunnel_id = ?1
         ORDER BY CASE ct.chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 WHEN '3' THEN 3 ELSE 4 END ASC,
                  COALESCE(ct.inx, 0) ASC, ct.id ASC",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let rows: Vec<(i64, i32, i64, String, String, String, String, String, String, String, i64)> = stmt
        .query_map(params![tunnel_id], |r| {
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
        .unwrap_or_default();
    rows.into_iter()
        .map(
            |(node_id, chain_type, inx, explicit, server_ip, v4, v6, port_spec, node_name, forward_mode, probe_port)| {
                TunnelHop {
                    node_id,
                    chain_type,
                    inx,
                    connect_ip: pick_connect_ip(&ip_preference, &explicit, &server_ip, &v4, &v6),
                    port_spec,
                    node_name,
                    external: forward_mode == "external",
                    probe_port: u16::try_from(probe_port).unwrap_or(0),
                }
            },
        )
        .collect()
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

pub(crate) fn rebuild_forward_ports(
    tx: &rusqlite::Connection,
    forward_id: i64,
    tunnel_id: i64,
    requested_entry_port: i64,
    entry_in_ip: &str,
) -> Result<(u16, Vec<i64>), String> {
    // Preserve direct-inbound relays (external entry forwarding directly to
    // the downstream node's inbound port without an intermediate nft DNAT).
    let existing_direct_port: Option<u16> = tx
        .query_row(
            "SELECT ib.port FROM node_inbound_relay r
             JOIN node_inbound ib ON ib.id = r.inbound_id
             WHERE r.forward_id = ?1 AND COALESCE(r.direct_inbound, 0) = 1 LIMIT 1",
            params![forward_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0);
    rebuild_forward_ports_opts(
        tx,
        forward_id,
        tunnel_id,
        requested_entry_port,
        0,
        entry_in_ip,
        existing_direct_port,
    )
}

pub(crate) fn load_agent_forward_ports(
    conn: &rusqlite::Connection,
    forward_id: i64,
) -> Result<Vec<(i64, u16)>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT fp.node_id, fp.port
             FROM forward_port fp
             JOIN node n ON n.id = fp.node_id
             WHERE fp.forward_id = ?1
               AND COALESCE(n.forward_mode, 'agent') != 'external'
             ORDER BY fp.hop_index ASC",
        )
        .map_err(|e| format!("查询转发端口失败: {e}"))?;
    let rows = stmt
        .query_map(params![forward_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(|e| format!("读取转发端口失败: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        let (nid, p) = row.map_err(|e| format!("解析转发端口失败: {e}"))?;
        if nid > 0 && p > 0 && p <= 65535 {
            out.push((nid, p as u16));
        }
    }
    Ok(out)
}

fn mark_forward_pause_pending_in_tx(
    tx: &rusqlite::Connection,
    forward_id: i64,
    now: i64,
) -> Result<(), rusqlite::Error> {
    tx.execute(
        "INSERT INTO nft_rule_binding (forward_id, node_id, in_port, protocols, target_addr, bind_ip, rule_hash, status, last_error, applied_time, created_time, updated_time)
         SELECT fp.forward_id, fp.node_id, fp.port, 'tcp,udp', COALESCE(fp.target_addr, ''), COALESCE(fp.in_ip, ''), '', 'pause_pending', '', 0, ?2, ?2
         FROM forward_port fp
         JOIN node n ON n.id = fp.node_id
         WHERE fp.forward_id = ?1
           AND COALESCE(n.forward_mode, 'agent') != 'external'
         ON CONFLICT(forward_id, node_id) DO UPDATE SET
            in_port = excluded.in_port,
            status = 'pause_pending',
            updated_time = excluded.updated_time",
        params![forward_id, now],
    )?;
    Ok(())
}

pub(crate) fn rebuild_forward_ports_opts(
    tx: &rusqlite::Connection,
    forward_id: i64,
    tunnel_id: i64,
    requested_entry_port: i64,
    requested_next_hop_port: i64,
    entry_in_ip: &str,
    direct_inbound_port: Option<u16>,
) -> Result<(u16, Vec<i64>), String> {
    let hops = load_tunnel_hops(tx, tunnel_id);
    if hops.is_empty() {
        return Err("隧道缺少入口服务器配置".into());
    }

    // Keyed by (node, hop_index): a port belonging to a different hop
    // must not be reused as this tunnel's entry/middle port (that
    // let a non-admin landing-hop port become an entry binding).
    let mut old_ports: HashMap<(i64, i64), i64> = HashMap::new();
    let mut affected: HashSet<i64> = HashSet::new();
    if let Ok(mut stmt) =
        tx.prepare("SELECT node_id, port, COALESCE(hop_index, 0) FROM forward_port WHERE forward_id = ?1")
    {
        if let Ok(rows) = stmt.query_map(params![forward_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        }) {
            for (nid, p, hop) in rows.flatten() {
                if nid > 0 {
                    affected.insert(nid);
                    old_ports.insert((nid, hop), p);
                }
            }
        }
    }

    // Direct-inbound mode for a 2-hop external entry -> landing agent tunnel:
    // record only hop 0 (external entry port -> landing connect_ip:ib_port) so
    // the landing agent does not allocate or conflict with the inbound port.
    if let Some(ib_port) = direct_inbound_port {
        if hops.len() == 2 && hops[0].external {
            if hops[1].connect_ip.is_empty() {
                return Err(format!("服务器 {} 缺少连接IP", hops[1].node_name));
            }
            let entry_port = if requested_entry_port > 0 {
                allocate_port(
                    tx,
                    hops[0].node_id,
                    &hops[0].port_spec,
                    requested_entry_port,
                    Some(forward_id),
                )?
            } else if let Some(&prev_port) = old_ports.get(&(hops[0].node_id, 0)) {
                allocate_port(
                    tx,
                    hops[0].node_id,
                    &hops[0].port_spec,
                    prev_port,
                    Some(forward_id),
                )
                .or_else(|_| {
                    allocate_port(tx, hops[0].node_id, &hops[0].port_spec, 0, Some(forward_id))
                })?
            } else {
                allocate_port(tx, hops[0].node_id, &hops[0].port_spec, 0, Some(forward_id))?
            };

            tx.execute(
                "DELETE FROM forward_port WHERE forward_id = ?1",
                params![forward_id],
            )
            .map_err(|e| format!("清理转发端口失败: {e}"))?;

            let target_addr = format_host_port(&hops[1].connect_ip, ib_port);
            tx.execute(
                "INSERT INTO forward_port (forward_id, node_id, port, in_ip, hop_index, target_addr)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                params![
                    forward_id,
                    hops[0].node_id,
                    entry_port as i64,
                    entry_in_ip,
                    target_addr
                ],
            )
            .map_err(|e| format!("分配转发端口失败: {e}"))?;

            tx.execute(
                "DELETE FROM forward_unblock_pending
                 WHERE forward_id = ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM forward_port fp
                       WHERE fp.forward_id = forward_unblock_pending.forward_id
                         AND fp.node_id = forward_unblock_pending.node_id
                         AND fp.port = forward_unblock_pending.port
                   )",
                params![forward_id],
            )
            .map_err(|e| format!("清理过期解封队列失败: {e}"))?;

            let agent_affected: Vec<i64> = affected
                .into_iter()
                .filter(|nid| {
                    tx.query_row(
                        "SELECT COALESCE(forward_mode, 'agent') != 'external' FROM node WHERE id = ?1",
                        params![nid],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(1)
                        != 0
                })
                .collect();
            return Ok((entry_port, agent_affected));
        }
    }

    let mut allocated_ports: Vec<u16> = Vec::with_capacity(hops.len());
    for (idx, hop) in hops.iter().enumerate() {
        if idx > 0 && hop.connect_ip.is_empty() {
            return Err(format!("服务器 {} 缺少连接IP", hop.node_name));
        }
        let port = if idx == 0 && requested_entry_port > 0 {
            allocate_port(
                tx,
                hop.node_id,
                &hop.port_spec,
                requested_entry_port,
                Some(forward_id),
            )?
        } else if idx == 1 && hops[0].external && requested_next_hop_port > 0 {
            allocate_port(
                tx,
                hop.node_id,
                &hop.port_spec,
                requested_next_hop_port,
                Some(forward_id),
            )?
        } else if let Some(&prev_port) = old_ports.get(&(hop.node_id, idx as i64)) {
            allocate_port(tx, hop.node_id, &hop.port_spec, prev_port, Some(forward_id))
                .or_else(|_| allocate_port(tx, hop.node_id, &hop.port_spec, 0, Some(forward_id)))?
        } else {
            allocate_port(tx, hop.node_id, &hop.port_spec, 0, Some(forward_id))?
        };
        allocated_ports.push(port);
    }

    tx.execute(
        "DELETE FROM forward_port WHERE forward_id = ?1",
        params![forward_id],
    )
    .map_err(|e| format!("清理转发端口失败: {e}"))?;

    for (idx, hop) in hops.iter().enumerate() {
        let port = allocated_ports[idx];
        let in_ip_val = if idx == 0 { entry_in_ip } else { "" };
        let target_addr = if idx + 1 < hops.len() {
            format_host_port(&hops[idx + 1].connect_ip, allocated_ports[idx + 1])
        } else {
            String::new()
        };
        tx.execute(
            "INSERT INTO forward_port (forward_id, node_id, port, in_ip, hop_index, target_addr)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                forward_id,
                hop.node_id,
                port as i64,
                in_ip_val,
                idx as i64,
                target_addr
            ],
        )
        .map_err(|e| format!("分配转发端口失败: {e}"))?;
        if !hop.external {
            affected.insert(hop.node_id);
        }
    }

    tx.execute(
        "DELETE FROM forward_unblock_pending
         WHERE forward_id = ?1
           AND NOT EXISTS (
               SELECT 1 FROM forward_port fp
               WHERE fp.forward_id = forward_unblock_pending.forward_id
                 AND fp.node_id = forward_unblock_pending.node_id
                 AND fp.port = forward_unblock_pending.port
           )",
        params![forward_id],
    )
    .map_err(|e| format!("清理过期解封队列失败: {e}"))?;

    // Never return agentless external entry nodes for nft_sync: they have no
    // agent and would otherwise trigger false "节点离线，规则未下发" warnings.
    let agent_affected: Vec<i64> = affected
        .into_iter()
        .filter(|nid| {
            tx.query_row(
                "SELECT COALESCE(forward_mode, 'agent') != 'external' FROM node WHERE id = ?1",
                params![nid],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(1)
                != 0
        })
        .collect();

    Ok((allocated_ports[0], agent_affected))
}

type ForwardListRow = (
    i64,
    i64,
    String,
    String,
    i64,
    Option<String>,
    Option<f64>,
    String,
    i64,
    i64,
    i32,
    i64,
    i64,
    Option<i64>,
    String,
    Option<String>,
    i32,
    String,
);

pub async fn forward_list(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let sql = if auth.role_id == 0 {
        "SELECT f.id, f.user_id, f.user_name, f.name, f.tunnel_id, t.name, t.traffic_ratio, f.remote_addr, f.in_flow, f.out_flow, f.status, f.inx, f.updated_time, fp.port, COALESCE(fp.in_ip, ''), n.server_ip, COALESCE(t.type, 1), COALESCE(f.strategy, 'fifo')
         FROM forward f
         LEFT JOIN tunnel t ON t.id = f.tunnel_id
         LEFT JOIN forward_port fp ON fp.forward_id = f.id AND fp.hop_index = 0
         LEFT JOIN node n ON n.id = fp.node_id
         ORDER BY f.inx ASC, f.id ASC"
    } else {
        "SELECT f.id, f.user_id, f.user_name, f.name, f.tunnel_id, t.name, t.traffic_ratio, f.remote_addr, f.in_flow, f.out_flow, f.status, f.inx, f.updated_time, fp.port, COALESCE(fp.in_ip, ''), n.server_ip, COALESCE(t.type, 1), COALESCE(f.strategy, 'fifo')
         FROM forward f
         LEFT JOIN tunnel t ON t.id = f.tunnel_id
         LEFT JOIN forward_port fp ON fp.forward_id = f.id AND fp.hop_index = 0
         LEFT JOIN node n ON n.id = fp.node_id
         WHERE f.user_id = ?1
         ORDER BY f.inx ASC, f.id ASC"
    };

    let Ok(mut stmt) = conn.prepare(sql) else {
        return err_code(-2, "数据库错误");
    };
    let mut hop_paths_cache: HashMap<i64, Vec<String>> = HashMap::new();
    let rows_raw: Vec<ForwardListRow> = if auth.role_id == 0 {
        stmt.query_map([], |r| {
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
                r.get(11)?,
                r.get(12)?,
                r.get(13)?,
                r.get(14)?,
                r.get(15)?,
                r.get(16)?,
                r.get(17)?,
            ))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default()
    } else {
        stmt.query_map(params![auth.user_id], |r| {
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
                r.get(11)?,
                r.get(12)?,
                r.get(13)?,
                r.get(14)?,
                r.get(15)?,
                r.get(16)?,
                r.get(17)?,
            ))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default()
    };

    let mut list = Vec::with_capacity(rows_raw.len());
    for (
        id,
        user_id,
        user_name,
        name,
        tunnel_id,
        tunnel_name,
        ratio,
        remote_addr,
        in_flow,
        out_flow,
        status,
        inx,
        updated_time,
        in_port,
        in_ip,
        node_ip,
        tunnel_type,
        strategy,
    ) in rows_raw
    {
        let hop_path = hop_paths_cache
            .entry(tunnel_id)
            .or_insert_with(|| {
                load_tunnel_hops(&conn, tunnel_id)
                    .into_iter()
                    .map(|h| h.node_name)
                    .collect()
            })
            .clone();
        let hop_path: Vec<String> = if auth.role_id == 0 {
            hop_path
        } else {
            let total = hop_path.len();
            (0..total)
                .map(|i| {
                    if total <= 1 {
                        "入口".to_string()
                    } else if i == 0 {
                        "入口".to_string()
                    } else if i + 1 == total {
                        "出口".to_string()
                    } else {
                        format!("中转#{i}")
                    }
                })
                .collect()
        };
        let eff_ip = if in_ip.trim().is_empty() {
            node_ip.unwrap_or_default()
        } else {
            in_ip
        };
        let hop_count = hop_path.len().max(1);
        list.push(json!({
            "id": id,
            "userId": user_id,
            "userName": user_name,
            "name": name,
            "tunnelId": tunnel_id,
            "tunnelName": tunnel_name.unwrap_or_default(),
            "tunnelType": tunnel_type,
            "tunnelTrafficRatio": ratio.unwrap_or(1.0),
            "remoteAddr": remote_addr,
            "inFlow": in_flow,
            "outFlow": out_flow,
            "status": status,
            "inx": inx,
            "updatedTime": updated_time,
            "inPort": in_port.unwrap_or(0),
            "inIp": eff_ip,
            "hopCount": hop_count,
            "hopPath": hop_path,
            "strategy": normalized_strategy(&strategy),
        }));
    }
    ok(json!(list))
}

/// Validate a forward write's landing targets + strategy. Returns the
/// normalized comma-joined remote_addr and strategy to store. A single
/// target always stores fifo (strategy only matters multi-target).
fn validate_forward_targets(
    remote_addr: &str,
    strategy_raw: &str,
) -> Result<(String, &'static str, Vec<(String, u16)>), String> {
    let targets = parse_multi_target(remote_addr).map_err(|e| e.to_string())?;
    let strat = strategy_raw.trim().to_ascii_lowercase();
    if !strat.is_empty() && !["fifo", "round", "rand"].contains(&strat.as_str()) {
        return Err(format!("策略不合法: {strategy_raw}（应为 fifo 主备 / round 轮询 / rand 随机）"));
    }
    let strategy = if targets.len() > 1 {
        normalized_strategy(&strat)
    } else {
        "fifo"
    };
    let normalized_addr = targets
        .iter()
        .map(|(h, p)| format_host_port(h, *p))
        .collect::<Vec<_>>()
        .join(",");
    Ok((normalized_addr, strategy, targets))
}

pub async fn forward_create(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_write_rate(&state, &auth).await {
        return resp;
    }
    let name = str_field(&req, &["name"]);
    let tunnel_id = i64_field(&req, &["tunnelId"], 0);
    let remote_addr = str_field(&req, &["remoteAddr"]);
    let requested_port = i64_field(&req, &["inPort"], 0);
    let in_ip = str_field(&req, &["inIp"]);

    if name.is_empty() || tunnel_id <= 0 || remote_addr.is_empty() {
        return err_msg("转发名称、隧道和目标地址不能为空");
    }
    let (remote_addr, strategy, targets) =
        match validate_forward_targets(&remote_addr, &str_field(&req, &["strategy"])) {
            Ok(v) => v,
            Err(e) => return err_msg(e),
        };
    if auth.role_id != 0 {
        for (target_host, target_port) in &targets {
            if let Err(e) = resolve_public_host_port(target_host, *target_port).await {
                return err_msg(format!("目标地址不允许访问内网或保留地址: {e}"));
            }
        }
    }

    let (fid, created_ports, affected_nodes): (i64, Vec<(i64, u16)>, Vec<i64>) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        if auth.role_id != 0 {
            if !user_can_use_tunnel(&tx, auth.user_id, tunnel_id) {
                return err_msg("无权使用该隧道或隧道流量已超限");
            }
            if !user_tunnel_forward_count_ok(&tx, auth.user_id, tunnel_id, None) {
                return err_msg("已达到该隧道转发规则数量上限");
            }
            let max_num: i64 = tx
                .query_row("SELECT num FROM \"user\" WHERE id = ?1", params![auth.user_id], |r| r.get(0))
                .unwrap_or(0);
            let cur_num: i64 = tx
                .query_row("SELECT COUNT(*) FROM forward WHERE user_id = ?1", params![auth.user_id], |r| r.get(0))
                .unwrap_or(0);
            if max_num > 0 && cur_num >= max_num {
                return err_msg("已达到转发规则数量上限");
            }
            if let Err(reason) = check_user_quota_and_expiry(&tx, auth.user_id) {
                return err_msg(reason);
            }
        }

        let tunnel_status: Option<i32> = tx
            .query_row("SELECT status FROM tunnel WHERE id = ?1", params![tunnel_id], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        match tunnel_status {
            None => return err_msg("隧道不存在"),
            Some(s) if s != 1 => return err_msg("隧道已禁用，无法创建转发"),
            _ => {}
        }
        if auth.role_id != 0 {
            if let Err(e) = validate_entry_binding(&tx, tunnel_id, requested_port, &in_ip, 0, "") {
                return err_msg(e);
            }
        }

        let now = Utc::now().timestamp_millis();
        let inx: i64 = tx
            .query_row("SELECT COALESCE(MAX(inx), -1) + 1 FROM forward", [], |r| r.get(0))
            .unwrap_or(0);

        if let Err(e) = tx.execute(
            "INSERT INTO forward (user_id, user_name, name, tunnel_id, remote_addr, strategy, created_time, updated_time, status, inx)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, ?8)",
            params![auth.user_id, auth.username, name, tunnel_id, remote_addr, strategy, now, inx],
        ) {
            return err_code(-2, format!("创建转发失败: {e}"));
        }
        let fid = tx.last_insert_rowid();
        let requested_next_hop_port = i64_field(&req, &["nextHopPort", "next_hop_port"], 0);
        if !(0..=65535).contains(&requested_next_hop_port) {
            return err_msg("下一跳端口必须在 1-65535 之间（留空自动分配）");
        }
        if auth.role_id != 0
            && requested_next_hop_port > 0
            && is_reserved_entry_port(requested_next_hop_port as u16)
        {
            return err_msg(format!(
                "端口 {requested_next_hop_port} 为系统/服务保留端口，普通用户不可占用，请更换或留空自动分配"
            ));
        }
        let (_, nodes) = match rebuild_forward_ports_opts(
            &tx,
            fid,
            tunnel_id,
            requested_port,
            requested_next_hop_port,
            &in_ip,
            None,
        ) {
            Ok(v) => v,
            Err(e) => return err_msg(e),
        };
        let created_ports = match load_agent_forward_ports(&tx, fid) {
            Ok(v) => v,
            Err(e) => return err_code(-2, e),
        };
        if tx.commit().is_err() {
            return err_code(-2, "提交转发创建失败");
        }
        (fid, created_ports, nodes)
    };

    let mut errs = Vec::new();
    for (nid, port) in created_ports {
        if let Err(e) = crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
        {
            errs.push(format!("节点#{nid}: {e}"));
        }
    }
    let sync_errs = sync_nodes_after_write(&state, &auth, affected_nodes).await;
    errs.extend(sync_errs);
    if !errs.is_empty() {
        return err_msg(format!(
            "转发已保存，但下发 Agent nftables 规则失败: {}",
            errs.join("; ")
        ));
    }

    ok_empty()
}

pub async fn forward_update(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_write_rate(&state, &auth).await {
        return resp;
    }
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    let tunnel_id = i64_field(&req, &["tunnelId"], 0);
    let remote_addr = str_field(&req, &["remoteAddr"]);
    let requested_port = i64_field(&req, &["inPort"], 0);
    let has_in_ip_field = req.get("inIp").is_some();
    let explicit_in_ip = str_field(&req, &["inIp"]);

    if id <= 0 || name.is_empty() || remote_addr.is_empty() {
        return err_msg("转发参数不完整");
    }
    // Ownership check before DNS/SSRF validation so a non-owner cannot
    // use update as a DNS/SSRF oracle (or trigger resolution for
    // another user's forward).
    if auth.role_id != 0 {
        let owner: Option<i64> = {
            let Ok(conn) = state.db.get() else {
                return err_code(-2, "数据库错误");
            };
            conn.query_row(
                "SELECT user_id FROM forward WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
        };
        match owner {
            None => return err_msg("转发不存在"),
            Some(owner_id) if owner_id != auth.user_id => {
                return err_code(403, "无权操作此转发")
            }
            Some(_) => {}
        }
    }
    let (remote_addr, strategy, targets) =
        match validate_forward_targets(&remote_addr, &str_field(&req, &["strategy"])) {
            Ok(v) => v,
            Err(e) => return err_msg(e),
        };
    if auth.role_id != 0 {
        for (target_host, target_port) in &targets {
            if let Err(e) = resolve_public_host_port(target_host, *target_port).await {
                return err_msg(format!("目标地址不允许访问内网或保留地址: {e}"));
            }
        }
    }

    let (owner_id_for_enforce, cur_status_for_enforce, active_ports, affected_nodes): (i64, i32, Vec<(i64, u16)>, Vec<i64>) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let row: Option<(i64, i64, i32)> = tx
            .query_row(
                "SELECT user_id, tunnel_id, status FROM forward WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((owner_id, cur_tid, cur_status)) = row else {
            return err_msg("转发不存在");
        };
        if auth.role_id != 0 && owner_id != auth.user_id {
            return err_code(403, "无权操作此转发");
        }
        let target_tid = if tunnel_id > 0 { tunnel_id } else { cur_tid };
        if auth.role_id != 0 {
            if !user_can_use_tunnel(&tx, auth.user_id, target_tid) {
                return err_code(403, "无权使用目标隧道或隧道流量已超限");
            }
            if target_tid != cur_tid
                && !user_tunnel_forward_count_ok(&tx, auth.user_id, target_tid, Some(id))
            {
                return err_msg("已达到目标隧道转发规则数量上限");
            }
            if let Err(reason) = check_user_quota_and_expiry(&tx, auth.user_id) {
                return err_msg(reason);
            }
        }
        let tunnel_status: Option<i32> = tx
            .query_row("SELECT status FROM tunnel WHERE id = ?1", params![target_tid], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        match tunnel_status {
            None => return err_msg("目标隧道不存在"),
            Some(s) if s != 1 => return err_msg("目标隧道已禁用"),
            _ => {}
        }
        let now = Utc::now().timestamp_millis();
        if let Err(e) = tx.execute(
            "UPDATE forward SET name = ?1, tunnel_id = ?2, remote_addr = ?3, strategy = ?4, updated_time = ?5 WHERE id = ?6",
            params![name, target_tid, remote_addr, strategy, now, id],
        ) {
            return err_code(-2, format!("更新转发失败: {e}"));
        }
        let new_entry_nid: Option<i64> = tx
            .query_row(
                "SELECT node_id FROM chain_tunnel WHERE tunnel_id = ?1 ORDER BY CASE chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 ELSE 3 END, inx ASC, id ASC LIMIT 1",
                params![target_tid],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let old_entry_row: Option<(i64, i64, String)> = tx
            .query_row(
                "SELECT node_id, port, COALESCE(in_ip, '') FROM forward_port WHERE forward_id = ?1 AND hop_index = 0 LIMIT 1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten();
        let same_entry_node = old_entry_row
            .as_ref()
            .is_some_and(|(old_nid, _, _)| new_entry_nid == Some(*old_nid));
        let effective_in_ip = if has_in_ip_field {
            explicit_in_ip.clone()
        } else if same_entry_node {
            old_entry_row
                .as_ref()
                .map(|(_, _, ip)| ip.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        if auth.role_id != 0 {
            let (existing_port, existing_ip) = if same_entry_node {
                old_entry_row
                    .as_ref()
                    .map(|(_, p, ip)| (*p, ip.clone()))
                    .unwrap_or((0, String::new()))
            } else {
                // Entry node changed: never grandfather the previous
                // node's port/in_ip onto the new entry node.
                (0, String::new())
            };
            if let Err(e) = validate_entry_binding(
                &tx,
                target_tid,
                requested_port,
                &effective_in_ip,
                existing_port,
                &existing_ip,
            ) {
                return err_msg(e);
            }
        }
        let requested_next_hop_port = i64_field(&req, &["nextHopPort", "next_hop_port"], 0);
        if !(0..=65535).contains(&requested_next_hop_port) {
            return err_msg("下一跳端口必须在 1-65535 之间（留空自动分配）");
        }
        if auth.role_id != 0
            && requested_next_hop_port > 0
            && is_reserved_entry_port(requested_next_hop_port as u16)
        {
            return err_msg(format!(
                "端口 {requested_next_hop_port} 为系统/服务保留端口，普通用户不可占用，请更换或留空自动分配"
            ));
        }
        let (_, nodes) = match if requested_next_hop_port > 0 {
            rebuild_forward_ports_opts(
                &tx,
                id,
                target_tid,
                requested_port,
                requested_next_hop_port,
                &effective_in_ip,
                None,
            )
        } else {
            rebuild_forward_ports(&tx, id, target_tid, requested_port, &effective_in_ip)
        } {
            Ok(v) => v,
            Err(e) => return err_msg(e),
        };
        let restored = match crate::nft_sync::restore_quota_paused_forwards_in_tx(&tx, &[id], now) {
            Ok(v) => v,
            Err(e) => return err_code(-2, format!("恢复配额暂停转发失败: {e}")),
        };
        let effective_status = if cur_status == 1 || !restored.is_empty() {
            1
        } else {
            cur_status
        };
        let active_ports = if effective_status == 1 {
            match load_agent_forward_ports(&tx, id) {
                Ok(v) => v,
                Err(e) => return err_code(-2, e),
            }
        } else {
            Vec::new()
        };
        if tx.commit().is_err() {
            return err_code(-2, "提交转发更新失败");
        }
        (owner_id, effective_status, active_ports, nodes)
    };

    let mut errs = Vec::new();
    for (nid, port) in active_ports {
        if let Err(e) = crate::nft_sync::unblock_forward_port_or_queue(&state, id, nid, port).await
        {
            errs.push(format!("节点#{nid}: {e}"));
        }
    }
    let sync_errs = sync_nodes_after_write(&state, &auth, affected_nodes).await;
    errs.extend(sync_errs);
    if auth.role_id == 0 && owner_id_for_enforce != auth.user_id && cur_status_for_enforce == 1 {
        crate::nft_sync::enforce_user_forward_quota(&state, owner_id_for_enforce).await;
    }
    if !errs.is_empty() {
        return err_msg(format!("更新规则成功，但下发 Agent 失败: {}", errs.join("; ")));
    }
    ok_empty()
}

pub async fn forward_delete(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    delete_forward_impl(&state, &auth, i64_field(&req, &["id"], 0)).await
}

pub async fn forward_force_delete(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    delete_forward_impl(&state, &auth, i64_field(&req, &["id"], 0)).await
}

async fn delete_forward_impl(state: &AppState, auth: &AuthUser, id: i64) -> ApiResult {
    if let Some(resp) = check_forward_write_rate(state, auth).await {
        return resp;
    }
    // H8: bill tail traffic before the rows disappear. Ownership is
    // checked first so a non-owner cannot trigger collects.
    {
        let pre: Option<(i64, Vec<i64>)> = state.db.get().ok().and_then(|conn| {
            let owner: i64 = conn
                .query_row("SELECT user_id FROM forward WHERE id = ?1", params![id], |r| {
                    r.get(0)
                })
                .optional()
                .ok()
                .flatten()?;
            let nids: Vec<i64> = conn
                .prepare("SELECT DISTINCT node_id FROM forward_port WHERE forward_id = ?1")
                .ok()
                .and_then(|mut stmt| {
                    stmt.query_map(params![id], |r| r.get(0))
                        .ok()
                        .map(|it| it.flatten().collect())
                })
                .unwrap_or_default();
            Some((owner, nids))
        });
        if let Some((owner_id, nids)) = pre {
            if auth.role_id == 0 || owner_id == auth.user_id {
                for nid in nids {
                    collect_node_nft_counters(state, nid).await;
                }
            }
        }
    }
    let node_ids: Vec<i64> = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let owner: Option<i64> = tx
            .query_row("SELECT user_id FROM forward WHERE id = ?1", params![id], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        let Some(owner_id) = owner else {
            return err_msg("转发不存在");
        };
        if auth.role_id != 0 && owner_id != auth.user_id {
            return err_code(403, "无权操作此转发");
        }
        let nids: Vec<i64> = tx
            .prepare("SELECT DISTINCT node_id FROM forward_port WHERE forward_id = ?1")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![id], |r| r.get(0))
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let _ = tx.execute("DELETE FROM node_inbound_relay WHERE forward_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM nft_rule_binding WHERE forward_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM forward_unblock_pending WHERE forward_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM nft_counter_state WHERE forward_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM forward WHERE id = ?1", params![id]);
        if tx.commit().is_err() {
            return err_code(-2, "提交转发删除失败");
        }
        nids
    };
    let _ = sync_nodes_after_write(state, auth, node_ids).await;
    ok_empty()
}

pub async fn forward_pause(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_write_rate(&state, &auth).await {
        return resp;
    }
    toggle_forward_status(&state, &auth, i64_field(&req, &["id"], 0), false).await
}

pub async fn forward_resume(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_write_rate(&state, &auth).await {
        return resp;
    }
    toggle_forward_status(&state, &auth, i64_field(&req, &["id"], 0), true).await
}

async fn toggle_forward_status(
    state: &AppState,
    auth: &AuthUser,
    id: i64,
    active: bool,
) -> ApiResult {
    let hop_ports: Vec<(i64, u16)> = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let row: Option<(i64, i64, i32)> = tx
            .query_row(
                "SELECT f.user_id, f.tunnel_id, t.status
                 FROM forward f
                 JOIN tunnel t ON t.id = f.tunnel_id
                 WHERE f.id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((owner_id, tunnel_id, tunnel_status)) = row else {
            return err_msg("转发不存在");
        };
        if auth.role_id != 0 && owner_id != auth.user_id {
            return err_code(403, "无权操作此转发");
        }
        if active && tunnel_status != 1 {
            return err_msg("所属隧道已禁用，无法恢复转发");
        }
        if active && auth.role_id != 0 {
            if !user_can_use_tunnel(&tx, owner_id, tunnel_id) {
                return err_code(403, "无权使用该隧道或隧道权限已过期");
            }
            if let Err(reason) = check_user_quota_and_expiry(&tx, owner_id) {
                return err_msg(reason);
            }
        }
        let ports: Vec<(i64, u16)> = tx
            .prepare(
                "SELECT node_id, port FROM forward_port WHERE forward_id = ?1 ORDER BY hop_index ASC",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map(params![id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                    .ok()
                    .map(|it| {
                        it.flatten()
                            .filter(|(_, p)| *p > 0 && *p <= 65535)
                            .map(|(nid, p)| (nid, p as u16))
                            .collect()
                    })
            })
            .unwrap_or_default();
        if ports.is_empty() {
            return err_msg("转发端口无效");
        }
        let now = Utc::now().timestamp_millis();
        let pause_reason = if active { "" } else { crate::db::FORWARD_PAUSE_MANUAL };
        if let Err(e) = tx.execute(
            "UPDATE forward SET status = ?1, paused_reason = ?2, updated_time = ?3 WHERE id = ?4",
            params![if active { 1 } else { 0 }, pause_reason, now, id],
        ) {
            return err_code(-2, format!("更新转发状态失败: {e}"));
        }
        if !active {
            if let Err(e) = tx.execute(
                "DELETE FROM forward_unblock_pending WHERE forward_id = ?1",
                params![id],
            ) {
                return err_code(-2, format!("清理待解封记录失败: {e}"));
            }
            if let Err(e) = mark_forward_pause_pending_in_tx(&tx, id, now) {
                return err_code(-2, format!("标记暂停待同步失败: {e}"));
            }
        }
        // Status flip and port snapshot commit atomically with any
        // concurrent forward update, so this pause cannot act on a port
        // the update already replaced without the update's sync seeing
        // the paused status.
        if tx.commit().is_err() {
            return err_code(-2, "提交转发状态更新失败");
        }
        ports
    };
    let mut block_errs = Vec::new();
    let mut nodes_to_sync: HashSet<i64> = HashSet::new();
    for (nid, _) in &hop_ports {
        if *nid > 0 {
            nodes_to_sync.insert(*nid);
        }
    }
    if active {
        // Resume: clear the quota block and restore DNAT on every hop.
        for (nid, port) in &hop_ports {
            if let Err(e) =
                crate::nft_sync::unblock_forward_port_or_queue(state, id, *nid, *port).await
            {
                block_errs.push(format!("节点#{nid}: {e}"));
            }
        }
        if !nodes_to_sync.is_empty() {
            let sync_errs = sync_nodes_after_write(state, auth, nodes_to_sync).await;
            block_errs.extend(sync_errs);
        }
    } else {
        // Pause: apply the paused plan FIRST so any stale active rule
        // from a racing update/plan is replaced, then confirm the block
        // on the current ports (the snapshot is committed with the
        // status flip above).
        if !nodes_to_sync.is_empty() {
            let sync_errs = sync_nodes_after_write(state, auth, nodes_to_sync).await;
            block_errs.extend(sync_errs);
        }
        for (nid, port) in &hop_ports {
            if state.ws.is_node_online(*nid).await {
                if let Err(e) =
                    reconcile_forward_port_block(state, id, *nid, *port, false).await
                {
                    block_errs.push(format!("节点#{nid}: {e}"));
                }
            }
        }
    }
    if !block_errs.is_empty() {
        return err_msg(format!(
            "状态已保存，但更新 Agent 阻断失败: {}",
            block_errs.join("; ")
        ));
    }
    ok_empty()
}

pub async fn forward_reset_flow(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if let Ok(conn) = state.db.get() {
        let now = Utc::now().timestamp_millis();
        let _ = conn.execute(
            "UPDATE forward SET in_flow = 0, out_flow = 0, updated_time = ?1 WHERE id = ?2",
            params![now, id],
        );
    }
    ok_empty()
}

/// One planned forward-diagnosis probe with display fields already
/// resolved (non-admin redaction applied at plan time). Planning is
/// separated from execution so the streaming endpoint can announce the
/// exact total and return validation errors as plain HTTP errors.
struct ForwardDiagnoseStep {
    node_id: i64,
    probe_host: String,
    port: u16,
    allow_private: bool,
    redact_msg: bool,
    description: String,
    display_node_name: String,
    display_node_id: String,
    display_target_ip: String,
    display_target_port: u16,
    chain_type: i32,
    inx: i64,
}

impl ForwardDiagnoseStep {
    fn skeleton(&self) -> Value {
        json!({
            "success": false,
            "diagnosing": true,
            "description": self.description,
            "nodeName": self.display_node_name,
            "nodeId": self.display_node_id,
            "targetIp": self.display_target_ip,
            "targetPort": self.display_target_port,
            "averageTime": 0.0,
            "packetLoss": 0.0,
            "fromChainType": self.chain_type,
            "fromInx": self.inx,
            "inIp": "",
            "message": "诊断中…",
        })
    }

    fn failure(&self, message: String) -> Value {
        let mut item = self.skeleton();
        item["diagnosing"] = json!(false);
        item["packetLoss"] = json!(100.0);
        item["message"] = json!(if self.redact_msg {
            "中间跳连接探测失败".to_string()
        } else {
            message
        });
        item
    }
}

struct ForwardDiagnosePlan {
    forward_name: String,
    steps: Vec<ForwardDiagnoseStep>,
}

async fn prepare_forward_diagnose(
    state: &AppState,
    auth: &AuthUser,
    req: &Value,
) -> Result<ForwardDiagnosePlan, (i32, String)> {
    if !state
        .check_rate_limit_ns("diag_user", &auth.user_id.to_string(), 10, 60)
        .await
    {
        return Err((429, "探测请求过于频繁，请稍后重试".to_string()));
    }
    let id = i64_field(req, &["forwardId", "id"], 0);
    let (fname, remote_addr, hops) = {
        let conn = state.db.get().map_err(|_| (-2, "数据库错误".to_string()))?;
        let row: Option<(i64, i64, i32, String, String)> = conn
            .query_row(
                "SELECT user_id, tunnel_id, status, name, remote_addr FROM forward WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((owner_id, tunnel_id, f_status, fname, remote_addr)) = row else {
            return Err((-1, "转发不存在".to_string()));
        };
        if auth.role_id != 0 {
            if owner_id != auth.user_id {
                return Err((403, "无权操作此转发".to_string()));
            }
            if f_status != 1 {
                return Err((-1, "当前转发规则已暂停或停用".to_string()));
            }
            if !user_can_use_tunnel(&conn, auth.user_id, tunnel_id) {
                return Err((403, "无权使用该隧道或隧道流量已超限".to_string()));
            }
            if let Err(reason) = check_user_quota_and_expiry(&conn, auth.user_id) {
                return Err((-1, reason.to_string()));
            }
        }
        let hops: Vec<(i64, i64, String, String)> = conn
            .prepare(
                "SELECT fp.hop_index, fp.node_id, COALESCE(n.name, ''), COALESCE(fp.target_addr, '')
                 FROM forward_port fp
                 JOIN node n ON n.id = fp.node_id
                 WHERE fp.forward_id = ?1
                 ORDER BY fp.hop_index ASC",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        if hops.is_empty() {
            return Err((-1, "转发缺少节点配置".to_string()));
        }
        (fname, remote_addr, hops)
    };

    // Multi-target forwards diagnose every landing target.
    let landing_targets = parse_multi_target(&remote_addr)
        .map_err(|_| (-1, "目标地址格式无效".to_string()))?;
    let non_admin_resolved_ips: Vec<String> = if auth.role_id != 0 {
        let mut ips = Vec::new();
        for (host, port) in &landing_targets {
            match resolve_public_host_port(host, *port).await {
                Ok(addr) => ips.push(addr.ip().to_string()),
                Err(e) => {
                    return Err((
                        -1,
                        format!("目标地址不允许探测内网或保留地址: {e}"),
                    ))
                }
            }
        }
        ips
    } else {
        Vec::new()
    };

    let hop_count = hops.len();
    let _hop_names: Vec<String> = hops.iter().map(|h| h.2.clone()).collect();
    let mut steps = Vec::new();
    for (idx, (hop_idx, nid, nname, hop_target)) in hops.into_iter().enumerate() {
        let is_last_hop = idx + 1 == hop_count;
        let step_targets: Vec<(String, u16)> = if is_last_hop {
            landing_targets.clone()
        } else {
            match parse_multi_target(&hop_target) {
                Ok(mut v) => vec![v.remove(0)],
                Err(_) => continue,
            }
        };
        for (target_idx, (host, port)) in step_targets.into_iter().enumerate() {
        let is_last = idx + 1 == hop_count;
        let (chain_type, description) = if hop_count == 1 {
            (1, "入口节点 -> 目标地址 TCP 探测".to_string())
        } else if idx == 0 {
            (1, "入口节点 -> 下一跳 TCP 探测".to_string())
        } else if is_last {
            (3, "出口节点 -> 目标地址 TCP 探测".to_string())
        } else {
            (2, format!("第{idx}跳节点 -> 下一跳 TCP 探测"))
        };

        let (probe_host, allow_private) = if is_last {
            if let Some(resolved_ip) = non_admin_resolved_ips.get(target_idx) {
                (resolved_ip.clone(), false)
            } else {
                (host.clone(), true)
            }
        } else {
            (host.clone(), true)
        };
        let (display_target_ip, display_target_port) = if !is_last && auth.role_id != 0 {
            ("中间跳".to_string(), 0)
        } else {
            (host.clone(), port)
        };

        steps.push(ForwardDiagnoseStep {
            node_id: nid,
            probe_host,
            port,
            allow_private,
            redact_msg: !is_last && auth.role_id != 0,
            description,
            display_node_name: if auth.role_id == 0 {
                nname.clone()
            } else if hop_count <= 1 || idx == 0 {
                "入口".to_string()
            } else if is_last {
                "出口".to_string()
            } else {
                format!("中转#{idx}")
            },
            display_node_id: if auth.role_id == 0 {
                nid.to_string()
            } else {
                String::new()
            },
            display_target_ip,
            display_target_port,
            chain_type,
            inx: hop_idx,
        });
        }
    }

    Ok(ForwardDiagnosePlan {
        forward_name: fname,
        steps,
    })
}

async fn run_forward_diagnose_step(state: &AppState, step: &ForwardDiagnoseStep) -> Value {
    match state
        .ws
        .send_command(
            step.node_id,
            "TcpPing",
            json!({
                "ip": step.probe_host,
                "port": step.port,
                "count": 4,
                "timeout": 3000,
                "allowPrivate": step.allow_private
            }),
            Duration::from_secs(15),
        )
        .await
    {
        Ok(r) if r.success => {
            let d = r.data.unwrap_or_else(|| json!({}));
            let ping_ok = d.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
            let raw_msg = d.get("errorMessage").and_then(|v| v.as_str()).unwrap_or("");
            let safe_msg = if step.redact_msg && !ping_ok && !raw_msg.is_empty() {
                "中间跳连接探测失败".to_string()
            } else {
                raw_msg.to_string()
            };
            let mut item = step.skeleton();
            item["diagnosing"] = json!(false);
            if step.redact_msg {
                // Non-admin intermediate hops: no reachability/timing
                // oracle for internal next-hop endpoints.
                item["success"] = json!(false);
                item["averageTime"] = json!(0.0);
                item["packetLoss"] = json!(0.0);
                item["message"] = json!("中间跳探测结果仅管理员可见");
            } else {
                item["success"] = json!(ping_ok);
                item["averageTime"] =
                    json!(d.get("averageTime").and_then(|v| v.as_f64()).unwrap_or(0.0));
                item["packetLoss"] =
                    json!(d.get("packetLoss").and_then(|v| v.as_f64()).unwrap_or(0.0));
                item["message"] = json!(safe_msg);
            }
            item
        }
        Ok(r) => step.failure(r.message),
        Err(e) => step.failure(e.to_string()),
    }
}

/// Execute a prepared plan, streaming each result as it lands. With a
/// deadline (streaming endpoint) remaining steps are reported as
/// timed-out failures. Returns (results, timed_out).
async fn execute_forward_diagnose(
    state: &AppState,
    plan: ForwardDiagnosePlan,
    emitter: &mut DiagnosisEmitter,
    deadline: Option<tokio::time::Instant>,
) -> (Vec<Value>, bool) {
    emitter.start(
        plan.steps.len(),
        json!({ "forwardName": plan.forward_name }),
        plan.steps.iter().map(|s| s.skeleton()).collect(),
    );
    let mut results = Vec::new();
    let mut timed_out = false;
    for step in &plan.steps {
        let result = if timed_out
            || deadline.map(|d| tokio::time::Instant::now() >= d).unwrap_or(false)
        {
            timed_out = true;
            step.failure("诊断超时，未执行".to_string())
        } else {
            match deadline {
                Some(d) => {
                    match tokio::time::timeout_at(d, run_forward_diagnose_step(state, step)).await {
                        Ok(v) => v,
                        Err(_) => {
                            timed_out = true;
                            step.failure("诊断超时".to_string())
                        }
                    }
                }
                None => run_forward_diagnose_step(state, step).await,
            }
        };
        emitter.item(&result);
        results.push(result);
    }
    emitter.done(timed_out);
    (results, timed_out)
}

pub async fn forward_diagnose(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let plan = match prepare_forward_diagnose(&state, &auth, &req).await {
        Ok(p) => p,
        Err((code, msg)) => return err_code(code, msg),
    };
    let forward_name = plan.forward_name.clone();
    let mut emitter = DiagnosisEmitter::detached();
    let (results, _timed_out) = execute_forward_diagnose(&state, plan, &mut emitter, None).await;
    ok(json!({
        "forwardName": forward_name,
        "timestamp": Utc::now().timestamp_millis(),
        "results": results,
    }))
}

pub async fn forward_diagnose_stream(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> axum::response::Response {
    let plan = match prepare_forward_diagnose(&state, &auth, &req).await {
        Ok(p) => p,
        Err((code, msg)) => return diagnosis_stream_error(code, msg),
    };
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        let mut emitter = DiagnosisEmitter::attached(tx);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(110);
        let _ = execute_forward_diagnose(&state, plan, &mut emitter, Some(deadline)).await;
    });
    ndjson_response(rx)
}

pub async fn forward_update_order(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_write_rate(&state, &auth).await {
        return resp;
    }
    let Some(arr) = req.get("forwards").and_then(|v| v.as_array()) else {
        return ok_empty();
    };
    if arr.len() > 500 {
        return err_msg("单次排序最多 500 条");
    }
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(tx) = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_code(-2, "数据库错误");
    };
    for item in arr {
        let id = i64_field(item, &["id"], 0);
        let inx = i64_field(item, &["inx"], 0);
        if id > 0 {
            if auth.role_id == 0 {
                let _ = tx.execute("UPDATE forward SET inx = ?1 WHERE id = ?2", params![inx, id]);
            } else {
                let _ = tx.execute(
                    "UPDATE forward SET inx = ?1 WHERE id = ?2 AND user_id = ?3",
                    params![inx, id, auth.user_id],
                );
            }
        }
    }
    if tx.commit().is_err() {
        return err_code(-2, "保存排序失败");
    }
    ok_empty()
}

fn dedupe_batch_ids(ids: Vec<i64>) -> Result<Vec<i64>, ApiResult> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for id in ids {
        if seen.insert(id) {
            unique.push(id);
        }
    }
    if unique.len() > 500 {
        return Err(err_msg("单次批量操作最多 500 条"));
    }
    Ok(unique)
}

pub async fn forward_batch_delete(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_batch_rate(&state, &auth).await {
        return resp;
    }
    let ids = match dedupe_batch_ids(i64_vec_field(&req, "ids")) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // H8: bill tail traffic on affected nodes before deleting rows.
    {
        let mut pre_nodes: HashSet<i64> = HashSet::new();
        if let Ok(conn) = state.db.get() {
            for id in &ids {
                let owner: Option<i64> = conn
                    .query_row("SELECT user_id FROM forward WHERE id = ?1", params![id], |r| {
                        r.get(0)
                    })
                    .optional()
                    .ok()
                    .flatten();
                if owner.is_none() || (auth.role_id != 0 && owner != Some(auth.user_id)) {
                    continue;
                }
                if let Ok(mut stmt) =
                    conn.prepare("SELECT DISTINCT node_id FROM forward_port WHERE forward_id = ?1")
                {
                    if let Ok(rows) = stmt.query_map(params![id], |r| r.get::<_, i64>(0)) {
                        for nid in rows.flatten() {
                            if nid > 0 {
                                pre_nodes.insert(nid);
                            }
                        }
                    }
                }
            }
        }
        for nid in pre_nodes {
            collect_node_nft_counters(&state, nid).await;
        }
    }
    let mut nodes_to_sync = HashSet::new();
    let mut ok_cnt = 0;
    let mut fail_cnt = 0;
    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        for id in ids {
            let owner: Option<i64> = tx
                .query_row("SELECT user_id FROM forward WHERE id = ?1", params![id], |r| r.get(0))
                .optional()
                .ok()
                .flatten();
            if owner.is_none() || (auth.role_id != 0 && owner != Some(auth.user_id)) {
                fail_cnt += 1;
                continue;
            }
            if let Ok(mut s) = tx.prepare("SELECT DISTINCT node_id FROM forward_port WHERE forward_id = ?1") {
                if let Ok(rows) = s.query_map(params![id], |r| r.get::<_, i64>(0)) {
                    for nid in rows.flatten() {
                        if nid > 0 {
                            nodes_to_sync.insert(nid);
                        }
                    }
                }
            }
            let _ = tx.execute("DELETE FROM node_inbound_relay WHERE forward_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM nft_rule_binding WHERE forward_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM forward_unblock_pending WHERE forward_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM nft_counter_state WHERE forward_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM forward WHERE id = ?1", params![id]);
            ok_cnt += 1;
        }
        if tx.commit().is_err() {
            return err_code(-2, "提交批量删除失败");
        }
    }
    if ok_cnt == 0 && fail_cnt > 0 {
        return err_code(403, "无权操作所选转发或转发不存在");
    }
    let _ = sync_nodes_after_write(&state, &auth, nodes_to_sync).await;
    ok(json!({ "successCount": ok_cnt, "failCount": fail_cnt }))
}

pub async fn forward_batch_pause(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_batch_rate(&state, &auth).await {
        return resp;
    }
    let ids = match dedupe_batch_ids(i64_vec_field(&req, "ids")) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    batch_toggle_forwards(&state, &auth, ids, false).await
}

pub async fn forward_batch_resume(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_batch_rate(&state, &auth).await {
        return resp;
    }
    let ids = match dedupe_batch_ids(i64_vec_field(&req, "ids")) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    batch_toggle_forwards(&state, &auth, ids, true).await
}

async fn batch_toggle_forwards(
    state: &AppState,
    auth: &AuthUser,
    ids: Vec<i64>,
    active: bool,
) -> ApiResult {
    // One transaction for all status flips, then a single full sync per
    // affected node — instead of a per-forward/per-hop block command
    // (previously up to 500 forwards x hops sequential agent commands).
    let mut ok_cnt = 0usize;
    let mut fail_cnt = 0usize;
    let mut nodes_to_sync: HashSet<i64> = HashSet::new();
    let mut ports_to_unblock: Vec<(i64, i64, u16)> = Vec::new();
    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let mut tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let now = Utc::now().timestamp_millis();
        // Cache resume-eligibility per (owner, tunnel).
        let mut eligibility: HashMap<(i64, i64), bool> = HashMap::new();
        for id in ids {
            let row: Option<(i64, i64, i32)> = tx
                .query_row(
                    "SELECT f.user_id, f.tunnel_id, t.status
                     FROM forward f JOIN tunnel t ON t.id = f.tunnel_id
                     WHERE f.id = ?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .ok()
                .flatten();
            let Some((owner_id, tunnel_id, tunnel_status)) = row else {
                fail_cnt += 1;
                continue;
            };
            if auth.role_id != 0 && owner_id != auth.user_id {
                fail_cnt += 1;
                continue;
            }
            if active {
                if tunnel_status != 1 {
                    fail_cnt += 1;
                    continue;
                }
                if auth.role_id != 0 {
                    let eligible = *eligibility
                        .entry((owner_id, tunnel_id))
                        .or_insert_with(|| {
                            user_can_use_tunnel(&tx, owner_id, tunnel_id)
                                && check_user_quota_and_expiry(&tx, owner_id).is_ok()
                        });
                    if !eligible {
                        fail_cnt += 1;
                        continue;
                    }
                }
            }
            let pause_reason = if active { "" } else { crate::db::FORWARD_PAUSE_MANUAL };
            let Ok(sp) = tx.savepoint() else {
                fail_cnt += 1;
                continue;
            };
            if sp
                .execute(
                    "UPDATE forward SET status = ?1, paused_reason = ?2, updated_time = ?3 WHERE id = ?4",
                    params![if active { 1 } else { 0 }, pause_reason, now, id],
                )
                .is_err()
            {
                fail_cnt += 1;
                continue;
            }
            if !active {
                if sp
                    .execute(
                        "DELETE FROM forward_unblock_pending WHERE forward_id = ?1",
                        params![id],
                    )
                    .is_err()
                    || mark_forward_pause_pending_in_tx(&sp, id, now).is_err()
                {
                    fail_cnt += 1;
                    continue;
                }
            }
            let mut item_nodes = Vec::new();
            let mut item_unblocks = Vec::new();
            if let Ok(mut stmt) =
                sp.prepare("SELECT node_id, port FROM forward_port WHERE forward_id = ?1")
            {
                if let Ok(rows) =
                    stmt.query_map(params![id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                {
                    for (nid, p) in rows.flatten() {
                        if nid > 0 {
                            item_nodes.push(nid);
                            if active && p > 0 && p <= 65535 {
                                item_unblocks.push((id, nid, p as u16));
                            }
                        }
                    }
                }
            }
            if sp.commit().is_err() {
                fail_cnt += 1;
                continue;
            }
            for nid in item_nodes {
                nodes_to_sync.insert(nid);
            }
            ports_to_unblock.extend(item_unblocks);
            ok_cnt += 1;
        }
        if tx.commit().is_err() {
            return err_code(-2, "提交批量状态更新失败");
        }
    }
    if ok_cnt == 0 && fail_cnt > 0 {
        return err_code(403, "无权操作所选转发或转发不存在");
    }
    // On batch resume, also clear quota_blocked_ports so forwards
    // previously paused via single-pause or quota enforcement are
    // actually unblocked on the agent. Offline nodes get a durable
    // pending unblock replayed on reconnect.
    let mut unblock_errs = Vec::new();
    for (fid, nid, port) in ports_to_unblock {
        if let Err(e) = crate::nft_sync::unblock_forward_port_or_queue(state, fid, nid, port).await {
            warn!(forward_id = fid, node_id = nid, port, error = %e, "batch resume: forward port unblock failed");
            unblock_errs.push(format!("转发#{fid}/节点#{nid}: {e}"));
        }
    }
    let sync_errs = sync_nodes_after_write(state, auth, nodes_to_sync).await;
    if !unblock_errs.is_empty() {
        return err_msg(format!(
            "状态已保存，但端口解封/入队失败: {}",
            unblock_errs.join("; ")
        ));
    }
    if !sync_errs.is_empty() {
        return err_msg(format!(
            "状态已保存，但下发 Agent 规则失败: {}",
            sync_errs.join("; ")
        ));
    }
    ok(json!({ "successCount": ok_cnt, "failCount": fail_cnt }))
}
pub async fn forward_batch_redeploy(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_batch_rate(&state, &auth).await {
        return resp;
    }
    let ids = match dedupe_batch_ids(i64_vec_field(&req, "ids")) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut nodes = HashSet::new();
    let mut fwd_nodes: Vec<(i64, Vec<i64>)> = Vec::new();
    let mut fwd_agent_ports: Vec<(i64, Vec<(i64, u16)>)> = Vec::new();
    let mut owned_cnt = 0usize;
    let mut fail_cnt = 0usize;
    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let mut tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let now = Utc::now().timestamp_millis();
        for id in &ids {
            let meta: Option<(i64, i32, String)> = tx
                .query_row(
                    "SELECT user_id, status, COALESCE(paused_reason, '') FROM forward WHERE id = ?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .ok()
                .flatten();
            let Some((owner, f_status, paused_reason)) = meta else {
                fail_cnt += 1;
                continue;
            };
            if auth.role_id != 0 && owner != auth.user_id {
                fail_cnt += 1;
                continue;
            }
            owned_cnt += 1;
            let mut hop_nids = Vec::new();
            if let Ok(mut s) = tx.prepare("SELECT DISTINCT node_id FROM forward_port WHERE forward_id = ?1") {
                if let Ok(rows) = s.query_map(params![id], |r| r.get::<_, i64>(0)) {
                    for nid in rows.flatten() {
                        if nid > 0 {
                            nodes.insert(nid);
                            hop_nids.push(nid);
                        }
                    }
                }
            }
            // Restore policy-allowed quota-paused forwards even when they have
            // no forward_port rows (consistent with admin reset).
            if f_status == 0 && paused_reason == crate::db::FORWARD_PAUSE_QUOTA {
                let Ok(sp) = tx.savepoint() else {
                    fail_cnt += 1;
                    continue;
                };
                match crate::nft_sync::restore_quota_paused_forwards_in_tx(&sp, &[*id], now) {
                    Ok(restored) => {
                        if !restored.is_empty() && !hop_nids.is_empty() {
                            match load_agent_forward_ports(&sp, *id) {
                                Ok(ports) => {
                                    if sp.commit().is_err() {
                                        fail_cnt += 1;
                                        continue;
                                    }
                                    fwd_agent_ports.push((*id, ports));
                                }
                                Err(e) => {
                                    warn!(forward_id = *id, error = %e, "batch redeploy: failed to load agent forward ports after quota restore");
                                    fail_cnt += 1;
                                    continue;
                                }
                            }
                        } else if sp.commit().is_err() {
                            fail_cnt += 1;
                            continue;
                        }
                        if hop_nids.is_empty() && restored.is_empty() {
                            fail_cnt += 1;
                        } else {
                            fwd_nodes.push((*id, hop_nids));
                        }
                    }
                    Err(e) => {
                        warn!(forward_id = *id, error = %e, "batch redeploy: failed to restore quota-paused forward");
                        fail_cnt += 1;
                        continue;
                    }
                }
            } else if hop_nids.is_empty() {
                fail_cnt += 1;
            } else {
                if f_status == 1 {
                    match load_agent_forward_ports(&tx, *id) {
                        Ok(ports) => fwd_agent_ports.push((*id, ports)),
                        Err(e) => {
                            warn!(forward_id = *id, error = %e, "batch redeploy: failed to load agent forward ports");
                            fail_cnt += 1;
                            continue;
                        }
                    }
                }
                fwd_nodes.push((*id, hop_nids));
            }
        }
        if tx.commit().is_err() {
            return err_code(-2, "提交批量重新下发失败");
        }
    }
    if auth.role_id != 0 {
        if owned_cnt == 0 && fail_cnt > 0 {
            return err_code(403, "无权操作所选转发或转发不存在");
        }
        let mut failed_fids = HashSet::new();
        for (fid, ports) in fwd_agent_ports {
            for (nid, port) in ports {
                if let Err(e) =
                    crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
                {
                    warn!(forward_id = fid, node_id = nid, port, error = %e, "batch redeploy: unblock failed");
                    failed_fids.insert(fid);
                }
            }
        }
        // Non-admin redeploy goes through per-node sync debouncing
        // so tenants cannot trigger repeated full-table nft rebuilds.
        let _ = sync_nodes_after_write(&state, &auth, nodes).await;
        let mut ok_cnt = 0usize;
        for (fid, _) in &fwd_nodes {
            if failed_fids.contains(fid) {
                fail_cnt += 1;
            } else {
                ok_cnt += 1;
            }
        }
        return ok(json!({ "successCount": ok_cnt, "failCount": fail_cnt }));
    }
    let mut failed_nodes = HashSet::new();
    for nid in &nodes {
        if sync_node_nft_forwards(&state, *nid).await.is_err() {
            failed_nodes.insert(*nid);
        }
    }
    for (fid, ports) in fwd_agent_ports {
        for (nid, port) in ports {
            if let Err(e) =
                crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
            {
                warn!(forward_id = fid, node_id = nid, port, error = %e, "batch redeploy: unblock failed");
                failed_nodes.insert(nid);
            }
        }
    }
    let mut ok_cnt = 0usize;
    for (_, hop_nids) in fwd_nodes {
        if hop_nids.iter().any(|nid| failed_nodes.contains(nid)) {
            fail_cnt += 1;
        } else {
            ok_cnt += 1;
        }
    }
    ok(json!({ "successCount": ok_cnt, "failCount": fail_cnt }))
}

pub async fn forward_batch_change_tunnel(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(resp) = check_forward_batch_rate(&state, &auth).await {
        return resp;
    }
    let fids = match dedupe_batch_ids(i64_vec_field(&req, "forwardIds")) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let target_tid = i64_field(&req, &["targetTunnelId"], 0);
    if target_tid <= 0 {
        return err_msg("目标隧道无效");
    }
    let mut nodes = HashSet::new();
    let mut active_ports_to_unblock: Vec<(i64, i64, u16)> = Vec::new();
    let mut ok_cnt = 0usize;
    let mut fail_cnt = 0usize;
    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let mut tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        if auth.role_id != 0 {
            if !user_can_use_tunnel(&tx, auth.user_id, target_tid) {
                return err_code(403, "无权使用目标隧道或隧道流量已超限");
            }
            if let Err(reason) = check_user_quota_and_expiry(&tx, auth.user_id) {
                return err_msg(reason);
            }
        }
        let target_status: Option<i32> = tx
            .query_row("SELECT status FROM tunnel WHERE id = ?1", params![target_tid], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        match target_status {
            None => return err_msg("目标隧道不存在"),
            Some(s) if s != 1 => return err_msg("目标隧道已禁用"),
            _ => {}
        }
        if load_tunnel_hops(&tx, target_tid).is_empty() {
            return err_msg("目标隧道缺少入口服务器配置");
        }
        let target_entry_nid: Option<i64> = tx
            .query_row(
                "SELECT node_id FROM chain_tunnel WHERE tunnel_id = ?1 ORDER BY CASE chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 ELSE 3 END, inx ASC, id ASC LIMIT 1",
                params![target_tid],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        for fid in fids {
            let row: Option<(i64, i64, i32)> = tx
                .query_row(
                    "SELECT user_id, tunnel_id, status FROM forward WHERE id = ?1",
                    params![fid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .ok()
                .flatten();
            let Some((owner, cur_tid, cur_status)) = row else {
                fail_cnt += 1;
                continue;
            };
            if auth.role_id != 0 && owner != auth.user_id {
                fail_cnt += 1;
                continue;
            }
            if auth.role_id != 0
                && cur_tid != target_tid
                && !user_tunnel_forward_count_ok(&tx, auth.user_id, target_tid, Some(fid))
            {
                fail_cnt += 1;
                continue;
            }
            let existing_fp: Option<(i64, i64, String)> = tx
                .query_row(
                    "SELECT node_id, port, COALESCE(in_ip, '') FROM forward_port WHERE forward_id = ?1 AND hop_index = 0 LIMIT 1",
                    params![fid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .ok()
                .flatten();
            let (cur_port, in_ip) = match existing_fp {
                Some((old_nid, port, prev_ip)) => {
                    if target_entry_nid == Some(old_nid) {
                        (port, prev_ip)
                    } else if auth.role_id != 0
                        && port > 0
                        && port <= 65535
                        && is_reserved_entry_port(port as u16)
                    {
                        // Moving to a new entry node must not carry a
                        // reserved port onto it; auto-allocate instead.
                        (0, String::new())
                    } else {
                        (port, String::new())
                    }
                }
                None => (0, String::new()),
            };
            let Ok(sp) = tx.savepoint() else {
                fail_cnt += 1;
                continue;
            };
            let now = Utc::now().timestamp_millis();
            if sp
                .execute(
                    "UPDATE forward SET tunnel_id = ?1, updated_time = ?2 WHERE id = ?3",
                    params![target_tid, now, fid],
                )
                .is_err()
            {
                fail_cnt += 1;
                continue;
            }
            match rebuild_forward_ports(&sp, fid, target_tid, cur_port, &in_ip)
                .or_else(|_| rebuild_forward_ports(&sp, fid, target_tid, 0, &in_ip))
            {
                Ok((_, changed_nodes)) => {
                    let restored =
                        match crate::nft_sync::restore_quota_paused_forwards_in_tx(&sp, &[fid], now)
                        {
                            Ok(v) => v,
                            Err(_) => {
                                fail_cnt += 1;
                                continue;
                            }
                        };
                    let effective_active = cur_status == 1 || !restored.is_empty();
                    let ports_to_unblock = if effective_active {
                        match load_agent_forward_ports(&sp, fid) {
                            Ok(ports) => ports,
                            Err(_) => {
                                fail_cnt += 1;
                                continue;
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    if sp.commit().is_ok() {
                        for nid in changed_nodes {
                            nodes.insert(nid);
                        }
                        for (nid, port) in ports_to_unblock {
                            active_ports_to_unblock.push((fid, nid, port));
                        }
                        ok_cnt += 1;
                    } else {
                        fail_cnt += 1;
                    }
                }
                Err(_) => {
                    fail_cnt += 1;
                }
            }
        }
        if tx.commit().is_err() {
            return err_code(-2, "提交批量切换隧道失败");
        }
    }
    let mut unblock_errs = Vec::new();
    for (fid, nid, port) in active_ports_to_unblock {
        if let Err(e) = crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
        {
            warn!(forward_id = fid, node_id = nid, port, error = %e, "batch change tunnel: unblock failed");
            unblock_errs.push(format!("转发#{fid}/节点#{nid}: {e}"));
        }
    }
    let _ = sync_nodes_after_write(&state, &auth, nodes).await;
    if !unblock_errs.is_empty() {
        return err_msg(format!(
            "隧道已切换，但端口解封/入队失败: {}",
            unblock_errs.join("; ")
        ));
    }
    ok(json!({ "successCount": ok_cnt, "failCount": fail_cnt }))
}

fn user_can_use_tunnel(conn: &rusqlite::Connection, user_id: i64, tunnel_id: i64) -> bool {
    let now = Utc::now().timestamp_millis();
    let row: Option<(i64, i64, i64, i64)> = conn
        .query_row(
            "SELECT flow, flow_mib, in_flow, out_flow
             FROM user_tunnel
             WHERE user_id = ?1 AND tunnel_id = ?2 AND status = 1
               AND (exp_time IS NULL OR exp_time = 0 OR exp_time > ?3)",
            params![user_id, tunnel_id, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((flow_gb, flow_mib, in_flow, out_flow)) = row else {
        return false;
    };
    let limit = compute_flow_limit_bytes(flow_gb, flow_mib);
    limit == 0 || in_flow.saturating_add(out_flow) < limit
}

fn user_tunnel_forward_count_ok(
    conn: &rusqlite::Connection,
    user_id: i64,
    tunnel_id: i64,
    exclude_forward_id: Option<i64>,
) -> bool {
    let max_num: i64 = conn
        .query_row(
            "SELECT num FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2",
            params![user_id, tunnel_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if max_num <= 0 {
        return true;
    }
    let cur_num: i64 = match exclude_forward_id {
        Some(ex) => conn
            .query_row(
                "SELECT COUNT(*) FROM forward WHERE user_id = ?1 AND tunnel_id = ?2 AND id != ?3",
                params![user_id, tunnel_id, ex],
                |r| r.get(0),
            )
            .unwrap_or(0),
        None => conn
            .query_row(
                "SELECT COUNT(*) FROM forward WHERE user_id = ?1 AND tunnel_id = ?2",
                params![user_id, tunnel_id],
                |r| r.get(0),
            )
            .unwrap_or(0),
    };
    cur_num < max_num
}

fn check_user_quota_and_expiry(conn: &rusqlite::Connection, user_id: i64) -> Result<(), &'static str> {
    let row: Option<(i32, i64, i64, i64, i64, i64)> = conn
        .query_row(
            "SELECT status, exp_time, flow, flow_mib, in_flow, out_flow FROM \"user\" WHERE id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((status, exp_time, flow_gb, flow_mib, in_flow, out_flow)) = row else {
        return Err("用户不存在");
    };
    if status != 1 {
        return Err("账户已被禁用，无法操作转发");
    }
    let now = Utc::now().timestamp_millis();
    if exp_time > 0 && exp_time <= now {
        return Err("账户已过期，无法启用或创建转发");
    }
    let limit = compute_flow_limit_bytes(flow_gb, flow_mib);
    if limit > 0 && in_flow.saturating_add(out_flow) >= limit {
        return Err("流量已超限，无法启用或创建转发");
    }
    Ok(())
}

pub(crate) fn allocate_port(
    conn: &rusqlite::Connection,
    node_id: i64,
    port_spec: &str,
    requested: i64,
    exclude_forward_id: Option<i64>,
) -> Result<u16, String> {
    let used: HashSet<u16> = {
        let mut s = conn
            .prepare("SELECT forward_id, port FROM forward_port WHERE node_id = ?1")
            .map_err(|e| e.to_string())?;
        let mut set = HashSet::new();
        if let Ok(rows) = s.query_map(params![node_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))) {
            for (fid, p) in rows.flatten() {
                if Some(fid) != exclude_forward_id && p > 0 && p <= 65535 {
                    set.insert(p as u16);
                }
            }
        }
        // Also avoid ports occupied by proxy kernel inbounds & enabled SNI mux on this node
        if let Ok(mut ks) = conn.prepare("SELECT port FROM node_inbound WHERE node_id = ?1") {
            if let Ok(krows) = ks.query_map(params![node_id], |r| r.get::<_, i64>(0)) {
                for p in krows.flatten() {
                    if p > 0 && p <= 65535 {
                        set.insert(p as u16);
                    }
                }
            }
        }
        // Whole claimed ranges too (port-hopping UDP redirect,
        // Mieru portRange, mux backend): handing out a port
        // inside a hop range would only fail later at the
        // save-time overlap check — or steal the forward's UDP.
        // Same occupancy as save/precheck, `extra` included.
        // Best-effort like the reads above: a row whose stored
        // JSON does not parse claims only its main port.
        if let Ok(mut ks) = conn.prepare(
            "SELECT protocol, port, mux_port, transport, settings, extra
             FROM node_inbound WHERE node_id = ?1",
        ) {
            if let Ok(krows) = ks.query_map(params![node_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            }) {
                for (protocol, port, mux_port, transport_s, settings_s, extra_s) in
                    krows.flatten()
                {
                    let parse = |s: &str| {
                        serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({}))
                    };
                    if let Ok(occ) = inbound_port_occupancy(
                        &protocol,
                        port,
                        mux_port,
                        &parse(&transport_s),
                        &parse(&settings_s),
                        &parse(&extra_s),
                    ) {
                        for claim in occ {
                            for p in claim.from..=claim.to {
                                set.insert(p);
                            }
                        }
                    }
                }
            }
        }
        if let Ok(mut ms) = conn.prepare("SELECT port FROM node_port_mux WHERE node_id = ?1 AND enabled = 1") {
            if let Ok(mrows) = ms.query_map(params![node_id], |r| r.get::<_, i64>(0)) {
                for p in mrows.flatten() {
                    if p > 0 && p <= 65535 {
                        set.insert(p as u16);
                    }
                }
            }
        }
        if let Ok(raw) = conn.query_row(
            "SELECT COALESCE(listen_ports, '') FROM node WHERE id = ?1",
            params![node_id],
            |r| r.get::<_, String>(0),
        ) {
            set.extend(parse_listening_ports(&raw));
        }
        set
    };

    if requested > 0 {
        if requested > 65535 {
            return Err("端口必须在 1-65535 之间".into());
        }
        let p = requested as u16;
        if !port_in_ranges(p, port_spec) {
            return Err(format!("端口 {p} 不在服务器允许范围 ({port_spec}) 内"));
        }
        if used.contains(&p) {
            return Err(format!("端口 {p} 已被占用"));
        }
        return Ok(p);
    }

    let ranges = parse_port_ranges(port_spec);
    // Prefer high ephemeral-safe ports (>= 10000) when auto-allocating so
    // default "1-65535" node ranges allow manual low ports (80/443/...)
    // without auto-allocating into 1024-9999 service ports first.
    for (start, end) in &ranges {
        let hi_start = (*start).max(10_000);
        if hi_start <= *end {
            for p in hi_start..=*end {
                if !used.contains(&p) && !is_reserved_entry_port(p) {
                    return Ok(p);
                }
            }
        }
    }
    for (start, end) in ranges {
        for p in start..=end {
            // Auto-allocation never hands out reserved service ports, even
            // when the admin-configured range includes them. Explicitly
            // requested ports (admin, or grandfathered existing rules)
            // are handled above.
            if !used.contains(&p) && !is_reserved_entry_port(p) {
                return Ok(p);
            }
        }
    }
    Err("服务器没有可用的空闲端口".into())
}

pub async fn flow_test() -> &'static str {
    "ok"
}

pub async fn flow_config() -> Json<Value> {
    Json(json!({ "code": 0, "msg": "ok" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_entry_ports_cover_system_services() {
        for p in [22u16, 80, 443, 3306, 5432, 6379, 6365, 8080, 8443, 1023] {
            assert!(is_reserved_entry_port(p), "{p} should be reserved");
        }
        for p in [1024u16, 10001, 20000, 40000, 65535] {
            assert!(!is_reserved_entry_port(p), "{p} should be usable");
        }
    }

    #[test]
    fn allocate_port_skips_used_inbound_and_forward_ports() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER);
             CREATE TABLE node_inbound (id INTEGER, node_id INTEGER, port INTEGER);
             CREATE TABLE node_port_mux (node_id INTEGER, port INTEGER, enabled INTEGER);
             INSERT INTO node_inbound VALUES (7, 1, 31000), (8, 1, 31001);",
        )
        .unwrap();
        // Both in-range ports are taken by existing inbounds.
        assert!(allocate_port(&conn, 1, "31000-31001", 0, None).is_err());
        // Full 1-65535 range: manual low ports (1/80/443) succeed while
        // auto-allocation prefers >= 10000 instead of 1024.
        assert_eq!(allocate_port(&conn, 1, "1-65535", 1, None).unwrap(), 1);
        assert_eq!(allocate_port(&conn, 1, "1-65535", 443, None).unwrap(), 443);
        assert_eq!(allocate_port(&conn, 1, "1-65535", 0, None).unwrap(), 10000);
        // If only 1024-9999 has free ports, fallback still works.
        assert_eq!(allocate_port(&conn, 1, "1-2000", 0, None).unwrap(), 1024);
        assert_eq!(
            allocate_port(&conn, 1, "31000-31002", 0, None).unwrap(),
            31002
        );
    }

    #[test]
    fn allocate_port_skips_agent_reported_listening_ports() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER);
             CREATE TABLE node_inbound (id INTEGER, node_id INTEGER, port INTEGER);
             CREATE TABLE node_port_mux (node_id INTEGER, port INTEGER, enabled INTEGER);
             CREATE TABLE node (id INTEGER PRIMARY KEY, listen_ports TEXT);
             INSERT INTO node VALUES (1, '20000,20001');",
        )
        .unwrap();
        assert_eq!(
            allocate_port(&conn, 1, "20000-20002", 0, None).unwrap(),
            20002
        );
        assert!(allocate_port(&conn, 1, "20000-20001", 0, None).is_err());
    }

    #[test]
    fn allocate_port_skips_extra_hop_range() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER);
             CREATE TABLE node_inbound (id INTEGER, node_id INTEGER, port INTEGER,
                protocol TEXT, mux_port INTEGER, transport TEXT,
                settings TEXT, extra TEXT);
             CREATE TABLE node_port_mux (node_id INTEGER, port INTEGER, enabled INTEGER);
             INSERT INTO node_inbound VALUES
                (7, 1, 32000, 'hysteria2', 0, '{}', '{}',
                 '{\"hopFrom\":32010,\"hopTo\":32012}');",
        )
        .unwrap();
        // Auto-allocation skips the whole extra hop range, and an
        // explicitly requested port inside it is occupied.
        assert_eq!(
            allocate_port(&conn, 1, "32010-32013", 0, None).unwrap(),
            32013
        );
        assert!(allocate_port(&conn, 1, "32010-32013", 32011, None).is_err());
    }

    #[test]
    fn in_ip_must_belong_to_node_address_set() {
        let declared = vec![
            "203.0.113.10".to_string(),
            "2001:db8::1".to_string(),
            "198.51.100.0/28, 192.0.2.5;10.0.0.0/8".to_string(),
        ];
        assert!(ip_in_node_address_set("203.0.113.10", &declared));
        assert!(ip_in_node_address_set("[2001:db8::1]", &declared));
        assert!(ip_in_node_address_set("198.51.100.9", &declared));
        assert!(ip_in_node_address_set("10.20.30.40", &declared));
        assert!(!ip_in_node_address_set("203.0.113.11", &declared));
        assert!(!ip_in_node_address_set("198.51.100.16", &declared));
        assert!(!ip_in_node_address_set("127.0.0.1", &declared));
        assert!(!ip_in_node_address_set("not-an-ip", &declared));
        assert!(!ip_in_node_address_set("", &declared));
    }

    #[test]
    fn pick_connect_ip_honors_preference() {
        // Explicit connect_ip always wins.
        assert_eq!(
            pick_connect_ip("v6", "192.0.2.99", "192.0.2.1", "192.0.2.2", "2001:db8::2"),
            "192.0.2.99"
        );
        // v6 preference picks v6, v4 picks v4, auto keeps v4-first.
        assert_eq!(
            pick_connect_ip("v6", "", "192.0.2.1", "192.0.2.2", "2001:db8::2"),
            "2001:db8::2"
        );
        assert_eq!(
            pick_connect_ip("v4", "", "2001:db8::1", "192.0.2.2", "2001:db8::2"),
            "192.0.2.2"
        );
        assert_eq!(
            pick_connect_ip("", "", "192.0.2.1", "192.0.2.2", "2001:db8::2"),
            "192.0.2.2"
        );
        // Fallbacks: preferred family missing -> other family / base.
        assert_eq!(pick_connect_ip("v6", "", "192.0.2.1", "", ""), "192.0.2.1");
        assert_eq!(
            pick_connect_ip("v6", "", "example.com", "192.0.2.2", ""),
            "192.0.2.2"
        );
        assert_eq!(
            pick_connect_ip("v4", "", "2001:db8::1", "", "2001:db8::2"),
            "2001:db8::2"
        );
    }

    #[test]
    fn validate_forward_targets_multi_and_strategy() {
        let (addr, strategy, targets) =
            validate_forward_targets("1.2.3.4:443, [2001:db8::1]:8443", "round").unwrap();
        assert_eq!(addr, "1.2.3.4:443,[2001:db8::1]:8443");
        assert_eq!(strategy, "round");
        assert_eq!(targets.len(), 2);
        // Single target forces fifo.
        let (_, strategy, _) = validate_forward_targets("1.2.3.4:443", "rand").unwrap();
        assert_eq!(strategy, "fifo");
        // Bad strategy / bad target rejected.
        assert!(validate_forward_targets("1.2.3.4:443,5.6.7.8:443", "bogus").is_err());
        assert!(validate_forward_targets("bad host:443", "fifo").is_err());
    }
}
