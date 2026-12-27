use crate::db::record_audit;
use crate::middleware::AuthUser;
use crate::routes::helpers::{bool_field, err_code, err_msg, i64_field, ok, str_field, ApiResult};
use crate::state::AppState;
use anyhow::{anyhow, Result};
use axum::{extract::State, Extension, Json};
use chrono::Utc;
use flyx_common::crypto::sha256_hex;
use flyx_common::firewall::{
    config_allows_any_ssh_port, parse_port_expr, render_firewall_script, validate_firewall_config,
    FirewallApplyResult, FirewallConfig, FirewallHostProbe, FirewallManagedPort, FirewallPlan,
    DEFAULT_CONFIRM_TIMEOUT_SECS, MAX_CONFIRM_TIMEOUT_SECS, MIN_CONFIRM_TIMEOUT_SECS,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use tokio::time::Duration;
use tracing::warn;

#[derive(Debug, Clone)]
struct StoredFirewallRow {
    enabled: bool,
    confirmed: bool,
    config: FirewallConfig,
    pending_config: Option<FirewallConfig>,
    last_error: String,
    updated_time: i64,
}

const WS_RECONNECT_WAIT_SECS: u64 = 12;

fn is_ws_interrupt_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg.contains("等待节点响应被中断")
        || msg.contains("发送 WebSocket 消息失败")
        || msg.contains("服务器当前离线")
        || msg.contains("等待节点响应超时")
}

/// Wait briefly for an agent to reconnect after a firewall rule change
/// transiently bounced its pre-existing WebSocket connection.
async fn wait_for_node_online(state: &AppState, node_id: i64, max_wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + max_wait;
    // Small initial yield so a session replacement finishes cleanly before checking.
    tokio::time::sleep(Duration::from_millis(250)).await;
    while tokio::time::Instant::now() < deadline {
        if state.ws.is_node_online(node_id).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    state.ws.is_node_online(node_id).await
}

fn load_firewall_row(conn: &Connection, node_id: i64) -> Result<StoredFirewallRow> {
    let row: Option<(i32, i32, String, String, i64, String, i64)> = conn
        .query_row(
            "SELECT enabled, confirmed, config_json, COALESCE(pending_config_json, ''), COALESCE(pending_expires_at, 0), COALESCE(last_error, ''), updated_time
             FROM node_firewall WHERE node_id = ?1",
            params![node_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((enabled, confirmed, cfg_json, pending_json, pending_expires_at, last_error, updated_time)) = row else {
        return Ok(StoredFirewallRow {
            enabled: false,
            confirmed: false,
            config: FirewallConfig::default(),
            pending_config: None,
            last_error: String::new(),
            updated_time: 0,
        });
    };
    let config: FirewallConfig = serde_json::from_str(&cfg_json).unwrap_or_default();
    let now = Utc::now().timestamp_millis();
    let pending_expired = pending_expires_at > 0 && now > pending_expires_at + 5_000;
    let pending_config = if pending_json.trim().is_empty() || pending_expired {
        if pending_expired && !pending_json.trim().is_empty() {
            let _ = conn.execute(
                "UPDATE node_firewall SET pending_config_json = '', pending_expires_at = 0 WHERE node_id = ?1",
                params![node_id],
            );
        }
        None
    } else {
        serde_json::from_str::<FirewallConfig>(&pending_json).ok()
    };
    Ok(StoredFirewallRow {
        enabled: enabled != 0,
        confirmed: confirmed != 0,
        config,
        pending_config,
        last_error,
        updated_time,
    })
}

fn node_exists(conn: &Connection, node_id: i64) -> bool {
    conn.query_row(
        "SELECT 1 FROM node WHERE id = ?1 AND COALESCE(forward_mode, 'agent') != 'external'",
        params![node_id],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

/// Extract valid literal IPv4/IPv6 addresses from a node's IP columns.
fn parse_node_ip_literals(
    server_ip: &str,
    server_ip_v4: &str,
    server_ip_v6: &str,
    extra_ips: &str,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    let mut push_raw = |raw: &str| {
        for tok in raw.split(|c: char| c == ',' || c == '\n' || c == ';' || c.is_whitespace()) {
            let clean = tok.trim().trim_start_matches('[').trim_end_matches(']');
            if clean.is_empty() {
                continue;
            }
            if let Ok(ip) = clean.parse::<IpAddr>() {
                set.insert(ip.to_string());
            }
        }
    };
    push_raw(server_ip);
    push_raw(server_ip_v4);
    push_raw(server_ip_v6);
    push_raw(extra_ips);
    set.into_iter().collect()
}

/// Load a lookup table `node_id -> (name, ips)` for all panel nodes.
fn load_all_node_ips(conn: &Connection) -> Result<(HashMap<i64, Vec<String>>, Vec<Value>)> {
    let mut stmt = conn.prepare(
        "SELECT id, name, COALESCE(server_ip, ''), COALESCE(server_ip_v4, ''), COALESCE(server_ip_v6, ''), COALESCE(extra_ips, '')
         FROM node ORDER BY inx ASC, id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut by_id = HashMap::new();
    let mut list = Vec::new();
    for row in rows {
        let (id, name, sip, v4, v6, extra) = row?;
        let ips = parse_node_ip_literals(&sip, &v4, &v6, &extra);
        list.push(json!({
            "id": id,
            "name": name,
            "ips": ips,
        }));
        by_id.insert(id, ips);
    }
    Ok((by_id, list))
}

fn resolve_config_sources(
    cfg: &FirewallConfig,
    node_ips: &HashMap<i64, Vec<String>>,
) -> FirewallConfig {
    let mut out = cfg.clone();
    for rule in &mut out.rules {
        let mut combined: Vec<String> = rule
            .sources
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for nid in &rule.source_node_ids {
            if let Some(ips) = node_ips.get(nid) {
                combined.extend(ips.iter().cloned());
            }
        }
        rule.resolved_sources = combined;
    }
    for lf in &mut out.local_forwards {
        let mut combined: Vec<String> = lf
            .sources
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for nid in &lf.source_node_ids {
            if let Some(ips) = node_ips.get(nid) {
                combined.extend(ips.iter().cloned());
            }
        }
        lf.resolved_sources = combined;
    }
    out
}

fn inbound_protocol_transport_kind(protocol: &str, transport_json: &str, settings_json: &str) -> &'static str {
    let proto = protocol.trim().to_ascii_lowercase();
    match proto.as_str() {
        "hysteria2" | "tuic" | "wireguard" => "udp",
        "snell" => "both",
        "shadowsocks" | "socks" | "mixed" => {
            if let Ok(v) = serde_json::from_str::<Value>(settings_json) {
                let udp_disabled = match v.get("udp") {
                    Some(Value::Bool(b)) => !b,
                    Some(Value::String(s)) => {
                        let s = s.trim();
                        s.eq_ignore_ascii_case("false") || s == "0"
                    }
                    _ => false,
                };
                if udp_disabled {
                    return "tcp";
                }
            }
            "both"
        }
        "mieru" => {
            let transport_type = serde_json::from_str::<Value>(transport_json)
                .ok()
                .and_then(|v| v.get("type").and_then(|x| x.as_str()).map(str::to_string))
                .unwrap_or_default();
            let tr = transport_type.trim().to_ascii_uppercase();
            if tr == "TCP" {
                return "tcp";
            }
            if tr == "UDP" {
                return "udp";
            }
            if let Ok(v) = serde_json::from_str::<Value>(settings_json) {
                let tr = v
                    .get("transport")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase();
                if tr == "TCP" {
                    return "tcp";
                }
                if tr == "UDP" {
                    return "udp";
                }
            }
            "both"
        }
        "naive" => {
            if let Ok(v) = serde_json::from_str::<Value>(settings_json) {
                let quic_enabled = match v.get("quic") {
                    Some(Value::Bool(b)) => *b,
                    Some(Value::String(s)) => {
                        let s = s.trim();
                        s.eq_ignore_ascii_case("true") || s == "1"
                    }
                    _ => false,
                };
                if quic_enabled {
                    return "both";
                }
            }
            "tcp"
        }
        _ => {
            if let Ok(v) = serde_json::from_str::<Value>(transport_json) {
                let t = v
                    .get("type")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if matches!(t.as_str(), "quic" | "h3" | "kcp" | "mkcp") {
                    return "udp";
                }
            }
            "tcp"
        }
    }
}

fn json_u16(val: &Value, key: &str) -> u16 {
    match val.get(key) {
        Some(Value::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(0),
        _ => 0,
    }
}

fn extract_hop_range(transport_json: &str, extra_json: &str) -> Option<(u16, u16)> {
    for raw in [transport_json, extra_json] {
        if let Ok(v) = serde_json::from_str::<Value>(raw) {
            let from = json_u16(&v, "hopFrom");
            let to = json_u16(&v, "hopTo");
            if from > 0 && to > from {
                return Some((from, to));
            }
        }
    }
    None
}

fn extract_mieru_port_range(settings_json: &str) -> Option<String> {
    let v = serde_json::from_str::<Value>(settings_json).ok()?;
    let raw = v
        .get("portRange")
        .or_else(|| v.get("port-range"))
        .and_then(|x| x.as_str())?
        .trim();
    if raw.is_empty() {
        return None;
    }
    if parse_port_expr(raw).is_ok() {
        Some(raw.to_string())
    } else {
        None
    }
}

fn inbound_uses_acme_http(security_json: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(security_json) else {
        return false;
    };
    let cert_mode = v
        .get("certMode")
        .or_else(|| v.get("cert-mode"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if cert_mode != "acme" {
        return false;
    }
    let acme_dns = v
        .get("acmeDns")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    acme_dns.is_empty()
}

/// Collect all FLYX-managed ports on a node (enabled inbounds, Hysteria2 hop ranges,
/// Mieru port ranges, SNI port-mux, and ACME HTTP-01 port 80 when needed).
pub fn collect_managed_ports_for_node(
    conn: &Connection,
    node_id: i64,
) -> Result<(Vec<FirewallManagedPort>, bool)> {
    let mut ports = Vec::new();
    let mut needs_acme_http = false;

    {
        let mut stmt = conn.prepare(
            "SELECT name, protocol, port, mux_port, COALESCE(transport, ''), COALESCE(security, ''), COALESCE(settings, ''), COALESCE(extra, '')
             FROM node_inbound
             WHERE node_id = ?1 AND enabled = 1 AND external = 0
             ORDER BY port ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![node_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        for row in rows {
            let (name, proto, port, mux_port, transport, security, settings, extra) = row?;
            let kind = inbound_protocol_transport_kind(&proto, &transport, &settings);
            if mux_port == 0 && (1..=65535).contains(&port) {
                ports.push(FirewallManagedPort {
                    protocol: kind.to_string(),
                    port: port.to_string(),
                    source: format!("入站:{name}"),
                });
            }
            if proto.eq_ignore_ascii_case("mieru") {
                if let Some(pr) = extract_mieru_port_range(&settings) {
                    ports.push(FirewallManagedPort {
                        protocol: kind.to_string(),
                        port: pr,
                        source: format!("Mieru范围:{name}"),
                    });
                }
            }
            if let Some((from, to)) = extract_hop_range(&transport, &extra) {
                ports.push(FirewallManagedPort {
                    protocol: "udp".to_string(),
                    port: format!("{from}-{to}"),
                    source: format!("端口跳跃:{name}"),
                });
            }
            if inbound_uses_acme_http(&security) {
                needs_acme_http = true;
            }
        }
    }

    // SNI 443 port-mux
    let mux_port: Option<i64> = conn
        .query_row(
            "SELECT port FROM node_port_mux WHERE node_id = ?1 AND enabled = 1",
            params![node_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(mp) = mux_port {
        if (1..=65535).contains(&mp) {
            ports.push(FirewallManagedPort {
                protocol: "tcp".to_string(),
                port: mp.to_string(),
                source: "SNI 端口复用".to_string(),
            });
        }
    }

    if needs_acme_http {
        ports.push(FirewallManagedPort {
            protocol: "tcp".to_string(),
            port: "80".to_string(),
            source: "ACME HTTP-01 证书校验".to_string(),
        });
    }

    let has_active_forwards: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM forward_port fp
                JOIN forward f ON f.id = fp.forward_id
                JOIN tunnel t ON t.id = f.tunnel_id
                WHERE fp.node_id = ?1 AND f.status = 1 AND t.status = 1
             )",
            params![node_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;

    Ok((ports, has_active_forwards))
}

fn build_plan_from_config(
    conn: &Connection,
    node_id: i64,
    cfg: &FirewallConfig,
    require_confirm: bool,
    confirm_timeout_secs: u64,
    allow_ssh_lockout: bool,
) -> Result<(FirewallPlan, Vec<FirewallManagedPort>, bool, Vec<Value>)> {
    let (node_ips, source_nodes) = load_all_node_ips(conn)?;
    let resolved_cfg = resolve_config_sources(cfg, &node_ips);
    let (managed_ports, has_active_forwards) = collect_managed_ports_for_node(conn, node_id)?;
    let plan = FirewallPlan {
        generation: format!("fw{}", Utc::now().timestamp_millis()),
        config: resolved_cfg,
        managed_ports: managed_ports.clone(),
        has_active_forwards,
        require_confirm,
        confirm_timeout_secs: confirm_timeout_secs
            .clamp(MIN_CONFIRM_TIMEOUT_SECS, MAX_CONFIRM_TIMEOUT_SECS),
        allow_ssh_lockout,
    };
    Ok((plan, managed_ports, has_active_forwards, source_nodes))
}

/// Sync a node's already-confirmed host firewall (no confirmation prompt) when
/// managed inbound ports, forwards, or referenced node IPs change, or on reconnect.
pub async fn sync_node_firewall_if_confirmed(state: &AppState, node_id: i64) -> Result<()> {
    if !state.ws.is_node_online(node_id).await {
        return Ok(());
    }
    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;
    let plan_opt = {
        let conn = state.db.get()?;
        let row = load_firewall_row(&conn, node_id)?;
        if !row.enabled || !row.confirmed || row.pending_config.is_some() {
            None
        } else {
            let (plan, _, _, _) = build_plan_from_config(
                &conn,
                node_id,
                &row.config,
                false,
                DEFAULT_CONFIRM_TIMEOUT_SECS,
                true,
            )?;
            Some(plan)
        }
    };
    let Some(plan) = plan_opt else {
        return Ok(());
    };
    let script = render_firewall_script(&plan)?;
    let hash = sha256_hex(script.as_bytes());
    let payload = serde_json::to_value(&plan)?;
    match state
        .ws
        .send_command(node_id, "FirewallApply", payload, Duration::from_secs(30))
        .await
    {
        Ok(resp) if resp.success => {
            if let Ok(conn) = state.db.get() {
                let _ = conn.execute(
                    "UPDATE node_firewall SET last_applied_hash = ?1, last_error = '', updated_time = ?2 WHERE node_id = ?3",
                    params![hash, Utc::now().timestamp_millis(), node_id],
                );
            }
            Ok(())
        }
        Ok(resp) => {
            if let Ok(conn) = state.db.get() {
                let _ = conn.execute(
                    "UPDATE node_firewall SET last_error = ?1 WHERE node_id = ?2",
                    params![resp.message.chars().take(512).collect::<String>(), node_id],
                );
            }
            Err(anyhow!(resp.message))
        }
        Err(e) => Err(e),
    }
}

/// Fire-and-forget wrapper for syncing a node's confirmed firewall after
/// inbound / mux / forward changes without blocking the primary mutation.
pub fn spawn_sync_node_firewall_if_confirmed(state: AppState, node_id: i64) {
    tokio::spawn(async move {
        if let Err(err) = sync_node_firewall_if_confirmed(&state, node_id).await {
            warn!(node_id, %err, "auto-sync host firewall failed");
        }
    });
}

/// Re-sync any confirmed host firewall that references `changed_node_id` in
/// `source_node_ids` after that node's IPs are updated.
pub fn spawn_sync_firewalls_referencing_node(state: AppState, changed_node_id: i64) {
    tokio::spawn(async move {
        let target_ids: Vec<i64> = {
            let Ok(conn) = state.db.get() else { return };
            let now_ms = Utc::now().timestamp_millis();
            let Ok(mut stmt) = conn.prepare(
                "SELECT node_id, config_json FROM node_firewall
                 WHERE enabled = 1 AND confirmed = 1
                   AND (COALESCE(pending_config_json, '') = '' OR (COALESCE(pending_expires_at, 0) > 0 AND pending_expires_at < ?1))",
            ) else {
                return;
            };
            let rows = stmt
                .query_map(params![now_ms - 5_000], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .ok();
            let mut ids = Vec::new();
            if let Some(rows) = rows {
                for row in rows.flatten() {
                    if let Ok(cfg) = serde_json::from_str::<FirewallConfig>(&row.1) {
                        let refs_node = cfg
                            .rules
                            .iter()
                            .any(|r| r.source_node_ids.contains(&changed_node_id))
                            || cfg
                                .local_forwards
                                .iter()
                                .any(|lf| lf.source_node_ids.contains(&changed_node_id));
                        if refs_node {
                            ids.push(row.0);
                        }
                    }
                }
            }
            ids
        };
        for nid in target_ids {
            if let Err(err) = sync_node_firewall_if_confirmed(&state, nid).await {
                warn!(node_id = nid, changed_node_id, %err, "re-sync firewall referencing updated node failed");
            }
        }
    });
}

pub async fn node_firewall_get(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }

    let (row, managed_ports, has_active_forwards, source_nodes, preview_script) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        if !node_exists(&conn, node_id) {
            return err_msg("服务器不存在");
        }
        let row = match load_firewall_row(&conn, node_id) {
            Ok(r) => r,
            Err(e) => return err_code(-2, format!("读取防火墙配置失败: {e}")),
        };
        let effective_cfg = row.pending_config.as_ref().unwrap_or(&row.config);
        let (plan, managed_ports, has_active_forwards, source_nodes) = match build_plan_from_config(
            &conn,
            node_id,
            effective_cfg,
            false,
            DEFAULT_CONFIRM_TIMEOUT_SECS,
            true,
        ) {
            Ok(v) => v,
            Err(e) => return err_code(-2, format!("构建防火墙计划失败: {e}")),
        };
        let preview = render_firewall_script(&plan).unwrap_or_default();
        (row, managed_ports, has_active_forwards, source_nodes, preview)
    };

    let online = state.ws.is_node_online(node_id).await;
    let mut probe: Option<FirewallHostProbe> = None;
    let mut probe_error = String::new();
    if online {
        match state
            .ws
            .send_command(node_id, "FirewallStatus", json!({}), Duration::from_secs(15))
            .await
        {
            Ok(resp) if resp.success => {
                if let Some(data) = resp.data {
                    match serde_json::from_value::<FirewallHostProbe>(data) {
                        Ok(p) => probe = Some(p),
                        Err(e) => probe_error = format!("解析防火墙状态失败: {e}"),
                    }
                }
            }
            Ok(resp) => probe_error = resp.message,
            Err(e) => probe_error = e.to_string(),
        }
    }

    // Reconcile panel DB state against live agent probe:
    // 1) If agent has a confirmed active flyx_fw table (e.g. previous confirm RPC
    //    lost its response or panel DB was reset) and panel DB still says disabled/unconfirmed,
    //    upsert the agent's live active_config so UI never shows "运行中 + 开关关闭".
    // 2) If agent says no confirmation is pending anymore, clean up stale pending_config_json.
    // 3) If agent says confirmation IS pending while panel DB missed pending_config_json,
    //    hydrate active_pending from probe.active_config.
    let mut effective_row = row;
    let mut effective_preview = preview_script;
    let active_pending = if let Some(ref p) = probe {
        if !p.pending_confirm {
            if effective_row.pending_config.is_some() {
                if let Ok(conn) = state.db.get() {
                    let _ = conn.execute(
                        "UPDATE node_firewall SET pending_config_json = '', pending_expires_at = 0 WHERE node_id = ?1",
                        params![node_id],
                    );
                }
            }
            if p.table_active
                && p.confirmed
                && (!effective_row.enabled || !effective_row.confirmed)
            {
                if let Some(ref agent_cfg) = p.active_config {
                    if agent_cfg.enabled {
                        let now = Utc::now().timestamp_millis();
                        if let Ok(conn) = state.db.get() {
                            let cfg_json =
                                serde_json::to_string(agent_cfg).unwrap_or_else(|_| "{}".into());
                            let (script_hash, script_text) = build_plan_from_config(
                                &conn,
                                node_id,
                                agent_cfg,
                                false,
                                DEFAULT_CONFIRM_TIMEOUT_SECS,
                                true,
                            )
                            .and_then(|(plan, _, _, _)| {
                                render_firewall_script(&plan).map_err(anyhow::Error::msg)
                            })
                            .map(|s| (sha256_hex(s.as_bytes()), s))
                            .unwrap_or_default();
                            let _ = conn.execute(
                                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                                 VALUES (?1, 1, 1, ?2, '', 0, ?3, '', ?4)
                                 ON CONFLICT(node_id) DO UPDATE SET
                                    enabled = 1,
                                    confirmed = 1,
                                    config_json = excluded.config_json,
                                    pending_config_json = '',
                                    pending_expires_at = 0,
                                    last_applied_hash = excluded.last_applied_hash,
                                    last_error = '',
                                    updated_time = excluded.updated_time",
                                params![node_id, cfg_json, script_hash, now],
                            );
                            if !script_text.is_empty() {
                                effective_preview = script_text;
                            }
                        }
                        effective_row.enabled = true;
                        effective_row.confirmed = true;
                        effective_row.config = agent_cfg.clone();
                        effective_row.updated_time = now;
                    }
                }
            }
            None
        } else {
            effective_row
                .pending_config
                .clone()
                .or_else(|| p.active_config.clone())
        }
    } else {
        effective_row.pending_config.clone()
    };

    ok(json!({
        "nodeId": node_id,
        "online": online,
        "enabled": effective_row.enabled,
        "confirmed": effective_row.confirmed,
        "config": effective_row.config,
        "pendingConfig": active_pending,
        "lastError": if !probe_error.is_empty() { probe_error } else { effective_row.last_error },
        "updatedTime": effective_row.updated_time,
        "managedPorts": managed_ports,
        "hasActiveForwards": has_active_forwards,
        "sourceNodes": source_nodes,
        "probe": probe,
        "previewScript": effective_preview,
    }))
}

pub async fn node_firewall_preview(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    let Some(cfg_val) = req.get("config") else {
        return err_msg("缺少防火墙配置");
    };
    let cfg: FirewallConfig = match serde_json::from_value(cfg_val.clone()) {
        Ok(c) => c,
        Err(e) => return err_msg(format!("防火墙配置格式错误: {e}")),
    };
    if let Err(e) = validate_firewall_config(&cfg) {
        return err_msg(e.to_string());
    }
    let ssh_ports: Vec<u16> = req
        .get("sshPorts")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().and_then(|p| u16::try_from(p).ok()))
                .filter(|p| *p > 0)
                .collect()
        })
        .unwrap_or_default();

    let (plan, managed_ports, has_active_forwards, _) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        if !node_exists(&conn, node_id) {
            return err_msg("服务器不存在");
        }
        match build_plan_from_config(
            &conn,
            node_id,
            &cfg,
            true,
            DEFAULT_CONFIRM_TIMEOUT_SECS,
            false,
        ) {
            Ok(v) => v,
            Err(e) => return err_code(-2, format!("构建防火墙计划失败: {e}")),
        }
    };
    let script = match render_firewall_script(&plan) {
        Ok(s) => s,
        Err(e) => return err_msg(e.to_string()),
    };
    let ssh_covered = config_allows_any_ssh_port(&plan.config, &ssh_ports);
    ok(json!({
        "script": script,
        "managedPorts": managed_ports,
        "hasActiveForwards": has_active_forwards,
        "sshCovered": ssh_covered,
    }))
}

pub async fn node_firewall_apply(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    let Some(cfg_val) = req.get("config") else {
        return err_msg("缺少防火墙配置");
    };
    let cfg: FirewallConfig = match serde_json::from_value(cfg_val.clone()) {
        Ok(c) => c,
        Err(e) => return err_msg(format!("防火墙配置格式错误: {e}")),
    };
    if let Err(e) = validate_firewall_config(&cfg) {
        return err_msg(e.to_string());
    }
    if !state.ws.is_node_online(node_id).await {
        return err_msg("服务器离线，无法下发防火墙规则");
    }

    let timeout_secs = i64_field(
        &req,
        &["confirmTimeoutSecs"],
        DEFAULT_CONFIRM_TIMEOUT_SECS as i64,
    )
    .clamp(
        MIN_CONFIRM_TIMEOUT_SECS as i64,
        MAX_CONFIRM_TIMEOUT_SECS as i64,
    ) as u64;
    let allow_ssh_lockout = bool_field(&req, &["allowSshLockout"], false);
    // Enabling / updating an enabled firewall ALWAYS uses the rollback confirmation window.
    // Disabling the firewall applies immediately without risk of lockout.
    let require_confirm = cfg.enabled;

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    let (plan, script) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        if !node_exists(&conn, node_id) {
            return err_msg("服务器不存在");
        }
        let (plan, _, _, _) = match build_plan_from_config(
            &conn,
            node_id,
            &cfg,
            require_confirm,
            timeout_secs,
            allow_ssh_lockout,
        ) {
            Ok(v) => v,
            Err(e) => return err_code(-2, format!("构建防火墙计划失败: {e}")),
        };
        let script = match render_firewall_script(&plan) {
            Ok(s) => s,
            Err(e) => return err_msg(e.to_string()),
        };
        (plan, script)
    };

    let payload = match serde_json::to_value(&plan) {
        Ok(v) => v,
        Err(e) => return err_code(-2, e.to_string()),
    };

    let pre_now = Utc::now().timestamp_millis();
    let cfg_json = serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into());
    // Persist pending_config_json BEFORE dispatching FirewallApply when confirmation
    // is required: if enabling table inet flyx_fw transiently drops the pre-existing
    // agent WebSocket (e.g. cold nf_conntrack on first load), the panel DB still
    // remembers the candidate config once the agent reconnects and the user confirms.
    if require_confirm {
        let pre_expires_at = pre_now + (timeout_secs as i64) * 1000 + 15_000;
        if let Ok(conn) = state.db.get() {
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, 0, 0, '{}', ?2, ?3, '', '', ?4)
                 ON CONFLICT(node_id) DO UPDATE SET
                    pending_config_json = excluded.pending_config_json,
                    pending_expires_at = excluded.pending_expires_at,
                    last_error = '',
                    updated_time = excluded.updated_time",
                params![node_id, cfg_json, pre_expires_at, pre_now],
            );
        }
    }

    let apply_res: FirewallApplyResult = match state
        .ws
        .send_command(node_id, "FirewallApply", payload, Duration::from_secs(30))
        .await
    {
        Ok(resp) => {
            if !resp.success {
                if let Ok(conn) = state.db.get() {
                    let _ = conn.execute(
                        "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_error, updated_time)
                         VALUES (?1, 0, 0, '{}', '', 0, ?2, ?3)
                         ON CONFLICT(node_id) DO UPDATE SET
                            pending_config_json = '',
                            pending_expires_at = 0,
                            last_error = excluded.last_error",
                        params![
                            node_id,
                            resp.message.chars().take(512).collect::<String>(),
                            Utc::now().timestamp_millis()
                        ],
                    );
                }
                return err_msg(resp.message);
            }
            resp.data
                .and_then(|d| serde_json::from_value(d).ok())
                .unwrap_or(FirewallApplyResult {
                    applied: true,
                    pending_confirm: require_confirm,
                    confirm_token: None,
                    rollback_at_ms: None,
                    rollback_in_secs: None,
                })
        }
        Err(e) => {
            // If enabling the firewall transiently dropped a pre-existing WS
            // (e.g. cold nf_conntrack on first load), wait for the agent to
            // reconnect on a fresh tracked WS and query FirewallStatus to
            // recover the live confirmation token seamlessly.
            let mut recovered: Option<FirewallApplyResult> = None;
            if require_confirm
                && is_ws_interrupt_error(&e)
                && wait_for_node_online(&state, node_id, Duration::from_secs(WS_RECONNECT_WAIT_SECS)).await
            {
                if let Ok(st_resp) = state
                    .ws
                    .send_command(node_id, "FirewallStatus", json!({}), Duration::from_secs(10))
                    .await
                {
                    if st_resp.success {
                        if let Some(probe) = st_resp
                            .data
                            .and_then(|d| serde_json::from_value::<FirewallHostProbe>(d).ok())
                        {
                            if probe.pending_confirm && probe.confirm_token.is_some() {
                                let now_ms = Utc::now().timestamp_millis();
                                let rollback_in = probe.rollback_at_ms.map(|at| {
                                    ((at - now_ms).max(0) as u64).div_ceil(1000)
                                });
                                recovered = Some(FirewallApplyResult {
                                    applied: true,
                                    pending_confirm: true,
                                    confirm_token: probe.confirm_token,
                                    rollback_at_ms: probe.rollback_at_ms,
                                    rollback_in_secs: rollback_in,
                                });
                            }
                        }
                    }
                }
            }
            match recovered {
                Some(res) => res,
                None => return err_msg(format!("下发防火墙规则失败: {e}")),
            }
        }
    };

    let now = Utc::now().timestamp_millis();
    let hash = sha256_hex(script.as_bytes());
    if let Ok(conn) = state.db.get() {
        if apply_res.pending_confirm {
            let expires_at = apply_res
                .rollback_at_ms
                .unwrap_or_else(|| now + (timeout_secs as i64) * 1000);
            // Keep confirmed config_json intact until user explicitly confirms!
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, 0, 0, '{}', ?2, ?3, '', '', ?4)
                 ON CONFLICT(node_id) DO UPDATE SET
                    pending_config_json = excluded.pending_config_json,
                    pending_expires_at = excluded.pending_expires_at,
                    last_error = '',
                    updated_time = excluded.updated_time",
                params![node_id, cfg_json, expires_at, now],
            );
        } else {
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, ?2, 1, ?3, '', 0, ?4, '', ?5)
                 ON CONFLICT(node_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    confirmed = 1,
                    config_json = excluded.config_json,
                    pending_config_json = '',
                    pending_expires_at = 0,
                    last_applied_hash = excluded.last_applied_hash,
                    last_error = '',
                    updated_time = excluded.updated_time",
                params![node_id, if cfg.enabled { 1 } else { 0 }, cfg_json, hash, now],
            );
        }
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.firewall_apply",
            "",
            &format!(
                "node_id={node_id} enabled={} pending_confirm={} rules={} local_forwards={}",
                cfg.enabled,
                apply_res.pending_confirm,
                cfg.rules.len(),
                cfg.local_forwards.len()
            ),
        );
    }

    ok(json!({
        "apply": apply_res,
        "script": script,
    }))
}

pub async fn node_firewall_confirm(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    let token = str_field(&req, &["token", "confirmToken"]);
    if node_id <= 0 || token.is_empty() {
        return err_msg("缺少服务器 ID 或确认令牌");
    }
    if !state.ws.is_node_online(node_id).await {
        return err_msg("服务器离线，无法确认防火墙变更（超时后节点将自动回滚）");
    }

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    // FirewallConfirm is token-scoped and idempotent: if the agent's pre-existing
    // WS was replaced right as confirm was sent ("等待节点响应被中断"), wait briefly
    // for the fresh WS session and retry once (or reconcile via FirewallStatus if
    // the first attempt already committed on the agent before disconnect).
    let mut agent_confirmed_cfg: Option<FirewallConfig> = None;
    let first_attempt = state
        .ws
        .send_command(
            node_id,
            "FirewallConfirm",
            json!({ "token": token }),
            Duration::from_secs(15),
        )
        .await;
    match first_attempt {
        Ok(r) if r.success => {
            agent_confirmed_cfg = r
                .data
                .as_ref()
                .and_then(|d| d.get("config"))
                .and_then(|v| serde_json::from_value::<FirewallConfig>(v.clone()).ok());
        }
        Ok(r) => return err_msg(r.message),
        Err(e) if is_ws_interrupt_error(&e) => {
            if !wait_for_node_online(&state, node_id, Duration::from_secs(WS_RECONNECT_WAIT_SECS))
                .await
            {
                return err_msg(format!("确认防火墙变更失败: {e}"));
            }
            match state
                .ws
                .send_command(
                    node_id,
                    "FirewallConfirm",
                    json!({ "token": token }),
                    Duration::from_secs(15),
                )
                .await
            {
                Ok(r) if r.success => {
                    agent_confirmed_cfg = r
                        .data
                        .as_ref()
                        .and_then(|d| d.get("config"))
                        .and_then(|v| serde_json::from_value::<FirewallConfig>(v.clone()).ok());
                }
                Ok(r) => {
                    // If the first attempt actually committed right before the old WS
                    // closed, the retry reports "没有待确认". Check FirewallStatus to
                    // verify whether the agent is already confirmed and active.
                    let mut already_confirmed = false;
                    if r.message.contains("没有待确认") {
                        if let Ok(st) = state
                            .ws
                            .send_command(
                                node_id,
                                "FirewallStatus",
                                json!({}),
                                Duration::from_secs(10),
                            )
                            .await
                        {
                            if st.success {
                                if let Some(probe) = st.data.and_then(|d| {
                                    serde_json::from_value::<FirewallHostProbe>(d).ok()
                                }) {
                                    if probe.confirmed && probe.table_active && !probe.pending_confirm
                                    {
                                        already_confirmed = true;
                                        agent_confirmed_cfg = probe.active_config;
                                    }
                                }
                            }
                        }
                    }
                    if !already_confirmed {
                        return err_msg(r.message);
                    }
                }
                Err(e2) => return err_msg(format!("确认防火墙变更失败: {e2}")),
            }
        }
        Err(e) => return err_msg(format!("确认防火墙变更失败: {e}")),
    }

    let now = Utc::now().timestamp_millis();
    if let Ok(conn) = state.db.get() {
        // Read pending_config_json directly without applying panel wall-clock
        // expiry: the agent already validated the token and confirmed the plan,
        // so >5s clock skew or late RPC arrival must not discard it. Fall back
        // to the agent's returned confirmed config when pending_config_json was
        // absent (e.g. FirewallApply response dropped mid-flight), and always
        // UPSERT so a missing node_firewall row is never silently left uncreated.
        let pending_raw: Option<String> = conn
            .query_row(
                "SELECT pending_config_json FROM node_firewall WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let effective_cfg: Option<FirewallConfig> = pending_raw
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| serde_json::from_str::<FirewallConfig>(s).ok())
            .or(agent_confirmed_cfg);
        if let Some(confirmed_cfg) = effective_cfg {
            let confirmed_json =
                serde_json::to_string(&confirmed_cfg).unwrap_or_else(|_| "{}".into());
            let hash = build_plan_from_config(&conn, node_id, &confirmed_cfg, false, 60, false)
                .and_then(|(plan, _, _, _)| {
                    flyx_common::firewall::render_firewall_script(&plan)
                        .map_err(anyhow::Error::msg)
                })
                .map(|script| sha256_hex(script.as_bytes()))
                .unwrap_or_default();
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, ?2, 1, ?3, '', 0, ?4, '', ?5)
                 ON CONFLICT(node_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    confirmed = 1,
                    config_json = excluded.config_json,
                    pending_config_json = '',
                    pending_expires_at = 0,
                    last_applied_hash = excluded.last_applied_hash,
                    last_error = '',
                    updated_time = excluded.updated_time",
                params![
                    node_id,
                    if confirmed_cfg.enabled { 1 } else { 0 },
                    confirmed_json,
                    hash,
                    now,
                ],
            );
        } else {
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, 1, 1, '{}', '', 0, '', '', ?2)
                 ON CONFLICT(node_id) DO UPDATE SET
                    confirmed = 1,
                    pending_config_json = '',
                    pending_expires_at = 0,
                    last_error = '',
                    updated_time = excluded.updated_time",
                params![node_id, now],
            );
        }
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.firewall_confirm",
            "",
            &format!("node_id={node_id}"),
        );
    }

    ok(json!({ "confirmed": true }))
}

pub async fn node_firewall_rollback(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    let token = str_field(&req, &["token", "confirmToken"]);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    if !state.ws.is_node_online(node_id).await {
        return err_msg("服务器离线，节点超时后将自动回滚");
    }

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    let payload = if token.is_empty() {
        json!({})
    } else {
        json!({ "token": token })
    };
    let resp = match state
        .ws
        .send_command(node_id, "FirewallRollback", payload, Duration::from_secs(15))
        .await
    {
        Ok(r) => r,
        Err(e) => return err_msg(format!("回滚防火墙失败: {e}")),
    };
    if !resp.success {
        return err_msg(resp.message);
    }

    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE node_firewall SET pending_config_json = '', pending_expires_at = 0, updated_time = ?1 WHERE node_id = ?2",
            params![Utc::now().timestamp_millis(), node_id],
        );
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.firewall_rollback",
            "",
            &format!("node_id={node_id}"),
        );
    }

    ok(resp.data.unwrap_or_else(|| json!({ "rolledBack": true })))
}

pub async fn node_firewall_takeover(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    let target = str_field(&req, &["target"]).to_ascii_lowercase();
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    if !matches!(target.as_str(), "ufw" | "firewalld") {
        return err_msg("仅支持接管 ufw 或 firewalld");
    }
    if !state.ws.is_node_online(node_id).await {
        return err_msg("服务器离线，无法执行外部防火墙接管");
    }

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    let resp = match state
        .ws
        .send_command(
            node_id,
            "FirewallTakeoverExternal",
            json!({ "target": target }),
            Duration::from_secs(45),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return err_msg(format!("接管外部防火墙失败: {e}")),
    };
    if !resp.success {
        return err_msg(resp.message);
    }

    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.firewall_takeover",
            "",
            &format!("node_id={node_id} target={target}"),
        );
    }

    ok(json!({
        "message": resp.message,
        "probe": resp.data,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_memory_pool;
    use flyx_common::firewall::FirewallRule;

    #[test]
    fn resolves_panel_node_ips_and_collects_managed_ports() {
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();

        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, created_time)
             VALUES (1, '入口1', 's1', '1.2.3.4', '1.2.3.4', '2001:db8::1', '5.6.7.8, invalid-host', '1-65535', ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (2, '落地1', 's2', '9.9.9.9', '1-65535', ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'AnyTLS', 'anytls', 443, 0, '{}', '{\"certMode\":\"acme\"}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'Hy2', 'hysteria2', 8443, 0, '{\"hopFrom\":20000,\"hopTo\":25000}', '{}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();

        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "from-entry".into(),
                name: "仅入口放行".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "31500".into(),
                sources: vec![],
                source_node_ids: vec![1],
                resolved_sources: vec![],
                rate_limit: None,
            }],
            ..Default::default()
        };
        let (plan, managed, _, _) =
            build_plan_from_config(&conn, 2, &cfg, true, 60, false).unwrap();
        assert_eq!(
            plan.config.rules[0].resolved_sources,
            vec!["1.2.3.4", "2001:db8::1", "5.6.7.8"]
        );
        // Should include AnyTLS 443/tcp, Hy2 8443/udp, Hy2 hop 20000-25000/udp, and ACME 80/tcp
        assert!(managed.iter().any(|p| p.protocol == "tcp" && p.port == "443"));
        assert!(managed.iter().any(|p| p.protocol == "udp" && p.port == "8443"));
        assert!(managed.iter().any(|p| p.protocol == "udp" && p.port == "20000-25000"));
        assert!(managed.iter().any(|p| p.protocol == "tcp" && p.port == "80"));
    }

    #[test]
    fn inbound_protocol_transport_kind_respects_udp_mieru_and_naive_quic() {
        // shadowsocks / socks / mixed respect settings.udp == false (bool or string)
        assert_eq!(inbound_protocol_transport_kind("shadowsocks", "{}", "{}"), "both");
        assert_eq!(inbound_protocol_transport_kind("shadowsocks", "{}", r#"{"udp":true}"#), "both");
        assert_eq!(inbound_protocol_transport_kind("shadowsocks", "{}", r#"{"udp":false}"#), "tcp");
        assert_eq!(inbound_protocol_transport_kind("socks", "{}", r#"{"udp":"false"}"#), "tcp");
        assert_eq!(inbound_protocol_transport_kind("mixed", "{}", r#"{"udp":"0"}"#), "tcp");
        assert_eq!(inbound_protocol_transport_kind("snell", "{}", r#"{"udp":false}"#), "both");

        // mieru prefers transport.type and falls back to settings.transport
        assert_eq!(inbound_protocol_transport_kind("mieru", r#"{"type":"TCP"}"#, "{}"), "tcp");
        assert_eq!(inbound_protocol_transport_kind("mieru", r#"{"type":"udp"}"#, r#"{"transport":"TCP"}"#), "udp");
        assert_eq!(inbound_protocol_transport_kind("mieru", "{}", r#"{"transport":"TCP"}"#), "tcp");
        assert_eq!(inbound_protocol_transport_kind("mieru", "{}", r#"{"transport":"UDP"}"#), "udp");
        assert_eq!(inbound_protocol_transport_kind("mieru", "{}", "{}"), "both");

        // naive opens UDP alongside TCP only when settings.quic is enabled
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", "{}"), "tcp");
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":false}"#), "tcp");
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":true}"#), "both");
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":"true"}"#), "both");
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":"1"}"#), "both");
    }
}
