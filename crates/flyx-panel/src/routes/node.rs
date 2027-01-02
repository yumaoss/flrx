use crate::db::record_audit;
use crate::kernel::render::sanitize_kernel_last_error;
use crate::middleware::AuthUser;
use crate::nft_sync::{
    clear_node_nftables, forget_node_nft_state, spawn_sync_downstream_hops,
    sync_node_nft_forwards, test_node_nftables,
};
use crate::routes::helpers::{
    billing_cycle_start_sec, bool_field, effective_traffic_adjust, err_code, err_msg,
    extract_client_ip, f64_field,
    i64_field, i64_vec_field, ok, ok_empty, opt_str_field, random_token_hex, str_field,
    traffic_range_since_sec, ApiResult,
};
use crate::probe_point::ProbePoint;
use crate::routes::monitor::configured_probe_points_batch;
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Extension, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use tracing::info;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use tokio::time::Duration;


/// One persisted latency sample: (latency_ms, loss_pct, ok, checked_at).
type LatencySample = (f64, f64, bool, i64);

/// Build the {ok, checkedAt, points} snapshot for one node from its
/// configured probe points (order preserved) and latest sample per
/// point identity. Samples are keyed `id:{point_id}` for dual-written
/// rows and `name:{point_name}` for legacy rows; the newer of the
/// two wins. Points without a sample are omitted, as before.
fn build_latency_snapshot(
    targets: &[ProbePoint],
    samples: &HashMap<String, LatencySample>,
) -> Option<Value> {
    let mut points = Vec::new();
    let mut checked_at = 0i64;
    for t in targets {
        if t.name.is_empty() {
            continue;
        }
        let by_id = samples.get(&format!("id:{}", t.id));
        let by_name = samples.get(&format!("name:{}", t.name));
        let sample = match (by_id, by_name) {
            (Some(a), Some(b)) => Some(if a.3 >= b.3 { a } else { b }),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
        if let Some((lat, loss, ok_flag, ts)) = sample {
            checked_at = checked_at.max(*ts);
            points.push(json!({
                "pointId": t.id,
                "name": t.name,
                "region": t.region,
                "provider": t.provider,
                "countryCode": t.country_code,
                "kind": t.kind,
                "ok": ok_flag,
                "latencyMs": lat,
                "lossPct": loss,
                "pinned": false,
            }));
        }
    }
    if points.is_empty() {
        return None;
    }
    Some(json!({
        "ok": points.iter().any(|p| p["ok"].as_bool().unwrap_or(false)),
        "checkedAt": checked_at,
        "points": points,
    }))
}

/// Rebuild latency snapshots for every cache-miss node in one pass:
/// one pooled connection, one probe-point resolution pass, and one
/// query for the latest persisted sample per (node, point) —
/// instead of a fresh connection plus one query per point per node,
/// which made node_list crawl after a panel restart (cold latency
/// cache).
fn latency_snapshots_from_history(
    state: &AppState,
    misses: &[i64],
) -> HashMap<i64, Value> {
    let mut out = HashMap::new();
    if misses.is_empty() {
        return out;
    }
    let Ok(conn) = state.db.get() else {
        return out;
    };
    let targets_by_node = configured_probe_points_batch(&conn, misses);
    let node_ids: Vec<i64> = targets_by_node
        .iter()
        .filter(|(_, targets)| !targets.is_empty())
        .map(|(id, _)| *id)
        .collect();
    if node_ids.is_empty() {
        return out;
    }
    let samples_by_node = latest_latency_samples(&conn, &node_ids);
    for (node_id, targets) in &targets_by_node {
        if targets.is_empty() {
            continue;
        }
        let empty = HashMap::new();
        let samples = samples_by_node.get(node_id).unwrap_or(&empty);
        if let Some(snapshot) = build_latency_snapshot(targets, samples) {
            out.insert(*node_id, snapshot);
        }
    }
    out
}

/// Latest persisted sample per (node, point identity) for
/// `node_ids`, in one query. Identity is `id:{point_id}` for
/// dual-written rows, `name:{point_name}` for legacy NULL rows:
/// grouping is by (node_id, point_id) with the name only breaking
/// up the NULL bucket, so a renamed point's samples stay one
/// identity instead of splitting by point_name and letting an
/// arbitrary (possibly stale) name bucket win the map insert.
/// The window function picks the newest row per identity
/// (checked_at, then id for same-ms ties).
fn latest_latency_samples(
    conn: &rusqlite::Connection,
    node_ids: &[i64],
) -> HashMap<i64, HashMap<String, LatencySample>> {
    let mut samples_by_node: HashMap<i64, HashMap<String, LatencySample>> = HashMap::new();
    if node_ids.is_empty() {
        return samples_by_node;
    }
    let placeholders = (1..=node_ids.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT node_id, point_id, point_name, latency_ms, loss_pct, ok, checked_at
         FROM (
             SELECT node_id, point_id, point_name, latency_ms, loss_pct, ok, checked_at,
                    ROW_NUMBER() OVER (
                        PARTITION BY node_id, point_id,
                            CASE WHEN point_id IS NULL THEN point_name END
                        ORDER BY checked_at DESC, id DESC
                    ) AS rn
             FROM node_latency_history
             WHERE node_id IN ({placeholders})
         )
         WHERE rn = 1"
    );
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(node_ids.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, String>(2)?,
                (
                    r.get::<_, f64>(3)?,
                    r.get::<_, f64>(4)?,
                    r.get::<_, i32>(5)? != 0,
                    r.get::<_, i64>(6)?,
                ),
            ))
        }) {
            for (node_id, point_id, point_name, sample) in rows.flatten() {
                let key = match point_id {
                    Some(id) => format!("id:{id}"),
                    None => format!("name:{point_name}"),
                };
                let bucket = samples_by_node.entry(node_id).or_default();
                match bucket.get(&key) {
                    Some(existing) if existing.3 >= sample.3 => {}
                    _ => {
                        bucket.insert(key, sample);
                    }
                }
            }
        }
    }
    samples_by_node
}

pub async fn node_list(State(state): State<AppState>) -> ApiResult {
    let mut items: Vec<Value> = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let mut stmt = match conn.prepare(
            "SELECT n.id, n.name, n.remark, n.expiry_time, n.renewal_cycle, n.secret, n.server_ip, n.server_ip_v4, n.server_ip_v6, n.extra_ips, n.port, n.interface_name, n.version, n.status, n.tcp_listen_addr, n.udp_listen_addr, n.inx, n.expiry_reminder_dismissed, n.notify_events, n.nft_error, n.host_os, n.host_kernel, n.host_arch, n.host_cpu_name, n.host_virtualization, n.region, n.region_detected, n.group_name, n.public_note, n.status_visible, n.price, n.currency, n.traffic_quota_gb, n.traffic_calc, n.traffic_reset_day, n.traffic_adjust_up, n.traffic_adjust_down, COALESCE(n.traffic_adjust_period, 0), COALESCE(n.download_via_panel, 0), COALESCE(n.forward_mode, 'agent'), COALESCE(n.probe_port, 0), COALESCE(n.allow_private_targets, 0), COALESCE(fw.enabled, 0), COALESCE(fw.confirmed, 0), fw.node_id IS NOT NULL, COALESCE(fw.last_error, ''), COALESCE(fw.last_warnings_json, ''), COALESCE(fw.warning_acks_json, '')
             FROM node n
             LEFT JOIN node_firewall fw ON fw.node_id = n.id
             ORDER BY n.inx ASC, n.id ASC",
        ) {
            Ok(s) => s,
            Err(e) => return err_code(-2, e.to_string()),
        };

        let rows = match stmt.query_map([], |r| {
            // Badge tiering: real errors and unacknowledged
            // standing warnings badge; acknowledged warnings
            // and notices do not. firewallLastError carries
            // the error tier only.
            let (fw_badge, fw_has_error, fw_unacked, fw_error_text) =
                crate::routes::firewall::firewall_badge_state_for_enabled(
                    r.get::<_, i64>(42)? != 0,
                    &r.get::<_, String>(45)?,
                    &r.get::<_, String>(46)?,
                    &r.get::<_, String>(47)?,
                );
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "remark": r.get::<_, Option<String>>(2)?,
                "expiryTime": r.get::<_, Option<i64>>(3)?,
                "renewalCycle": r.get::<_, Option<String>>(4)?,
                "secret": r.get::<_, String>(5)?,
                "ip": r.get::<_, String>(6)?,
                "serverIp": r.get::<_, String>(6)?,
                "serverIpV4": r.get::<_, Option<String>>(7)?,
                "serverIpV6": r.get::<_, Option<String>>(8)?,
                "extraIPs": r.get::<_, Option<String>>(9)?,
                "port": r.get::<_, String>(10)?,
                "interfaceName": r.get::<_, Option<String>>(11)?,
                "version": r.get::<_, Option<String>>(12)?,
                "status": r.get::<_, i32>(13)?,
                "tcpListenAddr": r.get::<_, String>(14)?,
                "udpListenAddr": r.get::<_, String>(15)?,
                "inx": r.get::<_, i64>(16)?,
                "expiryReminderDismissed": r.get::<_, i32>(17)?,
                "latencyTargets": Value::Null,
                "notifyEvents": serde_json::from_str::<Value>(&r.get::<_, String>(18)?).unwrap_or(Value::Null),
                "nftError": sanitize_kernel_last_error(&r.get::<_, String>(19)?),
                "hostOs": r.get::<_, String>(20)?,
                "hostKernel": r.get::<_, String>(21)?,
                "hostArch": r.get::<_, String>(22)?,
                "hostCpuName": r.get::<_, String>(23)?,
                "hostVirtualization": r.get::<_, String>(24)?,
                "region": r.get::<_, String>(25)?,
                "regionDetected": r.get::<_, String>(26)?,
                "group": r.get::<_, String>(27)?,
                "publicNote": r.get::<_, String>(28)?,
                "statusVisible": r.get::<_, i32>(29)? == 1,
                "price": r.get::<_, f64>(30)?,
                "currency": r.get::<_, String>(31)?,
                "trafficQuotaGb": r.get::<_, i64>(32)?,
                "trafficCalc": r.get::<_, String>(33)?,
                "trafficResetDay": r.get::<_, i64>(34)?,
                "trafficAdjustUp": r.get::<_, i64>(35)?,
                "trafficAdjustDown": r.get::<_, i64>(36)?,
                "trafficAdjustPeriod": r.get::<_, i64>(37)?,
                "downloadViaPanel": r.get::<_, i64>(38)? != 0,
                "external": r.get::<_, String>(39)? == "external",
                "probePort": r.get::<_, i64>(40)?,
                "allowPrivateTargets": r.get::<_, i64>(41)? != 0,
                "firewallEnabled": r.get::<_, i64>(42)? != 0,
                "firewallConfirmed": r.get::<_, i64>(43)? != 0,
                "firewallConfigured": r.get::<_, i64>(44)? != 0,
                "firewallLastError": fw_error_text,
                "firewallBadge": fw_badge,
                "firewallHasError": fw_has_error,
                "firewallUnackedWarnings": fw_unacked,
            }))
        }) {
            Ok(r) => r,
            Err(e) => return err_code(-2, e.to_string()),
        };
        let mut rows: Vec<Value> = rows.flatten().collect();
        // Probe-point selection per node: null = follow the default
        // set; {custom, pointIds, points} = own selection (points
        // carries names for display/legacy readers).
        let selections = crate::probe_point::selections_by_node(&conn);
        if !selections.is_empty() {
            let names: HashMap<i64, String> = crate::probe_point::list_points(&conn)
                .into_iter()
                .map(|p| (p.id, p.name))
                .collect();
            for item in &mut rows {
                let id = item.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                if let Some(ids) = selections.get(&id) {
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert(
                            "latencyTargets".into(),
                            json!({
                                "custom": true,
                                "pointIds": ids,
                                "points": ids.iter().filter_map(|pid| names.get(pid)).collect::<Vec<_>>(),
                                "pinned": [],
                            }),
                        );
                    }
                }
            }
        }
        rows
    };
    let online_ids = state.ws.online_node_ids().await;
    // Clone cache hits and drop the read guard before any DB work, so
    // probe rounds writing the cache never wait on this list call.
    let mut latency_by_node: HashMap<i64, Value> = {
        let latency_cache = state.latency_cache.read().await;
        items
            .iter()
            .filter_map(|item| {
                let id = item.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                latency_cache.get(&id).cloned().map(|lat| (id, lat))
            })
            .collect()
    };
    // Cache misses (e.g. panel restart): rebuild snapshots from
    // persisted node_latency_history in one batched pass instead of
    // showing nothing until the next probe round.
    let misses: Vec<i64> = items
        .iter()
        .filter_map(|item| {
            let id = item.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
            (!latency_by_node.contains_key(&id)).then_some(id)
        })
        .collect();
    latency_by_node.extend(latency_snapshots_from_history(&state, &misses));

    let items: Vec<Value> = items
        .into_iter()
        .map(|mut item| {
            let id = item.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
            let online = online_ids.contains(&id);
            if let Some(obj) = item.as_object_mut() {
                obj.insert("status".into(), json!(if online { 1 } else { 0 }));
                if let Some(lat) = latency_by_node.remove(&id) {
                    obj.insert("latency".into(), lat);
                }
            }
            item
        })
        .collect();
    ok(json!(items))
}

/// Validate node egress/listen fields at save time so a typo fails
/// here with a clear message instead of at agent apply time.
fn validate_node_forward_fields(
    interface_name: &str,
    tcp_listen: &str,
    udp_listen: &str,
) -> Result<(), String> {
    if !flyx_common::nft::valid_egress_selector(interface_name) {
        return Err(format!(
            "出口网卡名/IP 不合法: {interface_name}（应为网卡名如 eth0，或出口 IP）"
        ));
    }
    flyx_common::nft::parse_listen_addr(tcp_listen)
        .map_err(|_| format!("TCP 监听地址不合法: {tcp_listen}（应为 IP 或 [::] / 0.0.0.0 通配）"))?;
    flyx_common::nft::parse_listen_addr(udp_listen)
        .map_err(|_| format!("UDP 监听地址不合法: {udp_listen}（应为 IP 或 [::] / 0.0.0.0 通配）"))?;
    Ok(())
}

/// Strict node port-list syntax used at save and backup-import time:
/// comma-separated single ports or `start-end` ranges, all in 1..=65535.
pub(crate) fn validate_port_spec(spec: &str) -> Result<(), String> {
    let raw = spec.trim();
    if raw.is_empty() {
        return Err("可用端口不能为空".to_string());
    }
    let mut parsed = 0usize;
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        parsed += 1;
        let parse_port = |s: &str| -> Result<u16, String> {
            let s = s.trim();
            if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("端口必须是数字: {p}"));
            }
            let n: u16 = s.parse().map_err(|_| format!("端口范围错误: {p}"))?;
            if n == 0 {
                return Err(format!("端口必须在 1-65535 之间: {p}"));
            }
            Ok(n)
        };
        if let Some((a, b)) = p.split_once('-') {
            if b.contains('-') {
                return Err(format!("端口范围格式错误: {p}"));
            }
            let start = parse_port(a)?;
            let end = parse_port(b)?;
            if start > end {
                return Err(format!("起始端口不能大于结束端口: {p}"));
            }
        } else {
            parse_port(p)?;
        }
    }
    if parsed == 0 {
        return Err("可用端口不能为空".to_string());
    }
    Ok(())
}

fn valid_node_host(raw: &str) -> bool {
    let v = raw.trim();
    if v.is_empty() || v.len() > 253 || v.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    if v.parse::<std::net::IpAddr>().is_ok() || v.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if v.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    v.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Shared node-record validation for create, update and backup import.
/// Mirrors the UI field constraints so a malformed backup row cannot
/// bypass the checks a normal save would have applied.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_node_fields(
    name: &str,
    server_ip: &str,
    server_ip_v4: &str,
    server_ip_v6: &str,
    extra_ips: &str,
    port: &str,
    interface_name: &str,
    tcp_listen: &str,
    udp_listen: &str,
) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("服务器名称不能为空".to_string());
    }
    if name.len() > 255 || name.chars().any(|c| c.is_control()) {
        return Err("服务器名称过长或包含控制字符".to_string());
    }
    if !valid_node_host(server_ip) {
        return Err(format!(
            "服务器地址不合法: {}（应为 IP 或合法主机名，不含协议/端口/空白）",
            server_ip.trim()
        ));
    }
    let v4 = server_ip_v4.trim();
    if !v4.is_empty() && v4.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!("IPv4 地址不合法: {v4}"));
    }
    let v6 = server_ip_v6.trim();
    if !v6.is_empty() && v6.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(format!("IPv6 地址不合法: {v6}"));
    }
    for tok in extra_ips.split([',', ';', '\n', ' ', '\t']) {
        let tok = tok.trim();
        if !tok.is_empty() && flyx_common::nft::normalize_allowed_source(tok).is_none() {
            return Err(format!("额外 IP 不合法: {tok}（应为 IP 或 CIDR，逗号分隔）"));
        }
    }
    validate_port_spec(port)?;
    validate_node_forward_fields(interface_name, tcp_listen, udp_listen)
}

pub async fn node_create(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let name = str_field(&req, &["name"]);
    let server_ip = str_field(&req, &["serverIp", "ip"]);
    if name.is_empty() || server_ip.is_empty() {
        return err_msg("服务器名称和地址不能为空");
    }

    let req_mode = str_field(&req, &["forwardMode"]);
    if !req_mode.is_empty() && req_mode != "agent" && req_mode != "external" {
        return err_msg("不支持的转发模式（仅支持 Agent 内核态或外部入口）");
    }
    let is_external = bool_field(&req, &["external"], false) || req_mode == "external";
    let forward_mode = if is_external { "external" } else { "agent" };
    let probe_port = i64_field(&req, &["probePort", "probe_port"], 0);
    if !(0..=65535).contains(&probe_port) {
        return err_msg("探测端口必须在 0-65535 之间（0 表示不探测）");
    }

    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let next_inx: i64 = conn
        .query_row("SELECT COALESCE(MAX(inx), -1) + 1 FROM node", [], |r| r.get(0))
        .unwrap_or(0);
    let now = Utc::now().timestamp_millis();
    let secret = random_token_hex(16);

    let port = {
        let p = str_field(&req, &["port"]);
        if p.is_empty() { "1-65535".to_string() } else { p }
    };
    let tcp_listen = {
        let s = str_field(&req, &["tcpListenAddr"]);
        if s.is_empty() { "[::]".to_string() } else { s }
    };
    let udp_listen = {
        let s = str_field(&req, &["udpListenAddr"]);
        if s.is_empty() { "[::]".to_string() } else { s }
    };
    let server_ip_v4 = opt_str_field(&req, &["serverIpV4"]).filter(|s| !s.is_empty());
    let server_ip_v6 = opt_str_field(&req, &["serverIpV6"]).filter(|s| !s.is_empty());
    let extra_ips = opt_str_field(&req, &["extraIPs"]).filter(|s| !s.is_empty());
    let interface_name = opt_str_field(&req, &["interfaceName"]).filter(|s| !s.is_empty());
    if let Err(e) = validate_node_fields(
        &name,
        &server_ip,
        server_ip_v4.as_deref().unwrap_or(""),
        server_ip_v6.as_deref().unwrap_or(""),
        extra_ips.as_deref().unwrap_or(""),
        &port,
        interface_name.as_deref().unwrap_or(""),
        &tcp_listen,
        &udp_listen,
    ) {
        return err_msg(e);
    }
    let notify_events = req
        .get("notifyEvents")
        .filter(|v| !v.is_null())
        .map(|v| v.to_string())
        .unwrap_or_default();
    let expiry_time = i64_field(&req, &["expiryTime"], 0);
    let expiry_opt = (expiry_time > 0).then_some(expiry_time);

    let key_id = flyx_common::crypto::ws_auth_key_id(&secret);
    if let Err(e) = conn.execute(
        "INSERT INTO node (name, remark, expiry_time, renewal_cycle, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, interface_name, created_time, updated_time, status, tcp_listen_addr, udp_listen_addr, inx, forward_mode, notify_events, region, group_name, public_note, status_visible, price, currency, traffic_quota_gb, traffic_calc, traffic_reset_day, download_via_panel, allow_private_targets, probe_port)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, 0, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30)",
        params![
            name,
            opt_str_field(&req, &["remark"]).filter(|s| !s.is_empty()),
            expiry_opt,
            opt_str_field(&req, &["renewalCycle"]).filter(|s| !s.is_empty()),
            secret,
            key_id,
            server_ip,
            server_ip_v4,
            server_ip_v6,
            extra_ips,
            port,
            interface_name,
            now,
            tcp_listen,
            udp_listen,
            next_inx,
            forward_mode,
            notify_events,
            str_field(&req, &["region"]).to_ascii_uppercase(),
            str_field(&req, &["group", "groupName"]),
            str_field(&req, &["publicNote"]),
            if bool_field(&req, &["statusVisible"], !is_external) { 1 } else { 0 },
            f64_field(&req, &["price"], 0.0),
            {
                let c = str_field(&req, &["currency"]);
                if c.is_empty() { "CNY".to_string() } else { c }
            },
            i64_field(&req, &["trafficQuotaGb"], 0),
            str_field(&req, &["trafficCalc"]),
            i64_field(&req, &["trafficResetDay"], 0),
            if !is_external && bool_field(&req, &["downloadViaPanel", "download_via_panel"], false) { 1 } else { 0 },
            if !is_external && bool_field(&req, &["allowPrivateTargets", "allow_private_targets"], false) { 1 } else { 0 },
            if is_external { probe_port } else { 0 },
        ],
    ) {
        return err_code(-2, format!("创建服务器失败: {e}"));
    }

    let created_id = conn.last_insert_rowid();
    drop(conn);
    state.invalidate_public_status_cache().await;
    ok(json!({ "id": created_id }))
}

pub async fn node_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("服务器ID不能为空");
    }
    let name = str_field(&req, &["name"]);
    let server_ip = str_field(&req, &["serverIp", "ip"]);
    if name.is_empty() || server_ip.is_empty() {
        return err_msg("服务器名称和地址不能为空");
    }

    let req_mode = str_field(&req, &["forwardMode"]);
    if !req_mode.is_empty() && req_mode != "agent" && req_mode != "external" {
        return err_msg("不支持的转发模式（仅支持 Agent 内核态或外部入口）");
    }
    let req_probe_port = req
        .get("probePort")
        .or_else(|| req.get("probe_port"))
        .map(|_| i64_field(&req, &["probePort", "probe_port"], 0));
    if let Some(pp) = req_probe_port {
        if !(0..=65535).contains(&pp) {
            return err_msg("探测端口必须在 0-65535 之间（0 表示不探测）");
        }
    }

    let (nodes_to_sync, active_ports_to_unblock, switched_to_external, private_targets_push, addr_changed): (Vec<i64>, Vec<(i64, i64, u16)>, bool, Option<bool>, bool) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let old_row: Option<(String, String, String, String, String, String, i64, String, i64, bool, String, String)> = tx
            .query_row(
                "SELECT server_ip, COALESCE(server_ip_v4, ''), COALESCE(server_ip_v6, ''),
                        COALESCE(interface_name, ''), COALESCE(tcp_listen_addr, ''),
                        COALESCE(udp_listen_addr, ''), COALESCE(traffic_reset_day, 0),
                        COALESCE(forward_mode, 'agent'), COALESCE(probe_port, 0),
                        COALESCE(allow_private_targets, 0), COALESCE(secret, ''),
                        COALESCE(extra_ips, '')
                 FROM node WHERE id = ?1",
                params![id],
                |r| {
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
                        r.get::<_, i64>(9)? != 0,
                        r.get(10)?,
                        r.get(11)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let Some((
            old_server_ip,
            old_v4,
            old_v6,
            old_interface,
            old_tcp_listen,
            old_udp_listen,
            old_reset_day,
            old_forward_mode,
            old_probe_port,
            old_allow_private,
            old_secret,
            old_extra_ips,
        )) = old_row
        else {
            return err_msg("服务器不存在");
        };
        let new_is_external = if req.get("external").is_some() {
            bool_field(&req, &["external"], false)
        } else if !req_mode.is_empty() {
            req_mode == "external"
        } else {
            old_forward_mode == "external"
        };
        let new_forward_mode = if new_is_external { "external" } else { "agent" };
        let new_probe_port = if new_is_external {
            req_probe_port.unwrap_or(old_probe_port)
        } else {
            0
        };
        if new_is_external && old_forward_mode != "external" {
            let inbound_cnt: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM node_inbound WHERE node_id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if inbound_cnt > 0 {
                return err_msg("该服务器已有代理入站，不能切换为外部入口（无 Agent）");
            }
            let fw_enabled: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM node_firewall WHERE node_id = ?1 AND enabled = 1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if fw_enabled > 0 {
                return err_msg("该服务器已开启防火墙管理，请先关闭后再切换为外部入口");
            }
            let bad_tunnel_cnt: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM chain_tunnel ct JOIN tunnel t ON t.id = ct.tunnel_id
                     WHERE ct.node_id = ?1 AND (t.type = 1 OR ct.chain_type != '1')",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if bad_tunnel_cnt > 0 {
                return err_msg("该服务器已被单跳端口转发或隧道中转/出口引用，不能切换为外部入口");
            }
        }
        // Validate effective values before any write (empty listen =
        // keep); mirrors node_create and backup-import validation.
        let new_interface = opt_str_field(&req, &["interfaceName"])
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
        let new_tcp_listen = opt_str_field(&req, &["tcpListenAddr"])
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| old_tcp_listen.clone());
        let new_udp_listen = opt_str_field(&req, &["udpListenAddr"])
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| old_udp_listen.clone());
        let forward_fields_changed = new_interface != old_interface
            || new_tcp_listen != old_tcp_listen
            || new_udp_listen != old_udp_listen;
        let now = Utc::now().timestamp_millis();
        let port = {
            let p = str_field(&req, &["port"]);
            if p.is_empty() { "1-65535".to_string() } else { p.trim().to_string() }
        };
        let expiry_time = i64_field(&req, &["expiryTime"], 0);
        let expiry_opt = (expiry_time > 0).then_some(expiry_time);
        let new_v4_opt = opt_str_field(&req, &["serverIpV4"]).filter(|s| !s.is_empty());
        let new_v4_cmp = new_v4_opt.clone().unwrap_or_default();
        let new_v6_cmp = opt_str_field(&req, &["serverIpV6"])
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
        // Registered-address changes alter downstream hops'
        // source-restriction sets (this node as previous hop).
        let new_extra_cmp = opt_str_field(&req, &["extraIPs"])
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
        if let Err(e) = validate_node_fields(
            &name,
            &server_ip,
            &new_v4_cmp,
            &new_v6_cmp,
            &new_extra_cmp,
            &port,
            &new_interface,
            &new_tcp_listen,
            &new_udp_listen,
        ) {
            return err_msg(e);
        }
        let addr_changed = old_server_ip != server_ip
            || old_v4 != new_v4_cmp
            || old_v6 != new_v6_cmp
            || old_extra_ips != new_extra_cmp
            || new_interface != old_interface;

        let main_update = tx.execute(
            "UPDATE node SET name = ?1, remark = ?2, expiry_time = ?3, renewal_cycle = ?4, server_ip = ?5, server_ip_v4 = ?6, server_ip_v6 = ?7, extra_ips = ?8, port = ?9, interface_name = ?10, updated_time = ?11, forward_mode = ?12, probe_port = ?13
             WHERE id = ?14",
            params![
                name,
                opt_str_field(&req, &["remark"]).filter(|s| !s.is_empty()),
                expiry_opt,
                opt_str_field(&req, &["renewalCycle"]).filter(|s| !s.is_empty()),
                server_ip,
                new_v4_opt,
                opt_str_field(&req, &["serverIpV6"]).filter(|s| !s.is_empty()),
                opt_str_field(&req, &["extraIPs"]).filter(|s| !s.is_empty()),
                port,
                opt_str_field(&req, &["interfaceName"]).filter(|s| !s.is_empty()),
                now,
                new_forward_mode,
                new_probe_port,
                id,
            ],
        );

        if let Some(region) = opt_str_field(&req, &["region"]) {
            let _ = tx.execute("UPDATE node SET region = ?1 WHERE id = ?2", params![region.to_ascii_uppercase(), id]);
        }
        if let Some(grp) = opt_str_field(&req, &["group", "groupName"]) {
            let _ = tx.execute("UPDATE node SET group_name = ?1 WHERE id = ?2", params![grp, id]);
        }
        if let Some(note) = opt_str_field(&req, &["publicNote"]) {
            let _ = tx.execute("UPDATE node SET public_note = ?1 WHERE id = ?2", params![note, id]);
        }
        if req.get("statusVisible").is_some() {
            let vis = if bool_field(&req, &["statusVisible"], true) { 1 } else { 0 };
            let _ = tx.execute("UPDATE node SET status_visible = ?1 WHERE id = ?2", params![vis, id]);
        }
        if req.get("downloadViaPanel").is_some() || req.get("download_via_panel").is_some() {
            let via = if bool_field(&req, &["downloadViaPanel", "download_via_panel"], false) {
                1
            } else {
                0
            };
            let _ = tx.execute(
                "UPDATE node SET download_via_panel = ?1 WHERE id = ?2",
                params![via, id],
            );
        }
        let mut private_targets_push: Option<bool> = None;
        if req.get("allowPrivateTargets").is_some() || req.get("allow_private_targets").is_some() {
            let allow_priv = !new_is_external
                && bool_field(&req, &["allowPrivateTargets", "allow_private_targets"], false);
            let _ = tx.execute(
                "UPDATE node SET allow_private_targets = ?1 WHERE id = ?2",
                params![if allow_priv { 1 } else { 0 }, id],
            );
            if allow_priv != old_allow_private && !new_is_external {
                private_targets_push = Some(allow_priv);
            }
        }
        if req.get("trafficQuotaGb").is_some() {
            let _ = tx.execute(
                "UPDATE node SET traffic_quota_gb = ?1, traffic_calc = ?2, traffic_reset_day = ?3 WHERE id = ?4",
                params![
                    i64_field(&req, &["trafficQuotaGb"], 0),
                    str_field(&req, &["trafficCalc"]),
                    i64_field(&req, &["trafficResetDay"], 0),
                    id
                ],
            );
        }
        if req.get("notifyEvents").is_some() {
            let ne = req
                .get("notifyEvents")
                .filter(|v| !v.is_null())
                .map(|v| v.to_string())
                .unwrap_or_default();
            let _ = tx.execute("UPDATE node SET notify_events = ?1 WHERE id = ?2", params![ne, id]);
        }
        if req.get("price").is_some() {
            let price = f64_field(&req, &["price"], 0.0);
            let _ = tx.execute("UPDATE node SET price = ?1 WHERE id = ?2", params![price, id]);
        }
        if req.get("currency").is_some() {
            let currency = str_field(&req, &["currency"]);
            if !currency.is_empty() {
                let _ = tx.execute("UPDATE node SET currency = ?1 WHERE id = ?2", params![currency, id]);
            }
        }
        if let Some(tcp_addr) = opt_str_field(&req, &["tcpListenAddr"]) {
            if !tcp_addr.is_empty() {
                let _ = tx.execute("UPDATE node SET tcp_listen_addr = ?1 WHERE id = ?2", params![tcp_addr, id]);
            }
        }
        if let Some(udp_addr) = opt_str_field(&req, &["udpListenAddr"]) {
            if !udp_addr.is_empty() {
                let _ = tx.execute("UPDATE node SET udp_listen_addr = ?1 WHERE id = ?2", params![udp_addr, id]);
            }
        }
        if let Some(corr) = req.get("trafficCorrection").and_then(|v| v.as_object()) {
            let up_gb = corr.get("upGb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let down_gb = corr.get("downGb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            // Stamp the billing cycle this correction belongs to so
            // it expires at rollover instead of applying forever. An
            // explicit API period is respected.
            let explicit_period = corr.get("period").and_then(|v| v.as_i64()).unwrap_or(0);
            let period = if explicit_period > 0 {
                explicit_period
            } else {
                let reset_day = if req.get("trafficResetDay").is_some() {
                    i64_field(&req, &["trafficResetDay"], old_reset_day)
                } else {
                    old_reset_day
                };
                billing_cycle_start_sec(reset_day)
            };
            let up_bytes = (up_gb * 1024.0 * 1024.0 * 1024.0).round() as i64;
            let down_bytes = (down_gb * 1024.0 * 1024.0 * 1024.0).round() as i64;
            let _ = tx.execute(
                "UPDATE node SET traffic_adjust_up = ?1, traffic_adjust_down = ?2, traffic_adjust_period = ?3 WHERE id = ?4",
                params![up_bytes, down_bytes, period, id],
            );
        }

        let mut affected = std::collections::HashSet::new();
        let mut active_ports_to_unblock: Vec<(i64, i64, u16)> = Vec::new();
        if forward_fields_changed {
            // Egress/listen changes only take effect via a fresh plan.
            affected.insert(id);
        }
        if old_server_ip != server_ip || old_v4 != new_v4_cmp || old_v6 != new_v6_cmp {
            let addr_now = Utc::now().timestamp_millis();
            let mh_fwds: Vec<(i64, i64, String, i32)> = tx
                .prepare(
                    "SELECT DISTINCT f.id, f.tunnel_id, COALESCE(fp0.in_ip, ''), f.status
                     FROM forward f
                     JOIN tunnel t ON t.id = f.tunnel_id AND t.type = 2
                     JOIN forward_port fp ON fp.forward_id = f.id AND fp.node_id = ?1
                     LEFT JOIN forward_port fp0 ON fp0.forward_id = f.id AND fp0.hop_index = 0",
                )
                .ok()
                .and_then(|mut s| {
                    s.query_map(params![id], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .ok()
                    .map(|it| it.flatten().collect())
                })
                .unwrap_or_default();
            for (fid, tid, entry_in_ip, f_status) in mh_fwds {
                if let Ok((_, changed)) =
                    crate::routes::forward::rebuild_forward_ports(&tx, fid, tid, 0, &entry_in_ip)
                {
                    for nid in changed {
                        affected.insert(nid);
                    }
                    let restored = match crate::nft_sync::restore_quota_paused_forwards_in_tx(
                        &tx,
                        &[fid],
                        addr_now,
                    ) {
                        Ok(v) => v,
                        Err(e) => return err_code(-2, format!("恢复配额暂停转发失败: {e}")),
                    };
                    if f_status == 1 || !restored.is_empty() {
                        match crate::routes::forward::load_agent_forward_ports(&tx, fid) {
                            Ok(ports) => {
                                for (nid, port) in ports {
                                    active_ports_to_unblock.push((fid, nid, port));
                                }
                            }
                            Err(e) => return err_code(-2, e),
                        }
                    }
                }
            }
            // Also restore single-hop / external / portless quota-paused forwards
            // linked to this node whose policy is now allowed (never manual/legacy).
            let extra_quota_fids: Vec<i64> = match tx.prepare(
                "SELECT DISTINCT f.id
                 FROM forward f
                 WHERE f.status = 0 AND f.paused_reason = ?2
                   AND (
                       EXISTS (SELECT 1 FROM forward_port fp WHERE fp.forward_id = f.id AND fp.node_id = ?1)
                       OR EXISTS (SELECT 1 FROM chain_tunnel ct WHERE ct.tunnel_id = f.tunnel_id AND ct.node_id = ?1)
                   )
                 ORDER BY f.id ASC",
            ) {
                Ok(mut s) => match s.query_map(
                    params![id, crate::db::FORWARD_PAUSE_QUOTA],
                    |r| r.get::<_, i64>(0),
                ) {
                    Ok(rows) => match rows.collect::<std::result::Result<Vec<_>, _>>() {
                        Ok(v) => v,
                        Err(e) => return err_code(-2, format!("查询节点配额暂停转发失败: {e}")),
                    },
                    Err(e) => return err_code(-2, format!("查询节点配额暂停转发失败: {e}")),
                },
                Err(e) => return err_code(-2, format!("查询节点配额暂停转发失败: {e}")),
            };
            if !extra_quota_fids.is_empty() {
                let restored_extra = match crate::nft_sync::restore_quota_paused_forwards_in_tx(
                    &tx,
                    &extra_quota_fids,
                    addr_now,
                ) {
                    Ok(v) => v,
                    Err(e) => return err_code(-2, format!("恢复配额暂停转发失败: {e}")),
                };
                for fid in restored_extra {
                    match crate::routes::forward::load_agent_forward_ports(&tx, fid) {
                        Ok(ports) => {
                            for (nid, port) in ports {
                                affected.insert(nid);
                                if !active_ports_to_unblock.contains(&(fid, nid, port)) {
                                    active_ports_to_unblock.push((fid, nid, port));
                                }
                            }
                        }
                        Err(e) => return err_code(-2, e),
                    }
                }
            }
        }

        let switched_to_agent = !new_is_external && old_forward_mode == "external";
        if switched_to_agent {
            affected.insert(id);
            let restore_now = Utc::now().timestamp_millis();
            // Match via BOTH forward_port and chain_tunnel so external-only,
            // direct-inbound, and portless quota-paused forwards also restore.
            let quota_fids: Vec<i64> = match tx.prepare(
                "SELECT DISTINCT f.id
                 FROM forward f
                 WHERE f.status = 0 AND f.paused_reason = ?2
                   AND (
                       EXISTS (SELECT 1 FROM forward_port fp WHERE fp.forward_id = f.id AND fp.node_id = ?1)
                       OR EXISTS (SELECT 1 FROM chain_tunnel ct WHERE ct.tunnel_id = f.tunnel_id AND ct.node_id = ?1)
                   )
                 ORDER BY f.id ASC",
            ) {
                Ok(mut s) => match s.query_map(
                    params![id, crate::db::FORWARD_PAUSE_QUOTA],
                    |r| r.get::<_, i64>(0),
                ) {
                    Ok(rows) => match rows.collect::<std::result::Result<Vec<_>, _>>() {
                        Ok(v) => v,
                        Err(e) => return err_code(-2, format!("查询节点配额暂停转发失败: {e}")),
                    },
                    Err(e) => return err_code(-2, format!("查询节点配额暂停转发失败: {e}")),
                },
                Err(e) => return err_code(-2, format!("查询节点配额暂停转发失败: {e}")),
            };
            if !quota_fids.is_empty() {
                if let Err(e) =
                    crate::nft_sync::restore_quota_paused_forwards_in_tx(&tx, &quota_fids, restore_now)
                {
                    return err_code(-2, format!("恢复配额暂停转发失败: {e}"));
                }
            }
            let fids: Vec<i64> = match tx.prepare(
                "SELECT DISTINCT f.id
                 FROM forward f
                 WHERE f.status = 1
                   AND (
                       EXISTS (SELECT 1 FROM forward_port fp WHERE fp.forward_id = f.id AND fp.node_id = ?1)
                       OR EXISTS (SELECT 1 FROM chain_tunnel ct WHERE ct.tunnel_id = f.tunnel_id AND ct.node_id = ?1)
                   )",
            ) {
                Ok(mut s) => match s.query_map(params![id], |r| r.get::<_, i64>(0)) {
                    Ok(rows) => match rows.collect::<std::result::Result<Vec<_>, _>>() {
                        Ok(v) => v,
                        Err(e) => return err_code(-2, format!("查询节点活跃转发失败: {e}")),
                    },
                    Err(e) => return err_code(-2, format!("查询节点活跃转发失败: {e}")),
                },
                Err(e) => return err_code(-2, format!("查询节点活跃转发失败: {e}")),
            };
            for fid in fids {
                match crate::routes::forward::load_agent_forward_ports(&tx, fid) {
                    Ok(ports) => {
                        for (nid, port) in ports {
                            affected.insert(nid);
                            active_ports_to_unblock.push((fid, nid, port));
                        }
                    }
                    Err(e) => return err_code(-2, e),
                }
            }
        }

        if new_is_external {
            // An external entry has no managed agent: the live-node
            // auth match disappears, so a latent pending-uninstall
            // tombstone for this secret would fire on the kept
            // agent's next reconnect. Clear it by the old key id in
            // this same transaction; if either write fails, roll
            // back instead of committing a half-switch.
            if main_update.is_err() {
                return err_code(-2, "切换外部入口失败，未更新");
            }
            if !old_secret.trim().is_empty() {
                let old_key_id = flyx_common::crypto::ws_auth_key_id(&old_secret);
                if crate::pending_uninstall::clear_by_key_id_in_tx(&tx, &old_key_id).is_err() {
                    return err_code(-2, "切换外部入口失败：清除待卸载记录失败，未更新");
                }
            }
            if old_forward_mode != "external" && !old_secret.trim().is_empty() {
                // The old agent will no longer authenticate as the
                // node; record a teardown tombstone so an offline or
                // failed synchronous cleanup is retried the moment it
                // reconnects with the old secret. Only an actual
                // agent->external switch creates a tombstone; editing
                // an already-external node must not mint one.
                let mut ktypes: Vec<String> = tx
                    .prepare("SELECT kernel_type FROM node_kernel WHERE node_id = ?1 ORDER BY id ASC")
                    .ok()
                    .and_then(|mut stmt| {
                        stmt.query_map(params![id], |r| r.get::<_, String>(0))
                            .ok()
                            .map(|it| it.flatten().collect())
                    })
                    .unwrap_or_default();
                ktypes.retain(|k| !k.trim().is_empty());
                ktypes.dedup();
                match crate::pending_teardown::prepare(
                    &state.master_key,
                    id,
                    &old_secret,
                    &ktypes,
                    "切换为外部入口，旧 agent 待清理",
                ) {
                    Ok(td) => {
                        if let Err(e) = crate::pending_teardown::record_in_tx(&tx, id, &td) {
                            return err_code(-2, format!("切换外部入口失败：记录旧 agent 清理任务失败: {e}"));
                        }
                    }
                    Err(e) => {
                        return err_code(-2, format!("切换外部入口失败：无法安排旧 agent 清理: {e}"));
                    }
                }
            }
        }

        if tx.commit().is_err() {
            return err_code(-2, "提交服务器更新失败");
        }
        (
            affected.into_iter().collect(),
            active_ports_to_unblock,
            new_is_external && old_forward_mode != "external",
            private_targets_push,
            addr_changed,
        )
    };

    let mut teardown_warnings: Vec<String> = Vec::new();
    if switched_to_external {
        // The old agent is being detached; clear its forward table,
        // host firewall, SNI mux and kernel processes before the
        // session is evicted (after eviction the old secret can
        // never authenticate again to receive cleanup commands).
        let kernel_types = node_kernel_types(&state, id);
        let was_online = state.ws.is_node_online(id).await;
        let teardown_errors = teardown_agent_runtime(&state, id, &kernel_types, true).await;
        if was_online && teardown_errors.is_empty() {
            if let Ok(conn) = state.db.get() {
                crate::pending_teardown::clear(&conn, id);
            }
        } else if !teardown_errors.is_empty() {
            teardown_warnings.push(format!(
                "已切换为外部入口，旧 agent 运行时清理未完全成功（旧 agent 上可能残留转发/防火墙/内核/mux 规则，旧 agent 重连时会自动重试清理）: {}",
                teardown_errors.join("；")
            ));
        }
        state.ws.evict_node(id).await;
        // The agent identity ended with the switch: drop the
        // retained nft state (sync failure / build warnings /
        // dispatched generation / resync attempts) and the
        // stored nft_error + bindings, instead of leaving the
        // pre-switch error on an external node nothing will
        // ever sync or ingest to clear.
        if let Err(e) = forget_node_nft_state(&state, id, true) {
            tracing::warn!(node_id = id, %e, "forget retained nft state on external switch failed");
        }
    } else if let Some(allow_priv) = private_targets_push {
        if state.ws.is_node_online(id).await {
            match state
                .ws
                .send_command(
                    id,
                    "SetAllowPrivateTargets",
                    json!({ "allowPrivateTargets": allow_priv }),
                    Duration::from_secs(10),
                )
                .await
            {
                Ok(resp) if !resp.success => teardown_warnings.push(format!(
                    "节点未能应用内网转发/探测策略（allow_private_targets={allow_priv}）：{}",
                    resp.message
                )),
                Err(e) => teardown_warnings.push(format!(
                    "节点未能应用内网转发/探测策略（allow_private_targets={allow_priv}）：{e}"
                )),
                _ => {}
            }
            let _ = sync_node_nft_forwards(&state, id).await;
        }
    }
    for (fid, nid, port) in active_ports_to_unblock {
        if let Err(e) = crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
        {
            tracing::warn!(forward_id = fid, node_id = nid, port, error = %e, "node update: unblock failed");
            teardown_warnings.push(format!("转发#{fid}/节点#{nid} 端口#{port} 解封/入队失败: {e}"));
        }
    }
    for nid in nodes_to_sync {
        if nid > 0 && state.ws.is_node_online(nid).await {
            let _ = sync_node_nft_forwards(&state, nid).await;
        }
    }
    if addr_changed {
        // Downstream hops embed this node's registered addresses
        // in their DNAT source restriction; re-sync them too.
        spawn_sync_downstream_hops(state.clone(), id);
    }
    crate::routes::firewall::spawn_sync_firewalls_referencing_node(state.clone(), id);
    state.invalidate_public_status_cache().await;
    if teardown_warnings.is_empty() {
        ok_empty()
    } else {
        ok_with_node_warning(
            json!({ "teardownWarnings": teardown_warnings }),
            Some(teardown_warnings.join("；")),
        )
    }
}

pub async fn node_billing(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("服务器ID不能为空");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let expiry_time = i64_field(&req, &["expiryTime"], 0);
    let expiry_opt = (expiry_time > 0).then_some(expiry_time);
    let _ = conn.execute(
        "UPDATE node SET price = ?1, currency = ?2, renewal_cycle = ?3, expiry_time = ?4 WHERE id = ?5",
        params![
            f64_field(&req, &["price"], 0.0),
            str_field(&req, &["currency"]),
            opt_str_field(&req, &["renewalCycle"]).filter(|s| !s.is_empty()),
            expiry_opt,
            id,
        ],
    );
    ok_empty()
}

/// Warning for an agent uninstall whose tune restore was only
/// partial (`partial: true` in the returned tune status, e.g.
/// estimated kernel defaults written instead of originals, or
/// forwarding keys skipped for Docker). The panel used to drop
/// the agent's response data/message on success, so the delete
/// reported a clean uninstall while tuned sysctls may not have
/// been restored to their original values. `None` when the
/// restore was complete (or an older agent reported nothing).
fn uninstall_tune_partial_warning(data: Option<&Value>, message: &str) -> Option<String> {
    let partial = data
        .and_then(|d| d.get("partial"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !partial && !message.contains("部分恢复") {
        return None;
    }
    let notes: Vec<String> = data
        .and_then(|d| d.get("notes"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|n| n.as_str())
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut warning = "agent 卸载时内核调优为部分恢复，部分参数未恢复为原值或保持现值，卸载后请在该机核查 sysctl 现值"
        .to_string();
    if !notes.is_empty() {
        warning.push_str("：");
        warning.push_str(&notes.join("；"));
    }
    Some(warning.chars().take(512).collect())
}

/// Kernel types currently recorded for a node (used to stop their
/// processes on teardown even after the node row is gone).
fn node_kernel_types(state: &AppState, node_id: i64) -> Vec<String> {
    let Ok(conn) = state.db.get() else {
        return Vec::new();
    };
    let mut out: Vec<String> = conn
        .prepare("SELECT kernel_type FROM node_kernel WHERE node_id = ?1 ORDER BY id ASC")
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(params![node_id], |r| r.get::<_, String>(0))
                .ok()
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    out.retain(|k| !k.trim().is_empty());
    out.dedup();
    out
}

/// Push teardown commands to an agent that is being detached from
/// the panel (delete without uninstall, switch to external, secret
/// rotation). The existing WS session is still usable even after
/// the DB row changes; call this before `evict_node`. Returns
/// human-readable errors for anything that could not be verified,
/// so callers surface a warning instead of claiming a clean
/// teardown. `include_forward` is false when the caller already ran
/// `clear_node_nftables` (which sends NftForwardClear and bills the
/// counter tail).
async fn teardown_agent_runtime(
    state: &AppState,
    node_id: i64,
    kernel_types: &[String],
    include_forward: bool,
) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    if !state.ws.is_node_online(node_id).await {
        errors.push("agent 离线，未下发清理命令".to_string());
        return errors;
    }
    if include_forward {
        match state
            .ws
            .send_command(node_id, "NftForwardClear", json!({}), Duration::from_secs(15))
            .await
        {
            Ok(r) if r.success => {}
            Ok(r) => errors.push(format!("清理转发 nft 失败: {}", r.message)),
            Err(e) => errors.push(format!("清理转发 nft 失败: {e}")),
        }
    }
    match state
        .ws
        .send_command(node_id, "FirewallClear", json!({}), Duration::from_secs(15))
        .await
    {
        Ok(r) if r.success => {}
        Ok(r) => errors.push(format!("清理宿主防火墙失败: {}", r.message)),
        Err(e) => errors.push(format!("清理宿主防火墙失败: {e}")),
    }
    // Stop the SNI mux listener/nft rules and drop its persisted
    // config so the detached agent cannot resurrect it on restart.
    let mux_off = json!({
        "enabled": false,
        "listen": "",
        "port": 0,
        "routes": [],
        "fallbackTarget": "",
        "fallbackProxy": false,
        "hash": ""
    });
    match state
        .ws
        .send_command(node_id, "KernelMuxApply", mux_off, Duration::from_secs(15))
        .await
    {
        Ok(r) if r.success => {
            if r.data
                .as_ref()
                .and_then(|d| d.get("running"))
                .and_then(|v| v.as_bool())
                == Some(true)
            {
                errors.push("停止 SNI mux 失败: agent 回报仍在运行".to_string());
            }
        }
        Ok(r) => errors.push(format!("停止 SNI mux 失败: {}", r.message)),
        Err(e) => errors.push(format!("停止 SNI mux 失败: {e}")),
    }
    for ktype in kernel_types {
        match state
            .ws
            .send_command(
                node_id,
                "KernelControl",
                json!({ "type": ktype, "action": "stop" }),
                Duration::from_secs(20),
            )
            .await
        {
            Ok(r) if r.success => {
                if r.data
                    .as_ref()
                    .and_then(|d| d.get("running"))
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    errors.push(format!("停止内核 {ktype} 失败: agent 回报仍在运行"));
                }
            }
            Ok(r) => errors.push(format!("停止内核 {ktype} 失败: {}", r.message)),
            Err(e) => errors.push(format!("停止内核 {ktype} 失败: {e}")),
        }
    }
    errors
}

fn ok_with_node_warning(data: Value, warning: Option<String>) -> ApiResult {
    match warning {
        None => ok(data),
        Some(w) => Json(flyx_common::api::ApiResponse {
            code: 0,
            msg: w.clone(),
            ts: Utc::now().timestamp_millis(),
            data: Some({
                let mut data = data;
                if let Some(obj) = data.as_object_mut() {
                    obj.insert("warning".into(), json!(w));
                }
                data
            }),
        }),
    }
}

/// `(is_external, secret)` for a node about to be deleted, or
/// `None` when the row does not exist. The secret is needed to
/// record a pending-uninstall tombstone (see
/// `crate::pending_uninstall`) when the agent cannot be
/// uninstalled synchronously.
fn node_delete_info(state: &AppState, id: i64) -> Option<(bool, String)> {
    let conn = state.db.get().ok()?;
    conn.query_row(
        "SELECT COALESCE(forward_mode, 'agent') = 'external', secret FROM node WHERE id = ?1",
        params![id],
        |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, String>(1)?)),
    )
    .optional()
    .ok()
    .flatten()
}

pub async fn node_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("服务器ID不能为空");
    }
    let info = node_delete_info(&state, id);
    let is_external = info.as_ref().map(|(ext, _)| *ext).unwrap_or(false);
    let kernel_types = node_kernel_types(&state, id);
    let uninstall = !is_external && bool_field(&req, &["uninstall"], false);
    if info.is_none() && !uninstall {
        // No row to delete: reporting success here used to clear
        // any pending-uninstall tombstone for this id as a side
        // effect, silently cancelling a promised uninstall.
        // Only a delete of an existing row without uninstall may
        // clear that residue.
        return err_msg("服务器不存在");
    }
    // "done" only when the agent actually accepted the uninstall;
    // a delete that never asked for one reports "none".
    let mut outcome = "none";
    let mut pending_reason: Option<String> = None;
    let mut nft_clear_error: Option<String> = None;
    let mut tune_partial = false;
    let mut teardown_incomplete = false;
    let mut warnings: Vec<String> = Vec::new();
    if uninstall && state.ws.is_node_online(id).await {
        match state
            .ws
            .send_command(id, "UninstallAgent", json!({}), Duration::from_secs(10))
            .await
        {
            Ok(resp) if resp.success => {
                outcome = "done";
                // Surface a partial tune restore instead of
                // reporting a clean uninstall.
                if let Some(w) =
                    uninstall_tune_partial_warning(resp.data.as_ref(), &resp.message)
                {
                    tune_partial = true;
                    warnings.push(w);
                }
            }
            Ok(resp) => {
                pending_reason = Some(resp.message.clone());
                warnings.push(format!(
                    "agent 卸载未完成：{}；已安排在它下次连接面板时自动卸载",
                    resp.message
                ));
                nft_clear_error = Some(resp.message);
            }
            Err(e) => {
                pending_reason = Some(e.to_string());
                warnings.push(format!(
                    "agent 卸载未完成：{e}；已安排在它下次连接面板时自动卸载"
                ));
                nft_clear_error = Some(e.to_string());
            }
        }
    } else if uninstall {
        pending_reason = Some("服务器离线".to_string());
        warnings.push("服务器离线，已安排 agent 在下次连接面板时自动卸载".to_string());
    } else if state.ws.is_node_online(id).await {
        // Report clear failure: the agent may retain forward /
        // firewall / kernel nft rules for a node the panel is
        // about to forget.
        if let Err(e) = clear_node_nftables(&state, id).await {
            tracing::warn!(node_id = id, %e, "clear node nftables on delete failed");
            warnings.push(format!(
                "清理该节点 nft 规则失败，agent 上可能残留转发/防火墙/内核规则：{e}"
            ));
            nft_clear_error = Some(e.to_string());
            // Forward-table cleanup failed even though the other
            // runtime teardown steps may succeed: record a pending
            // teardown tombstone so the old agent is asked to finish
            // clearing the stale DNAT/quota rules on reconnect.
            teardown_incomplete = true;
        }
        // clear_node_nftables only clears the forward table; also
        // clear the host firewall, stop the SNI mux and stop every
        // kernel process (withdrawing their nft guards) before the
        // agent is forgotten and can no longer reconnect.
        let teardown_errors = teardown_agent_runtime(&state, id, &kernel_types, false).await;
        if !teardown_errors.is_empty() {
            teardown_incomplete = true;
            let msg = format!(
                "清理节点防火墙/内核/mux 运行时失败，旧 agent 上可能仍有残留规则或进程：{}",
                teardown_errors.join("；")
            );
            tracing::warn!(node_id = id, "{}", msg);
            warnings.push(msg);
            if nft_clear_error.is_none() {
                nft_clear_error = Some(teardown_errors.join("；"));
            }
        }
    } else if !is_external && info.is_some() {
        teardown_incomplete = true;
        let msg = "节点离线，未下发清理命令；旧 agent 上可能仍保留转发、防火墙、内核或 SNI mux 规则与进程".to_string();
        warnings.push(msg.clone());
        if nft_clear_error.is_none() {
            nft_clear_error = Some(msg);
        }
    }

    // A pending uninstall is only promised when its tombstone is
    // recorded in the same transaction that deletes the node row.
    // If that cannot be arranged (no such node, empty secret,
    // encryption failure), keep the row — deleting it would lose
    // the secret and strand the agent with no way to uninstall.
    let tombstone = match &pending_reason {
        Some(reason) => {
            let prepared = info
                .as_ref()
                .ok_or_else(|| "服务器不存在".to_string())
                .and_then(|(_, secret)| {
                    crate::pending_uninstall::prepare(&state.master_key, id, secret, reason)
                });
            match prepared {
                Ok(t) => {
                    outcome = "pending";
                    Some(t)
                }
                Err(e) => {
                    return err_code(
                        -2,
                        format!(
                            "agent 尚未卸载，且无法安排下次连接时卸载（{e}），已保留服务器记录；请重试，或取消勾选卸载后删除并在该机手动清理 agent"
                        ),
                    );
                }
            }
        }
        None => None,
    };

    // If the old agent could not be cleaned synchronously, record a
    // teardown tombstone in the delete transaction: when it connects
    // again with the old secret it is authenticated only long enough
    // to clear forwarding/firewall/mux/kernel state.
    let pending_teardown = if teardown_incomplete && !uninstall && !is_external {
        let prepared = info
            .as_ref()
            .ok_or_else(|| "服务器不存在".to_string())
            .and_then(|(_, secret)| {
                crate::pending_teardown::prepare(
                    &state.master_key,
                    id,
                    secret,
                    &kernel_types,
                    "删除节点时旧 agent 运行时清理未完成",
                )
            });
        match prepared {
            Ok(td) => Some(td),
            Err(e) => {
                return err_code(
                    -2,
                    format!(
                        "旧 agent 运行时清理未完成且无法安排下次连接时清理（{e}），已保留服务器记录；请重试或先恢复节点在线后删除"
                    ),
                );
            }
        }
    } else {
        None
    };

    let clear_key_id = if tombstone.is_none() {
        info.as_ref()
            .map(|(_, secret)| flyx_common::crypto::ws_auth_key_id(secret))
    } else {
        None
    };
    let sibling_nodes = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        match delete_node_rows(
            &mut conn,
            id,
            tombstone.as_ref(),
            pending_teardown.as_ref(),
            clear_key_id.as_deref(),
        ) {
            Ok(sibs) => sibs,
            Err(e) => return err_code(-2, format!("删除服务器数据失败: {e}")),
        }
    };
    state.live_store.remove(id).await;
    state.latency_cache.write().await.remove(&id);
    state.nft_sync_locks.write().await.remove(&id);
    state.ws.evict_node(id).await;
    // Row and bindings are already deleted; drop the retained
    // in-memory nft state too, so a later import reusing this
    // id does not inherit the deleted agent's error/generation.
    let _ = forget_node_nft_state(&state, id, false);
    for sib in sibling_nodes {
        if state.ws.is_node_online(sib).await {
            let _ = sync_node_nft_forwards(&state, sib).await;
        }
    }
    // Firewalls referencing the deleted node as a rule source must
    // re-sync so its IPs stop being allowed.
    crate::routes::firewall::spawn_sync_firewalls_referencing_node(state.clone(), id);
    state.invalidate_public_status_cache().await;
    ok(json!({
        "uninstall": outcome,
        "tunePartial": tune_partial,
        "nftClearError": nft_clear_error,
        "warnings": warnings,
    }))
}

pub async fn node_batch_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let uninstall = bool_field(&req, &["uninstall"], false);
    let mut deleted = 0i64;
    let mut failed = 0i64;
    let mut uninstalled = 0i64;
    let mut pending = 0i64;
    let mut clear_failed = 0i64;
    let mut clear_errors: Vec<String> = Vec::new();
    let mut tune_partial = 0i64;
    let mut warnings: Vec<String> = Vec::new();

    for id in ids {
        let info = node_delete_info(&state, id);
        let kernel_types = node_kernel_types(&state, id);
        let mut need_pending_teardown = false;
        if info.is_none() && !uninstall {
            // Same rule as single delete: a missing row is a
            // failure, and its pending-uninstall tombstone (if
            // any) must not be silently cancelled.
            failed += 1;
            warnings.push(format!("节点 {id}: 服务器不存在，未删除"));
            continue;
        }
        // External nodes have no agent: never count them pending.
        let uninstall_this =
            uninstall && !info.as_ref().map(|(ext, _)| *ext).unwrap_or(false);
        let mut pending_reason: Option<String> = None;
        if uninstall_this && state.ws.is_node_online(id).await {
            match state
                .ws
                .send_command(id, "UninstallAgent", json!({}), Duration::from_secs(8))
                .await
            {
                Ok(resp) if resp.success => {
                    uninstalled += 1;
                    // Surface a partial tune restore per node
                    // instead of counting a clean uninstall.
                    if let Some(w) =
                        uninstall_tune_partial_warning(resp.data.as_ref(), &resp.message)
                    {
                        tune_partial += 1;
                        warnings.push(format!("节点 {id}: {w}"));
                    }
                }
                Ok(resp) => {
                    pending_reason = Some(resp.message.clone());
                    clear_failed += 1;
                    clear_errors.push(format!("节点 {id}: {}", resp.message));
                    warnings.push(format!(
                        "节点 {id}: agent 卸载未完成：{}；已安排在它下次连接面板时自动卸载",
                        resp.message
                    ));
                }
                Err(e) => {
                    pending_reason = Some(e.to_string());
                    clear_failed += 1;
                    clear_errors.push(format!("节点 {id}: {e}"));
                    warnings.push(format!(
                        "节点 {id}: agent 卸载未完成：{e}；已安排在它下次连接面板时自动卸载"
                    ));
                }
            }
        } else if uninstall_this {
            pending_reason = Some("服务器离线".to_string());
        } else if state.ws.is_node_online(id).await {
            let mut node_clear_errors: Vec<String> = Vec::new();
            if let Err(e) = clear_node_nftables(&state, id).await {
                tracing::warn!(node_id = id, %e, "clear node nftables on batch delete failed");
                node_clear_errors.push(format!("清理转发 nft 失败: {e}"));
            }
            node_clear_errors
                .extend(teardown_agent_runtime(&state, id, &kernel_types, false).await);
            if !node_clear_errors.is_empty() {
                need_pending_teardown = true;
                let joined = node_clear_errors.join("；");
                clear_failed += 1;
                clear_errors.push(format!("节点 {id}: {joined}"));
                warnings.push(format!(
                    "节点 {id}: 清理运行时规则未完全成功，agent 上可能残留转发/防火墙/内核/mux 规则：{joined}"
                ));
            }
        } else if info.is_some() && !info.as_ref().map(|(ext, _)| *ext).unwrap_or(false) {
            need_pending_teardown = true;
            let msg = "节点离线，未下发清理命令；旧 agent 上可能仍保留转发、防火墙、内核或 SNI mux 规则与进程".to_string();
            clear_failed += 1;
            clear_errors.push(format!("节点 {id}: {msg}"));
            warnings.push(format!("节点 {id}: {msg}"));
        }
        // Same rule as single delete: "pending" is only counted
        // when the tombstone commits with the row deletion. If it
        // cannot be arranged, keep the row so the secret (and the
        // chance to uninstall later) is not lost.
        let tombstone = match &pending_reason {
            Some(reason) => {
                let prepared = info
                    .as_ref()
                    .ok_or_else(|| "服务器不存在".to_string())
                    .and_then(|(_, secret)| {
                        crate::pending_uninstall::prepare(&state.master_key, id, secret, reason)
                    });
                match prepared {
                    Ok(t) => Some(t),
                    Err(e) => {
                        failed += 1;
                        clear_failed += 1;
                        clear_errors.push(format!("节点 {id}: {e}"));
                        warnings.push(format!(
                            "节点 {id}: agent 尚未卸载且无法安排下次连接时卸载（{e}），已保留服务器记录"
                        ));
                        continue;
                    }
                }
            }
            None => None,
        };
        let pending_teardown = if need_pending_teardown && tombstone.is_none() {
            let prepared = info
                .as_ref()
                .ok_or_else(|| "服务器不存在".to_string())
                .and_then(|(_, secret)| {
                    crate::pending_teardown::prepare(
                        &state.master_key,
                        id,
                        secret,
                        &kernel_types,
                        "批量删除节点时旧 agent 运行时清理未完成",
                    )
                });
            match prepared {
                Ok(td) => Some(td),
                Err(e) => {
                    failed += 1;
                    clear_failed += 1;
                    clear_errors.push(format!("节点 {id}: {e}"));
                    warnings.push(format!(
                        "节点 {id}: 旧 agent 清理未完成且无法安排下次连接时清理（{e}），已保留服务器记录"
                    ));
                    continue;
                }
            }
        } else {
            None
        };
        let clear_key_id = if tombstone.is_none() {
            info.as_ref()
                .map(|(_, secret)| flyx_common::crypto::ws_auth_key_id(secret))
        } else {
            None
        };
        let mut was_deleted = false;
        let sibling_nodes = {
            if let Ok(mut conn) = state.db.get() {
                match delete_node_rows(
                    &mut conn,
                    id,
                    tombstone.as_ref(),
                    pending_teardown.as_ref(),
                    clear_key_id.as_deref(),
                ) {
                    Ok(sibs) => {
                        deleted += 1;
                        was_deleted = true;
                        if tombstone.is_some() {
                            pending += 1;
                        }
                        sibs
                    }
                    Err(_) => {
                        failed += 1;
                        Vec::new()
                    }
                }
            } else {
                failed += 1;
                Vec::new()
            }
        };
        if !was_deleted {
            continue;
        }
        state.live_store.remove(id).await;
        state.latency_cache.write().await.remove(&id);
        state.nft_sync_locks.write().await.remove(&id);
        state.ws.evict_node(id).await;
        // Same retained-state lifecycle as single delete.
        let _ = forget_node_nft_state(&state, id, false);
        for sib in sibling_nodes {
            if state.ws.is_node_online(sib).await {
                let _ = sync_node_nft_forwards(&state, sib).await;
            }
        }
        crate::routes::firewall::spawn_sync_firewalls_referencing_node(state.clone(), id);
    }
    state.invalidate_public_status_cache().await;
    ok(json!({
        "deleted": deleted,
        "failed": failed,
        "uninstalled": uninstalled,
        "pending": pending,
        "clearFailed": clear_failed,
        "clearErrors": clear_errors,
        "tunePartial": tune_partial,
        "warnings": warnings,
        "unsupported": 0
    }))
}

fn delete_node_rows(
    conn: &mut rusqlite::Connection,
    node_id: i64,
    tombstone: Option<&crate::pending_uninstall::PreparedTombstone>,
    teardown: Option<&crate::pending_teardown::PreparedTeardown>,
    clear_key_id: Option<&str>,
) -> rusqlite::Result<Vec<i64>> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // The pending-uninstall promise commits (or rolls back) with
    // the row deletion; a delete without a pending uninstall
    // clears any stale tombstone so a kept agent is never
    // uninstalled by a superseded decision.
    match tombstone {
        Some(t) => crate::pending_uninstall::record_in_tx(&tx, node_id, t)?,
        None => crate::pending_uninstall::clear_in_tx(&tx, node_id, clear_key_id)?,
    }
    // Same atomic promise for old-agent teardown (delete without
    // uninstall when the agent could not be cleaned synchronously).
    let teardown_clear_key = tombstone
        .map(|t| t.key_id.as_str())
        .or(clear_key_id);
    match teardown {
        Some(td) => crate::pending_teardown::record_in_tx(&tx, node_id, td)?,
        None => {
            crate::pending_teardown::clear_by_node_in_tx(&tx, node_id)?;
            if let Some(k) = teardown_clear_key {
                crate::pending_teardown::clear_by_key_in_tx(&tx, k)?;
            }
        }
    }
    let orphan_fids: Vec<i64> = tx
        .prepare("SELECT DISTINCT forward_id FROM forward_port WHERE node_id = ?1")?
        .query_map(params![node_id], |r| r.get(0))?
        .flatten()
        .collect();
    let mut sibling_nodes = std::collections::HashSet::new();
    for fid in orphan_fids {
        if let Ok(mut stmt) = tx.prepare("SELECT DISTINCT node_id FROM forward_port WHERE forward_id = ?1 AND node_id != ?2") {
            if let Ok(rows) = stmt.query_map(params![fid, node_id], |r| r.get::<_, i64>(0)) {
                for sib in rows.flatten() {
                    if sib > 0 {
                        sibling_nodes.insert(sib);
                    }
                }
            }
        }
        tx.execute("DELETE FROM node_inbound_relay WHERE forward_id = ?1", params![fid])?;
        tx.execute("DELETE FROM nft_rule_binding WHERE forward_id = ?1", params![fid])?;
        tx.execute("DELETE FROM forward_unblock_pending WHERE forward_id = ?1", params![fid])?;
        tx.execute("DELETE FROM nft_counter_state WHERE forward_id = ?1", params![fid])?;
        tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![fid])?;
        tx.execute("DELETE FROM forward WHERE id = ?1", params![fid])?;
    }
    tx.execute("DELETE FROM forward_port WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM chain_tunnel WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM nft_rule_binding WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM forward_unblock_pending WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM nft_counter_state WHERE node_id = ?1", params![node_id])?;
    tx.execute(
        "DELETE FROM node_inbound_relay WHERE inbound_id IN (SELECT id FROM node_inbound WHERE node_id = ?1)",
        params![node_id],
    )?;
    tx.execute(
        "DELETE FROM node_inbound_counter WHERE inbound_id IN (SELECT id FROM node_inbound WHERE node_id = ?1)",
        params![node_id],
    )?;
    tx.execute("DELETE FROM node_inbound WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_kernel WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_port_mux WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_firewall WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_metric WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_uptime WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_latency_history WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_probe_point WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_probe_custom WHERE node_id = ?1", params![node_id])?;
    tx.execute("UPDATE probe_point SET node_id = NULL WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_route WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_traffic_baseline WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node_traffic_sample WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM subscription_counter WHERE node_id = ?1", params![node_id])?;
    tx.execute("DELETE FROM node WHERE id = ?1", params![node_id])?;
    tx.commit()?;
    Ok(sibling_nodes.into_iter().collect())
}

pub async fn node_install(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let node_row: Option<(String, bool, String)> = conn
        .query_row(
            "SELECT secret, COALESCE(download_via_panel, 0), COALESCE(forward_mode, 'agent') FROM node WHERE id = ?1",
            params![id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, String>(2)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((secret, download_via_panel, forward_mode)) = node_row else {
        return err_msg("服务器不存在");
    };
    if forward_mode == "external" {
        return err_msg("外部入口（无 Agent）无需安装脚本");
    }
    if !is_valid_node_secret(&secret) {
        return err_msg("节点密钥格式非法，拒绝生成安装脚本");
    }

    // Panel-channel nodes dial the panel directly (panel_direct_url,
    // plain http allowed: their network blocks 80/443 egress to the
    // public https address); other nodes keep the public-url flow.
    let base_url = if download_via_panel {
        crate::agent_cache::panel_download_base(&conn)
    } else {
        resolve_panel_public_url(&conn)
    };
    let Some(base_url) = base_url else {
        return err_msg(if download_via_panel {
            "请先在系统配置中设置面板直连地址 (panel_direct_url，如 http://面板IP:6365) 或面板公网地址 (ip)"
        } else {
            "请先在系统配置中设置面板公网地址 (ip)"
        });
    };
    let panel_host = base_url
        .strip_prefix("https://")
        .or_else(|| base_url.strip_prefix("http://"))
        .unwrap_or("")
        .trim_end_matches('/');
    if panel_host.is_empty() || !is_valid_panel_host(panel_host) {
        return err_msg("面板公网地址格式非法，请检查系统配置中的面板地址");
    }
    if base_url.starts_with("http://")
        && !is_loopback_panel_host(panel_host)
        && !download_via_panel
    {
        return err_msg("非本机面板地址必须使用 HTTPS，请将面板公网地址改为 https:// 后重试");
    }
    let warning = if download_via_panel && base_url.starts_with("http://") {
        "警告: 该节点经面板通道以明文 HTTP 直连面板安装/升级，安装令牌与节点密钥可能被窃听；发布包完整性由 checksums.txt 校验。能走 HTTPS 时请改用 https 地址。"
    } else {
        ""
    };
    drop(conn);
    let token = state.issue_install_token(id).await;
    info!(node_id = id, "agent install token issued");
    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.install_token_issued",
            "",
            &format!("node_id={id}"),
        );
    }
    let script = format!(
        "curl -fsSL '{base_url}/api/v1/open_api/agent/install.sh?token={token}' | sudo bash"
    );

    ok(json!({
        "script": script,
        "warning": warning,
        "docker": "",
        "dockerPrivileged": "",
        "dockerCompose": "",
        "dockerComposePrivileged": "",
        "systemd": true
    }))
}

pub async fn node_rotate_secret(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("服务器ID不能为空");
    }
    let secret = random_token_hex(16);
    let key_id = flyx_common::crypto::ws_auth_key_id(&secret);
    let now = Utc::now().timestamp_millis();
    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        // Rotation and clearing any latent pending-uninstall
        // tombstone for the old secret commit together: after
        // rotation the old agent no longer matches a live node,
        // so a surviving tombstone would uninstall it on its
        // next reconnect even though rotation only meant to
        // re-key it.
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(e) => return err_code(-2, format!("轮换节点 secret 失败，未轮换: {e}")),
        };
        // A DB failure is not "server does not exist": reporting
        // it as such hid a failed rotation behind a not-found,
        // and the caller could believe the old secret was gone.
        let old_row: Option<(bool, String)> = match tx
            .query_row(
                "SELECT COALESCE(forward_mode, 'agent') = 'external', COALESCE(secret, '') FROM node WHERE id = ?1",
                params![id],
                |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, String>(1)?)),
            )
            .optional()
        {
            Ok(row) => row,
            Err(e) => return err_code(-2, format!("轮换节点 secret 失败，未轮换: {e}")),
        };
        let Some((is_external, old_secret)) = old_row else {
            return err_msg("服务器不存在，未轮换");
        };
        if is_external {
            return err_msg("外部入口（无 Agent）无需轮换密钥");
        }
        if let Err(e) = tx.execute(
            "UPDATE node SET secret = ?1, key_id = ?2, status = 0, updated_time = ?3 WHERE id = ?4",
            params![secret, key_id, now, id],
        ) {
            return err_code(-2, format!("轮换节点 secret 失败，未轮换: {e}"));
        }
        if !old_secret.trim().is_empty() {
            let old_key_id = flyx_common::crypto::ws_auth_key_id(&old_secret);
            if let Err(e) =
                crate::pending_uninstall::clear_by_key_id_in_tx(&tx, &old_key_id)
            {
                return err_code(-2, format!("轮换节点 secret 失败，未轮换: {e}"));
            }
            // Rotation's contract is that the old secret stops
            // authenticating immediately, so no teardown tombstone
            // may keep accepting it; drop any older teardown record
            // bound to the old key instead.
            if let Err(e) = crate::pending_teardown::clear_by_key_in_tx(&tx, &old_key_id) {
                return err_code(-2, format!("轮换节点 secret 失败：清除旧清理记录失败: {e}"));
            }
        }
        if let Err(e) = tx.commit() {
            return err_code(-2, format!("轮换节点 secret 失败，未轮换: {e}"));
        }
    }
    // Clear the old agent's forward/host-firewall/mux/kernel state
    // while its existing session is still live; after eviction the
    // old secret can never authenticate again to receive cleanup.
    let kernel_types = node_kernel_types(&state, id);
    let teardown_errors = teardown_agent_runtime(&state, id, &kernel_types, true).await;
    state.ws.evict_node(id).await;
    // Rotation ends the old agent's nft identity like an
    // external switch or import overwrite: drop the retained
    // nft state (sync failure / build warnings / dispatched
    // generation / resync attempts) and the stored nft_error +
    // bindings, so the re-keyed agent does not inherit the old
    // session's error or have its samples rejected for a
    // generation dispatched to its predecessor.
    if let Err(e) = forget_node_nft_state(&state, id, true) {
        tracing::warn!(node_id = id, %e, "forget retained nft state on secret rotation failed");
    }
    info!(node_id = id, "node secret rotated; existing node session was evicted");
    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.secret_rotated",
            "",
            &format!("node_id={id}"),
        );
    }
    state
        .ws
        .broadcast_to_admins(&flyx_common::protocol::BroadcastMessage {
            id,
            r#type: "status".to_string(),
            data: serde_json::json!(0),
        })
        .await;
    if teardown_errors.is_empty() {
        ok(json!({ "id": id, "secret": secret }))
    } else {
        ok_with_node_warning(
            json!({ "id": id, "secret": secret, "teardownErrors": teardown_errors }),
            Some(format!(
                "节点密钥已轮换，但旧 agent 运行时清理未完全成功（旧 agent 已无法连接面板，可能残留转发/防火墙/内核/mux 规则；请在该机手动清理或重新安装 agent）: {}",
                teardown_errors.join("；")
            )),
        )
    }
}

#[derive(Deserialize)]
pub struct AgentInstallQuery {
    #[serde(default)]
    pub token: String,
}

#[derive(Deserialize)]
pub struct AgentArchQuery {
    #[serde(default)]
    pub arch: String,
}

pub(crate) fn is_valid_node_secret(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_valid_panel_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 255
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
}

fn is_loopback_panel_host(host: &str) -> bool {
    let Ok(parsed) = url::Url::parse(&format!("http://{host}")) else {
        return false;
    };
    let Some(h) = parsed.host_str() else {
        return false;
    };
    let clean = h.trim_start_matches('[').trim_end_matches(']');
    clean.eq_ignore_ascii_case("localhost")
        || clean
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn normalize_arch(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "amd64",
        "aarch64" | "arm64" => "arm64",
        "armv7l" | "armv7" | "arm" => "armv7",
        _ => "",
    }
}

async fn resolve_agent_binary_sha256(state: &AppState, arch: &str) -> String {
    let agent_bin_dir = &state.cfg.agent_bin_dir;
    let host_arch = normalize_arch(std::env::consts::ARCH);
    let mut candidates = vec![agent_bin_dir.join(format!("flyx-agent-{arch}"))];
    if arch == host_arch {
        candidates.push(agent_bin_dir.join("flyx-agent"));
        if let Some(d) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        {
            candidates.push(d.join("flyx-agent"));
        }
        candidates.push(std::path::PathBuf::from("/usr/local/bin/flyx-agent"));
    }
    for p in candidates {
        if p.as_os_str().is_empty() || !p.is_file() {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&p) else {
            continue;
        };
        let len = meta.len();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let key = p.to_string_lossy().to_string();
        if let Some((clen, cmtime, cached)) = state.agent_sha_cache.read().await.get(&key).cloned()
        {
            if clen == len && cmtime == mtime {
                return cached;
            }
        }
        let p_clone = p.clone();
        let hash_res =
            tokio::task::spawn_blocking(move || flyx_common::crypto::sha256_file_hex(&p_clone).ok())
                .await
                .ok()
                .flatten();
        if let Some(sha) = hash_res {
            state
                .agent_sha_cache
                .write()
                .await
                .insert(key, (len, mtime, sha.clone()));
            return sha;
        }
    }
    String::new()
}

pub async fn agent_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> ApiResult {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit(&format!("challenge_ip:{client_ip}"), 60, 60)
        .await
    {
        return err_code(429, "rate limit exceeded");
    }
    let challenge = state.issue_ws_challenge().await;
    info!("issued one-time agent WebSocket challenge");
    ok(json!({ "challenge": challenge, "expiresIn": 60 }))
}

/// Canonical agent unit, embedded from the same file
/// `scripts/install-agent.sh` installs. The panel one-click script
/// must never drift from it again (it previously ran the agent as
/// root with no AmbientCapabilities, no CAP_CHOWN and a thinner
/// sandbox): embedding the file makes alignment structural.
const AGENT_UNIT: &str = include_str!("../../../../scripts/flyx-agent.service");
const ROOTD_UNIT: &str = include_str!("../../../../scripts/flyx-agent-rootd.service");
const FW_EARLY_UNIT: &str = include_str!("../../../../scripts/flyx-fw-early.service");

/// Build the panel one-click agent install script.
///
/// Fresh installs get the canonical non-root unit (User=flyx-agent,
/// CAP_NET_BIND_SERVICE only, NoNewPrivileges=yes, sysctl tune
/// file, full sandbox), the root-owned root daemon unit/binary
/// installed from the verified agent binary, and removal of any leftover
/// legacy setuid helper file. Re-running it on a legacy root-form
/// node is the migration path: users are created first (aborting
/// untouched if that fails), the current unit/config/binary/tune
/// files (99-zz-flyx-tune.conf and legacy 99-flyx-tune.conf) are
/// backed up before anything is replaced, the service is
/// stopped for the ownership migration, an existing config that
/// already targets this panel/node is preserved (local policy
/// fields survive), and the result is verified to be active
/// running as flyx-agent — any failure after migration starts
/// rolls back unit/config/binary/tune files and directory ownership
/// (root-owned again for a legacy root unit, whose
/// capability-restricted root has no CAP_DAC_OVERRIDE to read
/// flyx-agent-owned 0700 dirs). In-panel agent upgrade does not
/// rewrite the unit, so existing nodes are never force-migrated
/// by a routine upgrade.
fn build_agent_install_script(
    panel_host: &str,
    scheme: &str,
    secret: &str,
    download_block: &str,
    insecure_ws_warning: &str,
    allow_insecure_json: &str,
) -> String {
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

PANEL_ADDR='{panel_host}'
PANEL_SCHEME='{scheme}'
NODE_SECRET='{secret}'
RELEASE_PUBKEYS_PEM='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAkGBM8SnhN/niynjTPy7v0+5ji8JVCPxqeZ6z7dB/BfE=
-----END PUBLIC KEY-----'
verify_signed_release() {{
  local sums="$1"
  local sig="$2"
  if ! command -v openssl >/dev/null 2>&1; then
    echo "缺少 openssl，无法校验发布清单签名，拒绝安装" >&2
    return 1
  fi
  if [ ! -f "$sig" ] || [ "$(wc -c < "$sig" | tr -d ' ')" != "64" ]; then
    echo "发布清单签名文件缺失或长度无效，拒绝安装" >&2
    return 1
  fi
  local tmpd
  tmpd="$(mktemp -d)" || return 1
  chmod 700 "$tmpd"
  printf '%s\n' "$RELEASE_PUBKEYS_PEM" | awk -v d="$tmpd" '
    /-----BEGIN PUBLIC KEY-----/ {{ n++; f = d "/key" n ".pem" }}
    n > 0 {{ print > f }}
    /-----END PUBLIC KEY-----/ {{ if (f != "") close(f); f = "" }}
  '
  {{ printf 'flyx-release-v1\0'; cat "$sums"; }} > "$tmpd/msg"
  local ok=0 pub
  for pub in "$tmpd"/key*.pem; do
    [ -f "$pub" ] || continue
    if openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$tmpd/msg" -sigfile "$sig" >/dev/null 2>&1; then
      ok=1
      break
    fi
  done
  if [ "$ok" != "1" ]; then
    rm -rf "$tmpd"
    echo "发布清单签名校验失败，拒绝安装" >&2
    return 1
  fi
  rm -rf "$tmpd"
  return 0
}}

normalize_release_version() {{
  local raw="$1" v
  v="${{raw#v}}"
  v="${{v#V}}"
  if ! printf '%s' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$'; then
    return 1
  fi
  printf '%s' "$v"
}}
# Natural semver-ish ordering matching Rust's is_downgrade
# (flyx-panel self_upgrade): release > prerelease of the same core,
# and prerelease tokens compare numerically / alpha+number naturally
# (rc18 > rc9). `sort -V` does the opposite for the release-vs-rc case.
_release_cmp_num() {{
  local a="$1" b="$2"
  local LC_ALL=C
  a="${{a#"${{a%%[!0]*}}"}}"
  [ -n "$a" ] || a=0
  b="${{b#"${{b%%[!0]*}}"}}"
  [ -n "$b" ] || b=0
  if [ "${{#a}}" -ne "${{#b}}" ]; then
    if [ "${{#a}}" -lt "${{#b}}" ]; then _release_cmp_result=-1; else _release_cmp_result=1; fi
  elif [ "$a" = "$b" ]; then
    _release_cmp_result=0
  elif [[ "$a" < "$b" ]]; then
    _release_cmp_result=-1
  else
    _release_cmp_result=1
  fi
}}
_release_cmp_ident() {{
  local x="$1" y="$2" px="" nx="" py="" ny=""
  local LC_ALL=C
  if [[ "$x" =~ ^[0-9]+$ && "$y" =~ ^[0-9]+$ ]]; then
    _release_cmp_num "$x" "$y"
    return
  fi
  if [[ "$x" =~ ^[0-9]+$ ]]; then _release_cmp_result=-1; return; fi
  if [[ "$y" =~ ^[0-9]+$ ]]; then _release_cmp_result=1; return; fi
  if [[ "$x" =~ ^([^0-9]+)([0-9]+)$ ]]; then px="${{BASH_REMATCH[1]}}"; nx="${{BASH_REMATCH[2]}}"; fi
  if [[ "$y" =~ ^([^0-9]+)([0-9]+)$ ]]; then py="${{BASH_REMATCH[1]}}"; ny="${{BASH_REMATCH[2]}}"; fi
  if [ -n "$px" ] && [ -n "$py" ]; then
    px="${{px,,}}" py="${{py,,}}"
    if [ "$px" != "$py" ]; then
      if [[ "$px" < "$py" ]]; then _release_cmp_result=-1; else _release_cmp_result=1; fi
      return
    fi
    _release_cmp_num "$nx" "$ny"
    return
  fi
  if [ "$x" = "$y" ]; then _release_cmp_result=0
  elif [[ "$x" < "$y" ]]; then _release_cmp_result=-1
  else _release_cmp_result=1; fi
}}
_release_cmp() {{
  local a="${{1#v}}" b="${{2#v}}" ac ap bc bp i n m max
  a="${{a#V}}" b="${{b#V}}"
  ac="${{a%%-*}}" bc="${{b%%-*}}"
  ap="" bp=""
  case "$a" in *-*) ap="${{a#*-}}" ;; esac
  case "$b" in *-*) bp="${{b#*-}}" ;; esac
  local IFS=.
  local -a av bv apv bpv
  read -r -a av <<< "$ac"
  read -r -a bv <<< "$bc"
  for i in 0 1 2; do
    _release_cmp_num "${{av[i]:-0}}" "${{bv[i]:-0}}"
    if [ "$_release_cmp_result" -ne 0 ]; then return; fi
  done
  if [ -z "$ap" ] && [ -z "$bp" ]; then _release_cmp_result=0; return; fi
  if [ -z "$ap" ]; then _release_cmp_result=1; return; fi
  if [ -z "$bp" ]; then _release_cmp_result=-1; return; fi
  read -r -a apv <<< "$ap"
  read -r -a bpv <<< "$bp"
  n=${{#apv[@]}} m=${{#bpv[@]}}
  if [ "$n" -gt "$m" ]; then max=$n; else max=$m; fi
  for ((i=0; i<max; i++)); do
    if [ "$i" -ge "$n" ]; then _release_cmp_result=-1; return; fi
    if [ "$i" -ge "$m" ]; then _release_cmp_result=1; return; fi
    _release_cmp_ident "${{apv[i]}}" "${{bpv[i]}}"
    if [ "$_release_cmp_result" -ne 0 ]; then return; fi
  done
  _release_cmp_result=0
}}
release_version_lt() {{
  _release_cmp "$1" "$2"
  [ "$_release_cmp_result" -lt 0 ]
}}
verify_release_version_against_installed() {{
  local expected="$1" bin="$2" label="$3" cur_raw cur
  if [ ! -e "$bin" ] && [ ! -L "$bin" ]; then
    return 0
  fi
  if [ ! -x "$bin" ]; then
    if [ "${{FLYX_ALLOW_DOWNGRADE:-}}" = "1" ]; then
      echo "警告: 已安装 ${{label}} 路径存在但不可执行（$bin），已按 FLYX_ALLOW_DOWNGRADE=1 允许继续" >&2
      return 0
    fi
    echo "已安装 ${{label}} 路径存在但不可执行（$bin），无法确认已装版本；确认覆盖请修复权限或设置 FLYX_ALLOW_DOWNGRADE=1 后重试" >&2
    return 1
  fi
  cur_raw="$("$bin" --version 2>/dev/null | awk -v l="$label" '$1==l {{print $2; exit}}')" || true
  if ! cur="$(normalize_release_version "$cur_raw" 2>/dev/null)"; then
    if [ "${{FLYX_ALLOW_DOWNGRADE:-}}" = "1" ]; then
      echo "警告: 无法解析已安装 ${{label}} 的版本号（输出: ${{cur_raw:-空}}），已按 FLYX_ALLOW_DOWNGRADE=1 允许继续" >&2
      return 0
    fi
    echo "无法解析已安装 ${{label}} 的版本号（输出: ${{cur_raw:-空}}），无法确认是否为降级，拒绝安装；确认覆盖请修复已装二进制或设置 FLYX_ALLOW_DOWNGRADE=1 后重试" >&2
    return 1
  fi
  if release_version_lt "$expected" "$cur"; then
    if [ "${{FLYX_ALLOW_DOWNGRADE:-}}" != "1" ]; then
      echo "检测到降级：已安装 v${{cur}}，发布包 v${{expected}}；默认拒绝静默降级，确需降级请设置 FLYX_ALLOW_DOWNGRADE=1 后重试" >&2
      return 1
    fi
    echo "警告: 已按 FLYX_ALLOW_DOWNGRADE=1 允许降级 v${{cur}} -> v${{expected}}" >&2
  fi
  return 0
}}
verify_release_binary_version() {{
  local bin="$1" label="$2" expected="$3" raw ver
  raw="$("$bin" --version 2>/dev/null | awk -v l="$label" '$1==l {{print $2; exit}}')" || true
  if ! ver="$(normalize_release_version "$raw")"; then
    echo "无法从发布包内 ${{label}} --version 解析有效版本号（输出: ${{raw:-空}}），拒绝安装" >&2
    return 1
  fi
  if [ "$ver" != "$expected" ]; then
    echo "发布包内 ${{label}} 版本 v${{ver}} 与签名清单版本 v${{expected}} 不一致，拒绝安装" >&2
    return 1
  fi
  return 0
}}
verify_manifest_version_file() {{
  local sums="$1" expected="$2" raw ver
  raw="$(sed -n 's/^[[:space:]]*# flyx-release-version:[[:space:]]*//p' "$sums" | tr -d '\r' | head -n1)"
  if ! ver="$(normalize_release_version "$raw")"; then
    echo "发布清单缺少有效签名版本标记，拒绝安装无法绑定版本的发布包" >&2
    return 1
  fi
  if [ "$ver" != "$expected" ]; then
    echo "发布清单版本 v${{ver}} 与请求版本 v${{expected}} 不一致（疑似重放旧发布），拒绝安装" >&2
    return 1
  fi
  return 0
}}

BIN_PATH="/usr/local/bin/flyx-agent"
HELPER_DIR="/usr/local/lib/flyx"
HELPER_PATH="$HELPER_DIR/flyx-agent-helper"
ROOTD_PATH="$HELPER_DIR/flyx-agent-rootd"
ROOTD_UNIT_PATH="/etc/systemd/system/flyx-agent-rootd.service"
CFG_DIR="/etc/flyx-agent"
DATA_DIR="/var/lib/flyx-agent"
UNIT_PATH="/etc/systemd/system/flyx-agent.service"
# Custom data_dir (FW-28 + recheck P2-2): an existing config
# may point the agent at a non-default data dir; every path
# below (mkdir, chown, backup/rollback, both units'
# ReadWritePaths and the early fragment location, rewritten
# config) must follow it, or the early unit restores from the
# wrong place and the agent cannot write its real data dir
# under the unit sandbox. Parsed with sed only (no jq/python
# assumption) and validated before any data-dir mutation:
# absolute (a single segment like /data is fine), safe charset
# (letters/digits and . _ / - + @ , = : ~ — every use is
# quoted shell, a sed replacement, a systemd path or a JSON
# string, so shell/sed/systemd-specifier/JSON metacharacters
# stay rejected), no . or .. or empty components, not a
# system root/dangerous dir or the config dir, not a symlink.
# /home/* and /root/* are refused too: the unit's
# ProtectHome=yes is meant to keep the agent out of home
# dirs, so a data dir there would rely on ReadWritePaths
# punching through that hardening.
# An existing dir must also be dedicated — empty or holding
# only flyx's own entries: the installer recursively chowns
# the data dir and chmods it 700, so a shared dir (e.g. /data
# with other services' files) aborts loudly here instead of
# taking ownership of foreign files and locking their owners
# out. Invalid aborts instead of silently installing against
# the default.
# Refuse a symlinked config dir/file before sed reads
# through it (R-06; the panel script's general symlink loop
# runs only after this block, so the check lives here too).
if [ -L "$CFG_DIR" ] || [ -L "$CFG_DIR/config.json" ]; then
  echo "拒绝安装: $CFG_DIR 或 $CFG_DIR/config.json 是符号链接，请先移除后重试" >&2
  exit 1
fi
if [ -f "$CFG_DIR/config.json" ]; then
  _raw_data_dir="$(sed -n 's/.*"data_dir"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CFG_DIR/config.json" | head -n 1)"
  # Judge the raw value before normalizing (R-06): "/"
  # used to strip to "" and silently fall back to the
  # default while a kept config still pointed the agent at
  # "/", and "//" stripped to "/" past the blacklist. An
  # absent/empty value is the agent's own default too, so
  # only a non-empty raw value that normalizes away (all
  # slashes) is rejected outright; other values get every
  # trailing slash stripped before validation.
  _custom_data_dir="$_raw_data_dir"
  while [ "$_custom_data_dir" != "${{_custom_data_dir%/}}" ]; do
    _custom_data_dir="${{_custom_data_dir%/}}"
  done
  if [ -n "$_raw_data_dir" ] && [ -z "$_custom_data_dir" ]; then
    echo "拒绝安装: 现有 config.json 的 data_dir 不合法或不安全: $_raw_data_dir（不能为 /），请修正后重试" >&2
    exit 1
  fi
  if [ -n "$_custom_data_dir" ] && [ "$_custom_data_dir" != "$DATA_DIR" ]; then
    _bad_data_dir=0
    case "$_custom_data_dir" in
      /*) ;;
      *) _bad_data_dir=1 ;;
    esac
    case "$_custom_data_dir" in
      *[!A-Za-z0-9._/+@,=:~-]*|*/../*|*/..|*/./*|*/.|*//*) _bad_data_dir=1 ;;
    esac
    case "$_custom_data_dir" in
      /|/etc|/etc/*|/usr|/usr/*|/var|/var/lib|/var/lib/*|/var/log|/var/log/*|/var/cache|/var/cache/*|/var/tmp|/var/tmp/*|/home|/home/*|/root|/root/*|/bin|/sbin|/lib|/lib64|/proc|/sys|/dev|/run|/run/*|/boot|/boot/*|/opt|/opt/*|/tmp|/lost+found|"$CFG_DIR"|"$CFG_DIR"/*) _bad_data_dir=1 ;;
    esac
    if [ -L "$_custom_data_dir" ]; then _bad_data_dir=1; fi
    if [ -e "$_custom_data_dir" ] && [ ! -d "$_custom_data_dir" ]; then _bad_data_dir=1; fi
    if [ "$_bad_data_dir" = 1 ]; then
      echo "拒绝安装: 现有 config.json 的 data_dir 不合法或不安全: $_custom_data_dir（需为绝对路径、无 ./..、非系统目录/符号链接，字符集限字母数字与 ._/−+@,=:~），请修正后重试" >&2
      exit 1
    fi
    # Dedicated-dir check, before any recursive chown/chmod
    # of the data dir (recheck P2-2): top-level entries must
    # all be flyx's own (kernel/iperf/upgrade trees, state
    # files and their atomic-write temps; lost+found of a
    # dedicated mount is left alone and pruned from the
    # recursive chown below).
    if [ -d "$_custom_data_dir" ]; then
      _foreign_count=0
      _foreign_names=""
      for _entry in "$_custom_data_dir"/* "$_custom_data_dir"/.[!.]* "$_custom_data_dir"/..?*; do
        [ -e "$_entry" ] || [ -L "$_entry" ] || continue
        case "${{_entry##*/}}" in
          kernels|iperf3|upgrade|firewall-state.json|firewall-early.nft|nft-forwards.json|ws-replay.txt|tune-snapshot.conf|sshd-probe-hostkey|sshd-probe-hostkey.pub|lost+found|.tune-snapshot.conf.tmp|.sshd-probe-hostkey.tmp-*|.firewall-state.json.*.tmp|.firewall-early.nft.*.tmp|.nft-forwards.json.*.tmp|.ws-replay.txt.*.tmp) ;;
          *)
            _foreign_count=$((_foreign_count + 1))
            if [ "$_foreign_count" -le 5 ]; then _foreign_names="$_foreign_names ${{_entry##*/}}"; fi
            ;;
        esac
      done
      if [ "$_foreign_count" -gt 0 ]; then
        echo "拒绝安装: 自定义 data_dir $_custom_data_dir 含非 flyx 文件（共 $_foreign_count 项，如:$_foreign_names），安装脚本会对 data_dir 递归 chown 并 chmod 700，不能接管共享目录" >&2
        echo "请将 data_dir 改为专用目录（如 $_custom_data_dir/flyx-agent）或先移走上述文件，再重跑安装脚本（现有安装未改动）" >&2
        exit 1
      fi
    fi
    DATA_DIR="$_custom_data_dir"
    echo "使用现有 config.json 的自定义 data_dir: $DATA_DIR"
  fi
fi

# 99-zz- sorts after 99-sysctl.conf (Debian/Ubuntu symlink to
# /etc/sysctl.conf) in systemd-sysctl's lexicographic order, so
# the tune wins at boot. The legacy 99-flyx-tune.conf is kept
# as a byte-identical mirror (downgrade path), see below.
TUNE_PATH="/etc/sysctl.d/99-zz-flyx-tune.conf"
LEGACY_TUNE_PATH="/etc/sysctl.d/99-flyx-tune.conf"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限执行安装脚本" >&2
  exit 1
fi
# Refuse symlinked install dirs/unit/tune files: chown -R /
# cat > / the tune migration copy would follow them outside
# the expected tree.
for p in "$CFG_DIR" "$CFG_DIR/config.json" "$DATA_DIR" "$UNIT_PATH" "$ROOTD_UNIT_PATH" /etc/systemd/system/flyx-fw-early.service "$TUNE_PATH" "$LEGACY_TUNE_PATH"; do
  if [ -L "$p" ]; then
    echo "拒绝安装: $p 是符号链接，请先移除后重试" >&2
    exit 1
  fi
done
# Refuse non-regular or multiply-hardlinked tune files: the
# migration/mirror writes below truncate in place and would
# follow them outside the tune files. New/legacy being the
# same inode (hardlinked pair) is the one allowed exception:
# both names already share one content.
_tune_new_id=""
_tune_legacy_id=""
if [ -e "$TUNE_PATH" ]; then _tune_new_id="$(stat -c '%d:%i' "$TUNE_PATH")"; fi
if [ -e "$LEGACY_TUNE_PATH" ]; then _tune_legacy_id="$(stat -c '%d:%i' "$LEGACY_TUNE_PATH")"; fi
for p in "$TUNE_PATH" "$LEGACY_TUNE_PATH"; do
  if [ -e "$p" ] && [ ! -f "$p" ]; then
    echo "拒绝安装: $p 不是普通文件，请先移除后重试" >&2
    exit 1
  fi
  if [ -e "$p" ] && [ "$(stat -c %h "$p")" -gt 1 ] \
    && {{ [ -z "$_tune_new_id" ] || [ "$_tune_new_id" != "$_tune_legacy_id" ] || [ "$(stat -c %h "$p")" -ne 2 ]; }}; then
    echo "拒绝安装: $p 有多个硬链接，请先移除多余硬链接后重试" >&2
    exit 1
  fi
done
if [ -n "$_tune_new_id" ] && [ "$_tune_new_id" = "$_tune_legacy_id" ]; then
  echo "提示: 新旧调优持久化文件为同一文件（硬链接），将保留该形态并同步内容"
fi

# Refuse to install over systemd drop-ins: flyx-agent.service.d/*.conf
# (e.g. a caps.conf stopgap from the legacy root form) overrides the
# canonical unit's User=/AmbientCapabilities= and would silently
# survive the migration. Abort before touching anything; the
# operator moves it aside deliberately.
for _d in /etc/systemd/system/flyx-agent.service.d /run/systemd/system/flyx-agent.service.d /usr/lib/systemd/system/flyx-agent.service.d; do
  if [ -d "$_d" ]; then
    for _f in "$_d"/*.conf; do
      [ -e "$_f" ] || continue
      echo "拒绝安装: 检测到 systemd drop-in $_f，它会覆盖新 unit 的 User=/AmbientCapabilities=" >&2
      echo "请先移走或备份该文件（systemctl cat flyx-agent 可查看全部覆盖），再重跑安装脚本（现有安装未改动）" >&2
      exit 1
    done
  fi
done

ensure_system_user() {{
  if id -u "$1" >/dev/null 2>&1; then
    return 0
  fi
  if ! command -v useradd >/dev/null 2>&1; then
    return 1
  fi
  if useradd --system --no-create-home --shell /usr/sbin/nologin --user-group "$1" 2>/dev/null; then
    return 0
  fi
  if command -v groupadd >/dev/null 2>&1; then
    groupadd --system "$1" 2>/dev/null || true
  fi
  useradd --system --no-create-home --shell /usr/sbin/nologin -g "$1" "$1" 2>/dev/null
}}
# flyx-agent is mandatory (unit User=) and flyx-kernel is mandatory
# (unit SupplementaryGroups=; a missing group fails namespace
# setup). Create both before touching any existing install: if
# either cannot be created, abort with the old agent still running.
if ! ensure_system_user flyx-agent; then
  echo "无法创建系统用户 flyx-agent，agent 服务将无法启动，请手动创建后重试（现有安装未改动）" >&2
  exit 1
fi
if ! ensure_system_user flyx-kernel; then
  echo "无法创建系统用户 flyx-kernel，agent 服务将无法启动，请手动创建后重试（现有安装未改动）" >&2
  exit 1
fi
# mita (Mieru server) refuses to start without a system user named
# "mita" (it chowns its RPC socket to it) and needs /run/mita;
# keep this in step with scripts/install-agent.sh.
ensure_system_user mita || true
mkdir -p /run/mita && chown mita:mita /run/mita 2>/dev/null || true
if [ -d /etc/tmpfiles.d ]; then
  printf 'd /run/mita 0755 mita mita -\n' > /etc/tmpfiles.d/flyx-mita.conf
fi

{insecure_ws_warning}if ! command -v nft >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update && apt-get install -y nftables
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y nftables
  elif command -v yum >/dev/null 2>&1; then
    yum install -y nftables
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache nftables
  fi
fi

# Tune conf handling, same rules as the agent: a conf counts as
# holding a tune only when it parses to at least one managed
# key (comment/unknown-key files never shadow the other file,
# and their header/skipped markers never revive), the
# effective tune is the union of both files' managed keys,
# unknown keys are dropped (logged), and both files end up
# byte-identical so the legacy name stays a downgrade mirror
# for old agents. Managed-key conflicts are decided by mtime:
# the legacy file wins only when clearly newer than the new
# file (more than 2s; a mirror sync writes both back to
# back), which is the downgrade shape where an old agent's
# apply or a manual edit rewrote only the legacy name after
# the sync. Close/equal mtimes keep the new file winning.
tune_has_managed_key() {{
  [ -f "$1" ] && grep -Eq '^[[:space:]]*-?[[:space:]]*(net[./]core[./]default_qdisc|net[./]ipv4[./]tcp_congestion_control|net[./]ipv4[./]ip_forward|net[./]ipv6[./]conf[./]all[./]accept_ra|net[./]ipv6[./]conf[./]default[./]accept_ra|net[./]ipv6[./]conf[./]all[./]forwarding|net[./]core[./]rmem_max|net[./]core[./]wmem_max|net[./]ipv4[./]tcp_rmem|net[./]ipv4[./]tcp_wmem|net[./]core[./]somaxconn|net[./]ipv4[./]tcp_fastopen|net[./]netfilter[./]nf_conntrack_max|net[./]netfilter[./]nf_conntrack_tcp_be_liberal|net[./]netfilter[./]nf_conntrack_tcp_timeout_established|net[./]netfilter[./]nf_conntrack_tcp_timeout_time_wait|net[./]netfilter[./]nf_conntrack_tcp_timeout_fin_wait|net[./]netfilter[./]nf_conntrack_tcp_timeout_close_wait|net[./]ipv4[./]tcp_tw_reuse|net[./]ipv4[./]tcp_fin_timeout|net[./]ipv4[./]tcp_keepalive_time|net[./]ipv4[./]tcp_keepalive_intvl|net[./]ipv4[./]tcp_keepalive_probes|net[./]ipv4[./]tcp_max_syn_backlog|net[./]core[./]netdev_max_backlog|net[./]ipv4[./]tcp_mtu_probing|net[./]ipv4[./]tcp_slow_start_after_idle|net[./]ipv4[./]tcp_notsent_lowat)[[:space:]]*=' "$1"
}}
# Merge legacy ($1) and new ($2) confs to stdout: header and
# skipped marker preserved only from files holding managed
# keys (conflict winner's header first), managed keys only
# (union, mtime conflict winner), fixed key order with
# accept_ra before IPv6 forwarding. Conflict/only keys and
# dropped unknown keys are reported on stderr. No managed
# key in either file prints nothing, so both files are
# cleared of unknown-key-only residue.
tune_merge_confs() {{
  _tune_legacy_mtime=0
  _tune_new_mtime=0
  if [ -f "$1" ]; then _tune_legacy_mtime="$(stat -c %Y "$1" 2>/dev/null || echo 0)"; fi
  if [ -f "$2" ]; then _tune_new_mtime="$(stat -c %Y "$2" 2>/dev/null || echo 0)"; fi
  awk -v legacy_mtime="$_tune_legacy_mtime" -v new_mtime="$_tune_new_mtime" '
    BEGIN {{
      n = split("net.core.default_qdisc net.ipv4.tcp_congestion_control net.ipv4.ip_forward net.ipv6.conf.all.accept_ra net.ipv6.conf.default.accept_ra net.ipv6.conf.all.forwarding net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.somaxconn net.ipv4.tcp_fastopen net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_tcp_be_liberal net.netfilter.nf_conntrack_tcp_timeout_established net.netfilter.nf_conntrack_tcp_timeout_time_wait net.netfilter.nf_conntrack_tcp_timeout_fin_wait net.netfilter.nf_conntrack_tcp_timeout_close_wait net.ipv4.tcp_tw_reuse net.ipv4.tcp_fin_timeout net.ipv4.tcp_keepalive_time net.ipv4.tcp_keepalive_intvl net.ipv4.tcp_keepalive_probes net.ipv4.tcp_max_syn_backlog net.core.netdev_max_backlog net.ipv4.tcp_mtu_probing net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_notsent_lowat", ord, " ")
      for (i = 1; i <= n; i++) managed[ord[i]] = 1
    }}
    function trim(s) {{ gsub(/^[ \t]+|[ \t]+$/, "", s); return s }}
    function norm(s,   m, parts, i, t, out) {{
      m = split(s, parts, /[ \t]+/)
      out = ""
      for (i = 1; i <= m; i++) {{
        t = parts[i]
        if (t ~ /^[0-9]+$/) {{ sub(/^0+/, "", t); if (t == "") t = "0" }}
        out = out (out == "" ? "" : " ") t
      }}
      return out
    }}
    {{
      line = trim($0)
      if (line ~ /^# Generated by flyx-agent/) {{
        if (is_legacy) {{ if (header_legacy == "") header_legacy = line }}
        else if (header_new == "") header_new = line
        next
      }}
      if (line ~ /^# flyx-skipped:/) {{
        rest = trim(substr(line, 16))
        m = split(rest, parts, ",")
        for (i = 1; i <= m; i++) {{
          k = trim(parts[i])
          if (k == "") continue
          if (is_legacy) {{
            if (!(k in skipped_legacy_seen)) {{
              skipped_legacy_seen[k] = 1
              skipped_legacy = skipped_legacy (skipped_legacy == "" ? "" : ",") k
            }}
          }} else if (!(k in skipped_new_seen)) {{
            skipped_new_seen[k] = 1
            skipped_new = skipped_new (skipped_new == "" ? "" : ",") k
          }}
        }}
        next
      }}
      if (line == "" || line ~ /^#/ || line ~ /^;/) next
      eq = index(line, "=")
      if (eq == 0) {{
        print "调优持久化文件丢弃无法解析行: " line > "/dev/stderr"
        next
      }}
      key = trim(substr(line, 1, eq - 1))
      sub(/^-/, "", key)
      key = trim(key)
      gsub(/\//, ".", key)
      value = trim(substr(line, eq + 1))
      if (key == "" || value == "") next
      if (key in managed) {{
        if (is_legacy) {{ legacy_values[key] = value; legacy_managed = 1 }}
        else {{ new_values[key] = value; new_managed = 1 }}
      }} else if (!(key in dropped_seen)) {{
        dropped_seen[key] = 1
        print "调优持久化文件丢弃非受管键: " key > "/dev/stderr"
      }}
    }}
    END {{
      if (!legacy_managed && !new_managed) exit 0
      legacy_wins = (legacy_managed && new_managed && legacy_mtime > new_mtime + 2)
      conflicts = ""; legacy_only = ""; new_only = ""
      for (i = 1; i <= n; i++) {{
        k = ord[i]
        if ((k in legacy_values) && (k in new_values)) {{
          if (norm(legacy_values[k]) != norm(new_values[k]))
            conflicts = conflicts (conflicts == "" ? "" : ", ") k
        }} else if (k in legacy_values) {{
          legacy_only = legacy_only (legacy_only == "" ? "" : ", ") k
        }} else if (k in new_values) {{
          new_only = new_only (new_only == "" ? "" : ", ") k
        }}
      }}
      if (conflicts != "")
        print "调优持久化文件受管键冲突（" conflicts "），以" (legacy_wins ? "旧文件为准（旧文件修改时间明显较新，疑似降级期间旧版 agent 应用或手动修改旧文件）" : "新文件为准（两文件修改时间接近或新文件较新）") > "/dev/stderr"
      if (legacy_managed && new_managed && legacy_only != "")
        print "调优持久化文件旧文件独有键（" legacy_only "）按并集保留" > "/dev/stderr"
      if (legacy_managed && new_managed && new_only != "")
        print "调优持久化文件新文件独有键（" new_only "）按并集保留" > "/dev/stderr"
      if (legacy_wins) {{
        header = legacy_managed ? header_legacy : ""
        if (header == "" && new_managed) header = header_new
      }} else {{
        header = new_managed ? header_new : ""
        if (header == "" && legacy_managed) header = header_legacy
      }}
      if (header == "") header = sprintf("%c Generated by flyx-agent", 35)
      print header
      skipped = ""
      if (legacy_managed && skipped_legacy != "") {{
        m = split(skipped_legacy, parts, ",")
        for (i = 1; i <= m; i++) if (!(parts[i] in skipped_seen)) {{
          skipped_seen[parts[i]] = 1
          skipped = skipped (skipped == "" ? "" : ",") parts[i]
        }}
      }}
      if (new_managed && skipped_new != "") {{
        m = split(skipped_new, parts, ",")
        for (i = 1; i <= m; i++) if (!(parts[i] in skipped_seen)) {{
          skipped_seen[parts[i]] = 1
          skipped = skipped (skipped == "" ? "" : ",") parts[i]
        }}
      }}
      if (skipped != "") printf "%c flyx-skipped: %s\n", 35, skipped
      for (i = 1; i <= n; i++) {{
        k = ord[i]
        if (legacy_wins) {{
          if (k in legacy_values) print k " = " legacy_values[k]
          else if (k in new_values) print k " = " new_values[k]
        }} else {{
          if (k in new_values) print k " = " new_values[k]
          else if (k in legacy_values) print k " = " legacy_values[k]
        }}
      }}
    }}
  ' is_legacy=1 "$1" is_legacy=0 "$2"
}}
# Back up the current install (legacy root form or current form)
# before the binary is replaced, so a failed migration can roll
# back. Root-only: the config copy contains the node secret.
# Recursive chown that never touches the sing-box ACME store
# or a dedicated mount's lost+found: kernels/singbox/acme/** is
# kernel-uid-owned (private keys 0600); chowning it to
# flyx-agent/root leaves the kernel unable to read its own key
# and the TLS inbound down. The agent normalizes the acme
# subtree itself on every sing-box start.
chown_tree_excluding_acme() {{
  _owner="$1"; shift
  for _dir in "$@"; do
    [ -e "$_dir" ] || continue
    find "$_dir" \( -path "$DATA_DIR/kernels/singbox/acme" -o -path "$DATA_DIR/lost+found" \) -prune -o -exec chown -h "$_owner" {{}} +
  done
}}
BACKUP_DIR="$(mktemp -d /root/.flyx-agent-install-backup.XXXXXX)"
chmod 700 "$BACKUP_DIR"
HAD_UNIT=0
HAD_CONFIG=0
HAD_BINARY=0
HAD_ROOTD_BIN=0
HAD_ROOTD_UNIT=0
HAD_TUNE=0
HAD_LEGACY_TUNE=0
WAS_ACTIVE=0
MIGRATION_STARTED=0
if [ -f "$UNIT_PATH" ]; then cp -a "$UNIT_PATH" "$BACKUP_DIR/flyx-agent.service"; HAD_UNIT=1; fi
if [ -f "$CFG_DIR/config.json" ]; then cp -a "$CFG_DIR/config.json" "$BACKUP_DIR/config.json"; HAD_CONFIG=1; fi
if [ -f "$BIN_PATH" ]; then cp -a "$BIN_PATH" "$BACKUP_DIR/flyx-agent"; HAD_BINARY=1; fi
if [ -f "$ROOTD_PATH" ]; then cp -a "$ROOTD_PATH" "$BACKUP_DIR/flyx-agent-rootd"; HAD_ROOTD_BIN=1; fi
if [ -f "$ROOTD_UNIT_PATH" ]; then cp -a "$ROOTD_UNIT_PATH" "$BACKUP_DIR/flyx-agent-rootd.service"; HAD_ROOTD_UNIT=1; fi
if [ -f "$TUNE_PATH" ]; then cp -a "$TUNE_PATH" "$BACKUP_DIR/99-zz-flyx-tune.conf"; HAD_TUNE=1; fi
if [ -f "$LEGACY_TUNE_PATH" ]; then cp -a "$LEGACY_TUNE_PATH" "$BACKUP_DIR/99-flyx-tune.conf"; HAD_LEGACY_TUNE=1; fi
if systemctl is-active --quiet flyx-agent 2>/dev/null; then WAS_ACTIVE=1; fi
cleanup_backup() {{ rm -rf "$BACKUP_DIR"; }}
trap cleanup_backup EXIT

{download_block}
# From here the install is mutated. Any failure rolls back to the
# backed-up unit/config/binary/tune files and restores directory
# ownership for whichever form the restored unit runs as.
rollback_install() {{
  set +e
  echo "安装/迁移失败，正在回滚到安装前状态…" >&2
  systemctl stop flyx-agent >/dev/null 2>&1
  systemctl stop flyx-agent-rootd >/dev/null 2>&1
  if [ "$HAD_BINARY" = 1 ]; then cp -a "$BACKUP_DIR/flyx-agent" "$BIN_PATH"; else rm -f "$BIN_PATH"; fi
  if [ "$HAD_ROOTD_BIN" = 1 ]; then
    mkdir -p "$HELPER_DIR"
    cp -a "$BACKUP_DIR/flyx-agent-rootd" "$ROOTD_PATH"
    chown root:root "$ROOTD_PATH" 2>/dev/null || true
    chmod 0700 "$ROOTD_PATH" 2>/dev/null || true
  else
    rm -f "$ROOTD_PATH"
  fi
  if [ "$HAD_ROOTD_UNIT" = 1 ]; then
    cp -a "$BACKUP_DIR/flyx-agent-rootd.service" "$ROOTD_UNIT_PATH"
  else
    systemctl disable flyx-agent-rootd >/dev/null 2>&1
    rm -f "$ROOTD_UNIT_PATH" /etc/systemd/system/multi-user.target.wants/flyx-agent-rootd.service
  fi
  if [ "$HAD_UNIT" = 1 ]; then cp -a "$BACKUP_DIR/flyx-agent.service" "$UNIT_PATH"; else rm -f "$UNIT_PATH"; fi
  mkdir -p "$CFG_DIR" "$DATA_DIR" /etc/sysctl.d
  if [ "$HAD_CONFIG" = 1 ]; then cp -a "$BACKUP_DIR/config.json" "$CFG_DIR/config.json"; else rm -f "$CFG_DIR/config.json"; fi
  # Restore both tune files to their pre-install existence/content,
  # undoing the union/mirror sync below.
  if [ "$HAD_TUNE" = 1 ]; then cp -a "$BACKUP_DIR/99-zz-flyx-tune.conf" "$TUNE_PATH"; else rm -f "$TUNE_PATH"; fi
  if [ "$HAD_LEGACY_TUNE" = 1 ]; then cp -a "$BACKUP_DIR/99-flyx-tune.conf" "$LEGACY_TUNE_PATH"; else rm -f "$LEGACY_TUNE_PATH"; fi
  if [ "$HAD_UNIT" = 1 ] && grep -q '^User=flyx-agent' "$UNIT_PATH"; then
    chown_tree_excluding_acme flyx-agent:flyx-agent "$DATA_DIR"
    chown -h root:flyx-agent "$CFG_DIR"
    chmod 750 "$CFG_DIR"
    chown -h root:flyx-agent "$CFG_DIR/config.json"
    chmod 640 "$CFG_DIR/config.json"
    if [ "$HAD_TUNE" = 1 ]; then chown flyx-agent:flyx-agent "$TUNE_PATH"; fi
    if [ "$HAD_LEGACY_TUNE" = 1 ]; then chown flyx-agent:flyx-agent "$LEGACY_TUNE_PATH"; fi
  else
    chown_tree_excluding_acme root:root "$DATA_DIR"
    chown -h root:root "$CFG_DIR" "$CFG_DIR/config.json"
    chmod 700 "$CFG_DIR"
    chmod 600 "$CFG_DIR/config.json"
    if [ "$HAD_TUNE" = 1 ]; then chown root:root "$TUNE_PATH"; fi
    if [ "$HAD_LEGACY_TUNE" = 1 ]; then chown root:root "$LEGACY_TUNE_PATH"; fi
  fi
  systemctl daemon-reload
  if [ "$HAD_ROOTD_UNIT" = 1 ]; then systemctl restart flyx-agent-rootd; fi
  if [ "$WAS_ACTIVE" = 1 ]; then systemctl restart flyx-agent; fi
}}
on_exit() {{
  rc=$?
  if [ "$rc" -ne 0 ] && [ "$MIGRATION_STARTED" = 1 ]; then
    if rollback_install; then
      cleanup_backup
    else
      echo "回滚未完全成功，备份保留在 $BACKUP_DIR，请手动恢复后 systemctl daemon-reload && systemctl restart flyx-agent" >&2
    fi
  else
    cleanup_backup
  fi
  exit "$rc"
}}
trap on_exit EXIT
MIGRATION_STARTED=1

# Stop the existing agent before the ownership migration so it
# does not write state mid-chown. Kernel dirs/configs are
# re-chowned for the kernel identity on every kernel start; the
# recursive chown excludes the sing-box acme store
# (chown_tree_excluding_acme, same as scripts/install-agent.sh);
# /etc/flyx-agent/config.json stays root:flyx-agent 0640 read-only to the
# agent so local policy/markers cannot be rewritten by a compromised agent.
if [ "$WAS_ACTIVE" = 1 ]; then systemctl stop flyx-agent; fi
systemctl stop flyx-agent-rootd >/dev/null 2>&1 || true
mkdir -p -m 700 "$CFG_DIR" "$DATA_DIR"
chmod 750 "$CFG_DIR"
chmod 700 "$DATA_DIR"
# The unit narrows ReadWritePaths to the tune files. Merge the
# legacy 99-flyx-tune.conf and the new 99-zz-flyx-tune.conf by
# managed-key union (mtime conflict winner, unknown keys
# dropped and logged) and write the result to BOTH files: the legacy
# name stays a byte-identical mirror so downgrading to an old
# agent (which only reads the legacy name) still sees the
# tune. Pre-create both files root-owned 0644: the root daemon's
# ReadWritePaths entries need them to exist before systemd sets up
# the mount namespace, and the unprivileged agent must only read
# (never write) boot-loaded sysctl configuration. A failed install
# rolls both files back from the backup above.
mkdir -p /etc/sysctl.d
if tune_has_managed_key "$LEGACY_TUNE_PATH" && tune_has_managed_key "$TUNE_PATH"; then
  if cmp -s "$LEGACY_TUNE_PATH" "$TUNE_PATH"; then
    echo "新旧调优持久化文件内容一致（降级镜像已同步）"
  else
    echo "提示: 新旧调优持久化文件均含受管键，将按受管键并集合并（冲突按修改时间判胜方：旧文件明显较新时以旧文件为准，否则以新文件为准；独有键保留，冲突键与胜方见下）并同步为一致镜像"
  fi
fi
_tune_legacy_src="$LEGACY_TUNE_PATH"
[ -f "$_tune_legacy_src" ] || _tune_legacy_src=/dev/null
_tune_new_src="$TUNE_PATH"
[ -f "$_tune_new_src" ] || _tune_new_src=/dev/null
_tune_merge_tmp="$(mktemp /root/.flyx-tune-merge.XXXXXX)"
tune_merge_confs "$_tune_legacy_src" "$_tune_new_src" > "$_tune_merge_tmp"
cat "$_tune_merge_tmp" > "$TUNE_PATH"
cat "$_tune_merge_tmp" > "$LEGACY_TUNE_PATH"
rm -f "$_tune_merge_tmp"
touch "$TUNE_PATH" "$LEGACY_TUNE_PATH"
chown root:root "$TUNE_PATH" "$LEGACY_TUNE_PATH"
chmod 644 "$TUNE_PATH" "$LEGACY_TUNE_PATH"
# Preserve an existing config that already targets this panel and
# node: local policy fields (allow_private_targets,
# download_hosts) must survive a migration re-run. Anything else
# is rewritten from the panel-issued values (old copy is in the
# backup until the install succeeds).
KEEP_CONFIG=0
if [ "$HAD_CONFIG" = 1 ] \
  && grep -Fq "\"$PANEL_ADDR\"" "$CFG_DIR/config.json" \
  && grep -Fq "\"$NODE_SECRET\"" "$CFG_DIR/config.json" \
  && grep -Fq "\"$PANEL_SCHEME\"" "$CFG_DIR/config.json"; then
  KEEP_CONFIG=1
  echo "保留现有 config.json（面板地址/节点密钥/协议一致，含本地策略字段）"
fi
if [ "$KEEP_CONFIG" = 0 ]; then
  if [ "$HAD_CONFIG" = 1 ]; then
    echo "警告: 现有 config.json 与本次面板地址/密钥/协议不一致，将被重写，allow_private_targets/download_hosts 等本地策略字段会丢失（安装成功后备份即删除，如需保留请先自行备份）" >&2
  fi
  _cfg_tmp_dir="$(mktemp -d /etc/.flyx-agent-cfg.XXXXXX)" || exit 1
  chmod 700 "$_cfg_tmp_dir"
  if ! (
    umask 077
    cat > "$_cfg_tmp_dir/config.json" <<EOF
{{
  "addr": "$PANEL_ADDR",
  "secret": "$NODE_SECRET",
  "scheme": "$PANEL_SCHEME",
  "data_dir": "$DATA_DIR"{allow_insecure_json}
}}
EOF
    chmod 600 "$_cfg_tmp_dir/config.json"
    [ ! -L "$_cfg_tmp_dir/config.json" ]
  ); then
    rm -rf "$_cfg_tmp_dir"
    exit 1
  fi
  if ! mv -f "$_cfg_tmp_dir/config.json" "$CFG_DIR/config.json"; then
    rm -rf "$_cfg_tmp_dir"
    exit 1
  fi
  rmdir "$_cfg_tmp_dir" 2>/dev/null || true
fi
chown_tree_excluding_acme flyx-agent:flyx-agent "$DATA_DIR"
chown -h root:flyx-agent "$CFG_DIR"
chmod 750 "$CFG_DIR"
chown -h root:flyx-agent "$CFG_DIR/config.json"
chmod 640 "$CFG_DIR/config.json"

# Install the root daemon binary (root-only 0700, not setuid). The
# agent keeps NoNewPrivileges=yes and talks to the daemon over a 0660
# Unix socket.
install -d -m 0755 -o root -g root "$HELPER_DIR"
_rootd_tmp="$(mktemp "$HELPER_DIR/.flyx-agent-rootd.XXXXXX")" || exit 1
if ! ( cp "$BIN_PATH" "$_rootd_tmp" && chown root:root "$_rootd_tmp" && chmod 0700 "$_rootd_tmp" && mv -f "$_rootd_tmp" "$ROOTD_PATH" ); then
  rm -f "$_rootd_tmp"
  echo "安装 root daemon 失败: $ROOTD_PATH" >&2
  exit 1
fi

cat > "$UNIT_PATH" <<'FLYX_AGENT_UNIT_EOF'
{agent_unit}FLYX_AGENT_UNIT_EOF
chmod 644 "$UNIT_PATH"
# ReadWritePaths must cover the real (possibly custom) data dir.
sed -i "s|/var/lib/flyx-agent|$DATA_DIR|g" "$UNIT_PATH"
cat > "$ROOTD_UNIT_PATH" <<'FLYX_ROOTD_UNIT_EOF'
{rootd_unit}FLYX_ROOTD_UNIT_EOF
chmod 644 "$ROOTD_UNIT_PATH"
sed -i "s|/var/lib/flyx-agent|$DATA_DIR|g" "$ROOTD_UNIT_PATH"
# Early-boot firewall restore (confirmed-plan fragment before
# network-pre.target); left in place on rollback.
cat > /etc/systemd/system/flyx-fw-early.service <<'FLYX_FW_EARLY_UNIT_EOF'
{fw_early_unit}FLYX_FW_EARLY_UNIT_EOF
chmod 644 /etc/systemd/system/flyx-fw-early.service
# Point the unit at the real data dir (fragment lives beside
# firewall-state.json there, not necessarily the default path).
sed -i "s|/var/lib/flyx-agent|$DATA_DIR|g" /etc/systemd/system/flyx-fw-early.service

systemctl daemon-reload
systemctl enable flyx-agent-rootd
systemctl enable flyx-agent
systemctl enable flyx-fw-early || echo "警告: flyx-fw-early 启用失败，开机早期防火墙恢复未生效（agent 启动恢复仍兜底）" >&2
systemctl restart flyx-agent-rootd
systemctl restart flyx-agent
# Verify the agent is actually up as flyx-agent, not silently
# still root or crash-looping; failure triggers the rollback.
AGENT_UID="$(id -u flyx-agent)"
VERIFY_OK=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if systemctl is-active --quiet flyx-agent; then
    MAIN_PID="$(systemctl show -p MainPID --value flyx-agent 2>/dev/null || echo 0)"
    if [ -n "$MAIN_PID" ] && [ "$MAIN_PID" != 0 ] && [ -r "/proc/$MAIN_PID/status" ]; then
      RUN_UID="$(awk '/^Uid:/ {{print $2}}' "/proc/$MAIN_PID/status")"
      # Ambient/permitted/effective caps must be exactly
      # NET_BIND_SERVICE, NNP=1, and the root daemon must be active
      # with its 0660 socket + 0700 binary.
      CAP_AMB="$(awk '/^CapAmb:/ {{print $2}}' "/proc/$MAIN_PID/status")"
      CAP_PRM="$(awk '/^CapPrm:/ {{print $2}}' "/proc/$MAIN_PID/status")"
      CAP_EFF="$(awk '/^CapEff:/ {{print $2}}' "/proc/$MAIN_PID/status")"
      NNP="$(awk '/^NoNewPrivs:/ {{print $2}}' "/proc/$MAIN_PID/status")"
      REQUIRED_CAPS=$(( 1<<10 ))
      ROOTD_OK=0
      if systemctl is-active --quiet flyx-agent-rootd \
        && [ -f "$ROOTD_PATH" ] && [ ! -L "$ROOTD_PATH" ] \
        && [ "$(stat -c %u:%g:%a "$ROOTD_PATH" 2>/dev/null)" = "0:0:700" ] \
        && [ -S /run/flyx-agent-rootd/helper.sock ] \
        && [ "$(stat -c %u:%g:%a /run/flyx-agent-rootd/helper.sock 2>/dev/null)" = "0:$(id -g flyx-agent):660" ]; then
        ROOTD_OK=1
      fi
      if [ "$RUN_UID" = "$AGENT_UID" ] && [ -n "$CAP_AMB" ] && [ -n "$CAP_PRM" ] && [ -n "$CAP_EFF" ] \
        && [ $((16#$CAP_AMB)) -eq $REQUIRED_CAPS ] \
        && [ $((16#$CAP_PRM)) -eq $REQUIRED_CAPS ] \
        && [ $((16#$CAP_EFF)) -eq $REQUIRED_CAPS ] \
        && [ "$NNP" = "1" ] && [ "$ROOTD_OK" = 1 ]; then VERIFY_OK=1; break; fi
    fi
  fi
  sleep 1
done
if [ "$VERIFY_OK" != 1 ]; then
  echo "flyx-agent 未以 flyx-agent 用户正常启动，请查看: journalctl -u flyx-agent -n 50" >&2
  echo "检查: 进程应以 flyx-agent 运行、仅有 NET_BIND_SERVICE capability 且 NoNewPrivs=1；" >&2
  echo "      flyx-agent-rootd.service 必须 active，$ROOTD_PATH 为 root:root 0700，/run/flyx-agent-rootd/helper.sock 为 root:flyx-agent 0660。" >&2
  exit 1
fi
if [ -e "$HELPER_PATH" ] || [ -L "$HELPER_PATH" ]; then
  rm -f "$HELPER_PATH"
  echo "已移除旧 setuid helper 文件: $HELPER_PATH"
fi
echo "flyx-agent 已安装并启动（以 flyx-agent 用户运行，root daemon 代理特权操作，NoNewPrivileges=yes）！"
"#,
        agent_unit = AGENT_UNIT,
        rootd_unit = ROOTD_UNIT,
        fw_early_unit = FW_EARLY_UNIT
    )
}

pub async fn agent_install_script(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Query(q): Query<AgentInstallQuery>,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit(&format!("inst_ip:{client_ip}"), 30, 60)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }
    let token = q.token.trim().to_string();
    if token.is_empty() || token.len() > 128 {
        return (StatusCode::FORBIDDEN, "invalid install token").into_response();
    }
    // Validate first, consume last: a misconfigured panel URL, a
    // deleted node or a failed release cache must not burn the
    // one-time token before a script is actually handed out.
    let Some(node_id) = state.peek_install_token(&token).await else {
        return (StatusCode::FORBIDDEN, "invalid or expired install token").into_response();
    };

    let (base_url_opt, secret_opt, download_via_panel, allow_private_targets) = {
        let Ok(conn) = state.db.get() else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response();
        };
        let row = conn
            .query_row(
                "SELECT secret, COALESCE(download_via_panel, 0), COALESCE(allow_private_targets, 0) FROM node WHERE id = ?1",
                params![node_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)? != 0,
                        r.get::<_, i64>(2)? != 0,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let (secret, via_panel, allow_priv) = match row {
            Some((secret, via, priv_flag)) => (Some(secret), via, priv_flag),
            None => (None, false, false),
        };
        // Panel-channel nodes prefer the direct panel address
        // (panel_direct_url, http allowed); others keep the public
        // https address flow unchanged.
        let url = if via_panel {
            crate::agent_cache::panel_download_base(&conn)
        } else {
            resolve_panel_public_url(&conn)
        };
        (url, secret, via_panel, allow_priv)
    };
    let Some(secret) = secret_opt else {
        return (StatusCode::FORBIDDEN, "node not found").into_response();
    };
    if !is_valid_node_secret(&secret) {
        return (StatusCode::FORBIDDEN, "invalid node secret").into_response();
    }
    let Some(base_url) = base_url_opt else {
        return (
            StatusCode::BAD_REQUEST,
            if download_via_panel {
                "panel_direct_url / panel public url not configured"
            } else {
                "panel public url not configured"
            },
        )
            .into_response();
    };

    let (scheme, rest) = if let Some(r) = base_url.strip_prefix("https://") {
        ("wss", r)
    } else if let Some(r) = base_url.strip_prefix("http://") {
        ("ws", r)
    } else {
        return (StatusCode::BAD_REQUEST, "invalid panel host").into_response();
    };
    let panel_host = rest.trim_end_matches('/');
    if !is_valid_panel_host(panel_host) {
        return (StatusCode::BAD_REQUEST, "invalid panel host").into_response();
    }
    if scheme == "ws" && !is_loopback_panel_host(panel_host) && !download_via_panel {
        return (
            StatusCode::BAD_REQUEST,
            "panel public url must use HTTPS for non-loopback hosts",
        )
            .into_response();
    }
    let clean_base = format!(
        "{}://{panel_host}",
        if scheme == "wss" { "https" } else { "http" }
    );

    // The binary-acquisition block differs by channel; everything
    // else in the script (config.json scheme follows the base URL:
    // http -> ws + allow_insecure_ws, https -> wss) is shared.
    let download_block = if download_via_panel {
        // Cache the official package for the panel's own version
        // first; a failure here is explicit instead of handing out a
        // script that cannot download anything.
        let panel_version = env!("CARGO_PKG_VERSION");
        let cached = match crate::agent_cache::ensure_cached(&state, panel_version).await {
            Ok(c) => c,
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    format!("panel failed to cache agent release v{panel_version}: {e}"),
                )
                    .into_response();
            }
        };
        let dl_token = crate::agent_cache::issue_download_token(
            &state.jwt_secret,
            node_id,
            &cached.version,
            crate::agent_cache::INSTALL_TOKEN_TTL_SECS,
            Utc::now().timestamp(),
        );
        let http_warning = if scheme == "ws" {
            "echo \"警告: 通过明文 HTTP 从面板下载 agent 发布包，完整性由 checksums.txt 与脚本内嵌 SHA-256 校验，但下载令牌与节点密钥可能被窃听\" >&2\n"
        } else {
            ""
        };
        let sha_amd64 = crate::agent_cache::cached_package_sha256(
            &state,
            &cached.version,
            crate::agent_cache::RELEASE_PACKAGE_AMD64,
        )
        .unwrap_or_default();
        let sha_arm64 = crate::agent_cache::cached_package_sha256(
            &state,
            &cached.version,
            crate::agent_cache::RELEASE_PACKAGE_ARM64,
        )
        .unwrap_or_default();
        format!(
            r#"ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)
    ASSET='flrx-linux-amd64.tar.gz'
    PINNED_SHA='{sha_amd64}'
    ;;
  aarch64|arm64)
    ASSET='flrx-linux-arm64.tar.gz'
    PINNED_SHA='{sha_arm64}'
    ;;
  *) echo "面板通道安装仅支持 amd64/arm64 架构 (当前 $ARCH)，终止安装" >&2; exit 1 ;;
esac
if [ -z "$PINNED_SHA" ]; then
  echo "v{version} 发布包的 checksums.txt 中缺少 $ASSET 指纹，终止安装" >&2
  exit 1
fi

mkdir -p -m 700 "$CFG_DIR" "$DATA_DIR"
mkdir -p -m 755 /usr/local/bin
{http_warning}TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
curl -fsSL '{clean_base}/api/v1/open_api/agent/release/{version}/checksums.txt?token={dl_token}' -o "$TMP_DIR/checksums.txt"
curl -fsSL '{clean_base}/api/v1/open_api/agent/release/{version}/checksums.txt.sig?token={dl_token}' -o "$TMP_DIR/checksums.txt.sig"
verify_signed_release "$TMP_DIR/checksums.txt" "$TMP_DIR/checksums.txt.sig" || {{ rm -rf "$TMP_DIR"; exit 1; }}
verify_manifest_version_file "$TMP_DIR/checksums.txt" "{version}" || {{ rm -rf "$TMP_DIR"; exit 1; }}
verify_release_version_against_installed "{version}" "$BIN_PATH" "flyx-agent" || {{ rm -rf "$TMP_DIR"; exit 1; }}
curl -fsSL "{clean_base}/api/v1/open_api/agent/release/{version}/$ASSET?token={dl_token}" -o "$TMP_DIR/$ASSET"
EXPECTED_SHA="$(awk -v asset="$ASSET" '{{ n = $2; sub(/^\*/, "", n); sub(/.*\//, "", n); if (n == asset) {{ print $1; exit }} }}' "$TMP_DIR/checksums.txt")"
if [ -z "$EXPECTED_SHA" ] || [ "$EXPECTED_SHA" != "$PINNED_SHA" ]; then
  rm -rf "$TMP_DIR"
  echo "checksums.txt 中发布包 SHA-256 缺失或与面板记录不一致，终止安装" >&2
  exit 1
fi
if ! echo "$EXPECTED_SHA  $TMP_DIR/$ASSET" | sha256sum -c -; then
  rm -rf "$TMP_DIR"
  echo "发布包 SHA-256 校验失败，终止安装" >&2
  exit 1
fi
mkdir -p "$TMP_DIR/extract"
tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR/extract" 'flrx-v{version}/target/release/flyx-agent'
verify_release_binary_version "$TMP_DIR/extract/flrx-v{version}/target/release/flyx-agent" "flyx-agent" "{version}" || {{ rm -rf "$TMP_DIR"; exit 1; }}
install -m 0755 -o root -g root "$TMP_DIR/extract/flrx-v{version}/target/release/flyx-agent" "$BIN_PATH.tmp"
mv -f "$BIN_PATH.tmp" "$BIN_PATH"
rm -rf "$TMP_DIR"
"#,
            version = cached.version,
        )
    } else {
        let panel_version = env!("CARGO_PKG_VERSION");
        let sha_amd64 = resolve_agent_binary_sha256(&state, "amd64").await;
        let sha_arm64 = resolve_agent_binary_sha256(&state, "arm64").await;
        let sha_armv7 = resolve_agent_binary_sha256(&state, "armv7").await;
        format!(
            r#"ARCH="$(uname -m)"
GH_ARCH=""
case "$ARCH" in
  x86_64|amd64) EXPECTED_SHA='{sha_amd64}'; GH_ARCH="amd64" ;;
  aarch64|arm64) EXPECTED_SHA='{sha_arm64}'; GH_ARCH="arm64" ;;
  armv7l|armv7|arm) EXPECTED_SHA='{sha_armv7}' ;;
  *) EXPECTED_SHA='' ;;
esac

mkdir -p -m 700 "$CFG_DIR" "$DATA_DIR"
mkdir -p -m 755 /usr/local/bin
if [ -n "$EXPECTED_SHA" ]; then
  verify_release_version_against_installed "{panel_version}" "$BIN_PATH" "flyx-agent" || exit 1
  curl -fsSL -H "X-Node-Secret: $NODE_SECRET" '{clean_base}/api/v1/open_api/agent/binary?arch='"$ARCH" -o "$BIN_PATH.tmp"
  if ! echo "$EXPECTED_SHA  $BIN_PATH.tmp" | sha256sum -c -; then
    rm -f "$BIN_PATH.tmp"
    echo "flyx-agent 二进制 SHA-256 校验失败，终止安装" >&2
    exit 1
  fi
  chmod 0755 "$BIN_PATH.tmp"
  verify_release_binary_version "$BIN_PATH.tmp" "flyx-agent" "{panel_version}" || {{ rm -f "$BIN_PATH.tmp"; exit 1; }}
  chown root:root "$BIN_PATH.tmp"
  mv -f "$BIN_PATH.tmp" "$BIN_PATH"
elif [ -n "$GH_ARCH" ]; then
  ASSET="flrx-linux-${{GH_ARCH}}.tar.gz"
  GH_BASE="https://github.com/yumaoss/flrx/releases/download/v{panel_version}"
  TMP_DIR="$(mktemp -d)"
  chmod 700 "$TMP_DIR"
  echo "面板端未预置 $ARCH 二进制，改为从 GitHub Release v{panel_version} 下载并校验 $ASSET ..."
  curl -fsSL --proto '=https' --retry 3 "$GH_BASE/checksums.txt" -o "$TMP_DIR/checksums.txt"
  curl -fsSL --proto '=https' --retry 3 "$GH_BASE/checksums.txt.sig" -o "$TMP_DIR/checksums.txt.sig"
  verify_signed_release "$TMP_DIR/checksums.txt" "$TMP_DIR/checksums.txt.sig" || {{ rm -rf "$TMP_DIR"; exit 1; }}
  verify_manifest_version_file "$TMP_DIR/checksums.txt" "{panel_version}" || {{ rm -rf "$TMP_DIR"; exit 1; }}
  verify_release_version_against_installed "{panel_version}" "$BIN_PATH" "flyx-agent" || {{ rm -rf "$TMP_DIR"; exit 1; }}
  curl -fsSL --proto '=https' --retry 3 "$GH_BASE/$ASSET" -o "$TMP_DIR/$ASSET"
  EXPECTED_SHA="$(awk -v asset="$ASSET" '{{ n = $2; sub(/^\*/, "", n); sub(/.*\//, "", n); if (n == asset) {{ print $1; exit }} }}' "$TMP_DIR/checksums.txt")"
  if ! printf '%s' "$EXPECTED_SHA" | grep -Eq '^[0-9a-fA-F]{{64}}$'; then
    rm -rf "$TMP_DIR"
    echo "checksums.txt 中缺少 $ASSET 的合法 SHA-256，终止安装" >&2
    exit 1
  fi
  if ! echo "$EXPECTED_SHA  $TMP_DIR/$ASSET" | sha256sum -c -; then
    rm -rf "$TMP_DIR"
    echo "$ASSET SHA-256 校验失败，终止安装" >&2
    exit 1
  fi
  if tar -tzf "$TMP_DIR/$ASSET" | grep -Eq '(^/|(^|/)\.\.(/|$))' || tar -tvzf "$TMP_DIR/$ASSET" | grep -Eq '^[lhcbps]'; then
    rm -rf "$TMP_DIR"
    echo "发布包包含不安全路径或链接条目，终止安装" >&2
    exit 1
  fi
  mkdir -p "$TMP_DIR/extract"
  tar --no-same-owner --no-same-permissions -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR/extract" 'flrx-v{panel_version}/target/release/flyx-agent'
  verify_release_binary_version "$TMP_DIR/extract/flrx-v{panel_version}/target/release/flyx-agent" "flyx-agent" "{panel_version}" || {{ rm -rf "$TMP_DIR"; exit 1; }}
  install -m 0755 -o root -g root "$TMP_DIR/extract/flrx-v{panel_version}/target/release/flyx-agent" "$BIN_PATH.tmp"
  mv -f "$BIN_PATH.tmp" "$BIN_PATH"
  rm -rf "$TMP_DIR"
else
  echo "面板端未配置对应架构 ($ARCH) 的 flyx-agent 校验指纹，终止安装" >&2
  exit 1
fi
"#
        )
    };
    let insecure_ws_warning = if scheme == "ws" {
        "echo \"警告: 当前面板使用明文 http/ws 连接，存在密钥泄露风险；生产环境请配置 HTTPS 反向代理！\" >&2\n"
    } else {
        ""
    };
    let mut extra_config_json = String::new();
    if scheme == "ws" {
        extra_config_json.push_str(",\n  \"allow_insecure_ws\": true");
    }
    if allow_private_targets {
        extra_config_json.push_str(",\n  \"allow_private_targets\": true");
    }

    let script = build_agent_install_script(
        panel_host,
        scheme,
        &secret,
        &download_block,
        insecure_ws_warning,
        &extra_config_json,
    );

    // Every check passed and the script is built: consume the
    // one-time token now. A concurrent fetch that already consumed
    // it loses here instead of receiving a second script.
    if state.consume_install_token(&token).await != Some(node_id) {
        return (StatusCode::FORBIDDEN, "invalid or expired install token").into_response();
    }
    info!(node_id, "agent install script fetched with one-time token");
    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            0,
            "agent-install",
            "node.install_script_fetched",
            &client_ip,
            &format!("node_id={node_id}"),
        );
    }
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8".parse().unwrap());
    (StatusCode::OK, resp_headers, script).into_response()
}

pub async fn agent_binary_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Query(q): Query<AgentArchQuery>,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit(&format!("bin_ip:{client_ip}"), 20, 60)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }

    let secret = headers
        .get("x-node-secret")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(secret) = secret else {
        return (StatusCode::FORBIDDEN, "missing node secret header").into_response();
    };
    if !is_valid_node_secret(secret) {
        return (StatusCode::FORBIDDEN, "invalid node secret").into_response();
    }
    let valid_node = {
        let Ok(conn) = state.db.get() else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response();
        };
        conn.query_row(
            "SELECT id FROM node WHERE secret = ?1",
            params![secret],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
    };
    if !valid_node {
        return (StatusCode::FORBIDDEN, "invalid node secret").into_response();
    }

    let req_arch_raw = q.arch.trim();
    let req_arch = normalize_arch(req_arch_raw);
    let host_arch = normalize_arch(std::env::consts::ARCH);

    let mut candidates = Vec::new();
    if !req_arch.is_empty() {
        candidates.push(state.cfg.agent_bin_dir.join(format!("flyx-agent-{req_arch}")));
    }
    if req_arch_raw.is_empty() || (!req_arch.is_empty() && req_arch == host_arch) {
        candidates.push(state.cfg.agent_bin_dir.join("flyx-agent"));
        if let Some(d) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
            candidates.push(d.join("flyx-agent"));
        }
        candidates.push(std::path::PathBuf::from("/usr/local/bin/flyx-agent"));
    }

    for p in candidates {
        if !p.as_os_str().is_empty() && p.is_file() {
            if let Ok(file) = tokio::fs::File::open(&p).await {
                let mut h = HeaderMap::new();
                h.insert(header::CONTENT_TYPE, "application/octet-stream".parse().unwrap());
                if let Ok(meta) = file.metadata().await {
                    if let Ok(val) = meta.len().to_string().parse() {
                        h.insert(header::CONTENT_LENGTH, val);
                    }
                }
                let stream = futures_util::stream::unfold(file, |mut f| async move {
                    let mut buf = vec![0u8; 65_536];
                    match tokio::io::AsyncReadExt::read(&mut f, &mut buf).await {
                        Ok(0) => None,
                        Ok(n) => {
                            buf.truncate(n);
                            Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(buf)), f))
                        }
                        Err(e) => Some((Err(e), f)),
                    }
                });
                return (StatusCode::OK, h, axum::body::Body::from_stream(stream)).into_response();
            }
        }
    }
    (StatusCode::NOT_FOUND, "agent binary not found").into_response()
}

fn resolve_panel_public_url(conn: &rusqlite::Connection) -> Option<String> {
    crate::agent_cache::panel_public_base(conn)
}

pub async fn node_update_order(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if let Some(arr) = req.get("nodes").and_then(|v| v.as_array()) {
        for item in arr {
            let id = i64_field(item, &["id"], 0);
            let inx = i64_field(item, &["inx"], 0);
            if id > 0 {
                let _ = conn.execute("UPDATE node SET inx = ?1 WHERE id = ?2", params![inx, id]);
            }
        }
    }
    ok_empty()
}

pub async fn node_dismiss_expiry_reminder(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE node SET expiry_reminder_dismissed = 1 WHERE id = ?1",
            params![id],
        );
    }
    ok_empty()
}

pub async fn node_check_status(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    let online_ids = state.ws.online_node_ids().await;
    if node_id > 0 {
        return ok(json!({ "online": online_ids.contains(&node_id) }));
    }
    ok(json!({ "onlineIds": online_ids }))
}

/// Shape an agent tune status/apply/restore payload for the UI.
/// Current agents report per-key persisted-vs-runtime comparison
/// (`settings`, `applied`, `supported` from a real writability
/// probe, plus `notes`/`partial` for apply/restore outcomes); the
/// panel forwards those verdicts instead of inferring "applied"
/// from conf existence. Agents predating that report only a
/// runtime map: fall back to the old shape but say the state is
/// unverified rather than presenting every key as ok.
fn tune_status_response(
    raw: &Value,
    host_kernel: &str,
    recommended_profile: &str,
    has_relay_rules: bool,
) -> Value {
    let sysctl = raw.get("sysctl").and_then(|v| v.as_object());
    let mut warnings: Vec<String> = raw
        .get("warnings")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let notices: Vec<String> = raw
        .get("notices")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let skipped_keys: Vec<String> = raw
        .get("skippedKeys")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let notes: Vec<String> = raw
        .get("notes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let conf_exists = raw
        .get("confExists")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_snapshot = raw
        .get("hasSnapshot")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // A snapshot without a conf still has something to restore.
    let has_backup = conf_exists || has_snapshot;
    let profile = raw
        .get("profile")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let (settings, applied) = match raw.get("settings").and_then(|v| v.as_array()) {
        Some(items) => {
            let settings: Vec<Value> = items
                .iter()
                .map(|item| {
                    let mut setting = json!({
                        "key": item.get("key").and_then(|v| v.as_str()).unwrap_or(""),
                        "current": item.get("current").and_then(|v| v.as_str()).unwrap_or(""),
                        "target": item.get("target").and_then(|v| v.as_str()).unwrap_or(""),
                        "supported": item.get("supported").and_then(|v| v.as_bool()).unwrap_or(false),
                        "ok": item.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
                    });
                    // Forward inConf only when the agent reported
                    // it: synthesizing false would defeat the
                    // frontend's drift fallback for older agents
                    // whose settings predate the field.
                    if let Some(in_conf) = item.get("inConf").and_then(|v| v.as_bool()) {
                        setting["inConf"] = json!(in_conf);
                    }
                    setting
                })
                .collect();
            let applied = raw
                .get("applied")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (settings, applied)
        }
        None => {
            warnings.push(
                "当前 Agent 版本不报告逐键核对结果，调优状态未经验证；升级 Agent 后可查看每项是否真正生效"
                    .to_string(),
            );
            let mut settings = Vec::new();
            if let Some(map) = sysctl {
                let mut keys: Vec<_> = map.keys().cloned().collect();
                keys.sort();
                for k in keys {
                    let cur = map.get(&k).and_then(|v| v.as_str()).unwrap_or("").to_string();
                    settings.push(json!({
                        "key": k,
                        "current": cur,
                        "target": cur,
                        "supported": true,
                        "ok": false,
                    }));
                }
            }
            (settings, false)
        }
    };
    let congestion = sysctl
        .and_then(|m| m.get("net.ipv4.tcp_congestion_control"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let available = raw
        .get("availableCongestionControls")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let groups = if settings.is_empty() {
        Vec::new()
    } else {
        vec![json!({
            "id": "core",
            "name": "网络、BBR 与 conntrack 参数",
            "desc": "当前内核 sysctl 转发、拥塞控制与连接追踪参数（目标值为持久化配置，运行时不一致会标出）",
            "applied": applied,
            "settings": settings,
        })]
    };
    json!({
        "automatic": raw.get("supported").and_then(|v| v.as_bool()).unwrap_or(true),
        "kernel": host_kernel,
        "congestion": congestion,
        "available": available,
        "hasBackup": has_backup,
        "hasSnapshot": has_snapshot,
        "profile": profile,
        "recommendedProfile": recommended_profile,
        "hasRelayRules": has_relay_rules,
        "groups": groups,
        "warnings": warnings,
        "notices": notices,
        "notes": notes,
        "partial": raw.get("partial").and_then(|v| v.as_bool()).unwrap_or(false),
        "skippedKeys": skipped_keys,
    })
}

pub async fn node_tune(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let action = str_field(&req, &["action"]);
    let (host_kernel, relay_refs): (String, i64) = state
        .db
        .get()
        .ok()
        .map(|conn| {
            let kernel: String = conn
                .query_row(
                    "SELECT host_kernel FROM node WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten()
                .unwrap_or_default();
            let chain_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM chain_tunnel WHERE node_id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let fp_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM forward_port WHERE node_id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            (kernel, chain_cnt + fp_cnt)
        })
        .unwrap_or_default();
    let recommended_profile = "relay";
    let cmd_type = match action.as_str() {
        "auto" | "deep" | "relay" | "exit" => "TuneApply",
        "restore" | "restoreAuto" => "TuneRestore",
        "cancel" => "TuneCancel",
        _ => "TuneStatus",
    };
    match state
        .ws
        .send_command(id, cmd_type, json!({"profile": action}), Duration::from_secs(20))
        .await
    {
        Ok(resp) if resp.success => {
            let raw = resp.data.unwrap_or_else(|| json!({}));
            if raw.get("groups").and_then(|v| v.as_array()).is_some() {
                return ok(raw);
            }
            ok(tune_status_response(
                &raw,
                &host_kernel,
                recommended_profile,
                relay_refs > 0,
            ))
        }
        Ok(resp) => err_msg(resp.message),
        Err(e) => err_msg(e.to_string()),
    }
}

pub async fn node_nftables_test(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    match test_node_nftables(&state, node_id).await {
        Ok(()) => ok(json!({ "ok": true, "message": "Agent nftables 校验通过" })),
        Err(e) => err_msg(format!("nftables 校验失败: {e}")),
    }
}

pub async fn node_nftables_reconcile(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    let sync_res = sync_node_nft_forwards(&state, node_id).await;
    let unblock_res = crate::nft_sync::unblock_open_ports_on_node(&state, node_id).await;
    match (sync_res, unblock_res) {
        (Ok(()), Ok(())) => {
            if let Err(e) = crate::nft_sync::drain_pending_forward_unblocks(&state, node_id).await {
                tracing::warn!(node_id, %e, "reconcile: draining pending forward unblocks failed");
                return err_msg(format!("已下发 nftables 规则，但补发待解封端口失败: {e}"));
            }
            ok(json!({ "ok": true, "message": "已下发 nftables 规则" }))
        }
        (Ok(()), Err(e)) => {
            tracing::warn!(node_id, %e, "reconcile: unblocking desired-open ports failed");
            err_msg(format!("已下发 nftables 规则，但解封活跃端口失败: {e}"))
        }
        (Err(sync_err), Ok(())) => {
            err_msg(format!(
                "下发 nftables 规则失败（已完成活跃端口解封/入队处理）: {sync_err}"
            ))
        }
        (Err(sync_err), Err(unblock_err)) => {
            tracing::warn!(node_id, %unblock_err, "reconcile: queueing desired-open ports after sync failure failed");
            err_msg(format!(
                "下发 nftables 规则失败: {sync_err}；且解封/入队活跃端口失败: {unblock_err}"
            ))
        }
    }
}

pub async fn node_nftables_clear(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    match clear_node_nftables(&state, node_id).await {
        Ok(()) => ok(json!({ "ok": true, "message": "已清理 nftables 规则" })),
        Err(e) => err_msg(format!("清理失败: {e}")),
    }
}

/// Sum per-(node, bucket) traffic samples into each node's current
/// billing cycle. Nodes have different reset days, so the cycle
/// window differs per node: `nodes` carries (node_id, cycle_start_sec,
/// adjust_up, adjust_down, adjust_period) and samples before a node's
/// own cycle start are excluded for that node only. Pure for tests.
fn aggregate_month_traffic(
    nodes: &[(i64, i64, i64, i64, i64)],
    samples: &[(i64, i64, i64, i64)],
) -> serde_json::Map<String, Value> {
    let mut sums: HashMap<i64, (i64, i64)> = HashMap::new();
    let cycle_start: HashMap<i64, i64> =
        nodes.iter().map(|(nid, since, ..)| (*nid, *since)).collect();
    for (nid, bucket, in_bytes, out_bytes) in samples {
        let Some(since) = cycle_start.get(nid) else {
            continue;
        };
        if bucket < since {
            continue;
        }
        let entry = sums.entry(*nid).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(*in_bytes);
        entry.1 = entry.1.saturating_add(*out_bytes);
    }
    let mut map = serde_json::Map::new();
    for (nid, since, adj_up, adj_down, adj_period) in nodes {
        let (adj_up, adj_down) =
            effective_traffic_adjust(*adj_up, *adj_down, *adj_period, *since);
        let (inf, outf) = sums.get(nid).copied().unwrap_or((0, 0));
        let eff_in = inf.saturating_add(adj_down).max(0);
        let eff_out = outf.saturating_add(adj_up).max(0);
        if eff_in > 0 || eff_out > 0 {
            map.insert(nid.to_string(), json!([eff_in, eff_out]));
        }
    }
    map
}

pub async fn node_traffic_month(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let node_rows: Vec<(i64, i64, i64, i64, i64)> = conn
        .prepare(
            "SELECT id, traffic_reset_day, traffic_adjust_up, traffic_adjust_down,
                    COALESCE(traffic_adjust_period, 0) FROM node",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    if node_rows.is_empty() {
        return ok(json!({}));
    }
    // One GROUP BY scan from the earliest cycle start across nodes
    // (idx_node_traffic_sample_node_bucket), instead of one SUM scan
    // per node; per-node windows are applied in Rust above.
    let nodes: Vec<(i64, i64, i64, i64, i64)> = node_rows
        .into_iter()
        .map(|(nid, reset_day, adj_up, adj_down, adj_period)| {
            (nid, billing_cycle_start_sec(reset_day), adj_up, adj_down, adj_period)
        })
        .collect();
    let min_since = nodes.iter().map(|(_, since, ..)| *since).min().unwrap_or(0);
    let samples: Vec<(i64, i64, i64, i64)> = conn
        .prepare(
            "SELECT node_id, bucket, SUM(in_bytes), SUM(out_bytes)
             FROM node_traffic_sample WHERE bucket >= ?1
             GROUP BY node_id, bucket",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map(params![min_since], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    ok(Value::Object(aggregate_month_traffic(&nodes, &samples)))
}

pub async fn node_traffic_history(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    let range = {
        let r = str_field(&req, &["range"]);
        if r.is_empty() { "day".into() } else { r }
    };
    let since_sec = traffic_range_since_sec(&range);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let sql = if node_id > 0 {
        "SELECT bucket, in_bytes, out_bytes FROM node_traffic_sample WHERE node_id = ?1 AND bucket >= ?2 ORDER BY bucket DESC LIMIT 240"
    } else {
        "SELECT bucket, SUM(in_bytes), SUM(out_bytes) FROM node_traffic_sample WHERE bucket >= ?1 GROUP BY bucket ORDER BY bucket DESC LIMIT 240"
    };
    let mut points = Vec::new();
    let mut up_sum = 0i64;
    let mut down_sum = 0i64;
    if let Ok(mut stmt) = conn.prepare(sql) {
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        };
        let rows = if node_id > 0 {
            stmt.query_map(params![node_id, since_sec], mapper)
        } else {
            stmt.query_map(params![since_sec], mapper)
        };
        if let Ok(it) = rows {
            for (b, inf, outf) in it.flatten() {
                up_sum = up_sum.saturating_add(outf);
                down_sum = down_sum.saturating_add(inf);
                points.push(json!({ "time": b.saturating_mul(1000), "up": outf, "down": inf }));
            }
        }
    }
    points.reverse();
    ok(json!({
        "range": range,
        "points": points,
        "up": up_sum,
        "down": down_sum,
        "since": since_sec.saturating_mul(1000),
    }))
}

// ---- Node (agent) upgrade / rollback ----
//
// The panel sends a version string to the agent; the agent builds
// the official GitHub release URL itself and verifies checksums.txt
// before installing (see flyx-agent upgrade module). Nodes flagged
// download_via_panel instead get a panelDownload {token, sha256}
// payload: the panel caches the verified package first and the agent
// pulls it from the panel channel (see agent_cache).

pub(crate) fn normalize_release_version(raw: &str) -> Option<String> {
    crate::agent_cache::normalize_version(raw)
}

/// True when `target` is older than `current` (semver-ish;
/// prerelease < release of the same core, natural rc18 > rc9 ordering).
/// Unparseable current version returns false (unknown, cannot prove downgrade).
pub(crate) fn is_version_downgrade(target: &str, current: &str) -> bool {
    crate::self_upgrade::is_downgrade(current, target)
}

fn parse_github_releases(body: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(items) = body.as_array() else {
        return out;
    };
    for item in items {
        if item.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let Some(tag) = item.get("tag_name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(version) = normalize_release_version(tag) else {
            continue;
        };
        let prerelease = item
            .get("prerelease")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        out.push(json!({
            "version": version,
            "name": item.get("name").and_then(|v| v.as_str()).filter(|n| !n.trim().is_empty()).unwrap_or(tag),
            "publishedAt": item.get("published_at").and_then(|v| v.as_str()).unwrap_or(""),
            "prerelease": prerelease,
            "channel": if prerelease { "dev" } else { "stable" },
        }));
    }
    out
}

type ReleasesCache = std::sync::Mutex<Option<(i64, Vec<Value>)>>;

fn releases_cache() -> &'static ReleasesCache {
    static CACHE: std::sync::OnceLock<ReleasesCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

/// Append one streamed chunk, refusing to grow past `cap` so an
/// oversized response is aborted while reading, not after download.
fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], cap: usize) -> Result<(), ()> {
    if buf.len().saturating_add(chunk.len()) > cap {
        return Err(());
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

async fn fetch_node_releases(state: &AppState) -> Result<Vec<Value>, String> {
    const TTL_MS: i64 = 10 * 60 * 1000;
    let now = Utc::now().timestamp_millis();
    if let Ok(guard) = releases_cache().lock() {
        if let Some((ts, items)) = guard.as_ref() {
            if now - ts < TTL_MS {
                return Ok(items.clone());
            }
        }
    }
    let mut resp = state
        .http
        .get("https://api.github.com/repos/yumaoss/flrx/releases?per_page=30")
        .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .header(header::ACCEPT, "application/vnd.github+json")
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("获取版本列表失败：无法连接 GitHub（{e}）"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "获取版本列表失败：GitHub 返回 HTTP {}（可能触发 API 限流，请稍后再试）",
            resp.status()
        ));
    }
    // Stream with a hard cap instead of `resp.json()`, which would
    // buffer an unbounded (or gzip-inflated) body before parsing.
    const MAX_RELEASES_BYTES: usize = 4 * 1024 * 1024;
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_RELEASES_BYTES as u64)
    {
        return Err("获取版本列表失败：GitHub 响应过大".into());
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("获取版本列表失败：读取 GitHub 响应失败（{e}）"))?
    {
        append_capped(&mut buf, &chunk, MAX_RELEASES_BYTES)
            .map_err(|_| "获取版本列表失败：GitHub 响应过大".to_string())?;
    }
    let body: Value = serde_json::from_slice(&buf)
        .map_err(|e| format!("获取版本列表失败：解析 GitHub Release 信息失败（{e}）"))?;
    let items = parse_github_releases(&body);
    if items.is_empty() {
        return Err("获取版本列表失败：GitHub 上暂无可用发布版本".into());
    }
    if let Ok(mut guard) = releases_cache().lock() {
        *guard = Some((now, items.clone()));
    }
    Ok(items)
}

/// Validate an explicitly requested channel, and its consistency
/// with an explicitly requested version. Empty channel is fine
/// (derived later); an unknown channel is an error instead of
/// silently defaulting, and a prerelease version on the stable
/// channel (or a stable version on dev) is refused rather than
/// quietly ignoring one of the two. Returns the normalized
/// channel when one was explicitly given.
pub(crate) fn validate_channel_version(
    raw_channel: &str,
    version: Option<&str>,
) -> Result<Option<&'static str>, String> {
    let channel = match raw_channel.trim().to_ascii_lowercase().as_str() {
        "" => return Ok(None),
        "dev" | "rc" | "prerelease" | "pre-release" | "beta" => "dev",
        "stable" => "stable",
        other => {
            return Err(format!(
                "发布通道无效: {other}（须为 stable 或 dev）"
            ))
        }
    };
    if let Some(version) = version {
        let prerelease = crate::routes::config::is_prerelease_version(version);
        if prerelease && channel != "dev" {
            return Err(format!(
                "版本 v{version} 是预发布版，与 stable 通道不一致，请改选 dev 通道或稳定版本"
            ));
        }
        if !prerelease && channel != "stable" {
            return Err(format!(
                "版本 v{version} 是稳定版，与 dev 通道不一致，请改选 stable 通道或预发布版本"
            ));
        }
    }
    Ok(Some(channel))
}

/// Channel a version belongs to, by prerelease-ness.
pub(crate) fn channel_for_version(version: &str) -> &'static str {
    if crate::routes::config::is_prerelease_version(version) {
        "dev"
    } else {
        "stable"
    }
}

pub(crate) fn effective_node_release_channel(raw: &str, panel_version: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "dev" | "rc" | "prerelease" | "pre-release" | "beta" => "dev",
        "stable" => "stable",
        _ => {
            if crate::routes::config::is_prerelease_version(panel_version) {
                "dev"
            } else {
                "stable"
            }
        }
    }
}

pub async fn node_releases(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    if let Err(e) = validate_channel_version(&str_field(&req, &["channel"]), None) {
        return err_msg(e);
    }
    let channel = effective_node_release_channel(&str_field(&req, &["channel"]), &state.cfg.version);
    match fetch_node_releases(&state).await {
        Ok(items) => {
            let want_prerelease = channel == "dev";
            let filtered: Vec<Value> = items
                .into_iter()
                .filter(|i| {
                    i.get("prerelease")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                        == want_prerelease
                })
                .collect();
            ok(json!(filtered))
        }
        Err(e) => err_msg(e),
    }
}

async fn broadcast_upgrade_progress(
    state: &AppState,
    node_id: i64,
    stage: &str,
    percent: i64,
    message: &str,
    version: Option<&str>,
) {
    state
        .ws
        .broadcast_to_admins(&flyx_common::protocol::BroadcastMessage {
            id: node_id,
            r#type: "upgrade_progress".to_string(),
            data: json!({
                "message": message,
                "data": { "stage": stage, "percent": percent, "version": version },
            }),
        })
        .await;
}

pub(crate) fn audit_node_action(state: &AppState, auth: &AuthUser, action: &str, detail: String) {
    if let Ok(conn) = state.db.get() {
        record_audit(&conn, auth.user_id, &auth.username, action, "", &detail);
    }
}

/// Resolve the target version: explicit (validated) or the newest
/// release on the requested channel.
async fn resolve_upgrade_version(
    state: &AppState,
    raw: &str,
    channel: &str,
) -> Result<String, String> {
    if !raw.trim().is_empty() {
        let version = normalize_release_version(raw)
            .ok_or_else(|| format!("版本号格式无效: {raw}"))?;
        validate_channel_version(channel, Some(&version))?;
        return Ok(version);
    }
    validate_channel_version(channel, None)?;
    let effective = effective_node_release_channel(channel, &state.cfg.version);
    let want_prerelease = effective == "dev";
    let items = fetch_node_releases(state).await?;
    items
        .iter()
        .find(|i| {
            i.get("prerelease")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                == want_prerelease
        })
        .and_then(|i| i.get("version").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .ok_or_else(|| {
            if want_prerelease {
                "没有可用的 RC 预发布版本".to_string()
            } else {
                "没有可用的稳定发布版本".to_string()
            }
        })
}

/// POST /api/v1/node/agent-cache/status — cached agent release
/// packages on the panel (for download_via_panel nodes).
pub async fn agent_cache_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> ApiResult {
    if auth.role_id != 0 {
        return err_code(403, "仅管理员可查看 agent 缓存");
    }
    let items: Vec<Value> = crate::agent_cache::list_cached(&state)
        .iter()
        .map(|item| item.to_json())
        .collect();
    ok(json!({
        "items": items,
        "dir": crate::agent_cache::cache_dir(&state.cfg).display().to_string(),
    }))
}

/// POST /api/v1/node/agent-cache/refresh {version?, channel?} —
/// download + verify + cache one release package on the panel.
/// Without a version, the newest release on the channel (default
/// stable) is cached.
pub async fn agent_cache_refresh(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if auth.role_id != 0 {
        return err_code(403, "仅管理员可刷新 agent 缓存");
    }
    let channel = str_field(&req, &["channel"]);
    let version = match resolve_upgrade_version(&state, &str_field(&req, &["version"]), &channel).await
    {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    match crate::agent_cache::ensure_cached(&state, &version).await {
        Ok(cached) => {
            audit_node_action(
                &state,
                &auth,
                "node.agent_cache_refreshed",
                format!("version={} size={}", cached.version, cached.size),
            );
            // The refreshed item, plus the full status shape so the
            // UI can re-render the cache list without a second call.
            let mut item = cached.to_json();
            if let Some(obj) = item.as_object_mut() {
                obj.insert(
                    "items".into(),
                    json!(crate::agent_cache::list_cached(&state)
                        .iter()
                        .map(|i| i.to_json())
                        .collect::<Vec<_>>()),
                );
                obj.insert(
                    "dir".into(),
                    json!(crate::agent_cache::cache_dir(&state.cfg)
                        .display()
                        .to_string()),
                );
            }
            ok(item)
        }
        Err(e) => err_msg(e),
    }
}

/// Dispatch one agent upgrade. On a successful dispatch the
/// second return value is the restart-confirmation waiter: the
/// terminal verdict (reconnect reporting the target version, or
/// the confirmation timeout) the upgrade-all batch runner waits
/// on before touching the next node. Single / selected-batch
/// callers drop it and rely on the progress broadcast.
pub(crate) async fn upgrade_one_node(
    state: &AppState,
    auth: &AuthUser,
    id: i64,
    version: &str,
    allow_downgrade: bool,
) -> (
    Value,
    Option<tokio::sync::oneshot::Receiver<crate::ws_hub::AgentRestartVerdict>>,
) {
    let node_row: Option<(Option<String>, bool, bool, String)> = state.db.get().ok().and_then(|conn| {
        conn.query_row(
            "SELECT version, COALESCE(download_via_panel, 0), COALESCE(forward_mode, 'agent') = 'external', COALESCE(host_arch, '') FROM node WHERE id = ?1",
            params![id],
            |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, i64>(2)? != 0, r.get::<_, String>(3)?)),
        )
        .ok()
    });
    let Some((current_version, download_via_panel, is_external, host_arch)) = node_row else {
        return (json!({ "id": id, "success": false, "message": "服务器不存在" }), None);
    };
    if is_external {
        return (json!({ "id": id, "success": false, "message": "外部入口（无 Agent）不支持升级" }), None);
    }
    let needs_v440_migration = current_version
        .as_deref()
        .and_then(normalize_release_version)
        .is_some_and(|cur| {
            is_version_downgrade(&cur, "4.4.0") && !is_version_downgrade(version, "4.4.0")
        });
    // Downgrade needs explicit confirmation; old releases may
    // reintroduce fixed vulnerabilities.
    if let Some(current) = current_version.as_deref().filter(|v| !v.trim().is_empty()) {
        if is_version_downgrade(version, current) && !allow_downgrade {
            return (
                json!({
                    "id": id, "success": false, "version": version,
                    "downgrade": true, "currentVersion": current,
                    "message": format!(
                        "目标版本 v{version} 低于节点当前版本 v{current}，降级需显式确认（allowDowngrade=true）"
                    ),
                }),
                None,
            );
        }
    }
    if !state.ws.is_node_online(id).await {
        return (json!({ "id": id, "success": false, "message": "服务器离线，无法升级" }), None);
    }
    audit_node_action(
        state,
        auth,
        "node.upgrade_requested",
        format!(
            "node_id={id} version={version} allow_downgrade={allow_downgrade} download_via_panel={download_via_panel}"
        ),
    );
    // Panel-channel nodes cannot reach GitHub: cache + verify the
    // package on the panel first, and only then dispatch, with a
    // short-lived download token and the expected package hash.
    let payload = if download_via_panel {
        broadcast_upgrade_progress(state, id, "downloading", 5, "面板正在缓存并校验发布包", Some(version)).await;
        let target_pkg = match host_arch.trim().to_ascii_lowercase().as_str() {
            "aarch64" | "arm64" => crate::agent_cache::RELEASE_PACKAGE_ARM64,
            _ => crate::agent_cache::RELEASE_PACKAGE_AMD64,
        };
        match crate::agent_cache::ensure_cached_package(state, version, target_pkg).await {
            Ok(cached) => {
                let token = crate::agent_cache::issue_download_token(
                    &state.jwt_secret,
                    id,
                    version,
                    crate::agent_cache::TOKEN_TTL_SECS,
                    Utc::now().timestamp(),
                );
                json!({
                    "version": version,
                    "allowDowngrade": allow_downgrade,
                    "panelDownload": { "token": token, "sha256": cached.sha256 },
                })
            }
            Err(e) => {
                let message = format!("面板缓存发布包失败，未下发升级指令: {e}");
                broadcast_upgrade_progress(state, id, "failed", 0, &message, Some(version)).await;
                audit_node_action(
                    state,
                    auth,
                    "node.upgrade_failed",
                    format!("node_id={id} version={version} error={message}"),
                );
                return (json!({ "id": id, "success": false, "version": version, "message": message }), None);
            }
        }
    } else {
        json!({ "version": version, "allowDowngrade": allow_downgrade })
    };
    broadcast_upgrade_progress(state, id, "downloading", 10, "正在下载并校验新版 agent", Some(version)).await;
    // Arm the restart confirmation before dispatch: the agent
    // restarts within a second of answering, and a disconnect /
    // reconnect / eviction landing before registration would
    // otherwise be missed until the confirmation timeout.
    let (waiter, restart_deadline) = state
        .ws
        .clone()
        .expect_agent_restart(id, Some(version.to_string()), current_version.clone(), false)
        .await;
    let res = state
        .ws
        .send_command(id, "AgentUpgrade", payload, Duration::from_secs(300))
        .await;
    match res {
        Ok(resp) if resp.success => {
            state
                .ws
                .clone()
                .rearm_agent_restart(id, restart_deadline)
                .await;
            broadcast_upgrade_progress(state, id, "restarting", 90, &resp.message, Some(version))
                .await;
            audit_node_action(
                state,
                auth,
                "node.upgrade_dispatched",
                format!("node_id={id} version={version}"),
            );
            let mut message = resp.message;
            if needs_v440_migration {
                message.push_str("；如该节点此前未重跑 v4.4.0 安装脚本，升级后请重跑一次安装脚本以更新 systemd unit 与 /etc/flyx-agent、sysctl 调优文件属主（旧 unit 权限过宽，调优持久化写入会被拒绝）");
            }
            (
                json!({
                    "id": id,
                    "success": true,
                    "version": version,
                    "message": message,
                    "migrationRequired": needs_v440_migration,
                    "staged": resp.data.as_ref().and_then(|d| d.get("staged")).and_then(|v| v.as_bool()).unwrap_or(false),
                }),
                Some(waiter),
            )
        }
        Ok(resp) => {
            state.ws.cancel_agent_restart(id, restart_deadline).await;
            broadcast_upgrade_progress(state, id, "failed", 0, &resp.message, Some(version)).await;
            audit_node_action(
                state,
                auth,
                "node.upgrade_failed",
                format!("node_id={id} version={version} error={}", resp.message),
            );
            (json!({ "id": id, "success": false, "version": version, "message": resp.message }), None)
        }
        Err(e) => {
            state.ws.cancel_agent_restart(id, restart_deadline).await;
            let message = format!("升级命令发送失败: {e}");
            broadcast_upgrade_progress(state, id, "failed", 0, &message, Some(version)).await;
            (json!({ "id": id, "success": false, "version": version, "message": message }), None)
        }
    }
}

pub async fn node_upgrade(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if auth.role_id != 0 {
        return err_code(403, "仅管理员可升级节点");
    }
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("服务器ID不能为空");
    }
    let channel = str_field(&req, &["channel"]);
    let version = match resolve_upgrade_version(&state, &str_field(&req, &["version"]), &channel).await {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let allow_downgrade = bool_field(&req, &["allowDowngrade", "confirmDowngrade"], false);
    // Mutual exclusion with the upgrade-all batch (and with a
    // concurrent upgrade of the same node).
    // RAII guard: dropping this handler future mid-dispatch
    // (disconnect/panic) releases the inflight claim.
    let _inflight_guard = match super::upgrade_batch::claim_upgrade_inflight(&state, &[id]).await {
        Ok(guard) => guard,
        Err(e) => return err_msg(e),
    };
    let (result, _waiter) = upgrade_one_node(&state, &auth, id, &version, allow_downgrade).await;
    if result.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
        ok(result)
    } else if result.get("downgrade").and_then(|v| v.as_bool()).unwrap_or(false) {
        // Keep the structured payload so the UI can ask for explicit
        // downgrade confirmation and resend with allowDowngrade=true.
        Json(flyx_common::api::ApiResponse {
            code: -1,
            msg: result
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("降级需显式确认")
                .to_string(),
            ts: Utc::now().timestamp_millis(),
            data: Some(result),
        })
    } else {
        err_msg(
            result
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("升级失败")
                .to_string(),
        )
    }
}

pub async fn node_batch_upgrade(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if auth.role_id != 0 {
        return err_code(403, "仅管理员可升级节点");
    }
    let mut ids = i64_vec_field(&req, "ids");
    ids.retain(|id| *id > 0);
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return err_msg("请选择要升级的服务器");
    }
    if ids.len() > 100 {
        return err_msg("单次批量升级最多 100 台服务器");
    }
    let channel = str_field(&req, &["channel"]);
    let version = match resolve_upgrade_version(&state, &str_field(&req, &["version"]), &channel).await {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    // Bounded-concurrency dispatch (4 at a time): each node
    // downloads/restarts independently and reports its own result.
    // Sequential dispatch of 100 nodes at the 300s per-node timeout
    // could block for hours; unbounded would stampede GitHub and the
    // panel. Results keep request order.
    let allow_downgrade = bool_field(&req, &["allowDowngrade", "confirmDowngrade"], false);
    // Mutual exclusion with the upgrade-all batch (and with a
    // concurrent upgrade of any selected node).
    let _inflight_guard = match super::upgrade_batch::claim_upgrade_inflight(&state, &ids).await {
        Ok(guard) => guard,
        Err(e) => return err_msg(e),
    };
    const BATCH_UPGRADE_CONCURRENCY: usize = 4;
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(BATCH_UPGRADE_CONCURRENCY));
    let mut join = tokio::task::JoinSet::new();
    for (idx, id) in ids.iter().enumerate() {
        let state = state.clone();
        let auth = auth.clone();
        let version = version.clone();
        let semaphore = semaphore.clone();
        let id = *id;
        join.spawn(async move {
            let _permit = semaphore.acquire_owned().await;
            (idx, upgrade_one_node(&state, &auth, id, &version, allow_downgrade).await.0)
        });
    }
    let mut slots: Vec<Option<Value>> = (0..ids.len()).map(|_| None).collect();
    while let Some(joined) = join.join_next().await {
        if let Ok((idx, result)) = joined {
            slots[idx] = Some(result);
        }
    }
    let results: Vec<Value> = slots
        .into_iter()
        .enumerate()
        .map(|(idx, slot)| {
            slot.unwrap_or_else(|| {
                json!({ "id": ids[idx], "success": false, "message": "升级任务异常终止" })
            })
        })
        .collect();
    let success_count = results
        .iter()
        .filter(|r| r.get("success").and_then(|v| v.as_bool()).unwrap_or(false))
        .count();
    ok(json!({
        "version": version,
        "total": results.len(),
        "successCount": success_count,
        "results": results,
    }))
}

pub async fn node_rollback(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if auth.role_id != 0 {
        return err_code(403, "仅管理员可回退节点");
    }
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("服务器ID不能为空");
    }
    if state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT COALESCE(forward_mode, 'agent') = 'external' FROM node WHERE id = ?1",
                params![id],
                |r| r.get::<_, i64>(0),
            )
            .ok()
        })
        .unwrap_or(0)
        != 0
    {
        return err_msg("外部入口（无 Agent）不支持回退");
    }
    if !state.ws.is_node_online(id).await {
        return err_msg("服务器离线，无法回退");
    }
    // Same mutual-exclusion claim as upgrades: a rollback must
    // not race an upgrade-all batch or a single upgrade of this
    // node.
    let _inflight_guard = match super::upgrade_batch::claim_upgrade_inflight(&state, &[id]).await {
        Ok(guard) => guard,
        Err(e) => return err_msg(e),
    };
    let previous_version: Option<String> = state.db.get().ok().and_then(|conn| {
        conn.query_row("SELECT version FROM node WHERE id = ?1", params![id], |r| {
            r.get::<_, Option<String>>(0)
        })
        .ok()
        .flatten()
    });
    audit_node_action(&state, &auth, "node.rollback_requested", format!("node_id={id}"));
    broadcast_upgrade_progress(&state, id, "rollback", 50, "正在回退 agent 版本", None).await;
    let result = match state
        .ws
        .send_command(id, "AgentRollback", json!({}), Duration::from_secs(120))
        .await
    {
        Ok(resp) if resp.success => {
            // Newer agents report the backup version they rolled
            // back to; older ones leave it unknown and any version
            // change after reconnect confirms the rollback.
            let target_version = resp
                .data
                .as_ref()
                .and_then(|d| d.get("version"))
                .and_then(|v| v.as_str())
                .filter(|v| !v.trim().is_empty() && *v != "rollback")
                .map(str::to_string);
            let _ = state
                .ws
                .clone()
                .expect_agent_restart(id, target_version.clone(), previous_version, true)
                .await;
            broadcast_upgrade_progress(
                &state,
                id,
                "restarting",
                90,
                &resp.message,
                target_version.as_deref(),
            )
            .await;
            audit_node_action(&state, &auth, "node.rollback_dispatched", format!("node_id={id}"));
            ok(json!({ "id": id, "success": true, "message": resp.message }))
        }
        Ok(resp) => {
            broadcast_upgrade_progress(&state, id, "failed", 0, &resp.message, None).await;
            err_msg(resp.message)
        }
        Err(e) => {
            let message = format!("回退命令发送失败: {e}");
            broadcast_upgrade_progress(&state, id, "failed", 0, &message, None).await;
            err_msg(message)
        }
    };
    result
}

#[cfg(test)]
mod upgrade_tests {
    use super::*;

    #[test]
    fn uninstall_tune_partial_warning_surfaces_partial_only() {
        // Partial restore with notes: warning carries them.
        let data = json!({
            "partial": true,
            "notes": ["以下 2 个参数无快照记录，已写入内核默认推定值", ""],
        });
        let w = uninstall_tune_partial_warning(Some(&data), "正在卸载 agent").unwrap();
        assert!(w.contains("部分恢复"), "{w}");
        assert!(!w.contains("partial"), "{w}");
        assert!(w.contains("内核默认推定值"), "{w}");
        // Complete restore: no warning.
        let data = json!({ "partial": false, "notes": ["已按快照写回"] });
        assert!(uninstall_tune_partial_warning(Some(&data), "正在卸载 agent").is_none());
        // Older agent without data: message note still surfaces.
        assert!(uninstall_tune_partial_warning(
            None,
            "正在卸载 agent（内核调优为部分恢复，详见调优状态）"
        )
        .is_some());
        assert!(uninstall_tune_partial_warning(None, "正在卸载 agent").is_none());
    }

    #[test]
    fn version_and_release_parsing() {
        assert_eq!(normalize_release_version("v4.1.0").as_deref(), Some("4.1.0"));
        assert_eq!(normalize_release_version("4.1.0-rc.1").as_deref(), Some("4.1.0-rc.1"));
        for bad in ["", "latest", "4.1", "../etc", "4.1.0;id"] {
            assert_eq!(normalize_release_version(bad), None, "{bad}");
        }
        let body = json!([
            { "tag_name": "v4.1.0", "name": "FLYX v4.1.0", "published_at": "2026-12-16T00:00:00Z", "prerelease": false, "draft": false },
            { "tag_name": "v4.2.0-beta.1", "name": "", "published_at": "", "prerelease": true, "draft": false },
            { "tag_name": "v9.9.9", "prerelease": false, "draft": true },
            { "tag_name": "not-a-version", "prerelease": false, "draft": false }
        ]);
        let items = parse_github_releases(&body);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["version"], "4.1.0");
        assert_eq!(items[0]["channel"], "stable");
        assert_eq!(items[1]["channel"], "dev");
        assert_eq!(items[1]["name"], "v4.2.0-beta.1");
    }
    #[test]
    fn releases_body_cap_is_enforced_while_streaming() {
        let mut buf = Vec::new();
        assert!(append_capped(&mut buf, b"1234", 8).is_ok());
        assert!(append_capped(&mut buf, b"5678", 8).is_ok());
        assert_eq!(buf, b"12345678");
        // One byte past the cap is refused and nothing is appended.
        assert!(append_capped(&mut buf, b"9", 8).is_err());
        assert_eq!(buf, b"12345678");
        assert!(append_capped(&mut Vec::new(), b"123456789", 8).is_err());
    }
    #[test]
    fn channel_version_consistency() {
        assert_eq!(validate_channel_version("", Some("4.4.0-rc.1")).unwrap(), None);
        assert_eq!(
            validate_channel_version("rc", Some("4.4.0-rc.1")).unwrap(),
            Some("dev")
        );
        assert_eq!(
            validate_channel_version("stable", Some("4.3.29")).unwrap(),
            Some("stable")
        );
        assert!(validate_channel_version("stable", Some("4.4.0-rc.1")).is_err());
        assert!(validate_channel_version("dev", Some("4.3.29")).is_err());
        assert!(validate_channel_version("nightly", None).is_err());
        assert_eq!(channel_for_version("4.4.0-rc.1"), "dev");
        assert_eq!(channel_for_version("4.3.29"), "stable");
    }

    #[test]
    fn downgrade_detection() {
        assert!(is_version_downgrade("4.0.0", "4.1.0"));
        assert!(is_version_downgrade("4.1.0-rc.1", "4.1.0"));
        assert!(!is_version_downgrade("4.1.0", "4.1.0"));
        assert!(!is_version_downgrade("4.2.0", "v4.1.0"));
        assert!(!is_version_downgrade("4.0.0", ""));
        assert!(!is_version_downgrade("4.0.0", "unknown"));
    }


    #[test]
    fn tune_status_response_forwards_agent_verdicts() {
        // Current agent: drifted key stays not-ok, applied=false,
        // supported=false (read-only /proc) reaches the UI, and
        // apply notes/partial pass through.
        let raw = json!({
            "supported": false,
            "sysctl": {"net.ipv4.tcp_congestion_control": "cubic"},
            "availableCongestionControls": ["cubic"],
            "settings": [
                {"key": "net.core.somaxconn", "current": "4096", "target": "65535",
                 "supported": true, "inConf": true, "ok": false},
                {"key": "net.ipv4.ip_forward", "current": "1", "target": "1",
                 "supported": true, "inConf": true, "ok": true}
            ],
            "applied": false,
            "confExists": true,
            "hasSnapshot": true,
            "profile": "relay",
            "warnings": ["w1"],
            "notices": ["知悉一"],
            "notes": ["n1"],
            "partial": true,
            "skippedKeys": ["net.netfilter.nf_conntrack_max"]
        });
        let out = tune_status_response(&raw, "6.8", "relay", true);
        assert_eq!(out["automatic"], false);
        assert_eq!(out["hasBackup"], true);
        assert_eq!(out["partial"], true);
        assert_eq!(out["notes"][0], "n1");
        assert_eq!(out["notices"][0], "知悉一");
        assert_eq!(out["skippedKeys"][0], "net.netfilter.nf_conntrack_max");
        assert_eq!(out["groups"][0]["settings"][0]["inConf"], true);
        assert_eq!(out["groups"][0]["applied"], false);
        assert_eq!(out["groups"][0]["settings"][0]["ok"], false);
        assert_eq!(out["groups"][0]["settings"][0]["target"], "65535");
        assert_eq!(out["groups"][0]["settings"][1]["ok"], true);

        // Older agent: settings without inConf/notices/skippedKeys
        // must not gain a synthesized inConf=false.
        let raw = json!({
            "supported": true,
            "settings": [
                {"key": "net.core.somaxconn", "current": "4096", "target": "65535",
                 "supported": true, "ok": false}
            ],
            "applied": false,
            "confExists": true,
            "hasSnapshot": true,
            "profile": "relay",
            "warnings": [],
            "notes": [],
            "partial": true
        });
        let out = tune_status_response(&raw, "6.8", "relay", true);
        assert!(out["groups"][0]["settings"][0].get("inConf").is_none());
        assert_eq!(out["notices"].as_array().map(Vec::len), Some(0));
        assert_eq!(out["skippedKeys"].as_array().map(Vec::len), Some(0));

        // Snapshot without conf still offers restore.
        let raw = json!({"sysctl": {}, "settings": [], "confExists": false,
                         "hasSnapshot": true});
        let out = tune_status_response(&raw, "", "relay", false);
        assert_eq!(out["hasBackup"], true);

        // Old agent: no per-key report -> unverified, never all-ok.
        let raw = json!({
            "sysctl": {"net.core.somaxconn": "4096"},
            "confExists": true,
            "warnings": []
        });
        let out = tune_status_response(&raw, "", "relay", false);
        assert_eq!(out["groups"][0]["applied"], false);
        assert_eq!(out["groups"][0]["settings"][0]["ok"], false);
        assert!(out["warnings"][0]
            .as_str()
            .unwrap()
            .contains("未经验证"));
    }

    #[test]
    fn month_traffic_respects_per_node_cycle_and_adjust() {
        // Node 1 cycle starts at 1000, node 2 at 2000.
        let nodes = vec![
            (1, 1000, 0, 0, 0),
            (2, 2000, 50, 30, 2000), // adjust stamped for this cycle
            (3, 1000, 999, 999, 500), // stale adjust: expired
            (4, 1000, 0, 0, 0),      // no samples: omitted
        ];
        let samples = vec![
            (1, 900, 10, 10),   // before node 1 cycle: excluded
            (1, 1000, 100, 200),
            (1, 1500, 1, 2),
            (2, 1500, 1000, 1000), // before node 2 cycle: excluded
            (2, 2000, 10, 20),
            (3, 1000, 5, 6),
            (99, 3000, 7, 7), // unknown node: ignored
        ];
        let map = aggregate_month_traffic(&nodes, &samples);
        assert_eq!(map["1"], json!([101, 202]));
        // in += adjust_down (30), out += adjust_up (50).
        assert_eq!(map["2"], json!([40, 70]));
        assert_eq!(map["3"], json!([5, 6]));
        assert!(!map.contains_key("4"));
        assert!(!map.contains_key("99"));
    }

    #[test]
    fn latency_snapshot_keeps_target_order_and_skips_missing() {
        let mk = |id: i64, name: &str| ProbePoint {
            id,
            name: name.to_string(),
            region: String::new(),
            provider: String::new(),
            country_code: String::new(),
            host: "h.example.com".to_string(),
            port: 80,
            kind: "reference".to_string(),
            node_id: None,
            enabled: true,
            is_default: true,
            inx: 0,
            created_time: 0,
            updated_time: 0,
        };
        let targets = vec![mk(2, "B"), mk(1, "A"), mk(3, "Missing"), mk(4, "")];
        let mut samples = HashMap::new();
        samples.insert("id:1".to_string(), (10.0, 0.0, true, 5000));
        // Legacy name-keyed sample for B; a stale id-keyed one must
        // not shadow the newer legacy row.
        samples.insert("name:B".to_string(), (20.0, 100.0, false, 6000));
        samples.insert("id:2".to_string(), (99.0, 0.0, true, 4000));
        let snap = build_latency_snapshot(&targets, &samples).unwrap();
        assert_eq!(snap["ok"], true);
        assert_eq!(snap["checkedAt"], 6000);
        let points = snap["points"].as_array().unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(points[0]["name"], "B");
        assert_eq!(points[0]["pointId"], 2);
        assert_eq!(points[0]["ok"], false);
        assert_eq!(points[1]["name"], "A");
        assert_eq!(points[1]["latencyMs"], 10.0);
        // No samples at all: no snapshot (field omitted upstream).
        assert!(build_latency_snapshot(&targets, &HashMap::new()).is_none());
        assert!(build_latency_snapshot(&[], &samples).is_none());
    }

    #[test]
    fn latest_latency_samples_picks_newest_per_node_point() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_latency_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT, node_id INTEGER,
                point_id INTEGER, point_name TEXT, latency_ms REAL, loss_pct REAL,
                ok INTEGER, checked_at INTEGER);
             INSERT INTO node_latency_history (node_id, point_id, point_name, latency_ms, loss_pct, ok, checked_at)
             VALUES (1, 7, 'A', 90.0, 0.0, 1, 1000),
                    (1, 7, 'A', 12.0, 0.0, 1, 3000),
                    (1, NULL, 'B', 0.0, 100.0, 0, 2000),
                    (2, 7, 'A', 33.0, 0.0, 1, 1500),
                    (3, 7, 'A', 44.0, 0.0, 1, 4000),
                    -- Renamed point 8: newest sample carries the new
                    -- name; grouping by point_name would split it
                    -- and could surface the stale 99ms bucket.
                    (1, 8, '旧名', 99.0, 0.0, 1, 1000),
                    (1, 8, '新名', 15.0, 0.0, 1, 5000),
                    -- Same-ms tie for point 9: higher id wins.
                    (1, 9, 'C', 50.0, 0.0, 1, 6000),
                    (1, 9, 'C', 20.0, 0.0, 1, 6000);",
        )
        .unwrap();
        let map = latest_latency_samples(&conn, &[1, 2]);
        assert_eq!(map.len(), 2);
        assert_eq!(map[&1]["id:7"], (12.0, 0.0, true, 3000));
        assert_eq!(map[&1]["name:B"], (0.0, 100.0, false, 2000));
        assert_eq!(map[&2]["id:7"].0, 33.0);
        assert_eq!(map[&1]["id:8"], (15.0, 0.0, true, 5000), "renamed point");
        assert_eq!(map[&1]["id:9"].0, 20.0, "same-ms tie by id");
        assert!(latest_latency_samples(&conn, &[]).is_empty());
    }

    #[test]
    fn agent_install_script_installs_canonical_nonroot_unit() {
        // The panel one-click script must install exactly the unit
        // scripts/install-agent.sh installs (embedded verbatim),
        // not a thinner root-form copy.
        assert!(AGENT_UNIT.ends_with('\n'));
        let script = build_agent_install_script(
            "panel.example.com:6365",
            "wss",
            "test-secret",
            "# download block\n",
            "",
            "",
        );
        assert!(script.contains(AGENT_UNIT));
        assert!(script.contains(ROOTD_UNIT));
        for needle in [
            "User=flyx-agent",
            "Group=flyx-agent",
            "SupplementaryGroups=flyx-kernel",
            "AmbientCapabilities=CAP_NET_BIND_SERVICE",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
            "ReadWritePaths=/var/lib/flyx-agent -/run/mita",
            "ReadWritePaths=/var/lib/flyx-agent -/run/mita /proc/sys/net -/etc/sysctl.d/99-zz-flyx-tune.conf -/etc/sysctl.d/99-flyx-tune.conf",
            "chown root:root \"$TUNE_PATH\" \"$LEGACY_TUNE_PATH\"",
            "chmod 644 \"$TUNE_PATH\" \"$LEGACY_TUNE_PATH\"",
            "ReadOnlyPaths=/proc/sys/kernel /proc/sys/fs /proc/sys/vm /proc/sys/net",
            "NoNewPrivileges=yes",
            "Wants=network-pre.target flyx-agent-rootd.service",
            "After=network-pre.target flyx-agent-rootd.service",
            "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes",
            "RestrictNamespaces=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
            // Missing cross-service dirs must not fail namespace setup on
            // node-only / panel-only hosts (`-` prefix makes them ignored).
            "InaccessiblePaths=-/etc/flyx-panel -/var/lib/flyx-panel",
            "SystemCallFilter=@system-service setuid setgid setgroups capset prctl",
            // Tune file renamed to 99-zz- (sorts after
            // 99-sysctl.conf); legacy path stays listed, both
            // `-`-prefixed so a missing file cannot fail startup.

        ] {
            assert!(script.contains(needle), "missing {needle}");
        }
        // Legacy root-form remnants must be gone.
        assert!(!script.contains("ReadWritePaths=/etc/flyx-agent /var/lib/flyx-agent /etc/sysctl.d /proc/sys/net"));
        assert!(!script.contains("ReadWritePaths=/etc/flyx-agent /var/lib/flyx-agent /etc/sysctl.d/99-flyx-tune.conf /proc/sys/net"));
        // (Anchored to line start: LEGACY_TUNE_PATH=... contains
        // the unanchored substring.)
        assert!(!script.contains("\nTUNE_PATH=\"/etc/sysctl.d/99-flyx-tune.conf\""));
        assert!(!script.contains("ensure_system_user flyx-kernel || true"));
    }

    #[test]
    fn agent_install_script_is_valid_bash_syntax() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let script = build_agent_install_script(
            "panel.example.com:6365",
            "wss",
            "test-secret",
            "# download block\n",
            "",
            "",
        );
        let mut child = Command::new("bash")
            .arg("-n")
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn bash -n");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let status = child.wait().unwrap();
        assert!(status.success(), "generated install script has bash syntax errors");
    }

    #[test]
    fn release_version_gate_scripts_match_rust_semantics() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        if Command::new("bash").arg("--version").output().is_err() {
            return;
        }
        let embedded = build_agent_install_script(
            "panel.example.com:6365",
            "wss",
            "test-secret",
            "# download block\n",
            "",
            "",
        );
        let agent = include_str!("../../../../scripts/install-agent.sh");
        let panel = include_str!("../../../../scripts/install-panel.sh");
        let extract = |script: &str| -> String {
            let start = script.find("normalize_release_version() {").unwrap();
            let end = script.find("verify_release_binary_version() {").unwrap();
            script[start..end].to_string()
        };
        let pairs: &[(&str, &str)] = &[
            ("4.4.0-rc59", "4.4.0"),
            ("4.4.0", "4.4.0-rc59"),
            ("4.4.0-rc59", "4.4.0-rc60"),
            ("4.4.0-rc9", "4.4.0-rc10"),
            ("4.4.0-rc10", "4.4.0-rc9"),
            ("4.4.0", "4.4.0"),
            ("4.3.99", "4.4.0"),
            ("4.4.0-rc1", "4.4.0-rc1.1"),
            ("4.4.0-rc1.1", "4.4.0-rc1"),
            ("4.4.0-rc.1", "4.4.0-rc.2"),
            ("4.4.0-alpha", "4.4.0-beta"),
            ("4.4.0-1", "4.4.0-rc"),
            ("4.4.0-rc", "4.4.0-1"),
            ("04.4.0", "4.4.0"),
            ("v4.4.0-rc1", "4.4.0-rc2"),
            ("4.10.0", "4.9.0"),
            ("4.9.0", "4.10.0"),
        ];
        for (name, script) in [("embedded", embedded.as_str()), ("agent", agent), ("panel", panel)] {
            let funcs = extract(script);
            for (target, current) in pairs {
                let expected = crate::self_upgrade::is_downgrade(current, target);
                let out = Command::new("bash")
                    .arg("-c")
                    .arg(format!(
                        "set -euo pipefail\n{funcs}\nif release_version_lt \"$1\" \"$2\"; then echo 1; else echo 0; fi"
                    ))
                    .arg("bash")
                    .arg(target)
                    .arg(current)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "{name}: bash failed for {target} < {current}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let got = String::from_utf8_lossy(&out.stdout).trim() == "1";
                assert_eq!(
                    got, expected,
                    "{name}: release_version_lt {target} {current} = {got}, Rust is_downgrade = {expected}"
                );
            }

            let tmp = std::env::temp_dir().join(format!(
                "flyx-vergate-{}-{}-{}",
                name,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&tmp).unwrap();
            let good = tmp.join("good");
            std::fs::write(&good, "#!/bin/sh\necho 'flyx-panel 4.4.0'\n").unwrap();
            std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o755)).unwrap();
            let bad = tmp.join("bad");
            std::fs::write(&bad, "#!/bin/sh\necho 'flyx-panel garbage'\n").unwrap();
            std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
            let noexec = tmp.join("noexec");
            std::fs::write(&noexec, "#!/bin/sh\necho 'flyx-panel 4.4.0'\n").unwrap();
            std::fs::set_permissions(&noexec, std::fs::Permissions::from_mode(0o644)).unwrap();
            let run_check = |expected: &str, bin: &std::path::Path, allow: bool| {
                let mut cmd = Command::new("bash");
                cmd.arg("-c")
                    .arg(format!(
                        "set -euo pipefail\n{funcs}\nverify_release_version_against_installed \"$1\" \"$2\" flyx-panel"
                    ))
                    .arg("bash")
                    .arg(expected)
                    .arg(bin);
                cmd.env_remove("FLYX_ALLOW_DOWNGRADE");
                if allow {
                    cmd.env("FLYX_ALLOW_DOWNGRADE", "1");
                }
                cmd.output().unwrap()
            };
            // Downgrade detected, including rc -> release and release -> rc.
            let out = run_check("4.4.0-rc59", &good, false);
            assert!(!out.status.success(), "{name}: rc install over release passed");
            assert!(String::from_utf8_lossy(&out.stderr).contains("检测到降级"));
            let out = run_check("4.4.0-rc59", &good, true);
            assert!(out.status.success(), "{name}: explicit allow downgrade failed");
            // Same version and upgrade allowed; fail-closed on unparseable
            // installed binary unless explicitly overridden.
            assert!(run_check("4.4.0", &good, false).status.success());
            assert!(run_check("4.5.0", &good, false).status.success());
            let out = run_check("4.5.0", &bad, false);
            assert!(!out.status.success(), "{name}: unparseable installed version passed");
            assert!(String::from_utf8_lossy(&out.stderr).contains("无法解析"));
            let out = run_check("4.5.0", &bad, true);
            assert!(out.status.success(), "{name}: explicit allow on unparseable failed");
            let out = run_check("4.4.0", &noexec, false);
            assert!(!out.status.success(), "{name}: non-executable installed path passed");
            assert!(String::from_utf8_lossy(&out.stderr).contains("不可执行"));
            assert!(run_check("4.4.0", &noexec, true).status.success());
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn agent_install_script_migrates_legacy_root_with_rollback() {
        let script = build_agent_install_script(
            "panel.example.com:6365",
            "wss",
            "test-secret",
            "# download block\n",
            "",
            "",
        );
        for needle in [
            // Users created mandatorily, before any mutation.
            "if ! ensure_system_user flyx-agent; then",
            "if ! ensure_system_user flyx-kernel; then",
            // Backup of unit/config/binary/tune before replacement.
            "mktemp -d /root/.flyx-agent-install-backup.XXXXXX",
            "HAD_UNIT=0",
            "WAS_ACTIVE=0",
            "trap cleanup_backup EXIT",
            // Rollback restores everything and ownership per form.
            "rollback_install()",
            "chown_tree_excluding_acme root:root \"$DATA_DIR\"",
            "chown_tree_excluding_acme flyx-agent:flyx-agent \"$DATA_DIR\"",
            "chown -h root:flyx-agent \"$CFG_DIR\"",
            "chmod 750 \"$CFG_DIR\"",
            "chown -h root:flyx-agent \"$CFG_DIR/config.json\"",
            "chmod 640 \"$CFG_DIR/config.json\"",
            // ACME store excluded from every recursive chown.
            "find \"$_dir\" \\( -path \"$DATA_DIR/kernels/singbox/acme\" -o -path \"$DATA_DIR/lost+found\" \\) -prune -o -exec chown -h \"$_owner\" {} +",
            // Drop-ins abort before any mutation.
            "/etc/systemd/system/flyx-agent.service.d",
            "检测到 systemd drop-in",
            // Config rewrite warns about local-policy loss.
            "本地策略字段会丢失",
            // Verify checks ambient/permitted/effective caps, NNP=1
            // and the root daemon unit/socket/binary.
            "CapAmb:",
            "CapPrm:",
            "CapEff:",
            "NoNewPrivs:",
            "ROOTD_PATH=\"$HELPER_DIR/flyx-agent-rootd\"",
            "ROOTD_UNIT_PATH=\"/etc/systemd/system/flyx-agent-rootd.service\"",
            "install -d -m 0755 -o root -g root \"$HELPER_DIR\"",
            "chmod 0700 \"$_rootd_tmp\"",
            "ROOTD_OK=1",
            "systemctl restart flyx-agent-rootd",
            "systemctl enable flyx-agent-rootd",
            "已移除旧 setuid helper 文件",
            "trap on_exit EXIT",
            "MIGRATION_STARTED=1",
            // Tune rename: new 99-zz- path is canonical, legacy
            // 99-flyx-tune.conf is backed up and kept as a
            // byte-identical downgrade mirror (managed-key union
            // merge); rollback restores both files.
            "TUNE_PATH=\"/etc/sysctl.d/99-zz-flyx-tune.conf\"",
            "LEGACY_TUNE_PATH=\"/etc/sysctl.d/99-flyx-tune.conf\"",
            "HAD_LEGACY_TUNE=0",
            "cp -a \"$TUNE_PATH\" \"$BACKUP_DIR/99-zz-flyx-tune.conf\"",
            "cp -a \"$LEGACY_TUNE_PATH\" \"$BACKUP_DIR/99-flyx-tune.conf\"",
            "cp -a \"$BACKUP_DIR/99-zz-flyx-tune.conf\" \"$TUNE_PATH\"",
            "cp -a \"$BACKUP_DIR/99-flyx-tune.conf\" \"$LEGACY_TUNE_PATH\"",
            "chown flyx-agent:flyx-agent \"$LEGACY_TUNE_PATH\"",
            "chown root:root \"$LEGACY_TUNE_PATH\"",
            // Tune union/mirror: managed-key grep (comment or
            // unknown-key files do not shadow), both-managed
            // notice, merge to both files byte-identically so
            // the legacy name stays a downgrade mirror; unknown
            // keys dropped with a log line. Non-regular /
            // multiply-hardlinked tune paths refused up front
            // (same-inode pair excepted).
            "tune_has_managed_key()",
            "tune_merge_confs()",
            "legacy_mtime > new_mtime + 2",
            "调优持久化文件受管键冲突",
            "header = legacy_managed ? header_legacy",
            "if (legacy_managed && skipped_legacy",
            "调优持久化文件丢弃非受管键",
            "均含受管键，将按受管键并集合并（冲突按修改时间判胜方",
            "内容一致（降级镜像已同步）",
            "cat \"$_tune_merge_tmp\" > \"$TUNE_PATH\"",
            "cat \"$_tune_merge_tmp\" > \"$LEGACY_TUNE_PATH\"",
            "不是普通文件，请先移除后重试",
            "有多个硬链接，请先移除多余硬链接后重试",
            // Both tune files pre-created and owned by the agent.
            "touch \"$TUNE_PATH\" \"$LEGACY_TUNE_PATH\"",
            "chown root:root \"$TUNE_PATH\" \"$LEGACY_TUNE_PATH\"",
            "chmod 644 \"$TUNE_PATH\" \"$LEGACY_TUNE_PATH\"",
            // Existing same-node config (local policy) preserved.
            "KEEP_CONFIG=0",
            // FW-28: early unit symlink refused; custom
            // data_dir parsed/validated and both units
            // rewritten to it.
            "/etc/systemd/system/flyx-fw-early.service",
            "_custom_data_dir=",
            "使用现有 config.json 的自定义 data_dir",
            // Recheck P2-2: single-segment absolute paths
            // (/data) and +/@/,/=/:/~ characters accepted,
            // system roots still refused, and an existing
            // custom dir holding non-flyx files aborts before
            // any recursive chown/chmod (dedicated dir only).
            "*[!A-Za-z0-9._/+@,=:~-]*",
            // R-06: raw "/" / "//" rejected before trailing-
            // slash normalization can hide them, "/" and
            // ProtectHome-covered /home/* + /root/* on the
            // blacklist, config symlink refused before sed.
            "_raw_data_dir=",
            "不能为 /",
            "/|/etc|/etc/*|/usr|/usr/*|/var|/var/lib|/var/lib/*|/var/log|/var/log/*|/var/cache|/var/cache/*|/var/tmp|/var/tmp/*|/home|/home/*|/root|/root/*|/bin|/sbin|/lib|/lib64|/proc|/sys|/dev|/run|/run/*|/boot|/boot/*|/opt|/opt/*|/tmp|/lost+found|",
            "if [ -L \"$CFG_DIR\" ] || [ -L \"$CFG_DIR/config.json\" ]; then",
            "_foreign_count=0",
            "含非 flyx 文件",
            "不能接管共享目录",
            "请将 data_dir 改为专用目录",
            "kernels|iperf3|upgrade|firewall-state.json|firewall-early.nft|",
            "sed -i \"s|/var/lib/flyx-agent|$DATA_DIR|g\" \"$UNIT_PATH\"",
            "保留现有 config.json",
            // Result verified running as flyx-agent.
            "AGENT_UID=\"$(id -u flyx-agent)\"",
            "VERIFY_OK=0",
            "以 flyx-agent 用户运行",
        ] {
            assert!(script.contains(needle), "missing {needle}");
        }
        assert!(!script.contains("\nrm -f \"$LEGACY_TUNE_PATH\"\ntouch"));
        assert!(!script.contains("chown -R flyx-agent:flyx-agent"));
        assert!(!script.contains("chown -R root:root"));
        assert!(!script.contains("chown flyx-agent:flyx-agent \"$TUNE_PATH\" \"$LEGACY_TUNE_PATH\""));
        assert!(!script.contains("chmod 600 \"$TUNE_PATH\" \"$LEGACY_TUNE_PATH\""));
        // Drop-in check precedes user creation and backup.
        let dropin = script.find("flyx-agent.service.d").unwrap();
        assert!(dropin < script.find("ensure_system_user()").unwrap());
        // Recheck P2-2: the dedicated-dir check runs in the
        // data_dir parse block, before the download block
        // (whose mkdir -p -m 700 touches the data dir) and
        // before any recursive chown; the old two-segment
        // path requirement is gone.
        let foreign = script.find("含非 flyx 文件").unwrap();
        assert!(foreign < script.find("# download block").unwrap());
        assert!(foreign < script.find("chown_tree_excluding_acme flyx-agent").unwrap());
        assert!(!script.contains("/*/*) ;;"), "single-segment data_dir must be allowed");
        // R-06: the config.json symlink refusal precedes the
        // sed that reads data_dir through it (the general
        // symlink loop further down runs too late).
        let cfg_symlink = script
            .find("if [ -L \"$CFG_DIR\" ] || [ -L \"$CFG_DIR/config.json\" ]")
            .unwrap();
        assert!(cfg_symlink < script.find("_raw_data_dir=").unwrap());
        // The embedded script must at least parse as bash
        // (format!-brace escaping mistakes only surface here).
        if let Ok(mut child) = std::process::Command::new("bash")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::Write;
            let _ = child.stdin.take().unwrap().write_all(script.as_bytes());
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "bash -n failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        // Backup precedes the download block, which precedes the
        // migration/rollback trap.
        let backup = script.find("BACKUP_DIR=").unwrap();
        let download = script.find("# download block").unwrap();
        let trap = script.find("trap on_exit EXIT").unwrap();
        assert!(backup < download && download < trap);
    }

    #[test]
    fn agent_install_data_dir_block_rejects_root_home_and_symlink() {
        // R-06 executable coverage: extract the custom
        // data_dir block from BOTH installers (panel
        // one-click script and scripts/install-agent.sh —
        // they must stay byte-identical) and run it in bash
        // against a scratch config dir. "/" / "//" must be
        // rejected outright instead of normalizing into a
        // silent default fallback the kept config disagrees
        // with, /home/* and /root/* are ProtectHome-covered,
        // and a symlinked config.json is refused before sed
        // reads through it.
        let panel_script = build_agent_install_script(
            "panel.example.com:6365",
            "wss",
            "test-secret",
            "# download block\n",
            "",
            "",
        );
        let repo_script = include_str!("../../../../scripts/install-agent.sh");
        let block_of = |script: &str, end_marker: &str| -> String {
            let start = script.find("# Custom data_dir").unwrap();
            let end = start + script[start..].find(end_marker).unwrap();
            script[start..end].to_string()
        };
        let panel_block = block_of(&panel_script, "\n# 99-zz- sorts after");
        let repo_block = block_of(repo_script, "\nUNIT_PATH=");
        assert_eq!(panel_block, repo_block, "data_dir blocks drifted");
        if std::process::Command::new("bash")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        // (label, expect_ok); config built per label below.
        let cases: &[(&str, bool)] = &[
            ("root", false),
            ("double-root", false),
            ("triple-root", false),
            ("home", false),
            ("home-sub", false),
            ("root-home", false),
            ("root-sub", false),
            ("etc-unit-dropin", false),
            ("usr-local-sub", false),
            ("var-lib-sub", false),
            ("relative", false),
            ("symlink-config", false),
            ("empty", true),
            ("missing-field", true),
            ("default-trailing", true),
            ("custom-trailing", true),
        ];
        for (idx, (label, expect_ok)) in cases.iter().enumerate() {
            let cfg_dir = std::env::temp_dir()
                .join(format!("flyx-r06-{}-{idx}", std::process::id()));
            let _ = std::fs::remove_dir_all(&cfg_dir);
            std::fs::create_dir_all(&cfg_dir).unwrap();
            // Sibling of cfg_dir, not under it: "$CFG_DIR"/*
            // is itself blacklisted as a data dir.
            let custom_dir = std::env::temp_dir()
                .join(format!("flyx-r06-custom-{}-{idx}", std::process::id()));
            let _ = std::fs::remove_dir_all(&custom_dir);
            let custom = custom_dir.display().to_string();
            let config = match *label {
                "root" => r#"{"data_dir": "/"}"#.to_string(),
                "double-root" => r#"{"data_dir": "//"}"#.to_string(),
                "triple-root" => r#"{"data_dir": "///"}"#.to_string(),
                "home" => r#"{"data_dir": "/home"}"#.to_string(),
                "home-sub" => r#"{"data_dir": "/home/alice/flyx-agent"}"#.to_string(),
                "root-home" => r#"{"data_dir": "/root"}"#.to_string(),
                "root-sub" => r#"{"data_dir": "/root/flyx-agent"}"#.to_string(),
                "etc-unit-dropin" => {
                    r#"{"data_dir": "/etc/systemd/system/flyx-agent.service.d"}"#.to_string()
                }
                "usr-local-sub" => r#"{"data_dir": "/usr/local/lib/flyx-agent"}"#.to_string(),
                "var-lib-sub" => r#"{"data_dir": "/var/lib/flyx-agent-alt"}"#.to_string(),
                "relative" => r#"{"data_dir": "data/flyx-agent"}"#.to_string(),
                "empty" => r#"{"data_dir": ""}"#.to_string(),
                "missing-field" => r#"{"addr": "panel.example.com:6365"}"#.to_string(),
                "default-trailing" => {
                    r#"{"data_dir": "/var/lib/flyx-agent//"}"#.to_string()
                }
                "custom-trailing" | "symlink-config" => {
                    format!(r#"{{"data_dir": "{custom}//"}}"#)
                }
                other => unreachable!("{other}"),
            };
            if *label == "symlink-config" {
                let real = cfg_dir.join("real.json");
                std::fs::write(&real, &config).unwrap();
                std::os::unix::fs::symlink(&real, cfg_dir.join("config.json")).unwrap();
            } else {
                std::fs::write(cfg_dir.join("config.json"), &config).unwrap();
            }
            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!("{panel_block}\necho \"RESULT:$DATA_DIR\"\n"))
                .env("CFG_DIR", &cfg_dir)
                .env("DATA_DIR", "/var/lib/flyx-agent")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let _ = std::fs::remove_dir_all(&cfg_dir);
            assert_eq!(
                out.status.success(),
                *expect_ok,
                "{label}: stdout={stdout} stderr={stderr}"
            );
            if *expect_ok {
                let want = if *label == "custom-trailing" {
                    custom.as_str()
                } else {
                    "/var/lib/flyx-agent"
                };
                assert!(
                    stdout.contains(&format!("RESULT:{want}")),
                    "{label}: stdout={stdout} stderr={stderr}"
                );
            } else {
                assert!(stderr.contains("拒绝安装"), "{label}: stderr={stderr}");
                assert!(!stdout.contains("RESULT:"), "{label}: stdout={stdout}");
            }
        }
    }

    fn delete_test_state() -> AppState {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: "test-jwt-secret".into(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        AppState::new(cfg, pool, jwt)
    }

    fn insert_delete_test_node(state: &AppState, id: i64, secret: &str, external: bool) {
        let conn = state.db.get().unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, created_time, forward_mode)
             VALUES (?1, 'n', ?2, '192.0.2.1', 0, ?3)",
            params![id, secret, if external { "external" } else { "agent" }],
        )
        .unwrap();
    }

    fn tombstone_count(state: &AppState) -> i64 {
        state
            .db
            .get()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM pending_agent_uninstall", [], |r| {
                r.get(0)
            })
            .unwrap()
    }

    #[tokio::test]
    async fn offline_uninstall_delete_records_tombstone() {
        let state = delete_test_state();
        insert_delete_test_node(&state, 1, "secret-offline-1", false);
        let resp = node_delete(
            State(state.clone()),
            Json(json!({ "id": 1, "uninstall": true })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert_eq!(resp.0.data.unwrap()["uninstall"], "pending");
        // Node row gone, but the promise is backed by a tombstone
        // the reconnecting agent can authenticate against.
        let conn = state.db.get().unwrap();
        let nodes: i64 = conn
            .query_row("SELECT COUNT(*) FROM node WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(nodes, 0);
        let key_id = flyx_common::crypto::ws_auth_key_id("secret-offline-1");
        let found = crate::pending_uninstall::lookup_by_key_id(
            &conn,
            &state.master_key,
            &state.jwt_secret,
            &key_id,
        )
        .expect("tombstone must survive the node-row delete");
        assert_eq!(found.node_id, 1);
        assert_eq!(found.secret, "secret-offline-1");
    }

    #[tokio::test]
    async fn delete_without_uninstall_reports_none_and_clears_stale_tombstone() {
        let state = delete_test_state();
        insert_delete_test_node(&state, 2, "secret-keep-2", false);
        // Stale tombstone from a superseded decision.
        {
            let mut conn = state.db.get().unwrap();
            let prepared = crate::pending_uninstall::prepare(
                &state.master_key,
                2,
                "secret-keep-2",
                "offline",
            )
            .unwrap();
            let tx = conn.transaction().unwrap();
            crate::pending_uninstall::record_in_tx(&tx, 2, &prepared).unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(tombstone_count(&state), 1);
        let resp = node_delete(
            State(state.clone()),
            Json(json!({ "id": 2, "uninstall": false })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        // Not "done": no uninstall was requested or performed.
        assert_eq!(resp.0.data.unwrap()["uninstall"], "none");
        assert_eq!(tombstone_count(&state), 0);
    }

    #[tokio::test]
    async fn batch_delete_pending_only_for_agent_nodes() {
        let state = delete_test_state();
        insert_delete_test_node(&state, 3, "secret-batch-3", false);
        insert_delete_test_node(&state, 4, "secret-ext-4", true);
        let resp = node_batch_delete(
            State(state.clone()),
            Json(json!({ "ids": [3, 4], "uninstall": true })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let data = resp.0.data.unwrap();
        assert_eq!(data["deleted"], 2);
        // External node has no agent: not counted pending.
        assert_eq!(data["pending"], 1);
        assert_eq!(tombstone_count(&state), 1);
    }

    fn seed_tombstone(state: &AppState, id: i64, secret: &str) {
        let mut conn = state.db.get().unwrap();
        let prepared =
            crate::pending_uninstall::prepare(&state.master_key, id, secret, "offline").unwrap();
        let tx = conn.transaction().unwrap();
        crate::pending_uninstall::record_in_tx(&tx, id, &prepared).unwrap();
        tx.commit().unwrap();
    }

    #[tokio::test]
    async fn delete_missing_node_without_uninstall_keeps_tombstone() {
        let state = delete_test_state();
        // Pending uninstall for a node row that is already gone.
        seed_tombstone(&state, 99, "secret-missing-99");
        // Single delete without uninstall: error, tombstone intact
        // (previously reported success and silently cancelled it).
        let resp = node_delete(
            State(state.clone()),
            Json(json!({ "id": 99, "uninstall": false })),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert_eq!(tombstone_count(&state), 1);
        // Batch delete likewise counts it failed, not deleted.
        let resp = node_batch_delete(
            State(state.clone()),
            Json(json!({ "ids": [99], "uninstall": false })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let data = resp.0.data.unwrap();
        assert_eq!(data["deleted"], 0);
        assert_eq!(data["failed"], 1);
        assert_eq!(tombstone_count(&state), 1);
    }

    #[tokio::test]
    async fn rotate_secret_clears_latent_tombstone() {
        let state = delete_test_state();
        insert_delete_test_node(&state, 5, "secret-rotate-5", false);
        seed_tombstone(&state, 5, "secret-rotate-5");
        let resp = node_rotate_secret(
            State(state.clone()),
            Extension(AuthUser {
                user_id: 1,
                username: "admin".into(),
                role_id: 0,
            }),
            Json(json!({ "id": 5 })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        // Old secret no longer matches a live node, but its
        // tombstone is gone: the kept agent is not uninstalled.
        assert_eq!(tombstone_count(&state), 0);
    }

    #[tokio::test]
    async fn switch_to_external_clears_latent_tombstone() {
        let state = delete_test_state();
        insert_delete_test_node(&state, 6, "secret-external-6", false);
        seed_tombstone(&state, 6, "secret-external-6");
        let resp = node_update(
            State(state.clone()),
            Json(json!({
                "id": 6,
                "name": "n",
                "serverIp": "192.0.2.1",
                "forwardMode": "external",
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert_eq!(tombstone_count(&state), 0);
        let mode: String = state
            .db
            .get()
            .unwrap()
            .query_row("SELECT forward_mode FROM node WHERE id = 6", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "external");
    }

    #[tokio::test]
    async fn external_node_update_does_not_create_teardown_tombstone() {
        let state = delete_test_state();
        let id = 990_305;
        insert_delete_test_node(&state, id, "secret-ext-already", true);
        let resp = node_update(
            State(state.clone()),
            Json(json!({
                "id": id,
                "name": "renamed-ext",
                "serverIp": "192.0.2.1",
                "forwardMode": "external",
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let count: i64 = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM pending_agent_teardown WHERE node_id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "external edit must not mint a teardown tombstone");
    }

    #[tokio::test]
    async fn switch_to_external_clears_retained_nft_state() {
        let state = delete_test_state();
        let id = 990_302;
        insert_delete_test_node(&state, id, "secret-external-nft", false);
        crate::nft_sync::seed_retained_node_nft_state_for_test(&state, id);
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "UPDATE node SET nft_error = 'retained sync failure' WHERE id = ?1",
                params![id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO nft_rule_binding
                    (forward_id, node_id, in_port, target_addr, created_time, updated_time)
                 VALUES (1, ?1, 443, '192.0.2.1:443', 0, 0)",
                params![id],
            )
            .unwrap();
        }
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, id),
            (true, true, true, 3)
        );
        let resp = node_update(
            State(state.clone()),
            Json(json!({
                "id": id,
                "name": "n",
                "serverIp": "192.0.2.1",
                "forwardMode": "external",
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        // All four retained tables, the stored error, and the
        // stale bindings are gone with the agent identity.
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, id),
            (false, false, false, 0)
        );
        let conn = state.db.get().unwrap();
        let (mode, nft_error): (String, String) = conn
            .query_row(
                "SELECT forward_mode, nft_error FROM node WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(mode, "external");
        assert_eq!(nft_error, "");
        let bindings: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM nft_rule_binding WHERE node_id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bindings, 0);
    }

    #[tokio::test]
    async fn rotate_secret_clears_retained_nft_state() {
        let state = delete_test_state();
        let id = 990_304;
        insert_delete_test_node(&state, id, "secret-rotate-nft", false);
        crate::nft_sync::seed_retained_node_nft_state_for_test(&state, id);
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "UPDATE node SET nft_error = 'retained sync failure' WHERE id = ?1",
                params![id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO nft_rule_binding
                    (forward_id, node_id, in_port, target_addr, created_time, updated_time)
                 VALUES (1, ?1, 443, '192.0.2.1:443', 0, 0)",
                params![id],
            )
            .unwrap();
        }
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, id),
            (true, true, true, 3)
        );
        let resp = node_rotate_secret(
            State(state.clone()),
            Extension(AuthUser {
                user_id: 1,
                username: "admin".into(),
                role_id: 0,
            }),
            Json(json!({ "id": id })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        // All four retained tables, the stored error, and the
        // stale bindings are gone with the old secret; the
        // secret itself actually rotated.
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, id),
            (false, false, false, 0)
        );
        let conn = state.db.get().unwrap();
        let (secret, nft_error): (String, String) = conn
            .query_row(
                "SELECT secret, nft_error FROM node WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_ne!(secret, "secret-rotate-nft");
        assert_eq!(nft_error, "");
        let bindings: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM nft_rule_binding WHERE node_id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bindings, 0);
    }

    #[tokio::test]
    async fn batch_delete_clears_retained_nft_state() {
        let state = delete_test_state();
        let id = 990_303;
        insert_delete_test_node(&state, id, "secret-batch-nft", false);
        crate::nft_sync::seed_retained_node_nft_state_for_test(&state, id);
        let resp = node_batch_delete(
            State(state.clone()),
            Json(json!({ "ids": [id], "uninstall": false })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert_eq!(resp.0.data.unwrap()["deleted"], 1);
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, id),
            (false, false, false, 0)
        );
    }

    #[tokio::test]
    async fn uninstall_delete_of_missing_node_fails_honestly() {
        let state = delete_test_state();
        let resp = node_delete(
            State(state.clone()),
            Json(json!({ "id": 99, "uninstall": true })),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert_eq!(tombstone_count(&state), 0);
    }

}

#[cfg(test)]
mod node_field_validation_tests {
    use super::{validate_node_fields, validate_port_spec};

    #[test]
    fn port_spec_accepts_lists_and_ranges() {
        for ok in [
            "1",
            "65535",
            "1-65535",
            "80,443,8000-8080",
            " 80 , 443 ",
        ] {
            assert!(validate_port_spec(ok).is_ok(), "should accept {ok:?}");
        }
    }

    #[test]
    fn port_spec_rejects_malformed_or_out_of_range() {
        for bad in [
            "",
            "   ",
            ",",
            "0",
            "65536",
            "70000",
            "abc",
            "80-",
            "-80",
            "80-70",
            "1-2-3",
            "80,abc",
        ] {
            assert!(validate_port_spec(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn node_fields_reject_invalid_values() {
        let base = |host: &str,
                    v4: &str,
                    v6: &str,
                    extra: &str,
                    port: &str,
                    iface: &str,
                    tcp: &str,
                    udp: &str| {
            validate_node_fields(
                "node-1", host, v4, v6, extra, port, iface, tcp, udp,
            )
        };
        assert!(base(
            "203.0.113.10",
            "203.0.113.10",
            "2001:db8::1",
            "198.51.100.0/24, 2001:db8::2",
            "30000-30010",
            "eth0",
            "[::]",
            "0.0.0.0",
        )
        .is_ok());
        assert!(base("edge.example.com", "", "", "", "80,443", "", "", "[::]").is_ok());
        // serverIp must be an IP or hostname, not URL/whitespace/malformed IP.
        for host in ["", "http://1.2.3.4", "1.2.3.4:443", "a b", "999.1.1.1", "bad_host"] {
            assert!(
                base(host, "", "", "", "80", "", "[::]", "[::]").is_err(),
                "should reject serverIp {host:?}"
            );
        }
        assert!(base("203.0.113.10", "999.1.1.1", "", "", "80", "", "[::]", "[::]").is_err());
        assert!(base("203.0.113.10", "", "2001:db8::gg", "", "80", "", "[::]", "[::]").is_err());
        assert!(base("203.0.113.10", "", "", "not-an-ip", "80", "", "[::]", "[::]").is_err());
        assert!(base("203.0.113.10", "", "", "", "not-a-port", "", "[::]", "[::]").is_err());
        assert!(base("203.0.113.10", "", "", "", "80", "eth0 bad", "[::]", "[::]").is_err());
        assert!(base("203.0.113.10", "", "", "", "80", "", "bad-listen", "[::]").is_err());
        assert!(base("203.0.113.10", "", "", "", "80", "", "[::]", "bad-listen").is_err());
        assert!(base("", "", "", "", "80", "", "[::]", "[::]").is_err());
    }
}
