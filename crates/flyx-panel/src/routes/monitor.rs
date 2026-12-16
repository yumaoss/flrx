use crate::db::{get_config_value, set_config_value};
use crate::routes::helpers::{
    bool_field, err_code, err_msg, i64_field, i64_vec_field, ok, ok_empty, post_public_json,
    resolve_public_host_port, str_field, ApiResult,
};
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::Duration;

#[derive(Deserialize)]
pub struct MetricsQuery {
    #[serde(default)]
    pub start: i64,
    #[serde(default)]
    pub end: i64,
}

pub async fn monitor_nodes_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let online_ids = state.ws.online_node_ids().await;
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, name, server_ip, region, region_detected, host_os, host_arch FROM node ORDER BY inx ASC, id ASC",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let list: Vec<Value> = stmt
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            let region: String = r.get(3)?;
            let det: String = r.get(4)?;
            Ok((
                id,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                if region.is_empty() { det } else { region },
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })
        .ok()
        .map(|it| it.flatten().collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .map(|(id, name, ip, region, os, arch)| {
            json!({
                "id": id,
                "name": name,
                "serverIp": ip,
                "region": region,
                "hostOs": os,
                "hostArch": arch,
                "status": if online_ids.contains(&id) { 1 } else { 0 },
            })
        })
        .collect();
    ok(json!(list))
}

pub async fn monitor_node_metrics(
    State(state): State<AppState>,
    Path(tail): Path<String>,
    Query(q): Query<MetricsQuery>,
) -> ApiResult {
    let parts: Vec<&str> = tail.trim_matches('/').split('/').collect();
    let node_id = parts.first().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
    if node_id <= 0 {
        return err_msg("无效服务器ID");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };

    if parts.get(2) == Some(&"latest") {
        let row: Option<Value> = conn
            .query_row(
                "SELECT id, node_id, timestamp, cpu_usage, memory_usage, disk_usage, net_in_bytes, net_out_bytes, net_in_speed, net_out_speed, load1, load5, load15, tcp_conns, udp_conns, uptime
                 FROM node_metric WHERE node_id = ?1 ORDER BY timestamp DESC LIMIT 1",
                params![node_id],
                metric_row_to_json,
            )
            .optional()
            .ok()
            .flatten();
        return ok(row.unwrap_or_else(|| json!({ "nodeId": node_id })));
    }

    let now = Utc::now().timestamp_millis();
    let start = if q.start > 0 { q.start } else { now - 3_600_000 };
    let end = if q.end > 0 { q.end } else { now };
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, node_id, timestamp, cpu_usage, memory_usage, disk_usage, net_in_bytes, net_out_bytes, net_in_speed, net_out_speed, load1, load5, load15, tcp_conns, udp_conns, uptime
         FROM node_metric WHERE node_id = ?1 AND timestamp >= ?2 AND timestamp <= ?3 ORDER BY timestamp DESC LIMIT 500",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let mut items: Vec<Value> = stmt
        .query_map(params![node_id, start, end], metric_row_to_json)
        .ok()
        .map(|it| it.flatten().collect::<Vec<_>>())
        .unwrap_or_default();
    items.reverse();
    ok(json!(items))
}

fn metric_row_to_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let in_bytes: i64 = r.get(6)?;
    let out_bytes: i64 = r.get(7)?;
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "nodeId": r.get::<_, i64>(1)?,
        "timestamp": r.get::<_, i64>(2)?,
        "cpuUsage": r.get::<_, f64>(3)?,
        "memoryUsage": r.get::<_, f64>(4)?,
        "diskUsage": r.get::<_, f64>(5)?,
        "netInBytes": in_bytes,
        "netOutBytes": out_bytes,
        "bytesReceived": in_bytes,
        "bytesTransmitted": out_bytes,
        "netInSpeed": r.get::<_, i64>(8)?,
        "netOutSpeed": r.get::<_, i64>(9)?,
        "load1": r.get::<_, f64>(10)?,
        "load5": r.get::<_, f64>(11)?,
        "load15": r.get::<_, f64>(12)?,
        "tcpConns": r.get::<_, i64>(13)?,
        "udpConns": r.get::<_, i64>(14)?,
        "uptime": r.get::<_, i64>(15)?,
    }))
}

pub async fn monitor_tunnels_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare("SELECT id, name, type, status, traffic_ratio FROM tunnel ORDER BY inx ASC, id ASC")
    else {
        return err_code(-2, "数据库错误");
    };
    let list: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "type": r.get::<_, i32>(2)?,
                "status": r.get::<_, i32>(3)?,
                "trafficRatio": r.get::<_, f64>(4)?,
                "engine": "nft",
            }))
        })
        .ok()
        .map(|it| it.flatten().collect::<Vec<_>>())
        .unwrap_or_default();
    ok(json!(list))
}

pub async fn monitor_tunnels_quality(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT q.tunnel_id, q.entry_to_exit_latency, q.exit_to_bing_latency, q.entry_to_exit_loss, q.exit_to_bing_loss, q.probe_target_host, q.probe_target_port, q.success, q.error_message, q.timestamp
         FROM tunnel_quality q
         INNER JOIN (SELECT tunnel_id, MAX(id) AS max_id FROM tunnel_quality GROUP BY tunnel_id) latest
         ON q.id = latest.max_id",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let list: Vec<Value> = stmt
        .query_map([], tunnel_quality_row_to_json)
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    ok(json!(list))
}

pub async fn monitor_tunnel_metrics(
    State(state): State<AppState>,
    Path(tail): Path<String>,
    Query(q): Query<MetricsQuery>,
) -> ApiResult {
    let parts: Vec<&str> = tail.trim_matches('/').split('/').collect();
    let tid = parts.first().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
    if tid <= 0 {
        return ok(json!([]));
    }
    let now = Utc::now().timestamp_millis();
    let start = if q.start > 0 { q.start } else { now - 3_600_000 };
    let end = if q.end > 0 { q.end } else { now };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };

    if parts.get(1) == Some(&"quality") {
        let Ok(mut stmt) = conn.prepare(
            "SELECT tunnel_id, entry_to_exit_latency, exit_to_bing_latency, entry_to_exit_loss, exit_to_bing_loss, probe_target_host, probe_target_port, success, error_message, timestamp
             FROM tunnel_quality WHERE tunnel_id = ?1 AND timestamp >= ?2 AND timestamp <= ?3 ORDER BY timestamp DESC LIMIT 500",
        ) else {
            return err_code(-2, "数据库错误");
        };
        let mut list: Vec<Value> = stmt
            .query_map(params![tid, start, end], tunnel_quality_row_to_json)
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default();
        list.reverse();
        return ok(json!(list));
    }

    let Ok(mut stmt) = conn.prepare(
        "SELECT id, tunnel_id, node_id, timestamp, bytes_in, bytes_out, connections, errors, avg_latency_ms
         FROM tunnel_metric WHERE tunnel_id = ?1 AND timestamp >= ?2 AND timestamp <= ?3 ORDER BY timestamp DESC LIMIT 500",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let mut list: Vec<Value> = stmt
        .query_map(params![tid, start, end], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "tunnelId": r.get::<_, i64>(1)?,
                "nodeId": r.get::<_, i64>(2)?,
                "timestamp": r.get::<_, i64>(3)?,
                "bytesIn": r.get::<_, i64>(4)?,
                "bytesOut": r.get::<_, i64>(5)?,
                "connections": r.get::<_, i64>(6)?,
                "errors": r.get::<_, i64>(7)?,
                "avgLatencyMs": r.get::<_, f64>(8)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    list.reverse();
    ok(json!(list))
}

fn tunnel_quality_row_to_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "tunnelId": r.get::<_, i64>(0)?,
        "entryToExitLatency": r.get::<_, f64>(1)?,
        "exitToBingLatency": r.get::<_, f64>(2)?,
        "entryToExitLoss": r.get::<_, f64>(3)?,
        "exitToBingLoss": r.get::<_, f64>(4)?,
        "probeTargetHost": r.get::<_, String>(5)?,
        "probeTargetPort": r.get::<_, i64>(6)?,
        "success": r.get::<_, i32>(7)? != 0,
        "errorMessage": r.get::<_, String>(8)?,
        "timestamp": r.get::<_, i64>(9)?,
    }))
}

pub async fn monitor_services_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare("SELECT id, name, type, target, port, interval_sec, timeout_sec, node_id, enabled, created_time, updated_time FROM monitor_service ORDER BY id ASC")
    else {
        return err_code(-2, "数据库错误");
    };
    let list: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "type": r.get::<_, String>(2)?,
                "target": r.get::<_, String>(3)?,
                "port": r.get::<_, i64>(4)?,
                "intervalSec": r.get::<_, i64>(5)?,
                "timeoutSec": r.get::<_, i64>(6)?,
                "nodeId": r.get::<_, i64>(7)?,
                "enabled": r.get::<_, i32>(8)?,
                "createdTime": r.get::<_, i64>(9)?,
                "updatedTime": r.get::<_, i64>(10)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect::<Vec<_>>())
        .unwrap_or_default();
    ok(json!(list))
}

pub async fn monitor_service_create(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let name = str_field(&req, &["name"]);
    let typ = str_field(&req, &["type"]);
    let target = str_field(&req, &["target"]);
    if name.is_empty() || target.is_empty() {
        return err_msg("监控名称和目标不能为空");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let port = i64_field(&req, &["port"], 80).clamp(0, 65535);
    let interval_sec = i64_field(&req, &["intervalSec"], 60).clamp(15, 86_400);
    let timeout_sec = i64_field(&req, &["timeoutSec"], 5).clamp(1, 60);
    let node_id = i64_field(&req, &["nodeId"], 0);
    let enabled = if bool_field(&req, &["enabled"], true) { 1 } else { 0 };
    let eff_typ = if typ.is_empty() { "tcp".into() } else { typ };
    let _ = conn.execute(
        "INSERT INTO monitor_service (name, type, target, port, interval_sec, timeout_sec, node_id, enabled, created_time, updated_time)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
        params![name, eff_typ, target, port, interval_sec, timeout_sec, node_id, enabled, now],
    );
    let id = conn.last_insert_rowid();
    ok(json!({
        "id": id,
        "name": name,
        "type": eff_typ,
        "target": target,
        "port": port,
        "intervalSec": interval_sec,
        "timeoutSec": timeout_sec,
        "nodeId": node_id,
        "enabled": enabled,
        "createdTime": now,
        "updatedTime": now,
    }))
}

pub async fn monitor_service_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let name = str_field(&req, &["name"]);
    let typ = str_field(&req, &["type"]);
    let target = str_field(&req, &["target"]);
    let port = i64_field(&req, &["port"], 80).clamp(0, 65535);
    let interval_sec = i64_field(&req, &["intervalSec"], 60).clamp(15, 86_400);
    let timeout_sec = i64_field(&req, &["timeoutSec"], 5).clamp(1, 60);
    let node_id = i64_field(&req, &["nodeId"], 0);
    let enabled = if bool_field(&req, &["enabled"], true) { 1 } else { 0 };
    let _ = conn.execute(
        "UPDATE monitor_service SET name = ?1, type = ?2, target = ?3, port = ?4, interval_sec = ?5, timeout_sec = ?6, node_id = ?7, enabled = ?8, updated_time = ?9 WHERE id = ?10",
        params![name, typ, target, port, interval_sec, timeout_sec, node_id, enabled, now, id],
    );
    ok(json!({
        "id": id,
        "name": name,
        "type": typ,
        "target": target,
        "port": port,
        "intervalSec": interval_sec,
        "timeoutSec": timeout_sec,
        "nodeId": node_id,
        "enabled": enabled,
        "updatedTime": now,
    }))
}

pub async fn monitor_service_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute("DELETE FROM monitor_result WHERE service_id = ?1", params![id]);
        let _ = conn.execute("DELETE FROM monitor_service WHERE id = ?1", params![id]);
    }
    ok_empty()
}

pub async fn monitor_service_run(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let row: Option<(String, String, i64, i64, i64)> = state
        .db
        .get()
        .ok()
        .and_then(|c| {
            c.query_row(
                "SELECT type, target, port, timeout_sec, node_id FROM monitor_service WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten()
        });
    let Some((typ, target, port, timeout_sec, node_id)) = row else {
        return err_msg("监控任务不存在");
    };
    let res = run_service_check(
        &state,
        id,
        &typ,
        &target,
        port.clamp(0, 65535) as u16,
        timeout_sec.clamp(1, 60) as u64,
        node_id,
    )
    .await;
    ok(res)
}

#[derive(Deserialize)]
pub struct ServiceResultsQuery {
    #[serde(default)]
    pub start: i64,
    #[serde(default)]
    pub end: i64,
    #[serde(default)]
    pub limit: i64,
}

fn split_host_port_target(target: &str, default_port: u16) -> (String, u16) {
    let t = target.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((h, p_str)) = rest.split_once("]:") {
            if let Ok(p) = p_str.trim().parse::<u16>() {
                return (h.trim().to_string(), p);
            }
        }
    }
    if t.matches(':').count() == 1 {
        if let Some((h, p_str)) = t.rsplit_once(':') {
            if let Ok(p) = p_str.trim().parse::<u16>() {
                return (h.trim().to_string(), p);
            }
        }
    }
    (t.to_string(), if default_port == 0 { 80 } else { default_port })
}

pub async fn run_service_check(
    state: &AppState,
    service_id: i64,
    typ: &str,
    target: &str,
    port: u16,
    timeout_sec: u64,
    node_id: i64,
) -> Value {
    let timeout_sec = timeout_sec.clamp(1, 60);
    let now = Utc::now().timestamp_millis();
    let (host_only, eff_port) = split_host_port_target(target, port);
    let (success, latency_ms, err_msg_str) = if node_id > 0 && state.ws.is_node_online(node_id).await {
        match state
            .ws
            .send_command(
                node_id,
                "ServiceMonitorCheck",
                json!({
                    "serviceId": service_id,
                    "type": typ,
                    "target": host_only,
                    "port": eff_port,
                    "timeout": timeout_sec * 1000,
                    "allowPrivate": true,
                }),
                Duration::from_secs(timeout_sec + 5),
            )
            .await
        {
            Ok(r) if r.success => {
                let d = r.data.unwrap_or_else(|| json!({}));
                (
                    d.get("success").and_then(|v| v.as_bool()).unwrap_or(false),
                    d.get("latencyMs").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    d.get("errorMessage").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                )
            }
            Ok(r) => (false, 0.0, r.message),
            Err(e) => (false, 0.0, e.to_string()),
        }
    } else {
        let start = std::time::Instant::now();
        match resolve_public_host_port(&host_only, eff_port).await {
            Ok(addr) => {
                let ok_res = tokio::time::timeout(
                    Duration::from_secs(timeout_sec.max(2)),
                    tokio::net::TcpStream::connect(addr),
                )
                .await;
                let ms = (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                match ok_res {
                    Ok(Ok(_)) => (true, ms, String::new()),
                    Ok(Err(e)) => (false, ms, e.to_string()),
                    Err(_) => (false, ms, "连接超时".into()),
                }
            }
            Err(e) => (false, 0.0, e),
        }
    };

    let mut row_id = 0i64;
    if let Ok(conn) = state.db.get() {
        if conn
            .execute(
                "INSERT INTO monitor_result (service_id, node_id, success, latency_ms, error_message, checked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![service_id, node_id, if success { 1 } else { 0 }, latency_ms, err_msg_str, now],
            )
            .is_ok()
        {
            row_id = conn.last_insert_rowid();
        }
    }

    json!({
        "id": row_id,
        "monitorId": service_id,
        "timestamp": now,
        "success": if success { 1 } else { 0 },
        "latencyMs": latency_ms,
        "statusCode": 0,
        "errorMessage": err_msg_str,
    })
}

pub async fn monitor_services_limits() -> ApiResult {
    ok(json!({
        "checkerScanIntervalSec": 5,
        "workerLimit": 20,
        "minIntervalSec": 15,
        "defaultIntervalSec": 60,
        "minTimeoutSec": 1,
        "defaultTimeoutSec": 5,
        "maxTimeoutSec": 60,
    }))
}

pub async fn monitor_services_latest_results(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT r.id, r.service_id, r.checked_at, r.success, r.latency_ms, r.error_message
         FROM monitor_result r
         INNER JOIN (SELECT service_id, MAX(id) AS max_id FROM monitor_result GROUP BY service_id) latest
         ON r.id = latest.max_id",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let list: Vec<Value> = stmt
        .query_map([], service_result_row_to_json)
        .ok()
        .map(|it| it.flatten().collect::<Vec<_>>())
        .unwrap_or_default();
    ok(json!(list))
}

pub async fn monitor_service_results(
    State(state): State<AppState>,
    Path(tail): Path<String>,
    Query(q): Query<ServiceResultsQuery>,
) -> ApiResult {
    let sid = tail
        .trim_matches('/')
        .split('/')
        .next()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let list: Vec<Value> = if q.start > 0 && q.end > 0 {
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, service_id, checked_at, success, latency_ms, error_message
             FROM monitor_result WHERE service_id = ?1 AND checked_at >= ?2 AND checked_at <= ?3
             ORDER BY checked_at DESC LIMIT 1000",
        ) else {
            return err_code(-2, "数据库错误");
        };
        let mut rows: Vec<Value> = stmt
            .query_map(params![sid, q.start, q.end], service_result_row_to_json)
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default();
        rows.reverse();
        rows
    } else {
        let limit = if q.limit > 0 { q.limit.clamp(1, 1000) } else { 100 };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, service_id, checked_at, success, latency_ms, error_message
             FROM monitor_result WHERE service_id = ?1 ORDER BY id DESC LIMIT ?2",
        ) else {
            return err_code(-2, "数据库错误");
        };
        let mut rows: Vec<Value> = stmt
            .query_map(params![sid, limit], service_result_row_to_json)
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default();
        rows.reverse();
        rows
    };
    ok(json!(list))
}

fn service_result_row_to_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "monitorId": r.get::<_, i64>(1)?,
        "timestamp": r.get::<_, i64>(2)?,
        "success": if r.get::<_, i32>(3)? != 0 { 1 } else { 0 },
        "latencyMs": r.get::<_, f64>(4)?,
        "statusCode": 0,
        "errorMessage": r.get::<_, String>(5)?,
    }))
}

pub async fn node_latency_probe(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    if !ids.is_empty() {
        let mut out = serde_json::Map::new();
        for nid in ids {
            if nid > 0 {
                let snap = probe_single_node_latency(&state, nid).await;
                out.insert(nid.to_string(), snap);
            }
        }
        return ok(Value::Object(out));
    }
    let node_id = i64_field(&req, &["id", "nodeId"], 0);
    let snapshot = probe_single_node_latency(&state, node_id).await;
    ok(snapshot)
}

pub(crate) async fn probe_single_node_latency(state: &AppState, node_id: i64) -> Value {
    let targets = load_latency_targets(state, node_id);
    let mut points = Vec::new();
    let now = Utc::now().timestamp_millis();

    for t in targets {
        let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("target");
        let host = t.get("host").and_then(|v| v.as_str()).unwrap_or("");
        let port = t.get("port").and_then(|v| v.as_u64()).unwrap_or(80) as u16;
        let pinned = t.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false);
        if host.is_empty() {
            continue;
        }
        let res = state
            .ws
            .send_command(
                node_id,
                "TcpPing",
                json!({ "ip": host, "port": port, "count": 3, "timeout": 3000, "allowPrivate": true }),
                Duration::from_secs(12),
            )
            .await;
        let (ok_flag, ms, loss) = match res {
            Ok(r) if r.success => {
                let d = r.data.unwrap_or_else(|| json!({}));
                (
                    d.get("success").and_then(|v| v.as_bool()).unwrap_or(false),
                    d.get("averageTime").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    d.get("packetLoss").and_then(|v| v.as_f64()).unwrap_or(100.0),
                )
            }
            _ => (false, 0.0, 100.0),
        };
        if let Ok(conn) = state.db.get() {
            let _ = conn.execute(
                "INSERT INTO node_latency_history (node_id, point_name, latency_ms, loss_pct, ok, checked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![node_id, name, ms, loss, if ok_flag { 1 } else { 0 }, now],
            );
        }
        points.push(json!({
            "name": name,
            "ok": ok_flag,
            "latencyMs": ms,
            "lossPct": loss,
            "pinned": pinned,
        }));
    }

    let snapshot = json!({
        "ok": !points.is_empty(),
        "checkedAt": now,
        "points": points,
    });
    state.latency_cache.write().await.insert(node_id, snapshot.clone());
    snapshot
}

fn default_latency_pool() -> Vec<Value> {
    vec![
        json!({"name": "Cloudflare", "host": "1.1.1.1", "port": 443, "pinned": true}),
        json!({"name": "Google DNS", "host": "8.8.8.8", "port": 53, "pinned": true}),
    ]
}

fn load_latency_targets(state: &AppState, node_id: i64) -> Vec<Value> {
    configured_latency_targets(state, node_id).unwrap_or_else(default_latency_pool)
}

/// Latency test points the admin actually configured (global pool
/// and/or per-node selection); `None` when nothing is configured, so
/// callers (topology fixed ingress) don't surface the default
/// Cloudflare/Google pool as if it were a chosen 固定入口.
pub(crate) fn configured_latency_targets(state: &AppState, node_id: i64) -> Option<Vec<Value>> {
    let default_pool = default_latency_pool();
    let Ok(conn) = state.db.get() else {
        return None;
    };
    let global_configured: Option<Vec<Value>> = get_config_value(&conn, "latency_targets")
        .and_then(|g| serde_json::from_str::<Vec<Value>>(&g).ok())
        .filter(|arr| !arr.is_empty());
    let global_pool: Vec<Value> = global_configured.clone().unwrap_or(default_pool);

    let node_targets: String = conn
        .query_row("SELECT latency_targets FROM node WHERE id = ?1", params![node_id], |r| r.get(0))
        .unwrap_or_default();
    if !node_targets.trim().is_empty() {
        if let Ok(v) = serde_json::from_str::<Value>(&node_targets) {
            if let Some(arr) = v.get("points").and_then(|x| x.as_array()) {
                let mut resolved = Vec::new();
                for entry in arr {
                    if entry.is_object() {
                        resolved.push(entry.clone());
                    } else if let Some(name) = entry.as_str() {
                        if let Some(found) = global_pool
                            .iter()
                            .find(|g| g.get("name").and_then(|x| x.as_str()) == Some(name))
                        {
                            resolved.push(found.clone());
                        }
                    }
                }
                return Some(resolved);
            }
        }
    }
    global_configured.map(|pool| {
        pool.into_iter()
            .filter(|g| g.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true))
            .collect()
    })
}

pub async fn node_latency_targets(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let mut node_ids = i64_vec_field(&req, "ids");
    if node_ids.is_empty() {
        let single = i64_field(&req, &["id", "nodeId"], 0);
        if single > 0 {
            node_ids.push(single);
        }
    }

    if let Ok(conn) = state.db.get() {
        if !node_ids.is_empty() {
            let stored = if req.get("custom").and_then(|v| v.as_bool()) == Some(false) {
                String::new()
            } else {
                let points = req
                    .get("points")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let pinned = req
                    .get("pinned")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                json!({ "points": points, "pinned": pinned }).to_string()
            };
            for nid in node_ids {
                if nid > 0 {
                    let _ = conn.execute(
                        "UPDATE node SET latency_targets = ?1 WHERE id = ?2",
                        params![stored, nid],
                    );
                }
            }
        } else if let Some(targets) = req.get("targets") {
            let _ = set_config_value(&conn, "latency_targets", &targets.to_string());
        }
    }
    ok_empty()
}

pub async fn node_latency_history(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["id", "nodeId"], 0);
    let hours = i64_field(&req, &["hours"], 24).clamp(1, 168);
    let now = Utc::now().timestamp_millis();
    let since = now - hours * 3_600_000;
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT point_name, latency_ms, loss_pct, ok, checked_at FROM node_latency_history WHERE node_id = ?1 AND checked_at >= ?2 ORDER BY checked_at DESC LIMIT 2000",
    ) else {
        return err_code(-2, "数据库错误");
    };
    struct PointAcc {
        samples: Vec<Value>,
        ok_ms_sum: f64,
        ok_cnt: usize,
        max_ms: f64,
        loss_sum: f64,
        total_cnt: usize,
    }
    let mut order: Vec<String> = Vec::new();
    let mut grouped: std::collections::HashMap<String, PointAcc> = std::collections::HashMap::new();
    let mut raw_rows: Vec<(String, f64, f64, bool, i64)> = stmt
        .query_map(params![node_id, since], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, f64>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, i32>(3)? != 0,
                r.get::<_, i64>(4)?,
            ))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    raw_rows.reverse();
    for (name, lat, loss, ok_flag, ts) in raw_rows {
            let acc = grouped.entry(name.clone()).or_insert_with(|| {
                order.push(name);
                PointAcc {
                    samples: Vec::new(),
                    ok_ms_sum: 0.0,
                    ok_cnt: 0,
                    max_ms: 0.0,
                    loss_sum: 0.0,
                    total_cnt: 0,
                }
            });
            acc.total_cnt += 1;
            acc.loss_sum += loss;
            let ms_val = if ok_flag {
                acc.ok_cnt += 1;
                acc.ok_ms_sum += lat;
                if lat > acc.max_ms {
                    acc.max_ms = lat;
                }
                json!(lat)
            } else {
                Value::Null
            };
            acc.samples.push(json!({ "t": ts, "ms": ms_val, "lossPct": loss }));
    }
    let points: Vec<Value> = order
        .into_iter()
        .filter_map(|name| {
            let acc = grouped.remove(&name)?;
            let avg_ms = if acc.ok_cnt > 0 {
                (acc.ok_ms_sum / acc.ok_cnt as f64 * 100.0).round() / 100.0
            } else {
                0.0
            };
            let loss_pct = if acc.total_cnt > 0 {
                (acc.loss_sum / acc.total_cnt as f64 * 100.0).round() / 100.0
            } else {
                0.0
            };
            Some(json!({
                "name": name,
                "samples": acc.samples,
                "avgMs": avg_ms,
                "maxMs": acc.max_ms,
                "lossPct": loss_pct,
            }))
        })
        .collect();
    ok(json!({ "since": since, "until": now, "points": points }))
}

fn format_node_route_value(raw: &Value, fallback_name: &str, checked_at: i64) -> Value {
    if raw.get("points").and_then(|v| v.as_array()).is_some() {
        return raw.clone();
    }
    let name = raw
        .get("ip")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name);
    let reached = raw.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    let error = raw
        .get("error")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| json!(s));
    let hops: Vec<Value> = raw
        .get("hops")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|h| {
                    let ttl = h.get("ttl").or_else(|| h.get("hop")).and_then(|v| v.as_i64()).unwrap_or(0);
                    let ip_raw = h.get("ip").and_then(|v| v.as_str()).unwrap_or("");
                    let ip = if ip_raw == "*" { "" } else { ip_raw };
                    let mut hop_obj = json!({ "ttl": ttl, "ip": ip });
                    if let Some(rtt) = h.get("rttMs").and_then(|v| v.as_f64()) {
                        hop_obj["rttMs"] = json!(rtt);
                    }
                    if let Some(net) = h.get("net").and_then(|v| v.as_str()) {
                        hop_obj["net"] = json!(net);
                    }
                    hop_obj
                })
                .collect()
        })
        .unwrap_or_default();
    let mut pt = json!({
        "name": name,
        "reached": reached,
        "hops": hops,
    });
    if let Some(r) = raw.get("route").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        pt["route"] = json!(r);
    }
    if let Some(err) = error {
        pt["error"] = err;
    }
    json!({
        "checkedAt": checked_at,
        "points": [pt],
    })
}

pub async fn node_route_get(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["id", "nodeId"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT data, checked_at FROM node_route WHERE node_id = ?1",
            params![node_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    match row.and_then(|(s, ts)| serde_json::from_str::<Value>(&s).ok().map(|v| (v, ts))) {
        Some((v, ts)) => ok(format_node_route_value(&v, "回程探测", ts)),
        None => ok(Value::Null),
    }
}

pub async fn node_route_probe(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["id", "nodeId"], 0);
    let target_ip = {
        let s = str_field(&req, &["ip"]);
        if s.is_empty() { "223.5.5.5".into() } else { s }
    };
    let clean_target = target_ip
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let is_valid_target = !clean_target.is_empty()
        && clean_target.len() <= 253
        && (clean_target.parse::<std::net::IpAddr>().is_ok()
            || (!clean_target.starts_with('-')
                && !clean_target.starts_with('.')
                && clean_target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')));
    if !is_valid_target {
        return err_msg("非法探测目标地址");
    }
    let is_ipv6 = clean_target
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false);
    let resp = state
        .ws
        .send_command(
            node_id,
            "Traceroute",
            json!({ "ip": clean_target, "hops": 24, "ipv6": is_ipv6, "allowPrivate": true }),
            Duration::from_secs(25),
        )
        .await;
    match resp {
        Ok(r) if r.success => {
            let raw = r.data.unwrap_or_else(|| json!({}));
            let now = Utc::now().timestamp_millis();
            let formatted = format_node_route_value(&raw, &target_ip, now);
            if let Ok(conn) = state.db.get() {
                let _ = conn.execute(
                    "INSERT OR REPLACE INTO node_route (node_id, data, checked_at) VALUES (?1, ?2, ?3)",
                    params![node_id, formatted.to_string(), now],
                );
            }
            ok(formatted)
        }
        Ok(r) => err_msg(r.message),
        Err(e) => err_msg(e.to_string()),
    }
}

pub async fn notify_test(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let channel = str_field(&req, &["channel", "type"]);
    let req_token = str_field(&req, &["telegramToken", "botToken"]);
    let (token, token_from_db, chat_id, api_base, webhook) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let (t, from_db) = if req_token.is_empty() {
            let db_tok = get_config_value(&conn, "notify_telegram_bot_token")
                .or_else(|| get_config_value(&conn, "notify_telegram_token"))
                .or_else(|| get_config_value(&conn, "notify_tg_bot_token"))
                .unwrap_or_default();
            (db_tok, true)
        } else {
            (req_token.clone(), false)
        };
        let c = {
            let v = str_field(&req, &["telegramChatId", "chatId"]);
            if v.is_empty() {
                get_config_value(&conn, "notify_telegram_chat_id")
                    .or_else(|| get_config_value(&conn, "notify_tg_chat_id"))
                    .unwrap_or_default()
            } else {
                v
            }
        };
        let base = {
            let v = str_field(&req, &["telegramApiBase"]);
            if from_db || v.is_empty() {
                get_config_value(&conn, "notify_telegram_api_base")
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "https://api.telegram.org".into())
            } else {
                v
            }
        };
        let wh = {
            let v = str_field(&req, &["webhookUrl", "url"]);
            if v.is_empty() {
                get_config_value(&conn, "notify_webhook_url").unwrap_or_default()
            } else {
                v
            }
        };
        (t, from_db, c, base, wh)
    };

    let is_telegram = if channel.eq_ignore_ascii_case("webhook") {
        false
    } else {
        channel.eq_ignore_ascii_case("telegram") || !req_token.is_empty()
    };

    if is_telegram {
        if token.is_empty() || chat_id.is_empty() {
            return err_msg("Telegram Bot Token 和 Chat ID 不能为空");
        }
        let valid_token = token
            .split_once(':')
            .map(|(id, secret)| {
                !id.is_empty()
                    && id.chars().all(|c| c.is_ascii_digit())
                    && !secret.is_empty()
                    && secret
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            })
            .unwrap_or(false);
        if !valid_token {
            return err_msg("Telegram Bot Token 格式无效");
        }
        let clean_base = if api_base.trim().is_empty() {
            "https://api.telegram.org".to_string()
        } else {
            api_base.trim().trim_end_matches('/').to_string()
        };
        if token_from_db && !clean_base.starts_with("https://") {
            return err_msg("使用已保存的 Bot Token 时 Telegram API 地址必须为 HTTPS");
        }
        let api_url = format!("{clean_base}/bot{token}/sendMessage");
        match post_public_json(
            &api_url,
            &json!({ "chat_id": chat_id, "text": "FLYX 通知测试成功" }),
        )
        .await
        {
            Ok(status) if status.is_success() => return ok_empty(),
            Ok(status) => return err_msg(format!("Telegram 返回状态 {status}")),
            Err(e) => return err_msg(format!("Telegram API 请求失败: {e}")),
        }
    }

    if webhook.is_empty() {
        return err_msg("Webhook URL 不能为空");
    }
    match post_public_json(
        &webhook,
        &json!({ "event": "test", "message": "FLYX 通知测试成功", "ts": Utc::now().timestamp_millis() }),
    )
    .await
    {
        Ok(status) if status.is_success() => ok_empty(),
        Ok(status) => err_msg(format!("Webhook 返回状态 {status}")),
        Err(e) => err_msg(format!("Webhook URL 被拒绝或发送失败: {e}")),
    }
}
