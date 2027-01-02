use crate::middleware::AuthUser;
use crate::nft_sync::sync_node_nft_forwards;
use crate::routes::forward::{load_tunnel_hops, rebuild_forward_ports};
use crate::routes::helpers::{
    bool_field, diagnosis_stream_error, err_code, err_msg, f64_field, i64_field, i64_vec_field,
    ndjson_response, ok, ok_empty, str_field, ApiResult, DiagnosisEmitter,
};
use crate::state::AppState;
use axum::{
    extract::{Extension, State},
    Json,
};
use chrono::Utc;
use flyx_common::nft::{parse_multi_target, parse_single_target};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use tokio::time::Duration;

type TunnelExistingRow = (i64, f64, i64, i64, String, String, String, i64, i64);

/// Parse/validate the tri-state intermediate-hop source restriction
/// (0=off escape hatch, 1=auto default, 2=force incl. external
/// previous hop). `None` = field absent (keep/default), `Err` =
/// present but invalid.
/// Normalize/validate tunnel connection IP preference.
pub(crate) fn validate_tunnel_ip_preference(raw: &str) -> Result<String, String> {
    let v = raw.trim().to_ascii_lowercase();
    if matches!(v.as_str(), "" | "v4" | "v6") {
        Ok(v)
    } else {
        Err("隧道连接地址偏好不合法（应为自动 / v4 / v6）".to_string())
    }
}

/// Validate the tunnel quality probe target stored on tunnel rows.
pub(crate) fn validate_tunnel_probe_target(host: &str, port: i64) -> Result<(), String> {
    if !(0..=65535).contains(&port) {
        return Err("隧道探测端口必须在 0-65535 之间".to_string());
    }
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.is_empty() {
        return Ok(());
    }
    if h.len() > 253
        || h.chars().any(|c| c.is_control() || c.is_whitespace())
        || h.contains('/')
        || h.contains('@')
    {
        return Err("隧道探测目标主机不合法".to_string());
    }
    if h.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if h.starts_with('-')
        || h.starts_with('.')
        || !h
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err("隧道探测目标主机不合法（应为 IP 或主机名）".to_string());
    }
    Ok(())
}

fn hop_source_restrict_field(req: &Value) -> Result<Option<i64>, String> {
    if req.get("hopSourceRestrict").is_none() && req.get("hop_source_restrict").is_none() {
        return Ok(None);
    }
    let v = i64_field(req, &["hopSourceRestrict", "hop_source_restrict"], -1);
    if (0..=2).contains(&v) {
        Ok(Some(v))
    } else {
        Err("中间跳源限制不合法（应为 0=关闭 / 1=自动 / 2=强制）".into())
    }
}

pub async fn tunnel_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let mut stmt = match conn.prepare(
        "SELECT id, name, traffic_ratio, type, protocol, flow, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, engine, COALESCE(hop_source_restrict, 1)
         FROM tunnel ORDER BY inx ASC, id ASC",
    ) {
        Ok(s) => s,
        Err(e) => return err_code(-2, e.to_string()),
    };

    let tunnels: Vec<TunnelRowTuple> = stmt
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            let name: String = r.get(1)?;
            let ratio: f64 = r.get(2)?;
            let typ: i32 = r.get(3)?;
            let protocol: String = r.get(4)?;
            let flow: i64 = r.get(5)?;
            let status: i32 = r.get(6)?;
            let in_ip: Option<String> = r.get(7)?;
            let inx: i64 = r.get(8)?;
            let ip_pref: String = r.get(9)?;
            let probe_host: String = r.get(10)?;
            let probe_port: i64 = r.get(11)?;
            let engine: String = r.get(12)?;
            let hop_source_restrict: i64 = r.get(13)?;
            Ok((
                id, name, ratio, typ, protocol, flow, status, in_ip, inx, ip_pref, probe_host,
                probe_port, engine, hop_source_restrict,
            ))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();

    // Batch-load all chain_tunnel + node metadata in a single query instead
    // of issuing 5 SQL queries per tunnel (eliminating 5N+1 overhead).
    type ChainRow = (String, i64, i64, Value, bool, String);
    let mut chains_by_tunnel: HashMap<i64, Vec<ChainRow>> = HashMap::new();
    if let Ok(mut cstmt) = conn.prepare(
        "SELECT ct.tunnel_id, COALESCE(ct.chain_type, '1'), COALESCE(ct.inx, 0), ct.node_id,
                COALESCE(ct.protocol, 'nft'), COALESCE(ct.strategy, 'fifo'), COALESCE(ct.connect_ip, ''),
                n.port, COALESCE(n.forward_mode, 'agent'), COALESCE(n.name, '')
         FROM chain_tunnel ct LEFT JOIN node n ON n.id = ct.node_id
         ORDER BY ct.tunnel_id ASC, COALESCE(ct.inx, 0) ASC, ct.id ASC",
    ) {
        if let Ok(it) = cstmt.query_map([], |r| {
            let tid: i64 = r.get(0)?;
            let chain_type: String = r.get(1)?;
            let c_inx: i64 = r.get(2)?;
            let node_id: i64 = r.get(3)?;
            let protocol: String = r.get(4)?;
            let strategy: String = r.get(5)?;
            let connect_ip: String = r.get(6)?;
            let port_range: String = r.get::<_, Option<String>>(7)?.unwrap_or_else(|| "1-65535".into());
            let forward_mode: String = r.get(8)?;
            let node_name: String = r.get(9)?;
            let item = json!({
                "nodeId": node_id,
                "protocol": protocol,
                "strategy": strategy,
                "connectIp": connect_ip,
                "chainType": chain_type.parse::<i64>().unwrap_or(1),
                "inx": c_inx,
                "portRange": port_range,
            });
            Ok((tid, chain_type, c_inx, node_id, item, forward_mode == "external", node_name))
        }) {
            for (tid, chain_type, c_inx, node_id, item, is_ext, node_name) in it.flatten() {
                chains_by_tunnel
                    .entry(tid)
                    .or_default()
                    .push((chain_type, c_inx, node_id, item, is_ext, node_name));
            }
        }
    }

    let rows: Vec<Value> = tunnels
        .into_iter()
        .map(|t| {
            let chain_rows = chains_by_tunnel.remove(&t.0).unwrap_or_default();
            build_tunnel_json_from_rows(t, chain_rows)
        })
        .collect();

    ok(json!(rows))
}

type TunnelRowTuple = (
    i64,
    String,
    f64,
    i32,
    String,
    i64,
    i32,
    Option<String>,
    i64,
    String,
    String,
    i64,
    String,
    i64,
);

fn build_tunnel_json(conn: &rusqlite::Connection, t: TunnelRowTuple) -> Value {
    let tid = t.0;
    let chain_rows: Vec<(String, i64, i64, Value, bool, String)> = conn
        .prepare(
            "SELECT COALESCE(ct.chain_type, '1'), COALESCE(ct.inx, 0), ct.node_id,
                    COALESCE(ct.protocol, 'nft'), COALESCE(ct.strategy, 'fifo'), COALESCE(ct.connect_ip, ''),
                    n.port, COALESCE(n.forward_mode, 'agent'), COALESCE(n.name, '')
             FROM chain_tunnel ct LEFT JOIN node n ON n.id = ct.node_id
             WHERE ct.tunnel_id = ?1
             ORDER BY COALESCE(ct.inx, 0) ASC, ct.id ASC",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map(params![tid], |r| {
                let chain_type: String = r.get(0)?;
                let c_inx: i64 = r.get(1)?;
                let node_id: i64 = r.get(2)?;
                let protocol: String = r.get(3)?;
                let strategy: String = r.get(4)?;
                let connect_ip: String = r.get(5)?;
                let port_range: String =
                    r.get::<_, Option<String>>(6)?.unwrap_or_else(|| "1-65535".into());
                let forward_mode: String = r.get(7)?;
                let node_name: String = r.get(8)?;
                let item = json!({
                    "nodeId": node_id,
                    "protocol": protocol,
                    "strategy": strategy,
                    "connectIp": connect_ip,
                    "chainType": chain_type.parse::<i64>().unwrap_or(1),
                    "inx": c_inx,
                    "portRange": port_range,
                });
                Ok((chain_type, c_inx, node_id, item, forward_mode == "external", node_name))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    build_tunnel_json_from_rows(t, chain_rows)
}

fn build_tunnel_json_from_rows(
    t: TunnelRowTuple,
    chain_rows: Vec<(String, i64, i64, Value, bool, String)>,
) -> Value {
    let (id, name, ratio, typ, protocol, flow, status, in_ip, inx, ip_pref, probe_host, probe_port, _engine, hop_source_restrict) = t;
    let mut in_nodes: Vec<Value> = Vec::new();
    let mut out_nodes: Vec<Value> = Vec::new();
    let mut chain_grouped: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
    let mut node_meta: HashMap<i64, (bool, String)> = HashMap::new();

    for (chain_type, c_inx, node_id, item, is_ext, node_name) in chain_rows {
        if node_id > 0 {
            node_meta.entry(node_id).or_insert((is_ext, node_name));
        }
        match chain_type.as_str() {
            "1" => in_nodes.push(item),
            "3" => out_nodes.push(item),
            "2" => chain_grouped.entry(c_inx).or_default().push(item),
            _ => {}
        }
    }
    let chain_nodes: Vec<Vec<Value>> = chain_grouped.into_values().collect();

    let entry_node_id = in_nodes
        .first()
        .and_then(|v| v.get("nodeId"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let exit_node_id = out_nodes
        .first()
        .and_then(|v| v.get("nodeId"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let entry_external = node_meta
        .get(&entry_node_id)
        .map(|(ext, _)| *ext)
        .unwrap_or(false);
    let next_hop_id = chain_nodes
        .first()
        .and_then(|g| g.first())
        .and_then(|v| v.get("nodeId"))
        .and_then(|v| v.as_i64())
        .unwrap_or(exit_node_id);
    let next_hop_name = node_meta
        .get(&next_hop_id)
        .map(|(_, n)| n.clone())
        .unwrap_or_default();
    let hop_count = in_nodes.len() + chain_nodes.len() + out_nodes.len();

    json!({
        "id": id,
        "name": name,
        "trafficRatio": ratio,
        "type": typ,
        "protocol": protocol,
        "flow": flow,
        "status": status,
        "inIp": in_ip.unwrap_or_default(),
        "inx": inx,
        "ipPreference": ip_pref,
        "probeTargetHost": probe_host,
        "probeTargetPort": probe_port,
        "hopSourceRestrict": hop_source_restrict,
        "engine": "nft",
        "inNodeId": in_nodes,
        "outNodeId": out_nodes,
        "chainNodes": chain_nodes,
        "entryNodeId": entry_node_id,
        "exitNodeId": exit_node_id,
        "entryExternal": entry_external,
        "nextHopName": next_hop_name,
        "hopCount": hop_count,
    })
}

fn parse_and_validate_tunnel_chain(
    conn: &rusqlite::Connection,
    typ: i64,
    req: &Value,
) -> Result<Vec<(String, i64, i64, String)>, String> {
    let in_nodes: Vec<Value> = req
        .get("inNodeId")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter(|item| i64_field(item, &["nodeId"], 0) > 0)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if in_nodes.len() != 1 {
        return Err("Agent 内核态 (nft) 转发要求选择 1 台入口服务器".into());
    }

    let mut ordered = Vec::new();
    let mut seen_nodes = HashSet::new();

    let entry_nid = i64_field(&in_nodes[0], &["nodeId"], 0);
    let entry_cip = str_field(&in_nodes[0], &["connectIp"]);
    seen_nodes.insert(entry_nid);
    ordered.push(("1".to_string(), entry_nid, 0i64, entry_cip));

    if typ == 2 {
        if let Some(chain_groups) = req.get("chainNodes").and_then(|v| v.as_array()) {
            let mut hop_inx = 1i64;
            for group in chain_groups {
                let valid_items: Vec<Value> = group
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter(|item| i64_field(item, &["nodeId"], 0) > 0)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                if valid_items.is_empty() {
                    continue;
                }
                if valid_items.len() != 1 {
                    return Err("Agent nftables 多跳转发每跳仅支持选择 1 台服务器".into());
                }
                let nid = i64_field(&valid_items[0], &["nodeId"], 0);
                if !seen_nodes.insert(nid) {
                    return Err("多跳隧道中同一台服务器不能重复出现".into());
                }
                let cip = str_field(&valid_items[0], &["connectIp"]);
                ordered.push(("2".to_string(), nid, hop_inx, cip));
                hop_inx += 1;
            }
        }

        let out_nodes: Vec<Value> = req
            .get("outNodeId")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter(|item| i64_field(item, &["nodeId"], 0) > 0)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if out_nodes.len() != 1 {
            return Err("隧道转发模式需要选择 1 台出口服务器".into());
        }
        let exit_nid = i64_field(&out_nodes[0], &["nodeId"], 0);
        if !seen_nodes.insert(exit_nid) {
            return Err("多跳隧道中同一台服务器不能重复出现".into());
        }
        let exit_cip = str_field(&out_nodes[0], &["connectIp"]);
        ordered.push(("3".to_string(), exit_nid, 0i64, exit_cip));
    }

    for (chain_type, nid, _, _) in &ordered {
        let mode: Option<String> = conn
            .query_row(
                "SELECT COALESCE(forward_mode, 'agent') FROM node WHERE id = ?1",
                params![nid],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let Some(mode) = mode else {
            return Err(format!("服务器 ID {nid} 不存在"));
        };
        if mode == "external" {
            if typ == 1 {
                return Err(
                    "外部入口（无 Agent）不能单独创建端口转发，请选择「多跳转发」并将其设为入口服务器"
                        .into(),
                );
            }
            if chain_type != "1" {
                return Err(
                    "外部入口（无 Agent）仅支持作为隧道的入口服务器，中转和出口需要安装 Agent"
                        .into(),
                );
            }
        }
    }

    Ok(ordered)
}

pub async fn tunnel_get(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<TunnelRowTuple> = conn
        .query_row(
            "SELECT id, name, traffic_ratio, type, protocol, flow, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, engine, COALESCE(hop_source_restrict, 1) FROM tunnel WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?)),
        )
        .optional()
        .ok()
        .flatten();
    match row {
        Some(t) => ok(build_tunnel_json(&conn, t)),
        None => err_msg("隧道不存在"),
    }
}

pub async fn tunnel_create(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let name = str_field(&req, &["name"]);
    if name.is_empty() {
        return err_msg("隧道名称不能为空");
    }
    let typ = i64_field(&req, &["type"], 1);
    if typ != 1 && typ != 2 {
        return err_msg("不支持的隧道类型（仅支持 1=端口转发 或 2=多跳隧道转发）");
    }
    let engine = str_field(&req, &["engine"]);
    if !engine.is_empty() && engine != "agent" && engine != "nft" {
        return err_msg("当前仅支持 Agent 内核态 (nftables) 转发引擎");
    }

    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(_) => return err_code(-2, "数据库事务开启失败"),
    };
    let chain = match parse_and_validate_tunnel_chain(&tx, typ, &req) {
        Ok(c) => c,
        Err(e) => return err_msg(e),
    };

    let now = Utc::now().timestamp_millis();
    let inx: i64 = tx
        .query_row("SELECT COALESCE(MAX(inx), -1) + 1 FROM tunnel", [], |r| r.get(0))
        .unwrap_or(0);
    let ratio = f64_field(&req, &["trafficRatio"], 1.0);
    let flow = i64_field(&req, &["flow"], 1);
    let in_ip = str_field(&req, &["inIp"]);
    let ip_pref = match validate_tunnel_ip_preference(&str_field(&req, &["ipPreference"])) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let probe_host = str_field(&req, &["probeTargetHost"]);
    let probe_port = i64_field(&req, &["probeTargetPort"], 0);
    if let Err(e) = validate_tunnel_probe_target(&probe_host, probe_port) {
        return err_msg(e);
    }
    let hop_source_restrict = match hop_source_restrict_field(&req) {
        Ok(v) => v.unwrap_or(1),
        Err(e) => return err_msg(e),
    };

    if let Err(e) = tx.execute(
        "INSERT INTO tunnel (name, traffic_ratio, type, protocol, flow, created_time, updated_time, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, engine, hop_source_restrict)
         VALUES (?1, ?2, ?3, 'nft', ?4, ?5, ?5, 1, ?6, ?7, ?8, ?9, ?10, 'nft', ?11)",
        params![name, ratio, typ, flow, now, in_ip, inx, ip_pref, probe_host, probe_port, hop_source_restrict],
    ) {
        return err_code(-2, format!("创建隧道失败: {e}"));
    }
    let tunnel_id = tx.last_insert_rowid();
    for (chain_type, node_id, hop_inx, connect_ip) in chain {
        if let Err(e) = tx.execute(
            "INSERT INTO chain_tunnel (tunnel_id, chain_type, node_id, protocol, strategy, connect_ip, inx)
             VALUES (?1, ?2, ?3, 'nft', 'fifo', ?4, ?5)",
            params![tunnel_id, chain_type, node_id, connect_ip, hop_inx],
        ) {
            return err_code(-2, format!("保存隧道链路失败: {e}"));
        }
    }
    if tx.commit().is_err() {
        return err_code(-2, "提交隧道创建失败");
    }

    ok(json!({ "id": tunnel_id }))
}

pub async fn tunnel_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    if id <= 0 || name.is_empty() {
        return err_msg("隧道ID和名称不能为空");
    }
    let mut active_ports_to_unblock: Vec<(i64, i64, u16)> = Vec::new();
    let affected_nodes: HashSet<i64> = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let existing: Option<TunnelExistingRow> = tx
            .query_row(
                "SELECT type, traffic_ratio, flow, status, COALESCE(in_ip, ''), COALESCE(ip_preference, ''), COALESCE(probe_target_host, ''), COALESCE(probe_target_port, 0), COALESCE(hop_source_restrict, 1) FROM tunnel WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((cur_type, cur_ratio, cur_flow, cur_status, cur_in_ip, cur_ip_pref, cur_probe_host, cur_probe_port, cur_hop_source_restrict)) = existing else {
            return err_msg("隧道不存在");
        };
        let now = Utc::now().timestamp_millis();
        let ratio = if req.get("trafficRatio").is_some() {
            f64_field(&req, &["trafficRatio"], cur_ratio)
        } else {
            cur_ratio
        };
        let flow = if req.get("flow").is_some() {
            i64_field(&req, &["flow"], cur_flow)
        } else {
            cur_flow
        };
        let status = if req.get("status").is_some() {
            i64_field(&req, &["status"], cur_status)
        } else {
            cur_status
        };
        let in_ip = if req.get("inIp").is_some() {
            str_field(&req, &["inIp"])
        } else {
            cur_in_ip
        };
        let ip_pref = if req.get("ipPreference").is_some() {
            match validate_tunnel_ip_preference(&str_field(&req, &["ipPreference"])) {
                Ok(v) => v,
                Err(e) => return err_msg(e),
            }
        } else {
            cur_ip_pref.clone()
        };
        let ip_pref_changed = ip_pref != cur_ip_pref;
        let probe_host = if req.get("probeTargetHost").is_some() {
            str_field(&req, &["probeTargetHost"])
        } else {
            cur_probe_host
        };
        let probe_port = if req.get("probeTargetPort").is_some() {
            i64_field(&req, &["probeTargetPort"], cur_probe_port)
        } else {
            cur_probe_port
        };
        if let Err(e) = validate_tunnel_probe_target(&probe_host, probe_port) {
            return err_msg(e);
        }
        let hop_source_restrict = match hop_source_restrict_field(&req) {
            Ok(v) => v.unwrap_or(cur_hop_source_restrict),
            Err(e) => return err_msg(e),
        };

        if let Err(e) = tx.execute(
            "UPDATE tunnel SET name = ?1, traffic_ratio = ?2, flow = ?3, status = ?4, in_ip = ?5, ip_preference = ?6, probe_target_host = ?7, probe_target_port = ?8, updated_time = ?9, hop_source_restrict = ?10 WHERE id = ?11",
            params![name, ratio, flow, status, in_ip, ip_pref, probe_host, probe_port, now, hop_source_restrict, id],
        ) {
            return err_code(-2, format!("更新隧道失败: {e}"));
        }

        let mut nodes = HashSet::new();
        if let Ok(mut stmt) = tx.prepare("SELECT node_id FROM chain_tunnel WHERE tunnel_id = ?1") {
            if let Ok(rows) = stmt.query_map(params![id], |r| r.get::<_, i64>(0)) {
                for nid in rows.flatten() {
                    if nid > 0 {
                        nodes.insert(nid);
                    }
                }
            }
        }
        if let Ok(mut stmt) = tx.prepare(
            "SELECT fp.node_id FROM forward_port fp JOIN forward f ON f.id = fp.forward_id WHERE f.tunnel_id = ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![id], |r| r.get::<_, i64>(0)) {
                for nid in rows.flatten() {
                    if nid > 0 {
                        nodes.insert(nid);
                    }
                }
            }
        }

        let restored_quota_fids: Vec<i64> = if status == 1 {
            let quota_fids: Vec<i64> = match tx.prepare(
                "SELECT id FROM forward
                 WHERE tunnel_id = ?1 AND status = 0 AND paused_reason = ?2
                 ORDER BY id ASC",
            ) {
                Ok(mut s) => match s.query_map(
                    params![id, crate::db::FORWARD_PAUSE_QUOTA],
                    |r| r.get::<_, i64>(0),
                ) {
                    Ok(rows) => match rows.collect::<std::result::Result<Vec<_>, _>>() {
                        Ok(v) => v,
                        Err(e) => return err_code(-2, format!("查询配额暂停转发失败: {e}")),
                    },
                    Err(e) => return err_code(-2, format!("查询配额暂停转发失败: {e}")),
                },
                Err(e) => return err_code(-2, format!("查询配额暂停转发失败: {e}")),
            };
            if quota_fids.is_empty() {
                Vec::new()
            } else {
                match crate::nft_sync::restore_quota_paused_forwards_in_tx(&tx, &quota_fids, now) {
                    Ok(v) => v,
                    Err(e) => return err_code(-2, format!("恢复配额暂停转发失败: {e}")),
                }
            }
        } else {
            Vec::new()
        };

        let has_chain_update = req.get("inNodeId").and_then(|v| v.as_array()).is_some()
            || (cur_type == 2
                && (req.get("outNodeId").is_some() || req.get("chainNodes").is_some()));

        if has_chain_update {
            let chain = match parse_and_validate_tunnel_chain(&tx, cur_type, &req) {
                Ok(c) => c,
                Err(e) => return err_msg(e),
            };
            if tx
                .execute("DELETE FROM chain_tunnel WHERE tunnel_id = ?1", params![id])
                .is_err()
            {
                return err_code(-2, "更新隧道链路失败");
            }
            let new_entry_nid = chain.first().map(|(_, nid, _, _)| *nid).unwrap_or(0);
            for (chain_type, node_id, hop_inx, connect_ip) in chain {
                if tx
                    .execute(
                        "INSERT INTO chain_tunnel (tunnel_id, chain_type, node_id, protocol, strategy, connect_ip, inx) VALUES (?1, ?2, ?3, 'nft', 'fifo', ?4, ?5)",
                        params![id, chain_type, node_id, connect_ip, hop_inx],
                    )
                    .is_err()
                {
                    return err_code(-2, "保存隧道链路失败");
                }
                nodes.insert(node_id);
            }

            let fwds: Vec<(i64, i64, String, i32)> = tx
                .prepare(
                    "SELECT f.id, COALESCE(fp.node_id, 0), COALESCE(fp.in_ip, ''), f.status
                     FROM forward f
                     LEFT JOIN forward_port fp ON fp.forward_id = f.id AND fp.hop_index = 0
                     WHERE f.tunnel_id = ?1",
                )
                .ok()
                .and_then(|mut s| {
                    s.query_map(params![id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i32>(3)?,
                        ))
                    })
                    .ok()
                    .map(|it| it.flatten().collect())
                })
                .unwrap_or_default();

            for (fid, old_entry_nid, entry_in_ip, f_status) in fwds {
                let effective_ip = if old_entry_nid == new_entry_nid {
                    entry_in_ip.as_str()
                } else {
                    ""
                };
                let (_, changed_nodes) = match rebuild_forward_ports(&tx, fid, id, 0, effective_ip) {
                    Ok(v) => v,
                    Err(e) => return err_msg(format!("迁移转发端口失败: {e}")),
                };
                for nid in changed_nodes {
                    nodes.insert(nid);
                }
                if f_status == 1 {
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
        } else if ip_pref_changed {
            // Hop connect addresses are baked into forward_port
            // target_addr; rebuild so the new preference takes effect
            // immediately instead of on the next chain edit.
            let fwds: Vec<(i64, String, i32)> = tx
                .prepare(
                    "SELECT f.id, COALESCE(fp.in_ip, ''), f.status
                     FROM forward f
                     LEFT JOIN forward_port fp ON fp.forward_id = f.id AND fp.hop_index = 0
                     WHERE f.tunnel_id = ?1",
                )
                .ok()
                .and_then(|mut s| {
                    s.query_map(params![id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i32>(2)?,
                        ))
                    })
                    .ok()
                    .map(|it| it.flatten().collect())
                })
                .unwrap_or_default();
            for (fid, entry_in_ip, f_status) in fwds {
                let (_, changed_nodes) =
                    match rebuild_forward_ports(&tx, fid, id, 0, &entry_in_ip) {
                        Ok(v) => v,
                        Err(e) => return err_msg(format!("迁移转发端口失败: {e}")),
                    };
                for nid in changed_nodes {
                    nodes.insert(nid);
                }
                if f_status == 1 {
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
        } else if status == 1 && cur_status != 1 {
            // Status-only tunnel re-enable: unblock-or-queue active forwards
            // (policy-blocked pending rows survive drain until now).
            let fids: Vec<i64> = match tx.prepare("SELECT id FROM forward WHERE tunnel_id = ?1 AND status = 1") {
                Ok(mut s) => match s.query_map(params![id], |r| r.get::<_, i64>(0)) {
                    Ok(rows) => match rows.collect::<std::result::Result<Vec<_>, _>>() {
                        Ok(v) => v,
                        Err(e) => return err_code(-2, format!("查询隧道活跃转发失败: {e}")),
                    },
                    Err(e) => return err_code(-2, format!("查询隧道活跃转发失败: {e}")),
                },
                Err(e) => return err_code(-2, format!("查询隧道活跃转发失败: {e}")),
            };
            for fid in fids {
                match crate::routes::forward::load_agent_forward_ports(&tx, fid) {
                    Ok(ports) => {
                        for (nid, port) in ports {
                            active_ports_to_unblock.push((fid, nid, port));
                        }
                    }
                    Err(e) => return err_code(-2, e),
                }
            }
        } else if !restored_quota_fids.is_empty() {
            for fid in restored_quota_fids {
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
        if tx.commit().is_err() {
            return err_code(-2, "提交隧道更新失败");
        }
        nodes
    };

    let mut unblock_errs = Vec::new();
    for (fid, nid, port) in active_ports_to_unblock {
        if let Err(e) = crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
        {
            tracing::warn!(forward_id = fid, node_id = nid, port, error = %e, "tunnel update: unblock failed");
            unblock_errs.push(format!("转发#{fid}/节点#{nid}: {e}"));
        }
    }
    for nid in affected_nodes {
        if state.ws.is_node_online(nid).await {
            let _ = sync_node_nft_forwards(&state, nid).await;
        }
    }
    if !unblock_errs.is_empty() {
        return err_msg(format!(
            "隧道已保存，但端口解封/入队失败: {}",
            unblock_errs.join("; ")
        ));
    }
    ok_empty()
}

pub async fn tunnel_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let fwd_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM forward WHERE tunnel_id = ?1", params![id], |r| r.get(0))
        .unwrap_or(0);
    if fwd_count > 0 {
        return err_msg("该隧道下还有转发规则，请先删除或迁移转发规则");
    }
    let _ = conn.execute("DELETE FROM chain_tunnel WHERE tunnel_id = ?1", params![id]);
    let _ = conn.execute("DELETE FROM user_tunnel WHERE tunnel_id = ?1", params![id]);
    let _ = conn.execute("DELETE FROM tunnel_entry_failover WHERE tunnel_id = ?1", params![id]);
    let _ = conn.execute("DELETE FROM tunnel WHERE id = ?1", params![id]);
    crate::failover::remove_tunnel_lock(id);
    crate::jobs::remove_entry_probe_cache(id);
    ok_empty()
}

pub async fn tunnel_delete_preview(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    ok(build_delete_preview(&conn, id))
}

pub async fn tunnel_batch_delete_preview(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let items: Vec<Value> = ids.iter().map(|&id| build_delete_preview(&conn, id)).collect();
    let total_forwards: i64 = items
        .iter()
        .filter_map(|v| v.get("forwardCount").and_then(|x| x.as_i64()))
        .sum();
    ok(json!({
        "tunnelCount": items.len(),
        "totalForwardCount": total_forwards,
        "items": items,
    }))
}

fn build_delete_preview(conn: &rusqlite::Connection, tunnel_id: i64) -> Value {
    let tname: String = conn
        .query_row("SELECT name FROM tunnel WHERE id = ?1", params![tunnel_id], |r| r.get(0))
        .unwrap_or_default();
    let fcount: i64 = conn
        .query_row("SELECT COUNT(*) FROM forward WHERE tunnel_id = ?1", params![tunnel_id], |r| r.get(0))
        .unwrap_or(0);
    let samples: Vec<Value> = conn
        .prepare(
            "SELECT f.id, f.name, f.user_id, f.user_name, COALESCE(fp.port, 0)
             FROM forward f LEFT JOIN forward_port fp ON fp.forward_id = f.id AND fp.hop_index = 0
             WHERE f.tunnel_id = ?1 LIMIT 5",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map(params![tunnel_id], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "userId": r.get::<_, i64>(2)?,
                    "userName": r.get::<_, String>(3)?,
                    "inPort": r.get::<_, i64>(4)?,
                }))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    json!({
        "tunnelId": tunnel_id,
        "tunnelName": tname,
        "forwardCount": fcount,
        "sampleForwards": samples,
    })
}

pub async fn tunnel_delete_with_forwards(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let action = str_field(&req, &["action"]);
    let target_id = i64_field(&req, &["targetTunnelId"], 0);
    let (deleted_forwards, migrated, port_adjusted, affected_nodes, active_ports_to_unblock) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let mut deleted_forwards = 0i64;
        let mut migrated = 0i64;
        let mut port_adjusted = 0i64;
        let mut nodes = HashSet::new();
        let mut active_ports_to_unblock: Vec<(i64, i64, u16)> = Vec::new();

        if let Ok(mut s) = tx.prepare("SELECT node_id FROM chain_tunnel WHERE tunnel_id = ?1") {
            if let Ok(rows) = s.query_map(params![id], |r| r.get::<_, i64>(0)) {
                for nid in rows.flatten() {
                    if nid > 0 {
                        nodes.insert(nid);
                    }
                }
            }
        }
        if let Ok(mut s) = tx.prepare(
            "SELECT fp.node_id FROM forward_port fp JOIN forward f ON f.id = fp.forward_id WHERE f.tunnel_id = ?1",
        ) {
            if let Ok(rows) = s.query_map(params![id], |r| r.get::<_, i64>(0)) {
                for nid in rows.flatten() {
                    if nid > 0 {
                        nodes.insert(nid);
                    }
                }
            }
        }

        if action == "replace" {
            if target_id <= 0 || target_id == id {
                return err_msg("请选择有效的目标隧道");
            }
            if load_tunnel_hops(&tx, target_id).is_empty() {
                return err_msg("目标隧道不存在或缺少入口节点");
            }

            let fwds: Vec<(i64, i64, i64, String, i32)> = tx
                .prepare(
                    "SELECT f.id, COALESCE(fp.node_id, 0), COALESCE(fp.port, 0), COALESCE(fp.in_ip, ''), f.status
                     FROM forward f LEFT JOIN forward_port fp ON fp.forward_id = f.id AND fp.hop_index = 0
                     WHERE f.tunnel_id = ?1",
                )
                .ok()
                .and_then(|mut s| {
                    s.query_map(params![id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i32>(4)?,
                        ))
                    })
                    .ok()
                    .map(|it| it.flatten().collect())
                })
                .unwrap_or_default();
            let target_entry_nid = load_tunnel_hops(&tx, target_id).first().map(|h| h.node_id).unwrap_or(0);

            let now = Utc::now().timestamp_millis();
            for (fid, old_entry_nid, cur_port, in_ip, f_status) in fwds {
                if tx
                    .execute(
                        "UPDATE forward SET tunnel_id = ?1, updated_time = ?2 WHERE id = ?3",
                        params![target_id, now, fid],
                    )
                    .is_err()
                {
                    return err_code(-2, "迁移转发规则失败");
                }
                let eff_ip = if old_entry_nid == target_entry_nid { in_ip.as_str() } else { "" };
                let (new_port, changed_nodes) = match rebuild_forward_ports(&tx, fid, target_id, cur_port, eff_ip)
                    .or_else(|_| rebuild_forward_ports(&tx, fid, target_id, 0, eff_ip))
                {
                    Ok(v) => v,
                    Err(e) => return err_msg(format!("迁移转发端口失败: {e}")),
                };
                if new_port as i64 != cur_port {
                    port_adjusted += 1;
                }
                for nid in changed_nodes {
                    nodes.insert(nid);
                }
                let restored = match crate::nft_sync::restore_quota_paused_forwards_in_tx(&tx, &[fid], now) {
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
                migrated += 1;
            }
        } else {
            let fids: Vec<i64> = tx
                .prepare("SELECT id FROM forward WHERE tunnel_id = ?1")
                .ok()
                .and_then(|mut s| s.query_map(params![id], |r| r.get(0)).ok().map(|it| it.flatten().collect()))
                .unwrap_or_default();
            for fid in fids {
                let _ = tx.execute("DELETE FROM node_inbound_relay WHERE forward_id = ?1", params![fid]);
                let _ = tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![fid]);
                let _ = tx.execute("DELETE FROM nft_rule_binding WHERE forward_id = ?1", params![fid]);
                let _ = tx.execute("DELETE FROM forward_unblock_pending WHERE forward_id = ?1", params![fid]);
                let _ = tx.execute("DELETE FROM nft_counter_state WHERE forward_id = ?1", params![fid]);
                let _ = tx.execute("DELETE FROM forward WHERE id = ?1", params![fid]);
                deleted_forwards += 1;
            }
        }
        let _ = tx.execute("DELETE FROM chain_tunnel WHERE tunnel_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM user_tunnel WHERE tunnel_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM tunnel_entry_failover WHERE tunnel_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM tunnel WHERE id = ?1", params![id]);
        if tx.commit().is_err() {
            return err_code(-2, "提交隧道删除失败");
        }
        (deleted_forwards, migrated, port_adjusted, nodes, active_ports_to_unblock)
    };
    crate::failover::remove_tunnel_lock(id);
    crate::jobs::remove_entry_probe_cache(id);

    let mut unblock_errs = Vec::new();
    for (fid, nid, port) in active_ports_to_unblock {
        if let Err(e) = crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
        {
            tracing::warn!(forward_id = fid, node_id = nid, port, error = %e, "tunnel delete replace: unblock failed");
            unblock_errs.push(format!("转发#{fid}/节点#{nid}: {e}"));
        }
    }
    for nid in affected_nodes {
        if state.ws.is_node_online(nid).await {
            let _ = sync_node_nft_forwards(&state, nid).await;
        }
    }
    if !unblock_errs.is_empty() {
        return err_msg(format!(
            "隧道操作已保存，但端口解封/入队失败: {}",
            unblock_errs.join("; ")
        ));
    }

    ok(json!({
        "forwardCount": deleted_forwards + migrated,
        "migratedCount": migrated,
        "deletedForwardCount": deleted_forwards,
        "portAdjustedCount": port_adjusted,
    }))
}

pub async fn tunnel_batch_delete(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let mut success_count = 0;
    let mut fail_count = 0;
    for id in ids {
        if let Ok(conn) = state.db.get() {
            let fcount: i64 = conn
                .query_row("SELECT COUNT(*) FROM forward WHERE tunnel_id = ?1", params![id], |r| r.get(0))
                .unwrap_or(0);
            if fcount > 0 {
                fail_count += 1;
                continue;
            }
            let _ = conn.execute("DELETE FROM chain_tunnel WHERE tunnel_id = ?1", params![id]);
            let _ = conn.execute("DELETE FROM user_tunnel WHERE tunnel_id = ?1", params![id]);
            let _ = conn.execute("DELETE FROM tunnel_entry_failover WHERE tunnel_id = ?1", params![id]);
            let _ = conn.execute("DELETE FROM tunnel WHERE id = ?1", params![id]);
            crate::failover::remove_tunnel_lock(id);
            crate::jobs::remove_entry_probe_cache(id);
            success_count += 1;
        }
    }
    ok(json!({ "successCount": success_count, "failCount": fail_count }))
}

pub async fn tunnel_batch_delete_with_forwards(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let action = str_field(&req, &["action"]);
    let target_id = i64_field(&req, &["targetTunnelId"], 0);
    if action == "replace" && (target_id <= 0 || ids.contains(&target_id)) {
        return err_msg("目标隧道无效或包含在待删除列表中");
    }

    let (success_count, deleted_forwards, migrated_forwards, port_adjusted, affected_nodes, active_ports_to_unblock) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };

        if action == "replace" && load_tunnel_hops(&tx, target_id).is_empty() {
            return err_msg("目标隧道不存在或缺少入口节点");
        }

        let mut deleted_forwards = 0i64;
        let mut migrated = 0i64;
        let mut port_adjusted = 0i64;
        let mut success_count = 0i64;
        let mut nodes = HashSet::new();
        let mut active_ports_to_unblock: Vec<(i64, i64, u16)> = Vec::new();

        let target_entry_nid = if action == "replace" {
            load_tunnel_hops(&tx, target_id).first().map(|h| h.node_id).unwrap_or(0)
        } else {
            0
        };
        let now = Utc::now().timestamp_millis();
        for id in ids {
            if let Ok(mut s) = tx.prepare("SELECT node_id FROM chain_tunnel WHERE tunnel_id = ?1") {
                if let Ok(rows) = s.query_map(params![id], |r| r.get::<_, i64>(0)) {
                    for nid in rows.flatten() {
                        if nid > 0 {
                            nodes.insert(nid);
                        }
                    }
                }
            }
            if let Ok(mut s) = tx.prepare(
                "SELECT fp.node_id FROM forward_port fp JOIN forward f ON f.id = fp.forward_id WHERE f.tunnel_id = ?1",
            ) {
                if let Ok(rows) = s.query_map(params![id], |r| r.get::<_, i64>(0)) {
                    for nid in rows.flatten() {
                        if nid > 0 {
                            nodes.insert(nid);
                        }
                    }
                }
            }
            if action == "replace" {
                let fwds: Vec<(i64, i64, i64, String, i32)> = tx
                    .prepare(
                        "SELECT f.id, COALESCE(fp.node_id, 0), COALESCE(fp.port, 0), COALESCE(fp.in_ip, ''), f.status
                         FROM forward f LEFT JOIN forward_port fp ON fp.forward_id = f.id AND fp.hop_index = 0
                         WHERE f.tunnel_id = ?1",
                    )
                    .ok()
                    .and_then(|mut s| {
                        s.query_map(params![id], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, i64>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, i32>(4)?,
                            ))
                        })
                        .ok()
                        .map(|it| it.flatten().collect())
                    })
                    .unwrap_or_default();
                for (fid, old_entry_nid, cur_port, in_ip, f_status) in fwds {
                    if tx
                        .execute(
                            "UPDATE forward SET tunnel_id = ?1, updated_time = ?2 WHERE id = ?3",
                            params![target_id, now, fid],
                        )
                        .is_err()
                    {
                        return err_code(-2, "批量迁移转发失败");
                    }
                    let eff_ip = if old_entry_nid == target_entry_nid { in_ip.as_str() } else { "" };
                    let (new_port, changed_nodes) = match rebuild_forward_ports(&tx, fid, target_id, cur_port, eff_ip)
                        .or_else(|_| rebuild_forward_ports(&tx, fid, target_id, 0, eff_ip))
                    {
                        Ok(v) => v,
                        Err(e) => return err_msg(format!("迁移转发端口失败: {e}")),
                    };
                    if new_port as i64 != cur_port {
                        port_adjusted += 1;
                    }
                    for nid in changed_nodes {
                        nodes.insert(nid);
                    }
                    let restored = match crate::nft_sync::restore_quota_paused_forwards_in_tx(&tx, &[fid], now) {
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
                    migrated += 1;
                }
            } else {
                let fids: Vec<i64> = tx
                    .prepare("SELECT id FROM forward WHERE tunnel_id = ?1")
                    .ok()
                    .and_then(|mut s| s.query_map(params![id], |r| r.get(0)).ok().map(|it| it.flatten().collect()))
                    .unwrap_or_default();
                for fid in fids {
                    let _ = tx.execute("DELETE FROM node_inbound_relay WHERE forward_id = ?1", params![fid]);
                    let _ = tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![fid]);
                    let _ = tx.execute("DELETE FROM nft_rule_binding WHERE forward_id = ?1", params![fid]);
                    let _ = tx.execute("DELETE FROM forward_unblock_pending WHERE forward_id = ?1", params![fid]);
                    let _ = tx.execute("DELETE FROM nft_counter_state WHERE forward_id = ?1", params![fid]);
                    let _ = tx.execute("DELETE FROM forward WHERE id = ?1", params![fid]);
                    deleted_forwards += 1;
                }
            }
            let _ = tx.execute("DELETE FROM chain_tunnel WHERE tunnel_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM user_tunnel WHERE tunnel_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM tunnel_entry_failover WHERE tunnel_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM tunnel WHERE id = ?1", params![id]);
            success_count += 1;
        }
        if tx.commit().is_err() {
            return err_code(-2, "提交批量删除失败");
        }
        (success_count, deleted_forwards, migrated, port_adjusted, nodes, active_ports_to_unblock)
    };
    let mut unblock_errs = Vec::new();
    for (fid, nid, port) in active_ports_to_unblock {
        if let Err(e) = crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
        {
            tracing::warn!(forward_id = fid, node_id = nid, port, error = %e, "tunnel batch delete replace: unblock failed");
            unblock_errs.push(format!("转发#{fid}/节点#{nid}: {e}"));
        }
    }

    for nid in affected_nodes {
        if state.ws.is_node_online(nid).await {
            let _ = sync_node_nft_forwards(&state, nid).await;
        }
    }
    if !unblock_errs.is_empty() {
        return err_msg(format!(
            "隧道批量操作已保存，但端口解封/入队失败: {}",
            unblock_errs.join("; ")
        ));
    }

    ok(json!({
        "successCount": success_count,
        "failCount": 0,
        "deletedForwardCount": deleted_forwards,
        "migratedCount": migrated_forwards,
        "portAdjustedCount": port_adjusted
    }))
}

pub async fn tunnel_batch_redeploy(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let mut success_count = 0;
    let mut fail_count = 0;
    for tid in ids {
        let now = Utc::now().timestamp_millis();
        let nids_res: Result<Vec<i64>, String> = state
            .db
            .get()
            .map_err(|e| e.to_string())
            .and_then(|mut conn| {
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(|e| e.to_string())?;
                // Restore policy-allowed quota-paused forwards directly by tunnel_id
                // so external-only, direct-inbound, and portless rows match admin reset.
                let quota_fids: Vec<i64> = {
                    let mut s = tx
                        .prepare(
                            "SELECT id FROM forward
                             WHERE tunnel_id = ?1 AND status = 0 AND paused_reason = ?2
                             ORDER BY id ASC",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = s
                        .query_map(
                            params![tid, crate::db::FORWARD_PAUSE_QUOTA],
                            |r| r.get::<_, i64>(0),
                        )
                        .map_err(|e| e.to_string())?;
                    rows.collect::<std::result::Result<Vec<_>, _>>()
                        .map_err(|e| e.to_string())?
                };
                if !quota_fids.is_empty() {
                    crate::nft_sync::restore_quota_paused_forwards_in_tx(&tx, &quota_fids, now)
                        .map_err(|e| e.to_string())?;
                }
                let nids: Vec<i64> = {
                    let mut s = tx
                        .prepare(
                            "SELECT DISTINCT node_id FROM (
                                 SELECT node_id FROM chain_tunnel WHERE tunnel_id = ?1
                                 UNION
                                 SELECT fp.node_id FROM forward_port fp
                                 JOIN forward f ON f.id = fp.forward_id
                                 WHERE f.tunnel_id = ?1
                             ) WHERE node_id > 0",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = s
                        .query_map(params![tid], |r| r.get::<_, i64>(0))
                        .map_err(|e| e.to_string())?;
                    rows.collect::<std::result::Result<Vec<_>, _>>()
                        .map_err(|e| e.to_string())?
                };
                tx.commit().map_err(|e| e.to_string())?;
                Ok(nids)
            });
        let nids = match nids_res {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(tunnel_id = tid, error = %e, "tunnel batch redeploy: query nodes failed");
                fail_count += 1;
                continue;
            }
        };
        let mut ok_flag = true;
        for nid in nids {
            if sync_node_nft_forwards(&state, nid).await.is_err() {
                ok_flag = false;
            }
            if let Err(e) = crate::nft_sync::unblock_open_ports_on_node(&state, nid).await {
                tracing::warn!(tunnel_id = tid, node_id = nid, error = %e, "tunnel batch redeploy: unblock failed");
                ok_flag = false;
            }
        }
        if ok_flag {
            success_count += 1;
        } else {
            fail_count += 1;
        }
    }
    ok(json!({ "successCount": success_count, "failCount": fail_count }))
}

pub async fn tunnel_update_order(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if let Some(arr) = req.get("tunnels").and_then(|v| v.as_array()) {
        for item in arr {
            let id = i64_field(item, &["id"], 0);
            let inx = i64_field(item, &["inx"], 0);
            if id > 0 {
                let _ = conn.execute("UPDATE tunnel SET inx = ?1 WHERE id = ?2", params![inx, id]);
            }
        }
    }
    ok_empty()
}

/// One planned diagnosis probe. Planning (DB reads + validation) is
/// separated from execution so the streaming endpoint can announce the
/// exact total up front and return validation errors as plain HTTP
/// errors (triggering the frontend's non-stream fallback).
enum TunnelDiagnoseStep {
    Nft {
        node_id: i64,
        node_name: String,
        description: String,
        chain_type: i32,
        inx: i64,
    },
    Tcp {
        node_id: i64,
        node_name: String,
        description: String,
        host: String,
        port: u16,
        chain_type: i32,
        inx: i64,
    },
}

impl TunnelDiagnoseStep {
    fn skeleton(&self) -> Value {
        let (description, node_name, node_id, target_ip, target_port, chain_type, inx) =
            match self {
                TunnelDiagnoseStep::Nft {
                    node_id,
                    node_name,
                    description,
                    chain_type,
                    inx,
                } => (
                    description,
                    node_name,
                    *node_id,
                    "nftables".to_string(),
                    0,
                    *chain_type,
                    *inx,
                ),
                TunnelDiagnoseStep::Tcp {
                    node_id,
                    node_name,
                    description,
                    host,
                    port,
                    chain_type,
                    inx,
                } => (
                    description,
                    node_name,
                    *node_id,
                    host.clone(),
                    *port,
                    *chain_type,
                    *inx,
                ),
            };
        json!({
            "success": false,
            "diagnosing": true,
            "description": description,
            "nodeName": node_name,
            "nodeId": node_id.to_string(),
            "targetIp": target_ip,
            "targetPort": target_port,
            "averageTime": 0.0,
            "packetLoss": 0.0,
            "fromChainType": chain_type,
            "fromInx": inx,
            "inIp": "",
            "message": "诊断中…",
        })
    }

    fn failure(&self, message: String) -> Value {
        let mut item = self.skeleton();
        item["diagnosing"] = json!(false);
        item["packetLoss"] = json!(100.0);
        item["message"] = json!(message);
        item
    }
}

struct TunnelDiagnosePlan {
    tunnel_name: String,
    tunnel_type: String,
    steps: Vec<TunnelDiagnoseStep>,
}

fn prepare_tunnel_diagnose(
    state: &AppState,
    req: &Value,
) -> Result<TunnelDiagnosePlan, (i32, String)> {
    let tunnel_id = i64_field(req, &["tunnelId", "id"], 0);
    let (tname, typ, hops, sample_links, target_host, target_port) = {
        let conn = state.db.get().map_err(|_| (-2, "数据库错误".to_string()))?;
        let meta: Option<(String, i32, String, i64)> = conn
            .query_row(
                "SELECT name, type, probe_target_host, probe_target_port FROM tunnel WHERE id = ?1",
                params![tunnel_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((tname, typ, probe_host, probe_port)) = meta else {
            return Err((-1, "隧道不存在".to_string()));
        };

        let hops = load_tunnel_hops(&conn, tunnel_id);
        let mut target_host = probe_host;
        let mut target_port = probe_port as u16;
        let sample_fwd: Option<(i64, String)> = conn
            .query_row(
                "SELECT id, remote_addr FROM forward WHERE tunnel_id = ?1 LIMIT 1",
                params![tunnel_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        let mut sample_links: Vec<(i64, i64, String, String)> = Vec::new();
        if let Some((sample_fid, remote)) = sample_fwd {
            if target_host.is_empty() || target_port == 0 {
                if let Ok(targets) = parse_multi_target(&remote) {
                    if let Some((h, p)) = targets.into_iter().next() {
                        target_host = h;
                        target_port = p;
                    }
                }
            }
            if let Ok(mut stmt) = conn.prepare(
                "SELECT fp.hop_index, fp.node_id, COALESCE(n.name, ''), COALESCE(fp.target_addr, '')
                 FROM forward_port fp JOIN node n ON n.id = fp.node_id
                 WHERE fp.forward_id = ?1 ORDER BY fp.hop_index ASC",
            ) {
                if let Ok(rows) = stmt.query_map(params![sample_fid], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                }) {
                    sample_links = rows.flatten().collect();
                }
            }
        }
        (tname, typ, hops, sample_links, target_host, target_port)
    };

    let mut steps = Vec::new();
    for hop in &hops {
        if hop.external {
            continue;
        }
        let role_label = match hop.chain_type {
            1 => "入口".to_string(),
            2 => format!("第{}跳", hop.inx),
            3 => "出口".to_string(),
            _ => "节点".to_string(),
        };
        steps.push(TunnelDiagnoseStep::Nft {
            node_id: hop.node_id,
            node_name: hop.node_name.clone(),
            description: format!("{role_label} Agent nftables 内核态检查"),
            chain_type: hop.chain_type,
            inx: hop.inx,
        });
    }

    let entry_is_external = hops.first().is_some_and(|h| h.external);
    if entry_is_external && hops.len() >= 2 && hops[0].probe_port > 0 && !hops[0].connect_ip.is_empty() {
        let next = &hops[1];
        steps.push(TunnelDiagnoseStep::Tcp {
            node_id: next.node_id,
            node_name: next.node_name.clone(),
            description: format!("{} → 外部入口({}) 反测 TCP 连通性", next.node_name, hops[0].node_name),
            host: hops[0].connect_ip.clone(),
            port: hops[0].probe_port,
            chain_type: next.chain_type,
            inx: next.inx,
        });
    }

    for (idx, (hop_idx, nid, nname, hop_target)) in sample_links.iter().enumerate() {
        if entry_is_external && *hop_idx == 0 {
            continue;
        }
        if hop_target.trim().is_empty() {
            continue;
        }
        let Ok((h, p)) = parse_single_target(hop_target) else {
            continue;
        };
        steps.push(TunnelDiagnoseStep::Tcp {
            node_id: *nid,
            node_name: nname.clone(),
            description: if idx == 0 {
                "入口节点 -> 下一跳 TCP 连通性".to_string()
            } else {
                format!("第{idx}跳节点 -> 下一跳 TCP 连通性")
            },
            host: h,
            port: p,
            chain_type: if idx == 0 { 1 } else { 2 },
            inx: *hop_idx,
        });
    }

    if let Some(exit_hop) = hops.last() {
        if !target_host.is_empty() && target_port > 0 {
            steps.push(TunnelDiagnoseStep::Tcp {
                node_id: exit_hop.node_id,
                node_name: exit_hop.node_name.clone(),
                description: if typ == 2 {
                    "出口节点 -> 目标地址 TCP 连通性".to_string()
                } else {
                    "入口节点 -> 目标地址 TCP 连通性".to_string()
                },
                host: target_host,
                port: target_port,
                chain_type: exit_hop.chain_type,
                inx: exit_hop.inx,
            });
        }
    }

    Ok(TunnelDiagnosePlan {
        tunnel_name: tname,
        tunnel_type: if typ == 2 {
            "隧道转发 (Agent nft 多跳)".to_string()
        } else {
            "端口转发 (Agent nft)".to_string()
        },
        steps,
    })
}

async fn run_tunnel_diagnose_step(state: &AppState, step: &TunnelDiagnoseStep) -> Value {
    match step {
        TunnelDiagnoseStep::Nft { node_id, .. } => {
            let nft_ok = crate::nft_sync::test_node_nftables(state, *node_id).await;
            let mut item = step.skeleton();
            item["diagnosing"] = json!(false);
            item["success"] = json!(nft_ok.is_ok());
            item["packetLoss"] = json!(if nft_ok.is_ok() { 0.0 } else { 100.0 });
            item["message"] = json!(nft_ok
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "nftables 可用".into()));
            item
        }
        TunnelDiagnoseStep::Tcp {
            node_id, host, port, ..
        } => match state
            .ws
            .send_command(
                *node_id,
                "TcpPing",
                json!({"ip": host, "port": port, "count": 4, "timeout": 3000, "allowPrivate": true}),
                Duration::from_secs(15),
            )
            .await
        {
            Ok(r) if r.success => {
                let d = r.data.unwrap_or_else(|| json!({}));
                let mut item = step.skeleton();
                item["diagnosing"] = json!(false);
                item["success"] =
                    json!(d.get("success").and_then(|v| v.as_bool()).unwrap_or(false));
                item["averageTime"] =
                    json!(d.get("averageTime").and_then(|v| v.as_f64()).unwrap_or(0.0));
                item["packetLoss"] =
                    json!(d.get("packetLoss").and_then(|v| v.as_f64()).unwrap_or(0.0));
                item["message"] =
                    json!(d.get("errorMessage").and_then(|v| v.as_str()).unwrap_or(""));
                item
            }
            Ok(r) => step.failure(r.message),
            Err(e) => step.failure(e.to_string()),
        },
    }
}

/// Execute a prepared plan, streaming each result as it lands. When a
/// deadline is set (streaming endpoint, inside the frontend's 2-minute
/// budget) remaining steps are reported as timed-out failures instead
/// of running past it. Returns (results, timed_out).
async fn execute_tunnel_diagnose(
    state: &AppState,
    plan: TunnelDiagnosePlan,
    emitter: &mut DiagnosisEmitter,
    deadline: Option<tokio::time::Instant>,
) -> (Vec<Value>, bool) {
    emitter.start(
        plan.steps.len(),
        json!({
            "tunnelName": plan.tunnel_name,
            "tunnelType": plan.tunnel_type,
        }),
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
                Some(d) => match tokio::time::timeout_at(d, run_tunnel_diagnose_step(state, step)).await {
                    Ok(v) => v,
                    Err(_) => {
                        timed_out = true;
                        step.failure("诊断超时".to_string())
                    }
                },
                None => run_tunnel_diagnose_step(state, step).await,
            }
        };
        emitter.item(&result);
        results.push(result);
    }
    emitter.done(timed_out);
    (results, timed_out)
}

pub async fn tunnel_diagnose(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let plan = match prepare_tunnel_diagnose(&state, &req) {
        Ok(p) => p,
        Err((code, msg)) => return err_code(code, msg),
    };
    let tunnel_name = plan.tunnel_name.clone();
    let tunnel_type = plan.tunnel_type.clone();
    let mut emitter = DiagnosisEmitter::detached();
    let (results, _timed_out) = execute_tunnel_diagnose(&state, plan, &mut emitter, None).await;
    ok(json!({
        "tunnelName": tunnel_name,
        "tunnelType": tunnel_type,
        "timestamp": Utc::now().timestamp_millis(),
        "results": results,
    }))
}

pub async fn tunnel_diagnose_stream(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> axum::response::Response {
    let plan = match prepare_tunnel_diagnose(&state, &req) {
        Ok(p) => p,
        Err((code, msg)) => return diagnosis_stream_error(code, msg),
    };
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        let mut emitter = DiagnosisEmitter::attached(tx);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(110);
        let _ = execute_tunnel_diagnose(&state, plan, &mut emitter, Some(deadline)).await;
    });
    ndjson_response(rx)
}

pub async fn tunnel_entry_failover_get(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id", "tunnelId"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    match crate::failover::load_config(&conn, id) {
        Some(cfg) => {
            let entries: Value =
                serde_json::from_str(&cfg.entries_json).unwrap_or_else(|_| json!([]));
            ok(json!({
                "enabled": true,
                "domain": cfg.domain,
                "zoneId": cfg.zone_id,
                "port": cfg.port,
                "backupNodeId": cfg.backup_node_id,
                "checkIntervalSec": cfg.check_interval_sec,
                "failThreshold": cfg.fail_threshold,
                "recoverThreshold": cfg.recover_threshold,
                "state": {
                    "activeIP": if cfg.active_ip.is_empty() { Value::Null } else { json!(cfg.active_ip) },
                    "activeNodeId": cfg.state.active_node_id,
                    "lastCheckAt": if cfg.last_check_at > 0 { json!(cfg.last_check_at) } else { Value::Null },
                    "lastSwitchAt": if cfg.state.last_switch_at > 0 { json!(cfg.state.last_switch_at) } else { Value::Null },
                    "error": if cfg.last_error.is_empty() { Value::Null } else { json!(cfg.last_error) },
                    "entries": entries,
                }
            }))
        }
        None => ok(json!({ "enabled": false })),
    }
}

pub async fn tunnel_entry_failover_save(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let tunnel_id = i64_field(&req, &["tunnelId"], 0);
    let enabled = bool_field(&req, &["enabled"], false);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if !enabled {
        let _ = conn.execute(
            "DELETE FROM tunnel_entry_failover WHERE tunnel_id = ?1",
            params![tunnel_id],
        );
        crate::db::record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "tunnel.failover_delete",
            "",
            &format!("tunnel_id={tunnel_id}"),
        );
        return ok_empty();
    }
    let domain = str_field(&req, &["domain"]).trim().trim_end_matches('.').to_lowercase();
    let zone_id = str_field(&req, &["zoneId"]).trim().to_lowercase();
    let api_token = str_field(&req, &["apiToken"]).trim().to_string();
    let port = i64_field(&req, &["port"], 443);
    let backup_node_id = i64_field(&req, &["backupNodeId"], 0);
    let check_interval = i64_field(&req, &["checkIntervalSec"], 30).clamp(10, 3600);
    let fail_threshold = i64_field(&req, &["failThreshold"], 2).clamp(1, 10);
    let recover_threshold = i64_field(&req, &["recoverThreshold"], 2).clamp(1, 10);
    if domain.is_empty()
        || !domain.contains('.')
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return err_msg("入口域名无效");
    }
    if !(1..=65535).contains(&port) {
        return err_msg("TCP 探测端口无效");
    }
    // One domain, one owner: two tunnels fighting over the same DNS
    // record would flip it back and forth and delete each other's
    // records.
    let domain_owner: Option<i64> = conn
        .query_row(
            "SELECT tunnel_id FROM tunnel_entry_failover
             WHERE domain = ?1 AND tunnel_id <> ?2",
            params![domain, tunnel_id],
            |r| r.get(0),
        )
        .ok();
    if let Some(owner) = domain_owner {
        return err_msg(format!(
            "域名 {domain} 已被隧道 #{owner} 的入口故障转移占用，不能重复使用"
        ));
    }
    let existing = crate::failover::load_config(&conn, tunnel_id);
    // Empty token keeps the saved one (never overwritten with blank).
    let token_enc = if !api_token.is_empty() {
        match crate::failover::encrypt_token(&state, tunnel_id, &api_token) {
            Some(enc) => enc,
            None => return err_msg("令牌加密失败"),
        }
    } else if let Some(cfg) = &existing {
        cfg.api_token_enc.clone()
    } else {
        return err_msg("Cloudflare API Token 不能为空");
    };
    if token_enc.is_empty() {
        return err_msg("Cloudflare API Token 不能为空");
    }
    // Need at least two entry candidates: extra entry hops or a
    // configured backup node distinct from the primary. Drop conn across
    // the async WS lookup so the SQLite pool connection is never pinned.
    drop(conn);
    let online = state.ws.online_node_ids().await;
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let entries = crate::failover::load_entries(&conn, tunnel_id, backup_node_id, &online);
    if entries.len() < 2 {
        return err_msg("需要备用入口：请为隧道添加第二个入口节点，或设置备用入口节点");
    }
    if entries.iter().any(|e| e.ip.parse::<std::net::IpAddr>().is_err()) {
        return err_msg("入口节点 IP 无效，无法用于 DNS 切换");
    }
    // Preserve runtime state across config edits.
    let (record_id, active_node_id, active_ip, last_switch_at) = match &existing {
        Some(cfg) if cfg.domain == domain => (
            cfg.record_id.clone(),
            cfg.state.active_node_id,
            cfg.active_ip.clone(),
            cfg.state.last_switch_at,
        ),
        _ => (String::new(), 0, String::new(), 0),
    };
    // Keep a previously resolved zone only for the same domain; a
    // domain change with no explicit zone must re-resolve, never
    // write into the old domain's zone.
    let zone_id = if zone_id.is_empty() {
        match &existing {
            Some(cfg) if cfg.domain == domain => cfg.zone_id.clone(),
            _ => String::new(),
        }
    } else {
        zone_id
    };
    if let Err(e) = conn.execute(
        "INSERT OR REPLACE INTO tunnel_entry_failover
            (tunnel_id, domain, zone_id, record_id, api_token, port,
             backup_node_id, check_interval_sec, fail_threshold,
             recover_threshold, active_node_id, active_ip, last_switch_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            tunnel_id, domain, zone_id, record_id, token_enc, port,
            backup_node_id, check_interval, fail_threshold,
            recover_threshold, active_node_id, active_ip, last_switch_at
        ],
    ) {
        return err_code(-2, e.to_string());
    }
    crate::db::record_audit(
        &conn,
        auth.user_id,
        &auth.username,
        "tunnel.failover_save",
        "",
        &format!("tunnel_id={tunnel_id} domain={domain}"),
    );
    ok_empty()
}

pub async fn user_tunnel_visible_list(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let sql = if auth.role_id == 0 {
        "SELECT t.id, t.name, n.port, NULL, t.type, COALESCE(t.in_ip, ''), COALESCE(ct.node_id, 0), COALESCE(t.protocol, 'nft')
         FROM tunnel t
         LEFT JOIN chain_tunnel ct ON ct.tunnel_id = t.id AND ct.chain_type = '1'
         LEFT JOIN node n ON n.id = ct.node_id
         WHERE t.status = 1
         GROUP BY t.id
         ORDER BY t.inx ASC, t.id ASC"
    } else {
        "SELECT t.id, t.name, n.port, ut.speed_id, t.type, COALESCE(t.in_ip, ''), COALESCE(ct.node_id, 0), COALESCE(t.protocol, 'nft')
         FROM user_tunnel ut
         JOIN tunnel t ON t.id = ut.tunnel_id
         LEFT JOIN chain_tunnel ct ON ct.tunnel_id = t.id AND ct.chain_type = '1'
         LEFT JOIN node n ON n.id = ct.node_id
         WHERE ut.user_id = ?1 AND ut.status = 1 AND t.status = 1
         GROUP BY t.id
         ORDER BY t.inx ASC, t.id ASC"
    };

    let Ok(mut stmt) = conn.prepare(sql) else {
        return err_code(-2, "数据库错误");
    };
    let mapper = |r: &rusqlite::Row<'_>| {
        let id: i64 = r.get(0)?;
        let name: String = r.get(1)?;
        let port_range: String = r.get::<_, Option<String>>(2)?.unwrap_or_else(|| "1-65535".into());
        let speed_id: Option<i64> = r.get(3)?;
        let ttype: i32 = r.get(4)?;
        let in_ip: String = r.get(5)?;
        let in_node_id: i64 = r.get(6)?;
        let protocol: String = r.get(7)?;
        let ranges = crate::routes::helpers::parse_port_ranges(&port_range);
        let (sta, end) = ranges.first().copied().unwrap_or((1, 65535));
        Ok(json!({
            "id": id,
            "tunnelId": id,
            "name": name,
            "tunnelName": name,
            "type": ttype,
            "inIp": in_ip,
            "inNodeId": in_node_id,
            "protocol": protocol,
            "inNodePortSta": sta,
            "inNodePortEnd": end,
            "portRangeMin": sta,
            "portRangeMax": end,
            "speedId": speed_id,
        }))
    };

    let items: Vec<Value> = if auth.role_id == 0 {
        stmt.query_map([], mapper).ok().map(|it| it.flatten().collect()).unwrap_or_default()
    } else {
        stmt.query_map(params![auth.user_id], mapper).ok().map(|it| it.flatten().collect()).unwrap_or_default()
    };
    let mut hop_stmt = conn.prepare(
        "SELECT ct.chain_type, ct.node_id, COALESCE(NULLIF(n.name, ''), '节点#' || ct.node_id)
         FROM chain_tunnel ct
         LEFT JOIN node n ON n.id = ct.node_id
         WHERE ct.tunnel_id = ?1
         ORDER BY CASE ct.chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 ELSE 3 END, ct.inx ASC, ct.id ASC",
    ).ok();
    let mut enriched = Vec::with_capacity(items.len());
    for mut item in items {
        let tid = item.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        let ttype = item.get("type").and_then(|v| v.as_i64()).unwrap_or(1);
        let hop_path: Vec<String> = if ttype == 2 && tid > 0 {
            if let Some(ref mut hs) = hop_stmt {
                let raw_hops: Vec<(String, i64, String)> = hs
                    .query_map(params![tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .ok()
                    .map(|it| it.flatten().collect())
                    .unwrap_or_default();
                if auth.role_id == 0 {
                    raw_hops.into_iter().map(|(_, _, n)| n).collect()
                } else {
                    let mut mid_idx = 0usize;
                    raw_hops
                        .into_iter()
                        .map(|(ct, _, _)| match ct.as_str() {
                            "1" => "入口".to_string(),
                            "3" => "出口".to_string(),
                            _ => {
                                mid_idx += 1;
                                format!("中转#{mid_idx}")
                            }
                        })
                        .collect()
                }
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        if let Some(obj) = item.as_object_mut() {
            obj.insert("hopPath".to_string(), json!(hop_path));
        }
        enriched.push(item);
    }
    ok(json!(enriched))
}

pub async fn batch_assign_user_tunnel(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let user_id = i64_field(&req, &["userId"], 0);
    if user_id <= 0 {
        return err_msg("缺少有效的用户ID");
    }
    let mut requested: Vec<(i64, Option<i64>)> = Vec::new();
    let mut seen_tids = std::collections::HashSet::new();
    if let Some(arr) = req.get("tunnels").and_then(|v| v.as_array()) {
        for item in arr {
            let tid = i64_field(item, &["tunnelId"], 0);
            let sid = item.get("speedId").and_then(|v| v.as_i64());
            if tid > 0 && seen_tids.insert(tid) {
                requested.push((tid, sid));
            }
        }
    }

    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let existing_tids: Vec<i64> = tx
            .prepare("SELECT tunnel_id FROM user_tunnel WHERE user_id = ?1")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![user_id], |r| r.get::<_, i64>(0))
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let existing_set: std::collections::HashSet<i64> = existing_tids.iter().copied().collect();

        for old_tid in existing_tids {
            if !seen_tids.contains(&old_tid)
                && tx
                    .execute(
                        "DELETE FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2",
                        params![user_id, old_tid],
                    )
                    .is_err()
            {
                return err_code(-2, "更新用户隧道权限失败");
            }
        }

        for (tid, sid) in requested {
            if existing_set.contains(&tid) {
                if tx
                    .execute(
                        "UPDATE user_tunnel SET speed_id = ?1, status = 1 WHERE user_id = ?2 AND tunnel_id = ?3",
                        params![sid, user_id, tid],
                    )
                    .is_err()
                {
                    return err_code(-2, "更新用户隧道权限失败");
                }
            } else if tx
                .execute(
                    "INSERT INTO user_tunnel (user_id, tunnel_id, speed_id, status) VALUES (?1, ?2, ?3, 1)",
                    params![user_id, tid, sid],
                )
                .is_err()
            {
                return err_code(-2, "分配用户隧道失败");
            }
        }

        if tx.commit().is_err() {
            return err_code(-2, "提交用户隧道分配失败");
        }
    }

    crate::nft_sync::enforce_user_forward_quota(&state, user_id).await;
    let unblock_errs = crate::nft_sync::unblock_open_forwards_for_user(&state, user_id).await;
    if !unblock_errs.is_empty() {
        return err_msg(format!(
            "隧道权限已保存，但端口解封/入队失败: {}",
            unblock_errs.join("; ")
        ));
    }
    ok_empty()
}

#[cfg(test)]
mod tunnel_field_validation_tests {
    use super::{validate_tunnel_ip_preference, validate_tunnel_probe_target};

    #[test]
    fn tunnel_probe_and_ip_preference_validation() {
        assert_eq!(validate_tunnel_ip_preference("").unwrap(), "");
        assert_eq!(validate_tunnel_ip_preference(" V6 ").unwrap(), "v6");
        assert!(validate_tunnel_ip_preference("ipv4").is_err());
        assert!(validate_tunnel_probe_target("", 0).is_ok());
        assert!(validate_tunnel_probe_target("www.bing.com", 443).is_ok());
        assert!(validate_tunnel_probe_target("1.1.1.1", 0).is_ok());
        assert!(validate_tunnel_probe_target("2606:4700:4700::1111", 443).is_ok());
        assert!(validate_tunnel_probe_target("www.bing.com", 70000).is_err());
        assert!(validate_tunnel_probe_target("http://evil/", 443).is_err());
        assert!(validate_tunnel_probe_target("bad host", 443).is_err());
        assert!(validate_tunnel_probe_target("-evil", 443).is_err());
    }
}
