use crate::db::{get_config_value, set_config_value};
use crate::routes::helpers::{
    billing_cycle_start_sec, err_code, err_msg, extract_client_ip, ok, ok_empty, str_field, ApiResult,
};
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Extension, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{Duration as ChronoDuration, Utc};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

fn read_status_bool(
    conn: &rusqlite::Connection,
    primary: &str,
    fallback: &str,
    default: bool,
) -> bool {
    get_config_value(conn, primary)
        .or_else(|| (!fallback.is_empty()).then(|| get_config_value(conn, fallback)).flatten())
        .map(|v| {
            let t = v.trim().to_ascii_lowercase();
            if default {
                t != "false" && t != "0"
            } else {
                t == "true" || t == "1"
            }
        })
        .unwrap_or(default)
}

fn parse_hidden_node_ids(raw: &str) -> HashSet<i64> {
    let t = raw.trim();
    if t.is_empty() {
        return HashSet::new();
    }
    if let Ok(arr) = serde_json::from_str::<Vec<Value>>(t) {
        return arr
            .into_iter()
            .filter_map(|v| v.as_i64().or_else(|| v.as_str()?.trim().parse().ok()))
            .filter(|&id| id > 0)
            .collect();
    }
    t.split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .filter(|&id| id > 0)
        .collect()
}

fn is_valid_theme_short(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn is_missing_asset_path(rel_path: &str) -> bool {
    let clean = rel_path.trim_start_matches('/');
    if clean.starts_with("assets/") {
        return true;
    }
    matches!(
        std::path::Path::new(clean)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or(""),
        "js" | "mjs"
            | "css"
            | "json"
            | "svg"
            | "png"
            | "jpg"
            | "jpeg"
            | "ico"
            | "woff2"
            | "woff"
            | "map"
            | "webp"
            | "wasm"
            | "webmanifest"
            | "txt"
    )
}

pub async fn public_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> ApiResult {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit_ns("status_ip", &client_ip, 60, 60)
        .await
    {
        return err_code(429, "请求过于频繁");
    }

    if let Some((cached_at, payload)) = state.public_status_cache.read().await.as_ref() {
        if cached_at.elapsed() < std::time::Duration::from_secs(5) {
            return ok(payload.clone());
        }
    }

    let now_ms = Utc::now().timestamp_millis();
    let now_sec = Utc::now().timestamp();
    let today = Utc::now().date_naive();
    let mut day_strs = Vec::with_capacity(30);
    let mut day_starts = Vec::with_capacity(30);
    for i in (0..30).rev() {
        let d = today - ChronoDuration::days(i);
        day_strs.push(d.format("%Y-%m-%d").to_string());
        let ts = d.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp();
        day_starts.push(ts);
    }
    let h24_cutoff = now_sec - 86_400;
    let d30_cutoff = day_starts[0];

    let (title, show_traffic, show_host, show_expiry, show_price, group_mode, rows_data) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let enabled = get_config_value(&conn, "status_page_enabled")
            .map(|v| v == "true")
            .unwrap_or(false);
        let title = get_config_value(&conn, "status_page_title").unwrap_or_else(|| "FLYX 状态页".into());
        if !enabled {
            return err_code(404, "状态页未启用");
        }
        // Defaults must match status-page-card.tsx: traffic on,
        // host/expiry/price off (sensitive, opt-in). Saved values win.
        let show_traffic = read_status_bool(&conn, "status_page_show_traffic", "status_show_traffic", true);
        let show_host = read_status_bool(&conn, "status_page_show_host", "", false);
        let show_expiry = read_status_bool(&conn, "status_page_show_expiry", "", false);
        let show_price = read_status_bool(&conn, "status_page_show_price", "", false);
        let group_mode = get_config_value(&conn, "status_page_group_mode").unwrap_or_default();
        let hidden_nodes = get_config_value(&conn, "status_page_hidden_nodes")
            .map(|s| parse_hidden_node_ids(&s))
            .unwrap_or_default();

        let Ok(mut stmt) = conn.prepare(
            "SELECT id, name, region, region_detected, group_name, public_note, host_os, host_kernel, host_arch, host_cpu_name, host_virtualization, status_visible, price, currency, renewal_cycle, traffic_quota_gb, expiry_time, traffic_reset_day, traffic_adjust_up, traffic_adjust_down, traffic_calc
             FROM node ORDER BY inx ASC, id ASC",
        ) else {
            return err_code(-2, "数据库错误");
        };
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, i32>(11)? != 0,
                    r.get::<_, f64>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, Option<String>>(14)?,
                    r.get::<_, i64>(15)?,
                    r.get::<_, Option<i64>>(16)?,
                    r.get::<_, i64>(17)?,
                    r.get::<_, i64>(18)?,
                    r.get::<_, i64>(19)?,
                    r.get::<_, String>(20)?,
                ))
            })
            .ok()
            .map(|it| it.flatten().collect::<Vec<_>>())
            .unwrap_or_default();

        let mut month_traffic: HashMap<i64, (i64, i64)> = HashMap::new();
        if show_traffic {
            let mut node_since: HashMap<i64, i64> = HashMap::new();
            let mut min_since = i64::MAX;
            for r in &rows {
                if !r.11 || hidden_nodes.contains(&r.0) {
                    continue;
                }
                let s = billing_cycle_start_sec(r.17);
                if s < min_since {
                    min_since = s;
                }
                node_since.insert(r.0, s);
            }
            if !node_since.is_empty() && min_since < i64::MAX {
                let mut raw_totals: HashMap<i64, (i64, i64)> = HashMap::new();
                if let Ok(mut ts_stmt) = conn.prepare(
                    "SELECT node_id, bucket, in_bytes, out_bytes FROM node_traffic_sample WHERE bucket >= ?1",
                ) {
                    if let Ok(ts_rows) = ts_stmt.query_map(params![min_since], |tr| {
                        Ok((
                            tr.get::<_, i64>(0)?,
                            tr.get::<_, i64>(1)?,
                            tr.get::<_, i64>(2)?,
                            tr.get::<_, i64>(3)?,
                        ))
                    }) {
                        for (nid, bucket, inf, outf) in ts_rows.flatten() {
                            if let Some(&since) = node_since.get(&nid) {
                                if bucket >= since {
                                    let entry = raw_totals.entry(nid).or_insert((0, 0));
                                    entry.0 = entry.0.saturating_add(inf);
                                    entry.1 = entry.1.saturating_add(outf);
                                }
                            }
                        }
                    }
                }
                for r in &rows {
                    if node_since.contains_key(&r.0) {
                        let (inf, outf) = raw_totals.get(&r.0).copied().unwrap_or((0, 0));
                        month_traffic.insert(
                            r.0,
                            (
                                inf.saturating_add(r.19).max(0),
                                outf.saturating_add(r.18).max(0),
                            ),
                        );
                    }
                }
            }
        }

        let mut uptime_by_node: HashMap<i64, Vec<(i64, i64, i64)>> = HashMap::new();
        if let Ok(mut ustmt) = conn.prepare(
            "SELECT node_id, bucket, samples, up FROM node_uptime WHERE bucket >= ?1",
        ) {
            if let Ok(urows) = ustmt.query_map(params![d30_cutoff], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
            }) {
                for (nid, b, s, u) in urows.flatten() {
                    uptime_by_node.entry(nid).or_default().push((b, s, u));
                }
            }
        }

        let visible_rows: Vec<_> = rows
            .into_iter()
            .filter(|r| r.11 && !hidden_nodes.contains(&r.0))
            .map(|r| {
                let nid = r.0;
                let traffic = month_traffic.get(&nid).copied().unwrap_or((0, 0));
                let up_rows = uptime_by_node.remove(&nid).unwrap_or_default();
                (r, traffic, up_rows)
            })
            .collect();
        (
            title,
            show_traffic,
            show_host,
            show_expiry,
            show_price,
            group_mode,
            visible_rows,
        )
    };

    let online_ids = state.ws.online_node_ids().await;
    let mut nodes = Vec::new();
    let mut online_cnt = 0usize;
    let mut tot_speed_up = 0i64;
    let mut tot_speed_down = 0i64;
    let mut tot_month_up = 0i64;
    let mut tot_month_down = 0i64;
    let mut d30_pcts = Vec::new();

    for (
        (id, name, region, det, grp, note, os, _kernel, arch, cpu_name, virt, _visible, price, currency, cycle, quota_gb, expiry_opt, _, _, _, traffic_calc),
        (month_down, month_up),
        up_rows,
    ) in rows_data
    {
        let online = online_ids.contains(&id);
        if online {
            online_cnt += 1;
        }
        let live = state.live_store.get(id).await;
        if show_traffic {
            if let Some(ref l) = live {
                if online {
                    tot_speed_up += l.net_out_speed;
                    tot_speed_down += l.net_in_speed;
                }
            }
            tot_month_up += month_up;
            tot_month_down += month_down;
        }

        let mut day_samples = vec![0i64; 30];
        let mut day_up = vec![0i64; 30];
        let mut h24_samples = 0i64;
        let mut h24_up = 0i64;
        let mut d30_samples = 0i64;
        let mut d30_up = 0i64;

        for (bucket, samples, up) in up_rows {
            if samples <= 0 {
                continue;
            }
            d30_samples += samples;
            d30_up += up;
            if bucket >= h24_cutoff {
                h24_samples += samples;
                h24_up += up;
            }
            let idx = ((bucket - d30_cutoff) / 86_400) as isize;
            if (0..30).contains(&idx) {
                day_samples[idx as usize] += samples;
                day_up[idx as usize] += up;
            }
        }
        let h24_pct = (h24_samples > 0).then(|| ((h24_up as f64 / h24_samples as f64) * 10000.0).round() / 100.0);
        let d30_pct = (d30_samples > 0).then(|| ((d30_up as f64 / d30_samples as f64) * 10000.0).round() / 100.0);
        if let Some(v) = d30_pct {
            d30_pcts.push(v);
        }
        let days_arr: Vec<Value> = day_samples
            .iter()
            .zip(day_up.iter())
            .map(|(s, u)| {
                if *s > 0 {
                    json!(((*u as f64 / *s as f64) * 10000.0).round() / 100.0)
                } else {
                    Value::Null
                }
            })
            .collect();
        let down_arr: Vec<Value> = day_samples
            .iter()
            .zip(day_up.iter())
            .map(|(s, u)| if *s > 0 { json!((*s - *u).max(0)) } else { Value::Null })
            .collect();

        let eff_region = if region.is_empty() { det } else { region };
        let mut obj = json!({
            "id": id,
            "name": name,
            "online": online,
            "availability": {
                "h24": h24_pct,
                "d30": d30_pct,
                "days": days_arr,
                "down": down_arr,
            },
            "group": grp,
            "note": note,
        });
        if let Some(m) = obj.as_object_mut() {
            if !eff_region.is_empty() {
                m.insert("region".into(), json!(eff_region));
            }
            if show_price && price > 0.0 {
                m.insert("price".into(), json!(price));
                if !currency.is_empty() {
                    m.insert("currency".into(), json!(currency));
                }
                if let Some(c) = cycle.filter(|s| !s.is_empty()) {
                    m.insert("cycle".into(), json!(c));
                }
            }
            if show_expiry {
                if let Some(exp) = expiry_opt.filter(|&v| v > 0) {
                    m.insert("expiry".into(), json!(exp));
                }
            }
            if show_traffic {
                m.insert("monthUp".into(), json!(month_up));
                m.insert("monthDown".into(), json!(month_down));
                if quota_gb > 0 {
                    let q_bytes = quota_gb.saturating_mul(1024 * 1024 * 1024);
                    let used = match traffic_calc.trim().to_ascii_lowercase().as_str() {
                        "up" => month_up,
                        "down" => month_down,
                        "max" => month_up.max(month_down),
                        _ => month_up.saturating_add(month_down),
                    };
                    m.insert("quota".into(), json!(q_bytes));
                    m.insert("quotaUsed".into(), json!(used));
                }
            }
            if show_host {
                if !os.is_empty() {
                    m.insert("os".into(), json!(os));
                }
                if !arch.is_empty() {
                    m.insert("arch".into(), json!(arch));
                }
                if !virt.is_empty() {
                    m.insert("virtualization".into(), json!(virt));
                }
                if !cpu_name.is_empty() {
                    m.insert("cpuName".into(), json!(cpu_name));
                }
            }
            if let Some(l) = live {
                m.insert("cpu".into(), json!(l.cpu_usage));
                m.insert("mem".into(), json!(l.memory_usage));
                m.insert("disk".into(), json!(l.disk_usage));
                m.insert("load".into(), json!([l.load1, l.load5, l.load15]));
                if show_traffic {
                    m.insert("speedUp".into(), json!(l.net_out_speed));
                    m.insert("speedDown".into(), json!(l.net_in_speed));
                }
                m.insert("uptime".into(), json!(l.uptime));
                m.insert("tcp".into(), json!(l.tcp_conns));
                m.insert("udp".into(), json!(l.udp_conns));
                if l.cpu_cores > 0 {
                    m.insert("cores".into(), json!(l.cpu_cores));
                }
                if l.mem_total > 0 {
                    m.insert("memUsed".into(), json!(l.mem_used));
                    m.insert("memTotal".into(), json!(l.mem_total));
                }
                if l.disk_total > 0 {
                    m.insert("diskUsed".into(), json!(l.disk_used));
                    m.insert("diskTotal".into(), json!(l.disk_total));
                }
                if l.process_count > 0 {
                    m.insert("procs".into(), json!(l.process_count));
                }
            }
        }
        nodes.push(obj);
    }

    let tot_d30 = if d30_pcts.is_empty() {
        Value::Null
    } else {
        let avg = d30_pcts.iter().sum::<f64>() / d30_pcts.len() as f64;
        json!((avg * 100.0).round() / 100.0)
    };

    let payload = json!({
        "enabled": true,
        "title": title,
        "timezone": "UTC",
        "generatedAt": now_ms,
        "days": day_strs,
        "showTraffic": show_traffic,
        "showHost": show_host,
        "showExpiry": show_expiry,
        "showPrice": show_price,
        "groupBy": group_mode,
        "nodes": nodes,
        "totals": {
            "nodes": nodes.len(),
            "online": online_cnt,
            "speedUp": tot_speed_up,
            "speedDown": tot_speed_down,
            "monthUp": tot_month_up,
            "monthDown": tot_month_down,
            "d30": tot_d30,
        },
    });
    *state.public_status_cache.write().await = Some((std::time::Instant::now(), payload.clone()));
    ok(payload)
}

#[derive(Deserialize)]
pub struct StatusHistoryQuery {
    #[serde(default)]
    pub node: i64,
    #[serde(rename = "nodeId", default)]
    pub node_id: i64,
    #[serde(default)]
    pub range: String,
}

pub async fn public_status_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Query(q): Query<StatusHistoryQuery>,
) -> ApiResult {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit_ns("status_ip", &client_ip, 60, 60)
        .await
    {
        return err_code(429, "请求过于频繁");
    }
    let nid = if q.node > 0 { q.node } else { q.node_id };
    let (range_str, window_ms, bucket_sec) = match q.range.trim() {
        "1h" => ("1h", 3_600_000i64, 15i64),
        "6h" => ("6h", 6 * 3_600_000i64, 60i64),
        "7d" => ("7d", 7 * 86_400_000i64, 1800i64),
        _ => ("24h", 86_400_000i64, 300i64),
    };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let enabled = get_config_value(&conn, "status_page_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return err_code(404, "状态页未启用");
    }
    let show_traffic = read_status_bool(&conn, "status_page_show_traffic", "status_show_traffic", true);
    let hidden_nodes = get_config_value(&conn, "status_page_hidden_nodes")
        .map(|s| parse_hidden_node_ids(&s))
        .unwrap_or_default();

    if nid > 0 {
        let visible: Option<i32> = conn
            .query_row(
                "SELECT status_visible FROM node WHERE id = ?1",
                params![nid],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if visible != Some(1) || hidden_nodes.contains(&nid) {
            return err_code(404, "服务器不存在或未公开");
        }
    }

    let since = Utc::now().timestamp_millis() - window_ms;
    let bucket_ms = (bucket_sec * 1000).max(1000);
    let hidden_filter = if hidden_nodes.is_empty() {
        String::new()
    } else {
        let csv = hidden_nodes
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        format!(" AND m.node_id NOT IN ({csv})")
    };
    let sql = format!(
        "SELECT (m.timestamp / ?3) * ?3 AS bucket_ts,
                AVG(m.cpu_usage), AVG(m.memory_usage), AVG(m.disk_usage), AVG(m.load1),
                CAST(AVG(m.tcp_conns) AS INTEGER), CAST(AVG(m.udp_conns) AS INTEGER),
                CAST(AVG(m.net_in_speed) AS INTEGER), CAST(AVG(m.net_out_speed) AS INTEGER)
         FROM node_metric m JOIN node n ON n.id = m.node_id
         WHERE n.status_visible = 1 AND (?1 = 0 OR m.node_id = ?1) AND m.timestamp >= ?2{hidden_filter}
         GROUP BY (m.timestamp / ?3)
         ORDER BY bucket_ts DESC LIMIT 1000"
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return err_code(-2, "数据库错误");
    };
    let mut points: Vec<Value> = stmt
        .query_map(params![nid, since, bucket_ms], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, f64>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, f64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
            ))
        })
        .ok()
        .map(|it| {
            it.flatten()
                .map(|(ts, cpu, mem, disk, load, tcp, udp, net_in, net_out)| {
                    let mut pt = json!({
                        "t": ts,
                        "cpu": (cpu * 100.0).round() / 100.0,
                        "mem": (mem * 100.0).round() / 100.0,
                        "swap": 0.0,
                        "disk": (disk * 100.0).round() / 100.0,
                        "load": (load * 100.0).round() / 100.0,
                        "tcp": tcp,
                        "udp": udp,
                        "procs": 0,
                    });
                    if show_traffic {
                        pt["netIn"] = json!(net_in);
                        pt["netOut"] = json!(net_out);
                    }
                    pt
                })
                .collect()
        })
        .unwrap_or_default();
    points.reverse();

    ok(json!({
        "range": range_str,
        "bucketSec": bucket_sec,
        "points": points,
    }))
}

pub async fn public_status_ping_history() -> ApiResult {
    ok(json!({ "points": [] }))
}

pub async fn public_status_theme_config(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let enabled = get_config_value(&conn, "status_page_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return err_code(404, "状态页未启用");
    }
    let selected = get_config_value(&conn, "status_theme_selected").unwrap_or_else(|| "default".into());
    if !is_valid_theme_short(&selected) {
        return ok(json!({ "theme": "default", "values": {} }));
    }
    let key = format!("status_theme_cfg_{selected}");
    let values: Value = get_config_value(&conn, &key)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    ok(json!({ "theme": selected, "values": values }))
}

pub async fn status_theme_list(State(state): State<AppState>) -> ApiResult {
    let selected = state
        .db
        .get()
        .ok()
        .and_then(|c| get_config_value(&c, "status_theme_selected"))
        .unwrap_or_else(|| "default".into());
    ok(json!({
        "apiVersion": 1,
        "selected": selected,
        "themes": [
            {
                "name": "FLYX 默认主题",
                "short": "default",
                "description": "内置现代状态页主题",
                "version": state.cfg.version,
                "author": "FLYX",
                "url": "",
                "flyxApi": 1,
                "selected": selected == "default",
                "builtin": true,
                "preview": false,
            }
        ]
    }))
}

pub async fn status_theme_select(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let short = {
        let s = str_field(&req, &["short"]);
        if s.is_empty() { "default".into() } else { s }
    };
    if !is_valid_theme_short(&short) {
        return err_msg("主题标识格式无效");
    }
    if let Ok(conn) = state.db.get() {
        let _ = set_config_value(&conn, "status_theme_selected", &short);
    }
    ok_empty()
}

pub async fn status_theme_delete() -> ApiResult {
    ok_empty()
}

pub async fn status_theme_config_get(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let short = {
        let s = str_field(&req, &["short"]);
        if s.is_empty() { "default".into() } else { s }
    };
    if !is_valid_theme_short(&short) {
        return err_msg("主题标识格式无效");
    }
    let values: Value = state
        .db
        .get()
        .ok()
        .and_then(|c| get_config_value(&c, &format!("status_theme_cfg_{short}")))
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    ok(json!({ "theme": short, "values": values }))
}

pub async fn status_theme_config_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let short = {
        let s = str_field(&req, &["short"]);
        if s.is_empty() { "default".into() } else { s }
    };
    if !is_valid_theme_short(&short) {
        return err_msg("主题标识格式无效");
    }
    let values = req.get("values").map(|v| v.to_string()).unwrap_or_else(|| "{}".into());
    if let Ok(conn) = state.db.get() {
        let _ = set_config_value(&conn, &format!("status_theme_cfg_{short}"), &values);
    }
    ok_empty()
}

pub async fn status_theme_stub() -> ApiResult {
    err_msg("当前仅内置默认状态页主题")
}

pub async fn serve_status_root(State(state): State<AppState>) -> impl IntoResponse {
    serve_status_asset(&state, "index.html").await
}

pub async fn serve_status_path(
    State(state): State<AppState>,
    Path(path): Path<String>,
) -> impl IntoResponse {
    let clean = path.trim_start_matches('/');
    let rel = if clean.is_empty() { "index.html" } else { clean };
    serve_status_asset(&state, rel).await
}

async fn serve_status_asset(state: &AppState, rel_path: &str) -> impl IntoResponse {
    let base_dir: PathBuf = state.cfg.builtin_status_theme_dir.clone();
    if rel_path.contains("..") || rel_path.contains('\\') || rel_path.contains('\0') {
        return (StatusCode::BAD_REQUEST, "invalid path").into_response();
    }
    let Ok(canon_base) = tokio::fs::canonicalize(&base_dir).await else {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body><h3>FLYX Status Page</h3><p>Status theme not built yet.</p></body></html>".as_bytes().to_vec(),
        )
            .into_response();
    };
    let candidate = canon_base.join(rel_path);
    let target = match tokio::fs::canonicalize(&candidate).await {
        Ok(canon_t) if canon_t.starts_with(&canon_base) && canon_t.is_file() => canon_t,
        _ => {
            if is_missing_asset_path(rel_path) {
                return (StatusCode::NOT_FOUND, "not found").into_response();
            }
            let fallback = canon_base.join("index.html");
            match tokio::fs::canonicalize(&fallback).await {
                Ok(canon_fb) if canon_fb.starts_with(&canon_base) => canon_fb,
                _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
            }
        }
    };
    match tokio::fs::read(&target).await {
        Ok(bytes) => {
            let mime = guess_mime(&target);
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, mime.parse().unwrap());
            if let Some(cc) = asset_cache_control(&canon_base, &target) {
                headers.insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static(cc));
            }
            (StatusCode::OK, headers, bytes).into_response()
        }
        Err(_) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body><h3>FLYX Status Page</h3><p>Status theme not built yet.</p></body></html>".as_bytes().to_vec(),
        )
            .into_response(),
    }
}

pub fn asset_cache_control(base_dir: &std::path::Path, target: &std::path::Path) -> Option<&'static str> {
    let fname = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(fname, "index.html" | "sw.js" | "manifest.webmanifest")
        || (fname.starts_with("workbox-") && fname.ends_with(".js"))
    {
        return Some("no-cache");
    }
    if target
        .strip_prefix(base_dir)
        .ok()
        .and_then(|rel| rel.components().next())
        .and_then(|c| c.as_os_str().to_str())
        == Some("assets")
    {
        return Some("public, max-age=31536000, immutable");
    }
    None
}

pub fn guess_mime(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn_with(pairs: &[(&str, &str)]) -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE vite_config (name TEXT PRIMARY KEY, value TEXT NOT NULL, time INTEGER NOT NULL DEFAULT 0);",
        )
        .unwrap();
        for (k, v) in pairs {
            set_config_value(&conn, k, v).unwrap();
        }
        conn
    }

    #[test]
    fn status_show_defaults_match_frontend() {
        let conn = conn_with(&[]);
        // Unset: traffic on, host/expiry/price off (status-page-card.tsx).
        assert!(read_status_bool(&conn, "status_page_show_traffic", "status_show_traffic", true));
        assert!(!read_status_bool(&conn, "status_page_show_host", "", false));
        assert!(!read_status_bool(&conn, "status_page_show_expiry", "", false));
        assert!(!read_status_bool(&conn, "status_page_show_price", "", false));
    }

    #[test]
    fn status_show_saved_values_win() {
        let conn = conn_with(&[
            ("status_page_show_traffic", "false"),
            ("status_page_show_host", "true"),
            ("status_page_show_expiry", "true"),
            ("status_page_show_price", "true"),
        ]);
        assert!(!read_status_bool(&conn, "status_page_show_traffic", "status_show_traffic", true));
        assert!(read_status_bool(&conn, "status_page_show_host", "", false));
        assert!(read_status_bool(&conn, "status_page_show_expiry", "", false));
        assert!(read_status_bool(&conn, "status_page_show_price", "", false));
    }
}
