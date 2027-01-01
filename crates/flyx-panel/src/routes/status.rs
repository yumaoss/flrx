use crate::db::{get_config_value, set_config_value};
use crate::routes::helpers::{
    billing_cycle_start_sec, effective_traffic_adjust, err_code, err_msg, extract_client_ip, ok, ok_empty, str_field, ApiResult,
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

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Status-page title: the saved title, else the app name, else a
/// built-in default. Blank/whitespace counts as unset at each step.
fn resolve_status_title(title: Option<&str>, app_name: Option<&str>) -> String {
    for cand in [title, app_name] {
        if let Some(t) = cand.map(str::trim).filter(|t| !t.is_empty()) {
            return t.to_string();
        }
    }
    "FLYX 状态页".to_string()
}

/// Resolve the grouping mode the page receives ("group" | "region").
/// "group"/"region" pass through; "auto", blank and anything else
/// resolve to "group" when any visible node has a group, else "region".
fn resolve_group_mode(raw: &str, any_visible_group: bool) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "group" => "group",
        "region" => "region",
        _ if any_visible_group => "group",
        _ => "region",
    }
}

/// Node expiry as a YYYY-MM-DD date string. `expiry_time` is stored as
/// ms at local midnight of the date the admin picked; formatting in
/// UTC+8 (the panel's display convention, cf. jobs/notify) recovers
/// that date instead of shifting it a day earlier in UTC.
fn expiry_date_str(expiry_ms: i64) -> Option<String> {
    if expiry_ms <= 0 {
        return None;
    }
    let tz = chrono::FixedOffset::east_opt(8 * 3600)?;
    chrono::DateTime::from_timestamp_millis(expiry_ms)
        .map(|t| t.with_timezone(&tz).format("%Y-%m-%d").to_string())
}

/// Swap usage percent, `None` when the node has no swap.
fn swap_usage_pct(swap_used: u64, swap_total: u64) -> Option<f64> {
    (swap_total > 0).then(|| {
        ((swap_used.min(swap_total) as f64 / swap_total as f64) * 10_000.0).round() / 100.0
    })
}

/// (range, window_ms, metric bucket_sec, ping bucket_sec) for a range
/// query value; unknown/blank falls back to 24h like the page default.
fn status_range(range: &str) -> (&'static str, i64, i64, i64) {
    match range.trim() {
        "1h" => ("1h", 3_600_000, 15, 60),
        "6h" => ("6h", 6 * 3_600_000, 60, 300),
        "7d" => ("7d", 7 * 86_400_000, 1800, 3600),
        _ => ("24h", 86_400_000, 300, 900),
    }
}

const MAX_PING_POINTS: usize = 32;
const MAX_PING_SAMPLES: usize = 240;

struct PingRow {
    node_id: i64,
    point_id: Option<i64>,
    name: String,
    latency_ms: f64,
    loss_pct: f64,
    ok: bool,
    route: String,
    route_v6: String,
}

#[derive(Default)]
struct PingAcc {
    point_id: Option<i64>,
    name: String,
    samples: Vec<f64>,
    loss_sum: f64,
    count: usize,
    latest_ms: Option<f64>,
    route: String,
    route_v6: String,
}

/// Build each node's `ping[]` from latency rows (oldest first):
/// latest round's ms (null when it failed), mean loss over the rows,
/// samples oldest-first with -1 for a failed round, and the return
/// route when known (latest non-empty on the rows, else the
/// `node_route` fallback keyed by (node_id, point name)).
fn build_node_pings(
    rows: &[PingRow],
    route_fallback: &HashMap<(i64, String), (String, String)>,
    points_by_id: &HashMap<i64, crate::probe_point::ProbePoint>,
) -> HashMap<i64, Vec<Value>> {
    let mut order: Vec<(i64, String)> = Vec::new();
    let mut accs: HashMap<(i64, String), PingAcc> = HashMap::new();
    let mut points_per_node: HashMap<i64, usize> = HashMap::new();
    for row in rows {
        // Identity is point_id for dual-written rows; legacy NULL
        // rows group by name.
        let identity = match row.point_id {
            Some(id) => format!("id:{id}"),
            None => format!("name:{}", row.name),
        };
        let key = (row.node_id, identity);
        if !accs.contains_key(&key) {
            let n = points_per_node.entry(row.node_id).or_insert(0);
            if *n >= MAX_PING_POINTS {
                continue;
            }
            *n += 1;
            order.push(key.clone());
        }
        let acc = accs.entry(key).or_default();
        acc.point_id = row.point_id;
        acc.name = row.name.clone();
        acc.count += 1;
        acc.loss_sum += row.loss_pct.clamp(0.0, 100.0);
        if row.ok {
            let ms = round1(row.latency_ms.max(0.0));
            acc.latest_ms = Some(ms);
            acc.samples.push(ms);
        } else {
            acc.latest_ms = None;
            acc.samples.push(-1.0);
        }
        if !row.route.trim().is_empty() {
            acc.route = row.route.trim().to_string();
        }
        if !row.route_v6.trim().is_empty() {
            acc.route_v6 = row.route_v6.trim().to_string();
        }
    }
    let mut out: HashMap<i64, Vec<Value>> = HashMap::new();
    for (node_id, identity) in order {
        let Some(acc) = accs.remove(&(node_id, identity)) else {
            continue;
        };
        let point = acc.point_id.and_then(|id| points_by_id.get(&id));
        let name = point.map(|p| p.name.clone()).unwrap_or_else(|| acc.name.clone());
        let (mut route, mut route_v6) = (acc.route, acc.route_v6);
        if route.is_empty() || route_v6.is_empty() {
            if let Some((fr, fv6)) = route_fallback.get(&(node_id, name.clone())) {
                if route.is_empty() {
                    route = fr.trim().to_string();
                }
                if route_v6.is_empty() {
                    route_v6 = fv6.trim().to_string();
                }
            }
        }
        let samples = if acc.samples.len() > MAX_PING_SAMPLES {
            &acc.samples[acc.samples.len() - MAX_PING_SAMPLES..]
        } else {
            &acc.samples[..]
        };
        let mut obj = json!({
            "pointId": acc.point_id,
            "name": name,
            "region": point.map(|p| p.region.clone()).unwrap_or_default(),
            "provider": point.map(|p| p.provider.clone()).unwrap_or_default(),
            "countryCode": point.map(|p| p.country_code.clone()).unwrap_or_default(),
            "ms": acc.latest_ms,
            "loss": if acc.count > 0 { round1(acc.loss_sum / acc.count as f64) } else { 0.0 },
            "samples": samples,
        });
        if !route.is_empty() && route != "未识别" {
            obj["route"] = json!(route);
        }
        if !route_v6.is_empty() && route_v6 != "未识别" && route_v6 != route {
            obj["routeV6"] = json!(route_v6);
        }
        out.entry(node_id).or_default().push(obj);
    }
    out
}

/// Last hour of latency rounds for the given (already visible,
/// non-hidden) nodes, as `ping[]` per node id.
fn load_node_pings(
    conn: &rusqlite::Connection,
    visible_ids: &[i64],
    since_ms: i64,
) -> HashMap<i64, Vec<Value>> {
    if visible_ids.is_empty() {
        return HashMap::new();
    }
    let csv = visible_ids
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(",");
    // Newest-first with a cap, then reversed: a pathological probe
    // rate drops the oldest rounds, never the latest.
    let sql = format!(
        "SELECT node_id, point_id, point_name, latency_ms, loss_pct, ok, route, route_v6
         FROM node_latency_history
         WHERE node_id IN ({csv}) AND checked_at >= ?1
         ORDER BY checked_at DESC, id DESC LIMIT 20000"
    );
    let mut rows: Vec<PingRow> = conn
        .prepare(&sql)
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(params![since_ms], |r| {
                Ok(PingRow {
                    node_id: r.get(0)?,
                    point_id: r.get(1)?,
                    name: r.get(2)?,
                    latency_ms: r.get(3)?,
                    loss_pct: r.get(4)?,
                    ok: r.get::<_, i32>(5)? != 0,
                    route: r.get(6)?,
                    route_v6: r.get(7)?,
                })
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    rows.reverse();

    // Return routes traced separately (node_route JSON points) fill
    // in where the latency rows carry none.
    let mut route_fallback: HashMap<(i64, String), (String, String)> = HashMap::new();
    let route_sql = format!("SELECT node_id, data FROM node_route WHERE node_id IN ({csv})");
    if let Ok(mut stmt) = conn.prepare(&route_sql) {
        if let Ok(it) = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        }) {
            for (node_id, data) in it.flatten() {
                let Ok(v) = serde_json::from_str::<Value>(&data) else {
                    continue;
                };
                let Some(points) = v.get("points").and_then(|p| p.as_array()) else {
                    continue;
                };
                for pt in points {
                    let Some(name) = pt.get("name").and_then(|n| n.as_str()) else {
                        continue;
                    };
                    let route = pt
                        .get("route")
                        .and_then(|n| n.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let route_v6 = pt
                        .get("routeV6")
                        .and_then(|n| n.as_str())
                        .unwrap_or_default()
                        .to_string();
                    if !route.is_empty() || !route_v6.is_empty() {
                        route_fallback.insert((node_id, name.to_string()), (route, route_v6));
                    }
                }
            }
        }
    }
    let points_by_id: HashMap<i64, crate::probe_point::ProbePoint> =
        crate::probe_point::list_points(conn)
            .into_iter()
            .map(|p| (p.id, p))
            .collect();
    build_node_pings(&rows, &route_fallback, &points_by_id)
}

/// Bucketed ping history series: one entry per point name, samples
/// oldest-first; a bucket's ms is the mean of its successful rounds
/// (null when every round in it failed), loss the mean loss.
fn load_ping_history(
    conn: &rusqlite::Connection,
    nid: i64,
    hidden_nodes: &HashSet<i64>,
    since_ms: i64,
    bucket_ms: i64,
) -> Vec<Value> {
    let hidden_filter = if hidden_nodes.is_empty() {
        String::new()
    } else {
        let csv = hidden_nodes
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        format!(" AND h.node_id NOT IN ({csv})")
    };
    // Identity is point_id for dual-written rows; legacy NULL rows
    // group by name. Display metadata comes from the stored point.
    // Group by identity only: (point_id, bucket), with the name
    // joining the key solely for legacy NULL point_id rows. A
    // renamed point must not split one bucket into two rows of
    // the same series; the display name is the newest stored one.
    let sql = format!(
        "SELECT h.point_id,
                (SELECT h2.point_name FROM node_latency_history h2
                 WHERE h2.point_id IS h.point_id
                   AND (h.point_id IS NOT NULL OR h2.point_name = h.point_name)
                 ORDER BY h2.checked_at DESC, h2.id DESC LIMIT 1),
                (h.checked_at / ?3) * ?3 AS bucket_ts,
                AVG(CASE WHEN h.ok != 0 THEN h.latency_ms END), AVG(h.loss_pct)
         FROM node_latency_history h JOIN node n ON n.id = h.node_id
         WHERE n.status_visible = 1 AND COALESCE(n.forward_mode, 'agent') != 'external'
           AND (?1 = 0 OR h.node_id = ?1) AND h.checked_at >= ?2{hidden_filter}
         GROUP BY h.point_id,
                  CASE WHEN h.point_id IS NULL THEN h.point_name END, bucket_ts
         ORDER BY bucket_ts ASC, 2 ASC LIMIT 8192"
    );
    let rows: Vec<(Option<i64>, String, i64, Option<f64>, f64)> = conn
        .prepare(&sql)
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(params![nid, since_ms, bucket_ms.max(1000)], |r| {
                Ok((
                    r.get::<_, Option<i64>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<f64>>(3)?,
                    r.get::<_, f64>(4)?,
                ))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();

    let points_by_id: HashMap<i64, crate::probe_point::ProbePoint> =
        crate::probe_point::list_points(conn)
            .into_iter()
            .map(|p| (p.id, p))
            .collect();
    let mut order: Vec<String> = Vec::new();
    let mut series: HashMap<String, (Option<i64>, String, Vec<Value>)> = HashMap::new();
    for (point_id, name, t, ms, loss) in rows {
        let key = match point_id {
            Some(id) => format!("id:{id}"),
            None => format!("name:{name}"),
        };
        if !series.contains_key(&key) {
            if order.len() >= MAX_PING_POINTS {
                continue;
            }
            order.push(key.clone());
            series.insert(key.clone(), (point_id, name, Vec::new()));
        }
        series.get_mut(&key).unwrap().2.push(json!({
            "t": t,
            "ms": ms.map(|v| round1(v.max(0.0))),
            "loss": round1(loss.clamp(0.0, 100.0)),
        }));
    }
    order
        .into_iter()
        .filter_map(|key| {
            let (point_id, name, mut samples) = series.remove(&key)?;
            if samples.len() > 400 {
                samples.drain(..samples.len() - 400);
            }
            let point = point_id.and_then(|id| points_by_id.get(&id));
            Some(json!({
                "pointId": point_id,
                "name": point.map(|p| p.name.clone()).unwrap_or(name),
                "region": point.map(|p| p.region.clone()).unwrap_or_default(),
                "provider": point.map(|p| p.provider.clone()).unwrap_or_default(),
                "countryCode": point.map(|p| p.country_code.clone()).unwrap_or_default(),
                "samples": samples,
            }))
        })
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
) -> axum::response::Response {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit_ns("status_page_ip", &client_ip, 60, 60)
        .await
    {
        return crate::routes::helpers::api_error_response(429, "请求过于频繁");
    }

    if let Some((cached_at, payload)) = state.public_status_cache.read().await.as_ref() {
        if cached_at.elapsed() < std::time::Duration::from_secs(5) {
            return ok(payload.clone()).into_response();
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

    let (title, show_traffic, show_host, show_expiry, show_price, group_mode_raw, rows_data, mut ping_by_node) = {
        let Ok(conn) = state.db.get() else {
            return crate::routes::helpers::api_error_response(-2, "数据库错误");
        };
        let enabled = get_config_value(&conn, "status_page_enabled")
            .map(|v| v == "true")
            .unwrap_or(false);
        if !enabled {
            return crate::routes::helpers::api_error_response(404, "状态页未启用");
        }
        let title = resolve_status_title(
            get_config_value(&conn, "status_page_title").as_deref(),
            get_config_value(&conn, "app_name").as_deref(),
        );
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
            "SELECT id, name, region, region_detected, group_name, public_note, host_os, host_kernel, host_arch, host_cpu_name, host_virtualization, status_visible, price, currency, renewal_cycle, traffic_quota_gb, expiry_time, traffic_reset_day, traffic_adjust_up, traffic_adjust_down, traffic_calc, COALESCE(traffic_adjust_period, 0)
             FROM node WHERE COALESCE(forward_mode, 'agent') != 'external' ORDER BY inx ASC, id ASC",
        ) else {
            return crate::routes::helpers::api_error_response(-2, "数据库错误");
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
                    r.get::<_, i64>(21)?,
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
                    if let Some(&since) = node_since.get(&r.0) {
                        let (inf, outf) = raw_totals.get(&r.0).copied().unwrap_or((0, 0));
                        let (adj_up, adj_down) =
                            effective_traffic_adjust(r.18, r.19, r.21, since);
                        month_traffic.insert(
                            r.0,
                            (
                                inf.saturating_add(adj_down).max(0),
                                outf.saturating_add(adj_up).max(0),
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
        // Ping only ever covers the nodes the page shows.
        let visible_ids: Vec<i64> = visible_rows.iter().map(|(r, _, _)| r.0).collect();
        let ping_by_node = load_node_pings(&conn, &visible_ids, now_ms - 3_600_000);
        (
            title,
            show_traffic,
            show_host,
            show_expiry,
            show_price,
            group_mode,
            visible_rows,
            ping_by_node,
        )
    };

    let any_visible_group = rows_data.iter().any(|(r, _, _)| !r.4.trim().is_empty());
    let group_mode = resolve_group_mode(&group_mode_raw, any_visible_group);
    let online_ids = state.ws.online_node_ids().await;
    let mut nodes = Vec::new();
    let mut online_cnt = 0usize;
    let mut tot_speed_up = 0i64;
    let mut tot_speed_down = 0i64;
    let mut tot_month_up = 0i64;
    let mut tot_month_down = 0i64;
    let mut d30_pcts = Vec::new();

    for (
        (id, name, region, det, grp, note, os, _kernel, arch, cpu_name, virt, _visible, price, currency, cycle, quota_gb, expiry_opt, _, _, _, traffic_calc, _),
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
                if let Some(exp) = expiry_opt.and_then(expiry_date_str) {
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
            m.insert(
                "ping".into(),
                json!(ping_by_node.remove(&id).unwrap_or_default()),
            );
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
                if let Some(swap) = swap_usage_pct(l.swap_used, l.swap_total) {
                    m.insert("swap".into(), json!(swap));
                    m.insert("swapUsed".into(), json!(l.swap_used));
                    m.insert("swapTotal".into(), json!(l.swap_total));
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
    ok(payload).into_response()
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

/// Short-TTL bounded cache for unauthenticated status history queries
/// (`public_status_history` and `public_status_ping_history`), capping
/// SQLite 7-day GROUP BY load under public traffic bursts.
static STATUS_HISTORY_CACHE: std::sync::OnceLock<
    std::sync::Mutex<HashMap<String, (std::time::Instant, Value)>>,
> = std::sync::OnceLock::new();

fn hidden_nodes_key(hidden_nodes: &HashSet<i64>) -> String {
    let mut ids: Vec<i64> = hidden_nodes.iter().copied().collect();
    ids.sort_unstable();
    ids.iter().map(|id| id.to_string()).collect::<Vec<_>>().join(",")
}

/// Drop every cached public history/ping response (visibility/config/node
/// edits call this through `AppState::invalidate_public_status_cache`).
pub fn invalidate_status_history_cache() {
    if let Some(cache) = STATUS_HISTORY_CACHE.get() {
        if let Ok(mut map) = cache.lock() {
            map.clear();
        }
    }
}

fn status_history_cache_get(key: &str) -> Option<Value> {
    let map = STATUS_HISTORY_CACHE
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
        .ok()?;
    map.get(key)
        .filter(|(ts, _)| ts.elapsed() < std::time::Duration::from_secs(15))
        .map(|(_, v)| v.clone())
}

fn status_history_cache_put(key: String, val: Value) {
    if let Ok(mut map) = STATUS_HISTORY_CACHE
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
    {
        if map.len() >= 256 {
            let ttl = std::time::Duration::from_secs(15);
            map.retain(|_, (ts, _)| ts.elapsed() < ttl);
            if map.len() >= 256 {
                map.clear();
            }
        }
        map.insert(key, (std::time::Instant::now(), val));
    }
}

pub async fn public_status_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Query(q): Query<StatusHistoryQuery>,
) -> axum::response::Response {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit_ns("status_hist_ip", &client_ip, 60, 60)
        .await
    {
        return crate::routes::helpers::api_error_response(429, "请求过于频繁");
    }
    let nid = if q.node > 0 { q.node } else { q.node_id };
    let (range_str, window_ms, bucket_sec, _) = status_range(&q.range);
    let Ok(conn) = state.db.get() else {
        return crate::routes::helpers::api_error_response(-2, "数据库错误");
    };
    let enabled = get_config_value(&conn, "status_page_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return crate::routes::helpers::api_error_response(404, "状态页未启用");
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
            return crate::routes::helpers::api_error_response(404, "服务器不存在或未公开");
        }
    }

    let hidden_key = hidden_nodes_key(&hidden_nodes);
    let cache_key = format!("hist:{nid}:{range_str}:{show_traffic}:{hidden_key}");
    if let Some(cached) = status_history_cache_get(&cache_key) {
        return ok(cached).into_response();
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
                CAST(AVG(m.net_in_speed) AS INTEGER), CAST(AVG(m.net_out_speed) AS INTEGER),
                AVG(m.swap_usage), CAST(AVG(m.process_count) AS INTEGER)
         FROM node_metric m JOIN node n ON n.id = m.node_id
         WHERE n.status_visible = 1 AND COALESCE(n.forward_mode, 'agent') != 'external'
           AND (?1 = 0 OR m.node_id = ?1) AND m.timestamp >= ?2{hidden_filter}
         GROUP BY (m.timestamp / ?3)
         ORDER BY bucket_ts DESC LIMIT 1000"
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return crate::routes::helpers::api_error_response(-2, "数据库错误");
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
                r.get::<_, f64>(9)?,
                r.get::<_, i64>(10)?,
            ))
        })
        .ok()
        .map(|it| {
            it.flatten()
                .map(|(ts, cpu, mem, disk, load, tcp, udp, net_in, net_out, swap, procs)| {
                    // Rows recorded before swap/process columns existed
                    // carry the column default 0 and average in as 0.
                    let mut pt = json!({
                        "t": ts,
                        "cpu": (cpu * 100.0).round() / 100.0,
                        "mem": (mem * 100.0).round() / 100.0,
                        "swap": (swap * 100.0).round() / 100.0,
                        "disk": (disk * 100.0).round() / 100.0,
                        "load": (load * 100.0).round() / 100.0,
                        "tcp": tcp,
                        "udp": udp,
                        "procs": procs,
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

    let body = json!({
        "nodeId": nid,
        "range": range_str,
        "bucketSec": bucket_sec,
        "points": points,
    });
    status_history_cache_put(cache_key, body.clone());
    ok(body).into_response()
}

pub async fn public_status_ping_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Query(q): Query<StatusHistoryQuery>,
) -> axum::response::Response {
    // Same gate as public_status_history: rate limit, page switch,
    // and a named node must be visible and not hidden.
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit_ns("status_ping_ip", &client_ip, 60, 60)
        .await
    {
        return crate::routes::helpers::api_error_response(429, "请求过于频繁");
    }
    let nid = if q.node > 0 { q.node } else { q.node_id };
    let (range_str, window_ms, _, bucket_sec) = status_range(&q.range);
    let Ok(conn) = state.db.get() else {
        return crate::routes::helpers::api_error_response(-2, "数据库错误");
    };
    let enabled = get_config_value(&conn, "status_page_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return crate::routes::helpers::api_error_response(404, "状态页未启用");
    }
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
            return crate::routes::helpers::api_error_response(404, "服务器不存在或未公开");
        }
    }
    let cache_key = format!("ping:{nid}:{range_str}:{}", hidden_nodes_key(&hidden_nodes));
    if let Some(cached) = status_history_cache_get(&cache_key) {
        return ok(cached).into_response();
    }
    let since = Utc::now().timestamp_millis() - window_ms;
    let points = load_ping_history(&conn, nid, &hidden_nodes, since, bucket_sec * 1000);
    let body = json!({
        "nodeId": nid,
        "range": range_str,
        "bucketSec": bucket_sec,
        "points": points,
    });
    status_history_cache_put(cache_key, body.clone());
    ok(body).into_response()
}

// ---- Status page themes -------------------------------------------------
//
// A theme package is a .tar.gz (what the panel UI uploads / GitHub
// releases ship) or .zip containing theme.json + index.html at the root
// (or under a single top-level folder) plus static assets. Installed
// themes live in cfg.status_themes_dir/<short>/; the selected theme is
// served at /status/, falling back to the builtin theme whenever the
// selected one is missing or invalid. The data APIs under
// /api/v1/public/status* are theme-independent and unchanged.

const THEME_PACKAGE_MAX_BYTES: usize = 32 * 1024 * 1024;
const THEME_EXTRACTED_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Per-file cap, enforced both at install time and when serving: a
/// file larger than this could not have come from a valid package.
const THEME_FILE_MAX_BYTES: u64 = 32 * 1024 * 1024;
const THEME_MAX_ENTRIES: usize = 2000;
/// theme.json cap, checked before reading (not just after) so a huge
/// manifest placed on disk is never loaded into memory.
const THEME_MANIFEST_MAX_BYTES: u64 = 256 * 1024;
/// Hard cap on the tar stream the GzDecoder may produce: extracted
/// data plus generous per-entry header/padding/pax overhead. Without
/// it, entries we skip without reading (directories, pax extensions
/// the tar crate consumes internally) could declare gigabytes of
/// zero padding and keep the decoder spinning on a small package;
/// past this cap the stream reads as truncated and the package is
/// refused.
const THEME_TAR_DECOMPRESSED_MAX_BYTES: u64 =
    THEME_EXTRACTED_MAX_BYTES + (THEME_MAX_ENTRIES as u64) * 4096 + 1024 * 1024;
const THEME_API_VERSION: i64 = 1;

/// CSP for third-party status-theme documents (/status*, /status-preview*
/// when an installed theme is actually served). `sandbox allow-scripts`
/// without `allow-same-origin` puts the theme in an opaque origin: its
/// scripts run, but they cannot read panel storage/cookies or make
/// credentialed same-origin calls, so a hostile theme previewed by an
/// admin cannot drive admin APIs. Because the origin is opaque, `'self'`
/// would match nothing, so subresources and fetches are allowed by scheme
/// instead; the public status data APIs answer with
/// `Access-Control-Allow-Origin: *` (no credentials) so the sandboxed
/// page can still load its data. Inline theme scripts are allowed for the
/// same reason: inside the sandbox they hold no panel privileges. No
/// allow-top-navigation/popups/forms: theme links can navigate the status
/// tab itself but cannot hijack the panel tab.
///
/// The builtin theme is first-party panel code sharing modules with the
/// panel frontend (site config, theme registry, session hints), so it is
/// served with the panel CSP instead — sandboxing it made the document an
/// opaque origin where every storage access throws and the page rendered
/// blank. `serve_status_asset` presets the CSP by theme kind and the
/// security-headers middleware respects a preset header; status paths
/// whose handler presets nothing (disabled page, rejected preview, …)
/// still fall back to this sandbox CSP in the middleware.
/// Fail-closed CSP used by middleware for status paths that preset no
/// header of their own (disabled page, rejected preview, ...).
pub const STATUS_THEME_CSP_FALLBACK: &str = "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; media-src data: blob:; worker-src blob:; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Host-bound sandboxed CSP for status theme documents/assets. Theme
/// scripts run in an opaque origin and may only load resources/fetch
/// from the panel origin (`origin_sources`), never arbitrary remote
/// hosts (blocks third-party theme exfiltration/beaconing). `origin_sources`
/// is derived from the request Host; both schemes of that exact host
/// are allowed so local HTTP previews and HTTPS deployments work.
pub fn status_theme_csp(origin_sources: &str) -> String {
    format!(
        "sandbox allow-scripts; default-src 'none'; script-src {origin_sources} 'unsafe-inline' 'wasm-unsafe-eval'; style-src {origin_sources} 'unsafe-inline'; img-src {origin_sources} data: blob:; font-src {origin_sources} data:; connect-src {origin_sources}; media-src {origin_sources} data: blob:; worker-src blob:; manifest-src {origin_sources}; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
}

fn csp_origin_sources(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && h.len() <= 255
                && h.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b':' | b'-' | b'[' | b']')
                })
        });
    match host {
        Some(h) => format!("https://{h} http://{h}"),
        // No usable Host header (HTTP/1.0): keep scheme-only matching
        // rather than breaking asset loads; browsers always send Host.
        None => "https:".to_string(),
    }
}

/// Paths that serve theme documents/assets. The handler presets the CSP
/// by theme kind (builtin: panel CSP, third-party: sandbox); the
/// middleware's sandbox fallback covers responses that preset nothing.
/// Exact `/status` plus the two prefixes; lookalikes such as
/// `/statuspage` are panel routes, not themes.
pub fn is_status_theme_path(path: &str) -> bool {
    path == "/status" || path.starts_with("/status/") || path.starts_with("/status-preview/")
}

/// Public status data APIs the sandboxed theme page reads cross-origin
/// (opaque origin). These get credential-free CORS in the security
/// headers middleware; admin APIs never do.
pub fn is_public_status_api_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/public/status"
            | "/api/v1/public/status/history"
            | "/api/v1/public/status/ping-history"
            | "/api/v1/public/status/theme-config"
    )
}

/// Preflight for the public status APIs (a theme fetch with custom
/// headers from its opaque origin). The CORS headers themselves are
/// added by the security headers middleware; no credentials are allowed.
pub async fn public_status_options() -> impl IntoResponse {
    StatusCode::NO_CONTENT
}

/// Whether the public status page is switched on. Theme documents are
/// not served at all while it is off (admin preview excepted).
fn status_page_enabled(state: &AppState) -> bool {
    state
        .db
        .get()
        .ok()
        .and_then(|c| get_config_value(&c, "status_page_enabled"))
        .map(|v| v == "true")
        .unwrap_or(false)
}

#[derive(Debug, Clone)]
struct ThemeManifest {
    name: String,
    short: String,
    description: String,
    version: String,
    author: String,
    /// Self-declared homepage from theme.json. Parsed for completeness
    /// but never used as an update source (see `theme_source_url`).
    #[allow(dead_code)]
    url: String,
    flyx_api: i64,
    config: Value,
    preview: Option<String>,
}

fn manifest_str(v: &Value, key: &str, max: usize) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .chars()
        .take(max)
        .collect()
}

/// Parse and validate theme.json. `short` is the install directory name,
/// so it must be a plain identifier and may not shadow the builtin.
fn parse_theme_manifest(bytes: &[u8]) -> Result<ThemeManifest, String> {
    if bytes.len() as u64 > THEME_MANIFEST_MAX_BYTES {
        return Err("theme.json 过大".into());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("theme.json 解析失败: {e}"))?;
    if !v.is_object() {
        return Err("theme.json 必须是 JSON 对象".into());
    }
    let short = manifest_str(&v, "short", 64);
    if !is_valid_theme_short(&short) || short == "default" {
        return Err("theme.json 的 short 无效（字母/数字/-/_，且不能为 default）".into());
    }
    let name = manifest_str(&v, "name", 100);
    if name.is_empty() {
        return Err("theme.json 缺少 name".into());
    }
    let flyx_api = v.get("flyxApi").and_then(|x| x.as_i64()).unwrap_or(1);
    if flyx_api > THEME_API_VERSION {
        return Err(format!(
            "主题需要 flyxApi {flyx_api}，当前面板只支持 {THEME_API_VERSION}"
        ));
    }
    let config = v.get("config").cloned().unwrap_or_else(|| json!([]));
    if !config.is_array() {
        return Err("theme.json 的 config 必须是数组".into());
    }
    let preview = v
        .get("preview")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(p) = &preview {
        validate_theme_preview_path(p)?;
    }
    Ok(ThemeManifest {
        name,
        short,
        description: manifest_str(&v, "description", 500),
        version: manifest_str(&v, "version", 64),
        author: manifest_str(&v, "author", 100),
        url: manifest_str(&v, "url", 500),
        flyx_api,
        config,
        preview,
    })
}

/// Preview thumbnails are served from `/api/v1/status-theme/preview` on the
/// main panel origin, so they MUST be safe raster images only — never active
/// document types like `.html`, `.htm`, `.svg`, or `.js`.
fn validate_theme_preview_path(raw: &str) -> Result<String, String> {
    let Some(joined) = validate_theme_entry_path(raw)? else {
        return Err(format!("主题预览图路径无效: {raw:?}"));
    };
    let ext = joined
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    const SAFE_PREVIEW_EXTS: &[&str] = &["png", "jpg", "jpeg", "webp", "gif", "ico", "avif"];
    if !SAFE_PREVIEW_EXTS.contains(&ext.as_str()) {
        return Err(format!(
            "主题预览图仅允许静态位图格式（png/jpg/webp/gif/ico/avif），不允许: {joined}"
        ));
    }
    Ok(joined)
}

/// Validate one package entry path; returns the normalized relative path,
/// or None for a directory entry. Rejects absolute paths, `..`, backslash
/// tricks, dotfiles and non-whitelisted extensions.
fn validate_theme_entry_path(raw: &str) -> Result<Option<String>, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains('\\') || raw.contains('\0') {
        return Err(format!("主题包内路径无效: {raw:?}"));
    }
    if raw.starts_with('/') || raw.chars().nth(1) == Some(':') {
        return Err(format!("主题包内不允许绝对路径: {raw}"));
    }
    let is_dir = raw.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => continue,
            ".." => return Err(format!("主题包内路径穿越: {raw}")),
            p if p.starts_with('.') => {
                return Err(format!("主题包内不允许隐藏文件: {raw}"));
            }
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    if is_dir {
        return Ok(None);
    }
    let joined = parts.join("/");
    let ext = joined
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    const ALLOWED: &[&str] = &[
        "html", "htm", "js", "mjs", "css", "json", "webmanifest", "svg", "png", "jpg", "jpeg",
        "webp", "gif", "ico", "avif", "woff", "woff2", "ttf", "otf", "txt", "md", "map", "wasm",
        "mp4", "webm",
    ];
    if !joined.contains('.') || !ALLOWED.contains(&ext.as_str()) {
        return Err(format!("主题包内文件类型不允许: {joined}"));
    }
    Ok(Some(joined))
}

/// Read a whole package into memory with hard caps. Supports tar.gz and
/// zip (by magic bytes, not by name). Links and special files are refused.
fn read_theme_package(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    use std::io::Read as _;
    if bytes.len() > THEME_PACKAGE_MAX_BYTES {
        return Err("主题包超过 32MB 上限".into());
    }
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total: u64 = 0;
    let mut push = |path: String, data: Vec<u8>, total: &mut u64| -> Result<(), String> {
        *total = total.saturating_add(data.len() as u64);
        if *total > THEME_EXTRACTED_MAX_BYTES {
            return Err("主题包解压后超过 64MB 上限".into());
        }
        if files.iter().any(|(p, _)| *p == path) {
            return Err(format!("主题包内路径重复: {path}"));
        }
        files.push((path, data));
        Ok(())
    };
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(bytes));
        // Bound total decompression (see THEME_TAR_DECOMPRESSED_MAX_BYTES):
        // skipped entries are discarded through this reader, so their
        // declared padding cannot keep the decoder busy unbounded.
        let mut tar = tar::Archive::new(gz.take(THEME_TAR_DECOMPRESSED_MAX_BYTES));
        let entries = tar.entries().map_err(|e| format!("主题包读取失败: {e}"))?;
        let mut seen = 0usize;
        let mut declared_total: u64 = 0;
        for entry in entries {
            let mut entry = entry.map_err(|e| format!("主题包读取失败: {e}"))?;
            // Every entry counts, directories included: a package of
            // nothing but directory entries hits the same cap.
            seen += 1;
            if seen > THEME_MAX_ENTRIES {
                return Err("主题包条目过多".into());
            }
            let etype = entry.header().entry_type();
            if etype.is_symlink() || etype.is_hard_link() {
                return Err("主题包内不允许符号链接/硬链接".into());
            }
            let raw_path = entry
                .path()
                .map_err(|e| format!("主题包路径无效: {e}"))?
                .to_string_lossy()
                .to_string();
            let declared = entry
                .header()
                .size()
                .map_err(|e| format!("主题包条目大小无效: {e}"))?;
            if etype.is_dir() {
                // A directory carries no data; a non-zero declared size
                // is padding the iterator would have to decompress and
                // discard just to reach the next header.
                if declared != 0 {
                    return Err(format!("主题包内目录条目声明了非零大小: {raw_path}"));
                }
                validate_theme_entry_path(&format!("{raw_path}/"))?;
                continue;
            }
            if !etype.is_file() {
                return Err(format!("主题包内不允许特殊文件: {raw_path}"));
            }
            if declared > THEME_FILE_MAX_BYTES {
                return Err(format!("主题包内文件过大: {raw_path}"));
            }
            // Refuse on declared size before decompressing this entry,
            // so the extracted cap bounds work done, not just bytes kept.
            declared_total = declared_total.saturating_add(declared);
            if declared_total > THEME_EXTRACTED_MAX_BYTES {
                return Err("主题包解压后超过 64MB 上限".into());
            }
            // A regular file must normalize to a real path; silently
            // skipping one (".", "assets/") would discard its declared
            // bytes through the decoder for every such entry.
            let Some(path) = validate_theme_entry_path(&raw_path)? else {
                return Err(format!("主题包内路径无效: {raw_path}"));
            };
            let mut data = Vec::new();
            entry
                .by_ref()
                .take(THEME_FILE_MAX_BYTES + 1)
                .read_to_end(&mut data)
                .map_err(|e| format!("主题包读取失败: {e}"))?;
            if data.len() as u64 > THEME_FILE_MAX_BYTES {
                return Err(format!("主题包内文件过大: {path}"));
            }
            push(path, data, &mut total)?;
        }
    } else if bytes.starts_with(b"PK\x03\x04") {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
            .map_err(|e| format!("主题包读取失败: {e}"))?;
        // zip.len() counts every central-directory entry, dirs included.
        if zip.len() > THEME_MAX_ENTRIES {
            return Err("主题包条目过多".into());
        }
        let mut declared_total: u64 = 0;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i).map_err(|e| format!("主题包读取失败: {e}"))?;
            // Unix symlink entries carry the link type in the mode bits.
            if let Some(mode) = entry.unix_mode() {
                if mode & 0o170000 == 0o120000 {
                    return Err("主题包内不允许符号链接".into());
                }
            }
            let raw_path = entry
                .name()
                .map_err(|e| format!("主题包路径无效: {e}"))?
                .to_string();
            if entry.is_dir() {
                if entry.size() != 0 {
                    return Err(format!("主题包内目录条目声明了非零大小: {raw_path}"));
                }
                validate_theme_entry_path(&raw_path)?;
                continue;
            }
            if !entry.is_file() {
                continue;
            }
            if entry.size() > THEME_FILE_MAX_BYTES {
                return Err(format!("主题包内文件过大: {raw_path}"));
            }
            declared_total = declared_total.saturating_add(entry.size());
            if declared_total > THEME_EXTRACTED_MAX_BYTES {
                return Err("主题包解压后超过 64MB 上限".into());
            }
            let Some(path) = validate_theme_entry_path(&raw_path)? else {
                return Err(format!("主题包内路径无效: {raw_path}"));
            };
            let mut data = Vec::new();
            entry
                .by_ref()
                .take(THEME_FILE_MAX_BYTES + 1)
                .read_to_end(&mut data)
                .map_err(|e| format!("主题包读取失败: {e}"))?;
            if data.len() as u64 > THEME_FILE_MAX_BYTES {
                return Err(format!("主题包内文件过大: {path}"));
            }
            push(path, data, &mut total)?;
        }
    } else {
        return Err("主题包格式不支持（需要 theme.tar.gz 或 .zip）".into());
    }
    // Allow one wrapping top-level folder: <folder>/theme.json.
    if !files.iter().any(|(p, _)| p == "theme.json") {
        let tops: HashSet<&str> = files
            .iter()
            .filter_map(|(p, _)| p.split('/').next())
            .collect();
        if tops.len() == 1 {
            let top = tops.into_iter().next().unwrap().to_string();
            let prefix = format!("{top}/");
            if files.iter().any(|(p, _)| *p == format!("{prefix}theme.json")) {
                files = files
                    .into_iter()
                    .filter_map(|(p, d)| p.strip_prefix(&prefix).map(|s| (s.to_string(), d)))
                    .collect();
            }
        }
    }
    Ok(files)
}

/// Validate package contents and return its manifest.
fn validate_theme_files(files: &[(String, Vec<u8>)]) -> Result<ThemeManifest, String> {
    let manifest_bytes = files
        .iter()
        .find(|(p, _)| p == "theme.json")
        .map(|(_, d)| d)
        .ok_or("主题包缺少 theme.json")?;
    if !files.iter().any(|(p, _)| p == "index.html") {
        return Err("主题包缺少入口文件 index.html".into());
    }
    parse_theme_manifest(manifest_bytes)
}

fn theme_preview_file(dir: &std::path::Path, manifest: &ThemeManifest) -> Option<PathBuf> {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(p) = &manifest.preview {
        candidates.push(p.clone());
    }
    for name in ["preview.png", "preview.jpg", "preview.jpeg", "preview.webp"] {
        candidates.push(name.to_string());
    }
    for rel in candidates {
        let Ok(clean) = validate_theme_preview_path(&rel) else {
            continue;
        };
        let path = dir.join(&clean);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

/// Identity of a theme.json on disk for cache invalidation. The inode
/// matters because install replaces a theme by renaming a fresh temp
/// directory into place: the path stays the same, the file does not.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ManifestStamp {
    modified: std::time::SystemTime,
    len: u64,
    ino: u64,
}

fn manifest_stamp(meta: &std::fs::Metadata) -> Option<ManifestStamp> {
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt as _;
        meta.ino()
    };
    #[cfg(not(unix))]
    let ino = 0;
    Some(ManifestStamp {
        // No mtime, no trustworthy stamp: caller bypasses the cache.
        modified: meta.modified().ok()?,
        len: meta.len(),
        ino,
    })
}

/// Parsed-manifest cache keyed by theme directory. The public status
/// routes resolve the active theme on every request; without this each
/// one re-read and re-parsed theme.json. Only the parse result is
/// cached (including "invalid", so a broken manifest is not re-parsed
/// per request either) — the short/index.html checks in
/// `read_installed_manifest` still run fresh on every call.
#[derive(Default)]
struct ManifestCache {
    entries: HashMap<PathBuf, (ManifestStamp, Option<ThemeManifest>)>,
}

/// Bound on cached directories; theme dirs are admin-installed, so
/// this is generous. At the cap the cache clears rather than growing
/// (a scan over a directory full of junk folders cannot bloat it).
const MANIFEST_CACHE_MAX_ENTRIES: usize = 128;

impl ManifestCache {
    /// Outer None = miss; inner None = cached "invalid manifest".
    fn get(&self, dir: &std::path::Path, stamp: ManifestStamp) -> Option<Option<ThemeManifest>> {
        match self.entries.get(dir) {
            Some((cached_stamp, manifest)) if *cached_stamp == stamp => {
                Some(manifest.clone())
            }
            _ => None,
        }
    }

    fn insert(
        &mut self,
        dir: PathBuf,
        stamp: ManifestStamp,
        manifest: Option<ThemeManifest>,
    ) {
        if !self.entries.contains_key(&dir) && self.entries.len() >= MANIFEST_CACHE_MAX_ENTRIES {
            self.entries.clear();
        }
        self.entries.insert(dir, (stamp, manifest));
    }
}

fn manifest_cache() -> &'static std::sync::Mutex<ManifestCache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<ManifestCache>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(ManifestCache::default()))
}

/// Lock the manifest cache, or None if poisoned (callers then just
/// read from disk; a poisoned cache must not fail public requests).
fn lock_manifest_cache() -> Option<std::sync::MutexGuard<'static, ManifestCache>> {
    manifest_cache().lock().ok()
}

/// Read and parse dir/theme.json with the size cap checked before any
/// bytes are loaded. Returns the parse result plus the stamp of the
/// file actually read, or None when there is nothing cacheable (file
/// missing/unreadable — an install may be about to create it).
fn load_manifest_uncached(
    dir: &std::path::Path,
) -> Option<(Option<ManifestStamp>, Option<ThemeManifest>)> {
    use std::io::Read as _;
    let file = std::fs::File::open(dir.join("theme.json")).ok()?;
    let meta = file.metadata().ok()?;
    let stamp = manifest_stamp(&meta);
    if !meta.is_file() || meta.len() > THEME_MANIFEST_MAX_BYTES {
        return Some((stamp, None));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    // take(cap + 1): a file that grows between metadata and read is
    // still bounded, and parse_theme_manifest refuses the overflow.
    if file
        .take(THEME_MANIFEST_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return None;
    }
    Some((stamp, parse_theme_manifest(&bytes).ok()))
}

fn read_installed_manifest(dir: &std::path::Path) -> Option<ThemeManifest> {
    // Cheap stat first: on a cache hit this is the only manifest IO
    // (plus the index.html check below), no read and no parse.
    let stamp = std::fs::metadata(dir.join("theme.json"))
        .ok()
        .and_then(|meta| manifest_stamp(&meta));
    let manifest = match stamp.and_then(|s| lock_manifest_cache()?.get(dir, s)) {
        Some(cached) => cached,
        None => {
            let (read_stamp, parsed) = load_manifest_uncached(dir)?;
            if let (Some(s), Some(mut cache)) = (read_stamp, lock_manifest_cache()) {
                cache.insert(dir.to_path_buf(), s, parsed.clone());
            }
            parsed
        }
    }?;
    // The directory name is authoritative; a renamed folder whose
    // manifest disagrees is not a theme we installed.
    if dir.file_name().and_then(|n| n.to_str()) != Some(manifest.short.as_str()) {
        return None;
    }
    if !dir.join("index.html").is_file() {
        return None;
    }
    Some(manifest)
}

fn scan_installed_themes(state: &AppState) -> Vec<(ThemeManifest, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&state.cfg.status_themes_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if let Some(manifest) = read_installed_manifest(&path) {
                out.push((manifest, path));
            }
        }
    }
    out.sort_by(|a, b| a.0.short.cmp(&b.0.short));
    out
}

/// The update source recorded when an admin installed the theme from
/// GitHub. The manifest's self-declared `url` is deliberately NOT a
/// source: a theme package must not be able to point its own update
/// button at a repository the admin never chose.
fn theme_source_url(state: &AppState, short: &str) -> Option<String> {
    state
        .db
        .get()
        .ok()
        .and_then(|c| get_config_value(&c, &format!("status_theme_src_{short}")))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn theme_list_entry(
    state: &AppState,
    manifest: &ThemeManifest,
    dir: &std::path::Path,
    selected: &str,
) -> Value {
    json!({
        "name": manifest.name,
        "short": manifest.short,
        "description": manifest.description,
        "version": manifest.version,
        "author": manifest.author,
        "url": theme_source_url(state, &manifest.short).unwrap_or_default(),
        "flyxApi": manifest.flyx_api,
        "config": manifest.config,
        "selected": selected == manifest.short,
        "builtin": false,
        "preview": theme_preview_file(dir, manifest).is_some(),
    })
}

/// Install (or overwrite) a theme from package bytes, atomically: extract
/// to a temp dir inside the themes dir, then rename into place, keeping
/// the old copy until the new one is in.
fn install_theme_package(
    state: &AppState,
    bytes: &[u8],
    source_url: Option<&str>,
) -> Result<Value, String> {
    let files = read_theme_package(bytes)?;
    let manifest = validate_theme_files(&files)?;
    let base = &state.cfg.status_themes_dir;
    std::fs::create_dir_all(base).map_err(|e| format!("主题目录创建失败: {e}"))?;
    let stamp = Utc::now().timestamp_millis();
    let tmp = base.join(format!(".tmp-{}-{stamp}", manifest.short));
    let old = base.join(format!(".old-{}-{stamp}", manifest.short));
    let dest = base.join(&manifest.short);
    let cleanup = |p: &std::path::Path| {
        let _ = std::fs::remove_dir_all(p);
    };
    cleanup(&tmp);
    let write_all = |tmp: &std::path::Path| -> Result<(), String> {
        for (rel, data) in &files {
            let target = tmp.join(rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("主题写入失败: {e}"))?;
            }
            std::fs::write(&target, data).map_err(|e| format!("主题写入失败: {e}"))?;
        }
        Ok(())
    };
    if let Err(e) = write_all(&tmp) {
        cleanup(&tmp);
        return Err(e);
    }
    cleanup(&old);
    let had_old = dest.exists();
    if had_old && std::fs::rename(&dest, &old).is_err() {
        cleanup(&tmp);
        return Err("旧主题移走失败，未做更改".into());
    }
    if let Err(e) = std::fs::rename(&tmp, &dest) {
        if had_old {
            let _ = std::fs::rename(&old, &dest);
        }
        cleanup(&tmp);
        return Err(format!("主题安装失败: {e}"));
    }
    cleanup(&old);
    if let Ok(conn) = state.db.get() {
        match source_url.filter(|s| !s.trim().is_empty()) {
            Some(src) => {
                let _ = set_config_value(
                    &conn,
                    &format!("status_theme_src_{}", manifest.short),
                    src.trim(),
                );
            }
            // A package the admin uploaded by hand replaces whatever was
            // there; the old GitHub source must not silently become the
            // update source for code that did not come from it.
            None => {
                let _ = conn.execute(
                    "DELETE FROM vite_config WHERE name = ?1",
                    params![format!("status_theme_src_{}", manifest.short)],
                );
            }
        }
    }
    let selected = selected_theme_short(state);
    Ok(theme_list_entry(state, &manifest, &dest, &selected))
}

fn selected_theme_short(state: &AppState) -> String {
    state
        .db
        .get()
        .ok()
        .and_then(|c| get_config_value(&c, "status_theme_selected"))
        .filter(|s| is_valid_theme_short(s))
        .unwrap_or_else(|| "default".into())
}

/// Theme actually served at /status/: the selected installed theme, or
/// the builtin when default is selected / the theme vanished. The bool
/// is "is builtin" and decides the CSP: only the builtin (first-party)
/// theme may run in the panel origin; an installed theme stays sandboxed
/// even if its directory happens to alias the builtin one.
fn active_theme(state: &AppState) -> (PathBuf, bool) {
    let selected = selected_theme_short(state);
    if selected != "default" {
        let dir = state.cfg.status_themes_dir.join(&selected);
        if read_installed_manifest(&dir).is_some() {
            return (dir, false);
        }
    }
    (state.cfg.builtin_status_theme_dir.clone(), true)
}

/// Parse https://github.com/<owner>/<repo> (optional .git / trailing path).
fn parse_github_repo(raw: &str) -> Option<(String, String)> {
    let rest = raw.trim().strip_prefix("https://github.com/")?;
    let mut parts = rest.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim().trim_end_matches(".git");
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && !s.starts_with('.')
    };
    if valid(owner) && valid(repo) {
        Some((owner.to_string(), repo.to_string()))
    } else {
        None
    }
}

/// Parse a theme version for monotonic comparison: optional `v` prefix,
/// 1-3 numeric core components (`1`, `1.2`, `1.2.3`), optional
/// `-prerelease` and `+build` (build ignored, per semver). Anything
/// else is unparseable and callers must refuse to update on it rather
/// than guess an ordering.
fn parse_theme_version(raw: &str) -> Option<([u64; 3], Vec<String>)> {
    let t = raw.trim();
    let t = match t.strip_prefix(['v', 'V']) {
        Some(rest) if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) => rest,
        _ => t,
    };
    let (t, build) = match t.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (t, None),
    };
    if build.is_some_and(|b| b.is_empty()) {
        return None;
    }
    let (core, pre) = match t.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (t, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums = [0u64; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        nums[i] = part.parse().ok()?;
    }
    let mut pre_ids: Vec<String> = Vec::new();
    if let Some(pre) = pre {
        for id in pre.split('.') {
            if id.is_empty()
                || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return None;
            }
            pre_ids.push(id.to_string());
        }
    }
    Some((nums, pre_ids))
}

/// Semver ordering of two theme versions; `None` when either side is
/// unparseable (no safe ordering exists).
fn compare_theme_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    let (core_a, pre_a) = parse_theme_version(a)?;
    let (core_b, pre_b) = parse_theme_version(b)?;
    match core_a.cmp(&core_b) {
        Ordering::Equal => {}
        ord => return Some(ord),
    }
    // A release outranks any of its prereleases.
    match (pre_a.is_empty(), pre_b.is_empty()) {
        (true, true) => return Some(Ordering::Equal),
        (true, false) => return Some(Ordering::Greater),
        (false, true) => return Some(Ordering::Less),
        (false, false) => {}
    }
    for (x, y) in pre_a.iter().zip(pre_b.iter()) {
        let x_num = x.chars().all(|c| c.is_ascii_digit());
        let y_num = y.chars().all(|c| c.is_ascii_digit());
        let ord = match (x_num, y_num) {
            // Numeric identifiers compare numerically (by trimmed
            // length, then lexically, so huge ids cannot overflow)
            // and rank below alphanumeric ones.
            (true, true) => {
                let (xt, yt) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                xt.len().cmp(&yt.len()).then_with(|| xt.cmp(yt))
            }
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return Some(ord);
        }
    }
    Some(pre_a.len().cmp(&pre_b.len()))
}

/// A release asset URL is only trusted when it is bound to the exact
/// repository the admin chose: https://github.com/<owner>/<repo>/
/// releases/download/<tag>/<asset>. A bare `github.com/` prefix would
/// let a compromised or renamed repo redirect updates to any other
/// repository's package.
fn github_asset_url_bound(url: &str, owner: &str, repo: &str, asset_name: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://github.com/") else {
        return false;
    };
    if rest.contains(['?', '#', '@', '\\']) {
        return false;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() >= 6
        && parts[0].eq_ignore_ascii_case(owner)
        && parts[1].eq_ignore_ascii_case(repo)
        && parts[2] == "releases"
        && parts[3] == "download"
        && parts[4..parts.len() - 1].iter().all(|p| !p.is_empty())
        && parts[parts.len() - 1] == asset_name
}

/// Fetch bytes over https only, following redirects manually so a hop
/// can never downgrade to http. Each hop still goes through the shared
/// public-target validation (DNS answers checked, connection pinned to
/// the validated address), so this keeps the SSRF/rebinding posture of
/// `fetch_public_http_bytes` while refusing plaintext.
/// Overall deadline for one theme fetch: six hops at
/// (4 s DNS + 60 s request) could otherwise pin the request
/// for ~6.5 minutes. 120 s still leaves a 32 MB package ample
/// time on a slow link while bounding the worst case.
const THEME_FETCH_OVERALL_TIMEOUT_SECS: u64 = 120;

async fn fetch_https_bytes(raw_url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    tokio::time::timeout(
        std::time::Duration::from_secs(THEME_FETCH_OVERALL_TIMEOUT_SECS),
        fetch_https_bytes_inner(raw_url, max_bytes),
    )
    .await
    .map_err(|_| {
        format!("主题下载超时（超过 {THEME_FETCH_OVERALL_TIMEOUT_SECS} 秒，含重定向与 DNS），已放弃")
    })?
}

async fn fetch_https_bytes_inner(raw_url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut current = raw_url.trim().to_string();
    for _hop in 0..=5 {
        if !current.starts_with("https://") {
            return Err("主题下载拒绝非 https 地址（防降级）".into());
        }
        let (url, host, addr) =
            crate::routes::helpers::validate_public_http_target(&current).await?;
        if url.scheme() != "https" {
            return Err("主题下载拒绝非 https 地址（防降级）".into());
        }
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        let mut builder = reqwest::Client::builder()
            // The connection is pinned to the validated address;
            // an environment proxy would defeat that pinning.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(60))
            .user_agent(concat!("flyx-panel/", env!("CARGO_PKG_VERSION")));
        if bare_host.parse::<std::net::IpAddr>().is_err() {
            builder = builder.resolve(bare_host, addr);
        }
        let client = builder
            .build()
            .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;
        let mut resp = client
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| format!("拉取请求失败: {e}"))?;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "重定向缺少 Location 头".to_string())?;
            let next = url
                .join(loc.trim())
                .map_err(|e| format!("重定向 URL 无效: {e}"))?;
            if next.scheme() != "https" {
                return Err("主题下载重定向降级到 http，已拒绝".into());
            }
            current = next.to_string();
            continue;
        }
        if !resp.status().is_success() {
            return Err(format!("上游返回 HTTP {}", resp.status()));
        }
        if let Some(len) = resp.content_length() {
            if len > max_bytes as u64 {
                return Err(format!("内容超过 {max_bytes} 字节限制"));
            }
        }
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("读取响应失败: {e}"))?
        {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!("内容超过 {max_bytes} 字节限制"));
            }
            buf.extend_from_slice(&chunk);
        }
        return Ok(buf);
    }
    Err("重定向次数过多".into())
}

/// Latest GitHub release's theme package asset: (tag, download_url).
/// The asset URL must be bound to this exact owner/repo (see
/// `github_asset_url_bound`), not merely live somewhere on github.com.
async fn github_theme_asset(owner: &str, repo: &str) -> Result<(String, String), String> {
    let api = format!("https://api.github.com/repos/{owner}/{repo}/releases/latest");
    let body = fetch_https_bytes(&api, 2 * 1024 * 1024)
        .await
        .map_err(|e| format!("查询 GitHub release 失败: {e}"))?;
    let v: Value =
        serde_json::from_slice(&body).map_err(|_| "GitHub release 响应解析失败".to_string())?;
    let tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let assets = v.get("assets").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    for want in ["theme.tar.gz", "theme.tgz", "theme.zip"] {
        for asset in &assets {
            if asset.get("name").and_then(|x| x.as_str()) == Some(want) {
                if let Some(url) = asset.get("browser_download_url").and_then(|x| x.as_str()) {
                    if github_asset_url_bound(url, owner, repo, want) {
                        return Ok((tag, url.to_string()));
                    }
                }
            }
        }
    }
    Err("该仓库最新 release 里没有 theme.tar.gz".into())
}

async fn install_theme_from_github(state: &AppState, repo_url: &str) -> Result<Value, String> {
    let (owner, repo) =
        parse_github_repo(repo_url).ok_or("请填写 https://github.com/作者/仓库 形式的地址")?;
    let (_tag, asset_url) = github_theme_asset(&owner, &repo).await?;
    let bytes = fetch_https_bytes(&asset_url, THEME_PACKAGE_MAX_BYTES)
        .await
        .map_err(|e| format!("下载主题包失败: {e}"))?;
    // Overwriting an installed theme from GitHub must not silently roll
    // it back: a strictly older package is refused (delete the theme
    // first for an intentional rollback, or upload a package by hand).
    let new_manifest = read_theme_package(&bytes).and_then(|f| validate_theme_files(&f))?;
    let existing_dir = state.cfg.status_themes_dir.join(&new_manifest.short);
    if let Some(existing) = read_installed_manifest(&existing_dir) {
        match compare_theme_versions(&new_manifest.version, &existing.version) {
            Some(std::cmp::Ordering::Less) => {
                return Err(format!(
                    "仓库里的主题版本 {} 低于已安装的 {}，拒绝降级（如需回滚请先删除主题）",
                    new_manifest.version, existing.version
                ));
            }
            None => {
                return Err(format!(
                    "无法确认版本顺序（已安装 {}，仓库 {}），拒绝覆盖",
                    existing.version, new_manifest.version
                ));
            }
            _ => {}
        }
    }
    let canonical = format!("https://github.com/{owner}/{repo}");
    install_theme_package(state, &bytes, Some(&canonical))
}

/// Whether `value` is one the declared field can hold (mirrors the
/// admin form's rules in status-theme-config.ts).
fn theme_config_field_fits(field: &Value, value: &Value) -> bool {
    match field.get("type").and_then(|v| v.as_str()).unwrap_or("") {
        "boolean" => value.is_boolean(),
        "number" => {
            let Some(n) = value.as_f64() else { return false };
            n.is_finite()
                && field
                    .get("min")
                    .and_then(|v| v.as_f64())
                    .map_or(true, |min| n >= min)
                && field
                    .get("max")
                    .and_then(|v| v.as_f64())
                    .map_or(true, |max| n <= max)
        }
        "select" => {
            let Some(v) = value.as_str() else { return false };
            field
                .get("options")
                .and_then(|o| o.as_array())
                .map_or(false, |opts| {
                    opts.iter()
                        .any(|o| o.get("value").and_then(|x| x.as_str()) == Some(v))
                })
        }
        "string" | "text" => value.as_str().map_or(false, |v| v.len() <= 16 * 1024),
        _ => false,
    }
}

/// The drawable fields of a manifest `config` declaration: known type,
/// unique non-empty key, sane select options / numeric bounds, and a
/// default the field itself could hold. Malformed entries are dropped
/// (the admin form does the same), so they declare nothing.
fn valid_theme_config_fields(config: &Value) -> Vec<(String, Value)> {
    let Some(entries) = config.as_array() else {
        return Vec::new();
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<(String, Value)> = Vec::new();
    for entry in entries {
        let Some(key) = entry
            .get("key")
            .and_then(|v| v.as_str())
            .filter(|k| !k.is_empty() && k.len() <= 128)
        else {
            continue;
        };
        let ty = entry.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(ty, "string" | "text" | "number" | "boolean" | "select")
            || seen.contains(key)
        {
            continue;
        }
        if entry.get("label").map_or(false, |v| !v.is_string())
            || entry.get("help").map_or(false, |v| !v.is_string())
        {
            continue;
        }
        if ty == "select" {
            let options_ok = entry
                .get("options")
                .and_then(|o| o.as_array())
                .map_or(false, |opts| {
                    !opts.is_empty()
                        && opts.iter().all(|o| {
                            o.get("value")
                                .and_then(|v| v.as_str())
                                .map_or(false, |v| !v.is_empty())
                                && o.get("label").map_or(true, |v| v.is_string())
                        })
                });
            if !options_ok {
                continue;
            }
        }
        if ["min", "max"].iter().any(|k| {
            entry
                .get(*k)
                .map_or(false, |v| v.as_f64().map_or(true, |n| !n.is_finite()))
        }) {
            continue;
        }
        let Some(default) = entry.get("default") else {
            continue;
        };
        if !theme_config_field_fits(entry, default) {
            continue;
        }
        seen.insert(key.to_string());
        out.push((key.to_string(), entry.clone()));
    }
    out
}

/// Validate settings being saved against the manifest declaration:
/// only declared keys, each holding a value its field allows. Theme
/// settings are served publicly, so undeclared keys must never be
/// stored (they would be published verbatim).
fn validate_theme_config_values(config: &Value, values: &Value) -> Result<Value, String> {
    let Some(obj) = values.as_object() else {
        return Err("主题设置必须是 JSON 对象".into());
    };
    let fields = valid_theme_config_fields(config);
    let mut out = serde_json::Map::new();
    for (key, value) in obj {
        let Some((_, field)) = fields.iter().find(|(k, _)| k == key) else {
            return Err(format!("主题设置包含未声明的字段: {key}"));
        };
        if !theme_config_field_fits(field, value) {
            return Err(format!("主题设置字段 {key} 的值不符合声明的类型/范围"));
        }
        out.insert(key.clone(), value.clone());
    }
    Ok(Value::Object(out))
}

/// Drop anything the declaration does not allow. Applied when values
/// are served publicly, so rows stored before validation existed (or
/// written by another path) cannot leak undeclared keys.
fn filter_theme_config_values(config: &Value, values: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(obj) = values.as_object() {
        for (key, field) in valid_theme_config_fields(config) {
            if let Some(value) = obj.get(&key) {
                if theme_config_field_fits(&field, value) {
                    out.insert(key, value.clone());
                }
            }
        }
    }
    Value::Object(out)
}

pub async fn public_status_theme_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> axum::response::Response {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state.check_rate_limit_ns("status_cfg_ip", &client_ip, 60, 60).await {
        return crate::routes::helpers::api_error_response(429, "请求过于频繁");
    }
    let Ok(conn) = state.db.get() else {
        return crate::routes::helpers::api_error_response(-2, "数据库错误");
    };
    if !status_page_enabled(&state) {
        return crate::routes::helpers::api_error_response(404, "状态页未启用");
    }
    let selected = selected_theme_short(&state);
    // A selected theme that was deleted out from under us serves the
    // builtin page, so its config must not leak into that page either.
    let manifest = if selected == "default" {
        None
    } else {
        read_installed_manifest(&state.cfg.status_themes_dir.join(&selected))
    };
    let (theme, config) = match &manifest {
        Some(m) => (selected.clone(), m.config.clone()),
        None => ("default".to_string(), json!([])),
    };
    let stored: Value = get_config_value(&conn, &format!("status_theme_cfg_{theme}"))
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    let values = filter_theme_config_values(&config, &stored);
    ok(json!({ "theme": theme, "values": values, "config": config })).into_response()
}

pub async fn status_theme_list(State(state): State<AppState>) -> ApiResult {
    let selected = selected_theme_short(&state);
    let mut themes = vec![json!({
        "name": "FLYX 默认主题",
        "short": "default",
        "description": "内置现代状态页主题",
        "version": state.cfg.version,
        "author": "FLYX",
        "url": "",
        "flyxApi": THEME_API_VERSION,
        "config": [],
        "selected": selected == "default",
        "builtin": true,
        "preview": false,
    })];
    for (manifest, dir) in scan_installed_themes(&state) {
        themes.push(theme_list_entry(&state, &manifest, &dir, &selected));
    }
    ok(json!({
        "apiVersion": THEME_API_VERSION,
        "selected": selected,
        "themes": themes,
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
    if short != "default"
        && read_installed_manifest(&state.cfg.status_themes_dir.join(&short)).is_none()
    {
        return err_msg("主题未安装");
    }
    if let Ok(conn) = state.db.get() {
        let _ = set_config_value(&conn, "status_theme_selected", &short);
    }
    ok_empty()
}

pub async fn status_theme_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let short = str_field(&req, &["short"]);
    if !is_valid_theme_short(&short) {
        return err_msg("主题标识格式无效");
    }
    if short == "default" {
        return err_msg("内置主题不能删除");
    }
    let dir = state.cfg.status_themes_dir.join(&short);
    if read_installed_manifest(&dir).is_none() && !dir.exists() {
        return err_msg("主题未安装");
    }
    if let Err(e) = std::fs::remove_dir_all(&dir) {
        return err_msg(format!("删除主题失败: {e}"));
    }
    if let Ok(conn) = state.db.get() {
        if selected_theme_short(&state) == short {
            let _ = set_config_value(&conn, "status_theme_selected", "default");
        }
        // Source record and saved settings both go: a later theme
        // installed under the same short must not inherit either.
        let _ = conn.execute(
            "DELETE FROM vite_config WHERE name IN (?1, ?2)",
            params![
                format!("status_theme_src_{short}"),
                format!("status_theme_cfg_{short}")
            ],
        );
    }
    ok_empty()
}

pub async fn status_theme_upload(
    State(state): State<AppState>,
    mut multipart: axum::extract::Multipart,
) -> ApiResult {
    let mut package: Option<Vec<u8>> = None;
    loop {
        match multipart.next_field().await {
            Ok(Some(field)) => {
                if field.name() == Some("file") {
                    match field.bytes().await {
                        Ok(bytes) => package = Some(bytes.to_vec()),
                        Err(e) => return err_msg(format!("主题包读取失败: {e}")),
                    }
                }
            }
            Ok(None) => break,
            Err(e) => return err_msg(format!("上传解析失败: {e}")),
        }
    }
    let Some(bytes) = package.filter(|b| !b.is_empty()) else {
        return err_msg("未收到主题包文件");
    };
    match install_theme_package(&state, &bytes, None) {
        Ok(theme) => ok(theme),
        Err(e) => err_msg(e),
    }
}

pub async fn status_theme_install(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let url = str_field(&req, &["url"]);
    match install_theme_from_github(&state, &url).await {
        Ok(theme) => ok(theme),
        Err(e) => err_msg(e),
    }
}

pub async fn status_theme_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let short = str_field(&req, &["short"]);
    if !is_valid_theme_short(&short) || short == "default" {
        return err_msg("内置主题无需更新");
    }
    let dir = state.cfg.status_themes_dir.join(&short);
    let Some(manifest) = read_installed_manifest(&dir) else {
        return err_msg("主题未安装");
    };
    // Only the source recorded at install time counts; a manifest that
    // declares its own repository URL does not get an update channel.
    let Some(source) = theme_source_url(&state, &short) else {
        return err_msg("该主题不是从 GitHub 安装的，请重新上传新版主题包覆盖");
    };
    let Some((owner, repo)) = parse_github_repo(&source) else {
        return err_msg("该主题不是从 GitHub 安装的，请重新上传新版主题包覆盖");
    };
    let (tag, asset_url) = match github_theme_asset(&owner, &repo).await {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    // Versions only move forward. Equal means up to date; older (or a
    // version we cannot order) is refused, never installed.
    match compare_theme_versions(&tag, &manifest.version) {
        Some(std::cmp::Ordering::Equal) => {
            let selected = selected_theme_short(&state);
            return ok(json!({
                "updated": false,
                "version": manifest.version,
                "theme": theme_list_entry(&state, &manifest, &dir, &selected),
            }));
        }
        Some(std::cmp::Ordering::Less) => {
            return err_msg(format!(
                "仓库最新版本 {tag} 低于已安装的 {}，拒绝降级",
                manifest.version
            ));
        }
        None => {
            return err_msg(format!(
                "无法确认版本顺序（已安装 {}，仓库 {tag}），拒绝更新",
                manifest.version
            ));
        }
        Some(std::cmp::Ordering::Greater) => {}
    }
    let bytes = match fetch_https_bytes(&asset_url, THEME_PACKAGE_MAX_BYTES).await {
        Ok(v) => v,
        Err(e) => return err_msg(format!("下载主题包失败: {e}")),
    };
    // An update must be the same theme, and the package itself (not
    // just its release tag) must be strictly newer than what is
    // installed; refuse anything else under the update button.
    match read_theme_package(&bytes).and_then(|f| validate_theme_files(&f)) {
        Ok(new_manifest) if new_manifest.short != short => {
            return err_msg(format!(
                "更新包是另一个主题（{}），已拒绝",
                new_manifest.short
            ));
        }
        Ok(new_manifest) => {
            match compare_theme_versions(&new_manifest.version, &manifest.version) {
                Some(std::cmp::Ordering::Greater) => {}
                _ => {
                    return err_msg(format!(
                        "更新包版本 {} 不高于已安装的 {}，拒绝降级/重装",
                        new_manifest.version, manifest.version
                    ));
                }
            }
        }
        Err(e) => return err_msg(e),
    }
    let canonical = format!("https://github.com/{owner}/{repo}");
    match install_theme_package(&state, &bytes, Some(&canonical)) {
        Ok(theme) => {
            let version = theme
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or(&tag)
                .to_string();
            ok(json!({ "updated": true, "version": version, "theme": theme }))
        }
        Err(e) => err_msg(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct ThemePreviewQuery {
    pub short: Option<String>,
}

/// Theme thumbnail for the admin manager (jwt middleware already
/// restricts /api/v1/status-theme/* to admins).
pub async fn status_theme_preview(
    State(state): State<AppState>,
    Query(q): Query<ThemePreviewQuery>,
) -> impl IntoResponse {
    let short = q.short.unwrap_or_default();
    if !is_valid_theme_short(&short) || short == "default" {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let dir = state.cfg.status_themes_dir.join(&short);
    let Some(manifest) = read_installed_manifest(&dir) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let Some(file) = theme_preview_file(&dir, &manifest) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    // Canonical containment, same as static serving: a preview path from
    // the manifest must not escape the theme directory.
    let (Ok(canon_dir), Ok(canon_file)) = (
        std::fs::canonicalize(&dir),
        std::fs::canonicalize(&file),
    ) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    if !canon_file.starts_with(&canon_dir) || !canon_file.is_file() {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        guess_mime(&canon_file).parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, max-age=300"),
    );
    match theme_file_response(&canon_file, headers).await {
        Ok(resp) => resp,
        Err(ThemeFileError::TooLarge) => {
            (StatusCode::PAYLOAD_TOO_LARGE, "theme file too large").into_response()
        }
        Err(ThemeFileError::Io) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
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
        .filter(|v: &Value| v.is_object())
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
    let config = if short == "default" {
        json!([])
    } else {
        match read_installed_manifest(&state.cfg.status_themes_dir.join(&short)) {
            Some(manifest) => manifest.config,
            None => return err_msg("主题未安装"),
        }
    };
    let Some(values) = req.get("values") else {
        return err_msg("主题设置必须是 JSON 对象");
    };
    let values = match validate_theme_config_values(&config, values) {
        Ok(v) => v.to_string(),
        Err(e) => return err_msg(e),
    };
    if values.len() > 64 * 1024 {
        return err_msg("主题设置过大");
    }
    if let Ok(conn) = state.db.get() {
        let _ = set_config_value(&conn, &format!("status_theme_cfg_{short}"), &values);
    }
    ok_empty()
}

#[derive(Debug, Deserialize)]
pub struct StatusServeQuery {
    pub preview: Option<String>,
}

pub async fn serve_status_root(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StatusServeQuery>,
) -> impl IntoResponse {
    if let Some(short) = q.preview.filter(|s| !s.trim().is_empty()) {
        // /status/?preview=<short> is the shareable spelling; the actual
        // preview lives under a path prefix so relative assets resolve
        // inside the previewed theme, and it requires an admin session.
        // Validate before interpolating into the redirect target: an
        // unchecked value (spaces, control chars) makes Redirect panic
        // on the invalid Location header.
        let short = short.trim();
        if !is_valid_theme_short(short) {
            return (StatusCode::BAD_REQUEST, "主题标识格式无效").into_response();
        }
        return axum::response::Redirect::temporary(&format!("/status-preview/{short}/"))
            .into_response();
    }
    if !status_page_enabled(&state) {
        return (StatusCode::NOT_FOUND, "状态页未启用").into_response();
    }
    let (dir, builtin) = active_theme(&state);
    let _ = builtin;
    let origin = csp_origin_sources(&headers);
    serve_status_asset(&dir, "index.html", false, &origin).await
}

pub async fn serve_status_path(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> impl IntoResponse {
    if !status_page_enabled(&state) {
        return (StatusCode::NOT_FOUND, "状态页未启用").into_response();
    }
    let clean = path.trim_start_matches('/');
    let rel = if clean.is_empty() { "index.html" } else { clean };
    let (dir, _builtin) = active_theme(&state);
    let origin = csp_origin_sources(&headers);
    serve_status_asset(&dir, rel, false, &origin).await
}

fn request_is_admin(state: &AppState, headers: &HeaderMap) -> bool {
    let header_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().strip_prefix("Bearer ").unwrap_or(s.trim()).to_string())
        .unwrap_or_default();
    let token = if header_token.is_empty() {
        crate::middleware::extract_cookie_token(headers).unwrap_or_default()
    } else {
        header_token
    };
    if token.is_empty() {
        return false;
    }
    let Some(claims) = flyx_common::crypto::validate_token(&token, &state.jwt_secret) else {
        return false;
    };
    claims.role_id == 0
        && claims.sub.parse::<i64>().ok().is_some_and(|uid| {
            matches!(
                crate::middleware::check_user_auth_state(state, uid, &claims),
                Some(ts) if ts > 0
            )
        })
}

/// Admin-only full-page preview of an installed (or builtin) theme at
/// /status-preview/<short>/..., regardless of the current selection.
pub async fn serve_status_preview_root(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(short): Path<String>,
) -> impl IntoResponse {
    serve_status_preview(&state, &headers, &short, "index.html").await
}

pub async fn serve_status_preview_path(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((short, path)): Path<(String, String)>,
) -> impl IntoResponse {
    let clean = path.trim_start_matches('/');
    let rel = if clean.is_empty() { "index.html" } else { clean };
    serve_status_preview(&state, &headers, &short, rel).await
}

async fn serve_status_preview(
    state: &AppState,
    headers: &HeaderMap,
    short: &str,
    rel: &str,
) -> axum::response::Response {
    if !request_is_admin(state, headers) {
        return (StatusCode::UNAUTHORIZED, "需要管理员登录").into_response();
    }
    if !is_valid_theme_short(short) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    // Both builtin and installed themes run sandboxed in an opaque
    // origin (no admin session/cookie/storage access); the builtin page
    // reads public data via CORS-enabled public status APIs.
    let dir = if short == "default" {
        state.cfg.builtin_status_theme_dir.clone()
    } else {
        let dir = state.cfg.status_themes_dir.join(short);
        if read_installed_manifest(&dir).is_none() {
            return (StatusCode::NOT_FOUND, "not found").into_response();
        }
        dir
    };
    // Preview is admin-only and works while the public page is off;
    // its responses are never shared-cacheable.
    let origin = csp_origin_sources(headers);
    serve_status_asset(&dir, rel, true, &origin).await
}

/// Normalize a requested theme path: empty and `.` segments drop out
/// (so `./theme.json`, `a//b.js` and friends mean what they look
/// like), `..`/backslash/NUL are refused. Returns `index.html` for
/// the root. The manifest check below runs on this normalized form,
/// which is what closes the `./theme.json` spelling bypass.
fn normalize_status_rel_path(rel_path: &str) -> Option<String> {
    if rel_path.contains('\\') || rel_path.contains('\0') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in rel_path.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            p => parts.push(p),
        }
    }
    Some(if parts.is_empty() {
        "index.html".to_string()
    } else {
        parts.join("/")
    })
}

enum ThemeFileError {
    Io,
    TooLarge,
}

/// Stream one theme file with the per-file cap enforced. The whole
/// file is never held in memory (a public asset request used to load
/// it fully, per request), and a file over THEME_FILE_MAX_BYTES —
/// which no valid package could have installed — is refused with
/// TooLarge instead of being served. The cap is re-checked while
/// streaming in case the file grows after the metadata check; the
/// stream then errors rather than sending past the cap. Callers add
/// their own headers (including the per-theme-kind CSP preset); ACAO
/// for theme paths comes from the security-headers middleware.
async fn theme_file_response(
    target: &std::path::Path,
    mut headers: HeaderMap,
) -> Result<axum::response::Response, ThemeFileError> {
    use tokio::io::AsyncReadExt as _;
    let file = tokio::fs::File::open(target)
        .await
        .map_err(|_| ThemeFileError::Io)?;
    let meta = file.metadata().await.map_err(|_| ThemeFileError::Io)?;
    if !meta.is_file() {
        return Err(ThemeFileError::Io);
    }
    if meta.len() > THEME_FILE_MAX_BYTES {
        return Err(ThemeFileError::TooLarge);
    }
    if let Ok(len) = meta.len().to_string().parse() {
        headers.insert(header::CONTENT_LENGTH, len);
    }
    let stream = futures_util::stream::unfold(
        (Some(file), 0u64),
        |(state, sent)| async move {
            let mut file = state?;
            // One byte past the cap is enough to detect growth.
            let want = (THEME_FILE_MAX_BYTES + 1 - sent).min(65_536) as usize;
            let mut buf = vec![0u8; want];
            match file.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) if sent + n as u64 > THEME_FILE_MAX_BYTES => Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "theme file exceeds size cap",
                    )),
                    (None, sent),
                )),
                Ok(n) => {
                    buf.truncate(n);
                    Some((
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(buf)),
                        (Some(file), sent + n as u64),
                    ))
                }
                Err(e) => Some((Err(e), (None, sent))),
            }
        },
    );
    Ok((StatusCode::OK, headers, axum::body::Body::from_stream(stream)).into_response())
}

async fn serve_status_asset(
    base_dir: &std::path::Path,
    rel_path: &str,
    private_cache: bool,
    origin_sources: &str,
) -> axum::response::Response {
    // Preset the host-bound sandbox CSP on every response from here
    // (assets and errors alike); the security-headers middleware respects
    // a preset header. Builtin and third-party themes both run sandboxed
    // in an opaque origin without panel cookies/storage privileges.
    let csp = status_theme_csp(origin_sources);
    let with_csp = |mut resp: axum::response::Response| {
        if let Ok(value) = axum::http::HeaderValue::from_str(&csp) {
            resp.headers_mut()
                .insert(header::CONTENT_SECURITY_POLICY, value);
        }
        resp
    };
    let Some(rel_path) = normalize_status_rel_path(rel_path) else {
        return with_csp((StatusCode::BAD_REQUEST, "invalid path").into_response());
    };
    let rel_path = rel_path.as_str();
    // theme.json is metadata for the panel; the page gets its config via
    // /api/v1/public/status/theme-config instead.
    if rel_path == "theme.json" {
        return with_csp((StatusCode::NOT_FOUND, "not found").into_response());
    }
    let Ok(canon_base) = tokio::fs::canonicalize(base_dir).await else {
        return with_csp(
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                "<html><body><h3>FLYX Status Page</h3><p>Status theme not built yet.</p></body></html>".as_bytes().to_vec(),
            )
                .into_response(),
        );
    };
    let candidate = canon_base.join(rel_path);
    let target = match tokio::fs::canonicalize(&candidate).await {
        Ok(canon_t) if canon_t.starts_with(&canon_base) && canon_t.is_file() => canon_t,
        _ => {
            if is_missing_asset_path(rel_path) {
                return with_csp((StatusCode::NOT_FOUND, "not found").into_response());
            }
            let fallback = canon_base.join("index.html");
            match tokio::fs::canonicalize(&fallback).await {
                Ok(canon_fb) if canon_fb.starts_with(&canon_base) => canon_fb,
                _ => return with_csp((StatusCode::NOT_FOUND, "not found").into_response()),
            }
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, guess_mime(&target).parse().unwrap());
    if private_cache {
        headers.insert(
            header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("private, no-cache"),
        );
    } else if let Some(cc) = asset_cache_control(&canon_base, &target) {
        headers.insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static(cc));
    }
    with_csp(match theme_file_response(&target, headers).await {
        Ok(resp) => resp,
        Err(ThemeFileError::TooLarge) => {
            (StatusCode::PAYLOAD_TOO_LARGE, "theme file too large").into_response()
        }
        Err(ThemeFileError::Io) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body><h3>FLYX Status Page</h3><p>Status theme not built yet.</p></body></html>".as_bytes().to_vec(),
        )
            .into_response(),
    })
}

pub fn asset_cache_control(base_dir: &std::path::Path, target: &std::path::Path) -> Option<&'static str> {
    let fname = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(fname, "index.html" | "sw.js" | "manifest.webmanifest")
        || (fname.starts_with("workbox-") && fname.ends_with(".js"))
    {
        // no-store, not no-cache: the document and the SW script must
        // never come from HTTP cache after an upgrade (a cached sw.js
        // also delays the browser's SW update check).
        return Some("no-store");
    }
    if target
        .strip_prefix(base_dir)
        .ok()
        .and_then(|rel| rel.components().next())
        .and_then(|c| c.as_os_str().to_str())
        == Some("assets")
    {
        // Only Vite-style content-hashed filenames (e.g.
        // index-B3xz9Q2A.js) are safe to cache forever; an uploaded
        // theme may ship unhashed assets/app.js whose content can be
        // replaced by a theme update.
        let hashed = fname
            .rsplit_once('.')
            .map(|(stem, _)| {
                stem.rsplit_once('-').is_some_and(|(_, hash)| {
                    hash.len() >= 8
                        && hash
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                })
            })
            .unwrap_or(false);
        return Some(if hashed {
            "public, max-age=31536000, immutable"
        } else {
            "public, max-age=300"
        });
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

    #[test]
    fn title_falls_back_to_app_name_then_default() {
        assert_eq!(resolve_status_title(Some(" 我的状态 "), Some("App")), "我的状态");
        assert_eq!(resolve_status_title(Some(""), Some("App")), "App");
        assert_eq!(resolve_status_title(Some("  "), Some(" App ")), "App");
        assert_eq!(resolve_status_title(None, Some("")), "FLYX 状态页");
        assert_eq!(resolve_status_title(None, None), "FLYX 状态页");
    }

    #[test]
    fn group_mode_auto_resolves_from_visible_groups() {
        assert_eq!(resolve_group_mode("group", false), "group");
        assert_eq!(resolve_group_mode("region", true), "region");
        assert_eq!(resolve_group_mode("auto", true), "group");
        assert_eq!(resolve_group_mode("auto", false), "region");
        assert_eq!(resolve_group_mode("", true), "group");
        assert_eq!(resolve_group_mode("bogus", false), "region");
        assert_eq!(resolve_group_mode(" Group ", false), "group");
    }

    #[test]
    fn expiry_formats_as_date_string() {
        // 2027-01-15 00:00 at UTC+8 (what the admin picked).
        let ms = chrono::DateTime::parse_from_rfc3339("2027-01-15T00:00:00+08:00")
            .unwrap()
            .timestamp_millis();
        assert_eq!(expiry_date_str(ms).as_deref(), Some("2027-01-15"));
        assert_eq!(expiry_date_str(0), None);
        assert_eq!(expiry_date_str(-1), None);
    }

    #[test]
    fn swap_pct_needs_swap_total() {
        assert_eq!(swap_usage_pct(0, 0), None);
        assert_eq!(swap_usage_pct(50, 0), None);
        assert_eq!(swap_usage_pct(1, 4), Some(25.0));
        assert_eq!(swap_usage_pct(10, 4), Some(100.0));
    }

    #[test]
    fn range_defaults_to_24h() {
        assert_eq!(status_range("1h").0, "1h");
        assert_eq!(status_range("6h").3, 300);
        assert_eq!(status_range("7d").3, 3600);
        assert_eq!(status_range("").0, "24h");
        assert_eq!(status_range("bogus").0, "24h");
    }

    fn ping_row(node_id: i64, name: &str, ms: f64, loss: f64, ok: bool) -> PingRow {
        PingRow {
            node_id,
            point_id: None,
            name: name.into(),
            latency_ms: ms,
            loss_pct: loss,
            ok,
            route: String::new(),
            route_v6: String::new(),
        }
    }

    #[test]
    fn node_pings_latest_loss_samples_and_route() {
        let mut rows = vec![
            ping_row(1, "电信", 10.04, 0.0, true),
            ping_row(1, "联通", 20.0, 33.3, true),
            ping_row(1, "电信", 0.0, 100.0, false),
            ping_row(1, "电信", 12.06, 0.0, true),
            ping_row(1, "联通", 0.0, 100.0, false),
        ];
        rows[3].route = "CN2 GIA".into();
        rows[3].route_v6 = "9929".into();
        let mut fallback = HashMap::new();
        fallback.insert((1, "联通".to_string()), ("163".to_string(), "163".to_string()));
        let out = build_node_pings(&rows, &fallback, &HashMap::new());
        let ping = &out[&1];
        assert_eq!(ping.len(), 2);
        // First-seen order; latest ok round wins, samples oldest-first.
        assert_eq!(ping[0]["name"], "电信");
        assert_eq!(ping[0]["ms"], json!(12.1));
        assert_eq!(ping[0]["samples"], json!([10.0, -1.0, 12.1]));
        assert!((ping[0]["loss"].as_f64().unwrap() - 33.3).abs() < 0.05);
        assert_eq!(ping[0]["route"], "CN2 GIA");
        assert_eq!(ping[0]["routeV6"], "9929");
        // Latest failed => ms null; route from node_route fallback,
        // routeV6 equal to route is dropped.
        assert_eq!(ping[1]["ms"], Value::Null);
        assert_eq!(ping[1]["samples"], json!([20.0, -1.0]));
        assert_eq!(ping[1]["route"], "163");
        assert!(ping[1].get("routeV6").is_none());
    }

    fn latency_conn() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, status_visible INTEGER NOT NULL DEFAULT 1, forward_mode TEXT NOT NULL DEFAULT 'agent');
             CREATE TABLE node_latency_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id INTEGER NOT NULL, point_id INTEGER, point_name TEXT NOT NULL,
                latency_ms REAL NOT NULL DEFAULT 0, loss_pct REAL NOT NULL DEFAULT 0,
                ok INTEGER NOT NULL DEFAULT 1,
                route TEXT NOT NULL DEFAULT '', route_v6 TEXT NOT NULL DEFAULT '',
                checked_at INTEGER NOT NULL);
             CREATE TABLE node_route (node_id INTEGER PRIMARY KEY, data TEXT NOT NULL DEFAULT '', checked_at INTEGER NOT NULL DEFAULT 0);
             INSERT INTO node (id, status_visible) VALUES (1, 1), (2, 1), (3, 0);",
        )
        .unwrap();
        conn
    }

    fn insert_latency(
        conn: &rusqlite::Connection,
        node_id: i64,
        name: &str,
        ms: f64,
        loss: f64,
        ok: i32,
        at: i64,
    ) {
        conn.execute(
            "INSERT INTO node_latency_history (node_id, point_name, latency_ms, loss_pct, ok, checked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![node_id, name, ms, loss, ok, at],
        )
        .unwrap();
    }

    #[test]
    fn load_node_pings_only_requested_nodes_and_window() {
        let conn = latency_conn();
        insert_latency(&conn, 1, "电信", 10.0, 0.0, 1, 9_000);
        insert_latency(&conn, 2, "电信", 99.0, 0.0, 1, 9_500); // hidden by caller
        insert_latency(&conn, 1, "电信", 50.0, 0.0, 1, 1_000); // before window
        let out = load_node_pings(&conn, &[1], 5_000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[&1][0]["ms"], json!(10.0));
        assert_eq!(out[&1][0]["samples"], json!([10.0]));
        assert!(load_node_pings(&conn, &[], 0).is_empty());
    }

    #[test]
    fn ping_history_buckets_and_failed_ms_null() {
        let conn = latency_conn();
        // Bucket 60s: t=60_000 has ok+failed, t=120_000 all failed.
        insert_latency(&conn, 1, "电信", 10.0, 0.0, 1, 61_000);
        insert_latency(&conn, 1, "电信", 0.0, 100.0, 0, 62_000);
        insert_latency(&conn, 1, "电信", 20.0, 0.0, 1, 63_000);
        insert_latency(&conn, 1, "电信", 0.0, 100.0, 0, 121_000);
        insert_latency(&conn, 3, "电信", 5.0, 0.0, 1, 61_000); // not visible
        insert_latency(&conn, 2, "电信", 7.0, 0.0, 1, 61_000); // hidden below
        let hidden: HashSet<i64> = [2].into_iter().collect();
        let points = load_ping_history(&conn, 1, &hidden, 0, 60_000);
        assert_eq!(points.len(), 1);
        assert_eq!(points[0]["name"], "电信");
        let samples = points[0]["samples"].as_array().unwrap();
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0]["t"], 60_000);
        assert_eq!(samples[0]["ms"], json!(15.0));
        assert!((samples[0]["loss"].as_f64().unwrap() - 33.3).abs() < 0.05);
        assert_eq!(samples[1]["t"], 120_000);
        assert_eq!(samples[1]["ms"], Value::Null);
        assert_eq!(samples[1]["loss"], json!(100.0));
        // Aggregate (node=0) still excludes invisible and hidden nodes.
        let all = load_ping_history(&conn, 0, &hidden, 0, 60_000);
        assert_eq!(all[0]["samples"][0]["ms"], json!(15.0));
    }

    #[test]
    fn ping_history_renamed_point_stays_one_bucket() {
        let conn = latency_conn();
        // Same point_id, renamed mid-bucket: one averaged sample,
        // not two rows of the same series at the same t.
        conn.execute_batch(
            "INSERT INTO node_latency_history
                (node_id, point_id, point_name, latency_ms, loss_pct, ok, checked_at)
             VALUES (1, 7, '旧名', 10.0, 0.0, 1, 61000),
                    (1, 7, '新名', 20.0, 0.0, 1, 62000),
                    (1, NULL, '旧名', 99.0, 0.0, 1, 61000);",
        )
        .unwrap();
        let points = load_ping_history(&conn, 1, &HashSet::new(), 0, 60_000);
        assert_eq!(points.len(), 2, "{points:?}");
        let by_id = points.iter().find(|p| p["pointId"] == 7).unwrap();
        assert_eq!(by_id["name"], "新名");
        let samples = by_id["samples"].as_array().unwrap();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0]["ms"], json!(15.0));
        // Legacy NULL row groups by name as its own series.
        let legacy = points.iter().find(|p| p["pointId"].is_null()).unwrap();
        assert_eq!(legacy["samples"][0]["ms"], json!(99.0));
    }

    #[test]
    fn theme_entry_path_validation() {
        assert_eq!(validate_theme_entry_path("index.html").unwrap(), Some("index.html".into()));
        assert_eq!(validate_theme_entry_path("assets/app.js").unwrap(), Some("assets/app.js".into()));
        assert_eq!(validate_theme_entry_path("./assets//app.css").unwrap(), Some("assets/app.css".into()));
        assert_eq!(validate_theme_entry_path("assets/").unwrap(), None);
        for bad in ["../evil.js", "a/../../evil.js", "/etc/passwd", "a\\b.js", ".hidden.js", "x/.env", "run.sh", "noext", "C:/x.js"] {
            assert!(validate_theme_entry_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn theme_manifest_validation() {
        let ok = parse_theme_manifest(br#"{"name":"T","short":"my-theme","version":"1.0","flyxApi":1,"config":[]}"#).unwrap();
        assert_eq!(ok.short, "my-theme");
        assert!(parse_theme_manifest(br#"{"name":"T","short":"default"}"#).is_err());
        assert!(parse_theme_manifest(br#"{"name":"T","short":"../x"}"#).is_err());
        assert!(parse_theme_manifest(br#"{"short":"x"}"#).is_err());
        assert!(parse_theme_manifest(br#"{"name":"T","short":"x","flyxApi":99}"#).is_err());
        assert!(parse_theme_manifest(br#"{"name":"T","short":"x","config":{}}"#).is_err());
        assert!(parse_theme_manifest(b"not json").is_err());
    }

    #[test]
    fn theme_package_tar_gz_and_zip() {
        use std::io::Write as _;
        let manifest = br#"{"name":"T","short":"demo","version":"1.2.3"}"#;
        // tar.gz with a wrapping folder
        let mut tar_bytes = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            for (path, data) in [("demo/theme.json", &manifest[..]), ("demo/index.html", b"<html/>" as &[u8])] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                builder.append_data(&mut hdr, path, data).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        let files = read_theme_package(&tar_bytes).unwrap();
        assert_eq!(validate_theme_files(&files).unwrap().short, "demo");
        // zip at root
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("theme.json", opts).unwrap();
            w.write_all(manifest).unwrap();
            w.start_file("index.html", opts).unwrap();
            w.write_all(b"<html/>").unwrap();
            w.finish().unwrap();
        }
        let files = read_theme_package(&zip_bytes).unwrap();
        assert_eq!(validate_theme_files(&files).unwrap().version, "1.2.3");
        // traversal entry rejected
        let mut evil = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut evil));
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("../evil.js", opts).unwrap();
            w.write_all(b"x").unwrap();
            w.finish().unwrap();
        }
        assert!(read_theme_package(&evil).is_err());
        assert!(read_theme_package(b"plain text").is_err());
    }

    fn tar_gz_entries(entries: &[(String, tar::EntryType, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            for (path, etype, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(*etype);
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                builder.append_data(&mut hdr, path, &data[..]).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        out
    }

    #[test]
    fn theme_package_directory_entries_count_and_carry_no_data() {
        let dirs = |n: usize| {
            (0..n)
                .map(|i| (format!("d{i}/"), tar::EntryType::Directory, Vec::new()))
                .collect::<Vec<_>>()
        };
        // Directories count toward the entry cap like files do.
        assert!(read_theme_package(&tar_gz_entries(&dirs(THEME_MAX_ENTRIES)))
            .unwrap()
            .is_empty());
        let err = read_theme_package(&tar_gz_entries(&dirs(THEME_MAX_ENTRIES + 1))).unwrap_err();
        assert!(err.contains("条目过多"), "{err}");
        // A directory declaring data would make the iterator decompress
        // and discard that padding; refuse it outright.
        let evil = vec![(
            "assets/".to_string(),
            tar::EntryType::Directory,
            vec![0u8; 4096],
        )];
        let err = read_theme_package(&tar_gz_entries(&evil)).unwrap_err();
        assert!(err.contains("非零大小"), "{err}");
        // A regular file whose path normalizes to nothing (directory
        // spelling) is refused, not skipped past its declared bytes.
        let evil = vec![(
            "assets/".to_string(),
            tar::EntryType::Regular,
            vec![0u8; 4096],
        )];
        assert!(read_theme_package(&tar_gz_entries(&evil)).is_err());
    }

    fn temp_theme_dir(short: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "flyx-status-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let dir = root.join(short);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn manifest_cache_hits_only_on_same_stamp_and_is_bounded() {
        let mut cache = ManifestCache::default();
        let stamp = ManifestStamp {
            modified: std::time::SystemTime::UNIX_EPOCH,
            len: 10,
            ino: 1,
        };
        let manifest =
            parse_theme_manifest(br#"{"name":"T","short":"demo","version":"1"}"#).unwrap();
        cache.insert(PathBuf::from("/themes/demo"), stamp, Some(manifest));
        assert_eq!(
            cache
                .get(std::path::Path::new("/themes/demo"), stamp)
                .unwrap()
                .unwrap()
                .short,
            "demo"
        );
        // Any stamp change (mtime, length, inode from a rename-install)
        // is a miss, as is a different directory.
        for changed in [
            ManifestStamp {
                modified: std::time::SystemTime::UNIX_EPOCH
                    + std::time::Duration::from_secs(1),
                ..stamp
            },
            ManifestStamp { len: 11, ..stamp },
            ManifestStamp { ino: 2, ..stamp },
        ] {
            assert!(cache.get(std::path::Path::new("/themes/demo"), changed).is_none());
        }
        assert!(cache.get(std::path::Path::new("/themes/other"), stamp).is_none());
        // Invalid manifests are cached too, so they are not re-parsed
        // on every public request.
        cache.insert(PathBuf::from("/themes/broken"), stamp, None);
        assert!(matches!(
            cache.get(std::path::Path::new("/themes/broken"), stamp),
            Some(None)
        ));
        for i in 0..MANIFEST_CACHE_MAX_ENTRIES + 5 {
            cache.insert(PathBuf::from(format!("/themes/t{i}")), stamp, None);
        }
        assert!(cache.entries.len() <= MANIFEST_CACHE_MAX_ENTRIES);
    }

    #[test]
    fn installed_manifest_size_cap_and_cache_invalidation() {
        let dir = temp_theme_dir("demo");
        std::fs::write(dir.join("index.html"), "<html/>").unwrap();
        // Oversize theme.json (valid JSON plus padding) is refused
        // without being loaded.
        let mut oversize = br#"{"name":"T","short":"demo","version":"1"}"#.to_vec();
        oversize.resize(THEME_MANIFEST_MAX_BYTES as usize + 1, b' ');
        std::fs::write(dir.join("theme.json"), &oversize).unwrap();
        assert!(read_installed_manifest(&dir).is_none());
        // Replacing it invalidates the cached negative result.
        std::fs::write(
            dir.join("theme.json"),
            br#"{"name":"T","short":"demo","version":"1"}"#,
        )
        .unwrap();
        assert_eq!(read_installed_manifest(&dir).unwrap().version, "1");
        // A changed manifest (different length) is re-read, not served
        // stale from the cache.
        std::fs::write(
            dir.join("theme.json"),
            br#"{"name":"T","short":"demo","version":"2.0"}"#,
        )
        .unwrap();
        assert_eq!(read_installed_manifest(&dir).unwrap().version, "2.0");
        // index.html presence is checked fresh even on a cache hit.
        std::fs::remove_file(dir.join("index.html")).unwrap();
        assert!(read_installed_manifest(&dir).is_none());
        std::fs::write(dir.join("index.html"), "<html/>").unwrap();
        assert!(read_installed_manifest(&dir).is_some());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[tokio::test]
    async fn theme_asset_streams_and_refuses_oversize() {
        let dir = temp_theme_dir("demo");
        std::fs::write(dir.join("index.html"), "<html>hi</html>").unwrap();
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("assets/app.js"), "console.log(1)").unwrap();
        std::fs::write(dir.join("theme.json"), "{}").unwrap();

        // Every theme kind is sandboxed with host-bound CSP.
        let origin = "https://panel.example http://panel.example";
        let resp = serve_status_asset(&dir, "assets/app.js", false, origin).await;
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            &status_theme_csp(origin)
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=300"
        );
        assert_eq!(resp.headers().get(header::CONTENT_LENGTH).unwrap(), "14");
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], b"console.log(1)");

        // Builtin kind uses the same sandbox CSP (no panel-origin cookie
        // or storage privileges).
        let resp = serve_status_asset(&dir, "index.html", true, origin).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "private, no-cache"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            &status_theme_csp(origin)
        );

        // Over the per-file cap: refused with 413, not loaded/served.
        // Sparse, so the test does not write 32MB.
        let big = std::fs::File::create(dir.join("big.wasm")).unwrap();
        big.set_len(THEME_FILE_MAX_BYTES + 1).unwrap();
        drop(big);
        let resp = serve_status_asset(&dir, "big.wasm", false, origin).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // The manifest itself is still never served as an asset.
        let resp = serve_status_asset(&dir, "theme.json", false, origin).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // Error responses carry the same per-kind CSP preset, so the
        // middleware fallback never re-sandboxes a builtin response.
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            &status_theme_csp(origin)
        );
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn status_theme_csp_sandboxes_without_same_origin() {
        let csp = status_theme_csp("https://panel.example http://panel.example");
        assert!(csp.contains("sandbox allow-scripts"));
        // The whole point: theme scripts must not regain the panel
        // origin, navigate the panel tab, or be framed by it.
        assert!(!csp.contains("allow-same-origin"));
        assert!(!csp.contains("allow-top-navigation"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("frame-src 'none'"));
        // Network access is bound to the panel origin, not arbitrary
        // external hosts / plain schemes.
        assert!(csp.contains("connect-src https://panel.example http://panel.example"));
        assert!(!csp.contains("connect-src http:"));
        assert!(!csp.contains(" ws:"));
        assert!(!csp.contains("allow-same-origin"));
        // Fallback stays network-denied.
        assert!(STATUS_THEME_CSP_FALLBACK.contains("connect-src 'none'"));
        assert!(is_status_theme_path("/status"));
        assert!(is_status_theme_path("/status/"));
        assert!(is_status_theme_path("/status/assets/app.js"));
        assert!(is_status_theme_path("/status-preview/demo/"));
        assert!(!is_status_theme_path("/statuspage"));
        assert!(!is_status_theme_path("/assets/index.html"));
        assert!(!is_status_theme_path("/api/v1/public/status"));
        assert!(is_public_status_api_path("/api/v1/public/status"));
        assert!(is_public_status_api_path("/api/v1/public/status/theme-config"));
        assert!(!is_public_status_api_path("/api/v1/status-theme/list"));
        assert!(!is_public_status_api_path("/api/v1/public/status/evil"));
    }

    #[test]
    fn theme_version_ordering_is_semver_monotonic() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_theme_versions("v1.2.3", "1.2.3"), Some(Equal));
        assert_eq!(compare_theme_versions("1.2", "1.2.0"), Some(Equal));
        assert_eq!(compare_theme_versions("1.10.0", "1.9.9"), Some(Greater));
        assert_eq!(compare_theme_versions("2.0.0", "10.0.0"), Some(Less));
        assert_eq!(compare_theme_versions("1.0.0", "1.0.0-beta"), Some(Greater));
        assert_eq!(compare_theme_versions("1.0.0-beta.2", "1.0.0-beta.10"), Some(Less));
        assert_eq!(compare_theme_versions("1.0.0-alpha", "1.0.0-alpha.1"), Some(Less));
        assert_eq!(compare_theme_versions("1.0.0+build5", "1.0.0"), Some(Equal));
        // Unorderable versions refuse rather than guess.
        assert_eq!(compare_theme_versions("latest", "1.0.0"), None);
        assert_eq!(compare_theme_versions("1.0.0", ""), None);
        assert_eq!(compare_theme_versions("1.0.x", "1.0.0"), None);
        assert_eq!(compare_theme_versions("1.0.0.1", "1.0.0"), None);
    }

    #[test]
    fn github_asset_url_must_bind_owner_repo() {
        let ok = "https://github.com/Alice/my-theme/releases/download/v1.2.3/theme.tar.gz";
        assert!(github_asset_url_bound(ok, "alice", "my-theme", "theme.tar.gz"));
        // Another repository on github.com is not this theme's source.
        assert!(!github_asset_url_bound(ok, "bob", "my-theme", "theme.tar.gz"));
        assert!(!github_asset_url_bound(ok, "alice", "other", "theme.tar.gz"));
        assert!(!github_asset_url_bound(
            "https://github.com/alice/my-theme/releases/download/v1/other.tar.gz",
            "alice", "my-theme", "theme.tar.gz"
        ));
        assert!(!github_asset_url_bound(
            "http://github.com/alice/my-theme/releases/download/v1/theme.tar.gz",
            "alice", "my-theme", "theme.tar.gz"
        ));
        assert!(!github_asset_url_bound(
            "https://github.com.evil.com/alice/my-theme/releases/download/v1/theme.tar.gz",
            "alice", "my-theme", "theme.tar.gz"
        ));
        assert!(!github_asset_url_bound(
            "https://github.com/alice/my-theme/archive/theme.tar.gz",
            "alice", "my-theme", "theme.tar.gz"
        ));
        assert!(!github_asset_url_bound(
            "https://github.com/alice/my-theme/releases/download/v1/theme.tar.gz?x=1",
            "alice", "my-theme", "theme.tar.gz"
        ));
    }

    #[test]
    fn status_rel_path_normalization_closes_manifest_spellings() {
        assert_eq!(normalize_status_rel_path("index.html").as_deref(), Some("index.html"));
        assert_eq!(normalize_status_rel_path("").as_deref(), Some("index.html"));
        assert_eq!(normalize_status_rel_path("./theme.json").as_deref(), Some("theme.json"));
        assert_eq!(normalize_status_rel_path(".//theme.json").as_deref(), Some("theme.json"));
        assert_eq!(normalize_status_rel_path("assets//./app.js").as_deref(), Some("assets/app.js"));
        assert_eq!(normalize_status_rel_path("../theme.json"), None);
        assert_eq!(normalize_status_rel_path("assets/../../etc/passwd"), None);
        assert_eq!(normalize_status_rel_path("a\\b.js"), None);
    }

    #[test]
    fn theme_config_values_follow_declared_schema() {
        let config = json!([
            {"key": "title", "type": "string", "default": "hi"},
            {"key": "cols", "type": "number", "default": 3, "min": 1, "max": 6},
            {"key": "dark", "type": "boolean", "default": true},
            {"key": "mode", "type": "select", "default": "a",
             "options": [{"value": "a"}, {"value": "b", "label": "B"}]},
            {"type": "title", "label": "分组"},
            {"key": "broken", "type": "select", "default": "x", "options": []},
            {"key": "title", "type": "number", "default": 1}
        ]);
        let good = json!({"title": "x", "cols": 4, "dark": false, "mode": "b"});
        assert_eq!(validate_theme_config_values(&config, &good).unwrap(), good);
        // Undeclared keys (including malformed declarations) refuse.
        assert!(validate_theme_config_values(&config, &json!({"secret": 1})).is_err());
        assert!(validate_theme_config_values(&config, &json!({"broken": "x"})).is_err());
        // Wrong type / out of range / not an option refuse.
        assert!(validate_theme_config_values(&config, &json!({"cols": "4"})).is_err());
        assert!(validate_theme_config_values(&config, &json!({"cols": 99})).is_err());
        assert!(validate_theme_config_values(&config, &json!({"dark": "yes"})).is_err());
        assert!(validate_theme_config_values(&config, &json!({"mode": "c"})).is_err());
        assert!(validate_theme_config_values(&config, &json!([1, 2])).is_err());
        // Public filtering drops the same things instead of publishing.
        let stored = json!({"title": "ok", "cols": 99, "secret": "leak", "mode": "b"});
        assert_eq!(
            filter_theme_config_values(&config, &stored),
            json!({"title": "ok", "mode": "b"})
        );
        // No declaration (builtin) means no publishable values.
        assert_eq!(filter_theme_config_values(&json!([]), &stored), json!({}));
    }

    #[test]
    fn theme_preview_rejects_active_documents() {
        assert_eq!(validate_theme_preview_path("preview.png").unwrap(), "preview.png");
        assert_eq!(
            validate_theme_preview_path("assets/thumb.webp").unwrap(),
            "assets/thumb.webp"
        );
        for bad in ["index.html", "xss.htm", "poc.svg", "app.js", "../preview.png", ""] {
            assert!(
                validate_theme_preview_path(bad).is_err(),
                "preview path should be rejected: {bad}"
            );
        }
    }

    #[test]
    fn github_repo_parse() {
        assert_eq!(parse_github_repo("https://github.com/a/b"), Some(("a".into(), "b".into())));
        assert_eq!(parse_github_repo("https://github.com/a/b.git"), Some(("a".into(), "b".into())));
        assert_eq!(parse_github_repo("https://github.com/a/b/releases"), Some(("a".into(), "b".into())));
        assert_eq!(parse_github_repo("https://evil.com/a/b"), None);
        assert_eq!(parse_github_repo("https://github.com/a"), None);
        assert_eq!(parse_github_repo("https://github.com/../b"), None);
    }
}
