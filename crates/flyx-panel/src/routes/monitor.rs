use crate::db::{get_config_value, set_config_value};
use crate::routes::helpers::{
    bool_field, err_code, err_msg, i64_field, i64_vec_field, ok, ok_empty,
    resolve_public_host_port, str_field, ApiResult,
};
use crate::routes::topology::{derive_topology, external_display_name, TopoLink, Topology};
use crate::state::AppState;
use std::collections::HashMap;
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


/// Bucket width for chart windows: at most ~288 points, so a 24h
/// window is returned complete (5-minute buckets) instead of being
/// truncated by a row LIMIT to only the most recent hours.
fn bucket_ms_for_window(start: i64, end: i64) -> i64 {
    let window = (end - start).max(1);
    if window <= 15 * 60_000 {
        15_000
    } else if window <= 3_600_000 {
        30_000
    } else if window <= 6 * 3_600_000 {
        120_000
    } else if window <= 24 * 3_600_000 {
        300_000
    } else {
        // Round up to whole minutes while keeping <= ~288 buckets.
        let raw = (window + 287) / 288;
        ((raw + 59_999) / 60_000) * 60_000
    }
}

fn bucket_start(ts: i64, start: i64, bucket_ms: i64) -> i64 {
    start + ((ts - start).max(0) / bucket_ms) * bucket_ms
}

/// Combined loss across serial segments: 1 - prod(1 - loss_i).
fn combined_loss_pct(losses: &[f64]) -> f64 {
    let survive: f64 = losses
        .iter()
        .map(|l| 1.0 - l.clamp(0.0, 100.0) / 100.0)
        .product();
    (1.0 - survive) * 100.0
}

#[derive(Debug, Clone, Copy)]
struct LinkSample {
    latency_ms: f64,
    loss_pct: f64,
    success: bool,
    ts: i64,
}

/// Entry->exit aggregate over hop segments from per-link samples.
/// `None` when any hop has no successful sample (missing/failed):
/// callers surface -1/100 rather than a fabricated 0ms/0%.
fn aggregate_entry_exit(
    hop_keys: &[String],
    samples: &HashMap<String, Vec<LinkSample>>,
) -> Option<(f64, f64)> {
    if hop_keys.is_empty() {
        // Single-node tunnel: entry and exit are the same node.
        return Some((0.0, 0.0));
    }
    let mut latency = 0.0;
    let mut losses = Vec::new();
    for key in hop_keys {
        let rows = samples.get(key)?;
        let ok: Vec<&LinkSample> = rows.iter().filter(|r| r.success).collect();
        if ok.is_empty() {
            return None;
        }
        latency += ok.iter().map(|r| r.latency_ms).sum::<f64>() / ok.len() as f64;
        losses.push(rows.iter().map(|r| r.loss_pct).sum::<f64>() / rows.len() as f64);
    }
    Some((latency, combined_loss_pct(&losses)))
}

fn hop_keys_of(topo: &Topology, tunnel_id: i64) -> Vec<String> {
    topo.links
        .iter()
        .filter(|l| l.tunnel_id == tunnel_id && l.to_node_id.is_some())
        .map(|l| l.key.clone())
        .collect()
}

fn latest_link_samples(
    conn: &rusqlite::Connection,
    tunnel_id: i64,
) -> HashMap<String, LinkSample> {
    let mut out: HashMap<String, LinkSample> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT link_key, latency_ms, loss_pct, success, timestamp
         FROM link_measurement WHERE tunnel_id = ?1 ORDER BY timestamp ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![tunnel_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                LinkSample {
                    latency_ms: r.get(1)?,
                    loss_pct: r.get(2)?,
                    success: r.get::<_, i32>(3)? != 0,
                    ts: r.get(4)?,
                },
            ))
        }) {
            for row in rows.flatten() {
                out.insert(row.0, row.1);
            }
        }
    }
    out
}

const LINK_SAMPLE_FRESH_MS: i64 = 90_000;
const EXIT_PROBE_FRESH_MS: i64 = 120_000;

/// chainDetails JSON string for the forwarding-chain topology view:
/// primary path = hop segments plus the best final (landing)
/// segment, from real link_measurement samples. Stale/failed hops
/// report latency -1 with an error instead of a fake 0ms.
fn chain_details_json(
    topo: &Topology,
    tunnel_id: i64,
    latest: &HashMap<String, LinkSample>,
    now: i64,
) -> String {
    let node_name = |id: i64| {
        topo.nodes
            .iter()
            .find(|n| n.id == id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| format!("#{id}"))
    };
    let hop_json = |l: &TopoLink| {
        let sample = latest.get(&l.key);
        let fresh = sample.is_some_and(|s| now - s.ts <= LINK_SAMPLE_FRESH_MS);
        let (latency, loss, error) = match sample {
            Some(s) if fresh && s.success => (s.latency_ms, s.loss_pct, Value::Null),
            Some(s) if fresh => (-1.0, s.loss_pct, json!("分段探测失败")),
            Some(_) => (-1.0, 100.0, json!("分段采样已过期")),
            None => (-1.0, 100.0, json!("暂无分段采样")),
        };
        json!({
            "fromNodeId": l.from_node_id,
            "fromNodeName": node_name(l.from_node_id),
            "toNodeId": l.to_node_id.unwrap_or(0),
            "toNodeName": external_display_name(l),
            "latency": latency,
            "loss": loss,
            "errorMessage": error,
        })
    };
    let mut primary: Vec<Value> = topo
        .links
        .iter()
        .filter(|l| l.tunnel_id == tunnel_id && l.to_node_id.is_some())
        .map(&hop_json)
        .collect();
    // Best final segment (fresh + successful, lowest latency); fall
    // back to the first final so the landing still shows as failed.
    let finals: Vec<&TopoLink> = topo
        .links
        .iter()
        .filter(|l| l.tunnel_id == tunnel_id && l.to_node_id.is_none())
        .collect();
    let best_final = finals
        .iter()
        .filter(|l| {
            latest
                .get(&l.key)
                .is_some_and(|s| s.success && now - s.ts <= LINK_SAMPLE_FRESH_MS)
        })
        .min_by(|a, b| {
            latest[&a.key]
                .latency_ms
                .partial_cmp(&latest[&b.key].latency_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .copied()
        .or_else(|| finals.first().copied());
    if let Some(l) = best_final {
        primary.push(hop_json(l));
    }
    json!({ "primaryPath": primary, "candidateHops": [] }).to_string()
}

/// Latest tunnel quality: entry->exit from real per-segment
/// link_measurement samples, exit->target from the exit node's
/// direct probe stored in tunnel_quality (jobs.rs probes from the
/// exit node; it does not traverse the tunnel).
type ExitQualityRow = (f64, f64, bool, String, i64);

fn tunnel_quality_latest_json_from(
    topo: &Topology,
    tunnel_id: i64,
    probe_host: &str,
    probe_port: i64,
    now: i64,
    latest: &HashMap<String, LinkSample>,
    exit_row: Option<ExitQualityRow>,
) -> Value {
    let hops = hop_keys_of(topo, tunnel_id);
    let fresh_samples: HashMap<String, Vec<LinkSample>> = latest
        .iter()
        .filter(|(_, s)| now - s.ts <= LINK_SAMPLE_FRESH_MS)
        .map(|(k, s)| (k.clone(), vec![*s]))
        .collect();
    let entry = aggregate_entry_exit(&hops, &fresh_samples);
    let (exit_lat, exit_loss, exit_ok, exit_err, exit_ts) = match exit_row {
        Some((lat, loss, ok, err, ts)) if now - ts <= EXIT_PROBE_FRESH_MS => {
            (if ok { lat } else { -1.0 }, loss, ok, err, ts)
        }
        Some((_, _, _, _, ts)) => (-1.0, 100.0, false, "出口探测已过期".to_string(), ts),
        None => (-1.0, 100.0, false, "暂无出口探测".to_string(), 0),
    };
    let (entry_lat, entry_loss, entry_ok) = match entry {
        Some((lat, loss)) => (lat, loss, true),
        None => (-1.0, 100.0, false),
    };
    let mut errors = Vec::new();
    if !entry_ok {
        errors.push("入口→出口分段采样缺失或失败".to_string());
    }
    if !exit_ok && !exit_err.is_empty() {
        errors.push(exit_err);
    }
    json!({
        "tunnelId": tunnel_id,
        "entryToExitLatency": entry_lat,
        "exitToBingLatency": exit_lat,
        "entryToExitLoss": entry_loss,
        "exitToBingLoss": exit_loss,
        "probeTargetHost": if probe_host.trim().is_empty() { "www.bing.com" } else { probe_host.trim() },
        "probeTargetPort": if probe_port > 0 { probe_port } else { 443 },
        "success": entry_ok && exit_ok,
        "errorMessage": errors.join("；"),
        "timestamp": exit_ts.max(latest.values().map(|s| s.ts).max().unwrap_or(0)),
        "chainDetails": chain_details_json(topo, tunnel_id, latest, now),
    })
}


/// Single-tunnel form (metrics endpoint); the list endpoint uses
/// the batch queries below so it stays O(1) queries (main slow-API
/// fix) while keeping topology per-segment semantics.
fn tunnel_quality_latest_json(
    conn: &rusqlite::Connection,
    topo: &Topology,
    tunnel_id: i64,
    probe_host: &str,
    probe_port: i64,
    now: i64,
) -> Value {
    let latest = latest_link_samples(conn, tunnel_id);
    let exit_row: Option<ExitQualityRow> = conn
        .query_row(
            "SELECT exit_to_bing_latency, exit_to_bing_loss, success, error_message, timestamp
             FROM tunnel_quality WHERE tunnel_id = ?1 ORDER BY timestamp DESC LIMIT 1",
            params![tunnel_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i32>(2)? != 0, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .ok()
        .flatten();
    tunnel_quality_latest_json_from(topo, tunnel_id, probe_host, probe_port, now, &latest, exit_row)
}

fn placeholders(n: usize) -> String {
    (1..=n).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ")
}

/// Latest link sample per (tunnel, link_key) for many tunnels in
/// one query; rows arrive timestamp-ascending so later rows win.
fn latest_link_samples_batch(
    conn: &rusqlite::Connection,
    tunnel_ids: &[i64],
) -> HashMap<i64, HashMap<String, LinkSample>> {
    let mut out: HashMap<i64, HashMap<String, LinkSample>> = HashMap::new();
    if tunnel_ids.is_empty() {
        return out;
    }
    let sql = format!(
        "SELECT tunnel_id, link_key, latency_ms, loss_pct, success, timestamp
         FROM link_measurement WHERE tunnel_id IN ({}) ORDER BY timestamp ASC",
        placeholders(tunnel_ids.len())
    );
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(tunnel_ids.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                LinkSample {
                    latency_ms: r.get(2)?,
                    loss_pct: r.get(3)?,
                    success: r.get::<_, i32>(4)? != 0,
                    ts: r.get(5)?,
                },
            ))
        }) {
            for (tid, key, sample) in rows.flatten() {
                out.entry(tid).or_default().insert(key, sample);
            }
        }
    }
    out
}

/// Latest exit-probe row per tunnel in one query (SQLite
/// bare-column MAX rule, idx_tunnel_quality_tid_ts).
fn exit_quality_latest_batch(
    conn: &rusqlite::Connection,
    tunnel_ids: &[i64],
) -> HashMap<i64, ExitQualityRow> {
    let mut map = HashMap::new();
    if tunnel_ids.is_empty() {
        return map;
    }
    let sql = format!(
        "SELECT tunnel_id, exit_to_bing_latency, exit_to_bing_loss,
                success, error_message, MAX(timestamp)
         FROM tunnel_quality WHERE tunnel_id IN ({}) GROUP BY tunnel_id",
        placeholders(tunnel_ids.len())
    );
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(tunnel_ids.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                (r.get(1)?, r.get(2)?, r.get::<_, i32>(3)? != 0, r.get(4)?, r.get(5)?),
            ))
        }) {
            for (tid, row) in rows.flatten() {
                map.insert(tid, row);
            }
        }
    }
    map
}

/// Bucketed tunnel-quality history over the full window: entry->exit
/// aggregated per bucket from link_measurement hop samples,
/// exit->target averaged per bucket from tunnel_quality probes.
fn tunnel_quality_history_json(
    conn: &rusqlite::Connection,
    topo: &Topology,
    tunnel_id: i64,
    probe_host: &str,
    probe_port: i64,
    start: i64,
    end: i64,
) -> Vec<Value> {
    let bucket_ms = bucket_ms_for_window(start, end);
    let hops = hop_keys_of(topo, tunnel_id);
    let mut link_by_bucket: HashMap<i64, HashMap<String, Vec<LinkSample>>> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT link_key, latency_ms, loss_pct, success, timestamp
         FROM link_measurement
         WHERE tunnel_id = ?1 AND timestamp >= ?2 AND timestamp <= ?3
         ORDER BY timestamp ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![tunnel_id, start, end], |r| {
            Ok((
                r.get::<_, String>(0)?,
                LinkSample {
                    latency_ms: r.get(1)?,
                    loss_pct: r.get(2)?,
                    success: r.get::<_, i32>(3)? != 0,
                    ts: r.get(4)?,
                },
            ))
        }) {
            for (key, sample) in rows.flatten() {
                link_by_bucket
                    .entry(bucket_start(sample.ts, start, bucket_ms))
                    .or_default()
                    .entry(key)
                    .or_default()
                    .push(sample);
            }
        }
    }
    // bucket -> (ok latency sum, ok count, loss sum, total, last error)
    let mut exit_by_bucket: HashMap<i64, (f64, usize, f64, usize, String)> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT exit_to_bing_latency, exit_to_bing_loss, success, error_message, timestamp
         FROM tunnel_quality
         WHERE tunnel_id = ?1 AND timestamp >= ?2 AND timestamp <= ?3
         ORDER BY timestamp ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![tunnel_id, start, end], |r| {
            Ok((
                r.get::<_, f64>(0)?,
                r.get::<_, f64>(1)?,
                r.get::<_, i32>(2)? != 0,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
            ))
        }) {
            for (lat, loss, ok, err, ts) in rows.flatten() {
                let e = exit_by_bucket
                    .entry(bucket_start(ts, start, bucket_ms))
                    .or_insert((0.0, 0, 0.0, 0, String::new()));
                if ok {
                    e.0 += lat;
                    e.1 += 1;
                }
                e.2 += loss;
                e.3 += 1;
                if !err.is_empty() {
                    e.4 = err;
                }
            }
        }
    }
    let mut buckets: Vec<i64> = link_by_bucket
        .keys()
        .chain(exit_by_bucket.keys())
        .copied()
        .collect();
    buckets.sort_unstable();
    buckets.dedup();
    buckets
        .into_iter()
        .map(|b| {
            let entry = link_by_bucket
                .get(&b)
                .and_then(|samples| aggregate_entry_exit(&hops, samples));
            let (entry_lat, entry_loss, entry_ok) = match entry {
                Some((lat, loss)) => (lat, loss, true),
                None if hops.is_empty() => (0.0, 0.0, true),
                None => (-1.0, 100.0, false),
            };
            let (exit_lat, exit_loss, exit_ok, exit_err) = match exit_by_bucket.get(&b) {
                Some((sum, ok_cnt, loss_sum, total, err)) if *ok_cnt > 0 => (
                    sum / *ok_cnt as f64,
                    loss_sum / *total as f64,
                    true,
                    err.clone(),
                ),
                Some((_, _, loss_sum, total, err)) => {
                    (-1.0, loss_sum / *total as f64, false, err.clone())
                }
                None => (-1.0, 100.0, false, String::new()),
            };
            let mut errors = Vec::new();
            if !entry_ok {
                errors.push("入口→出口分段采样缺失或失败".to_string());
            }
            if !exit_ok && !exit_err.is_empty() {
                errors.push(exit_err);
            }
            json!({
                "tunnelId": tunnel_id,
                "entryToExitLatency": entry_lat,
                "exitToBingLatency": exit_lat,
                "entryToExitLoss": entry_loss,
                "exitToBingLoss": exit_loss,
                "probeTargetHost": if probe_host.trim().is_empty() { "www.bing.com" } else { probe_host.trim() },
                "probeTargetPort": if probe_port > 0 { probe_port } else { 443 },
                "success": entry_ok && exit_ok,
                "errorMessage": errors.join("；"),
                "timestamp": b + bucket_ms / 2,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct TunnelMetricRow {
    ts: i64,
    bytes_in: i64,
    bytes_out: i64,
    connections: i64,
    errors: i64,
    avg_latency_ms: f64,
}

/// tunnel_metric stores cumulative forward-flow snapshots; the chart
/// wants per-bucket traffic. Convert snapshots to deltas (the first
/// row may be a pre-window baseline) and sum deltas per bucket, so
/// totals are the window's real traffic instead of snapshot sums.
/// Counter resets (flow reset / rule recreated) count the new
/// cumulative value as the delta since the reset.
fn aggregate_tunnel_metric_deltas(
    rows: &[TunnelMetricRow],
    start: i64,
    end: i64,
    bucket_ms: i64,
) -> Vec<Value> {
    // bucket -> (in, out, conn sum, conn n, err delta, lat sum, lat n)
    let mut buckets: HashMap<i64, (i64, i64, i64, usize, i64, f64, usize)> = HashMap::new();
    let delta = |cur: i64, prev: i64| {
        if cur >= prev {
            cur - prev
        } else {
            cur.max(0)
        }
    };
    for pair in rows.windows(2) {
        let (prev, cur) = (&pair[0], &pair[1]);
        if cur.ts < start || cur.ts > end {
            continue;
        }
        let e = buckets
            .entry(bucket_start(cur.ts, start, bucket_ms))
            .or_insert((0, 0, 0, 0, 0, 0.0, 0));
        e.0 += delta(cur.bytes_in, prev.bytes_in);
        e.1 += delta(cur.bytes_out, prev.bytes_out);
        e.2 += cur.connections;
        e.3 += 1;
        e.4 += delta(cur.errors, prev.errors);
        if cur.avg_latency_ms > 0.0 {
            e.5 += cur.avg_latency_ms;
            e.6 += 1;
        }
    }
    let mut keys: Vec<i64> = buckets.keys().copied().collect();
    keys.sort_unstable();
    keys.into_iter()
        .map(|b| {
            let (bin, bout, conn_sum, conn_n, errs, lat_sum, lat_n) = buckets[&b];
            json!({
                "timestamp": b + bucket_ms / 2,
                "bytesIn": bin,
                "bytesOut": bout,
                "connections": if conn_n > 0 { conn_sum / conn_n as i64 } else { 0 },
                "errors": errs,
                "avgLatencyMs": if lat_n > 0 { lat_sum / lat_n as f64 } else { 0.0 },
            })
        })
        .collect()
}

pub async fn monitor_nodes_list(State(state): State<AppState>) -> ApiResult {
    // Await first: never hold a pooled DB connection across an await.
    let online_ids = state.ws.online_node_ids().await;
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, name, server_ip, region, region_detected, host_os, host_arch FROM node WHERE COALESCE(forward_mode, 'agent') != 'external' ORDER BY inx ASC, id ASC",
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
    // Aggregate into time buckets covering the whole window (24h =
    // 5-minute buckets); a raw LIMIT 500 silently dropped everything
    // older than ~2h of the 15s-cadence samples.
    let bucket_ms = bucket_ms_for_window(start, end);
    let Ok(mut stmt) = conn.prepare(
        "SELECT ?2 + ((timestamp - ?2) / ?4) * ?4 AS bucket,
                AVG(cpu_usage), AVG(memory_usage), AVG(disk_usage),
                MAX(net_in_bytes), MAX(net_out_bytes),
                AVG(net_in_speed), AVG(net_out_speed),
                AVG(load1), AVG(load5), AVG(load15),
                AVG(tcp_conns), AVG(udp_conns), MAX(uptime)
         FROM node_metric
         WHERE node_id = ?1 AND timestamp >= ?2 AND timestamp <= ?3
         GROUP BY bucket ORDER BY bucket ASC",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let items: Vec<Value> = stmt
        .query_map(params![node_id, start, end, bucket_ms], |r| {
            let bucket: i64 = r.get(0)?;
            let in_bytes: i64 = r.get(4)?;
            let out_bytes: i64 = r.get(5)?;
            Ok(json!({
                "id": bucket,
                "nodeId": node_id,
                "timestamp": bucket + bucket_ms / 2,
                "cpuUsage": r.get::<_, f64>(1)?,
                "memoryUsage": r.get::<_, f64>(2)?,
                "diskUsage": r.get::<_, f64>(3)?,
                "netInBytes": in_bytes,
                "netOutBytes": out_bytes,
                "bytesReceived": in_bytes,
                "bytesTransmitted": out_bytes,
                "netInSpeed": r.get::<_, f64>(6)?.round() as i64,
                "netOutSpeed": r.get::<_, f64>(7)?.round() as i64,
                "load1": r.get::<_, f64>(8)?,
                "load5": r.get::<_, f64>(9)?,
                "load15": r.get::<_, f64>(10)?,
                "tcpConns": r.get::<_, f64>(11)?.round() as i64,
                "udpConns": r.get::<_, f64>(12)?.round() as i64,
                "uptime": r.get::<_, i64>(13)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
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
    let tunnels: Vec<(i64, String, i64)> = conn
        .prepare(
            "SELECT id, COALESCE(probe_target_host, ''), COALESCE(probe_target_port, 0)
             FROM tunnel WHERE status = 1 ORDER BY inx ASC, id ASC",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .ok()
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let online_ids = state.ws.online_node_ids().await;
    let topo = derive_topology(&conn, &online_ids);
    let now = Utc::now().timestamp_millis();
    let tunnel_ids: Vec<i64> = tunnels.iter().map(|(tid, _, _)| *tid).collect();
    let latest_samples = latest_link_samples_batch(&conn, &tunnel_ids);
    let exit_rows = exit_quality_latest_batch(&conn, &tunnel_ids);
    let empty_samples: HashMap<String, LinkSample> = HashMap::new();
    let list: Vec<Value> = tunnels
        .iter()
        .map(|(tid, host, port)| {
            tunnel_quality_latest_json_from(
                &topo,
                *tid,
                host,
                *port,
                now,
                latest_samples.get(tid).unwrap_or(&empty_samples),
                exit_rows.get(tid).cloned(),
            )
        })
        .collect();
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
        let (host, port): (String, i64) = conn
            .query_row(
                "SELECT COALESCE(probe_target_host, ''), COALESCE(probe_target_port, 0)
                 FROM tunnel WHERE id = ?1",
                params![tid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or_default();
        let online_ids = state.ws.online_node_ids().await;
        let topo = derive_topology(&conn, &online_ids);
        return ok(json!(tunnel_quality_history_json(
            &conn, &topo, tid, &host, port, start, end
        )));
    }

    // Cumulative snapshots (plus one pre-window baseline row) ->
    // per-bucket deltas over the full window.
    let bucket_ms = bucket_ms_for_window(start, end);
    let mut rows: Vec<TunnelMetricRow> = Vec::new();
    if let Ok(row) = conn.query_row(
        "SELECT timestamp, bytes_in, bytes_out, connections, errors, avg_latency_ms
         FROM tunnel_metric WHERE tunnel_id = ?1 AND timestamp < ?2
         ORDER BY timestamp DESC LIMIT 1",
        params![tid, start],
        |r| {
            Ok(TunnelMetricRow {
                ts: r.get(0)?,
                bytes_in: r.get(1)?,
                bytes_out: r.get(2)?,
                connections: r.get(3)?,
                errors: r.get(4)?,
                avg_latency_ms: r.get(5)?,
            })
        },
    ) {
        rows.push(row);
    }
    if let Ok(mut stmt) = conn.prepare(
        "SELECT timestamp, bytes_in, bytes_out, connections, errors, avg_latency_ms
         FROM tunnel_metric
         WHERE tunnel_id = ?1 AND timestamp >= ?2 AND timestamp <= ?3
         ORDER BY timestamp ASC",
    ) {
        if let Ok(mapped) = stmt.query_map(params![tid, start, end], |r| {
            Ok(TunnelMetricRow {
                ts: r.get(0)?,
                bytes_in: r.get(1)?,
                bytes_out: r.get(2)?,
                connections: r.get(3)?,
                errors: r.get(4)?,
                avg_latency_ms: r.get(5)?,
            })
        }) {
            rows.extend(mapped.flatten());
        }
    }
    let mut list = aggregate_tunnel_metric_deltas(&rows, start, end, bucket_ms);
    for item in &mut list {
        if let Some(obj) = item.as_object_mut() {
            obj.insert("tunnelId".into(), json!(tid));
            obj.insert("nodeId".into(), json!(0));
        }
    }
    ok(json!(list))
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
    if let Err(e) = conn.execute(
        "INSERT INTO monitor_service (name, type, target, port, interval_sec, timeout_sec, node_id, enabled, created_time, updated_time)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
        params![name, eff_typ, target, port, interval_sec, timeout_sec, node_id, enabled, now],
    ) {
        return err_code(-2, format!("创建服务监控失败: {e}"));
    }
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
    match conn.execute(
        "UPDATE monitor_service SET name = ?1, type = ?2, target = ?3, port = ?4, interval_sec = ?5, timeout_sec = ?6, node_id = ?7, enabled = ?8, updated_time = ?9 WHERE id = ?10",
        params![name, typ, target, port, interval_sec, timeout_sec, node_id, enabled, now, id],
    ) {
        Ok(0) => return err_msg("服务监控不存在"),
        Ok(_) => {}
        Err(e) => return err_code(-2, format!("更新服务监控失败: {e}")),
    }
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

fn build_http_probe_url(typ: &str, target: &str, port: u16) -> Result<reqwest::Url, String> {
    let t = target.trim();
    if t.is_empty() {
        return Err("探测目标不能为空".into());
    }
    let raw = if t.starts_with("http://") || t.starts_with("https://") {
        t.to_string()
    } else if typ.eq_ignore_ascii_case("https") {
        format!("https://{t}")
    } else {
        format!("http://{t}")
    };
    let mut url = reqwest::Url::parse(&raw).map_err(|e| format!("非法 URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("仅支持 http/https 协议".into());
    }
    if url.port().is_none() && port > 0 {
        let is_default =
            (url.scheme() == "http" && port == 80) || (url.scheme() == "https" && port == 443);
        if !is_default {
            let _ = url.set_port(Some(port));
        }
    }
    Ok(url)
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
    let is_http = typ.eq_ignore_ascii_case("http") || typ.eq_ignore_ascii_case("https");
    let (host_only, eff_port) = split_host_port_target(target, port);
    // For HTTP/HTTPS checks, preserve the full URL (including path/query and
    // explicit port) instead of stripping it down to a bare hostname.
    let agent_target = if is_http {
        build_http_probe_url(typ, target, port)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| target.trim().to_string())
    } else {
        host_only.clone()
    };
    // A check pinned to a node must run on that node. When it is
    // offline the result is explicitly unmeasured — never silently
    // downgraded to a panel-side TCP connect (which for ICMP would
    // also fake an ICMP result with a TCP probe to port 80).
    let node_offline = node_id > 0 && !state.ws.is_node_online(node_id).await;
    let (success, latency_ms, err_msg_str, status, status_code) = if node_offline {
        (
            false,
            0.0,
            "执行服务器离线，未测".to_string(),
            "offline",
            0i64,
        )
    } else if node_id > 0 {
        match state
            .ws
            .send_command(
                node_id,
                "ServiceMonitorCheck",
                json!({
                    "serviceId": service_id,
                    "type": typ,
                    "target": agent_target,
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
                let ok_flag = d.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                (
                    ok_flag,
                    d.get("latencyMs").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    d.get("errorMessage").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    if ok_flag { "ok" } else { "error" },
                    d.get("statusCode").and_then(|v| v.as_i64()).unwrap_or(0),
                )
            }
            Ok(r) => (false, 0.0, r.message, "error", 0),
            Err(e) => (false, 0.0, e.to_string(), "error", 0),
        }
    } else if is_http {
        let start = std::time::Instant::now();
        match build_http_probe_url(typ, target, port) {
            Ok(parsed) => {
                let host_bad = match parsed.host_str().map(str::trim) {
                    None | Some("") => Some("URL 缺少主机名".to_string()),
                    Some(h) => {
                        let bare = h.trim_start_matches('[').trim_end_matches(']');
                        if bare.eq_ignore_ascii_case("localhost")
                            || bare
                                .parse::<std::net::IpAddr>()
                                .is_ok_and(flyx_common::netsec::is_forbidden_ssrf_ip)
                        {
                            Some("目标地址不允许".to_string())
                        } else {
                            None
                        }
                    }
                };
                if let Some(reason) = host_bad {
                    (false, 0.0, reason, "error", 0)
                } else {
                    match state
                        .http
                        .get(parsed)
                        .timeout(Duration::from_secs(timeout_sec.max(2)))
                        .send()
                        .await
                    {
                        Ok(resp) => {
                            let ms = (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                            let code = resp.status().as_u16();
                            let ok_flag = code < 500;
                            let msg = if ok_flag {
                                String::new()
                            } else {
                                format!("HTTP {}", resp.status())
                            };
                            (
                                ok_flag,
                                ms,
                                msg,
                                if ok_flag { "ok" } else { "error" },
                                code as i64,
                            )
                        }
                        Err(e) => {
                            let ms = (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                            (false, ms, e.to_string(), "error", 0)
                        }
                    }
                }
            }
            Err(e) => (false, 0.0, e, "error", 0),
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
                    Ok(Ok(_)) => (true, ms, String::new(), "ok", 0),
                    Ok(Err(e)) => (false, ms, e.to_string(), "error", 0),
                    Err(_) => (false, ms, "连接超时".into(), "error", 0),
                }
            }
            Err(e) => (false, 0.0, e, "error", 0),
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
        "status": status,
        "latencyMs": latency_ms,
        "statusCode": status_code,
        "errorMessage": err_msg_str,
    })
}

pub async fn monitor_services_limits() -> ApiResult {
    // Real values: jobs.rs scans due services on a 15s tick and runs
    // them serially; create/update clamp interval to >= 15s.
    ok(json!({
        "checkerScanIntervalSec": 15,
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

/// Resolve one node's configured latency points from the global pool
/// config and the node's raw `latency_targets` JSON. Pure so the
/// single-node and batch paths share exactly one implementation.
fn resolve_latency_targets(
    global_configured: Option<&[Value]>,
    node_targets_raw: &str,
) -> Option<Vec<Value>> {
    let default_pool = default_latency_pool();
    let global_pool: &[Value] = global_configured.unwrap_or(&default_pool);
    if !node_targets_raw.trim().is_empty() {
        if let Ok(v) = serde_json::from_str::<Value>(node_targets_raw) {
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
        pool.iter()
            .filter(|g| g.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true))
            .cloned()
            .collect()
    })
}

fn global_latency_pool(conn: &rusqlite::Connection) -> Option<Vec<Value>> {
    get_config_value(conn, "latency_targets")
        .and_then(|g| serde_json::from_str::<Vec<Value>>(&g).ok())
        .filter(|arr| !arr.is_empty())
}

/// Latency test points the admin actually configured (global pool
/// and/or per-node selection); `None` when nothing is configured, so
/// background probing doesn't surface the default
/// Cloudflare/Google pool as if it were admin-chosen test points.
pub(crate) fn configured_latency_targets(state: &AppState, node_id: i64) -> Option<Vec<Value>> {
    let Ok(conn) = state.db.get() else {
        return None;
    };
    let global_configured = global_latency_pool(&conn);
    let node_targets: String = conn
        .query_row("SELECT latency_targets FROM node WHERE id = ?1", params![node_id], |r| r.get(0))
        .unwrap_or_default();
    resolve_latency_targets(global_configured.as_deref(), &node_targets)
}

/// Batch form for list endpoints: one global-config read on the
/// caller's connection resolves every node, instead of opening a
/// fresh connection (and re-reading the config) per node. Nodes with
/// nothing configured are absent from the map.
pub(crate) fn configured_latency_targets_batch(
    conn: &rusqlite::Connection,
    nodes: &[(i64, String)],
) -> HashMap<i64, Vec<Value>> {
    let global_configured = global_latency_pool(conn);
    let mut map = HashMap::new();
    for (node_id, raw) in nodes {
        if let Some(targets) = resolve_latency_targets(global_configured.as_deref(), raw) {
            map.insert(*node_id, targets);
        }
    }
    map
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
            let db_tok = crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "notify_telegram_bot_token")
                .or_else(|| crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "notify_telegram_token"))
                .or_else(|| crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "notify_tg_bot_token"))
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
                crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "notify_webhook_url").unwrap_or_default()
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
        match crate::notify::send_telegram(
            &token,
            &chat_id,
            &api_base,
            "FLYX 通知测试成功",
            token_from_db,
        )
        .await
        {
            Ok(status) if status.is_success() => return ok_empty(),
            Ok(status) => return err_msg(format!("Telegram 返回状态 {status}")),
            Err(e) => return err_msg(e),
        }
    }

    if webhook.is_empty() {
        return err_msg("Webhook URL 不能为空");
    }
    match crate::notify::send_webhook(&webhook, "test", "FLYX 通知测试成功").await {
        Ok(status) if status.is_success() => ok_empty(),
        Ok(status) => err_msg(format!("Webhook 返回状态 {status}")),
        Err(e) => err_msg(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_width_covers_full_window() {
        let day = 24 * 3_600_000;
        assert_eq!(bucket_ms_for_window(0, day), 300_000);
        assert_eq!(bucket_ms_for_window(0, 6 * 3_600_000), 120_000);
        assert_eq!(bucket_ms_for_window(0, 3_600_000), 30_000);
        // 24h at 5min buckets = 288 points, no truncation.
        assert_eq!(day / bucket_ms_for_window(0, day), 288);
    }

    #[test]
    fn entry_exit_aggregates_segments() {
        let keys = vec!["t1:h2".to_string(), "t1:h3".to_string()];
        let mut samples: HashMap<String, Vec<LinkSample>> = HashMap::new();
        samples.insert(
            "t1:h2".into(),
            vec![LinkSample { latency_ms: 10.0, loss_pct: 0.0, success: true, ts: 1 }],
        );
        samples.insert(
            "t1:h3".into(),
            vec![LinkSample { latency_ms: 30.0, loss_pct: 10.0, success: true, ts: 1 }],
        );
        let (lat, loss) = aggregate_entry_exit(&keys, &samples).expect("complete");
        assert_eq!(lat, 40.0);
        assert!((loss - 10.0).abs() < 1e-9);
        // Missing segment must not read as 0ms.
        samples.remove("t1:h3");
        assert!(aggregate_entry_exit(&keys, &samples).is_none());
        // Single-node tunnel: legitimately zero.
        assert_eq!(aggregate_entry_exit(&[], &samples), Some((0.0, 0.0)));
    }

    #[test]
    fn tunnel_metric_deltas_use_baseline_and_handle_reset() {
        let rows = vec![
            TunnelMetricRow { ts: -60_000, bytes_in: 1000, bytes_out: 2000, connections: 0, errors: 5, avg_latency_ms: 0.0 },
            TunnelMetricRow { ts: 0, bytes_in: 1600, bytes_out: 2600, connections: 2, errors: 6, avg_latency_ms: 20.0 },
            TunnelMetricRow { ts: 60_000, bytes_in: 200, bytes_out: 300, connections: 4, errors: 1, avg_latency_ms: 40.0 },
        ];
        let out = aggregate_tunnel_metric_deltas(&rows, 0, 120_000, 60_000);
        assert_eq!(out.len(), 2);
        // First bucket delta vs pre-window baseline, not cumulative.
        assert_eq!(out[0]["bytesIn"], 600);
        assert_eq!(out[0]["bytesOut"], 600);
        // Counter reset: delta is the new cumulative value.
        assert_eq!(out[1]["bytesIn"], 200);
        assert_eq!(out[1]["bytesOut"], 300);
        // Frontend sums rows: total must equal real window traffic.
        let total: i64 = out.iter().map(|v| v["bytesIn"].as_i64().unwrap()).sum();
        assert_eq!(total, 800);
    }

    #[test]
    fn tunnel_quality_batch_picks_latest_per_tunnel() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE tunnel_quality (
                id INTEGER PRIMARY KEY AUTOINCREMENT, tunnel_id INTEGER,
                entry_to_exit_latency REAL, exit_to_bing_latency REAL,
                entry_to_exit_loss REAL, exit_to_bing_loss REAL,
                success INTEGER, error_message TEXT, timestamp INTEGER);
             INSERT INTO tunnel_quality (tunnel_id, entry_to_exit_latency, exit_to_bing_latency,
                entry_to_exit_loss, exit_to_bing_loss, success, error_message, timestamp)
             VALUES (1, 90.0, 10.0, 0.0, 0.0, 1, '', 1000),
                    (1, 40.0, 12.0, 0.0, 0.0, 1, '', 2000),
                    (2, 55.0, 9.0, 0.0, 0.0, 1, '', 1500);",
        )
        .unwrap();
        let map = exit_quality_latest_batch(&conn, &[1, 2, 3]);
        assert_eq!(map.len(), 2);
        assert_eq!(map[&1].0, 12.0);
        assert_eq!(map[&1].4, 2000);
        assert_eq!(map[&2].0, 9.0);
        assert!(exit_quality_latest_batch(&conn, &[]).is_empty());
    }

    #[test]
    fn resolve_latency_targets_matches_single_node_semantics() {
        let global = vec![
            json!({"name": "A", "host": "1.1.1.1", "pinned": true}),
            json!({"name": "B", "host": "8.8.8.8", "enabled": false}),
        ];
        // No per-node selection: enabled global points only.
        let got = resolve_latency_targets(Some(&global), "").unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["name"], "A");
        // Nothing configured anywhere: None (no default pool leak).
        assert!(resolve_latency_targets(None, "").is_none());
        // Per-node names resolve against the pool (disabled included,
        // matching the original per-node path); objects pass through;
        // unknown names drop.
        let raw = r#"{"points": ["B", {"name": "Custom", "pinned": true}, "Nope"]}"#;
        let got = resolve_latency_targets(Some(&global), raw).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["name"], "B");
        assert_eq!(got[1]["name"], "Custom");
        // Per-node selection without a global pool resolves names
        // against the default pool.
        let got = resolve_latency_targets(None, r#"{"points": ["Cloudflare"]}"#).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["name"], "Cloudflare");
        // Explicit empty selection stays empty (not the global pool).
        assert_eq!(
            resolve_latency_targets(Some(&global), r#"{"points": []}"#).unwrap().len(),
            0
        );
        // Garbage per-node JSON falls back to the global pool.
        assert_eq!(resolve_latency_targets(Some(&global), "not json").unwrap().len(), 1);
    }

    #[test]
    fn combined_loss_is_probabilistic() {
        assert!((combined_loss_pct(&[10.0, 10.0]) - 19.0).abs() < 1e-9);
        assert_eq!(combined_loss_pct(&[]), 0.0);
    }
}
