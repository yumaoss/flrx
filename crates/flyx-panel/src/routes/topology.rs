//! Topology monitoring (linkscope-style): topology is derived from the
//! existing node/tunnel/chain_tunnel/forward model, per-link latency /
//! loss samples land in `link_measurement` (written by jobs.rs), and
//! these endpoints serve the current state plus bucketed history.

use crate::middleware::AuthUser;
use crate::routes::helpers::{err_code, err_msg, i64_field, ok, str_field, ApiResult};
use crate::state::AppState;
use axum::{extract::State, Extension, Json};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};

/// Completion time (ms) of the most recent per-link sampling round
/// run by jobs.rs; 0 = no round has completed since panel start.
///
/// linkscope's frontend flags `now - lastReport > 15s` as 上报已中断.
/// Our honest equivalent of "last report" is the last completed
/// sampling round: samples are written during the round, so the
/// newest sample alone can lag the round end (and with a 10s round
/// interval, either timestamp stays inside the 15s window while the
/// sampler is alive; if rounds stop, lastReport goes stale for real).
static LAST_LINK_SAMPLE_ROUND_MS: AtomicI64 = AtomicI64::new(0);

/// Record a completed sampling round (called by jobs.rs).
pub fn record_link_sample_round(ts_ms: i64) {
    LAST_LINK_SAMPLE_ROUND_MS.fetch_max(ts_ms, Ordering::Relaxed);
}

/// Last completed sampling round, if any since panel start.
pub fn last_link_sample_round() -> Option<i64> {
    match LAST_LINK_SAMPLE_ROUND_MS.load(Ordering::Relaxed) {
        0 => None,
        ts => Some(ts),
    }
}

/// ls `lastReport`: newest sample vs last completed sampling round,
/// whichever is later; `None` only when neither exists yet.
pub fn ls_last_report(latest_sample_ms: Option<i64>, last_round_ms: Option<i64>) -> Option<i64> {
    latest_sample_ms.max(last_round_ms)
}

#[derive(Debug, Clone)]
pub struct TopoNode {
    pub id: i64,
    pub name: String,
    pub region: String,
    /// ISO 3166-1 alpha-2 code for the flag sprite, "" when unknown.
    /// Kept separate from `region`: a manually entered place name
    /// ("香港") must not hide the auto-detected code ("HK").
    pub country_code: String,
    pub online: bool,
}

/// Normalize a region value to an uppercase alpha-2 country code;
/// anything that is not exactly two ASCII letters yields "".
pub fn country_code_of(region: &str) -> String {
    let r = region.trim();
    if r.len() == 2 && r.bytes().all(|b| b.is_ascii_alphabetic()) {
        r.to_ascii_uppercase()
    } else {
        String::new()
    }
}

#[derive(Debug, Clone)]
pub struct TopoLink {
    pub key: String,
    pub tunnel_id: i64,
    pub from_node_id: i64,
    pub to_node_id: Option<i64>,
    pub to_label: String,
    /// Probe target for TcpPing from `from_node_id`.
    pub target_host: String,
    pub target_port: u16,
}

#[derive(Debug, Clone)]
pub struct TopoRoute {
    pub tunnel_id: i64,
    pub name: String,
    pub link_keys: Vec<String>,
    pub forwards: Vec<Value>,
}

pub struct Topology {
    pub nodes: Vec<TopoNode>,
    pub links: Vec<TopoLink>,
    pub routes: Vec<TopoRoute>,
}

/// Split `host:port` / `[v6]:port` / bare host. Port defaults to 443.
pub fn parse_host_port(addr: &str) -> (String, u16) {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|p| *p > 0)
                .unwrap_or(443);
            return (host.to_string(), port);
        }
    }
    if let Some((host, port)) = a.rsplit_once(':') {
        // Only treat the suffix as a port when the host part is not a
        // bare IPv6 address (which contains further colons).
        if !host.contains(':') {
            if let Ok(p) = port.parse::<u16>() {
                if p > 0 {
                    return (host.to_string(), p);
                }
            }
        }
    }
    (a.to_string(), 443)
}

/// Derive nodes/links/routes from the existing model. `online_ids` is
/// the ws hub's live set; node.status is the fallback when empty.
pub fn derive_topology(conn: &Connection, online_ids: &[i64]) -> Topology {
    let nodes: Vec<TopoNode> = conn
        .prepare(
            "SELECT id, name, region, region_detected, status FROM node ORDER BY inx ASC, id ASC",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                let id: i64 = r.get(0)?;
                let region: String = r.get(2)?;
                let detected: String = r.get(3)?;
                let status: i64 = r.get(4)?;
                // A manually entered code wins; otherwise fall back to
                // the auto-detected one so place-name regions still
                // get a flag.
                let mut country_code = country_code_of(&region);
                if country_code.is_empty() {
                    country_code = country_code_of(&detected);
                }
                Ok(TopoNode {
                    id,
                    name: r.get(1)?,
                    region: if region.is_empty() { detected } else { region },
                    country_code,
                    online: if online_ids.is_empty() {
                        status == 1
                    } else {
                        online_ids.contains(&id)
                    },
                })
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();

    let tunnels: Vec<(i64, String)> = conn
        .prepare("SELECT id, name FROM tunnel WHERE status = 1 ORDER BY inx ASC, id ASC")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                .ok()
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();

    let mut links: Vec<TopoLink> = Vec::new();
    let mut routes: Vec<TopoRoute> = Vec::new();
    for (tunnel_id, name) in tunnels {
        // Hops in forwarding order: entry (1), chain (2), exit (3).
        let hops: Vec<(i64, String, String, i64)> = conn
            .prepare(
                "SELECT ct.node_id,
                        COALESCE(NULLIF(ct.connect_ip, ''), NULLIF(n.server_ip_v4, ''), n.server_ip, ''),
                        COALESCE(n.name, ''), COALESCE(ct.port, 0)
                 FROM chain_tunnel ct JOIN node n ON n.id = ct.node_id
                 WHERE ct.tunnel_id = ?1
                 ORDER BY CASE ct.chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 WHEN '3' THEN 3 ELSE 4 END ASC,
                          COALESCE(ct.inx, 0) ASC, ct.id ASC",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map(params![tunnel_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?.trim().to_string(),
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();

        let mut link_keys: Vec<String> = Vec::new();
        for (i, pair) in hops.windows(2).enumerate() {
            let (from_id, _, _, _) = &pair[0];
            let (to_id, to_host, to_name, to_port) = &pair[1];
            if from_id == to_id {
                continue;
            }
            let key = format!("t{tunnel_id}:{i}");
            link_keys.push(key.clone());
            links.push(TopoLink {
                key,
                tunnel_id,
                from_node_id: *from_id,
                to_node_id: Some(*to_id),
                to_label: to_name.clone(),
                target_host: to_host.clone(),
                target_port: if *to_port > 0 && *to_port <= 65535 {
                    *to_port as u16
                } else {
                    443
                },
            });
        }

        let forwards: Vec<(i64, String, String)> = conn
            .prepare(
                "SELECT id, name, remote_addr FROM forward
                 WHERE tunnel_id = ?1 AND status = 1 ORDER BY inx ASC, id ASC",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map(params![tunnel_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();

        let mut forward_json: Vec<Value> = Vec::new();
        if let Some((last_id, _, _, _)) = hops.last() {
            for (fid, fname, remote) in &forwards {
                let (host, port) = parse_host_port(remote);
                let key = format!("t{tunnel_id}:f{fid}");
                link_keys.push(key.clone());
                links.push(TopoLink {
                    key,
                    tunnel_id,
                    from_node_id: *last_id,
                    to_node_id: None,
                    to_label: remote.clone(),
                    target_host: host,
                    target_port: port,
                });
                forward_json.push(json!({ "id": fid, "name": fname, "remoteAddr": remote }));
            }
        }
        routes.push(TopoRoute {
            tunnel_id,
            name,
            link_keys,
            forwards: forward_json,
        });
    }
    Topology {
        nodes,
        links,
        routes,
    }
}

// ---- pure aggregation helpers (unit-tested) ----

/// Median of successful-sample latencies; needs >= 12 samples.
pub fn baseline_median(mut latencies: Vec<f64>) -> Option<f64> {
    if latencies.len() < 12 {
        return None;
    }
    latencies.retain(|v| v.is_finite() && *v >= 0.0);
    if latencies.len() < 12 {
        return None;
    }
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = latencies.len();
    Some(if n % 2 == 1 {
        latencies[n / 2]
    } else {
        (latencies[n / 2 - 1] + latencies[n / 2]) / 2.0
    })
}

pub fn median_of(values: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    })
}

/// Status of one segment from its latest sample.
pub fn link_status(
    latest: Option<(f64, f64, bool)>, // (latency_ms, loss_pct, success)
    baseline: Option<f64>,
) -> &'static str {
    let Some((latency, loss, success)) = latest else {
        return "unknown";
    };
    if !success || loss > 50.0 {
        return "bad";
    }
    if loss > 0.0 {
        return "warn";
    }
    if let Some(base) = baseline {
        if latency >= base * 1.5 && latency - base > 5.0 {
            return "warn";
        }
    }
    "ok"
}

/// Worst-of status across segments; unknown only when all unknown.
pub fn route_status(statuses: &[&str]) -> &'static str {
    if statuses.iter().any(|s| *s == "bad") {
        "bad"
    } else if statuses.iter().any(|s| *s == "warn") {
        "warn"
    } else if statuses.iter().any(|s| *s == "ok") {
        "ok"
    } else {
        "unknown"
    }
}

#[derive(Debug, Clone)]
pub struct Sample {
    pub link_key: String,
    pub latency_ms: f64,
    pub loss_pct: f64,
    pub success: bool,
    pub ts: i64,
}

/// Bucket samples into a complete series over [start_ms, end_ms).
/// p50 sums per-link medians (route summary semantics); for a single
/// link that degenerates to its own median.
pub fn bucketize(samples: &[Sample], start_ms: i64, end_ms: i64, bucket_ms: i64) -> Vec<Value> {
    if bucket_ms <= 0 || end_ms <= start_ms {
        return Vec::new();
    }
    let count = ((end_ms - start_ms) + bucket_ms - 1) / bucket_ms;
    let mut bars = Vec::with_capacity(count as usize);
    for i in 0..count {
        let b_start = start_ms + i * bucket_ms;
        let b_end = b_start + bucket_ms;
        let in_bucket: Vec<&Sample> = samples
            .iter()
            .filter(|s| s.ts >= b_start && s.ts < b_end)
            .collect();
        if in_bucket.is_empty() {
            bars.push(json!({
                "t": b_start + bucket_ms / 2, "n": 0, "p50": null,
                "max": null, "loss": null, "fails": 0, "status": "unknown",
            }));
            continue;
        }
        let mut by_link: HashMap<&str, Vec<f64>> = HashMap::new();
        for s in &in_bucket {
            if s.success {
                by_link.entry(&s.link_key).or_default().push(s.latency_ms);
            }
        }
        let p50: Option<f64> = if by_link.is_empty() {
            None
        } else {
            Some(
                by_link
                    .values()
                    .filter_map(|v| median_of(v))
                    .sum::<f64>(),
            )
        };
        let max_lat = in_bucket
            .iter()
            .filter(|s| s.success)
            .map(|s| s.latency_ms)
            .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))));
        let loss_avg =
            in_bucket.iter().map(|s| s.loss_pct).sum::<f64>() / in_bucket.len() as f64;
        let fails = in_bucket.iter().filter(|s| !s.success).count();
        let status = if fails * 2 > in_bucket.len() || loss_avg > 50.0 {
            "bad"
        } else if fails > 0 || loss_avg > 0.0 {
            "warn"
        } else {
            "ok"
        };
        bars.push(json!({
            "t": b_start + bucket_ms / 2,
            "n": in_bucket.len(),
            "p50": p50,
            "max": max_lat,
            "loss": loss_avg,
            "fails": fails,
            "status": status,
        }));
    }
    bars
}

// ---- handlers ----

fn require_admin(auth: &Option<Extension<AuthUser>>) -> bool {
    matches!(auth, Some(Extension(u)) if u.role_id == 0)
}

pub async fn topology_state(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(_req): Json<Value>,
) -> ApiResult {
    if !require_admin(&auth) {
        return err_msg("仅管理员可查看拓扑监控");
    }
    let online_ids = state.ws.online_node_ids().await;
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let topo = derive_topology(&conn, &online_ids);
    let now = Utc::now().timestamp_millis();
    let day_ago = now - 86_400_000;

    // Latest sample + 24h baseline per link key.
    let mut latest: HashMap<String, (f64, f64, bool, i64)> = HashMap::new();
    let mut baseline_samples: HashMap<String, Vec<f64>> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT link_key, latency_ms, loss_pct, success, timestamp
         FROM link_measurement WHERE timestamp >= ?1 ORDER BY timestamp ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![day_ago], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, f64>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, i64>(4)?,
            ))
        }) {
            for row in rows.flatten() {
                let (key, lat, loss, success, ts) = row;
                if success {
                    baseline_samples.entry(key.clone()).or_default().push(lat);
                }
                latest.insert(key, (lat, loss, success, ts));
            }
        }
    }
    let baselines: HashMap<String, Option<f64>> = baseline_samples
        .into_iter()
        .map(|(k, v)| (k, baseline_median(v)))
        .collect();

    let mut status_by_key: HashMap<String, &'static str> = HashMap::new();
    let links_json: Vec<Value> = topo
        .links
        .iter()
        .map(|l| {
            let lat = latest.get(&l.key).copied();
            let baseline = baselines.get(&l.key).copied().flatten();
            let status = link_status(lat.map(|(a, b, c, _)| (a, b, c)), baseline);
            status_by_key.insert(l.key.clone(), status);
            json!({
                "key": l.key,
                "tunnelId": l.tunnel_id,
                "fromNodeId": l.from_node_id,
                "toNodeId": l.to_node_id,
                "toLabel": l.to_label,
                "latest": lat.map(|(latency, loss, success, ts)| json!({
                    "latencyMs": latency, "lossPct": loss, "success": success, "ts": ts,
                })),
                "baselineMs": baseline,
                "status": status,
            })
        })
        .collect();

    let routes_json: Vec<Value> = topo
        .routes
        .iter()
        .map(|r| {
            // Summary over the hop segments (final forward segments are
            // alternatives, so use the worst forward segment if present
            // only when there are no hop segments... simpler: sum hops,
            // and include the best final segment).
            let hop_keys: Vec<&String> = r
                .link_keys
                .iter()
                .filter(|k| !k.contains(":f"))
                .collect();
            let final_keys: Vec<&String> = r
                .link_keys
                .iter()
                .filter(|k| k.contains(":f"))
                .collect();
            let mut latency_sum = 0.0;
            let mut complete = true;
            for k in &hop_keys {
                match latest.get(*k) {
                    Some((lat, _, true, _)) => latency_sum += lat,
                    _ => complete = false,
                }
            }
            if !final_keys.is_empty() {
                let best = final_keys
                    .iter()
                    .filter_map(|k| latest.get(*k))
                    .filter(|(_, _, success, _)| *success)
                    .map(|(lat, _, _, _)| *lat)
                    .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))));
                match best {
                    Some(v) => latency_sum += v,
                    None => complete = false,
                }
            }
            if hop_keys.is_empty() && final_keys.is_empty() {
                complete = false;
            }
            let loss_max = r
                .link_keys
                .iter()
                .filter_map(|k| latest.get(k))
                .map(|(_, loss, _, _)| *loss)
                .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))));
            let statuses: Vec<&str> = r
                .link_keys
                .iter()
                .filter_map(|k| status_by_key.get(k.as_str()).copied())
                .collect();
            json!({
                "tunnelId": r.tunnel_id,
                "name": r.name,
                "linkKeys": r.link_keys,
                "forwards": r.forwards,
                "summary": {
                    "latencyMs": if complete { json!(latency_sum) } else { Value::Null },
                    "lossPct": loss_max,
                    "status": route_status(&statuses),
                },
            })
        })
        .collect();

    ok(json!({
        "nodes": topo.nodes.iter().map(|n| json!({
            "id": n.id, "name": n.name, "region": n.region,
            "countryCode": n.country_code, "online": n.online,
        })).collect::<Vec<_>>(),
        "links": links_json,
        "routes": routes_json,
    }))
}

pub async fn topology_history(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    if !require_admin(&auth) {
        return err_msg("仅管理员可查看拓扑监控");
    }
    let link_key = str_field(&req, &["linkKey", "link_key"]);
    let tunnel_id = i64_field(&req, &["tunnelId", "tunnel_id"], 0);
    let minutes = i64_field(&req, &["minutes"], 1440).clamp(5, 7 * 1440);
    if link_key.is_empty() && tunnel_id <= 0 {
        return err_msg("需要 linkKey 或 tunnelId");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let start = now - minutes * 60_000;
    let bucket_ms = if minutes <= 60 { 60_000 } else { 30 * 60_000 };

    let samples: Vec<Sample> = if !link_key.is_empty() {
        conn.prepare(
            "SELECT link_key, latency_ms, loss_pct, success, timestamp
             FROM link_measurement WHERE link_key = ?1 AND timestamp >= ?2 ORDER BY timestamp ASC",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map(params![link_key, start], |r| {
                Ok(Sample {
                    link_key: r.get(0)?,
                    latency_ms: r.get(1)?,
                    loss_pct: r.get(2)?,
                    success: r.get::<_, i64>(3)? != 0,
                    ts: r.get(4)?,
                })
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default()
    } else {
        conn.prepare(
            "SELECT link_key, latency_ms, loss_pct, success, timestamp
             FROM link_measurement WHERE tunnel_id = ?1 AND timestamp >= ?2 ORDER BY timestamp ASC",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map(params![tunnel_id, start], |r| {
                Ok(Sample {
                    link_key: r.get(0)?,
                    latency_ms: r.get(1)?,
                    loss_pct: r.get(2)?,
                    success: r.get::<_, i64>(3)? != 0,
                    ts: r.get(4)?,
                })
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default()
    };

    ok(json!({
        "minutes": minutes,
        "bucketMs": bucket_ms,
        "bars": bucketize(&samples, start, now, bucket_ms),
    }))
}

// ---- linkscope embedded-frontend adapter ----
// Shapes mirror Karal23/linkscope (MIT) dashboard.py snapshot/history
// and dist/data.js fetchState/fetchBars/fetchHistory/fetchVersions.
// Responses are bare objects (no {code,data} envelope).

use axum::{extract::Query, http::StatusCode};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize, Default)]
pub struct LsStateQuery {
    pub trend: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct LsHistoryQuery {
    pub kind: Option<String>,
    pub id: Option<String>,
    pub minutes: Option<String>,
    pub end: Option<String>,
    pub resolution: Option<String>,
    pub version: Option<String>,
    pub carrier: Option<String>,
    pub archive: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct LsVersionsQuery {
    pub kind: Option<String>,
    pub id: Option<String>,
}

fn ls_forbidden() -> (StatusCode, Json<Value>) {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "仅管理员可查看拓扑监控" })),
    )
}

fn ls_bad(msg: &str) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))
}

/// Latest host reading per node from node_metric (linkscope host
/// shape), plus each reading's timestamp (ms) for the node `last`.
fn load_node_readings(conn: &Connection) -> (HashMap<i64, Value>, HashMap<i64, i64>) {
    let mut out = HashMap::new();
    let mut last = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT node_id, cpu_usage, memory_usage, disk_usage, net_in_speed, net_out_speed, timestamp
         FROM node_metric WHERE id IN (SELECT MAX(id) FROM node_metric GROUP BY node_id)",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, f64>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        }) {
            for row in rows.flatten() {
                let (id, cpu, mem, disk, in_bps, out_bps, ts) = row;
                last.insert(id, ts);
                // net_*_speed are bytes/s; linkscope up/down are Mbps.
                out.insert(
                    id,
                    json!({
                        "cpu": cpu, "ram": mem, "disk": disk,
                        "up": out_bps as f64 * 8.0 / 1_000_000.0,
                        "down": in_bps as f64 * 8.0 / 1_000_000.0,
                    }),
                );
            }
        }
    }
    (out, last)
}

fn load_samples_since(conn: &Connection, start_ms: i64) -> Vec<Sample> {
    conn.prepare(
        "SELECT link_key, latency_ms, loss_pct, success, timestamp
         FROM link_measurement WHERE timestamp >= ?1 ORDER BY timestamp ASC",
    )
    .ok()
    .and_then(|mut s| {
        s.query_map(params![start_ms], |r| {
            Ok(Sample {
                link_key: r.get(0)?,
                latency_ms: r.get(1)?,
                loss_pct: r.get(2)?,
                success: r.get::<_, i64>(3)? != 0,
                ts: r.get(4)?,
            })
        })
        .ok()
        .map(|it| it.flatten().collect())
    })
    .unwrap_or_default()
}

/// Longest-path column per node id (entry = 0), row normalized 0..1.
/// Pure: ids/edges in, (col,row) out. Unlinked nodes get col 0.
pub fn ls_layout(ids: &[String], edges: &[(String, String)]) -> HashMap<String, (i64, f64)> {
    let mut col: HashMap<String, i64> = ids.iter().map(|i| (i.clone(), 0)).collect();
    // Relax longest path; bounded iterations tolerate cycles.
    for _ in 0..ids.len().max(1) {
        let mut changed = false;
        for (from, to) in edges {
            if let (Some(&fc), Some(&tc)) = (col.get(from), col.get(to)) {
                if tc < fc + 1 {
                    col.insert(to.clone(), fc + 1);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut by_col: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for id in ids {
        by_col.entry(col[id]).or_default().push(id.clone());
    }
    let mut out = HashMap::new();
    for (c, members) in by_col {
        let n = members.len() as f64;
        for (i, id) in members.into_iter().enumerate() {
            out.insert(id, (c, (i as f64 + 0.5) / n));
        }
    }
    out
}

fn ls_link_state(status: &str, has_latest: bool) -> &'static str {
    match status {
        "ok" => "normal",
        "warn" | "bad" => "degraded",
        _ if has_latest => "pending",
        _ => "unmeasured",
    }
}

fn ls_bar_status(status: &str) -> &'static str {
    match status {
        "ok" => "mint",
        "warn" => "amber",
        "bad" => "rose",
        _ => "gap",
    }
}

/// Route segment sum from latest samples: hops summed + best final
/// segment; None when any required segment is missing/failed.
fn ls_segment_sum(
    route: &TopoRoute,
    latest: &HashMap<String, (f64, f64, bool, i64)>,
) -> Option<f64> {
    let hops: Vec<&String> = route.link_keys.iter().filter(|k| !k.contains(":f")).collect();
    let finals: Vec<&String> = route.link_keys.iter().filter(|k| k.contains(":f")).collect();
    if hops.is_empty() && finals.is_empty() {
        return None;
    }
    let mut sum = 0.0;
    for k in &hops {
        match latest.get(*k) {
            Some((lat, _, true, _)) => sum += lat,
            _ => return None,
        }
    }
    if !finals.is_empty() {
        let best = finals
            .iter()
            .filter_map(|k| latest.get(*k))
            .filter(|(_, _, success, _)| *success)
            .map(|(lat, _, _, _)| *lat)
            .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))))?;
        sum += best;
    }
    Some(sum)
}

/// 22-point trend over the last hour (linkscope history count=22).
/// Route: v={segmentSum,upload,estimates}; all: v={upload,download}.
fn ls_trend(samples: &[Sample], route: Option<&TopoRoute>, now: i64) -> Vec<Value> {
    let start = now - 3_600_000;
    let step = 3_600_000.0 / 21.0;
    (0..22)
        .map(|i| {
            let t = start + (i as f64 * step).round() as i64;
            let lo = t - 90_000;
            let in_win: Vec<&Sample> = samples
                .iter()
                .filter(|s| s.ts > lo && s.ts <= t + 90_000)
                .collect();
            let v = match route {
                Some(r) => {
                    // Latest successful latency per segment in window.
                    let mut per_link: HashMap<&str, f64> = HashMap::new();
                    for s in &in_win {
                        if s.success && r.link_keys.contains(&s.link_key) {
                            per_link.insert(&s.link_key, s.latency_ms);
                        }
                    }
                    let hops: Vec<&String> =
                        r.link_keys.iter().filter(|k| !k.contains(":f")).collect();
                    let finals: Vec<&String> =
                        r.link_keys.iter().filter(|k| k.contains(":f")).collect();
                    let mut sum = 0.0;
                    let mut complete = !(hops.is_empty() && finals.is_empty());
                    for k in &hops {
                        match per_link.get(k.as_str()) {
                            Some(v) => sum += v,
                            None => complete = false,
                        }
                    }
                    if !finals.is_empty() {
                        match finals
                            .iter()
                            .filter_map(|k| per_link.get(k.as_str()))
                            .fold(None::<f64>, |acc, v| Some(acc.map_or(*v, |a| a.min(*v))))
                        {
                            Some(v) => sum += v,
                            None => complete = false,
                        }
                    }
                    if complete {
                        json!({ "segmentSum": sum, "upload": null, "estimates": {} })
                    } else {
                        Value::Null
                    }
                }
                None => {
                    if in_win.is_empty() {
                        Value::Null
                    } else {
                        json!({ "upload": null, "download": null })
                    }
                }
            };
            if v.is_null() {
                json!({ "t": t, "v": null })
            } else {
                json!({ "t": t, "v": v, "at": t })
            }
        })
        .collect()
}

/// Pure conversion to the linkscope state shape (unit-tested).
#[allow(clippy::too_many_arguments)]
pub fn build_ls_state(
    topo: &Topology,
    latest: &HashMap<String, (f64, f64, bool, i64)>,
    baselines: &HashMap<String, Option<f64>>,
    readings: &HashMap<i64, Value>,
    metric_last: &HashMap<i64, i64>,
    samples_1h: &[Sample],
    now: i64,
    trend_scope: Option<&str>,
    last_sample_round_ms: Option<i64>,
) -> Value {
    let ext_id = |l: &TopoLink| format!("ext-{}", l.key);
    let node_ls_id = |id: i64| format!("n{id}");

    // Node id set: real nodes + one pseudo node per external target.
    let mut ids: Vec<String> = topo.nodes.iter().map(|n| node_ls_id(n.id)).collect();
    for l in &topo.links {
        if l.to_node_id.is_none() {
            ids.push(ext_id(l));
        }
    }
    let edges: Vec<(String, String)> = topo
        .links
        .iter()
        .map(|l| {
            (
                node_ls_id(l.from_node_id),
                l.to_node_id.map(node_ls_id).unwrap_or_else(|| ext_id(l)),
            )
        })
        .collect();
    let layout = ls_layout(&ids, &edges);
    let routed: std::collections::HashSet<i64> = topo
        .links
        .iter()
        .flat_map(|l| [Some(l.from_node_id), l.to_node_id])
        .flatten()
        .collect();
    // Node `last` = newest evidence the node reported: its latest
    // link sample or its latest host metric, whichever is newer.
    // (The frontend only displays this; node staleness comes from the
    // `state` field, which tracks the live ws connection.)
    let last_by_node: HashMap<i64, i64> = {
        let mut m: HashMap<i64, i64> = metric_last.clone();
        for l in &topo.links {
            if let Some((_, _, _, ts)) = latest.get(&l.key) {
                let e = m.entry(l.from_node_id).or_insert(*ts);
                *e = (*e).max(*ts);
            }
        }
        m
    };

    let mut nodes_json: Vec<Value> = topo
        .nodes
        .iter()
        .map(|n| {
            let id = node_ls_id(n.id);
            let (col, row) = layout.get(&id).copied().unwrap_or((0, 0.5));
            let reading = readings.get(&n.id).cloned().unwrap_or_else(|| json!({}));
            json!({
                "id": id,
                "name": n.name,
                "place": n.region,
                "provider": "",
                "kind": "agent",
                "countryCode": n.country_code,
                "icon": "server",
                "role": "",
                "source": "system",
                "direction": "both",
                "resetDay": null,
                "address": null,
                "port": null,
                "quotaGiB": null,
                "usedGiB": null,
                "remaining": null,
                "routed": routed.contains(&n.id),
                "last": last_by_node.get(&n.id),
                "state": if n.online { "online" } else { "offline" },
                "tone": "mint",
                "host": reading.clone(),
                "reading": reading,
                "col": col,
                "row": row,
            })
        })
        .collect();
    for l in &topo.links {
        if l.to_node_id.is_none() {
            let id = ext_id(l);
            let (col, row) = layout.get(&id).copied().unwrap_or((1, 0.5));
            nodes_json.push(json!({
                "id": id,
                "name": l.to_label,
                "place": "外部目标",
                "provider": "",
                "kind": "peer",
                "countryCode": "",
                "icon": "globe",
                "role": "外部目标",
                "source": "system",
                "direction": "both",
                "resetDay": null,
                "address": null,
                "port": null,
                "quotaGiB": null,
                "usedGiB": null,
                "remaining": null,
                "routed": true,
                "last": latest.get(&l.key).map(|x| x.3),
                "state": "connected",
                "tone": "mint",
                "col": col,
                "row": row,
            }));
        }
    }

    // ports/bundle like dashboard.ports(): spread shared ends by 10px.
    let mut out_groups: HashMap<String, Vec<usize>> = HashMap::new();
    let mut in_groups: HashMap<String, Vec<usize>> = HashMap::new();
    let mut pair_groups: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, (from, to)) in edges.iter().enumerate() {
        out_groups.entry(from.clone()).or_default().push(i);
        in_groups.entry(to.clone()).or_default().push(i);
        pair_groups.entry((from.clone(), to.clone())).or_default().push(i);
    }
    let port_of = |groups: &HashMap<String, Vec<usize>>, key: &str, idx: usize| -> f64 {
        match groups.get(key) {
            Some(g) => {
                let pos = g.iter().position(|x| *x == idx).unwrap_or(0) as f64;
                (pos - (g.len() as f64 - 1.0) / 2.0) * 10.0
            }
            None => 0.0,
        }
    };

    let mut status_by_key: HashMap<String, &'static str> = HashMap::new();
    let links_json: Vec<Value> = topo
        .links
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let lat = latest.get(&l.key).copied();
            let baseline = baselines.get(&l.key).copied().flatten();
            let status = link_status(lat.map(|(a, b, c, _)| (a, b, c)), baseline);
            status_by_key.insert(l.key.clone(), status);
            let elevated = matches!(lat, Some((latency, _, true, _))
                if baseline.is_some_and(|b| latency >= b * 1.5 && latency - b > 5.0));
            let (from, to) = &edges[i];
            let bundle = pair_groups
                .get(&(from.clone(), to.clone()))
                .map(|g| {
                    let pos = g.iter().position(|x| *x == i).unwrap_or(0) as f64;
                    pos - (g.len() as f64 - 1.0) / 2.0
                })
                .unwrap_or(0.0);
            json!({
                "id": l.key,
                "from": from,
                "to": to,
                "observer": from,
                "source": "system",
                "mode": "TCP",
                "direct": false,
                "traffic": {},
                "tone": "mint",
                "last": lat.map(|x| x.3),
                "reading": match lat {
                    Some((latency, loss, success, _)) => json!({
                        "latency": if success { json!(latency) } else { Value::Null },
                        "packetLoss": null,
                        "failureRate": loss,
                        "tcpTimeout": null,
                        "tcpLoss": loss,
                        "forward": null,
                        "reverse": null,
                    }),
                    None => json!({}),
                },
                "service": "",
                "name": "",
                "via": [],
                "ports": [port_of(&out_groups, from, i), port_of(&in_groups, to, i)],
                "bundle": bundle,
                "rates": false,
                "baseline": baseline,
                "elevated": elevated,
                "measured": lat.is_some(),
                "state": ls_link_state(status, lat.is_some()),
                "version": 1,
                "standalone": true,
                "pending": false,
                "needsAddress": false,
                "allowLocalChecks": true,
                "flipped": false,
            })
        })
        .collect();

    let routes_json: Vec<Value> = topo
        .routes
        .iter()
        .map(|r| {
            let entry = r
                .link_keys
                .first()
                .and_then(|k| topo.links.iter().find(|l| &l.key == k))
                .map(|l| node_ls_id(l.from_node_id))
                .unwrap_or_default();
            json!({
                "id": format!("t{}", r.tunnel_id),
                "name": r.name,
                "tone": "mint",
                "entry": entry,
                "tail": r.link_keys,
                "test": false,
                "testSource": "system",
                "testMode": "http204",
                "testProxy": null,
                "testUrl": null,
                "version": 1,
                "allowLocalChecks": true,
                "paths": [r.link_keys],
                "links": r.link_keys,
                "testReady": false,
            })
        })
        .collect();

    let mut summaries = serde_json::Map::new();
    let mut segment_sums: Vec<f64> = Vec::new();
    let mut total_faults = 0i64;
    for r in &topo.routes {
        let segment_sum = ls_segment_sum(r, latest);
        if let Some(v) = segment_sum {
            segment_sums.push(v);
        }
        let faults = r
            .link_keys
            .iter()
            .filter(|k| matches!(status_by_key.get(k.as_str()), Some(&"warn") | Some(&"bad")))
            .count() as i64;
        total_faults += faults;
        let measured = r.link_keys.iter().filter(|k| latest.contains_key(*k)).count();
        summaries.insert(
            format!("t{}", r.tunnel_id),
            json!({
                "version": 1,
                "delay": null,
                "status": null,
                "source": null,
                "success": null,
                "segmentSum": segment_sum,
                "estimates": {},
                "upload": null,
                "faults": faults,
                "measured": measured,
                "segments": r.link_keys.len(),
                "tcpSum": segment_sum,
            }),
        );
    }
    let (mut upload, mut download) = (0.0f64, 0.0f64);
    let mut any_rate = false;
    for v in readings.values() {
        if let (Some(u), Some(d)) = (
            v.get("up").and_then(|x| x.as_f64()),
            v.get("down").and_then(|x| x.as_f64()),
        ) {
            upload += u;
            download += d;
            any_rate = true;
        }
    }
    summaries.insert(
        "all".into(),
        json!({
            "online": topo.nodes.iter().filter(|n| n.online).count(),
            "total": topo.nodes.len(),
            "delay": median_of(&segment_sums),
            "upload": if any_rate { json!(upload) } else { Value::Null },
            "download": if any_rate { json!(download) } else { Value::Null },
            "faults": total_faults,
        }),
    );

    // Trends: requested scope, or all scopes when omitted (original).
    let mut trends = serde_json::Map::new();
    let scopes: Vec<String> = match trend_scope {
        Some(s) if s == "all" || topo.routes.iter().any(|r| format!("t{}", r.tunnel_id) == s) => {
            vec![s.to_string()]
        }
        Some(_) => vec!["all".to_string()],
        None => std::iter::once("all".to_string())
            .chain(topo.routes.iter().map(|r| format!("t{}", r.tunnel_id)))
            .collect(),
    };
    for scope in scopes {
        let route = topo
            .routes
            .iter()
            .find(|r| format!("t{}", r.tunnel_id) == scope);
        trends.insert(scope, json!(ls_trend(samples_1h, route, now)));
    }

    json!({
        "now": now,
        "revision": 1,
        "nodes": nodes_json,
        "links": links_json,
        "routes": routes_json,
        "summaries": summaries,
        "events": [],
        "lastReport": ls_last_report(latest.values().map(|x| x.3).max(), last_sample_round_ms),
        "accessRole": "admin",
        "signedIn": true,
        "trends": trends,
    })
}

pub async fn ls_state(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Query(q): Query<LsStateQuery>,
) -> (StatusCode, Json<Value>) {
    if !require_admin(&auth) {
        return ls_forbidden();
    }
    let online_ids = state.ws.online_node_ids().await;
    let Ok(conn) = state.db.get() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "数据库错误"})));
    };
    let topo = derive_topology(&conn, &online_ids);
    let now = Utc::now().timestamp_millis();
    let samples_24h = load_samples_since(&conn, now - 86_400_000);
    let mut latest: HashMap<String, (f64, f64, bool, i64)> = HashMap::new();
    let mut baseline_samples: HashMap<String, Vec<f64>> = HashMap::new();
    for s in &samples_24h {
        if s.success {
            baseline_samples.entry(s.link_key.clone()).or_default().push(s.latency_ms);
        }
        latest.insert(s.link_key.clone(), (s.latency_ms, s.loss_pct, s.success, s.ts));
    }
    let baselines: HashMap<String, Option<f64>> = baseline_samples
        .into_iter()
        .map(|(k, v)| (k, baseline_median(v)))
        .collect();
    let (readings, metric_last) = load_node_readings(&conn);
    let samples_1h: Vec<Sample> = samples_24h
        .into_iter()
        .filter(|s| s.ts >= now - 3_600_000 - 90_000)
        .collect();
    (
        StatusCode::OK,
        Json(build_ls_state(
            &topo,
            &latest,
            &baselines,
            &readings,
            &metric_last,
            &samples_1h,
            now,
            q.trend.as_deref(),
            last_link_sample_round(),
        )),
    )
}

/// Samples for an ls history kind/id. Route/summary aggregate the
/// tunnel's link keys; host/peer/reference have no link samples.
fn ls_history_samples(
    conn: &Connection,
    topo: &Topology,
    kind: &str,
    id: &str,
    start: i64,
    end: i64,
) -> Vec<Sample> {
    let keys: Vec<String> = match kind {
        "link" => vec![id.to_string()],
        "route" | "summary" => {
            if id == "all" {
                topo.links.iter().map(|l| l.key.clone()).collect()
            } else {
                topo.routes
                    .iter()
                    .find(|r| format!("t{}", r.tunnel_id) == id)
                    .map(|r| r.link_keys.clone())
                    .unwrap_or_default()
            }
        }
        _ => Vec::new(),
    };
    if keys.is_empty() {
        return Vec::new();
    }
    load_samples_since(conn, start)
        .into_iter()
        .filter(|s| s.ts <= end && keys.contains(&s.link_key))
        .collect()
}

pub async fn ls_history(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Query(q): Query<LsHistoryQuery>,
) -> (StatusCode, Json<Value>) {
    if !require_admin(&auth) {
        return ls_forbidden();
    }
    let kind = q.kind.as_deref().unwrap_or("");
    let id = q.id.as_deref().unwrap_or("");
    if !matches!(kind, "host" | "link" | "peer" | "route" | "reference" | "summary")
        || id.is_empty()
        || id.len() > 160
    {
        return ls_bad("历史查询参数无效");
    }
    let minutes: i64 = q.minutes.as_deref().unwrap_or("5").parse().unwrap_or(5);
    if !matches!(minutes, 5 | 60 | 1440) {
        return ls_bad("历史查询参数无效");
    }
    let now = Utc::now().timestamp_millis();
    let end: i64 = q
        .end
        .as_deref()
        .and_then(|v| v.parse().ok())
        .unwrap_or(now)
        .min(now);
    let start = end - minutes * 60_000;
    let resolution = q.resolution.as_deref().unwrap_or("");
    let Ok(conn) = state.db.get() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "数据库错误"})));
    };
    let online_ids = state.ws.online_node_ids().await;
    let topo = derive_topology(&conn, &online_ids);

    // Host half-hour averages (48 points, v={cpu,ram,disk,up,down}).
    if resolution == "averages" {
        let count = 48i64;
        let step = 86_400_000 / count;
        let h_start = end - 86_400_000;
        let mut points: Vec<Value> = (0..count)
            .map(|i| json!({ "t": h_start + i * step + step / 2, "v": null }))
            .collect();
        if let Some(node_id) = id.strip_prefix('n').and_then(|v| v.parse::<i64>().ok()) {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT CAST((timestamp - ?1) / ?2 AS INTEGER) AS slot,
                        AVG(cpu_usage), AVG(memory_usage), AVG(disk_usage),
                        AVG(net_out_speed), AVG(net_in_speed)
                 FROM node_metric WHERE node_id = ?3 AND timestamp > ?1 AND timestamp <= ?4
                 GROUP BY slot",
            ) {
                if let Ok(rows) = stmt.query_map(params![h_start, step, node_id, end], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<f64>>(1)?,
                        r.get::<_, Option<f64>>(2)?,
                        r.get::<_, Option<f64>>(3)?,
                        r.get::<_, Option<f64>>(4)?,
                        r.get::<_, Option<f64>>(5)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        let (slot, cpu, ram, disk, out_bps, in_bps) = row;
                        if (0..count).contains(&slot) {
                            points[slot as usize]["v"] = json!({
                                "cpu": cpu, "ram": ram, "disk": disk,
                                "up": out_bps.map(|v| v * 8.0 / 1_000_000.0),
                                "down": in_bps.map(|v| v * 8.0 / 1_000_000.0),
                            });
                        }
                    }
                }
            }
        }
        return (
            StatusCode::OK,
            Json(json!({ "start": h_start, "end": end, "step": step, "points": points })),
        );
    }

    let samples = ls_history_samples(&conn, &topo, kind, id, start, end);

    if resolution == "bars" {
        // BAR_COUNTS: 60 -> 60 one-minute bars, 1440 -> 48 half-hour
        // bars, 5 -> per-round bars (approximated with 10s buckets).
        let (count, bucket_ms) = match minutes {
            60 => (60i64, 60_000i64),
            1440 => (48, 30 * 60_000),
            _ => (30, 10_000),
        };
        let _ = count;
        let baseline = {
            let day = load_samples_since(&conn, end - 86_400_000);
            let keys: std::collections::HashSet<&str> =
                samples.iter().map(|s| s.link_key.as_str()).collect();
            let lats: Vec<f64> = day
                .iter()
                .filter(|s| s.success && keys.contains(s.link_key.as_str()))
                .map(|s| s.latency_ms)
                .collect();
            baseline_median(lats)
        };
        let threshold = baseline.map(|b| (b * 1.5).max(b + 5.0));
        let raw_bars = bucketize(&samples, start, end, bucket_ms);
        let points: Vec<Value> = raw_bars
            .into_iter()
            .enumerate()
            .map(|(i, bar)| {
                let b_start = start + i as i64 * bucket_ms;
                let in_bucket: Vec<&Sample> = samples
                    .iter()
                    .filter(|s| s.ts >= b_start && s.ts < b_start + bucket_ms)
                    .collect();
                let high = threshold.map_or(0, |th| {
                    in_bucket
                        .iter()
                        .filter(|s| s.success && s.latency_ms >= th)
                        .count()
                });
                let mut point = json!({
                    "t": bar["t"],
                    "n": bar["n"],
                    "status": ls_bar_status(bar["status"].as_str().unwrap_or("unknown")),
                });
                if bar["n"].as_i64().unwrap_or(0) > 0 {
                    point["p50"] = bar["p50"].clone();
                    point["max"] = bar["max"].clone();
                    point["loss"] = bar["loss"].clone();
                    point["fails"] = bar["fails"].clone();
                    point["high"] = json!(high);
                    if kind == "summary" || kind == "route" {
                        // Worst per-segment status in the bucket.
                        let mut worst = "mint";
                        let mut by_link: HashMap<&str, Vec<&Sample>> = HashMap::new();
                        for s in &in_bucket {
                            by_link.entry(&s.link_key).or_default().push(s);
                        }
                        for group in by_link.values() {
                            let fails = group.iter().filter(|s| !s.success).count();
                            let loss_avg =
                                group.iter().map(|s| s.loss_pct).sum::<f64>() / group.len() as f64;
                            let st = if fails * 2 > group.len() || loss_avg > 50.0 {
                                "rose"
                            } else if fails > 0 || loss_avg > 0.0 {
                                "amber"
                            } else {
                                "mint"
                            };
                            let rank = |s: &str| match s {
                                "rose" => 3,
                                "amber" => 2,
                                "gap" => 1,
                                _ => 0,
                            };
                            if rank(st) > rank(worst) {
                                worst = st;
                            }
                        }
                        point["segmentStatus"] = json!(worst);
                    }
                }
                point
            })
            .collect();
        let mut values: Vec<f64> = samples
            .iter()
            .filter(|s| s.success)
            .map(|s| s.latency_ms)
            .collect();
        values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let losses: Vec<f64> = samples.iter().map(|s| s.loss_pct).collect();
        return (
            StatusCode::OK,
            Json(json!({
                "start": start,
                "end": end,
                "step": bucket_ms,
                "baseline": baseline,
                "points": points,
                "stats": {
                    "n": samples.len(),
                    "p50": median_of(&values),
                    "p95": if values.is_empty() { Value::Null } else {
                        json!(values[((values.len() as f64 * 0.95).ceil() as usize).max(1) - 1])
                    },
                    "max": values.last().copied(),
                    "loss": if losses.is_empty() { Value::Null } else {
                        json!((losses.iter().sum::<f64>() / losses.len() as f64 * 100.0).round() / 100.0)
                    },
                },
            })),
        );
    }

    // samples / trend / default: bare points list [{t, v, at?}].
    if resolution == "trend" && kind == "summary" {
        let route = topo.routes.iter().find(|r| format!("t{}", r.tunnel_id) == id);
        return (StatusCode::OK, Json(json!(ls_trend(&samples, route, end))));
    }
    if resolution == "samples" {
        let mut points = vec![json!({ "t": start, "v": null })];
        for s in &samples {
            points.push(json!({
                "t": s.ts,
                "at": s.ts,
                "v": {
                    "latency": if s.success { json!(s.latency_ms) } else { Value::Null },
                    "packetLoss": null,
                    "failureRate": s.loss_pct,
                    "tcpTimeout": null,
                    "tcpLoss": s.loss_pct,
                },
            }));
        }
        points.push(json!({ "t": end, "v": null }));
        return (StatusCode::OK, Json(json!(points)));
    }
    // Default sampled series: count slots, latest sample per slot.
    let count: i64 = match minutes {
        5 => 61,
        60 => 121,
        _ => 289,
    };
    let step = (minutes * 60_000) as f64 / (count - 1) as f64;
    let mut points: Vec<Value> = (0..count)
        .map(|i| json!({ "t": start + (i as f64 * step).round() as i64, "v": null }))
        .collect();
    for s in &samples {
        let slot = (((s.ts - start) as f64 / step) + 0.5) as i64;
        if (0..count).contains(&slot) {
            points[slot as usize] = json!({
                "t": start + (slot as f64 * step).round() as i64,
                "at": s.ts,
                "v": {
                    "latency": if s.success { json!(s.latency_ms) } else { Value::Null },
                    "packetLoss": null,
                    "failureRate": s.loss_pct,
                    "tcpTimeout": null,
                    "tcpLoss": s.loss_pct,
                },
            });
        }
    }
    (StatusCode::OK, Json(json!(points)))
}

pub async fn ls_versions(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Query(q): Query<LsVersionsQuery>,
) -> (StatusCode, Json<Value>) {
    if !require_admin(&auth) {
        return ls_forbidden();
    }
    let kind = q.kind.as_deref().unwrap_or("");
    let id = q.id.as_deref().unwrap_or("");
    if !matches!(kind, "route" | "link") || id.is_empty() || id.len() > 160 {
        return ls_bad("版本查询参数无效");
    }
    let Ok(conn) = state.db.get() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "数据库错误"})));
    };
    let online_ids = state.ws.online_node_ids().await;
    let topo = derive_topology(&conn, &online_ids);
    let node_name = |nid: i64| {
        topo.nodes
            .iter()
            .find(|n| n.id == nid)
            .map(|n| n.name.clone())
            .unwrap_or_default()
    };
    let rows: Vec<Value> = match kind {
        "route" => topo
            .routes
            .iter()
            .find(|r| format!("t{}", r.tunnel_id) == id)
            .map(|r| {
                let mut names: Vec<String> = Vec::new();
                for k in &r.link_keys {
                    if let Some(l) = topo.links.iter().find(|l| &l.key == k) {
                        let from = node_name(l.from_node_id);
                        if names.last() != Some(&from) {
                            names.push(from);
                        }
                        names.push(l.to_label.clone());
                    }
                }
                let entry = r
                    .link_keys
                    .first()
                    .and_then(|k| topo.links.iter().find(|l| &l.key == k))
                    .map(|l| format!("n{}", l.from_node_id));
                vec![json!({
                    "version": 1,
                    "closed": null,
                    "entry": entry,
                    "mode": "TCP",
                    "testMode": "http204",
                    "label": if names.is_empty() { r.name.clone() } else { names.join(" → ") },
                })]
            })
            .unwrap_or_default(),
        _ => topo
            .links
            .iter()
            .find(|l| l.key == id)
            .map(|l| {
                vec![json!({
                    "version": 1,
                    "closed": null,
                    "entry": null,
                    "mode": "TCP",
                    "testMode": null,
                    "label": format!("{} → {}", node_name(l.from_node_id), l.to_label),
                })]
            })
            .unwrap_or_default(),
    };
    (StatusCode::OK, Json(json!(rows)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_needs_twelve_samples_and_medians() {
        assert_eq!(baseline_median(vec![10.0; 11]), None);
        let mut v: Vec<f64> = (1..=12).map(|i| i as f64 * 10.0).collect();
        assert_eq!(baseline_median(v.clone()), Some(65.0));
        v.push(1000.0);
        assert_eq!(baseline_median(v), Some(70.0));
    }

    #[test]
    fn link_status_rules() {
        assert_eq!(link_status(None, None), "unknown");
        assert_eq!(link_status(Some((10.0, 0.0, true)), Some(10.0)), "ok");
        assert_eq!(link_status(Some((10.0, 1.0, true)), None), "warn");
        assert_eq!(link_status(Some((20.0, 0.0, true)), Some(10.0)), "warn");
        // 1.5x but not >5ms above baseline: still ok.
        assert_eq!(link_status(Some((6.0, 0.0, true)), Some(4.0)), "ok");
        assert_eq!(link_status(Some((10.0, 60.0, true)), None), "bad");
        assert_eq!(link_status(Some((0.0, 100.0, false)), None), "bad");
        assert_eq!(route_status(&["ok", "unknown"]), "ok");
        assert_eq!(route_status(&["unknown"]), "unknown");
        assert_eq!(route_status(&["ok", "bad"]), "bad");
    }

    #[test]
    fn bucketize_complete_series_and_route_p50_sum() {
        let start = 0;
        let end = 3 * 60_000;
        let samples = vec![
            Sample { link_key: "t1:0".into(), latency_ms: 10.0, loss_pct: 0.0, success: true, ts: 1_000 },
            Sample { link_key: "t1:0".into(), latency_ms: 20.0, loss_pct: 0.0, success: true, ts: 2_000 },
            Sample { link_key: "t1:1".into(), latency_ms: 30.0, loss_pct: 10.0, success: true, ts: 3_000 },
            Sample { link_key: "t1:0".into(), latency_ms: 0.0, loss_pct: 100.0, success: false, ts: 130_000 },
        ];
        let bars = bucketize(&samples, start, end, 60_000);
        assert_eq!(bars.len(), 3);
        // Bucket 0: p50 = median(10,20) + median(30) = 45, loss avg 10/3.
        assert_eq!(bars[0]["n"], 3);
        assert_eq!(bars[0]["p50"], 45.0);
        assert_eq!(bars[0]["status"], "warn");
        // Bucket 1 empty but present.
        assert_eq!(bars[1]["n"], 0);
        assert_eq!(bars[1]["status"], "unknown");
        // Bucket 2: single failure.
        assert_eq!(bars[2]["fails"], 1);
        assert_eq!(bars[2]["status"], "bad");
    }

    #[test]
    fn parse_host_port_forms() {
        assert_eq!(parse_host_port("1.2.3.4:8443"), ("1.2.3.4".into(), 8443));
        assert_eq!(parse_host_port("example.com"), ("example.com".into(), 443));
        assert_eq!(parse_host_port("[2001:db8::1]:52021"), ("2001:db8::1".into(), 52021));
        assert_eq!(parse_host_port("2001:db8::1"), ("2001:db8::1".into(), 443));
    }

    #[test]
    fn ls_state_shape() {
        let topo = Topology {
            nodes: vec![
                TopoNode { id: 1, name: "entry".into(), region: "广州".into(), country_code: String::new(), online: true },
                TopoNode { id: 2, name: "relay".into(), region: "香港".into(), country_code: "HK".into(), online: false },
            ],
            links: vec![
                TopoLink { key: "t1:0".into(), tunnel_id: 1, from_node_id: 1, to_node_id: Some(2), to_label: "relay".into(), target_host: "1.2.3.4".into(), target_port: 443 },
                TopoLink { key: "t1:f9".into(), tunnel_id: 1, from_node_id: 2, to_node_id: None, to_label: "5.6.7.8:52021".into(), target_host: "5.6.7.8".into(), target_port: 52021 },
            ],
            routes: vec![TopoRoute {
                tunnel_id: 1,
                name: "hk-main".into(),
                link_keys: vec!["t1:0".into(), "t1:f9".into()],
                forwards: vec![],
            }],
        };
        let mut latest = HashMap::new();
        latest.insert("t1:0".to_string(), (20.0, 0.0, true, 1000));
        latest.insert("t1:f9".to_string(), (30.0, 0.0, true, 1000));
        let baselines = HashMap::new();
        let readings = HashMap::new();
        let metric_last: HashMap<i64, i64> = [(1, 1500)].into_iter().collect();
        let state = build_ls_state(
            &topo,
            &latest,
            &baselines,
            &readings,
            &metric_last,
            &[],
            2000,
            Some("all"),
            Some(1800),
        );
        assert_eq!(state["accessRole"], "admin");
        assert_eq!(state["signedIn"], true);
        assert_eq!(state["revision"], 1);
        assert_eq!(state["nodes"].as_array().unwrap().len(), 3); // + ext pseudo node
        assert_eq!(state["nodes"][0]["id"], "n1");
        assert_eq!(state["nodes"][0]["col"], 0);
        assert_eq!(state["nodes"][1]["state"], "offline");
        // Place-name region keeps its text but still carries the flag code.
        assert_eq!(state["nodes"][0]["countryCode"], "");
        assert_eq!(state["nodes"][1]["place"], "香港");
        assert_eq!(state["nodes"][1]["countryCode"], "HK");
        assert_eq!(state["nodes"][2]["countryCode"], "");
        assert_eq!(state["nodes"][2]["kind"], "peer");
        assert_eq!(state["nodes"][2]["col"], 2);
        assert_eq!(state["links"][0]["from"], "n1");
        assert_eq!(state["links"][0]["to"], "n2");
        assert_eq!(state["links"][0]["reading"]["latency"], 20.0);
        assert_eq!(state["links"][0]["state"], "normal");
        assert_eq!(state["links"][1]["to"], "ext-t1:f9");
        assert_eq!(state["routes"][0]["id"], "t1");
        assert_eq!(state["routes"][0]["entry"], "n1");
        assert_eq!(state["summaries"]["t1"]["segmentSum"], 50.0);
        assert_eq!(state["summaries"]["t1"]["tcpSum"], 50.0);
        assert_eq!(state["summaries"]["all"]["online"], 1);
        assert_eq!(state["summaries"]["all"]["delay"], 50.0);
        assert_eq!(state["trends"]["all"].as_array().unwrap().len(), 22);
        // lastReport = last completed sampling round when it is newer
        // than the newest sample (else the page cries 上报已中断).
        assert_eq!(state["lastReport"], 1800);
        // Node last merges link samples with host-metric timestamps.
        assert_eq!(state["nodes"][0]["last"], 1500);
        assert_eq!(state["nodes"][1]["last"], 1000);
    }

    #[test]
    fn country_code_of_forms() {
        assert_eq!(country_code_of("HK"), "HK");
        assert_eq!(country_code_of(" us "), "US");
        assert_eq!(country_code_of("香港"), "");
        assert_eq!(country_code_of("USA"), "");
        assert_eq!(country_code_of("H1"), "");
        assert_eq!(country_code_of(""), "");
    }

    #[test]
    fn ls_last_report_picks_newer_of_sample_and_round() {
        assert_eq!(ls_last_report(Some(1000), Some(1800)), Some(1800));
        assert_eq!(ls_last_report(Some(2000), Some(1800)), Some(2000));
        assert_eq!(ls_last_report(Some(1000), None), Some(1000));
        assert_eq!(ls_last_report(None, Some(1800)), Some(1800));
        assert_eq!(ls_last_report(None, None), None);
        // Round recording is monotonic and starts unset-or-set.
        record_link_sample_round(123_456);
        assert!(last_link_sample_round().is_some_and(|ts| ts >= 123_456));
    }

    #[test]
    fn ls_layout_columns_and_rows() {
        let ids: Vec<String> = ["a", "b", "c", "d"].iter().map(|s| s.to_string()).collect();
        let edges = vec![
            ("a".to_string(), "c".to_string()),
            ("b".to_string(), "c".to_string()),
            ("c".to_string(), "d".to_string()),
        ];
        let layout = ls_layout(&ids, &edges);
        assert_eq!(layout["a"].0, 0);
        assert_eq!(layout["c"].0, 1);
        assert_eq!(layout["d"].0, 2);
        assert_eq!(layout["a"].1, 0.25);
        assert_eq!(layout["b"].1, 0.75);
        assert_eq!(layout["c"].1, 0.5);
    }
}
