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

#[derive(Debug, Clone)]
pub struct TopoNode {
    pub id: i64,
    pub name: String,
    pub region: String,
    pub online: bool,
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
                Ok(TopoNode {
                    id,
                    name: r.get(1)?,
                    region: if region.is_empty() { detected } else { region },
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
                .filter_map(|k| status_by_key.get(k).copied())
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
            "id": n.id, "name": n.name, "region": n.region, "online": n.online,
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
}
