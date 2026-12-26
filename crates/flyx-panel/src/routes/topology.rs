//! Topology monitoring (linkscope-style): topology is derived from the
//! existing node/tunnel/chain_tunnel/forward model, per-link latency /
//! loss samples land in `link_measurement` (written by jobs.rs), and
//! these endpoints serve the current state plus bucketed history.

use crate::middleware::AuthUser;
use crate::routes::forward::{ip_in_node_address_set, pick_connect_ip};
use crate::routes::helpers::{
    billing_cycle_start_sec, effective_traffic_adjust, err_code, err_msg, i64_field, ok, str_field, ApiResult,
};
use crate::state::AppState;
use axum::{extract::State, Extension, Json};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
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
    // Host facts reported by the agent ("" when unknown); surfaced in
    // the ls node `host` object so 主机配置 is not all "—".
    pub host_os: String,
    pub host_kernel: String,
    pub host_arch: String,
    pub host_cpu_name: String,
    pub interface_name: String,
    pub version: String,
    // Traffic quota from the node settings (traffic_quota_gb etc.),
    // resolved in derive_topology with the same semantics as status.rs /
    // node_traffic_month. None = quota not configured.
    pub quota_gib: Option<f64>,
    pub used_gib: Option<f64>,
    /// linkscope direction: "up" | "down" | "both" | "max".
    pub direction: &'static str,
    pub reset_day: Option<i64>,
    /// True for agentless external entry nodes (`forward_mode = 'external'`).
    pub external: bool,
    /// Optional TCP port probed in reverse by the next-hop agent (0 = static).
    pub probe_port: u16,
}

/// Map node.traffic_calc to the linkscope direction and compute the
/// current-period used bytes, mirroring status.rs: "up" counts
/// month_up, "down" month_down, "max" the larger, anything else
/// (incl. "" / "sum") both directions added.
pub fn ls_quota_usage(
    quota_gb: i64,
    traffic_calc: &str,
    month_up: i64,
    month_down: i64,
) -> (Option<f64>, Option<f64>, &'static str) {
    let (used, direction) = match traffic_calc.trim().to_ascii_lowercase().as_str() {
        "up" => (month_up, "up"),
        "down" => (month_down, "down"),
        "max" => (month_up.max(month_down), "max"),
        _ => (month_up.saturating_add(month_down), "both"),
    };
    if quota_gb > 0 {
        // status.rs treats traffic_quota_gb as GiB (x 1024^3 bytes).
        (
            Some(quota_gb as f64),
            Some(used.max(0) as f64 / (1024.0 * 1024.0 * 1024.0)),
            direction,
        )
    } else {
        (None, None, direction)
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopoLinkProbe {
    /// Normal forward TCP probe from `from_node_id` to `target_host:target_port`.
    Tcp,
    /// Reverse TCP probe from `to_node_id` back to external entry `from_node_id`.
    ReverseTcp,
    /// Pure-UDP inbound target (hysteria2 / tuic / wireguard); cannot be TCP-pinged.
    Udp,
    /// Static / unprobed link (external entry without probe port, or hop with no active port yet).
    Static,
}

#[derive(Debug, Clone)]
pub struct TopoLink {
    pub key: String,
    pub tunnel_id: i64,
    pub from_node_id: i64,
    pub to_node_id: Option<i64>,
    pub to_label: String,
    /// Forward rule name for final segments ("" for hops); when set
    /// and different from the remote address it becomes the external
    /// pseudo node's display name. The address itself is never shown
    /// on the topology page.
    pub forward_name: String,
    /// Probe target for TcpPing from `observer_node_id()`.
    pub target_host: String,
    pub target_port: u16,
    pub probe: TopoLinkProbe,
}

impl TopoLink {
    pub fn observer_node_id(&self) -> Option<i64> {
        match self.probe {
            TopoLinkProbe::Tcp => Some(self.from_node_id),
            TopoLinkProbe::ReverseTcp => self.to_node_id,
            TopoLinkProbe::Udp | TopoLinkProbe::Static => None,
        }
    }

    pub fn is_probeable(&self) -> bool {
        self.observer_node_id().is_some() && !self.target_host.trim().is_empty() && self.target_port > 0
    }
}

fn is_pure_udp_protocol(protocol: &str) -> bool {
    matches!(
        protocol.trim().to_ascii_lowercase().as_str(),
        "hysteria2" | "hy2" | "tuic" | "wireguard" | "wg"
    )
}

fn host_matches_node_addrs(host: &str, declared: &[String]) -> bool {
    let want = host.trim().trim_start_matches('[').trim_end_matches(']');
    if want.is_empty() {
        return false;
    }
    if ip_in_node_address_set(want, declared) {
        return true;
    }
    declared.iter().any(|entry| {
        entry
            .split([',', ';', '\n', ' ', '\t'])
            .map(|p| p.trim().trim_start_matches('[').trim_end_matches(']'))
            .any(|p| !p.is_empty() && p.eq_ignore_ascii_case(want))
    })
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
    // (node, quota_gb, traffic_calc, reset_day, adjust_up, adjust_down, adjust_period, declared_addrs)
    let node_rows: Vec<(TopoNode, i64, String, i64, i64, i64, i64, Vec<String>)> = conn
        .prepare(
            "SELECT id, name, region, region_detected, status, host_os, host_kernel, host_arch,
                        host_cpu_name, COALESCE(interface_name, ''), COALESCE(version, ''),
                        COALESCE(traffic_quota_gb, 0), COALESCE(traffic_calc, ''),
                        COALESCE(traffic_reset_day, 0), COALESCE(traffic_adjust_up, 0),
                        COALESCE(traffic_adjust_down, 0),
                        COALESCE(traffic_adjust_period, 0),
                        COALESCE(forward_mode, 'agent'), COALESCE(probe_port, 0),
                        COALESCE(server_ip, ''), COALESCE(server_ip_v4, ''),
                        COALESCE(server_ip_v6, ''), COALESCE(extra_ips, '')
                 FROM node ORDER BY inx ASC, id ASC",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                let id: i64 = r.get(0)?;
                let region: String = r.get(2)?;
                let detected: String = r.get(3)?;
                let status: i64 = r.get(4)?;
                let external = r.get::<_, String>(17)? == "external";
                let probe_port = u16::try_from(r.get::<_, i64>(18)?).unwrap_or(0);
                // A manually entered code wins; otherwise fall back to
                // the auto-detected one so place-name regions still
                // get a flag.
                let mut country_code = country_code_of(&region);
                if country_code.is_empty() {
                    country_code = country_code_of(&detected);
                }
                let addrs = vec![
                    r.get::<_, String>(19)?,
                    r.get::<_, String>(20)?,
                    r.get::<_, String>(21)?,
                    r.get::<_, String>(22)?,
                ];
                Ok((TopoNode {
                    id,
                    name: r.get(1)?,
                    region: if region.is_empty() { detected } else { region },
                    country_code,
                    online: if external {
                        false
                    } else if online_ids.is_empty() {
                        status == 1
                    } else {
                        online_ids.contains(&id)
                    },
                    host_os: r.get(5)?,
                    host_kernel: r.get(6)?,
                    host_arch: r.get(7)?,
                    host_cpu_name: r.get(8)?,
                    interface_name: r.get(9)?,
                    version: r.get(10)?,
                    quota_gib: None,
                    used_gib: None,
                    direction: "both",
                    reset_day: None,
                    external,
                    probe_port,
                }, r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?, addrs))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let node_addrs: Vec<(i64, String, Vec<String>)> = node_rows
        .iter()
        .map(|(n, .., addrs)| (n.id, n.name.clone(), addrs.clone()))
        .collect();
    let node_meta: HashMap<i64, (String, bool, u16)> = node_rows
        .iter()
        .map(|(n, ..)| (n.id, (n.name.clone(), n.external, n.probe_port)))
        .collect();
    // Current-period traffic per node, same semantics as status.rs and
    // node_traffic_month: node_traffic_sample sums since the node's
    // billing-cycle start (traffic_reset_day), in_bytes + adjust_down
    // = month_down, out_bytes + adjust_up = month_up, clamped >= 0.
    let nodes: Vec<TopoNode> = node_rows
        .into_iter()
        .map(|(mut n, quota_gb, calc, reset_day, adj_up, adj_down, adj_period, _)| {
            if quota_gb > 0 {
                let since = billing_cycle_start_sec(reset_day);
                let (inf, outf): (i64, i64) = conn
                    .query_row(
                        "SELECT COALESCE(SUM(in_bytes), 0), COALESCE(SUM(out_bytes), 0)
                         FROM node_traffic_sample WHERE node_id = ?1 AND bucket >= ?2",
                        params![n.id, since],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap_or((0, 0));
                let (adj_up, adj_down) =
                    effective_traffic_adjust(adj_up, adj_down, adj_period, since);
                let month_down = inf.saturating_add(adj_down).max(0);
                let month_up = outf.saturating_add(adj_up).max(0);
                let (quota, used, direction) =
                    ls_quota_usage(quota_gb, &calc, month_up, month_down);
                n.quota_gib = quota;
                n.used_gib = used;
                n.direction = direction;
            } else {
                n.direction = ls_quota_usage(0, &calc, 0, 0).2;
            }
            n.reset_day = (reset_day > 0).then_some(reset_day.min(31));
            n
        })
        .collect();

    let tunnels: Vec<(i64, String, String)> = conn
        .prepare(
            "SELECT id, name, COALESCE(ip_preference, '') FROM tunnel WHERE status = 1 ORDER BY inx ASC, id ASC",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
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

    let mut links: Vec<TopoLink> = Vec::new();
    let mut routes: Vec<TopoRoute> = Vec::new();
    for (tunnel_id, name, ip_preference) in tunnels {
        // Hops in forwarding order: entry (1), chain (2), exit (3).
        let hops: Vec<(i64, String, String, i64)> = conn
            .prepare(
                "SELECT ct.node_id,
                        COALESCE(ct.connect_ip, ''), COALESCE(n.server_ip, ''),
                        COALESCE(n.server_ip_v4, ''), COALESCE(n.server_ip_v6, ''),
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
                        pick_connect_ip(
                            &ip_preference,
                            &r.get::<_, String>(1)?,
                            &r.get::<_, String>(2)?,
                            &r.get::<_, String>(3)?,
                            &r.get::<_, String>(4)?,
                        ),
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();

        let mut link_keys: Vec<String> = Vec::new();
        for (i, pair) in hops.windows(2).enumerate() {
            let (from_id, from_host, _, _) = &pair[0];
            let (to_id, to_host, to_name, to_port) = &pair[1];
            if from_id == to_id {
                continue;
            }
            let key = format!("t{tunnel_id}:{i}");
            let from_meta = node_meta.get(from_id);
            let from_external = from_meta.is_some_and(|m| m.1);
            let from_probe_port = from_meta.map(|m| m.2).unwrap_or(0);
            let (target_host, target_port, probe) = if from_external {
                if from_probe_port > 0 && !from_host.trim().is_empty() {
                    (from_host.clone(), from_probe_port, TopoLinkProbe::ReverseTcp)
                } else {
                    (String::new(), 0, TopoLinkProbe::Static)
                }
            } else if *to_port > 0 && *to_port <= 65535 {
                (to_host.clone(), *to_port as u16, TopoLinkProbe::Tcp)
            } else {
                // nftables tunnels leave chain_tunnel.port = 0; prefer an
                // active forward_port on the downstream hop, else an enabled
                // TCP inbound on the downstream node, else leave Static so
                // we never false-probe TCP 443.
                let fwd_port: Option<i64> = conn
                    .query_row(
                        "SELECT fp.port FROM forward_port fp
                         JOIN forward f ON f.id = fp.forward_id
                         WHERE f.tunnel_id = ?1 AND f.status = 1 AND fp.node_id = ?2 AND fp.port > 0
                         ORDER BY f.inx ASC, f.id ASC LIMIT 1",
                        params![tunnel_id, to_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .ok()
                    .flatten();
                if let Some(p) = fwd_port.filter(|p| (1..=65535).contains(p)) {
                    (to_host.clone(), p as u16, TopoLinkProbe::Tcp)
                } else {
                    let inbounds: Vec<(i64, String)> = conn
                        .prepare(
                            "SELECT port, COALESCE(protocol, '') FROM node_inbound
                             WHERE node_id = ?1 AND enabled = 1 AND port > 0
                             ORDER BY id ASC",
                        )
                        .ok()
                        .and_then(|mut s| {
                            s.query_map(params![to_id], |r| Ok((r.get(0)?, r.get(1)?)))
                                .ok()
                                .map(|it| it.flatten().collect())
                        })
                        .unwrap_or_default();
                    if let Some((p, _)) = inbounds
                        .iter()
                        .find(|(p, proto)| (1..=65535).contains(p) && !is_pure_udp_protocol(proto))
                    {
                        (to_host.clone(), *p as u16, TopoLinkProbe::Tcp)
                    } else if !inbounds.is_empty() {
                        (to_host.clone(), 0, TopoLinkProbe::Udp)
                    } else {
                        (String::new(), 0, TopoLinkProbe::Static)
                    }
                }
            };
            link_keys.push(key.clone());
            links.push(TopoLink {
                key,
                tunnel_id,
                from_node_id: *from_id,
                to_node_id: Some(*to_id),
                to_label: to_name.clone(),
                forward_name: String::new(),
                target_host,
                target_port,
                probe,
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
        if let Some((last_id, _, last_name, _)) = hops.last() {
            for (fid, fname, remote) in &forwards {
                // Multi-target forwards: probe the first landing
                // target for the final segment.
                let first = remote
                    .split([',', '\n', ';'])
                    .map(str::trim)
                    .find(|t| !t.is_empty())
                    .unwrap_or(remote.as_str());
                let (host, port) = parse_host_port(first);
                forward_json.push(json!({ "id": fid, "name": fname, "remoteAddr": remote }));

                // Resolve managed target node via node_inbound_relay first,
                // then by matching the target host against managed nodes'
                // declared addresses.
                let relay_target: Option<(i64, String)> = conn
                    .query_row(
                        "SELECT ib.node_id, COALESCE(ib.protocol, '')
                         FROM node_inbound_relay r
                         JOIN node_inbound ib ON ib.id = r.inbound_id
                         WHERE r.forward_id = ?1 LIMIT 1",
                        params![fid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .ok()
                    .flatten();
                let (resolved_node, resolved_udp) = if let Some((nid, proto)) = relay_target {
                    let nname = node_meta
                        .get(&nid)
                        .map(|m| m.0.clone())
                        .unwrap_or_default();
                    (Some((nid, nname)), is_pure_udp_protocol(&proto))
                } else if let Some((nid, nname, _)) = node_addrs
                    .iter()
                    .find(|(_, _, addrs)| host_matches_node_addrs(&host, addrs))
                {
                    let ib_proto: Option<String> = conn
                        .query_row(
                            "SELECT COALESCE(protocol, '') FROM node_inbound
                             WHERE node_id = ?1 AND port = ?2 AND enabled = 1 LIMIT 1",
                            params![nid, port as i64],
                            |r| r.get(0),
                        )
                        .optional()
                        .ok()
                        .flatten();
                    (
                        Some((*nid, nname.clone())),
                        ib_proto.as_deref().is_some_and(is_pure_udp_protocol),
                    )
                } else {
                    (None, false)
                };

                if let Some((target_nid, target_nname)) = resolved_node {
                    // Local loopback relay terminating on the tunnel's own
                    // exit node: the upstream hop already ends at this node,
                    // so avoid drawing a self-loop.
                    if target_nid == *last_id {
                        continue;
                    }
                    let key = format!("t{tunnel_id}:f{fid}");
                    link_keys.push(key.clone());
                    links.push(TopoLink {
                        key,
                        tunnel_id,
                        from_node_id: *last_id,
                        to_node_id: Some(target_nid),
                        to_label: target_nname,
                        forward_name: String::new(),
                        target_host: host,
                        target_port: port,
                        probe: if resolved_udp {
                            TopoLinkProbe::Udp
                        } else {
                            TopoLinkProbe::Tcp
                        },
                    });
                } else {
                    // Genuine external target outside the panel.
                    let display_fname = if fname.trim() == last_name.trim() {
                        String::new()
                    } else {
                        fname.clone()
                    };
                    let key = format!("t{tunnel_id}:f{fid}");
                    link_keys.push(key.clone());
                    links.push(TopoLink {
                        key,
                        tunnel_id,
                        from_node_id: *last_id,
                        to_node_id: None,
                        to_label: remote.clone(),
                        forward_name: display_fname,
                        target_host: host,
                        target_port: port,
                        probe: TopoLinkProbe::Tcp,
                    });
                }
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


/// Display name for a link's target. Final segments show the forward
/// rule name when the admin set one (and it is not just the address
/// repeated), else a generic "落地" — the remote IP:port is never
/// shown on the topology page (native state keeps it in remoteAddr).
/// Hop links keep the target node's name (to_label).
pub fn external_display_name(link: &TopoLink) -> &str {
    let name = link.forward_name.trim();
    if !name.is_empty() && name != link.to_label.trim() {
        name
    } else if link.to_node_id.is_none() {
        "落地"
    } else {
        &link.to_label
    }
}

/// Entry nodes for fixed-ingress (reference) measurement: the first
/// agent-backed hop of each route; with no routes, every online agent node.
pub fn entry_node_ids(topo: &Topology) -> Vec<i64> {
    let is_external = |id: i64| topo.nodes.iter().any(|n| n.id == id && n.external);
    let mut ids: Vec<i64> = Vec::new();
    for r in &topo.routes {
        let candidate = r.link_keys.iter().find_map(|k| {
            let l = topo.links.iter().find(|l| &l.key == k)?;
            if !is_external(l.from_node_id) {
                Some(l.from_node_id)
            } else {
                l.to_node_id.filter(|id| !is_external(*id))
            }
        });
        if let Some(id) = candidate {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    if ids.is_empty() {
        ids = topo
            .nodes
            .iter()
            .filter(|n| !n.external && n.online)
            .map(|n| n.id)
            .collect();
    }
    ids
}

/// One configured latency test point as seen from one entry node
/// (linkscope "reference" / 固定入口). `latest` mirrors link samples:
/// (latency_ms, loss_pct, ok, ts_ms).
#[derive(Debug, Clone)]
pub struct LsReference {
    pub name: String,
    pub node_id: i64,
    pub latest: Option<(f64, f64, bool, i64)>,
    pub baseline: Option<f64>,
}

/// Series id for a reference measurement; doubles as the ls link id
/// and `referenceId`, and as the history kind=reference id.
pub fn reference_series_id(name: &str, node_id: i64) -> String {
    format!("ref-{name}-n{node_id}")
}

/// Inverse of `reference_series_id`: (point_name, node_id). The node
/// suffix is parsed from the right so names may contain "-n".
pub fn parse_reference_series_id(id: &str) -> Option<(String, i64)> {
    let rest = id.strip_prefix("ref-")?;
    let (name, node) = rest.rsplit_once("-n")?;
    if name.is_empty() {
        return None;
    }
    Some((name.to_string(), node.parse().ok()?))
}

/// Split a test-point name into (region, provider) the way linkscope
/// models fixed ingresses: a trailing carrier name is the provider,
/// the rest is the region ("广东电信" -> ("广东", "电信")). Names
/// without a carrier keep the whole name as region, provider "".
pub fn split_reference_name(name: &str) -> (String, String) {
    for carrier in ["电信", "联通", "移动", "广电"] {
        if let Some(region) = name.strip_suffix(carrier) {
            if !region.is_empty() {
                return (region.to_string(), carrier.to_string());
            }
        }
    }
    (name.to_string(), String::new())
}

/// Flag code for a fixed-ingress pseudo node: CN when the point name
/// mentions a domestic region/carrier, else "" (unknown).
pub fn reference_country_code(name: &str) -> &'static str {
    const CN_KEYWORDS: &[&str] = &[
        "广东", "上海", "北京", "浙江", "江苏", "四川", "湖北", "湖南", "河南",
        "河北", "山东", "山西", "陕西", "安徽", "福建", "江西", "辽宁", "吉林",
        "黑龙江", "云南", "贵州", "广西", "海南", "内蒙古", "新疆", "西藏",
        "宁夏", "青海", "甘肃", "重庆", "天津", "广州", "深圳", "杭州", "南京",
        "成都", "武汉", "西安", "电信", "联通", "移动", "广电", "中国", "国内",
    ];
    if CN_KEYWORDS.iter().any(|k| name.contains(k)) {
        "CN"
    } else {
        ""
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
        // Hops sum; final segments (":f") are alternatives, so only
        // the best final counts (same rule as ls_segment_sum).
        let combine = |pick: &dyn Fn(&Vec<f64>) -> Option<f64>| -> Option<f64> {
            if by_link.is_empty() {
                return None;
            }
            let mut sum = 0.0;
            let mut best_final: Option<f64> = None;
            for (key, values) in &by_link {
                let Some(v) = pick(values) else { continue };
                if key.contains(":f") {
                    best_final = Some(best_final.map_or(v, |a: f64| a.min(v)));
                } else {
                    sum += v;
                }
            }
            Some(sum + best_final.unwrap_or(0.0))
        };
        let p50 = combine(&|v| median_of(v));
        let max_lat = combine(&|v| v.iter().copied().reduce(f64::max));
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
                "toLabel": external_display_name(l),
                "forwardName": l.forward_name,
                "remoteAddr": if l.to_node_id.is_none() { json!(l.to_label) } else { Value::Null },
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
                    Some((lat, _, true, ts)) if now - ts <= LINK_FRESH_MS => latency_sum += lat,
                    _ => complete = false,
                }
            }
            if !final_keys.is_empty() {
                let best = final_keys
                    .iter()
                    .filter_map(|k| latest.get(*k))
                    .filter(|(_, _, success, ts)| *success && now - ts <= LINK_FRESH_MS)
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
        "SELECT node_id, cpu_usage, memory_usage, disk_usage, net_in_speed, net_out_speed, timestamp, uptime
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
                r.get::<_, i64>(7)?,
            ))
        }) {
            for row in rows.flatten() {
                let (id, cpu, mem, disk, in_bps, out_bps, ts, uptime) = row;
                last.insert(id, ts);
                // net_*_speed are bytes/s; linkscope up/down are Mbps.
                out.insert(
                    id,
                    json!({
                        "cpu": cpu, "ram": mem, "disk": disk,
                        "up": out_bps as f64 * 8.0 / 1_000_000.0,
                        "down": in_bps as f64 * 8.0 / 1_000_000.0,
                        "uptime": uptime,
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

/// A latest sample older than this no longer counts as measured
/// (link sampling runs every 10s, reference probing every 60s);
/// the original clears `reading` past its freshness window too.
const LINK_FRESH_MS: i64 = 90_000;
const REF_FRESH_MS: i64 = 180_000;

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

/// Route segment sum from latest samples: probeable hops summed + best
/// probeable final segment; non-probeable (Static/Udp) legs are skipped
/// rather than blanking the whole route.
fn ls_segment_sum(
    route: &TopoRoute,
    links: &[TopoLink],
    latest: &HashMap<String, (f64, f64, bool, i64)>,
    now: i64,
) -> Option<f64> {
    let is_probeable = |k: &str| {
        links
            .iter()
            .find(|l| l.key == k)
            .is_none_or(|l| l.is_probeable())
    };
    let hops: Vec<&String> = route
        .link_keys
        .iter()
        .filter(|k| !k.contains(":f") && is_probeable(k))
        .collect();
    let finals: Vec<&String> = route
        .link_keys
        .iter()
        .filter(|k| k.contains(":f") && is_probeable(k))
        .collect();
    if hops.is_empty() && finals.is_empty() {
        return None;
    }
    let mut sum = 0.0;
    for k in &hops {
        match latest.get(*k) {
            Some((lat, _, true, ts)) if now - ts <= LINK_FRESH_MS => sum += lat,
            _ => return None,
        }
    }
    if !finals.is_empty() {
        let best = finals
            .iter()
            .filter_map(|k| latest.get(*k))
            .filter(|(_, _, success, ts)| *success && now - ts <= LINK_FRESH_MS)
            .map(|(lat, _, _, _)| *lat)
            .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))))?;
        sum += best;
    }
    Some(sum)
}

/// One host rate observation (node_metric) for the all-scope trend.
#[derive(Debug, Clone)]
pub struct RateSample {
    pub node_id: i64,
    pub up_mbps: f64,
    pub down_mbps: f64,
    pub ts: i64,
}

fn load_rate_samples(conn: &Connection, start_ms: i64, end_ms: i64) -> Vec<RateSample> {
    conn.prepare(
        "SELECT node_id, net_out_speed, net_in_speed, timestamp FROM node_metric
         WHERE timestamp >= ?1 AND timestamp <= ?2 ORDER BY timestamp ASC",
    )
    .ok()
    .and_then(|mut stmt| {
        stmt.query_map(params![start_ms, end_ms], |r| {
            Ok(RateSample {
                node_id: r.get(0)?,
                up_mbps: r.get::<_, i64>(1)? as f64 * 8.0 / 1_000_000.0,
                down_mbps: r.get::<_, i64>(2)? as f64 * 8.0 / 1_000_000.0,
                ts: r.get(3)?,
            })
        })
        .ok()
        .map(|it| it.flatten().collect())
    })
    .unwrap_or_default()
}

/// 22-point trend over the last hour (linkscope history count=22).
/// Route: v={segmentSum,upload,estimates}; all: v={upload,download}.
fn ls_trend(
    samples: &[Sample],
    ref_samples: &[Sample],
    rate_samples: &[RateSample],
    links: &[TopoLink],
    route: Option<&TopoRoute>,
    entry_node_id: Option<i64>,
    now: i64,
) -> Vec<Value> {
    let is_probeable = |k: &str| {
        links
            .iter()
            .find(|l| l.key == k)
            .is_none_or(|l| l.is_probeable())
    };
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
                    let hops: Vec<&String> = r
                        .link_keys
                        .iter()
                        .filter(|k| !k.contains(":f") && is_probeable(k))
                        .collect();
                    let finals: Vec<&String> = r
                        .link_keys
                        .iter()
                        .filter(|k| k.contains(":f") && is_probeable(k))
                        .collect();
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
                        // estimates[series] = reference latency in the
                        // same window + segment sum (frontend keys
                        // estimates by reference id, not point name).
                        let mut estimates = serde_json::Map::new();
                        if let Some(entry) = entry_node_id {
                            let suffix = format!("-n{entry}");
                            let mut per_ref: HashMap<&str, f64> = HashMap::new();
                            for s in ref_samples
                                .iter()
                                .filter(|s| s.ts > lo && s.ts <= t + 90_000)
                            {
                                if s.success && s.link_key.ends_with(&suffix) {
                                    per_ref.insert(&s.link_key, s.latency_ms);
                                }
                            }
                            for (series, lat) in per_ref {
                                estimates.insert(series.to_string(), json!(lat + sum));
                            }
                        }
                        json!({ "segmentSum": sum, "upload": null, "estimates": estimates })
                    } else {
                        Value::Null
                    }
                }
                None => {
                    // Sum the newest rate per reporting node in window.
                    let mut per_node: HashMap<i64, &RateSample> = HashMap::new();
                    for r in rate_samples.iter().filter(|r| r.ts > lo && r.ts <= t + 90_000) {
                        per_node.insert(r.node_id, r);
                    }
                    if per_node.is_empty() {
                        Value::Null
                    } else {
                        json!({
                            "upload": per_node.values().map(|r| r.up_mbps).sum::<f64>(),
                            "download": per_node.values().map(|r| r.down_mbps).sum::<f64>(),
                        })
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
    // Live host extras per node id (cores/memoryGiB/diskGiB/boot/
    // ramUsed/diskUsed/agentVersion) from the agent SystemInfo.
    hosts: &HashMap<i64, Value>,
    references: &[LsReference],
    samples_1h: &[Sample],
    ref_samples_1h: &[Sample],
    rate_samples: &[RateSample],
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
    // Fixed-ingress pseudo nodes occupy col 0; real/external columns
    // shift right by one when any reference is configured.
    let col_shift: i64 = if references.is_empty() { 0 } else { 1 };
    let ref_names: Vec<String> = {
        let mut names: Vec<String> = Vec::new();
        for r in references {
            if !names.contains(&r.name) {
                names.push(r.name.clone());
            }
        }
        names
    };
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
            let mut reading = readings.get(&n.id).cloned().unwrap_or_else(|| json!({}));
            let extra = hosts.get(&n.id);
            if let Some(extra) = extra {
                for key in ["ramUsed", "diskUsed"] {
                    if let Some(v) = extra.get(key) {
                        reading[key] = v.clone();
                    }
                }
            }
            // host: linkscope reads os/processor/cores/arch/nic/
            // version/memoryGiB/diskGiB/boot; null renders as "—".
            let os = {
                let (os, kernel) = (n.host_os.trim(), n.host_kernel.trim());
                if os.is_empty() {
                    kernel.to_string()
                } else if kernel.is_empty() || os.contains(kernel) {
                    os.to_string()
                } else {
                    format!("{os} {kernel}")
                }
            };
            let null_if_empty = |v: &str| {
                if v.trim().is_empty() { Value::Null } else { json!(v.trim()) }
            };
            let boot = extra
                .and_then(|e| e.get("boot").cloned())
                .filter(|v| !v.is_null())
                .or_else(|| {
                    // Fall back to the persisted metric uptime.
                    let uptime = reading.get("uptime").and_then(|v| v.as_i64())?;
                    let ts = metric_last.get(&n.id).copied()?;
                    (uptime > 0).then(|| json!(ts - uptime * 1000))
                })
                .unwrap_or(Value::Null);
            let host = json!({
                "os": null_if_empty(&os),
                "processor": null_if_empty(&n.host_cpu_name),
                "cores": extra.and_then(|e| e.get("cores").cloned()).unwrap_or(Value::Null),
                "arch": null_if_empty(&n.host_arch),
                "nic": if n.interface_name.trim().is_empty() {
                    extra.and_then(|e| e.get("nic").cloned()).unwrap_or(Value::Null)
                } else {
                    null_if_empty(&n.interface_name)
                },
                "version": if n.version.trim().is_empty() {
                    extra.and_then(|e| e.get("agentVersion").cloned()).unwrap_or(Value::Null)
                } else {
                    json!(n.version.trim())
                },
                "memoryGiB": extra.and_then(|e| e.get("memoryGiB").cloned()).unwrap_or(Value::Null),
                "diskGiB": extra.and_then(|e| e.get("diskGiB").cloned()).unwrap_or(Value::Null),
                "boot": boot,
            });
            // references[] drives the carrier picker + estimates.
            let node_refs: Vec<Value> = references
                .iter()
                .filter(|r| r.node_id == n.id)
                .map(|r| {
                    let (region, provider) = split_reference_name(&r.name);
                    json!({
                        "id": reference_series_id(&r.name, r.node_id),
                        "region": region,
                        "provider": provider,
                        "mode": "TCP",
                        "at": r.latest.map(|x| x.3),
                        "latency": r.latest.and_then(|(lat, _, ok, ts)| (ok && now - ts <= REF_FRESH_MS).then_some(lat)),
                        "packetLoss": r.latest.map(|x| x.1),
                        "failureRate": r.latest.map(|x| x.1),
                        "loss": r.latest.map(|x| x.1),
                        "lossAlert": null,
                    })
                })
                .collect();
            if !n.online {
                // Stale host readings must not pose as current rates.
                reading = json!({});
            } else if let Some(obj) = reading.as_object_mut() {
                obj.remove("uptime");
            }
            if n.external {
                let mut node = json!({
                    "id": id,
                    "name": n.name,
                    "place": if n.region.is_empty() { "外部入口" } else { n.region.as_str() },
                    "provider": "外部入口",
                    "kind": "ingress",
                    "countryCode": n.country_code,
                    "icon": "router",
                    "role": "外部入口",
                    "source": "system",
                    "direction": n.direction,
                    "resetDay": n.reset_day,
                    "unlimited": false,
                    "quotaGiB": n.quota_gib,
                    "usedGiB": n.used_gib,
                    "remaining": match (n.quota_gib, n.used_gib) {
                        (Some(q), Some(u)) => json!((q - u).max(0.0)),
                        _ => Value::Null,
                    },
                    "routed": routed.contains(&n.id),
                    "last": last_by_node.get(&n.id),
                    "state": "ingress",
                    "tone": "mint",
                    "reading": {},
                    "col": col + col_shift,
                    "row": row,
                });
                if n.probe_port > 0 {
                    node["probePort"] = json!(n.probe_port);
                }
                return node;
            }
            let mut node = json!({
                "id": id,
                "name": n.name,
                "place": n.region,
                "provider": "",
                "kind": "agent",
                "countryCode": n.country_code,
                "icon": "server",
                "role": "",
                "source": "system",
                "direction": n.direction,
                "resetDay": n.reset_day,
                "unlimited": false,
                "quotaGiB": n.quota_gib,
                "usedGiB": n.used_gib,
                "remaining": match (n.quota_gib, n.used_gib) {
                    (Some(q), Some(u)) => json!((q - u).max(0.0)),
                    _ => Value::Null,
                },
                "routed": routed.contains(&n.id) || !node_refs.is_empty(),
                "last": last_by_node.get(&n.id),
                "state": if n.online { "online" } else { "offline" },
                "tone": "mint",
                "host": host,
                "reading": reading,
                "col": col + col_shift,
                "row": row,
            });
            if !node_refs.is_empty() {
                node["references"] = json!(node_refs);
            }
            node
        })
        .collect();
    for l in &topo.links {
        if l.to_node_id.is_none() {
            let id = ext_id(l);
            let (col, row) = layout.get(&id).copied().unwrap_or((1, 0.5));
            let display = external_display_name(l);
            nodes_json.push(json!({
                "id": id,
                "name": display,
                // Never expose the landing IP:port on the page.
                "place": "外部目标",
                "provider": "",
                "kind": "peer",
                "countryCode": "",
                "icon": "globe",
                "role": "外部目标",
                "source": "system",
                "direction": "both",
                "resetDay": null,
                "unlimited": false,
                "quotaGiB": null,
                "usedGiB": null,
                "remaining": null,
                "routed": true,
                "last": latest.get(&l.key).map(|x| x.3),
                "state": "connected",
                "tone": "mint",
                "col": col + col_shift,
                "row": row,
            }));
        }
    }
    // Fixed-ingress pseudo nodes at col 0 (linkscope kind=reference).
    for (i, name) in ref_names.iter().enumerate() {
        let (region, provider) = split_reference_name(name);
        nodes_json.push(json!({
            "id": format!("ref-{name}"),
            "name": name,
            "place": region,
            "provider": provider,
            "kind": "reference",
            "countryCode": reference_country_code(name),
            "icon": "globe",
            "role": "固定入口",
            "source": "system",
            "direction": "both",
            "resetDay": null,
            "address": null,
            "port": null,
            "quotaGiB": null,
            "usedGiB": null,
            "remaining": null,
            "routed": true,
            "last": references.iter().filter(|r| &r.name == name)
                .filter_map(|r| r.latest.map(|x| x.3)).max(),
            "state": "reference",
            "tone": "rose",
            "col": 0,
            "row": (i as f64 + 0.5) / ref_names.len() as f64,
        }));
    }

    // Reference edges first (original access_links order), then the
    // segment edges; ports/bundle span the combined list.
    let ref_edges: Vec<(String, String)> = references
        .iter()
        .map(|r| (format!("ref-{}", r.name), node_ls_id(r.node_id)))
        .collect();
    let all_edges: Vec<(String, String)> =
        ref_edges.iter().cloned().chain(edges.iter().cloned()).collect();
    // ports/bundle like dashboard.ports(): spread shared ends by 10px.
    let mut out_groups: HashMap<String, Vec<usize>> = HashMap::new();
    let mut in_groups: HashMap<String, Vec<usize>> = HashMap::new();
    let mut pair_groups: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, (from, to)) in all_edges.iter().enumerate() {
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
    let bundle_of = |from: &str, to: &str, idx: usize| -> f64 {
        pair_groups
            .get(&(from.to_string(), to.to_string()))
            .map(|g| {
                let pos = g.iter().position(|x| *x == idx).unwrap_or(0) as f64;
                pos - (g.len() as f64 - 1.0) / 2.0
            })
            .unwrap_or(0.0)
    };
    // Fixed-ingress links: entry agent probes the test point, so the
    // observer is the entry node (original "反测" direction).
    let mut links_json: Vec<Value> = references
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let (from, to) = &all_edges[i];
            let fresh = r.latest.is_some_and(|x| now - x.3 <= REF_FRESH_MS);
            let status = if fresh {
                link_status(r.latest.map(|(a, b, c, _)| (a, b, c)), r.baseline)
            } else {
                "unknown"
            };
            let elevated = fresh && matches!(r.latest, Some((latency, _, true, _))
                if r.baseline.is_some_and(|b| latency >= b * 1.5 && latency - b > 5.0));
            let entry_name = topo
                .nodes
                .iter()
                .find(|n| n.id == r.node_id)
                .map(|n| n.name.clone())
                .unwrap_or_default();
            json!({
                "id": reference_series_id(&r.name, r.node_id),
                "from": from,
                "to": to,
                "observer": to,
                "referenceId": reference_series_id(&r.name, r.node_id),
                "source": "system",
                "mode": "TCP",
                "direct": false,
                "traffic": {},
                "tone": "rose",
                "last": r.latest.map(|x| x.3),
                "reading": match r.latest {
                    Some((latency, loss, ok, ts)) if fresh => json!({
                        "id": reference_series_id(&r.name, r.node_id),
                        "region": split_reference_name(&r.name).0,
                        "provider": split_reference_name(&r.name).1,
                        "mode": "TCP",
                        "at": ts,
                        "latency": if ok { json!(latency) } else { Value::Null },
                        "packetLoss": loss,
                        "failureRate": loss,
                        "loss": loss,
                        "lossAlert": null,
                        "tcpTimeout": null,
                        "tcpLoss": loss,
                        "forward": null,
                        "reverse": null,
                    }),
                    _ => json!({}),
                },
                "service": "固定入口反测",
                "name": format!("{entry_name} → {}", r.name),
                "via": [],
                "ports": [port_of(&out_groups, from, i), port_of(&in_groups, to, i)],
                "bundle": bundle_of(from, to, i),
                "rates": false,
                "baseline": r.baseline,
                "elevated": elevated,
                "measured": fresh,
                "state": ls_link_state(status, fresh),
                "version": 1,
                "standalone": true,
                "pending": !fresh,
                "needsAddress": false,
                "allowLocalChecks": true,
                "flipped": false,
                "candidates": topo.routes.iter()
                    .filter(|route| route.link_keys.first()
                        .and_then(|k| topo.links.iter().find(|l| &l.key == k))
                        .is_some_and(|l| l.from_node_id == r.node_id))
                    .map(|route| format!("t{}", route.tunnel_id))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    links_json.extend(topo
        .links
        .iter()
        .enumerate()
        .map(|(j, l)| {
            let i = references.len() + j;
            let (from, to) = &all_edges[i];
            let bundle = bundle_of(from, to, i);
            let observer = l
                .observer_node_id()
                .map(node_ls_id)
                .unwrap_or_else(|| from.clone());
            let from_external = topo
                .nodes
                .iter()
                .any(|n| n.id == l.from_node_id && n.external);
            let probeable = l.is_probeable();
            let lat = if probeable {
                latest.get(&l.key).copied()
            } else {
                None
            };
            let fresh = probeable && lat.is_some_and(|x| now - x.3 <= LINK_FRESH_MS);
            let baseline = if probeable {
                baselines.get(&l.key).copied().flatten()
            } else {
                None
            };
            let status = if fresh {
                link_status(lat.map(|(a, b, c, _)| (a, b, c)), baseline)
            } else {
                "unknown"
            };
            status_by_key.insert(l.key.clone(), status);
            let elevated = fresh && matches!(lat, Some((latency, _, true, _))
                if baseline.is_some_and(|b| latency >= b * 1.5 && latency - b > 5.0));
            let (mode, service, link_state) = match l.probe {
                TopoLinkProbe::Tcp => ("TCP", "TCP 探测", ls_link_state(status, fresh)),
                TopoLinkProbe::ReverseTcp => ("TCP", "外部入口反测", ls_link_state(status, fresh)),
                TopoLinkProbe::Udp => ("UDP", "UDP 协议", "udp"),
                TopoLinkProbe::Static => (
                    "",
                    if from_external { "外部入口" } else { "待配转发" },
                    if from_external { "static" } else { "unconfigured" },
                ),
            };
            json!({
                "id": l.key,
                "from": from,
                "to": to,
                "observer": observer,
                "source": "system",
                "mode": mode,
                "direct": false,
                "traffic": {},
                "tone": "mint",
                "last": lat.map(|x| x.3),
                "reading": match lat {
                    Some((latency, loss, success, _)) if fresh => json!({
                        "latency": if success { json!(latency) } else { Value::Null },
                        "packetLoss": null,
                        "failureRate": loss,
                        "tcpTimeout": null,
                        "tcpLoss": loss,
                        "forward": null,
                        "reverse": null,
                    }),
                    _ => json!({}),
                },
                "service": service,
                "name": format!("{} → {}", topo.nodes.iter().find(|n| n.id == l.from_node_id).map(|n| n.name.as_str()).unwrap_or(""), external_display_name(l)),
                "via": [],
                "ports": [port_of(&out_groups, from, i), port_of(&in_groups, to, i)],
                "bundle": bundle,
                "rates": false,
                "baseline": baseline,
                "elevated": elevated,
                "measured": fresh,
                "state": link_state,
                "version": 1,
                "standalone": true,
                "pending": probeable && !fresh,
                "needsAddress": false,
                "allowLocalChecks": probeable,
                "flipped": false,
            })
        }));

    let routes_json: Vec<Value> = topo
        .routes
        .iter()
        .map(|r| {
            let entry_id = r
                .link_keys
                .first()
                .and_then(|k| topo.links.iter().find(|l| &l.key == k))
                .map(|l| l.from_node_id);
            let entry = entry_id.map(node_ls_id).unwrap_or_default();
            // One path per fixed ingress of the entry node:
            // [reference link, ...tail]; no references -> [tail].
            let ref_links: Vec<String> = references
                .iter()
                .filter(|x| Some(x.node_id) == entry_id)
                .map(|x| reference_series_id(&x.name, x.node_id))
                .collect();
            let paths: Vec<Vec<String>> = if ref_links.is_empty() {
                vec![r.link_keys.clone()]
            } else {
                ref_links
                    .iter()
                    .map(|head| {
                        std::iter::once(head.clone())
                            .chain(r.link_keys.iter().cloned())
                            .collect()
                    })
                    .collect()
            };
            let links: Vec<String> =
                ref_links.into_iter().chain(r.link_keys.iter().cloned()).collect();
            json!({
                "id": format!("t{}", r.tunnel_id),
                "name": r.name,
                "tone": "mint",
                "entry": entry,
                "tail": r.link_keys,
                "test": false,
                "version": 1,
                "paths": paths,
                "links": links,
                "testReady": false,
            })
        })
        .collect();

    let mut summaries = serde_json::Map::new();
    let mut segment_sums: Vec<f64> = Vec::new();
    let mut total_faults = 0i64;
    for r in &topo.routes {
        let segment_sum = ls_segment_sum(r, &topo.links, latest, now);
        if let Some(v) = segment_sum {
            segment_sums.push(v);
        }
        let probeable_keys: Vec<&String> = r
            .link_keys
            .iter()
            .filter(|k| {
                topo.links
                    .iter()
                    .find(|l| &l.key == *k)
                    .is_none_or(|l| l.is_probeable())
            })
            .collect();
        let faults = probeable_keys
            .iter()
            .filter(|k| matches!(status_by_key.get(k.as_str()), Some(&"warn") | Some(&"bad")))
            .count() as i64;
        total_faults += faults;
        let measured = probeable_keys
            .iter()
            .filter(|k| latest.get(k.as_str()).is_some_and(|x| now - x.3 <= LINK_FRESH_MS))
            .count();
        // estimates[referenceId] = reference latency + segment sum;
        // segments/measured/faults exclude references (original).
        let entry_id = r
            .link_keys
            .first()
            .and_then(|k| topo.links.iter().find(|l| &l.key == k))
            .map(|l| l.from_node_id);
        let mut estimates = serde_json::Map::new();
        if let Some(sum) = segment_sum {
            for x in references.iter().filter(|x| Some(x.node_id) == entry_id) {
                if let Some((lat, _, true, ts)) = x.latest.filter(|x| now - x.3 <= REF_FRESH_MS) {
                    estimates.insert(reference_series_id(&x.name, x.node_id), json!(lat + sum));
                }
            }
        }
        summaries.insert(
            format!("t{}", r.tunnel_id),
            json!({
                "version": 1,
                "delay": null,
                "status": null,
                "source": null,
                "success": null,
                "segmentSum": segment_sum,
                "estimates": estimates,
                "upload": null,
                "faults": faults,
                "measured": measured,
                "segments": probeable_keys.len(),
                "tcpSum": segment_sum,
            }),
        );
    }
    let (mut upload, mut download) = (0.0f64, 0.0f64);
    let mut any_rate = false;
    for n in topo.nodes.iter().filter(|n| !n.external && n.online) {
        let Some(v) = readings.get(&n.id) else { continue };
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
            "online": topo.nodes.iter().filter(|n| !n.external && n.online).count(),
            "total": topo.nodes.iter().filter(|n| !n.external).count(),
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
        let entry_id = route.and_then(|r| {
            r.link_keys
                .first()
                .and_then(|k| topo.links.iter().find(|l| &l.key == k))
                .map(|l| l.from_node_id)
        });
        trends.insert(
            scope,
            json!(ls_trend(samples_1h, ref_samples_1h, rate_samples, &topo.links, route, entry_id, now)),
        );
    }

    // Events: success<->failure transitions in the last hour,
    // derived from the samples themselves (no separate event log).
    let events = {
        let node_name = |id: i64| {
            topo.nodes.iter().find(|n| n.id == id).map(|n| n.name.clone()).unwrap_or_default()
        };
        let mut titles: HashMap<String, String> = HashMap::new();
        for l in &topo.links {
            titles.insert(l.key.clone(), format!("{} → {}", node_name(l.from_node_id), external_display_name(l)));
        }
        for r in references {
            titles.insert(reference_series_id(&r.name, r.node_id), format!("{} → {}", node_name(r.node_id), r.name));
        }
        let mut by_key: HashMap<&str, Vec<&Sample>> = HashMap::new();
        for sample in samples_1h.iter().chain(ref_samples_1h.iter()) {
            if sample.ts >= now - 3_600_000 {
                by_key.entry(&sample.link_key).or_default().push(sample);
            }
        }
        let mut events: Vec<Value> = Vec::new();
        for (key, group) in by_key {
            let Some(title) = titles.get(key) else { continue };
            for pair in group.windows(2) {
                if pair[0].success != pair[1].success {
                    let recovered = pair[1].success;
                    events.push(json!({
                        "type": "link",
                        "id": key,
                        "at": pair[1].ts,
                        "title": title,
                        "text": if recovered { "探测恢复" } else { "探测中断" },
                        "tone": if recovered { "mint" } else { "amber" },
                        "icon": if recovered { "check" } else { "alert" },
                    }));
                }
            }
        }
        events.sort_by_key(|e| std::cmp::Reverse(e["at"].as_i64().unwrap_or(0)));
        events.truncate(100);
        events
    };

    json!({
        "now": now,
        "revision": 1,
        "nodes": nodes_json,
        "links": links_json,
        "routes": routes_json,
        "summaries": summaries,
        "events": events,
        "lastReport": ls_last_report(latest.values().map(|x| x.3).max(), last_sample_round_ms),
        "accessRole": "admin",
        "signedIn": true,
        "trends": trends,
    })
}

/// Reference samples from node_latency_history since `start_ms`,
/// keyed by series id; only (node, point) pairs in `wanted` (empty
/// wanted = all pairs, used by history lookups).
fn load_reference_samples(
    conn: &Connection,
    start_ms: i64,
    wanted: &std::collections::HashSet<(i64, String)>,
) -> Vec<Sample> {
    conn.prepare(
        "SELECT node_id, point_name, latency_ms, loss_pct, ok, checked_at
         FROM node_latency_history WHERE checked_at >= ?1 ORDER BY checked_at ASC",
    )
    .ok()
    .and_then(|mut stmt| {
        stmt.query_map(params![start_ms], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, i64>(4)? != 0,
                r.get::<_, i64>(5)?,
            ))
        })
        .ok()
        .map(|it| {
            it.flatten()
                .filter(|(node_id, name, ..)| {
                    wanted.is_empty() || wanted.contains(&(*node_id, name.clone()))
                })
                .map(|(node_id, name, lat, loss, ok, ts)| Sample {
                    link_key: reference_series_id(&name, node_id),
                    latency_ms: lat,
                    loss_pct: loss,
                    success: ok,
                    ts,
                })
                .collect()
        })
    })
    .unwrap_or_default()
}

/// Configured fixed-ingress references for the entry nodes, with
/// latest reading + 24h baseline from node_latency_history. Empty
/// when the admin configured no latency test points (the default
/// Cloudflare/Google pool is not shown as a 固定入口).
pub(crate) fn load_references(
    state: &AppState,
    conn: &Connection,
    topo: &Topology,
    now: i64,
) -> (Vec<LsReference>, Vec<Sample>) {
    let mut wanted: Vec<(i64, String)> = Vec::new();
    for node_id in entry_node_ids(topo) {
        if let Some(targets) = crate::routes::monitor::configured_latency_targets(state, node_id)
        {
            for t in targets {
                let name = t
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !name.is_empty() && !wanted.contains(&(node_id, name.clone())) {
                    wanted.push((node_id, name));
                }
            }
        }
    }
    if wanted.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let wanted_set: std::collections::HashSet<(i64, String)> = wanted.iter().cloned().collect();
    let samples_24h = load_reference_samples(conn, now - 86_400_000, &wanted_set);
    let mut latest: HashMap<String, (f64, f64, bool, i64)> = HashMap::new();
    let mut baseline_samples: HashMap<String, Vec<f64>> = HashMap::new();
    for s in &samples_24h {
        if s.success {
            baseline_samples
                .entry(s.link_key.clone())
                .or_default()
                .push(s.latency_ms);
        }
        latest.insert(s.link_key.clone(), (s.latency_ms, s.loss_pct, s.success, s.ts));
    }
    let references = wanted
        .into_iter()
        .map(|(node_id, name)| {
            let series = reference_series_id(&name, node_id);
            LsReference {
                baseline: baseline_samples
                    .get(&series)
                    .and_then(|v| baseline_median(v.clone())),
                latest: latest.get(&series).copied(),
                name,
                node_id,
            }
        })
        .collect();
    let samples_1h = samples_24h
        .into_iter()
        .filter(|s| s.ts >= now - 3_600_000 - 90_000)
        .collect();
    (references, samples_1h)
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
    let (references, ref_samples_1h) = load_references(&state, &conn, &topo, now);
    let rate_samples = load_rate_samples(&conn, now - 3_600_000 - 90_000, now);
    // Live host extras (cores/totals/boot) from agent SystemInfo;
    // absent for offline nodes, whose host config still shows the
    // persisted os/arch/cpu/nic/version.
    let gib = |bytes: u64| (bytes as f64 / 1_073_741_824.0 * 10.0).round() / 10.0;
    let mut hosts: HashMap<i64, Value> = HashMap::new();
    for n in &topo.nodes {
        if let Some(info) = state.live_store.get(n.id).await {
            hosts.insert(
                n.id,
                json!({
                    "cores": if info.cpu_cores > 0 { json!(info.cpu_cores) } else { Value::Null },
                    "memoryGiB": if info.mem_total > 0 { json!(gib(info.mem_total)) } else { Value::Null },
                    "diskGiB": if info.disk_total > 0 { json!(gib(info.disk_total)) } else { Value::Null },
                    "ramUsed": if info.mem_total > 0 { json!(gib(info.mem_used)) } else { Value::Null },
                    "diskUsed": if info.disk_total > 0 { json!(gib(info.disk_used)) } else { Value::Null },
                    "boot": if info.uptime > 0 { json!(now - info.uptime as i64 * 1000) } else { Value::Null },
                    "agentVersion": info.agent_version,
                    "nic": if info.nic.trim().is_empty() { Value::Null } else { json!(info.nic.trim()) },
                }),
            );
        }
    }
    (
        StatusCode::OK,
        Json(build_ls_state(
            &topo,
            &latest,
            &baselines,
            &readings,
            &metric_last,
            &hosts,
            &references,
            &samples_1h,
            &ref_samples_1h,
            &rate_samples,
            now,
            q.trend.as_deref(),
            last_link_sample_round(),
        )),
    )
}

/// Samples for an ls history kind/id. Route/summary aggregate the
/// tunnel's link keys; reference reads node_latency_history;
/// host/peer have no link samples.
fn ls_history_samples(
    conn: &Connection,
    topo: &Topology,
    kind: &str,
    id: &str,
    start: i64,
    end: i64,
) -> Vec<Sample> {
    // Reference history lives in node_latency_history; id is the
    // series id (== referenceId == ls link id).
    if kind == "reference" {
        let Some((name, node_id)) = parse_reference_series_id(id) else {
            return Vec::new();
        };
        let wanted: std::collections::HashSet<(i64, String)> =
            [(node_id, name)].into_iter().collect();
        return load_reference_samples(conn, start, &wanted)
            .into_iter()
            .filter(|s| s.ts <= end)
            .collect();
    }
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
    // Only the current measurement version exists; archived-version
    // and carrier ids must at least be well-formed.
    if q.version.as_deref().is_some_and(|v| v != "1") {
        return ls_bad("历史查询参数无效");
    }
    if q.carrier.as_deref().is_some_and(|c| parse_reference_series_id(c).is_none()) {
        return ls_bad("历史查询参数无效");
    }
    let resolution = q.resolution.as_deref().unwrap_or("");
    if !matches!(resolution, "" | "bars" | "samples" | "averages" | "trend") {
        return ls_bad("历史查询参数无效");
    }
    let now = Utc::now().timestamp_millis();
    let end: i64 = q
        .end
        .as_deref()
        .and_then(|v| v.parse().ok())
        .unwrap_or(now)
        .clamp(now - 7 * 86_400_000, now);
    let start = end - minutes * 60_000;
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

    let mut samples = ls_history_samples(&conn, &topo, kind, id, start, end);
    // Route summary with a chosen fixed ingress includes that
    // reference leg, matching summaries.estimates (original path
    // $.estimates."carrier" vs $.segmentSum).
    if kind == "summary" {
        if let Some(carrier) = q.carrier.as_deref() {
            samples.extend(ls_history_samples(&conn, &topo, "reference", carrier, start, end));
            samples.sort_by_key(|x| x.ts);
        }
    }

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
            let day = if kind == "reference" {
                ls_history_samples(&conn, &topo, kind, id, end - 86_400_000, end)
            } else {
                load_samples_since(&conn, end - 86_400_000)
            };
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
        // Summary stats describe the summed series (bucket p50s),
        // not raw per-segment samples; loss is not summed (original
        // returns null loss for summaries).
        let mut values: Vec<f64> = if kind == "summary" || kind == "route" {
            points.iter().filter_map(|p| p["p50"].as_f64()).collect()
        } else {
            samples.iter().filter(|s| s.success).map(|s| s.latency_ms).collect()
        };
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
                    "loss": if losses.is_empty() || kind == "summary" || kind == "route" { Value::Null } else {
                        json!((losses.iter().sum::<f64>() / losses.len() as f64 * 100.0).round() / 100.0)
                    },
                },
            })),
        );
    }

    // samples / trend / default: bare points list [{t, v, at?}].
    if resolution == "trend" && kind == "summary" {
        let route = topo.routes.iter().find(|r| format!("t{}", r.tunnel_id) == id);
        let entry_id = route.and_then(|r| {
            r.link_keys
                .first()
                .and_then(|k| topo.links.iter().find(|l| &l.key == k))
                .map(|l| l.from_node_id)
        });
        // Only currently-configured test points, like ls state.
        let (_, ref_samples) = load_references(&state, &conn, &topo, end);
        let ref_samples: Vec<Sample> =
            ref_samples.into_iter().filter(|s| s.ts <= end).collect();
        return (
            StatusCode::OK,
            Json(json!(ls_trend(&samples, &ref_samples, &load_rate_samples(&conn, end - 3_600_000, end), &topo.links, route, entry_id, end))),
        );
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
                        names.push(external_display_name(l).to_string());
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
                    "label": format!("{} → {}", node_name(l.from_node_id), external_display_name(l)),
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
    fn external_display_name_never_shows_address() {
        let mk = |name: &str, to_node: Option<i64>| TopoLink {
            key: "t1:f1".into(), tunnel_id: 1, from_node_id: 1, to_node_id: to_node,
            to_label: "5.6.7.8:52021".into(), forward_name: name.into(),
            target_host: "5.6.7.8".into(), target_port: 52021, probe: TopoLinkProbe::Tcp,
        };
        assert_eq!(external_display_name(&mk("香港落地", None)), "香港落地");
        assert_eq!(external_display_name(&mk("", None)), "落地");
        // Rule named after its own address still hides the address.
        assert_eq!(external_display_name(&mk("5.6.7.8:52021", None)), "落地");
        // Hop links keep the target node name.
        let mut hop = mk("", Some(2));
        hop.to_label = "relay".into();
        assert_eq!(external_display_name(&hop), "relay");
    }

    #[test]
    fn ls_quota_usage_matches_status_calc() {
        let gib = 1024 * 1024 * 1024;
        // up=2GiB, down=3GiB.
        assert_eq!(ls_quota_usage(100, "up", 2 * gib, 3 * gib), (Some(100.0), Some(2.0), "up"));
        assert_eq!(ls_quota_usage(100, "down", 2 * gib, 3 * gib), (Some(100.0), Some(3.0), "down"));
        assert_eq!(ls_quota_usage(100, "max", 2 * gib, 3 * gib), (Some(100.0), Some(3.0), "max"));
        assert_eq!(ls_quota_usage(100, "", 2 * gib, 3 * gib), (Some(100.0), Some(5.0), "both"));
        assert_eq!(ls_quota_usage(100, "sum", 2 * gib, 3 * gib), (Some(100.0), Some(5.0), "both"));
        // Unset quota: nulls, direction still mapped.
        assert_eq!(ls_quota_usage(0, "max", 2 * gib, 3 * gib), (None, None, "max"));
    }

    #[test]
    fn ls_state_shape() {
        let topo = Topology {
            nodes: vec![
                TopoNode { id: 1, name: "entry".into(), region: "广州".into(), country_code: String::new(), online: true,
                    host_os: "Debian 13".into(), host_kernel: "6.12.0".into(), host_arch: "x86_64".into(),
                    host_cpu_name: "AMD EPYC".into(), interface_name: "eth0".into(), version: "4.0.1".into(),
                    quota_gib: Some(1000.0), used_gib: Some(250.5), direction: "max", reset_day: Some(15),
                    external: false, probe_port: 0 },
                TopoNode { id: 2, name: "relay".into(), region: "香港".into(), country_code: "HK".into(), online: false,
                    host_os: String::new(), host_kernel: String::new(), host_arch: String::new(),
                    host_cpu_name: String::new(), interface_name: String::new(), version: String::new(),
                    quota_gib: None, used_gib: None, direction: "both", reset_day: None,
                    external: false, probe_port: 0 },
            ],
            links: vec![
                TopoLink { key: "t1:0".into(), tunnel_id: 1, from_node_id: 1, to_node_id: Some(2), to_label: "relay".into(), forward_name: String::new(), target_host: "1.2.3.4".into(), target_port: 443, probe: TopoLinkProbe::Tcp },
                TopoLink { key: "t1:f9".into(), tunnel_id: 1, from_node_id: 2, to_node_id: None, to_label: "5.6.7.8:52021".into(), forward_name: "香港落地".into(), target_host: "5.6.7.8".into(), target_port: 52021, probe: TopoLinkProbe::Tcp },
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
        let hosts: HashMap<i64, Value> = [(
            1,
            json!({ "cores": 2, "memoryGiB": 7.8, "diskGiB": 79.0,
                    "ramUsed": 1.5, "diskUsed": 9.0, "boot": 100, "agentVersion": "4.0.1" }),
        )]
        .into_iter()
        .collect();
        let samples_1h = vec![
            Sample { link_key: "t1:0".into(), latency_ms: 20.0, loss_pct: 0.0, success: true, ts: 500 },
            Sample { link_key: "t1:0".into(), latency_ms: 0.0, loss_pct: 100.0, success: false, ts: 800 },
            Sample { link_key: "t1:0".into(), latency_ms: 20.0, loss_pct: 0.0, success: true, ts: 1000 },
        ];
        let rate_samples = vec![RateSample { node_id: 1, up_mbps: 2.0, down_mbps: 3.0, ts: 1900 }];
        let references = vec![LsReference {
            name: "广东电信".into(),
            node_id: 1,
            latest: Some((12.0, 0.0, true, 1900)),
            baseline: None,
        }];
        let state = build_ls_state(
            &topo,
            &latest,
            &baselines,
            &readings,
            &metric_last,
            &hosts,
            &references,
            &samples_1h,
            &[],
            &rate_samples,
            2000,
            Some("all"),
            Some(1800),
        );
        assert_eq!(state["accessRole"], "admin");
        assert_eq!(state["signedIn"], true);
        assert_eq!(state["revision"], 1);
        assert_eq!(state["nodes"].as_array().unwrap().len(), 4); // + ext + reference pseudo nodes
        assert_eq!(state["nodes"][0]["id"], "n1");
        assert_eq!(state["nodes"][0]["col"], 1); // shifted by reference col
        assert_eq!(state["nodes"][1]["state"], "offline");
        // Place-name region keeps its text but still carries the flag code.
        assert_eq!(state["nodes"][0]["countryCode"], "");
        assert_eq!(state["nodes"][1]["place"], "香港");
        assert_eq!(state["nodes"][1]["countryCode"], "HK");
        assert_eq!(state["nodes"][2]["countryCode"], "");
        assert_eq!(state["nodes"][2]["kind"], "peer");
        assert_eq!(state["nodes"][2]["col"], 3);
        // Reference link first, then segments.
        assert_eq!(state["links"][0]["id"], "ref-广东电信-n1");
        assert_eq!(state["links"][0]["referenceId"], "ref-广东电信-n1");
        assert_eq!(state["links"][0]["from"], "ref-广东电信");
        assert_eq!(state["links"][0]["to"], "n1");
        assert_eq!(state["links"][0]["observer"], "n1");
        assert_eq!(state["links"][0]["reading"]["latency"], 12.0);
        assert_eq!(state["links"][1]["from"], "n1");
        assert_eq!(state["links"][1]["to"], "n2");
        assert_eq!(state["links"][1]["reading"]["latency"], 20.0);
        assert_eq!(state["links"][1]["state"], "normal");
        assert_eq!(state["links"][2]["to"], "ext-t1:f9");
        // Named landing: forward name is the title; the IP:port is
        // never exposed, place stays the generic caption.
        assert_eq!(state["nodes"][2]["name"], "香港落地");
        assert_eq!(state["nodes"][2]["place"], "外部目标");
        assert!(!state.to_string().contains("5.6.7.8"));
        // Quota from node settings; unset quota stays null.
        assert_eq!(state["nodes"][0]["quotaGiB"], 1000.0);
        assert_eq!(state["nodes"][0]["usedGiB"], 250.5);
        assert_eq!(state["nodes"][0]["remaining"], 749.5);
        assert_eq!(state["nodes"][0]["direction"], "max");
        assert_eq!(state["nodes"][0]["resetDay"], 15);
        assert!(state["nodes"][1]["quotaGiB"].is_null());
        assert!(state["nodes"][1]["usedGiB"].is_null());
        assert!(state["nodes"][1]["remaining"].is_null());
        // Reference pseudo node + entry references[] + estimates.
        assert_eq!(state["nodes"][3]["kind"], "reference");
        assert_eq!(state["nodes"][3]["col"], 0);
        assert_eq!(state["nodes"][3]["countryCode"], "CN");
        assert_eq!(state["nodes"][3]["provider"], "电信");
        assert_eq!(state["nodes"][0]["references"][0]["region"], "广东");
        assert_eq!(state["nodes"][0]["references"][0]["provider"], "电信");
        assert_eq!(state["routes"][0]["paths"][0][0], "ref-广东电信-n1");
        assert_eq!(state["routes"][0]["links"][0], "ref-广东电信-n1");
        assert_eq!(state["summaries"]["t1"]["estimates"]["ref-广东电信-n1"], 62.0);
        assert_eq!(state["summaries"]["t1"]["segments"], 2);
        // Host config filled from node fields + live extras.
        assert_eq!(state["nodes"][0]["host"]["os"], "Debian 13 6.12.0");
        assert_eq!(state["nodes"][0]["host"]["processor"], "AMD EPYC");
        assert_eq!(state["nodes"][0]["host"]["cores"], 2);
        assert_eq!(state["nodes"][0]["host"]["arch"], "x86_64");
        assert_eq!(state["nodes"][0]["host"]["nic"], "eth0");
        assert_eq!(state["nodes"][0]["host"]["version"], "4.0.1");
        assert_eq!(state["nodes"][0]["host"]["memoryGiB"], 7.8);
        assert_eq!(state["nodes"][0]["host"]["boot"], 100);
        assert_eq!(state["nodes"][0]["reading"]["ramUsed"], 1.5);
        assert!(state["nodes"][1]["host"]["os"].is_null());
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
        // Events derive from success/failure transitions.
        let events = state["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["text"], "探测恢复");
        assert_eq!(events[1]["text"], "探测中断");
        assert_eq!(events[0]["id"], "t1:0");
        // All-scope trend carries real host rates.
        let trend = state["trends"]["all"].as_array().unwrap();
        assert!(trend.iter().any(|p| p["v"]["upload"] == 2.0 && p["v"]["download"] == 3.0));
        // No landing address / proxy fields leak into ls state.
        assert!(!state.to_string().contains("testProxy"));
        assert_eq!(state["nodes"][0]["unlimited"], false);
    }

    #[test]
    fn ls_stale_latest_not_measured() {
        let topo = Topology {
            nodes: vec![TopoNode { id: 1, name: "entry".into(), region: String::new(), country_code: String::new(), online: false,
                host_os: String::new(), host_kernel: String::new(), host_arch: String::new(),
                host_cpu_name: String::new(), interface_name: String::new(), version: String::new(),
                quota_gib: None, used_gib: None, direction: "both", reset_day: None,
                external: false, probe_port: 0 }],
            links: vec![TopoLink { key: "t1:f1".into(), tunnel_id: 1, from_node_id: 1, to_node_id: None,
                to_label: "5.6.7.8:443".into(), forward_name: String::new(), target_host: "5.6.7.8".into(), target_port: 443, probe: TopoLinkProbe::Tcp }],
            routes: vec![TopoRoute { tunnel_id: 1, name: "r".into(), link_keys: vec!["t1:f1".into()], forwards: vec![] }],
        };
        let mut latest = HashMap::new();
        latest.insert("t1:f1".to_string(), (30.0, 0.0, true, 1000));
        let readings: HashMap<i64, Value> = [(1, json!({ "cpu": 1.0, "up": 9.0, "down": 9.0, "uptime": 5 }))].into_iter().collect();
        let state = build_ls_state(&topo, &latest, &HashMap::new(), &readings, &HashMap::new(),
            &HashMap::new(), &[], &[], &[], &[], 1000 + LINK_FRESH_MS + 1, Some("all"), None);
        assert_eq!(state["links"][0]["measured"], false);
        assert_eq!(state["links"][0]["state"], "unmeasured");
        assert!(state["links"][0]["reading"].as_object().unwrap().is_empty());
        assert!(state["summaries"]["t1"]["segmentSum"].is_null());
        assert_eq!(state["summaries"]["t1"]["measured"], 0);
        // Offline node: no stale reading, no rate contribution.
        assert!(state["nodes"][0]["reading"].as_object().unwrap().is_empty());
        assert!(state["summaries"]["all"]["upload"].is_null());
    }

    #[test]
    fn bucketize_finals_are_alternatives() {
        let samples = vec![
            Sample { link_key: "t1:0".into(), latency_ms: 10.0, loss_pct: 0.0, success: true, ts: 1000 },
            Sample { link_key: "t1:f1".into(), latency_ms: 30.0, loss_pct: 0.0, success: true, ts: 1000 },
            Sample { link_key: "t1:f2".into(), latency_ms: 50.0, loss_pct: 0.0, success: true, ts: 1000 },
        ];
        let bars = bucketize(&samples, 0, 60_000, 60_000);
        assert_eq!(bars[0]["p50"], 40.0); // hop 10 + best final 30
        assert_eq!(bars[0]["max"], 40.0);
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
    fn reference_name_helpers() {
        assert_eq!(split_reference_name("广东电信"), ("广东".into(), "电信".into()));
        assert_eq!(split_reference_name("上海联通"), ("上海".into(), "联通".into()));
        assert_eq!(split_reference_name("Cloudflare"), ("Cloudflare".into(), String::new()));
        assert_eq!(reference_country_code("广东电信"), "CN");
        assert_eq!(reference_country_code("北京移动"), "CN");
        assert_eq!(reference_country_code("Cloudflare"), "");
        assert_eq!(
            parse_reference_series_id("ref-广东电信-n12"),
            Some(("广东电信".into(), 12))
        );
        assert_eq!(
            parse_reference_series_id(&reference_series_id("a-nb", 3)),
            Some(("a-nb".into(), 3))
        );
        assert_eq!(parse_reference_series_id("t1:0"), None);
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

    #[test]
    fn derive_topology_fixes_and_external_entry() {
        let (pool, _) = crate::db::init_memory_pool("test-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();
        // Node 1: external entry (probe_port = 12345)
        // Node 2: agent relay (KFC)
        // Node 3: agent exit (Yunyou, SS2022 on 32028 + Hy2 UDP on 4433)
        // Node 4: external entry without probe_port (static)
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, server_ip_v4, port, created_time, status, forward_mode, probe_port, region)
             VALUES (1, 'po0-entry', 's1', '198.51.100.1', '198.51.100.1', '1-65535', ?1, 0, 'external', 12345, 'CN')",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, server_ip_v4, port, created_time, status, forward_mode, probe_port, region)
             VALUES (2, 'KFC-JP', 's2', '198.51.100.2', '198.51.100.2', '1-65535', ?1, 1, 'agent', 0, 'JP')",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, server_ip_v4, port, created_time, status, forward_mode, probe_port, region)
             VALUES (3, 'Yunyou-JP', 's3', '198.51.100.3', '198.51.100.3', '1-65535', ?1, 1, 'agent', 0, 'JP')",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, server_ip_v4, port, created_time, status, forward_mode, probe_port, region)
             VALUES (4, 'po0-static', 's4', '198.51.100.4', '198.51.100.4', '1-65535', ?1, 0, 'external', 0, 'HK')",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO node_kernel (id, node_id, kernel_type, status, created_time, updated_time)
             VALUES (1, 3, 'singbox', 'running', ?1, ?1)",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO node_inbound (id, node_id, kernel_id, name, protocol, listen, port, enabled, created_time, updated_time)
             VALUES (10, 3, 1, 'ss-jp', 'shadowsocks', '::', 32028, 1, ?1, ?1),
                    (11, 3, 1, 'hy2-jp', 'hysteria2', '::', 4433, 1, ?1, ?1)",
            params![now],
        ).unwrap();
        // Tunnel 1: po0-entry(ext,12345) -> KFC-JP(agent) -> Yunyou-JP(agent), with forward_port 20001 on KFC, 20002 on Yunyou
        conn.execute(
            "INSERT INTO tunnel (id, name, type, created_time, updated_time, status)
             VALUES (1, 'po0-kfc-yunyou', 2, ?1, ?1, 1)",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO chain_tunnel (tunnel_id, chain_type, node_id, inx)
             VALUES (1, '1', 1, 0), (1, '2', 2, 1), (1, '3', 3, 0)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status)
             VALUES (100, 1, 'admin', 'relay-ss', 1, '127.0.0.1:32028', ?1, ?1, 1)",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
             VALUES (100, 1, 12345, 0, '198.51.100.2:20001'),
                    (100, 2, 20001, 1, '198.51.100.3:20002'),
                    (100, 3, 20002, 2, '')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO node_inbound_relay (inbound_id, forward_id, name, share_host, managed, created_time)
             VALUES (10, 100, 'ss-via-po0', '', 1, ?1)",
            params![now],
        ).unwrap();
        // Tunnel 2: single-hop KFC-JP with forwards to Yunyou SS2022 (TCP) and Yunyou Hy2 (UDP)
        conn.execute(
            "INSERT INTO tunnel (id, name, type, created_time, updated_time, status)
             VALUES (2, 'kfc-direct', 1, ?1, ?1, 1)",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO chain_tunnel (tunnel_id, chain_type, node_id, inx) VALUES (2, '1', 2, 0)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status)
             VALUES (101, 1, 'admin', 'KFC-JP', 2, '198.51.100.3:32028', ?1, ?1, 1),
                    (102, 1, 'admin', 'hy2-fwd', 2, '198.51.100.3:4433', ?1, ?1, 1)",
            params![now],
        ).unwrap();
        // Tunnel 3: po0-static(ext,0) -> Yunyou-JP(agent)
        conn.execute(
            "INSERT INTO tunnel (id, name, type, created_time, updated_time, status)
             VALUES (3, 'static-entry', 2, ?1, ?1, 1)",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO chain_tunnel (tunnel_id, chain_type, node_id, inx)
             VALUES (3, '1', 4, 0), (3, '3', 3, 0)",
            [],
        ).unwrap();

        let topo = derive_topology(&conn, &[2, 3]);
        // Tunnel 1 links:
        // - t1:0: po0(ext) -> KFC(agent), ReverseTcp targeting 198.51.100.1:12345 observed by node 2
        // - t1:1: KFC(agent) -> Yunyou(agent), Tcp targeting forward_port 20002 (NOT hardcoded 443!)
        // - NO self-loop t1:f100 because relay terminates locally on node 3!
        let l10 = topo.links.iter().find(|l| l.key == "t1:0").unwrap();
        assert_eq!(l10.probe, TopoLinkProbe::ReverseTcp);
        assert_eq!(l10.observer_node_id(), Some(2));
        assert_eq!(l10.target_host, "198.51.100.1");
        assert_eq!(l10.target_port, 12345);

        let l11 = topo.links.iter().find(|l| l.key == "t1:1").unwrap();
        assert_eq!(l11.probe, TopoLinkProbe::Tcp);
        assert_eq!(l11.observer_node_id(), Some(2));
        assert_eq!(l11.target_port, 20002);
        assert!(topo.links.iter().all(|l| l.key != "t1:f100"));

        // Tunnel 2 forwards resolve to managed node 3 instead of external pseudo nodes!
        let l2ss = topo.links.iter().find(|l| l.key == "t2:f101").unwrap();
        assert_eq!(l2ss.to_node_id, Some(3));
        assert_eq!(l2ss.to_label, "Yunyou-JP");
        assert_eq!(l2ss.probe, TopoLinkProbe::Tcp);

        let l2hy2 = topo.links.iter().find(|l| l.key == "t2:f102").unwrap();
        assert_eq!(l2hy2.to_node_id, Some(3));
        assert_eq!(l2hy2.probe, TopoLinkProbe::Udp);
        assert_eq!(l2hy2.observer_node_id(), None);

        // Tunnel 3 static external entry
        let l30 = topo.links.iter().find(|l| l.key == "t3:0").unwrap();
        assert_eq!(l30.probe, TopoLinkProbe::Static);
        assert_eq!(l30.observer_node_id(), None);

        // Build Linkscope state and verify ingress rendering & agent totals
        let mut latest = HashMap::new();
        latest.insert("t1:0".into(), (12.0, 0.0, true, 1000));
        latest.insert("t1:1".into(), (1.5, 0.0, true, 1000));
        latest.insert("t2:f101".into(), (1.5, 0.0, true, 1000));
        let ls = build_ls_state(
            &topo, &latest, &HashMap::new(), &HashMap::new(), &HashMap::new(),
            &HashMap::new(), &[], &[], &[], &[], 2000, Some("all"), Some(1500),
        );
        // Agent totals exclude external entries (only nodes 2 & 3 count)
        assert_eq!(ls["summaries"]["all"]["total"], 2);
        assert_eq!(ls["summaries"]["all"]["online"], 2);
        assert_eq!(ls["summaries"]["all"]["faults"], 0);
        assert_eq!(ls["summaries"]["t1"]["segmentSum"], 13.5);
        assert_eq!(ls["summaries"]["t2"]["segmentSum"], 1.5);
        let n1 = ls["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "n1").unwrap();
        assert_eq!(n1["kind"], "ingress");
        assert_eq!(n1["state"], "ingress");
        assert!(n1.get("host").is_none());
        let e_udp = ls["links"].as_array().unwrap().iter().find(|l| l["id"] == "t2:f102").unwrap();
        assert_eq!(e_udp["state"], "udp");
        assert_eq!(e_udp["measured"], false);
        let e_static = ls["links"].as_array().unwrap().iter().find(|l| l["id"] == "t3:0").unwrap();
        assert_eq!(e_static["state"], "static");
        assert_eq!(e_static["measured"], false);
    }
}
