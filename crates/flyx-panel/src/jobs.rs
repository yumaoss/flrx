use crate::db::get_config_value;
use crate::kernel::render::{
    reconcile_subscription_access, sanitize_kernel_last_error, sync_node_kernel,
    sync_node_port_mux,
};
use crate::nft_sync::{
    capped_counter_delta, enforce_user_forward_quota, ingest_nft_counters, sat_add_sql,
    sync_node_nft_forwards, MAX_TELEMETRY_SAMPLES,
};
use crate::routes::monitor::{probe_node_latency_points, run_service_check};
use crate::routes::subscription::{refresh_remote_source_by_id, refresh_template_by_id};
use crate::state::{ActiveIdGuard, AppState};
use chrono::{Datelike, NaiveDate, Offset, Utc};
use flyx_common::netsec::is_forbidden_ssrf_ip;
use flyx_common::protocol::{KernelStatus, NftForwardCollectResponse};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{watch, Mutex, Semaphore};
use tokio::time::{interval, Duration};
use tracing::warn;

pub fn register_ws_hooks(state: AppState) {
    let online_state = state.clone();
    let on_online = Arc::new(move |node_id: i64| {
        let st = online_state.clone();
        tokio::spawn(async move {
            let sync_guard = ActiveIdGuard::try_acquire(st.syncing_nodes.clone(), node_id);
            if sync_guard.is_some() {
                if let Err(err) = sync_node_nft_forwards(&st, node_id).await {
                    warn!(node_id, %err, "auto-sync nft forwards on node online failed");
                }
                let kernel_ids: Vec<i64> = st
                    .db
                    .get()
                    .ok()
                    .and_then(|c| {
                        c.prepare("SELECT id FROM node_kernel WHERE node_id = ?1")
                            .ok()
                            .and_then(|mut s| {
                                s.query_map(params![node_id], |r| r.get(0))
                                    .ok()
                                    .map(|it| it.flatten().collect())
                            })
                    })
                    .unwrap_or_default();
                for kid in kernel_ids {
                    if let Err(err) = sync_node_kernel(&st, kid).await {
                        warn!(node_id, kernel_id = kid, %err, "auto-sync kernel on online failed");
                    }
                }
                if let Err(err) = sync_node_port_mux(&st, node_id).await {
                    warn!(node_id, %err, "auto-sync port mux on online failed");
                }
                if let Err(err) =
                    crate::routes::firewall::sync_node_firewall_if_confirmed(&st, node_id).await
                {
                    warn!(node_id, %err, "auto-sync host firewall on online failed");
                }
            }
            drop(sync_guard);
            // Replay unblock requests queued while the node was offline
            // (offline resume/reset). The plan sync above cannot clear
            // them because the agent deliberately preserves quota blocks
            // across plan applies.
            if let Err(err) = crate::nft_sync::drain_pending_forward_unblocks(&st, node_id).await {
                warn!(node_id, %err, "replaying pending forward port unblocks failed");
            }
        });
    });

    let tele_state = state.clone();
    let on_telemetry = Arc::new(
        move |node_id: i64,
              session_secret: String,
              nft_opt: Option<NftForwardCollectResponse>,
              kernel_opt: Option<KernelStatus>| {
            if let Some(nft) = nft_opt {
                ingest_nft_counters(&tele_state, node_id, &session_secret, &nft);
            }
            if let Some(ks) = kernel_opt {
                // Event-triggered access reconcile: a telemetry frame
                // that billed traffic or set an IP suspension may have
                // crossed a quota / ban threshold. Revoking on the
                // frame (throttled + single-flight) cuts the ban
                // latency from up to a minute (60s tick) to roughly
                // the agent telemetry interval plus one kernel sync.
                let (access_may_change, affected_users) =
                    ingest_kernel_status(&tele_state, node_id, &ks);
                if access_may_change {
                    spawn_reconcile_subscription_access(&tele_state, false);
                }
                if !affected_users.is_empty() {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        for uid in affected_users {
                            let st = tele_state.clone();
                            handle.spawn(async move {
                                enforce_user_forward_quota(&st, uid).await;
                            });
                        }
                    }
                }
            }
        },
    );

    state.ws.set_hooks(on_online, on_telemetry);
}

fn parse_id_list(csv: &str) -> Vec<i64> {
    csv.split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .filter(|&id| id > 0)
        .collect()
}

/// One subscription/node-group selector, mirroring `collect_subscription_nodes`:
/// an inbound is selected when `source_all` is set, its id is listed in
/// `inbound_ids`, or its (non-zero) `source_id` is listed in `source_ids`.
#[derive(Clone)]
struct NodeInboundMeta {
    id: i64,
    source_id: i64,
    protocol: String,
    name: String,
    region: String,
}

struct InboundSelector {
    source_all: bool,
    inbound_ids: HashSet<i64>,
    source_ids: HashSet<i64>,
}

impl InboundSelector {
    fn new(source_all: bool, inbound_ids_csv: &str, source_ids_csv: &str) -> Self {
        Self {
            source_all,
            inbound_ids: parse_id_list(inbound_ids_csv).into_iter().collect(),
            source_ids: parse_id_list(source_ids_csv).into_iter().collect(),
        }
    }

    fn matches_inbound(&self, inbound: &NodeInboundMeta) -> bool {
        if self.source_all {
            return true;
        }
        self.inbound_ids.contains(&inbound.id)
            || (inbound.source_id != 0 && self.source_ids.contains(&inbound.source_id))
    }

    /// `node_inbounds` holds metadata for the reporting node's enabled
    /// inbounds.
    fn matches_node(&self, node_inbounds: &[NodeInboundMeta]) -> bool {
        if self.source_all {
            return !node_inbounds.is_empty();
        }
        node_inbounds.iter().any(|ib| self.matches_inbound(ib))
    }
}

/// Whether `subscription_id` can legitimately be served by `node_id`, i.e.
/// the subscription's selector (its node groups when `group_ids` is set,
/// otherwise its own selector — same precedence as subscription rendering)
/// and metadata filters (regions/protocols/include/exclude, matching the
/// render-time option pipeline) select at least one enabled inbound on
/// that node. A node must only be able to report user traffic / online IPs
/// for subscriptions it serves; anything else is cross-tenant tampering
/// and is ignored by the caller. Invalid stored options fail closed.
fn subscription_served_by_node(
    conn: &Connection,
    subscription_id: i64,
    node_inbounds: &[NodeInboundMeta],
) -> bool {
    if node_inbounds.is_empty() {
        return false;
    }
    let row: Option<(i32, String, String, String, String)> = conn
        .query_row(
            "SELECT source_all, inbound_ids, source_ids, group_ids, options
             FROM subscription WHERE id = ?1",
            params![subscription_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((source_all, inbound_ids, source_ids, group_ids, options)) = row else {
        return false;
    };
    let Ok(sub_opts) = crate::kernel::subscription::parse_validated_options(&options) else {
        return false;
    };
    let sub_allows = |ib: &NodeInboundMeta| {
        crate::kernel::subscription::options_allow_node_meta(
            &sub_opts,
            &ib.region,
            &ib.name,
            &ib.protocol,
        )
    };

    let group_ids = parse_id_list(&group_ids);
    if group_ids.is_empty() {
        return InboundSelector::new(source_all != 0, &inbound_ids, &source_ids)
            .matches_node(node_inbounds)
            && node_inbounds.iter().any(|ib| {
                InboundSelector::new(source_all != 0, &inbound_ids, &source_ids)
                    .matches_inbound(ib)
                    && sub_allows(ib)
            });
    }
    group_ids.iter().any(|gid| {
        let group: Option<(i32, String, String, String)> = conn
            .query_row(
                "SELECT source_all, inbound_ids, source_ids, options FROM node_group WHERE id = ?1",
                params![gid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((g_all, g_ibs, g_srcs, g_options)) = group else {
            return false;
        };
        let Ok(group_opts) = crate::kernel::subscription::parse_validated_options(&g_options)
        else {
            return false;
        };
        let selector = InboundSelector::new(g_all != 0, &g_ibs, &g_srcs);
        node_inbounds.iter().any(|ib| {
            selector.matches_inbound(ib)
                && sub_allows(ib)
                && crate::kernel::subscription::options_allow_node_meta(
                    &group_opts,
                    &ib.region,
                    &ib.name,
                    &ib.protocol,
                )
        })
    })
}

fn normalize_reported_ip(raw: &str) -> Option<String> {
    raw.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// Returns true when the frame may have changed subscription access
/// (billed user traffic or set an IP suspension), so the caller can
/// reconcile immediately instead of waiting for the periodic tick.
/// Panel-side re-validation of agent-reported deprecation warnings:
/// agent output is node-controlled, so cap count/field lengths,
/// strip control characters and URLs, and dedupe by feature before
/// anything lands in the DB or a notification.
fn sanitize_deprecation_warnings(
    warnings: &[flyx_common::protocol::DeprecationWarning],
) -> String {
    fn clean(raw: &str, cap: usize) -> String {
        raw.chars()
            .map(|c| {
                if c.is_control()
                    || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
                {
                    ' '
                } else {
                    c
                }
            })
            .collect::<String>()
            .split_whitespace()
            .filter(|t| !t.contains("://"))
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(cap)
            .collect()
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<serde_json::Value> = Vec::new();
    for w in warnings.iter().take(20) {
        let feature = clean(&w.feature, 120);
        if feature.is_empty() || !seen.insert(feature.to_ascii_lowercase()) {
            continue;
        }
        out.push(json!({
            "feature": feature,
            "deprecatedIn": clean(&w.deprecated_in, 32),
            "removedIn": clean(&w.removed_in, 32),
            "message": clean(&w.message, 300),
        }));
    }
    if out.is_empty() {
        String::new()
    } else {
        serde_json::Value::Array(out).to_string()
    }
}

/// Measured binary version from telemetry: a version-shaped token
/// or the honest "unknown"; anything else is dropped to "" (old
/// agent / malformed report), never stored verbatim.
fn sanitize_binary_version(raw: &str) -> String {
    let v = raw.trim();
    if v == "unknown" {
        return v.to_string();
    }
    if v.len() <= 64
        && crate::kernel::compat::parse_kernel_version(v).is_some()
    {
        v.trim_start_matches('v').to_string()
    } else {
        String::new()
    }
}

fn ingest_kernel_status(
    state: &AppState,
    node_id: i64,
    ks: &KernelStatus,
) -> (bool, HashSet<i64>) {
    // M15: bound array sizes before touching the DB. A 4 MiB frame could
    // otherwise carry tens of thousands of samples / arbitrary keys.
    if ks.kernels.len() > 64
        || ks.counters.len() > MAX_TELEMETRY_SAMPLES
        || ks.users.len() > MAX_TELEMETRY_SAMPLES
        || ks.user_ips.len() > MAX_TELEMETRY_SAMPLES
        || ks.epoch.len() > 64
        || ks.listen_ports.as_ref().is_some_and(|p| p.len() > 1024)
    {
        warn!(
            node_id,
            kernels = ks.kernels.len(),
            counters = ks.counters.len(),
            users = ks.users.len(),
            user_ips = ks.user_ips.len(),
            "dropping oversized kernel status telemetry"
        );
        return (false, HashSet::new());
    }
    if !ks.stats_error.is_empty() {
        // Metering degradation (e.g. official sing-box without
        // with_v2ray_api, stats API unreachable): traffic limits
        // will not advance for this node until it clears.
        warn!(node_id, stats_error = %sanitize_kernel_last_error(&ks.stats_error), "kernel stats collection degraded");
    }
    let Ok(mut conn) = state.db.get() else {
        return (false, HashSet::new());
    };
    // M3: one Immediate transaction for the whole ingest. Previously each
    // statement autocommitted, so concurrent telemetry frames could read
    // the same baseline and double-bill, and a mid-way failure advanced
    // baselines without billing.
    match ingest_kernel_status_tx(&mut conn, node_id, ks) {
        Ok(result) => result,
        Err(err) => {
            warn!(node_id, %err, "kernel status ingest rolled back");
            (false, HashSet::new())
        }
    }
}

fn ingest_kernel_status_tx(
    conn: &mut Connection,
    node_id: i64,
    ks: &KernelStatus,
) -> rusqlite::Result<(bool, HashSet<i64>)> {
    let mut access_may_change = false;
    let mut affected_users: HashSet<i64> = HashSet::new();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let now = Utc::now().timestamp_millis();

    for k in &ks.kernels {
        // Whitelist kernel types and cap agent-controlled strings (M15):
        // arbitrary type/version/error values must not land in the DB.
        if !matches!(k.r#type.as_str(), "xray" | "singbox" | "snell" | "mieru")
            || k.version.len() > 64
            || k.config_hash.len() > 128
        {
            continue;
        }
        let error = sanitize_kernel_last_error(&k.error);
        let status = if !k.enabled {
            "stopped"
        } else if k.running {
            "running"
        } else if !error.is_empty() {
            "error"
        } else {
            "stopped"
        };
        let binary_version = sanitize_binary_version(&k.binary_version);
        let deprecation_warnings = sanitize_deprecation_warnings(&k.deprecation_warnings);
        tx.execute(
            // applied_hash advances from telemetry only for a
            // kernel actually running (or stopped on request):
            // an enabled-but-dead report must not mark the
            // config applied. Measured version / deprecation
            // warnings only overwrite when the agent actually
            // reported them (empty = old agent, keep last known).
            "UPDATE node_kernel SET status = ?1, installed_version = CASE WHEN ?2 != '' THEN ?2 ELSE installed_version END, applied_hash = CASE WHEN ?3 != '' AND (?8 = 0 OR ?9 = 1) THEN ?3 ELSE applied_hash END, last_error = ?4, updated_time = ?5, binary_version = CASE WHEN ?10 != '' THEN ?10 ELSE binary_version END, deprecation_warnings = CASE WHEN ?11 != '' OR ?12 = 1 THEN ?11 ELSE deprecation_warnings END WHERE node_id = ?6 AND kernel_type = ?7",
            params![status, k.version, k.config_hash, error, now, node_id, k.r#type, k.enabled as i32, k.running as i32, binary_version, deprecation_warnings, (!k.binary_version.is_empty()) as i32],
        )?;
    }

    if let Some(ports) = &ks.listen_ports {
        let normalized: std::collections::BTreeSet<u16> = ports
            .iter()
            .copied()
            .filter(|p| *p > 0)
            .collect();
        let csv = normalized
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let current: Option<String> = tx
            .query_row(
                "SELECT COALESCE(listen_ports, '') FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()?;
        if current.as_deref() != Some(csv.as_str()) {
            tx.execute(
                "UPDATE node SET listen_ports = ?1 WHERE id = ?2",
                params![csv, node_id],
            )?;
        }
    }

    if let Some(mux) = &ks.mux {
        let error = sanitize_kernel_last_error(&mux.error);
        let st = if !mux.enabled {
            "stopped"
        } else if mux.running {
            "running"
        } else if !error.is_empty() {
            "error"
        } else {
            "stopped"
        };
        tx.execute(
            "UPDATE node_port_mux SET status = ?1, last_error = ?2, updated_time = ?3 WHERE node_id = ?4",
            params![st, error, now, node_id],
        )?;
    }

    // M2: dedupe counters by (inbound, proto, dir), keeping the maximum.
    let mut counters: HashMap<(i64, &str, &str), i64> = HashMap::new();
    for c in &ks.counters {
        if c.inbound_id <= 0
            || c.bytes < 0
            || !matches!(c.proto.as_str(), "tcp" | "udp")
            || !matches!(c.dir.as_str(), "in" | "out")
        {
            continue;
        }
        let key = (c.inbound_id, c.proto.as_str(), c.dir.as_str());
        let entry = counters.entry(key).or_insert(c.bytes);
        *entry = (*entry).max(c.bytes);
    }
    for ((inbound_id, proto, dir), bytes) in counters {
        // Only accept samples for inbounds this node owns; otherwise a
        // node could poison another node's counter baseline (H2).
        let owned_by_node: bool = tx
            .query_row(
                "SELECT COUNT(*) FROM node_inbound WHERE id = ?1 AND node_id = ?2",
                params![inbound_id, node_id],
                |r| r.get::<_, i64>(0),
            )?
            > 0;
        if !owned_by_node {
            continue;
        }
        let prev: Option<(i64, String, i64)> = tx
            .query_row(
                "SELECT bytes, epoch, updated_time FROM node_inbound_counter WHERE inbound_id = ?1 AND protocol = ?2 AND direction = ?3",
                params![inbound_id, proto, dir],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let delta = capped_counter_delta(
            bytes,
            prev.as_ref().map(|(b, e, t)| (*b, e.as_str(), *t)),
            &ks.epoch,
            now,
            "kernel-counter",
        );

        tx.execute(
            "INSERT INTO node_inbound_counter (inbound_id, protocol, direction, epoch, bytes, updated_time)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(inbound_id, protocol, direction) DO UPDATE SET epoch = excluded.epoch, bytes = excluded.bytes, updated_time = excluded.updated_time",
            params![inbound_id, proto, dir, ks.epoch, bytes, now],
        )?;

        if delta > 0 {
            let col = if dir == "in" { "upload_bytes" } else { "download_bytes" };
            tx.execute(
                &format!(
                    "UPDATE node_inbound SET {} WHERE id = ?2 AND node_id = ?3",
                    sat_add_sql(col, "?1")
                ),
                params![delta, inbound_id, node_id],
            )?;
        }
    }

    // Enabled inbounds on the reporting node, used to attribute user
    // counters / online IPs to subscriptions this node actually serves.
    let node_inbounds: Vec<NodeInboundMeta> = if ks.users.is_empty() && ks.user_ips.is_empty() {
        Vec::new()
    } else {
        let mut stmt = tx.prepare(
            "SELECT ib.id, ib.source_id, ib.protocol, ib.name, COALESCE(n.region, '')
             FROM node_inbound ib LEFT JOIN node n ON n.id = ib.node_id
             WHERE ib.node_id = ?1 AND ib.enabled = 1",
        )?;
        let rows = stmt.query_map(params![node_id], |r| {
            Ok(NodeInboundMeta {
                id: r.get(0)?,
                source_id: r.get(1)?,
                protocol: r.get(2)?,
                name: r.get(3)?,
                region: r.get(4)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut served_cache: HashMap<i64, bool> = HashMap::new();
    let mut subscription_served = |conn: &Connection, subscription_id: i64| -> bool {
        *served_cache
            .entry(subscription_id)
            .or_insert_with(|| subscription_served_by_node(conn, subscription_id, &node_inbounds))
    };

    // M2: dedupe user counters by (subscription, dir), keeping maximum.
    let mut users: HashMap<(i64, &str), i64> = HashMap::new();
    for u in &ks.users {
        if u.id <= 0 || u.bytes < 0 || !matches!(u.dir.as_str(), "up" | "down") {
            continue;
        }
        let entry = users.entry((u.id, u.dir.as_str())).or_insert(u.bytes);
        *entry = (*entry).max(u.bytes);
    }

    let now_sec = Utc::now().timestamp();
    let traffic_bucket = (now_sec / 900) * 900;
    for ((sub_id, dir), bytes) in users {
        if !subscription_served(&tx, sub_id) {
            continue;
        }
        let prev: Option<(i64, String, i64)> = tx
            .query_row(
                "SELECT bytes, epoch, updated_time FROM subscription_counter WHERE node_id = ?1 AND subscription_id = ?2 AND direction = ?3",
                params![node_id, sub_id, dir],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let delta = capped_counter_delta(
            bytes,
            prev.as_ref().map(|(b, e, t)| (*b, e.as_str(), *t)),
            &ks.epoch,
            now,
            "subscription-counter",
        );
        tx.execute(
            "INSERT INTO subscription_counter (node_id, subscription_id, direction, epoch, bytes, updated_time)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(node_id, subscription_id, direction) DO UPDATE SET epoch = excluded.epoch, bytes = excluded.bytes, updated_time = excluded.updated_time",
            params![node_id, sub_id, dir, ks.epoch, bytes, now],
        )?;
        if delta > 0 {
            access_may_change = true;
            let (up_delta, down_delta) = if dir == "up" { (delta, 0) } else { (0, delta) };
            tx.execute(
                &format!(
                    "UPDATE subscription SET {}, {}, updated_time = ?3 WHERE id = ?4",
                    sat_add_sql("upload_bytes", "?1"),
                    sat_add_sql("download_bytes", "?2")
                ),
                params![up_delta, down_delta, now, sub_id],
            )?;
            tx.execute(
                &format!(
                    "INSERT INTO subscription_traffic (bucket_minutes, subscription_id, hour, upload_bytes, download_bytes)
                     VALUES (15, ?1, ?2, ?3, ?4)
                     ON CONFLICT(subscription_id, hour) DO UPDATE SET
                        {},
                        {}",
                    sat_add_sql("upload_bytes", "excluded.upload_bytes"),
                    sat_add_sql("download_bytes", "excluded.download_bytes")
                ),
                params![sub_id, traffic_bucket, up_delta, down_delta],
            )?;
            // User-level flow quota covers subscription/kernel traffic
            // too: attribute the same delta to the owning user so both
            // subscription access (owner_active_quota) and forward quota
            // enforcement see one shared total.
            let owner_id: Option<i64> = tx
                .query_row(
                    "SELECT user_id FROM subscription WHERE id = ?1",
                    params![sub_id],
                    |r| r.get(0),
                )
                .optional()?
                .filter(|uid| *uid > 0);
            if let Some(uid) = owner_id {
                tx.execute(
                    &format!(
                        "UPDATE \"user\" SET {}, {}, updated_time = ?3 WHERE id = ?4",
                        sat_add_sql("in_flow", "?1"),
                        sat_add_sql("out_flow", "?2")
                    ),
                    params![up_delta, down_delta, now, uid],
                )?;
                let total_delta = up_delta.saturating_add(down_delta);
                if total_delta > 0 {
                    let hour_label = Utc::now().format("%Y-%m-%d %H:00").to_string();
                    let existing_id: Option<i64> = tx
                        .query_row(
                            "SELECT id FROM statistics_flow WHERE user_id = ?1 AND time = ?2",
                            params![uid, hour_label],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(sid) = existing_id {
                        tx.execute(
                            &format!(
                                "UPDATE statistics_flow SET {}, {} WHERE id = ?2",
                                sat_add_sql("flow", "?1"),
                                sat_add_sql("total_flow", "?1")
                            ),
                            params![total_delta, sid],
                        )?;
                    } else {
                        let user_total: i64 = tx
                            .query_row(
                                "SELECT in_flow + out_flow FROM \"user\" WHERE id = ?1",
                                params![uid],
                                |r| r.get(0),
                            )
                            .optional()?
                            .unwrap_or(total_delta);
                        tx.execute(
                            "INSERT INTO statistics_flow (user_id, flow, total_flow, time, created_time) VALUES (?1, ?2, ?3, ?4, ?5)",
                            params![uid, total_delta, user_total, hour_label, now],
                        )?;
                    }
                }
                affected_users.insert(uid);
            }
        }
    }

    if !ks.user_ips.is_empty() {
        let mut ips_by_sub: HashMap<i64, HashSet<String>> = HashMap::new();
        for item in &ks.user_ips {
            if item.id <= 0 || item.ip.len() > 64 {
                continue;
            }
            // Only real IPs count toward the online-IP limit, and only for
            // subscriptions served by this node — otherwise any node could
            // suspend arbitrary subscriptions with fabricated strings.
            let Some(ip) = normalize_reported_ip(&item.ip) else {
                continue;
            };
            if !subscription_served(&tx, item.id) {
                continue;
            }
            ips_by_sub.entry(item.id).or_default().insert(ip);
        }
        for (sub_id, ips) in ips_by_sub {
            let sub_policy: Option<(i32, String, i32)> = tx
                .query_row(
                    "SELECT max_online_ips, ip_action, ip_suspend_minutes FROM subscription WHERE id = ?1",
                    params![sub_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((max_ips, action, suspend_min)) = sub_policy {
                if max_ips > 0 && ips.len() > max_ips as usize {
                    match action.as_str() {
                        "suspend" => {
                            let until = now
                                .saturating_add((suspend_min.max(1) as i64).saturating_mul(60_000));
                            tx.execute(
                                "UPDATE subscription SET ip_suspended_until = MAX(ip_suspended_until, ?1), updated_time = ?2 WHERE id = ?3",
                                params![until, now, sub_id],
                            )?;
                            access_may_change = true;
                        }
                        "disable" => {
                            tx.execute(
                                "UPDATE subscription SET enabled = 0, updated_time = ?1 WHERE id = ?2",
                                params![now, sub_id],
                            )?;
                            access_may_change = true;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    tx.commit()?;
    Ok((access_may_change, affected_users))
}

/// Minimum spacing between event-triggered access reconciles. Agent
/// telemetry arrives every ~10s per node, so with many nodes frames
/// land constantly; the reconcile itself is one subscription scan
/// plus (only on transitions) a kernel sync, and 3s spacing keeps
/// the scan rate bounded without adding meaningful ban latency.
const RECONCILE_MIN_INTERVAL_MS: i64 = 3_000;
static RECONCILE_LAST_START_MS: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(0);
static RECONCILE_RUNNING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static RECONCILE_DIRTY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Pure throttle decision for event-triggered reconciles: run when
/// forced, when never run, or when the minimum interval elapsed.
/// A backwards clock jump never wedges the throttle shut.
fn reconcile_due(last_start_ms: i64, now_ms: i64, force: bool) -> bool {
    force || last_start_ms <= 0 || now_ms < last_start_ms || now_ms - last_start_ms >= RECONCILE_MIN_INTERVAL_MS
}

struct AtomicFlagGuard(&'static std::sync::atomic::AtomicBool);

impl Drop for AtomicFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Spawn `reconcile_subscription_access` single-flight: concurrent
/// triggers coalesce into one extra round (dirty flag) instead of
/// piling up syncs, and non-forced triggers inside the minimum
/// interval are dropped because the running/next round or the 15s
/// periodic tick observes the same DB state. `force` (monthly
/// reset, periodic tick) bypasses the interval but not single-flight.
pub(crate) fn spawn_reconcile_subscription_access(state: &AppState, force: bool) {
    use std::sync::atomic::Ordering;
    let now_ms = Utc::now().timestamp_millis();
    if !reconcile_due(RECONCILE_LAST_START_MS.load(Ordering::SeqCst), now_ms, force) {
        // A round started moments ago; its DB scan may predate this
        // trigger's commit, so mark dirty for one follow-up round.
        RECONCILE_DIRTY.store(true, Ordering::SeqCst);
        if !RECONCILE_RUNNING.load(Ordering::SeqCst) {
            // Nobody will consume the dirty flag (the last round
            // already finished): fall through and run now.
        } else {
            return;
        }
    }
    if RECONCILE_RUNNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        RECONCILE_DIRTY.store(true, Ordering::SeqCst);
        return;
    }
    // The telemetry hook runs on a blocking thread; go through
    // the runtime handle instead of tokio::spawn so a missing
    // runtime context degrades to the 15s tick, never a panic.
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        RECONCILE_RUNNING.store(false, Ordering::SeqCst);
        RECONCILE_DIRTY.store(true, Ordering::SeqCst);
        return;
    };
    let st = state.clone();
    handle.spawn(async move {
        {
            let _running_guard = AtomicFlagGuard(&RECONCILE_RUNNING);
            loop {
                RECONCILE_DIRTY.store(false, Ordering::SeqCst);
                RECONCILE_LAST_START_MS.store(Utc::now().timestamp_millis(), Ordering::SeqCst);
                reconcile_subscription_access(&st).await;
                if !RECONCILE_DIRTY.load(Ordering::SeqCst) {
                    break;
                }
                // Coalesced follow-up: respect the minimum interval
                // instead of spinning on back-to-back telemetry.
                tokio::time::sleep(Duration::from_millis(RECONCILE_MIN_INTERVAL_MS as u64)).await;
            }
        }
        // A trigger that raced the flag reset above set dirty but
        // saw RUNNING=true and returned; pick it up here.
        if RECONCILE_DIRTY.load(Ordering::SeqCst) {
            spawn_reconcile_subscription_access(&st, true);
        }
    });
}

/// `monitor_retention_days`: monitor history retention, default 7,
/// clamped to 1..=365 so a typo cannot wipe or unboundedly grow history.
fn monitor_retention_days(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .map(|d| d.clamp(1, 365))
        .unwrap_or(7)
}

/// `monitor_tunnel_quality_interval_sec`: tunnel quality probe cadence,
/// default 1s (matching the settings copy), clamped to 1..=3600. The
/// quality semaphore skips ticks while a round is still running, so a
/// 1s setting probes as fast as rounds complete rather than queueing.
fn tunnel_quality_interval_sec(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .map(|d| d.clamp(1, 3600) as u64)
        .unwrap_or(1)
}

fn config_value(state: &AppState, key: &str) -> Option<String> {
    state.db.get().ok().and_then(|c| get_config_value(&c, key))
}

pub fn spawn_background_jobs(state: AppState, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut tick_1s = interval(Duration::from_secs(1));
        let mut tick_10s = interval(Duration::from_secs(10));
        let mut tick_15s = interval(Duration::from_secs(15));
        let mut tick_30s = interval(Duration::from_secs(30));
        let mut tick_60s = interval(Duration::from_secs(60));
        let mut tick_1h = interval(Duration::from_secs(3600));

        // Skip initial immediate ticks so startup stays clean
        tick_1s.tick().await;
        tick_10s.tick().await;
        tick_15s.tick().await;
        tick_30s.tick().await;
        tick_60s.tick().await;
        tick_1h.tick().await;

        let quality_sem = Arc::new(Semaphore::new(1));
        let metric_sem = Arc::new(Semaphore::new(1));
        let monitor_sem = Arc::new(Semaphore::new(1));
        let remote_sem = Arc::new(Semaphore::new(1));
        let region_sem = Arc::new(Semaphore::new(1));
        let failover_sem = Arc::new(Semaphore::new(1));
        let drain_sem = Arc::new(Semaphore::new(1));
        let pause_retry_sem = Arc::new(Semaphore::new(1));
        let region_state: Arc<Mutex<RegionDetectState>> =
            Arc::new(Mutex::new(RegionDetectState::default()));
        let monitor_last_checked: Arc<Mutex<HashMap<i64, i64>>> =
            Arc::new(Mutex::new(HashMap::new()));
        // Last tunnel-quality probe round start; None = probe on the
        // first 1s tick after the startup round.
        let mut last_quality_probe: Option<Instant> = None;

        {
            let init_state = state.clone();
            let q_sem = quality_sem.clone();
            let m_sem = monitor_sem.clone();
            let m_last = monitor_last_checked.clone();
            let r_sem = region_sem.clone();
            let r_state = region_state.clone();
            let mut init_sd = shutdown_rx.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = init_sd.changed() => {
                        if *init_sd.borrow() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                if *init_sd.borrow() {
                    return;
                }
                if let Ok(_p) = q_sem.try_acquire_owned() {
                    sample_tunnel_quality_and_metrics(&init_state, true, true).await;
                }
                probe_latency_test_points(&init_state).await;
                if let Ok(_p) = m_sem.try_acquire_owned() {
                    run_due_monitor_services(&init_state, &m_last).await;
                }
                if let Ok(_p) = r_sem.try_acquire_owned() {
                    detect_node_regions(&init_state, &r_state).await;
                }
                crate::notify_events::evaluate_notify_events(&init_state).await;
            });
        }

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tick_1s.tick() => {
                    let interval_sec = tunnel_quality_interval_sec(
                        config_value(&state, "monitor_tunnel_quality_interval_sec").as_deref(),
                    );
                    let due = last_quality_probe
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(interval_sec));
                    if due {
                        if let Ok(permit) = quality_sem.clone().try_acquire_owned() {
                            last_quality_probe = Some(Instant::now());
                            let st = state.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                sample_tunnel_quality_and_metrics(&st, true, false).await;
                            });
                        }
                    }
                }
                _ = tick_10s.tick() => {
                    // Entry DNS failover checks on the 10s tick so a
                    // configured check interval as low as 10s (and
                    // next-round DNS drift reconciliation) is honored
                    // instead of rounded up to 30s; per-tunnel interval
                    // is respected inside. Single-flight: a slow round
                    // (serial probes + CF calls) skips later ticks
                    // instead of overlapping them.
                    if let Ok(permit) = failover_sem.clone().try_acquire_owned() {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            crate::failover::evaluate_failovers(&st).await;
                        });
                    }
                    // 10s cadence so the 90s node-offline threshold
                    // is not rounded up to the minute tick.
                    let st = state.clone();
                    tokio::spawn(async move {
                        crate::notify_events::evaluate_node_offline(&st).await;
                    });
                    // Retry durable forward-port unblocks queued by an
                    // offline resume/reset or a transient command failure.
                    if let Ok(permit) = drain_sem.clone().try_acquire_owned() {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            crate::nft_sync::drain_all_pending_forward_unblocks(&st).await;
                        });
                    }
                    // Retry durable pause resyncs independently (single-flight).
                    if let Ok(permit) = pause_retry_sem.clone().try_acquire_owned() {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            crate::nft_sync::retry_pending_forward_pauses(&st).await;
                        });
                    }
                }
                _ = tick_15s.tick() => {
                    if let Ok(permit) = monitor_sem.clone().try_acquire_owned() {
                        let st = state.clone();
                        let last_map = monitor_last_checked.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            run_due_monitor_services(&st, &last_map).await;
                        });
                    }
                    // Expiry / IP-suspension-end transitions have no
                    // event source; a 15s scan (single-flight, early
                    // return when nothing transitioned) bounds their
                    // revocation / reactivation latency well under
                    // the old minute tick. Quota/IP bans additionally
                    // reconcile on the telemetry frame itself.
                    spawn_reconcile_subscription_access(&state, true);
                }
                _ = tick_30s.tick() => {
                    if let Ok(permit) = metric_sem.clone().try_acquire_owned() {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            sample_tunnel_quality_and_metrics(&st, false, true).await;
                        });
                    }
                }
                _ = tick_60s.tick() => {
                    // Notification events (offline/inbound/latency/
                    // kernel/expiry/quota/daily); spawned so serial
                    // probing never delays the minute tick. The
                    // evaluator self-guards against overlap.
                    {
                        let st = state.clone();
                        tokio::spawn(async move {
                            crate::notify_events::evaluate_notify_events(&st).await;
                        });
                    }
                    {
                        let st = state.clone();
                        tokio::spawn(async move {
                            crate::routes::kernel::probe_inbounds_periodic(&st).await;
                        });
                    }
                    {
                        // Firewall reconcile: retry failed
                        // background syncs (5min pace) and
                        // re-check confirmed firewalls at least
                        // every 30min so stale managed/iperf
                        // openings are reclaimed without waiting
                        // for an unrelated change.
                        let st = state.clone();
                        tokio::spawn(async move {
                            crate::routes::firewall::reconcile_confirmed_firewalls(&st).await;
                        });
                    }
                    {
                        // Latency test points (~60s cadence): feeds
                        // node_latency_history for the monitor page,
                        // status page and latency_bad notifications.
                        let st = state.clone();
                        tokio::spawn(async move {
                            probe_latency_test_points(&st).await;
                        });
                    }
                    {
                        // Gist auto-backup due check (interval and
                        // attempt time respected inside).
                        let st = state.clone();
                        tokio::spawn(async move {
                            crate::gist_backup::evaluate_auto_backup(&st).await;
                        });
                    }
                    sample_uptime_and_resets(&state).await;
                    // A monthly reset may reactivate quota-suspended
                    // subscriptions; reconcile right after instead of
                    // waiting for the next 15s tick.
                    spawn_reconcile_subscription_access(&state, true);
                    if let Ok(permit) = region_sem.clone().try_acquire_owned() {
                        let st = state.clone();
                        let rs = region_state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            detect_node_regions(&st, &rs).await;
                        });
                    }
                }
                _ = tick_1h.tick() => {
                    if let Ok(permit) = remote_sem.clone().try_acquire_owned() {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            refresh_due_remote_sources(&st).await;
                        });
                    }
                    let st_prune = state.clone();
                    tokio::task::spawn_blocking(move || prune_old_history(&st_prune));
                }
            }
        }
    });
}

async fn sample_uptime_and_resets(state: &AppState) {
    let online_ids = state.ws.online_node_ids().await;
    let Ok(conn) = state.db.get() else {
        return;
    };
    let now_sec = Utc::now().timestamp();
    let bucket = (now_sec / 600) * 600;
    let node_ids: Vec<i64> = conn
        .prepare("SELECT id FROM node WHERE COALESCE(forward_mode, 'agent') != 'external'")
        .ok()
        .and_then(|mut s| s.query_map([], |r| r.get(0)).ok().map(|it| it.flatten().collect()))
        .unwrap_or_default();

    for nid in node_ids {
        let up = if online_ids.contains(&nid) { 1 } else { 0 };
        let _ = conn.execute(
            "INSERT INTO node_uptime (node_id, bucket, samples, up) VALUES (?1, ?2, 1, ?3)
             ON CONFLICT(node_id, bucket) DO UPDATE SET samples = samples + 1, up = up + ?3",
            params![nid, bucket, up],
        );
    }

    drop(conn);
    // Monthly flow reset for users, user_tunnels & subscriptions.
    run_due_monthly_flow_resets(state).await;
}

/// Apply due monthly flow resets and unblock-or-queue any active
/// desired-`Open` forwards belonging to reset users. Manually paused
/// forwards (`status != 1`) are never unblocked here.
pub(crate) async fn run_due_monthly_flow_resets(state: &AppState) {
    let reset_users: HashSet<i64> = {
        let Ok(conn) = state.db.get() else {
            return;
        };
        let now_ms = Utc::now().timestamp_millis();
        let tz_offset_secs =
            parse_reset_tz_offset_secs(get_config_value(&conn, "notify_timezone").as_deref());
        let reset_rows = |sql: &str| -> Vec<(i64, i64, i64)> {
            conn.prepare(sql)
                .ok()
                .and_then(|mut s| {
                    s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                        .ok()
                        .map(|it| it.flatten().collect())
                })
                .unwrap_or_default()
        };
        let mut users = HashSet::new();
        for (id, reset_day, baseline) in reset_rows(
            "SELECT id, flow_reset_time, MAX(flow_reset_at, COALESCE(created_time, 0)) FROM \"user\" WHERE flow_reset_time > 0",
        ) {
            if monthly_reset_due(reset_day, baseline, now_ms, tz_offset_secs) {
                if let Ok(1) = conn.execute(
                    "UPDATE \"user\" SET in_flow = 0, out_flow = 0, flow_reset_at = ?1 WHERE id = ?2",
                    params![now_ms, id],
                ) {
                    users.insert(id);
                }
            }
        }
        let ut_rows: Vec<(i64, i64, i64, i64)> = conn
            .prepare("SELECT id, user_id, flow_reset_time, flow_reset_at FROM user_tunnel WHERE flow_reset_time > 0")
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        for (id, user_id, reset_day, baseline) in ut_rows {
            if monthly_reset_due(reset_day, baseline, now_ms, tz_offset_secs) {
                if let Ok(1) = conn.execute(
                    "UPDATE user_tunnel SET in_flow = 0, out_flow = 0, flow_reset_at = ?1 WHERE id = ?2",
                    params![now_ms, id],
                ) {
                    if user_id > 0 {
                        users.insert(user_id);
                    }
                }
            }
        }
        for (id, reset_day, baseline) in reset_rows(
            "SELECT id, reset_day, MAX(traffic_reset_time, COALESCE(created_time, 0)) FROM subscription WHERE reset_day > 0",
        ) {
            if monthly_reset_due(reset_day, baseline, now_ms, tz_offset_secs) {
                let _ = conn.execute(
                    "UPDATE subscription SET upload_bytes = 0, download_bytes = 0, traffic_reset_time = ?1, traffic_since = ?1 WHERE id = ?2",
                    params![now_ms, id],
                );
            }
        }
        users
    };
    for uid in reset_users {
        let errs = crate::nft_sync::unblock_open_forwards_for_user(state, uid).await;
        if !errs.is_empty() {
            warn!(user_id = uid, errors = %errs.join("; "), "monthly reset: unblock recovery failed");
        }
    }
}

/// Fixed UTC offset (seconds) for monthly traffic resets, parsed
/// from `notify_timezone` with the same accepted forms and the
/// same UTC+8 default as `notify_events::parse_notify_tz` (kept
/// local: that parser is private to the notify module). Anything
/// unrecognized falls back to UTC+8 rather than guessing DST.
fn parse_reset_tz_offset_secs(raw: Option<&str>) -> i64 {
    const DEFAULT: i64 = 8 * 3600;
    let Some(raw) = raw.map(|v| v.trim()).filter(|v| !v.is_empty()) else {
        return DEFAULT;
    };
    match raw.to_ascii_lowercase().as_str() {
        "local" | "server" | "system" => {
            return chrono::Local::now().offset().local_minus_utc() as i64
        }
        "utc" | "gmt" | "z" => return 0,
        "asia/shanghai" | "asia/chongqing" | "asia/hong_kong" | "asia/taipei"
        | "asia/singapore" | "asia/kuala_lumpur" | "asia/manila" => return DEFAULT,
        "asia/tokyo" | "asia/seoul" => return 9 * 3600,
        _ => {}
    }
    let body = raw
        .strip_prefix("UTC")
        .or_else(|| raw.strip_prefix("utc"))
        .or_else(|| raw.strip_prefix("GMT"))
        .or_else(|| raw.strip_prefix("gmt"))
        .unwrap_or(raw)
        .trim();
    let (sign, rest) = match body.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1i64, body.strip_prefix('+').unwrap_or(body)),
    };
    let (hours, minutes) = match rest.split_once(':') {
        Some((h, m)) => (h.parse::<i64>(), m.parse::<i64>()),
        None if rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit()) => {
            (rest[..2].parse::<i64>(), rest[2..].parse::<i64>())
        }
        None => (rest.parse::<i64>(), Ok(0)),
    };
    if let (Ok(h), Ok(m)) = (hours, minutes) {
        if (0..=14).contains(&h) && (0..60).contains(&m) && h * 60 + m <= 14 * 60 {
            return sign * (h * 3600 + m * 60);
        }
    }
    DEFAULT
}

/// Start (epoch ms) of the current monthly cycle for `reset_day`
/// in the fixed-offset timezone: the most recent local date whose
/// day is `min(reset_day, days_in_month)` at local midnight.
/// `reset_day` is clamped to 1..=31; values <= 0 disable resets.
fn monthly_cycle_start_ms(reset_day: i64, now_ms: i64, tz_offset_secs: i64) -> Option<i64> {
    if reset_day <= 0 {
        return None;
    }
    let target_day = reset_day.min(31) as u32;
    let local_ms = now_ms.checked_add(tz_offset_secs.checked_mul(1000)?)?;
    let today = chrono::DateTime::from_timestamp_millis(local_ms)?.date_naive();
    let days_in_month = |y: i32, m: u32| -> u32 {
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        NaiveDate::from_ymd_opt(ny, nm, 1)
            .and_then(|d| d.pred_opt())
            .map(|d| d.day())
            .unwrap_or(28)
    };
    let cur_eff = target_day.min(days_in_month(today.year(), today.month()));
    let start_date = if today.day() >= cur_eff {
        NaiveDate::from_ymd_opt(today.year(), today.month(), cur_eff)?
    } else {
        let (py, pm) = if today.month() == 1 {
            (today.year() - 1, 12)
        } else {
            (today.year(), today.month() - 1)
        };
        let prev_eff = target_day.min(days_in_month(py, pm));
        NaiveDate::from_ymd_opt(py, pm, prev_eff)?
    };
    let local_midnight_ms = start_date
        .and_hms_opt(0, 0, 0)?
        .and_utc()
        .timestamp_millis();
    local_midnight_ms.checked_sub(tz_offset_secs.checked_mul(1000)?)
}

/// A monthly reset is due when the baseline (last reset, or row
/// creation for never-reset rows) predates the current cycle
/// start. Rows created inside the current cycle wait for the
/// next one; a reset stamped inside the cycle is not repeated.
fn monthly_reset_due(reset_day: i64, baseline_ms: i64, now_ms: i64, tz_offset_secs: i64) -> bool {
    monthly_cycle_start_ms(reset_day, now_ms, tz_offset_secs)
        .is_some_and(|cycle_start| baseline_ms < cycle_start)
}

type DueMonitorService = (i64, String, String, i64, i64, i64, i64, i64);

async fn run_due_monitor_services(
    state: &AppState,
    last_checked: &Mutex<HashMap<i64, i64>>,
) {
    let services: Vec<DueMonitorService> = state
        .db
        .get()
        .ok()
        .and_then(|c| {
            c.prepare(
                "SELECT ms.id, ms.type, ms.target, ms.port, ms.timeout_sec, ms.node_id, ms.interval_sec,
                        COALESCE((SELECT MAX(checked_at) FROM monitor_result mr WHERE mr.service_id = ms.id), 0)
                 FROM monitor_service ms WHERE ms.enabled = 1",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
        })
        .unwrap_or_default();

    let active_ids: HashSet<i64> = services.iter().map(|s| s.0).collect();
    let now = Utc::now().timestamp_millis();
    let mut due = Vec::new();
    {
        let mut map = last_checked.lock().await;
        map.retain(|id, _| active_ids.contains(id));
        for (id, typ, target, port, timeout_sec, node_id, interval_sec, db_last) in services {
            let interval_ms = interval_sec.clamp(10, 86_400) * 1000;
            let prev = *map.entry(id).or_insert(db_last);
            if now - prev >= interval_ms {
                map.insert(id, now);
                due.push((id, typ, target, port, timeout_sec, node_id));
            }
        }
    }

    for (id, typ, target, port, timeout_sec, node_id) in due {
        let _ = run_service_check(
            state,
            id,
            &typ,
            &target,
            port.clamp(0, 65535) as u16,
            timeout_sec.clamp(1, 60) as u64,
            node_id,
        )
        .await;
    }
}

/// Per-round exit-probe dedup: tunnels sharing the same exit
/// node and probe target would otherwise repeat the identical
/// TcpPing in one round. Keyed by (exit node, host, port);
/// never cached across rounds.
#[derive(Default)]
struct ExitProbeCache {
    results: std::collections::HashMap<(i64, String, u16), (bool, f64, f64, String)>,
}

impl ExitProbeCache {
    fn get(&self, exit_nid: i64, host: &str, port: u16) -> Option<(bool, f64, f64, String)> {
        self.results
            .get(&(exit_nid, host.to_string(), port))
            .cloned()
    }
    fn insert(&mut self, exit_nid: i64, host: &str, port: u16, result: (bool, f64, f64, String)) {
        self.results
            .insert((exit_nid, host.to_string(), port), result);
    }
}

async fn sample_tunnel_quality_and_metrics(
    state: &AppState,
    probe_quality: bool,
    record_metrics: bool,
) {
    let (quality_enabled, tunnels) = {
        let Ok(conn) = state.db.get() else {
            return;
        };
        let enabled = get_config_value(&conn, "monitor_tunnel_quality_enabled")
            .map(|v| v != "false")
            .unwrap_or(true);
        // Entry/exit follow chain order (entry 1, chain 2, exit 3).
        let rows: Vec<(i64, String, i64, i64, i64, i64, i64)> = conn
            .prepare(
                "SELECT t.id, COALESCE(t.probe_target_host, ''), COALESCE(t.probe_target_port, 0),
                        COALESCE((SELECT ct.node_id FROM chain_tunnel ct WHERE ct.tunnel_id = t.id
                                  ORDER BY CASE ct.chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 WHEN '3' THEN 3 ELSE 4 END,
                                           COALESCE(ct.inx, 0), ct.id LIMIT 1), 0),
                        COALESCE((SELECT ct.node_id FROM chain_tunnel ct WHERE ct.tunnel_id = t.id
                                  ORDER BY CASE ct.chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 WHEN '3' THEN 3 ELSE 4 END DESC,
                                           COALESCE(ct.inx, 0) DESC, ct.id DESC LIMIT 1), 0),
                        COALESCE((SELECT SUM(in_flow) FROM forward WHERE tunnel_id = t.id), 0),
                        COALESCE((SELECT SUM(out_flow) FROM forward WHERE tunnel_id = t.id), 0)
                 FROM tunnel t WHERE t.status = 1",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        (enabled, rows)
    };

    let now = Utc::now().timestamp_millis();
    let mut exit_probe_cache = ExitProbeCache::default();
    for (tid, host, port, entry_nid, exit_nid, bin, bout) in tunnels {
        let mut avg_ms = 0.0;
        if probe_quality && quality_enabled && exit_nid > 0 && state.ws.is_node_online(exit_nid).await {
            let probe_host = if host.trim().is_empty() {
                "www.bing.com".to_string()
            } else {
                host.trim().to_string()
            };
            let probe_port = if port > 0 && port <= 65535 { port as u16 } else { 443 };
            // Exit -> target: probed directly from the exit node
            // (does not traverse the tunnel; the UI labels it so).
            // Identical (exit, host, port) probes in this round
            // reuse the first result.
            let cached = exit_probe_cache.get(exit_nid, &probe_host, probe_port);
            let (ok_flag, ms, loss, err_msg) = match cached {
                Some(result) => result,
                None => {
                    let result = match state
                .ws
                .send_command(
                    exit_nid,
                    "TcpPing",
                    json!({ "ip": probe_host, "port": probe_port, "count": 3, "timeout": 3000, "allowPrivate": true }),
                    Duration::from_secs(10),
                )
                .await
            {
                Ok(r) if r.success => {
                    let d = r.data.unwrap_or_else(|| json!({}));
                    (
                        d.get("success").and_then(|v| v.as_bool()).unwrap_or(false),
                        d.get("averageTime").and_then(|v| v.as_f64()).unwrap_or(0.0),
                        d.get("packetLoss").and_then(|v| v.as_f64()).unwrap_or(100.0),
                        d.get("errorMessage").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    )
                }
                Ok(r) => (false, 0.0, 100.0, r.message),
                Err(e) => (false, 0.0, 100.0, e.to_string()),
                    };
                    exit_probe_cache.insert(
                        exit_nid,
                        &probe_host,
                        probe_port,
                        result.clone(),
                    );
                    result
                }
            };
            // Entry -> exit: measured hop aggregate (throttled,
            // see probe_entry_exit).
            let (entry_lat, entry_loss, entry_ok) =
                probe_entry_exit(state, tid, entry_nid, exit_nid, now).await;
            avg_ms = if ok_flag && entry_ok { entry_lat + ms } else { ms };
            if let Ok(conn) = state.db.get() {
                let _ = conn.execute(
                    "INSERT INTO tunnel_quality (tunnel_id, entry_to_exit_latency, exit_to_bing_latency, entry_to_exit_loss, exit_to_bing_loss, probe_target_host, probe_target_port, success, error_message, timestamp)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        tid,
                        entry_lat,
                        if ok_flag { ms } else { -1.0 },
                        entry_loss,
                        loss,
                        probe_host,
                        probe_port as i64,
                        if ok_flag { 1 } else { 0 }, // success = exit probe; entry stored separately
                        err_msg,
                        now
                    ],
                );
            }
        }
        if record_metrics {
            if let Ok(conn) = state.db.get() {
                let _ = conn.execute(
                    "INSERT INTO tunnel_metric (tunnel_id, node_id, timestamp, bytes_in, bytes_out, connections, errors, avg_latency_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6)",
                    params![tid, entry_nid, now, bin, bout, avg_ms],
                );
            }
        }
    }
}

/// Latency probe tasks from probe_point: (node_id, enabled points
/// that node probes) for online nodes, in node order, capped at
/// `cap` points per round. A node with a custom selection probes
/// exactly its enabled selected points; a node following defaults
/// probes the enabled default set; unconfigured panels (no stored
/// points) and custom-empty nodes generate no tasks, so the
/// Cloudflare/Google fallback pool is never probed in background.
/// Pure over the connection so the task shape is unit-tested.
fn latency_probe_tasks(
    conn: &Connection,
    online: &HashSet<i64>,
    cap: usize,
) -> Vec<(i64, Vec<crate::probe_point::ProbePoint>)> {
    let node_ids: Vec<i64> = conn
        .prepare("SELECT id FROM node ORDER BY inx ASC, id ASC")
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| r.get(0))
                .ok()
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let mut by_node = crate::probe_point::configured_points_batch(conn, &node_ids);
    let mut tasks = Vec::new();
    let mut total = 0usize;
    for node_id in node_ids {
        if total >= cap {
            break;
        }
        if !online.contains(&node_id) {
            continue;
        }
        let Some(mut points) = by_node.remove(&node_id) else {
            continue;
        };
        if points.is_empty() {
            continue;
        }
        points.truncate(cap - total);
        total += points.len();
        tasks.push((node_id, points));
    }
    tasks
}

/// Latency test points: probe every online node that has configured
/// points (~60s cadence from the minute tick). TcpPing count 3 /
/// timeout 3000 per point, samples dual-write point_id+point_name
/// into node_latency_history for the monitor/status pages and the
/// latency_bad notification. Only enabled probe_point entities are
/// probed. Single-flight: a slow round skips the next tick.
static LATENCY_PROBE_RUNNING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

async fn probe_latency_test_points(state: &AppState) {
    if LATENCY_PROBE_RUNNING
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        return;
    }
    let _running_guard = AtomicFlagGuard(&LATENCY_PROBE_RUNNING);
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    if online.is_empty() {
        return;
    }
    let tasks = match state.db.get() {
        Ok(conn) => latency_probe_tasks(&conn, &online, 200),
        Err(_) => Vec::new(),
    };
    for (node_id, points) in tasks {
        probe_node_latency_points(state, node_id, &points).await;
    }
}

/// Entry->exit hop aggregate for tunnel quality, measured by
/// TcpPinging each chain hop from its from-node agent. Throttled
/// per tunnel to one probe round per 30s (the quality tick can run
/// every second); the cached aggregate is reused in between.
/// Returns (latency_ms, loss_pct, ok); any failed/offline hop
/// yields (-1, 100, false) rather than a partial sum.
static ENTRY_PROBE_CACHE: std::sync::Mutex<Option<HashMap<i64, (i64, f64, f64, bool)>>> =
    std::sync::Mutex::new(None);
const ENTRY_PROBE_MIN_INTERVAL_MS: i64 = 30_000;
const ENTRY_PROBE_EVICT_AFTER_MS: i64 = 300_000;

/// Drop a deleted tunnel's cached probe entry immediately.
pub fn remove_entry_probe_cache(tunnel_id: i64) {
    let mut guard = ENTRY_PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = guard.as_mut() {
        map.remove(&tunnel_id);
    }
}

async fn probe_entry_exit(
    state: &AppState,
    tunnel_id: i64,
    entry_nid: i64,
    exit_nid: i64,
    now: i64,
) -> (f64, f64, bool) {
    if entry_nid > 0 && entry_nid == exit_nid {
        // Single-node tunnel: entry and exit are the same node.
        return (0.0, 0.0, true);
    }
    if entry_nid <= 0 || exit_nid <= 0 {
        return (-1.0, 100.0, false);
    }
    {
        let guard = ENTRY_PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ts, lat, loss, ok)) = guard
            .as_ref()
            .and_then(|m| m.get(&tunnel_id))
            .copied()
        {
            if now - ts < ENTRY_PROBE_MIN_INTERVAL_MS {
                return (lat, loss, ok);
            }
        }
    }
    // Hop targets in forwarding order: (from_node, host, port).
    let targets: Vec<(i64, String, u16)> = {
        let Ok(conn) = state.db.get() else {
            return (-1.0, 100.0, false);
        };
        let hops: Vec<(i64, String, i64)> = conn
            .prepare(
                "SELECT ct.node_id,
                        COALESCE(ct.connect_ip, ''), COALESCE(n.server_ip, ''),
                        COALESCE(n.server_ip_v4, ''), COALESCE(n.server_ip_v6, ''),
                        COALESCE(ct.port, 0)
                 FROM chain_tunnel ct JOIN node n ON n.id = ct.node_id
                 WHERE ct.tunnel_id = ?1
                 ORDER BY CASE ct.chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 WHEN '3' THEN 3 ELSE 4 END ASC,
                          COALESCE(ct.inx, 0) ASC, ct.id ASC",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map(params![tunnel_id], |r| {
                    let explicit: String = r.get(1)?;
                    let server_ip: String = r.get(2)?;
                    let v4: String = r.get(3)?;
                    let v6: String = r.get(4)?;
                    let host = [explicit, v4, server_ip, v6]
                        .into_iter()
                        .map(|h| h.trim().to_string())
                        .find(|h| !h.is_empty())
                        .unwrap_or_default();
                    Ok((r.get::<_, i64>(0)?, host, r.get::<_, i64>(5)?))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        hops.windows(2)
            .filter(|pair| pair[0].0 != pair[1].0)
            .map(|pair| {
                let port = pair[1].2;
                (
                    pair[0].0,
                    pair[1].1.clone(),
                    if port > 0 && port <= 65535 {
                        port as u16
                    } else {
                        443
                    },
                )
            })
            .collect()
    };
    let result = if targets.is_empty() {
        (0.0, 0.0, true)
    } else {
        let mut latency = 0.0;
        let mut survive = 1.0f64;
        let mut complete = true;
        for (from_nid, host, port) in &targets {
            if host.trim().is_empty() || !state.ws.is_node_online(*from_nid).await {
                complete = false;
                break;
            }
            match state
                .ws
                .send_command(
                    *from_nid,
                    "TcpPing",
                    json!({ "ip": host, "port": port, "count": 3, "timeout": 3000, "allowPrivate": true }),
                    Duration::from_secs(10),
                )
                .await
            {
                Ok(r) if r.success => {
                    let d = r.data.unwrap_or_else(|| json!({}));
                    let ok = d.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                    if !ok {
                        complete = false;
                        break;
                    }
                    latency += d.get("averageTime").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let loss = d.get("packetLoss").and_then(|v| v.as_f64()).unwrap_or(100.0);
                    survive *= 1.0 - loss.clamp(0.0, 100.0) / 100.0;
                }
                _ => {
                    complete = false;
                    break;
                }
            }
        }
        if complete {
            (latency, (1.0 - survive) * 100.0, true)
        } else {
            (-1.0, 100.0, false)
        }
    };
    {
        let mut guard = ENTRY_PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let map = guard.get_or_insert_with(HashMap::new);
        map.insert(tunnel_id, (now, result.0, result.1, result.2));
        if map.len() > 64 {
            map.retain(|_, (ts, _, _, _)| now.saturating_sub(*ts) <= ENTRY_PROBE_EVICT_AFTER_MS);
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Node region auto-detection (flag icons on the node list).
//
// Privacy: the only data sent out is the node's own public IP, to
// ipapi.co over HTTPS, to map it to a country code. No credentials,
// node names, or traffic data leave the panel.
//
// This third-party lookup is OFF by default (explicit opt-in required):
// admins must set config `region_detect_enabled=true`. Setting it to
// false/0/off or leaving it unset disables all outbound geo lookups.
// ---------------------------------------------------------------------------

/// HTTP lookups per round; the rest wait for the next 60s tick.
const REGION_DETECT_MAX_LOOKUPS: usize = 5;
/// DNS resolutions per round, bounding round duration on domain nodes.
const REGION_DETECT_MAX_RESOLVES: usize = 16;
/// Failure backoff, and how often an already-detected domain node's
/// DNS is re-checked for an IP change.
const REGION_DETECT_RETRY_AFTER: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct RegionDetectState {
    /// node_id -> last failed detection attempt.
    failures: HashMap<i64, Instant>,
    /// node_id -> last DNS re-check of an already-detected domain node.
    domain_checked: HashMap<i64, Instant>,
}

fn region_detect_enabled(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("true" | "1" | "yes" | "on")
    )
}

/// Public, geolocatable address: not private/loopback/link-local/
/// CGNAT/reserved (netsec list) and not a documentation range.
fn is_public_ip(ip: IpAddr) -> bool {
    if is_forbidden_ssrf_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_documentation(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostCandidate {
    Ip(IpAddr),
    Domain(String),
}

fn host_candidate(raw: &str) -> Option<HostCandidate> {
    let mut h = raw.trim();
    if h.is_empty() {
        return None;
    }
    if let Some(inner) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        h = inner;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Some(HostCandidate::Ip(ip));
    }
    // Tolerate host:port stored in server_ip.
    if let Some((host, port)) = h.rsplit_once(':') {
        if !host.contains(':') && !host.is_empty() && port.parse::<u16>().is_ok() {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Some(HostCandidate::Ip(ip));
            }
            return Some(HostCandidate::Domain(host.to_string()));
        }
    }
    if h.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
    {
        Some(HostCandidate::Domain(h.to_string()))
    } else {
        None
    }
}

/// Detection sources in priority order: server_ip_v4, then server_ip.
fn node_host_candidates(server_ip_v4: &str, server_ip: &str) -> Vec<HostCandidate> {
    let mut out: Vec<HostCandidate> = Vec::new();
    for raw in [server_ip_v4, server_ip] {
        if let Some(c) = host_candidate(raw) {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

/// First public address among DNS answers. Unlike the SSRF guard this
/// does not reject on a private sibling answer: the chosen IP is only
/// sent to a geo lookup service, never connected to.
fn pick_public_ip(addrs: impl IntoIterator<Item = IpAddr>) -> Option<IpAddr> {
    addrs.into_iter().find(|ip| is_public_ip(*ip))
}

/// Normalize a region value to an uppercase alpha-2 country code;
/// anything that is not exactly two ASCII letters yields "".
fn country_code_of(region: &str) -> String {
    let r = region.trim();
    if r.len() == 2 && r.bytes().all(|b| b.is_ascii_alphabetic()) {
        r.to_ascii_uppercase()
    } else {
        String::new()
    }
}

fn parse_country_code(raw: &str) -> Option<String> {
    let code = country_code_of(raw);
    // "XX" is the providers' unknown-country placeholder, not a flag.
    if code.is_empty() || code == "XX" {
        None
    } else {
        Some(code)
    }
}

fn region_lookup_needed(detected: &str, detected_from: &str, ip: IpAddr) -> bool {
    detected.trim().is_empty() || detected_from.trim() != ip.to_string()
}

async fn read_body_capped(mut resp: reqwest::Response, cap: usize) -> Option<String> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len() + chunk.len() > cap {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).ok()
}

async fn lookup_country_code(http: &reqwest::Client, ip: IpAddr) -> Option<String> {
    // Primary: ipapi.co returns the bare two-letter code as plain text.
    if let Ok(resp) = http
        .get(format!("https://ipapi.co/{ip}/country/"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Some(body) = read_body_capped(resp, 4096).await {
                if let Some(code) = parse_country_code(&body) {
                    return Some(code);
                }
            }
        }
    }
    None
}

/// Fill `node.region_detected` for nodes that lack it or whose public
/// IP changed since the last detection. Runs on the 60s tick (plus
/// once shortly after startup), capped per round, never blocking the
/// job loop: callers spawn it behind a semaphore.
async fn detect_node_regions(state: &AppState, detect_state: &Mutex<RegionDetectState>) {
    let (enabled, nodes) = {
        let Ok(conn) = state.db.get() else {
            return;
        };
        let enabled =
            region_detect_enabled(get_config_value(&conn, "region_detect_enabled").as_deref());
        let rows: Vec<(i64, String, String, String, String)> = conn
            .prepare(
                "SELECT id, COALESCE(server_ip_v4, ''), COALESCE(server_ip, ''),
                        COALESCE(region_detected, ''), COALESCE(region_detected_from, '')
                 FROM node ORDER BY inx ASC, id ASC",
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
        (enabled, rows)
    };
    if !enabled {
        return;
    }

    let mut lookups = 0usize;
    let mut resolves = 0usize;
    'nodes: for (id, server_ip_v4, server_ip, detected, detected_from) in nodes {
        if lookups >= REGION_DETECT_MAX_LOOKUPS {
            break;
        }
        {
            let ds = detect_state.lock().await;
            if ds
                .failures
                .get(&id)
                .is_some_and(|t| t.elapsed() < REGION_DETECT_RETRY_AFTER)
            {
                continue;
            }
        }
        let candidates = node_host_candidates(&server_ip_v4, &server_ip);
        let mut chosen: Option<IpAddr> = None;
        let mut chosen_via_domain = false;
        for cand in &candidates {
            match cand {
                HostCandidate::Ip(ip) => {
                    if is_public_ip(*ip) {
                        chosen = Some(*ip);
                        break;
                    }
                    // Private/reserved literal: try the next source.
                }
                HostCandidate::Domain(host) => {
                    // Already detected: re-resolving every minute just
                    // to spot an IP change is wasteful; hourly is enough.
                    if !detected.trim().is_empty() {
                        let ds = detect_state.lock().await;
                        if ds
                            .domain_checked
                            .get(&id)
                            .is_some_and(|t| t.elapsed() < REGION_DETECT_RETRY_AFTER)
                        {
                            continue 'nodes;
                        }
                    }
                    if resolves >= REGION_DETECT_MAX_RESOLVES {
                        continue 'nodes;
                    }
                    resolves += 1;
                    // Bound DNS like helpers::resolve_public_host_port:
                    // lookup_host runs getaddrinfo on the blocking pool.
                    let resolved = tokio::time::timeout(
                        Duration::from_secs(4),
                        tokio::net::lookup_host((host.as_str(), 443u16)),
                    )
                    .await;
                    match resolved {
                        Ok(Ok(addrs)) => {
                            if let Some(ip) = pick_public_ip(addrs.map(|a| a.ip())) {
                                chosen = Some(ip);
                                chosen_via_domain = true;
                                break;
                            }
                            // Domain resolves only to private/reserved
                            // addresses: try the next source.
                        }
                        _ => {
                            // DNS failure/timeout: do not fall through
                            // to a different source IP and flap the
                            // recorded origin; back off instead.
                            detect_state
                                .lock()
                                .await
                                .failures
                                .insert(id, Instant::now());
                            continue 'nodes;
                        }
                    }
                }
            }
        }
        let Some(ip) = chosen else {
            // No public source IP (private-only node, empty fields):
            // retry hourly rather than re-checking every minute.
            if !candidates.is_empty() && detected.trim().is_empty() {
                detect_state
                    .lock()
                    .await
                    .failures
                    .insert(id, Instant::now());
            }
            continue;
        };
        if !region_lookup_needed(&detected, &detected_from, ip) {
            if chosen_via_domain {
                detect_state
                    .lock()
                    .await
                    .domain_checked
                    .insert(id, Instant::now());
            }
            continue;
        }
        lookups += 1;
        match lookup_country_code(&state.http, ip).await {
            Some(code) => {
                if let Ok(conn) = state.db.get() {
                    let _ = conn.execute(
                        "UPDATE node SET region_detected = ?1, region_detected_from = ?2
                         WHERE id = ?3",
                        params![code, ip.to_string(), id],
                    );
                }
                let mut ds = detect_state.lock().await;
                ds.failures.remove(&id);
                if chosen_via_domain {
                    ds.domain_checked.insert(id, Instant::now());
                }
            }
            None => {
                warn!(node_id = id, %ip, "region detection lookup failed");
                detect_state
                    .lock()
                    .await
                    .failures
                    .insert(id, Instant::now());
            }
        }
    }
}

async fn refresh_due_remote_sources(state: &AppState) {
    let due: Vec<i64> = state
        .db
        .get()
        .ok()
        .and_then(|c| {
            let now = Utc::now().timestamp_millis();
            c.prepare("SELECT id, interval_hours, last_fetch FROM remote_source WHERE enabled = 1 AND interval_hours > 0")
                .ok()
                .and_then(|mut s| {
                    s.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))
                        .ok()
                        .map(|it| {
                            it.flatten()
                                .filter(|(_, hrs, last)| now - *last >= (*hrs * 3_600_000))
                                .map(|(id, _, _)| id)
                                .collect()
                        })
                })
        })
        .unwrap_or_default();

    for id in due {
        let _ = refresh_remote_source_by_id(state, id).await;
    }
    // URL templates refresh daily (the editor copy promises
    // it): due when never fetched or last fetch >= 24h ago.
    // Failures keep the old content and record last_error
    // inside refresh_template_by_id.
    let due_templates: Vec<i64> = state
        .db
        .get()
        .ok()
        .and_then(|c| {
            let now = Utc::now().timestamp_millis();
            c.prepare(
                "SELECT id, last_fetch FROM subscription_template WHERE source_url != ''",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                    .ok()
                    .map(|it| {
                        it.flatten()
                            .filter(|(_, last)| *last <= 0 || now - *last >= 86_400_000)
                            .map(|(id, _)| id)
                            .collect()
                    })
            })
        })
        .unwrap_or_default();
    for id in due_templates {
        let _ = refresh_template_by_id(state, id).await;
    }
}

fn prune_table_chunked(conn: &rusqlite::Connection, table: &str, col: &str, cutoff: i64) {
    let sql = format!(
        "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {col} < ?1 LIMIT 5000)"
    );
    loop {
        match conn.execute(&sql, params![cutoff]) {
            Ok(deleted) if deleted > 0 => {}
            _ => break,
        }
    }
}

fn prune_old_history(state: &AppState) {
    if let Ok(conn) = state.db.get() {
        let now = Utc::now().timestamp_millis();
        let now_sec = Utc::now().timestamp();
        // Monitor history follows the admin's monitor_retention_days
        // (default 7, clamped 1..=365); billing/uptime/pull-log windows
        // keep their own fixed horizons below.
        let retention_ms = monitor_retention_days(
            get_config_value(&conn, "monitor_retention_days").as_deref(),
        ) * 86_400_000;
        prune_table_chunked(&conn, "node_metric", "timestamp", now - retention_ms);
        prune_table_chunked(&conn, "subscription_pull_log", "created_time", now - 30 * 86_400_000);
        prune_table_chunked(&conn, "monitor_result", "checked_at", now - retention_ms);
        prune_table_chunked(&conn, "tunnel_quality", "timestamp", now - retention_ms);
        prune_table_chunked(&conn, "tunnel_metric", "timestamp", now - retention_ms);
        prune_table_chunked(&conn, "node_latency_history", "checked_at", now - retention_ms);
        prune_table_chunked(&conn, "node_uptime", "bucket", now_sec - 35 * 86_400);
        prune_table_chunked(&conn, "node_traffic_sample", "bucket", now_sec - 180 * 86_400);
        prune_table_chunked(&conn, "subscription_traffic", "hour", now_sec - 180 * 86_400);
        prune_table_chunked(&conn, "statistics_flow", "created_time", now - 180 * 86_400_000);
        prune_table_chunked(
            &conn,
            "pending_agent_uninstall",
            "created_time",
            now - crate::pending_uninstall::TOMBSTONE_TTL_MS,
        );
        prune_table_chunked(
            &conn,
            "pending_agent_teardown",
            "created_time",
            now - crate::pending_teardown::TOMBSTONE_TTL_MS,
        );
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_traffic_updates_owner_user_flow_and_reports_owner() {
        let (pool, _jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let mut conn = pool.get().unwrap();
        conn.execute_batch(
            "INSERT INTO node (id, name, secret, server_ip, created_time)
             VALUES (1, 'n1', 'secret-0123456789abcdef0123456789', '192.0.2.1', 0);
             INSERT INTO node_inbound (id, kernel_id, node_id, name, protocol, port, source_id, created_time, updated_time)
             VALUES (10, 1, 1, 'in', 'vless', 443, 0, 0, 0);
             INSERT INTO \"user\" (id, user, pwd, role_id, flow_mib, in_flow, out_flow, created_time)
             VALUES (7, 'alice', 'x', 1, 1, 0, 0, 0);
             INSERT INTO subscription (id, name, token, source_all, inbound_ids, user_id, created_time, updated_time)
             VALUES (1, 'sub', 'token', 0, '10', 7, 0, 0);",
        )
        .unwrap();
        let ks = KernelStatus {
            users: vec![
                flyx_common::protocol::UserCounter {
                    id: 1,
                    dir: "up".into(),
                    bytes: 500,
                },
                flyx_common::protocol::UserCounter {
                    id: 1,
                    dir: "down".into(),
                    bytes: 700,
                },
            ],
            epoch: "e1".into(),
            ..Default::default()
        };
        let (access, affected) = ingest_kernel_status_tx(&mut conn, 1, &ks).unwrap();
        assert!(access);
        assert!(affected.contains(&7));
        let (in_flow, out_flow): (i64, i64) = conn
            .query_row(
                "SELECT in_flow, out_flow FROM \"user\" WHERE id = 7",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((in_flow, out_flow), (500, 700));
        let (sub_up, sub_down): (i64, i64) = conn
            .query_row(
                "SELECT upload_bytes, download_bytes FROM subscription WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((sub_up, sub_down), (500, 700));
        // Identical cumulative sample is a zero delta (no double billing).
        let _ = ingest_kernel_status_tx(&mut conn, 1, &ks).unwrap();
        let (in_flow, out_flow): (i64, i64) = conn
            .query_row(
                "SELECT in_flow, out_flow FROM \"user\" WHERE id = 7",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((in_flow, out_flow), (500, 700));
    }

    #[test]
    fn exit_probe_cache_dedupes_same_exit_and_target() {
        let mut cache = ExitProbeCache::default();
        assert!(cache.get(7, "www.bing.com", 443).is_none());
        cache.insert(7, "www.bing.com", 443, (true, 12.5, 0.0, String::new()));
        assert_eq!(
            cache.get(7, "www.bing.com", 443),
            Some((true, 12.5, 0.0, String::new()))
        );
        // Different exit node / host / port are different probes.
        assert!(cache.get(8, "www.bing.com", 443).is_none());
        assert!(cache.get(7, "example.com", 443).is_none());
        assert!(cache.get(7, "www.bing.com", 80).is_none());
    }

    fn test_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE subscription (
                id INTEGER PRIMARY KEY,
                source_all INTEGER NOT NULL DEFAULT 0,
                inbound_ids TEXT NOT NULL DEFAULT '',
                source_ids TEXT NOT NULL DEFAULT '',
                group_ids TEXT NOT NULL DEFAULT '',
                options TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE node_group (
                id INTEGER PRIMARY KEY,
                source_all INTEGER NOT NULL DEFAULT 0,
                inbound_ids TEXT NOT NULL DEFAULT '',
                source_ids TEXT NOT NULL DEFAULT '',
                options TEXT NOT NULL DEFAULT '{}'
            );",
        )
        .unwrap();
        conn
    }

    #[test]
    fn latency_probe_tasks_only_enabled_configured_online() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE node (
                 id INTEGER PRIMARY KEY, inx INTEGER NOT NULL DEFAULT 0,
                 latency_targets TEXT NOT NULL DEFAULT '');
             CREATE TABLE vite_config (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL UNIQUE, value TEXT NOT NULL, time INTEGER NOT NULL);
             CREATE TABLE node_latency_history (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, node_id INTEGER NOT NULL,
                 point_name TEXT NOT NULL, checked_at INTEGER NOT NULL);
             INSERT INTO node (id, inx) VALUES (1, 0), (2, 1), (3, 2), (4, 3);",
        )
        .unwrap();
        crate::probe_point::migrate_legacy(&conn, 1_000).unwrap();
        // Unconfigured: no tasks even online.
        let online: HashSet<i64> = [1, 2, 3, 4].into_iter().collect();
        assert!(latency_probe_tasks(&conn, &online, 200).is_empty());
        let mk = |name: &str, enabled: bool, is_default: bool| {
            crate::probe_point::ProbePointInput {
                id: 0,
                name: name.into(),
                region: String::new(),
                provider: String::new(),
                country_code: String::new(),
                host: format!("{name}.example.com"),
                port: 80,
                kind: "reference".into(),
                node_id: None,
                enabled,
                is_default,
            }
        };
        let saved = crate::probe_point::save_points(
            &conn,
            vec![
                mk("default-on", true, true),
                mk("default-off", false, true),
                mk("custom-only", true, false),
            ],
            2_000,
        )
        .unwrap();
        // Node 2 custom-selects custom-only + the disabled default;
        // node 3 custom-empty; node 4 offline.
        crate::probe_point::set_node_selection(
            &conn,
            2,
            Some(&[saved[2].id, saved[1].id]),
            3_000,
        )
        .unwrap();
        crate::probe_point::set_node_selection(&conn, 3, Some(&[]), 3_000).unwrap();
        let online: HashSet<i64> = [1, 2, 3].into_iter().collect();
        let tasks = latency_probe_tasks(&conn, &online, 200);
        let shape: Vec<(i64, Vec<&str>)> = tasks
            .iter()
            .map(|(nid, pts)| (*nid, pts.iter().map(|p| p.name.as_str()).collect()))
            .collect();
        assert_eq!(
            shape,
            vec![(1, vec!["default-on"]), (2, vec!["custom-only"])],
            "disabled never probed, custom-empty and offline skipped"
        );
        // Cap truncates the round.
        let capped = latency_probe_tasks(&conn, &online, 1);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].1.len(), 1);
    }

    fn meta(id: i64, source_id: i64) -> NodeInboundMeta {
        NodeInboundMeta {
            id,
            source_id,
            protocol: "vless".into(),
            name: format!("node-{id}"),
            region: "HK".into(),
        }
    }

    #[test]
    fn selector_matches_by_inbound_source_and_all() {
        // Node has inbound 10 (local) and inbound 11 from remote source 7.
        let node_inbounds = vec![meta(10, 0), meta(11, 7)];
        assert!(InboundSelector::new(false, "10", "").matches_node(&node_inbounds));
        assert!(InboundSelector::new(false, "", "7").matches_node(&node_inbounds));
        assert!(InboundSelector::new(true, "", "").matches_node(&node_inbounds));
        assert!(!InboundSelector::new(false, "99", "8").matches_node(&node_inbounds));
        // source_id 0 must not match an explicit "0" in source_ids.
        assert!(!InboundSelector::new(false, "", "0").matches_node(&[meta(10, 0)]));
        assert!(!InboundSelector::new(true, "", "").matches_node(&[]));
    }

    #[test]
    fn subscription_served_uses_own_selector_without_groups() {
        let conn = test_conn();
        conn.execute(
            "INSERT INTO subscription (id, source_all, inbound_ids) VALUES (1, 0, '10'), (2, 0, '99')",
            [],
        )
        .unwrap();
        let node_inbounds = vec![meta(10, 0)];
        assert!(subscription_served_by_node(&conn, 1, &node_inbounds));
        assert!(!subscription_served_by_node(&conn, 2, &node_inbounds));
        // Unknown subscription is never served.
        assert!(!subscription_served_by_node(&conn, 404, &node_inbounds));
    }

    #[test]
    fn subscription_served_prefers_groups_over_own_selector() {
        let conn = test_conn();
        // Own selector matches the node, but group_ids is set and its group
        // does not select this node: rendering uses the group, so must we.
        conn.execute(
            "INSERT INTO subscription (id, source_all, inbound_ids, group_ids) VALUES (1, 1, '10', '5')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_group (id, source_all, inbound_ids) VALUES (5, 0, '99')",
            [],
        )
        .unwrap();
        let node_inbounds = vec![meta(10, 0)];
        assert!(!subscription_served_by_node(&conn, 1, &node_inbounds));

        conn.execute("UPDATE node_group SET inbound_ids = '10' WHERE id = 5", [])
            .unwrap();
        assert!(subscription_served_by_node(&conn, 1, &node_inbounds));
    }

    #[test]
    fn subscription_served_applies_option_filters() {
        let conn = test_conn();
        conn.execute(
            "INSERT INTO subscription (id, source_all, inbound_ids, options) VALUES
             (1, 1, '', '{\"regions\":[\"HK\"],\"protocols\":[\"vless\"]}'),
             (2, 1, '', '{\"regions\":[\"US\"]}'),
             (3, 1, '', '{\"protocols\":[\"trojan\"]}'),
             (4, 1, '', '{bad json}')",
            [],
        )
        .unwrap();
        let inbounds = vec![meta(10, 0)];
        assert!(subscription_served_by_node(&conn, 1, &inbounds));
        assert!(!subscription_served_by_node(&conn, 2, &inbounds));
        assert!(!subscription_served_by_node(&conn, 3, &inbounds));
        assert!(!subscription_served_by_node(&conn, 4, &inbounds));
    }

    #[test]
    fn region_candidates_prefer_v4_and_dedupe() {
        let ip = |s: &str| HostCandidate::Ip(s.parse().unwrap());
        assert_eq!(
            node_host_candidates("1.2.3.4", "example.com"),
            vec![ip("1.2.3.4"), HostCandidate::Domain("example.com".into())]
        );
        assert_eq!(node_host_candidates("", "5.6.7.8"), vec![ip("5.6.7.8")]);
        assert_eq!(node_host_candidates("1.2.3.4", "1.2.3.4"), vec![ip("1.2.3.4")]);
        assert_eq!(node_host_candidates("  ", ""), vec![]);
        // host:port and bracketed IPv6 forms are tolerated.
        assert_eq!(node_host_candidates("", "1.2.3.4:8443"), vec![ip("1.2.3.4")]);
        assert_eq!(
            node_host_candidates("", "[2606:4700:4700::1111]"),
            vec![ip("2606:4700:4700::1111")]
        );
        assert_eq!(node_host_candidates("", "not a host!"), vec![]);
    }

    #[test]
    fn region_public_ip_skips_private_and_reserved() {
        for public in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public_ip(public.parse().unwrap()), "{public}");
        }
        for blocked in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "192.0.2.1",
            "198.51.100.2",
            "203.0.113.9",
            "::1",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(!is_public_ip(blocked.parse().unwrap()), "{blocked}");
        }
        // DNS answers: first public wins, private siblings are skipped.
        let addrs: Vec<IpAddr> = ["10.0.0.1", "192.168.1.1", "1.1.1.1", "8.8.8.8"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(pick_public_ip(addrs), Some("1.1.1.1".parse().unwrap()));
        assert_eq!(pick_public_ip(["10.0.0.1".parse::<IpAddr>().unwrap()]), None);
    }

    #[test]
    fn region_country_code_validation() {
        assert_eq!(parse_country_code("HK"), Some("HK".into()));
        assert_eq!(parse_country_code(" us\n"), Some("US".into()));
        assert_eq!(parse_country_code("XX"), None);
        assert_eq!(parse_country_code("USA"), None);
        assert_eq!(parse_country_code("H1"), None);
        assert_eq!(parse_country_code(""), None);
        assert_eq!(parse_country_code("{\"error\":true}"), None);
    }

    #[test]
    fn region_lookup_needed_rules() {
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(region_lookup_needed("", "", ip));
        assert!(region_lookup_needed("", "1.2.3.4", ip));
        assert!(!region_lookup_needed("HK", "1.2.3.4", ip));
        assert!(region_lookup_needed("HK", "5.6.7.8", ip));
        assert!(region_lookup_needed("HK", "", ip));
    }

    #[test]
    fn region_detect_enabled_is_explicit_opt_in() {
        assert!(!region_detect_enabled(None));
        assert!(!region_detect_enabled(Some("")));
        assert!(!region_detect_enabled(Some("false")));
        assert!(!region_detect_enabled(Some(" FALSE ")));
        assert!(!region_detect_enabled(Some("0")));
        assert!(!region_detect_enabled(Some("no")));
        assert!(!region_detect_enabled(Some("off")));
        assert!(!region_detect_enabled(Some("garbage")));
        assert!(region_detect_enabled(Some("true")));
        assert!(region_detect_enabled(Some(" TRUE ")));
        assert!(region_detect_enabled(Some("1")));
        assert!(region_detect_enabled(Some("yes")));
        assert!(region_detect_enabled(Some("on")));
    }

    #[test]
    fn reported_ip_must_parse_and_is_normalized() {
        assert_eq!(normalize_reported_ip(" 192.0.2.1 "), Some("192.0.2.1".into()));
        assert_eq!(
            normalize_reported_ip("2001:0DB8:0000::1"),
            Some("2001:db8::1".into())
        );
        assert_eq!(normalize_reported_ip("not-an-ip"), None);
        assert_eq!(normalize_reported_ip(""), None);
        assert_eq!(normalize_reported_ip("192.0.2.1/32"), None);
    }


    #[test]
    fn country_code_normalization() {
        assert_eq!(country_code_of("de"), "DE");
        assert_eq!(country_code_of(" DE "), "DE");
        assert_eq!(country_code_of("Germany"), "");
        assert_eq!(country_code_of(""), "");
        assert_eq!(parse_country_code("xx"), None);
        assert_eq!(parse_country_code("jp"), Some("JP".to_string()));
    }

    #[test]
    fn monitor_config_parsing_clamps() {
        assert_eq!(monitor_retention_days(None), 7);
        assert_eq!(monitor_retention_days(Some("30")), 30);
        assert_eq!(monitor_retention_days(Some("0")), 1);
        assert_eq!(monitor_retention_days(Some("9999")), 365);
        assert_eq!(monitor_retention_days(Some("junk")), 7);
        assert_eq!(tunnel_quality_interval_sec(None), 1);
        assert_eq!(tunnel_quality_interval_sec(Some("15")), 15);
        assert_eq!(tunnel_quality_interval_sec(Some("0")), 1);
        assert_eq!(tunnel_quality_interval_sec(Some("99999")), 3600);
        assert_eq!(tunnel_quality_interval_sec(Some("junk")), 1);
    }

    #[test]
    fn reconcile_throttle_decision() {
        assert!(reconcile_due(0, 1_000, false));
        assert!(!reconcile_due(1_000, 1_000 + RECONCILE_MIN_INTERVAL_MS - 1, false));
        assert!(reconcile_due(1_000, 1_000 + RECONCILE_MIN_INTERVAL_MS, false));
        assert!(reconcile_due(1_000, 1_001, true));
        // Clock jumped backwards: never wedge shut.
        assert!(reconcile_due(10_000, 5_000, false));
    }

    #[test]
    fn monthly_reset_timezone_and_boundaries() {
        // Epoch ms for a UTC instant.
        let ms = |s: &str| {
            chrono::DateTime::parse_from_rfc3339(s)
                .unwrap()
                .timestamp_millis()
        };
        let plus8 = 8 * 3600;
        // reset_day=1 at UTC+8: cycle starts 2026-12-31T16:00Z.
        let now = ms("2026-12-31T16:30:00Z"); // 2027-01-01 00:30 +08
        assert_eq!(
            monthly_cycle_start_ms(1, now, plus8),
            Some(ms("2026-12-31T16:00:00Z"))
        );
        // Just before local midnight the cycle is still December's.
        let before = ms("2026-12-31T15:59:00Z");
        assert_eq!(
            monthly_cycle_start_ms(1, before, plus8),
            Some(ms("2026-11-30T16:00:00Z"))
        );
        // UTC口径 (notify_timezone=UTC) starts at UTC midnight.
        assert_eq!(
            monthly_cycle_start_ms(1, now, 0),
            Some(ms("2026-12-01T00:00:00Z"))
        );
        // reset_day=31 clamps to Feb 28 in a non-leap year, and the
        // March cycle starts Mar 31 (not Mar 28).
        let feb = ms("2027-02-28T12:00:00Z");
        assert_eq!(
            monthly_cycle_start_ms(31, feb, 0),
            Some(ms("2027-02-28T00:00:00Z"))
        );
        let mar = ms("2027-03-30T12:00:00Z");
        assert_eq!(
            monthly_cycle_start_ms(31, mar, 0),
            Some(ms("2027-02-28T00:00:00Z"))
        );
        // Leap year: reset_day=30 clamps to Feb 29.
        let leap = ms("2028-02-29T12:00:00Z");
        assert_eq!(
            monthly_cycle_start_ms(30, leap, 0),
            Some(ms("2028-02-29T00:00:00Z"))
        );
        // reset_day past 31 clamps; <= 0 disables.
        assert_eq!(
            monthly_cycle_start_ms(99, feb, 0),
            monthly_cycle_start_ms(31, feb, 0)
        );
        assert_eq!(monthly_cycle_start_ms(0, feb, 0), None);
        assert!(!monthly_reset_due(0, 0, feb, 0));
        // Missed reset day (panel down on the 15th, back on the
        // 20th): still due. Reset already stamped this cycle: not
        // due again. Created inside the cycle: not due.
        let on20th = ms("2027-03-20T00:00:00Z");
        assert!(monthly_reset_due(15, ms("2027-02-15T00:00:00Z"), on20th, 0));
        assert!(!monthly_reset_due(15, ms("2027-03-15T00:00:01Z"), on20th, 0));
        assert!(!monthly_reset_due(15, ms("2027-03-18T00:00:00Z"), on20th, 0));
        // Timezone parsing mirrors notify_timezone口径.
        assert_eq!(parse_reset_tz_offset_secs(None), plus8);
        assert_eq!(parse_reset_tz_offset_secs(Some("")), plus8);
        assert_eq!(parse_reset_tz_offset_secs(Some("Asia/Shanghai")), plus8);
        assert_eq!(parse_reset_tz_offset_secs(Some("UTC")), 0);
        assert_eq!(parse_reset_tz_offset_secs(Some("UTC-5:30")), -(5 * 3600 + 1800));
        assert_eq!(parse_reset_tz_offset_secs(Some("Mars/Olympus")), plus8);
    }

    #[tokio::test]
    async fn monthly_reset_unblocks_policy_blocked_open_forward_but_not_manual_pause() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.4.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let node_id = 990_501;
        let old_ts = Utc::now().timestamp_millis() - 45 * 86_400 * 1000;
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time, forward_mode)
                 VALUES (?1, 'n', 'secret-mr', '192.0.2.1', 0, 'agent')",
                params![node_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow)
                 VALUES (1, 't', 1, 0, 0, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO \"user\" (id, user, pwd, role_id, flow, flow_mib, in_flow, out_flow, flow_reset_time, flow_reset_at, created_time, status)
                 VALUES (55, 'alice', 'x', 1, 0, 1, 2000000, 0, 1, ?1, ?1, 1)",
                params![old_ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO user_tunnel (user_id, tunnel_id, status) VALUES (55, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status, paused_reason)
                 VALUES (501, 55, 'alice', 'open-over', 1, '198.51.100.1:443', 0, 0, 1, ''),
                        (502, 55, 'alice', 'manual-pause', 1, '198.51.100.2:443', 0, 0, 0, 'manual')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
                 VALUES (501, ?1, 27001, 0, ''), (502, ?1, 27002, 0, '')",
                params![node_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
                 VALUES (501, ?1, 27001, 0), (502, ?1, 27002, 0)",
                params![node_id],
            )
            .unwrap();
        }
        // Offline/connected drain while over quota keeps 501 (PolicyBlocked) and clears 502 (Paused).
        let mut rx = state.ws.insert_test_session(node_id, "secret-mr").await;
        crate::nft_sync::drain_pending_forward_unblocks(&state, node_id)
            .await
            .unwrap();
        assert!(rx.try_recv().is_err());
        let pending_before: Vec<i64> = {
            let conn = state.db.get().unwrap();
            let mut stmt = conn
                .prepare("SELECT forward_id FROM forward_unblock_pending WHERE node_id = ?1 ORDER BY forward_id")
                .unwrap();
            let rows: Vec<i64> = stmt.query_map(params![node_id], |r| r.get(0)).unwrap().flatten().collect();
            rows
        };
        assert_eq!(pending_before, vec![501]);

        // Monthly reset clears traffic and unblocks 501 (without touching manual pause 502).
        let st = state.clone();
        let task = tokio::spawn(async move {
            run_due_monthly_flow_resets(&st).await;
        });
        let _unblock_msg = rx.recv().await.expect("unblock command for 501");
        assert!(
            state
                .ws
                .complete_test_command(
                    node_id,
                    flyx_common::protocol::CommandResponse {
                        r#type: "test".into(),
                        success: true,
                        message: String::new(),
                        data: None,
                        request_id: None,
                    },
                )
                .await
        );
        // Answer the follow-up sync command too.
        let _sync_msg = rx.recv().await.expect("resync command after monthly reset");
        assert!(
            state
                .ws
                .complete_test_command(
                    node_id,
                    flyx_common::protocol::CommandResponse {
                        r#type: "test".into(),
                        success: true,
                        message: String::new(),
                        data: None,
                        request_id: None,
                    },
                )
                .await
        );
        task.await.unwrap();
        let pending_after: i64 = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pending_after, 0);
        let (p_status, p_reason): (i32, String) = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = 502",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((p_status, p_reason), (0, "manual".to_string()));
    }

    #[tokio::test]
    async fn monthly_flow_reset_recovers_enforce_quota_paused_forwards_without_touching_manual_or_legacy() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.4.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let node_id = 990_502;
        let now_ms = Utc::now().timestamp_millis();
        let old_ts = now_ms - 40 * 86_400_000;
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, status, forward_mode, created_time, updated_time)
                 VALUES (?1, 'mr-enf', 'secret-mr-enf', '203.0.113.56', 1, 'agent', 0, 0)",
                params![node_id],
            )
            .unwrap();
        }
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow)
                 VALUES (1, 't', 1, 0, 0, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO \"user\" (id, user, pwd, role_id, flow, flow_mib, in_flow, out_flow, flow_reset_time, flow_reset_at, created_time, status)
                 VALUES (56, 'bob', 'x', 1, 0, 1, 2000000, 0, 1, ?1, ?1, 1)",
                params![old_ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO user_tunnel (user_id, tunnel_id, status) VALUES (56, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status, paused_reason)
                 VALUES (601, 56, 'bob', 'active-over', 1, '198.51.100.11:443', 0, 0, 1, ''),
                        (602, 56, 'bob', 'manual-pause', 1, '198.51.100.12:443', 0, 0, 0, 'manual'),
                        (603, 56, 'bob', 'legacy-pause', 1, '198.51.100.13:443', 0, 0, 0, '')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
                 VALUES (601, ?1, 27011, 0, ''), (602, ?1, 27012, 0, ''), (603, ?1, 27013, 0, '')",
                params![node_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
                 VALUES (601, ?1, 27011, 0)",
                params![node_id],
            )
            .unwrap();
        }
        let mut rx = state.ws.insert_test_session(node_id, "secret-mr-enf").await;
        let test_crypto =
            flyx_common::crypto::AesCrypto::new_ws_v2("secret-mr-enf").expect("test crypto");
        let decrypt_cmd = |msg: axum::extract::ws::Message| -> serde_json::Value {
            let env: flyx_common::protocol::EncryptedMessage =
                serde_json::from_str(msg.to_text().unwrap()).unwrap();
            let aad = flyx_common::crypto::ws_aad(
                flyx_common::crypto::WS_DIR_PANEL_TO_AGENT,
                env.timestamp,
            );
            let (plain, _) = test_crypto.decrypt_with_aad(&env.data, &aad).unwrap();
            serde_json::from_slice(&plain).unwrap()
        };

        // 1. Enforce runs first while over quota: pauses 601 with paused_reason='quota',
        // clears pending, and may also retry blocking already-paused 602/603.
        let st = state.clone();
        let mut enforce_task = tokio::spawn(async move {
            crate::nft_sync::enforce_user_forward_quota(&st, 56).await;
        });
        let mut blocked_ports = std::collections::BTreeSet::new();
        loop {
            tokio::select! {
                res = &mut enforce_task => {
                    res.unwrap();
                    break;
                }
                msg = rx.recv() => {
                    let cmd = decrypt_cmd(msg.expect("ws command during enforce"));
                    assert_eq!(cmd["type"], "NftForwardSetBlocked");
                    assert_eq!(cmd["data"]["blocked"], true);
                    blocked_ports.insert(cmd["data"]["port"].as_i64().unwrap());
                    assert!(
                        state
                            .ws
                            .complete_test_command(
                                node_id,
                                flyx_common::protocol::CommandResponse {
                                    r#type: "test".into(),
                                    success: true,
                                    message: String::new(),
                                    data: None,
                                    request_id: None,
                                },
                            )
                            .await
                    );
                }
            }
        }
        assert!(blocked_ports.contains(&27011), "enforce must block 27011: {blocked_ports:?}");

        let (s601, r601): (i32, String) = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = 601",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((s601, r601), (0, "quota".to_string()));
        let pending_mid: i64 = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = 601",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pending_mid, 0);

        // 2. Monthly reset clears traffic, restores 601 to status=1 / reason='', unblocks 27011, and resyncs.
        let st = state.clone();
        let reset_task = tokio::spawn(async move {
            run_due_monthly_flow_resets(&st).await;
        });
        let unblock_json = decrypt_cmd(rx.recv().await.expect("unblock command for 601"));
        assert_eq!(unblock_json["type"], "NftForwardSetBlocked");
        assert_eq!(unblock_json["data"]["port"], 27011);
        assert_eq!(unblock_json["data"]["blocked"], false);
        assert!(
            state
                .ws
                .complete_test_command(
                    node_id,
                    flyx_common::protocol::CommandResponse {
                        r#type: "test".into(),
                        success: true,
                        message: String::new(),
                        data: None,
                        request_id: None,
                    },
                )
                .await
        );
        let _sync_msg = rx.recv().await.expect("resync command after monthly reset");
        assert!(
            state
                .ws
                .complete_test_command(
                    node_id,
                    flyx_common::protocol::CommandResponse {
                        r#type: "test".into(),
                        success: true,
                        message: String::new(),
                        data: None,
                        request_id: None,
                    },
                )
                .await
        );
        reset_task.await.unwrap();
        assert!(rx.try_recv().is_err(), "manual/legacy paused forwards must not be unblocked");

        let status_of = |fid: i64| -> (i32, String) {
            state
                .db
                .get()
                .unwrap()
                .query_row(
                    "SELECT status, paused_reason FROM forward WHERE id = ?1",
                    params![fid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap()
        };
        assert_eq!(status_of(601), (1, "".to_string()));
        assert_eq!(status_of(602), (0, "manual".to_string()));
        assert_eq!(status_of(603), (0, "".to_string()));
    }
}
