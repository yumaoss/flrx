use crate::db::get_config_value;
use crate::kernel::render::{
    reconcile_subscription_access, sanitize_kernel_last_error, sync_node_kernel,
    sync_node_port_mux,
};
use crate::nft_sync::{
    capped_counter_delta, ingest_nft_counters, sat_add_sql, sync_node_nft_forwards,
    MAX_TELEMETRY_SAMPLES,
};
use crate::routes::monitor::{configured_latency_targets, probe_single_node_latency, run_service_check};
use crate::routes::topology::{
    baseline_median, derive_topology, external_display_name, link_status,
    load_references, record_link_sample_round, reference_series_id, Topology,
};
use crate::routes::subscription::refresh_remote_source_by_id;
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
            let Some(_sync_guard) = ActiveIdGuard::try_acquire(st.syncing_nodes.clone(), node_id)
            else {
                return;
            };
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
        });
    });

    let tele_state = state.clone();
    let on_telemetry = Arc::new(
        move |node_id: i64,
              nft_opt: Option<NftForwardCollectResponse>,
              kernel_opt: Option<KernelStatus>| {
            if let Some(nft) = nft_opt {
                ingest_nft_counters(&tele_state, node_id, &nft);
            }
            if let Some(ks) = kernel_opt {
                // Event-triggered access reconcile: a telemetry frame
                // that billed traffic or set an IP suspension may have
                // crossed a quota / ban threshold. Revoking on the
                // frame (throttled + single-flight) cuts the ban
                // latency from up to a minute (60s tick) to roughly
                // the agent telemetry interval plus one kernel sync.
                if ingest_kernel_status(&tele_state, node_id, &ks) {
                    spawn_reconcile_subscription_access(&tele_state, false);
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

    /// `node_inbounds` holds `(inbound_id, source_id)` for the reporting
    /// node's enabled inbounds.
    fn matches_node(&self, node_inbounds: &[(i64, i64)]) -> bool {
        if self.source_all {
            return !node_inbounds.is_empty();
        }
        node_inbounds.iter().any(|(inbound_id, source_id)| {
            self.inbound_ids.contains(inbound_id)
                || (*source_id != 0 && self.source_ids.contains(source_id))
        })
    }
}

/// Whether `subscription_id` can legitimately be served by `node_id`, i.e.
/// the subscription's selector (its node groups when `group_ids` is set,
/// otherwise its own selector — same precedence as subscription rendering)
/// selects at least one enabled inbound on that node. A node must only be
/// able to report user traffic / online IPs for subscriptions it serves;
/// anything else is cross-tenant tampering and is ignored by the caller.
/// Note the subscription `options` filters (region/protocol/…) are not
/// applied here, so this is selector-level attribution.
fn subscription_served_by_node(
    conn: &Connection,
    subscription_id: i64,
    node_inbounds: &[(i64, i64)],
) -> bool {
    if node_inbounds.is_empty() {
        return false;
    }
    let row: Option<(i32, String, String, String)> = conn
        .query_row(
            "SELECT source_all, inbound_ids, source_ids, group_ids FROM subscription WHERE id = ?1",
            params![subscription_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((source_all, inbound_ids, source_ids, group_ids)) = row else {
        return false;
    };

    let group_ids = parse_id_list(&group_ids);
    if group_ids.is_empty() {
        return InboundSelector::new(source_all != 0, &inbound_ids, &source_ids)
            .matches_node(node_inbounds);
    }
    group_ids.iter().any(|gid| {
        let group: Option<(i32, String, String)> = conn
            .query_row(
                "SELECT source_all, inbound_ids, source_ids FROM node_group WHERE id = ?1",
                params![gid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten();
        match group {
            Some((g_all, g_ibs, g_srcs)) => {
                InboundSelector::new(g_all != 0, &g_ibs, &g_srcs).matches_node(node_inbounds)
            }
            None => false,
        }
    })
}

fn normalize_reported_ip(raw: &str) -> Option<String> {
    raw.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// Returns true when the frame may have changed subscription access
/// (billed user traffic or set an IP suspension), so the caller can
/// reconcile immediately instead of waiting for the periodic tick.
fn ingest_kernel_status(state: &AppState, node_id: i64, ks: &KernelStatus) -> bool {
    // M15: bound array sizes before touching the DB. A 4 MiB frame could
    // otherwise carry tens of thousands of samples / arbitrary keys.
    if ks.kernels.len() > 64
        || ks.counters.len() > MAX_TELEMETRY_SAMPLES
        || ks.users.len() > MAX_TELEMETRY_SAMPLES
        || ks.user_ips.len() > MAX_TELEMETRY_SAMPLES
        || ks.epoch.len() > 64
    {
        warn!(
            node_id,
            kernels = ks.kernels.len(),
            counters = ks.counters.len(),
            users = ks.users.len(),
            user_ips = ks.user_ips.len(),
            "dropping oversized kernel status telemetry"
        );
        return false;
    }
    if !ks.stats_error.is_empty() {
        // Metering degradation (e.g. official sing-box without
        // with_v2ray_api, stats API unreachable): traffic limits
        // will not advance for this node until it clears.
        warn!(node_id, stats_error = %sanitize_kernel_last_error(&ks.stats_error), "kernel stats collection degraded");
    }
    let Ok(mut conn) = state.db.get() else {
        return false;
    };
    // M3: one Immediate transaction for the whole ingest. Previously each
    // statement autocommitted, so concurrent telemetry frames could read
    // the same baseline and double-bill, and a mid-way failure advanced
    // baselines without billing.
    match ingest_kernel_status_tx(&mut conn, node_id, ks) {
        Ok(access_may_change) => access_may_change,
        Err(err) => {
            warn!(node_id, %err, "kernel status ingest rolled back");
            false
        }
    }
}

fn ingest_kernel_status_tx(
    conn: &mut Connection,
    node_id: i64,
    ks: &KernelStatus,
) -> rusqlite::Result<bool> {
    let mut access_may_change = false;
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
        tx.execute(
            "UPDATE node_kernel SET status = ?1, installed_version = CASE WHEN ?2 != '' THEN ?2 ELSE installed_version END, applied_hash = CASE WHEN ?3 != '' THEN ?3 ELSE applied_hash END, last_error = ?4, updated_time = ?5 WHERE node_id = ?6 AND kernel_type = ?7",
            params![status, k.version, k.config_hash, error, now, node_id, k.r#type],
        )?;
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
    let node_inbounds: Vec<(i64, i64)> = if ks.users.is_empty() && ks.user_ips.is_empty() {
        Vec::new()
    } else {
        let mut stmt = tx.prepare(
            "SELECT id, source_id FROM node_inbound WHERE node_id = ?1 AND enabled = 1",
        )?;
        let rows = stmt.query_map(params![node_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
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
                if max_ips > 0 && ips.len() > max_ips as usize && action == "suspend" {
                    let until = now
                        .saturating_add((suspend_min.max(1) as i64).saturating_mul(60_000));
                    tx.execute(
                        "UPDATE subscription SET ip_suspended_until = MAX(ip_suspended_until, ?1), updated_time = ?2 WHERE id = ?3",
                        params![until, now, sub_id],
                    )?;
                    access_may_change = true;
                }
            }
        }
    }
    tx.commit()?;
    Ok(access_may_change)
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
fn spawn_reconcile_subscription_access(state: &AppState, force: bool) {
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
        // Per-link topology sampling runs every 10s (linkscope flags
        // lastReport older than 15s as 上报已中断); it has its own
        // semaphore so a slow round skips ticks instead of piling up,
        // and it no longer waits behind the 30s quality sampling.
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
        let link_sem = Arc::new(Semaphore::new(1));
        let metric_sem = Arc::new(Semaphore::new(1));
        let monitor_sem = Arc::new(Semaphore::new(1));
        let remote_sem = Arc::new(Semaphore::new(1));
        let region_sem = Arc::new(Semaphore::new(1));
        let failover_sem = Arc::new(Semaphore::new(1));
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
            let l_sem = link_sem.clone();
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
                if let Ok(_p) = l_sem.try_acquire_owned() {
                    sample_link_measurements(&init_state).await;
                }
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
                    // try_acquire: if the previous round is still
                    // running (many links, serial TcpPing), skip this
                    // tick rather than queueing rounds back to back.
                    if let Ok(permit) = link_sem.clone().try_acquire_owned() {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            sample_link_measurements(&st).await;
                        });
                    }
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

    // Monthly flow reset for users, user_tunnels & subscriptions.
    // The reset day is a calendar day in the panel timezone
    // (`notify_timezone`, default UTC+8 — the same口径 as
    // notifications), not UTC: previously the reset fired at
    // 08:00 local for UTC+8 installs. Due-ness compares the last
    // reset (or creation) against the current cycle start, so a
    // panel that was down on the reset day still resets on the
    // next tick instead of skipping the whole month, and a
    // reset_day past month-end (e.g. 31 in February) clamps to
    // the last day of the month.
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
    for (id, reset_day, baseline) in reset_rows(
        "SELECT id, flow_reset_time, MAX(flow_reset_at, COALESCE(created_time, 0)) FROM \"user\" WHERE flow_reset_time > 0",
    ) {
        if monthly_reset_due(reset_day, baseline, now_ms, tz_offset_secs) {
            let _ = conn.execute(
                "UPDATE \"user\" SET in_flow = 0, out_flow = 0, flow_reset_at = ?1 WHERE id = ?2",
                params![now_ms, id],
            );
        }
    }
    for (id, reset_day, baseline) in reset_rows(
        "SELECT id, flow_reset_time, flow_reset_at FROM user_tunnel WHERE flow_reset_time > 0",
    ) {
        if monthly_reset_due(reset_day, baseline, now_ms, tz_offset_secs) {
            let _ = conn.execute(
                "UPDATE user_tunnel SET in_flow = 0, out_flow = 0, flow_reset_at = ?1 WHERE id = ?2",
                params![now_ms, id],
            );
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
        // Entry/exit follow chain order (entry 1, chain 2, exit 3),
        // matching derive_topology's hop ordering.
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
            let (ok_flag, ms, loss, err_msg) = match state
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
            // Entry -> exit: aggregate the real per-segment samples
            // (link_measurement, 10s cadence) over the hop links.
            let (entry_lat, entry_loss, entry_ok) = {
                let mut result = (0.0, 0.0, entry_nid == exit_nid);
                if let Ok(conn) = state.db.get() {
                    let topo = derive_topology(&conn, &[]);
                    let hop_keys: Vec<String> = topo
                        .links
                        .iter()
                        .filter(|l| l.tunnel_id == tid && l.to_node_id.is_some())
                        .map(|l| l.key.clone())
                        .collect();
                    if hop_keys.is_empty() {
                        result = (0.0, 0.0, true);
                    } else {
                        let mut latency = 0.0;
                        let mut survive = 1.0f64;
                        let mut complete = true;
                        for key in &hop_keys {
                            let latest: Option<(f64, f64, bool, i64)> = conn
                                .query_row(
                                    "SELECT latency_ms, loss_pct, success, timestamp
                                     FROM link_measurement WHERE link_key = ?1
                                     ORDER BY timestamp DESC LIMIT 1",
                                    params![key],
                                    |r| {
                                        Ok((
                                            r.get(0)?,
                                            r.get(1)?,
                                            r.get::<_, i32>(2)? != 0,
                                            r.get(3)?,
                                        ))
                                    },
                                )
                                .optional()
                                .ok()
                                .flatten();
                            match latest {
                                Some((lat, loss, true, ts)) if now - ts <= 90_000 => {
                                    latency += lat;
                                    survive *= 1.0 - loss.clamp(0.0, 100.0) / 100.0;
                                }
                                _ => complete = false,
                            }
                        }
                        result = if complete {
                            (latency, (1.0 - survive) * 100.0, true)
                        } else {
                            (-1.0, 100.0, false)
                        };
                    }
                }
                result
            };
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

/// Topology per-link sampling: TcpPing each derived link from its
/// from-node agent and record latency/loss for state + history.
/// Runs every 10s; on completion it stamps the round time that the
/// ls state reports as `lastReport`.
/// Link sampling round counter; fixed-ingress (latency test point)
/// probing rides every 6th round (~60s) instead of every 10s.
static LINK_SAMPLE_ROUNDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Detached reference-probe guard so a slow probe round never delays
/// the 10s link rounds (and their lastReport stamp).
static REFERENCE_PROBE_RUNNING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

async fn sample_link_measurements(state: &AppState) {
    let topo = {
        let Ok(conn) = state.db.get() else {
            return;
        };
        derive_topology(&conn, &[])
    };
    let links = topo.links.clone();
    let mut seen: HashSet<String> = HashSet::new();
    let mut sampled = 0usize;
    for link in links {
        if sampled >= 200 {
            break;
        }
        if !seen.insert(link.key.clone()) {
            continue;
        }
        let Some(observer_id) = link.observer_node_id() else {
            continue;
        };
        if link.target_host.trim().is_empty()
            || link.target_port == 0
            || !state.ws.is_node_online(observer_id).await
        {
            continue;
        }
        sampled += 1;
        let (success, ms, loss) = match state
            .ws
            .send_command(
                observer_id,
                "TcpPing",
                json!({ "ip": link.target_host, "port": link.target_port, "count": 3, "timeout": 3000, "allowPrivate": true }),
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
                )
            }
            _ => (false, 0.0, 100.0),
        };
        if let Ok(conn) = state.db.get() {
            let _ = conn.execute(
                "INSERT INTO link_measurement (link_key, tunnel_id, from_node_id, to_label, latency_ms, loss_pct, success, timestamp)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    link.key,
                    link.tunnel_id,
                    link.from_node_id,
                    link.to_label,
                    ms,
                    loss,
                    if success { 1 } else { 0 },
                    Utc::now().timestamp_millis()
                ],
            );
        }
    }
    record_link_sample_round(Utc::now().timestamp_millis());
    evaluate_link_anomalies(state, &topo).await;

    // Latency test points: probe every online node that has configured
    // points (the settings copy says all servers are tested), not only
    // topology entry nodes. TcpPing count 3 / timeout 3000 inside
    // probe_single_node_latency, written to node_latency_history.
    // Only when the admin configured test points — the default
    // Cloudflare/Google pool is never probed. Runs detached under its
    // own guard.
    let round = LINK_SAMPLE_ROUNDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if round % 6 == 0
        && REFERENCE_PROBE_RUNNING
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
    {
        let st = state.clone();
        let entries: Vec<i64> = topo
            .nodes
            .iter()
            .filter(|n| !n.external)
            .map(|n| n.id)
            .collect();
        tokio::spawn(async move {
            let mut probed_points = 0usize;
            for node_id in entries {
                if probed_points >= 200 {
                    break;
                }
                if !st.ws.is_node_online(node_id).await {
                    continue;
                }
                let Some(targets) = configured_latency_targets(&st, node_id) else {
                    continue;
                };
                if targets.is_empty() {
                    continue;
                }
                probed_points += targets.len();
                probe_single_node_latency(&st, node_id).await;
            }
            REFERENCE_PROBE_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    }
}


// ---------------------------------------------------------------------------
// Topology link anomaly notifications (event key `link_anomaly`).
//
// Evaluated after each 10s sampling round over segment links and
// fixed-ingress references. A link must look bad/warn for
// LINK_ALERT_BAD_ROUNDS consecutive *new samples* before an anomaly
// notification fires, and ok for LINK_ALERT_OK_ROUNDS before the
// recovery one; re-firing an anomaly for the same link is cooled
// down for LINK_ALERT_COOLDOWN_MS. Stale samples (node offline /
// probing paused) never advance the state machine, so an offline
// node does not spam link alerts on top of node_offline.
// ---------------------------------------------------------------------------

/// Consecutive bad/warn samples before an anomaly notification.
const LINK_ALERT_BAD_ROUNDS: u32 = 3;
/// Consecutive ok samples before a recovery notification.
const LINK_ALERT_OK_ROUNDS: u32 = 2;
/// Minimum gap between anomaly notifications for the same link.
const LINK_ALERT_COOLDOWN_MS: i64 = 30 * 60 * 1000;
/// Segment samples are taken every 10s; older than this is stale.
const LINK_ALERT_FRESH_MS: i64 = 90_000;
/// Reference probes run every ~60s; older than this is stale.
const LINK_ALERT_REF_FRESH_MS: i64 = 180_000;

#[derive(Debug, Default, Clone)]
struct LinkAlertState {
    bad_streak: u32,
    ok_streak: u32,
    alerting: bool,
    last_anomaly_ms: i64,
    /// Timestamp of the last sample fed to the machine; the same
    /// sample evaluated again (references update every ~60s while
    /// rounds run every 10s) must not advance the streaks.
    last_sample_ts: i64,
}

#[derive(Debug, PartialEq, Eq)]
enum LinkAlertAction {
    Anomaly,
    Recovery,
}

/// Pure state-machine step. `status` is link_status()'s
/// "ok" | "warn" | "bad" | "unknown"; unknown never advances.
fn advance_link_alert(
    st: &mut LinkAlertState,
    status: &str,
    sample_ts: i64,
    now_ms: i64,
) -> Option<LinkAlertAction> {
    if status == "unknown" || sample_ts <= st.last_sample_ts {
        return None;
    }
    st.last_sample_ts = sample_ts;
    match status {
        "ok" => {
            st.ok_streak += 1;
            st.bad_streak = 0;
            if st.alerting && st.ok_streak >= LINK_ALERT_OK_ROUNDS {
                st.alerting = false;
                st.ok_streak = 0;
                return Some(LinkAlertAction::Recovery);
            }
        }
        "warn" | "bad" => {
            st.bad_streak += 1;
            st.ok_streak = 0;
            if !st.alerting
                && st.bad_streak >= LINK_ALERT_BAD_ROUNDS
                && now_ms - st.last_anomaly_ms >= LINK_ALERT_COOLDOWN_MS
            {
                st.alerting = true;
                st.last_anomaly_ms = now_ms;
                st.bad_streak = 0;
                return Some(LinkAlertAction::Anomaly);
            }
        }
        _ => {}
    }
    None
}

static LINK_ALERT_STATES: std::sync::Mutex<Option<HashMap<String, LinkAlertState>>> =
    std::sync::Mutex::new(None);

fn fmt_alert_time(now_ms: i64) -> String {
    let tz = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
    chrono::DateTime::from_timestamp_millis(now_ms)
        .map(|t| t.with_timezone(&tz).format("%Y-%m-%d %H:%M:%S UTC+8").to_string())
        .unwrap_or_default()
}

/// One evaluated link: (state key, human label, latest sample, baseline).
struct AlertCandidate {
    key: String,
    label: String,
    latest: (f64, f64, bool, i64),
    baseline: Option<f64>,
    /// Nodes this link belongs to for the per-node notify opt-out:
    /// segment endpoints, or the entry node for a reference.
    node_ids: Vec<i64>,
}

/// Per-node opt-out from `node.notify_events` (JSON object of
/// event -> bool); only an explicit `false` disables. Mirrors
/// notify_events::node_event_enabled.
fn node_link_anomaly_enabled(raw: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else {
        return true;
    };
    v.get("link_anomaly").and_then(|x| x.as_bool()) != Some(false)
}

async fn evaluate_link_anomalies(state: &AppState, topo: &Topology) {
    let now = Utc::now().timestamp_millis();
    let online: HashSet<i64> = state.ws.online_node_ids().await.into_iter().collect();
    let node_name = |id: i64| {
        topo.nodes
            .iter()
            .find(|n| n.id == id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| format!("节点{id}"))
    };
    let route_name = |link_key: &str| {
        topo.routes
            .iter()
            .find(|r| r.link_keys.iter().any(|k| k == link_key))
            .map(|r| r.name.clone())
    };

    let mut candidates: Vec<AlertCandidate> = Vec::new();
    let mut node_opt_out: HashSet<i64> = HashSet::new();
    {
        let Ok(conn) = state.db.get() else {
            return;
        };
        // Per-node link_anomaly opt-out. A segment is suppressed
        // when any endpoint node disabled the event; a reference
        // when its entry node did.
        if let Ok(mut stmt) =
            conn.prepare("SELECT id, COALESCE(notify_events, '') FROM node")
        {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            }) {
                for (id, raw) in rows.flatten() {
                    if !node_link_anomaly_enabled(&raw) {
                        node_opt_out.insert(id);
                    }
                }
            }
        }
        // Latest + 24h baseline per segment link.
        let mut latest: HashMap<String, (f64, f64, bool, i64)> = HashMap::new();
        let mut baseline_samples: HashMap<String, Vec<f64>> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT link_key, latency_ms, loss_pct, success, timestamp
             FROM link_measurement WHERE timestamp >= ?1 ORDER BY timestamp ASC",
        ) {
            if let Ok(rows) = stmt.query_map(params![now - 86_400_000], |r| {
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
        let mut seen: HashSet<String> = HashSet::new();
        for link in &topo.links {
            let Some(observer_id) = link.observer_node_id() else {
                continue;
            };
            if !seen.insert(link.key.clone()) || !online.contains(&observer_id) {
                continue;
            }
            let Some(sample) = latest.get(&link.key).copied() else {
                continue;
            };
            if now - sample.3 > LINK_ALERT_FRESH_MS {
                continue;
            }
            let segment = format!(
                "{} → {}",
                node_name(link.from_node_id),
                external_display_name(link)
            );
            let label = match route_name(&link.key) {
                Some(route) => format!("线路 {route} 段 {segment}"),
                None => format!("链路 {segment}"),
            };
            let mut node_ids = vec![link.from_node_id];
            if let Some(to) = link.to_node_id {
                node_ids.push(to);
            }
            candidates.push(AlertCandidate {
                baseline: baseline_samples
                    .get(&link.key)
                    .and_then(|v| baseline_median(v.clone())),
                key: link.key.clone(),
                label,
                latest: sample,
                node_ids,
            });
        }
        // Fixed-ingress references (entry node probes the test point).
        let (references, _) = load_references(state, &conn, topo, now);
        for r in references {
            if !online.contains(&r.node_id) {
                continue;
            }
            let Some(sample) = r.latest else {
                continue;
            };
            if now - sample.3 > LINK_ALERT_REF_FRESH_MS {
                continue;
            }
            candidates.push(AlertCandidate {
                key: reference_series_id(&r.name, r.node_id),
                label: format!("固定入口 {} → {}", r.name, node_name(r.node_id)),
                latest: sample,
                baseline: r.baseline,
                node_ids: vec![r.node_id],
            });
        }
    }

    let mut notices: Vec<String> = Vec::new();
    {
        let mut guard = LINK_ALERT_STATES.lock().unwrap_or_else(|e| e.into_inner());
        let states = guard.get_or_insert_with(HashMap::new);
        for c in candidates {
            // Per-node opt-out: do not advance the state machine,
            // and drop any alerting state so re-enabling later does
            // not emit a stale recovery.
            if c.node_ids.iter().any(|id| node_opt_out.contains(id)) {
                states.remove(&c.key);
                continue;
            }
            let (latency, loss, success, ts) = c.latest;
            let status = link_status(Some((latency, loss, success)), c.baseline);
            let st = states.entry(c.key).or_default();
            match advance_link_alert(st, status, ts, now) {
                Some(LinkAlertAction::Anomaly) => notices.push(format!(
                    "⚠️ 拓扑链路异常\n{}\n状态: {}\n延迟: {:.1} ms，丢包: {:.0}%\n时间: {}",
                    c.label,
                    if status == "bad" { "中断/严重丢包" } else { "延迟/丢包偏高" },
                    latency,
                    loss,
                    fmt_alert_time(now),
                )),
                Some(LinkAlertAction::Recovery) => notices.push(format!(
                    "✅ 拓扑链路恢复\n{}\n延迟: {:.1} ms，丢包: {:.0}%\n时间: {}",
                    c.label,
                    latency,
                    loss,
                    fmt_alert_time(now),
                )),
                None => {}
            }
        }
    }
    for text in notices {
        let st = state.clone();
        tokio::spawn(async move {
            crate::notify::send_notify(&st, "link_anomaly", &text).await;
        });
    }
}

// ---------------------------------------------------------------------------
// Node region auto-detection (flag icons on the node list / topology page).
//
// Privacy: the only data sent out is the node's own public IP, to
// ipapi.co over HTTPS, to map it to a country
// code. No credentials, node names, or traffic data leave the panel.
// Admins can disable this with config `region_detect_enabled=false`.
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
    !matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("false" | "0" | "no" | "off")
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

fn parse_country_code(raw: &str) -> Option<String> {
    let code = crate::routes::topology::country_code_of(raw);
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
        prune_table_chunked(&conn, "link_measurement", "timestamp", now - retention_ms);
        prune_table_chunked(&conn, "tunnel_metric", "timestamp", now - retention_ms);
        prune_table_chunked(&conn, "node_latency_history", "checked_at", now - retention_ms);
        prune_table_chunked(&conn, "node_uptime", "bucket", now_sec - 35 * 86_400);
        prune_table_chunked(&conn, "node_traffic_sample", "bucket", now_sec - 180 * 86_400);
        prune_table_chunked(&conn, "subscription_traffic", "hour", now_sec - 180 * 86_400);
        prune_table_chunked(&conn, "statistics_flow", "created_time", now - 180 * 86_400_000);
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE subscription (
                id INTEGER PRIMARY KEY,
                source_all INTEGER NOT NULL DEFAULT 0,
                inbound_ids TEXT NOT NULL DEFAULT '',
                source_ids TEXT NOT NULL DEFAULT '',
                group_ids TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE node_group (
                id INTEGER PRIMARY KEY,
                source_all INTEGER NOT NULL DEFAULT 0,
                inbound_ids TEXT NOT NULL DEFAULT '',
                source_ids TEXT NOT NULL DEFAULT ''
            );",
        )
        .unwrap();
        conn
    }

    #[test]
    fn selector_matches_by_inbound_source_and_all() {
        // Node has inbound 10 (local) and inbound 11 from remote source 7.
        let node_inbounds = vec![(10, 0), (11, 7)];
        assert!(InboundSelector::new(false, "10", "").matches_node(&node_inbounds));
        assert!(InboundSelector::new(false, "", "7").matches_node(&node_inbounds));
        assert!(InboundSelector::new(true, "", "").matches_node(&node_inbounds));
        assert!(!InboundSelector::new(false, "99", "8").matches_node(&node_inbounds));
        // source_id 0 must not match an explicit "0" in source_ids.
        assert!(!InboundSelector::new(false, "", "0").matches_node(&[(10, 0)]));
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
        let node_inbounds = vec![(10, 0)];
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
        let node_inbounds = vec![(10, 0)];
        assert!(!subscription_served_by_node(&conn, 1, &node_inbounds));

        conn.execute("UPDATE node_group SET inbound_ids = '10' WHERE id = 5", [])
            .unwrap();
        assert!(subscription_served_by_node(&conn, 1, &node_inbounds));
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
    fn region_detect_enabled_parsing() {
        assert!(region_detect_enabled(None));
        assert!(region_detect_enabled(Some("true")));
        assert!(region_detect_enabled(Some("1")));
        assert!(!region_detect_enabled(Some("false")));
        assert!(!region_detect_enabled(Some(" FALSE ")));
        assert!(!region_detect_enabled(Some("0")));
        assert!(!region_detect_enabled(Some("off")));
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
    fn link_anomaly_per_node_opt_out() {
        assert!(node_link_anomaly_enabled(""));
        assert!(node_link_anomaly_enabled("not json"));
        assert!(node_link_anomaly_enabled("{}"));
        assert!(node_link_anomaly_enabled(r#"{"link_anomaly":true}"#));
        assert!(!node_link_anomaly_enabled(r#"{"link_anomaly":false}"#));
        assert!(node_link_anomaly_enabled(r#"{"node_offline":false}"#));
    }

    #[test]
    fn link_alert_state_machine() {
        let mut st = LinkAlertState::default();
        let t0 = 10_000_000i64;
        // Two bad samples: no alert yet; same sample re-evaluated
        // (reference cadence) does not advance the streak.
        assert_eq!(advance_link_alert(&mut st, "bad", t0, t0), None);
        assert_eq!(advance_link_alert(&mut st, "bad", t0, t0), None);
        assert_eq!(advance_link_alert(&mut st, "warn", t0 + 10_000, t0 + 10_000), None);
        // Third consecutive bad/warn fires.
        assert_eq!(
            advance_link_alert(&mut st, "bad", t0 + 20_000, t0 + 20_000),
            Some(LinkAlertAction::Anomaly)
        );
        // Still bad while alerting: no repeat.
        assert_eq!(advance_link_alert(&mut st, "bad", t0 + 30_000, t0 + 30_000), None);
        // One ok is not recovery; second consecutive ok is.
        assert_eq!(advance_link_alert(&mut st, "ok", t0 + 40_000, t0 + 40_000), None);
        assert_eq!(
            advance_link_alert(&mut st, "ok", t0 + 50_000, t0 + 50_000),
            Some(LinkAlertAction::Recovery)
        );
        // Flap back to bad inside the 30min cooldown: suppressed...
        for i in 0..3 {
            let ts = t0 + 60_000 + i * 10_000;
            assert_eq!(advance_link_alert(&mut st, "bad", ts, ts), None);
        }
        // ...but fires once the cooldown has passed and it is still bad.
        let ts = t0 + 20_000 + LINK_ALERT_COOLDOWN_MS + 10_000;
        assert_eq!(
            advance_link_alert(&mut st, "bad", ts, ts),
            Some(LinkAlertAction::Anomaly)
        );
        // Unknown never advances.
        let mut st2 = LinkAlertState::default();
        assert_eq!(advance_link_alert(&mut st2, "unknown", t0, t0), None);
        assert_eq!(st2.bad_streak, 0);
        // An ok sample resets the bad streak.
        let mut st3 = LinkAlertState::default();
        assert_eq!(advance_link_alert(&mut st3, "bad", t0, t0), None);
        assert_eq!(advance_link_alert(&mut st3, "bad", t0 + 1, t0 + 1), None);
        assert_eq!(advance_link_alert(&mut st3, "ok", t0 + 2, t0 + 2), None);
        assert_eq!(advance_link_alert(&mut st3, "bad", t0 + 3, t0 + 3), None);
        assert_eq!(advance_link_alert(&mut st3, "bad", t0 + 4, t0 + 4), None);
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
}

/// No-op on RC (topology link measurements replace legacy ENTRY_PROBE_CACHE).
pub fn remove_entry_probe_cache(_tunnel_id: i64) {}
