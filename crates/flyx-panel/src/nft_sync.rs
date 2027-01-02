use crate::kernel::render::sanitize_kernel_last_error;
use crate::state::{ActiveIdGuard, AppState};
use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use flyx_common::nft::{
    normalize_allowed_source, parse_multi_target, plan_hashes, COUNTER_DIR_FROM_TARGET,
    COUNTER_DIR_TO_TARGET, MAX_ALLOWED_SOURCES,
};
use flyx_common::protocol::{
    normalized_strategy, NftBlockRequest, NftForwardCollectResponse, NftForwardPlan,
    NftForwardRule, NftTarget,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::time::Duration;
use tracing::warn;


// ─── M2: counter delta sanity ────────────────────────────────────────────
// A counter delta cannot exceed what a physical link could carry since
// the previous sample. 10 Gbit/s per counter direction is generous for
// the VPS-class nodes this panel manages; anything faster is fabricated
// or corrupted and is clamped to the cap (baseline still advances so
// one bad sample cannot wedge billing forever, and a genuinely fast
// link above 10 Gbit/s is billed at the cap instead of for free).
// First samples / generation
// resets have no elapsed window, so they get a fixed 1 TiB ceiling
// (~13 minutes at 10 Gbit/s of accumulated traffic).
pub(crate) const MAX_COUNTER_BYTES_PER_SEC: i64 = 1_250_000_000; // 10 Gbit/s
pub(crate) const MAX_FIRST_SAMPLE_DELTA: i64 = 1 << 40; // 1 TiB
pub(crate) const MAX_TELEMETRY_SAMPLES: usize = 8192;

/// Compute a billing delta from a cumulative counter.
///
/// `prev` is `(bytes, generation_or_epoch, collected_ms)`. Returns the
/// delta to bill; over-cap deltas are clamped to the cap with a
/// warning, and the caller still advances the baseline to `cur`.
pub(crate) fn capped_counter_delta(
    cur: i64,
    prev: Option<(i64, &str, i64)>,
    _generation: &str,
    now_ms: i64,
    context: &str,
) -> i64 {
    if cur < 0 {
        warn!(context, cur, "discarding negative counter sample");
        return 0;
    }
    let (raw_delta, cap) = match prev {
        None => (cur, MAX_FIRST_SAMPLE_DELTA),
        Some((prev_bytes, _prev_gen, prev_ms)) => {
            // Cap is proportional to the actual elapsed window. The
            // old whole-second rounding with a 1s floor let a
            // malicious agent reporting every 100ms bill 10x the
            // physical rate per counter (each report got a full
            // second of cap). +10% and a 1 MiB burst allowance cover
            // collect/ingest timestamp jitter on the normal 10s
            // telemetry cadence without reopening the amplification.
            let elapsed_ms = (now_ms - prev_ms).max(0) as i128;
            let window_cap = (((elapsed_ms * MAX_COUNTER_BYTES_PER_SEC as i128 / 1000)
                * 11
                / 10
                + (1 << 20))
            .min(i64::MAX as i128 / 2)) as i64;
            if cur >= prev_bytes {
                // Monotonic cumulative total (agent settles offsets across
                // plan generations): bill the difference even when the
                // generation changed, otherwise every re-apply would
                // double-bill the whole history.
                (cur.saturating_sub(prev_bytes), window_cap)
            } else {
                // Rollback (counter reset / new epoch / agent restart reusing a
                // persisted plan): treat current value as post-reset
                // traffic, bounded by the elapsed window so flip-flopping
                // values cannot bill faster than the link rate.
                (cur, window_cap)
            }
        }
    };
    if raw_delta > cap {
        warn!(
            context,
            raw_delta,
            cap,
            "clamping counter delta to physical-rate cap"
        );
        return cap;
    }
    raw_delta.max(0)
}

/// Saturating SQL increment fragment: `col = CASE WHEN col > MAX - ?n
/// THEN MAX ELSE col + ?n END` — plain `col + ?n` raises SQLite integer
/// overflow (and previously could wrap billing totals negative).
pub(crate) fn sat_add_sql(col: &str, param: &str) -> String {
    format!(
        "{col} = CASE WHEN {col} > {} - {param} THEN {} ELSE {col} + {param} END",
        i64::MAX / 2,
        i64::MAX / 2
    )
}

fn generation_base(generation: &str) -> &str {
    // Agent appends "-dns<ts>" when it re-resolves target domains.
    generation.split("-dns").next().unwrap_or(generation)
}

fn record_build_warnings(state: &AppState, node_id: i64, warnings: &[String]) {
    if let Ok(mut map) = state.nft_runtime.build_warnings_by_node.lock() {
        if warnings.is_empty() {
            map.remove(&node_id);
        } else {
            map.insert(
                node_id,
                warnings.join("; ").chars().take(512).collect(),
            );
        }
    }
}

fn record_sync_error(state: &AppState, node_id: i64, error: &str) {
    if let Ok(mut map) = state.nft_runtime.sync_errors_by_node.lock() {
        if error.is_empty() {
            map.remove(&node_id);
        } else {
            map.insert(node_id, error.to_string());
        }
    }
}

fn clear_sync_error(state: &AppState, node_id: i64) {
    if let Ok(mut map) = state.nft_runtime.sync_errors_by_node.lock() {
        map.remove(&node_id);
    }
}

fn clear_build_warnings(state: &AppState, node_id: i64) {
    if let Ok(mut map) = state.nft_runtime.build_warnings_by_node.lock() {
        map.remove(&node_id);
    }
}

/// The nft identity of a node row: its forward mode plus the
/// secret its agent session authenticated with. A sync or ingest
/// captures this when it starts and rechecks it before recording
/// anything, so work dispatched under an identity that has since
/// ended (secret rotation, external switch, import overwrite,
/// deletion / id reuse) cannot write the old agent's error,
/// generation, bindings, or resync attempts back onto the row.
#[derive(Clone, PartialEq, Eq)]
struct NodeNftIdentity {
    forward_mode: String,
    secret: String,
}

impl NodeNftIdentity {
    fn is_external(&self) -> bool {
        self.forward_mode == "external"
    }
}

/// Per-node gate serializing `forget_node_nft_state` against every
/// retained-state writeback (sync success/failure recording,
/// telemetry ingest, nftables test/clear error writes, quota
/// block markers). The per-node nft lock alone cannot do this:
/// forget runs from route handlers that must not wait out an
/// in-flight apply (up to the 60s command timeout), and ingest
/// never takes that lock. Instead the gate is held only for the
/// brief recheck-and-record sections: either a writeback lands
/// before forget (which then clears it) or after forget (when
/// the identity recheck sees the new/missing/external row and
/// drops it, without clearing state the new identity recorded).
/// Lock order is nft lock -> identity gate; ingest and forget
/// take the gate only, so no inversion is possible.
fn node_nft_identity_gate(state: &AppState, node_id: i64) -> Arc<StdMutex<()>> {
    let mut map = state
        .nft_runtime
        .identity_gates
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.entry(node_id)
        .or_insert_with(|| Arc::new(StdMutex::new(())))
        .clone()
}

/// Current identity of `node_id`, or `None` when the row is gone.
fn read_node_nft_identity(state: &AppState, node_id: i64) -> Result<Option<NodeNftIdentity>> {
    let conn = state.db.get()?;
    let row = conn
        .query_row(
            "SELECT COALESCE(forward_mode, 'agent'), COALESCE(secret, '')
             FROM node WHERE id = ?1",
            params![node_id],
            |r| {
                Ok(NodeNftIdentity {
                    forward_mode: r.get(0)?,
                    secret: r.get(1)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

/// Whether `identity` is still the node's current identity.
/// A DB failure counts as "not current": recording is dropped
/// rather than risk writing onto a row whose identity could not
/// be verified (the next sync/ingest retries).
fn node_nft_identity_current(state: &AppState, node_id: i64, identity: &NodeNftIdentity) -> bool {
    matches!(read_node_nft_identity(state, node_id), Ok(Some(current)) if current == *identity)
}

/// Drop the retained panel-side sync failure and build warnings
/// and clear the node's stored `nft_error` (optionally with its
/// rule bindings, in the same transaction). For paths where no
/// nft state remains to report: a successful agent clear (the
/// missing/external no-op forgets all four retained tables
/// instead). The in-memory
/// retained state is dropped only after the DB write commits —
/// on a DB failure it stays, so the next ingest/sync re-merges
/// it into `nft_error` instead of the failure vanishing while
/// the row still shows it.
fn clear_retained_nft_error_state(
    state: &AppState,
    node_id: i64,
    delete_bindings: bool,
) -> Result<()> {
    let mut conn = state.db.get()?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if delete_bindings {
        tx.execute(
            "DELETE FROM nft_rule_binding WHERE node_id = ?1",
            params![node_id],
        )?;
        tx.execute(
            "DELETE FROM forward_unblock_pending WHERE node_id = ?1",
            params![node_id],
        )?;
        tx.execute(
            "UPDATE node SET nft_error = '', nft_generation = '' WHERE id = ?1",
            params![node_id],
        )?;
    } else {
        tx.execute(
            "UPDATE node SET nft_error = '' WHERE id = ?1",
            params![node_id],
        )?;
    }
    tx.commit()?;
    clear_sync_error(state, node_id);
    clear_build_warnings(state, node_id);
    Ok(())
}

/// Forget every retained panel-side nft state for a node whose
/// nft identity has ended: the sync failure, build warnings,
/// dispatched generation, and background-resync attempt count.
/// Without this the in-memory maps outlive the node row — a
/// deleted node's id reused by a backup import (or a node
/// switched to external / overwritten with a new secret) would
/// inherit the old agent's retained error (re-merged into
/// `nft_error` at the next ingest), reject the new agent's
/// counter samples for a generation it never dispatched, and
/// start with its resync budget already spent.
///
/// `clear_db_state` additionally clears the stored `nft_error`,
/// `nft_generation`, and rule bindings in one transaction, for
/// callers where the node row survives (external switch, import overwrite);
/// node deletion passes `false` because the row and bindings
/// are already gone. When the DB clear is requested the
/// in-memory state is dropped only after it commits — on a DB
/// failure it stays (and the error is returned) so the failure
/// does not vanish from memory while the row still shows it,
/// matching `clear_retained_nft_error_state`.
///
/// Serialized on the per-node identity gate against sync/ingest
/// writebacks (see `node_nft_identity_gates`): a writeback that
/// started under the ended identity either lands before this
/// clear (and is wiped by it) or rechecks after it and drops.
pub fn forget_node_nft_state(
    state: &AppState,
    node_id: i64,
    clear_db_state: bool,
) -> Result<()> {
    let gate = node_nft_identity_gate(state, node_id);
    let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    forget_node_nft_state_locked(state, node_id, clear_db_state)
}

/// `forget_node_nft_state` for callers already holding the
/// node's identity gate.
fn forget_node_nft_state_locked(
    state: &AppState,
    node_id: i64,
    clear_db_state: bool,
) -> Result<()> {
    if clear_db_state {
        let mut conn = state.db.get()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM nft_rule_binding WHERE node_id = ?1",
            params![node_id],
        )?;
        // Preserve pending unblocks for agent nodes (secret rotation /
        // backup import overwrite keep the node's forwards). Drop them
        // only when the node row is gone or switched to external mode.
        let keep_pending: bool = tx
            .query_row(
                "SELECT COALESCE(forward_mode, 'agent') != 'external' FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            != 0;
        if !keep_pending {
            tx.execute(
                "DELETE FROM forward_unblock_pending WHERE node_id = ?1",
                params![node_id],
            )?;
        }
        tx.execute(
            "UPDATE node SET nft_error = '', nft_generation = '' WHERE id = ?1",
            params![node_id],
        )?;
        tx.commit()?;
    }
    clear_sync_error(state, node_id);
    clear_build_warnings(state, node_id);
    if let Ok(mut map) = state.nft_runtime.dispatched_generations.lock() {
        map.remove(&node_id);
    }
    clear_nft_resync_attempts(state, node_id);
    if let Ok(mut map) = state.nft_runtime.pause_retry_backoff.lock() {
        map.remove(&node_id);
    }
    if let Ok(mut map) = state.draining_unblock_locks.try_write() {
        if map
            .get(&node_id)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            map.remove(&node_id);
        }
    }
    Ok(())
}

/// Seed all four retained nft state tables for `node_id`
/// (route tests for the forget lifecycle).
#[cfg(test)]
pub(crate) fn seed_retained_node_nft_state_for_test(state: &AppState, node_id: i64) {
    record_sync_error(state, node_id, "retained sync failure");
    record_build_warnings(state, node_id, &["retained build warning".to_string()]);
    record_dispatched_generation(&state.nft_runtime, node_id, "g-retained-old");
    if let Ok(mut map) = state.nft_runtime.resync_attempts.lock() {
        map.insert(node_id, 3);
    }
}

/// `(sync error, build warnings, dispatched generation,
/// resync attempts)` retained for `node_id`.
#[cfg(test)]
pub(crate) fn retained_node_nft_state_for_test(
    state: &AppState,
    node_id: i64,
) -> (bool, bool, bool, u32) {
    let has = |map: &StdMutex<HashMap<i64, String>>| {
        map.lock().map(|m| m.contains_key(&node_id)).unwrap_or(false)
    };
    (
        has(&state.nft_runtime.sync_errors_by_node),
        has(&state.nft_runtime.build_warnings_by_node),
        has(&state.nft_runtime.dispatched_generations),
        state
            .nft_runtime
            .resync_attempts
            .lock()
            .map(|m| m.get(&node_id).copied().unwrap_or(0))
            .unwrap_or(0),
    )
}

/// nft_error as ingest should store it: the retained panel-side
/// sync failure and build warnings merged with the agent's collect
/// error, deduplicated, so no source overwrites another.
fn merged_nft_error(state: &AppState, node_id: i64, agent_error: &str) -> String {
    let sync_error = state
        .nft_runtime
        .sync_errors_by_node
        .lock()
        .ok()
        .and_then(|map| map.get(&node_id).cloned())
        .unwrap_or_default();
    let build_warning = state
        .nft_runtime
        .build_warnings_by_node
        .lock()
        .ok()
        .and_then(|map| map.get(&node_id).cloned())
        .unwrap_or_default();
    let mut parts: Vec<String> = Vec::new();
    for part in [sync_error, build_warning, agent_error.to_string()] {
        let part = part.trim().to_string();
        if !part.is_empty() && !parts.contains(&part) {
            parts.push(part);
        }
    }
    sanitize_kernel_last_error(&parts.join("; "))
}

fn record_dispatched_generation(
    runtime: &crate::state::NftRuntimeState,
    node_id: i64,
    generation: &str,
) {
    if let Ok(mut map) = runtime.dispatched_generations.lock() {
        map.insert(node_id, generation_base(generation).to_string());
    }
}

/// Ok(true) = sample generation matches (or was adopted); Ok(false) =
/// mismatch, ignore the sample without advancing its baseline. The
/// in-memory map is preferred; when absent (panel restart) the
/// persisted `node.nft_generation` is enforced. Adoption only
/// happens when neither exists (e.g. a node whose first sync
/// predates the persisted column).
fn generation_accepted(
    runtime: &crate::state::NftRuntimeState,
    node_id: i64,
    generation: &str,
    persisted: &str,
) -> bool {
    if generation.is_empty() || generation.len() > 64 {
        return false;
    }
    let base = generation_base(generation);
    let Ok(mut map) = runtime.dispatched_generations.lock() else {
        return false;
    };
    let expected = map
        .get(&node_id)
        .filter(|value| !value.is_empty())
        .cloned()
        .or_else(|| (!persisted.is_empty()).then(|| persisted.to_string()));
    match expected {
        Some(expected) if expected == base => {
            map.insert(node_id, base.to_string());
            true
        }
        Some(_) => false,
        None => {
            map.insert(node_id, base.to_string());
            true
        }
    }
}

fn clear_nft_resync_attempts(state: &AppState, node_id: i64) {
    if let Ok(mut map) = state.nft_runtime.resync_attempts.lock() {
        map.remove(&node_id);
    }
}

/// Reserve one background-resync attempt: bump the retained
/// attempt count and return the attempt to spawn, or `None`
/// when the budget is spent. Split from spawning so sync failure
/// recording can reserve inside the identity gate — reserving
/// after the gate drops would let a forget in between clear the
/// count and the reservation then re-pollute the new identity.
fn reserve_nft_resync_attempt(state: &AppState, node_id: i64) -> Option<u32> {
    let attempt = {
        let Ok(mut map) = state.nft_runtime.resync_attempts.lock() else {
            return None;
        };
        let entry = map.entry(node_id).or_insert(0);
        *entry += 1;
        *entry
    };
    if attempt > 5 {
        warn!(node_id, attempt, "nft resync retries exhausted; waiting for next write/reconnect");
        return None;
    }
    Some(attempt)
}

fn spawn_nft_resync(state: &AppState, node_id: i64, attempt: u32) {
    let st = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30 * u64::from(attempt))).await;
        if st.ws.is_node_online(node_id).await {
            if let Err(err) = sync_node_nft_forwards(&st, node_id).await {
                warn!(node_id, attempt, %err, "background nft resync failed");
            }
        }
    });
}

/// Pull the node's current forward counters and bill them now. Used
/// before deleting forwards so tail traffic since the last telemetry
/// tick is not lost when the forward rows disappear (H8). Best
/// effort: an offline node cannot be collected and deletion proceeds.
pub async fn collect_node_nft_counters(state: &AppState, node_id: i64) {
    if !state.ws.is_node_online(node_id).await {
        return;
    }
    // Capture the identity the collect is dispatched under; if
    // it ends while the command is in flight (rotation, external
    // switch, deletion), ingest drops the reply instead of
    // writing the old agent's generation/error back.
    let identity = match read_node_nft_identity(state, node_id) {
        Ok(Some(identity)) if !identity.is_external() => identity,
        _ => return,
    };
    match state
        .ws
        .send_command(
            node_id,
            "NftForwardCollect",
            serde_json::json!({}),
            Duration::from_secs(10),
        )
        .await
    {
        Ok(resp) if resp.success => {
            if let Some(data) = resp.data {
                match serde_json::from_value::<NftForwardCollectResponse>(data) {
                    Ok(collect) => {
                        ingest_nft_counters(state, node_id, &identity.secret, &collect)
                    }
                    Err(err) => warn!(node_id, %err, "pre-delete counter collect: bad payload"),
                }
            }
        }
        Ok(resp) => warn!(node_id, message = %resp.message, "pre-delete counter collect failed"),
        Err(err) => warn!(node_id, %err, "pre-delete counter collect failed"),
    }
}

/// Registered source set of a previous-hop node: the addresses its
/// forwarded traffic may legitimately arrive from. Only IP literals
/// count — a domain connect/server address is never resolved here
/// (DNS answers change and could be rebound; the admin registers
/// the real egress IPs in extra_ips instead). `extra_ips` may carry
/// CIDRs; an `interface_name` that is an IP literal is the node's
/// SNAT egress and must be allowed or its own traffic is dropped.
fn registered_source_set(
    connect_ip: &str,
    server_ip: &str,
    server_ip_v4: &str,
    server_ip_v6: &str,
    extra_ips: &str,
    interface_name: &str,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    // Loopback/unspecified/multicast addresses are never a legitimate
    // entry-hop egress and would let local processes on the intermediate
    // node bypass the source restriction (127.0.0.1 would match all
    // local TCP connections to the intermediate port).
    let usable = |canon: &str| -> bool {
        let ip_part = canon.split('/').next().unwrap_or("");
        ip_part
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
    };
    let mut push_plain = |raw: &str, set: &mut BTreeSet<String>| {
        let v = raw.trim().trim_start_matches('[').trim_end_matches(']');
        if v.parse::<std::net::IpAddr>().is_ok() {
            if let Some(canon) = normalize_allowed_source(v) {
                if usable(&canon) {
                    set.insert(canon);
                }
            }
        }
    };
    push_plain(connect_ip, &mut set);
    push_plain(server_ip, &mut set);
    push_plain(server_ip_v4, &mut set);
    push_plain(server_ip_v6, &mut set);
    push_plain(interface_name, &mut set);
    for tok in extra_ips.split([',', ';', '\n', ' ', '\t']) {
        if let Some(canon) = normalize_allowed_source(tok) {
            if usable(&canon) {
                set.insert(canon);
            }
        }
    }
    set.into_iter().collect()
}

/// Ordered `(node_id, explicit connect_ip)` chain hops of a tunnel,
/// same ordering as `load_tunnel_hops` (entry, chain by inx, exit),
/// so index `hop_index - 1` is the previous hop of a forward_port.
fn tunnel_chain_connect_ips(conn: &Connection, tunnel_id: i64) -> Vec<(i64, String)> {
    let Ok(mut stmt) = conn.prepare(
        "SELECT ct.node_id, COALESCE(ct.connect_ip, '')
         FROM chain_tunnel ct
         WHERE ct.tunnel_id = ?1
         ORDER BY CASE ct.chain_type WHEN '1' THEN 1 WHEN '2' THEN 2 WHEN '3' THEN 3 ELSE 4 END ASC,
                  COALESCE(ct.inx, 0) ASC, ct.id ASC",
    ) else {
        return Vec::new();
    };
    stmt.query_map(params![tunnel_id], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })
    .ok()
    .map(|it| it.flatten().collect())
    .unwrap_or_default()
}

/// Nodes whose forward rules are source-restricted by
/// `changed_node_id` as the previous hop (downstream hops). Their
/// plans embed the changed node's registered addresses, so an
/// address edit must re-sync them, not just the edited node.
pub(crate) fn downstream_hop_node_ids(conn: &Connection, changed_node_id: i64) -> Vec<i64> {
    let Ok(mut stmt) = conn.prepare(
        "SELECT DISTINCT fp.node_id
         FROM forward_port fp
         JOIN forward_port prev
           ON prev.forward_id = fp.forward_id AND prev.hop_index = fp.hop_index - 1
         WHERE prev.node_id = ?1 AND fp.hop_index >= 1",
    ) else {
        return Vec::new();
    };
    stmt.query_map(params![changed_node_id], |r| r.get::<_, i64>(0))
        .ok()
        .map(|it| it.flatten().filter(|id| *id > 0).collect())
        .unwrap_or_default()
}

/// Fire-and-forget re-sync of downstream hop nodes after a node's
/// registered addresses change (extra_ips / interface_name /
/// server_ip*), mirroring `spawn_sync_firewalls_referencing_node`.
pub fn spawn_sync_downstream_hops(state: AppState, changed_node_id: i64) {
    tokio::spawn(async move {
        let target_ids: Vec<i64> = {
            let Ok(conn) = state.db.get() else { return };
            downstream_hop_node_ids(&conn, changed_node_id)
        };
        for nid in target_ids {
            if state.ws.is_node_online(nid).await {
                if let Err(err) = sync_node_nft_forwards(&state, nid).await {
                    warn!(node_id = nid, changed_node_id, %err, "re-sync downstream hop after node address change failed");
                }
            }
        }
    });
}

/// Warning when the plan carries source restrictions but the node's
/// agent predates them (older agents ignore `allowed_sources`, so
/// the intermediate ports stay open to anyone until upgraded).
/// Same-version gate as iperf: agent must be at least the panel's
/// version; unknown agent version warns instead of assuming.
fn old_agent_restrict_warning(
    conn: &Connection,
    node_id: i64,
    panel_version: &str,
    plan: &NftForwardPlan,
) -> Option<String> {
    if !plan.rules.iter().any(|r| !r.allowed_sources.is_empty()) {
        return None;
    }
    let agent_version: String = conn
        .query_row(
            "SELECT COALESCE(version, '') FROM node WHERE id = ?1",
            params![node_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or_default();
    let Some(agent) = crate::routes::node::normalize_release_version(&agent_version) else {
        return Some(
            "agent 版本未知，中间跳源限制可能不生效（旧 agent 会忽略限制字段），请升级 agent 与面板同版本"
                .to_string(),
        );
    };
    let Some(panel) = crate::routes::node::normalize_release_version(panel_version) else {
        return None;
    };
    if crate::routes::node::is_version_downgrade(&agent, &panel) {
        return Some(format!(
            "agent v{agent} 过旧，中间跳源限制不生效（旧 agent 忽略限制字段，中间/落地端口仍可被任意来源直连），请升级 agent 与面板同版本 v{panel}"
        ));
    }
    None
}

/// Build the node's forward plan. Rules that cannot be built (bad
/// port, unparsable target) are skipped for that rule only and
/// returned as explicit warnings for the caller to surface in
/// nft_error — never silently dropped from the plan.
pub fn build_node_nft_plan(
    conn: &Connection,
    node_id: i64,
) -> Result<(NftForwardPlan, Vec<String>)> {
    // Node-level egress / listen restrictions travel with the plan so
    // the agent renders SNAT + destination-address matches.
    let (egress, tcp_listen_addr, udp_listen_addr): (String, String, String) = conn
        .query_row(
            "SELECT COALESCE(interface_name, ''), COALESCE(tcp_listen_addr, ''), COALESCE(udp_listen_addr, '')
             FROM node WHERE id = ?1",
            params![node_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .unwrap_or_default();

    // Intermediate/landing hops (hop_index >= 1) additionally carry
    // the previous hop's identity + registered addresses so the
    // rule can be source-restricted to it (tunnel.hop_source_restrict:
    // 0=off, 1=auto, 2=force). Without this anyone who learns an
    // intermediate port can bypass the entry hop and connect
    // directly to the middle/landing DNAT.
    struct PlanRow {
        forward_id: i64,
        port: i64,
        in_ip: String,
        remote_addr: String,
        status: i32,
        raw_target_addr: String,
        role_id: i32,
        strategy: String,
        owner_id: i64,
        owner_status: i32,
        owner_exp: i64,
        owner_exists: i32,
        ut_status: i32,
        ut_exp: i64,
        ut_exists: i32,
        hop_index: i64,
        tunnel_id: i64,
        hop_source_restrict: i64,
        prev_node_id: Option<i64>,
        prev_name: String,
        prev_external: bool,
        prev_server_ip: String,
        prev_server_ip_v4: String,
        prev_server_ip_v6: String,
        prev_extra_ips: String,
        prev_interface_name: String,
    }
    let mut stmt = conn.prepare(
        "SELECT f.id, fp.port, COALESCE(fp.in_ip, ''),
                CASE WHEN COALESCE(fp.target_addr, '') != '' THEN fp.target_addr ELSE f.remote_addr END,
                f.status, COALESCE(fp.target_addr, ''), COALESCE(u.role_id, 1),
                COALESCE(f.strategy, 'fifo'), f.user_id,
                COALESCE(u.status, 0), COALESCE(u.exp_time, 0), (u.id IS NOT NULL),
                COALESCE(ut.status, 0), COALESCE(ut.exp_time, 0), (ut.id IS NOT NULL),
                COALESCE(fp.hop_index, 0), f.tunnel_id, COALESCE(t.hop_source_restrict, 1),
                prev.node_id, COALESCE(pn.name, ''),
                COALESCE(pn.forward_mode, 'agent') = 'external',
                COALESCE(pn.server_ip, ''), COALESCE(pn.server_ip_v4, ''),
                COALESCE(pn.server_ip_v6, ''), COALESCE(pn.extra_ips, ''),
                COALESCE(pn.interface_name, '')
         FROM forward f
         JOIN forward_port fp ON fp.forward_id = f.id
         JOIN tunnel t ON t.id = f.tunnel_id
         LEFT JOIN \"user\" u ON u.id = f.user_id
         LEFT JOIN user_tunnel ut ON ut.user_id = f.user_id AND ut.tunnel_id = f.tunnel_id
         LEFT JOIN forward_port prev
           ON prev.id = (SELECT id FROM forward_port
                         WHERE forward_id = f.id AND hop_index = fp.hop_index - 1
                         ORDER BY id ASC LIMIT 1)
         LEFT JOIN node pn ON pn.id = prev.node_id
         WHERE fp.node_id = ?1 AND t.status = 1 AND t.type IN (1, 2)
         ORDER BY fp.port ASC, f.id ASC",
    )?;

    let rows = stmt.query_map(params![node_id], |r| {
        Ok(PlanRow {
            forward_id: r.get(0)?,
            port: r.get(1)?,
            in_ip: r.get(2)?,
            remote_addr: r.get(3)?,
            status: r.get(4)?,
            raw_target_addr: r.get(5)?,
            role_id: r.get(6)?,
            strategy: r.get(7)?,
            owner_id: r.get(8)?,
            owner_status: r.get(9)?,
            owner_exp: r.get(10)?,
            owner_exists: r.get(11)?,
            ut_status: r.get(12)?,
            ut_exp: r.get(13)?,
            ut_exists: r.get(14)?,
            hop_index: r.get(15)?,
            tunnel_id: r.get(16)?,
            hop_source_restrict: r.get(17)?,
            prev_node_id: r.get(18)?,
            prev_name: r.get(19)?,
            prev_external: r.get::<_, i64>(20)? != 0,
            prev_server_ip: r.get(21)?,
            prev_server_ip_v4: r.get(22)?,
            prev_server_ip_v6: r.get(23)?,
            prev_extra_ips: r.get(24)?,
            prev_interface_name: r.get(25)?,
        })
    })?;

    let now = Utc::now().timestamp_millis();
    let mut rules = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut push_warning = |warnings: &mut Vec<String>, w: String| {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    };
    // tunnel_id -> ordered chain hops, loaded lazily for connect_ip.
    let mut chain_cache: HashMap<i64, Vec<(i64, String)>> = HashMap::new();
    for row in rows {
        let row = row?;
        let forward_id = row.forward_id;
        // Revoked tunnel authorization (row deleted), a disabled/
        // expired owner, or a disabled/expired grant pauses the
        // forward in the plan itself — not only in quota enforce.
        let unauthorized = row.owner_id > 0
            && row.role_id != 0
            && (row.owner_exists == 0
                || row.owner_status != 1
                || (row.owner_exp > 0 && row.owner_exp <= now)
                || row.ut_exists == 0
                || row.ut_status != 1
                || (row.ut_exp > 0 && row.ut_exp <= now));
        if row.port <= 0 || row.port > 65535 {
            push_warning(
                &mut warnings,
                format!("转发 {forward_id} 入口端口 {} 不合法，已跳过该规则", row.port),
            );
            continue;
        }
        // Chain hops (target_addr set) are single-target by
        // construction; only the final hop carries the forward's
        // possibly multi-target remote_addr + strategy.
        let parsed = match parse_multi_target(&row.remote_addr) {
            Ok(parsed) if !parsed.is_empty() => parsed,
            _ => {
                push_warning(
                    &mut warnings,
                    format!(
                        "转发 {forward_id} 目标地址 {:?} 解析失败，已跳过该规则",
                        row.remote_addr
                    ),
                );
                continue;
            }
        };
        // IP-literal target families, for the source-restriction
        // family-mismatch warning below (domain targets unknown).
        let target_families: Vec<bool> = parsed
            .iter()
            .filter_map(|(host, _)| {
                host.trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .map(|ip| ip.is_ipv6())
            })
            .collect();
        let (target_host, target_port) = parsed[0].clone();
        let targets = if parsed.len() > 1 {
            parsed
                .into_iter()
                .map(|(host, port)| NftTarget { host, port })
                .collect()
        } else {
            Vec::new()
        };
        let paused = row.status != 1 || unauthorized;
        // Source restriction for intermediate/landing hops. Entry
        // hops (hop 0) face end users and stay unrestricted. Auto
        // (1) restricts only behind an agent previous hop — an
        // external entry's real egress is unknown (it may NAT/SNAT
        // from unregistered addresses), so restricting it by
        // default could cut the tunnel; force (2) restricts it too
        // for admins who know the external hop is a relay/SNAT with
        // registered egress. Off (0) is the escape hatch. Unknown
        // stored values fall back to auto.
        let restrict_mode = match row.hop_source_restrict {
            0 => 0,
            2 => 2,
            _ => 1,
        };
        let mut allowed_sources: Vec<String> = Vec::new();
        if !paused && row.hop_index >= 1 && restrict_mode != 0 {
            match row.prev_node_id {
                None => push_warning(
                    &mut warnings,
                    format!(
                        "转发 {forward_id} 第{}跳缺少上一跳记录，中间跳源限制未生效",
                        row.hop_index
                    ),
                ),
                Some(prev_node_id) => {
                    let should_restrict = restrict_mode == 2 || !row.prev_external;
                    if should_restrict {
                        let chain = chain_cache
                            .entry(row.tunnel_id)
                            .or_insert_with(|| tunnel_chain_connect_ips(conn, row.tunnel_id));
                        // The previous hop's explicit connect_ip: by
                        // chain position when it matches, else the
                        // first chain row for that node.
                        let connect_ip = chain
                            .get((row.hop_index - 1) as usize)
                            .filter(|(nid, _)| *nid == prev_node_id)
                            .or_else(|| chain.iter().find(|(nid, _)| *nid == prev_node_id))
                            .map(|(_, cip)| cip.as_str())
                            .unwrap_or("");
                        let set = registered_source_set(
                            connect_ip,
                            &row.prev_server_ip,
                            &row.prev_server_ip_v4,
                            &row.prev_server_ip_v6,
                            &row.prev_extra_ips,
                            &row.prev_interface_name,
                        );
                        if set.is_empty() {
                            // Fail-open with an explicit warning:
                            // cutting the tunnel because the
                            // previous hop only registered domains
                            // would be worse than the open port,
                            // but it must never be silent.
                            push_warning(
                                &mut warnings,
                                format!(
                                    "上一跳节点「{}」无登记 IP（地址均为域名），中间跳源限制未生效，中间/落地端口仍可被任意来源直连；请在该节点登记 server_ip/extra_ips（真实出口 IP），或在隧道设置关闭源限制",
                                    row.prev_name
                                ),
                            );
                        } else if set.len() > MAX_ALLOWED_SOURCES {
                            push_warning(
                                &mut warnings,
                                format!(
                                    "上一跳节点「{}」登记地址 {} 项超过源限制上限 {MAX_ALLOWED_SOURCES}，中间跳源限制未生效；请精简 extra_ips（可用 CIDR 合并）",
                                    row.prev_name,
                                    set.len()
                                ),
                            );
                        } else {
                            // A target family with no registered
                            // source renders no DNAT (fail-closed
                            // per family); say so instead of the
                            // family silently going dark.
                            for target_v6 in [false, true] {
                                let has_target = target_families.contains(&target_v6);
                                let has_source = set.iter().any(|s| {
                                    s.contains(':') == target_v6
                                });
                                if has_target && !has_source {
                                    push_warning(
                                        &mut warnings,
                                        format!(
                                            "转发 {forward_id} 目标为 {} 但上一跳节点「{}」无登记 {} 来源，该族 DNAT 已按源限制关闭；请登记上一跳 {} 出口 IP（extra_ips）或关闭隧道源限制",
                                            if target_v6 { "IPv6" } else { "IPv4" },
                                            row.prev_name,
                                            if target_v6 { "IPv6" } else { "IPv4" },
                                            if target_v6 { "IPv6" } else { "IPv4" },
                                        ),
                                    );
                                }
                            }
                            allowed_sources = set;
                        }
                    }
                }
            }
        }
        rules.push(NftForwardRule {
            forward_id,
            in_port: row.port as u16,
            bind_ip: row.in_ip.trim().to_string(),
            target_host,
            target_port,
            targets,
            strategy: normalized_strategy(&row.strategy).to_string(),
            protocols: vec!["tcp".to_string(), "udp".to_string()],
            paused,
            allow_private_target: row.role_id == 0 || !row.raw_target_addr.trim().is_empty(),
            allowed_sources,
        });
    }

    for w in &warnings {
        warn!(node_id, "{w}");
    }
    Ok((
        NftForwardPlan {
            generation: format!("g{}", Utc::now().timestamp_millis()),
            node_id,
            rules,
            egress: egress.trim().to_string(),
            tcp_listen_addr: tcp_listen_addr.trim().to_string(),
            udp_listen_addr: udp_listen_addr.trim().to_string(),
        },
        warnings,
    ))
}

/// Record a sync failure only if the identity the sync started
/// under is still current, reserving the background-resync
/// attempt in the same identity-gate section. Returns the
/// attempt to spawn, or `None` when the identity has ended
/// (nothing recorded, no resync — forget owns the cleanup and
/// the new identity syncs on its own reconnect/write) or the
/// resync budget is spent.
fn record_nft_sync_failure_if_current(
    state: &AppState,
    node_id: i64,
    identity: &NodeNftIdentity,
    err_msg: &str,
) -> Option<u32> {
    let gate = node_nft_identity_gate(state, node_id);
    let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !node_nft_identity_current(state, node_id, identity) {
        warn!(
            node_id,
            "dropping nft sync failure record: node identity changed during sync"
        );
        return None;
    }
    record_nft_sync_failure_locked(state, node_id, err_msg);
    reserve_nft_resync_attempt(state, node_id)
}

/// Best-effort record of a sync failure on the node row (and its
/// bindings), symmetric for every failure source — plan build,
/// serialization, transport, and agent-returned failure. A DB
/// failure here is only logged: callers must still schedule the
/// background resync, so this never returns an error that could
/// short-circuit it. Caller must hold the identity gate and
/// have verified the identity is current.
fn record_nft_sync_failure_locked(state: &AppState, node_id: i64, err_msg: &str) {
    let stored_err = sanitize_kernel_last_error(err_msg);
    // Retain panel-side even if the DB write below fails: the next
    // telemetry ingest merges it back into nft_error instead of
    // clearing it with the old plan's clean collect.
    record_sync_error(state, node_id, &stored_err);
    let now = Utc::now().timestamp_millis();
    let recorded = (|| -> Result<()> {
        let mut conn = state.db.get()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE node SET nft_error = ?1 WHERE id = ?2",
            params![stored_err, node_id],
        )?;
        tx.execute(
            "UPDATE nft_rule_binding SET status = 'error', last_error = ?1, updated_time = ?2 WHERE node_id = ?3",
            params![stored_err, now, node_id],
        )?;
        tx.commit()?;
        Ok(())
    })();
    if let Err(db_err) = recorded {
        warn!(node_id, %db_err, "failed to record nft sync error state");
    }
}

pub async fn sync_node_nft_forwards(state: &AppState, node_id: i64) -> Result<()> {
    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;
    // Capture the identity this sync runs under. A missing node
    // is the same no-op as an external one (no agent plan): all
    // four retained tables plus the stored nft_error/bindings
    // are forgotten instead of the sync building an empty plan,
    // failing on the offline agent, and retaining that failure
    // for a future node reusing the id. The check-and-clear
    // runs inside the identity gate so it cannot wipe state a
    // concurrently recreated node's ingest just recorded, and
    // vice versa. Plan-build failures below surface in
    // nft_error and schedule a resync like every other failure
    // source, instead of vanishing into the caller's log while
    // nft_error keeps its last success state.
    let identity = {
        let gate = node_nft_identity_gate(state, node_id);
        let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match read_node_nft_identity(state, node_id)? {
            Some(identity) if !identity.is_external() => identity,
            _ => {
                forget_node_nft_state_locked(state, node_id, true)?;
                return Ok(());
            }
        }
    };
    let built = (|| -> Result<(NftForwardPlan, Vec<String>)> {
        let conn = state.db.get()?;
        build_node_nft_plan(&conn, node_id)
    })();
    let (plan, mut build_warnings) = match built {
        Ok(pair) => pair,
        Err(err) => {
            if let Some(attempt) =
                record_nft_sync_failure_if_current(state, node_id, &identity, &err.to_string())
            {
                spawn_nft_resync(state, node_id, attempt);
            }
            return Err(err);
        }
    };
    // A restricted plan on an old agent is silently unrestricted
    // there; surface that in nft_error like other build warnings.
    if let Ok(conn) = state.db.get() {
        if let Some(w) = old_agent_restrict_warning(&conn, node_id, &state.cfg.version, &plan) {
            if !build_warnings.contains(&w) {
                build_warnings.push(w);
            }
        }
    }
    // Record build warnings only if the identity is still
    // current; if it ended during the build, dispatching the
    // plan would target a session that no longer owns the node
    // (or the new identity's agent), so abort instead.
    {
        let gate = node_nft_identity_gate(state, node_id);
        let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !node_nft_identity_current(state, node_id, &identity) {
            warn!(
                node_id,
                "aborting nft sync: node identity changed during plan build"
            );
            return Err(anyhow!("节点身份已变更，nft 同步已取消"));
        }
        record_build_warnings(state, node_id, &build_warnings);
    }
    let hashes = plan_hashes(&plan);
    let payload = match serde_json::to_value(&plan) {
        Ok(payload) => payload,
        Err(err) => {
            if let Some(attempt) =
                record_nft_sync_failure_if_current(state, node_id, &identity, &err.to_string())
            {
                spawn_nft_resync(state, node_id, attempt);
            }
            return Err(err.into());
        }
    };
    // M2/H8: bind future counter samples to this generation only
    // after the agent confirms the apply. Recording before dispatch
    // made every sample from the still-running old plan mismatch and
    // be dropped (billing blackout) whenever an apply failed.

    let resp = state
        .ws
        .send_command(node_id, "NftForwardApply", payload, Duration::from_secs(60))
        .await;

    let now = Utc::now().timestamp_millis();

    // No `state.db.get()?` before the match: a pool failure there
    // used to return early and skip the background resync for
    // both failure branches below.
    match resp {
        Ok(r) if r.success => {
            // Recheck the identity inside the gate before
            // recording anything: if it ended while the apply
            // was in flight, the generation/bindings/nft_error
            // must not be written back over forget's cleanup
            // (or over state the new identity already recorded).
            let gate = node_nft_identity_gate(state, node_id);
            let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if !node_nft_identity_current(state, node_id, &identity) {
                warn!(
                    node_id,
                    "dropping nft sync success record: node identity changed during sync"
                );
                return Err(anyhow!("节点身份已变更，nft 同步结果已丢弃"));
            }
            // Agent confirmed: bind the generation immediately so
            // samples from the new plan are accepted.
            record_dispatched_generation(&state.nft_runtime, node_id, &plan.generation);
            clear_nft_resync_attempts(state, node_id);
            // M3: binding writes are one transaction; a DB failure is
            // reported instead of leaving panel state half-applied while
            // claiming success. Retrying sync is idempotent, so a
            // persistence failure also schedules the background
            // resync instead of waiting for the next write/reconnect.
            let persisted = (|| -> Result<()> {
                let mut conn = state.db.get()?;
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                // Skipped-rule warnings stay visible instead of the sync
                // reporting plain success; agent-side partial failures
                // additionally arrive via collect's error field.
                let nft_error = sanitize_kernel_last_error(&build_warnings.join("; "));
                tx.execute(
                    "UPDATE node SET nft_error = ?1, nft_generation = ?2 WHERE id = ?3",
                    params![nft_error, generation_base(&plan.generation), node_id],
                )?;
                let mut active_ids = HashSet::new();
                for rule in &plan.rules {
                    active_ids.insert(rule.forward_id);
                    let hash = hashes.get(&rule.forward_id).cloned().unwrap_or_default();
                    let target_addr = format!("{}:{}", rule.target_host, rule.target_port);
                    tx.execute(
                        "INSERT INTO nft_rule_binding (forward_id, node_id, in_port, protocols, target_addr, bind_ip, rule_hash, status, last_error, applied_time, created_time, updated_time)
                         VALUES (?1, ?2, ?3, 'tcp,udp', ?4, ?5, ?6, 'applied', '', ?7, ?7, ?7)
                         ON CONFLICT(forward_id, node_id) DO UPDATE SET
                            in_port = excluded.in_port,
                            target_addr = excluded.target_addr,
                            bind_ip = excluded.bind_ip,
                            rule_hash = excluded.rule_hash,
                            status = 'applied',
                            last_error = '',
                            applied_time = excluded.applied_time,
                            updated_time = excluded.updated_time",
                        params![
                            rule.forward_id,
                            node_id,
                            rule.in_port as i64,
                            target_addr,
                            rule.bind_ip,
                            hash,
                            now
                        ],
                    )?;
                }
                // Remove stale bindings for this node
                let existing: Vec<i64> = {
                    let mut stmt =
                        tx.prepare("SELECT forward_id FROM nft_rule_binding WHERE node_id = ?1")?;
                    let rows = stmt.query_map(params![node_id], |r| r.get(0))?;
                    rows.collect::<std::result::Result<Vec<_>, _>>()?
                };
                for fid in existing {
                    if !active_ids.contains(&fid) {
                        tx.execute(
                            "DELETE FROM nft_rule_binding WHERE node_id = ?1 AND forward_id = ?2",
                            params![node_id, fid],
                        )?;
                    }
                }
                tx.commit()?;
                Ok(())
            })();
            if let Err(err) = persisted {
                // Agent applied but panel state did not persist:
                // still a sync failure, retained like the others
                // until a sync fully succeeds. Still inside the
                // gate with the identity verified above; reserve
                // the resync here and spawn it after dropping
                // the gate.
                record_nft_sync_failure_locked(state, node_id, &err.to_string());
                let attempt = reserve_nft_resync_attempt(state, node_id);
                drop(_gate);
                if let Some(attempt) = attempt {
                    spawn_nft_resync(state, node_id, attempt);
                }
                return Err(err);
            }
            // A fully successful sync clears the retained
            // panel-side failure (build warnings stay: they are
            // in the nft_error just persisted); telemetry ingest
            // and nftables tests never do.
            clear_sync_error(state, node_id);
            Ok(())
        }
        Ok(r) => {
            let err_msg = if r.message.is_empty() {
                "Agent 下发 nftables 规则失败".to_string()
            } else {
                r.message
            };
            if let Some(attempt) =
                record_nft_sync_failure_if_current(state, node_id, &identity, &err_msg)
            {
                spawn_nft_resync(state, node_id, attempt);
            }
            Err(anyhow!("{err_msg}"))
        }
        Err(err) => {
            // Transport failure (offline / send / timeout) writes
            // node.nft_error symmetrically with an agent-returned
            // failure; previously only the binding rows were
            // marked and the node page kept showing success.
            if let Some(attempt) =
                record_nft_sync_failure_if_current(state, node_id, &identity, &err.to_string())
            {
                spawn_nft_resync(state, node_id, attempt);
            }
            Err(err)
        }
    }
}

/// Whether `forward_id` is currently open (status = 1) in the DB.
/// `None` means the row is missing or the query failed.
#[cfg(test)]
pub(crate) fn forward_status_open(conn: &Connection, forward_id: i64) -> Option<bool> {
    conn.query_row(
        "SELECT status FROM forward WHERE id = ?1",
        params![forward_id],
        |r| r.get::<_, i32>(0),
    )
    .optional()
    .ok()
    .flatten()
    .map(|status| status == 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardPortBlockDesired {
    /// `(forward_id, node_id, port)` is in `forward_port`, `forward.status == 1`,
    /// `tunnel.status == 1`, and owner/`user_tunnel` authorization & quota allow traffic.
    Open,
    /// `(forward_id, node_id, port)` is still in `forward_port`,
    /// but the forward itself is paused (`status != 1`, manual or quota pause).
    /// Pending unblock requests are obsolete and must be cleared.
    Paused,
    /// `(forward_id, node_id, port)` is still in `forward_port` with `forward.status == 1`,
    /// but currently blocked by a reversible policy condition (tunnel disabled/missing,
    /// user missing/disabled/expired/over-quota, or `user_tunnel` missing/disabled/expired/over-quota).
    /// Must NOT unblock now, and MUST KEEP pending so recovery unblocks it later.
    PolicyBlocked,
    /// `(forward_id, node_id, port)` is no longer in `forward_port`
    /// (forward deleted, port changed, or migrated to another node).
    NotOwned,
}

impl ForwardPortBlockDesired {
    pub(crate) fn is_blocked(self) -> bool {
        matches!(self, Self::Paused | Self::PolicyBlocked)
    }
}

/// Evaluate whether `(forward_id, node_id, port)` should be open, paused,
/// policy-blocked, or is no longer owned by `forward_id`. Mirrors
/// `build_node_nft_plan` / `enforce_user_forward_quota` / `user_reset_flow` semantics.
pub(crate) fn forward_port_desired_state(
    conn: &Connection,
    forward_id: i64,
    node_id: i64,
    port: u16,
    now: i64,
) -> Result<ForwardPortBlockDesired> {
    if forward_id <= 0 || node_id <= 0 || port == 0 {
        return Ok(ForwardPortBlockDesired::NotOwned);
    }
    let row: Option<(
        i32,
        i64,
        i32,
        i32,
        i32,
        i32,
        i32,
        i64,
        i64,
        i64,
        i64,
        i64,
        i32,
        i32,
        i64,
        i64,
        i64,
        i64,
        i64,
    )> = conn
        .query_row(
            "SELECT f.status, f.user_id,
                    (t.id IS NOT NULL), COALESCE(t.status, 0),
                    (u.id IS NOT NULL), COALESCE(u.role_id, 1), COALESCE(u.status, 0),
                    COALESCE(u.flow, 0), COALESCE(u.flow_mib, 0),
                    COALESCE(u.in_flow, 0), COALESCE(u.out_flow, 0), COALESCE(u.exp_time, 0),
                    (ut.id IS NOT NULL), COALESCE(ut.status, 0),
                    COALESCE(ut.flow, 0), COALESCE(ut.flow_mib, 0),
                    COALESCE(ut.in_flow, 0), COALESCE(ut.out_flow, 0), COALESCE(ut.exp_time, 0)
             FROM forward_port fp
             JOIN forward f ON f.id = fp.forward_id
             LEFT JOIN tunnel t ON t.id = f.tunnel_id
             LEFT JOIN \"user\" u ON u.id = f.user_id
             LEFT JOIN user_tunnel ut ON ut.user_id = f.user_id AND ut.tunnel_id = f.tunnel_id
             WHERE fp.forward_id = ?1 AND fp.node_id = ?2 AND fp.port = ?3
             LIMIT 1",
            params![forward_id, node_id, port as i64],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                    r.get(14)?,
                    r.get(15)?,
                    r.get(16)?,
                    r.get(17)?,
                    r.get(18)?,
                ))
            },
        )
        .optional()?;
    let Some((
        f_status,
        user_id,
        t_exists,
        t_status,
        u_exists,
        u_role_id,
        u_status,
        u_flow_gb,
        u_flow_mib,
        u_in,
        u_out,
        u_exp,
        ut_exists,
        ut_status,
        ut_flow_gb,
        ut_flow_mib,
        ut_in,
        ut_out,
        ut_exp,
    )) = row
    else {
        return Ok(ForwardPortBlockDesired::NotOwned);
    };
    if f_status != 1 {
        return Ok(ForwardPortBlockDesired::Paused);
    }
    if eval_forward_policy(
        user_id, t_exists, t_status, u_exists, u_role_id, u_status, u_flow_gb, u_flow_mib, u_in,
        u_out, u_exp, ut_exists, ut_status, ut_flow_gb, ut_flow_mib, ut_in, ut_out, ut_exp, now,
    ) {
        Ok(ForwardPortBlockDesired::Open)
    } else {
        Ok(ForwardPortBlockDesired::PolicyBlocked)
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_forward_policy(
    user_id: i64,
    t_exists: i32,
    t_status: i32,
    u_exists: i32,
    u_role_id: i32,
    u_status: i32,
    u_flow_gb: i64,
    u_flow_mib: i64,
    u_in: i64,
    u_out: i64,
    u_exp: i64,
    ut_exists: i32,
    ut_status: i32,
    ut_flow_gb: i64,
    ut_flow_mib: i64,
    ut_in: i64,
    ut_out: i64,
    ut_exp: i64,
    now: i64,
) -> bool {
    if t_exists == 0 || t_status != 1 {
        return false;
    }
    if user_id == 0 {
        return true;
    }
    if u_exists == 0 {
        return false;
    }
    if u_role_id == 0 {
        return true;
    }
    let u_limit = crate::routes::helpers::compute_flow_limit_bytes(u_flow_gb, u_flow_mib);
    let user_blocked = u_status != 1
        || (u_exp > 0 && u_exp <= now)
        || (u_limit > 0 && u_in.saturating_add(u_out) >= u_limit);
    if user_blocked {
        return false;
    }
    let ut_limit = crate::routes::helpers::compute_flow_limit_bytes(ut_flow_gb, ut_flow_mib);
    let tunnel_blocked = ut_exists == 0
        || ut_status != 1
        || (ut_exp > 0 && ut_exp <= now)
        || (ut_limit > 0 && ut_in.saturating_add(ut_out) >= ut_limit);
    !tunnel_blocked
}

/// Restore forwards paused strictly for quota (`status = 0 AND paused_reason = 'quota'`)
/// whose tunnel, owner, and `user_tunnel` grant are all currently allowed.
/// Manual pauses (`'manual'`) and legacy empty-reason pauses (`''`) are NEVER touched.
/// Callers must hold an `Immediate` transaction or savepoint on `tx`.
pub(crate) fn restore_quota_paused_forwards_in_tx(
    tx: &Connection,
    fids: &[i64],
    now: i64,
) -> Result<Vec<i64>> {
    let mut restored = Vec::new();
    for &fid in fids {
        let row: Option<(
            i32,
            String,
            i64,
            i32,
            i32,
            i32,
            i32,
            i32,
            i64,
            i64,
            i64,
            i64,
            i64,
            i32,
            i32,
            i64,
            i64,
            i64,
            i64,
            i64,
        )> = tx
            .query_row(
                "SELECT f.status, COALESCE(f.paused_reason, ''), f.user_id,
                        (t.id IS NOT NULL), COALESCE(t.status, 0),
                        (u.id IS NOT NULL), COALESCE(u.role_id, 1), COALESCE(u.status, 0),
                        COALESCE(u.flow, 0), COALESCE(u.flow_mib, 0),
                        COALESCE(u.in_flow, 0), COALESCE(u.out_flow, 0), COALESCE(u.exp_time, 0),
                        (ut.id IS NOT NULL), COALESCE(ut.status, 0),
                        COALESCE(ut.flow, 0), COALESCE(ut.flow_mib, 0),
                        COALESCE(ut.in_flow, 0), COALESCE(ut.out_flow, 0), COALESCE(ut.exp_time, 0)
                 FROM forward f
                 LEFT JOIN tunnel t ON t.id = f.tunnel_id
                 LEFT JOIN \"user\" u ON u.id = f.user_id
                 LEFT JOIN user_tunnel ut ON ut.user_id = f.user_id AND ut.tunnel_id = f.tunnel_id
                 WHERE f.id = ?1
                 LIMIT 1",
                params![fid],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                        r.get(14)?,
                        r.get(15)?,
                        r.get(16)?,
                        r.get(17)?,
                        r.get(18)?,
                        r.get(19)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            f_status,
            f_reason,
            user_id,
            t_exists,
            t_status,
            u_exists,
            u_role_id,
            u_status,
            u_flow_gb,
            u_flow_mib,
            u_in,
            u_out,
            u_exp,
            ut_exists,
            ut_status,
            ut_flow_gb,
            ut_flow_mib,
            ut_in,
            ut_out,
            ut_exp,
        )) = row
        else {
            continue;
        };
        if f_status != 0 || f_reason != crate::db::FORWARD_PAUSE_QUOTA {
            continue;
        }
        if !eval_forward_policy(
            user_id, t_exists, t_status, u_exists, u_role_id, u_status, u_flow_gb, u_flow_mib,
            u_in, u_out, u_exp, ut_exists, ut_status, ut_flow_gb, ut_flow_mib, ut_in, ut_out,
            ut_exp, now,
        ) {
            continue;
        }
        let updated = tx.execute(
            "UPDATE forward SET status = 1, paused_reason = '', updated_time = ?1
             WHERE id = ?2 AND status = 0 AND paused_reason = ?3",
            params![now, fid, crate::db::FORWARD_PAUSE_QUOTA],
        )?;
        if updated == 1 {
            restored.push(fid);
        }
    }
    Ok(restored)
}

fn port_current_owner_desired_state(
    conn: &Connection,
    node_id: i64,
    port: u16,
    now: i64,
) -> Result<Option<(i64, ForwardPortBlockDesired)>> {
    let owner: Option<i64> = conn
        .query_row(
            "SELECT forward_id FROM forward_port WHERE node_id = ?1 AND port = ?2 LIMIT 1",
            params![node_id, port as i64],
            |r| r.get(0),
        )
        .optional()?;
    let Some(fid) = owner else {
        return Ok(None);
    };
    let desired = forward_port_desired_state(conn, fid, node_id, port, now)?;
    Ok(Some((fid, desired)))
}

fn forward_owns_port_now(
    state: &AppState,
    forward_id: i64,
    node_id: i64,
    port: u16,
) -> Option<bool> {
    let conn = state.db.get().ok()?;
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM forward_port WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3)",
        params![forward_id, node_id, port as i64],
        |r| r.get::<_, i64>(0),
    )
    .ok()
    .map(|v| v != 0)
}

/// Drive one port's agent block state to match the forward's *current*
/// DB ownership, status, and authorization/quota, re-checking after every
/// agent command. This closes both the reset/resume vs manual-pause race
/// and the stale-port-reassignment race.
///
/// `initial_unblock` is the direction the caller intends. No command is
/// dispatched when `(forward_id, node_id, port)` is no longer owned by
/// `forward_id`. An unblock is only dispatched after the DB confirms the
/// forward is open and authorized; if the DB cannot be read during an
/// unblock, the port is left (or put back) blocked. Failures are returned
/// to the caller; terminal non-convergence leaves an owned port blocked.
enum ReconcileOutcome {
    ConvergedOpen,
    ConvergedBlockedClearPending,
    ConvergedBlockedKeepPending,
    ClearedNotOwned,
}

pub async fn reconcile_forward_port_block(
    state: &AppState,
    forward_id: i64,
    node_id: i64,
    port: u16,
    initial_unblock: bool,
) -> Result<()> {
    let _ = reconcile_forward_port_block_outcome(state, forward_id, node_id, port, initial_unblock)
        .await?;
    Ok(())
}

async fn reconcile_forward_port_block_outcome(
    state: &AppState,
    forward_id: i64,
    node_id: i64,
    port: u16,
    initial_unblock: bool,
) -> Result<ReconcileOutcome> {
    let check_state = |state: &AppState| -> Option<ForwardPortBlockDesired> {
        let conn = state.db.get().ok()?;
        let now = Utc::now().timestamp_millis();
        forward_port_desired_state(&conn, forward_id, node_id, port, now).ok()
    };
    let check_current_owner = |state: &AppState| -> Option<Option<(i64, ForwardPortBlockDesired)>> {
        let conn = state.db.get().ok()?;
        let now = Utc::now().timestamp_millis();
        port_current_owner_desired_state(&conn, node_id, port, now).ok()
    };
    let mut unblock = initial_unblock;
    match check_state(state) {
        Some(ForwardPortBlockDesired::NotOwned) => {
            clear_pending_forward_unblock(state, forward_id, node_id, port);
            return Ok(ReconcileOutcome::ClearedNotOwned);
        }
        Some(ForwardPortBlockDesired::Open) => {
            if !unblock {
                return Ok(ReconcileOutcome::ConvergedOpen);
            }
        }
        Some(ForwardPortBlockDesired::Paused) => {
            if unblock {
                clear_pending_forward_unblock(state, forward_id, node_id, port);
                return Ok(ReconcileOutcome::ConvergedBlockedClearPending);
            }
        }
        Some(ForwardPortBlockDesired::PolicyBlocked) => {
            if unblock {
                return Ok(ReconcileOutcome::ConvergedBlockedKeepPending);
            }
        }
        None => {
            if unblock {
                bail!("转发状态不可用，保持端口阻断");
            }
            bail!("转发状态不可用，无法确认端口归属");
        }
    }
    for _ in 0..3 {
        set_forward_port_blocked(state, node_id, port, !unblock).await?;
        match check_state(state) {
            Some(ForwardPortBlockDesired::Open) => {
                if unblock {
                    return Ok(ReconcileOutcome::ConvergedOpen);
                }
                unblock = true;
            }
            Some(ForwardPortBlockDesired::Paused) => {
                if !unblock {
                    clear_pending_forward_unblock(state, forward_id, node_id, port);
                    return Ok(ReconcileOutcome::ConvergedBlockedClearPending);
                }
                unblock = false;
            }
            Some(ForwardPortBlockDesired::PolicyBlocked) => {
                if !unblock {
                    return Ok(ReconcileOutcome::ConvergedBlockedKeepPending);
                }
                unblock = false;
            }
            Some(ForwardPortBlockDesired::NotOwned) => {
                clear_pending_forward_unblock(state, forward_id, node_id, port);
                let owner_state = check_current_owner(state);
                match (unblock, owner_state) {
                    (true, Some(Some((_, d)))) if d.is_blocked() => {
                        set_forward_port_blocked(state, node_id, port, true).await?;
                        return Ok(ReconcileOutcome::ClearedNotOwned);
                    }
                    (false, Some(Some((new_fid, ForwardPortBlockDesired::Open)))) => {
                        if let Err(e) = set_forward_port_blocked(state, node_id, port, false).await
                        {
                            let _ = queue_forward_port_unblock(state, new_fid, node_id, port);
                            return Err(e);
                        }
                        return Ok(ReconcileOutcome::ClearedNotOwned);
                    }
                    (true, None) => {
                        if let Err(e) = set_forward_port_blocked(state, node_id, port, true).await {
                            warn!(
                                forward_id,
                                node_id,
                                port,
                                error = %e,
                                "failed to restore port block after ownership change DB error"
                            );
                        }
                        bail!("转发端口归属变更且新归属不可读，已恢复端口阻断");
                    }
                    _ => return Ok(ReconcileOutcome::ClearedNotOwned),
                }
            }
            None => {
                if unblock {
                    if let Err(e) = set_forward_port_blocked(state, node_id, port, true).await {
                        warn!(
                            forward_id,
                            node_id,
                            port,
                            error = %e,
                            "failed to restore port block after DB recheck failure"
                        );
                    }
                    bail!("转发状态复检失败，已恢复端口阻断");
                }
                return Ok(ReconcileOutcome::ConvergedBlockedKeepPending);
            }
        }
    }
    // Concurrent state changes kept overtaking the command: fail closed
    // unless the port is now unowned or owned by an Open forward.
    let should_block = match check_state(state) {
        Some(ForwardPortBlockDesired::NotOwned) => match check_current_owner(state) {
            Some(Some((new_fid, ForwardPortBlockDesired::Open))) => {
                if let Err(q_err) = queue_forward_port_unblock(state, new_fid, node_id, port) {
                    warn!(
                        old_forward_id = forward_id,
                        new_forward_id = new_fid,
                        node_id,
                        port,
                        error = %q_err,
                        "reconcile non-convergence: failed to queue unblock for new open owner"
                    );
                    bail!("转发端口阻断状态未能与数据库收敛，且新活跃端口入队失败: {q_err}");
                }
                false
            }
            Some(None) => false,
            _ => true,
        },
        _ => true,
    };
    if should_block {
        let _ = set_forward_port_blocked(state, node_id, port, true).await;
    }
    bail!("转发端口阻断状态未能与数据库收敛")
}

fn queue_forward_port_unblock(
    state: &AppState,
    forward_id: i64,
    node_id: i64,
    port: u16,
) -> Result<()> {
    if forward_id <= 0 || node_id <= 0 || port == 0 {
        bail!("待解封记录参数无效");
    }
    let now = Utc::now().timestamp_millis();
    let conn = state.db.get().map_err(|e| {
        warn!(
            forward_id,
            node_id,
            port,
            %e,
            "db unavailable persisting pending forward port unblock"
        );
        anyhow!("数据库不可用，无法持久化待解封记录: {e}")
    })?;
    conn.execute(
        "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(forward_id, node_id, port) DO UPDATE SET
            created_time = excluded.created_time",
        params![forward_id, node_id, port as i64, now],
    )
    .map_err(|e| {
        warn!(
            forward_id,
            node_id,
            port,
            %e,
            "failed to persist pending forward port unblock"
        );
        anyhow!("持久化待解封记录失败: {e}")
    })?;
    Ok(())
}

fn clear_pending_forward_unblock(state: &AppState, forward_id: i64, node_id: i64, port: u16) {
    if let Ok(conn) = state.db.get() {
        if let Err(e) = conn.execute(
            "DELETE FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3",
            params![forward_id, node_id, port as i64],
        ) {
            warn!(
                forward_id,
                node_id,
                port,
                %e,
                "failed to clear pending forward port unblock"
            );
        }
    }
}

/// Reconcile one port toward open, persisting a durable retry when the
/// node is offline or the agent command cannot converge. Replay happens
/// on reconnect (and periodically while the node is online), otherwise
/// an offline resume/reset/reused-port create would leave the agent's
/// quota block in place forever because a later plan apply deliberately
/// preserves it.
pub async fn unblock_forward_port_or_queue(
    state: &AppState,
    forward_id: i64,
    node_id: i64,
    port: u16,
) -> Result<()> {
    {
        let conn = state.db.get()?;
        let now = Utc::now().timestamp_millis();
        match forward_port_desired_state(&conn, forward_id, node_id, port, now)? {
            ForwardPortBlockDesired::NotOwned | ForwardPortBlockDesired::Paused => {
                clear_pending_forward_unblock(state, forward_id, node_id, port);
                return Ok(());
            }
            ForwardPortBlockDesired::PolicyBlocked => {
                // Keep/persist pending so lifting the policy condition
                // (monthly reset, quota raise, grant restore, tunnel enable)
                // converges via drain or recovery without unblocking now.
                queue_forward_port_unblock(state, forward_id, node_id, port)?;
                return Ok(());
            }
            ForwardPortBlockDesired::Open => {}
        }
    }
    if !state.ws.is_node_online(node_id).await {
        queue_forward_port_unblock(state, forward_id, node_id, port)?;
        return Ok(());
    }
    match reconcile_forward_port_block_outcome(state, forward_id, node_id, port, true).await {
        Ok(ReconcileOutcome::ConvergedBlockedKeepPending) => {
            let _ = queue_forward_port_unblock(state, forward_id, node_id, port);
            Ok(())
        }
        Ok(
            ReconcileOutcome::ConvergedOpen
            | ReconcileOutcome::ConvergedBlockedClearPending
            | ReconcileOutcome::ClearedNotOwned,
        ) => {
            clear_pending_forward_unblock(state, forward_id, node_id, port);
            Ok(())
        }
        Err(e) => {
            if let Ok(conn) = state.db.get() {
                let now = Utc::now().timestamp_millis();
                if matches!(
                    forward_port_desired_state(&conn, forward_id, node_id, port, now),
                    Ok(ForwardPortBlockDesired::Paused | ForwardPortBlockDesired::NotOwned)
                ) {
                    clear_pending_forward_unblock(state, forward_id, node_id, port);
                    return Ok(());
                }
            }
            if let Err(q_err) = queue_forward_port_unblock(state, forward_id, node_id, port) {
                return Err(anyhow!("{e}；且持久化待解封记录失败: {q_err}"));
            }
            Err(e)
        }
    }
}

/// Replay durable port-unblock requests for one (re)connected node.
/// Re-checks live port ownership, forward/tunnel status, and quota/auth
/// before every command so a stale/reused/paused/unauthorized forward is
/// never opened. Serializes per node on an async mutex so explicit callers
/// wait for completion instead of returning a false `Ok`.
pub async fn drain_pending_forward_unblocks(state: &AppState, node_id: i64) -> Result<()> {
    drain_pending_forward_unblocks_inner(state, node_id, true).await
}

async fn drain_pending_forward_unblocks_inner(
    state: &AppState,
    node_id: i64,
    wait_for_lock: bool,
) -> Result<()> {
    if !state.ws.is_node_online(node_id).await {
        return Ok(());
    }
    let lock = state.node_unblock_drain_lock(node_id).await;
    let _drain_guard = if wait_for_lock {
        lock.lock().await
    } else {
        match lock.try_lock() {
            Ok(g) => g,
            Err(_) => return Ok(()),
        }
    };
    let pending: Vec<(i64, u16)> = {
        let conn = state.db.get()?;
        // Purge corrupt/illegal rows so they never spin forever.
        if let Err(e) = conn.execute(
            "DELETE FROM forward_unblock_pending
             WHERE node_id = ?1 AND (forward_id <= 0 OR port <= 0 OR port > 65535)",
            params![node_id],
        ) {
            warn!(node_id, %e, "failed to purge malformed pending unblock rows");
        }
        let mut stmt = conn.prepare(
            "SELECT forward_id, port FROM forward_unblock_pending
             WHERE node_id = ?1 ORDER BY created_time ASC, forward_id ASC, port ASC",
        )?;
        let rows = stmt.query_map(params![node_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })?;
        rows.flatten()
            .filter(|(fid, port)| *fid > 0 && *port > 0 && *port <= 65535)
            .map(|(forward_id, port)| (forward_id, port as u16))
            .collect()
    };
    for (forward_id, port) in pending {
        if !state.ws.is_node_online(node_id).await {
            break;
        }
        let desired = match state.db.get() {
            Ok(conn) => {
                let now = Utc::now().timestamp_millis();
                match forward_port_desired_state(&conn, forward_id, node_id, port, now) {
                    Ok(d) => d,
                    Err(e) => {
                        warn!(forward_id, node_id, port, %e, "pending unblock state read failed");
                        continue;
                    }
                }
            }
            Err(e) => {
                warn!(forward_id, node_id, port, %e, "db unavailable replaying pending unblock");
                continue;
            }
        };
        match desired {
            ForwardPortBlockDesired::NotOwned | ForwardPortBlockDesired::Paused => {
                // Forward deleted, port changed/reassigned, or paused:
                // drop the obsolete request.
                clear_pending_forward_unblock(state, forward_id, node_id, port);
                continue;
            }
            ForwardPortBlockDesired::PolicyBlocked => {
                // Reversible policy block (tunnel disabled, user/grant
                // expired/disabled/over-quota): do not unblock now, keep
                // pending so lifting the policy allows recovery to drain.
                continue;
            }
            ForwardPortBlockDesired::Open => {}
        }
        match reconcile_forward_port_block_outcome(state, forward_id, node_id, port, true).await {
            Ok(ReconcileOutcome::ConvergedBlockedKeepPending) => {}
            Ok(
                ReconcileOutcome::ConvergedOpen
                | ReconcileOutcome::ConvergedBlockedClearPending
                | ReconcileOutcome::ClearedNotOwned,
            ) => clear_pending_forward_unblock(state, forward_id, node_id, port),
            Err(e) => warn!(
                forward_id,
                node_id,
                port,
                %e,
                "replaying pending forward port unblock failed; keeping request"
            ),
        }
    }
    Ok(())
}

/// Periodic retry for pending unblocks on nodes that stayed online
/// through a transient command failure (reconnect also replays them).
pub async fn drain_all_pending_forward_unblocks(state: &AppState) {
    let nodes: Vec<i64> = match state.db.get() {
        Ok(conn) => {
            if let Err(e) = conn.execute(
                "DELETE FROM forward_unblock_pending
                 WHERE node_id <= 0 OR forward_id <= 0 OR port <= 0 OR port > 65535",
                [],
            ) {
                warn!(%e, "failed to purge global malformed pending unblock rows");
            }
            conn.prepare("SELECT DISTINCT node_id FROM forward_unblock_pending")
                .ok()
                .and_then(|mut stmt| {
                    stmt.query_map([], |r| r.get::<_, i64>(0))
                        .ok()
                        .map(|rows| rows.flatten().collect())
                })
                .unwrap_or_default()
        }
        Err(_) => return,
    };
    for node_id in nodes {
        if state.ws.is_node_online(node_id).await {
            if let Err(e) = drain_pending_forward_unblocks_inner(state, node_id, false).await {
                warn!(node_id, %e, "draining pending forward unblocks failed");
            }
        }
    }
}

/// Restore `paused_reason = 'quota'` forwards whose policy is now allowed,
/// then unblock-or-queue every currently desired-`Open` agent forward port
/// belonging to `user_id` and resync online affected nodes. Never touches
/// manual or legacy empty-reason pauses (`paused_reason != 'quota'`).
pub async fn unblock_open_forwards_for_user(state: &AppState, user_id: i64) -> Vec<String> {
    let now = Utc::now().timestamp_millis();
    let mut errs = Vec::new();
    let open_ports: Vec<(i64, i64, u16)> = {
        let Ok(mut conn) = state.db.get() else {
            return vec!["数据库不可用，无法查询待解封转发".to_string()];
        };
        let collect_res: Result<Vec<(i64, i64, u16)>> = (|| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let quota_fids: Vec<i64> = {
                let mut stmt = tx.prepare(
                    "SELECT id FROM forward
                     WHERE user_id = ?1 AND status = 0 AND paused_reason = ?2
                     ORDER BY id ASC",
                )?;
                let rows = stmt
                    .query_map(params![user_id, crate::db::FORWARD_PAUSE_QUOTA], |r| {
                        r.get::<_, i64>(0)
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                rows
            };
            if !quota_fids.is_empty() {
                restore_quota_paused_forwards_in_tx(&tx, &quota_fids, now)?;
            }
            let rows: Vec<(i64, i64, i64)> = {
                let mut stmt = tx.prepare(
                    "SELECT f.id, fp.node_id, fp.port
                     FROM forward f
                     JOIN forward_port fp ON fp.forward_id = f.id
                     JOIN node n ON n.id = fp.node_id
                     WHERE f.user_id = ?1
                       AND f.status = 1
                       AND COALESCE(n.forward_mode, 'agent') != 'external'
                     ORDER BY f.id ASC, fp.hop_index ASC",
                )?;
                let rows = stmt
                    .query_map(params![user_id], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                rows
            };
            let mut out = Vec::new();
            for (fid, nid, p) in rows {
                if nid > 0 && p > 0 && p <= 65535 {
                    let port = p as u16;
                    if forward_port_desired_state(&tx, fid, nid, port, now)?
                        == ForwardPortBlockDesired::Open
                    {
                        out.push((fid, nid, port));
                    }
                }
            }
            // Commit status restores and port enumeration together so a port
            // query error never commits status=1 without ports to unblock/queue.
            tx.commit()?;
            Ok(out)
        })();
        match collect_res {
            Ok(ports) => ports,
            Err(e) => {
                warn!(user_id, %e, "failed to restore quota-paused forwards / query ports during policy recovery");
                errs.push(format!("恢复配额暂停转发或查询待解封端口失败: {e}"));
                return errs;
            }
        }
    };
    let mut nodes = HashSet::new();
    for (fid, nid, port) in open_ports {
        nodes.insert(nid);
        if let Err(e) = unblock_forward_port_or_queue(state, fid, nid, port).await {
            errs.push(format!("转发#{fid}/节点#{nid}: {e}"));
        }
    }
    for nid in nodes {
        if state.ws.is_node_online(nid).await {
            if let Err(e) = sync_node_nft_forwards(state, nid).await {
                warn!(node_id = nid, user_id, %e, "resync after user unblock recovery failed");
            }
        }
    }
    errs
}

/// Restore `paused_reason = 'quota'` forwards linked to `node_id` (via
/// `forward_port` OR `chain_tunnel`, including external-only / direct-inbound
/// / portless forwards) whose policy is now allowed, then unblock-or-queue
/// every currently desired-`Open` agent port on `node_id` (plus sibling agent
/// hops of any restored multi-hop forward) and resync online nodes affected by
/// restorations. Never touches manual or legacy empty-reason pauses
/// (`paused_reason != 'quota'`).
pub async fn unblock_open_ports_on_node(state: &AppState, node_id: i64) -> Result<()> {
    let now = Utc::now().timestamp_millis();
    let (open_ports, sync_nodes): (Vec<(i64, i64, u16)>, HashSet<i64>) = {
        let mut conn = state.db.get()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let node_mode: Option<String> = tx
            .query_row(
                "SELECT COALESCE(forward_mode, 'agent') FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(mode) = node_mode else {
            return Ok(());
        };
        let is_agent = mode != "external";
        // Match via BOTH forward_port and chain_tunnel so external-only,
        // direct-inbound (landing agent without fp row), and portless
        // quota-paused forwards all restore consistently with admin reset.
        let quota_fids: Vec<i64> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT f.id
                 FROM forward f
                 WHERE f.status = 0 AND f.paused_reason = ?2
                   AND (
                       EXISTS (SELECT 1 FROM forward_port fp WHERE fp.forward_id = f.id AND fp.node_id = ?1)
                       OR EXISTS (SELECT 1 FROM chain_tunnel ct WHERE ct.tunnel_id = f.tunnel_id AND ct.node_id = ?1)
                   )
                 ORDER BY f.id ASC",
            )?;
            let rows = stmt
                .query_map(params![node_id, crate::db::FORWARD_PAUSE_QUOTA], |r| {
                    r.get::<_, i64>(0)
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        let restored_fids = if quota_fids.is_empty() {
            Vec::new()
        } else {
            restore_quota_paused_forwards_in_tx(&tx, &quota_fids, now)?
        };
        let mut out: Vec<(i64, i64, u16)> = Vec::new();
        let mut seen: HashSet<(i64, i64, u16)> = HashSet::new();
        if is_agent {
            let mut stmt = tx.prepare(
                "SELECT f.id, fp.port
                 FROM forward f
                 JOIN forward_port fp ON fp.forward_id = f.id
                 WHERE fp.node_id = ?1 AND f.status = 1
                 ORDER BY f.id ASC, fp.hop_index ASC",
            )?;
            let rows: Vec<(i64, i64)> = stmt
                .query_map(params![node_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            for (fid, p) in rows {
                if p > 0 && p <= 65535 {
                    let port = p as u16;
                    if forward_port_desired_state(&tx, fid, node_id, port, now)?
                        == ForwardPortBlockDesired::Open
                        && seen.insert((fid, node_id, port))
                    {
                        out.push((fid, node_id, port));
                    }
                }
            }
        }
        let mut nodes_to_sync: HashSet<i64> = HashSet::new();
        if !restored_fids.is_empty() {
            if is_agent {
                nodes_to_sync.insert(node_id);
            }
            let mut stmt = tx.prepare(
                "SELECT fp.node_id, fp.port
                 FROM forward_port fp
                 JOIN node n ON n.id = fp.node_id
                 WHERE fp.forward_id = ?1
                   AND COALESCE(n.forward_mode, 'agent') != 'external'
                 ORDER BY fp.hop_index ASC",
            )?;
            for fid in &restored_fids {
                let hop_rows: Vec<(i64, i64)> = stmt
                    .query_map(params![fid], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for (hop_nid, p) in hop_rows {
                    if hop_nid > 0 && p > 0 && p <= 65535 {
                        let port = p as u16;
                        nodes_to_sync.insert(hop_nid);
                        if seen.insert((*fid, hop_nid, port)) {
                            out.push((*fid, hop_nid, port));
                        }
                    }
                }
            }
        }
        // Commit status restores and port queries atomically so a query error
        // rolls back status=1 instead of leaving restored rows without unblocks.
        tx.commit()?;
        (out, nodes_to_sync)
    };
    let mut errs = Vec::new();
    for (fid, nid, port) in open_ports {
        if let Err(e) = unblock_forward_port_or_queue(state, fid, nid, port).await {
            errs.push(format!("转发#{fid}/节点#{nid}: {e}"));
        }
    }
    for nid in sync_nodes {
        if state.ws.is_node_online(nid).await {
            if let Err(e) = sync_node_nft_forwards(state, nid).await {
                warn!(node_id = nid, %e, "resync after node quota-pause restoration failed");
                errs.push(format!("节点#{nid} 规则同步失败: {e}"));
            }
        }
    }
    if !errs.is_empty() {
        bail!("{}", errs.join("; "));
    }
    Ok(())
}

/// Retry durable pause syncs marked `pause_pending` in `nft_rule_binding`
/// when a single/batch pause could not immediately apply its paused plan.
/// Uses its own guard (`retrying_pause_nodes`) so reconnect `on_online`
/// is never skipped, plus exponential backoff per node.
pub async fn retry_pending_forward_pauses(state: &AppState) {
    let nodes: Vec<i64> = match state.db.get() {
        Ok(conn) => conn
            .prepare(
                "SELECT DISTINCT b.node_id
                 FROM nft_rule_binding b
                 JOIN forward f ON f.id = b.forward_id
                 JOIN node n ON n.id = b.node_id
                 WHERE b.status = 'pause_pending'
                   AND f.status != 1
                   AND COALESCE(n.forward_mode, 'agent') != 'external'",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([], |r| r.get::<_, i64>(0))
                    .ok()
                    .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default(),
        Err(_) => return,
    };
    for node_id in nodes {
        if !state.ws.is_node_online(node_id).await {
            continue;
        }
        let due = state
            .nft_runtime
            .pause_retry_backoff
            .lock()
            .ok()
            .and_then(|map| map.get(&node_id).map(|(_, next)| std::time::Instant::now() >= *next))
            .unwrap_or(true);
        if !due {
            continue;
        }
        let Some(_retry_guard) =
            ActiveIdGuard::try_acquire(state.retrying_pause_nodes.clone(), node_id)
        else {
            continue;
        };
        match sync_node_nft_forwards(state, node_id).await {
            Ok(()) => {
                if let Ok(mut map) = state.nft_runtime.pause_retry_backoff.lock() {
                    map.remove(&node_id);
                }
            }
            Err(e) => {
                let delay = if let Ok(mut map) = state.nft_runtime.pause_retry_backoff.lock() {
                    let entry = map
                        .entry(node_id)
                        .or_insert((0, std::time::Instant::now()));
                    entry.0 = entry.0.saturating_add(1);
                    let secs = (30u64 << (entry.0 - 1).min(4)).min(300);
                    entry.1 = std::time::Instant::now() + Duration::from_secs(secs);
                    secs
                } else {
                    30
                };
                warn!(node_id, delay_secs = delay, %e, "retrying pending forward pause sync failed");
            }
        }
    }
}

/// Block/unblock a single port on a node.
///
/// H3: this must serialize with `sync_node_nft_forwards` on the same
/// per-node lock. Otherwise a block issued while a full apply is in flight
/// can be flushed away by that apply (which rebuilds the quota table from
/// a snapshot taken before the block), leaving the port open with no
/// record that it should be blocked.
///
/// Lock-ordering: no caller holds the node lock while calling this
/// (`node_nft_lock` is only taken inside this module), and neither
/// `sync_node_nft_forwards` nor `enforce_user_forward_quota` calls this
/// while holding it, so acquiring it here cannot deadlock. Only one node
/// lock is ever held at a time.
pub async fn set_forward_port_blocked(
    state: &AppState,
    node_id: i64,
    port: u16,
    blocked: bool,
) -> Result<()> {
    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;
    set_forward_port_blocked_locked(state, node_id, port, blocked).await
}

/// Inner version for callers that already hold the node nft lock.
async fn set_forward_port_blocked_locked(
    state: &AppState,
    node_id: i64,
    port: u16,
    blocked: bool,
) -> Result<()> {
    let payload = serde_json::to_value(NftBlockRequest { port, blocked })?;
    let resp = state
        .ws
        .send_command(
            node_id,
            "NftForwardSetBlocked",
            payload,
            Duration::from_secs(10),
        )
        .await?;
    if !resp.success {
        bail!("{}", resp.message);
    }
    Ok(())
}

pub async fn test_node_nftables(state: &AppState, node_id: i64) -> Result<()> {
    // Capture the identity the test is dispatched under so a
    // result landing after it ended cannot write nft_error back.
    let identity = read_node_nft_identity(state, node_id).ok().flatten();
    let resp = state
        .ws
        .send_command(
            node_id,
            "NftForwardTest",
            serde_json::json!({}),
            Duration::from_secs(10),
        )
        .await?;
    if let Some(identity) = identity.filter(|identity| !identity.is_external()) {
        let gate = node_nft_identity_gate(state, node_id);
        let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if node_nft_identity_current(state, node_id, &identity) {
            if let Ok(conn) = state.db.get() {
                // A passing test only proves nftables itself works; it
                // must not clear a retained panel-side sync failure or
                // build warnings (the plan may still not be applied).
                // Merge like telemetry ingest does, so the test result
                // neither overwrites nor is overwritten by them.
                let err_val = merged_nft_error(
                    state,
                    node_id,
                    if resp.success { "" } else { &resp.message },
                );
                let _ = conn.execute(
                    "UPDATE node SET nft_error = ?1 WHERE id = ?2",
                    params![err_val, node_id],
                );
            }
        }
    }
    if !resp.success {
        bail!("{}", resp.message);
    }
    Ok(())
}

pub async fn clear_node_nftables(state: &AppState, node_id: i64) -> Result<()> {
    // H3: same per-node lock as sync/block so a clear cannot interleave
    // with an in-flight apply or block (see set_forward_port_blocked).
    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;
    // Missing/external node: no agent plan to clear (same
    // no-op as sync). Forget all four retained tables plus the
    // stored nft_error/bindings instead of failing on the
    // offline agent command; check-and-clear inside the
    // identity gate, capturing the identity otherwise.
    let identity = {
        let gate = node_nft_identity_gate(state, node_id);
        let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match read_node_nft_identity(state, node_id)? {
            Some(identity) if !identity.is_external() => identity,
            _ => {
                forget_node_nft_state_locked(state, node_id, true)?;
                return Ok(());
            }
        }
    };
    // Bill the tail before clearing, same as forward deletion. The
    // agent also settles offsets on clear and keeps reporting final
    // totals, so counter baselines must be kept: deleting them would
    // make the next settled-total sample a "first sample" and
    // re-bill up to the first-sample cap.
    collect_node_nft_counters(state, node_id).await;
    let resp = state
        .ws
        .send_command(
            node_id,
            "NftForwardClear",
            serde_json::json!({}),
            Duration::from_secs(15),
        )
        .await?;
    if !resp.success {
        bail!("{}", resp.message);
    }
    // Agent confirmed the clear: no nft state remains, so the
    // retained sync failure / build warnings and the stored
    // nft_error go with the bindings — but only if the identity
    // is still current; if it ended during the clear, forget
    // already cleaned up and this must not wipe state the new
    // identity recorded. A DB failure here only warns (the
    // agent side is already cleared) and keeps the retained
    // state for the next ingest to re-merge.
    let gate = node_nft_identity_gate(state, node_id);
    let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if node_nft_identity_current(state, node_id, &identity) {
        if let Err(err) = clear_retained_nft_error_state(state, node_id, true) {
            warn!(node_id, %err, "failed to clear nft bindings/error state after agent clear");
        }
    }
    Ok(())
}

/// Ingest one collect/telemetry report from the agent session
/// that authenticated with `session_secret`. The session
/// identity is verified against the current row inside the
/// identity gate, held for the whole ingest: telemetry queued
/// before a rotation / external switch / deletion (or from a
/// superseded session) must not write the old agent's
/// nft_error back, re-adopt its generation after forget
/// cleared it, or bill against the new identity. A mismatch
/// drops the report without clearing anything — forget owns
/// cleanup, and state the new identity recorded stays.
pub fn ingest_nft_counters(
    state: &AppState,
    node_id: i64,
    session_secret: &str,
    resp: &NftForwardCollectResponse,
) {
    let gate = node_nft_identity_gate(state, node_id);
    let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let session_current = matches!(
        read_node_nft_identity(state, node_id),
        Ok(Some(identity)) if !identity.is_external() && identity.secret == session_secret
    );
    if !session_current {
        warn!(
            node_id,
            "dropping nft counter ingest from a session whose node identity has ended"
        );
        return;
    }
    let Ok(mut conn) = state.db.get() else {
        return;
    };
    let now = Utc::now().timestamp_millis();

    if !resp.available {
        // Error string is agent-controlled: cap what lands in the DB
        // (M15). Merged with the retained panel-side sync failure /
        // build warnings so neither source overwrites the other.
        let err = merged_nft_error(state, node_id, &resp.error);
        if let Err(e) = conn.execute(
            "UPDATE node SET nft_error = ?1 WHERE id = ?2",
            params![err, node_id],
        ) {
            warn!(node_id, %e, "failed to record nft unavailable state");
        }
        return;
    }
    if resp.samples.len() > MAX_TELEMETRY_SAMPLES {
        warn!(
            node_id,
            samples = resp.samples.len(),
            "dropping oversized nft counter telemetry"
        );
        return;
    }
    // resp.error carries agent-side partial failures (dropped rules,
    // prev-IP fallback, non-local bind/egress, counter capture
    // failure) even when samples are available; surface it instead
    // of clearing nft_error over the top of it. A clean collect
    // from the still-running old plan likewise must not clear a
    // retained panel-side sync failure (plan build / transport /
    // apply): only a successful sync/clear (or the external
    // no-op) clears that.
    let agent_error = merged_nft_error(state, node_id, &resp.error);
    if let Err(e) = conn.execute(
        "UPDATE node SET nft_error = ?1 WHERE id = ?2",
        params![agent_error, node_id],
    ) {
        warn!(node_id, %e, "failed to record nft error state");
    }
    if resp.samples.is_empty() {
        return;
    }
    // Persisted binding: survive panel restarts without adopting
    // the first (possibly stale) sample generation as baseline.
    let persisted_generation: String = match conn.query_row(
        "SELECT COALESCE(nft_generation, '') FROM node WHERE id = ?1",
        params![node_id],
        |r| r.get(0),
    ) {
        Ok(generation) => generation,
        Err(e) => {
            warn!(node_id, %e, "dropping nft counter telemetry: failed to read generation binding");
            return;
        }
    };

    // M2: validate + dedupe by (forward, protocol, direction), keeping the
    // largest cumulative value. Duplicated samples previously billed
    // multiple times and could overflow i64 into negative totals.
    let mut deduped: HashMap<(i64, &str, &str), (i64, i64, &str)> = HashMap::new();
    for sample in &resp.samples {
        if sample.forward_id <= 0
            || !matches!(sample.protocol.as_str(), "tcp" | "udp")
            || !matches!(
                sample.direction.as_str(),
                COUNTER_DIR_TO_TARGET | COUNTER_DIR_FROM_TARGET
            )
            || sample.bytes > i64::MAX as u64
            || sample.packets > i64::MAX as u64
        {
            warn!(node_id, forward_id = sample.forward_id, "dropping malformed nft counter sample");
            continue;
        }
        if !generation_accepted(
            &state.nft_runtime,
            node_id,
            &sample.generation,
            &persisted_generation,
        ) {
            warn!(
                node_id,
                forward_id = sample.forward_id,
                generation = %sample.generation,
                "ignoring nft counter sample with unmatched generation"
            );
            continue;
        }
        let key = (sample.forward_id, sample.protocol.as_str(), sample.direction.as_str());
        let cur = (sample.bytes as i64, sample.packets as i64, sample.generation.as_str());
        match deduped.get(&key) {
            Some(existing) if existing.0 >= cur.0 => {}
            _ => {
                deduped.insert(key, cur);
            }
        }
    }
    if deduped.is_empty() {
        return;
    }

    let hour_label = Utc::now().format("%Y-%m-%d %H:00").to_string();
    // M3: the whole billing batch is one Immediate transaction. Any DB
    // error rolls back counter baselines together with billed totals, so
    // traffic is neither lost (baseline advanced, billing failed) nor
    // double-counted on retry.
    let users_to_check = match ingest_nft_counters_tx(&mut conn, node_id, &deduped, now, &hour_label)
    {
        Ok(users) => users,
        Err(err) => {
            warn!(node_id, %err, "nft counter ingest rolled back");
            return;
        }
    };

    // Enforce user quota & expiry asynchronously (deduped per user_id)
    if !users_to_check.is_empty() {
        let st = state.clone();
        tokio::spawn(async move {
            for uid in users_to_check {
                let Some(_quota_guard) =
                    ActiveIdGuard::try_acquire(st.quota_checking_users.clone(), uid)
                else {
                    continue;
                };
                enforce_user_forward_quota(&st, uid).await;
            }
        });
    }
}

fn ingest_nft_counters_tx(
    conn: &mut Connection,
    node_id: i64,
    deduped: &HashMap<(i64, &str, &str), (i64, i64, &str)>,
    now: i64,
    hour_label: &str,
) -> Result<HashSet<i64>> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut deltas_by_forward: HashMap<i64, (i64, i64)> = HashMap::new();

    for ((forward_id, protocol, direction), (cur_bytes, packets, generation)) in deduped {
        let owned_by_node: bool = tx
            .query_row(
                "SELECT COUNT(*) FROM forward_port WHERE forward_id = ?1 AND node_id = ?2 AND hop_index = 0",
                params![forward_id, node_id],
                |r| r.get::<_, i64>(0),
            )?
            > 0;
        if !owned_by_node {
            continue;
        }

        let prev: Option<(i64, String, i64)> = tx
            .query_row(
                "SELECT bytes, rule_hash, collected_time FROM nft_counter_state WHERE node_id = ?1 AND forward_id = ?2 AND protocol = ?3 AND direction = ?4",
                params![node_id, forward_id, protocol, direction],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let delta = capped_counter_delta(
            *cur_bytes,
            prev.as_ref().map(|(b, g, t)| (*b, g.as_str(), *t)),
            generation,
            now,
            "nft",
        );

        tx.execute(
            "INSERT INTO nft_counter_state (node_id, forward_id, protocol, direction, rule_hash, bytes, packets, collected_time, created_time, updated_time)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?8)
             ON CONFLICT(node_id, forward_id, protocol, direction) DO UPDATE SET
                rule_hash = excluded.rule_hash,
                bytes = excluded.bytes,
                packets = excluded.packets,
                collected_time = excluded.collected_time,
                updated_time = excluded.updated_time",
            params![
                node_id,
                forward_id,
                protocol,
                direction,
                generation,
                cur_bytes,
                packets,
                now
            ],
        )?;

        if delta > 0 {
            let entry = deltas_by_forward.entry(*forward_id).or_insert((0, 0));
            if *direction == COUNTER_DIR_TO_TARGET {
                entry.0 = entry.0.saturating_add(delta);
            } else {
                entry.1 = entry.1.saturating_add(delta);
            }
        }
    }

    let mut users_to_check = HashSet::new();
    for (forward_id, (raw_in, raw_out)) in deltas_by_forward {
        let meta: Option<(i64, i64, f64, i32)> = tx
            .query_row(
                "SELECT f.user_id, f.tunnel_id, t.traffic_ratio, t.flow
                 FROM forward f JOIN tunnel t ON t.id = f.tunnel_id
                 WHERE f.id = ?1",
                params![forward_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((user_id, tunnel_id, ratio, tunnel_flow)) = meta else {
            continue;
        };
        // Clamp ratio so a corrupt/imported value cannot scale a capped
        // delta back into overflow territory.
        let ratio = if !ratio.is_finite() || ratio <= 0.0 {
            1.0
        } else {
            ratio.min(100.0)
        };
        let scaled_in = ((raw_in as f64) * ratio).round() as i64;
        let scaled_out = ((raw_out as f64) * ratio).round() as i64;
        let (billed_in, billed_out) = if tunnel_flow == 1 {
            (0, scaled_out)
        } else {
            (scaled_in, scaled_out)
        };

        tx.execute(
            &format!(
                "UPDATE forward SET {}, {}, updated_time = ?3 WHERE id = ?4",
                sat_add_sql("in_flow", "?1"),
                sat_add_sql("out_flow", "?2")
            ),
            params![scaled_in, scaled_out, now, forward_id],
        )?;
        tx.execute(
            &format!(
                "UPDATE \"user\" SET {}, {}, updated_time = ?3 WHERE id = ?4",
                sat_add_sql("in_flow", "?1"),
                sat_add_sql("out_flow", "?2")
            ),
            params![billed_in, billed_out, now, user_id],
        )?;
        tx.execute(
            &format!(
                "UPDATE user_tunnel SET {}, {} WHERE user_id = ?3 AND tunnel_id = ?4",
                sat_add_sql("in_flow", "?1"),
                sat_add_sql("out_flow", "?2")
            ),
            params![billed_in, billed_out, user_id, tunnel_id],
        )?;

        let total_delta = billed_in.saturating_add(billed_out);
        if total_delta > 0 {
            let existing_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM statistics_flow WHERE user_id = ?1 AND time = ?2",
                    params![user_id, hour_label],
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
                        params![user_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .unwrap_or(total_delta);
                tx.execute(
                    "INSERT INTO statistics_flow (user_id, flow, total_flow, time, created_time) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![user_id, total_delta, user_total, hour_label, now],
                )?;
            }
        }
        users_to_check.insert(user_id);
    }
    tx.commit()?;
    Ok(users_to_check)
}

/// Re-evaluate whether a forward must stay quota-paused from the
/// current DB rows (not a snapshot taken before an admin flow reset
/// or quota change). Mirrors the selection rules in
/// `enforce_user_forward_quota`: global user quota/expiry/disable or
/// this forward's tunnel grant missing/disabled/expired/over quota.
/// `None` means the state could not be determined (missing row or
/// query error) and callers must fail closed instead of treating it
/// as "allowed".
fn forward_quota_blocked_now_checked(
    conn: &Connection,
    user_id: i64,
    forward_id: i64,
    now: i64,
) -> Option<bool> {
    let user_row: (i32, i32, i64, i64, i64, i64, i64) = match conn
        .query_row(
            "SELECT role_id, status, flow, flow_mib, in_flow, out_flow, exp_time FROM \"user\" WHERE id = ?1",
            params![user_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()
    {
        Ok(Some(row)) => row,
        Ok(None) | Err(_) => return None,
    };
    let (role_id, status, flow_gb, flow_mib, in_flow, out_flow, exp_time) = user_row;
    if role_id == 0 {
        return Some(false);
    }
    let limit_bytes = crate::routes::helpers::compute_flow_limit_bytes(flow_gb, flow_mib);
    let global_blocked = (limit_bytes > 0
        && in_flow.saturating_add(out_flow) >= limit_bytes)
        || (exp_time > 0 && exp_time <= now)
        || status != 1;
    if global_blocked {
        return Some(true);
    }
    let tunnel_id: i64 = match conn
        .query_row(
            "SELECT tunnel_id FROM forward WHERE id = ?1",
            params![forward_id],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(Some(tunnel_id)) => tunnel_id,
        Ok(None) | Err(_) => return None,
    };
    let ut: Option<(i32, i64, i64, i64, i64, i64)> = match conn
        .query_row(
            "SELECT status, flow, flow_mib, in_flow, out_flow, exp_time FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2",
            params![user_id, tunnel_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()
    {
        Ok(ut) => ut,
        Err(_) => return None,
    };
    Some(match ut {
        None => true,
        Some((ut_status, ut_flow_gb, ut_flow_mib, ut_in, ut_out, ut_exp)) => {
            let ut_limit = crate::routes::helpers::compute_flow_limit_bytes(ut_flow_gb, ut_flow_mib);
            ut_status != 1
                || (ut_exp > 0 && ut_exp <= now)
                || (ut_limit > 0 && ut_in.saturating_add(ut_out) >= ut_limit)
        }
    })
}

/// Pause one active forward only if the user/tunnel is still blocked
/// in the same Immediate transaction, so an admin flow reset that
/// committed after the caller's snapshot cannot be undone by a stale
/// pause.
fn pause_forward_if_still_blocked(
    conn: &mut Connection,
    user_id: i64,
    forward_id: i64,
    node_id: i64,
    port: u16,
    now: i64,
) -> std::result::Result<bool, String> {
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    let still_owns: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM forward_port WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3)",
            params![forward_id, node_id, port as i64],
            |r| r.get::<_, i64>(0),
        )
        .map_err(|e| e.to_string())?
        != 0;
    if !still_owns {
        return Ok(false);
    }
    if forward_quota_blocked_now_checked(&tx, user_id, forward_id, now) != Some(true) {
        return Ok(false);
    }
    let updated = tx
        .execute(
            "UPDATE forward SET status = 0, paused_reason = ?1, updated_time = ?2 WHERE id = ?3 AND status = 1",
            params![
                crate::db::FORWARD_PAUSE_QUOTA,
                now,
                forward_id
            ],
        )
        .map_err(|e| e.to_string())?;
    if updated == 0 {
        return Ok(false);
    }
    tx.execute(
        "DELETE FROM forward_unblock_pending WHERE forward_id = ?1",
        params![forward_id],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(true)
}

/// For an already-paused forward reconciliation retry: only block the
/// port if it is still owned by this forward, still paused, and its
/// owner/tunnel is still blocked right now (an admin reset or port
/// change in between must win).
fn paused_forward_still_blocked(
    conn: &mut Connection,
    user_id: i64,
    forward_id: i64,
    node_id: i64,
    port: u16,
    now: i64,
) -> bool {
    let Ok(tx) = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
    else {
        return false;
    };
    let still_owns: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM forward_port WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3)",
            params![forward_id, node_id, port as i64],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .is_some_and(|v| v != 0);
    if !still_owns {
        return false;
    }
    let status: Option<i32> = tx
        .query_row(
            "SELECT status FROM forward WHERE id = ?1",
            params![forward_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    status.is_some_and(|s| s != 1)
        && forward_quota_blocked_now_checked(&tx, user_id, forward_id, now) == Some(true)
}

/// Undo a pause this enforce round applied (guarded on the exact
/// updated_time it wrote, so a later manual pause or reset restore is
/// never overwritten) after the user/tunnel became allowed again.
fn restore_stale_pause(state: &AppState, forward_id: i64, paused_at: i64) {
    let Ok(conn) = state.db.get() else {
        return;
    };
    let now = Utc::now().timestamp_millis();
    let _ = conn.execute(
        "UPDATE forward SET status = 1, paused_reason = '', updated_time = ?1 WHERE id = ?2 AND status = 0 AND paused_reason = ?3 AND updated_time = ?4",
        params![now, forward_id, crate::db::FORWARD_PAUSE_QUOTA, paused_at],
    );
}

fn forward_quota_blocked_now_db(
    state: &AppState,
    user_id: i64,
    forward_id: i64,
) -> Option<bool> {
    let Ok(conn) = state.db.get() else {
        // DB unavailable: unknown, keep the block (fail closed).
        return None;
    };
    forward_quota_blocked_now_checked(
        &conn,
        user_id,
        forward_id,
        Utc::now().timestamp_millis(),
    )
}

pub async fn enforce_user_forward_quota(state: &AppState, user_id: i64) {
    let Ok(conn) = state.db.get() else {
        return;
    };
    let now = Utc::now().timestamp_millis();
    let user_row: Option<(i32, i32, i64, i64, i64, i64, i64)> = conn
        .query_row(
            "SELECT role_id, status, flow, flow_mib, in_flow, out_flow, exp_time FROM \"user\" WHERE id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()
        .ok()
        .flatten();

    let Some((role_id, status, flow_gb, flow_mib, in_flow, out_flow, exp_time)) = user_row else {
        return;
    };
    if role_id == 0 {
        return;
    }

    let limit_bytes = crate::routes::helpers::compute_flow_limit_bytes(flow_gb, flow_mib);
    let over_quota = limit_bytes > 0 && (in_flow.saturating_add(out_flow)) >= limit_bytes;
    let global_blocked = over_quota
        || (exp_time > 0 && exp_time <= now)
        || (status != 1);

    // H3 reconciliation: consider every forward that *should* be blocked,
    // including ones already status=0. Previously only status=1 rows were
    // selected, so once enforce flipped status to 0 a failed/flushed block
    // was never retried. The binding row tells us whether the block is
    // already confirmed on the agent:
    //   - 'blocked' (binding.updated_time >= forward.updated_time, same
    //     port): a previous enforce block command succeeded -> skip
    //   - 'block_pending': a previous block command failed -> retry
    //   - anything else ('applied'/'error'/missing): unknown -> (re)send.
    //     'applied' is deliberately not trusted: a sync that started
    //     before the pause can finish (and stamp the binding) after it,
    //     yet its plan snapshot still had the forward unpaused. A sync
    //     overwriting 'blocked' with 'applied' therefore costs one
    //     idempotent re-block on the next enforce round.
    // (forward_id, node_id, port, forward_status)
    let mut to_pause: Vec<(i64, i64, u16, i32)> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT f.id, fp.node_id, fp.port, f.status, f.updated_time,
                COALESCE(ut.status, 1), COALESCE(ut.flow, 0), COALESCE(ut.flow_mib, 0),
                COALESCE(ut.in_flow, 0), COALESCE(ut.out_flow, 0), COALESCE(ut.exp_time, 0),
                COALESCE(b.status, ''), COALESCE(b.updated_time, 0), COALESCE(b.in_port, 0),
                (ut.id IS NOT NULL)
         FROM forward f
         JOIN forward_port fp ON fp.forward_id = f.id
         LEFT JOIN user_tunnel ut ON ut.user_id = f.user_id AND ut.tunnel_id = f.tunnel_id
         LEFT JOIN nft_rule_binding b ON b.forward_id = f.id AND b.node_id = fp.node_id
         WHERE f.user_id = ?1",
    ) {
        if let Ok(rows) = stmt.query_map(params![user_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i32>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i32>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, i64>(13)?,
                r.get::<_, i32>(14)?,
            ))
        }) {
            for (fid, nid, port, f_status, f_updated, ut_status, ut_flow, ut_mib, ut_in, ut_out, ut_exp, b_status, b_updated, b_port, ut_exists)
                in rows.flatten()
            {
                let ut_limit = crate::routes::helpers::compute_flow_limit_bytes(ut_flow, ut_mib);
                // A missing user_tunnel row is a revoked grant, not
                // "no restriction": existing forwards must stop.
                let tunnel_blocked = ut_exists == 0
                    || ut_status != 1
                    || (ut_exp > 0 && ut_exp <= now)
                    || (ut_limit > 0 && ut_in.saturating_add(ut_out) >= ut_limit);
                if !(global_blocked || tunnel_blocked) || port <= 0 || port > 65535 {
                    continue;
                }
                // Already paused and block confirmed on the agent: skip so
                // periodic enforce does not spam block commands.
                let block_confirmed = f_status != 1
                    && b_port == port
                    && b_updated >= f_updated
                    && b_status == "blocked";
                if !block_confirmed {
                    to_pause.push((fid, nid, port as u16, f_status));
                }
            }
        }
    }
    let has_active_sub = over_quota
        && conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM subscription WHERE user_id = ?1 AND applied_active = 1)",
                params![user_id],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            != 0;
    drop(conn);
    if to_pause.is_empty() {
        if has_active_sub {
            crate::jobs::spawn_reconcile_subscription_access(state, false);
        }
        return;
    }

    let mut paused_in_round: HashMap<i64, i64> = HashMap::new();
    for (fid, nid, port, f_status) in to_pause {
        let mut paused_at = 0i64;
        if f_status == 1 {
            if let Some(&prev_ts) = paused_in_round.get(&fid) {
                // Multi-hop forward already paused earlier in this round:
                // block the remaining hops in the same round instead of
                // leaving them reachable until the next enforce tick.
                let check_now = Utc::now().timestamp_millis();
                let still_paused = state.db.get().ok().is_some_and(|mut c| {
                    paused_forward_still_blocked(&mut c, user_id, fid, nid, port, check_now)
                });
                if !still_paused {
                    continue;
                }
                paused_at = prev_ts;
            } else {
                // Pause in DB first so any sync that acquires the node lock
                // after us builds a paused plan. The blocked-state check and
                // status update run in one Immediate transaction so a flow
                // reset committed after our snapshot wins; guard on status=1
                // so a concurrent resume is not silently clobbered.
                let pause_now = Utc::now().timestamp_millis();
                match state.db.get() {
                    Ok(mut c) => {
                        match pause_forward_if_still_blocked(
                            &mut c, user_id, fid, nid, port, pause_now,
                        ) {
                            Ok(true) => {
                                paused_at = pause_now;
                                paused_in_round.insert(fid, pause_now);
                            }
                            Ok(false) => continue,
                            Err(err) => {
                                warn!(forward_id = fid, %err, "failed to pause forward on quota enforcement");
                                continue;
                            }
                        }
                    }
                    Err(err) => {
                        warn!(forward_id = fid, %err, "db unavailable on quota enforcement");
                        continue;
                    }
                }
            }
        } else {
            // Reconciliation retry for an already-paused forward: if it was
            // resumed since the snapshot, moved to another port, or is no
            // longer blocked, leave it to the next round / reset flow.
            let check_now = Utc::now().timestamp_millis();
            let still_paused = state.db.get().ok().is_some_and(|mut c| {
                paused_forward_still_blocked(&mut c, user_id, fid, nid, port, check_now)
            });
            if !still_paused {
                continue;
            }
        }
        // Capture the node identity before dispatching the
        // block; a missing/external node has no agent to block
        // on, and a marker landing after the identity ends
        // would resurrect a binding forget just deleted.
        let identity = match read_node_nft_identity(state, nid) {
            Ok(Some(identity)) if !identity.is_external() => identity,
            _ => continue,
        };
        // set_forward_port_blocked takes the per-node lock, so this cannot
        // be flushed by an in-flight full apply: either the apply already
        // finished (block lands after it) or it starts later and builds
        // its plan from status=0 (paused -> blocked in quota table).
        match set_forward_port_blocked(state, nid, port, true).await {
            Ok(()) => {
                if forward_owns_port_now(state, fid, nid, port) == Some(false) {
                    if paused_at > 0 && forward_quota_blocked_now_db(state, user_id, fid) == Some(false) {
                        restore_stale_pause(state, fid, paused_at);
                    }
                    let new_open_owner = state.db.get().ok().and_then(|conn| {
                        let now = Utc::now().timestamp_millis();
                        match port_current_owner_desired_state(&conn, nid, port, now) {
                            Ok(Some((new_fid, ForwardPortBlockDesired::Open))) => Some(new_fid),
                            _ => None,
                        }
                    });
                    if let Some(new_fid) = new_open_owner {
                        if let Err(undo) =
                            unblock_forward_port_or_queue(state, new_fid, nid, port).await
                        {
                            warn!(
                                old_forward_id = fid,
                                new_forward_id = new_fid,
                                node_id = nid,
                                port,
                                %undo,
                                "failed to undo quota block on reassigned active port; queued for retry"
                            );
                        }
                    }
                    continue;
                }
                match forward_quota_blocked_now_db(state, user_id, fid) {
                    Some(true) => {
                        mark_block_state(state, fid, nid, &identity, port, "blocked", "");
                    }
                    Some(false) => {
                        // A flow reset / quota increase landed while the
                        // agent command was in flight: restore a pause this
                        // round applied, then unblock-or-queue against the
                        // forward's live ownership/status/quota so offline
                        // or transient failures converge via reconnect.
                        if paused_at > 0 {
                            restore_stale_pause(state, fid, paused_at);
                        }
                        if let Err(undo) =
                            unblock_forward_port_or_queue(state, fid, nid, port).await
                        {
                            warn!(
                                forward_id = fid,
                                node_id = nid,
                                port,
                                %undo,
                                "failed to undo stale quota block after reset; queued for retry"
                            );
                        }
                    }
                    None => {
                        // State unreadable: fail closed, keep the block.
                        // No marker write: the DB may be unavailable or the
                        // forward may have been deleted meanwhile.
                        warn!(
                            forward_id = fid,
                            "quota state unreadable after block; keeping port blocked"
                        );
                    }
                }
            }
            Err(err) => {
                if forward_owns_port_now(state, fid, nid, port) == Some(false) {
                    if paused_at > 0 && forward_quota_blocked_now_db(state, user_id, fid) == Some(false) {
                        restore_stale_pause(state, fid, paused_at);
                    }
                    let new_open_owner = state.db.get().ok().and_then(|conn| {
                        let now = Utc::now().timestamp_millis();
                        match port_current_owner_desired_state(&conn, nid, port, now) {
                            Ok(Some((new_fid, ForwardPortBlockDesired::Open))) => Some(new_fid),
                            _ => None,
                        }
                    });
                    if let Some(new_fid) = new_open_owner {
                        if let Err(undo) =
                            unblock_forward_port_or_queue(state, new_fid, nid, port).await
                        {
                            warn!(
                                old_forward_id = fid,
                                new_forward_id = new_fid,
                                node_id = nid,
                                port,
                                %undo,
                                "failed to undo ambiguous quota block on reassigned active port; queued for retry"
                            );
                        }
                    }
                    continue;
                }
                match forward_quota_blocked_now_db(state, user_id, fid) {
                    Some(false) => {
                        // Timeout/disconnect result is ambiguous: the block
                        // may have landed on the agent before the error, so
                        // restore this round's pause and queue/reconcile an
                        // unblock instead of leaving the port wedged blocked.
                        if paused_at > 0 {
                            restore_stale_pause(state, fid, paused_at);
                        }
                        if let Err(undo) =
                            unblock_forward_port_or_queue(state, fid, nid, port).await
                        {
                            warn!(
                                forward_id = fid,
                                node_id = nid,
                                port,
                                %err,
                                %undo,
                                "quota block failed after state became allowed; unblock queued for retry"
                            );
                        } else {
                            warn!(
                                forward_id = fid,
                                node_id = nid,
                                port,
                                %err,
                                "quota block failed after state became allowed; ensured unblock or queued"
                            );
                        }
                    }
                    Some(true) | None => {
                        warn!(forward_id = fid, %err, "failed to block port on quota enforcement; will retry on next enforce");
                        // Dirty marker: next enforce round (triggered by counter
                        // ingest / quota checks) sees 'block_pending' and retries.
                        mark_block_state(
                            state,
                            fid,
                            nid,
                            &identity,
                            port,
                            "block_pending",
                            &err.to_string(),
                        );
                    }
                }
            }
        }
    }
    if has_active_sub {
        crate::jobs::spawn_reconcile_subscription_access(state, false);
    }
}

/// Persist block confirmation / dirty state in nft_rule_binding.status.
/// Values: 'blocked' (confirmed), 'block_pending' (failed, retry on next
/// enforce). A later successful full sync overwrites this with 'applied';
/// enforce then re-sends one idempotent block and re-marks 'blocked'
/// (see enforce_user_forward_quota for why 'applied' is not trusted).
fn mark_block_state(
    state: &AppState,
    forward_id: i64,
    node_id: i64,
    identity: &NodeNftIdentity,
    port: u16,
    status: &str,
    err: &str,
) {
    let gate = node_nft_identity_gate(state, node_id);
    let _gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !node_nft_identity_current(state, node_id, identity) {
        warn!(
            forward_id,
            node_id, "dropping block marker: node identity changed during enforcement"
        );
        return;
    }
    let now = Utc::now().timestamp_millis();
    let Ok(conn) = state.db.get() else {
        warn!(forward_id, "db unavailable marking block state {status}");
        return;
    };
    if let Err(e) = conn.execute(
        "INSERT INTO nft_rule_binding (forward_id, node_id, in_port, protocols, target_addr, bind_ip, rule_hash, status, last_error, applied_time, created_time, updated_time)
         VALUES (?1, ?2, ?3, 'tcp,udp', '', '', '', ?4, ?5, 0, ?6, ?6)
         ON CONFLICT(forward_id, node_id) DO UPDATE SET
            in_port = excluded.in_port,
            status = excluded.status,
            last_error = excluded.last_error,
            updated_time = excluded.updated_time",
        params![forward_id, node_id, port as i64, status, sanitize_kernel_last_error(err), now],
    ) {
        warn!(forward_id, %e, "failed to mark block state {status}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_status_open_reads_live_status() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE forward (id INTEGER PRIMARY KEY, status INTEGER NOT NULL DEFAULT 1);
             INSERT INTO forward (id, status) VALUES (1, 1), (2, 0);",
        )
        .unwrap();
        assert_eq!(forward_status_open(&conn, 1), Some(true));
        assert_eq!(forward_status_open(&conn, 2), Some(false));
        // Missing row and broken schema are both unknown (fail-safe callers
        // keep the port blocked).
        assert_eq!(forward_status_open(&conn, 3), None);
        conn.execute_batch("DROP TABLE forward").unwrap();
        assert_eq!(forward_status_open(&conn, 1), None);
    }

    #[test]
    fn delta_normal_and_rollback() {
        // 10s window, 5 GB moved: under the 10 Gbit/s cap.
        assert_eq!(
            capped_counter_delta(6_000_000_000, Some((1_000_000_000, "g1", 0)), "g1", 10_000, "t"),
            5_000_000_000
        );
        // Rollback within a generation bills the post-reset value, capped.
        assert_eq!(
            capped_counter_delta(500, Some((1_000_000, "g1", 0)), "g1", 10_000, "t"),
            500
        );
    }

    #[test]
    fn delta_over_cap_clamped() {
        // 9e18-style fabricated sample: clamped to the window cap
        // (10s at 10 Gbit/s + 10% jitter + 1 MiB burst), not wrapped
        // negative and not free.
        assert_eq!(
            capped_counter_delta(i64::MAX, Some((0, "g1", 0)), "g1", 10_000, "t"),
            11 * MAX_COUNTER_BYTES_PER_SEC + (1 << 20)
        );
        // First sample above 1 TiB clamps to 1 TiB.
        assert_eq!(
            capped_counter_delta(MAX_FIRST_SAMPLE_DELTA + 1, None, "g1", 0, "t"),
            MAX_FIRST_SAMPLE_DELTA
        );
        assert_eq!(
            capped_counter_delta(MAX_FIRST_SAMPLE_DELTA, None, "g1", 0, "t"),
            MAX_FIRST_SAMPLE_DELTA
        );
        // Negative never bills.
        assert_eq!(capped_counter_delta(-5, None, "g1", 0, "t"), 0);
    }

    #[test]
    fn delta_epoch_flip_bounded_by_window() {
        // Monotonic totals bill only the difference across generations
        // (agent settles offsets), so epoch flipping cannot re-bill the
        // whole history; a rollback is bounded by the elapsed window
        // (10s at 10 Gbit/s + jitter allowance).
        let cap = 11 * MAX_COUNTER_BYTES_PER_SEC + (1 << 20);
        assert_eq!(
            capped_counter_delta(cap + 1, Some((cap, "epoch-a", 0)), "epoch-b", 10_000, "t"),
            1
        );
        assert_eq!(
            capped_counter_delta(cap, Some((cap + 1, "epoch-a", 0)), "epoch-b", 10_000, "t"),
            cap
        );
        // Rollback value above the window cap clamps to the cap.
        assert_eq!(
            capped_counter_delta(cap + 1, Some((cap + 2, "epoch-a", 0)), "epoch-b", 10_000, "t"),
            cap
        );
    }

    #[test]
    fn generation_binding_and_dns_suffix() {
        let rt = crate::state::NftRuntimeState::default();
        record_dispatched_generation(&rt, 990_001, "g123");
        assert!(generation_accepted(&rt, 990_001, "g123", ""));
        assert!(generation_accepted(&rt, 990_001, "g123-dns456", ""));
        assert!(!generation_accepted(&rt, 990_001, "g999", ""));
        assert!(!generation_accepted(&rt, 990_001, "", ""));
        // Unknown node adopts its first generation (no persisted
        // binding yet).
        assert!(generation_accepted(&rt, 990_002, "g777", ""));
        assert!(!generation_accepted(&rt, 990_002, "g778", ""));
        // After a panel restart the in-memory map is empty, but the
        // persisted generation rejects stale/replayed samples and
        // accepts the plan the agent is still running.
        assert!(!generation_accepted(&rt, 990_003, "g123", "g456"));
        assert!(!generation_accepted(&rt, 990_003, "g455-dns1", "g456"));
        assert!(generation_accepted(&rt, 990_003, "g456-dns789", "g456"));
        assert!(!generation_accepted(&rt, 990_003, "g123", "g456"));
    }

    /// Seed a 2-hop tunnel: node 1 (entry) -> node 2 (landing),
    /// forward 10 with hop0 port 20000 / hop1 port 10000.
    /// `entry_mode`/`restrict`/`entry_addrs` vary per case; entry
    /// address fields are (server_ip, v4, v6, extra_ips, interface,
    /// connect_ip).
    fn seed_two_hop(
        entry_mode: &str,
        restrict: i64,
        entry_addrs: (&str, &str, &str, &str, &str, &str),
    ) -> crate::db::DbPool {
        let (pool, _jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let (sip, v4, v6, extra, iface, cip) = entry_addrs;
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, server_ip_v4, server_ip_v6, extra_ips, interface_name, forward_mode, created_time)
             VALUES (1, 'entry', 's1', ?1, ?2, ?3, ?4, ?5, ?6, 0),
                    (2, 'landing', 's2', '203.0.113.2', '', '', '', '', 'agent', 0)",
            params![sip, v4, v6, extra, iface, entry_mode],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, hop_source_restrict)
             VALUES (1, 't', 2, 0, 0, 1, ?1)",
            params![restrict],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chain_tunnel (tunnel_id, chain_type, node_id, inx, connect_ip)
             VALUES (1, '1', 1, 0, ?1), (1, '3', 2, 0, '')",
            params![cip],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status)
             VALUES (10, 0, 'admin', 'f', 1, '198.51.100.7:443', 0, 0, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
             VALUES (10, 1, 20000, 0, '203.0.113.2:10000'), (10, 2, 10000, 1, '')",
            [],
        )
        .unwrap();
        drop(conn);
        pool
    }

    #[test]
    fn plan_restricts_landing_hop_behind_agent_entry() {
        let pool = seed_two_hop(
            "agent",
            1,
            (
                "entry.example.com",
                "192.0.2.1",
                "2001:db8::1",
                "198.51.100.9/24, 192.0.2.99",
                "192.0.2.50",
                "192.0.2.7",
            ),
        );
        let conn = pool.get().unwrap();
        // Entry hop faces end users: unrestricted.
        let (entry_plan, w) = build_node_nft_plan(&conn, 1).unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(entry_plan.rules.len(), 1);
        assert!(entry_plan.rules[0].allowed_sources.is_empty());
        // Landing hop: restricted to the entry's registered set
        // (domain server_ip excluded, CIDR masked, interface IP and
        // explicit connect_ip included).
        let (plan, w) = build_node_nft_plan(&conn, 2).unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(plan.rules.len(), 1);
        assert_eq!(
            plan.rules[0].allowed_sources,
            vec![
                "192.0.2.1",
                "192.0.2.50",
                "192.0.2.7",
                "192.0.2.99",
                "198.51.100.0/24",
                "2001:db8::1",
            ]
        );
        // Downstream lookup for address-change re-sync.
        assert_eq!(downstream_hop_node_ids(&conn, 1), vec![2]);
        assert!(downstream_hop_node_ids(&conn, 2).is_empty());
    }

    #[test]
    fn plan_external_entry_auto_unrestricted_force_restricted_off_unrestricted() {
        let addrs = ("192.0.2.1", "", "", "", "", "");
        // Auto + external previous hop: unrestricted (real egress
        // of an external entry is unknown).
        let pool = seed_two_hop("external", 1, addrs);
        let (plan, w) = build_node_nft_plan(&pool.get().unwrap(), 2).unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert!(plan.rules[0].allowed_sources.is_empty());
        // Force + external: restricted to registered IPs.
        let pool = seed_two_hop("external", 2, addrs);
        let (plan, w) = build_node_nft_plan(&pool.get().unwrap(), 2).unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(plan.rules[0].allowed_sources, vec!["192.0.2.1"]);
        // Off + agent: escape hatch, unrestricted.
        let pool = seed_two_hop("agent", 0, addrs);
        let (plan, w) = build_node_nft_plan(&pool.get().unwrap(), 2).unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert!(plan.rules[0].allowed_sources.is_empty());
    }

    #[test]
    fn plan_empty_registered_set_fail_open_with_warning() {
        // Agent previous hop with only domains: fail-open, but the
        // warning must surface (nft_error channel), never silent.
        let pool = seed_two_hop(
            "agent",
            1,
            ("entry.example.com", "", "", "", "eth0", "relay.example.com"),
        );
        let (plan, w) = build_node_nft_plan(&pool.get().unwrap(), 2).unwrap();
        assert!(plan.rules[0].allowed_sources.is_empty());
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("无登记 IP"), "{w:?}");
        assert!(w[0].contains("entry"), "{w:?}");
    }

    #[test]
    fn plan_target_family_without_source_warns() {
        // Entry registered IPv6-only, landing target is IPv4: the
        // IPv4 DNAT closes (fail-closed) and the plan says why.
        let pool = seed_two_hop("agent", 1, ("2001:db8::1", "", "", "", "", ""));
        let (plan, w) = build_node_nft_plan(&pool.get().unwrap(), 2).unwrap();
        assert_eq!(plan.rules[0].allowed_sources, vec!["2001:db8::1"]);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("无登记 IPv4 来源"), "{w:?}");
    }

    #[test]
    fn old_agent_restrict_warning_version_gate() {
        let pool = seed_two_hop("agent", 1, ("192.0.2.1", "", "", "", "", ""));
        let conn = pool.get().unwrap();
        let (plan, _) = build_node_nft_plan(&conn, 2).unwrap();
        assert!(!plan.rules[0].allowed_sources.is_empty());
        // Unknown version warns; old warns; same/newer silent.
        let w = old_agent_restrict_warning(&conn, 2, "4.3.32", &plan).unwrap();
        assert!(w.contains("版本未知"), "{w}");
        conn.execute("UPDATE node SET version = '4.3.31' WHERE id = 2", [])
            .unwrap();
        let w = old_agent_restrict_warning(&conn, 2, "4.3.32", &plan).unwrap();
        assert!(w.contains("过旧"), "{w}");
        conn.execute("UPDATE node SET version = '4.3.32' WHERE id = 2", [])
            .unwrap();
        assert!(old_agent_restrict_warning(&conn, 2, "4.3.32", &plan).is_none());
        // Unrestricted plan never warns.
        let (entry_plan, _) = build_node_nft_plan(&conn, 1).unwrap();
        conn.execute("UPDATE node SET version = '4.0.0' WHERE id = 1", [])
            .unwrap();
        assert!(old_agent_restrict_warning(&conn, 1, "4.3.32", &entry_plan).is_none());
    }

    fn sync_test_state(node_id: i64) -> AppState {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (?1, 'n', 'secret-nft-sync', '192.0.2.1', 0)",
                params![node_id],
            )
            .unwrap();
        state
    }

    fn nft_error_of(state: &AppState, node_id: i64) -> String {
        state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT nft_error FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn nft_generation_of(state: &AppState, node_id: i64) -> String {
        state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT nft_generation FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn resync_attempts(state: &AppState, node_id: i64) -> u32 {
        state
            .nft_runtime
            .resync_attempts
            .lock()
            .unwrap()
            .get(&node_id)
            .copied()
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn transport_failure_writes_nft_error_and_schedules_resync() {
        // Agent offline: send_command fails before any agent reply.
        let node_id = 990_201;
        let state = sync_test_state(node_id);
        let err = sync_node_nft_forwards(&state, node_id).await.unwrap_err();
        assert!(err.to_string().contains("离线"), "{err}");
        // Symmetric with an agent-returned failure: the node row
        // shows the error instead of keeping its success state.
        assert!(nft_error_of(&state, node_id).contains("离线"));
        assert_eq!(resync_attempts(&state, node_id), 1);
    }

    #[tokio::test]
    async fn plan_build_failure_writes_nft_error_and_schedules_resync() {
        let node_id = 990_202;
        let state = sync_test_state(node_id);
        // Break plan building only; the node row stays writable.
        state
            .db
            .get()
            .unwrap()
            .execute("DROP TABLE forward_port", [])
            .unwrap();
        assert!(sync_node_nft_forwards(&state, node_id).await.is_err());
        assert!(!nft_error_of(&state, node_id).is_empty());
        assert_eq!(resync_attempts(&state, node_id), 1);
    }

    #[tokio::test]
    async fn plan_build_failure_survives_telemetry_ingest() {
        let node_id = 990_203;
        let state = sync_test_state(node_id);
        // Break plan building only; the node row stays writable and
        // the agent's old plan keeps reporting clean telemetry.
        state
            .db
            .get()
            .unwrap()
            .execute("DROP TABLE forward_port", [])
            .unwrap();
        assert!(sync_node_nft_forwards(&state, node_id).await.is_err());
        let sync_error = nft_error_of(&state, node_id);
        assert!(!sync_error.is_empty());

        // Clean collect from the still-running old plan must not
        // clear the panel-side sync failure.
        ingest_nft_counters(
            &state,
            node_id,
            "secret-nft-sync",
            &NftForwardCollectResponse {
                available: true,
                error: String::new(),
                samples: Vec::new(),
            },
        );
        assert_eq!(nft_error_of(&state, node_id), sync_error);

        // Agent-side partial failure merges with, not overwrites,
        // the retained sync failure.
        ingest_nft_counters(
            &state,
            node_id,
            "secret-nft-sync",
            &NftForwardCollectResponse {
                available: true,
                error: "agent partial failure".to_string(),
                samples: Vec::new(),
            },
        );
        let merged = nft_error_of(&state, node_id);
        assert!(merged.contains(&sync_error), "{merged}");
        assert!(merged.contains("agent partial failure"), "{merged}");

        // Unavailable collect merges the same way.
        ingest_nft_counters(
            &state,
            node_id,
            "secret-nft-sync",
            &NftForwardCollectResponse {
                available: false,
                error: "nft unavailable".to_string(),
                samples: Vec::new(),
            },
        );
        let merged = nft_error_of(&state, node_id);
        assert!(merged.contains(&sync_error), "{merged}");
        assert!(merged.contains("nft unavailable"), "{merged}");
    }

    fn seed_retained_nft_error(state: &AppState, node_id: i64) {
        clear_sync_error(state, node_id);
        clear_build_warnings(state, node_id);
        record_sync_error(state, node_id, "retained sync failure");
        record_build_warnings(state, node_id, &["retained build warning".to_string()]);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET nft_error = 'retained sync failure; retained build warning'
                 WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
    }

    fn seed_binding(state: &AppState, node_id: i64) {
        state
            .db
            .get()
            .unwrap()
            .execute(
                "INSERT INTO nft_rule_binding
                    (forward_id, node_id, in_port, target_addr, created_time, updated_time)
                 VALUES (1, ?1, 443, '192.0.2.1:443', 0, 0)",
                params![node_id],
            )
            .unwrap();
    }

    fn binding_count(state: &AppState, node_id: i64) -> i64 {
        state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM nft_rule_binding WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// Answer the next pending agent command for `node_id`,
    /// polling until the spawned command task registers it.
    async fn answer_command(state: &AppState, node_id: i64, success: bool, message: &str) {
        for _ in 0..2000 {
            let resp = flyx_common::protocol::CommandResponse {
                r#type: "test".to_string(),
                success,
                message: message.to_string(),
                data: None,
                request_id: None,
            };
            if state.ws.complete_test_command(node_id, resp).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("no pending command for node {node_id}");
    }

    #[tokio::test]
    async fn nftables_test_merges_retained_sync_error() {
        let node_id = 990_210;
        let state = sync_test_state(node_id);
        seed_retained_nft_error(&state, node_id);
        let _rx = state.ws.insert_test_session(node_id, "secret-nft-sync").await;

        // A passing test must not clear the retained sync
        // failure / build warnings from nft_error.
        let st = state.clone();
        let task = tokio::spawn(async move { test_node_nftables(&st, node_id).await });
        answer_command(&state, node_id, true, "").await;
        task.await.unwrap().unwrap();
        let stored = nft_error_of(&state, node_id);
        assert!(stored.contains("retained sync failure"), "{stored}");
        assert!(stored.contains("retained build warning"), "{stored}");
        assert!(merged_nft_error(&state, node_id, "").contains("retained sync failure"));

        // A failing test merges its message with, not over, the
        // retained state.
        let st = state.clone();
        let task = tokio::spawn(async move { test_node_nftables(&st, node_id).await });
        answer_command(&state, node_id, false, "agent test failed").await;
        assert!(task.await.unwrap().is_err());
        let stored = nft_error_of(&state, node_id);
        assert!(stored.contains("retained sync failure"), "{stored}");
        assert!(stored.contains("retained build warning"), "{stored}");
        assert!(stored.contains("agent test failed"), "{stored}");
    }

    #[tokio::test]
    async fn clear_success_clears_retained_sync_error_and_warnings() {
        let node_id = 990_211;
        let state = sync_test_state(node_id);
        seed_retained_nft_error(&state, node_id);
        seed_binding(&state, node_id);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET nft_generation = 'g500' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        let _rx = state.ws.insert_test_session(node_id, "secret-nft-sync").await;

        let st = state.clone();
        let task = tokio::spawn(async move { clear_node_nftables(&st, node_id).await });
        // Pre-clear counter collect, then the clear itself.
        answer_command(&state, node_id, true, "").await;
        answer_command(&state, node_id, true, "").await;
        task.await.unwrap().unwrap();

        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(nft_generation_of(&state, node_id), "");
        assert_eq!(merged_nft_error(&state, node_id, ""), "");
        assert_eq!(binding_count(&state, node_id), 0);
    }

    #[tokio::test]
    async fn external_noop_clears_retained_sync_error_and_warnings() {
        // Sync on an external node is a no-op, but it must still
        // drop retained state from before the switch.
        let node_id = 990_212;
        let state = sync_test_state(node_id);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET forward_mode = 'external' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        seed_retained_nft_error(&state, node_id);
        seed_retained_node_nft_state_for_test(&state, node_id);
        seed_binding(&state, node_id);
        sync_node_nft_forwards(&state, node_id).await.unwrap();
        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(merged_nft_error(&state, node_id, ""), "");
        // All four retained tables and the stale bindings go,
        // not just the error/warnings.
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (false, false, false, 0)
        );
        assert_eq!(binding_count(&state, node_id), 0);

        // Clearing an external node is the same no-op, not an
        // offline-agent failure.
        seed_retained_nft_error(&state, node_id);
        seed_retained_node_nft_state_for_test(&state, node_id);
        seed_binding(&state, node_id);
        clear_node_nftables(&state, node_id).await.unwrap();
        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(merged_nft_error(&state, node_id, ""), "");
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (false, false, false, 0)
        );
        assert_eq!(binding_count(&state, node_id), 0);
    }

    #[tokio::test]
    async fn missing_node_sync_is_external_noop_clearing_retained_state() {
        // A sync for a deleted node (queued resync, stale
        // caller) is a no-op like external: it must not retain
        // an offline failure / generation / resync attempts for
        // a future node reusing the id.
        let node_id = 990_213;
        let state = sync_test_state(node_id);
        seed_retained_nft_error(&state, node_id);
        seed_retained_node_nft_state_for_test(&state, node_id);
        seed_binding(&state, node_id);
        state
            .db
            .get()
            .unwrap()
            .execute("DELETE FROM node WHERE id = ?1", params![node_id])
            .unwrap();
        sync_node_nft_forwards(&state, node_id).await.unwrap();
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (false, false, false, 0)
        );
        assert_eq!(merged_nft_error(&state, node_id, ""), "");
        assert_eq!(binding_count(&state, node_id), 0);
    }

    #[tokio::test]
    async fn sync_result_after_identity_change_is_not_recorded() {
        // Failure and success landing after a rotation (secret
        // changed + forget) must not write the old identity's
        // error, generation, bindings, or resync attempts back.
        for (node_id, success) in [(990_214, false), (990_215, true)] {
            let state = sync_test_state(node_id);
            seed_binding(&state, node_id);
            let mut rx = state.ws.insert_test_session(node_id, "secret-nft-sync").await;
            let st = state.clone();
            let task = tokio::spawn(async move { sync_node_nft_forwards(&st, node_id).await });
            // The apply command reaching the session means the
            // sync captured the old identity and is in flight.
            rx.recv().await.expect("apply command dispatched");
            state
                .db
                .get()
                .unwrap()
                .execute(
                    "UPDATE node SET secret = 'secret-rotated' WHERE id = ?1",
                    params![node_id],
                )
                .unwrap();
            forget_node_nft_state(&state, node_id, true).unwrap();
            answer_command(&state, node_id, success, "agent apply failed").await;
            assert!(task.await.unwrap().is_err());
            assert_eq!(nft_error_of(&state, node_id), "");
            assert_eq!(
                retained_node_nft_state_for_test(&state, node_id),
                (false, false, false, 0)
            );
            assert_eq!(binding_count(&state, node_id), 0);
        }
    }

    #[test]
    fn ingest_from_ended_session_identity_is_dropped() {
        // Telemetry queued under the old secret arriving after
        // rotation + forget: no nft_error writeback and the old
        // generation is not re-adopted. The new secret ingests.
        let node_id = 990_216;
        let state = sync_test_state(node_id);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET secret = 'secret-rotated' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        forget_node_nft_state(&state, node_id, true).unwrap();
        let report = NftForwardCollectResponse {
            available: true,
            error: "stale agent failure".to_string(),
            samples: vec![flyx_common::protocol::NftCounterSample {
                generation: "g-old-session".to_string(),
                forward_id: 1,
                direction: COUNTER_DIR_TO_TARGET.to_string(),
                protocol: "tcp".to_string(),
                bytes: 100,
                packets: 1,
            }],
        };
        ingest_nft_counters(&state, node_id, "secret-nft-sync", &report);
        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (false, false, false, 0)
        );
        // External mode drops even a secret-matching report.
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET forward_mode = 'external' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        ingest_nft_counters(&state, node_id, "secret-rotated", &report);
        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (false, false, false, 0)
        );
        // Back to agent mode, the current secret ingests and
        // adopts its generation.
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET forward_mode = 'agent' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        ingest_nft_counters(&state, node_id, "secret-rotated", &report);
        assert_eq!(nft_error_of(&state, node_id), "stale agent failure");
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (false, false, true, 0)
        );
        forget_node_nft_state(&state, node_id, true).unwrap();
    }

    #[test]
    fn forget_node_nft_state_clears_all_retained_tables() {
        // With DB clearing: all four retained tables plus the
        // stored nft_error, generation binding, and bindings go.
        let node_id = 990_220;
        let state = sync_test_state(node_id);
        seed_retained_nft_error(&state, node_id);
        seed_retained_node_nft_state_for_test(&state, node_id);
        seed_binding(&state, node_id);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET nft_generation = 'g500' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (true, true, true, 3)
        );
        forget_node_nft_state(&state, node_id, true).unwrap();
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (false, false, false, 0)
        );
        assert_eq!(merged_nft_error(&state, node_id, ""), "");
        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(nft_generation_of(&state, node_id), "");
        assert_eq!(binding_count(&state, node_id), 0);

        // Without DB clearing (node deletion: row/bindings
        // already gone): memory is dropped, DB state untouched.
        let node_id = 990_221;
        let state = sync_test_state(node_id);
        seed_retained_nft_error(&state, node_id);
        seed_retained_node_nft_state_for_test(&state, node_id);
        seed_binding(&state, node_id);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET nft_generation = 'g500' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        forget_node_nft_state(&state, node_id, false).unwrap();
        assert_eq!(
            retained_node_nft_state_for_test(&state, node_id),
            (false, false, false, 0)
        );
        assert!(nft_error_of(&state, node_id).contains("retained sync failure"));
        assert_eq!(nft_generation_of(&state, node_id), "g500");
        assert_eq!(binding_count(&state, node_id), 1);
    }

    #[tokio::test]
    async fn successful_sync_persists_generation_for_restart() {
        let node_id = 990_230;
        let state = sync_test_state(node_id);
        let _rx = state.ws.insert_test_session(node_id, "secret-nft-sync").await;
        let st = state.clone();
        let task = tokio::spawn(async move { sync_node_nft_forwards(&st, node_id).await });
        answer_command(&state, node_id, true, "").await;
        task.await.unwrap().unwrap();
        let persisted = nft_generation_of(&state, node_id);
        assert!(persisted.starts_with('g'), "{persisted}");
        // Simulate a panel restart: drop the in-memory cache. The
        // persisted generation still rejects stale samples and
        // accepts the dispatched plan (with its DNS suffix).
        state
            .nft_runtime
            .dispatched_generations
            .lock()
            .unwrap()
            .remove(&node_id);
        assert!(!generation_accepted(&state.nft_runtime, node_id, "g1", &persisted));
        assert!(generation_accepted(
            &state.nft_runtime,
            node_id,
            &format!("{persisted}-dns123"),
            &persisted
        ));
    }

    #[test]
    fn ingest_enforces_persisted_generation_after_restart() {
        let node_id = 990_231;
        let state = sync_test_state(node_id);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET nft_generation = 'g500' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        state
            .nft_runtime
            .dispatched_generations
            .lock()
            .unwrap()
            .remove(&node_id);
        let report = |generation: &str| NftForwardCollectResponse {
            available: true,
            error: String::new(),
            samples: vec![flyx_common::protocol::NftCounterSample {
                generation: generation.to_string(),
                forward_id: 1,
                direction: COUNTER_DIR_TO_TARGET.to_string(),
                protocol: "tcp".to_string(),
                bytes: 100,
                packets: 1,
            }],
        };
        // Stale/replayed pre-restart sample must not be adopted as
        // the new baseline.
        ingest_nft_counters(&state, node_id, "secret-nft-sync", &report("g111"));
        assert!(
            state
                .nft_runtime
                .dispatched_generations
                .lock()
                .unwrap()
                .get(&node_id)
                .is_none()
        );
        // The persisted plan's sample is accepted.
        ingest_nft_counters(&state, node_id, "secret-nft-sync", &report("g500-dns7"));
        assert_eq!(
            state
                .nft_runtime
                .dispatched_generations
                .lock()
                .unwrap()
                .get(&node_id)
                .map(String::as_str),
            Some("g500")
        );
        forget_node_nft_state(&state, node_id, true).unwrap();
    }

    #[test]
    fn quota_pause_rechecks_current_state_after_reset() {
        let state = sync_test_state(990_301);
        let mut conn = state.db.get().unwrap();
        conn.execute(
            "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow)
             VALUES (1, 't', 1, 0, 0, 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO \"user\" (id, user, pwd, role_id, flow, in_flow, out_flow, created_time, status)
             VALUES (7, 'u', 'x', 1, 1, 1073741824, 0, 0, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO user_tunnel (user_id, tunnel_id, status) VALUES (7, 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status)
             VALUES (50, 7, 'u', 'f', 1, '198.51.100.1:443', 0, 0, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
             VALUES (50, 990301, 20001, 0, '203.0.113.9:80')",
            [],
        )
        .unwrap();
        let t = Utc::now().timestamp_millis();
        // Snapshot phase of enforce saw the quota exceeded.
        assert_eq!(forward_quota_blocked_now_checked(&conn, 7, 50, t), Some(true));
        // Admin flow reset lands between snapshot and the pause UPDATE.
        conn.execute(
            "UPDATE \"user\" SET in_flow = 0, out_flow = 0, flow_reset_at = ?1, updated_time = ?1 WHERE id = 7",
            params![t],
        )
        .unwrap();
        conn.execute(
            "UPDATE user_tunnel SET in_flow = 0, out_flow = 0 WHERE user_id = 7",
            [],
        )
        .unwrap();
        // The stale pause must not take effect.
        assert!(!pause_forward_if_still_blocked(&mut conn, 7, 50, 990301, 20001, t + 1).unwrap());
        let status: i32 = conn
            .query_row("SELECT status FROM forward WHERE id = 50", [], |r| r.get(0))
            .unwrap();
        assert_eq!(status, 1);
        assert!(!paused_forward_still_blocked(&mut conn, 7, 50, 990301, 20001, t + 1));
        // When the user is allowed, missing user/forward rows or query
        // failures are "unknown" (None), never "allowed" (Some(false)),
        // so callers fail closed.
        assert_eq!(forward_quota_blocked_now_checked(&conn, 7, 50, t + 1), Some(false));
        assert_eq!(forward_quota_blocked_now_checked(&conn, 9999, 50, t + 1), None);
        assert_eq!(forward_quota_blocked_now_checked(&conn, 7, 9999, t + 1), None);
        // While still over quota, a fresh pause proceeds and is reported
        // as no longer eligible once reset clears it.
        conn.execute(
            "UPDATE \"user\" SET in_flow = 1073741824 WHERE id = 7",
            [],
        )
        .unwrap();
        // Wrong port/node must not pause.
        assert!(!pause_forward_if_still_blocked(&mut conn, 7, 50, 990301, 29999, t + 2).unwrap());
        // Seed a pending unblock; pause must clear it in the same tx.
        conn.execute(
            "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
             VALUES (50, 990301, 20001, ?1)",
            params![t],
        )
        .unwrap();
        assert!(pause_forward_if_still_blocked(&mut conn, 7, 50, 990301, 20001, t + 2).unwrap());
        let pending_after_pause: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = 50",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pending_after_pause, 0);
        let (status, reason): (i32, String) = conn
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = 50",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(status, 0);
        assert_eq!(reason, crate::db::FORWARD_PAUSE_QUOTA);
        assert!(paused_forward_still_blocked(&mut conn, 7, 50, 990301, 20001, t + 3));
        assert!(!paused_forward_still_blocked(&mut conn, 7, 50, 990301, 29999, t + 3));
        conn.execute(
            "UPDATE \"user\" SET in_flow = 0, out_flow = 0 WHERE id = 7",
            [],
        )
        .unwrap();
        assert!(!paused_forward_still_blocked(&mut conn, 7, 50, 990301, 20001, t + 4));
        // Tunnel quota blocks independently too.
        conn.execute(
            "UPDATE user_tunnel SET flow_mib = 1, in_flow = 1048576 WHERE user_id = 7",
            [],
        )
        .unwrap();
        assert_eq!(
            forward_quota_blocked_now_checked(&conn, 7, 50, t + 5),
            Some(true)
        );
        // Revoked tunnel grant (row deleted) also blocks.
        conn.execute("DELETE FROM user_tunnel WHERE user_id = 7", [])
            .unwrap();
        assert_eq!(
            forward_quota_blocked_now_checked(&conn, 7, 50, t + 6),
            Some(true)
        );
    }

    #[test]
    fn chain_hop_counters_bill_only_entry_hop() {
        let (pool, _jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let mut conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow, traffic_ratio)
             VALUES (1, 'chain', 2, 0, 0, 1, 2, 2.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO \"user\" (id, user, pwd, role_id, created_time, status)
             VALUES (7, 'u', 'x', 1, 0, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO user_tunnel (user_id, tunnel_id, status) VALUES (7, 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status)
             VALUES (50, 7, 'u', 'f', 1, '198.51.100.1:443', 0, 0, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
             VALUES (50, 1, 20000, 0, '203.0.113.2:10000'),
                    (50, 2, 10000, 1, '')",
            [],
        )
        .unwrap();
        let sample = |in_bytes: i64, out_bytes: i64| {
            let mut m: HashMap<(i64, &str, &str), (i64, i64, &str)> = HashMap::new();
            m.insert(
                (50, "tcp", COUNTER_DIR_TO_TARGET),
                (in_bytes, 1, "g1"),
            );
            m.insert(
                (50, "tcp", COUNTER_DIR_FROM_TARGET),
                (out_bytes, 1, "g1"),
            );
            m
        };
        let now = Utc::now().timestamp_millis();
        // Entry hop (hop_index 0) is billed once, with tunnel ratio.
        let users = ingest_nft_counters_tx(&mut conn, 1, &sample(1000, 500), now, "2027-01-01 00:00").unwrap();
        assert!(users.contains(&7), "{users:?}");
        let (user_in, user_out): (i64, i64) = conn
            .query_row("SELECT in_flow, out_flow FROM \"user\" WHERE id = 7", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((user_in, user_out), (2000, 1000));
        // Landing hop (hop_index 1) samples must not double-bill.
        let users = ingest_nft_counters_tx(&mut conn, 2, &sample(1000, 500), now, "2027-01-01 00:00").unwrap();
        assert!(users.is_empty(), "{users:?}");
        let user_in: i64 = conn
            .query_row("SELECT in_flow FROM \"user\" WHERE id = 7", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_in, 2000);
        let user_out: i64 = conn
            .query_row("SELECT out_flow FROM \"user\" WHERE id = 7", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_out, 1000);
        let hop1_baseline: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM nft_counter_state WHERE node_id = 2 AND forward_id = 50",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hop1_baseline, 0);
    }

    #[test]
    fn sat_add_sql_shape() {
        let sql = sat_add_sql("in_flow", "?1");
        assert!(sql.contains("CASE WHEN in_flow >"));
        assert!(sql.contains("ELSE in_flow + ?1 END"));
    }
    #[test]
    fn delta_cap_not_amplified_by_high_frequency_reports() {
        // Reporting every 100ms must not bill 10x the physical rate:
        // each 100ms window caps at ~100ms of 10 Gbit/s (+10% + burst),
        // so 10 reports over 1s stay near 1s of cap, not 10s.
        let mut prev_bytes = 0i64;
        let mut total = 0i64;
        for i in 1..=10i64 {
            let cur = i * MAX_COUNTER_BYTES_PER_SEC; // fabricated 1.25 GB per 100ms
            total += capped_counter_delta(
                cur,
                Some((prev_bytes, "g1", (i - 1) * 100)),
                "g1",
                i * 100,
                "t",
            );
            prev_bytes = cur;
        }
        // ~1.1s of cap + 10 MiB burst, far below the fabricated 12.5 GB.
        assert!(
            total <= MAX_COUNTER_BYTES_PER_SEC * 11 / 10 + 10 * (1 << 20),
            "total {total} exceeds high-frequency cap"
        );
        // Same-millisecond duplicate reports bill at most the burst.
        assert_eq!(
            capped_counter_delta(
                MAX_COUNTER_BYTES_PER_SEC,
                Some((0, "g1", 5_000)),
                "g1",
                5_000,
                "t"
            ),
            1 << 20
        );
    }

    #[tokio::test]
    async fn stale_reconcile_block_does_not_block_reused_active_port() {
        let node_id = 990_401;
        let state = sync_test_state(node_id);
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow)
                 VALUES (1, 't', 1, 0, 0, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status)
                 VALUES (10, 0, 'admin', 'old-paused', 1, '198.51.100.1:443', 0, 0, 0),
                        (11, 0, 'admin', 'new-active', 1, '198.51.100.2:443', 0, 0, 1)",
                [],
            )
            .unwrap();
            // Port 21001 now belongs to active forward 11, NOT paused forward 10.
            conn.execute(
                "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
                 VALUES (10, ?1, 21002, 0, ''), (11, ?1, 21001, 0, '')",
                params![node_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
                 VALUES (10, ?1, 21001, 0)",
                params![node_id],
            )
            .unwrap();
        }
        // Node is offline (no WS session): if reconcile wrongly tried to send
        // a block/unblock command, it would fail with offline error.
        reconcile_forward_port_block(&state, 10, node_id, 21001, false)
            .await
            .unwrap();
        reconcile_forward_port_block(&state, 10, node_id, 21001, true)
            .await
            .unwrap();
        let left: i64 = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = 10 AND node_id = ?1 AND port = 21001",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0, "stale pending must be cleared on NotOwned");
    }

    #[tokio::test]
    async fn drain_keeps_policy_blocked_pending_and_clears_paused_or_not_owned() {
        let node_id = 990_402;
        let state = sync_test_state(node_id);
        let now = Utc::now().timestamp_millis();
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow)
                 VALUES (1, 't', 1, 0, 0, 1, 1), (2, 't-off', 1, 0, 0, 0, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO \"user\" (id, user, pwd, role_id, flow, flow_mib, in_flow, out_flow, exp_time, created_time, status)
                 VALUES (10, 'over', 'x', 1, 0, 1, 2000000, 0, 0, 0, 1),
                        (11, 'exp', 'x', 1, 0, 0, 0, 0, ?1, 0, 1),
                        (12, 'nogrant', 'x', 1, 0, 0, 0, 0, 0, 0, 1),
                        (13, 'disabled', 'x', 1, 0, 0, 0, 0, 0, 0, 0),
                        (14, 'paused-user', 'x', 1, 0, 0, 0, 0, 0, 0, 1)",
                params![now - 10_000],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO user_tunnel (user_id, tunnel_id, status)
                 VALUES (10, 1, 1), (11, 1, 1), (13, 1, 1), (14, 1, 1), (14, 2, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status, paused_reason)
                 VALUES (100, 10, 'over', 'f100', 1, '198.51.100.1:443', 0, 0, 1, ''),
                        (101, 11, 'exp', 'f101', 1, '198.51.100.1:443', 0, 0, 1, ''),
                        (102, 12, 'nogrant', 'f102', 1, '198.51.100.1:443', 0, 0, 1, ''),
                        (103, 13, 'disabled', 'f103', 1, '198.51.100.1:443', 0, 0, 1, ''),
                        (104, 14, 'paused-user', 'f104', 2, '198.51.100.1:443', 0, 0, 1, ''),
                        (105, 14, 'paused-user', 'f105', 1, '198.51.100.1:443', 0, 0, 0, 'manual')",
                [],
            )
            .unwrap();
            for (fid, port) in [
                (100, 22000),
                (101, 22001),
                (102, 22002),
                (103, 22003),
                (104, 22004),
                (105, 22005),
            ] {
                conn.execute(
                    "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
                     VALUES (?1, ?2, ?3, 0, '')",
                    params![fid, node_id, port],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
                     VALUES (?1, ?2, ?3, 0)",
                    params![fid, node_id, port],
                )
                .unwrap();
            }
            // Illegal port row must be purged by drain.
            conn.execute(
                "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
                 VALUES (100, ?1, 0, 0)",
                params![node_id],
            )
            .unwrap();
            for (fid, port) in [
                (100, 22000u16),
                (101, 22001),
                (102, 22002),
                (103, 22003),
                (104, 22004),
            ] {
                assert_eq!(
                    forward_port_desired_state(&conn, fid, node_id, port, now).unwrap(),
                    ForwardPortBlockDesired::PolicyBlocked,
                    "forward {fid} must be PolicyBlocked"
                );
            }
            assert_eq!(
                forward_port_desired_state(&conn, 105, node_id, 22005, now).unwrap(),
                ForwardPortBlockDesired::Paused
            );
            assert_eq!(
                forward_port_desired_state(&conn, 100, node_id, 29999, now).unwrap(),
                ForwardPortBlockDesired::NotOwned
            );
        }
        let mut rx = state.ws.insert_test_session(node_id, "secret-nft-sync").await;
        drain_pending_forward_unblocks(&state, node_id)
            .await
            .unwrap();
        assert!(
            rx.try_recv().is_err(),
            "drain must not send unblock for blocked/paused/unauthorized forwards"
        );
        let kept: Vec<i64> = {
            let conn = state.db.get().unwrap();
            let mut stmt = conn
                .prepare("SELECT forward_id FROM forward_unblock_pending WHERE node_id = ?1 ORDER BY forward_id")
                .unwrap();
            let rows: Vec<i64> = stmt.query_map(params![node_id], |r| r.get(0)).unwrap().flatten().collect();
            rows
        };
        assert_eq!(
            kept,
            vec![100, 101, 102, 103, 104],
            "PolicyBlocked rows must survive drain; Paused(105) and illegal port must be removed"
        );

        // Once policy lifts for f100 (quota reset), next drain unblocks and clears it.
        state
            .db
            .get()
            .unwrap()
            .execute("UPDATE \"user\" SET in_flow = 0 WHERE id = 10", [])
            .unwrap();
        let st = state.clone();
        let task = tokio::spawn(async move { drain_pending_forward_unblocks(&st, node_id).await });
        let _msg = rx.recv().await.expect("unblock dispatched for recovered f100");
        answer_command(&state, node_id, true, "").await;
        task.await.unwrap().unwrap();
        let left_100: i64 = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = 100",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left_100, 0);
    }

    #[tokio::test]
    async fn enforce_multihop_blocks_all_hops_in_first_round() {
        let node1 = 990_406;
        let node2 = 990_407;
        let state = sync_test_state(node1);
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (?1, 'n2', 'secret-n2', '192.0.2.2', 0)",
                params![node2],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow)
                 VALUES (1, 'mh', 2, 0, 0, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO \"user\" (id, user, pwd, role_id, flow, flow_mib, in_flow, out_flow, created_time, status)
                 VALUES (77, 'u', 'x', 1, 0, 1, 2000000, 0, 0, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO user_tunnel (user_id, tunnel_id, status) VALUES (77, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status)
                 VALUES (777, 77, 'u', 'f', 1, '198.51.100.1:443', 0, 0, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
                 VALUES (777, ?1, 26001, 0, '192.0.2.2:26002'), (777, ?2, 26002, 1, '')",
                params![node1, node2],
            )
            .unwrap();
        }
        let mut rx1 = state.ws.insert_test_session(node1, "secret-nft-sync").await;
        let mut rx2 = state.ws.insert_test_session(node2, "secret-n2").await;
        let st = state.clone();
        let task = tokio::spawn(async move {
            enforce_user_forward_quota(&st, 77).await;
        });
        let _ = rx1.recv().await.expect("hop 0 block sent");
        answer_command(&state, node1, true, "").await;
        let _ = rx2.recv().await.expect("hop 1 block sent in SAME enforce round");
        answer_command(&state, node2, true, "").await;
        task.await.unwrap();
        let blocked_cnt: i64 = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM nft_rule_binding WHERE forward_id = 777 AND status = 'blocked'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(blocked_cnt, 2, "both hops must be confirmed blocked in first round");
    }

    #[tokio::test]
    async fn queue_forward_port_unblock_failure_returns_error() {
        let node_id = 990_403;
        let state = sync_test_state(node_id);
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow)
                 VALUES (1, 't', 1, 0, 0, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status)
                 VALUES (1, 0, 'admin', 'f', 1, '198.51.100.1:443', 0, 0, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
                 VALUES (1, ?1, 23001, 0, '')",
                params![node_id],
            )
            .unwrap();
            conn.execute("DROP TABLE forward_unblock_pending", [])
                .unwrap();
        }
        // Offline + broken queue table must return Err instead of silent Ok(()).
        assert!(
            unblock_forward_port_or_queue(&state, 1, node_id, 23001)
                .await
                .is_err()
        );
    }

    #[test]
    fn forget_node_nft_state_preserves_pending_for_agent_node_and_clears_for_external() {
        let node_id = 990_404;
        let state = sync_test_state(node_id);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
                 VALUES (1, ?1, 24001, 0)",
                params![node_id],
            )
            .unwrap();
        // Agent node: keep pending across secret rotation / import overwrite.
        forget_node_nft_state(&state, node_id, true).unwrap();
        let kept: i64 = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kept, 1);

        // External switch: drop pending.
        state
            .db
            .get()
            .unwrap()
            .execute(
                "UPDATE node SET forward_mode = 'external' WHERE id = ?1",
                params![node_id],
            )
            .unwrap();
        forget_node_nft_state(&state, node_id, true).unwrap();
        let after_ext: i64 = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(after_ext, 0);
    }

    #[tokio::test]
    async fn retry_pending_forward_pauses_resyncs_online_nodes() {
        let node_id = 990_405;
        let state = sync_test_state(node_id);
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO tunnel (id, name, type, created_time, updated_time, status, flow)
                 VALUES (1, 't', 1, 0, 0, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status, paused_reason)
                 VALUES (1, 0, 'admin', 'paused-f', 1, '198.51.100.1:443', 0, 0, 0, 'manual')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
                 VALUES (1, ?1, 25001, 0, '')",
                params![node_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO nft_rule_binding (forward_id, node_id, in_port, target_addr, status, created_time, updated_time)
                 VALUES (1, ?1, 25001, '198.51.100.1:443', 'pause_pending', 0, 0)",
                params![node_id],
            )
            .unwrap();
        }
        let mut rx = state.ws.insert_test_session(node_id, "secret-nft-sync").await;
        let st = state.clone();
        let task = tokio::spawn(async move {
            retry_pending_forward_pauses(&st).await;
        });
        let _msg = rx.recv().await.expect("NftForwardApply dispatched");
        answer_command(&state, node_id, true, "").await;
        task.await.unwrap();
        let status: String = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT status FROM nft_rule_binding WHERE forward_id = 1 AND node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, "applied");
    }

}
