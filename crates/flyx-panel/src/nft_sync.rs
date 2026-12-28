use crate::kernel::render::sanitize_kernel_last_error;
use crate::state::{ActiveIdGuard, AppState};
use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use flyx_common::nft::{
    parse_multi_target, plan_hashes, COUNTER_DIR_FROM_TARGET, COUNTER_DIR_TO_TARGET,
};
use flyx_common::protocol::{
    normalized_strategy, NftBlockRequest, NftForwardCollectResponse, NftForwardPlan,
    NftForwardRule, NftTarget,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex as StdMutex, OnceLock};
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

// Last nft plan generation dispatched per node (M2). Samples whose
// generation base does not match are stale or fabricated and ignored.
// In-memory only: after a panel restart the first sample's generation is
// adopted as the baseline (the agent may still run a pre-restart plan).
fn dispatched_generations() -> &'static StdMutex<HashMap<i64, String>> {
    static MAP: OnceLock<StdMutex<HashMap<i64, String>>> = OnceLock::new();
    MAP.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn generation_base(generation: &str) -> &str {
    // Agent appends "-dns<ts>" when it re-resolves target domains.
    generation.split("-dns").next().unwrap_or(generation)
}

/// Last plan-build warnings per node (skipped rules). Kept in memory
/// and merged with the agent's collect error at ingest time, so the
/// two warning sources do not overwrite each other in nft_error.
fn build_warnings_by_node() -> &'static StdMutex<HashMap<i64, String>> {
    static MAP: OnceLock<StdMutex<HashMap<i64, String>>> = OnceLock::new();
    MAP.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn record_build_warnings(node_id: i64, warnings: &[String]) {
    if let Ok(mut map) = build_warnings_by_node().lock() {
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

/// Last panel-side sync failure per node (plan build, serialization,
/// transport, agent-returned failure, binding persistence). Kept in
/// memory like the build warnings and merged into nft_error at
/// ingest time: telemetry from the still-running old plan must not
/// clear a sync failure it knows nothing about. Only a successful
/// sync (agent-confirmed and persisted), a successful clear, or
/// the external-node no-op clears it — never telemetry or a
/// nftables test.
fn sync_errors_by_node() -> &'static StdMutex<HashMap<i64, String>> {
    static MAP: OnceLock<StdMutex<HashMap<i64, String>>> = OnceLock::new();
    MAP.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn record_sync_error(node_id: i64, error: &str) {
    if let Ok(mut map) = sync_errors_by_node().lock() {
        if error.is_empty() {
            map.remove(&node_id);
        } else {
            map.insert(node_id, error.to_string());
        }
    }
}

fn clear_sync_error(node_id: i64) {
    if let Ok(mut map) = sync_errors_by_node().lock() {
        map.remove(&node_id);
    }
}

fn clear_build_warnings(node_id: i64) {
    if let Ok(mut map) = build_warnings_by_node().lock() {
        map.remove(&node_id);
    }
}

/// Drop the retained panel-side sync failure and build warnings
/// and clear the node's stored `nft_error` (optionally with its
/// rule bindings, in the same transaction). For paths where no
/// nft state remains to report: a successful agent clear, and
/// the external-node no-op (no agent plan at all). The in-memory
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
    }
    tx.execute(
        "UPDATE node SET nft_error = '' WHERE id = ?1",
        params![node_id],
    )?;
    tx.commit()?;
    clear_sync_error(node_id);
    clear_build_warnings(node_id);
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
/// `clear_db_state` additionally clears the stored `nft_error`
/// and rule bindings in one transaction, for callers where the
/// node row survives (external switch, import overwrite);
/// node deletion passes `false` because the row and bindings
/// are already gone. When the DB clear is requested the
/// in-memory state is dropped only after it commits — on a DB
/// failure it stays (and the error is returned) so the failure
/// does not vanish from memory while the row still shows it,
/// matching `clear_retained_nft_error_state`.
pub fn forget_node_nft_state(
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
        tx.execute(
            "UPDATE node SET nft_error = '' WHERE id = ?1",
            params![node_id],
        )?;
        tx.commit()?;
    }
    clear_sync_error(node_id);
    clear_build_warnings(node_id);
    if let Ok(mut map) = dispatched_generations().lock() {
        map.remove(&node_id);
    }
    clear_nft_resync_attempts(node_id);
    Ok(())
}

/// Seed all four retained nft state tables for `node_id`
/// (route tests for the forget lifecycle).
#[cfg(test)]
pub(crate) fn seed_retained_node_nft_state_for_test(node_id: i64) {
    record_sync_error(node_id, "retained sync failure");
    record_build_warnings(node_id, &["retained build warning".to_string()]);
    record_dispatched_generation(node_id, "g-retained-old");
    if let Ok(mut map) = nft_resync_attempts().lock() {
        map.insert(node_id, 3);
    }
}

/// `(sync error, build warnings, dispatched generation,
/// resync attempts)` retained for `node_id`.
#[cfg(test)]
pub(crate) fn retained_node_nft_state_for_test(node_id: i64) -> (bool, bool, bool, u32) {
    let has = |map: &StdMutex<HashMap<i64, String>>| {
        map.lock().map(|m| m.contains_key(&node_id)).unwrap_or(false)
    };
    (
        has(sync_errors_by_node()),
        has(build_warnings_by_node()),
        has(dispatched_generations()),
        nft_resync_attempts()
            .lock()
            .map(|m| m.get(&node_id).copied().unwrap_or(0))
            .unwrap_or(0),
    )
}

/// nft_error as ingest should store it: the retained panel-side
/// sync failure and build warnings merged with the agent's collect
/// error, deduplicated, so no source overwrites another.
fn merged_nft_error(node_id: i64, agent_error: &str) -> String {
    let sync_error = sync_errors_by_node()
        .lock()
        .ok()
        .and_then(|map| map.get(&node_id).cloned())
        .unwrap_or_default();
    let build_warning = build_warnings_by_node()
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

fn record_dispatched_generation(node_id: i64, generation: &str) {
    if let Ok(mut map) = dispatched_generations().lock() {
        map.insert(node_id, generation_base(generation).to_string());
    }
}

/// Ok(true) = sample generation matches (or was adopted); Ok(false) =
/// mismatch, ignore the sample without advancing its baseline.
fn generation_accepted(node_id: i64, generation: &str) -> bool {
    if generation.is_empty() || generation.len() > 64 {
        return false;
    }
    let base = generation_base(generation);
    let Ok(mut map) = dispatched_generations().lock() else {
        return false;
    };
    match map.get(&node_id) {
        Some(expected) => expected == base,
        None => {
            map.insert(node_id, base.to_string());
            true
        }
    }
}

// Bounded background resync after a failed nft apply (H8): the agent
// keeps running the old plan (whose samples stay accepted because the
// generation binding only moves on success), and the panel retries a
// few times instead of leaving billing/config diverged until the next
// unrelated write or reconnect.
fn nft_resync_attempts() -> &'static StdMutex<HashMap<i64, u32>> {
    static MAP: OnceLock<StdMutex<HashMap<i64, u32>>> = OnceLock::new();
    MAP.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn clear_nft_resync_attempts(node_id: i64) {
    if let Ok(mut map) = nft_resync_attempts().lock() {
        map.remove(&node_id);
    }
}

fn schedule_nft_resync(state: &AppState, node_id: i64) {
    let attempt = {
        let Ok(mut map) = nft_resync_attempts().lock() else {
            return;
        };
        let entry = map.entry(node_id).or_insert(0);
        *entry += 1;
        *entry
    };
    if attempt > 5 {
        warn!(node_id, attempt, "nft resync retries exhausted; waiting for next write/reconnect");
        return;
    }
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
                    Ok(collect) => ingest_nft_counters(state, node_id, &collect),
                    Err(err) => warn!(node_id, %err, "pre-delete counter collect: bad payload"),
                }
            }
        }
        Ok(resp) => warn!(node_id, message = %resp.message, "pre-delete counter collect failed"),
        Err(err) => warn!(node_id, %err, "pre-delete counter collect failed"),
    }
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

    let mut stmt = conn.prepare(
        "SELECT f.id, fp.port, COALESCE(fp.in_ip, ''),
                CASE WHEN COALESCE(fp.target_addr, '') != '' THEN fp.target_addr ELSE f.remote_addr END,
                f.status, COALESCE(fp.target_addr, ''), COALESCE(u.role_id, 1),
                COALESCE(f.strategy, 'fifo'), f.user_id,
                COALESCE(u.status, 0), COALESCE(u.exp_time, 0), (u.id IS NOT NULL),
                COALESCE(ut.status, 0), COALESCE(ut.exp_time, 0), (ut.id IS NOT NULL)
         FROM forward f
         JOIN forward_port fp ON fp.forward_id = f.id
         JOIN tunnel t ON t.id = f.tunnel_id
         LEFT JOIN \"user\" u ON u.id = f.user_id
         LEFT JOIN user_tunnel ut ON ut.user_id = f.user_id AND ut.tunnel_id = f.tunnel_id
         WHERE fp.node_id = ?1 AND t.status = 1 AND t.type IN (1, 2)
         ORDER BY fp.port ASC, f.id ASC",
    )?;

    let rows = stmt.query_map(params![node_id], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i32>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, i32>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, i64>(8)?,
            r.get::<_, i32>(9)?,
            r.get::<_, i64>(10)?,
            r.get::<_, i32>(11)?,
            r.get::<_, i32>(12)?,
            r.get::<_, i64>(13)?,
            r.get::<_, i32>(14)?,
        ))
    })?;

    let now = Utc::now().timestamp_millis();
    let mut rules = Vec::new();
    let mut warnings = Vec::new();
    for row in rows {
        let (forward_id, port, in_ip, remote_addr, status, raw_target_addr, role_id, strategy,
             owner_id, owner_status, owner_exp, owner_exists, ut_status, ut_exp, ut_exists) =
            row?;
        // Revoked tunnel authorization (row deleted), a disabled/
        // expired owner, or a disabled/expired grant pauses the
        // forward in the plan itself — not only in quota enforce.
        let unauthorized = owner_id > 0
            && role_id != 0
            && (owner_exists == 0
                || owner_status != 1
                || (owner_exp > 0 && owner_exp <= now)
                || ut_exists == 0
                || ut_status != 1
                || (ut_exp > 0 && ut_exp <= now));
        if port <= 0 || port > 65535 {
            warnings.push(format!(
                "转发 {forward_id} 入口端口 {port} 不合法，已跳过该规则"
            ));
            continue;
        }
        // Chain hops (target_addr set) are single-target by
        // construction; only the final hop carries the forward's
        // possibly multi-target remote_addr + strategy.
        let parsed = match parse_multi_target(&remote_addr) {
            Ok(parsed) if !parsed.is_empty() => parsed,
            _ => {
                warnings.push(format!(
                    "转发 {forward_id} 目标地址 {remote_addr:?} 解析失败，已跳过该规则"
                ));
                continue;
            }
        };
        let (target_host, target_port) = parsed[0].clone();
        let targets = if parsed.len() > 1 {
            parsed
                .into_iter()
                .map(|(host, port)| NftTarget { host, port })
                .collect()
        } else {
            Vec::new()
        };
        rules.push(NftForwardRule {
            forward_id,
            in_port: port as u16,
            bind_ip: in_ip.trim().to_string(),
            target_host,
            target_port,
            targets,
            strategy: normalized_strategy(&strategy).to_string(),
            protocols: vec!["tcp".to_string(), "udp".to_string()],
            paused: status != 1 || unauthorized,
            allow_private_target: role_id == 0 || !raw_target_addr.trim().is_empty(),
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

/// Best-effort record of a sync failure on the node row (and its
/// bindings), symmetric for every failure source — plan build,
/// serialization, transport, and agent-returned failure. A DB
/// failure here is only logged: callers must still schedule the
/// background resync, so this never returns an error that could
/// short-circuit it.
fn record_nft_sync_failure(state: &AppState, node_id: i64, err_msg: &str) {
    let stored_err = sanitize_kernel_last_error(err_msg);
    // Retain panel-side even if the DB write below fails: the next
    // telemetry ingest merges it back into nft_error instead of
    // clearing it with the old plan's clean collect.
    record_sync_error(node_id, &stored_err);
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
    // `None` = external node (no agent plan). Plan-build failures
    // surface in nft_error and schedule a resync like every other
    // failure source, instead of vanishing into the caller's log
    // while nft_error keeps its last success state.
    let built = (|| -> Result<Option<(NftForwardPlan, Vec<String>)>> {
        let conn = state.db.get()?;
        let is_external: bool = conn
            .query_row(
                "SELECT COALESCE(forward_mode, 'agent') = 'external' FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            != 0;
        if is_external {
            return Ok(None);
        }
        Ok(Some(build_node_nft_plan(&conn, node_id)?))
    })();
    let (plan, build_warnings) = match built {
        Ok(Some(pair)) => pair,
        // External no-op: no agent plan exists, so a retained
        // sync failure / build warning from before the switch to
        // external (and the stored nft_error) must not linger
        // forever — nothing will ever sync or ingest to clear it.
        Ok(None) => {
            clear_retained_nft_error_state(state, node_id, false)?;
            return Ok(());
        }
        Err(err) => {
            record_nft_sync_failure(state, node_id, &err.to_string());
            schedule_nft_resync(state, node_id);
            return Err(err);
        }
    };
    record_build_warnings(node_id, &build_warnings);
    let hashes = plan_hashes(&plan);
    let payload = match serde_json::to_value(&plan) {
        Ok(payload) => payload,
        Err(err) => {
            record_nft_sync_failure(state, node_id, &err.to_string());
            schedule_nft_resync(state, node_id);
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
    // used to return early and skip schedule_nft_resync for both
    // failure branches below.
    match resp {
        Ok(r) if r.success => {
            // Agent confirmed: bind the generation immediately so
            // samples from the new plan are accepted.
            record_dispatched_generation(node_id, &plan.generation);
            clear_nft_resync_attempts(node_id);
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
                    "UPDATE node SET nft_error = ?1 WHERE id = ?2",
                    params![nft_error, node_id],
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
                // until a sync fully succeeds.
                record_nft_sync_failure(state, node_id, &err.to_string());
                schedule_nft_resync(state, node_id);
                return Err(err);
            }
            // A fully successful sync clears the retained
            // panel-side failure (build warnings stay: they are
            // in the nft_error just persisted); telemetry ingest
            // and nftables tests never do.
            clear_sync_error(node_id);
            Ok(())
        }
        Ok(r) => {
            let err_msg = if r.message.is_empty() {
                "Agent 下发 nftables 规则失败".to_string()
            } else {
                r.message
            };
            record_nft_sync_failure(state, node_id, &err_msg);
            schedule_nft_resync(state, node_id);
            Err(anyhow!("{err_msg}"))
        }
        Err(err) => {
            // Transport failure (offline / send / timeout) writes
            // node.nft_error symmetrically with an agent-returned
            // failure; previously only the binding rows were
            // marked and the node page kept showing success.
            record_nft_sync_failure(state, node_id, &err.to_string());
            schedule_nft_resync(state, node_id);
            Err(err)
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
    let resp = state
        .ws
        .send_command(
            node_id,
            "NftForwardTest",
            serde_json::json!({}),
            Duration::from_secs(10),
        )
        .await?;
    if let Ok(conn) = state.db.get() {
        // A passing test only proves nftables itself works; it
        // must not clear a retained panel-side sync failure or
        // build warnings (the plan may still not be applied).
        // Merge like telemetry ingest does, so the test result
        // neither overwrites nor is overwritten by them.
        let err_val = merged_nft_error(
            node_id,
            if resp.success { "" } else { &resp.message },
        );
        let _ = conn.execute(
            "UPDATE node SET nft_error = ?1 WHERE id = ?2",
            params![err_val, node_id],
        );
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
    // External node: no agent plan to clear (same no-op as sync).
    // Drop stale bindings plus the retained sync failure / build
    // warnings and stored nft_error instead of failing on the
    // offline agent command.
    let is_external = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT COALESCE(forward_mode, 'agent') = 'external' FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
        })
        .unwrap_or(0)
        != 0;
    if is_external {
        clear_retained_nft_error_state(state, node_id, true)?;
        return Ok(());
    }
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
    // nft_error go with the bindings. A DB failure here only
    // warns (the agent side is already cleared) and keeps the
    // retained state for the next ingest to re-merge.
    if let Err(err) = clear_retained_nft_error_state(state, node_id, true) {
        warn!(node_id, %err, "failed to clear nft bindings/error state after agent clear");
    }
    Ok(())
}

pub fn ingest_nft_counters(state: &AppState, node_id: i64, resp: &NftForwardCollectResponse) {
    let Ok(mut conn) = state.db.get() else {
        return;
    };
    let now = Utc::now().timestamp_millis();

    if !resp.available {
        // Error string is agent-controlled: cap what lands in the DB
        // (M15). Merged with the retained panel-side sync failure /
        // build warnings so neither source overwrites the other.
        let err = merged_nft_error(node_id, &resp.error);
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
    let agent_error = merged_nft_error(node_id, &resp.error);
    if let Err(e) = conn.execute(
        "UPDATE node SET nft_error = ?1 WHERE id = ?2",
        params![agent_error, node_id],
    ) {
        warn!(node_id, %e, "failed to record nft error state");
    }
    if resp.samples.is_empty() {
        return;
    }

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
        if !generation_accepted(node_id, &sample.generation) {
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
    let global_blocked = (limit_bytes > 0 && (in_flow.saturating_add(out_flow)) >= limit_bytes)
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
    drop(conn);
    if to_pause.is_empty() {
        return;
    }

    for (fid, nid, port, f_status) in to_pause {
        if f_status == 1 {
            // Pause in DB first so any sync that acquires the node lock
            // after us builds a paused plan. Guard on status=1 so a
            // concurrent resume is not silently clobbered; if it changed,
            // the next enforce round re-evaluates.
            match state.db.get() {
                Ok(c) => match c.execute(
                    "UPDATE forward SET status = 0, updated_time = ?1 WHERE id = ?2 AND status = 1",
                    params![now, fid],
                ) {
                    Ok(0) => continue,
                    Ok(_) => {}
                    Err(err) => {
                        warn!(forward_id = fid, %err, "failed to pause forward on quota enforcement");
                        continue;
                    }
                },
                Err(err) => {
                    warn!(forward_id = fid, %err, "db unavailable on quota enforcement");
                    continue;
                }
            }
        } else {
            // Reconciliation retry for an already-paused forward: if it was
            // resumed since the snapshot, leave it to the next round.
            let still_paused = state
                .db
                .get()
                .ok()
                .and_then(|c| {
                    c.query_row(
                        "SELECT status FROM forward WHERE id = ?1",
                        params![fid],
                        |r| r.get::<_, i32>(0),
                    )
                    .optional()
                    .ok()
                    .flatten()
                })
                .map(|s| s != 1)
                .unwrap_or(false);
            if !still_paused {
                continue;
            }
        }
        // set_forward_port_blocked takes the per-node lock, so this cannot
        // be flushed by an in-flight full apply: either the apply already
        // finished (block lands after it) or it starts later and builds
        // its plan from status=0 (paused -> blocked in quota table).
        match set_forward_port_blocked(state, nid, port, true).await {
            Ok(()) => mark_block_state(state, fid, nid, port, "blocked", ""),
            Err(err) => {
                warn!(forward_id = fid, %err, "failed to block port on quota enforcement; will retry on next enforce");
                // Dirty marker: next enforce round (triggered by counter
                // ingest / quota checks) sees 'block_pending' and retries.
                mark_block_state(state, fid, nid, port, "block_pending", &err.to_string());
            }
        }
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
    port: u16,
    status: &str,
    err: &str,
) {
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
        record_dispatched_generation(990_001, "g123");
        assert!(generation_accepted(990_001, "g123"));
        assert!(generation_accepted(990_001, "g123-dns456"));
        assert!(!generation_accepted(990_001, "g999"));
        assert!(!generation_accepted(990_001, ""));
        // Unknown node adopts its first generation (panel restart).
        assert!(generation_accepted(990_002, "g777"));
        assert!(!generation_accepted(990_002, "g778"));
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

    fn resync_attempts(node_id: i64) -> u32 {
        nft_resync_attempts()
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
        clear_nft_resync_attempts(node_id);
        let state = sync_test_state(node_id);
        let err = sync_node_nft_forwards(&state, node_id).await.unwrap_err();
        assert!(err.to_string().contains("离线"), "{err}");
        // Symmetric with an agent-returned failure: the node row
        // shows the error instead of keeping its success state.
        assert!(nft_error_of(&state, node_id).contains("离线"));
        assert_eq!(resync_attempts(node_id), 1);
        clear_nft_resync_attempts(node_id);
        clear_sync_error(node_id);
    }

    #[tokio::test]
    async fn plan_build_failure_writes_nft_error_and_schedules_resync() {
        let node_id = 990_202;
        clear_nft_resync_attempts(node_id);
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
        assert_eq!(resync_attempts(node_id), 1);
        clear_nft_resync_attempts(node_id);
        clear_sync_error(node_id);
    }

    #[tokio::test]
    async fn plan_build_failure_survives_telemetry_ingest() {
        let node_id = 990_203;
        clear_nft_resync_attempts(node_id);
        clear_sync_error(node_id);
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
            &NftForwardCollectResponse {
                available: false,
                error: "nft unavailable".to_string(),
                samples: Vec::new(),
            },
        );
        let merged = nft_error_of(&state, node_id);
        assert!(merged.contains(&sync_error), "{merged}");
        assert!(merged.contains("nft unavailable"), "{merged}");

        clear_nft_resync_attempts(node_id);
        clear_sync_error(node_id);
    }

    fn seed_retained_nft_error(state: &AppState, node_id: i64) {
        clear_sync_error(node_id);
        clear_build_warnings(node_id);
        record_sync_error(node_id, "retained sync failure");
        record_build_warnings(node_id, &["retained build warning".to_string()]);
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
        assert!(merged_nft_error(node_id, "").contains("retained sync failure"));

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

        clear_sync_error(node_id);
        clear_build_warnings(node_id);
    }

    #[tokio::test]
    async fn clear_success_clears_retained_sync_error_and_warnings() {
        let node_id = 990_211;
        let state = sync_test_state(node_id);
        seed_retained_nft_error(&state, node_id);
        seed_binding(&state, node_id);
        let _rx = state.ws.insert_test_session(node_id, "secret-nft-sync").await;

        let st = state.clone();
        let task = tokio::spawn(async move { clear_node_nftables(&st, node_id).await });
        // Pre-clear counter collect, then the clear itself.
        answer_command(&state, node_id, true, "").await;
        answer_command(&state, node_id, true, "").await;
        task.await.unwrap().unwrap();

        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(merged_nft_error(node_id, ""), "");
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
        sync_node_nft_forwards(&state, node_id).await.unwrap();
        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(merged_nft_error(node_id, ""), "");

        // Clearing an external node is the same no-op (plus stale
        // bindings), not an offline-agent failure.
        seed_retained_nft_error(&state, node_id);
        seed_binding(&state, node_id);
        clear_node_nftables(&state, node_id).await.unwrap();
        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(merged_nft_error(node_id, ""), "");
        assert_eq!(binding_count(&state, node_id), 0);
    }

    #[test]
    fn forget_node_nft_state_clears_all_retained_tables() {
        // With DB clearing: all four retained tables plus the
        // stored nft_error and bindings go.
        let node_id = 990_220;
        let state = sync_test_state(node_id);
        seed_retained_nft_error(&state, node_id);
        seed_retained_node_nft_state_for_test(node_id);
        seed_binding(&state, node_id);
        assert_eq!(
            retained_node_nft_state_for_test(node_id),
            (true, true, true, 3)
        );
        forget_node_nft_state(&state, node_id, true).unwrap();
        assert_eq!(
            retained_node_nft_state_for_test(node_id),
            (false, false, false, 0)
        );
        assert_eq!(merged_nft_error(node_id, ""), "");
        assert_eq!(nft_error_of(&state, node_id), "");
        assert_eq!(binding_count(&state, node_id), 0);

        // Without DB clearing (node deletion: row/bindings
        // already gone): memory is dropped, DB state untouched.
        let node_id = 990_221;
        let state = sync_test_state(node_id);
        seed_retained_nft_error(&state, node_id);
        seed_retained_node_nft_state_for_test(node_id);
        seed_binding(&state, node_id);
        forget_node_nft_state(&state, node_id, false).unwrap();
        assert_eq!(
            retained_node_nft_state_for_test(node_id),
            (false, false, false, 0)
        );
        assert!(nft_error_of(&state, node_id).contains("retained sync failure"));
        assert_eq!(binding_count(&state, node_id), 1);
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

}
