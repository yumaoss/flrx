use crate::db::record_audit;
use crate::middleware::AuthUser;
use crate::routes::helpers::{bool_field, err_code, err_msg, i64_field, ok, str_field, ApiResult};
use crate::state::AppState;
use anyhow::{anyhow, Result};
use axum::{extract::State, Extension, Json};
use chrono::Utc;
use flyx_common::crypto::sha256_hex;
use flyx_common::firewall::{
    config_uncovered_ssh_ports, firewall_risk_warnings_structured, is_ssh_any_source_warning,
    legacy_warning_kind, partition_firewall_segments, render_firewall_script,
    split_firewall_segments, ssh_auth_state,
    ssh_key_login_confirmation_valid, ssh_source_rules_fingerprint, unresolved_source_warnings,
    validate_firewall_config, FirewallApplyResult, FirewallConfig, FirewallHostProbe,
    FirewallManagedPort, FirewallPlan, FirewallWarning, SshAuthState,
    DEFAULT_CONFIRM_TIMEOUT_SECS, MAX_CONFIRM_TIMEOUT_SECS, MIN_CONFIRM_TIMEOUT_SECS,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use tokio::time::Duration;
use tracing::warn;

#[derive(Debug, Clone)]
struct StoredFirewallRow {
    /// False when no node_firewall row exists yet (defaults).
    exists: bool,
    enabled: bool,
    confirmed: bool,
    config: FirewallConfig,
    pending_config: Option<FirewallConfig>,
    last_error: String,
    updated_time: i64,
    ssh_key_login: SshKeyLoginConfirmation,
    warning_acks: Vec<WarningAck>,
    last_warnings: Vec<FirewallWarning>,
}

/// Stored manual "SSH is key-only" confirmation (see
/// `ensure_node_firewall_columns`). Only ever recorded while
/// the agent could not detect sshd auth; bound to the SSH
/// port set + source-rule fingerprint at confirmation time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SshKeyLoginConfirmation {
    confirmed: bool,
    ports: Vec<u16>,
    fingerprint: String,
    confirmed_at: i64,
}

/// One operator "已知悉" acknowledgement of a standing risk
/// warning, bound to the warning kind + config-slice
/// fingerprint at acknowledgement time. A config change that
/// alters the slice changes the fingerprint, so the warning
/// re-prompts (and the badge returns) without any explicit
/// invalidation pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WarningAck {
    kind: String,
    fingerprint: String,
    #[serde(default)]
    acked_at: i64,
}

fn parse_warning_acks(raw: &str) -> Vec<WarningAck> {
    serde_json::from_str(raw).unwrap_or_default()
}

fn parse_warning_snapshot(raw: &str) -> Vec<FirewallWarning> {
    serde_json::from_str(raw).unwrap_or_default()
}

/// `None` = no snapshot stored (legacy row, empty/invalid);
/// `Some(vec)` = snapshot taken, possibly explicitly empty
/// (`"[]"`) — an explicit empty snapshot supersedes legacy
/// warning segments and must not fall back to counting them
/// (FW-48).
fn parse_warning_snapshot_opt(raw: &str) -> Option<Vec<FirewallWarning>> {
    if raw.trim().is_empty() {
        return None;
    }
    serde_json::from_str(raw).ok()
}

fn warning_is_acked(warning: &FirewallWarning, acks: &[WarningAck]) -> bool {
    warning.ackable
        && !warning.fingerprint.is_empty()
        && acks
            .iter()
            .any(|a| a.kind == warning.kind && a.fingerprint == warning.fingerprint)
}

/// Structured warnings as API JSON with acknowledgement state.
fn warnings_json(warnings: &[FirewallWarning], acks: &[WarningAck]) -> Vec<Value> {
    warnings
        .iter()
        .map(|w| {
            let ack = acks
                .iter()
                .find(|a| a.kind == w.kind && a.fingerprint == w.fingerprint);
            json!({
                "kind": w.kind,
                "message": w.message,
                "fingerprint": w.fingerprint,
                "ackable": w.ackable,
                "acked": warning_is_acked(w, acks),
                "ackedAt": ack.map(|a| a.acked_at).unwrap_or(0),
            })
        })
        .collect()
}

/// Unacknowledged warning messages (toast / text channels):
/// acknowledged risk warnings no longer nag on every
/// preview/apply, unacknowledged ones still do.
fn unacked_warning_messages(
    warnings: &[FirewallWarning],
    acks: &[WarningAck],
) -> Vec<String> {
    warnings
        .iter()
        .filter(|w| !warning_is_acked(w, acks))
        .map(|w| w.message.clone())
        .collect()
}

/// The error+notice tiers of a stored/agent text: what may
/// remain in `last_error`. Standing risk warnings are
/// computed live as structured warnings and never stored
/// there anymore (they rendered as a red error box and a
/// permanent badge); notices stay so they are not silently
/// cleared, and are partitioned back out at read time.
fn error_tier_text(text: &str) -> String {
    let (errors, _warnings, notices) = partition_firewall_segments(text);
    errors
        .into_iter()
        .chain(notices)
        .collect::<Vec<_>>()
        .join("；")
}

/// The `last_error` rewrite a firewall GET may persist.
/// Warning segments are stripped only when the structured
/// snapshot was actually stored this GET: during a pending
/// candidate (snapshot deliberately not stored — candidate
/// warnings must not badge), a plan-build failure, or a
/// disabled/unconfirmed row, the legacy warning segments in
/// `last_error` are their only durable copy, so stripping
/// them would make the warning vanish after a pending
/// rollback instead of reappearing under the confirmed
/// config. When the snapshot is not stored the legacy
/// segments are retained verbatim (display still partitions
/// them out of the error tier).
fn cleaned_last_error_for_get(
    last_error: &str,
    legacy_warning_segments: &[String],
    snapshot_stored: bool,
    ssh_key_only: bool,
) -> String {
    let cleaned = error_tier_text(last_error);
    if snapshot_stored {
        return if ssh_key_only {
            filter_ssh_any_source_warning_text(&cleaned)
        } else {
            cleaned
        };
    }
    let mut parts: Vec<String> = Vec::new();
    if !cleaned.is_empty() {
        parts.push(cleaned);
    }
    for segment in legacy_warning_segments {
        if !parts.iter().any(|p| p == segment) {
            parts.push(segment.clone());
        }
    }
    parts.join("；")
}

/// Failure markers `firewall_last_error_is_failure` keys on
/// (badge/notification + reconcile retry pace). Shared with
/// `cap_last_error`, which must never cap the marker away.
const FIREWALL_FAILURE_MARKERS: &[&str] = &[
    "后台同步防火墙失败",
    "已暂停免确认后台同步",
    "启动恢复防火墙失败",
    "持久化防火墙规则无效",
    "无 nftables 权限",
    "重新应用失败",
    "自动回滚失败",
    "可能无防火墙防护",
    "表缺失/为空",
    "持久化失败",
    "degraded",
    "回收过期临时",
    "SSH 端口集已变更",
    "不支持受限临时放行",
    // Agent-returned rejection texts (FW-11): stored rows
    // from before the uniform background-sync prefix, and
    // manual-apply failures, carry these verbatim.
    "nftables 规则预检失败",
    "应用防火墙规则失败",
    "手动应用防火墙失败",
    "安全拦截：",
    "已暂停同步",
];

/// Truncate one oversize error segment to `room` chars,
/// keeping a failure marker inside the kept slice when the
/// segment carries one (a marker past the cut would make
/// `firewall_last_error_is_failure` return false). Only
/// used when no whole error segment fits the cap at all.
fn truncate_error_segment(segment: &str, room: usize) -> String {
    let chars: Vec<char> = segment.chars().collect();
    if chars.len() <= room {
        return segment.to_string();
    }
    if room == 0 {
        return String::new();
    }
    // Earliest marker occurrence, in char indices.
    let mut marker_at: Option<(usize, usize)> = None;
    for marker in FIREWALL_FAILURE_MARKERS {
        if let Some(byte_idx) = segment.find(marker) {
            let char_idx = segment[..byte_idx].chars().count();
            let marker_len = marker.chars().count();
            if marker_at.is_none_or(|(at, _)| char_idx < at) {
                marker_at = Some((char_idx, marker_len));
            }
        }
    }
    let start = match marker_at {
        // Marker already inside the head slice: plain cut.
        Some((at, len)) if at + len <= room => 0,
        // Marker beyond the head slice: window around it so
        // the whole marker survives (room smaller than the
        // marker itself keeps the marker's head — nothing
        // better fits the cap).
        Some((at, len)) => {
            let lead = room.saturating_sub(len) / 2;
            at.saturating_sub(lead).min(chars.len() - room)
        }
        None => 0,
    };
    chars[start..start + room].iter().collect()
}

/// Cap a stored `last_error` at 512 chars by packing whole
/// segments (recheck P2-1), without letting retained legacy
/// warnings / preserved notices crowd out the real failure
/// (FW-32): the text is partitioned into error / warning /
/// notice tiers and segments are kept whole or dropped —
/// never half-truncated, since a warning cut mid-segment
/// reclassifies as an error (or an orphan continuation) on
/// read-back. Error segments pack first and at least one
/// segment carrying a failure marker is guaranteed whole
/// whenever one fits the cap; warnings/notices then fill
/// the remainder whole-or-dropped. A reserve keeps a huge
/// error from erasing every retained legacy warning (their
/// only durable copy until a snapshot is stored): other
/// error segments pack within 320 chars first, lower tiers
/// next, then leftover error segments fill any remaining
/// room. The one exception to whole-segment packing is a
/// failure segment that does not fit the cap whole (e.g. a
/// >512-char failure beside a short non-marker error), or
/// an error tier where no segment fits the cap at all:
/// that segment is truncated into the reserved room with
/// its failure marker kept, so the badge/notification and
/// the 5-minute reconcile retry pace survive (R-01/R-02).
/// While that fallback is pending, every other segment —
/// short errors, warnings and notices alike — packs only
/// within `CAP - ERROR_RESERVE`, so nothing can eat the
/// reserve and slice the marker.
fn cap_last_error(text: &str) -> String {
    const CAP: usize = 512;
    const ERROR_RESERVE: usize = 320;
    if text.chars().count() <= CAP {
        return text.to_string();
    }
    let (errors, warnings, notices) = partition_firewall_segments(text);
    let seg_len = |s: &String| s.chars().count();
    let mut used = 0usize;
    let mut kept_errors: Vec<bool> = vec![false; errors.len()];
    let mut kept_warnings: Vec<bool> = vec![false; warnings.len()];
    let mut kept_notices: Vec<bool> = vec![false; notices.len()];
    // Pack whole segments of one tier, in order, while the
    // running total stays within `limit` (separators count).
    fn pack(
        segments: &[String],
        kept: &mut [bool],
        used: &mut usize,
        limit: usize,
    ) {
        for (i, seg) in segments.iter().enumerate() {
            if kept[i] {
                continue;
            }
            let sep = if *used == 0 { 0 } else { 1 };
            let len = seg.chars().count();
            if *used + sep + len <= limit {
                kept[i] = true;
                *used += sep + len;
            }
        }
    }
    let has_lower = !warnings.is_empty() || !notices.is_empty();
    let has_failure_marker = |seg: &String| {
        FIREWALL_FAILURE_MARKERS.iter().any(|m| seg.contains(m))
    };
    // Guaranteed failure segment: the first error segment
    // carrying a failure marker that fits the cap whole.
    let guaranteed = errors
        .iter()
        .position(|seg| seg_len(seg) <= CAP && has_failure_marker(seg));
    // Truncated-fallback decision, made before packing
    // anything (R-01): a failure segment exists but none
    // fits whole, so without the fallback a short
    // non-marker error packing whole would suppress it and
    // the real failure would be dropped entirely. The
    // no-marker variant (no error segment fits at all)
    // keeps the old fallback.
    let error_fallback_needed = guaranteed.is_none()
        && (errors.iter().any(&has_failure_marker)
            || (!errors.is_empty() && errors.iter().all(|seg| seg_len(seg) > CAP)));
    if error_fallback_needed {
        // Every other segment packs only within the room
        // outside the reserve (R-02): warnings/notices (and
        // short non-marker errors) must never fill up to
        // CAP here, or the truncated failure segment below
        // is left with a few chars and its marker is sliced.
        let other_limit = CAP - ERROR_RESERVE;
        pack(&errors, &mut kept_errors, &mut used, other_limit);
        pack(&warnings, &mut kept_warnings, &mut used, other_limit);
        pack(&notices, &mut kept_notices, &mut used, other_limit);
    } else {
        if let Some(idx) = guaranteed {
            kept_errors[idx] = true;
            used = seg_len(&errors[idx]);
        }
        // Other error segments within the reserve (full cap
        // when no lower tier needs room).
        let error_limit = if has_lower {
            ERROR_RESERVE.max(used)
        } else {
            CAP
        };
        pack(&errors, &mut kept_errors, &mut used, error_limit);
        // No error segment packed yet but one fits the cap
        // whole (e.g. a single 400-char error beside
        // warnings): error priority keeps it whole, lower
        // tiers fill after.
        if !errors.is_empty() && !kept_errors.iter().any(|k| *k) {
            if let Some(idx) = errors.iter().position(|seg| seg_len(seg) <= CAP) {
                kept_errors[idx] = true;
                used = seg_len(&errors[idx]);
            }
        }
        // Lower tiers whole-or-dropped, then leftover room:
        // remaining error segments first, then any
        // lower-tier segment that now fits.
        pack(&warnings, &mut kept_warnings, &mut used, CAP);
        pack(&notices, &mut kept_notices, &mut used, CAP);
        pack(&errors, &mut kept_errors, &mut used, CAP);
        pack(&warnings, &mut kept_warnings, &mut used, CAP);
        pack(&notices, &mut kept_notices, &mut used, CAP);
    }

    let mut parts: Vec<String> = Vec::new();
    if error_fallback_needed {
        // Truncate the first failure-marker segment (else
        // the first error) into the reserved room, marker
        // kept, then any short segments that packed whole
        // outside the reserve.
        let idx = errors.iter().position(&has_failure_marker).unwrap_or(0);
        let sep = if used == 0 { 0 } else { 1 };
        let room = CAP.saturating_sub(used + sep);
        let truncated = truncate_error_segment(&errors[idx], room);
        if !truncated.is_empty() {
            parts.push(truncated);
        }
        for (seg, kept) in errors.iter().zip(&kept_errors) {
            if *kept {
                parts.push(seg.clone());
            }
        }
    } else {
        for (seg, kept) in errors.iter().zip(&kept_errors) {
            if *kept {
                parts.push(seg.clone());
            }
        }
    }
    for (seg, kept) in warnings.iter().zip(&kept_warnings) {
        if *kept {
            parts.push(seg.clone());
        }
    }
    for (seg, kept) in notices.iter().zip(&kept_notices) {
        if *kept {
            parts.push(seg.clone());
        }
    }
    parts.join("；")
}

/// Legacy warning segments still living only in a stored
/// `last_error` (pre-partition rows whose warning snapshot
/// was never stored).
fn legacy_warning_segments_of(last_error: &str) -> Vec<String> {
    partition_firewall_segments(last_error).1
}

/// `new_text` with the legacy warning segments of the
/// previous `last_error` retained verbatim. The invariant
/// every `last_error` writer must keep: legacy segments are
/// stripped only once a warning snapshot that holds (or
/// definitively supersedes) them has actually been stored —
/// until then `last_error` is their only durable copy, and
/// replacing it wholesale (apply entering pending, confirm
/// plan-build failure, background-sync failure, SSH key-login
/// confirmation, agent-config adoption, …) would make a
/// standing warning silently disappear. The new text (the
/// real error / notice being written) goes first and the
/// retained segments after it: writers cap through
/// `cap_last_error`, which budgets the error tier ahead of
/// warnings, so a long legacy warning can no longer push
/// the failure marker past the 512-char cap (FW-32). With
/// key-only SSH login the SSH any-source segment is
/// deliberately dropped (suppressed); every other legacy
/// segment is retained.
fn retain_legacy_warning_segments(
    new_text: &str,
    existing_last_error: &str,
    ssh_key_only: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !new_text.trim().is_empty() {
        parts.push(new_text.to_string());
    }
    for segment in legacy_warning_segments_of(existing_last_error) {
        if ssh_key_only && is_ssh_any_source_warning(&segment) {
            continue;
        }
        if !new_text.contains(&segment) && !parts.contains(&segment) {
            parts.push(segment);
        }
    }
    parts.join("；")
}

/// Instance identity of a warning message for legacy-seed
/// deduplication (FW-44): the quoted label (`规则「ssh」`,
/// `本机端口转发「lf」`, …) plus every number in the text
/// (SSH/sensitive/in/out ports, stats range). Two warnings
/// of the same kind are the same instance only when label
/// and numbers match — a computed ackable SSH warning for
/// port 22 must not supersede a legacy segment about port
/// 52021. Kinds with neither label nor numbers (accept
/// policies, Docker standard, ACME's fixed 80) are
/// single-instance, so their key is just the kind;
/// trusted-interfaces carries its instance in the iface
/// list text itself.
fn warning_instance_key(kind: &str, message: &str) -> String {
    if kind == "trusted_interfaces" {
        return format!("{kind}|{message}");
    }
    // Single-instance kinds: wording/version numbers in the
    // message must not split one standing warning into two.
    if matches!(
        kind,
        "acme_http_80"
            | "input_policy_accept"
            | "forward_policy_accept"
            | "docker_standard"
            | "old_agent_degraded"
    ) {
        return kind.to_string();
    }
    let label = message
        .split('「')
        .nth(1)
        .and_then(|rest| rest.split('」').next())
        .unwrap_or("");
    let mut numbers: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in message.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            numbers.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        numbers.push(cur);
    }
    format!("{kind}|{label}|{}", numbers.join(","))
}

/// Seed legacy warning segments from a stored `last_error`
/// into a freshly computed warning set as unackable entries,
/// so the snapshot about to be stored holds them before the
/// writer strips them from `last_error`. A segment is not
/// seeded when key-only SSH login suppresses it, when the
/// recompute is definitive for its kind (`definitive` — the
/// computed set is authoritative: a segment it does not
/// reproduce is fixed/superseded, not retained), or when a
/// fingerprinted computed warning of the same instance
/// (same kind + label + ports, or the verbatim message)
/// already supersedes it. Same kind alone is not enough
/// (FW-44): a computed SSH warning for one port must not
/// swallow a legacy segment about another port.
fn seed_legacy_warnings(
    warnings: &mut Vec<FirewallWarning>,
    existing_last_error: &str,
    ssh_key_only: bool,
    definitive: impl Fn(&str) -> bool,
) {
    for segment in legacy_warning_segments_of(existing_last_error) {
        if ssh_key_only && is_ssh_any_source_warning(&segment) {
            continue;
        }
        let kind = legacy_warning_kind(&segment);
        if definitive(kind) {
            continue;
        }
        let instance = warning_instance_key(kind, &segment);
        if warnings.iter().any(|w| {
            w.message == segment
                || (w.kind == kind
                    && w.ackable
                    && warning_instance_key(&w.kind, &w.message) == instance)
        }) {
            continue;
        }
        warnings.push(FirewallWarning::unackable(kind, segment));
    }
}

/// Descriptors of the ACME HTTP-01 inbounds behind the
/// aggregated 80/tcp managed opening, for acknowledgement
/// fingerprint binding: adding/removing/renaming an ACME
/// inbound (or moving its port/listen) must re-prompt even
/// though the managed opening itself stays "80/tcp".
fn acme_inbound_descriptors(conn: &Connection, node_id: i64) -> Vec<String> {
    let Ok(mut stmt) = conn.prepare(
        "SELECT ni.id, ni.name, ni.protocol, ni.port, COALESCE(ni.security, ''), COALESCE(ni.settings, ''), COALESCE(ni.listen, '::')
         FROM node_inbound ni
         JOIN node_kernel k ON k.id = ni.kernel_id AND k.enabled = 1
         WHERE ni.node_id = ?1 AND ni.enabled = 1 AND ni.external = 0
         ORDER BY ni.id ASC",
    ) else {
        return Vec::new();
    };
    let rows = stmt.query_map(params![node_id], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
        ))
    });
    let mut out = Vec::new();
    if let Ok(rows) = rows {
        for row in rows.flatten() {
            let (id, name, proto, port, security, settings, listen) = row;
            if inbound_listen_is_public(&proto, &listen, &settings)
                && inbound_uses_acme_http(&security)
            {
                out.push(format!("{id}|{name}|{proto}|{port}|{listen}"));
            }
        }
    }
    out
}

/// Compute the structured risk-warning set for a plan with
/// panel-side fingerprint refinement:
/// - ACME 80 binds to the ACME inbound set (above);
/// - SSH any-source binds to the resolved SSH auth state, so
///   acknowledging it while detection is unknown re-prompts
///   if password login is later detected (key-only suppresses
///   the warning entirely, manual confirmation included).
fn compute_structured_warnings(
    conn: &Connection,
    node_id: i64,
    plan: &FirewallPlan,
    ssh_ports: &[u16],
    ssh_state: SshAuthState,
) -> Vec<FirewallWarning> {
    let mut warnings =
        firewall_risk_warnings_structured(plan, ssh_ports, ssh_state.is_key_only());
    for w in &mut warnings {
        match w.kind.as_str() {
            "acme_http_80" => {
                let descriptors = acme_inbound_descriptors(conn, node_id);
                w.fingerprint = sha256_hex(
                    format!("{}|acme-inbounds={}", w.fingerprint, descriptors.join(";"))
                        .as_bytes(),
                );
            }
            "ssh_any_source" => {
                w.fingerprint = sha256_hex(
                    format!("{}|ssh-auth={}", w.fingerprint, ssh_state.as_str()).as_bytes(),
                );
            }
            _ => {}
        }
    }
    warnings
}

/// Acknowledgements whose warning is no longer in the
/// snapshot are pruned: a warning that disappeared and later
/// reappears with the same config slice must re-prompt, not
/// revive an old "已知悉".
fn prune_warning_acks(
    acks: &[WarningAck],
    warnings: &[FirewallWarning],
) -> Vec<WarningAck> {
    acks.iter()
        .filter(|a| {
            warnings
                .iter()
                .any(|w| w.kind == a.kind && w.fingerprint == a.fingerprint)
        })
        .cloned()
        .collect()
}

/// Acknowledgements that survive a pending candidate being
/// rolled back (manual rollback, 60s auto-rollback expiry,
/// or the agent reporting no pending candidate on GET)
/// (R-12): a never-confirmed candidate's acks are cleared
/// outright — the config never went live, so re-applying it
/// must prompt again. On a previously confirmed node only
/// acks bound to the confirmed config's stored warning
/// snapshot stay; acks made against the candidate during
/// its pending window are pruned, or re-applying the same
/// dangerous candidate later would silently revive them.
fn pruned_acks_after_pending_rollback(
    confirmed: bool,
    acks: &[WarningAck],
    last_warnings: &[FirewallWarning],
) -> Vec<WarningAck> {
    if confirmed {
        prune_warning_acks(acks, last_warnings)
    } else {
        Vec::new()
    }
}

/// Persist the computed warning snapshot the node-list badge
/// reads, pruning acknowledgements for warnings that are no
/// longer present (see `prune_warning_acks`). Best-effort: a
/// failed snapshot write must not fail the firewall
/// operation itself.
/// Returns whether the snapshot row was actually written —
/// callers that would strip legacy warning segments from
/// `last_error` on the assumption the snapshot now holds
/// them must check this.
fn store_warning_snapshot(conn: &Connection, node_id: i64, warnings: &[FirewallWarning]) -> bool {
    store_warning_snapshot_inner(conn, node_id, warnings, false)
}

/// As `store_warning_snapshot`, but acknowledgements of
/// SSH-dependent warnings are exempt from pruning. Used
/// when SSH ports/auth were not probed for this recompute
/// (offline GET / warning-ack, probe-failed confirm or
/// background sync): the computed set cannot reproduce
/// those warnings, so their absence proves nothing — in
/// particular an ack made against a pending candidate
/// (not yet in the stored snapshot) must not be pruned by
/// the first unprobed snapshot store after confirm
/// (FW-41). The next probed recompute prunes definitively.
fn store_warning_snapshot_preserving_ssh_acks(
    conn: &Connection,
    node_id: i64,
    warnings: &[FirewallWarning],
) -> bool {
    store_warning_snapshot_inner(conn, node_id, warnings, true)
}

/// Store a snapshot computed with (`ssh_known`) or without
/// a live SSH probe; unprobed stores preserve SSH-dependent
/// acknowledgements (see above).
fn store_warning_snapshot_for_ssh_known(
    conn: &Connection,
    node_id: i64,
    warnings: &[FirewallWarning],
    ssh_known: bool,
) -> bool {
    if ssh_known {
        store_warning_snapshot(conn, node_id, warnings)
    } else {
        store_warning_snapshot_preserving_ssh_acks(conn, node_id, warnings)
    }
}

fn store_warning_snapshot_inner(
    conn: &Connection,
    node_id: i64,
    warnings: &[FirewallWarning],
    preserve_ssh_acks: bool,
) -> bool {
    // Snapshot write + ack read/prune run in one SQLite
    // transaction (FW-12): the first UPDATE takes the write
    // lock, so a concurrent warning-ack / apply on another
    // pooled connection cannot interleave between the
    // snapshot UPDATE and the ack SELECT/UPDATE and have
    // its acknowledgement read stale or pruned away. If the
    // caller already holds a transaction, BEGIN fails and
    // the sequence runs inside that outer transaction.
    match conn.unchecked_transaction() {
        Ok(tx) => {
            let stored =
                store_warning_snapshot_tx(&tx, node_id, warnings, preserve_ssh_acks);
            stored && tx.commit().is_ok()
        }
        Err(_) => store_warning_snapshot_tx(conn, node_id, warnings, preserve_ssh_acks),
    }
}

fn store_warning_snapshot_tx(
    conn: &Connection,
    node_id: i64,
    warnings: &[FirewallWarning],
    preserve_ssh_acks: bool,
) -> bool {
    let json = serde_json::to_string(warnings).unwrap_or_else(|_| "[]".into());
    // Actually stored means a row was updated: an UPDATE
    // against a missing row succeeds with 0 rows affected,
    // and callers strip legacy warning segments from
    // `last_error` on this return value.
    let stored = matches!(
        conn.execute(
            "UPDATE node_firewall SET last_warnings_json = ?1 WHERE node_id = ?2",
            params![json, node_id],
        ),
        Ok(rows) if rows > 0
    );
    if !stored {
        return false;
    }
    if let Ok(raw) = conn.query_row(
        "SELECT COALESCE(warning_acks_json, '') FROM node_firewall WHERE node_id = ?1",
        params![node_id],
        |r| r.get::<_, String>(0),
    ) {
        let acks = parse_warning_acks(&raw);
        let mut pruned = prune_warning_acks(&acks, warnings);
        if preserve_ssh_acks {
            for ack in &acks {
                if SSH_DEPENDENT_WARNING_KINDS.contains(&ack.kind.as_str())
                    && !pruned
                        .iter()
                        .any(|a| a.kind == ack.kind && a.fingerprint == ack.fingerprint)
                {
                    pruned.push(ack.clone());
                }
            }
        }
        if pruned.len() != acks.len() {
            let acks_json = serde_json::to_string(&pruned).unwrap_or_else(|_| "[]".into());
            let _ = conn.execute(
                "UPDATE node_firewall SET warning_acks_json = ?1 WHERE node_id = ?2",
                params![acks_json, node_id],
            );
        }
    }
    stored
}

/// Warning kinds whose computation depends on the probed SSH
/// port set: with no probe (offline / probe failure) the
/// freshly computed set cannot reproduce them, so the
/// snapshot's entries are retained instead of silently
/// clearing the badge.
const SSH_DEPENDENT_WARNING_KINDS: &[&str] = &[
    "ssh_any_source",
    "local_forward_sensitive",
    "managed_sensitive_collision",
];

/// Merge a freshly computed warning set with the stored
/// snapshot, retaining entries the recompute could not
/// faithfully reproduce:
/// - SSH-dependent kinds when SSH ports/auth were not probed
///   (`ssh_known == false`);
/// - unackable entries (`old_agent_degraded`, legacy
///   unackable segments) when the caller did not recompute
///   that class (`unackable_recomputed == false`), or when
///   SSH is unknown and the entry is SSH-dependent. An
///   unackable entry superseded by a computed ackable warning
///   of the same instance (legacy segment now fingerprinted;
///   same kind alone is not enough, FW-44) is dropped.
fn merge_warning_snapshot(
    mut warnings: Vec<FirewallWarning>,
    snapshot: &[FirewallWarning],
    ssh_known: bool,
    unackable_recomputed: bool,
) -> Vec<FirewallWarning> {
    for w in snapshot {
        if warnings.iter().any(|c| {
            c.kind == w.kind && c.fingerprint == w.fingerprint && c.message == w.message
        }) {
            continue;
        }
        let ssh_dependent = SSH_DEPENDENT_WARNING_KINDS.contains(&w.kind.as_str());
        let retain = if !ssh_known && ssh_dependent {
            // A computed entry of the same kind+message was
            // already deduped above; retain the snapshot's
            // SSH-dependent entries the offline recompute
            // cannot see (e.g. forward to the SSH port).
            true
        } else if !w.ackable && !unackable_recomputed {
            // Superseded by a fingerprinted computed warning
            // of the same instance: the legacy entry is
            // redundant. A same-kind warning for a different
            // port/rule does not supersede it.
            let instance = warning_instance_key(&w.kind, &w.message);
            !warnings.iter().any(|c| {
                c.kind == w.kind
                    && c.ackable
                    && warning_instance_key(&c.kind, &c.message) == instance
            })
        } else {
            false
        };
        if retain {
            warnings.push(w.clone());
        }
    }
    warnings.sort_by(|a, b| {
        a.message
            .cmp(&b.message)
            .then(a.kind.cmp(&b.kind))
            .then(a.fingerprint.cmp(&b.fingerprint))
    });
    warnings.dedup_by(|a, b| {
        a.kind == b.kind && a.fingerprint == b.fingerprint && a.message == b.message
    });
    warnings
}

/// Back-compat wrapper: SSH-unknown retention, unackable
/// entries not recomputed by the caller.
fn retain_snapshot_ssh_warnings(
    warnings: Vec<FirewallWarning>,
    snapshot: &[FirewallWarning],
    ssh_known: bool,
) -> Vec<FirewallWarning> {
    merge_warning_snapshot(warnings, snapshot, ssh_known, false)
}

/// Re-add unackable SSH-dependent snapshot entries after a
/// recompute that stripped the unackable class wholesale
/// (background sync's old-agent-gate re-derivation) when
/// SSH was not probed (FW-44): with `input_policy=accept`
/// a probe failure does not pause the sync, and the
/// gate-definitive merge (`ssh_known=true,
/// unackable_recomputed=true`) would otherwise clear a
/// migrated unackable SSH warning the recompute never saw.
/// Ackable SSH entries survive that strip on their own;
/// only the unackable ones need restoring. Entries
/// superseded by a same-instance ackable warning stay out.
fn retain_unprobed_ssh_snapshot_entries(
    mut warnings: Vec<FirewallWarning>,
    snapshot: &[FirewallWarning],
    ssh_known: bool,
) -> Vec<FirewallWarning> {
    if ssh_known {
        return warnings;
    }
    for w in snapshot {
        if w.ackable || !SSH_DEPENDENT_WARNING_KINDS.contains(&w.kind.as_str()) {
            continue;
        }
        if warnings.iter().any(|c| {
            c.kind == w.kind && c.fingerprint == w.fingerprint && c.message == w.message
        }) {
            continue;
        }
        let instance = warning_instance_key(&w.kind, &w.message);
        if warnings.iter().any(|c| {
            c.kind == w.kind
                && c.ackable
                && warning_instance_key(&c.kind, &c.message) == instance
        }) {
            continue;
        }
        warnings.push(w.clone());
    }
    warnings.sort_by(|a, b| {
        a.message
            .cmp(&b.message)
            .then(a.kind.cmp(&b.kind))
            .then(a.fingerprint.cmp(&b.fingerprint))
    });
    warnings.dedup_by(|a, b| {
        a.kind == b.kind && a.fingerprint == b.fingerprint && a.message == b.message
    });
    warnings
}

/// Node-list badge state from stored tiers: a real error or
/// an unacknowledged standing warning badges; acknowledged
/// warnings and notices do not. Legacy rows (warnings still
/// merged into `last_error`, no snapshot yet) badge from the
/// warning segments until the first recompute partitions
/// them. Returns `(badge, has_error, unacked_warnings,
/// error_text)`.
pub fn firewall_badge_state(
    last_error: &str,
    last_warnings_json: &str,
    warning_acks_json: &str,
) -> (bool, bool, usize, String) {
    let (errors, legacy_warnings, _notices) = partition_firewall_segments(last_error);
    let snapshot = parse_warning_snapshot_opt(last_warnings_json);
    let acks = parse_warning_acks(warning_acks_json);
    let unacked = match &snapshot {
        None => legacy_warnings.len(),
        Some(snapshot) => snapshot
            .iter()
            .filter(|w| !warning_is_acked(w, &acks))
            .count(),
    };
    let has_error = !errors.is_empty();
    (
        has_error || unacked > 0,
        has_error,
        unacked,
        errors.join("；"),
    )
}

/// Badge state for the node list, aware of the stored
/// enabled flag (FW-42): a disabled firewall must not badge
/// for a stale `old_agent_degraded` snapshot entry (the
/// degradation describes a live managed-port dispatch that
/// no longer happens once disabled; disabling now also
/// clears the snapshot, this covers rows disabled before
/// that cleanup or by import). Real errors and other
/// warnings still badge exactly as `firewall_badge_state`.
pub fn firewall_badge_state_for_enabled(
    enabled: bool,
    last_error: &str,
    last_warnings_json: &str,
    warning_acks_json: &str,
) -> (bool, bool, usize, String) {
    if enabled {
        return firewall_badge_state(last_error, last_warnings_json, warning_acks_json);
    }
    let snapshot: Vec<FirewallWarning> = parse_warning_snapshot(last_warnings_json)
        .into_iter()
        .filter(|w| w.kind != "old_agent_degraded")
        .collect();
    // A legacy degradation segment still living in
    // last_error is likewise not a standing warning of a
    // disabled firewall.
    let cleaned_error = split_firewall_segments(last_error)
        .into_iter()
        .filter(|seg| {
            !seg.contains("入站监听地址收窄（listenAddrs）")
                && !seg.starts_with("请升级 agent")
        })
        .collect::<Vec<_>>()
        .join("；");
    let snapshot_json = serde_json::to_string(&snapshot).unwrap_or_else(|_| "[]".into());
    // With the degradation filtered out the snapshot may
    // become empty; an explicitly empty snapshot must not
    // fall back to counting legacy warning segments that
    // the snapshot had already superseded. Only pass the
    // cleaned last_error through when the original row had
    // no snapshot at all (true legacy row).
    if parse_warning_snapshot_opt(last_warnings_json).is_none() {
        firewall_badge_state(&cleaned_error, "", warning_acks_json)
    } else {
        let (badge, has_error, unacked, _) =
            firewall_badge_state("", &snapshot_json, warning_acks_json);
        let (errors, _, _) = partition_firewall_segments(&cleaned_error);
        (
            has_error || badge || !errors.is_empty(),
            !errors.is_empty(),
            unacked,
            errors.join("；"),
        )
    }
}

const WS_RECONNECT_WAIT_SECS: u64 = 12;

fn is_ws_interrupt_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg.contains("等待节点响应被中断")
        || msg.contains("发送 WebSocket 消息失败")
        || msg.contains("服务器当前离线")
        || msg.contains("等待节点响应超时")
}

/// Wait briefly for an agent to reconnect after a firewall rule change
/// transiently bounced its pre-existing WebSocket connection.
async fn wait_for_node_online(state: &AppState, node_id: i64, max_wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + max_wait;
    // Small initial yield so a session replacement finishes cleanly before checking.
    tokio::time::sleep(Duration::from_millis(250)).await;
    while tokio::time::Instant::now() < deadline {
        if state.ws.is_node_online(node_id).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    state.ws.is_node_online(node_id).await
}

fn load_firewall_row(conn: &Connection, node_id: i64) -> Result<StoredFirewallRow> {
    load_firewall_row_inner(conn, node_id, true)
}

/// Read the row without applying panel wall-clock expiry/pruning
/// side effects. Used after an agent-confirmed transition so a
/// skewed panel clock cannot discard just-confirmed acks.
fn load_firewall_row_without_expiry(
    conn: &Connection,
    node_id: i64,
) -> Result<StoredFirewallRow> {
    load_firewall_row_inner(conn, node_id, false)
}

fn load_firewall_row_inner(
    conn: &Connection,
    node_id: i64,
    expire_pending: bool,
) -> Result<StoredFirewallRow> {
    let row: Option<(
        i32,
        i32,
        String,
        String,
        i64,
        String,
        i64,
        i32,
        String,
        String,
        i64,
        String,
        String,
    )> = conn
        .query_row(
            "SELECT enabled, confirmed, config_json, COALESCE(pending_config_json, ''), COALESCE(pending_expires_at, 0), COALESCE(last_error, ''), updated_time,
                    COALESCE(ssh_key_login_confirmed, 0), COALESCE(ssh_key_login_confirmed_ports, ''),
                    COALESCE(ssh_key_login_confirmed_fingerprint, ''), COALESCE(ssh_key_login_confirmed_at, 0),
                    COALESCE(warning_acks_json, ''), COALESCE(last_warnings_json, '')
             FROM node_firewall WHERE node_id = ?1",
            params![node_id],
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
                ))
            },
        )
        .optional()?;
    let Some((
        enabled,
        confirmed,
        cfg_json,
        pending_json,
        pending_expires_at,
        last_error,
        updated_time,
        ssh_confirmed,
        ssh_ports_json,
        ssh_fingerprint,
        ssh_confirmed_at,
        warning_acks_json,
        last_warnings_json,
    )) = row
    else {
        return Ok(StoredFirewallRow {
            exists: false,
            enabled: false,
            confirmed: false,
            config: FirewallConfig::default(),
            pending_config: None,
            last_error: String::new(),
            updated_time: 0,
            ssh_key_login: SshKeyLoginConfirmation::default(),
            warning_acks: Vec::new(),
            last_warnings: Vec::new(),
        });
    };
    let config: FirewallConfig = serde_json::from_str(&cfg_json).unwrap_or_default();
    let now = Utc::now().timestamp_millis();
    let pending_expired =
        expire_pending && pending_expires_at > 0 && now > pending_expires_at + 5_000;
    let mut warning_acks = parse_warning_acks(&warning_acks_json);
    let last_warnings = parse_warning_snapshot(&last_warnings_json);
    let pending_config = if pending_json.trim().is_empty() || pending_expired {
        if pending_expired && !pending_json.trim().is_empty() {
            // The candidate auto-rolled back unconfirmed:
            // prune its pending-window acknowledgements in
            // the same write that clears the pending state
            // (R-12), and return the pruned set so callers
            // never act on the stale acks.
            warning_acks = pruned_acks_after_pending_rollback(
                confirmed != 0,
                &warning_acks,
                &last_warnings,
            );
            let acks_json =
                serde_json::to_string(&warning_acks).unwrap_or_else(|_| "[]".into());
            let _ = conn.execute(
                "UPDATE node_firewall SET pending_config_json = '', pending_expires_at = 0, warning_acks_json = ?2, last_error = '' WHERE node_id = ?1",
                params![node_id, acks_json],
            );
        }
        None
    } else {
        serde_json::from_str::<FirewallConfig>(&pending_json).ok()
    };
    Ok(StoredFirewallRow {
        exists: true,
        enabled: enabled != 0,
        confirmed: confirmed != 0,
        config,
        pending_config,
        last_error,
        updated_time,
        ssh_key_login: SshKeyLoginConfirmation {
            confirmed: ssh_confirmed != 0,
            ports: serde_json::from_str(&ssh_ports_json).unwrap_or_default(),
            fingerprint: ssh_fingerprint,
            confirmed_at: ssh_confirmed_at,
        },
        warning_acks,
        last_warnings,
    })
}

/// Resolve the SSH auth state for display/warning suppression
/// from the live probe, the config being shown/applied, and
/// the stored manual confirmation. Returns `(state, stale)`:
/// `stale` means a confirmation exists but no longer matches
/// the live port set / source rules (re-prompt). Without a
/// probe the state is unknown — an offline node cannot prove
/// its SSH port set is unchanged.
fn resolve_ssh_auth_state(
    confirmation: &SshKeyLoginConfirmation,
    probe: Option<&FirewallHostProbe>,
    cfg: &FirewallConfig,
) -> (SshAuthState, bool) {
    let valid = confirmation.confirmed
        && probe.is_some_and(|p| {
            ssh_key_login_confirmation_valid(
                &confirmation.ports,
                &confirmation.fingerprint,
                cfg,
                &p.ssh_ports,
            )
        });
    let state = ssh_auth_state(probe.and_then(|p| p.ssh_auth.as_ref()), valid);
    let stale = confirmation.confirmed && probe.is_some() && state == SshAuthState::Unknown;
    (state, stale)
}

fn clear_ssh_key_login_confirmation(conn: &Connection, node_id: i64) {
    let _ = conn.execute(
        "UPDATE node_firewall SET ssh_key_login_confirmed = 0,
                ssh_key_login_confirmed_ports = '',
                ssh_key_login_confirmed_fingerprint = '',
                ssh_key_login_confirmed_at = 0
         WHERE node_id = ?1",
        params![node_id],
    );
}

/// A positive password-login detection revokes any stored
/// manual confirmation, so it cannot revive later if
/// detection starts failing while password login stays on.
fn revoke_confirmation_if_password_enabled(
    conn: &Connection,
    node_id: i64,
    state: SshAuthState,
    confirmation: &SshKeyLoginConfirmation,
) {
    if state == SshAuthState::PasswordEnabled && confirmation.confirmed {
        clear_ssh_key_login_confirmation(conn, node_id);
    }
}

/// Drop the SSH any-source warning segment(s) from a
/// `；`-joined warning/last_error text. Used when key-only
/// login is detected/confirmed but a stale warning was
/// persisted by an older agent/panel or before confirmation.
fn filter_ssh_any_source_warning_text(text: &str) -> String {
    split_firewall_segments(text)
        .into_iter()
        .filter(|seg| !is_ssh_any_source_warning(seg))
        .collect::<Vec<_>>()
        .join("；")
}

fn filter_ssh_any_source_warnings(warnings: Vec<String>) -> Vec<String> {
    warnings
        .into_iter()
        .filter(|w| !is_ssh_any_source_warning(w))
        .collect()
}

/// Best-effort live firewall probe for warning-state
/// resolution on preview/apply/confirm paths. Failure is
/// non-fatal: the state stays unknown and warnings are not
/// suppressed (the agent still enforces its own guards).
async fn probe_firewall_host(
    state: &AppState,
    node_id: i64,
    timeout: Duration,
) -> Option<FirewallHostProbe> {
    if !state.ws.is_node_online(node_id).await {
        return None;
    }
    match state
        .ws
        .send_command(node_id, "FirewallStatus", json!({}), timeout)
        .await
    {
        Ok(resp) if resp.success => resp
            .data
            .and_then(|d| serde_json::from_value::<FirewallHostProbe>(d).ok()),
        _ => None,
    }
}

fn node_exists(conn: &Connection, node_id: i64) -> bool {
    conn.query_row(
        "SELECT 1 FROM node WHERE id = ?1 AND COALESCE(forward_mode, 'agent') != 'external'",
        params![node_id],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

/// Extract valid literal IPv4/IPv6 addresses from a node's IP columns.
fn parse_node_ip_literals(
    server_ip: &str,
    server_ip_v4: &str,
    server_ip_v6: &str,
    extra_ips: &str,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    let mut push_raw = |raw: &str| {
        for tok in raw.split(|c: char| c == ',' || c == '\n' || c == ';' || c.is_whitespace()) {
            let clean = tok.trim().trim_start_matches('[').trim_end_matches(']');
            if clean.is_empty() {
                continue;
            }
            if let Ok(ip) = clean.parse::<IpAddr>() {
                set.insert(ip.to_string());
            }
        }
    };
    push_raw(server_ip);
    push_raw(server_ip_v4);
    push_raw(server_ip_v6);
    push_raw(extra_ips);
    set.into_iter().collect()
}

/// Load a lookup table `node_id -> (name, ips)` for all panel nodes.
fn load_all_node_ips(conn: &Connection) -> Result<(HashMap<i64, Vec<String>>, Vec<Value>)> {
    let mut stmt = conn.prepare(
        "SELECT id, name, COALESCE(server_ip, ''), COALESCE(server_ip_v4, ''), COALESCE(server_ip_v6, ''), COALESCE(extra_ips, '')
         FROM node ORDER BY inx ASC, id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut by_id = HashMap::new();
    let mut list = Vec::new();
    for row in rows {
        let (id, name, sip, v4, v6, extra) = row?;
        let ips = parse_node_ip_literals(&sip, &v4, &v6, &extra);
        list.push(json!({
            "id": id,
            "name": name,
            "ips": ips,
        }));
        by_id.insert(id, ips);
    }
    Ok((by_id, list))
}

fn resolve_config_sources(
    cfg: &FirewallConfig,
    node_ips: &HashMap<i64, Vec<String>>,
) -> FirewallConfig {
    let mut out = cfg.clone();
    for rule in &mut out.rules {
        let mut combined: Vec<String> = rule
            .sources
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for nid in &rule.source_node_ids {
            if let Some(ips) = node_ips.get(nid) {
                combined.extend(ips.iter().cloned());
            }
        }
        rule.resolved_sources = combined;
    }
    for lf in &mut out.local_forwards {
        let mut combined: Vec<String> = lf
            .sources
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for nid in &lf.source_node_ids {
            if let Some(ips) = node_ips.get(nid) {
                combined.extend(ips.iter().cloned());
            }
        }
        lf.resolved_sources = combined;
    }
    out
}


/// Boolean settings value with render's spellings (`setting_bool`):
/// bool, 0/1 number, or `1/true/yes/on` / `0/false/no/off` string;
/// blank = unset, anything else invalid (caller uses the render
/// default, matching `setting_bool_or`).
fn setting_bool_value(v: Option<&Value>) -> Option<bool> {
    match v {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        },
        Some(Value::String(t)) => match t.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        },
        Some(_) => None,
    }
}

/// Aliased string field with render's `setting_string` semantics:
/// blank aliases count as missing and never shadow a real alias;
/// non-string or conflicting aliases are an error (fail closed).
fn aliased_string_value(settings: &Value, keys: &[&str]) -> Result<Option<String>, ()> {
    let mut found: Option<String> = None;
    for key in keys {
        match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let t = t.trim().to_string();
                if t.is_empty() {
                    continue;
                }
                match &found {
                    None => found = Some(t),
                    Some(prev) if *prev != t => return Err(()),
                    _ => {}
                }
            }
            Some(_) => return Err(()),
        }
    }
    Ok(found)
}

/// Normalize a stored `extra` value like render's `normalize_extra`:
/// object, JSON string containing an object, or double-encoded
/// JSON string. Anything else is an empty object.
fn normalize_extra_value(raw: &str) -> Value {
    let Ok(v) = serde_json::from_str::<Value>(raw) else {
        return json!({});
    };
    match v {
        Value::Object(_) => v,
        Value::String(text) => {
            let text = text.trim();
            if text.is_empty() {
                return json!({});
            }
            match serde_json::from_str::<Value>(text) {
                Ok(v @ Value::Object(_)) => v,
                Ok(Value::String(inner)) => serde_json::from_str::<Value>(inner.trim())
                    .ok()
                    .filter(|v| v.is_object())
                    .unwrap_or_else(|| json!({})),
                _ => json!({}),
            }
        }
        _ => json!({}),
    }
}

/// Strip panel-resolved sources before storing an agent config:
/// resolved IPs go stale and must be re-resolved on every sync.
fn strip_resolved_sources(cfg: &FirewallConfig) -> FirewallConfig {
    let mut out = cfg.clone();
    for rule in &mut out.rules {
        rule.resolved_sources.clear();
    }
    for lf in &mut out.local_forwards {
        lf.resolved_sources.clear();
    }
    out
}

fn config_references_node(cfg: &FirewallConfig, node_id: i64) -> bool {
    cfg.rules
        .iter()
        .any(|r| r.source_node_ids.contains(&node_id))
        || cfg
            .local_forwards
            .iter()
            .any(|lf| lf.source_node_ids.contains(&node_id))
}

/// Warnings for referenced source nodes that resolve to no IPs,
/// including the partial case (literal sources keep the rule
/// rendering while one referenced node contributes nothing).
fn unresolved_reference_warnings(
    cfg: &FirewallConfig,
    node_ips: &HashMap<i64, Vec<String>>,
) -> Vec<String> {
    if !cfg.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut check = |label: &str, action: &str, ids: &[i64]| {
        for nid in ids {
            if node_ips.get(nid).is_none_or(|ips| ips.is_empty()) {
                out.push(if action == "drop" {
                    format!(
                        "规则「{label}」引用的来源节点 {nid} 无可用 IP，该来源的 drop 未生效（fail-open）"
                    )
                } else {
                    format!(
                        "「{label}」引用的来源节点 {nid} 无可用 IP，该来源未生效"
                    )
                });
            }
        }
    };
    for rule in &cfg.rules {
        if rule.enabled {
            check(&rule.name, &rule.action, &rule.source_node_ids);
        }
    }
    for lf in &cfg.local_forwards {
        if lf.enabled {
            check(&lf.name, "accept", &lf.source_node_ids);
        }
    }
    out
}

/// All source-resolution warnings for a plan: fully-empty sources
/// (agent-visible, `unresolved_source_warnings` on the resolved
/// config) plus the partial case only the panel can see — a
/// referenced node with no IPs beside literal/other-node sources
/// that keep the rule rendering. Preview, apply, confirm and
/// background sync all surface this same set; previously only
/// preview did, so a partial drop fail-open was silent on the
/// paths that actually change the table.
fn combined_source_warnings(
    resolved_cfg: &FirewallConfig,
    cfg: &FirewallConfig,
    node_ips: &HashMap<i64, Vec<String>>,
) -> Vec<String> {
    let mut out = unresolved_source_warnings(resolved_cfg);
    for w in unresolved_reference_warnings(cfg, node_ips) {
        if !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

/// Merge an agent-reported warning string with panel-computed
/// warnings, dropping panel entries the agent already reported
/// verbatim (the fully-empty source warnings are computed on
/// both sides from the same resolved config).
fn merge_warning_text(agent_warning: Option<String>, panel_warnings: &[String]) -> String {
    let agent = agent_warning.unwrap_or_default();
    let mut parts: Vec<String> = Vec::new();
    if !agent.trim().is_empty() {
        parts.push(agent.clone());
    }
    for w in panel_warnings {
        if !agent.contains(w.as_str()) && !parts.contains(w) {
            parts.push(w.clone());
        }
    }
    parts.join("；")
}

/// Notices in a stored `last_error` that a later background sync
/// (or the confirm that precedes it) must not silently clear:
/// the referenced-source-changed note left on a pending
/// candidate, and the agent-config-adoption note. Both tell the
/// operator something changed under them; the sync that follows
/// fulfils the promise but must not erase the evidence before
/// anyone has seen it. Manual apply still replaces the
/// error/notice tiers (the operator is looking at the page
/// then), but retains legacy warning segments until a warning
/// snapshot holding them is stored.
fn preserved_last_error_notices(existing: &str) -> Vec<String> {
    // Every notice-tier segment (referenced-source-changed,
    // agent-config adoption, conntrack tightening, heal /
    // rollback / takeover notices from the agent): a later
    // background sync or confirm must not silently erase
    // evidence the operator has not seen yet.
    partition_firewall_segments(existing).2
}

/// `last_error` after noting that a pending candidate's
/// referenced source node changed: the notice merges with
/// the existing error tier (never overwriting a real
/// failure) and legacy warning segments are retained — this
/// writer stores no warning snapshot.
fn pending_source_changed_last_error(existing_last_error: &str, changed_node_id: i64) -> String {
    let existing = error_tier_text(existing_last_error);
    let note = format!(
        "待确认防火墙配置引用的来源节点 {changed_node_id} 已变更，确认后将自动按最新 IP 重新同步"
    );
    // Existing error tier first, the notice after it: the
    // 512-char cap must never let a notice crowd out a real
    // failure marker (FW-32).
    let merged = if existing.is_empty() {
        note
    } else if existing.contains(&note) {
        existing
    } else {
        format!("{existing}；{note}")
    };
    retain_legacy_warning_segments(&merged, existing_last_error, false)
}

/// `warning` with any preserved notices from the previous
/// `last_error` merged in (deduplicated), for background-sync /
/// confirm write-backs. The new text (real error first)
/// leads and preserved notices follow, so the writers'
/// 512-char cap cannot truncate the failure marker behind
/// a long notice (FW-32; `cap_last_error` budgets tiers
/// the same way).
fn merge_preserved_notices(warning: String, existing_last_error: &str) -> String {
    let preserved = preserved_last_error_notices(existing_last_error);
    if preserved.is_empty() {
        return warning;
    }
    let mut parts: Vec<String> = Vec::new();
    if !warning.trim().is_empty() {
        parts.push(warning.clone());
    }
    for seg in preserved {
        if !warning.contains(&seg) && !parts.contains(&seg) {
            parts.push(seg);
        }
    }
    parts.join("；")
}

/// Managed-port protocol kind, aligned with render's
/// `inbound_network`/`inbound_port_occupancy`. `None` = do not
/// auto-allow (unknown protocol or invalid Mieru transport type:
/// render would fail the sync, opening a guessed protocol would
/// only widen the surface).
/// ShadowTLS wrapper detection for a Shadowsocks inbound:
/// `security.type = shadowtls|shadow-tls`, or a SIP003 plugin
/// spelling in settings (`plugin` / `pluginOpts` /
/// `pluginRaw` naming shadow-tls).
fn shadowsocks_shadowtls_wrapped(settings: &Value, security_json: &str) -> bool {
    let security = serde_json::from_str::<Value>(security_json).unwrap_or(Value::Null);
    let sec_type = security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(sec_type.as_str(), "shadowtls" | "shadow-tls") {
        return true;
    }
    for key in ["plugin", "pluginOpts", "pluginRaw", "plugin_opts", "plugin_raw"] {
        if let Some(raw) = settings.get(key).and_then(|v| v.as_str()) {
            let raw = raw.trim().to_ascii_lowercase();
            // plugin name is the first token before ';'/'='/' '
            let name = raw
                .split([';', '=', ' ', '\t'])
                .next()
                .unwrap_or("")
                .trim();
            if matches!(name, "shadowtls" | "shadow-tls") {
                return true;
            }
        }
    }
    false
}

fn inbound_protocol_transport_kind(
    protocol: &str,
    transport_json: &str,
    settings_json: &str,
    security_json: &str,
) -> Option<&'static str> {
    let proto = protocol.trim().to_ascii_lowercase();
    let proto = match proto.as_str() {
        "hy2" | "hysteria" => "hysteria2",
        "ss" => "shadowsocks",
        "socks5" => "socks",
        "mierus" => "mieru",
        other => other,
    };
    let settings = serde_json::from_str::<Value>(settings_json).unwrap_or(Value::Null);
    match proto {
        "hysteria2" | "tuic" | "wireguard" => Some("udp"),
        "vless" | "vmess" | "trojan" => {
            // Precise by transport: settings.udp is UDP *relay*
            // inside the tunnel, not a UDP listen socket. Stream
            // transports (tcp/raw, ws, grpc, xhttp/splithttp,
            // httpupgrade, http) listen TCP only — opening UDP
            // beside them was a standing extra surface. kcp/quic
            // listen UDP only. An unknown transport fails closed
            // (render rejects it on sync anyway).
            let net = serde_json::from_str::<Value>(transport_json)
                .ok()
                .and_then(|v| {
                    v.get("type")
                        .and_then(|x| x.as_str())
                        .map(|t| t.trim().to_ascii_lowercase())
                })
                .unwrap_or_default();
            match net.as_str() {
                "" | "tcp" | "raw" | "ws" | "websocket" | "grpc" | "xhttp"
                | "splithttp" | "httpupgrade" | "http" => Some("tcp"),
                "kcp" | "mkcp" | "quic" => Some("udp"),
                _ => None,
            }
        }
        "shadowsocks" | "socks" | "snell" => {
            // ShadowTLS-wrapped Shadowsocks (FW-29): the outer
            // ShadowTLS listener is TCP only, so auto-allowing
            // UDP beside it is pure extra surface regardless of
            // settings.udp (UDP relay rides inside the tunnel).
            if proto == "shadowsocks" && shadowsocks_shadowtls_wrapped(&settings, security_json) {
                return Some("tcp");
            }
            // These really do listen on UDP beside TCP for UDP
            // relay (same port), gated by settings.udp.
            if setting_bool_value(settings.get("udp")).unwrap_or(true) {
                Some("both")
            } else {
                Some("tcp")
            }
        }
        "mieru" => {
            // transport.type wins; blank falls back to the settings
            // aliases share.rs reads. A non-blank invalid type is
            // a render error: fail closed instead of guessing.
            let transport_type = serde_json::from_str::<Value>(transport_json)
                .ok()
                .and_then(|v| {
                    v.get("type")
                        .and_then(|x| x.as_str())
                        .map(|t| t.trim().to_ascii_lowercase())
                })
                .filter(|t| !t.is_empty());
            let raw = match transport_type {
                Some(t) => Some(t),
                None => ["transport", "mieruTransport", "protocol"]
                    .iter()
                    .filter_map(|k| settings.get(*k).and_then(|x| x.as_str()))
                    .map(|t| t.trim().to_ascii_lowercase())
                    .find(|t| !t.is_empty()),
            };
            match raw.as_deref() {
                None | Some("tcp") => Some("tcp"),
                Some("udp") => Some("udp"),
                Some(_) => None,
            }
        }
        "naive" => {
            if setting_bool_value(settings.get("quic")).unwrap_or(false) {
                Some("both")
            } else {
                Some("tcp")
            }
        }
        // Known TCP-only protocols (render's default arm).
        "anytls" | "http" | "https" | "mixed" => Some("tcp"),
        _ => None,
    }
}

/// Hop range bounds shared with render (`parse_port_hopping`):
/// `1024 <= from < to <= 65535`, span at most 16384.
fn valid_hop_range(from: u32, to: u32) -> Option<(u16, u16)> {
    if from < 1024 || to > 65535 || from >= to || to - from > 16_384 {
        None
    } else {
        Some((from as u16, to as u16))
    }
}

fn parse_hop_range_str(raw: &str) -> Option<(u16, u16)> {
    let raw = raw.trim();
    let mut parts = raw.split(['-', ':']);
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let from: u32 = a.trim().parse().ok()?;
    let to: u32 = b.trim().parse().ok()?;
    valid_hop_range(from, to)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HopSpelling {
    Absent,
    Valid(u16, u16),
    Invalid,
}

/// Settings `portHopping` aliases with render's
/// `settings_port_hopping` semantics: the first present key wins
/// (a blank first alias shadows later ones and means absent);
/// non-string is invalid.
fn hop_spelling_port_hopping(settings: &Value) -> HopSpelling {
    for key in ["portHopping", "port-hopping", "port_hopping"] {
        match settings.get(key) {
            None => continue,
            Some(Value::Null) => return HopSpelling::Absent,
            Some(Value::String(raw)) => {
                if raw.trim().is_empty() {
                    return HopSpelling::Absent;
                }
                return match parse_hop_range_str(raw) {
                    Some((from, to)) => HopSpelling::Valid(from, to),
                    None => HopSpelling::Invalid,
                };
            }
            Some(_) => return HopSpelling::Invalid,
        }
    }
    HopSpelling::Absent
}

/// Hysteria2 `ports`/`mport` with render's `setting_string`
/// semantics: blank aliases do not shadow, conflicting or
/// non-string aliases fail closed, single range only.
fn hop_spelling_hy2_ports(settings: &Value) -> HopSpelling {
    let raw = match aliased_string_value(settings, &["ports", "mport"]) {
        Ok(Some(raw)) => raw,
        Ok(None) => return HopSpelling::Absent,
        Err(()) => return HopSpelling::Invalid,
    };
    let ranges: Vec<&str> = raw.split(',').map(str::trim).filter(|r| !r.is_empty()).collect();
    if ranges.len() != 1 {
        return HopSpelling::Invalid;
    }
    match parse_hop_range_str(ranges[0]) {
        Some((from, to)) => HopSpelling::Valid(from, to),
        None => HopSpelling::Invalid,
    }
}

/// Advanced `hopFrom`/`hopTo` with render's
/// `advanced_hop_range_parts` semantics: per-key fallback from
/// transport to (normalized) extra, so the pair may be split
/// across the two objects; transport wins per key; values must
/// be JSON numbers (string numbers are a render error); explicit
/// 0/0 is unset; one-sided/inverted is invalid. Hop bounds here
/// are render's advanced bounds (1 <= from < to), then the
/// firewall hop bounds (from >= 1024, span cap) also apply.
fn hop_spelling_from_advanced(transport_json: &str, extra_json: &str) -> HopSpelling {
    let transport = serde_json::from_str::<Value>(transport_json).unwrap_or(Value::Null);
    let extra = normalize_extra_value(extra_json);
    let hop_raw = |key: &str| -> Option<Option<u32>> {
        // None = absent/null in both, Some(None) = present but
        // invalid, Some(Some(n)) = numeric value.
        match transport.get(key).or_else(|| extra.get(key)) {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .and_then(|x| u32::try_from(x).ok())
                    .filter(|x| *x <= 65535),
            ),
        }
    };
    match (hop_raw("hopFrom"), hop_raw("hopTo")) {
        (None, None) => HopSpelling::Absent,
        (Some(Some(0)), Some(Some(0))) => HopSpelling::Absent,
        (Some(Some(from)), Some(Some(to))) => match valid_hop_range(from, to) {
            Some((f, t)) => HopSpelling::Valid(f, t),
            None => HopSpelling::Invalid,
        },
        _ => HopSpelling::Invalid,
    }
}

/// Port-hopping range to auto-allow, using the same spellings and
/// bounds as render: settings `portHopping` (any protocol),
/// Hysteria2 `ports`/`mport`, and advanced `hopFrom`/`hopTo`.
/// Conflicting or invalid spellings fail closed (no range auto-allow;
/// render will error on sync) instead of opening the union.
fn extract_hop_range(
    transport_json: &str,
    extra_json: &str,
    settings_json: &str,
    protocol: &str,
) -> Option<(u16, u16)> {
    let settings = serde_json::from_str::<Value>(settings_json).unwrap_or(Value::Null);
    let mut spellings = vec![hop_spelling_port_hopping(&settings)];
    if protocol.eq_ignore_ascii_case("hysteria2")
        || protocol.eq_ignore_ascii_case("hy2")
        || protocol.eq_ignore_ascii_case("hysteria")
    {
        spellings.push(hop_spelling_hy2_ports(&settings));
    }
    spellings.push(hop_spelling_from_advanced(transport_json, extra_json));
    let mut found: Option<(u16, u16)> = None;
    for spelling in spellings {
        match spelling {
            HopSpelling::Absent => {}
            HopSpelling::Invalid => return None,
            HopSpelling::Valid(from, to) => match found {
                None => found = Some((from, to)),
                Some(existing) if existing == (from, to) => {}
                Some(_) => return None,
            },
        }
    }
    found
}

/// Mieru `portRange` to auto-allow, validated with render's bounds
/// (`mieru_port_range`): single range, `1 <= from < to <= 65535`,
/// span at most 16384, and the range must contain the inbound port.
/// Invalid ranges are not auto-allowed.
fn extract_mieru_port_range(settings_json: &str, main_port: i64) -> Option<String> {
    let v = serde_json::from_str::<Value>(settings_json).ok()?;
    let raw = aliased_string_value(&v, &["portRange", "port-range"]).ok()??;
    let raw = raw.trim();
    let mut parts = raw.split(['-', ':']);
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let from: u32 = a.trim().parse().ok()?;
    let to: u32 = b.trim().parse().ok()?;
    if from < 1 || to > 65535 || from >= to || to - from > 16_384 {
        return None;
    }
    if main_port < i64::from(from) || main_port > i64::from(to) {
        return None;
    }
    Some(format!("{from}-{to}"))
}

/// Whether an inbound/mux listen address is loopback-only. Such ports
/// must not be auto-allowed in the host firewall: opening them would
/// expose a service the operator deliberately bound to loopback
/// (e.g. behind the SNI mux or a local reverse proxy).
#[cfg(test)]
fn listen_is_loopback(listen: &str) -> bool {
    let clean = listen.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Whether a listen value is auto-allowable as public: empty /
/// unspecified (all interfaces) or a specific non-loopback IP.
/// Loopback, localhost, hostnames and host:port forms (render
/// rejects the latter two) fail closed.
fn listen_is_public(listen: &str) -> bool {
    let clean = listen.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.is_empty() {
        return true;
    }
    match clean.parse::<IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => false,
    }
}

/// Effective public-ness of an inbound, honoring the Mieru
/// `settings.listen`/`listenIPAddress` override render applies:
/// a specific settings IP wins over the listen column, an
/// unspecified settings IP falls back to the column, and
/// conflicting/invalid settings listen fails closed.
fn inbound_listen_is_public(protocol: &str, listen: &str, settings_json: &str) -> bool {
    if protocol.eq_ignore_ascii_case("mieru")
        || protocol.eq_ignore_ascii_case("mierus")
    {
        let settings = serde_json::from_str::<Value>(settings_json).unwrap_or(Value::Null);
        match aliased_string_value(&settings, &["listen", "listenIPAddress"]) {
            Ok(Some(raw)) => {
                let clean = raw.trim().trim_start_matches('[').trim_end_matches(']');
                return match clean.parse::<IpAddr>() {
                    Ok(ip) if ip.is_unspecified() => listen_is_public(listen),
                    Ok(ip) => !ip.is_loopback(),
                    Err(_) => false,
                };
            }
            Ok(None) => {}
            Err(()) => return false,
        }
    }
    listen_is_public(listen)
}

fn inbound_uses_acme_http(security_json: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(security_json) else {
        return false;
    };
    let cert_mode = v
        .get("certMode")
        .or_else(|| v.get("cert-mode"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if cert_mode != "acme" {
        return false;
    }
    let acme_dns = v
        .get("acmeDns")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    acme_dns.is_empty()
}

/// Listen-address narrowing for a managed port: specific bind IP
/// scopes to that destination, `0.0.0.0` to IPv4 only, empty /
/// `::` stays dual-stack all-interfaces (kernels on `::` commonly
/// accept v4-mapped traffic; narrowing to v6 would break them).
/// Mieru's settings listen override wins like render.
fn managed_listen_addrs(protocol: &str, listen: &str, settings_json: &str) -> Vec<String> {
    let mut effective = listen.trim().to_string();
    if protocol.eq_ignore_ascii_case("mieru") || protocol.eq_ignore_ascii_case("mierus") {
        let settings = serde_json::from_str::<Value>(settings_json).unwrap_or(Value::Null);
        if let Ok(Some(raw)) = aliased_string_value(&settings, &["listen", "listenIPAddress"]) {
            let clean = raw.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                if !ip.is_unspecified() {
                    effective = raw;
                }
            }
        }
    }
    let clean = effective.trim().trim_start_matches('[').trim_end_matches(']');
    match clean.parse::<IpAddr>() {
        Ok(ip) if ip.is_unspecified() && ip.is_ipv4() => vec!["0.0.0.0".to_string()],
        Ok(ip) if !ip.is_unspecified() && !ip.is_loopback() => vec![ip.to_string()],
        _ => Vec::new(),
    }
}

/// Collect all FLYX-managed ports on a node (enabled inbounds on
/// enabled kernels with non-loopback listen, hop ranges, Mieru port
/// ranges, SNI port-mux, and ACME HTTP-01 port 80 when needed).
/// Inbounds whose kernel is disabled or that only listen on loopback
/// are not auto-allowed: nothing public is listening there, and
/// opening the port would only widen the host surface.
pub fn collect_managed_ports_for_node(
    conn: &Connection,
    node_id: i64,
) -> Result<(Vec<FirewallManagedPort>, bool)> {
    let mut ports = Vec::new();
    let mut needs_acme_http = false;

    {
        let mut stmt = conn.prepare(
            "SELECT ni.name, ni.protocol, ni.port, ni.mux_port, COALESCE(ni.transport, ''), COALESCE(ni.security, ''), COALESCE(ni.settings, ''), COALESCE(ni.extra, ''), COALESCE(ni.listen, '::'), COALESCE(ni.relay_only, 0), COALESCE(ni.relay_whitelist, 0), COALESCE(ni.accept_proxy_protocol, 0)
             FROM node_inbound ni
             JOIN node_kernel k ON k.id = ni.kernel_id AND k.enabled = 1
             WHERE ni.node_id = ?1 AND ni.enabled = 1 AND ni.external = 0
             ORDER BY ni.port ASC, ni.id ASC",
        )?;
        let rows = stmt.query_map(params![node_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)? != 0,
                r.get::<_, i64>(10)? != 0,
                r.get::<_, i64>(11)? != 0,
            ))
        })?;
        for row in rows {
            let (name, proto, port, mux_port, transport, security, settings, extra, listen, relay_only_flag, relay_whitelist, accept_pp) =
                row?;
            // PROXY-protocol accept is effectively relay-only too
            // (direct clients cannot speak it), same口径 as
            // subscriptions.
            let relay_only = relay_only_flag || accept_pp;
            let kind = inbound_protocol_transport_kind(&proto, &transport, &settings, &security);
            let public_listen = inbound_listen_is_public(&proto, &listen, &settings);
            let listen_addrs = managed_listen_addrs(&proto, &listen, &settings);
            if public_listen && mux_port <= 0 && (1..=65535).contains(&port) {
                if let Some(kind) = kind {
                ports.push(FirewallManagedPort {
                    protocol: kind.to_string(),
                    port: port.to_string(),
                    source: format!("入站:{name}"),
                    allow_sources: Vec::new(),
                    listen_addrs: listen_addrs.clone(),
                    relay_only,
                    relay_whitelist,
                    ..Default::default()
                });
                }
            }
            // `mierus` is the same protocol under its share-link
            // alias (normalized in inbound_protocol_transport_kind
            // and inbound_listen_is_public); its portRange must
            // be auto-allowed exactly like `mieru`'s, or the
            // range ports stay dropped by a drop policy.
            if public_listen
                && (proto.eq_ignore_ascii_case("mieru")
                    || proto.eq_ignore_ascii_case("mierus"))
            {
                if let (Some(kind), Some(pr)) =
                    (kind, extract_mieru_port_range(&settings, port))
                {
                    ports.push(FirewallManagedPort {
                        protocol: kind.to_string(),
                        port: pr,
                        source: format!("Mieru范围:{name}"),
                        allow_sources: Vec::new(),
                        listen_addrs: listen_addrs.clone(),
                        relay_only,
                        relay_whitelist,
                        ..Default::default()
                    });
                }
            }
            if public_listen {
                if let Some((from, to)) =
                    extract_hop_range(&transport, &extra, &settings, &proto)
                {
                    ports.push(FirewallManagedPort {
                        protocol: "udp".to_string(),
                        port: format!("{from}-{to}"),
                        source: format!("端口跳跃:{name}"),
                        allow_sources: Vec::new(),
                        listen_addrs: listen_addrs.clone(),
                        relay_only,
                        relay_whitelist,
                        ..Default::default()
                    });
                }
            }
            // ACME HTTP-01 port 80 only when the inbound itself
            // is publicly reachable: a loopback inbound (behind
            // a local proxy) must not drag a permanent any-source
            // 80 opening onto the host.
            if public_listen && inbound_uses_acme_http(&security) {
                needs_acme_http = true;
            }
        }
    }

    // SNI 443 port-mux (only when it listens beyond loopback)
    let mux_row: Option<(i64, String)> = conn
        .query_row(
            "SELECT port, COALESCE(listen, '::') FROM node_port_mux WHERE node_id = ?1 AND enabled = 1",
            params![node_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((mp, mux_listen)) = mux_row {
        if (1..=65535).contains(&mp) && listen_is_public(&mux_listen) {
            ports.push(FirewallManagedPort {
                protocol: "tcp".to_string(),
                port: mp.to_string(),
                source: "SNI 端口复用".to_string(),
                allow_sources: Vec::new(),
                listen_addrs: managed_listen_addrs("", &mux_listen, "{}"),
                ..Default::default()
            });
        }
    }

    if needs_acme_http {
        ports.push(FirewallManagedPort {
            protocol: "tcp".to_string(),
            port: "80".to_string(),
            source: "ACME HTTP-01 证书校验（80 永久放行，续期需要；可改 DNS-01 免放行）".to_string(),
            allow_sources: Vec::new(),
            ..Default::default()
        });
    }

    // Temporary iperf3 test ports on this node as target: only
    // while the task is active (pending/server_ready/running) and
    // fresh, opened to the source node's IPs only (tcp+udp: the
    // iperf3 control channel is TCP even for UDP tests). The
    // orchestration syncs the firewall before starting the
    // server and again after the task reaches a terminal status,
    // which is what reclaims the opening; the freshness bound
    // also drops it on any later sync if the panel died mid-task.
    // Guarded by a table-existence check so pre-iperf test DBs
    // that hand-build the schema keep working.
    let has_iperf_task: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='iperf_task')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    if has_iperf_task {
        // Freshness keys off the runner heartbeat when the column
        // exists: a legitimate long task (prepares + retries +
        // client > 10 min) keeps its opening, while a dead
        // runner's opening drops on the next sync once the
        // heartbeat is stale. Pre-heartbeat DBs fall back to the
        // created_time bound.
        let has_updated_time: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('iperf_task')
                               WHERE name = 'updated_time')",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            != 0;
        let (fresh_after, fresh_expr) = if has_updated_time {
            (
                chrono::Utc::now().timestamp_millis() - 180 * 1000,
                "COALESCE(updated_time, created_time) >= ?2",
            )
        } else {
            (
                chrono::Utc::now().timestamp_millis() - 10 * 60 * 1000,
                "created_time >= ?2",
            )
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT id, port, source_ips FROM iperf_task
             WHERE target_node_id = ?1
               AND status IN ('pending', 'server_ready', 'running')
               AND {fresh_expr} AND port > 0
             ORDER BY id ASC"
        ))?;
        let rows = stmt.query_map(params![node_id, fresh_after], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (task_id, port, source_ips_json) = row?;
            let allow_sources: Vec<String> =
                serde_json::from_str(&source_ips_json).unwrap_or_default();
            if allow_sources.is_empty() || !(1..=65535).contains(&port) {
                // No source list = no opening (never widen to
                // any-source); the task itself will surface the
                // missing source IPs as its failure/warning.
                continue;
            }
            ports.push(FirewallManagedPort {
                protocol: "both".to_string(),
                port: port.to_string(),
                source: format!("iperf带宽测试:任务{task_id}"),
                allow_sources,
                listen_addrs: Vec::new(),
                // Temporary opening: expires with the task
                // freshness window and is stripped from the
                // agent's persisted plan, so it cannot survive
                // a reboot or a dead panel.
                expires_at_ms: Utc::now().timestamp_millis() + 180 * 1000,
                ttl_secs: 180,
                relay_only: false,
                relay_whitelist: false,
            });
        }
    }

    let has_active_forwards: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM forward_port fp
                JOIN forward f ON f.id = fp.forward_id
                JOIN tunnel t ON t.id = f.tunnel_id
                WHERE fp.node_id = ?1 AND f.status = 1 AND t.status = 1
             )",
            params![node_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;

    Ok((ports, has_active_forwards))
}

/// Node role summary for firewall guidance: landing (enabled
/// inbounds), relay entry (active forwards), panel-channel
/// (restricted/domestic machine downloading via panel), and
/// relay-only inbounds lacking the relay whitelist (directly
/// reachable, bypassing the relay). Guidance only; never used
/// to change rules silently.
fn node_firewall_role_info(conn: &Connection, node_id: i64) -> Value {
    let panel_channel: bool = conn
        .query_row(
            "SELECT COALESCE(download_via_panel, 0) FROM node WHERE id = ?1",
            params![node_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let (inbound_count, relay_only_unprotected, relay_whitelist_count): (i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN (COALESCE(ni.relay_only,0)=1 OR COALESCE(ni.accept_proxy_protocol,0)=1)
                                       AND COALESCE(ni.relay_whitelist,0)=0 THEN 1 ELSE 0 END),0),
                    COALESCE(SUM(CASE WHEN COALESCE(ni.relay_whitelist,0)=1 THEN 1 ELSE 0 END),0)
             FROM node_inbound ni
             JOIN node_kernel k ON k.id = ni.kernel_id AND k.enabled = 1
             WHERE ni.node_id = ?1 AND ni.enabled = 1 AND ni.external = 0",
            params![node_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap_or((0, 0, 0));
    let forward_count: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT f.id) FROM forward_port fp
             JOIN forward f ON f.id = fp.forward_id
             JOIN tunnel t ON t.id = f.tunnel_id
             WHERE fp.node_id = ?1 AND f.status = 1 AND t.status = 1",
            params![node_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    json!({
        "landing": inbound_count > 0,
        "relay": forward_count > 0,
        "panelChannel": panel_channel,
        "inboundCount": inbound_count,
        "forwardCount": forward_count,
        "relayOnlyUnprotectedCount": relay_only_unprotected,
        "relayWhitelistCount": relay_whitelist_count,
    })
}

/// Merge panel-row, probe-transport and agent-probe `last_error`
/// texts (deduplicated) so an agent-side failure (startup
/// restore, heal, permission) is never hidden behind a stale
/// panel row or a transport error.
fn merge_firewall_last_errors(parts: &[&str]) -> String {
    let mut out: Vec<String> = Vec::new();
    for part in parts {
        for seg in split_firewall_segments(part) {
            if !out.iter().any(|o| o == &seg) {
                out.push(seg);
            }
        }
    }
    out.join("；")
}

/// Actual panel listen port from `SERVER_ADDR` (FW-25): the
/// sensitive-port subtraction/warnings must cover the port the
/// panel really listens on, not only the 6365 default. Handles
/// `127.0.0.1:7000`, `[::1]:7000`, `:7000`, `host:7000`;
/// unparseable falls back to the default.
fn panel_port_of(addr: &str) -> u16 {
    let addr = addr.trim();
    let port_part = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once("]:").map(|(_, p)| p)
    } else {
        addr.rsplit_once(':').map(|(_, p)| p)
    };
    port_part
        .and_then(|p| p.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(flyx_common::firewall::PANEL_PORT)
}

fn build_plan_from_config(
    conn: &Connection,
    node_id: i64,
    cfg: &FirewallConfig,
    require_confirm: bool,
    confirm_timeout_secs: u64,
    allow_ssh_lockout: bool,
    panel_port: u16,
) -> Result<(
    FirewallPlan,
    Vec<FirewallManagedPort>,
    bool,
    Vec<Value>,
    Vec<String>,
)> {
    let (node_ips, source_nodes) = load_all_node_ips(conn)?;
    let resolved_cfg = resolve_config_sources(cfg, &node_ips);
    // Source-resolution warnings (incl. the partial-reference
    // case) computed once, at plan build, so preview / apply /
    // confirm / background sync all surface the identical set.
    let source_warnings = combined_source_warnings(&resolved_cfg, cfg, &node_ips);
    let (managed_ports, has_active_forwards) = collect_managed_ports_for_node(conn, node_id)?;
    let plan = FirewallPlan {
        generation: format!("fw{}", Utc::now().timestamp_millis()),
        config: resolved_cfg,
        managed_ports: managed_ports.clone(),
        has_active_forwards,
        require_confirm,
        confirm_timeout_secs: confirm_timeout_secs
            .clamp(MIN_CONFIRM_TIMEOUT_SECS, MAX_CONFIRM_TIMEOUT_SECS),
        allow_ssh_lockout,
        ssh_ports: Vec::new(),
        panel_port,
    };
    // Standing risk warnings (accept policies, Docker
    // standard, ACME permanent 80, ...) are NOT merged into
    // source_warnings anymore: they are computed structured
    // (kind + fingerprint + acknowledgement) by
    // compute_structured_warnings at each call site, where
    // the probed SSH ports/auth state are known, and never
    // stored in last_error. source_warnings keeps only the
    // functional unresolved-source failures.
    Ok((
        plan,
        managed_ports,
        has_active_forwards,
        source_nodes,
        source_warnings,
    ))
}

/// Old-agent gate for managed-port fields newer agents honor
/// and older ones silently ignore (`allowSources` / `expiresAtMs`
/// / `listenAddrs`, plus the agent-side SSH-port subtraction).
/// Same-version gate as iperf / intermediate-hop restriction:
/// agent must be at least the panel's version; unknown counts as
/// old. Returns `(refuse_reason, degrade_warning)`:
/// - a source-restricted / expiring temporary opening (iperf)
///   REFUSES: on an old agent it would render as a permanent
///   any-source opening, the exact widening the restriction
///   exists to prevent;
/// - listen-address narrowing only WARNS: refusing would break
///   every background sync during the panel-first upgrade window
///   for any specific-bind inbound, and the degraded form (all
///   interfaces) is the pre-existing behavior, now explicit.
///
/// A disabled plan is never gated (FW-42): turning the
/// firewall off dispatches no managed openings, so an
/// active iperf temporary opening must not refuse the
/// disable, and no `old_agent_degraded` warning may be
/// minted for a disabled config (it would badge forever).
fn old_agent_firewall_gate(
    conn: &Connection,
    node_id: i64,
    panel_version: &str,
    plan: &FirewallPlan,
) -> (Option<String>, Option<String>) {
    if !plan.config.enabled {
        return (None, None);
    }
    let restricted_temp = plan
        .managed_ports
        .iter()
        .any(|mp| !mp.allow_sources.is_empty() || mp.expires_at_ms > 0);
    let narrowed = plan
        .managed_ports
        .iter()
        .any(|mp| !mp.listen_addrs.is_empty());
    // FW-25: an old agent also lacks sensitive-port
    // subtraction, so a managed TCP range overlapping SSH /
    // panel / stats ports degrades even with empty
    // listen_addrs (the range would reopen those services).
    let sensitive = flyx_common::firewall::sensitive_tcp_ports_with_panel(
        &plan.ssh_ports,
        plan.panel_port(),
    );
    let sensitive_overlap = plan.managed_ports.iter().any(|mp| {
        matches!(mp.protocol.as_str(), "tcp" | "both")
            && flyx_common::firewall::parse_port_expr(&mp.port)
                .map(|ranges| {
                    ranges.iter().any(|r| {
                        sensitive.iter().any(|p| r.start <= *p && *p <= r.end)
                    })
                })
                .unwrap_or(false)
    });
    if !restricted_temp && !narrowed && !sensitive_overlap {
        return (None, None);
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
    let panel = crate::routes::node::normalize_release_version(panel_version);
    let agent = crate::routes::node::normalize_release_version(&agent_version);
    let old = match (&agent, &panel) {
        (Some(a), Some(p)) => crate::routes::node::is_version_downgrade(a, p),
        (None, Some(_)) => true,
        _ => false,
    };
    if !old {
        return (None, None);
    }
    let who = match &agent {
        Some(a) => format!("agent v{a} 过旧"),
        None => "agent 版本未知".to_string(),
    };
    let panel_label = panel
        .as_deref()
        .map(|p| format!("v{p}"))
        .unwrap_or_else(|| "与面板同版本".to_string());
    if restricted_temp {
        return (
            Some(format!(
                "{who}，不支持受限临时放行（旧 agent 会忽略 allowSources/expiresAtMs，把 iperf 临时端口变成永久任意来源放行），已拒绝下发；请先升级 agent 到 {panel_label}"
            )),
            None,
        );
    }
    (
        None,
        Some(format!(
            "{who}，入站监听地址收窄（listenAddrs）与敏感端口（SSH/面板/stats）自动剔除不生效，自动放行将按全部接口/未剔除形态下发，可能重新放行敏感服务；请升级 agent 到 {panel_label}"
        )),
    )
}

/// Config equality ignoring panel-resolved sources: the agent's live
/// config carries `resolved_sources`, the panel's stored candidate
/// does not, but they are the same user configuration.
fn firewall_configs_match(a: &FirewallConfig, b: &FirewallConfig) -> bool {
    fn normalized(cfg: &FirewallConfig) -> FirewallConfig {
        let mut out = cfg.clone();
        for rule in &mut out.rules {
            rule.resolved_sources.clear();
        }
        for lf in &mut out.local_forwards {
            lf.resolved_sources.clear();
        }
        out
    }
    normalized(a) == normalized(b)
}

/// Why a confirmation-free background sync must not proceed, if any.
/// Background sync is only for refreshing managed ports / resolved
/// sources under a config the agent already confirmed: the agent
/// must hold a confirmed, enabled, table-active state whose config
/// matches the panel's. Anything else (state lost on reinstall,
/// confirmed-disabled, config divergence) pauses the sync for a
/// manual apply+confirm instead of pushing a drop policy with no
/// dead-man rollback — or pushing an old panel config back over a
/// newer agent-confirmed one. Older agents that do not report
/// `has_confirmed_state` keep the previous behavior unless their
/// reported active config contradicts the panel.
fn background_sync_block_reason(
    cfg: &FirewallConfig,
    probe: Option<&FirewallHostProbe>,
    probe_error: Option<&str>,
) -> Option<String> {
    if !cfg.enabled {
        return None;
    }
    let Some(p) = probe else {
        return if cfg.input_policy == "drop" {
            Some(format!(
                "无法确认 agent 防火墙状态（{}），已暂停免确认后台同步，请在防火墙页检查后手动应用",
                probe_error.unwrap_or("状态查询失败")
            ))
        } else {
            None
        };
    };
    if p.has_confirmed_state == Some(false) {
        return Some(
            "agent 无已确认防火墙状态（可能重装或状态丢失），已暂停免确认后台同步；请在防火墙页手动应用并确认一次"
                .to_string(),
        );
    }
    if let Some(active) = &p.active_config {
        if !active.enabled {
            return Some(
                "agent 已确认的防火墙配置为禁用，与面板启用配置不一致，已暂停免确认后台同步；请在防火墙页手动应用并确认一次"
                    .to_string(),
            );
        }
        if !firewall_configs_match(active, cfg) {
            return Some(
                "agent 已确认的防火墙配置与面板配置不一致，已暂停免确认后台同步，避免后台推回旧配置；请刷新防火墙页核对"
                    .to_string(),
            );
        }
    }
    // Check confirmed/table_active for every probed agent,
    // including older agents that do not send has_confirmed_state
    // (None): otherwise a wiped/reinstalled old agent reports
    // confirmed=false on a drop config and gets a
    // require_confirm=false apply with no dead-man rollback.
    if !p.confirmed || !p.table_active {
        return Some(
            "agent 防火墙未处于已确认启用状态（表未生效或未确认），已暂停免确认后台同步；请在防火墙页手动应用并确认一次"
                .to_string(),
        );
    }
    if p.has_confirmed_state == Some(true) && p.active_config.is_none() {
        return Some(
            "agent 未报告已确认配置，无法核对与面板是否一致，已暂停免确认后台同步；请在防火墙页手动应用并确认一次"
                .to_string(),
        );
    }
    // SSH port-set change under a confirmed plan: pause +
    // notify (the paused last_error is a firewall_error failure
    // marker) instead of silently adopting the new set. Only an
    // interactive apply+confirm re-baselines it. An empty
    // confirmed set (older agent) is an unknown baseline.
    if !p.confirmed_ssh_ports.is_empty() {
        let confirmed_set: BTreeSet<u16> = p.confirmed_ssh_ports.iter().copied().collect();
        let live_set: BTreeSet<u16> = p.ssh_ports.iter().copied().collect();
        if confirmed_set != live_set {
            return Some(format!(
                "检测到 SSH 端口集已变更（已确认 {:?} → 当前 {:?}，来源 {}），已暂停免确认后台同步；请在防火墙页核对 SSH 规则后手动应用并确认",
                p.confirmed_ssh_ports,
                p.ssh_ports,
                if p.ssh_ports_source.is_empty() {
                    "未知（旧 agent）"
                } else {
                    p.ssh_ports_source.as_str()
                }
            ));
        }
    }
    // SSH guard: background sync never inherits an interactive
    // allowSshLockout waiver. ALL detected SSH ports must be
    // covered; a drop policy covering only one of several sshd
    // ports, or whose SSH accept rule resolved to zero sources,
    // pauses with an explicit reason instead of repeatedly
    // attempting a lockout apply.
    if cfg.input_policy == "drop" && !p.ssh_ports.is_empty() {
        let uncovered = config_uncovered_ssh_ports(cfg, &p.ssh_ports);
        if !uncovered.is_empty() {
            let unresolved = unresolved_source_warnings(cfg);
            return Some(format!(
                "防火墙入站 drop 策略未放行全部 SSH 端口（检测到 {:?}，未覆盖 {:?}），已暂停免确认后台同步（后台同步不继承手动应用时的 SSH 锁定豁免）{}；请在防火墙页修正规则后手动应用并确认",
                p.ssh_ports,
                uncovered,
                if unresolved.is_empty() {
                    String::new()
                } else {
                    format!("；{}", unresolved.join("；"))
                }
            ));
        }
    }
    None
}

/// Persist a background-sync failure into `last_error`, merged
/// with the panel's source warnings and any preserved notice —
/// the same treatment the agent-returned failure branch gets.
/// Transport errors (send/timeout/offline), render/serialization
/// errors, and plan-build errors used to propagate with `?`
/// only, leaving `last_error` showing a stale success while the
/// confirmed firewall silently stopped syncing.
fn store_background_sync_last_error(
    state: &AppState,
    node_id: i64,
    message: &str,
    source_warnings: &[String],
    ssh_key_only: bool,
) {
    if let Ok(conn) = state.db.get() {
        let existing = load_firewall_row(&conn, node_id)
            .map(|r| r.last_error)
            .unwrap_or_default();
        // Error tier plus retained legacy warning segments:
        // this writer stores no warning snapshot (a plan-build
        // failure happens before any recompute), so stripping
        // the legacy segments would lose their only copy.
        let stored = retain_legacy_warning_segments(
            &error_tier_text(&merge_preserved_notices(
                merge_warning_text(Some(message.to_string()), source_warnings),
                &existing,
            )),
            &existing,
            ssh_key_only,
        );
        let _ = conn.execute(
            "UPDATE node_firewall SET last_error = ?1, updated_time = ?3 WHERE node_id = ?2",
            params![
                cap_last_error(&stored),
                node_id,
                Utc::now().timestamp_millis()
            ],
        );
    }
}

/// Agent-returned background-sync failure text with the
/// uniform failure prefix (FW-11). Every other failure
/// branch (plan build, render, serialize, transport)
/// already stores `后台同步防火墙失败：…`; the agent
/// rejection branch stored the raw agent message, several
/// of which (`nftables 规则预检失败`, `安全拦截：…`, …)
/// matched no failure marker, so the badge/notification
/// missed it and reconcile fell back to the 30-minute pace.
fn background_sync_agent_failure_message(message: &str) -> String {
    let message = message.trim();
    if message.starts_with("后台同步防火墙失败") {
        message.to_string()
    } else if message.is_empty() {
        "后台同步防火墙失败：agent 未返回失败原因".to_string()
    } else {
        format!("后台同步防火墙失败：{message}")
    }
}

/// Outcome of a background firewall sync. `Skipped` is NOT a
/// success: the agent's table was left untouched (offline /
/// disabled / unconfirmed / interactive change in flight).
/// Fire-and-forget callers may ignore it; callers that rely on
/// the sync having landed (iperf temporary opening under a
/// Protected assessment) must treat a skip as failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallSyncOutcome {
    Applied,
    Skipped(String),
}

/// Sync a node's already-confirmed host firewall (no confirmation prompt) when
/// managed inbound ports, forwards, or referenced node IPs change, or on reconnect.
pub async fn sync_node_firewall_if_confirmed(
    state: &AppState,
    node_id: i64,
) -> Result<FirewallSyncOutcome> {
    if !state.ws.is_node_online(node_id).await {
        return Ok(FirewallSyncOutcome::Skipped(
            "节点离线，后台防火墙同步跳过".into(),
        ));
    }
    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;
    let (mut plan, panel_cfg, mut source_warnings, ssh_confirmation, last_warnings) = {
        let built = (|| -> Result<std::result::Result<_, String>> {
            let conn = state.db.get()?;
            let row = load_firewall_row(&conn, node_id)?;
            if !row.enabled {
                return Ok(Err("宿主防火墙未启用，后台同步跳过".into()));
            }
            if !row.confirmed {
                return Ok(Err("宿主防火墙配置未经确认，后台同步跳过".into()));
            }
            if row.pending_config.is_some() {
                return Ok(Err(
                    "有待确认的防火墙变更，后台同步跳过（不覆盖交互变更）".into(),
                ));
            }
            let (mut plan, _, _, _, source_warnings) = build_plan_from_config(
                &conn,
                node_id,
                &row.config,
                false,
                DEFAULT_CONFIRM_TIMEOUT_SECS,
                // Background sync never carries the SSH-lockout waiver.
                false,
                panel_port_of(&state.cfg.addr),
            )?;
            Ok(Ok((
                plan,
                row.config,
                source_warnings,
                row.ssh_key_login,
                row.last_warnings,
            )))
        })();
        match built {
            Ok(Ok(v)) => v,
            Ok(Err(reason)) => return Ok(FirewallSyncOutcome::Skipped(reason)),
            Err(e) => {
                store_background_sync_last_error(
                    state,
                    node_id,
                    &format!("后台同步防火墙失败：{e}"),
                    &[],
                    // Plan-build failure: SSH auth not probed
                    // yet, retain every legacy segment.
                    false,
                );
                return Err(e);
            }
        }
    };
    let mut ssh_key_only = false;
    let mut ssh_probe_known = false;
    let mut warning_snapshot_stored = false;
    let mut structured_warnings: Vec<FirewallWarning> = Vec::new();
    if plan.config.enabled {
        let (probe, probe_error) = match state
            .ws
            .send_command(node_id, "FirewallStatus", json!({}), Duration::from_secs(15))
            .await
        {
            Ok(resp) if resp.success => (
                resp.data
                    .and_then(|d| serde_json::from_value::<FirewallHostProbe>(d).ok()),
                None,
            ),
            Ok(resp) => (None, Some(resp.message)),
            Err(e) => (None, Some(e.to_string())),
        };
        if probe.as_ref().is_some_and(|p| p.pending_confirm) {
            // Interactive change in flight; never trample it.
            return Ok(FirewallSyncOutcome::Skipped(
                "agent 有待确认的防火墙变更，后台同步跳过（不覆盖交互变更）".into(),
            ));
        }
        // Confirmation divergence: the agent already confirmed a
        // newer config (e.g. the confirm response was lost). Adopt
        // the agent config as the panel's confirmed config instead
        // of background-pushing the old panel config back over it,
        // then continue the sync under the adopted config so
        // managed ports / resolved sources still refresh.
        if let Some(p) = &probe {
            if p.confirmed && p.table_active {
                if let Some(agent_cfg) = &p.active_config {
                    if agent_cfg.enabled && !firewall_configs_match(agent_cfg, &panel_cfg) {
                        let adopted = strip_resolved_sources(agent_cfg);
                        if let Ok(conn) = state.db.get() {
                            let cfg_json =
                                serde_json::to_string(&adopted).unwrap_or_else(|_| "{}".into());
                            // Adoption stores no warning snapshot
                            // yet: retain legacy warning segments
                            // instead of replacing last_error
                            // wholesale with the notice.
                            let existing = load_firewall_row(&conn, node_id)
                                .map(|r| r.last_error)
                                .unwrap_or_default();
                            let adopted_last_error = retain_legacy_warning_segments(
                                "已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）",
                                &existing,
                                false,
                            );
                            let _ = conn.execute(
                                "UPDATE node_firewall SET enabled = 1, confirmed = 1, config_json = ?1, last_error = ?2, updated_time = ?3 WHERE node_id = ?4",
                                params![
                                    cfg_json,
                                    adopted_last_error,
                                    Utc::now().timestamp_millis(),
                                    node_id
                                ],
                            );
                            if let Ok((adopted_plan, _, _, _, adopted_warnings)) =
                                build_plan_from_config(
                                    &conn,
                                    node_id,
                                    &adopted,
                                    false,
                                    DEFAULT_CONFIRM_TIMEOUT_SECS,
                                    false,
                                    panel_port_of(&state.cfg.addr),
                                )
                            {
                                plan = adopted_plan;
                                source_warnings = adopted_warnings;
                            }
                        }
                    }
                }
            }
        }
        // SSH auth state under the final (possibly adopted)
        // config: key-only suppresses the SSH any-source
        // warning in every last_error write below; a positive
        // password detection revokes a manual confirmation.
        {
            let (ssh_state, _) =
                resolve_ssh_auth_state(&ssh_confirmation, probe.as_ref(), &plan.config);
            ssh_key_only = ssh_state.is_key_only();
            ssh_probe_known = probe.is_some();
            // FW-29: panel-side render/warnings/gate must use
            // the probed SSH ports the agent will subtract,
            // not the empty build-time placeholder.
            if let Some(p) = &probe {
                plan.ssh_ports = p.ssh_ports.clone();
            }
            if ssh_key_only {
                source_warnings = filter_ssh_any_source_warnings(source_warnings);
            }
            if let Ok(conn) = state.db.get() {
                revoke_confirmation_if_password_enabled(
                    &conn,
                    node_id,
                    ssh_state,
                    &ssh_confirmation,
                );
                // Refresh the warning snapshot the node-list
                // badge reads, under the final (possibly
                // adopted) config. Stored even if the sync
                // below then fails: the warnings describe the
                // confirmed config either way, and the failure
                // itself badges via last_error.
                let ssh_ports: Vec<u16> =
                    probe.as_ref().map(|p| p.ssh_ports.clone()).unwrap_or_default();
                structured_warnings = retain_snapshot_ssh_warnings(
                    compute_structured_warnings(
                        &conn,
                        node_id,
                        &plan,
                        &ssh_ports,
                        ssh_state,
                    ),
                    &last_warnings,
                    probe.is_some(),
                );
                // Seed legacy segments the recompute cannot
                // definitively supersede (SSH-dependent kinds
                // while unprobed) so this snapshot holds them
                // before any later writer strips last_error.
                let existing = load_firewall_row(&conn, node_id)
                    .map(|r| r.last_error)
                    .unwrap_or_default();
                seed_legacy_warnings(
                    &mut structured_warnings,
                    &existing,
                    ssh_key_only,
                    |kind| {
                        ssh_probe_known
                            || !SSH_DEPENDENT_WARNING_KINDS.contains(&kind)
                    },
                );
                store_warning_snapshot_for_ssh_known(
                    &conn,
                    node_id,
                    &structured_warnings,
                    ssh_probe_known,
                );
            }
        }
        if let Some(reason) =
            background_sync_block_reason(&plan.config, probe.as_ref(), probe_error.as_deref())
        {
            store_background_sync_last_error(
                state,
                node_id,
                &reason,
                &source_warnings,
                ssh_key_only,
            );
            return Err(anyhow!(reason));
        }
    }
    // Old-agent gate (checked on the final plan, after any
    // agent-config adoption): restricted temporary openings are
    // refused, listen narrowing degrades with a warning.
    if let Ok(conn) = state.db.get() {
        let (refuse, degrade) =
            old_agent_firewall_gate(&conn, node_id, &state.cfg.version, &plan);
        if let Some(reason) = refuse {
            // `store_background_sync_last_error` takes its
            // own pooled connection; release this one first
            // instead of nesting `state.db.get()` while
            // holding a pool slot (R-16).
            drop(conn);
            store_background_sync_last_error(
                state,
                node_id,
                &reason,
                &source_warnings,
                ssh_key_only,
            );
            return Err(anyhow!(reason));
        }
        // The gate is the definitive recompute of the
        // unackable class: strip retained unackable entries
        // (old-agent degradation / legacy) and re-add only a
        // current degradation, so an upgraded agent clears
        // the warning instead of the retained snapshot entry
        // living forever. Stored even without degradation.
        structured_warnings.retain(|w| w.ackable);
        if let Some(w) = degrade {
            // Old-agent degradation is a standing warning the
            // operator cannot acknowledge away (only upgrading
            // clears it): structured snapshot, not last_error.
            structured_warnings.push(FirewallWarning::unackable("old_agent_degraded", w));
        }
        structured_warnings = merge_warning_snapshot(
            structured_warnings,
            &last_warnings,
            // The gate recompute is definitive for the
            // unackable class (old-agent degradation), so
            // legacy unackable entries are not re-added here.
            true,
            true,
        );
        // …but when SSH was not probed (probe failure under
        // an accept input policy does not pause the sync),
        // that strip also dropped unackable SSH-dependent
        // snapshot entries the recompute never saw; restore
        // them instead of clearing the badge (FW-44).
        structured_warnings = retain_unprobed_ssh_snapshot_entries(
            structured_warnings,
            &last_warnings,
            ssh_probe_known,
        );
        // The ackable-only retain above also dropped legacy
        // segments seeded into the first snapshot; re-seed
        // the ones this recompute cannot definitively
        // supersede so the stored snapshot holds them before
        // the success writer strips them from last_error.
        let existing = load_firewall_row(&conn, node_id)
            .map(|r| r.last_error)
            .unwrap_or_default();
        seed_legacy_warnings(
            &mut structured_warnings,
            &existing,
            ssh_key_only,
            |kind| ssh_probe_known || !SSH_DEPENDENT_WARNING_KINDS.contains(&kind),
        );
        warning_snapshot_stored = store_warning_snapshot_for_ssh_known(
            &conn,
            node_id,
            &structured_warnings,
            ssh_probe_known,
        );
    }
    let script = match render_firewall_script(&plan) {
        Ok(script) => script,
        Err(e) => {
            store_background_sync_last_error(
                state,
                node_id,
                &format!("后台同步防火墙失败：渲染防火墙脚本失败：{e}"),
                &source_warnings,
                ssh_key_only,
            );
            return Err(e);
        }
    };
    let hash = sha256_hex(script.as_bytes());
    let payload = match serde_json::to_value(&plan) {
        Ok(payload) => payload,
        Err(e) => {
            store_background_sync_last_error(
                state,
                node_id,
                &format!("后台同步防火墙失败：序列化防火墙计划失败：{e}"),
                &source_warnings,
                ssh_key_only,
            );
            return Err(e.into());
        }
    };
    match state
        .ws
        .send_command(node_id, "FirewallApply", payload, Duration::from_secs(30))
        .await
    {
        Ok(resp) if resp.success => {
            // Surface apply warnings in last_error instead of
            // clearing it: the agent's (fully-empty sources,
            // conntrack tightening; older agents omit the field)
            // merged with the panel's source warnings, which
            // also cover the partial-reference case the agent
            // cannot see. A preserved notice (referenced source
            // changed / agent config adopted) is merged in, not
            // cleared by this successful sync.
            let agent_warning = resp
                .data
                .and_then(|d| serde_json::from_value::<FirewallApplyResult>(d).ok())
                .and_then(|r| r.warning)
                .map(|w| {
                    if ssh_key_only {
                        filter_ssh_any_source_warning_text(&w)
                    } else {
                        w
                    }
                });
            let warning = merge_warning_text(agent_warning, &source_warnings);
            if let Ok(conn) = state.db.get() {
                let existing = load_firewall_row(&conn, node_id)
                    .map(|r| r.last_error)
                    .unwrap_or_default();
                let warning = error_tier_text(&merge_preserved_notices(warning, &existing));
                // Strip legacy segments only when the seeded
                // snapshot above was actually stored; if the
                // snapshot write failed (or never ran), retain
                // them in last_error.
                let warning = if warning_snapshot_stored {
                    warning
                } else {
                    retain_legacy_warning_segments(&warning, &existing, ssh_key_only)
                };
                let _ = conn.execute(
                    "UPDATE node_firewall SET last_applied_hash = ?1, last_error = ?2, updated_time = ?3 WHERE node_id = ?4",
                    params![
                        hash,
                        cap_last_error(&warning),
                        Utc::now().timestamp_millis(),
                        node_id
                    ],
                );
            }
            Ok(FirewallSyncOutcome::Applied)
        }
        Ok(resp) => {
            // Agent-returned rejection: same failure prefix
            // as every other background-sync failure branch
            // (FW-11), so failure markers / reconcile pacing
            // / notifications see it.
            let message = background_sync_agent_failure_message(&resp.message);
            store_background_sync_last_error(
                state,
                node_id,
                &message,
                &source_warnings,
                ssh_key_only,
            );
            Err(anyhow!(message))
        }
        Err(e) => {
            // Transport failure (offline / send failed / timeout /
            // interrupted): same last_error treatment as an
            // agent-returned failure, merged with source warnings
            // and preserved notices.
            store_background_sync_last_error(
                state,
                node_id,
                &format!("后台同步防火墙失败：{e}"),
                &source_warnings,
                ssh_key_only,
            );
            Err(e)
        }
    }
}

/// Fire-and-forget wrapper for syncing a node's confirmed firewall after
/// inbound / mux / forward changes without blocking the primary mutation.
pub fn spawn_sync_node_firewall_if_confirmed(state: AppState, node_id: i64) {
    tokio::spawn(async move {
        if let Err(err) = sync_node_firewall_if_confirmed(&state, node_id).await {
            warn!(node_id, %err, "auto-sync host firewall failed");
        }
    });
}

/// Re-sync any confirmed host firewall that references `changed_node_id` in
/// `source_node_ids` after that node's IPs are updated.
pub fn spawn_sync_firewalls_referencing_node(state: AppState, changed_node_id: i64) {
    tokio::spawn(async move {
        let (target_ids, pending_note_ids): (Vec<i64>, Vec<i64>) = {
            let Ok(conn) = state.db.get() else { return };
            let now_ms = Utc::now().timestamp_millis();
            // Scan pending candidates too: a pending config that
            // references the changed node must not confirm later
            // with stale resolved sources unnoticed. Pending rows
            // are not background-synced (never trample an
            // interactive change); they get an explicit note and
            // re-sync right after confirm.
            let Ok(mut stmt) = conn.prepare(
                "SELECT node_id, enabled, confirmed, config_json, COALESCE(pending_config_json, ''), COALESCE(pending_expires_at, 0) FROM node_firewall",
            ) else {
                return;
            };
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                })
                .ok();
            let mut ids = Vec::new();
            let mut pending_note_ids = Vec::new();
            if let Some(rows) = rows {
                for row in rows.flatten() {
                    let (node_id, enabled, confirmed, cfg_json, pending_json, pending_expires) =
                        row;
                    let pending_live = !pending_json.trim().is_empty()
                        && !(pending_expires > 0 && now_ms > pending_expires + 5_000);
                    if pending_live {
                        if let Ok(pending_cfg) =
                            serde_json::from_str::<FirewallConfig>(&pending_json)
                        {
                            if config_references_node(&pending_cfg, changed_node_id) {
                                pending_note_ids.push(node_id);
                                continue;
                            }
                        }
                    }
                    if enabled == 1 && confirmed == 1 && !pending_live {
                        if let Ok(cfg) = serde_json::from_str::<FirewallConfig>(&cfg_json) {
                            if config_references_node(&cfg, changed_node_id) {
                                ids.push(node_id);
                            }
                        }
                    }
                }
            }
            (ids, pending_note_ids)
        };
        // Pending-candidate notes are last_error writes:
        // take the per-node lock and re-check the row is
        // still pending on a referencing candidate before
        // writing, so a concurrent apply/confirm/GET cannot
        // be overwritten by this scan's stale view (FW-12
        // same-class).
        for nid in pending_note_ids {
            let lock = state.node_nft_lock(nid).await;
            let _lock = lock.lock().await;
            if let Ok(conn) = state.db.get() {
                if let Ok(row) = load_firewall_row(&conn, nid) {
                    let still_referencing = row
                        .pending_config
                        .as_ref()
                        .is_some_and(|cfg| config_references_node(cfg, changed_node_id));
                    if still_referencing {
                        let merged = pending_source_changed_last_error(
                            &row.last_error,
                            changed_node_id,
                        );
                        let _ = conn.execute(
                            "UPDATE node_firewall SET last_error = ?1 WHERE node_id = ?2",
                            params![cap_last_error(&merged), nid],
                        );
                    }
                }
            }
        }
        for nid in target_ids {
            if let Err(err) = sync_node_firewall_if_confirmed(&state, nid).await {
                warn!(node_id = nid, changed_node_id, %err, "re-sync firewall referencing updated node failed");
            }
        }
    });
}


/// Failure markers in `last_error` that mean the confirmed
/// firewall is not syncing / not live (as opposed to standing
/// risk warnings). Shared by periodic reconcile pacing and the
/// firewall_error notification evaluator.
pub fn firewall_last_error_is_failure(last_error: &str) -> bool {
    FIREWALL_FAILURE_MARKERS
        .iter()
        .any(|m| last_error.contains(m))
}

/// Nodes due for a periodic reconcile at `now` (ms): a
/// failing confirmed firewall retries after 5 minutes, any
/// confirmed firewall re-syncs after 30 minutes stale. A
/// live pending candidate is never trampled, but an
/// expired one (operator abandoned the confirm, or the
/// transport died mid-apply) must not exclude the node
/// forever (FW-10): `load_firewall_row` clears expired
/// pending state inside the sync itself, using the same
/// `pending_expires_at + 5s` grace.
///
/// The due condition and the online-node restriction are
/// applied in SQL before `LIMIT 200` (FW-26, R-05): taking
/// the 200 oldest rows past 5 minutes first and filtering
/// in Rust let 200 healthy 6–29-minute nodes starve a
/// failing node's 5-minute retry, and 200 offline nodes
/// starve every online node behind them permanently.
/// `instr` is an exact substring test, matching
/// `firewall_last_error_is_failure`'s marker semantics.
fn reconcile_candidate_ids(
    conn: &Connection,
    now: i64,
    online_node_ids: &[i64],
) -> Vec<i64> {
    // Deduplicated, sorted online ids, queried in chunks so
    // the `IN (...)` bind count stays far below SQLite's
    // variable limit however many nodes are online; each
    // chunk takes its own oldest 200 and the merged result
    // is re-sorted and truncated, so chunking cannot change
    // which nodes are selected.
    let online: Vec<i64> = online_node_ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if online.is_empty() {
        return Vec::new();
    }
    let marker_cond = FIREWALL_FAILURE_MARKERS
        .iter()
        .map(|_| "instr(COALESCE(last_error, ''), ?) > 0")
        .collect::<Vec<_>>()
        .join(" OR ");
    let mut due: Vec<(i64, i64)> = Vec::new();
    for chunk in online.chunks(400) {
        let id_placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT node_id, updated_time FROM node_firewall
             WHERE enabled = 1 AND confirmed = 1
               AND node_id IN ({id_placeholders})
               AND (COALESCE(pending_config_json, '') = ''
                    OR (COALESCE(pending_expires_at, 0) > 0
                        AND pending_expires_at + 5000 < ?))
               AND ((updated_time < ? AND ({marker_cond}))
                    OR updated_time < ?)
             ORDER BY updated_time ASC, node_id ASC LIMIT 200"
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Vec::new();
        };
        let mut values: Vec<rusqlite::types::Value> =
            chunk.iter().map(|id| (*id).into()).collect();
        values.push(now.into());
        values.push((now - 5 * 60 * 1000).into());
        values.extend(
            FIREWALL_FAILURE_MARKERS
                .iter()
                .map(|m| rusqlite::types::Value::Text((*m).to_string())),
        );
        values.push((now - 30 * 60 * 1000).into());
        let rows = stmt.query_map(rusqlite::params_from_iter(values), |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        });
        if let Ok(rows) = rows {
            for row in rows.flatten() {
                due.push((row.1, row.0));
            }
        }
    }
    due.sort_unstable();
    due.truncate(200);
    due.into_iter().map(|(_, node_id)| node_id).collect()
}

/// Periodic reconcile: re-sync confirmed firewalls that are
/// failing (retry, paced to 5 minutes by `updated_time`) or have
/// not synced in 30 minutes (reclaims stale managed/iperf
/// openings and re-checks agent state even when no inbound /
/// forward / IP change triggered a sync). Offline nodes are
/// skipped inside the sync; pending interactive changes are
/// never trampled.
pub async fn reconcile_confirmed_firewalls(state: &AppState) {
    // Single-flight (FW-26): a slow round (offline nodes
    // burning probe timeouts) must not stack overlapping
    // rounds from the periodic job.
    static RUNNING: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if RUNNING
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
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let _guard = Guard;
    let now = Utc::now().timestamp_millis();
    // Online snapshot first (R-05): offline nodes are
    // excluded inside the candidate query, before its
    // LIMIT, instead of occupying the window and being
    // skipped one by one inside the sync.
    let online_node_ids = state.ws.online_node_ids().await;
    let ids: Vec<i64> = {
        let Ok(conn) = state.db.get() else { return };
        reconcile_candidate_ids(&conn, now, &online_node_ids)
    };
    for node_id in ids {
        if let Err(err) = sync_node_firewall_if_confirmed(state, node_id).await {
            warn!(node_id, %err, "periodic firewall reconcile failed");
        }
    }
}

pub async fn node_firewall_get(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    // GET is not read-only: it reconciles the panel row
    // against the live probe (clears stale pending, adopts
    // the agent's confirmed config via UPSERT, stores the
    // warning snapshot and prunes acks, rewrites last_error).
    // Hold the per-node lock for the whole probe+write-back
    // like apply/confirm/warning-ack/background-sync do
    // (FW-12), so a concurrent apply/confirm/ack cannot be
    // overwritten by this GET's stale row/probe. The probe
    // is a plain FirewallStatus RPC; nothing under the lock
    // re-enters a lock holder.
    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    let (row, managed_ports, has_active_forwards, source_nodes, preview_script, role_info) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        if !node_exists(&conn, node_id) {
            return err_msg("服务器不存在");
        }
        let row = match load_firewall_row(&conn, node_id) {
            Ok(r) => r,
            Err(e) => return err_code(-2, format!("读取防火墙配置失败: {e}")),
        };
        let effective_cfg = row.pending_config.as_ref().unwrap_or(&row.config);
        let (plan, managed_ports, has_active_forwards, source_nodes, _) =
            match build_plan_from_config(
                &conn,
                node_id,
                effective_cfg,
                false,
                DEFAULT_CONFIRM_TIMEOUT_SECS,
                true,
                panel_port_of(&state.cfg.addr),
            ) {
                Ok(v) => v,
                Err(e) => return err_code(-2, format!("构建防火墙计划失败: {e}")),
            };
        let preview = render_firewall_script(&plan).unwrap_or_default();
        let role_info = node_firewall_role_info(&conn, node_id);
        (row, managed_ports, has_active_forwards, source_nodes, preview, role_info)
    };

    let online = state.ws.is_node_online(node_id).await;
    let mut probe: Option<FirewallHostProbe> = None;
    let mut probe_error = String::new();
    if online {
        match state
            .ws
            .send_command(node_id, "FirewallStatus", json!({}), Duration::from_secs(15))
            .await
        {
            Ok(resp) if resp.success => {
                if let Some(data) = resp.data {
                    match serde_json::from_value::<FirewallHostProbe>(data) {
                        Ok(p) => probe = Some(p),
                        Err(e) => probe_error = format!("解析防火墙状态失败: {e}"),
                    }
                }
            }
            Ok(resp) => probe_error = resp.message,
            Err(e) => probe_error = e.to_string(),
        }
    }

    // Reconcile panel DB state against live agent probe:
    // 1) If agent has a confirmed active flyx_fw table (e.g. previous confirm RPC
    //    lost its response or panel DB was reset) and panel DB still says disabled/unconfirmed,
    //    upsert the agent's live active_config so UI never shows "运行中 + 开关关闭".
    // 2) If agent says no confirmation is pending anymore, clean up stale pending_config_json.
    // 3) If agent says confirmation IS pending while panel DB missed pending_config_json,
    //    hydrate active_pending from probe.active_config.
    let mut effective_row = row;
    let mut effective_preview = preview_script;
    let active_pending = if let Some(ref p) = probe {
        if !p.pending_confirm {
            if effective_row.pending_config.is_some() {
                // The agent no longer holds the candidate.
                // If it instead confirmed an enabled config
                // diverging from the panel's confirmed one,
                // the candidate went live (confirm response
                // lost) and the adoption below takes it over
                // — its pending-window acks must survive for
                // the snapshot store to judge. Otherwise the
                // candidate rolled back: prune its acks in
                // the same write that clears the pending
                // state (R-12).
                let candidate_confirmed = p.table_active
                    && p.confirmed
                    && p.active_config.as_ref().is_some_and(|agent_cfg| {
                        agent_cfg.enabled
                            && (effective_row.pending_config.as_ref().is_some_and(
                                |pending| firewall_configs_match(agent_cfg, pending),
                            ) || !effective_row.confirmed
                                || !firewall_configs_match(
                                    agent_cfg,
                                    &effective_row.config,
                                ))
                    });
                if candidate_confirmed {
                    if let Ok(conn) = state.db.get() {
                        let _ = conn.execute(
                            "UPDATE node_firewall SET pending_config_json = '', pending_expires_at = 0 WHERE node_id = ?1",
                            params![node_id],
                        );
                    }
                } else {
                    effective_row.warning_acks = pruned_acks_after_pending_rollback(
                        effective_row.confirmed,
                        &effective_row.warning_acks,
                        &effective_row.last_warnings,
                    );
                    let acks_json = serde_json::to_string(&effective_row.warning_acks)
                        .unwrap_or_else(|_| "[]".into());
                    if let Ok(conn) = state.db.get() {
                        let _ = conn.execute(
                            "UPDATE node_firewall SET pending_config_json = '', pending_expires_at = 0, warning_acks_json = ?2 WHERE node_id = ?1",
                            params![node_id, acks_json],
                        );
                    }
                }
                effective_row.pending_config = None;
            }
            if p.table_active && p.confirmed {
                if let Some(ref agent_cfg) = p.active_config {
                    // Adopt the agent's confirmed config whenever
                    // the panel row is disabled/unconfirmed OR
                    // diverges from it: config changes only happen
                    // via apply+confirm, so a live confirmed agent
                    // config is the truth (e.g. confirm response
                    // lost) and the old panel config must not be
                    // background-pushed back over it.
                    if agent_cfg.enabled
                        && (!effective_row.enabled
                            || !effective_row.confirmed
                            || !firewall_configs_match(agent_cfg, &effective_row.config))
                    {
                        let agent_cfg = &strip_resolved_sources(agent_cfg);
                        let now = Utc::now().timestamp_millis();
                        // Adoption stores no warning snapshot
                        // yet: retain legacy warning segments
                        // instead of replacing last_error
                        // wholesale with the notice (the tier
                        // partition below seeds/strips them
                        // under the usual snapshot rules).
                        let adopted_last_error = retain_legacy_warning_segments(
                            "已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）",
                            &effective_row.last_error,
                            false,
                        );
                        if let Ok(conn) = state.db.get() {
                            let cfg_json =
                                serde_json::to_string(agent_cfg).unwrap_or_else(|_| "{}".into());
                            let (script_hash, script_text) = build_plan_from_config(
                                &conn,
                                node_id,
                                agent_cfg,
                                false,
                                DEFAULT_CONFIRM_TIMEOUT_SECS,
                                true,
                                panel_port_of(&state.cfg.addr),
                            )
                            .and_then(|(mut plan, _, _, _, _)| {
                                plan.ssh_ports = p.ssh_ports.clone();
                                render_firewall_script(&plan).map_err(anyhow::Error::msg)
                            })
                            .map(|s| (sha256_hex(s.as_bytes()), s))
                            .unwrap_or_default();
                            let _ = conn.execute(
                                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                                 VALUES (?1, 1, 1, ?2, '', 0, ?3, ?5, ?4)
                                 ON CONFLICT(node_id) DO UPDATE SET
                                    enabled = 1,
                                    confirmed = 1,
                                    config_json = excluded.config_json,
                                    pending_config_json = '',
                                    pending_expires_at = 0,
                                    last_applied_hash = excluded.last_applied_hash,
                                    last_error = excluded.last_error,
                                    updated_time = excluded.updated_time",
                                params![
                                    node_id,
                                    cfg_json,
                                    script_hash,
                                    now,
                                    adopted_last_error.clone()
                                ],
                            );
                            if !script_text.is_empty() {
                                effective_preview = script_text;
                            }
                        }
                        effective_row.enabled = true;
                        effective_row.confirmed = true;
                        effective_row.config = agent_cfg.clone();
                        effective_row.last_error = adopted_last_error;
                        effective_row.updated_time = now;
                    }
                }
            }
            None
        } else {
            // The agent holds a pending candidate. The live
            // candidate/token is the agent's; if the panel's
            // stored pending config is missing or different
            // (interrupted apply, DB write failed), trust the
            // agent and persist its candidate so confirmation
            // and warning-ack operate on what will actually be
            // confirmed.
            let agent_pending = p
                .active_config
                .clone()
                .filter(|c| c.enabled)
                .map(|c| strip_resolved_sources(&c));
            let panel_pending = effective_row.pending_config.clone();
            let mismatch = match (&panel_pending, &agent_pending) {
                (Some(panel), Some(agent)) => !firewall_configs_match(panel, agent),
                (None, Some(_)) => true,
                _ => false,
            };
            if mismatch {
                if let Some(agent) = agent_pending.clone() {
                    let now = Utc::now().timestamp_millis();
                    let relative = p
                        .rollback_in_secs
                        .map(|s| (s as i64) * 1000)
                        .unwrap_or(DEFAULT_CONFIRM_TIMEOUT_SECS as i64 * 1000);
                    let expires = now + relative.max(0);
                    if let Ok(conn) = state.db.get() {
                        let cfg_json = serde_json::to_string(&agent)
                            .unwrap_or_else(|_| "{}".into());
                        let _ = conn.execute(
                            "INSERT INTO node_firewall (node_id, pending_config_json, pending_expires_at, updated_time) VALUES (?1, ?2, ?3, ?4)
                             ON CONFLICT(node_id) DO UPDATE SET
                                pending_config_json = excluded.pending_config_json,
                                pending_expires_at = excluded.pending_expires_at,
                                updated_time = excluded.updated_time",
                            params![node_id, cfg_json, expires, now],
                        );
                    }
                    effective_row.pending_config = Some(agent);
                }
            }
            effective_row.pending_config.clone().or(agent_pending)
        }
    } else {
        effective_row.pending_config.clone()
    };

    // SSH auth state under the config the UI will show
    // (pending candidate wins). Key-only suppresses the SSH
    // any-source warning; password detection revokes a manual
    // confirmation.
    let ssh_confirmation = effective_row.ssh_key_login.clone();
    let cfg_for_ssh_state = active_pending
        .as_ref()
        .unwrap_or(&effective_row.config)
        .clone();
    let (ssh_state, ssh_confirmation_stale) =
        resolve_ssh_auth_state(&ssh_confirmation, probe.as_ref(), &cfg_for_ssh_state);

    // Tier partition: real errors (red box + badge), standing
    // risk warnings (weak hint + acknowledgement), notices
    // (weak, no badge). Legacy stored last_error still merges
    // all three; partition it here, seed any warning segment
    // the live recompute cannot reproduce (SSH warning while
    // offline) as an unackable legacy entry, and rewrite the
    // stored copy to the error+notice tiers so the migration
    // happens once instead of on every read.
    let (stored_errors, legacy_warning_segments, stored_notices) =
        partition_firewall_segments(&effective_row.last_error);
    let (probe_errors, _probe_warnings, probe_notices) = partition_firewall_segments(
        probe.as_ref().map(|p| p.last_error.as_str()).unwrap_or(""),
    );
    let mut structured_warnings: Vec<FirewallWarning> = Vec::new();
    let mut unresolved_errors: Vec<String> = Vec::new();
    let mut warnings_computed = false;
    if let Ok(conn) = state.db.get() {
        revoke_confirmation_if_password_enabled(
            &conn,
            node_id,
            ssh_state,
            &ssh_confirmation,
        );
        if let Ok((mut plan, _, _, _, source_warnings)) = build_plan_from_config(
            &conn,
            node_id,
            &cfg_for_ssh_state,
            false,
            DEFAULT_CONFIRM_TIMEOUT_SECS,
            true,
            panel_port_of(&state.cfg.addr),
        ) {
            unresolved_errors = source_warnings;
            let ssh_ports: Vec<u16> =
                probe.as_ref().map(|p| p.ssh_ports.clone()).unwrap_or_default();
            plan.ssh_ports = ssh_ports.clone();
            // Preview script rebuilt with probed SSH ports so
            // it matches what the agent renders (FW-29).
            if probe.is_some() {
                if let Ok(script) = render_firewall_script(&plan) {
                    effective_preview = script;
                }
            }
            let mut computed =
                compute_structured_warnings(&conn, node_id, &plan, &ssh_ports, ssh_state);
            // Recompute old-agent degradation here too: a GET
            // must neither drop it from the snapshot nor keep
            // it after the agent upgraded.
            let (_refuse, degrade) =
                old_agent_firewall_gate(&conn, node_id, &state.cfg.version, &plan);
            if let Some(w) = degrade {
                computed.push(FirewallWarning::unackable("old_agent_degraded", w));
            }
            structured_warnings = merge_warning_snapshot(
                computed,
                &effective_row.last_warnings,
                probe.is_some(),
                true,
            );
            warnings_computed = true;
        } else {
            // Plan build failed: display the snapshot's
            // unackable/SSH-dependent entries rather than
            // pretending the warning set is empty.
            structured_warnings = merge_warning_snapshot(
                Vec::new(),
                &effective_row.last_warnings,
                probe.is_some(),
                false,
            );
        }
        // A definitive recompute (plan built, and SSH probed
        // or the kind is not SSH-dependent) is authoritative:
        // a legacy segment it does not reproduce is
        // fixed/superseded, not seeded.
        seed_legacy_warnings(
            &mut structured_warnings,
            &effective_row.last_error,
            ssh_state.is_key_only(),
            |kind| {
                warnings_computed
                    && (probe.is_some()
                        || !SSH_DEPENDENT_WARNING_KINDS.contains(&kind))
            },
        );
        structured_warnings.sort_by(|a, b| a.message.cmp(&b.message));
        // Snapshot only the confirmed config's warning set: a
        // pending candidate's warnings must not badge the node
        // before confirmation.
        let snapshot_stored = warnings_computed
            && active_pending.is_none()
            && effective_row.enabled
            && effective_row.confirmed
            && store_warning_snapshot_for_ssh_known(
                &conn,
                node_id,
                &structured_warnings,
                probe.is_some(),
            );
        // Strip legacy warning segments from last_error only
        // when the snapshot now holds them; with a pending
        // candidate (or no snapshot for any other reason) they
        // must survive in last_error so a pending rollback
        // does not make the warning disappear.
        let cleaned = cleaned_last_error_for_get(
            &effective_row.last_error,
            &legacy_warning_segments,
            snapshot_stored,
            ssh_state.is_key_only(),
        );
        if cleaned != effective_row.last_error {
            let _ = conn.execute(
                "UPDATE node_firewall SET last_error = ?1 WHERE node_id = ?2",
                params![cleaned, node_id],
            );
        }
    }
    if ssh_state.is_key_only() {
        if let Some(p) = probe.as_mut() {
            p.last_error = filter_ssh_any_source_warning_text(&p.last_error);
        }
    }
    let mut error_parts: Vec<String> = Vec::new();
    for part in [&probe_error]
        .into_iter()
        .chain(probe_errors.iter())
        .chain(stored_errors.iter())
        .chain(unresolved_errors.iter())
    {
        let part = part.trim();
        if !part.is_empty() && !error_parts.iter().any(|e| e == part) {
            error_parts.push(part.to_string());
        }
    }
    let merged_last_error = error_parts.join("；");
    let mut notices: Vec<String> = Vec::new();
    for notice in probe_notices.iter().chain(stored_notices.iter()) {
        if !notices.contains(notice) {
            notices.push(notice.clone());
        }
    }

    ok(json!({
        "nodeId": node_id,
        "online": online,
        "enabled": effective_row.enabled,
        "confirmed": effective_row.confirmed,
        "config": effective_row.config,
        "pendingConfig": active_pending,
        // Error tier only; warnings/notices are separate fields.
        "lastError": merged_last_error,
        "warnings": warnings_json(&structured_warnings, &effective_row.warning_acks),
        "notices": notices,
        "updatedTime": effective_row.updated_time,
        "managedPorts": managed_ports,
        "hasActiveForwards": has_active_forwards,
        "sourceNodes": source_nodes,
        "probe": probe,
        "role": role_info,
        "previewScript": effective_preview,
        "sshAuthState": ssh_state.as_str(),
        "sshKeyLoginConfirmedAt": if ssh_confirmation.confirmed {
            ssh_confirmation.confirmed_at
        } else {
            0
        },
        "sshKeyLoginConfirmationStale": ssh_confirmation_stale,
    }))
}

pub async fn node_firewall_preview(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    let Some(cfg_val) = req.get("config") else {
        return err_msg("缺少防火墙配置");
    };
    let cfg: FirewallConfig = match serde_json::from_value(cfg_val.clone()) {
        Ok(c) => c,
        Err(e) => return err_msg(format!("防火墙配置格式错误: {e}")),
    };
    if let Err(e) = validate_firewall_config(&cfg) {
        return err_msg(e.to_string());
    }
    // Preview can write: a password-login detection revokes
    // the stored manual SSH confirmation. Serialize with
    // apply/confirm/ack/GET under the per-node lock so a
    // stale preview probe cannot revoke a confirmation a
    // concurrent confirm just recorded (FW-12 same-class).
    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;
    let ssh_ports: Vec<u16> = req
        .get("sshPorts")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().and_then(|p| u16::try_from(p).ok()))
                .filter(|p| *p > 0)
                .collect()
        })
        .unwrap_or_default();

    let (mut plan, managed_ports, has_active_forwards, _source_nodes, source_warnings, ssh_confirmation, warning_acks) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        if !node_exists(&conn, node_id) {
            return err_msg("服务器不存在");
        }
        let row = load_firewall_row(&conn, node_id).unwrap_or(StoredFirewallRow {
            exists: false,
            enabled: false,
            confirmed: false,
            config: FirewallConfig::default(),
            pending_config: None,
            last_error: String::new(),
            updated_time: 0,
            ssh_key_login: SshKeyLoginConfirmation::default(),
            warning_acks: Vec::new(),
            last_warnings: Vec::new(),
        });
        let confirmation = row.ssh_key_login.clone();
        let warning_acks = row.warning_acks.clone();
        match build_plan_from_config(
            &conn,
            node_id,
            &cfg,
            true,
            DEFAULT_CONFIRM_TIMEOUT_SECS,
            false,
            panel_port_of(&state.cfg.addr),
        ) {
            Ok((plan, managed, forwards, nodes, warnings)) => {
                (plan, managed, forwards, nodes, warnings, confirmation, warning_acks)
            }
            Err(e) => return err_code(-2, format!("构建防火墙计划失败: {e}")),
        }
    };
    // Live probe decides the SSH auth state server-side (the
    // client's sshPorts are only a fallback for coverage when
    // the agent cannot be probed): key-only suppresses the
    // SSH any-source warning in preview exactly as in apply.
    let probe = probe_firewall_host(&state, node_id, Duration::from_secs(8)).await;
    let ssh_ports: Vec<u16> = match probe.as_ref() {
        Some(p) if !p.ssh_ports.is_empty() => p.ssh_ports.clone(),
        _ => ssh_ports,
    };
    let (ssh_state, ssh_confirmation_stale) =
        resolve_ssh_auth_state(&ssh_confirmation, probe.as_ref(), &cfg);
    if let Ok(conn) = state.db.get() {
        revoke_confirmation_if_password_enabled(&conn, node_id, ssh_state, &ssh_confirmation);
    }
    plan.ssh_ports = ssh_ports.clone();
    let script = match render_firewall_script(&plan) {
        Ok(s) => s,
        Err(e) => return err_msg(e.to_string()),
    };
    let uncovered_ssh = config_uncovered_ssh_ports(&plan.config, &ssh_ports);
    let ssh_covered = uncovered_ssh.is_empty();
    // Text warnings: functional unresolved-source failures
    // plus unacknowledged risk warnings (acknowledged ones
    // stop nagging in the toast; they remain in the
    // structured list with their ack state).
    let mut warnings = source_warnings;
    let mut structured_warnings: Vec<FirewallWarning> = Vec::new();
    if let Ok(conn) = state.db.get() {
        structured_warnings =
            compute_structured_warnings(&conn, node_id, &plan, &ssh_ports, ssh_state);
        let (refuse, degrade) =
            old_agent_firewall_gate(&conn, node_id, &state.cfg.version, &plan);
        if let Some(w) = refuse {
            warnings.push(w);
        } else if let Some(w) = degrade {
            structured_warnings.push(FirewallWarning::unackable("old_agent_degraded", w));
        }
    }
    for w in unacked_warning_messages(&structured_warnings, &warning_acks) {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    }
    if cfg.input_policy == "drop" && !ssh_ports.is_empty() && !ssh_covered {
        warnings.push(format!(
            "入站 drop 策略未放行全部 SSH 端口（检测到 {ssh_ports:?}，未覆盖 {uncovered_ssh:?}），应用将被 agent 安全拦截"
        ));
    }
    ok(json!({
        "script": script,
        "managedPorts": managed_ports,
        "hasActiveForwards": has_active_forwards,
        "sshCovered": ssh_covered,
        "warnings": warnings,
        "structuredWarnings": warnings_json(&structured_warnings, &warning_acks),
        "sshAuthState": ssh_state.as_str(),
        "sshKeyLoginConfirmationStale": ssh_confirmation_stale,
    }))
}

pub async fn node_firewall_apply(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    let Some(cfg_val) = req.get("config") else {
        return err_msg("缺少防火墙配置");
    };
    let cfg: FirewallConfig = match serde_json::from_value(cfg_val.clone()) {
        Ok(c) => c,
        Err(e) => return err_msg(format!("防火墙配置格式错误: {e}")),
    };
    if let Err(e) = validate_firewall_config(&cfg) {
        return err_msg(e.to_string());
    }
    if !state.ws.is_node_online(node_id).await {
        return err_msg("服务器离线，无法下发防火墙规则");
    }

    let timeout_secs = i64_field(
        &req,
        &["confirmTimeoutSecs"],
        DEFAULT_CONFIRM_TIMEOUT_SECS as i64,
    )
    .clamp(
        MIN_CONFIRM_TIMEOUT_SECS as i64,
        MAX_CONFIRM_TIMEOUT_SECS as i64,
    ) as u64;
    let allow_ssh_lockout = bool_field(&req, &["allowSshLockout"], false);
    // Enabling / updating an enabled firewall ALWAYS uses the rollback confirmation window.
    // Disabling the firewall applies immediately without risk of lockout.
    let require_confirm = cfg.enabled;

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    // SSH auth state under the config being applied, decided
    // from a live probe (never from client claims): key-only
    // filters the SSH any-source warning out of the apply
    // response and the persisted last_error — the agent
    // suppresses it itself when it detects key-only, but a
    // manual confirmation is panel-side knowledge the agent
    // does not have. Probe failure keeps warnings unsuppressed.
    let ssh_probe = probe_firewall_host(&state, node_id, Duration::from_secs(10)).await;
    let (ssh_state, ssh_confirmation_stale) = {
        let confirmation = state
            .db
            .get()
            .ok()
            .and_then(|conn| load_firewall_row(&conn, node_id).ok())
            .map(|r| r.ssh_key_login)
            .unwrap_or_default();
        let resolved = resolve_ssh_auth_state(&confirmation, ssh_probe.as_ref(), &cfg);
        if let Ok(conn) = state.db.get() {
            revoke_confirmation_if_password_enabled(&conn, node_id, resolved.0, &confirmation);
        }
        resolved
    };
    let ssh_key_only = ssh_state.is_key_only();

    let (plan, script, source_warnings, structured_warnings, warning_acks) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        if !node_exists(&conn, node_id) {
            return err_msg("服务器不存在");
        }
        let (mut plan, _, _, _, source_warnings) = match build_plan_from_config(
            &conn,
            node_id,
            &cfg,
            require_confirm,
            timeout_secs,
            allow_ssh_lockout,
            panel_port_of(&state.cfg.addr),
        ) {
            Ok(v) => v,
            Err(e) => return err_code(-2, format!("构建防火墙计划失败: {e}")),
        };
        if let Some(p) = &ssh_probe {
            plan.ssh_ports = p.ssh_ports.clone();
        }
        // Old-agent gate before dispatch: a restricted temporary
        // opening must never reach an agent that would widen it.
        let (refuse, degrade) =
            old_agent_firewall_gate(&conn, node_id, &state.cfg.version, &plan);
        if let Some(reason) = refuse {
            return err_msg(reason);
        }
        let source_warnings = if ssh_key_only {
            filter_ssh_any_source_warnings(source_warnings)
        } else {
            source_warnings
        };
        let row = load_firewall_row(&conn, node_id).ok();
        let warning_acks = row
            .as_ref()
            .map(|r| r.warning_acks.clone())
            .unwrap_or_default();
        let ssh_ports: Vec<u16> = ssh_probe
            .as_ref()
            .map(|p| p.ssh_ports.clone())
            .unwrap_or_default();
        let mut structured_warnings =
            compute_structured_warnings(&conn, node_id, &plan, &ssh_ports, ssh_state);
        if let Some(w) = degrade {
            structured_warnings.push(FirewallWarning::unackable("old_agent_degraded", w));
        }
        if cfg.enabled {
            // Retain SSH-dependent snapshot entries when the
            // probe failed; old-agent degradation was just
            // recomputed definitively above.
            let snapshot = row
                .as_ref()
                .map(|r| r.last_warnings.clone())
                .unwrap_or_default();
            structured_warnings = merge_warning_snapshot(
                structured_warnings,
                &snapshot,
                ssh_probe.is_some(),
                true,
            );
        }
        let script = match render_firewall_script(&plan) {
            Ok(s) => s,
            Err(e) => return err_msg(e.to_string()),
        };
        (plan, script, source_warnings, structured_warnings, warning_acks)
    };

    let payload = match serde_json::to_value(&plan) {
        Ok(v) => v,
        Err(e) => return err_code(-2, e.to_string()),
    };

    let pre_now = Utc::now().timestamp_millis();
    let cfg_json = serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into());
    // Snapshot the pending candidate the agent currently
    // holds, before the pre-dispatch write below overwrites
    // it with the new candidate: an explicit agent rejection
    // never replaces the agent's pending candidate (every
    // apply_plan failure returns before the pending slot is
    // taken/replaced), so the rejection write-back restores
    // this snapshot instead of clearing pending state the
    // agent still holds (R-12). `None` = snapshot unreadable
    // (DB error): the write-back then touches neither
    // pending nor acks rather than guessing. A missing row
    // is a readable "no previous candidate".
    let previous_pending: Option<(String, i64)> = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT COALESCE(pending_config_json, ''), COALESCE(pending_expires_at, 0) FROM node_firewall WHERE node_id = ?1",
                params![node_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .ok()
        })
        .map(|row| row.unwrap_or_default());
    // Persist pending_config_json BEFORE dispatching FirewallApply when confirmation
    // is required: if enabling table inet flyx_fw transiently drops the pre-existing
    // agent WebSocket (e.g. cold nf_conntrack on first load), the panel DB still
    // remembers the candidate config once the agent reconnects and the user confirms.
    if require_confirm {
        let pre_expires_at = pre_now + (timeout_secs as i64) * 1000 + 15_000;
        if let Ok(conn) = state.db.get() {
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, 0, 0, '{}', ?2, ?3, '', '', ?4)
                 ON CONFLICT(node_id) DO UPDATE SET
                    pending_config_json = excluded.pending_config_json,
                    pending_expires_at = excluded.pending_expires_at,
                    updated_time = excluded.updated_time",
                params![node_id, cfg_json, pre_expires_at, pre_now],
            );
        }
    }

    let apply_res: FirewallApplyResult = match state
        .ws
        .send_command(node_id, "FirewallApply", payload, Duration::from_secs(30))
        .await
    {
        Ok(resp) => {
            if !resp.success {
                if let Ok(conn) = state.db.get() {
                    // No warning snapshot is stored on this
                    // failure: retain legacy warning segments
                    // instead of replacing last_error wholesale.
                    let existing = load_firewall_row(&conn, node_id)
                        .map(|r| r.last_error)
                        .unwrap_or_default();
                    let failure = retain_legacy_warning_segments(
                        &resp.message,
                        &existing,
                        ssh_key_only,
                    );
                    // The agent explicitly rejected the new
                    // candidate, so it still holds whatever
                    // pending candidate it had before dispatch
                    // (see `apply_rejected_to_row`): restore
                    // that pending state instead of clearing
                    // it — clearing diverged panel/agent
                    // pending and stranded the live
                    // candidate's warning acks past its
                    // auto-rollback (R-12).
                    apply_rejected_to_row(
                        &conn,
                        node_id,
                        previous_pending.as_ref(),
                        &cap_last_error(&failure),
                        Utc::now().timestamp_millis(),
                    );
                }
                return err_msg(resp.message);
            }
            resp.data
                .and_then(|d| serde_json::from_value(d).ok())
                .unwrap_or(FirewallApplyResult {
                    applied: true,
                    pending_confirm: require_confirm,
                    confirm_token: None,
                    rollback_at_ms: None,
                    rollback_in_secs: None,
                    warning: None,
                })
        }
        Err(e) => {
            // If enabling the firewall transiently dropped a pre-existing WS
            // (e.g. cold nf_conntrack on first load), wait for the agent to
            // reconnect on a fresh tracked WS and query FirewallStatus to
            // recover the live confirmation token seamlessly.
            let mut recovered: Option<FirewallApplyResult> = None;
            if require_confirm
                && is_ws_interrupt_error(&e)
                && wait_for_node_online(&state, node_id, Duration::from_secs(WS_RECONNECT_WAIT_SECS)).await
            {
                if let Ok(st_resp) = state
                    .ws
                    .send_command(node_id, "FirewallStatus", json!({}), Duration::from_secs(10))
                    .await
                {
                    if st_resp.success {
                        if let Some(probe) = st_resp
                            .data
                            .and_then(|d| serde_json::from_value::<FirewallHostProbe>(d).ok())
                        {
                            // Only recover the token if the agent's pending
                            // candidate is the config we just dispatched;
                            // a stale pending change from an earlier apply
                            // must not be confirmed under this config.
                            if probe.pending_confirm
                                && probe.confirm_token.is_some()
                                && probe
                                    .active_config
                                    .as_ref()
                                    .is_some_and(|active| {
                                        firewall_configs_match(active, &cfg)
                                    })
                            {
                                // Prefer the agent's relative
                                // remaining seconds (FW-13);
                                // only older agents force the
                                // panel-clock subtraction.
                                let rollback_in = probe.rollback_in_secs.or_else(|| {
                                    let now_ms = Utc::now().timestamp_millis();
                                    probe.rollback_at_ms.map(|at| {
                                        flyx_common::firewall::rollback_in_secs_from(at, now_ms)
                                    })
                                });
                                recovered = Some(FirewallApplyResult {
                                    applied: true,
                                    pending_confirm: true,
                                    confirm_token: probe.confirm_token,
                                    rollback_at_ms: probe.rollback_at_ms,
                                    rollback_in_secs: rollback_in,
                                    warning: None,
                                });
                            }
                        }
                    }
                }
            }
            match recovered {
                Some(res) => res,
                None => {
                    // Transport failure must not erase the previous
                    // last_error (the pre-dispatch insert used to
                    // clear it, leaving a clean-looking state while
                    // the candidate may or may not be live). Record
                    // the failure merged with preserved notices;
                    // pending_config stays for reconcile.
                    if let Ok(conn) = state.db.get() {
                        let existing = load_firewall_row(&conn, node_id)
                            .map(|r| r.last_error)
                            .unwrap_or_default();
                        let failure = format!(
                            "手动应用防火墙失败（传输中断）: {e}；新规则是否已在节点临时生效未知，请刷新检测核对，旧已确认规则在确认前仍为回滚目标"
                        );
                        let merged = retain_legacy_warning_segments(
                            &merge_preserved_notices(failure, &existing),
                            &existing,
                            ssh_key_only,
                        );
                        let _ = conn.execute(
                            "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_error, updated_time)
                             VALUES (?1, 0, 0, '{}', '', 0, ?2, ?3)
                             ON CONFLICT(node_id) DO UPDATE SET
                                last_error = excluded.last_error,
                                updated_time = excluded.updated_time",
                            params![
                                node_id,
                                cap_last_error(&merged),
                                Utc::now().timestamp_millis()
                            ],
                        );
                    }
                    return err_msg(format!("下发防火墙规则失败: {e}"));
                }
            }
        }
    };

    let now = Utc::now().timestamp_millis();
    let hash = sha256_hex(script.as_bytes());
    // Tier partition on apply: functional failures (agent +
    // panel unresolved sources, conntrack cleanup) and notices
    // go to last_error; standing risk warnings are structured
    // (acknowledged ones stop nagging in the response toast).
    let apply_warning_full = merge_warning_text(apply_res.warning.clone(), &source_warnings);
    let apply_warning_full = if ssh_key_only {
        filter_ssh_any_source_warning_text(&apply_warning_full)
    } else {
        apply_warning_full
    };
    let (apply_errors, _apply_risk, apply_notices) =
        partition_firewall_segments(&apply_warning_full);
    let mut response_warnings: Vec<String> = apply_errors
        .iter()
        .chain(apply_notices.iter())
        .cloned()
        .collect();
    for w in unacked_warning_messages(&structured_warnings, &warning_acks) {
        if !response_warnings.contains(&w) {
            response_warnings.push(w);
        }
    }
    let apply_warning = error_tier_text(&apply_warning_full);
    if let Ok(conn) = state.db.get() {
        let existing_last_error = load_firewall_row(&conn, node_id)
            .map(|r| r.last_error)
            .unwrap_or_default();
        // Entering pending stores no warning snapshot (the
        // candidate's warnings must not badge before confirm),
        // so legacy segments of the confirmed config are
        // retained in last_error — replacing it wholesale made
        // the warning vanish after a pending rollback. The
        // immediate-apply branch below strips them only once
        // the seeded snapshot is actually stored.
        let apply_warning_retained = cap_last_error(&retain_legacy_warning_segments(
            &apply_warning,
            &existing_last_error,
            ssh_key_only,
        ));
        if apply_res.pending_confirm {
            // Store a panel-clock deadline derived from the agent's
            // relative rollback_in_secs, never the agent wall-clock
            // timestamp, so clock skew cannot expire a live pending
            // candidate early.
            let expires_at = now
                + apply_res
                    .rollback_in_secs
                    .map(|s| (s as i64) * 1000)
                    .unwrap_or((timeout_secs as i64) * 1000);
            // Keep confirmed config_json intact until user explicitly confirms!
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, 0, 0, '{}', ?2, ?3, '', ?5, ?4)
                 ON CONFLICT(node_id) DO UPDATE SET
                    pending_config_json = excluded.pending_config_json,
                    pending_expires_at = excluded.pending_expires_at,
                    last_error = excluded.last_error,
                    updated_time = excluded.updated_time",
                params![node_id, cfg_json, expires_at, now, apply_warning_retained],
            );
        } else {
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, ?2, 1, ?3, '', 0, ?4, ?6, ?5)
                 ON CONFLICT(node_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    confirmed = 1,
                    config_json = excluded.config_json,
                    pending_config_json = '',
                    pending_expires_at = 0,
                    last_applied_hash = excluded.last_applied_hash,
                    last_error = excluded.last_error,
                    updated_time = excluded.updated_time",
                params![
                    node_id,
                    if cfg.enabled { 1 } else { 0 },
                    cfg_json,
                    hash,
                    now,
                    apply_warning_retained
                ],
            );
        }
        if !apply_res.pending_confirm {
            // Immediate apply (disable): snapshot reflects the
            // now-confirmed config (empty when disabled), with
            // legacy segments seeded where the recompute
            // cannot definitively supersede them. Only once
            // that snapshot is actually stored may the legacy
            // segments be stripped from last_error.
            let mut snapshot_warnings = structured_warnings.clone();
            if cfg.enabled {
                seed_legacy_warnings(
                    &mut snapshot_warnings,
                    &existing_last_error,
                    ssh_key_only,
                    |kind| {
                        ssh_probe.is_some()
                            || !SSH_DEPENDENT_WARNING_KINDS.contains(&kind)
                    },
                );
            }
            if store_warning_snapshot(&conn, node_id, &snapshot_warnings) {
                let _ = conn.execute(
                    "UPDATE node_firewall SET last_error = ?1 WHERE node_id = ?2",
                    params![
                        cap_last_error(&apply_warning),
                        node_id
                    ],
                );
            }
        }
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.firewall_apply",
            "",
            &format!(
                "node_id={node_id} enabled={} pending_confirm={} rules={} local_forwards={}",
                cfg.enabled,
                apply_res.pending_confirm,
                cfg.rules.len(),
                cfg.local_forwards.len()
            ),
        );
    }

    ok(json!({
        "apply": apply_res,
        "script": script,
        "warnings": response_warnings,
        "structuredWarnings": warnings_json(&structured_warnings, &warning_acks),
        "sshAuthState": ssh_state.as_str(),
        // FW-27: the apply response used to drop this, so a
        // manual SSH confirmation invalidated by the applied
        // config kept looking valid in the modal until the
        // next GET.
        "sshKeyLoginConfirmationStale": ssh_confirmation_stale,
    }))
}

pub async fn node_firewall_confirm(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    let token = str_field(&req, &["token", "confirmToken"]);
    if node_id <= 0 || token.is_empty() {
        return err_msg("缺少服务器 ID 或确认令牌");
    }
    if !state.ws.is_node_online(node_id).await {
        return err_msg("服务器离线，无法确认防火墙变更（超时后节点将自动回滚）");
    }

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    // FirewallConfirm is token-scoped and idempotent: if the agent's pre-existing
    // WS was replaced right as confirm was sent ("等待节点响应被中断"), wait briefly
    // for the fresh WS session and retry once (or reconcile via FirewallStatus if
    // the first attempt already committed on the agent before disconnect).
    let mut agent_confirmed_cfg: Option<FirewallConfig> = None;
    let first_attempt = state
        .ws
        .send_command(
            node_id,
            "FirewallConfirm",
            json!({ "token": token }),
            Duration::from_secs(15),
        )
        .await;
    match first_attempt {
        Ok(r) if r.success => {
            agent_confirmed_cfg = r
                .data
                .as_ref()
                .and_then(|d| d.get("config"))
                .and_then(|v| serde_json::from_value::<FirewallConfig>(v.clone()).ok());
        }
        Ok(r) => return err_msg(r.message),
        Err(e) if is_ws_interrupt_error(&e) => {
            if !wait_for_node_online(&state, node_id, Duration::from_secs(WS_RECONNECT_WAIT_SECS))
                .await
            {
                return err_msg(format!("确认防火墙变更失败: {e}"));
            }
            match state
                .ws
                .send_command(
                    node_id,
                    "FirewallConfirm",
                    json!({ "token": token }),
                    Duration::from_secs(15),
                )
                .await
            {
                Ok(r) if r.success => {
                    agent_confirmed_cfg = r
                        .data
                        .as_ref()
                        .and_then(|d| d.get("config"))
                        .and_then(|v| serde_json::from_value::<FirewallConfig>(v.clone()).ok());
                }
                Ok(r) => {
                    // If the first attempt actually committed right before the old WS
                    // closed, the retry reports "没有待确认". Check FirewallStatus to
                    // verify whether the agent is already confirmed and active.
                    let mut already_confirmed = false;
                    if r.message.contains("没有待确认") {
                        if let Ok(st) = state
                            .ws
                            .send_command(
                                node_id,
                                "FirewallStatus",
                                json!({}),
                                Duration::from_secs(10),
                            )
                            .await
                        {
                            if st.success {
                                if let Some(probe) = st.data.and_then(|d| {
                                    serde_json::from_value::<FirewallHostProbe>(d).ok()
                                }) {
                                    if probe.confirmed && probe.table_active && !probe.pending_confirm
                                    {
                                        already_confirmed = true;
                                        agent_confirmed_cfg = probe.active_config;
                                    }
                                }
                            }
                        }
                    }
                    if !already_confirmed {
                        return err_msg(r.message);
                    }
                }
                Err(e2) => return err_msg(format!("确认防火墙变更失败: {e2}")),
            }
        }
        Err(e) => return err_msg(format!("确认防火墙变更失败: {e}")),
    }

    // Probe SSH ports/auth before computing the confirmed
    // warning snapshot (FW-41): computing with no SSH ports
    // and Unknown auth cannot reproduce the candidate's SSH
    // warnings, so storing that snapshot pruned
    // acknowledgements made during the pending window and
    // copied the pre-confirm snapshot's (possibly fixed)
    // SSH warnings forward. Probe failure keeps the old
    // retain behavior, with SSH acks exempt from pruning.
    let confirm_probe =
        probe_firewall_host(&state, node_id, Duration::from_secs(8)).await;

    let now = Utc::now().timestamp_millis();
    let mut adopted_agent_outer = false;
    let mut confirm_warnings_outer: Vec<String> = Vec::new();
    let mut confirm_structured_outer: Vec<FirewallWarning> = Vec::new();
    let mut confirm_acks_outer: Vec<WarningAck> = Vec::new();
    if let Ok(conn) = state.db.get() {
        // Read pending_config_json directly without applying panel wall-clock
        // expiry: the agent already validated the token and confirmed the plan,
        // so >5s clock skew or late RPC arrival must not discard it. Fall back
        // to the agent's returned confirmed config when pending_config_json was
        // absent (e.g. FirewallApply response dropped mid-flight), and always
        // UPSERT so a missing node_firewall row is never silently left uncreated.
        let pending_raw: Option<String> = conn
            .query_row(
                "SELECT pending_config_json FROM node_firewall WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let pending_cfg: Option<FirewallConfig> = pending_raw
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "{}")
            .and_then(|s| serde_json::from_str::<FirewallConfig>(s).ok())
            .filter(|c| c.enabled);
        let agent_confirmed_cfg = agent_confirmed_cfg.filter(|c| c.enabled);
        // Divergence: the agent confirmed a different (newer)
        // config than the panel candidate (e.g. a confirm retry
        // reconciled against a change already confirmed on the
        // agent). Adopt the agent's confirmed config as the
        // panel's confirmed config — leaving the old panel config
        // in place would let background sync push it back over
        // the agent's newer confirmed rules.
        let adopted_agent = matches!(
            (&pending_cfg, &agent_confirmed_cfg),
            (Some(pending), Some(agent_cfg)) if !firewall_configs_match(pending, agent_cfg)
        );
        adopted_agent_outer = adopted_agent;
        // Last-resort fallback: the live probe taken after confirm.
        let probed_cfg = confirm_probe
            .as_ref()
            .and_then(|p| p.active_config.clone())
            .filter(|c| c.enabled);
        let effective_cfg: Option<FirewallConfig> = if adopted_agent {
            agent_confirmed_cfg.map(|c| strip_resolved_sources(&c))
        } else {
            pending_cfg
                .or_else(|| agent_confirmed_cfg.map(|c| strip_resolved_sources(&c)))
                .or_else(|| probed_cfg.map(|c| strip_resolved_sources(&c)))
        };
        if let Some(confirmed_cfg) = effective_cfg {
            let confirmed_json =
                serde_json::to_string(&confirmed_cfg).unwrap_or_else(|_| "{}".into());
            // A referenced-source-changed notice left on the
            // pending candidate must survive the confirm (and
            // the background re-sync it spawns) instead of being
            // cleared before anyone saw it.
            let existing_row = load_firewall_row_without_expiry(&conn, node_id).ok();
            let existing_last_error = existing_row
                .as_ref()
                .map(|r| r.last_error.clone())
                .unwrap_or_default();
            confirm_acks_outer = existing_row
                .as_ref()
                .map(|r| r.warning_acks.clone())
                .unwrap_or_default();
            let snapshot_before = existing_row
                .as_ref()
                .map(|r| r.last_warnings.clone())
                .unwrap_or_default();
            // SSH state under the confirmed config from the
            // post-confirm probe (FW-41); a password
            // detection revokes a manual confirmation here
            // too, like every other probed path.
            let ssh_confirmation = existing_row
                .as_ref()
                .map(|r| r.ssh_key_login.clone())
                .unwrap_or_default();
            let (confirm_ssh_state, _) = resolve_ssh_auth_state(
                &ssh_confirmation,
                confirm_probe.as_ref(),
                &confirmed_cfg,
            );
            revoke_confirmation_if_password_enabled(
                &conn,
                node_id,
                confirm_ssh_state,
                &ssh_confirmation,
            );
            let confirm_ssh_key_only = confirm_ssh_state.is_key_only();
            let mut confirm_warnings_computed = false;
            let (hash, confirm_warning) =
                match build_plan_from_config(&conn, node_id, &confirmed_cfg, false, 60, false, panel_port_of(&state.cfg.addr)) {
                    Ok((mut plan, _, _, _, source_warnings)) => {
                        if let Some(p) = &confirm_probe {
                            plan.ssh_ports = p.ssh_ports.clone();
                        }
                        let hash = flyx_common::firewall::render_firewall_script(&plan)
                            .map(|script| sha256_hex(script.as_bytes()))
                            .unwrap_or_default();
                        // Structured risk warnings under the
                        // confirmed config, with the probed SSH
                        // ports/auth (FW-41): an acknowledgement
                        // made against the pending candidate
                        // binds the same fingerprint computed
                        // here, so it survives the snapshot
                        // store's ack pruning, and SSH warnings
                        // the new config fixed are not copied
                        // from the pre-confirm snapshot. Only a
                        // failed probe retains the snapshot's
                        // SSH-dependent entries (and exempts
                        // their acks from pruning below).
                        // Old-agent degradation is recomputed
                        // definitively either way.
                        let ssh_ports: Vec<u16> = confirm_probe
                            .as_ref()
                            .map(|p| p.ssh_ports.clone())
                            .unwrap_or_default();
                        let mut computed = compute_structured_warnings(
                            &conn,
                            node_id,
                            &plan,
                            &ssh_ports,
                            confirm_ssh_state,
                        );
                        let (_refuse, degrade) = old_agent_firewall_gate(
                            &conn,
                            node_id,
                            &state.cfg.version,
                            &plan,
                        );
                        if let Some(w) = degrade {
                            computed.push(FirewallWarning::unackable(
                                "old_agent_degraded",
                                w,
                            ));
                        }
                        confirm_structured_outer = merge_warning_snapshot(
                            computed,
                            &snapshot_before,
                            confirm_probe.is_some(),
                            true,
                        );
                        // Seed legacy segments this recompute
                        // cannot definitively supersede
                        // (SSH-dependent kinds when the probe
                        // failed) into the snapshot, so storing
                        // it below is what allows stripping
                        // them from last_error.
                        seed_legacy_warnings(
                            &mut confirm_structured_outer,
                            &existing_last_error,
                            confirm_ssh_key_only,
                            |kind| {
                                confirm_probe.is_some()
                                    || !SSH_DEPENDENT_WARNING_KINDS.contains(&kind)
                            },
                        );
                        // Includes the partial-reference case,
                        // not just fully-empty sources.
                        let mut notes = source_warnings;
                        if adopted_agent {
                            notes.insert(
                                0,
                                "agent 已确认的防火墙配置与面板待确认候选不一致，已采纳 agent 配置为面板已确认配置"
                                    .to_string(),
                            );
                        }
                        confirm_warnings_computed = true;
                        confirm_warnings_outer = notes.clone();
                        for w in
                            unacked_warning_messages(&confirm_structured_outer, &confirm_acks_outer)
                        {
                            if !confirm_warnings_outer.contains(&w) {
                                confirm_warnings_outer.push(w);
                            }
                        }
                        (
                            hash,
                            error_tier_text(&merge_preserved_notices(
                                notes.join("；"),
                                &existing_last_error,
                            )),
                        )
                    }
                    Err(_) => (
                        String::new(),
                        error_tier_text(&merge_preserved_notices(
                            String::new(),
                            &existing_last_error,
                        )),
                    ),
                };
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time)
                 VALUES (?1, ?2, 1, ?3, '', 0, ?4, ?6, ?5)
                 ON CONFLICT(node_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    confirmed = 1,
                    config_json = excluded.config_json,
                    pending_config_json = '',
                    pending_expires_at = 0,
                    last_applied_hash = excluded.last_applied_hash,
                    last_error = excluded.last_error,
                    updated_time = excluded.updated_time",
                params![
                    node_id,
                    if confirmed_cfg.enabled { 1 } else { 0 },
                    confirmed_json,
                    hash,
                    now,
                    // Retain legacy segments in the upsert:
                    // on a plan-build failure no snapshot is
                    // stored, and on success they may be
                    // stripped only once the seeded snapshot
                    // below is actually stored.
                    cap_last_error(&retain_legacy_warning_segments(
                        &confirm_warning,
                        &existing_last_error,
                        confirm_ssh_key_only,
                    )),
                ],
            );
            // Only a successful recompute may overwrite the
            // snapshot: a plan-build failure must not clear
            // standing warnings (old-agent degradation,
            // SSH-dependent entries) from the badge. An
            // unprobed store preserves SSH-dependent acks
            // (FW-41).
            if confirm_warnings_computed
                && store_warning_snapshot_for_ssh_known(
                    &conn,
                    node_id,
                    &confirm_structured_outer,
                    confirm_probe.is_some(),
                )
            {
                let _ = conn.execute(
                    "UPDATE node_firewall SET last_error = ?1 WHERE node_id = ?2",
                    params![
                        cap_last_error(&confirm_warning),
                        node_id
                    ],
                );
            }
        } else {
            // The agent said the token was confirmed, but neither
            // the panel's pending JSON nor the agent response/probe
            // gave us an enabled config. Writing a `{}` row here
            // would deserialize to a disabled config and let the
            // next background sync delete the live firewall while
            // the panel claims it is confirmed. Fail loudly and
            // leave the row/pending state untouched for a refresh.
            return err_msg(
                "Agent 已确认变更，但无法确定已确认的防火墙配置（面板待确认配置缺失且 Agent 未返回配置）；请刷新防火墙状态核对",
            );
        }
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.firewall_confirm",
            "",
            &format!("node_id={node_id}"),
        );
    }

    // Immediately re-sync under the confirmed config: referenced
    // node IPs / managed ports may have changed during the
    // pending window (referencing re-sync only notes pending
    // rows), and the confirmed table should pick them up now.
    spawn_sync_node_firewall_if_confirmed(state.clone(), node_id);
    ok(json!({
        "confirmed": true,
        "adoptedAgentConfig": adopted_agent_outer,
        "warnings": confirm_warnings_outer,
        "structuredWarnings": warnings_json(&confirm_structured_outer, &confirm_acks_outer),
    }))
}

/// Panel-row write-back after the agent explicitly rejects
/// a FirewallApply (R-12). Every agent-side apply failure —
/// plan validation, SSH lockout guard, SSH port-set pause,
/// script render, nft preflight, disable/background
/// persist-or-kernel failure, interactive kernel failure —
/// returns before the agent's pending slot is taken or
/// replaced, so the agent still holds exactly the candidate
/// it held before dispatch, with its rollback timer still
/// running; the rejected candidate never became pending.
/// The panel pre-dispatch write has already overwritten
/// `pending_config_json` with the rejected candidate, so:
///
/// - a previous candidate existed: restore it (config +
///   expiry) and keep its warning acks — they belong to the
///   still-live candidate, and its expiry / manual rollback
///   / GET reconcile will prune them when it actually rolls
///   back. Clearing pending here (the old behavior) left
///   panel/agent pending diverged and, because the expiry
///   and GET prune paths key off a non-empty panel pending,
///   stranded a never-confirmed candidate's acks past its
///   auto-rollback to silently revive on re-apply.
/// - no previous candidate: the rejected candidate is the
///   only pending state there is, so clear it and prune
///   acks exactly like a pending rollback — the config
///   never went live, so re-applying it must prompt again.
/// - snapshot unreadable (`None`): touch neither pending
///   nor acks; only record the failure.
///
/// This differs from the transport-failure path, which
/// keeps the pre-dispatched candidate: there the new
/// candidate may genuinely be live on the agent.
fn apply_rejected_to_row(
    conn: &Connection,
    node_id: i64,
    previous_pending: Option<&(String, i64)>,
    failure: &str,
    now: i64,
) {
    match previous_pending {
        Some((pending_json, pending_expires_at)) if !pending_json.trim().is_empty() => {
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_error, updated_time)
                 VALUES (?1, 0, 0, '{}', ?2, ?3, ?4, ?5)
                 ON CONFLICT(node_id) DO UPDATE SET
                    pending_config_json = excluded.pending_config_json,
                    pending_expires_at = excluded.pending_expires_at,
                    last_error = excluded.last_error",
                params![node_id, pending_json, pending_expires_at, failure, now],
            );
        }
        Some(_) => {
            let row = load_firewall_row(conn, node_id).ok();
            let acks = row.as_ref().map_or_else(Vec::new, |r| {
                pruned_acks_after_pending_rollback(
                    r.confirmed,
                    &r.warning_acks,
                    &r.last_warnings,
                )
            });
            let acks_json = serde_json::to_string(&acks).unwrap_or_else(|_| "[]".into());
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_error, updated_time, warning_acks_json)
                 VALUES (?1, 0, 0, '{}', '', 0, ?2, ?3, ?4)
                 ON CONFLICT(node_id) DO UPDATE SET
                    pending_config_json = '',
                    pending_expires_at = 0,
                    last_error = excluded.last_error,
                    warning_acks_json = excluded.warning_acks_json",
                params![node_id, failure, now, acks_json],
            );
        }
        None => {
            let _ = conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_error, updated_time)
                 VALUES (?1, 0, 0, '{}', '', 0, ?2, ?3)
                 ON CONFLICT(node_id) DO UPDATE SET
                    last_error = excluded.last_error",
                params![node_id, failure, now],
            );
        }
    }
}

/// Panel-row write-back after a successful agent rollback:
/// clear the pending candidate and prune warning
/// acknowledgements made against it (FW-45, R-12). The
/// candidate never went live, so re-applying the same
/// dangerous config later must prompt again instead of
/// silently reviving the ack: a never-confirmed candidate
/// (first enable) loses every ack, while a previously
/// confirmed config keeps only the acks bound to its
/// stored warning snapshot.
fn apply_rollback_to_row(conn: &Connection, node_id: i64, now: i64) {
    let row = load_firewall_row(conn, node_id).ok();
    let acks = row.as_ref().map_or_else(Vec::new, |r| {
        pruned_acks_after_pending_rollback(r.confirmed, &r.warning_acks, &r.last_warnings)
    });
    let acks_json = serde_json::to_string(&acks).unwrap_or_else(|_| "[]".into());
    let _ = conn.execute(
        "UPDATE node_firewall SET pending_config_json = '', pending_expires_at = 0, warning_acks_json = ?3, last_error = '', updated_time = ?1 WHERE node_id = ?2",
        params![now, node_id, acks_json],
    );
}

pub async fn node_firewall_rollback(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    let token = str_field(&req, &["token", "confirmToken"]);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    if !state.ws.is_node_online(node_id).await {
        return err_msg("服务器离线，节点超时后将自动回滚");
    }

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    let payload = if token.is_empty() {
        json!({})
    } else {
        json!({ "token": token })
    };
    let resp = match state
        .ws
        .send_command(node_id, "FirewallRollback", payload, Duration::from_secs(15))
        .await
    {
        Ok(r) => r,
        Err(e) => return err_msg(format!("回滚防火墙失败: {e}")),
    };
    if !resp.success {
        return err_msg(resp.message);
    }
    let rolled_back = resp
        .data
        .as_ref()
        .and_then(|d| d.get("rolledBack"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !rolled_back {
        // Agent had no pending candidate (already confirmed or
        // already rolled back). Do not clear panel pending state
        // or claim success — the agent may be running a newer
        // confirmed config that the panel has not recorded yet.
        return err_msg(
            "Agent 当前没有待确认的防火墙变更（可能已确认或已回滚）；未清除面板状态，请刷新防火墙页核对",
        );
    }

    if let Ok(conn) = state.db.get() {
        apply_rollback_to_row(&conn, node_id, Utc::now().timestamp_millis());
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.firewall_rollback",
            "",
            &format!("node_id={node_id}"),
        );
    }
    // Source-node IP changes skipped during the pending window
    // must be applied to the restored confirmed config now.
    spawn_sync_node_firewall_if_confirmed(state.clone(), node_id);

    ok(resp.data.unwrap_or_else(|| json!({ "rolledBack": true })))
}

pub async fn node_firewall_takeover(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    let target = str_field(&req, &["target"]).to_ascii_lowercase();
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    if !matches!(target.as_str(), "ufw" | "firewalld") {
        return err_msg("仅支持接管 ufw 或 firewalld");
    }
    if !state.ws.is_node_online(node_id).await {
        return err_msg("服务器离线，无法执行外部防火墙接管");
    }

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    let resp = match state
        .ws
        .send_command(
            node_id,
            "FirewallTakeoverExternal",
            json!({ "target": target }),
            Duration::from_secs(45),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return err_msg(format!("接管外部防火墙失败: {e}")),
    };
    if !resp.success {
        return err_msg(resp.message);
    }

    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "node.firewall_takeover",
            "",
            &format!("node_id={node_id} target={target}"),
        );
    }

    ok(json!({
        "message": resp.message,
        "probe": resp.data,
    }))
}

/// Refresh the stored warning snapshot after an SSH auth
/// state change made through the key-login confirmation
/// endpoint (FW-45): setting the confirmation suppresses
/// `ssh_any_source`, clearing it (or a password detection
/// revoking it) brings the warning back — without a
/// snapshot refresh the node-list badge kept the pre-change
/// state until the next GET/background sync. Only the
/// confirmed config's snapshot is stored (never a pending
/// candidate's), and only when the config the operator is
/// looking at is that confirmed config; otherwise the
/// next GET/background sync recomputes authoritatively.
/// Returns the refreshed warning set when stored.
fn refresh_warning_snapshot_after_ssh_state_change(
    conn: &Connection,
    node_id: i64,
    panel_version: &str,
    panel_port: u16,
    row: &StoredFirewallRow,
    cfg: &FirewallConfig,
    probe: Option<&FirewallHostProbe>,
    ssh_state: SshAuthState,
) -> Option<Vec<FirewallWarning>> {
    if !row.enabled || !row.confirmed || row.pending_config.is_some() {
        return None;
    }
    if !firewall_configs_match(cfg, &row.config) {
        return None;
    }
    let (mut plan, _, _, _, _) = build_plan_from_config(
        conn,
        node_id,
        &row.config,
        false,
        DEFAULT_CONFIRM_TIMEOUT_SECS,
        true,
        panel_port,
    )
    .ok()?;
    // Without a live probe (offline clear of a manual key-only
    // confirmation), use the stored confirmed SSH port set so
    // the recomputed snapshot can bring the SSH warning back.
    let ssh_ports: Vec<u16> = probe
        .map(|p| p.ssh_ports.clone())
        .filter(|ports| !ports.is_empty())
        .unwrap_or_else(|| row.ssh_key_login.ports.clone());
    plan.ssh_ports = ssh_ports.clone();
    let mut computed =
        compute_structured_warnings(conn, node_id, &plan, &ssh_ports, ssh_state);
    let (_refuse, degrade) = old_agent_firewall_gate(conn, node_id, panel_version, &plan);
    if let Some(w) = degrade {
        computed.push(FirewallWarning::unackable("old_agent_degraded", w));
    }
    let mut warnings =
        merge_warning_snapshot(computed, &row.last_warnings, probe.is_some(), true);
    seed_legacy_warnings(
        &mut warnings,
        &row.last_error,
        ssh_state.is_key_only(),
        |kind| probe.is_some() || !SSH_DEPENDENT_WARNING_KINDS.contains(&kind),
    );
    warnings.sort_by(|a, b| a.message.cmp(&b.message).then(a.kind.cmp(&b.kind)));
    if store_warning_snapshot_for_ssh_known(conn, node_id, &warnings, probe.is_some()) {
        Some(warnings)
    } else {
        None
    }
}

/// Set/clear the manual "SSH is key-only" confirmation.
/// Setting is only accepted in the `unknown` state (agent
/// cannot detect sshd auth: old agent or sshd -T unavailable)
/// and binds the confirmation to the live SSH port set plus
/// the source-rule fingerprint of the config the admin is
/// looking at (`config` in the request, else the stored
/// effective config). Detected key-only needs no confirmation;
/// detected password login refuses and revokes any stored
/// confirmation. Clearing is always allowed.
pub async fn node_firewall_ssh_key_login_confirm(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    let confirmed = bool_field(&req, &["confirmed"], false);

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    let row = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        if !node_exists(&conn, node_id) {
            return err_msg("服务器不存在");
        }
        match load_firewall_row(&conn, node_id) {
            Ok(r) => r,
            Err(e) => return err_code(-2, format!("读取防火墙配置失败: {e}")),
        }
    };
    let cfg: FirewallConfig = match req.get("config") {
        Some(cfg_val) => match serde_json::from_value(cfg_val.clone()) {
            Ok(c) => c,
            Err(e) => return err_msg(format!("防火墙配置格式错误: {e}")),
        },
        None => row
            .pending_config
            .clone()
            .unwrap_or_else(|| row.config.clone()),
    };
    if let Err(e) = validate_firewall_config(&cfg) {
        return err_msg(e.to_string());
    }

    if !confirmed {
        if let Ok(conn) = state.db.get() {
            clear_ssh_key_login_confirmation(&conn, node_id);
            record_audit(
                &conn,
                auth.user_id,
                &auth.username,
                "node.firewall_ssh_key_login_clear",
                "",
                &format!("node_id={node_id}"),
            );
        }
        let probe = probe_firewall_host(&state, node_id, Duration::from_secs(8)).await;
        let (ssh_state, _) = resolve_ssh_auth_state(
            &SshKeyLoginConfirmation::default(),
            probe.as_ref(),
            &cfg,
        );
        // Clearing brings the SSH any-source warning back:
        // refresh the snapshot now instead of leaving the
        // badge suppressed until the next GET/sync (FW-45).
        let refreshed = state.db.get().ok().and_then(|conn| {
            refresh_warning_snapshot_after_ssh_state_change(
                &conn,
                node_id,
                &state.cfg.version,
                panel_port_of(&state.cfg.addr),
                &row,
                &cfg,
                probe.as_ref(),
                ssh_state,
            )
        });
        return ok(json!({
            "sshAuthState": ssh_state.as_str(),
            "sshKeyLoginConfirmedAt": 0,
            "sshKeyLoginConfirmationStale": false,
            "structuredWarnings": refreshed
                .map(|w| warnings_json(&w, &row.warning_acks)),
        }));
    }

    let Some(probe) = probe_firewall_host(&state, node_id, Duration::from_secs(10)).await
    else {
        return err_msg(
            "节点离线或无法探测 sshd 认证方式，无法确认密钥登录；请在节点在线时重试",
        );
    };
    if probe.ssh_ports.is_empty() {
        return err_msg("未检测到 SSH 端口，无法确认密钥登录");
    }
    let (ssh_state, _) =
        resolve_ssh_auth_state(&row.ssh_key_login, Some(&probe), &cfg);
    match ssh_state {
        SshAuthState::KeyOnlyDetected => {
            // Detected key-only suppresses the SSH warning;
            // refresh a snapshot minted while auth was
            // unknown (FW-45).
            let refreshed = state.db.get().ok().and_then(|conn| {
                refresh_warning_snapshot_after_ssh_state_change(
                    &conn,
                    node_id,
                    &state.cfg.version,
                    panel_port_of(&state.cfg.addr),
                    &row,
                    &cfg,
                    Some(&probe),
                    ssh_state,
                )
            });
            return ok(json!({
                "sshAuthState": ssh_state.as_str(),
                "sshKeyLoginConfirmedAt": 0,
                "sshKeyLoginConfirmationStale": false,
                "message": "已检测到 SSH 密钥登录（密码登录已禁用），无需手动确认",
                "structuredWarnings": refreshed
                    .map(|w| warnings_json(&w, &row.warning_acks)),
            }));
        }
        SshAuthState::PasswordEnabled => {
            if let Ok(conn) = state.db.get() {
                clear_ssh_key_login_confirmation(&conn, node_id);
                // Revoking the manual confirmation brings
                // the SSH any-source warning back into the
                // snapshot immediately (FW-45).
                refresh_warning_snapshot_after_ssh_state_change(
                    &conn,
                    node_id,
                    &state.cfg.version,
                    panel_port_of(&state.cfg.addr),
                    &row,
                    &cfg,
                    Some(&probe),
                    ssh_state,
                );
            }
            return err_msg(
                "已检测到 SSH 密码/键盘交互登录开启，不能用手动确认盖过；请在 sshd 禁用密码登录（PasswordAuthentication no 且 KbdInteractiveAuthentication no）后刷新检测，或填管理来源限制 SSH 来源",
            );
        }
        SshAuthState::KeyOnlyConfirmed => {
            let refreshed = state.db.get().ok().and_then(|conn| {
                refresh_warning_snapshot_after_ssh_state_change(
                    &conn,
                    node_id,
                    &state.cfg.version,
                    panel_port_of(&state.cfg.addr),
                    &row,
                    &cfg,
                    Some(&probe),
                    ssh_state,
                )
            });
            return ok(json!({
                "sshAuthState": ssh_state.as_str(),
                "sshKeyLoginConfirmedAt": row.ssh_key_login.confirmed_at,
                "sshKeyLoginConfirmationStale": false,
                "structuredWarnings": refreshed
                    .map(|w| warnings_json(&w, &row.warning_acks)),
            }));
        }
        SshAuthState::Unknown => {}
    }

    let now = Utc::now().timestamp_millis();
    let mut ports = probe.ssh_ports.clone();
    ports.sort_unstable();
    ports.dedup();
    let ports_json = serde_json::to_string(&ports).unwrap_or_else(|_| "[]".into());
    let fingerprint = ssh_source_rules_fingerprint(&cfg, &ports);
    // Confirming key-only login suppresses the SSH
    // any-source segment, but this writer stores no warning
    // snapshot: every other legacy warning segment is
    // retained instead of being stripped with it.
    let cleaned_last_error = retain_legacy_warning_segments(
        &filter_ssh_any_source_warning_text(&error_tier_text(&row.last_error)),
        &row.last_error,
        true,
    );
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    // Upsert only the confirmation columns (plus the cleaned
    // last_error): confirming before first enable must not
    // clobber a stored config, and a missing row is created
    // with the same defaults other inserts use.
    if let Err(e) = conn.execute(
        "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time,
                                    ssh_key_login_confirmed, ssh_key_login_confirmed_ports, ssh_key_login_confirmed_fingerprint, ssh_key_login_confirmed_at)
         VALUES (?1, 0, 0, '{}', '', 0, '', ?2, ?3, 1, ?4, ?5, ?3)
         ON CONFLICT(node_id) DO UPDATE SET
            last_error = excluded.last_error,
            ssh_key_login_confirmed = 1,
            ssh_key_login_confirmed_ports = excluded.ssh_key_login_confirmed_ports,
            ssh_key_login_confirmed_fingerprint = excluded.ssh_key_login_confirmed_fingerprint,
            ssh_key_login_confirmed_at = excluded.ssh_key_login_confirmed_at",
        params![node_id, cleaned_last_error, now, ports_json, fingerprint],
    ) {
        return err_code(-2, format!("保存密钥登录确认失败: {e}"));
    }
    record_audit(
        &conn,
        auth.user_id,
        &auth.username,
        "node.firewall_ssh_key_login_confirm",
        "",
        &format!("node_id={node_id} ssh_ports={ports:?}"),
    );
    // Suppressing the SSH any-source warning must reach
    // the stored snapshot/badge now, not at the next
    // GET/background sync (FW-45).
    let refreshed = refresh_warning_snapshot_after_ssh_state_change(
        &conn,
        node_id,
        &state.cfg.version,
        panel_port_of(&state.cfg.addr),
        &row,
        &cfg,
        Some(&probe),
        SshAuthState::KeyOnlyConfirmed,
    );
    ok(json!({
        "sshAuthState": SshAuthState::KeyOnlyConfirmed.as_str(),
        "sshKeyLoginConfirmedAt": now,
        "sshKeyLoginConfirmationStale": false,
        "structuredWarnings": refreshed
            .map(|w| warnings_json(&w, &row.warning_acks)),
    }))
}

/// Acknowledge / un-acknowledge one standing risk warning
/// ("已知悉"). Acknowledgement binds to the warning kind +
/// config-slice fingerprint and is only accepted for a
/// warning that is currently present and ackable under the
/// confirmed config (recomputed server-side with a live SSH
/// probe), so a client cannot pre-acknowledge a future or
/// different risk. Un-acknowledging is always allowed.
/// Acknowledged warnings stay visible as weak hints in the
/// modal; they stop badging the node list and stop nagging
/// in preview/apply toasts until their bound slice changes.
pub async fn node_firewall_warning_ack(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId", "id"], 0);
    if node_id <= 0 {
        return err_msg("服务器 ID 不能为空");
    }
    let kind = str_field(&req, &["kind"]);
    let fingerprint = str_field(&req, &["fingerprint"]);
    let acked = bool_field(&req, &["acked"], true);
    if kind.is_empty() || fingerprint.is_empty() {
        return err_msg("缺少警告类型或指纹");
    }

    let lock = state.node_nft_lock(node_id).await;
    let _lock = lock.lock().await;

    let row = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        if !node_exists(&conn, node_id) {
            return err_msg("服务器不存在");
        }
        match load_firewall_row(&conn, node_id) {
            Ok(r) => r,
            Err(e) => return err_code(-2, format!("读取防火墙配置失败: {e}")),
        }
    };

    // Recompute under the config the modal shows (pending
    // candidate wins, matching node_firewall_get): acking a
    // pending candidate's warning binds the same slice that
    // becomes live on confirm. The snapshot is still only
    // stored for the confirmed config below.
    let effective_cfg = row
        .pending_config
        .clone()
        .unwrap_or_else(|| row.config.clone());
    let probe = probe_firewall_host(&state, node_id, Duration::from_secs(8)).await;
    let (ssh_state, _) =
        resolve_ssh_auth_state(&row.ssh_key_login, probe.as_ref(), &effective_cfg);
    let mut structured_warnings = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        revoke_confirmation_if_password_enabled(&conn, node_id, ssh_state, &row.ssh_key_login);
        match build_plan_from_config(
            &conn,
            node_id,
            &effective_cfg,
            false,
            DEFAULT_CONFIRM_TIMEOUT_SECS,
            true,
            panel_port_of(&state.cfg.addr),
        ) {
            Ok((mut plan, _, _, _, _)) => {
                let ssh_ports: Vec<u16> =
                    probe.as_ref().map(|p| p.ssh_ports.clone()).unwrap_or_default();
                plan.ssh_ports = ssh_ports.clone();
                let mut computed =
                    compute_structured_warnings(&conn, node_id, &plan, &ssh_ports, ssh_state);
                let (_refuse, degrade) =
                    old_agent_firewall_gate(&conn, node_id, &state.cfg.version, &plan);
                if let Some(w) = degrade {
                    computed.push(FirewallWarning::unackable("old_agent_degraded", w));
                }
                merge_warning_snapshot(computed, &row.last_warnings, probe.is_some(), true)
            }
            Err(e) => return err_code(-2, format!("构建防火墙计划失败: {e}")),
        }
    };
    // Seed legacy warning segments still living only in
    // last_error before this path stores a snapshot (FW-33):
    // offline (or probe timeout) the recompute cannot
    // reproduce SSH-dependent warnings, and storing a
    // snapshot holding only the just-acknowledged warning
    // would make firewall_badge_state ignore the remaining
    // unacknowledged legacy segments in last_error — the
    // badge would vanish from the node list.
    seed_legacy_warnings(
        &mut structured_warnings,
        &row.last_error,
        ssh_state.is_key_only(),
        |kind| probe.is_some() || !SSH_DEPENDENT_WARNING_KINDS.contains(&kind),
    );
    structured_warnings.sort_by(|a, b| a.message.cmp(&b.message).then(a.kind.cmp(&b.kind)));

    let mut acks = row.warning_acks.clone();
    if acked {
        let Some(warning) = structured_warnings
            .iter()
            .find(|w| w.kind == kind && w.fingerprint == fingerprint)
        else {
            return err_msg(
                "该警告已变化或不存在（配置已变更），请刷新检测后重新确认",
            );
        };
        if !warning.ackable {
            return err_msg("该警告不可已知悉确认，需修复其原因后才会消失");
        }
        acks.retain(|a| !(a.kind == kind && a.fingerprint == fingerprint));
        acks.push(WarningAck {
            kind: kind.clone(),
            fingerprint: fingerprint.clone(),
            acked_at: Utc::now().timestamp_millis(),
        });
    } else {
        acks.retain(|a| !(a.kind == kind && a.fingerprint == fingerprint));
    }

    // Un-acknowledging on a node with no firewall row is a
    // no-op: do not insert an empty unconfigured row (FW-48).
    if !acked && !row.exists {
        return ok(json!({
            "warnings": warnings_json(&structured_warnings, &acks),
        }));
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let acks_json = serde_json::to_string(&acks).unwrap_or_else(|_| "[]".into());
    // Upsert only the ack column: acknowledging before first
    // enable must not clobber a stored config.
    if let Err(e) = conn.execute(
        "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, pending_expires_at, last_applied_hash, last_error, updated_time, warning_acks_json)
         VALUES (?1, 0, 0, '{}', '', 0, '', '', ?3, ?2)
         ON CONFLICT(node_id) DO UPDATE SET
            warning_acks_json = excluded.warning_acks_json",
        params![node_id, acks_json, Utc::now().timestamp_millis()],
    ) {
        return err_code(-2, format!("保存已知悉确认失败: {e}"));
    }
    if row.enabled && row.confirmed && row.pending_config.is_none() {
        store_warning_snapshot_for_ssh_known(
            &conn,
            node_id,
            &structured_warnings,
            probe.is_some(),
        );
    }
    record_audit(
        &conn,
        auth.user_id,
        &auth.username,
        if acked {
            "node.firewall_warning_ack"
        } else {
            "node.firewall_warning_unack"
        },
        "",
        &format!("node_id={node_id} kind={kind}"),
    );
    ok(json!({
        "warnings": warnings_json(&structured_warnings, &acks),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_memory_pool;
    use flyx_common::firewall::FirewallRule;

    #[test]
    fn resolves_panel_node_ips_and_collects_managed_ports() {
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();

        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, created_time)
             VALUES (1, '入口1', 's1', '1.2.3.4', '1.2.3.4', '2001:db8::1', '5.6.7.8, invalid-host', '1-65535', ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (2, '落地1', 's2', '9.9.9.9', '1-65535', ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_kernel (id, node_id, kernel_type, enabled, created_time, updated_time)
             VALUES (1, 2, 'singbox', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'AnyTLS', 'anytls', 443, 0, '{}', '{\"certMode\":\"acme\"}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'Hy2', 'hysteria2', 8443, 0, '{\"hopFrom\":20000,\"hopTo\":25000}', '{}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();

        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "from-entry".into(),
                name: "仅入口放行".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "31500".into(),
                sources: vec![],
                source_node_ids: vec![1],
                resolved_sources: vec![],
                rate_limit: None,
            }],
            ..Default::default()
        };
        let (plan, managed, _, _, _) =
            build_plan_from_config(&conn, 2, &cfg, true, 60, false, 6365).unwrap();
        assert_eq!(
            plan.config.rules[0].resolved_sources,
            vec!["1.2.3.4", "2001:db8::1", "5.6.7.8"]
        );
        // Should include AnyTLS 443/tcp, Hy2 8443/udp, Hy2 hop 20000-25000/udp, and ACME 80/tcp
        assert!(managed.iter().any(|p| p.protocol == "tcp" && p.port == "443"));
        assert!(managed.iter().any(|p| p.protocol == "udp" && p.port == "8443"));
        assert!(managed.iter().any(|p| p.protocol == "udp" && p.port == "20000-25000"));
        assert!(managed.iter().any(|p| p.protocol == "tcp" && p.port == "80"));
    }

    #[test]
    fn badge_state_tiers_and_acknowledgement() {
        let acme = FirewallWarning::ackable(
            "acme_http_80",
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行".into(),
            "acme=80",
        );
        let snapshot = serde_json::to_string(&vec![acme.clone()]).unwrap();
        // Unacknowledged standing warning badges, no error.
        let (badge, has_error, unacked, error_text) =
            firewall_badge_state("", &snapshot, "");
        assert!(badge && !has_error && unacked == 1 && error_text.is_empty());
        // Acknowledged: badge clears.
        let acks = serde_json::to_string(&vec![WarningAck {
            kind: acme.kind.clone(),
            fingerprint: acme.fingerprint.clone(),
            acked_at: 1,
        }])
        .unwrap();
        let (badge, has_error, unacked, _) = firewall_badge_state("", &snapshot, &acks);
        assert!(!badge && !has_error && unacked == 0);
        // Fingerprint change (config slice changed): ack no
        // longer matches, badge returns.
        let changed = FirewallWarning::ackable(
            "acme_http_80",
            acme.message.clone(),
            "acme=80|inbounds=changed",
        );
        let snapshot2 = serde_json::to_string(&vec![changed]).unwrap();
        let (badge, _, unacked, _) = firewall_badge_state("", &snapshot2, &acks);
        assert!(badge && unacked == 1);
        // Real error badges even with everything acknowledged;
        // notices never badge.
        let (badge, has_error, _, error_text) = firewall_badge_state(
            "后台同步防火墙失败：超时；已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）",
            &snapshot,
            &acks,
        );
        assert!(badge && has_error);
        assert_eq!(error_text, "后台同步防火墙失败：超时");
        let (badge, has_error, unacked, _) = firewall_badge_state(
            "已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）",
            &snapshot,
            &acks,
        );
        assert!(!badge && !has_error && unacked == 0);
        // Legacy row: warnings merged into last_error, no
        // snapshot yet -> badge from the warning segment, and
        // the error text excludes it.
        let (badge, has_error, unacked, error_text) = firewall_badge_state(
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行（证书续期时机由内核决定，无法只在校验窗口开放）；不需要时请改用 DNS-01 验证",
            "",
            "",
        );
        assert!(badge && !has_error && unacked == 1 && error_text.is_empty());
        // Unackable warnings badge until fixed.
        let old_agent = FirewallWarning::unackable(
            "old_agent_degraded",
            "agent 过旧，入站监听地址收窄（listenAddrs）不生效".into(),
        );
        let snapshot3 = serde_json::to_string(&vec![old_agent]).unwrap();
        let (badge, _, unacked, _) = firewall_badge_state("", &snapshot3, &acks);
        assert!(badge && unacked == 1);
        // error_tier_text drops warnings, keeps errors+notices.
        assert_eq!(
            error_tier_text(
                "启动恢复防火墙失败: x；ACME HTTP-01 需要 80/tcp 对任意来源永久放行；不需要时请改用 DNS-01 验证；已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）"
            ),
            "启动恢复防火墙失败: x；已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）"
        );
    }

    #[test]
    fn get_pending_candidate_keeps_legacy_warning_until_snapshot_stored() {
        // Legacy warning segment still only in last_error.
        let legacy = "ACME HTTP-01 需要 80/tcp 对任意来源永久放行（证书续期时机由内核决定，无法只在校验窗口开放）；不需要时请改用 DNS-01 验证";
        let last_error = format!("启动恢复防火墙失败: x；{legacy}");
        let (_errors, legacy_segments, _notices) = partition_firewall_segments(&last_error);
        assert_eq!(legacy_segments.len(), 1, "{legacy_segments:?}");
        // Pending candidate GET: snapshot deliberately not
        // stored, so the legacy segment must survive in
        // last_error (a pending rollback must not make the
        // warning disappear), while the error tier remains.
        let cleaned = cleaned_last_error_for_get(&last_error, &legacy_segments, false, false);
        assert!(cleaned.contains("启动恢复防火墙失败: x"), "{cleaned}");
        let (_e, warnings_after, _n) = partition_firewall_segments(&cleaned);
        assert_eq!(warnings_after, legacy_segments);
        // Idempotent: a second pending GET rewrites nothing.
        let (_e, segments2, _n) = partition_firewall_segments(&cleaned);
        assert_eq!(
            cleaned_last_error_for_get(&cleaned, &segments2, false, false),
            cleaned
        );
        // After rollback the confirmed-config GET stores the
        // snapshot; only then is the legacy segment stripped
        // from last_error.
        let cleaned = cleaned_last_error_for_get(&cleaned, &legacy_segments, true, false);
        assert_eq!(cleaned, "启动恢复防火墙失败: x");
        // Key-only SSH legacy segment: retained while no
        // snapshot, stripped once stored.
        let ssh_legacy = "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流";
        let (_e, ssh_segments, _n) = partition_firewall_segments(ssh_legacy);
        assert_eq!(ssh_segments.len(), 1, "{ssh_segments:?}");
        assert_eq!(
            cleaned_last_error_for_get(ssh_legacy, &ssh_segments, false, true),
            ssh_legacy
        );
        assert_eq!(
            cleaned_last_error_for_get(ssh_legacy, &ssh_segments, true, true),
            ""
        );
    }

    #[test]
    fn legacy_warning_retained_by_writers_without_snapshot() {
        // Legacy row: ACME + SSH warning segments still only
        // in last_error, alongside a real error and a notice.
        let acme = "ACME HTTP-01 需要 80/tcp 对任意来源永久放行（证书续期时机由内核决定，无法只在校验窗口开放）；不需要时请改用 DNS-01 验证";
        let ssh = "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流";
        let existing = format!(
            "启动恢复防火墙失败: x；{acme}；{ssh}；已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）"
        );
        let legacy_of = |text: &str| partition_firewall_segments(text).1;
        assert_eq!(legacy_of(&existing).len(), 2, "{existing}");

        // Apply entering pending: last_error is replaced by
        // the apply warning, no snapshot stored — both legacy
        // segments must survive (a pending rollback must not
        // make them disappear), idempotently. The new text
        // leads (FW-32) and the tier-budgeted cap keeps both
        // the failure and the retained warnings.
        let applied = retain_legacy_warning_segments("规则「x」来源解析为空", &existing, false);
        assert!(applied.starts_with("规则「x」来源解析为空"), "{applied}");
        assert_eq!(legacy_of(&applied).len(), 2, "{applied}");
        assert_eq!(
            retain_legacy_warning_segments(&applied, &applied, false),
            applied
        );
        let long = retain_legacy_warning_segments(
            &format!("后台同步防火墙失败：{}", "错".repeat(600)),
            &existing,
            false,
        );
        let truncated = cap_last_error(&long);
        assert!(truncated.chars().count() <= 512, "{truncated}");
        assert!(firewall_last_error_is_failure(&truncated), "{truncated}");
        assert_eq!(legacy_of(&truncated).len(), 2, "{truncated}");

        // Pending referenced-source-changed note: notice and
        // error tier merge, legacy segments retained, no
        // duplication on a second note.
        let noted = pending_source_changed_last_error(&existing, 7);
        assert!(noted.contains("来源节点 7 已变更"), "{noted}");
        assert!(noted.contains("启动恢复防火墙失败: x"), "{noted}");
        assert_eq!(legacy_of(&noted).len(), 2, "{noted}");
        let noted_twice = pending_source_changed_last_error(&noted, 7);
        assert_eq!(noted_twice.matches("来源节点 7 已变更").count(), 1, "{noted_twice}");
        assert_eq!(legacy_of(&noted_twice).len(), 2, "{noted_twice}");

        // Confirm plan-build failure and confirm with no
        // confirmed config: preserved notices only, no
        // snapshot stored — legacy segments retained.
        for label in ["plan-build failure", "no confirmed config"] {
            let preserved = retain_legacy_warning_segments(
                &error_tier_text(&merge_preserved_notices(String::new(), &existing)),
                &existing,
                false,
            );
            assert!(preserved.contains("已采纳 agent"), "{label}: {preserved}");
            assert_eq!(legacy_of(&preserved).len(), 2, "{label}: {preserved}");
        }

        // SSH key-login confirmation: the SSH segment is
        // suppressed, the ACME segment is not stripped with
        // it (no snapshot stored by this writer).
        let confirmed = retain_legacy_warning_segments(
            &filter_ssh_any_source_warning_text(&error_tier_text(&existing)),
            &existing,
            true,
        );
        assert!(!confirmed.contains("SSH 端口 52021"), "{confirmed}");
        assert_eq!(legacy_of(&confirmed).len(), 1, "{confirmed}");
        assert!(legacy_of(&confirmed)[0].contains("ACME"), "{confirmed}");

        // Agent-config adoption (GET and background sync):
        // notice replaces the error tier, legacy retained.
        let adopted = retain_legacy_warning_segments(
            "已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）",
            &existing,
            false,
        );
        assert_eq!(legacy_of(&adopted).len(), 2, "{adopted}");
    }

    #[test]
    fn legacy_warning_seeded_into_snapshot_before_strip() {
        let acme = "ACME HTTP-01 需要 80/tcp 对任意来源永久放行（证书续期时机由内核决定，无法只在校验窗口开放）；不需要时请改用 DNS-01 验证";
        let ssh = "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流";
        let existing = format!("{acme}；{ssh}");
        // Confirm recompute (SSH not probed): non-SSH kinds
        // are definitive, the SSH segment seeds as unackable
        // so the stored snapshot holds it before stripping.
        let mut warnings: Vec<FirewallWarning> = Vec::new();
        seed_legacy_warnings(&mut warnings, &existing, false, |kind| {
            !SSH_DEPENDENT_WARNING_KINDS.contains(&kind)
        });
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].kind, "ssh_any_source");
        assert!(!warnings[0].ackable);
        // Definitive recompute (SSH probed): nothing seeds —
        // a segment the computed set does not reproduce is
        // fixed/superseded.
        let mut warnings: Vec<FirewallWarning> = Vec::new();
        seed_legacy_warnings(&mut warnings, &existing, false, |_| true);
        assert!(warnings.is_empty(), "{warnings:?}");
        // Key-only SSH: the SSH segment never seeds, the
        // ACME segment still does when not definitive.
        let mut warnings: Vec<FirewallWarning> = Vec::new();
        seed_legacy_warnings(&mut warnings, &existing, true, |_| false);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].kind, "acme_http_80");
        // A fingerprinted computed warning of the same kind
        // supersedes the legacy segment.
        let mut warnings = vec![FirewallWarning::ackable(
            "ssh_any_source",
            "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流；建议限制来源".into(),
            "ssh|52021",
        )];
        seed_legacy_warnings(&mut warnings, &existing, false, |_| false);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.kind == "acme_http_80" && !w.ackable));

        // store_warning_snapshot reports actually-stored only
        // when a row was updated: stripping legacy segments
        // on a missing row would lose their only copy.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        assert!(!store_warning_snapshot(&conn, 404, &warnings));
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (1, 'n1', 's1', '1.2.3.4', '1-65535', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, last_error, updated_time)
             VALUES (1, 1, 1, '{}', ?1, 0)",
            params![existing],
        )
        .unwrap();
        assert!(store_warning_snapshot(&conn, 1, &warnings));
    }

    #[test]
    fn warning_snapshot_merge_retains_unrecomputed_and_prunes_acks() {
        let acme = FirewallWarning::ackable(
            "acme_http_80",
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行".into(),
            "acme=80",
        );
        let old_agent = FirewallWarning::unackable(
            "old_agent_degraded",
            "agent v4.3.30 过旧，入站监听地址收窄（listenAddrs）不生效；请升级 agent 到 v4.3.36".into(),
        );
        let legacy_ssh = FirewallWarning::unackable(
            "ssh_any_source",
            "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流".into(),
        );
        let lf_ssh = FirewallWarning::ackable(
            "local_forward_sensitive",
            "本机端口转发「lf」将 18022 端口重定向到敏感端口 52021（SSH/面板/stats）；请确认来源限制足够严格".into(),
            "lf|target=sensitive",
        );
        let collision = FirewallWarning::ackable(
            "managed_sensitive_collision",
            "自动放行「in」(tcp/52021) 与敏感端口 52021 碰撞，已从自动放行中剔除这些端口".into(),
            "in|hit=52021",
        );
        let snapshot = vec![
            acme.clone(),
            old_agent.clone(),
            legacy_ssh.clone(),
            lf_ssh.clone(),
            collision.clone(),
        ];
        // Offline recompute (no SSH probe) that only sees the
        // ACME warning: SSH-dependent + unackable entries are
        // retained, badge does not silently clear.
        let merged = merge_warning_snapshot(vec![acme.clone()], &snapshot, false, false);
        for kind in [
            "acme_http_80",
            "old_agent_degraded",
            "ssh_any_source",
            "local_forward_sensitive",
            "managed_sensitive_collision",
        ] {
            assert!(merged.iter().any(|w| w.kind == kind), "{kind} in {merged:?}");
        }
        // Definitive recompute (SSH probed, unackable class
        // recomputed, degradation gone): retained entries
        // clear instead of living forever.
        let merged = merge_warning_snapshot(vec![acme.clone()], &snapshot, true, true);
        assert_eq!(merged, vec![acme.clone()], "{merged:?}");
        // Legacy unackable superseded by a fingerprinted
        // computed warning of the same kind drops even when
        // the unackable class was not recomputed.
        let ssh = FirewallWarning::ackable(
            "ssh_any_source",
            "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流；建议限制来源".into(),
            "ssh|52021",
        );
        let merged = merge_warning_snapshot(
            vec![ssh.clone()],
            &[legacy_ssh.clone(), old_agent.clone()],
            true,
            false,
        );
        assert!(merged.iter().any(|w| w.kind == "ssh_any_source" && w.ackable));
        assert!(merged.iter().any(|w| w.kind == "old_agent_degraded"));
        assert_eq!(merged.len(), 2, "{merged:?}");

        // Ack pruning: warning disappears -> ack pruned ->
        // same slice reappearing re-prompts (not auto-acked).
        let acks = vec![WarningAck {
            kind: acme.kind.clone(),
            fingerprint: acme.fingerprint.clone(),
            acked_at: 1,
        }];
        assert_eq!(prune_warning_acks(&acks, &[acme.clone()]).len(), 1);
        assert!(prune_warning_acks(&acks, &[]).is_empty());
        // store_warning_snapshot prunes in the DB too.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (1, 'n1', 's1', '1.2.3.4', '1-65535', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, last_error, updated_time, warning_acks_json, last_warnings_json)
             VALUES (1, 1, 1, '{}', '', 0, ?1, ?2)",
            params![
                serde_json::to_string(&acks).unwrap(),
                serde_json::to_string(&snapshot).unwrap()
            ],
        )
        .unwrap();
        store_warning_snapshot(&conn, 1, &[]);
        let (acks_json, warnings_json): (String, String) = conn
            .query_row(
                "SELECT warning_acks_json, last_warnings_json FROM node_firewall WHERE node_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(parse_warning_acks(&acks_json).len(), 0);
        assert_eq!(parse_warning_snapshot(&warnings_json).len(), 0);
    }

    #[test]
    fn acme_ack_fingerprint_binds_inbound_set_and_ssh_state() {
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (2, '落地1', 's2', '9.9.9.9', '1-65535', ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_kernel (id, node_id, kernel_type, enabled, created_time, updated_time)
             VALUES (1, 2, 'singbox', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'AnyTLS', 'anytls', 443, 0, '{}', '{\"certMode\":\"acme\"}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "ssh".into(),
                name: "SSH".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "52021".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let (plan, _, _, _, source_warnings) =
            build_plan_from_config(&conn, 2, &cfg, true, 60, false, 6365).unwrap();
        // Risk warnings no longer ride source_warnings.
        assert!(source_warnings.is_empty(), "{source_warnings:?}");
        let warnings =
            compute_structured_warnings(&conn, 2, &plan, &[52021], SshAuthState::Unknown);
        let acme_fp = warnings
            .iter()
            .find(|w| w.kind == "acme_http_80")
            .expect("acme warning")
            .fingerprint
            .clone();
        let ssh_fp_unknown = warnings
            .iter()
            .find(|w| w.kind == "ssh_any_source")
            .expect("ssh warning")
            .fingerprint
            .clone();
        // Same state -> same fingerprints (ack stays valid).
        let again =
            compute_structured_warnings(&conn, 2, &plan, &[52021], SshAuthState::Unknown);
        assert_eq!(warnings, again);
        // Adding a second ACME inbound re-prompts even though
        // the managed opening is still just 80/tcp.
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'Trojan', 'trojan', 8443, 0, '{}', '{\"certMode\":\"acme\"}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        let (plan2, _, _, _, _) =
            build_plan_from_config(&conn, 2, &cfg, true, 60, false, 6365).unwrap();
        let warnings2 =
            compute_structured_warnings(&conn, 2, &plan2, &[52021], SshAuthState::Unknown);
        assert_ne!(
            acme_fp,
            warnings2
                .iter()
                .find(|w| w.kind == "acme_http_80")
                .unwrap()
                .fingerprint
        );
        // SSH ack while unknown re-prompts when password login
        // is later detected; key-only suppresses entirely.
        let warnings_pw = compute_structured_warnings(
            &conn,
            2,
            &plan2,
            &[52021],
            SshAuthState::PasswordEnabled,
        );
        assert_ne!(
            ssh_fp_unknown,
            warnings_pw
                .iter()
                .find(|w| w.kind == "ssh_any_source")
                .unwrap()
                .fingerprint
        );
        let warnings_key = compute_structured_warnings(
            &conn,
            2,
            &plan2,
            &[52021],
            SshAuthState::KeyOnlyDetected,
        );
        assert!(!warnings_key.iter().any(|w| w.kind == "ssh_any_source"));
    }

    #[test]
    fn role_info_relay_flags_and_last_error_merge() {
        // Probe/agent errors merge with the panel row, deduped,
        // never hidden behind each other.
        assert_eq!(
            merge_firewall_last_errors(&["传输超时", "启动恢复防火墙失败: x；传输超时", ""]),
            "传输超时；启动恢复防火墙失败: x"
        );
        assert_eq!(merge_firewall_last_errors(&["", ""]), "");

        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time, download_via_panel)
             VALUES (2, '落地1', 's2', '9.9.9.9', '1-65535', ?1, 1)",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO node_kernel (id, node_id, kernel_type, enabled, created_time, updated_time)
             VALUES (1, 2, 'xray', 1, ?1, ?1)",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, port, mux_port, transport, security, settings, extra, enabled, relay_only, relay_whitelist, created_time, updated_time)
             VALUES (1, 2, '仅中转未保护', 'vless', 8443, 0, '{}', '{}', '{}', '{}', 1, 1, 0, ?1, ?1),
                    (1, 2, '仅中转已保护', 'vless', 9443, 0, '{}', '{}', '{}', '{}', 1, 1, 1, ?1, ?1)",
            params![now],
        ).unwrap();
        let (managed, has_fwd) = collect_managed_ports_for_node(&conn, 2).unwrap();
        assert!(!has_fwd);
        let unprotected = managed.iter().find(|p| p.port == "8443").unwrap();
        assert!(unprotected.relay_only && !unprotected.relay_whitelist);
        let protected = managed.iter().find(|p| p.port == "9443").unwrap();
        assert!(protected.relay_only && protected.relay_whitelist);
        let role = node_firewall_role_info(&conn, 2);
        assert_eq!(role["landing"], json!(true));
        assert_eq!(role["relay"], json!(false));
        assert_eq!(role["panelChannel"], json!(true));
        assert_eq!(role["relayOnlyUnprotectedCount"], json!(1));
        assert_eq!(role["relayWhitelistCount"], json!(1));
    }

    #[test]
    fn inbound_protocol_transport_kind_respects_udp_mieru_and_naive_quic() {
        // TCP+UDP protocols respect settings.udp spellings (render
        // setting_bool: bool / 0/1 / yes/no/on/off strings).
        assert_eq!(inbound_protocol_transport_kind("shadowsocks", "{}", "{}", "{}"), Some("both"));
        assert_eq!(inbound_protocol_transport_kind("shadowsocks", "{}", r#"{"udp":true}"#, "{}"), Some("both"));
        assert_eq!(inbound_protocol_transport_kind("shadowsocks", "{}", r#"{"udp":false}"#, "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("socks", "{}", r#"{"udp":"false"}"#, "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("socks", "{}", r#"{"udp":"no"}"#, "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("socks", "{}", r#"{"udp":"off"}"#, "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("socks", "{}", r#"{"udp":0}"#, "{}"), Some("tcp"));
        // vless/vmess/trojan precise by transport: stream
        // transports are TCP-only regardless of settings.udp
        // (UDP relay inside the tunnel), kcp/quic UDP-only,
        // unknown transport fails closed.
        assert_eq!(inbound_protocol_transport_kind("vless", "{}", "{}", "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("vless", r#"{"type":"ws"}"#, r#"{"udp":true}"#, "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("vmess", r#"{"type":"grpc"}"#, "{}", "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("trojan", r#"{"type":"xhttp"}"#, "{}", "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("vless", r#"{"type":"kcp"}"#, "{}", "{}"), Some("udp"));
        assert_eq!(inbound_protocol_transport_kind("trojan", r#"{"type":"quic"}"#, "{}", "{}"), Some("udp"));
        assert_eq!(inbound_protocol_transport_kind("vless", r#"{"type":"sctp"}"#, "{}", "{}"), None);
        assert_eq!(inbound_protocol_transport_kind("snell", "{}", "{}", "{}"), Some("both"));
        assert_eq!(inbound_protocol_transport_kind("snell", "{}", r#"{"udp":false}"#, "{}"), Some("tcp"));
        // mixed is TCP in render's inbound_network.
        assert_eq!(inbound_protocol_transport_kind("mixed", "{}", "{}", "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("anytls", "{}", "{}", "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("hy2", "{}", "{}", "{}"), Some("udp"));
        assert_eq!(inbound_protocol_transport_kind("unknownproto", "{}", "{}", "{}"), None);

        // mieru: transport.type wins, blank falls back to settings
        // aliases, invalid type fails closed.
        assert_eq!(inbound_protocol_transport_kind("mieru", r#"{"type":"TCP"}"#, "{}", "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("mieru", r#"{"type":"udp"}"#, r#"{"transport":"TCP"}"#, "{}"), Some("udp"));
        assert_eq!(inbound_protocol_transport_kind("mieru", "{}", r#"{"transport":"TCP"}"#, "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("mieru", "{}", r#"{"transport":"UDP"}"#, "{}"), Some("udp"));
        assert_eq!(inbound_protocol_transport_kind("mieru", r#"{"type":""}"#, r#"{"mieruTransport":"UDP"}"#, "{}"), Some("udp"));
        assert_eq!(inbound_protocol_transport_kind("mieru", r#"{"type":"sctp"}"#, r#"{"transport":"UDP"}"#, "{}"), None);
        assert_eq!(inbound_protocol_transport_kind("mieru", "{}", "{}", "{}"), Some("tcp"));

        // naive opens UDP alongside TCP only when settings.quic is
        // enabled (all boolean spellings).
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", "{}", "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":false}"#, "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":true}"#, "{}"), Some("both"));
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":"true"}"#, "{}"), Some("both"));
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":"1"}"#, "{}"), Some("both"));
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":"yes"}"#, "{}"), Some("both"));
        assert_eq!(inbound_protocol_transport_kind("naive", "{}", r#"{"quic":1}"#, "{}"), Some("both"));
    }

    #[test]
    fn managed_ports_skip_disabled_kernel_and_loopback() {
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (2, '落地1', 's2', '9.9.9.9', '1-65535', ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_kernel (id, node_id, kernel_type, enabled, created_time, updated_time)
             VALUES (1, 2, 'singbox', 1, ?1, ?1), (2, 2, 'xray', 0, ?1, ?1)",
            params![now],
        )
        .unwrap();
        // Enabled kernel, public listen, portHopping spelling.
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'Hy2', 'hysteria2', '::', 8443, 0, '{}', '{}', '{\"portHopping\":\"20000-25000\"}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        // Disabled kernel: not auto-allowed.
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (2, 2, 'Off', 'vless', '::', 9443, 0, '{}', '{}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        // Loopback-only listen: not auto-allowed.
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'Local', 'vless', '127.0.0.1', 10443, 0, '{}', '{}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        // Conflicting hop spellings: range fails closed, main port stays.
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'Conflict', 'hysteria2', '::', 11443, 0, '{\"hopFrom\":30000,\"hopTo\":31000}', '{}', '{\"ports\":\"20000-25000\"}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        // Mieru range too wide / not containing main port: not allowed.
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'Mieru', 'mieru', '::', 12443, 0, '{\"type\":\"tcp\"}', '{}', '{\"portRange\":\"10000-40000\"}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();

        // `mierus` alias: portRange auto-allowed like `mieru`.
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'Mierus', 'mierus', '::', 13443, 0, '{\"type\":\"tcp\"}', '{}', '{\"portRange\":\"13000-14000\"}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();

        // Loopback ACME inbound must not drag in permanent 80;
        // v4-only listen narrows to IPv4.
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'LocalAcme', 'anytls', '127.0.0.1', 14443, 0, '{}', '{\"certMode\":\"acme\"}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, mux_port, transport, security, settings, extra, enabled, created_time, updated_time)
             VALUES (1, 2, 'V4Only', 'anytls', '0.0.0.0', 15443, 0, '{}', '{}', '{}', '{}', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
        let (managed, _) = collect_managed_ports_for_node(&conn, 2).unwrap();
        let ports: Vec<&str> = managed.iter().map(|p| p.port.as_str()).collect();
        assert!(!ports.contains(&"80"), "loopback ACME must not open 80: {ports:?}");
        assert!(
            managed.iter().any(|p| p.port == "15443" && p.listen_addrs == vec!["0.0.0.0".to_string()]),
            "v4 listen narrowing: {managed:?}"
        );
        assert!(ports.contains(&"8443"), "{ports:?}");
        assert!(ports.contains(&"20000-25000"), "{ports:?}");
        assert!(!ports.contains(&"9443"), "disabled kernel: {ports:?}");
        assert!(!ports.contains(&"10443"), "loopback listen: {ports:?}");
        assert!(ports.contains(&"11443"), "{ports:?}");
        assert!(!ports.contains(&"30000-31000"), "conflict hop: {ports:?}");
        assert!(!ports.contains(&"10000-40000"), "wide mieru range: {ports:?}");
        assert!(
            managed
                .iter()
                .any(|p| p.protocol == "tcp" && p.port == "13000-14000"),
            "mierus portRange must be auto-allowed: {managed:?}"
        );
    }

    #[test]
    fn firewall_failure_markers_distinguish_warnings() {
        assert!(firewall_last_error_is_failure("后台同步防火墙失败：超时"));
        assert!(firewall_last_error_is_failure("启动恢复防火墙失败: x"));
        // Agent-returned rejection texts (FW-11), including
        // rows stored before the uniform prefix existed.
        for text in [
            "nftables 规则预检失败: syntax error",
            "应用防火墙规则失败（已恢复旧持久化状态，旧规则仍在生效）: x",
            "安全拦截：当前防火墙规则未放行全部检测到的 SSH 端口",
            "免确认后台同步的防火墙配置与 agent 已确认配置不一致，已暂停同步；请在防火墙页核对后手动应用并确认",
        ] {
            assert!(firewall_last_error_is_failure(text), "{text}");
            let prefixed = background_sync_agent_failure_message(text);
            assert!(prefixed.starts_with("后台同步防火墙失败："), "{prefixed}");
            assert!(firewall_last_error_is_failure(&prefixed), "{prefixed}");
        }
        // Prefix is idempotent and empty messages still fail.
        assert_eq!(
            background_sync_agent_failure_message("后台同步防火墙失败：超时"),
            "后台同步防火墙失败：超时"
        );
        assert!(firewall_last_error_is_failure(
            &background_sync_agent_failure_message("")
        ));
        assert!(!firewall_last_error_is_failure("SSH 端口 22 对任意来源放行"));
        assert!(!firewall_last_error_is_failure(""));
    }

    #[test]
    fn hop_spellings_and_bounds_match_render() {
        // portHopping / ports / mport / hopFrom-hopTo all recognized.
        assert_eq!(
            extract_hop_range("{}", "{}", r#"{"portHopping":"20000-25000"}"#, "hysteria2"),
            Some((20000, 25000))
        );
        assert_eq!(
            extract_hop_range("{}", "{}", r#"{"mport":"20000-25000"}"#, "hysteria2"),
            Some((20000, 25000))
        );
        assert_eq!(
            extract_hop_range(r#"{"hopFrom":20000,"hopTo":25000}"#, "{}", "{}", "hysteria2"),
            Some((20000, 25000))
        );
        // Identical spellings agree; conflicting/invalid fail closed.
        assert_eq!(
            extract_hop_range(
                r#"{"hopFrom":20000,"hopTo":25000}"#,
                "{}",
                r#"{"portHopping":"20000-25000"}"#,
                "hysteria2"
            ),
            Some((20000, 25000))
        );
        assert_eq!(
            extract_hop_range("{}", "{}", r#"{"portHopping":"80-25000"}"#, "hysteria2"),
            None,
            "hop below 1024 rejected like render"
        );
        assert_eq!(
            extract_hop_range("{}", "{}", r#"{"portHopping":"20000-40000"}"#, "hysteria2"),
            None,
            "span over 16384 rejected like render"
        );
        // extra as JSON string / double-encoded, hop split across
        // transport+extra, string numbers invalid (render errors).
        assert_eq!(
            extract_hop_range("{}", r#""{\"hopFrom\":20000,\"hopTo\":25000}""#, "{}", "hysteria2"),
            Some((20000, 25000))
        );
        assert_eq!(
            extract_hop_range(r#"{"hopFrom":20000}"#, r#"{"hopTo":25000}"#, "{}", "hysteria2"),
            Some((20000, 25000))
        );
        assert_eq!(
            extract_hop_range(r#"{"hopTo":25000}"#, r#"{"hopFrom":20000}"#, "{}", "hysteria2"),
            Some((20000, 25000))
        );
        assert_eq!(
            extract_hop_range(r#"{"hopFrom":"20000","hopTo":25000}"#, "{}", "{}", "hysteria2"),
            None,
            "string hop numbers are a render error"
        );
        // Blank ports alias does not shadow mport; conflicting
        // ports/mport fail closed.
        assert_eq!(
            extract_hop_range("{}", "{}", r#"{"ports":"","mport":"20000-25000"}"#, "hysteria2"),
            Some((20000, 25000))
        );
        assert_eq!(
            extract_hop_range(
                "{}",
                "{}",
                r#"{"ports":"20000-25000","mport":"30000-31000"}"#,
                "hysteria2"
            ),
            None
        );
        // Blank portHopping first alias shadows later aliases
        // (render first-present semantics).
        assert_eq!(
            extract_hop_range(
                "{}",
                "{}",
                r#"{"portHopping":"","port-hopping":"20000-25000"}"#,
                "hysteria2"
            ),
            None
        );
        assert_eq!(
            extract_mieru_port_range(r#"{"portRange":"10000-20000"}"#, 15000),
            Some("10000-20000".to_string())
        );
        assert_eq!(
            extract_mieru_port_range(r#"{"portRange":"10000-20000"}"#, 8443),
            None,
            "range must contain main port"
        );
        assert!(listen_is_loopback("127.0.0.1"));
        assert!(listen_is_loopback("[::1]"));
        assert!(!listen_is_loopback("::"));
        assert!(!listen_is_loopback("0.0.0.0"));
        // Mieru listen override + blank/conflict aliases.
        assert!(!inbound_listen_is_public("mieru", "::", r#"{"listen":"127.0.0.1"}"#));
        assert!(inbound_listen_is_public("mieru", "127.0.0.1", r#"{"listen":"203.0.113.9"}"#));
        assert!(!inbound_listen_is_public("mieru", "127.0.0.1", r#"{"listen":"::"}"#));
        assert!(inbound_listen_is_public("mieru", "::", r#"{"listen":"","listenIPAddress":"203.0.113.9"}"#));
        assert!(!inbound_listen_is_public(
            "mieru",
            "::",
            r#"{"listen":"127.0.0.1","listenIPAddress":"203.0.113.9"}"#
        ));
        assert!(!inbound_listen_is_public("vless", "example.com", "{}"));
        assert_eq!(
            extract_mieru_port_range(r#"{"portRange":"","port-range":"10000-20000"}"#, 15000),
            Some("10000-20000".to_string())
        );
        assert_eq!(
            extract_mieru_port_range(
                r#"{"portRange":"10000-20000","port-range":"11000-21000"}"#,
                15000
            ),
            None
        );
    }

    #[test]
    fn confirm_match_and_background_sync_gate() {
        let mut candidate = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "ssh".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "52021".into(),
                source_node_ids: vec![1],
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut agent_cfg = candidate.clone();
        agent_cfg.rules[0].resolved_sources = vec!["1.2.3.4".into()];
        assert!(firewall_configs_match(&candidate, &agent_cfg));
        agent_cfg.rules[0].port = "22".into();
        assert!(!firewall_configs_match(&candidate, &agent_cfg));

        candidate.input_policy = "drop".into();
        candidate.rules[0].resolved_sources = vec!["1.2.3.4".into()];
        let mut probe = FirewallHostProbe {
            has_confirmed_state: Some(false),
            ..Default::default()
        };
        assert!(background_sync_block_reason(&candidate, Some(&probe), None).is_some());
        // Confirmed state alone is not enough: must be confirmed
        // enabled, table active, config matching the panel.
        probe.has_confirmed_state = Some(true);
        assert!(background_sync_block_reason(&candidate, Some(&probe), None).is_some());
        probe.confirmed = true;
        probe.table_active = true;
        probe.active_config = Some(candidate.clone());
        probe.ssh_ports = vec![52021];
        assert!(background_sync_block_reason(&candidate, Some(&probe), None).is_none());
        // Config divergence blocks (caller adopts agent config).
        let mut diverged = candidate.clone();
        diverged.rules[0].port = "22".into();
        probe.active_config = Some(diverged);
        assert!(background_sync_block_reason(&candidate, Some(&probe), None).is_some());
        // Confirmed-disabled agent config blocks.
        let mut disabled = candidate.clone();
        disabled.enabled = false;
        probe.active_config = Some(disabled);
        assert!(background_sync_block_reason(&candidate, Some(&probe), None).is_some());
        probe.active_config = Some(candidate.clone());
        // SSH not covered (rule source unresolved): pause + say so.
        probe.ssh_ports = vec![22];
        let reason = background_sync_block_reason(&candidate, Some(&probe), None).unwrap();
        assert!(reason.contains("SSH"), "{reason}");
        probe.ssh_ports = vec![52021];
        // Older agent (field absent): previous behavior preserved
        // when its active config does not contradict the panel.
        probe.has_confirmed_state = None;
        assert!(background_sync_block_reason(&candidate, Some(&probe), None).is_none());
        // Probe failure with drop policy: fail closed.
        assert!(background_sync_block_reason(&candidate, None, Some("offline")).is_some());
        // Accept policy with no confirmed state still pauses:
        // background sync only refreshes a confirmed config.
        candidate.input_policy = "accept".into();
        probe.has_confirmed_state = Some(false);
        probe.active_config = None;
        assert!(background_sync_block_reason(&candidate, Some(&probe), None).is_some());
    }

    #[test]
    fn partial_reference_warnings_and_notice_merge() {
        use flyx_common::firewall::FirewallLocalForward;
        // Literal sources keep both rules rendering while the
        // referenced nodes resolve to nothing: the fully-empty
        // check stays silent, the partial check must not.
        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "r1".into(),
                name: "封禁入口".into(),
                enabled: true,
                action: "drop".into(),
                protocol: "tcp".into(),
                port: "443".into(),
                sources: vec!["203.0.113.1".into()],
                source_node_ids: vec![99, 99],
                resolved_sources: vec!["203.0.113.1".into()],
                ..Default::default()
            }],
            local_forwards: vec![FirewallLocalForward {
                id: "lf1".into(),
                name: "本机转发".into(),
                enabled: true,
                in_port: 18080,
                to_port: 8080,
                sources: vec!["198.51.100.1".into()],
                source_node_ids: vec![98],
                resolved_sources: vec!["198.51.100.1".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let node_ips: HashMap<i64, Vec<String>> =
            HashMap::from([(98, Vec::new())]);
        assert!(unresolved_source_warnings(&cfg).is_empty());
        let warnings = combined_source_warnings(&cfg, &cfg, &node_ips);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("99") && warnings[0].contains("fail-open"), "{warnings:?}");
        assert!(warnings[1].contains("98"), "{warnings:?}");
        // Disabled config: no source warnings at all.
        let mut disabled = cfg.clone();
        disabled.enabled = false;
        assert!(combined_source_warnings(&disabled, &disabled, &node_ips).is_empty());
        // Agent warning merge dedupes verbatim panel entries.
        let merged = merge_warning_text(Some(warnings[0].clone()), &warnings);
        assert_eq!(merged.matches("fail-open").count(), 1, "{merged}");
        assert!(merged.contains("98"), "{merged}");

        // Background-sync success must not clear the
        // referenced-source-changed notice: it merges.
        let notice =
            "待确认防火墙配置引用的来源节点 7 已变更，确认后将自动按最新 IP 重新同步";
        let existing = format!("旧错误；{notice}");
        let stored = merge_preserved_notices(warnings.join("；"), &existing);
        assert!(stored.contains(notice), "{stored}");
        assert!(stored.contains("fail-open"), "{stored}");
        assert!(!stored.contains("旧错误"), "{stored}");
        // No duplicate when the warning already carries it, and
        // a plain previous error is still cleared on success.
        let stored = merge_preserved_notices(notice.to_string(), &existing);
        assert_eq!(stored.matches("已变更").count(), 1, "{stored}");
        assert_eq!(
            merge_preserved_notices(String::new(), "旧错误"),
            String::new()
        );
        // Adoption notices are preserved the same way.
        let adopted =
            "已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）";
        assert!(merge_preserved_notices(String::new(), adopted).contains(adopted));
    }

    #[tokio::test]
    async fn background_sync_transport_failure_writes_last_error() {
        let (pool, jwt) = init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: "test-jwt-secret".into(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let fw_cfg = FirewallConfig {
            enabled: true,
            input_policy: "accept".into(),
            forward_policy: "accept".into(),
            rules: vec![FirewallRule {
                id: "r1".into(),
                name: "partial-source".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "443".into(),
                sources: vec!["1.2.3.4".into()],
                // Referenced node 99 does not exist: partial
                // source warning must ride along in last_error.
                source_node_ids: vec![99],
                resolved_sources: vec![],
                rate_limit: None,
            }],
            ..Default::default()
        };
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (1, 'n1', 's1', '192.0.2.1', 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, last_applied_hash, last_error, updated_time)
                 VALUES (1, 1, 1, ?1, '', '', ?2, 0)",
                params![
                    serde_json::to_string(&fw_cfg).unwrap(),
                    "待确认防火墙配置引用的来源节点 9 已变更，确认后将自动按最新 IP 重新同步"
                ],
            )
            .unwrap();
        }
        // Online session with a dead receiver: send_command fails
        // at the transport layer for both probe and apply.
        let rx = state.ws.insert_test_session(1, "s1").await;
        drop(rx);
        let err = sync_node_firewall_if_confirmed(&state, 1).await.unwrap_err();
        assert!(err.to_string().contains("发送 WebSocket 消息失败"), "{err}");
        let last_error: String = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT last_error FROM node_firewall WHERE node_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(last_error.contains("后台同步防火墙失败"), "{last_error}");
        assert!(last_error.contains("发送 WebSocket 消息失败"), "{last_error}");
        assert!(last_error.contains("无可用 IP"), "{last_error}");
        // Preserved notice is merged in, not cleared.
        assert!(
            last_error.contains("已变更，确认后将自动按最新 IP 重新同步"),
            "{last_error}"
        );
    }

    #[tokio::test]
    async fn background_sync_failure_retains_legacy_warning_segments() {
        // The plan-build-failure path (and every other
        // background-sync failure) writes last_error through
        // store_background_sync_last_error without storing a
        // warning snapshot: legacy segments must survive.
        let (pool, jwt) = init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: "test-jwt-secret".into(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let legacy = "ACME HTTP-01 需要 80/tcp 对任意来源永久放行（证书续期时机由内核决定，无法只在校验窗口开放）；不需要时请改用 DNS-01 验证；规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流";
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (1, 'n1', 's1', '192.0.2.1', 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, last_applied_hash, last_error, updated_time)
                 VALUES (1, 1, 1, '{}', '', '', ?1, 0)",
                params![legacy],
            )
            .unwrap();
        }
        store_background_sync_last_error(
            &state,
            1,
            "后台同步防火墙失败：构建防火墙计划失败",
            &[],
            false,
        );
        let last_error: String = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT last_error FROM node_firewall WHERE node_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(last_error.contains("后台同步防火墙失败"), "{last_error}");
        assert_eq!(
            partition_firewall_segments(&last_error).1.len(),
            2,
            "{last_error}"
        );
        // Key-only SSH login suppresses only the SSH segment.
        store_background_sync_last_error(
            &state,
            1,
            "后台同步防火墙失败：再次失败",
            &[],
            true,
        );
        let last_error: String = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT last_error FROM node_firewall WHERE node_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let warnings = partition_firewall_segments(&last_error).1;
        assert_eq!(warnings.len(), 1, "{last_error}");
        assert!(warnings[0].contains("ACME"), "{last_error}");
    }

    #[tokio::test]
    async fn background_sync_skips_are_distinguished_from_applied() {
        let (pool, jwt) = init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: "test-jwt-secret".into(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (1, 'n1', 's1', '192.0.2.1', 0)",
                [],
            )
            .unwrap();
            // Enabled but never confirmed: background sync must
            // report Skipped, not a silent Ok that callers relying
            // on the opening (iperf) would read as applied.
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, last_applied_hash, last_error, updated_time)
                 VALUES (1, 1, 0, '{\"enabled\":true,\"input_policy\":\"drop\"}', '', '', '', 0)",
                [],
            )
            .unwrap();
        }
        // Offline first: skipped for that reason.
        match sync_node_firewall_if_confirmed(&state, 1).await.unwrap() {
            FirewallSyncOutcome::Skipped(reason) => {
                assert!(reason.contains("离线"), "{reason}")
            }
            other => panic!("expected Skipped, got {other:?}"),
        }
        let _rx = state.ws.insert_test_session(1, "s1").await;
        match sync_node_firewall_if_confirmed(&state, 1).await.unwrap() {
            FirewallSyncOutcome::Skipped(reason) => {
                assert!(reason.contains("未经确认"), "{reason}")
            }
            other => panic!("expected Skipped, got {other:?}"),
        }
    }

    #[test]
    fn old_agent_gate_refuses_restricted_temp_warns_narrowing() {
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, version, created_time)
             VALUES (7, 'old', 's7', '192.0.2.7', '4.3.33', ?1),
                    (8, 'new', 's8', '192.0.2.8', '4.3.34', ?1),
                    (9, 'unknown', 's9', '192.0.2.9', '', ?1)",
            params![now],
        )
        .unwrap();
        let mut plan = FirewallPlan::default();
        plan.config.enabled = true;
        plan.managed_ports = vec![FirewallManagedPort {
            protocol: "both".into(),
            port: "40001".into(),
            source: "iperf:1".into(),
            allow_sources: vec!["8.8.8.8".into()],
            expires_at_ms: now + 60_000,
            ..Default::default()
        }];
        // Disabled plan is never gated (FW-42): an active
        // restricted iperf opening must not refuse turning
        // the firewall off, and no degradation warning is
        // minted for a disabled config.
        plan.config.enabled = false;
        let (refuse, degrade) = old_agent_firewall_gate(&conn, 7, "4.3.34", &plan);
        assert!(refuse.is_none() && degrade.is_none());
        plan.config.enabled = true;
        // Old / unknown agent: restricted temporary refused.
        let (refuse, _) = old_agent_firewall_gate(&conn, 7, "4.3.34", &plan);
        assert!(refuse.unwrap().contains("受限临时放行"));
        let (refuse, _) = old_agent_firewall_gate(&conn, 9, "4.3.34", &plan);
        assert!(refuse.is_some());
        // Same-version agent: passes.
        let (refuse, degrade) = old_agent_firewall_gate(&conn, 8, "4.3.34", &plan);
        assert!(refuse.is_none() && degrade.is_none());
        // Listen narrowing only: degrade warning, no refusal.
        plan.managed_ports = vec![FirewallManagedPort {
            protocol: "tcp".into(),
            port: "443".into(),
            source: "inbound:x".into(),
            listen_addrs: vec!["192.0.2.7".into()],
            ..Default::default()
        }];
        let (refuse, degrade) = old_agent_firewall_gate(&conn, 7, "4.3.34", &plan);
        assert!(refuse.is_none());
        assert!(degrade.unwrap().contains("listenAddrs"));
        // Disabled + narrowed: no ghost degradation either.
        plan.config.enabled = false;
        let (refuse, degrade) = old_agent_firewall_gate(&conn, 7, "4.3.34", &plan);
        assert!(refuse.is_none() && degrade.is_none());
        plan.config.enabled = true;
        // No new fields: no gate even for old agents.
        plan.managed_ports[0].listen_addrs.clear();
        let (refuse, degrade) = old_agent_firewall_gate(&conn, 7, "4.3.34", &plan);
        assert!(refuse.is_none() && degrade.is_none());
    }

    #[test]
    fn background_sync_pauses_on_ssh_set_change_and_partial_coverage() {
        let cfg = FirewallConfig {
            enabled: true,
            input_policy: "drop".into(),
            rules: vec![FirewallRule {
                id: "ssh".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "52021".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut probe = FirewallHostProbe {
            has_confirmed_state: Some(true),
            confirmed: true,
            table_active: true,
            active_config: Some(cfg.clone()),
            ssh_ports: vec![52021],
            confirmed_ssh_ports: vec![52021],
            ssh_ports_source: "sshd -T".into(),
            ..Default::default()
        };
        assert!(background_sync_block_reason(&cfg, Some(&probe), None).is_none());
        // SSH set changed: pause even though the new port is
        // covered by an existing range rule would also pause —
        // here it is uncovered too, change reason wins.
        probe.ssh_ports = vec![22, 52021];
        let reason = background_sync_block_reason(&cfg, Some(&probe), None).unwrap();
        assert!(reason.contains("SSH 端口集已变更"), "{reason}");
        assert!(firewall_last_error_is_failure(&reason));
        // Partial coverage without a set change (baseline already
        // both ports): all-covered guard pauses.
        probe.confirmed_ssh_ports = vec![22, 52021];
        let reason = background_sync_block_reason(&cfg, Some(&probe), None).unwrap();
        assert!(reason.contains("未覆盖 [22]"), "{reason}");
        // Empty baseline (old agent): no change pause.
        probe.confirmed_ssh_ports = vec![];
        probe.ssh_ports = vec![52021];
        assert!(background_sync_block_reason(&cfg, Some(&probe), None).is_none());
    }

    #[test]
    fn ssh_auth_state_resolution_and_warning_filter() {
        use flyx_common::firewall::SshAuthProbe;
        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "ssh".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "52021".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let confirmation = SshKeyLoginConfirmation {
            confirmed: true,
            ports: vec![52021],
            fingerprint: ssh_source_rules_fingerprint(&cfg, &[52021]),
            confirmed_at: 123,
        };
        let mut probe = FirewallHostProbe {
            ssh_ports: vec![52021],
            ..Default::default()
        };
        // Old agent (no sshAuth) + valid confirmation.
        let (state, stale) = resolve_ssh_auth_state(&confirmation, Some(&probe), &cfg);
        assert_eq!(state, SshAuthState::KeyOnlyConfirmed);
        assert!(!stale);
        // Port set changed: confirmation stale, back to unknown.
        probe.ssh_ports = vec![22];
        let (state, stale) = resolve_ssh_auth_state(&confirmation, Some(&probe), &cfg);
        assert_eq!(state, SshAuthState::Unknown);
        assert!(stale);
        probe.ssh_ports = vec![52021];
        // Source rule changed: stale.
        let mut restricted = cfg.clone();
        restricted.rules[0].sources = vec!["203.0.113.10".into()];
        let (state, stale) = resolve_ssh_auth_state(&confirmation, Some(&probe), &restricted);
        assert_eq!(state, SshAuthState::Unknown);
        assert!(stale);
        // Detected key-only wins without any confirmation.
        probe.ssh_auth = Some(SshAuthProbe {
            password_authentication: Some(false),
            kbd_interactive_authentication: Some(false),
            pubkey_authentication: Some(true),
            permit_root_login: "prohibit-password".into(),
        });
        let (state, _) =
            resolve_ssh_auth_state(&SshKeyLoginConfirmation::default(), Some(&probe), &cfg);
        assert_eq!(state, SshAuthState::KeyOnlyDetected);
        // Detected password login is never covered by confirmation.
        probe.ssh_auth = Some(SshAuthProbe {
            password_authentication: Some(true),
            kbd_interactive_authentication: Some(false),
            pubkey_authentication: Some(true),
            permit_root_login: "yes".into(),
        });
        let (state, stale) = resolve_ssh_auth_state(&confirmation, Some(&probe), &cfg);
        assert_eq!(state, SshAuthState::PasswordEnabled);
        assert!(!stale);
        // No probe: unknown, not stale (cannot prove change).
        let (state, stale) = resolve_ssh_auth_state(&confirmation, None, &cfg);
        assert_eq!(state, SshAuthState::Unknown);
        assert!(!stale);

        // Warning filter drops only the SSH any-source segment.
        let joined = "规则「SSH」将 SSH 端口 52021 对任意来源放行（已配置按来源限流）；规则「redis」将敏感服务端口 6379（Redis）对任意来源放行；检测到 SSH 端口集已变更";
        let filtered = filter_ssh_any_source_warning_text(joined);
        assert!(!filtered.contains("SSH 端口 52021"), "{filtered}");
        assert!(filtered.contains("6379"), "{filtered}");
        assert!(filtered.contains("端口集已变更"), "{filtered}");
        assert_eq!(
            filter_ssh_any_source_warnings(vec![
                "规则「SSH」将 SSH 端口 22 对任意来源放行且未配置限流".into(),
                "其他警告".into(),
            ]),
            vec!["其他警告".to_string()]
        );
    }

    #[test]
    fn ssh_key_login_confirmation_roundtrip_and_revoke() {
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (1, 'n1', 's1', '1.2.3.4', '1-65535', ?1)",
            params![now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, last_error, updated_time,
                                        ssh_key_login_confirmed, ssh_key_login_confirmed_ports,
                                        ssh_key_login_confirmed_fingerprint, ssh_key_login_confirmed_at)
             VALUES (1, 1, 1, '{}', 'x', ?1, 1, '[52021]', 'fp123', 456)",
            params![now],
        )
        .unwrap();
        let row = load_firewall_row(&conn, 1).unwrap();
        assert!(row.ssh_key_login.confirmed);
        assert_eq!(row.ssh_key_login.ports, vec![52021]);
        assert_eq!(row.ssh_key_login.fingerprint, "fp123");
        assert_eq!(row.ssh_key_login.confirmed_at, 456);
        // Password detection revokes; other states do not.
        revoke_confirmation_if_password_enabled(
            &conn,
            1,
            SshAuthState::Unknown,
            &row.ssh_key_login,
        );
        assert!(load_firewall_row(&conn, 1).unwrap().ssh_key_login.confirmed);
        revoke_confirmation_if_password_enabled(
            &conn,
            1,
            SshAuthState::PasswordEnabled,
            &row.ssh_key_login,
        );
        let cleared = load_firewall_row(&conn, 1).unwrap().ssh_key_login;
        assert!(!cleared.confirmed && cleared.ports.is_empty() && cleared.fingerprint.is_empty());
        // Missing row loads as unconfirmed default.
        assert!(!load_firewall_row(&conn, 99).unwrap().ssh_key_login.confirmed);
    }

    #[test]
    fn reconcile_candidates_include_expired_pending_only() {
        // FW-10: an abandoned/expired pending candidate must
        // not exclude a confirmed node from reconcile
        // forever; a live candidate is never trampled.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = 1_800_000_000_000i64;
        for id in 1..=6 {
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, port, created_time)
                 VALUES (?1, 'n', ?2, '192.0.2.1', '1-65535', 0)",
                params![id, format!("s{id}")],
            )
            .unwrap();
        }
        let insert = |id: i64, pending: &str, expires: i64, last_error: &str, updated: i64| {
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json,
                                            pending_config_json, pending_expires_at,
                                            last_error, updated_time)
                 VALUES (?1, 1, 1, '{}', ?2, ?3, ?4, ?5)",
                params![id, pending, expires, last_error, updated],
            )
            .unwrap();
        };
        // 1: expired pending + stale -> candidate.
        insert(1, "{\"enabled\":true}", now - 60_000, "", now - 31 * 60 * 1000);
        // 2: live pending + stale -> excluded.
        insert(2, "{\"enabled\":true}", now + 60_000, "", now - 31 * 60 * 1000);
        // 3: pending within the 5s grace -> excluded.
        insert(3, "{\"enabled\":true}", now - 4_000, "", now - 31 * 60 * 1000);
        // 4: no pending, failing, past 5m retry pace -> candidate.
        insert(4, "", 0, "后台同步防火墙失败：x", now - 6 * 60 * 1000);
        // 5: no pending, failing, inside retry pace -> excluded.
        insert(5, "", 0, "后台同步防火墙失败：x", now - 60 * 1000);
        // 6: expired pending + failing past pace -> candidate.
        insert(
            6,
            "{\"enabled\":true}",
            now - 60_000,
            "nftables 规则预检失败: x",
            now - 6 * 60 * 1000,
        );
        assert_eq!(
            reconcile_candidate_ids(&conn, now, &[1, 2, 3, 4, 5, 6]),
            vec![1, 4, 6]
        );
        // Offline nodes are excluded before the LIMIT:
        // only node 4 is online here.
        assert_eq!(reconcile_candidate_ids(&conn, now, &[4]), vec![4]);
        assert!(reconcile_candidate_ids(&conn, now, &[]).is_empty());
    }

    #[test]
    fn reconcile_candidates_not_starved_by_healthy_or_offline() {
        // R-05: the due/online filtering happens in SQL
        // before LIMIT 200. 200 healthy nodes updated
        // 29 minutes ago (past the old 5-minute prefilter,
        // not yet stale) must not starve a failing node's
        // 5-minute retry, and 200 offline stale nodes must
        // not starve the online stale node behind them.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = 1_800_000_000_000i64;
        let insert = |id: i64, last_error: &str, updated: i64| {
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, port, created_time)
                 VALUES (?1, 'n', ?2, '192.0.2.1', '1-65535', 0)",
                params![id, format!("s{id}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json,
                                            pending_config_json, pending_expires_at,
                                            last_error, updated_time)
                 VALUES (?1, 1, 1, '{}', '', 0, ?2, ?3)",
                params![id, last_error, updated],
            )
            .unwrap();
        };
        // 200 healthy, online, 29m old: not due.
        for id in 1..=200 {
            insert(id, "", now - 29 * 60 * 1000);
        }
        // Failing, online, past the 5m retry pace: due.
        insert(201, "后台同步防火墙失败：x", now - 6 * 60 * 1000);
        // 200 stale but offline: excluded before the LIMIT.
        for id in 301..=500 {
            insert(id, "", now - 60 * 60 * 1000);
        }
        // Stale and online: due, oldest first.
        insert(501, "", now - 31 * 60 * 1000);
        let online: Vec<i64> = (1..=201).chain([501]).collect();
        assert_eq!(
            reconcile_candidate_ids(&conn, now, &online),
            vec![501, 201]
        );
    }

    #[test]
    fn cap_last_error_budgets_error_tier_first() {
        // FW-32: >512 chars of legacy warning + preserved
        // notice ahead of a real failure must not truncate
        // the failure marker away.
        let legacy = format!(
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行{}；不需要时请改用 DNS-01 验证",
            "（说明）".repeat(120)
        );
        let notice = format!(
            "已采纳 agent 已确认的防火墙配置{}",
            "（与面板原配置不一致，未后台推回旧配置）".repeat(20)
        );
        let failure = "后台同步防火墙失败：nftables 规则预检失败: syntax error";
        // Even a warnings/notices-first stored text (old
        // rows) caps to error-first.
        let stored = format!("{legacy}；{notice}；{failure}");
        assert!(stored.chars().count() > 512);
        let capped = cap_last_error(&stored);
        assert!(capped.chars().count() <= 512, "{capped}");
        assert!(capped.starts_with("后台同步防火墙失败"), "{capped}");
        assert!(firewall_last_error_is_failure(&capped), "{capped}");
        // Recheck P2-1 whole-segment packing: the >512-char
        // legacy warning segment is dropped whole (never a
        // half segment that reclassifies on read-back), the
        // notice segment is kept whole.
        assert!(!capped.contains("ACME HTTP-01"), "{capped}");
        assert!(capped.contains(&notice), "{capped}");
        let (errs, warns, notices) = partition_firewall_segments(&capped);
        assert_eq!(errs, vec![failure.to_string()], "{capped}");
        assert!(warns.is_empty(), "{capped}");
        assert_eq!(notices, vec![notice.clone()], "{capped}");
        // Short text passes through verbatim.
        assert_eq!(cap_last_error(failure), failure);
        // Error-only long text keeps the full budget.
        let long_error = format!("后台同步防火墙失败：{}", "错".repeat(600));
        let capped = cap_last_error(&long_error);
        assert_eq!(capped.chars().count(), 512);
        assert!(firewall_last_error_is_failure(&capped));
        // merge_preserved_notices / retain order: new error
        // text leads, notices and legacy warnings follow.
        let merged = merge_preserved_notices(failure.to_string(), &notice);
        assert!(merged.starts_with(failure), "{merged}");
        let retained = retain_legacy_warning_segments(failure, &legacy, false);
        assert!(retained.starts_with(failure), "{retained}");
    }

    #[test]
    fn cap_last_error_packs_whole_segments() {
        // Recheck P2-1: segments are kept whole or dropped,
        // error tier first, at least one failure-marker
        // segment guaranteed whole.
        let warn_a = format!(
            "规则「a」将 SSH 端口 22 对任意来源放行且未配置限流{}",
            "甲".repeat(260)
        );
        let warn_b = format!(
            "规则「b」将 SSH 端口 2202 对任意来源放行且未配置限流{}",
            "乙".repeat(260)
        );
        let failure = "后台同步防火墙失败：超时";
        // Two ~290-char warnings + failure: only one warning
        // fits whole beside the failure; the other is dropped
        // whole, not half-truncated into an error fragment.
        let stored = format!("{warn_a}；{warn_b}；{failure}");
        assert!(stored.chars().count() > 512);
        let capped = cap_last_error(&stored);
        assert!(capped.chars().count() <= 512, "{capped}");
        assert!(capped.contains(failure), "{capped}");
        assert!(capped.contains(&warn_a), "{capped}");
        assert!(!capped.contains("规则「b」"), "{capped}");
        let (errs, warns, _n) = partition_firewall_segments(&capped);
        assert_eq!(errs, vec![failure.to_string()], "{capped}");
        assert_eq!(warns, vec![warn_a.clone()], "{capped}");

        // A long non-failure error segment ahead of the
        // failure segment must not crowd the guaranteed
        // failure segment out: it is dropped whole instead.
        let big_error = format!("规则「x」来源解析为空{}", "错".repeat(480));
        let stored = format!("{big_error}；{failure}；{warn_a}");
        let capped = cap_last_error(&stored);
        assert!(capped.chars().count() <= 512, "{capped}");
        assert!(capped.contains(failure), "{capped}");
        assert!(firewall_last_error_is_failure(&capped), "{capped}");
        assert!(!capped.contains("来源解析为空"), "{capped}");

        // Oversize single failure segment with the marker at
        // the tail: truncation windows around the marker so
        // is_failure still holds, and a retained legacy
        // warning beside it stays whole (reserve).
        let tail_failure = format!("{}后台同步防火墙失败：超时", "错".repeat(600));
        let ssh_warn = "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流";
        let capped = cap_last_error(&format!("{tail_failure}；{ssh_warn}"));
        assert!(capped.chars().count() <= 512, "{capped}");
        assert!(firewall_last_error_is_failure(&capped), "{capped}");
        assert!(capped.contains(ssh_warn), "{capped}");
        let (_e, warns, _n) = partition_firewall_segments(&capped);
        assert_eq!(warns, vec![ssh_warn.to_string()], "{capped}");

        // Notice segments likewise whole-or-dropped: a notice
        // that does not fit whole beside the failure is
        // dropped, never half-kept.
        let big_notice = format!("已采纳 agent 已确认的防火墙配置{}", "注".repeat(500));
        let capped = cap_last_error(&format!("{failure}；{big_notice}"));
        assert_eq!(capped, failure, "{capped}");
    }

    #[test]
    fn cap_last_error_oversize_failure_beside_short_error() {
        // R-01: a >512-char failure segment beside a short
        // non-marker error segment. The short segment packs
        // whole, which used to suppress the truncated
        // fallback and drop the real failure entirely
        // (is_failure false -> missed badge / 30m retry).
        let failure = format!("后台同步防火墙失败：{}", "错".repeat(600));
        let short_error = "规则「x」来源节点/IP 解析为空，该放行规则未生效";
        for stored in [
            format!("{failure}；{short_error}"),
            format!("{short_error}；{failure}"),
        ] {
            let capped = cap_last_error(&stored);
            assert!(capped.chars().count() <= 512, "{capped}");
            assert!(
                capped.contains("后台同步防火墙失败"),
                "full failure marker kept: {capped}"
            );
            assert!(firewall_last_error_is_failure(&capped), "{capped}");
            assert!(capped.contains(short_error), "{capped}");
        }
        // A longer non-marker error must not eat the
        // reserve either: it is dropped whole rather than
        // slicing the failure marker.
        let long_error = format!("规则「x」来源节点/IP 解析为空{}", "误".repeat(400));
        let capped = cap_last_error(&format!("{long_error}；{failure}"));
        assert!(capped.chars().count() <= 512, "{capped}");
        assert!(capped.contains("后台同步防火墙失败"), "{capped}");
        assert!(firewall_last_error_is_failure(&capped), "{capped}");
    }

    #[test]
    fn cap_last_error_warnings_do_not_eat_failure_reserve() {
        // R-02: two 255-char legacy warnings + a >512-char
        // failure segment. The warnings used to re-pack up
        // to the full 512 cap after the reserve was set
        // aside, leaving the truncated failure 0-6 chars
        // and slicing the marker.
        let warn = |name: &str, port: u16, pad: char| {
            let base =
                format!("规则「{name}」将 SSH 端口 {port} 对任意来源放行且未配置限流");
            let fill = 255 - base.chars().count();
            format!("{base}{}", pad.to_string().repeat(fill))
        };
        let warn_a = warn("a", 22, '甲');
        let warn_b = warn("b", 2202, '乙');
        assert_eq!(warn_a.chars().count(), 255);
        assert_eq!(warn_b.chars().count(), 255);
        let failure = format!("后台同步防火墙失败：{}", "错".repeat(600));
        let capped = cap_last_error(&format!("{warn_a}；{warn_b}；{failure}"));
        assert!(capped.chars().count() <= 512, "{capped}");
        assert!(
            capped.starts_with("后台同步防火墙失败"),
            "full failure marker kept: {capped}"
        );
        assert!(firewall_last_error_is_failure(&capped), "{capped}");
        // Neither 255-char warning fits outside the reserve
        // (192 chars), so both drop whole instead of
        // crowding the failure segment.
        assert!(!capped.contains("规则「a」"), "{capped}");
        assert!(!capped.contains("规则「b」"), "{capped}");
    }

    #[test]
    fn legacy_seed_and_merge_match_warning_instance() {
        // FW-44(1): same kind, different port/rule instances
        // do not supersede each other.
        let legacy_ssh = "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流";
        let computed_other_port = FirewallWarning::ackable(
            "ssh_any_source",
            "规则「ssh」将 SSH 端口 22 对任意来源放行且未配置限流；建议限制来源".into(),
            "ssh|22",
        );
        let mut warnings = vec![computed_other_port.clone()];
        seed_legacy_warnings(&mut warnings, legacy_ssh, false, |_| false);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings
            .iter()
            .any(|w| !w.ackable && w.message.contains("52021")));
        // Same instance (same label + port) supersedes.
        let computed_same = FirewallWarning::ackable(
            "ssh_any_source",
            "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流；建议限制来源".into(),
            "ssh|52021",
        );
        let mut warnings = vec![computed_same.clone()];
        seed_legacy_warnings(&mut warnings, legacy_ssh, false, |_| false);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        // Merge: unackable legacy entry survives a same-kind
        // different-instance ackable warning, drops for the
        // same instance.
        let legacy_entry =
            FirewallWarning::unackable("ssh_any_source", legacy_ssh.into());
        let merged = merge_warning_snapshot(
            vec![computed_other_port],
            &[legacy_entry.clone()],
            true,
            false,
        );
        assert_eq!(merged.len(), 2, "{merged:?}");
        let merged =
            merge_warning_snapshot(vec![computed_same], &[legacy_entry], true, false);
        assert_eq!(merged.len(), 1, "{merged:?}");
    }

    #[test]
    fn unprobed_sync_retains_unackable_ssh_snapshot_entries() {
        // FW-44(2): accept-policy probe failure path — the
        // gate-definitive strip must not clear a migrated
        // unackable SSH warning.
        let legacy_ssh = FirewallWarning::unackable(
            "ssh_any_source",
            "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流".into(),
        );
        let acme = FirewallWarning::ackable(
            "acme_http_80",
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行".into(),
            "acme=80",
        );
        let snapshot = vec![legacy_ssh.clone(), acme.clone()];
        // Simulate the background-sync second phase: ackable
        // retain + definitive merge, then restore.
        let mut structured = snapshot.clone();
        structured.retain(|w| w.ackable);
        structured = merge_warning_snapshot(structured, &snapshot, true, true);
        assert_eq!(structured, vec![acme.clone()]);
        let restored =
            retain_unprobed_ssh_snapshot_entries(structured.clone(), &snapshot, false);
        assert!(restored.contains(&legacy_ssh), "{restored:?}");
        // Probed recompute is definitive: no restore.
        let probed =
            retain_unprobed_ssh_snapshot_entries(structured, &snapshot, true);
        assert_eq!(probed, vec![acme]);
    }

    #[test]
    fn badge_state_disabled_hides_old_agent_degradation() {
        // FW-42: stale degradation snapshot on a disabled
        // firewall does not badge; enabled it does; real
        // errors badge either way.
        let degraded = FirewallWarning::unackable(
            "old_agent_degraded",
            "agent v4.3.33 过旧，入站监听地址收窄（listenAddrs）与 SSH 端口自动剔除不生效；请升级 agent".into(),
        );
        let snapshot = serde_json::to_string(&vec![degraded]).unwrap();
        let (badge, _, unacked, _) =
            firewall_badge_state_for_enabled(true, "", &snapshot, "");
        assert!(badge && unacked == 1);
        let (badge, has_error, unacked, _) =
            firewall_badge_state_for_enabled(false, "", &snapshot, "");
        assert!(!badge && !has_error && unacked == 0);
        let (badge, has_error, _, error_text) = firewall_badge_state_for_enabled(
            false,
            "后台同步防火墙失败：超时",
            &snapshot,
            "",
        );
        assert!(badge && has_error && error_text.contains("后台同步防火墙失败"));
        // Legacy degradation segment in last_error, disabled.
        let (badge, _, unacked, _) = firewall_badge_state_for_enabled(
            false,
            "agent 过旧，入站监听地址收窄（listenAddrs）不生效；请升级 agent 到 v4.3.36",
            "",
            "",
        );
        assert!(!badge && unacked == 0);
    }

    #[test]
    fn snapshot_store_preserves_ssh_acks_when_unprobed() {
        // FW-41: ack made against a pending candidate (not
        // in the stored snapshot) survives an unprobed
        // snapshot store; a probed definitive store prunes.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (1, 'n1', 's1', '192.0.2.1', '1-65535', 0)",
            [],
        )
        .unwrap();
        let ssh_ack = WarningAck {
            kind: "ssh_any_source".into(),
            fingerprint: "candidate-ssh-fp".into(),
            acked_at: 1,
        };
        let acme_ack = WarningAck {
            kind: "acme_http_80".into(),
            fingerprint: "acme-fp".into(),
            acked_at: 1,
        };
        conn.execute(
            "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, last_error,
                                        updated_time, warning_acks_json, last_warnings_json)
             VALUES (1, 1, 1, '{}', '', 0, ?1, '[]')",
            params![serde_json::to_string(&vec![ssh_ack.clone(), acme_ack]).unwrap()],
        )
        .unwrap();
        // Unprobed store of a set without either warning:
        // SSH ack preserved, ACME ack pruned, snapshot and
        // ack prune land together (one transaction).
        assert!(store_warning_snapshot_for_ssh_known(&conn, 1, &[], false));
        let row = load_firewall_row(&conn, 1).unwrap();
        assert_eq!(row.warning_acks, vec![ssh_ack.clone()]);
        // Probed store is definitive: SSH ack prunes too.
        assert!(store_warning_snapshot_for_ssh_known(&conn, 1, &[], true));
        assert!(load_firewall_row(&conn, 1).unwrap().warning_acks.is_empty());
        // Confirm-time fingerprint continuity: the warning
        // computed under the confirmed config with probed
        // SSH ports/auth carries the same fingerprint the
        // pending-window ack bound, so storing it keeps the
        // ack (no pruning).
        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "ssh".into(),
                name: "ssh".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "52021".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let plan = FirewallPlan {
            config: cfg,
            ..Default::default()
        };
        let computed = compute_structured_warnings(
            &conn,
            1,
            &plan,
            &[52021],
            SshAuthState::Unknown,
        );
        let ssh_warning = computed
            .iter()
            .find(|w| w.kind == "ssh_any_source")
            .expect("ssh warning computed");
        let ack = WarningAck {
            kind: ssh_warning.kind.clone(),
            fingerprint: ssh_warning.fingerprint.clone(),
            acked_at: 2,
        };
        conn.execute(
            "UPDATE node_firewall SET warning_acks_json = ?1 WHERE node_id = 1",
            params![serde_json::to_string(&vec![ack.clone()]).unwrap()],
        )
        .unwrap();
        assert!(store_warning_snapshot(&conn, 1, &computed));
        assert_eq!(load_firewall_row(&conn, 1).unwrap().warning_acks, vec![ack]);
    }

    #[tokio::test]
    async fn warning_ack_offline_seeds_legacy_warnings() {
        // FW-33: offline ack of one warning must not store
        // a snapshot that hides the remaining unacknowledged
        // legacy SSH warning in last_error.
        let (pool, jwt) = init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: "test-jwt-secret".into(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let fw_cfg = FirewallConfig {
            enabled: true,
            input_policy: "accept".into(),
            ..Default::default()
        };
        let legacy_ssh = "规则「ssh」将 SSH 端口 52021 对任意来源放行且未配置限流";
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (1, 'n1', 's1', '192.0.2.1', 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json,
                                            pending_config_json, last_error, updated_time,
                                            warning_acks_json, last_warnings_json)
                 VALUES (1, 1, 1, ?1, '', ?2, 0, '[]', '')",
                params![serde_json::to_string(&fw_cfg).unwrap(), legacy_ssh],
            )
            .unwrap();
        }
        let accept_warning = FirewallWarning::ackable(
            "input_policy_accept",
            "入站默认策略为 accept".into(),
            "input=accept",
        );
        // Node offline: probe returns None.
        let resp = node_firewall_warning_ack(
            State(state.clone()),
            Extension(AuthUser {
                user_id: 1,
                username: "admin".into(),
                role_id: 0,
            }),
            Json(json!({
                "nodeId": 1,
                "kind": "input_policy_accept",
                "fingerprint": accept_warning.fingerprint,
                "acked": true,
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let conn = state.db.get().unwrap();
        let row = load_firewall_row(&conn, 1).unwrap();
        // Snapshot holds the acked warning AND the seeded
        // legacy SSH warning; badge still shows 1 unacked.
        assert!(row
            .last_warnings
            .iter()
            .any(|w| w.kind == "input_policy_accept" && w.ackable));
        assert!(row
            .last_warnings
            .iter()
            .any(|w| w.kind == "ssh_any_source" && !w.ackable));
        let (badge, has_error, unacked, _) = firewall_badge_state(
            &row.last_error,
            &serde_json::to_string(&row.last_warnings).unwrap(),
            &serde_json::to_string(&row.warning_acks).unwrap(),
        );
        assert!(badge && !has_error && unacked == 1);
    }

    #[test]
    fn rollback_clears_acks_only_when_never_confirmed() {
        // FW-45(1) + R-12: manual rollback of a live
        // candidate clears every ack on a never-confirmed
        // node, and on a confirmed node keeps only acks
        // bound to the confirmed config's warning snapshot
        // — the candidate-period ack is pruned.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        // `ackable` hashes the fingerprint material, so
        // bind the ack to the warning's actual fingerprint.
        let snapshot_warning = FirewallWarning::ackable(
            "acme_http_80",
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行".into(),
            "x",
        );
        let snapshot_ack = WarningAck {
            kind: "acme_http_80".into(),
            fingerprint: snapshot_warning.fingerprint.clone(),
            acked_at: 1,
        };
        let candidate_ack = WarningAck {
            kind: "acme_http_80".into(),
            fingerprint: "candidate-y".into(),
            acked_at: 2,
        };
        let acks =
            serde_json::to_string(&vec![snapshot_ack.clone(), candidate_ack]).unwrap();
        let snapshot = serde_json::to_string(&vec![snapshot_warning]).unwrap();
        let live_expires = Utc::now().timestamp_millis() + 60_000;
        for (id, confirmed) in [(1, 0), (2, 1)] {
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, port, created_time)
                 VALUES (?1, 'n', ?2, '192.0.2.1', '1-65535', 0)",
                params![id, format!("s{id}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json,
                                            pending_config_json, pending_expires_at,
                                            last_error, updated_time, warning_acks_json,
                                            last_warnings_json)
                 VALUES (?1, 1, ?2, '{}', '{\"enabled\":true}', ?5, '', 0, ?3, ?4)",
                params![id, confirmed, acks, snapshot, live_expires],
            )
            .unwrap();
            apply_rollback_to_row(&conn, id, 12345);
            let row = load_firewall_row(&conn, id).unwrap();
            assert!(row.pending_config.is_none());
            if confirmed == 0 {
                assert!(row.warning_acks.is_empty(), "never-confirmed acks cleared");
            } else {
                assert_eq!(
                    row.warning_acks,
                    vec![snapshot_ack.clone()],
                    "snapshot ack kept, candidate ack pruned"
                );
            }
        }
    }

    #[test]
    fn expired_pending_prunes_candidate_acks() {
        // R-12: the 60s auto-rollback expiry cleanup in
        // `load_firewall_row` prunes candidate-period acks
        // exactly like a manual rollback; a still-live
        // candidate keeps them.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        // `ackable` hashes the fingerprint material, so
        // bind the ack to the warning's actual fingerprint.
        let snapshot_warning = FirewallWarning::ackable(
            "acme_http_80",
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行".into(),
            "x",
        );
        let snapshot_ack = WarningAck {
            kind: "acme_http_80".into(),
            fingerprint: snapshot_warning.fingerprint.clone(),
            acked_at: 1,
        };
        let candidate_ack = WarningAck {
            kind: "ssh_any_source".into(),
            fingerprint: "candidate-ssh".into(),
            acked_at: 2,
        };
        let acks = serde_json::to_string(&vec![
            snapshot_ack.clone(),
            candidate_ack.clone(),
        ])
        .unwrap();
        let snapshot = serde_json::to_string(&vec![snapshot_warning]).unwrap();
        let now = Utc::now().timestamp_millis();
        // 1: never confirmed + expired -> all acks cleared.
        // 2: confirmed + expired -> snapshot ack only.
        // 3: confirmed + live pending -> acks untouched.
        for (id, confirmed, expires) in [
            (1, 0, now - 60_000),
            (2, 1, now - 60_000),
            (3, 1, now + 60_000),
        ] {
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, port, created_time)
                 VALUES (?1, 'n', ?2, '192.0.2.1', '1-65535', 0)",
                params![id, format!("s{id}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json,
                                            pending_config_json, pending_expires_at,
                                            last_error, updated_time, warning_acks_json,
                                            last_warnings_json)
                 VALUES (?1, 1, ?2, '{}', '{\"enabled\":true}', ?5, '', 0, ?3, ?4)",
                params![id, confirmed, acks, snapshot, expires],
            )
            .unwrap();
        }
        let row = load_firewall_row(&conn, 1).unwrap();
        assert!(row.pending_config.is_none());
        assert!(row.warning_acks.is_empty(), "never-confirmed acks cleared");
        let row = load_firewall_row(&conn, 2).unwrap();
        assert!(row.pending_config.is_none());
        assert_eq!(row.warning_acks, vec![snapshot_ack.clone()]);
        // Pruning is persisted, not just returned.
        assert_eq!(
            load_firewall_row(&conn, 2).unwrap().warning_acks,
            vec![snapshot_ack]
        );
        let row = load_firewall_row(&conn, 3).unwrap();
        assert!(row.pending_config.is_some());
        assert_eq!(row.warning_acks.len(), 2, "live candidate acks kept");
    }

    #[test]
    fn rejected_apply_restores_previous_pending_and_acks_do_not_revive() {
        // R-12①: an explicit agent rejection never replaces
        // the agent's pending candidate, so the write-back
        // restores the pre-dispatch pending snapshot (the
        // pre-dispatch write had overwritten it with the
        // rejected candidate). The live candidate's acks are
        // kept while it is pending and pruned when it later
        // auto-rolls back — clearing pending on rejection
        // stranded a never-confirmed candidate's acks past
        // the rollback to silently revive on re-apply. With
        // no previous candidate, the rejected candidate's
        // pending state is cleared and acks pruned like a
        // pending rollback.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let snapshot_warning = FirewallWarning::ackable(
            "acme_http_80",
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行".into(),
            "x",
        );
        let snapshot_ack = WarningAck {
            kind: "acme_http_80".into(),
            fingerprint: snapshot_warning.fingerprint.clone(),
            acked_at: 1,
        };
        let candidate_ack = WarningAck {
            kind: "ssh_any_source".into(),
            fingerprint: "candidate-ssh".into(),
            acked_at: 2,
        };
        let acks = serde_json::to_string(&vec![
            snapshot_ack.clone(),
            candidate_ack.clone(),
        ])
        .unwrap();
        let snapshot = serde_json::to_string(&vec![snapshot_warning]).unwrap();
        let now = Utc::now().timestamp_millis();
        let live_expires = now + 60_000;
        // Candidate A (agent-held) vs rejected candidate B
        // (what the pre-dispatch write stored).
        let pending_a = "{\"enabled\":true,\"inputPolicy\":\"drop\"}";
        let pending_b = "{\"enabled\":true,\"inputPolicy\":\"accept\"}";
        // 1: never confirmed, A live, B rejected.
        // 2: never confirmed, no previous candidate, B rejected.
        // 3: confirmed, no previous candidate, B rejected.
        for (id, confirmed) in [(1, 0), (2, 0), (3, 1)] {
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, port, created_time)
                 VALUES (?1, 'n', ?2, '192.0.2.1', '1-65535', 0)",
                params![id, format!("s{id}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json,
                                            pending_config_json, pending_expires_at,
                                            last_error, updated_time, warning_acks_json,
                                            last_warnings_json)
                 VALUES (?1, 1, ?2, '{}', ?5, ?6, '', 0, ?3, ?4)",
                params![id, confirmed, acks, snapshot, pending_b, live_expires],
            )
            .unwrap();
        }
        apply_rejected_to_row(
            &conn,
            1,
            Some(&(pending_a.to_string(), live_expires)),
            "安全拦截：已拒绝应用",
            now,
        );
        apply_rejected_to_row(&conn, 2, Some(&(String::new(), 0)), "已拒绝应用", now);
        apply_rejected_to_row(&conn, 3, Some(&(String::new(), 0)), "已拒绝应用", now);

        // 1: A restored verbatim, its acks kept while live.
        let raw_pending: String = conn
            .query_row(
                "SELECT pending_config_json FROM node_firewall WHERE node_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(raw_pending, pending_a, "previous candidate restored");
        let row = load_firewall_row(&conn, 1).unwrap();
        assert!(row.pending_config.is_some());
        assert_eq!(row.warning_acks.len(), 2, "live candidate acks kept");
        assert_eq!(row.last_error, "安全拦截：已拒绝应用");
        // A then auto-rolls back unconfirmed: expiry cleanup
        // must clear every ack (never confirmed), so
        // re-applying the same config prompts again.
        conn.execute(
            "UPDATE node_firewall SET pending_expires_at = ?1 WHERE node_id = 1",
            params![now - 60_000],
        )
        .unwrap();
        let row = load_firewall_row(&conn, 1).unwrap();
        assert!(row.pending_config.is_none());
        assert!(
            row.warning_acks.is_empty(),
            "never-confirmed candidate acks must not revive after rollback"
        );
        assert!(
            load_firewall_row(&conn, 1)
                .unwrap()
                .warning_acks
                .is_empty(),
            "pruning is persisted"
        );

        // 2: no previous candidate on a never-confirmed node:
        // pending cleared and every ack pruned immediately.
        let row = load_firewall_row(&conn, 2).unwrap();
        assert!(row.pending_config.is_none());
        assert!(row.warning_acks.is_empty(), "never-confirmed acks cleared");

        // 3: confirmed node keeps only the snapshot-bound ack.
        let row = load_firewall_row(&conn, 3).unwrap();
        assert!(row.pending_config.is_none());
        assert_eq!(row.warning_acks, vec![snapshot_ack]);
    }

    #[test]
    fn ssh_state_change_refreshes_warning_snapshot() {
        // FW-45(2): setting key-only confirmation removes
        // ssh_any_source from the snapshot; clearing (state
        // back to unknown) brings it back — immediately.
        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, port, created_time)
             VALUES (1, 'n1', 's1', '192.0.2.1', '1-65535', 0)",
            [],
        )
        .unwrap();
        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "ssh".into(),
                name: "ssh".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "52021".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json,
                                        pending_config_json, last_error, updated_time,
                                        warning_acks_json, last_warnings_json)
             VALUES (1, 1, 1, ?1, '', '', 0, '[]', '[]')",
            params![serde_json::to_string(&cfg).unwrap()],
        )
        .unwrap();
        let probe = FirewallHostProbe {
            ssh_ports: vec![52021],
            ..Default::default()
        };
        let row = load_firewall_row(&conn, 1).unwrap();
        // Unknown auth: SSH warning present.
        let warnings = refresh_warning_snapshot_after_ssh_state_change(
            &conn,
            1,
            "4.0.0-test",
            6365,
            &row,
            &cfg,
            Some(&probe),
            SshAuthState::Unknown,
        )
        .expect("snapshot refreshed");
        assert!(warnings.iter().any(|w| w.kind == "ssh_any_source"));
        assert!(load_firewall_row(&conn, 1)
            .unwrap()
            .last_warnings
            .iter()
            .any(|w| w.kind == "ssh_any_source"));
        // Key-only confirmed: warning suppressed in snapshot.
        let row = load_firewall_row(&conn, 1).unwrap();
        let warnings = refresh_warning_snapshot_after_ssh_state_change(
            &conn,
            1,
            "4.0.0-test",
            6365,
            &row,
            &cfg,
            Some(&probe),
            SshAuthState::KeyOnlyConfirmed,
        )
        .expect("snapshot refreshed");
        assert!(!warnings.iter().any(|w| w.kind == "ssh_any_source"));
        assert!(!load_firewall_row(&conn, 1)
            .unwrap()
            .last_warnings
            .iter()
            .any(|w| w.kind == "ssh_any_source"));
        // Password enabled (confirmation revoked): back.
        let row = load_firewall_row(&conn, 1).unwrap();
        let warnings = refresh_warning_snapshot_after_ssh_state_change(
            &conn,
            1,
            "4.0.0-test",
            6365,
            &row,
            &cfg,
            Some(&probe),
            SshAuthState::PasswordEnabled,
        )
        .expect("snapshot refreshed");
        assert!(warnings.iter().any(|w| w.kind == "ssh_any_source"));
        // Pending candidate / config mismatch: no snapshot
        // write (next GET/sync recomputes authoritatively).
        let mut pending_row = load_firewall_row(&conn, 1).unwrap();
        pending_row.pending_config = Some(cfg.clone());
        assert!(refresh_warning_snapshot_after_ssh_state_change(
            &conn,
            1,
            "4.0.0-test",
            6365,
            &pending_row,
            &cfg,
            Some(&probe),
            SshAuthState::KeyOnlyConfirmed,
        )
        .is_none());
    }

    #[test]
    fn batch4_panel_fixes() {
        // FW-25(2) panel port parsing.
        assert_eq!(panel_port_of("127.0.0.1:7000"), 7000);
        assert_eq!(panel_port_of("[::1]:7001"), 7001);
        assert_eq!(panel_port_of(":7002"), 7002);
        assert_eq!(panel_port_of("localhost:7003"), 7003);
        assert_eq!(panel_port_of("garbage"), 6365);
        assert_eq!(panel_port_of("127.0.0.1:0"), 6365);

        // FW-29(2) ShadowTLS-wrapped SS is TCP-only.
        assert_eq!(inbound_protocol_transport_kind(
            "shadowsocks", "{}", r#"{"udp":true}"#, r#"{"type":"shadowtls"}"#), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind(
            "shadowsocks", "{}", r#"{"udp":true,"plugin":"shadow-tls;host=x"}"#, "{}"), Some("tcp"));
        assert_eq!(inbound_protocol_transport_kind(
            "shadowsocks", "{}", r#"{"udp":true}"#, r#"{"type":"tls"}"#), Some("both"));

        // FW-48(6) explicit empty snapshot supersedes legacy.
        let legacy = "规则「x」将 SSH 端口 22 对任意来源放行";
        assert_eq!(firewall_badge_state(legacy, "", "[]").2, 1);
        assert_eq!(firewall_badge_state(legacy, "[]", "[]").2, 0);
        assert!(!firewall_badge_state(legacy, "[]", "[]").0);
        assert_eq!(firewall_badge_state_for_enabled(false, legacy, "[]", "[]").2, 0);
        assert_eq!(firewall_badge_state_for_enabled(false, legacy, "", "[]").2, 1);

        let (pool, _) = init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, version, created_time)
             VALUES (7, 'old', 's7', '192.0.2.7', '4.3.33', ?1)",
            params![now],
        ).unwrap();
        // FW-25(1): old agent + managed range overlapping SSH
        // with empty listen_addrs degrades.
        let mut plan = FirewallPlan::default();
        plan.config.enabled = true;
        plan.ssh_ports = vec![52021];
        plan.panel_port = 7000;
        plan.managed_ports = vec![FirewallManagedPort {
            protocol: "both".into(), port: "52000-52100".into(),
            source: "inbound:x".into(), ..Default::default()
        }];
        let (refuse, degrade) = old_agent_firewall_gate(&conn, 7, "4.3.34", &plan);
        assert!(refuse.is_none());
        assert!(degrade.unwrap().contains("敏感端口"));
        // Custom panel port overlap also degrades; UDP-only
        // overlap does not (sensitive set is TCP).
        plan.managed_ports[0].port = "7000".into();
        assert!(old_agent_firewall_gate(&conn, 7, "4.3.34", &plan).1.is_some());
        plan.managed_ports[0].protocol = "udp".into();
        assert!(old_agent_firewall_gate(&conn, 7, "4.3.34", &plan).1.is_none());
        plan.managed_ports[0].protocol = "tcp".into();
        plan.managed_ports[0].port = "443".into();
        assert!(old_agent_firewall_gate(&conn, 7, "4.3.34", &plan).1.is_none());

        // FW-26: oldest due node beyond 200 recent rows is
        // selected; recent rows do not starve it.
        for id in 100..=310 {
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (?1, 'n', 's' || ?1, '192.0.2.1', ?2)",
                params![id, now],
            ).unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, updated_time)
                 VALUES (?1, 1, 1, '{}', ?2)",
                params![id, now],
            ).unwrap();
        }
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, created_time)
             VALUES (999, 'old-due', 's999', '192.0.2.9', ?1)",
            params![now],
        ).unwrap();
        conn.execute(
            "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, updated_time)
             VALUES (999, 1, 1, '{}', ?1)",
            params![now - 60 * 60 * 1000],
        ).unwrap();
        let online: Vec<i64> = (100..=310).chain([999]).collect();
        assert_eq!(reconcile_candidate_ids(&conn, now, &online), vec![999]);
    }
}
