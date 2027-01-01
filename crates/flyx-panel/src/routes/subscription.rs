use crate::kernel::share::parse_import_text_report_split;
use crate::kernel::render::{
    ensure_client_credential_result, reconcile_subscription_access,
    rotate_single_credential_inbound_ids_if_unshared_result,
    rotate_single_credential_inbounds_result,
    selector_inbound_ids, subscription_is_active, subscription_owner_active,
    subscription_owner_active_quota, sync_all_kernels,
};
use crate::kernel::subscription::{
    apply_template, apply_template_pipeline, builder_to_content, chain_role, collect_subscription_nodes,
    collect_subscription_nodes_ex, detect_client_format, explicit_format_known,
    node_meta_i64, node_meta_str, preview_format_report, required_min_client_version,
    node_order_key, parse_id_list, qure_icon, region_display, render_subscription_body,
    render_subscription_body_pipeline, summarize_template, template_catalog_json,
    template_service_groups, validate_subscription_options, SubInfo, MAX_ID_LIST,
    TEMPLATE_CATEGORIES,
};

fn preview_items(nodes: &[crate::kernel::share::ShareNode]) -> Vec<Value> {
    nodes.iter().map(|n| {
        let original = node_meta_str(n, "_original");
        let mut item = json!({
            "id": n.id,
            "name": n.name,
            "original": if original.is_empty() { n.name.clone() } else { original.to_string() },
            "region": region_display(&n.region, &n.name),
            "protocol": n.protocol,
            "line": if node_meta_str(n, "_line") == "relay" { "relay" } else { "direct" },
            "orderKey": node_order_key(n),
            "sourceId": node_meta_i64(n, "_sourceId"),
            "own": node_meta_i64(n, "_sourceId") == 0 && !n.extra.get("_external").and_then(|v| v.as_bool()).unwrap_or(false),
        });
        let role = chain_role(n);
        if !role.is_empty() { item["chain"] = json!(role); }
        item
    }).collect()
}

/// Remove a deleted id from a CSV/JSON id-list column across a
/// table (dangling group/source/inbound references after a
/// delete must not silently keep pointing at a reused id).
pub(crate) fn prune_id_refs(
    conn: &rusqlite::Connection,
    table: &str,
    column: &str,
    removed: i64,
) -> Result<usize, String> {
    // Minimal/legacy schemas may lack the referencing table;
    // nothing to prune then.
    let table_exists: bool = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);
    if !table_exists {
        return Ok(0);
    }
    let rows: Vec<(i64, String)> = {
        let mut stmt = conn
            .prepare(&format!("SELECT id, {column} FROM {table}"))
            .map_err(|e| e.to_string())?;
        let mapped = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| e.to_string())?;
        mapped.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };
    let mut changed = 0usize;
    for (row_id, raw) in rows {
        let ids = parse_id_list(&raw);
        if !ids.contains(&removed) {
            continue;
        }
        let kept: Vec<i64> = ids.into_iter().filter(|i| *i != removed).collect();
        conn.execute(
            &format!("UPDATE {table} SET {column} = ?1 WHERE id = ?2"),
            params![serde_json::to_string(&kept).unwrap_or_else(|_| "[]".into()), row_id],
        )
        .map_err(|e| e.to_string())?;
        changed += 1;
    }
    Ok(changed)
}

/// Validate selector id lists reference existing rows.
fn validate_selector_ids(
    conn: &rusqlite::Connection,
    group_ids: &str,
    inbound_ids: &str,
    source_ids: &str,
) -> Result<(), String> {
    for (label, table, raw) in [
        ("节点组", "node_group", group_ids),
        ("入站", "node_inbound", inbound_ids),
        ("订阅源", "remote_source", source_ids),
    ] {
        for id in parse_id_list(raw) {
            let exists: i64 = conn
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE id = ?1"),
                    params![id],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            if exists == 0 {
                return Err(format!("{label} {id} 不存在，无法保存（悬空引用）"));
            }
        }
    }
    Ok(())
}

fn available_regions(conn: &rusqlite::Connection) -> Vec<String> {
    let nodes = collect_subscription_nodes(conn, "", true, "", "", "{}");
    let mut seen = HashSet::new();
    let mut regions: Vec<String> = Vec::new();
    for n in &nodes {
        let display = region_display(&n.region, &n.name);
        if seen.insert(display.clone()) { regions.push(display); }
    }
    regions.sort();
    regions
}

fn rule_group_list() -> Vec<Value> {
    TEMPLATE_CATEGORIES.iter()
        .filter(|c| c.key != "noncn")
        .map(|c| json!({"key": c.key, "name": c.name}))
        .collect()
}
use crate::routes::helpers::{
    bool_field, encode_tags_field, err_code, err_msg, extract_client_ip, fetch_http_bytes,
    fetch_https_bytes,
    i64_field, i64_vec_field, ok, ok_empty, parse_tags_vec, str_field, traffic_range_since_sec,
    ApiResult,
};
use crate::middleware::AuthUser;
use crate::state::AppState;
use crate::subscription_crypto::{self, CredentialKind};
use axum::{
    extract::{ConnectInfo, Extension, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// After any subscription mutation, push credential changes to agents:
/// reconcile handles deactivation rotation, sync_all covers selector or
/// credential changes that are not activity transitions.
/// Admin opt-in (`fetch_allow_local`): subscription sources, URL
/// templates and icon libraries may be fetched from loopback/private
/// addresses (e.g. a same-host Sub-Store). Metadata stays blocked in
/// the fetch helper regardless.
fn fetch_allow_local(state: &AppState) -> bool {
    state
        .db
        .get()
        .ok()
        .and_then(|conn| crate::db::get_config_value(&conn, "fetch_allow_local"))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
}

/// Await credential/access delivery after a subscription-side
/// mutation and report failure honestly. The old fire-and-forget
/// spawn returned plain success before (and regardless of)
/// delivery, so a revoked credential could keep working on an
/// unsynced node under a "saved" report. Offline nodes fail
/// fast in `send_command`; a hung agent is bounded by the
/// per-kernel command timeout, same as credential rotation.
async fn access_sync_error(state: &AppState) -> Option<String> {
    reconcile_subscription_access(state).await;
    if sync_all_kernels(state).await {
        None
    } else {
        Some("部分内核同步失败，旧凭据/旧配置在未同步节点上仍可用".to_string())
    }
}

/// Code-0 response whose payload is saved but whose kernel
/// delivery failed: warning `msg` plus `syncError` in the data.
fn ok_with_sync_error(mut data: Value, sync_error: Option<String>) -> ApiResult {
    match sync_error {
        None => ok(data),
        Some(e) => {
            let msg = format!("已保存，但下发到节点失败（节点仍运行旧配置）: {e}");
            if let Some(obj) = data.as_object_mut() {
                obj.insert("syncError".into(), json!(e));
            }
            Json(flyx_common::api::ApiResponse {
                code: 0,
                msg,
                ts: Utc::now().timestamp_millis(),
                data: Some(data),
            })
        }
    }
}


/// M19: hard caps for one remote subscription source. Excess nodes are
/// truncated (not rejected wholesale, so a slightly-too-large legitimate
/// source keeps working) and the truncation is recorded in last_error.
pub(crate) const MAX_REMOTE_SOURCE_NODES: usize = 3000;
const MAX_NODE_NAME_CHARS: usize = 256;
const MAX_NODE_SERVER_CHARS: usize = 255;
const MAX_NODE_PROTOCOL_CHARS: usize = 32;
const MAX_NODE_JSON_BYTES: usize = 8192;

/// Why sanitize dropped parsed nodes, counted by reason so the
/// wording can name each cause (and mention the node cap only
/// when the cap actually dropped something).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SanitizeCounts {
    pub over_cap: usize,
    pub duplicate: usize,
    pub invalid: usize,
}

impl SanitizeCounts {
    pub(crate) fn total(&self) -> usize {
        self.over_cap + self.duplicate + self.invalid
    }

    /// One-line accounting: 解析成功 / 入库 (or 可用 when the
    /// batch was rejected and nothing landed) / 去重 / 无效 /
    /// 超上限. The cap figure appears only with an over-cap
    /// drop. `cap_label` is 单源上限 (remote) or 单次上限
    /// (manual). None when nothing was dropped.
    pub(crate) fn note(
        &self,
        parsed_total: usize,
        kept: usize,
        applied: bool,
        cap_label: &str,
    ) -> Option<String> {
        if self.total() == 0 {
            return None;
        }
        let mut parts = vec![
            format!("解析成功 {parsed_total} 个"),
            if applied {
                format!("入库 {kept} 个")
            } else {
                format!("可用 {kept} 个")
            },
        ];
        if self.duplicate > 0 {
            parts.push(format!("去重 {} 个", self.duplicate));
        }
        if self.invalid > 0 {
            parts.push(format!("无效 {} 个", self.invalid));
        }
        if self.over_cap > 0 {
            parts.push(format!(
                "超上限 {} 个（{cap_label} {MAX_REMOTE_SOURCE_NODES}）",
                self.over_cap
            ));
        }
        Some(parts.join("，"))
    }
}

/// Dedupe + field caps for remote-source nodes.
/// Returns (kept, dropped-by-reason).
pub(crate) fn sanitize_remote_nodes(
    nodes: Vec<crate::kernel::share::ShareNode>,
) -> (Vec<crate::kernel::share::ShareNode>, SanitizeCounts) {
    sanitize_import_nodes(nodes, true)
}

/// Field caps + count cap for a manual import. Unlike a remote
/// source (where the same node listed twice is one node), a
/// manual import keeps duplicates the operator pasted — but it
/// gets the same hard caps, so a 2 MB paste cannot insert an
/// unbounded number of rows or oversized JSON blobs.
/// Returns (kept, dropped-by-reason).
pub(crate) fn sanitize_manual_import_nodes(
    nodes: Vec<crate::kernel::share::ShareNode>,
) -> (Vec<crate::kernel::share::ShareNode>, SanitizeCounts) {
    sanitize_import_nodes(nodes, false)
}

fn sanitize_import_nodes(
    nodes: Vec<crate::kernel::share::ShareNode>,
    dedupe: bool,
) -> (Vec<crate::kernel::share::ShareNode>, SanitizeCounts) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut kept = Vec::new();
    let mut counts = SanitizeCounts::default();
    for mut n in nodes {
        // Reason order matters for honest counts: a node that is
        // invalid or a duplicate is not an over-cap drop just
        // because it arrived after the cap filled, and valid
        // unique nodes behind junk still get their slots.
        fn json_has_control(v: &serde_json::Value) -> bool {
            match v {
                serde_json::Value::String(s) => s.chars().any(|c| c.is_control()),
                serde_json::Value::Array(items) => items.iter().any(json_has_control),
                serde_json::Value::Object(map) => map
                    .iter()
                    .any(|(k, v)| k.chars().any(|c| c.is_control()) || json_has_control(v)),
                _ => false,
            }
        }
        if n.server.trim().is_empty()
            || n.server.chars().count() > MAX_NODE_SERVER_CHARS
            || n.protocol.chars().count() > MAX_NODE_PROTOCOL_CHARS
            || n.port == 0
            || n.server.chars().any(|c| c.is_control())
            || n.protocol.chars().any(|c| c.is_control())
            || n.name.chars().any(|c| c.is_control())
            || n.settings.to_string().len() > MAX_NODE_JSON_BYTES
            || n.transport.to_string().len() > MAX_NODE_JSON_BYTES
            || n.security.to_string().len() > MAX_NODE_JSON_BYTES
            || json_has_control(&n.settings)
            || json_has_control(&n.transport)
            || json_has_control(&n.security)
        {
            counts.invalid += 1;
            continue;
        }
        if n.name.chars().count() > MAX_NODE_NAME_CHARS {
            n.name = n.name.chars().take(MAX_NODE_NAME_CHARS).collect();
        }
        // Full-shape identity: same endpoint+credential with a
        // different transport/security/settings is a different
        // node, not a duplicate. Canonical form: protocol
        // alias/case variants (`hy2` vs `hysteria2`) and JSON
        // key order do not make two copies of one node distinct.
        fn canonical_json(v: &serde_json::Value) -> String {
            match v {
                serde_json::Value::Object(map) => {
                    let mut keys: Vec<&String> = map.keys().collect();
                    keys.sort();
                    let parts: Vec<String> = keys
                        .iter()
                        .map(|k| {
                            format!(
                                "{}:{}",
                                serde_json::Value::String((*k).clone()),
                                canonical_json(&map[*k])
                            )
                        })
                        .collect();
                    format!("{{{}}}", parts.join(","))
                }
                serde_json::Value::Array(items) => {
                    let parts: Vec<String> =
                        items.iter().map(canonical_json).collect();
                    format!("[{}]", parts.join(","))
                }
                other => other.to_string(),
            }
        }
        let key = format!(
            "{}|{}|{}|{}|{}|{}",
            crate::kernel::share::normalize_protocol(&n.protocol),
            n.server.trim().to_ascii_lowercase(),
            n.port,
            canonical_json(&n.transport),
            canonical_json(&n.security),
            canonical_json(&n.settings)
        );
        if dedupe && seen.contains(&key) {
            counts.duplicate += 1;
            continue;
        }
        if kept.len() >= MAX_REMOTE_SOURCE_NODES {
            counts.over_cap += 1;
            continue;
        }
        if dedupe {
            seen.insert(key);
        }
        kept.push(n);
    }
    (kept, counts)
}

/// Sanitized one-line summary of import warnings for storage in
/// `remote_source.last_error`. Raw warnings can embed the whole
/// skipped line — share links carry credentials — so the stored
/// form is counts by fixed category only, never any substring of
/// the warning itself. (The refresh response still returns the
/// raw warnings to the admin who supplied the source.)
/// One collapsed warning entry: the `[skipped]`/`[degraded]` tag
/// the importer stamps, the body, and the `×N` collapse count
/// (only ever appended for N > 1, so a trailing `×1` is literal
/// warning text, not a count).
fn warning_parts(w: &str) -> (Option<&'static str>, &str, usize) {
    let (tag, body) = if let Some(rest) = w.strip_prefix("[skipped] ") {
        (Some("skipped"), rest)
    } else if let Some(rest) = w.strip_prefix("[degraded] ") {
        (Some("degraded"), rest)
    } else {
        (None, w)
    };
    if let Some((head, n)) = body.rsplit_once(" ×") {
        if let Ok(n) = n.trim().parse::<usize>() {
            if n > 1 {
                return (tag, head, n);
            }
        }
    }
    (tag, body, 1)
}


/// Real total a collapsed warning list represents (`×N` counts N).
pub(crate) fn import_warning_total(warnings: &[String]) -> usize {
    warnings.iter().map(|w| warning_parts(w).2).sum()
}

/// Hard bounds for warnings returned to the admin. The importer
/// collapses exact duplicates, but distinct bad lines each carry
/// their whole source line, so a 10 MB remote body could otherwise
/// echo back as an unbounded list of unbounded strings. At most
/// 100 entries of 512 chars are returned; overflow folds into one
/// summary entry whose `×N` keeps the represented total exact, so
/// counts derived from the bounded list still agree with the
/// pre-bound total. (Storage never sees these raw strings at all:
/// `summarize_import_warnings` is counts-only.)
pub(crate) const MAX_IMPORT_WARNING_ENTRIES: usize = 100;
pub(crate) const MAX_IMPORT_WARNING_CHARS: usize = 512;

fn truncate_warning(w: &str) -> String {
    if w.chars().count() <= MAX_IMPORT_WARNING_CHARS {
        return w.to_string();
    }
    let (tag, body, n) = warning_parts(w);
    let prefix = match tag {
        Some("skipped") => "[skipped] ",
        Some(_) => "[degraded] ",
        None => "",
    };
    let suffix = if n > 1 { format!(" ×{n}") } else { String::new() };
    let budget = MAX_IMPORT_WARNING_CHARS
        .saturating_sub(prefix.chars().count() + suffix.chars().count() + 1);
    let head: String = body.chars().take(budget).collect();
    format!("{prefix}{head}…{suffix}")
}

pub(crate) fn bound_import_warnings(warnings: &[String]) -> Vec<String> {
    if warnings.len() <= MAX_IMPORT_WARNING_ENTRIES {
        return warnings.iter().map(|w| truncate_warning(w)).collect();
    }
    // Overflow folds into one summary entry per tag present:
    // tagging a mixed overflow with the first entry's tag
    // re-bucketed every degraded warning behind it as skipped
    // (the tag is authoritative in summarize_import_warnings),
    // so counts derived from the bounded list disagreed with
    // the pre-bound totals. Reserve room for both summaries
    // only when the overflow actually carries both tags.
    let mixed = warnings[MAX_IMPORT_WARNING_ENTRIES - 1..]
        .iter()
        .any(|w| warning_parts(w).0 == Some("degraded"))
        && warnings[MAX_IMPORT_WARNING_ENTRIES - 1..]
            .iter()
            .any(|w| warning_parts(w).0 != Some("degraded"));
    let keep = MAX_IMPORT_WARNING_ENTRIES - if mixed { 2 } else { 1 };
    let mut out: Vec<String> = warnings[..keep].iter().map(|w| truncate_warning(w)).collect();
    let overflow = &warnings[keep..];
    for (tag_name, tag_prefix) in [("skipped", "[skipped] "), ("degraded", "[degraded] ")] {
        let group: Vec<&String> = overflow
            .iter()
            .filter(|w| {
                // Untagged entries count as skipped, matching
                // summarize_import_warnings' list default for
                // the skipped list these summaries ride in.
                warning_parts(w).0.unwrap_or("skipped") == tag_name
            })
            .collect();
        if group.is_empty() {
            continue;
        }
        let group_total: usize = group.iter().map(|w| warning_parts(w).2).sum();
        let suffix = if group_total > 1 {
            format!(" ×{group_total}")
        } else {
            String::new()
        };
        // The number in the text is the real represented total
        // (collapsed ×N entries count N), matching the suffix:
        // counting folded entries here made the two disagree.
        out.push(format!(
            "{tag_prefix}其余 {group_total} 条导入提示已省略（单次最多返回 {MAX_IMPORT_WARNING_ENTRIES} 条）{suffix}"
        ));
    }
    out
}

/// Structured category of one skipped warning, matched on the
/// importer's known shapes (anchored prefix/suffix), never on a
/// bare substring: a node *named* "unsupported empty node" must
/// not land in the wrong bucket because its name rides in front
/// of the reason. Anything unrecognized counts as other.
#[derive(Clone, Copy, PartialEq)]
enum SkipCategory {
    Unrecognized,
    Unsupported,
    NoHostPort,
    Empty,
    QuantumultX,
    WireGuard,
    Other,
}

fn skip_category(body: &str) -> SkipCategory {
    let body = body.trim();
    if body == "line skipped (unrecognized)"
        || body.starts_with("line skipped (unrecognized):")
        || body.starts_with("line skipped (unrecognized) ")
    {
        SkipCategory::Unrecognized
    } else if body.starts_with("share link skipped (unsupported)")
        || body.ends_with("not supported, node skipped")
        || body.ends_with("is not supported on import, node skipped")
        || body.ends_with("skipped (unsupported or incomplete)")
    {
        SkipCategory::Unsupported
    } else if body.ends_with("line skipped: Quantumult X format is not imported") {
        SkipCategory::QuantumultX
    } else if body.ends_with("WireGuard peer without endpoint skipped")
        || body.ends_with("has no usable peer")
        || body.ends_with("wireguard line without section-name or peers skipped")
        || body.ends_with("not found, node skipped")
    {
        SkipCategory::WireGuard
    } else if body.ends_with("line without host/port skipped") {
        SkipCategory::NoHostPort
    } else if body.ends_with("empty node line skipped")
        || body == "empty line skipped"
    {
        SkipCategory::Empty
    } else {
        SkipCategory::Other
    }
}

fn summarize_import_warnings(skipped: &[String], degraded: &[String]) -> String {
    summarize_import_warnings_applied(skipped, degraded, true, false)
}

/// `applied` is false when the whole batch was rejected after
/// parsing (zero usable nodes / drastic-collapse guard): the
/// degraded nodes were NOT imported then, and claiming
/// 节点已导入 in the stored summary mislabelled a rejected
/// refresh as a degraded-but-imported success.
fn summarize_import_warnings_applied(
    skipped: &[String],
    degraded: &[String],
    applied: bool,
    // Sanitize dropped some parsed nodes: a degraded note may
    // belong to a dropped node, so claiming 节点已导入 for all
    // of them would overstate what landed.
    degraded_may_be_dropped: bool,
) -> String {
    // The importer's tag is authoritative when present: a warning
    // is counted in exactly one bucket even if a caller handed it
    // over in the wrong list. Untagged entries keep their list's
    // bucket. Counts are the real collapsed totals.
    let mut skip_counts = [0usize; 7];
    let mut skip_total = 0usize;
    let mut degraded_total = 0usize;
    // The same tagged warning mirrored into both lists is one
    // warning, not two: counting both copies double-counted
    // every degraded note a caller handed over in both fields.
    let mirrored: std::collections::HashSet<&str> = skipped
        .iter()
        .map(|w| w.as_str())
        .filter(|w| warning_parts(w).0.is_some())
        .collect();
    for (list_is_degraded, warnings) in [(false, skipped), (true, degraded)] {
        for w in warnings {
            if list_is_degraded && mirrored.contains(w.as_str()) {
                continue;
            }
            let (tag, body, n) = warning_parts(w);
            let is_degraded = match tag {
                Some("degraded") => true,
                Some(_) => false,
                None => list_is_degraded,
            };
            if is_degraded {
                degraded_total += n;
            } else {
                skip_total += n;
                skip_counts[skip_category(body) as usize] += n;
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    if skip_total > 0 {
        let mut parts: Vec<String> = Vec::new();
        for (label, count) in [
            ("无法识别", skip_counts[SkipCategory::Unrecognized as usize]),
            ("不支持的协议/格式", skip_counts[SkipCategory::Unsupported as usize]),
            ("缺少主机/端口", skip_counts[SkipCategory::NoHostPort as usize]),
            ("空节点", skip_counts[SkipCategory::Empty as usize]),
            ("Quantumult X 格式", skip_counts[SkipCategory::QuantumultX as usize]),
            ("WireGuard 无可用 peer", skip_counts[SkipCategory::WireGuard as usize]),
            ("其他无效", skip_counts[SkipCategory::Other as usize]),
        ] {
            if count > 0 {
                parts.push(format!("{label} {count}"));
            }
        }
        out.push(format!("导入跳过 {skip_total} 个（{}）", parts.join("，")));
    }
    if degraded_total > 0 {
        if applied && degraded_may_be_dropped {
            out.push(format!(
                "降级提示 {degraded_total} 个（部分对应节点可能已去重/无效/超上限，未必全部入库）"
            ));
        } else if applied {
            out.push(format!("降级提示 {degraded_total} 个（节点已导入）"));
        } else {
            out.push(format!(
                "降级提示 {degraded_total} 个（本次未应用，节点未导入）"
            ));
        }
    }
    out.join("；")
}

/// Redact a fetch/refresh error before storing it in
/// `last_error`: upstream errors can embed the source URL
/// (subscription URLs routinely carry tokens in the query), so
/// URLs are dropped wholesale and the remainder is truncated.
/// The unredacted error still goes back to the requesting admin.
/// Secret key names, normalized (lowercase, `-`/`_` removed) so
/// `api-key`, `api_key`, `apiKey` and `x-api-key`-style spellings
/// all match the same entry instead of leaking by punctuation.
/// Secret key names, normalized (lowercase, `-`/`_` removed) so
/// `api-key`, `api_key`, `apiKey` and `x-api-key`-style spellings
/// all match the same entry instead of leaking by punctuation.
/// Kept in step with kernel/render's last_error redactor.
const LAST_ERROR_SECRET_KEYS: &[&str] = &[
    "token", "accesstoken", "refreshtoken", "password", "passwd", "pwd",
    "pass", "secret", "clientsecret", "psk", "uuid", "privatekey",
    "realityprivatekey", "peerprivatekey", "presharedkey", "apikey",
    "xapikey", "accesskey", "auth", "authtoken", "authorization",
    "credential", "credentials", "key", "shadowtlspassword",
    "shadowtlspass", "acmednskey", "acmednssecret", "decryption",
    "encryption", "obfspassword", "geckopassword",
    "salamanderpassword", "obfspass", "geckopass", "salamanderpass",
    "shadowtlspwd", "userkey", "cookie", "session", "sessionid",
];
/// Chinese credential labels (`密码：…`, `令牌 …`): agent/kernel
/// errors in this panel are Chinese-first, so an ASCII-only key
/// list leaked exactly the phrasing our own errors use.
const LAST_ERROR_SECRET_LABELS: &[&str] = &["密码", "令牌", "密钥", "私钥", "凭证"];

fn normalized_secret_key(raw: &str) -> String {
    raw.trim_matches(|c| {
        matches!(c, '"' | '\'' | '{' | '}' | ',' | '(' | ')' | '[' | ']' | '?' | '&')
    })
    .chars()
    .filter(|c| !matches!(c, '-' | '_'))
    .flat_map(|c| c.to_lowercase())
    .collect()
}

fn is_secret_key(raw: &str) -> bool {
    let trimmed = raw.trim_matches(|c| {
        matches!(c, '"' | '\'' | '{' | '}' | ',' | '(' | ')' | '[' | ']' | '?' | '&')
    });
    LAST_ERROR_SECRET_LABELS.contains(&trimmed)
        || LAST_ERROR_SECRET_KEYS.contains(&normalized_secret_key(raw).as_str())
}

/// A bare UUID is a node credential on its own (vless/vmess/tuic
/// user id), even with no `uuid=` label in front of it.
fn looks_like_uuid(token: &str) -> bool {
    let t = token.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '(' | ')' | '[' | ']'));
    let parts: Vec<&str> = t.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, part)| part.len() == *len && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Auth scheme word whose following token is the credential
/// (`Authorization: Bearer <v>` / `Authorization: Basic <v>`).
fn is_auth_scheme(token: &str) -> bool {
    let bare = token.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '(' | ')' | ':'));
    bare.eq_ignore_ascii_case("bearer") || bare.eq_ignore_ascii_case("basic")
}

pub(crate) fn redact_error_for_last_error(err: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut mask_next = false;
    for token in err.split_whitespace() {
        if mask_next {
            out.push("[已脱敏]".to_string());
            // "Authorization: Bearer <value>": the scheme word is
            // not the credential, the token after it is. (Basic
            // likewise: masking only "Basic" left the base64
            // credential itself in last_error.)
            mask_next = is_auth_scheme(token);
            continue;
        }
        let lower = token.to_ascii_lowercase();
        let bare = lower.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '(' | ')' | '[' | ']' | ':'));
        if token.contains("://")
            || token
                .split_once('@')
                .is_some_and(|(authority, _)| authority.contains(':'))
            || is_auth_scheme(bare)
            || lower.ends_with(":bearer")
            || lower.ends_with(":basic")
            || looks_like_uuid(token)
        {
            out.push("[已脱敏]".to_string());
            // "Authorization: Bearer <value>" / "(Bearer <value>)".
            mask_next = is_auth_scheme(bare)
                || lower.ends_with(":bearer")
                || lower.ends_with(":basic");
            continue;
        }
        // key=value / key:value / key：value / "key":"value"
        // assignments (attached values included), query pairs
        // riding in one token (a=1&api-key=…), and a bare secret
        // key/label whose value is the next token.
        let key_part = lower
            .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | '(' | ')' | '[' | ']'))
            .split(['=', ':', '：'])
            .next()
            .unwrap_or("");
        let query_secret = token.split('&').any(|pair| {
            pair.split(['=', ':', '：'])
                .next()
                .is_some_and(is_secret_key)
        });
        if is_secret_key(key_part) || query_secret {
            let attached = token
                .split_once(['=', ':', '：'])
                .map(|(_, v)| {
                    v.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '}' | ']'))
                        .to_string()
                })
                .filter(|v| !v.is_empty());
            if query_secret && !is_secret_key(key_part) {
                // A path/query token carrying a secret pair: the
                // path itself may embed a token segment, drop the
                // whole token rather than echoing its head.
                out.push("[已脱敏]".to_string());
            } else if let Some(value) = attached {
                let sep = if token.contains('=') { "=" } else { ":" };
                out.push(format!("{}{sep}[已脱敏]", normalized_secret_key(key_part)));
                // "Authorization:Basic <value>": the attached word
                // is the scheme, the credential is the next token.
                mask_next = is_auth_scheme(&value);
            } else {
                out.push(token.to_string());
                mask_next = true;
            }
            continue;
        }
        out.push(token.to_string());
    }
    let mut joined = out.join(" ");
    if joined.chars().count() > 300 {
        joined = joined.chars().take(300).collect::<String>() + "…";
    }
    joined
}

/// Does a stored `last_error` still carry credential material
/// (a share/source URL, a `token=`/`api-key:` pair, a bare UUID,
/// or a `user:pass@host` authority)? Legacy rows written before
/// redaction existed can; clean summaries must pass through
/// untouched so the scrub never rewrites legitimate messages.
/// Detection uses the same normalized key matching as the
/// redactor, so a row the scrub flags is a row it can clean.
fn last_error_needs_scrub(err: &str) -> bool {
    // Overlong legacy values (a whole warning list joined into
    // last_error by an old build) are rewritten truncated even
    // when no credential shape matches: every value this build
    // stores is a short counts summary or a 300-char redaction.
    if err.chars().count() > MAX_IMPORT_WARNING_CHARS {
        return true;
    }
    if err.contains("://") {
        return true;
    }
    let tokens: Vec<&str> = err.split_whitespace().collect();
    tokens.iter().enumerate().any(|(i, token)| {
        let lower = token.to_ascii_lowercase();
        let bare = lower.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '(' | ')' | '[' | ']' | ':'));
        if is_auth_scheme(bare) || lower.ends_with(":bearer") || lower.ends_with(":basic") {
            // Already-redacted "Bearer [已脱敏]" is clean.
            return tokens.get(i + 1).is_some_and(|next| *next != "[已脱敏]");
        }
        if looks_like_uuid(token) {
            return true;
        }
        if token
            .split_once('@')
            .is_some_and(|(authority, _)| authority.contains(':'))
        {
            return true;
        }
        // key=value / key:value / bare key / query pairs. A
        // value that is already the redaction marker is clean,
        // so scrubbing is idempotent instead of rewriting the
        // same row on every list.
        token.split('&').any(|pair| {
            let trimmed = pair
                .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | '(' | ')' | '[' | ']'));
            let key = trimmed.split(['=', ':', '：']).next().unwrap_or("");
            if !is_secret_key(key) {
                return false;
            }
            match trimmed.split_once(['=', ':', '：']) {
                Some((_, value)) => {
                    let value = value.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '}'));
                    if value.is_empty() {
                        // Bare `key:`/`key`: value is the next token.
                        tokens.get(i + 1).is_some_and(|next| *next != "[已脱敏]")
                    } else {
                        value.trim_end_matches(']') != "[已脱敏"
                            && value != "[已脱敏]"
                    }
                }
                None => tokens.get(i + 1).is_some_and(|next| *next != "[已脱敏]"),
            }
        })
    })
}

/// Redacted form of a stored `last_error` for responses: dirty
/// legacy values are redacted on read even before the scrub
/// migration below has rewritten them.
pub(crate) fn scrub_last_error_value(err: &str) -> String {
    if last_error_needs_scrub(err) {
        redact_error_for_last_error(err)
    } else {
        err.to_string()
    }
}

/// One-time-in-effect migration for legacy `last_error` values
/// that embed credentials: rewrite them redacted in place.
/// Runs on the list paths (cheap: only dirty rows are written,
/// and once clean they never match again). Returns how many
/// rows were rewritten; DB errors propagate to the caller,
/// which still redacts on read.
fn scrub_stored_last_errors(conn: &rusqlite::Connection) -> Result<usize, String> {
    let mut rewritten = 0usize;
    for table in ["remote_source", "subscription_template"] {
        let rows: Vec<(i64, String)> = {
            let mut stmt = conn
                .prepare(&format!("SELECT id, last_error FROM {table}"))
                .map_err(|e| format!("数据库错误：读取 {table}.last_error 失败: {e}"))?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| format!("数据库错误：读取 {table}.last_error 失败: {e}"))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("数据库错误：读取 {table}.last_error 失败: {e}"))?
        };
        for (id, last_error) in rows {
            if last_error_needs_scrub(&last_error) {
                conn.execute(
                    &format!("UPDATE {table} SET last_error = ?1 WHERE id = ?2"),
                    params![redact_error_for_last_error(&last_error), id],
                )
                .map_err(|e| format!("数据库错误：脱敏 {table}.last_error 失败: {e}"))?;
                rewritten += 1;
            }
        }
    }
    Ok(rewritten)
}

pub async fn subscription_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn.prepare("SELECT id FROM subscription ORDER BY pinned DESC, inx ASC, id ASC") else {
        return err_code(-2, "数据库错误");
    };
    let ids: Vec<i64> = stmt
        .query_map([], |r| r.get(0))
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    // Batch the 24h pull-IP counts in one GROUP BY instead of one query
    // per subscription, and cache node counts per identical selector so
    // listing N subscriptions no longer scans all inbounds N times.
    let since_24h = Utc::now().timestamp_millis() - 86_400_000;
    let pull_counts: HashMap<i64, i64> = conn
        .prepare(
            "SELECT subscription_id, COUNT(DISTINCT ip) FROM subscription_pull_log
             WHERE created_time >= ?1 AND blocked = 0 GROUP BY subscription_id",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(params![since_24h], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let mut count_cache: HashMap<String, usize> = HashMap::new();
    let list: Vec<Value> = ids
        .into_iter()
        .filter_map(|id| {
            load_subscription_item_cached(&conn, id, &mut count_cache, Some(&pull_counts))
        })
        .collect();

    ok(json!({
        "items": list,
        "regions": available_regions(&conn),
        "ruleGroups": rule_group_list(),
    }))
}

/// A single-row write must affect exactly one row: 0 means the
/// row does not exist, an error means the write did not happen.
/// Neither may be reported as success.
fn ensure_one_affected(
    result: Result<usize, rusqlite::Error>,
    missing_msg: &str,
) -> Result<(), String> {
    match result {
        Ok(1) => Ok(()),
        Ok(_) => Err(missing_msg.to_string()),
        Err(e) => Err(format!("数据库错误: {e}")),
    }
}

pub async fn subscription_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    if name.is_empty() {
        return err_msg("订阅名称不能为空");
    }
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    // Editing/toggling must not clear fields the caller omitted
    // (sourceAll/inboundIds/sourceIds/userId were wiped by the
    // editor payload): missing keys keep the stored value.
    struct OldSubFields {
        group_ids: String,
        source_all: i32,
        inbound_ids: String,
        source_ids: String,
        options: String,
        user_id: i64,
        expire_time: i64,
        enabled: i32,
        traffic_limit: i64,
        reset_day: i64,
        max_online_ips: i64,
        ip_action: String,
        ip_suspend_minutes: i64,
        max_pull_ips: i64,
        remark: String,
        pinned: i32,
        group_name: String,
        tags: String,
    }
    let old_fields: Option<OldSubFields> = if id > 0 {
        conn.query_row(
            "SELECT group_ids, source_all, inbound_ids, source_ids, options, user_id,
                    expire_time, enabled, traffic_limit, reset_day, max_online_ips,
                    ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned,
                    group_name, tags
             FROM subscription WHERE id = ?1",
            params![id],
            |r| {
                Ok(OldSubFields {
                    group_ids: r.get(0)?,
                    source_all: r.get(1)?,
                    inbound_ids: r.get(2)?,
                    source_ids: r.get(3)?,
                    options: r.get(4)?,
                    user_id: r.get(5)?,
                    expire_time: r.get(6)?,
                    enabled: r.get(7)?,
                    traffic_limit: r.get(8)?,
                    reset_day: r.get(9)?,
                    max_online_ips: r.get(10)?,
                    ip_action: r.get(11)?,
                    ip_suspend_minutes: r.get(12)?,
                    max_pull_ips: r.get(13)?,
                    remark: r.get(14)?,
                    pinned: r.get(15)?,
                    group_name: r.get(16)?,
                    tags: r.get(17)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    } else {
        None
    };
    let group_ids = if req.get("groupIds").is_some() {
        join_id_vec(req.get("groupIds"))
    } else {
        old_fields.as_ref().map(|f| f.group_ids.clone()).unwrap_or_default()
    };
    let inbound_ids = if req.get("inboundIds").is_some() {
        join_id_vec(req.get("inboundIds"))
    } else {
        old_fields.as_ref().map(|f| f.inbound_ids.clone()).unwrap_or_default()
    };
    let source_ids = if req.get("sourceIds").is_some() {
        join_id_vec(req.get("sourceIds"))
    } else {
        old_fields.as_ref().map(|f| f.source_ids.clone()).unwrap_or_default()
    };
    let source_all = if req.get("sourceAll").is_some() {
        bool_field(&req, &["sourceAll"], false)
    } else {
        old_fields.as_ref().is_some_and(|f| f.source_all != 0)
    };
    let user_id = if req.get("userId").is_some() {
        i64_field(&req, &["userId"], 0)
    } else {
        old_fields.as_ref().map(|f| f.user_id).unwrap_or(0)
    };
    let options = req
        .get("options")
        .map(|v| v.to_string())
        .unwrap_or_else(|| {
            old_fields
                .as_ref()
                .map(|f| f.options.clone())
                .unwrap_or_else(|| "{}".into())
        });
    // Absent fields keep their stored values on update: a partial
    // save (rename/toggle) must not wipe quota/expiry or re-enable a
    // disabled subscription.
    let expire_time = if req.get("expireTime").is_some() {
        i64_field(&req, &["expireTime"], 0)
    } else {
        old_fields.as_ref().map(|f| f.expire_time).unwrap_or(0)
    };
    let enabled = if req.get("enabled").is_some() {
        bool_field(&req, &["enabled"], true)
    } else {
        old_fields.as_ref().map(|f| f.enabled != 0).unwrap_or(true)
    };
    let traffic_limit = if req.get("trafficLimit").is_some() {
        i64_field(&req, &["trafficLimit"], 0)
    } else {
        old_fields.as_ref().map(|f| f.traffic_limit).unwrap_or(0)
    };
    let reset_day = if req.get("resetDay").is_some() {
        i64_field(&req, &["resetDay"], 0)
    } else {
        old_fields.as_ref().map(|f| f.reset_day).unwrap_or(0)
    };
    let max_online_ips = if req.get("maxOnlineIps").is_some() {
        i64_field(&req, &["maxOnlineIps"], 0)
    } else {
        old_fields.as_ref().map(|f| f.max_online_ips).unwrap_or(0)
    };
    let ip_action = if req.get("ipAction").is_some() {
        str_field(&req, &["ipAction"])
    } else {
        old_fields.as_ref().map(|f| f.ip_action.clone()).unwrap_or_default()
    };
    if !ip_action.is_empty() && !matches!(ip_action.as_str(), "alert" | "suspend" | "disable") {
        return err_msg("ipAction 无效（应为 alert / suspend / disable）");
    }
    let ip_suspend_minutes = if req.get("ipSuspendMinutes").is_some() {
        let v = i64_field(&req, &["ipSuspendMinutes"], 0);
        if v < 0 {
            return err_msg("ipSuspendMinutes 不能为负数");
        }
        v
    } else {
        old_fields.as_ref().map(|f| f.ip_suspend_minutes).unwrap_or(0)
    };
    let max_pull_ips = if req.get("maxPullIps").is_some() {
        i64_field(&req, &["maxPullIps"], 0)
    } else {
        old_fields.as_ref().map(|f| f.max_pull_ips).unwrap_or(0)
    };
    let remark = if req.get("remark").is_some() {
        str_field(&req, &["remark"])
    } else {
        old_fields.as_ref().map(|f| f.remark.clone()).unwrap_or_default()
    };
    let pinned = if req.get("pinned").is_some() {
        bool_field(&req, &["pinned"], false)
    } else {
        old_fields.as_ref().map(|f| f.pinned != 0).unwrap_or(false)
    };
    let group_name = if req.get("group").is_some() || req.get("groupName").is_some() {
        str_field(&req, &["group", "groupName"])
    } else {
        old_fields.as_ref().map(|f| f.group_name.clone()).unwrap_or_default()
    };
    let tags = if req.get("tags").is_some() {
        encode_tags_field(&req)
    } else {
        old_fields.as_ref().map(|f| f.tags.clone()).unwrap_or_default()
    };
    if let Err(e) = validate_selector_ids(&conn, &group_ids, &inbound_ids, &source_ids) {
        return err_msg(e);
    }
    if let Err(e) = validate_subscription_options(&options) {
        return err_msg(e.as_str());
    }
    for key in ["groupIds", "inboundIds", "sourceIds"] {
        if req.get(key).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) > MAX_ID_LIST {
            return err_msg("节点选择数量过多");
        }
    }

    // Selector narrowing / disable-in-the-same-edit revocation: capture
    // what this subscription could reach before the edit so removed
    // single-credential inbounds get rotated below (reconcile only
    // sees the new selector).
    let old_reach: Option<(bool, std::collections::HashSet<i64>)> = if id > 0 {
        conn.query_row(
            "SELECT group_ids, source_all, inbound_ids, source_ids, options,
                    enabled, expire_time, upload_bytes, download_bytes, traffic_limit,
                    ip_suspended_until, user_id
             FROM subscription WHERE id = ?1",
            params![id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i32>(1)?, r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i32>(5)?,
                    r.get::<_, i64>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?, r.get::<_, i64>(10)?, r.get::<_, i64>(11)?)),
        )
        .optional()
        .ok()
        .flatten()
        .map(|(g, all, ibs, srcs, opts, en, exp, up, down, limit, susp, uid)| {
            let owner_ok = if uid <= 0 {
                true
            } else {
                conn.query_row(
                    "SELECT status, exp_time, COALESCE(flow, 0), COALESCE(flow_mib, 0),
                            COALESCE(in_flow, 0), COALESCE(out_flow, 0)
                     FROM \"user\" WHERE id = ?1",
                    params![uid],
                    |r| {
                        Ok((
                            r.get::<_, i32>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    },
                )
                .optional()
                .ok()
                .flatten()
                .map(|(st, uexp, fgb, fmib, inf, outf)| {
                    subscription_owner_active_quota(
                        uid, true, st, uexp, fgb, fmib, inf, outf, now,
                    )
                })
                .unwrap_or(false)
            };
            let was_active = subscription_is_active(en, exp, up, down, limit, susp, now) && owner_ok;
            (was_active, selector_inbound_ids(&conn, &g, all != 0, &ibs, &srcs, &opts))
        })
    } else {
        None
    };

    let saved_id = if id > 0 {
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let update_result = tx.execute(
            "UPDATE subscription SET name = ?1, source_all = ?2, inbound_ids = ?3, source_ids = ?4, group_ids = ?5, options = ?6, expire_time = ?7, enabled = ?8, traffic_limit = ?9, reset_day = ?10, max_online_ips = ?11, ip_action = ?12, ip_suspend_minutes = ?13, max_pull_ips = ?14, remark = ?15, pinned = ?16, group_name = ?17, tags = ?18, user_id = ?19, updated_time = ?20 WHERE id = ?21",
            params![
                name,
                if source_all { 1 } else { 0 },
                inbound_ids,
                source_ids,
                group_ids,
                options,
                expire_time,
                if enabled { 1 } else { 0 },
                traffic_limit,
                reset_day,
                max_online_ips,
                ip_action,
                ip_suspend_minutes,
                max_pull_ips,
                remark,
                if pinned { 1 } else { 0 },
                group_name,
                tags,
                user_id,
                now,
                id,
            ],
        );
        if let Err(e) = ensure_one_affected(update_result, "订阅不存在") {
            return err_code(-2, e);
        }
        if let Some((was_active, old_ids)) = &old_reach {
            if *was_active {
                let new_ids = selector_inbound_ids(
                    &tx,
                    &group_ids,
                    source_all,
                    &inbound_ids,
                    &source_ids,
                    &options,
                );
                let removed: std::collections::HashSet<i64> =
                    old_ids.difference(&new_ids).copied().collect();
                if let Err(e) =
                    rotate_single_credential_inbound_ids_if_unshared_result(&tx, &removed, Some(id))
                {
                    return err_code(
                        -2,
                        format!("订阅保存失败并已回滚：被移除入站的凭据轮换失败，旧凭据可能仍可用: {e}；请重试"),
                    );
                }
            }
        }
        if tx.commit().is_err() {
            return err_code(-2, "提交订阅保存失败");
        }
        id
    } else {
        let plain_token = Uuid::new_v4().simple().to_string();
        let plain_uuid = Uuid::new_v4().to_string();
        let plain_password = Uuid::new_v4().simple().to_string();
        let (token, uuid, password) = match (
            subscription_crypto::encrypt_credential(
                state.master_key.as_ref(),
                CredentialKind::Token,
                &plain_token,
            ),
            subscription_crypto::encrypt_credential(
                state.master_key.as_ref(),
                CredentialKind::Uuid,
                &plain_uuid,
            ),
            subscription_crypto::encrypt_credential(
                state.master_key.as_ref(),
                CredentialKind::Password,
                &plain_password,
            ),
        ) {
            (Ok(t), Ok(u), Ok(p)) => (t, u, p),
            _ => return err_code(-2, "订阅凭据加密失败"),
        };
        let insert_result = conn.execute(
            "INSERT INTO subscription (name, kind, token, uuid, password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, traffic_limit, reset_day, traffic_since, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, created_time, updated_time)
             VALUES (?1, 'share', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?14, ?14)",
            params![
                name,
                token,
                uuid,
                password,
                if source_all { 1 } else { 0 },
                inbound_ids,
                source_ids,
                group_ids,
                options,
                expire_time,
                if enabled { 1 } else { 0 },
                traffic_limit,
                reset_day,
                now,
                max_online_ips,
                ip_action,
                ip_suspend_minutes,
                max_pull_ips,
                remark,
                if pinned { 1 } else { 0 },
                group_name,
                tags,
                user_id,
            ],
        );
        if let Err(e) = ensure_one_affected(insert_result, "保存订阅失败") {
            return err_code(-2, e);
        }
        conn.last_insert_rowid()
    };

    let Some(item) = load_subscription_item(&conn, saved_id) else {
        return err_code(-2, "数据库错误：保存后读取订阅失败");
    };
    drop(conn);
    let sync_error = access_sync_error(&state).await;
    ok_with_sync_error(item, sync_error)
}

pub async fn subscription_delete(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("订阅 ID 不能为空");
    }
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    // Rotate shared credentials while the selector still exists;
    // after the row is gone reconcile cannot know what to revoke.
    // Rotation and delete share one transaction: rotating first
    // (autocommitted per inbound) and deleting second half-did
    // the revocation when the delete then failed or the row was
    // already gone, under a 未删除 report.
    let result = (|| -> Result<(), String> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("数据库错误: {e}"))?;
        rotate_single_credential_inbounds_result(&tx, id).map_err(|e| {
            format!("共享凭据轮换失败，未删除（旧凭据仍可用）: {e}")
        })?;
        for table in [
            "subscription_pull_log",
            "subscription_traffic",
            "subscription_counter",
        ] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE subscription_id = ?1"),
                params![id],
            )
            .map_err(|e| format!("数据库错误: {e}"))?;
        }
        ensure_one_affected(
            tx.execute("DELETE FROM subscription WHERE id = ?1", params![id]),
            "订阅不存在，未删除",
        )?;
        tx.commit().map_err(|e| format!("数据库错误: {e}"))
    })();
    if let Err(e) = result {
        return err_code(-2, e);
    }
    drop(conn);
    if let (Some(Extension(u)), Ok(conn)) = (&auth, state.db.get()) {
        crate::db::record_audit(&conn, u.user_id, &u.username, "subscription.delete", "", &format!("id={id}"));
    }
    let sync_error = access_sync_error(&state).await;
    ok_with_sync_error(json!({ "id": id, "removed": true }), sync_error)
}

pub async fn subscription_order(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let result = (|| -> Result<usize, String> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("数据库错误: {e}"))?;
        let mut updated = 0usize;
        for (idx, id) in ids.iter().enumerate() {
            updated += tx
                .execute(
                    "UPDATE subscription SET inx = ?1 WHERE id = ?2",
                    params![idx as i64, id],
                )
                .map_err(|e| format!("数据库错误: {e}"))?;
        }
        if updated != ids.len() {
            // Dropping tx rolls the partial order back.
            return Err(format!(
                "排序未保存：{} 个订阅不存在",
                ids.len() - updated
            ));
        }
        tx.commit().map_err(|e| format!("数据库错误: {e}"))?;
        Ok(updated)
    })();
    // Drop the pooled DB connection before awaiting access_sync_error, which
    // acquires its own DB connections and waits on agent WS commands.
    drop(conn);
    match result {
        Ok(_) => ok_empty(),
        Err(e) => err_code(-2, e),
    }
}

pub async fn subscription_batch(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let mut ids = i64_vec_field(&req, "ids");
    // A duplicated id is one subscription, not two updates.
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    let action = str_field(&req, &["action"]);
    if !matches!(
        action.as_str(),
        "enable"
            | "disable"
            | "unsuspend"
            | "reset-traffic"
            | "resetTraffic"
            | "extend-days"
            | "set-group"
            | "set-tags"
            | "add-tag"
            | "remove-tag"
            | "pin"
            | "unpin"
    ) {
        return err_msg("不支持的批量操作");
    }
    let days = i64_field(&req, &["days"], 0);
    let group_val = str_field(&req, &["group"]);
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    // One transaction: a DB failure mid-batch rolls every id back
    // instead of reporting a partial batch as done. `updated`
    // counts rows actually affected; ids that do not exist are
    // reported in `failed`, never counted as updated.
    let result = (|| -> Result<usize, String> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("数据库错误: {e}"))?;
        let mut updated = 0usize;
        for id in &ids {
            let id = *id;
            let affected = match action.as_str() {
                "enable" => tx.execute("UPDATE subscription SET enabled = 1, updated_time = ?1 WHERE id = ?2", params![now, id]),
                "disable" => tx.execute("UPDATE subscription SET enabled = 0, updated_time = ?1 WHERE id = ?2", params![now, id]),
                "unsuspend" => tx.execute("UPDATE subscription SET ip_suspended_until = 0, updated_time = ?1 WHERE id = ?2", params![now, id]),
                "reset-traffic" | "resetTraffic" => tx.execute("UPDATE subscription SET upload_bytes = 0, download_bytes = 0, traffic_since = ?1, updated_time = ?1 WHERE id = ?2", params![now, id]),
                "extend-days" => {
                    let cur = tx
                        .query_row("SELECT expire_time FROM subscription WHERE id = ?1", params![id], |r| r.get::<_, i64>(0))
                        .optional()
                        .map_err(|e| format!("数据库错误: {e}"))?;
                    match cur {
                        Some(cur) => {
                            let base = if cur > now { cur } else { now };
                            let next_exp = base.saturating_add(days.saturating_mul(86_400_000));
                            tx.execute("UPDATE subscription SET expire_time = ?1, updated_time = ?2 WHERE id = ?3", params![next_exp, now, id])
                        }
                        None => Ok(0),
                    }
                }
                "set-group" => tx.execute("UPDATE subscription SET group_name = ?1, updated_time = ?2 WHERE id = ?3", params![group_val, now, id]),
                "set-tags" => {
                    let enc = encode_tags_field(&req);
                    tx.execute("UPDATE subscription SET tags = ?1, updated_time = ?2 WHERE id = ?3", params![enc, now, id])
                }
                "add-tag" | "remove-tag" => {
                    let existing = tx
                        .query_row("SELECT tags FROM subscription WHERE id = ?1", params![id], |r| r.get::<_, String>(0))
                        .optional()
                        .map_err(|e| format!("数据库错误: {e}"))?;
                    match existing {
                        Some(existing) => {
                            let mut list = parse_tags_vec(&existing);
                            if action == "add-tag" {
                                for t in parse_tags_vec(&encode_tags_field(&req)) {
                                    if !list.contains(&t) {
                                        list.push(t);
                                    }
                                }
                            } else {
                                let to_rm = parse_tags_vec(&encode_tags_field(&req));
                                list.retain(|t| !to_rm.contains(t));
                            }
                            let enc = if list.is_empty() { String::new() } else { json!(list).to_string() };
                            tx.execute("UPDATE subscription SET tags = ?1, updated_time = ?2 WHERE id = ?3", params![enc, now, id])
                        }
                        None => Ok(0),
                    }
                }
                "pin" => tx.execute("UPDATE subscription SET pinned = 1, updated_time = ?1 WHERE id = ?2", params![now, id]),
                "unpin" => tx.execute("UPDATE subscription SET pinned = 0, updated_time = ?1 WHERE id = ?2", params![now, id]),
                _ => Ok(0),
            }
            .map_err(|e| format!("数据库错误: {e}"))?;
            updated += affected;
        }
        tx.commit().map_err(|e| format!("数据库错误: {e}"))?;
        Ok(updated)
    })();
    // Drop the pooled DB connection before awaiting access_sync_error, which
    // acquires its own DB connections and waits on agent WS commands.
    drop(conn);
    match result {
        Ok(updated) => {
            let sync_error = access_sync_error(&state).await;
            ok_with_sync_error(
                json!({ "updated": updated, "failed": ids.len() - updated }),
                sync_error,
            )
        }
        Err(e) => err_code(-2, e),
    }
}

/// Reset one subscription's credentials atomically: existence/
/// ownership check, shared single-credential inbound rotation,
/// and the token/uuid/password rotation land in ONE Immediate
/// transaction. The old order (rotate autocommitted per inbound,
/// then update the subscription row) half-reset on any failure
/// after the first inbound: shared credentials changed while
/// the report claimed 未重置（旧凭据仍可用）, or the token
/// stayed old while distributed configs silently died.
/// `rotate` runs inside the transaction (it receives the tx as
/// a Connection), so its partial writes roll back too.
pub(crate) fn reset_subscription_credentials(
    conn: &mut rusqlite::Connection,
    master: &crate::master_key::MasterKey,
    id: i64,
    owner: Option<i64>,
    new_token: &str,
    now: i64,
    not_found_msg: &str,
) -> Result<(), String> {
    reset_subscription_credentials_with(
        conn,
        Some(master),
        id,
        owner,
        new_token,
        now,
        not_found_msg,
        |tx| rotate_single_credential_inbounds_result(tx, id).map_err(|e| e.to_string()),
    )
}

fn reset_subscription_credentials_with(
    conn: &mut rusqlite::Connection,
    master: Option<&crate::master_key::MasterKey>,
    id: i64,
    owner: Option<i64>,
    new_token: &str,
    now: i64,
    not_found_msg: &str,
    rotate: impl FnOnce(&rusqlite::Connection) -> Result<(), String>,
) -> Result<(), String> {
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("数据库错误: {e}"))?;
    // Existence/ownership first, inside the same transaction:
    // rotating shared credentials for a missing or foreign
    // subscription must never happen.
    let exists: Option<i64> = match owner {
        Some(uid) => tx.query_row(
            "SELECT id FROM subscription WHERE id = ?1 AND user_id = ?2",
            params![id, uid],
            |r| r.get(0),
        ),
        None => tx.query_row(
            "SELECT id FROM subscription WHERE id = ?1",
            params![id],
            |r| r.get(0),
        ),
    }
    .optional()
    .map_err(|e| format!("数据库错误: {e}"))?;
    if exists.is_none() {
        return Err(not_found_msg.to_string());
    }
    rotate(&tx).map_err(|e| {
        format!("共享凭据轮换失败，未重置（旧凭据仍可用）: {e}")
    })?;
    // Rotating uuid/password alongside the token is what revokes
    // previously distributed client configurations.
    let plain_uuid = Uuid::new_v4().to_string();
    let plain_password = Uuid::new_v4().simple().to_string();
    let (stored_token, stored_uuid, stored_password) = match master {
        Some(master) => (
            subscription_crypto::encrypt_credential(master, CredentialKind::Token, new_token)
                .map_err(|e| format!("订阅凭据加密失败: {e}"))?,
            subscription_crypto::encrypt_credential(master, CredentialKind::Uuid, &plain_uuid)
                .map_err(|e| format!("订阅凭据加密失败: {e}"))?,
            subscription_crypto::encrypt_credential(
                master,
                CredentialKind::Password,
                &plain_password,
            )
            .map_err(|e| format!("订阅凭据加密失败: {e}"))?,
        ),
        None => (new_token.to_string(), plain_uuid, plain_password),
    };
    let updated = match owner {
        Some(uid) => tx.execute(
            "UPDATE subscription SET token = ?1, uuid = ?2, password = ?3, updated_time = ?4 WHERE id = ?5 AND user_id = ?6",
            params![stored_token, stored_uuid, stored_password, now, id, uid],
        ),
        None => tx.execute(
            "UPDATE subscription SET token = ?1, uuid = ?2, password = ?3, updated_time = ?4 WHERE id = ?5",
            params![stored_token, stored_uuid, stored_password, now, id],
        ),
    }
    .map_err(|e| format!("数据库错误: {e}"))?;
    if updated != 1 {
        return Err(not_found_msg.to_string());
    }
    tx.commit().map_err(|e| format!("数据库错误: {e}"))
}

pub async fn subscription_reset(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let new_token = Uuid::new_v4().simple().to_string();
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    // The new token is only handed out when the whole reset
    // (shared rotation + row) committed.
    if let Err(e) = reset_subscription_credentials(
        &mut conn,
        state.master_key.as_ref(),
        id,
        None,
        &new_token,
        Utc::now().timestamp_millis(),
        "订阅不存在，未重置",
    ) {
        return err_code(-2, format!("重置订阅失败：{e}"));
    }
    drop(conn);
    if let (Some(Extension(u)), Ok(conn)) = (&auth, state.db.get()) {
        crate::db::record_audit(&conn, u.user_id, &u.username, "subscription.reset", "", &format!("id={id}"));
    }
    let sync_error = access_sync_error(&state).await;
    ok_with_sync_error(json!({ "id": id, "token": new_token }), sync_error)
}

pub async fn subscription_reset_traffic(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let now = Utc::now().timestamp_millis();
    let item = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let result = conn.execute(
            "UPDATE subscription SET upload_bytes = 0, download_bytes = 0, traffic_since = ?1, updated_time = ?1 WHERE id = ?2",
            params![now, id],
        );
        if let Err(e) = ensure_one_affected(result, "订阅不存在") {
            return err_code(-2, e);
        }
        match load_subscription_item(&conn, id) {
            Some(item) => item,
            None => return err_msg("订阅不存在"),
        }
    };
    let sync_error = access_sync_error(&state).await;
    ok_with_sync_error(item, sync_error)
}

pub async fn subscription_traffic(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let range = {
        let r = str_field(&req, &["range"]);
        if r.is_empty() { "day".into() } else { r }
    };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let (up_tot, down_tot, since): (i64, i64, i64) = conn
        .query_row(
            "SELECT upload_bytes, download_bytes, traffic_since FROM subscription WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap_or((0, 0, 0));
    let since_sec = traffic_range_since_sec(&range);
    let Ok(mut stmt) = conn
        .prepare("SELECT hour, upload_bytes, download_bytes FROM subscription_traffic WHERE subscription_id = ?1 AND hour >= ?2 ORDER BY hour DESC LIMIT 240")
    else {
        return err_code(-2, "数据库错误");
    };
    let mut points: Vec<Value> = stmt
        .query_map(params![id, since_sec], |r| {
            Ok(json!({
                "time": r.get::<_, i64>(0)?.saturating_mul(1000),
                "up": r.get::<_, i64>(1)?,
                "down": r.get::<_, i64>(2)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    points.reverse();
    ok(json!({
        "range": range,
        "points": points,
        "up": up_tot,
        "down": down_tot,
        "since": since,
    }))
}

pub async fn subscription_ip_activity(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let (max_online, ip_action, ip_susp_min, ip_susp_until, max_pull): (i32, String, i32, i64, i32) = conn
        .query_row(
            "SELECT max_online_ips, ip_action, ip_suspend_minutes, ip_suspended_until, max_pull_ips FROM subscription WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap_or((0, String::new(), 0, 0, 0));
    let Ok(mut stmt) = conn
        .prepare("SELECT id, ip, country, user_agent, format, blocked, created_time FROM subscription_pull_log WHERE subscription_id = ?1 ORDER BY id DESC LIMIT 100")
    else {
        return err_code(-2, "数据库错误");
    };
    let pull_logs: Vec<Value> = stmt
        .query_map(params![id], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "ip": r.get::<_, String>(1)?,
                "country": r.get::<_, String>(2)?,
                "userAgent": r.get::<_, String>(3)?,
                "format": r.get::<_, String>(4)?,
                "blocked": r.get::<_, i32>(5)? != 0,
                "createdTime": r.get::<_, i64>(6)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    let day_ago = Utc::now().timestamp_millis() - 86_400_000;
    let pull_ip_count_24h: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT ip) FROM subscription_pull_log WHERE subscription_id = ?1 AND created_time >= ?2 AND blocked = 0",
            params![id, day_ago],
            |r| r.get(0),
        )
        .unwrap_or(0);
    ok(json!({
        "onlineIps": [],
        "pullLogs": pull_logs,
        "pullIpCount24h": pull_ip_count_24h,
        "maxOnlineIps": max_online,
        "ipAction": ip_action,
        "ipSuspendMinutes": ip_susp_min,
        "ipSuspendedUntil": ip_susp_until,
        "maxPullIps": max_pull,
    }))
}

pub async fn subscription_preview(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let opts = req.get("options").map(|v| v.to_string()).unwrap_or_else(|| "{}".into());
    let collected = collect_subscription_nodes_ex(
        &conn,
        &join_id_vec(req.get("groupIds")),
        bool_field(&req, &["sourceAll"], false),
        &join_id_vec(req.get("inboundIds")),
        &join_id_vec(req.get("sourceIds")),
        &opts,
    );
    let nodes = &collected.nodes;
    let list = preview_items(nodes);
    let total = list.len();
    let names: Vec<String> = nodes.iter().map(|n| n.name.clone()).collect();
    let mut templates = serde_json::Map::new();
    if let Some(picked) = req.get("options").and_then(|o| o.get("templates")).and_then(|v| v.as_object()) {
        for (slot, idv) in picked {
            let Some(id) = idv.as_i64().filter(|i| *i > 0) else { continue };
            let row = conn.query_row(
                "SELECT name, kind, content, builder_config FROM subscription_template WHERE id = ?1",
                params![id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)),
            ).optional().ok().flatten();
            let entry = match row {
                Some((name, kind, content, builder_raw)) => {
                    // Slot/kind mismatch must error visibly, not
                    // silently fall back to the built-in profile.
                    let slot_kind = match slot.as_str() {
                        "shadowrocket" => "clash",
                        "stash" => "clash",
                        other => other,
                    };
                    if kind != slot_kind {
                        templates.insert(slot.clone(), json!({"id": id, "name": name,
                            "error": format!("模板类型 {kind} 与槽位 {slot} 不匹配，下发时将报错")}));
                        continue;
                    }
                    let content = effective_template_content(&kind, &content, &builder_raw);
                    match summarize_template(&kind, &content, &names) {
                        Ok(summary) => json!({"id": id, "name": name,
                            "groups": summary["groups"], "warnings": summary["warnings"]}),
                        Err(e) => json!({"id": id, "name": name, "error": e}),
                    }
                }
                None => json!({"id": id, "name": "", "error": "模板不存在"}),
            };
            templates.insert(slot.clone(), entry);
        }
    }
    // Inactive relays of picked inbounds (forward paused/deleted).
    let picked_ibs: HashSet<i64> = nodes.iter().map(|n| n.id).collect();
    let mut inactive_relays: Vec<Value> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT r.inbound_id, COALESCE(NULLIF(r.name, ''), f.name, ''), f.status
         FROM node_inbound_relay r JOIN forward f ON f.id = r.forward_id
         WHERE f.status != 1",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i32>(2)?))
        }) {
            for (ib, name, _status) in rows.flatten() {
                if picked_ibs.contains(&ib) {
                    inactive_relays.push(json!({"name": name, "reason": "中转转发已暂停或删除"}));
                }
            }
        }
    }
    let mut warnings: Vec<String> = Vec::new();
    if nodes.iter().any(|n| chain_role(n) == "landing") {
        warnings.push("链式落地节点只在 mihomo / Stash（dialer-proxy）、sing-box（detour）、Surge（underlying-proxy）与分享链接（dialerProxy）中表达；Loon / Quantumult X 中落地节点将被跳过（不会直连下发）".into());
    }
    ok(json!({
        "items": list, "total": total, "dropped": collected.dropped,
        "droppedReason": if collected.dropped > 0 {
            "选择器/筛选/脚本排除的节点数（与下发同一管线）"
        } else { "" },
        "scriptError": collected.script_error,
        "inactiveRelays": inactive_relays,
        "warnings": warnings,
        "templates": templates,
        "formats": preview_format_report(nodes, &opts),
    }))
}

const SUB_RENDER_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);
const SUB_RENDER_CACHE_MAX: usize = 128;

fn subscription_render_generation(conn: &rusqlite::Connection) -> Option<i64> {
    conn.query_row(
        "SELECT version FROM cache_generation WHERE name = 'subscription_render'",
        [],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

fn sub_render_cache_get(
    cache: &crate::state::SubscriptionRenderCache,
    key: &str,
) -> Option<(String, String, Option<String>)> {
    let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    let (ts, body, ct, mcv) = guard.get(key)?;
    if ts.elapsed() > SUB_RENDER_CACHE_TTL {
        return None;
    }
    Some((body.clone(), ct.clone(), mcv.clone()))
}

fn sub_render_cache_put(
    cache: &crate::state::SubscriptionRenderCache,
    key: String,
    body: String,
    content_type: String,
    min_client_version: Option<String>,
) {
    // Never retain oversized rendered bodies in memory.
    if body.len() > 2 * 1024 * 1024 {
        return;
    }
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, (ts, ..)| ts.elapsed() <= SUB_RENDER_CACHE_TTL);
    if guard.len() >= SUB_RENDER_CACHE_MAX {
        if let Some(oldest) = guard
            .iter()
            .max_by_key(|(_, (ts, ..))| ts.elapsed())
            .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
    }
    guard.insert(
        key,
        (
            std::time::Instant::now(),
            body,
            content_type,
            min_client_version,
        ),
    );
}

#[derive(Deserialize)]
pub struct OpenSubQuery {
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub target: String,
}

pub async fn open_subscription(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Query(q): Query<OpenSubQuery>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> impl IntoResponse {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ua_short: String = ua.chars().take(256).collect();
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    // Bucket IPv6 addresses to /64 for rate limiting so rotating /128
    // interface IDs within a single ISP allocation cannot bypass limits.
    let rate_limit_key = match client_ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => {
            let seg = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", seg[0], seg[1], seg[2], seg[3])
        }
        _ => client_ip.clone(),
    };
    let explicit_raw = if !q.format.is_empty() { &q.format } else { &q.target };
    if !explicit_format_known(explicit_raw) {
        return (StatusCode::BAD_REQUEST, "unknown format").into_response();
    }
    let clean_token = token.trim();
    if !state
        .check_rate_limit_ns("sub_ip", &rate_limit_key, 60, 60)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }
    if clean_token.is_empty() || clean_token.len() > 128 {
        return (StatusCode::NOT_FOUND, "subscription not found").into_response();
    }

    type OpenSubRow = (i64, String, String, i32, String, String, String, String, i64, i32, i64, i64, i64, i32, i64, String, i64, i32, i64, i32, i64, i64, i64, i64);
    // Drop the pooled SQLite connection before any `.await` so rate-limit
    // checks never hold a DB pool slot.
    let (row, is_global_token): (Option<OpenSubRow>, bool) = {
        let Ok(conn) = state.db.get() else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response();
        };
        let lookup_token = match subscription_crypto::encrypt_credential(
            state.master_key.as_ref(),
            CredentialKind::Token,
            clean_token,
        ) {
            Ok(v) => v,
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
        };
        let row: Option<OpenSubRow> = conn
            .query_row(
                "SELECT s.id, s.uuid, s.password, s.source_all, s.inbound_ids, s.source_ids, s.group_ids, s.options, s.expire_time, s.enabled, s.upload_bytes, s.download_bytes, s.traffic_limit, s.max_pull_ips, s.ip_suspended_until, s.name,
                        s.user_id, COALESCE(u.status, 0), COALESCE(u.exp_time, 0), (u.id IS NOT NULL),
                        COALESCE(u.flow, 0), COALESCE(u.flow_mib, 0), COALESCE(u.in_flow, 0), COALESCE(u.out_flow, 0)
                 FROM subscription s LEFT JOIN \"user\" u ON u.id = s.user_id WHERE s.token = ?1 OR s.token = ?2",
                params![lookup_token, clean_token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?, r.get(17)?, r.get(18)?, r.get(19)?, r.get(20)?, r.get(21)?, r.get(22)?, r.get(23)?)),
            )
            .optional()
            .ok()
            .flatten();
        let is_global = if row.is_none() {
            let global_tok = crate::master_key::get_secret_config(
                &state.master_key,
                &state.jwt_secret,
                &conn,
                "global_sub_token",
            )
            .unwrap_or_default();
            !global_tok.trim().is_empty()
                && flyx_common::crypto::constant_time_eq(
                    global_tok.trim().as_bytes(),
                    clean_token.as_bytes(),
                )
        } else {
            false
        };
        (row, is_global)
    };

    let Some((sub_id, stored_uuid, stored_password, src_all, ib_ids, src_ids, grp_ids, opts, exp_time, enabled, up, down, limit, max_pull_ips, ip_suspended_until, sub_name, owner_id, owner_status, owner_exp, owner_exists,
        owner_flow_gb, owner_flow_mib, owner_in_flow, owner_out_flow)) = row else {
        if is_global_token {
            if !state
                .check_rate_limit_ns("sub_tok", "global", 120, 60)
                .await
            {
                return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
            }
            let explicit = if !q.format.is_empty() {
                q.format.clone()
            } else {
                q.target.clone()
            };
            let fmt = detect_client_format(ua, &explicit).to_string();
            let db = state.db.clone();
            let render_cache = state.subscription_render_cache.clone();
            let render_res = tokio::task::spawn_blocking(move || -> Result<(String, String), StatusCode> {
                let conn = db.get().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                let cache_key = subscription_render_generation(&conn)
                    .map(|g| format!("global|{g}|{fmt}"));
                if let Some(k) = &cache_key {
                    if let Some((body, ct, _)) = sub_render_cache_get(&render_cache, k) {
                        return Ok((body, ct));
                    }
                }
                let nodes = collect_subscription_nodes(&conn, "", true, "", "", "");
                let global_cred = ensure_client_credential_result(&conn, "global")
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                drop(conn);
                let (body, ct) = render_subscription_body(
                    &nodes,
                    &fmt,
                    Some(&global_cred.uuid),
                    Some(&global_cred.password),
                    Some("global"),
                );
                let body = body.to_string();
                let ct = ct.to_string();
                if let Some(k) = cache_key {
                    sub_render_cache_put(&render_cache, k, body.clone(), ct.clone(), None);
                }
                Ok((body, ct))
            })
            .await;
            let (body, content_type) = match render_res {
                Ok(Ok(v)) => v,
                Ok(Err(sc)) => return (sc, "db error").into_response(),
                Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "render error").into_response(),
            };
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
            resp_headers.insert("Profile-Update-Interval", "24".parse().unwrap());
            return (StatusCode::OK, resp_headers, body).into_response();
        }
        return (StatusCode::NOT_FOUND, "subscription not found").into_response();
    };

    let sub_uuid = match subscription_crypto::decrypt_credential(
        Some(state.master_key.as_ref()),
        &state.jwt_secret,
        CredentialKind::Uuid,
        &stored_uuid,
    ) {
        Ok(v) => v,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "subscription credential error").into_response();
        }
    };
    let sub_password = match subscription_crypto::decrypt_credential(
        Some(state.master_key.as_ref()),
        &state.jwt_secret,
        CredentialKind::Password,
        &stored_password,
    ) {
        Ok(v) => v,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "subscription credential error").into_response();
        }
    };

    if !state
        .check_rate_limit_ns("sub_tok", &sub_id.to_string(), 120, 60)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }

    let now = Utc::now().timestamp_millis();
    if ip_suspended_until > now {
        return (StatusCode::FORBIDDEN, "subscription suspended").into_response();
    }
    // Disabled/expired/exhausted: one placeholder info node explaining
    // why (frontend copy), regardless of the infoNodes switch.
    let reason = if !subscription_owner_active_quota(
        owner_id,
        owner_exists != 0,
        owner_status,
        owner_exp,
        owner_flow_gb,
        owner_flow_mib,
        owner_in_flow,
        owner_out_flow,
        now,
    ) {
        "订阅所属用户已停用、到期或流量超限"
    } else if enabled == 0 {
        "订阅已停用"
    } else if exp_time > 0 && exp_time <= now {
        "订阅已到期"
    } else if limit > 0 && up.saturating_add(down) >= limit {
        "流量已用尽"
    } else {
        ""
    };
    let info = SubInfo {
        name: sub_name.clone(),
        expire_ms: exp_time,
        used_bytes: up.saturating_add(down),
        limit_bytes: limit,
        reason: reason.to_string(),
    };

    let explicit = if !q.format.is_empty() {
        q.format.clone()
    } else {
        q.target.clone()
    };
    let fmt = detect_client_format(ua, &explicit).to_string();
    let ua_owned = ua.to_string();
    let reason_empty = reason.is_empty();
    let db = state.db.clone();
    let render_cache = state.subscription_render_cache.clone();

    // Offload pull-log DB write + node collection + YAML/JSON template
    // rendering to the blocking pool so concurrent client pulls never
    // stall Tokio worker threads or serialize needlessly on BEGIN IMMEDIATE.
    let pull_and_render = tokio::task::spawn_blocking(move || -> Result<(String, String, Option<String>), (StatusCode, &'static str)> {
        let mut conn = db
            .get()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;

        // Fast-path read check when max_pull_ips is disabled: skip acquiring
        // a SQLite write lock (BEGIN IMMEDIATE) if this IP was already logged
        // within the last 60s.
        let need_write_tx = if max_pull_ips > 0 {
            true
        } else {
            let recent: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM subscription_pull_log WHERE subscription_id = ?1 AND ip = ?2 AND blocked = 0 AND created_time >= ?3)",
                    params![sub_id, client_ip, now - 60_000],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            recent == 0
        };

        if need_write_tx {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
            let has_recent_pull = |blocked_flag: i32| -> bool {
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM subscription_pull_log WHERE subscription_id = ?1 AND ip = ?2 AND blocked = ?3 AND created_time >= ?4)",
                    params![sub_id, client_ip, blocked_flag, now - 60_000],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                    != 0
            };

            if max_pull_ips > 0 {
                let day_ago = now - 86_400_000;
                let mut seen: HashSet<String> = tx
                    .prepare("SELECT DISTINCT ip FROM subscription_pull_log WHERE subscription_id = ?1 AND created_time >= ?2 AND blocked = 0")
                    .ok()
                    .and_then(|mut s| s.query_map(params![sub_id, day_ago], |r| r.get(0)).ok().map(|it| it.flatten().collect()))
                    .unwrap_or_default();
                seen.insert(client_ip.clone());
                if seen.len() > max_pull_ips as usize {
                    if !has_recent_pull(1) {
                        let _ = tx.execute(
                            "INSERT INTO subscription_pull_log (subscription_id, ip, user_agent, format, blocked, created_time) VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                            params![sub_id, client_ip, ua_short, fmt, now],
                        );
                    }
                    let _ = tx.commit();
                    return Err((StatusCode::TOO_MANY_REQUESTS, "pull IP limit reached"));
                }
            }

            if !has_recent_pull(0) {
                let _ = tx.execute(
                    "INSERT INTO subscription_pull_log (subscription_id, ip, user_agent, format, blocked, created_time) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                    params![sub_id, client_ip, ua_short, fmt, now],
                );
            }
            if tx.commit().is_err() {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, "db error"));
            }
        }

        let cache_key = if reason_empty {
            subscription_render_generation(&conn)
                .map(|g| format!("sub|{sub_id}|{g}|{fmt}"))
        } else {
            None
        };
        if let Some(k) = &cache_key {
            if let Some(cached) = sub_render_cache_get(&render_cache, k) {
                return Ok(cached);
            }
        }
        let nodes = if reason_empty {
            collect_subscription_nodes(&conn, &grp_ids, src_all != 0, &ib_ids, &src_ids, &opts)
        } else {
            Vec::new()
        };
        // Per-subscription credentials: disabling/expiring/resetting this
        // subscription removes exactly these from kernel client lists.
        let username = format!("sub-{sub_id}");
        let (body, ct, min_version) = render_with_template(
            &conn,
            &opts,
            &ua_owned,
            &explicit,
            &fmt,
            &nodes,
            Some(&sub_uuid),
            Some(&sub_password),
            Some(&username),
            Some(&info),
        );
        let body = body.to_string();
        let ct = ct.to_string();
        let min_version = min_version.map(str::to_string);
        if let Some(k) = cache_key {
            sub_render_cache_put(
                &render_cache,
                k,
                body.clone(),
                ct.clone(),
                min_version.clone(),
            );
        }
        Ok((body, ct, min_version))
    })
    .await;

    let (body, content_type, min_client_version) = match pull_and_render {
        Ok(Ok(v)) => v,
        Ok(Err((sc, msg))) => return (sc, msg).into_response(),
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "render error").into_response(),
    };

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
    let userinfo = format!(
        "upload={up}; download={down}; total={limit}; expire={}",
        if exp_time > 0 { exp_time / 1000 } else { 0 }
    );
    if let Ok(hv) = userinfo.parse() {
        resp_headers.insert("Subscription-Userinfo", hv);
    }
    resp_headers.insert("Profile-Update-Interval", "24".parse().unwrap());
    if let Some(min_version) = min_client_version {
        if let Ok(hv) = min_version.parse() {
            resp_headers.insert("X-Flyx-Min-Client-Version", hv);
        }
    }
    (StatusCode::OK, resp_headers, body).into_response()
}

pub async fn node_group_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let mut sub_refs: Vec<(i64, String, Vec<i64>)> = Vec::new();
    if let Ok(mut sstmt) = conn.prepare("SELECT id, name, group_ids FROM subscription ORDER BY id ASC") {
        if let Ok(srows) = sstmt.query_map([], |r| {
            let gid_csv: String = r.get(2)?;
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, parse_id_list(&gid_csv)))
        }) {
            sub_refs = srows.flatten().collect();
        }
    }
    let Ok(mut stmt) = conn
        .prepare("SELECT id, name, source_all, inbound_ids, source_ids, options, inx, created_time FROM node_group ORDER BY inx ASC, id ASC")
    else {
        return err_code(-2, "数据库错误");
    };
    let group_count_cache = std::cell::RefCell::new(HashMap::<String, usize>::new());
    let items: Vec<Value> = stmt
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            let src_all = r.get::<_, i32>(2)? != 0;
            let ibs: String = r.get(3)?;
            let srcs: String = r.get(4)?;
            let opts: String = r.get(5)?;
            let mut options = serde_json::from_str::<Value>(&opts).unwrap_or_else(|_| json!({}));
            if let Some(obj) = options.as_object_mut() {
                obj.entry("regions").or_insert_with(|| json!([]));
                obj.entry("protocols").or_insert_with(|| json!([]));
                obj.entry("rename").or_insert_with(|| json!(""));
            } else {
                options = json!({ "regions": [], "protocols": [], "rename": "" });
            }
            let subs: Vec<Value> = sub_refs
                .iter()
                .filter(|(_, _, gids)| gids.contains(&id))
                .map(|(sid, sname, _)| json!({ "id": sid, "name": sname }))
                .collect();
            let cache_key = format!("{src_all}|{ibs}|{srcs}|{opts}");
            let node_count = {
                let mut cache = group_count_cache.borrow_mut();
                *cache.entry(cache_key).or_insert_with(|| {
                    collect_subscription_nodes(&conn, "", src_all, &ibs, &srcs, &opts).len()
                })
            };
            Ok(json!({
                "id": id,
                "name": r.get::<_, String>(1)?,
                "sourceAll": src_all,
                "inboundIds": parse_id_list(&ibs),
                "sourceIds": parse_id_list(&srcs),
                "options": options,
                "subscriptions": subs,
                "nodeCount": node_count,
                "inx": r.get::<_, i64>(6)?,
                "createdTime": r.get::<_, i64>(7)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    ok(json!({ "items": items, "regions": available_regions(&conn) }))
}

/// Reachable inbound ids per active subscription that references a
/// node group, for revocation diffing around group edits/deletes.
fn group_reach_snapshot(
    conn: &rusqlite::Connection,
    group_id: i64,
) -> Vec<(i64, std::collections::HashSet<i64>)> {
    let now = Utc::now().timestamp_millis();
    let rows: Vec<(i64, String, i32, String, String, String, i32, i64, i64, i64, i64, i64, i64, i32, i64, i32, i64, i64, i64, i64)> =
        conn.prepare(
            "SELECT s.id, s.group_ids, s.source_all, s.inbound_ids, s.source_ids, s.options,
                    s.enabled, s.expire_time, s.upload_bytes, s.download_bytes, s.traffic_limit,
                    s.ip_suspended_until, s.user_id, COALESCE(u.status, 0),
                    COALESCE(u.exp_time, 0), (u.id IS NOT NULL),
                    COALESCE(u.flow, 0), COALESCE(u.flow_mib, 0),
                    COALESCE(u.in_flow, 0), COALESCE(u.out_flow, 0)
             FROM subscription s LEFT JOIN \"user\" u ON u.id = s.user_id",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                    r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?,
                    r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?, r.get(17)?,
                    r.get(18)?, r.get(19)?))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    rows.into_iter()
        .filter(|(_, gids, ..)| parse_id_list(gids).contains(&group_id))
        .filter(|(_, _, _, _, _, _, en, exp, up, down, limit, susp, uid, ust, uexp, uexists, fgb, fmib, inf, outf)| {
            subscription_is_active(*en, *exp, *up, *down, *limit, *susp, now)
                && subscription_owner_active_quota(
                    *uid, *uexists != 0, *ust, *uexp,
                    *fgb, *fmib, *inf, *outf, now,
                )
        })
        .map(|(sid, gids, all, ibs, srcs, opts, ..)| {
            (sid, selector_inbound_ids(conn, &gids, all != 0, &ibs, &srcs, &opts))
        })
        .collect()
}

/// Rotate single-credential inbounds that active subscriptions lost
/// access to between two group snapshots.
fn rotate_group_removed(
    conn: &rusqlite::Connection,
    before: &[(i64, std::collections::HashSet<i64>)],
    after: &[(i64, std::collections::HashSet<i64>)],
) -> Result<(), String> {
    let after_map: std::collections::HashMap<i64, &std::collections::HashSet<i64>> =
        after.iter().map(|(id, set)| (*id, set)).collect();
    let mut removed = std::collections::HashSet::new();
    for (sid, old_ids) in before {
        match after_map.get(sid) {
            Some(new_ids) => removed.extend(old_ids.difference(new_ids).copied()),
            None => removed.extend(old_ids.iter().copied()),
        }
    }
    // The group/selector update is already visible in `conn`; rotate
    // only ids no active subscription can still reach so one group
    // edit does not invalidate credentials other subscribers share.
    rotate_single_credential_inbound_ids_if_unshared_result(conn, &removed, None)
        .map_err(|e| e.to_string())
}

pub async fn node_group_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    if name.is_empty() {
        return err_msg("节点组名称不能为空");
    }
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let src_all = if bool_field(&req, &["sourceAll"], false) { 1 } else { 0 };
    let ibs = join_id_vec(req.get("inboundIds"));
    let srcs = join_id_vec(req.get("sourceIds"));
    let opts = req.get("options").map(|v| v.to_string()).unwrap_or_else(|| "{}".into());
    if let Err(e) = validate_subscription_options(&opts) {
        return err_msg(e.as_str());
    }
    for key in ["inboundIds", "sourceIds"] {
        if req.get(key).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) > MAX_ID_LIST {
            return err_msg("节点选择数量过多");
        }
    }
    if let Err(e) = validate_selector_ids(&conn, "", &ibs, &srcs) {
        return err_msg(e);
    }

    // Selector update, duplicate-name check, reach snapshots and the
    // removed-inbound credential rotation must commit or roll back
    // together: a rotation failure must not leave the narrower group
    // saved with the old shared credential still valid.
    let saved_id = {
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let dup: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM node_group WHERE name = ?1 AND id != ?2",
                params![name, id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if dup > 0 {
            return err_msg("节点组名称已存在");
        }
        let before = if id > 0 { group_reach_snapshot(&tx, id) } else { Vec::new() };
        let saved_id = if id > 0 {
            let update_result = tx.execute(
                "UPDATE node_group SET name = ?1, source_all = ?2, inbound_ids = ?3, source_ids = ?4, options = ?5, updated_time = ?6 WHERE id = ?7",
                params![name, src_all, ibs, srcs, opts, now, id],
            );
            if let Err(e) = ensure_one_affected(update_result, "节点组不存在，未保存") {
                return err_code(-2, e);
            }
            let after = group_reach_snapshot(&tx, id);
            if let Err(e) = rotate_group_removed(&tx, &before, &after) {
                return err_code(
                    -2,
                    format!("节点组保存失败：被移除入站的凭据轮换失败，已回滚，节点组未保存: {e}"),
                );
            }
            id
        } else {
            let insert_result = tx.execute(
                "INSERT INTO node_group (name, source_all, inbound_ids, source_ids, options, created_time, updated_time) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![name, src_all, ibs, srcs, opts, now],
            );
            if let Err(e) = ensure_one_affected(insert_result, "保存节点组失败") {
                return err_code(-2, e);
            }
            tx.last_insert_rowid()
        };
        if tx.commit().is_err() {
            return err_code(-2, "提交节点组保存失败");
        }
        saved_id
    };
    drop(conn);
    let sync_error = access_sync_error(&state).await;
    ok_with_sync_error(json!({ "id": saved_id, "name": name }), sync_error)
}

pub async fn node_group_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("节点组 ID 不能为空，未删除");
    }
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误，节点组未删除");
    };
    // Reference pruning, row deletion and revocation rotation commit
    // atomically so a rotation failure restores the group and refs
    // instead of losing the knowledge of which inbounds to revoke.
    {
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败，节点组未删除"),
        };
        let before = group_reach_snapshot(&tx, id);
        if let Err(e) = prune_id_refs(&tx, "subscription", "group_ids", id) {
            return err_code(-2, format!("清理订阅的节点组引用失败，未删除: {e}"));
        }
        let delete_result = tx.execute("DELETE FROM node_group WHERE id = ?1", params![id]);
        if let Err(e) = ensure_one_affected(delete_result, "节点组不存在，未删除") {
            return err_code(-2, e);
        }
        let after = group_reach_snapshot(&tx, id);
        if let Err(e) = rotate_group_removed(&tx, &before, &after) {
            return err_code(
                -2,
                format!("节点组删除失败：被移除入站的凭据轮换失败，已回滚，节点组未删除: {e}"),
            );
        }
        if tx.commit().is_err() {
            return err_code(-2, "提交节点组删除失败，节点组未删除");
        }
    }
    drop(conn);
    let sync_error = access_sync_error(&state).await;
    ok_with_sync_error(json!({ "id": id, "removed": true }), sync_error)
}

pub async fn node_group_order(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误，节点组排序未保存");
    };
    let result = (|| -> Result<usize, String> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("数据库事务开启失败，排序未保存: {e}"))?;
        let mut updated = 0usize;
        for (idx, id) in ids.iter().enumerate() {
            updated += tx
                .execute(
                    "UPDATE node_group SET inx = ?1 WHERE id = ?2",
                    params![idx as i64, id],
                )
                .map_err(|e| format!("保存节点组排序失败，已回滚: {e}"))?;
        }
        if updated != ids.len() {
            return Err(format!(
                "节点组排序未保存：{} 个节点组不存在",
                ids.len() - updated
            ));
        }
        tx.commit()
            .map_err(|e| format!("提交节点组排序失败: {e}"))?;
        Ok(updated)
    })();
    match result {
        Ok(updated) => ok(json!({ "updated": updated })),
        Err(e) => err_code(-2, e),
    }
}

pub async fn node_group_preview(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let collected = collect_subscription_nodes_ex(
        &conn,
        "",
        bool_field(&req, &["sourceAll"], false),
        &join_id_vec(req.get("inboundIds")),
        &join_id_vec(req.get("sourceIds")),
        &req.get("options").map(|v| v.to_string()).unwrap_or_else(|| "{}".into()),
    );
    let items = preview_items(&collected.nodes);
    let total = items.len();
    ok(json!({
        "items": items, "total": total, "dropped": collected.dropped,
        "scriptError": collected.script_error,
    }))
}

pub async fn remote_source_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    // Legacy last_error rows may embed credential-bearing URLs;
    // rewrite them redacted. A scrub failure is logged and the
    // response still redacts on read, so secrets never surface.
    if let Err(e) = scrub_stored_last_errors(&conn) {
        tracing::warn!(error = %e, "scrub stored last_error failed");
    }
    let Ok(mut stmt) = conn
        .prepare("SELECT id, name, url, interval_hours, relay_only, kind, role, enabled, last_fetch, last_error, node_count, userinfo, user_agent, created_time FROM remote_source ORDER BY id ASC")
    else {
        return err_code(-2, "数据库错误");
    };
    let list: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "url": r.get::<_, String>(2)?,
                "intervalHours": r.get::<_, i32>(3)?,
                "relayOnly": r.get::<_, i32>(4)? != 0,
                "kind": r.get::<_, String>(5)?,
                "role": r.get::<_, String>(6)?,
                "enabled": r.get::<_, i32>(7)? != 0,
                "lastFetch": r.get::<_, i64>(8)?,
                "lastError": scrub_last_error_value(&r.get::<_, String>(9)?),
                "nodeCount": r.get::<_, i32>(10)?,
                "userinfo": r.get::<_, String>(11)?,
                "userAgent": r.get::<_, String>(12)?,
                "createdTime": r.get::<_, i64>(13)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    ok(json!(list))
}

/// One staged failure of a remote-source save/refresh. The
/// frontend words it by `stage` + `stock_updated`: a kernel
/// delivery failure after the stock was replaced must not read
/// as 更新失败，已保留旧节点, and a fetch failure must not read
/// as nodes updated.
#[derive(Clone, Debug)]
pub struct RemoteSyncError {
    /// "sync" (fetch/parse/apply) | "node_order" | "kernel_sync".
    pub stage: &'static str,
    /// Whether this source's stored nodes were replaced.
    pub stock_updated: bool,
    pub message: String,
}


#[derive(Default)]
pub struct RemoteSyncOutcome {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub kept: usize,
    /// Nodes that were not imported.
    pub skipped: Vec<String>,
    /// Degraded/ignored-parameter notes from parsing. They name
    /// parsed nodes; when sanitize dropped some, not every note
    /// necessarily belongs to a node that landed (see
    /// `degraded_all_imported`).
    pub degraded: Vec<String>,
    /// False when sanitize dropped parsed nodes, so a degraded
    /// note may belong to a dropped node.
    pub degraded_all_imported: bool,
    /// Whether the stored stock was replaced by this outcome.
    pub stock_updated: bool,
    /// Kernel delivery failure after the stock was replaced.
    pub sync_error: Option<String>,
}

impl RemoteSyncOutcome {
    fn to_json(&self, extra_errors: &[RemoteSyncError]) -> Value {
        // errors = skipped, warnings = degraded. Mirroring one
        // merged list into both double-counted every issue and
        // labelled imported-but-degraded nodes as skipped.
        // The tag is authoritative (as in
        // summarize_import_warnings): re-partition by tag so a
        // warning handed over in the wrong list cannot make the
        // counts disagree with the frontend's tag-based
        // re-bucketing. Untagged entries keep their list.
        let mut skipped: Vec<String> = Vec::new();
        let mut degraded: Vec<String> = Vec::new();
        let mirrored: std::collections::HashSet<&str> = self
            .skipped
            .iter()
            .map(|w| w.as_str())
            .filter(|w| warning_parts(w).0.is_some())
            .collect();
        for (list_is_degraded, warnings) in [(false, &self.skipped), (true, &self.degraded)] {
            for w in warnings {
                if list_is_degraded && mirrored.contains(w.as_str()) {
                    continue;
                }
                let is_degraded = match warning_parts(w).0 {
                    Some("degraded") => true,
                    Some(_) => false,
                    None => list_is_degraded,
                };
                if is_degraded {
                    degraded.push(w.clone());
                } else {
                    skipped.push(w.clone());
                }
            }
        }
        // Staged errors merge instead of masking each other:
        // the outcome's kernel-delivery failure (stock already
        // replaced) rides alongside any save-stage errors. One
        // object: every message kept; stockUpdated is true only
        // when every error happened after the stock was
        // replaced, so a mixed batch never claims the new nodes
        // landed when they did not.
        let mut errors: Vec<RemoteSyncError> = extra_errors.to_vec();
        if let Some(e) = &self.sync_error {
            errors.push(RemoteSyncError {
                stage: "kernel_sync",
                stock_updated: self.stock_updated,
                message: e.clone(),
            });
        }
        let sync_error_json = if errors.is_empty() {
            Value::Null
        } else {
            let first_stage = errors[0].stage;
            json!({
                "stage": if errors.len() > 1 && errors.iter().any(|e| e.stage != first_stage) {
                    "multiple"
                } else {
                    first_stage
                },
                "stockUpdated": errors.iter().all(|e| e.stock_updated),
                "message": errors.iter().map(|e| e.message.as_str()).collect::<Vec<_>>().join("；"),
            })
        };
        json!({
            "added": self.added,
            "updated": self.updated,
            "removed": self.removed,
            "kept": self.kept,
            "errors": bound_import_warnings(&skipped),
            "skippedCount": import_warning_total(&skipped),
            "warnings": bound_import_warnings(&degraded),
            "degradedCount": import_warning_total(&degraded),
            "degradedAllImported": self.degraded_all_imported,
            "syncError": sync_error_json,
        })
    }
}

fn validate_remote_source_url_literal(raw: &str, allow_local: bool) -> Result<String, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("订阅源地址无效: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("订阅源地址仅支持 http/https".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("订阅源地址不得包含用户名或密码".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "订阅源地址缺少主机名".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !flyx_common::netsec::fetch_target_ip_allowed(ip, allow_local) {
            return Err("订阅源地址不允许内网、回环或保留 IP".to_string());
        }
    } else {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        let metadata = matches!(
            h.as_str(),
            "metadata" | "metadata.google" | "metadata.google.internal" | "instance-data"
        );
        let local_name = h == "localhost"
            || h.ends_with(".localhost")
            || h.ends_with(".local")
            || h.ends_with(".internal")
            || h.ends_with(".lan")
            || h.ends_with(".home")
            || h.ends_with(".corp")
            || h.ends_with(".intranet");
        if metadata || (local_name && !allow_local) {
            return Err("订阅源地址不允许本地/内网主机名".to_string());
        }
    }
    Ok(raw.trim().to_string())
}

pub async fn remote_source_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    let url = str_field(&req, &["url"]);
    let kind = {
        let k = str_field(&req, &["kind"]);
        if k == "file" { "file".to_string() } else { "url".to_string() }
    };
    let role = str_field(&req, &["role"]);
    // Distinguish "no file chosen, keep stock" (absent/null) from
    // an explicitly empty file (present ""), which must hit the
    // zero-node guard instead of silently no-oping.
    let content: Option<String> = match req.get("content") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(t.clone()),
        Some(_) => return err_msg("content 必须是字符串"),
    };
    if name.is_empty() || (kind != "file" && url.is_empty()) {
        return err_msg("订阅源名称和地址不能为空");
    }
    if kind != "file" {
        if let Err(e) = validate_remote_source_url_literal(&url, fetch_allow_local(&state)) {
            return err_msg(e);
        }
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let saved_id = if id > 0 {
        match conn.execute(
            "UPDATE remote_source SET name = ?1, url = ?2, interval_hours = ?3, relay_only = ?4, kind = ?5, role = ?6, enabled = ?7, user_agent = ?8, updated_time = CASE WHEN updated_time >= ?9 THEN updated_time + 1 ELSE ?9 END WHERE id = ?10",
            params![
                name,
                url,
                i64_field(&req, &["intervalHours"], 0),
                if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 },
                kind,
                role,
                if bool_field(&req, &["enabled"], true) { 1 } else { 0 },
                str_field(&req, &["userAgent"]),
                now,
                id
            ],
        ) {
            Ok(1) => id,
            Ok(_) => return err_msg("订阅源不存在"),
            Err(_) => return err_code(-2, "数据库错误：保存订阅源失败"),
        }
    } else {
        match conn.execute(
            "INSERT INTO remote_source (name, url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, updated_time) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                name,
                url,
                i64_field(&req, &["intervalHours"], 0),
                if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 },
                kind,
                role,
                if bool_field(&req, &["enabled"], true) { 1 } else { 0 },
                str_field(&req, &["userAgent"]),
                now
            ],
        ) {
            Ok(1) => conn.last_insert_rowid(),
            _ => return err_code(-2, "数据库错误：保存订阅源失败"),
        }
    };
    // The row's updated_time is the sync generation: the sync
    // below must write only if nobody else saved/refreshed the
    // source in between (see claim_remote_generation).
    let generation: i64 = match conn.query_row(
        "SELECT updated_time FROM remote_source WHERE id = ?1",
        params![saved_id],
        |r| r.get(0),
    ) {
        Ok(g) => g,
        Err(_) => return err_code(-2, "数据库错误：保存订阅源后读取失败"),
    };
    // nodeOrder carries pre-refresh inbound ids; resolve them to
    // node names now, because a refresh replaces rows (new ids).
    // Resolution failures are surfaced in the result instead of
    // silently dropping the operator's ordering.
    let (order_names, order_error) =
        resolve_node_order_names(&conn, &i64_vec_field(&req, "nodeOrder"), saved_id);
    drop(conn);

    let sync_res: Result<RemoteSyncOutcome, String> = if kind == "file" {
        match &content {
            Some(body) => {
                apply_remote_source_body(&state, saved_id, body, "", Some(generation)).await
            }
            None if id > 0 => Ok(RemoteSyncOutcome::default()),
            None => Err("未提供订阅文件内容".to_string()),
        }
    } else {
        refresh_remote_source_by_id_gen(&state, saved_id, Some(generation)).await
    };
    // Staged errors: the row save above already succeeded; a
    // sync failure and a node-order failure are separate stages
    // and both are reported, neither masks the other.
    let mut stage_errors: Vec<RemoteSyncError> = Vec::new();
    let (outcome, generation_lost) = match sync_res {
        Ok(o) => (o, false),
        Err(e) => {
            let lost = e.starts_with(GENERATION_LOST_PREFIX);
            stage_errors.push(RemoteSyncError {
                stage: "sync",
                stock_updated: false,
                message: format!("同步失败: {e}"),
            });
            (RemoteSyncOutcome::default(), lost)
        }
    };
    let stock_updated = outcome.stock_updated;
    if let Some(e) = order_error {
        stage_errors.push(RemoteSyncError {
            stage: "node_order",
            stock_updated,
            message: format!("节点顺序解析失败: {e}"),
        });
    }
    // Node order still applies when the sync failed but the old
    // stock is intact; it must not apply onto another save's
    // nodes when the generation was lost.
    if !generation_lost && !order_names.is_empty() {
        if let Err(e) = apply_remote_node_order(&state, saved_id, &order_names) {
            stage_errors.push(RemoteSyncError {
                stage: "node_order",
                stock_updated,
                message: format!("节点顺序保存失败: {e}"),
            });
        }
    }
    // A successful apply already awaited kernel delivery; when
    // the refresh failed (or no file content was supplied) the
    // enabled/relayOnly/role edit still needs delivery so chain
    // referencers re-render, and its failure is reported too.
    let apply_delivered = stage_errors.is_empty()
        && !(kind == "file" && content.is_none() && id > 0);
    if !apply_delivered {
        if let Some(e) = access_sync_error(&state).await {
            stage_errors.push(RemoteSyncError {
                stage: "kernel_sync",
                stock_updated,
                message: format!("下发失败: {e}"),
            });
        }
    }
    let source = load_remote_source_item(&state, saved_id)
        .unwrap_or_else(|| json!({ "id": saved_id, "name": name }));
    ok(json!({
        "source": source,
        "result": outcome.to_json(&stage_errors),
    }))
}


/// Resolve `nodeOrder` inbound ids to imported names for one
/// source. A stale/foreign id and a DB failure are both reported
/// (second return value) instead of silently shrinking the
/// operator's ordering; resolvable names still come back.
fn resolve_node_order_names(
    conn: &rusqlite::Connection,
    ids: &[i64],
    source_id: i64,
) -> (Vec<String>, Option<String>) {
    let mut names = Vec::new();
    let mut missing = 0usize;
    for nid in ids {
        match conn.query_row(
            "SELECT imported_name FROM node_inbound WHERE id = ?1 AND source_id = ?2",
            params![nid, source_id],
            |r| r.get::<_, String>(0),
        ) {
            Ok(n) => names.push(n),
            Err(rusqlite::Error::QueryReturnedNoRows) => missing += 1,
            Err(e) => {
                return (
                    names,
                    Some(format!("数据库错误：解析 nodeOrder 节点顺序失败: {e}")),
                );
            }
        }
    }
    let error = (missing > 0).then(|| {
        format!("nodeOrder 中 {missing} 个节点不存在或不属于该订阅源，已忽略其顺序")
    });
    (names, error)
}

/// Persist an explicit node order (by imported name) into
/// source_order; unlisted nodes keep their relative order after.
fn apply_remote_node_order(
    state: &AppState,
    source_id: i64,
    order_names: &[String],
) -> Result<(), String> {
    let mut conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let mut rows: Vec<(i64, String, i64)> = {
        let mut stmt = tx
            .prepare(
                "SELECT id, imported_name, source_order FROM node_inbound WHERE source_id = ?1 ORDER BY source_order ASC, id ASC",
            )
            .map_err(|e| e.to_string())?;
        let mapped = stmt
            .query_map(params![source_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        mapped.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };
    let rank: HashMap<&str, usize> = order_names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i))
        .collect();
    rows.sort_by_key(|(_, name, order)| {
        (
            rank.get(name.as_str()).copied().unwrap_or(usize::MAX),
            *order,
        )
    });
    for (idx, (nid, _, _)) in rows.iter().enumerate() {
        tx.execute(
            "UPDATE node_inbound SET source_order = ?1 WHERE id = ?2",
            params![idx as i64, nid],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())
}

pub async fn remote_source_refresh(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    match refresh_remote_source_by_id(&state, id).await {
        Ok(outcome) => {
            let source = load_remote_source_item(&state, id).unwrap_or_else(|| json!({ "id": id }));
            ok(json!({
                "source": source,
                "result": outcome.to_json(&[]),
            }))
        }
        Err(e) => err_msg(e),
    }
}

fn load_remote_source_item(state: &AppState, id: i64) -> Option<Value> {
    let conn = state.db.get().ok()?;
    conn.query_row(
        "SELECT id, name, url, interval_hours, relay_only, kind, role, enabled, last_fetch, last_error, node_count, userinfo, user_agent FROM remote_source WHERE id = ?1",
        params![id],
        |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "url": r.get::<_, String>(2)?,
                "intervalHours": r.get::<_, i64>(3)?,
                "relayOnly": r.get::<_, i32>(4)? != 0,
                "kind": r.get::<_, String>(5)?,
                "role": r.get::<_, String>(6)?,
                "enabled": r.get::<_, i32>(7)? != 0,
                "lastFetch": r.get::<_, i64>(8)?,
                "lastError": scrub_last_error_value(&r.get::<_, String>(9)?),
                "nodeCount": r.get::<_, i32>(10)?,
                "userinfo": r.get::<_, String>(11)?,
                "userAgent": r.get::<_, String>(12)?,
            }))
        },
    )
    .optional()
    .ok()
    .flatten()
}



/// Error prefix when a refresh loses the generation race: the
/// source was saved/refreshed/deleted while this refresh was
/// fetching, so its (stale) body must not be written.
const GENERATION_LOST_PREFIX: &str = "订阅源在刷新期间已被修改或删除";

/// Drastic-collapse guard: keeping at most a tenth of a stock
/// of 10+ nodes (19 -> 1 included) is an upstream error page
/// that still parses, not a real shrink.
fn remote_collapse(old_count: usize, new_count: usize) -> bool {
    // Losing more than half the stock in one refresh is an
    // upstream error page / partial response until proven
    // otherwise; the stock is kept and the failure recorded.
    old_count >= 10 && new_count * 2 <= old_count
}

/// Claim one sync generation inside the write transaction:
/// `updated_time` is bumped only if it still equals the value
/// captured before the fetch, so a concurrent save/refresh
/// (which bumps it) makes this claim fail instead of being
/// overwritten by a stale body. Returns the claimed value,
/// which the final status update writes back. A rollback
/// restores the old value, so a failed apply does not consume
/// the generation.
fn claim_remote_generation(
    tx: &rusqlite::Transaction,
    id: i64,
    expected: Option<i64>,
    now: i64,
) -> Result<i64, String> {
    match expected {
        Some(exp) => {
            let claimed = now.max(exp.saturating_add(1));
            let updated = tx
                .execute(
                    "UPDATE remote_source SET updated_time = ?1 WHERE id = ?2 AND updated_time = ?3",
                    params![claimed, id, exp],
                )
                .map_err(|e| format!("数据库错误: {e}"))?;
            if updated != 1 {
                return Err(format!(
                    "{GENERATION_LOST_PREFIX}，未写入任何节点"
                ));
            }
            Ok(claimed)
        }
        None => {
            let exists: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM remote_source WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .map_err(|e| format!("数据库错误: {e}"))?;
            if exists != 1 {
                return Err(format!(
                    "{GENERATION_LOST_PREFIX}，未写入任何节点"
                ));
            }
            Ok(now)
        }
    }
}

/// One stock row of a remote source, as read before a refresh
/// replaces it. `settings`/`transport`/`security` are the stored
/// JSON texts, kept only to tell "same node, unchanged" from
/// "same node, upstream rotated its credential/endpoint".
struct OldRemoteRow {
    id: i64,
    /// Upstream name (`imported_name`), the matching key.
    name: String,
    /// Operator-facing name; differs from `name` when renamed.
    display_name: String,
    remark: String,
    host: String,
    port: i64,
    protocol: String,
    relay_only: i32,
    tags: String,
    enabled: i32,
    order: i64,
    settings: String,
    transport: String,
    security: String,
}

/// What a matched new node inherits from its stock row: the
/// inbound **id** (so subscription `inbound_ids`, node-group
/// `inbound_ids`, chain `outbound_id` and split-rule targets
/// keep pointing at the same node across a refresh instead of
/// dangling onto a deleted row), the operator settings, and
/// whether the upstream content actually changed.
#[derive(Clone)]
struct PreservedNode {
    id: i64,
    /// Operator rename to keep (None = follow upstream name).
    display_name: Option<String>,
    remark: String,
    relay_only: i32,
    tags: String,
    enabled: i32,
    order: i64,
    changed: bool,
}

fn json_text_eq(stored: &str, fresh: &Value) -> bool {
    match serde_json::from_str::<Value>(stored) {
        Ok(old) => &old == fresh,
        Err(_) => stored == fresh.to_string(),
    }
}

/// One-to-one preserved matching: each old row goes to at most
/// one new node, however many share a name. Exact identity
/// (name+host+port+protocol) wins, then name (endpoint or
/// credential rotated upstream), then endpoint tuple (renamed
/// upstream); queues keep same-name rows in stock order.
fn match_preserved_nodes(
    old_rows: &[OldRemoteRow],
    nodes: &[crate::kernel::share::ShareNode],
) -> Vec<Option<PreservedNode>> {
    use std::collections::VecDeque;
    let mut used = vec![false; old_rows.len()];
    let mut out: Vec<Option<PreservedNode>> = vec![None; nodes.len()];
    let mut by_exact: HashMap<(String, String, i64, String), VecDeque<usize>> = HashMap::new();
    let mut by_name: HashMap<String, VecDeque<usize>> = HashMap::new();
    let mut by_tuple: HashMap<(String, i64, String), VecDeque<usize>> = HashMap::new();
    for (i, row) in old_rows.iter().enumerate() {
        by_exact
            .entry((row.name.clone(), row.host.clone(), row.port, row.protocol.clone()))
            .or_default()
            .push_back(i);
        by_name.entry(row.name.clone()).or_default().push_back(i);
        by_tuple
            .entry((row.host.clone(), row.port, row.protocol.clone()))
            .or_default()
            .push_back(i);
    }
    // Three passes so an exact match is never stolen by an
    // earlier same-name node with a different endpoint.
    for pass in 0..3 {
        for (ni, n) in nodes.iter().enumerate() {
            if out[ni].is_some() {
                continue;
            }
            let queue = match pass {
                0 => by_exact.get_mut(&(
                    n.name.clone(),
                    n.server.clone(),
                    n.port as i64,
                    n.protocol.clone(),
                )),
                1 => by_name.get_mut(&n.name),
                _ => by_tuple.get_mut(&(n.server.clone(), n.port as i64, n.protocol.clone())),
            };
            if let Some(queue) = queue {
                while let Some(oi) = queue.pop_front() {
                    if !used[oi] {
                        used[oi] = true;
                        let old = &old_rows[oi];
                        let changed = old.name != n.name
                            || old.host != n.server
                            || old.port != n.port as i64
                            || old.protocol != n.protocol
                            || !json_text_eq(&old.settings, &n.settings)
                            || !json_text_eq(&old.transport, &n.transport)
                            || !json_text_eq(&old.security, &n.security);
                        out[ni] = Some(PreservedNode {
                            id: old.id,
                            display_name: (old.display_name != old.name
                                && !old.display_name.is_empty())
                            .then(|| old.display_name.clone()),
                            remark: old.remark.clone(),
                            relay_only: old.relay_only,
                            tags: old.tags.clone(),
                            enabled: old.enabled,
                            order: old.order,
                            changed,
                        });
                        break;
                    }
                }
            }
        }
    }
    out
}

/// (kept, added, removed, updated) for one refresh, derived
/// from the same one-to-one matching that preserves ids, so
/// the reported counts can never disagree with what happened
/// to the rows: kept = matched (id preserved), added =
/// unmatched new, removed = unmatched stock, updated = matched
/// whose upstream identity/content changed. (The old identity-
/// multiset count called a renamed node added+removed while
/// its settings were preserved, and called every kept node
/// "updated" even when byte-identical.)
fn remote_refresh_counts(
    old_count: usize,
    preserved: &[Option<PreservedNode>],
) -> (usize, usize, usize, usize) {
    let kept = preserved.iter().filter(|p| p.is_some()).count();
    let updated = preserved
        .iter()
        .filter(|p| p.as_ref().is_some_and(|p| p.changed))
        .count();
    (
        kept,
        preserved.len() - kept,
        old_count - kept,
        updated,
    )
}

/// Replace one source's stock inside `tx`: delete, then insert
/// the fresh nodes in the given order. Matched nodes are
/// re-inserted under their **old id**; genuinely new nodes get
/// ids above every id that existed before the delete (stock
/// included), never a just-removed node's id — SQLite would
/// otherwise hand the freed max rowid to a new node and every
/// dangling subscription/group/chain reference to the removed
/// node would silently start pointing at a different node.
fn replace_remote_nodes(
    tx: &rusqlite::Transaction,
    source_id: i64,
    indexed: &[(
        crate::kernel::share::ShareNode,
        Option<PreservedNode>,
    )],
    old_max_id: i64,
    now: i64,
) -> Result<(), String> {
    let table_max: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(id), 0) FROM node_inbound",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("数据库错误：读取入站 id 上限失败，已回滚: {e}"))?;
    let mut next_id = table_max.max(old_max_id) + 1;
    tx.execute(
        "DELETE FROM node_inbound WHERE source_id = ?1",
        params![source_id],
    )
    .map_err(|e| format!("数据库错误：删除存量节点失败，已回滚: {e}"))?;
    for (idx, (n, preserved)) in indexed.iter().enumerate() {
        let extra = json!({ "server": n.server });
        let (row_id, display_name, remark, relay_only, tags, enabled) = match preserved {
            Some(p) => (
                p.id,
                p.display_name.clone().unwrap_or_else(|| n.name.clone()),
                p.remark.clone(),
                p.relay_only,
                p.tags.clone(),
                p.enabled,
            ),
            None => {
                let id = next_id;
                next_id += 1;
                (id, n.name.clone(), String::new(), 0, String::new(), 1)
            }
        };
        let inserted = tx
            .execute(
                "INSERT INTO node_inbound (id, kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_host, enabled, external, relay_only, tags, created_time, updated_time, source_id, source_order, imported_name, remark)
                 VALUES (?1, 0, 0, ?2, ?3, '::', ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?12, ?13, ?13, ?14, ?15, ?16, ?17)",
                params![
                    row_id, display_name, n.protocol, n.port as i64, n.transport.to_string(),
                    n.security.to_string(), n.settings.to_string(), extra.to_string(),
                    n.server, enabled, relay_only, tags, now, source_id, idx as i64,
                    n.name, remark
                ],
            )
            .map_err(|e| format!("数据库错误：写入节点失败，已回滚保留原有节点: {e}"))?;
        if inserted != 1 {
            return Err("数据库错误：写入节点失败，已回滚保留原有节点".to_string());
        }
    }
    Ok(())
}

/// Persist a refresh failure into `remote_source.last_error`
/// (redacted). Errors propagate so callers can surface that the
/// failure state itself could not be recorded.
fn record_remote_source_error(
    state: &AppState,
    id: i64,
    err: &str,
    expected_generation: Option<i64>,
) -> Result<(), String> {
    let mut conn = state
        .db
        .get()
        .map_err(|e| format!("数据库错误: {e}"))?;
    let now = Utc::now().timestamp_millis();
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("数据库错误: {e}"))?;
    // Only record onto the generation that fetched: a newer
    // save's clean status must not gain this stale failure.
    let claimed = claim_remote_generation(&tx, id, expected_generation, now)?;
    let updated = tx
        .execute(
            "UPDATE remote_source SET last_error = ?1, updated_time = ?2 WHERE id = ?3",
            params![redact_error_for_last_error(err), claimed, id],
        )
        .map_err(|e| format!("数据库错误: {e}"))?;
    if updated != 1 {
        return Err("订阅源不存在".to_string());
    }
    tx.commit().map_err(|e| format!("数据库错误: {e}"))
}

pub async fn refresh_remote_source_by_id(
    state: &AppState,
    id: i64,
) -> Result<RemoteSyncOutcome, String> {
    refresh_remote_source_by_id_gen(state, id, None).await
}

/// A file source has no fetchable address and its content is
/// not stored (only the parsed nodes are), so a refresh cannot
/// re-parse anything: it must refuse explicitly instead of
/// fetching the empty/stale `url` (save allows an empty url for
/// file sources) and recording a fetch failure — or worse,
/// replacing the uploaded stock with whatever that URL serves.
/// Covers both the manual refresh endpoint and the scheduler,
/// which selects due sources without filtering by kind.
fn remote_refresh_kind_guard(kind: &str) -> Result<(), String> {
    if kind == "file" {
        return Err(
            "文件订阅源没有可拉取的地址，无法刷新；请重新上传订阅文件更新节点（原有节点未改动）"
                .to_string(),
        );
    }
    Ok(())
}

async fn refresh_remote_source_by_id_gen(
    state: &AppState,
    id: i64,
    expected_generation: Option<i64>,
) -> Result<RemoteSyncOutcome, String> {
    let (url, ua, generation, kind) = {
        let conn = state.db.get().map_err(|e| e.to_string())?;
        conn.query_row(
            "SELECT url, user_agent, updated_time, kind FROM remote_source WHERE id = ?1",
            params![id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .map_err(|_| "订阅源不存在".to_string())?
    };
    // Refuse before any fetch or last_error write: the stock
    // and the recorded status stay exactly as the upload left
    // them.
    remote_refresh_kind_guard(&kind)?;
    if let Some(exp) = expected_generation {
        if exp != generation {
            return Err(format!(
                "{GENERATION_LOST_PREFIX}，未写入任何节点"
            ));
        }
    }
    let ua_opt = (!ua.trim().is_empty()).then_some(ua.trim());
    let (bytes, headers) = match fetch_http_bytes(&url, ua_opt, 10 * 1024 * 1024, fetch_allow_local(state)).await {
        Ok(res) => res,
        Err(err) => {
            // Recording the failure is part of the contract: if
            // the last_error write itself fails, say so in the
            // returned error instead of leaving a stale clean
            // status behind a bare fetch error.
            let record = record_remote_source_error(state, id, &err, Some(generation));
            return Err(match record {
                Ok(()) => err,
                Err(record_err) => format!("{err}（且记录刷新失败状态失败: {record_err}）"),
            });
        }
    };
    let userinfo = headers
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = String::from_utf8_lossy(&bytes).to_string();
    apply_remote_source_body(state, id, &body, &userinfo, Some(generation)).await
}

async fn apply_remote_source_body(
    state: &AppState,
    id: i64,
    body: &str,
    userinfo: &str,
    expected_generation: Option<i64>,
) -> Result<RemoteSyncOutcome, String> {
    // Parse on the blocking pool: a multi-MB source body must
    // not stall Tokio workers. The DB transaction types are not
    // Send, so delivery is awaited after they are gone.
    let body_owned = body.to_string();
    let parsed = tokio::task::spawn_blocking(move || {
        parse_import_text_report_split(&body_owned)
    })
    .await
    .map_err(|_| "订阅源解析任务异常".to_string())?;
    let mut outcome = apply_remote_source_body_inner(
        state,
        id,
        parsed,
        userinfo,
        expected_generation,
    )?;
    outcome.sync_error = access_sync_error(state).await;
    Ok(outcome)
}

fn apply_remote_source_body_inner(
    state: &AppState,
    id: i64,
    parsed_report: (
        Vec<crate::kernel::share::ShareNode>,
        Vec<String>,
        Vec<String>,
    ),
    userinfo: &str,
    expected_generation: Option<i64>,
) -> Result<RemoteSyncOutcome, String> {
    let (parsed, skipped, degraded) = parsed_report;
    let parsed_total = parsed.len();
    let (nodes, sanitize_counts) = sanitize_remote_nodes(parsed);
    let dropped = sanitize_counts.total();
    let mut skipped_out: Vec<String> = skipped.clone();
    // The sanitize note and warning summary are built per
    // outcome: when the zero/collapse guard below rejects the
    // batch, nothing was 入库 and no degraded node was
    // imported, so the applied wording would mislabel it.
    let nodes_len = nodes.len();
    let sanitize_note = |applied: bool| {
        sanitize_counts.note(parsed_total, nodes_len, applied, "单源上限")
    };
    if let Some(note) = sanitize_note(true) {
        // Dropped nodes were NOT imported: skipped, not
        // degraded. `×N` suffix so list-derived counts include
        // every dropped node, not just this one summary entry.
        if dropped > 1 {
            skipped_out.push(format!("[skipped] {note} ×{dropped}"));
        } else {
            skipped_out.push(format!("[skipped] {note}"));
        }
    }
    // last_error carries the sanitize note (its own per-reason
    // counts) plus the parse-warning summary over the RAW
    // skipped list: summarizing skipped_out would count the
    // sanitize drops twice, once in the note and again as
    // 导入跳过/其他无效.
    let notes_for = |applied: bool| -> Vec<String> {
        let mut notes: Vec<String> = Vec::new();
        if let Some(note) = sanitize_note(applied) {
            notes.push(note);
        }
        let warn_summary = summarize_import_warnings_applied(
            &skipped,
            &degraded,
            applied,
            dropped > 0,
        );
        if !warn_summary.is_empty() {
            notes.push(warn_summary);
        }
        notes
    };
    let now = Utc::now().timestamp_millis();
    let mut conn = state.db.get().map_err(|e| e.to_string())?;

    // One Immediate transaction for the whole apply: claim the
    // generation, read the existing stock, guard, replace, and
    // update the source status. Reading old_rows outside the
    // transaction let a concurrent edit/refresh change the
    // stock (or the source row) between the read and the
    // delete, and the stale preserved settings / body won.
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("数据库错误: {e}"))?;
    let claimed = claim_remote_generation(&tx, id, expected_generation, now)?;

    // Existing stock: id + identity + operator settings +
    // order + stored content (for the updated count). A read
    // failure aborts the refresh; silently resetting
    // enabled/relayOnly/tags would re-enable disabled nodes,
    // and losing the id would orphan every reference to it.
    let old_rows: Vec<OldRemoteRow> = {
        let mut stmt = tx
            .prepare(
                "SELECT id, imported_name, name, remark, share_host, port, protocol, relay_only, tags, enabled, source_order, settings, transport, security
                 FROM node_inbound WHERE source_id = ?1 ORDER BY source_order ASC, id ASC",
            )
            .map_err(|e| format!("数据库错误：读取存量节点失败: {e}"))?;
        let mapped = stmt
            .query_map(params![id], |r| {
                Ok(OldRemoteRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    display_name: r.get(2)?,
                    remark: r.get(3)?,
                    host: r.get(4)?,
                    port: r.get(5)?,
                    protocol: r.get(6)?,
                    relay_only: r.get(7)?,
                    tags: r.get(8)?,
                    enabled: r.get(9)?,
                    order: r.get(10)?,
                    settings: r.get(11)?,
                    transport: r.get(12)?,
                    security: r.get(13)?,
                })
            })
            .map_err(|e| format!("数据库错误：读取存量节点失败: {e}"))?;
        mapped
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("数据库错误：读取存量节点失败: {e}"))?
    };
    let old_count = old_rows.len();

    // Usable = nodes a subscription can actually emit (empty
    // credentials etc. never count toward availability).
    let usable_count = nodes
        .iter()
        .filter(|n| {
            crate::kernel::share::empty_credential_reason(n, None, None).is_none()
        })
        .count();
    // Zero usable nodes, or a drastic collapse (upstream error
    // page that still parses a couple of lines), must never wipe
    // the stock: keep existing nodes, record last_error, error out.
    if usable_count == 0 || remote_collapse(old_count, usable_count) {
        let mut summary = if nodes.is_empty() {
            format!(
                "远程源刷新解析到 0 个可用节点（解析 {parsed_total} 个），已保留原有 {old_count} 个节点，未做删除"
            )
        } else {
            format!(
                "远程源刷新可用节点骤降（原有 {old_count} 个，本次 {} 个），已保留原有节点，未做删除",
                usable_count
            )
        };
        // Rejected batch: degraded/cap wording must not claim
        // the new nodes were imported.
        let notes = notes_for(false);
        if !notes.is_empty() {
            summary.push_str("；");
            summary.push_str(&notes.join("；"));
        }
        let updated = tx
            .execute(
                "UPDATE remote_source SET last_error = ?1, updated_time = ?2 WHERE id = ?3",
                params![summary, claimed, id],
            )
            .map_err(|e| format!("数据库错误：记录刷新失败状态失败: {e}"))?;
        if updated != 1 {
            return Err(format!(
                "{GENERATION_LOST_PREFIX}，未写入任何节点"
            ));
        }
        tx.commit()
            .map_err(|e| format!("数据库错误：记录刷新失败状态失败: {e}"))?;
        return Err(summary);
    }

    let preserved = match_preserved_nodes(&old_rows, &nodes);
    let (kept, added, removed, updated_count) =
        remote_refresh_counts(old_rows.len(), &preserved);
    let old_max_id = old_rows.iter().map(|r| r.id).max().unwrap_or(0);
    // Keep the operator's previous ordering for surviving nodes;
    // new nodes follow in upstream order. The preserved
    // assignment (id included) travels with its node.
    let mut indexed: Vec<(
        usize,
        crate::kernel::share::ShareNode,
        Option<PreservedNode>,
    )> = nodes
        .into_iter()
        .zip(preserved)
        .enumerate()
        .map(|(idx, (n, p))| (idx, n, p))
        .collect();
    indexed.sort_by_key(|(idx, _, p)| (p.as_ref().map(|p| p.order).unwrap_or(i64::MAX), *idx));
    let ordered: Vec<(
        crate::kernel::share::ShareNode,
        Option<PreservedNode>,
    )> = indexed.into_iter().map(|(_, n, p)| (n, p)).collect();
    replace_remote_nodes(&tx, id, &ordered, old_max_id, now)?;
    let actual: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM node_inbound WHERE source_id = ?1",
            params![id],
            |r| r.get(0),
        )
        .map_err(|e| format!("数据库错误：{e}"))?;
    if actual as usize != ordered.len() {
        return Err("数据库错误：入库节点数与解析数不一致，已回滚保留原有节点".to_string());
    }
    let updated = tx
        .execute(
            "UPDATE remote_source SET last_fetch = ?1, last_error = ?2, node_count = ?3, userinfo = ?4, updated_time = ?5 WHERE id = ?6",
            params![now, notes_for(true).join("；"), actual as i32, userinfo, claimed, id],
        )
        .map_err(|e| format!("数据库错误：更新订阅源状态失败，已回滚: {e}"))?;
    if updated != 1 {
        return Err(format!(
            "{GENERATION_LOST_PREFIX}，未写入任何节点"
        ));
    }
    tx.commit().map_err(|e| e.to_string())?;
    // Matched nodes keep their id, so references to them follow
    // the refreshed endpoint/credential; kernels whose chain
    // outbound referenced a removed target must
    // re-render (now block, fail-closed) instead of keeping the stale
    // outbound dialing the old endpoint with target credentials.
    // Delivery is awaited by the wrapper and its failure rides
    // the outcome: reporting a clean refresh while referencers
    // still dial the replaced target is a false success.
    Ok(RemoteSyncOutcome {
        added,
        updated: updated_count,
        removed,
        kept,
        skipped: skipped_out,
        degraded,
        degraded_all_imported: dropped == 0,
        stock_updated: true,
        sync_error: None,
    })
}

/// Delete a remote source and its nodes (or detach them as
/// external rows when `keep_nodes`), atomically: any DB failure
/// rolls back and propagates instead of reporting a deletion
/// that did not happen.
fn delete_remote_source(
    conn: &mut rusqlite::Connection,
    id: i64,
    keep_nodes: bool,
) -> Result<(), String> {
    let tx = conn
        .transaction()
        .map_err(|e| format!("数据库错误：删除订阅源失败: {e}"))?;
    if keep_nodes {
        tx.execute(
            "UPDATE node_inbound SET source_id = 0, external = 1 WHERE source_id = ?1",
            params![id],
        )
        .map_err(|e| format!("数据库错误：保留订阅源节点失败: {e}"))?;
    } else {
        tx.execute("DELETE FROM node_inbound WHERE source_id = ?1", params![id])
            .map_err(|e| format!("数据库错误：删除订阅源节点失败: {e}"))?;
    }
    prune_id_refs(&tx, "subscription", "source_ids", id)
        .map_err(|e| format!("数据库错误：清理订阅的订阅源引用失败: {e}"))?;
    prune_id_refs(&tx, "node_group", "source_ids", id)
        .map_err(|e| format!("数据库错误：清理节点组的订阅源引用失败: {e}"))?;
    let deleted = tx
        .execute("DELETE FROM remote_source WHERE id = ?1", params![id])
        .map_err(|e| format!("数据库错误：删除订阅源失败: {e}"))?;
    if deleted != 1 {
        return Err("订阅源不存在，未删除".to_string());
    }
    tx.commit()
        .map_err(|e| format!("数据库错误：删除订阅源失败: {e}"))
}

pub async fn remote_source_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("订阅源 ID 不能为空");
    }
    let keep = bool_field(&req, &["keepNodes"], false);
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if let Err(e) = delete_remote_source(&mut conn, id, keep) {
        return err_code(-2, e);
    }
    drop(conn);
    // Chain referencers of removed/kept nodes re-render fail-closed.
    let sync_error = access_sync_error(&state).await;
    ok_with_sync_error(json!({ "id": id, "removed": true }), sync_error)
}

fn effective_template_content(kind: &str, content: &str, builder_raw: &str) -> String {
    if let Ok(builder) = serde_json::from_str::<Value>(builder_raw) {
        if builder.is_object() {
            if let Ok(generated) = builder_to_content(kind, &builder) {
                return generated;
            }
        }
    }
    content.to_string()
}

fn template_used_by(conn: &rusqlite::Connection) -> HashMap<i64, i64> {
    let mut counts: HashMap<i64, i64> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT options FROM subscription") {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for opts in rows.flatten() {
                if let Ok(v) = serde_json::from_str::<Value>(&opts) {
                    if let Some(picked) = v.get("templates").and_then(|t| t.as_object()) {
                        let mut seen = HashSet::new();
                        for id in picked.values().filter_map(|x| x.as_i64()) {
                            if seen.insert(id) { *counts.entry(id).or_default() += 1; }
                        }
                    }
                }
            }
        }
    }
    counts
}

fn render_with_template(
    conn: &rusqlite::Connection,
    opts: &str,
    ua: &str,
    explicit: &str,
    fmt: &str,
    nodes: &[crate::kernel::share::ShareNode],
    uuid: Option<&str>,
    pwd: Option<&str>,
    username: Option<&str>,
    info: Option<&SubInfo>,
) -> (String, &'static str, Option<&'static str>) {
    // Slot derives from the resolved format only: an explicit
    // format must not be overridden by the UA (and vice versa).
    let _ = (ua, explicit);
    let slot = fmt;
    // Stash templates are stored as clash-kind profiles but must
    // render in the Stash dialect (server-cert-fingerprint, naive,
    // no smux/dialer-proxy); Shadowrocket profiles are mihomo.
    let kind = match slot { "shadowrocket" => "clash", other => other };
    if matches!(kind, "clash" | "stash" | "singbox" | "surge") {
        let picked = serde_json::from_str::<Value>(opts).ok()
            .and_then(|v| v.get("templates").and_then(|t| t.get(slot)).and_then(|x| x.as_i64()));
        if let Some(id) = picked.filter(|i| *i > 0) {
            let row = conn.query_row(
                "SELECT kind, content, builder_config FROM subscription_template WHERE id = ?1",
                params![id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            ).optional().ok().flatten();
            if let Some((tkind, content, builder_raw)) = row {
                if tkind == kind || (kind == "stash" && tkind == "clash") {
                    let content = effective_template_content(&kind, &content, &builder_raw);
                    if let Ok(body) = apply_template_pipeline(kind, &content, nodes, uuid, pwd, username, opts, info) {
                        let ct = match kind {
                            "clash" | "stash" => "text/yaml; charset=utf-8",
                            "singbox" => "application/json; charset=utf-8",
                            _ => "text/plain; charset=utf-8",
                        };
                        return (body, ct, required_min_client_version(nodes, fmt));
                    }
                }
            }
        }
    }
    let (body, ct) = render_subscription_body_pipeline(nodes, fmt, uuid, pwd, username, opts, info);
    (body, ct, required_min_client_version(nodes, fmt))
}

pub async fn template_catalog() -> ApiResult {
    ok(template_catalog_json())
}


pub async fn template_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if let Err(e) = scrub_stored_last_errors(&conn) {
        tracing::warn!(error = %e, "scrub stored last_error failed");
    }
    // Seed built-in starter templates once (empty table only).
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM subscription_template", [], |r| r.get(0)).unwrap_or(0);
    if count == 0 {
        let now = Utc::now().timestamp_millis();
        let builder = json!({
            "version": 1, "serviceGroups": true, "preset": "balanced",
            "groups": [
                {"name": "自动选择", "type": "url-test", "filter": ""},
                {"name": "🇭🇰 香港", "type": "url-test", "filter": "(?i)港|HK|Hong Kong"},
                {"name": "🇯🇵 日本", "type": "url-test", "filter": "(?i)日本|JP|Japan|东京|大阪"},
                {"name": "🇺🇸 美国", "type": "url-test", "filter": "(?i)美国|US|United States|洛杉矶|圣何塞"}
            ],
            "rules": [
                {"type": "category", "value": "private", "target": "DIRECT"},
                {"type": "category", "value": "ads", "target": "REJECT"},
                {"type": "category", "value": "ai", "target": "节点选择"},
                {"type": "category", "value": "github", "target": "节点选择"},
                {"type": "category", "value": "telegram", "target": "节点选择"},
                {"type": "category", "value": "google", "target": "节点选择"},
                {"type": "category", "value": "apple", "target": "DIRECT"},
                {"type": "category", "value": "cn", "target": "DIRECT"}
            ],
            "final": "节点选择"
        });
        for (name, kind) in [("内置 · Mihomo 均衡分流", "clash"), ("内置 · sing-box 均衡分流", "singbox"), ("内置 · Surge 均衡分流", "surge")] {
            if let Ok(content) = builder_to_content(kind, &builder) {
                let _ = conn.execute(
                    "INSERT INTO subscription_template (name, kind, content, builder_config, source_url, created_time, updated_time) VALUES (?1, ?2, ?3, ?4, '', ?5, ?5)",
                    params![name, kind, content, builder.to_string(), now],
                );
            }
        }
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, name, kind, content, builder_config, source_url, last_fetch, last_error, created_time, updated_time FROM subscription_template ORDER BY id ASC",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let mut list: Vec<Value> = stmt
        .query_map([], template_row_to_json)
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    let used = template_used_by(&conn);
    for item in list.iter_mut() {
        let id = item["id"].as_i64().unwrap_or(0);
        item["usedBy"] = json!(used.get(&id).copied().unwrap_or(0));
        let kind = item["kind"].as_str().unwrap_or("").to_string();
        let content = effective_template_content(
            &kind,
            item["content"].as_str().unwrap_or(""),
            &item.get("builder").map(|b| b.to_string()).unwrap_or_default(),
        );
        if let Ok(summary) = summarize_template(&kind, &content, &[]) {
            let groups = summary["groups"].as_array().cloned().unwrap_or_default();
            item["groups"] = json!(groups.len());
            item["autoGroups"] = json!(groups.iter().filter(|g| g["auto"] == true).count());
            item["rules"] = summary["rules"].clone();
        }
    }
    ok(json!(list))
}

fn template_row_to_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let builder_raw: String = r.get(4)?;
    let builder = serde_json::from_str::<Value>(&builder_raw)
        .ok()
        .filter(|v| v.is_object());
    let mut obj = json!({
        "id": r.get::<_, i64>(0)?,
        "name": r.get::<_, String>(1)?,
        "kind": r.get::<_, String>(2)?,
        "content": r.get::<_, String>(3)?,
        "sourceUrl": r.get::<_, String>(5)?,
        "lastFetch": r.get::<_, i64>(6)?,
        "lastError": scrub_last_error_value(&r.get::<_, String>(7)?),
        "updatedTime": r.get::<_, i64>(9)?,
        "usedBy": 0,
        "groups": 0,
        "autoGroups": 0,
        "rules": 0,
    });
    if let Some(b) = builder {
        obj["builder"] = b;
    }
    Ok(obj)
}

pub async fn template_check(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let kind = str_field(&req, &["kind"]);
    if !matches!(kind.as_str(), "clash" | "singbox" | "surge") {
        return err_msg("模板类型必须是 clash / singbox / surge");
    }
    let builder = req.get("builder").filter(|v| v.is_object()).cloned();
    let source_url = str_field(&req, &["sourceUrl"]);
    let content = match &builder {
        Some(b) => match builder_to_content(&kind, b) {
            Ok(c) => c,
            Err(e) => return err_msg(e),
        },
        None if str_field(&req, &["content"]).trim().is_empty()
            && !source_url.trim().is_empty() =>
        {
            if !source_url.trim().starts_with("https://") {
                return err_msg("模板远程地址必须是 https");
            }
            match fetch_https_bytes(
                source_url.trim(),
                None,
                2 * 1024 * 1024,
                fetch_allow_local(&state),
                false,
            )
            .await
            {
                Ok((bytes, _)) => String::from_utf8_lossy(&bytes).to_string(),
                Err(e) => return err_msg(format!("抓取远程模板失败: {e}")),
            }
        }
        None => str_field(&req, &["content"]),
    };
    if content.trim().is_empty() {
        return err_msg("模板内容不能为空");
    }
    // Sample nodes from the picked subscription, else all own nodes.
    let nodes = {
        let Ok(conn) = state.db.get() else { return err_code(-2, "数据库错误"); };
        let sub_id = i64_field(&req, &["subscriptionId"], 0);
        if sub_id > 0 {
            let row = conn.query_row(
                "SELECT source_all, inbound_ids, source_ids, group_ids, options FROM subscription WHERE id = ?1",
                params![sub_id],
                |r| Ok((r.get::<_, i32>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?)),
            ).optional().ok().flatten();
            match row {
                Some((src_all, ib, src, grp, opts)) =>
                    collect_subscription_nodes(&conn, &grp, src_all != 0, &ib, &src, &opts),
                // Checking against all nodes when the picked
                // subscription is gone would report a verdict for
                // the wrong node set.
                None => return err_msg("订阅不存在，无法按该订阅检查模板"),
            }
        } else {
            collect_subscription_nodes(&conn, "", true, "", "", "")
        }
    };
    let names: Vec<String> = nodes.iter().map(|n| n.name.clone()).collect();
    let summary = match summarize_template(&kind, &content, &names) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let sample = match apply_template(&kind, &content, &nodes, None, None, None) {
        Ok(sample) => sample,
        Err(e) => return err_msg(format!("模板渲染失败: {e}")),
    };
    let auto_groups = summary["groups"].as_array().map(|a| a.iter().filter(|g| g["auto"] == true).count()).unwrap_or(0);
    ok(json!({
        "serviceGroups": builder.as_ref().map(|b| template_service_groups(b)).unwrap_or_default(),
        "summary": summary,
        "autoGroups": auto_groups,
        "sample": sample,
        "nodes": nodes.len(),
        "content": content,
    }))
}

pub async fn template_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    let kind = str_field(&req, &["kind"]);
    let content = str_field(&req, &["content"]);
    let builder_cfg = req
        .get("builder")
        .or_else(|| req.get("builderConfig"))
        .filter(|v| !v.is_null())
        .map(|v| v.to_string())
        .unwrap_or_default();
    let source_url = str_field(&req, &["sourceUrl"]);
    if name.trim().is_empty() {
        return err_msg("模板名称不能为空");
    }
    if !matches!(kind.as_str(), "clash" | "singbox" | "surge") {
        return err_msg("模板类型必须是 clash / singbox / surge");
    }
    if !source_url.trim().is_empty() && !source_url.trim().starts_with("https://") {
        return err_msg("模板远程地址必须是 https");
    }
    let content = if builder_cfg.is_empty() {
        if content.trim().is_empty() && source_url.trim().is_empty() {
            return err_msg("模板内容不能为空");
        }
        if content.trim().is_empty() {
            // URL template created without a prior check: fetch
            // now so the stored template actually has content.
            match fetch_https_bytes(
                source_url.trim(),
                None,
                2 * 1024 * 1024,
                fetch_allow_local(&state),
                false,
            )
            .await
            {
                Ok((bytes, _)) => {
                    let fetched = String::from_utf8_lossy(&bytes).to_string();
                    if fetched.trim().is_empty() {
                        return err_msg("远程模板内容为空，未保存");
                    }
                    fetched
                }
                Err(e) => return err_msg(format!("抓取远程模板失败，未保存: {e}")),
            }
        } else {
            content
        }
    } else {
        let builder: Value = serde_json::from_str(&builder_cfg).unwrap_or(json!({}));
        match builder_to_content(&kind, &builder) {
            Ok(c) => c,
            Err(e) => return err_msg(e),
        }
    };
    if !content.trim().is_empty() {
        if let Err(e) = summarize_template(&kind, &content, &[]) {
            return err_msg(e);
        }
    }
    let now = Utc::now().timestamp_millis();

    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let dup: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM subscription_template WHERE name = ?1 AND id != ?2",
            params![name, id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if dup > 0 {
        return err_msg("模板名称已存在");
    }
    let saved_id = if id > 0 {
        let update_result = conn.execute(
            // updated_time is the refresh generation: it must
            // move on every save, even within the same millisecond.
            "UPDATE subscription_template SET name = ?1, kind = ?2, content = ?3, builder_config = ?4, source_url = ?5, updated_time = CASE WHEN updated_time >= ?6 THEN updated_time + 1 ELSE ?6 END WHERE id = ?7",
            params![name, kind, content, builder_cfg, source_url, now, id],
        );
        if let Err(e) = ensure_one_affected(update_result, "模板不存在，未保存") {
            return err_code(-2, e);
        }
        id
    } else {
        let insert_result = conn.execute(
            "INSERT INTO subscription_template (name, kind, content, builder_config, source_url, created_time, updated_time) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![name, kind, content, builder_cfg, source_url, now],
        );
        if let Err(e) = ensure_one_affected(insert_result, "保存模板失败") {
            return err_code(-2, e);
        }
        conn.last_insert_rowid()
    };
    match conn.query_row(
        "SELECT id, name, kind, content, builder_config, source_url, last_fetch, last_error, created_time, updated_time FROM subscription_template WHERE id = ?1",
        params![saved_id],
        template_row_to_json,
    ) {
        Ok(full) => ok(full),
        Err(e) => err_code(-2, format!("模板已保存但读取失败: {e}")),
    }
}

pub async fn template_refresh(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("模板 ID 不能为空");
    }
    match refresh_template_by_id(&state, id).await {
        Ok(full) => ok(full),
        Err(e) => err_msg(e),
    }
}

/// Refresh one URL template (manual endpoint + daily job).
/// Errors keep the old content and record last_error.
pub async fn refresh_template_by_id(
    state: &AppState,
    id: i64,
) -> Result<Value, String> {
    // Capture the generation before fetching: a save/delete
    // during the fetch bumps/removes it, and this refresh must
    // not overwrite the newer template with a stale body (or
    // stamp its failure onto it).
    let (source_url, kind, generation): (String, String, i64) = {
        let Ok(conn) = state.db.get() else {
            return Err("数据库错误".to_string());
        };
        match conn
            .query_row(
                "SELECT source_url, kind, updated_time FROM subscription_template WHERE id = ?1",
                params![id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
            )
            .optional()
        {
            Ok(Some(pair)) => pair,
            Ok(None) => return Err("模板不存在".to_string()),
            Err(e) => return Err(format!("数据库错误: {e}")),
        }
    };
    if source_url.trim().is_empty() {
        return Err("该模板未配置远程订阅源 URL".to_string());
    }

    let fetched = fetch_https_bytes(&source_url, None, 2 * 1024 * 1024, fetch_allow_local(state), false).await;
    let now = Utc::now().timestamp_millis();
    let Ok(conn) = state.db.get() else {
        return Err("数据库错误".to_string());
    };
    match fetched {
        Ok((bytes, _)) => {
            let content = String::from_utf8_lossy(&bytes).to_string();
            // A fetched error page / garbage body must not
            // replace the working template under a success
            // report; validate before storing, keep the old
            // content and record the failure otherwise.
            if content.trim().is_empty() {
                let err = "远程模板内容为空，已保留原模板".to_string();
                return Err(match conn.execute(
                    "UPDATE subscription_template SET last_error = ?1, updated_time = ?2 WHERE id = ?3 AND updated_time = ?4",
                    params![redact_error_for_last_error(&err), now.max(generation + 1), id, generation],
                ) {
                    Ok(1) => err,
                    Ok(_) => format!("{err}（且记录刷新失败状态失败: 模板在刷新期间已被修改或删除）"),
                    Err(e) => format!("{err}（且记录刷新失败状态失败: 数据库错误: {e}）"),
                });
            }
            if let Err(e) = summarize_template(&kind, &content, &[]) {
                let err = format!("远程模板内容不合法，已保留原模板: {e}");
                return Err(match conn.execute(
                    "UPDATE subscription_template SET last_error = ?1, updated_time = ?2 WHERE id = ?3 AND updated_time = ?4",
                    params![redact_error_for_last_error(&err), now.max(generation + 1), id, generation],
                ) {
                    Ok(1) => err,
                    Ok(_) => format!("{err}（且记录刷新失败状态失败: 模板在刷新期间已被修改或删除）"),
                    Err(e) => format!("{err}（且记录刷新失败状态失败: 数据库错误: {e}）"),
                });
            }
            match conn.execute(
                "UPDATE subscription_template SET content = ?1, last_fetch = ?2, last_error = '', updated_time = ?3 WHERE id = ?4 AND updated_time = ?5",
                params![content, now, now.max(generation + 1), id, generation],
            ) {
                Ok(1) => {}
                Ok(_) => return Err("模板在刷新期间已被修改或删除，未写入刷新内容".to_string()),
                Err(e) => return Err(format!("更新模板失败: {e}")),
            }
            match conn.query_row(
                "SELECT id, name, kind, content, builder_config, source_url, last_fetch, last_error, created_time, updated_time FROM subscription_template WHERE id = ?1",
                params![id],
                template_row_to_json,
            ) {
                Ok(full) => Ok(full),
                Err(e) => Err(format!("模板已更新但读取失败: {e}")),
            }
        }
        Err(err) => {
            match conn.execute(
                "UPDATE subscription_template SET last_error = ?1, updated_time = ?2 WHERE id = ?3 AND updated_time = ?4",
                params![redact_error_for_last_error(&err), now.max(generation + 1), id, generation],
            ) {
                Ok(1) => Err(err),
                Ok(_) => Err(format!("{err}（且记录刷新失败状态失败: 模板在刷新期间已被修改或删除）")),
                Err(e) => Err(format!(
                    "{err}（且记录刷新失败状态失败: 数据库错误: {e}）"
                )),
            }
        }
    }
}

pub async fn template_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("模板 ID 不能为空，未删除");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误，模板未删除");
    };
    let used_by = template_used_by(&conn).get(&id).copied().unwrap_or(0);
    // Clear dangling template picks from subscriptions so a
    // later template reusing this id is not silently adopted.
    if let Ok(mut stmt) = conn.prepare("SELECT id, options FROM subscription") {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        }) {
            for (sub_id, opts) in rows.flatten() {
                if let Ok(mut v) = serde_json::from_str::<Value>(&opts) {
                    let mut changed = false;
                    if let Some(picked) = v
                        .get_mut("templates")
                        .and_then(|t| t.as_object_mut())
                    {
                        picked.retain(|_, tid| {
                            let keep = tid.as_i64() != Some(id);
                            if !keep {
                                changed = true;
                            }
                            keep
                        });
                    }
                    if changed {
                        let _ = conn.execute(
                            "UPDATE subscription SET options = ?1 WHERE id = ?2",
                            params![v.to_string(), sub_id],
                        );
                    }
                }
            }
        }
    }
    let delete_result = conn.execute("DELETE FROM subscription_template WHERE id = ?1", params![id]);
    match ensure_one_affected(delete_result, "模板不存在，未删除") {
        Ok(()) => ok(json!({ "id": id, "removed": true, "usedBy": used_by })),
        Err(e) => err_code(-2, e),
    }
}

const BUILTIN_ICON_LIBRARY_URL: &str =
    "https://raw.githubusercontent.com/Koolson/Qure/master/Other/QureColor-All.json";

fn builtin_icon_library() -> Value {
    json!({"name": "Qure 彩色图标", "url": BUILTIN_ICON_LIBRARY_URL, "builtin": true})
}

fn custom_icon_libraries(conn: &rusqlite::Connection) -> Vec<Value> {
    crate::db::get_config_value(conn, "sub_icon_libraries")
        .and_then(|raw| serde_json::from_str::<Vec<Value>>(&raw).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|l| l.get("url").and_then(|v| v.as_str()).is_some_and(|u| u.starts_with("https://")))
        .collect()
}

fn all_icon_libraries(conn: &rusqlite::Connection) -> Vec<Value> {
    let mut libs = vec![builtin_icon_library()];
    for l in custom_icon_libraries(conn) {
        if l["url"].as_str() != Some(BUILTIN_ICON_LIBRARY_URL) { libs.push(l); }
    }
    libs
}

fn validate_icon_library_url(url: &str, allow_local: bool) -> Result<String, String> {
    let url = url.trim().to_string();
    // https always; plain http only under the fetch_allow_local opt-in
    // (a LAN icon library), where the fetch helper still blocks metadata.
    let scheme_ok = url.starts_with("https://") || (allow_local && url.starts_with("http://"));
    if !scheme_ok || url.len() > 2048 || url.chars().any(|c| c.is_whitespace()) {
        return Err("图标库地址必须是 https URL".into());
    }
    Ok(url)
}

/// Parse QX / Loon / BoxJs icon subscription JSON:
/// {"name":..,"icons":[{"name":..,"url":..}]} or a bare array, or
/// {"icons": {"Name": "https://..."}} maps.
fn parse_icon_library(body: &str) -> Result<(String, Vec<Value>), String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("图标库 JSON 解析失败: {e}"))?;
    let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut icons: Vec<Value> = Vec::new();
    let mut push = |n: &str, u: &str, icons: &mut Vec<Value>| {
        if u.starts_with("https://") && icons.len() < 5000 {
            let label = if n.is_empty() {
                u.rsplit('/').next().unwrap_or(u).to_string()
            } else { n.to_string() };
            icons.push(json!({"name": label, "url": u}));
        }
    };
    match v.get("icons").unwrap_or(&v) {
        Value::Array(arr) => {
            for item in arr {
                match item {
                    Value::Object(_) => push(
                        item.get("name").and_then(|x| x.as_str()).unwrap_or(""),
                        item.get("url").and_then(|x| x.as_str()).unwrap_or(""),
                        &mut icons,
                    ),
                    Value::String(u) => push("", u, &mut icons),
                    _ => {}
                }
            }
        }
        Value::Object(map) => {
            for (n, u) in map {
                if let Some(u) = u.as_str() { push(n, u, &mut icons); }
            }
        }
        _ => {}
    }
    if icons.is_empty() {
        return Err("图标库里没有可用的 https 图标".into());
    }
    Ok((name, icons))
}

pub async fn icon_library_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else { return err_code(-2, "数据库错误"); };
    ok(json!({
        "libraries": all_icon_libraries(&conn),
        "defaults": {
            "__main": qure_icon("Proxy"),
            "__final": qure_icon("Final"),
            "__auto": qure_icon("Auto"),
        },
    }))
}

pub async fn icon_library_icons(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let url = match validate_icon_library_url(&str_field(&req, &["url"]), fetch_allow_local(&state)) {
        Ok(u) => u,
        Err(e) => return err_msg(e),
    };
    match fetch_https_bytes(&url, None, 4 * 1024 * 1024, fetch_allow_local(&state), true).await {
        Ok((bytes, _)) => {
            let body = String::from_utf8_lossy(&bytes);
            match parse_icon_library(&body) {
                Ok((name, icons)) => ok(json!({"name": name, "icons": icons})),
                Err(e) => err_msg(e),
            }
        }
        Err(e) => err_msg(format!("图标库下载失败: {e}")),
    }
}

pub async fn icon_library_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let url = match validate_icon_library_url(&str_field(&req, &["url"]), fetch_allow_local(&state)) {
        Ok(u) => u,
        Err(e) => return err_msg(e),
    };
    // Verify it really is an icon library before persisting.
    let name = match fetch_https_bytes(&url, None, 4 * 1024 * 1024, fetch_allow_local(&state), true).await {
        Ok((bytes, _)) => match parse_icon_library(&String::from_utf8_lossy(&bytes)) {
            Ok((name, _)) => if name.is_empty() { "自定义图标库".to_string() } else { name },
            Err(e) => return err_msg(e),
        },
        Err(e) => return err_msg(format!("图标库下载失败: {e}")),
    };
    let Ok(conn) = state.db.get() else { return err_code(-2, "数据库错误"); };
    let mut libs = custom_icon_libraries(&conn);
    libs.retain(|l| l["url"].as_str() != Some(url.as_str()));
    libs.push(json!({"name": name, "url": url}));
    if crate::db::set_config_value(&conn, "sub_icon_libraries", &json!(libs).to_string()).is_err() {
        return err_code(-2, "数据库错误");
    }
    ok(json!(all_icon_libraries(&conn)))
}

pub async fn icon_library_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let url = str_field(&req, &["url"]);
    if url == BUILTIN_ICON_LIBRARY_URL {
        return err_msg("内置图标库不能删除");
    }
    let Ok(conn) = state.db.get() else { return err_code(-2, "数据库错误"); };
    let mut libs = custom_icon_libraries(&conn);
    let before = libs.len();
    libs.retain(|l| l["url"].as_str() != Some(url.as_str()));
    if libs.len() == before {
        return err_msg("图标库不存在，未删除");
    }
    if crate::db::set_config_value(&conn, "sub_icon_libraries", &json!(libs).to_string()).is_err() {
        return err_code(-2, "数据库错误，图标库未删除");
    }
    ok(json!(all_icon_libraries(&conn)))
}

fn join_id_vec(val: Option<&Value>) -> String {
    let mut seen = HashSet::new();
    let mut ids: Vec<String> = Vec::new();
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        for id in arr.iter().filter_map(|x| x.as_i64()).filter(|id| *id > 0) {
            if seen.insert(id) {
                ids.push(id.to_string());
                if ids.len() >= MAX_ID_LIST { break; }
            }
        }
    }
    ids.join(",")
}

fn load_subscription_item(conn: &rusqlite::Connection, sub_id: i64) -> Option<Value> {
    load_subscription_item_cached(conn, sub_id, &mut HashMap::new(), None)
}

fn load_subscription_item_cached(
    conn: &rusqlite::Connection,
    sub_id: i64,
    count_cache_in: &mut HashMap<String, usize>,
    pull_counts: Option<&HashMap<i64, i64>>,
) -> Option<Value> {
    let count_cache = std::cell::RefCell::new(std::mem::take(count_cache_in));
    let row = conn
        .query_row(
            "SELECT s.id, s.name, s.kind, s.token, s.uuid, s.password, s.source_all, s.inbound_ids, s.source_ids, s.group_ids, s.options, s.expire_time, s.enabled, s.upload_bytes, s.download_bytes, s.traffic_limit, s.reset_day, s.traffic_since, s.max_online_ips, s.ip_action, s.ip_suspend_minutes, s.ip_suspended_until, s.max_pull_ips, s.remark, s.pinned, s.group_name, s.tags, s.user_id, COALESCE(u.user, ''), s.inx, s.created_time
             FROM subscription s LEFT JOIN \"user\" u ON u.id = s.user_id WHERE s.id = ?1",
            params![sub_id],
            |r| {
                let id: i64 = r.get(0)?;
                let raw_token: String = r.get(3)?;
                let raw_uuid: String = r.get(4)?;
                let raw_password: String = r.get(5)?;
                let token = subscription_crypto::decrypt_for_display(CredentialKind::Token, &raw_token);
                let uuid = subscription_crypto::decrypt_for_display(CredentialKind::Uuid, &raw_uuid);
                let password =
                    subscription_crypto::decrypt_for_display(CredentialKind::Password, &raw_password);
                let source_all = r.get::<_, i32>(6)? != 0;
                let ib_csv: String = r.get(7)?;
                let src_csv: String = r.get(8)?;
                let gid_csv: String = r.get(9)?;
                let opts: String = r.get(10)?;
                let expire_time: i64 = r.get(11)?;
                let enabled = r.get::<_, i32>(12)? != 0;
                let upload_bytes: i64 = r.get(13)?;
                let download_bytes: i64 = r.get(14)?;
                let traffic_limit: i64 = r.get(15)?;
                let tags_raw: String = r.get(26)?;
                let user_id: i64 = r.get(27)?;
                let user_name: String = r.get(28)?;
                let now = Utc::now().timestamp_millis();
                let over_quota = traffic_limit > 0 && (upload_bytes.saturating_add(download_bytes)) >= traffic_limit;
                let not_expired = expire_time == 0 || expire_time > now;
                let active = enabled && !over_quota && not_expired;
                let cache_key =
                    format!("{gid_csv}|{source_all}|{ib_csv}|{src_csv}|{opts}");
                let node_count = {
                    let mut cache = count_cache.borrow_mut();
                    *cache.entry(cache_key).or_insert_with(|| {
                        collect_subscription_nodes(
                            conn,
                            &gid_csv,
                            source_all,
                            &ib_csv,
                            &src_csv,
                            &opts,
                        )
                        .len()
                    })
                };
                let pull_ip_count_24h: i64 = match pull_counts {
                    Some(counts) => counts.get(&id).copied().unwrap_or(0),
                    None => {
                        let since_24h = now - 86_400_000;
                        conn.query_row(
                            "SELECT COUNT(DISTINCT ip) FROM subscription_pull_log WHERE subscription_id = ?1 AND created_time >= ?2 AND blocked = 0",
                            params![id, since_24h],
                            |cr| cr.get(0),
                        )
                        .unwrap_or(0)
                    }
                };
                Ok(json!({
                    "id": id,
                    "name": r.get::<_, String>(1)?,
                    "kind": r.get::<_, String>(2)?,
                    "token": token,
                    "path": format!("/api/v1/open_api/sub/{token}"),
                    "uuid": uuid,
                    "password": password,
                    "sourceAll": source_all,
                    "inboundIds": parse_id_list(&ib_csv),
                    "sourceIds": parse_id_list(&src_csv),
                    "groupIds": parse_id_list(&gid_csv),
                    "sharedIds": [],
                    "options": serde_json::from_str::<Value>(&opts).unwrap_or_else(|_| json!({})),
                    "expireTime": expire_time,
                    "enabled": enabled,
                    "active": active,
                    "overQuota": over_quota,
                    "nodeCount": node_count,
                    "uploadBytes": upload_bytes,
                    "downloadBytes": download_bytes,
                    "trafficLimit": traffic_limit,
                    "resetDay": r.get::<_, i32>(16)?,
                    "trafficSince": r.get::<_, i64>(17)?,
                    "maxOnlineIps": r.get::<_, i32>(18)?,
                    "ipAction": r.get::<_, String>(19)?,
                    "ipSuspendMinutes": r.get::<_, i32>(20)?,
                    "ipSuspendedUntil": r.get::<_, i64>(21)?,
                    "maxPullIps": r.get::<_, i32>(22)?,
                    "onlineIpCount": 0,
                    "pullIpCount24h": pull_ip_count_24h,
                    "remark": r.get::<_, String>(23)?,
                    "pinned": r.get::<_, i32>(24)? != 0,
                    "group": r.get::<_, String>(25)?,
                    "tags": parse_tags_vec(&tags_raw),
                    "userId": user_id,
                    "userName": user_name,
                    "inx": r.get::<_, i64>(29)?,
                    "createdTime": r.get::<_, i64>(30)?,
                }))
            },
        )
        .optional()
        .ok()
        .flatten();
    *count_cache_in = count_cache.into_inner();
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::share::ShareNode;

    #[test]
    fn remote_source_url_literal_rejects_private_targets_before_save() {
        assert!(validate_remote_source_url_literal("https://example.com/sub", false).is_ok());
        for bad in [
            "http://127.0.0.1/sub",
            "http://10.0.0.5/sub",
            "http://192.168.1.2:8080/sub",
            "http://[::1]/sub",
            "http://169.254.169.254/latest/meta-data",
            "http://metadata.google.internal/x",
            "http://localhost/sub",
            "http://foo.local/sub",
            "http://user:pass@example.com/sub",
            "ftp://example.com/sub",
        ] {
            assert!(
                validate_remote_source_url_literal(bad, false).is_err(),
                "accepted {bad}"
            );
        }
        // Admin fetch_allow_local allows explicit local addresses, but
        // cloud metadata names remain forbidden.
        assert!(validate_remote_source_url_literal("http://127.0.0.1:8080/sub", true).is_ok());
        assert!(validate_remote_source_url_literal("http://localhost:8080/sub", true).is_ok());
        assert!(validate_remote_source_url_literal("http://metadata.google.internal/x", true).is_err());
    }

    fn node(name: &str, server: &str, port: u16, uuid: &str) -> ShareNode {
        ShareNode {
            id: 0,
            name: name.into(),
            protocol: "vless".into(),
            server: server.into(),
            port,
            settings: json!({ "uuid": uuid }),
            transport: json!({}),
            security: json!({}),
            extra: json!({}),
            region: String::new(),
            tags: String::new(),
            remark: String::new(),
        }
    }

    #[test]
    fn remote_nodes_deduped_and_field_capped() {
        let long_name = "x".repeat(300);
        let (kept, counts) = sanitize_remote_nodes(vec![
            node("a", "1.2.3.4", 443, "u1"),
            node("a-copy", "1.2.3.4", 443, "u1"),
            node(&long_name, "5.6.7.8", 443, "u2"),
            node("bad-server", &"y".repeat(300), 443, "u3"),
            node("empty", "", 443, "u4"),
        ]);
        assert_eq!(kept.len(), 2);
        assert_eq!(
            counts,
            SanitizeCounts { over_cap: 0, duplicate: 1, invalid: 2 }
        );
        // No over-cap drop: the note must not mention the cap.
        let note = counts.note(5, kept.len(), true, "单源上限").unwrap();
        assert_eq!(note, "解析成功 5 个，入库 2 个，去重 1 个，无效 2 个");
        assert!(!note.contains("上限"), "{note}");
        assert_eq!(
            counts.note(5, kept.len(), false, "单源上限").unwrap(),
            "解析成功 5 个，可用 2 个，去重 1 个，无效 2 个"
        );
        assert_eq!(kept[1].name.chars().count(), 256);
    }

    #[test]
    fn import_warnings_summary_and_error_redaction_are_sanitized() {
        // Raw warnings embed whole share lines with credentials;
        // the stored last_error form is counts only.
        let warnings = vec![
            "line skipped (unrecognized): vless://secret-uuid@host.example.com:443#node".to_string(),
            "share link skipped (unsupported): ssh://user:secret-pass@host.example.com".to_string(),
            "node-a: ss line without host/port skipped".to_string(),
            "node-b: empty node line skipped".to_string(),
            "node-c: bogus reason with secret-token, node skipped".to_string(),
        ];
        let summary = summarize_import_warnings(&warnings, &["[degraded] x: node imported but will be skipped in subscriptions ×3".to_string()]);
        assert!(summary.contains("导入跳过 5 个"), "{summary}");
        assert!(summary.contains("无法识别 1"), "{summary}");
        assert!(summary.contains("不支持的协议/格式 1"), "{summary}");
        assert!(summary.contains("缺少主机/端口 1"), "{summary}");
        for secret in ["secret-uuid", "secret-pass", "secret-token", "host.example.com", "vless://"] {
            assert!(!summary.contains(secret), "{summary}");
        }
        assert_eq!(summarize_import_warnings(&[], &[]), "");
        assert!(summary.contains("降级提示 3 个"), "{summary}");

        // Fetch errors can embed the token-bearing source URL.
        let redacted = redact_error_for_last_error(
            "拉取请求失败: error sending request for url (https://example.com/sub?token=secret-token)",
        );
        assert!(!redacted.contains("secret-token"), "{redacted}");
        assert!(!redacted.contains("example.com"), "{redacted}");
        assert!(redacted.contains("[已脱敏]"), "{redacted}");
        let redacted2 = redact_error_for_last_error("failed token=secret-value user:pass@host");
        assert!(!redacted2.contains("secret-value") && !redacted2.contains("pass@"), "{redacted2}");
    }

    #[test]
    fn import_warnings_categories_are_structured_not_substring() {
        // A node name containing category words must not move the
        // warning into that bucket: classification anchors on the
        // importer's reason shape at the end of the line.
        let skipped = vec![
            "[skipped] unsupported empty node: bogus reason, node skipped".to_string(),
            "[skipped] line skipped (unrecognized) ×3".to_string(),
            "[skipped] node-a: vless line without host/port skipped".to_string(),
            "[skipped] node-b: empty node line skipped".to_string(),
            "[skipped] share link skipped (unsupported): ssh://u:p@h".to_string(),
            // Tag wins over the list it was handed in.
            "[degraded] node-c: imported but degraded ×2".to_string(),
            // Trailing ×1 is literal text (collapse only adds ×N>1).
            "[skipped] node-d ×1: mystery, node skipped".to_string(),
        ];
        let degraded = vec![
            "[skipped] line skipped (unrecognized)".to_string(),
        ];
        let summary = summarize_import_warnings(&skipped, &degraded);
        // skipped: 1 other + 3 unrecognized + 1 no-host + 1 empty
        // + 1 unsupported + 1 other + 1 unrecognized (tag) = 9.
        assert!(summary.contains("导入跳过 9 个"), "{summary}");
        assert!(summary.contains("无法识别 4"), "{summary}");
        assert!(summary.contains("不支持的协议/格式 1"), "{summary}");
        assert!(summary.contains("缺少主机/端口 1"), "{summary}");
        assert!(summary.contains("空节点 1"), "{summary}");
        assert!(summary.contains("其他无效 2"), "{summary}");
        assert!(summary.contains("降级提示 2 个"), "{summary}");
    }

    #[test]
    fn stored_last_error_scrub_rewrites_legacy_secrets_only() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE remote_source (id INTEGER PRIMARY KEY, last_error TEXT NOT NULL DEFAULT '');
             CREATE TABLE subscription_template (id INTEGER PRIMARY KEY, last_error TEXT NOT NULL DEFAULT '');
             INSERT INTO remote_source VALUES
                (1, '拉取失败 https://example.com/sub?token=secret-token'),
                (2, '导入跳过 3 个（无法识别 3）'),
                (3, 'failed user:secret-pass@host.example.com');
             INSERT INTO subscription_template VALUES
                (1, 'GET https://example.com/t?password=hunter2 failed'),
                (2, '');",
        )
        .unwrap();
        assert_eq!(scrub_stored_last_errors(&conn).unwrap(), 3);
        let get = |table: &str, id: i64| -> String {
            conn.query_row(
                &format!("SELECT last_error FROM {table} WHERE id = ?1"),
                params![id],
                |r| r.get(0),
            )
            .unwrap()
        };
        for (table, id) in [("remote_source", 1), ("remote_source", 3), ("subscription_template", 1)] {
            let v = get(table, id);
            assert!(v.contains("[已脱敏]"), "{v}");
            for secret in ["secret-token", "secret-pass", "hunter2", "example.com"] {
                assert!(!v.contains(secret), "{v}");
            }
        }
        // Clean summaries are byte-identical, and a second pass
        // rewrites nothing.
        assert_eq!(get("remote_source", 2), "导入跳过 3 个（无法识别 3）");
        assert_eq!(scrub_stored_last_errors(&conn).unwrap(), 0);
        // Read-side redaction covers rows the migration has not
        // reached yet.
        assert!(!scrub_last_error_value("x token=abc").contains("abc"));
        assert_eq!(scrub_last_error_value("导入跳过 1 个"), "导入跳过 1 个");
    }

    #[test]
    fn remote_source_delete_propagates_and_node_order_reports_missing() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE remote_source (id INTEGER PRIMARY KEY);
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL DEFAULT 0,
                external INTEGER NOT NULL DEFAULT 0,
                imported_name TEXT NOT NULL DEFAULT '');
             INSERT INTO remote_source VALUES (1), (2);
             INSERT INTO node_inbound VALUES
                (10, 1, 0, 'node-a'), (11, 1, 0, 'node-b'), (12, 2, 0, 'other');",
        )
        .unwrap();
        // nodeOrder: resolvable names come back, the foreign id is
        // reported instead of silently dropped.
        let (names, error) = resolve_node_order_names(&conn, &[11, 12, 10], 1);
        assert_eq!(names, vec!["node-b".to_string(), "node-a".to_string()]);
        assert!(error.unwrap().contains("1 个节点不存在"));
        let (names, error) = resolve_node_order_names(&conn, &[10], 1);
        assert_eq!(names.len(), 1);
        assert!(error.is_none());

        // Keep-nodes delete detaches rows; plain delete removes them.
        delete_remote_source(&mut conn, 1, true).unwrap();
        let kept: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM node_inbound WHERE source_id = 0 AND external = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kept, 2);
        delete_remote_source(&mut conn, 2, false).unwrap();
        let left: i64 = conn
            .query_row("SELECT COUNT(*) FROM node_inbound WHERE source_id = 2", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
        // Nonexistent source is an error, not a silent success.
        assert!(delete_remote_source(&mut conn, 99, false).is_err());
        // DB failure propagates (missing table).
        let mut bare = rusqlite::Connection::open_in_memory().unwrap();
        assert!(delete_remote_source(&mut bare, 1, false).is_err());
    }

    #[test]
    fn remote_nodes_truncated_at_cap() {
        let nodes: Vec<ShareNode> = (0..(MAX_REMOTE_SOURCE_NODES + 5))
            .map(|i| node(&format!("n{i}"), "1.2.3.4", 443, &format!("u{i}")))
            .collect();
        let (kept, counts) = sanitize_remote_nodes(nodes);
        assert_eq!(kept.len(), MAX_REMOTE_SOURCE_NODES);
        assert_eq!(counts.over_cap, 5);
        assert_eq!(counts.total(), 5);
        let note = counts
            .note(MAX_REMOTE_SOURCE_NODES + 5, kept.len(), true, "单源上限")
            .unwrap();
        assert!(note.contains("超上限 5 个（单源上限 3000）"), "{note}");
    }
    #[test]
    fn import_warnings_qx_and_wireguard_buckets() {
        let skipped = vec![
            "[skipped] shadowsocks line skipped: Quantumult X format is not imported".to_string(),
            "[skipped] WG: WireGuard peer without endpoint skipped ×2".to_string(),
            "[skipped] WG: WireGuard section wg1 not found, node skipped".to_string(),
            "[skipped] WG: wireguard line without section-name or peers skipped".to_string(),
            // A name containing bucket words does not move it.
            "[skipped] Quantumult X WireGuard: bogus reason, node skipped".to_string(),
        ];
        let summary = summarize_import_warnings(&skipped, &[]);
        assert!(summary.contains("导入跳过 6 个"), "{summary}");
        assert!(summary.contains("Quantumult X 格式 1"), "{summary}");
        assert!(summary.contains("WireGuard 无可用 peer 4"), "{summary}");
        assert!(summary.contains("其他无效 1"), "{summary}");
    }

    #[test]
    #[test]
    fn p2_redaction_and_outcome_split_are_honest() {
        // Bare key/value, bearer, query-string and userinfo forms
        // must not survive into last_error.
        for dirty in [
            "fetch failed token abc123secret",
            "fetch failed password: hunter2secret",
            "Authorization: Bearer abc123secret",
            "GET /sub?x=1&token=abc123secret failed",
            "dial user:hunter2secret@host.example failed",
            "psk=abc123secret uuid=11111111-2222-3333-4444-555555555555",
        ] {
            let clean = redact_error_for_last_error(dirty);
            assert!(!clean.contains("abc123secret"), "{dirty} -> {clean}");
            assert!(!clean.contains("hunter2secret"), "{dirty} -> {clean}");
            assert!(!clean.contains("11111111-2222"), "{dirty} -> {clean}");
            assert!(last_error_needs_scrub(dirty), "{dirty}");
        }
        // Clean summaries stay untouched and unflagged.
        let summary = "导入跳过 2 个（无法识别 2）；降级提示 1 个（节点已导入）";
        assert!(!last_error_needs_scrub(summary));
        assert_eq!(redact_error_for_last_error(summary), summary);
        // errors = skipped only, warnings = degraded only.
        let outcome = RemoteSyncOutcome {
            added: 1,
            skipped: vec!["[skipped] bad".into()],
            degraded: vec!["[degraded] note".into()],
            stock_updated: true,
            sync_error: Some("sync failed".into()),
            ..Default::default()
        };
        let json = outcome.to_json(&[]);
        assert_eq!(json["errors"], json!(["[skipped] bad"]));
        assert_eq!(json["warnings"], json!(["[degraded] note"]));
        // Structured: kernel delivery after stock replacement.
        assert_eq!(json["syncError"]["stage"], "kernel_sync");
        assert_eq!(json["syncError"]["stockUpdated"], true);
        assert_eq!(json["syncError"]["message"], "sync failed");
    }

    #[test]
    fn import_warnings_bounded_with_exact_total() {
        // 150 distinct warnings, one collapsed ×5, one overlong:
        // the returned list is capped in entries and per-entry
        // length, yet still represents the exact total.
        let mut warnings: Vec<String> = (0..150)
            .map(|i| format!("[skipped] line {i} skipped"))
            .collect();
        warnings[0] = "[skipped] dup skipped ×5".into();
        warnings[1] = format!("[skipped] {} ×7", "x".repeat(2000));
        let total = import_warning_total(&warnings);
        assert_eq!(total, 150 - 2 + 5 + 7);
        let bounded = bound_import_warnings(&warnings);
        assert_eq!(bounded.len(), MAX_IMPORT_WARNING_ENTRIES);
        assert!(bounded
            .iter()
            .all(|w| w.chars().count() <= MAX_IMPORT_WARNING_CHARS));
        assert_eq!(import_warning_total(&bounded), total);
        assert!(bounded[1].ends_with(" ×7"), "{}", bounded[1]);
        assert!(bounded.last().unwrap().contains("已省略"));
        // Small lists pass through (truncated only).
        let small = bound_import_warnings(&["[degraded] ok".to_string()]);
        assert_eq!(small, vec!["[degraded] ok".to_string()]);
        // Overlong stored last_error is scrubbed/truncated.
        let long = "x".repeat(2000);
        assert!(last_error_needs_scrub(&long));
        assert!(scrub_last_error_value(&long).chars().count() <= 301);
        // Outcome JSON: counts expand ×N, lists bounded.
        let outcome = RemoteSyncOutcome {
            skipped: vec!["[skipped] bad ×4".into()],
            degraded: vec!["[degraded] note ×2".into()],
            ..Default::default()
        };
        let json = outcome.to_json(&[]);
        assert_eq!(json["skippedCount"], 4);
        assert_eq!(json["degradedCount"], 2);
    }

    #[test]
    fn p2_import_warnings_mixed_bound_and_dropped_summary() {
        // Mixed skipped+degraded overflow: each tag gets its own
        // summary entry, so bucket counts derived from the
        // bounded list still match the pre-bound totals.
        let mut warnings: Vec<String> = (0..120)
            .map(|i| format!("[skipped] line {i} skipped"))
            .collect();
        warnings.extend((0..30).map(|i| format!("[degraded] note {i}")));
        let bounded = bound_import_warnings(&warnings);
        assert!(bounded.len() <= MAX_IMPORT_WARNING_ENTRIES, "{}", bounded.len());
        assert_eq!(import_warning_total(&bounded), 150);
        let summary = summarize_import_warnings(&bounded, &[]);
        assert!(summary.contains("导入跳过 120 个"), "{summary}");
        assert!(summary.contains("降级提示 30 个"), "{summary}");
        // last_error口径: the sanitize note carries its own
        // per-reason counts and the warning summary runs over
        // the raw skipped list, so the drops are counted once,
        // not again as 导入跳过/其他无效.
        let counts = SanitizeCounts { over_cap: 5, duplicate: 0, invalid: 0 };
        let note = counts.note(10, 5, true, "单源上限").unwrap();
        let raw_skipped = vec!["[skipped] line skipped (unrecognized): x".to_string()];
        let summary = format!(
            "{note}；{}",
            summarize_import_warnings(&raw_skipped, &[])
        );
        assert!(summary.contains("超上限 5 个"), "{summary}");
        assert!(summary.contains("导入跳过 1 个"), "{summary}");
        assert!(!summary.contains("其他无效"), "{summary}");
    }

    #[test]
    fn p2_last_error_redacts_basic_cookie_and_chinese_labels() {
        for dirty in [
            "Authorization: Basic dXNlcjpwYXNz",
            "Authorization:Basic dXNlcjpwYXNz failed",
            "\"realityPrivateKey\":\"privkeymaterial\"",
            "cookie: session=sessvalue",
            "密码：hunter2",
            "令牌 tokvalue 已失效",
            "gecko-password=geckopw",
        ] {
            let clean = redact_error_for_last_error(dirty);
            for secret in ["dXNlcjpwYXNz", "privkeymaterial", "sessvalue", "hunter2", "tokvalue", "geckopw"] {
                assert!(!clean.contains(secret), "{dirty} -> {clean}");
            }
            assert!(last_error_needs_scrub(dirty), "{dirty}");
            assert!(!last_error_needs_scrub(&clean), "{dirty} -> {clean}");
            assert_eq!(redact_error_for_last_error(&clean), clean, "{dirty}");
        }
    }

    #[test]
    fn remote_collapse_threshold_covers_19_to_1() {
        assert!(remote_collapse(19, 1));
        assert!(remote_collapse(10, 1));
        assert!(remote_collapse(20, 2));
        assert!(remote_collapse(100, 10));
        assert!(!remote_collapse(9, 1));
        assert!(remote_collapse(20, 3));
        assert!(!remote_collapse(20, 11));
        assert!(!remote_collapse(19, 19));
        assert!(!remote_collapse(0, 0));
    }

    fn old_row(id: i64, name: &str, host: &str, tags: &str, order: i64) -> OldRemoteRow {
        OldRemoteRow {
            id,
            name: name.into(),
            display_name: name.into(),
            remark: String::new(),
            host: host.into(),
            port: 443,
            protocol: "vless".into(),
            relay_only: 0,
            tags: tags.into(),
            enabled: 1,
            order,
            settings: json!({ "uuid": "old-uuid" }).to_string(),
            transport: "{}".into(),
            security: "{}".into(),
        }
    }

    #[test]
    fn preserved_matching_is_one_to_one_and_keeps_id() {
        // Two old rows share a name; each new same-name node
        // gets a distinct row's id/settings, exact endpoint first.
        let old: Vec<OldRemoteRow> = vec![
            old_row(10, "dup", "a.example.com", "tag-a", 5),
            old_row(11, "dup", "b.example.com", "tag-b", 6),
        ];
        let matched = match_preserved_nodes(
            &old,
            &[
                node("dup", "b.example.com", 443, "old-uuid"),
                node("dup", "c.example.com", 443, "u2"),
                node("dup", "d.example.com", 443, "u3"),
            ],
        );
        // Exact match wins id 11/tag-b even though id 10 is first,
        // and identical content is not "changed".
        assert_eq!(matched[0].as_ref().unwrap().id, 11);
        assert_eq!(matched[0].as_ref().unwrap().tags, "tag-b");
        assert!(!matched[0].as_ref().unwrap().changed);
        // Same name, rotated endpoint+credential: id follows,
        // counted as updated.
        assert_eq!(matched[1].as_ref().unwrap().id, 10);
        assert!(matched[1].as_ref().unwrap().changed);
        // Third same-name node gets nothing: no reuse.
        assert!(matched[2].is_none());
        // Counts derive from the matching: kept 2, added 1,
        // removed 0, updated 1 (not "every kept node").
        assert_eq!(remote_refresh_counts(2, &matched), (2, 1, 0, 1));
        // Renamed upstream (endpoint tuple match) is kept+updated,
        // not added+removed.
        let renamed = match_preserved_nodes(
            &old,
            &[node("renamed", "a.example.com", 443, "old-uuid")],
        );
        assert_eq!(renamed[0].as_ref().unwrap().id, 10);
        assert_eq!(remote_refresh_counts(2, &renamed), (1, 0, 1, 1));
    }

    #[test]
    fn refresh_replace_keeps_matched_id_and_never_reuses_removed_id() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, kernel_id INTEGER, node_id INTEGER,
                name TEXT, protocol TEXT, listen TEXT, port INTEGER,
                transport TEXT, security TEXT, settings TEXT, extra TEXT,
                share_host TEXT, enabled INTEGER, external INTEGER,
                relay_only INTEGER, tags TEXT, created_time INTEGER,
                updated_time INTEGER, source_id INTEGER,
                source_order INTEGER, imported_name TEXT, remark TEXT);
             INSERT INTO node_inbound (id, name, source_id, settings)
                VALUES (10, 'keep', 1, '{\"uuid\":\"old\"}'),
                       (99, 'gone', 1, '{}'),
                       (50, 'local', 0, '{}');",
        )
        .unwrap();
        let mut keep_row = old_row(10, "keep", "a.example.com", "", 0);
        keep_row.display_name = "运营改名".into();
        keep_row.remark = "备注".into();
        let old = vec![keep_row, old_row(99, "gone", "g.example.com", "", 1)];
        let fresh = vec![
            node("keep", "a.example.com", 443, "rotated-uuid"),
            node("brand-new", "n.example.com", 443, "u9"),
        ];
        let preserved = match_preserved_nodes(&old, &fresh);
        let indexed: Vec<_> = fresh.into_iter().zip(preserved).collect();
        {
            let tx = conn.transaction().unwrap();
            replace_remote_nodes(&tx, 1, &indexed, 99, 1000).unwrap();
            tx.commit().unwrap();
        }
        let rows: Vec<(i64, String, String)> = conn
            .prepare("SELECT id, name, settings FROM node_inbound WHERE source_id = 1 ORDER BY source_order")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        // Subscription/group/chain references to id 10 now reach
        // the rotated credential; the new node did not inherit
        // removed id 99 (nor local max+1 games): it is above all.
        assert_eq!(rows[0].0, 10);
        // Operator rename survives the refresh.
        assert_eq!(rows[0].1, "运营改名");
        assert!(rows[0].2.contains("rotated-uuid"), "{}", rows[0].2);
        assert!(rows[1].0 > 99, "new id {} reuses a removed id", rows[1].0);
        // Unrelated rows untouched.
        let local: i64 = conn
            .query_row("SELECT COUNT(*) FROM node_inbound WHERE id = 50", [], |r| r.get(0))
            .unwrap();
        assert_eq!(local, 1);
    }

    #[test]
    fn last_error_redaction_covers_attached_and_hyphenated_secrets() {
        for dirty in [
            "fetch failed token:abc123secret",
            "fetch failed api-key=abc123secret",
            "fetch failed x-api-key: abc123secret",
            "fetch failed client_secret=abc123secret",
            "fetch failed (Bearer abc123secret)",
            "GET /sub/abc123secret?x=1&token=def456secret failed",
            "dial 11111111-2222-3333-4444-555555555555 failed",
            "shadow-tls-password=abc123secret",
        ] {
            let clean = redact_error_for_last_error(dirty);
            assert!(!clean.contains("abc123secret"), "{dirty} -> {clean}");
            assert!(!clean.contains("def456secret"), "{dirty} -> {clean}");
            assert!(!clean.contains("11111111-2222"), "{dirty} -> {clean}");
            assert!(last_error_needs_scrub(dirty), "{dirty}");
            // Scrubbing is idempotent: a cleaned value is clean.
            assert!(!last_error_needs_scrub(&clean), "{dirty} -> {clean}");
        }
        // Clean summaries and ordinary words stay untouched.
        for clean in [
            "导入跳过 2 个（无法识别 2）；降级提示 1 个（节点已导入）",
            "远程源刷新可用节点骤降（原有 20 个，本次 2 个）",
        ] {
            assert!(!last_error_needs_scrub(clean), "{clean}");
            assert_eq!(redact_error_for_last_error(clean), clean);
        }
    }

    #[test]
    fn generation_claim_and_affected_checks() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE remote_source (id INTEGER PRIMARY KEY, updated_time INTEGER NOT NULL);
             INSERT INTO remote_source VALUES (1, 100);",
        )
        .unwrap();
        // Matching generation claims and bumps.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(claim_remote_generation(&tx, 1, Some(100), 90).unwrap(), 101);
            tx.commit().unwrap();
        }
        // Stale generation and deleted source both lose.
        {
            let tx = conn.transaction().unwrap();
            let err = claim_remote_generation(&tx, 1, Some(100), 200).unwrap_err();
            assert!(err.starts_with(GENERATION_LOST_PREFIX), "{err}");
        }
        {
            let tx = conn.transaction().unwrap();
            assert!(claim_remote_generation(&tx, 99, Some(100), 200).is_err());
            assert!(claim_remote_generation(&tx, 99, None, 200).is_err());
        }
        // Affected checks: 1 ok, 0 missing, error propagates.
        assert!(ensure_one_affected(Ok(1), "missing").is_ok());
        assert_eq!(
            ensure_one_affected(Ok(0), "missing").unwrap_err(),
            "missing"
        );
        assert!(ensure_one_affected(
            conn.execute("UPDATE nope SET x = 1", []),
            "missing"
        )
        .is_err());
    }

    #[test]
    fn file_source_refresh_is_refused_not_fetched() {
        // File sources may carry an empty (or stale) url; a
        // refresh must refuse explicitly, never fetch it.
        let err = remote_refresh_kind_guard("file").unwrap_err();
        assert!(err.contains("重新上传"), "{err}");
        assert!(err.contains("原有节点未改动"), "{err}");
        assert!(remote_refresh_kind_guard("url").is_ok());
        assert!(remote_refresh_kind_guard("").is_ok());
    }

    #[test]
    fn rejected_batch_degraded_is_not_labelled_imported() {
        // Zero/collapse-guard rejection: degraded nodes were
        // parsed but NOT applied, so the stored summary must
        // not claim 节点已导入 (frontend reads that exact
        // segment as a degraded-only success).
        let degraded = vec!["[degraded] a: unknown key x ignored on import ×2".to_string()];
        let applied = summarize_import_warnings_applied(&[], &degraded, true, false);
        assert_eq!(applied, "降级提示 2 个（节点已导入）");
        let rejected = summarize_import_warnings_applied(&[], &degraded, false, false);
        assert_eq!(rejected, "降级提示 2 个（本次未应用，节点未导入）");
        assert!(!rejected.contains("（节点已导入）"), "{rejected}");
        // Applied but sanitize dropped parsed nodes: a degraded
        // note may belong to a dropped node.
        let maybe = summarize_import_warnings_applied(&[], &degraded, true, true);
        assert!(maybe.contains("未必全部入库"), "{maybe}");
        assert!(!maybe.contains("（节点已导入）"), "{maybe}");
    }

    #[test]
    fn sync_error_merges_stages_without_masking() {
        // Save-stage order failure + kernel delivery failure:
        // both messages survive; stockUpdated only when every
        // error is post-replacement.
        let outcome = RemoteSyncOutcome {
            stock_updated: true,
            sync_error: Some("下发失败".into()),
            ..Default::default()
        };
        let json = outcome.to_json(&[RemoteSyncError {
            stage: "node_order",
            stock_updated: true,
            message: "节点顺序保存失败: x".into(),
        }]);
        assert_eq!(json["syncError"]["stage"], "multiple");
        assert_eq!(json["syncError"]["stockUpdated"], true);
        let msg = json["syncError"]["message"].as_str().unwrap();
        assert!(msg.contains("节点顺序保存失败"), "{msg}");
        assert!(msg.contains("下发失败"), "{msg}");
        // A pre-replacement failure in the mix: not updated.
        let json = outcome.to_json(&[RemoteSyncError {
            stage: "sync",
            stock_updated: false,
            message: "同步失败: x".into(),
        }]);
        assert_eq!(json["syncError"]["stockUpdated"], false);
        // No errors: null, not an empty object.
        let clean = RemoteSyncOutcome::default().to_json(&[]);
        assert!(clean["syncError"].is_null());
    }

    #[test]
    fn sync_outcome_json_partitions_warnings_by_tag() {
        // A warning in the wrong list must not make the count
        // fields disagree with the tag-based lists.
        let outcome = RemoteSyncOutcome {
            skipped: vec![
                "[skipped] bad".into(),
                "[degraded] note ×2".into(),
                "untagged skip".into(),
            ],
            degraded: vec!["[skipped] worse ×3".into(), "untagged note".into()],
            ..Default::default()
        };
        let json = outcome.to_json(&[]);
        assert_eq!(json["skippedCount"], 1 + 1 + 3);
        assert_eq!(json["degradedCount"], 2 + 1);
        let errors = json["errors"].as_array().unwrap();
        assert!(errors.iter().all(|e| !e.as_str().unwrap().starts_with("[degraded]")));
        let warnings = json["warnings"].as_array().unwrap();
        assert!(warnings.iter().all(|w| !w.as_str().unwrap().starts_with("[skipped]")));
    }

    #[test]
    fn degraded_mirrored_into_both_lists_counts_once() {
        let degraded = vec!["[degraded] note: key x ignored on import \u{d7}2".to_string()];
        let summary = summarize_import_warnings(&degraded, &degraded);
        assert!(summary.contains("\u{964d}\u{7ea7}\u{63d0}\u{793a} 2 \u{4e2a}"), "{summary}");
        let outcome = RemoteSyncOutcome {
            skipped: degraded.clone(),
            degraded,
            ..Default::default()
        };
        let json = outcome.to_json(&[]);
        assert_eq!(json["degradedCount"], 2);
        assert_eq!(json["skippedCount"], 0);
        assert_eq!(json["warnings"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn subscription_reset_rolls_back_rotation_and_row_together() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE subscription (
                id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL DEFAULT 0,
                token TEXT NOT NULL, uuid TEXT NOT NULL,
                password TEXT NOT NULL, updated_time INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, settings TEXT NOT NULL);
             INSERT INTO subscription VALUES (1, 7, 'old-token', 'old-uuid', 'old-pwd', 0);
             INSERT INTO node_inbound VALUES (1, 'old-secret');",
        )
        .unwrap();
        let read = |conn: &rusqlite::Connection| -> (String, String) {
            (
                conn.query_row("SELECT token FROM subscription WHERE id = 1", [], |r| r.get(0))
                    .unwrap(),
                conn.query_row("SELECT settings FROM node_inbound WHERE id = 1", [], |r| r.get(0))
                    .unwrap(),
            )
        };
        // Rotation writes, then fails: both writes roll back.
        let err = reset_subscription_credentials_with(
            &mut conn,
            None,
            1,
            Some(7),
            "new-token",
            100,
            "订阅不存在或无权限",
            |tx| {
                tx.execute("UPDATE node_inbound SET settings = 'rotated' WHERE id = 1", [])
                    .unwrap();
                Err("boom".to_string())
            },
        )
        .unwrap_err();
        assert!(err.contains("未重置"), "{err}");
        assert_eq!(read(&conn), ("old-token".into(), "old-secret".into()));
        // Foreign owner: rotation must not even run.
        let err = reset_subscription_credentials_with(
            &mut conn,
            None,
            1,
            Some(8),
            "new-token",
            100,
            "订阅不存在或无权限",
            |_| panic!("rotation ran for a foreign subscription"),
        )
        .unwrap_err();
        assert_eq!(err, "订阅不存在或无权限");
        assert_eq!(read(&conn), ("old-token".into(), "old-secret".into()));
        // Missing row (admin path): same, no rotation.
        assert!(reset_subscription_credentials_with(
            &mut conn,
            None,
            99,
            None,
            "new-token",
            100,
            "订阅不存在，未重置",
            |_| panic!("rotation ran for a missing subscription"),
        )
        .is_err());
        // Success: rotation and row commit together.
        reset_subscription_credentials_with(
            &mut conn,
            None,
            1,
            Some(7),
            "new-token",
            100,
            "订阅不存在或无权限",
            |tx| {
                tx.execute("UPDATE node_inbound SET settings = 'rotated' WHERE id = 1", [])
                    .unwrap();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(read(&conn), ("new-token".into(), "rotated".into()));
        let (uuid, pwd, updated): (String, String, i64) = conn
            .query_row(
                "SELECT uuid, password, updated_time FROM subscription WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_ne!(uuid, "old-uuid");
        assert_ne!(pwd, "old-pwd");
        assert_eq!(updated, 100);
    }


    #[test]
    fn subscription_render_generation_bumps_on_content_changes() {
        let (pool, _jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let conn = pool.get().unwrap();
        let gen = || -> i64 {
            conn.query_row(
                "SELECT version FROM cache_generation WHERE name = 'subscription_render'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        let g0 = gen();
        conn.execute(
            "INSERT INTO vite_config (name, value, time) VALUES ('__cache_test', 'a', 0)",
            [],
        )
        .unwrap();
        let g1 = gen();
        assert_eq!(g1, g0 + 1);
        conn.execute(
            "UPDATE vite_config SET value = 'b' WHERE name = '__cache_test'",
            [],
        )
        .unwrap();
        let g2 = gen();
        assert_eq!(g2, g1 + 1);
        conn.execute(
            "DELETE FROM vite_config WHERE name = '__cache_test'",
            [],
        )
        .unwrap();
        assert_eq!(gen(), g2 + 1);
        conn.execute(
            "INSERT INTO subscription (name, token, created_time, updated_time)
             VALUES ('__cache_sub', '__cache_tok', 0, 0)",
            [],
        )
        .unwrap();
        assert_eq!(gen(), g2 + 2);
    }

    #[test]
    fn residual_bound_warnings_total_consistent() {
        // 150 collapsed entries each representing 3: bound list
        // must represent the same total, and the overflow text
        // number must match its ×N suffix.
        let warnings: Vec<String> = (0..150)
            .map(|i| format!("[skipped] node{i}: bad ×3"))
            .collect();
        let bound = bound_import_warnings(&warnings);
        assert!(bound.len() <= MAX_IMPORT_WARNING_ENTRIES);
        assert_eq!(import_warning_total(&bound), 450);
        let summary = bound.last().unwrap();
        let (tag, body, n) = warning_parts(summary);
        assert_eq!(tag, Some("skipped"));
        assert!(body.contains(&format!("其余 {n} 条")), "{summary}");
    }

    #[test]
    fn residual_dedupe_canonical_identity() {
        let mk = |protocol: &str, settings: serde_json::Value| {
            crate::kernel::share::ShareNode {
                id: 0,
                name: "N".into(),
                protocol: protocol.into(),
                server: "Example.COM".into(),
                port: 443,
                settings,
                transport: serde_json::json!({"type": "quic"}),
                security: serde_json::json!({"type": "tls"}),
                extra: serde_json::json!({}),
                region: String::new(),
                tags: String::new(),
                remark: String::new(),
            }
        };
        // Alias protocol + key order + server case: one node.
        let (kept, counts) = sanitize_remote_nodes(vec![
            mk("hy2", serde_json::json!({"password": "pw", "obfs": "gecko"})),
            mk(
                "hysteria2",
                serde_json::json!({"obfs": "gecko", "password": "pw"}),
            ),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(counts.duplicate, 1);
        assert_eq!(counts.total(), 1);
    }

    #[test]
    fn residual_redactor_secret_aliases() {
        for raw in [
            "fetch failed obfsPass=sekrit1",
            "fetch failed gecko-pass: sekrit2",
            "fetch failed shadowTlsPwd=sekrit3",
        ] {
            let redacted = redact_error_for_last_error(raw);
            assert!(!redacted.contains("sekrit"), "{raw} -> {redacted}");
            assert!(last_error_needs_scrub(raw), "{raw}");
        }
        // Counts-only summary never carries warning substrings.
        let summary = summarize_import_warnings_applied(
            &["[skipped] trojan://pw@example.com:443 bad ×2".to_string()],
            &["[degraded] N: key ignored on import".to_string()],
            false,
            false,
        );
        assert!(!summary.contains("pw@example.com"), "{summary}");
        assert!(summary.contains("节点未导入"), "{summary}");
    }

}
