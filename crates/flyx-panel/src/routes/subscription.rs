use crate::kernel::share::parse_import_text;
use crate::kernel::render::{
    global_client_credential, reconcile_subscription_access, rotate_single_credential_inbound_ids,
    rotate_single_credential_inbounds, selector_inbound_ids, subscription_is_active,
    subscription_owner_active, sync_all_kernels,
};
use crate::kernel::subscription::{
    apply_template, apply_template_pipeline, builder_to_content, chain_role, collect_subscription_nodes,
    collect_subscription_nodes_ex, detect_client_format, node_meta_i64, node_meta_str,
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
    i64_field, i64_vec_field, ok, ok_empty, parse_tags_vec, str_field, traffic_range_since_sec,
    ApiResult,
};
use crate::middleware::AuthUser;
use crate::state::AppState;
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

fn spawn_access_sync(state: &AppState) {
    let st = state.clone();
    tokio::spawn(async move {
        reconcile_subscription_access(&st).await;
        sync_all_kernels(&st).await;
    });
}


/// M19: hard caps for one remote subscription source. Excess nodes are
/// truncated (not rejected wholesale, so a slightly-too-large legitimate
/// source keeps working) and the truncation is recorded in last_error.
pub(crate) const MAX_REMOTE_SOURCE_NODES: usize = 3000;
const MAX_NODE_NAME_CHARS: usize = 256;
const MAX_NODE_SERVER_CHARS: usize = 255;
const MAX_NODE_PROTOCOL_CHARS: usize = 32;
const MAX_NODE_JSON_BYTES: usize = 8192;

/// Dedupe + field caps for imported nodes. Returns (kept, dropped, truncated).
pub(crate) fn sanitize_remote_nodes(
    nodes: Vec<crate::kernel::share::ShareNode>,
) -> (Vec<crate::kernel::share::ShareNode>, usize, bool) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut kept = Vec::new();
    let mut dropped = 0usize;
    let mut truncated = false;
    for mut n in nodes {
        if kept.len() >= MAX_REMOTE_SOURCE_NODES {
            truncated = true;
            dropped += 1;
            continue;
        }
        if n.server.trim().is_empty()
            || n.server.chars().count() > MAX_NODE_SERVER_CHARS
            || n.protocol.chars().count() > MAX_NODE_PROTOCOL_CHARS
            || n.port == 0
            || n.settings.to_string().len() > MAX_NODE_JSON_BYTES
            || n.transport.to_string().len() > MAX_NODE_JSON_BYTES
            || n.security.to_string().len() > MAX_NODE_JSON_BYTES
        {
            dropped += 1;
            continue;
        }
        if n.name.chars().count() > MAX_NODE_NAME_CHARS {
            n.name = n.name.chars().take(MAX_NODE_NAME_CHARS).collect();
        }
        let cred = n
            .settings
            .get("uuid")
            .and_then(|v| v.as_str())
            .or_else(|| n.settings.get("password").and_then(|v| v.as_str()))
            .unwrap_or("");
        let key = format!(
            "{}|{}|{}|{}",
            n.protocol.to_ascii_lowercase(),
            n.server.to_ascii_lowercase(),
            n.port,
            cred
        );
        if !seen.insert(key) {
            dropped += 1;
            continue;
        }
        kept.push(n);
    }
    (kept, dropped, truncated)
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

pub async fn subscription_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    if name.is_empty() {
        return err_msg("订阅名称不能为空");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let group_ids = join_id_vec(req.get("groupIds"));
    let inbound_ids = join_id_vec(req.get("inboundIds"));
    let source_ids = join_id_vec(req.get("sourceIds"));
    let options = req
        .get("options")
        .map(|v| v.to_string())
        .unwrap_or_else(|| "{}".into());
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
                    "SELECT status, exp_time FROM \"user\" WHERE id = ?1",
                    params![uid],
                    |r| Ok((r.get::<_, i32>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()
                .ok()
                .flatten()
                .map(|(st, uexp)| subscription_owner_active(uid, true, st, uexp, now))
                .unwrap_or(false)
            };
            let was_active = subscription_is_active(en, exp, up, down, limit, susp, now) && owner_ok;
            (was_active, selector_inbound_ids(&conn, &g, all != 0, &ibs, &srcs, &opts))
        })
    } else {
        None
    };

    let saved_id = if id > 0 {
        let _ = conn.execute(
            "UPDATE subscription SET name = ?1, source_all = ?2, inbound_ids = ?3, source_ids = ?4, group_ids = ?5, options = ?6, expire_time = ?7, enabled = ?8, traffic_limit = ?9, reset_day = ?10, max_online_ips = ?11, ip_action = ?12, ip_suspend_minutes = ?13, max_pull_ips = ?14, remark = ?15, pinned = ?16, group_name = ?17, tags = ?18, user_id = ?19, updated_time = ?20 WHERE id = ?21",
            params![
                name,
                if bool_field(&req, &["sourceAll"], false) { 1 } else { 0 },
                inbound_ids,
                source_ids,
                group_ids,
                options,
                i64_field(&req, &["expireTime"], 0),
                if bool_field(&req, &["enabled"], true) { 1 } else { 0 },
                i64_field(&req, &["trafficLimit"], 0),
                i64_field(&req, &["resetDay"], 0),
                i64_field(&req, &["maxOnlineIps"], 0),
                str_field(&req, &["ipAction"]),
                i64_field(&req, &["ipSuspendMinutes"], 0),
                i64_field(&req, &["maxPullIps"], 0),
                str_field(&req, &["remark"]),
                if bool_field(&req, &["pinned"], false) { 1 } else { 0 },
                str_field(&req, &["group", "groupName"]),
                encode_tags_field(&req),
                i64_field(&req, &["userId"], 0),
                now,
                id,
            ],
        );
        if let Some((was_active, old_ids)) = &old_reach {
            if *was_active {
                let new_ids = selector_inbound_ids(
                    &conn,
                    &group_ids,
                    bool_field(&req, &["sourceAll"], false),
                    &inbound_ids,
                    &source_ids,
                    &options,
                );
                let removed: std::collections::HashSet<i64> =
                    old_ids.difference(&new_ids).copied().collect();
                rotate_single_credential_inbound_ids(&conn, &removed);
            }
        }
        id
    } else {
        let token = Uuid::new_v4().simple().to_string();
        let uuid = Uuid::new_v4().to_string();
        let password = Uuid::new_v4().simple().to_string();
        let _ = conn.execute(
            "INSERT INTO subscription (name, kind, token, uuid, password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, traffic_limit, reset_day, traffic_since, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, created_time, updated_time)
             VALUES (?1, 'share', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?14, ?14)",
            params![
                name,
                token,
                uuid,
                password,
                if bool_field(&req, &["sourceAll"], false) { 1 } else { 0 },
                inbound_ids,
                source_ids,
                group_ids,
                options,
                i64_field(&req, &["expireTime"], 0),
                if bool_field(&req, &["enabled"], true) { 1 } else { 0 },
                i64_field(&req, &["trafficLimit"], 0),
                i64_field(&req, &["resetDay"], 0),
                now,
                i64_field(&req, &["maxOnlineIps"], 0),
                str_field(&req, &["ipAction"]),
                i64_field(&req, &["ipSuspendMinutes"], 0),
                i64_field(&req, &["maxPullIps"], 0),
                str_field(&req, &["remark"]),
                if bool_field(&req, &["pinned"], false) { 1 } else { 0 },
                str_field(&req, &["group", "groupName"]),
                encode_tags_field(&req),
                i64_field(&req, &["userId"], 0),
            ],
        );
        conn.last_insert_rowid()
    };

    let item = load_subscription_item(&conn, saved_id)
        .unwrap_or_else(|| json!({ "id": saved_id, "name": name }));
    drop(conn);
    spawn_access_sync(&state);
    ok(item)
}

pub async fn subscription_delete(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if let Ok(mut conn) = state.db.get() {
        // Rotate shared credentials while the selector still exists;
        // after the row is gone reconcile cannot know what to revoke.
        rotate_single_credential_inbounds(&conn, id);
        if let Ok(tx) = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            let _ = tx.execute("DELETE FROM subscription_pull_log WHERE subscription_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM subscription_traffic WHERE subscription_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM subscription_counter WHERE subscription_id = ?1", params![id]);
            let _ = tx.execute("DELETE FROM subscription WHERE id = ?1", params![id]);
            let _ = tx.commit();
        }
    }
    if let (Some(Extension(u)), Ok(conn)) = (&auth, state.db.get()) {
        crate::db::record_audit(&conn, u.user_id, &u.username, "subscription.delete", "", &format!("id={id}"));
    }
    spawn_access_sync(&state);
    ok_empty()
}

pub async fn subscription_order(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    if let Ok(conn) = state.db.get() {
        for (idx, id) in ids.into_iter().enumerate() {
            let _ = conn.execute("UPDATE subscription SET inx = ?1 WHERE id = ?2", params![idx as i64, id]);
        }
    }
    ok_empty()
}

pub async fn subscription_batch(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let action = str_field(&req, &["action"]);
    let days = i64_field(&req, &["days"], 0);
    let group_val = str_field(&req, &["group"]);
    let mut updated = 0;
    if let Ok(conn) = state.db.get() {
        let now = Utc::now().timestamp_millis();
        for id in ids {
            match action.as_str() {
                "enable" => {
                    let _ = conn.execute("UPDATE subscription SET enabled = 1, updated_time = ?1 WHERE id = ?2", params![now, id]);
                }
                "disable" => {
                    let _ = conn.execute("UPDATE subscription SET enabled = 0, updated_time = ?1 WHERE id = ?2", params![now, id]);
                }
                "unsuspend" => {
                    let _ = conn.execute("UPDATE subscription SET ip_suspended_until = 0, updated_time = ?1 WHERE id = ?2", params![now, id]);
                }
                "reset-traffic" | "resetTraffic" => {
                    let _ = conn.execute("UPDATE subscription SET upload_bytes = 0, download_bytes = 0, traffic_since = ?1, updated_time = ?1 WHERE id = ?2", params![now, id]);
                }
                "extend-days" => {
                    let cur: i64 = conn
                        .query_row("SELECT expire_time FROM subscription WHERE id = ?1", params![id], |r| r.get(0))
                        .unwrap_or(0);
                    let base = if cur > now { cur } else { now };
                    let next_exp = base.saturating_add(days.saturating_mul(86_400_000));
                    let _ = conn.execute("UPDATE subscription SET expire_time = ?1, updated_time = ?2 WHERE id = ?3", params![next_exp, now, id]);
                }
                "set-group" => {
                    let _ = conn.execute("UPDATE subscription SET group_name = ?1, updated_time = ?2 WHERE id = ?3", params![group_val, now, id]);
                }
                "set-tags" => {
                    let enc = encode_tags_field(&req);
                    let _ = conn.execute("UPDATE subscription SET tags = ?1, updated_time = ?2 WHERE id = ?3", params![enc, now, id]);
                }
                "add-tag" => {
                    let existing: String = conn
                        .query_row("SELECT tags FROM subscription WHERE id = ?1", params![id], |r| r.get(0))
                        .unwrap_or_default();
                    let mut list = parse_tags_vec(&existing);
                    let to_add = parse_tags_vec(&encode_tags_field(&req));
                    for t in to_add {
                        if !list.contains(&t) {
                            list.push(t);
                        }
                    }
                    let enc = if list.is_empty() { String::new() } else { json!(list).to_string() };
                    let _ = conn.execute("UPDATE subscription SET tags = ?1, updated_time = ?2 WHERE id = ?3", params![enc, now, id]);
                }
                "remove-tag" => {
                    let existing: String = conn
                        .query_row("SELECT tags FROM subscription WHERE id = ?1", params![id], |r| r.get(0))
                        .unwrap_or_default();
                    let to_rm = parse_tags_vec(&encode_tags_field(&req));
                    let list: Vec<String> = parse_tags_vec(&existing)
                        .into_iter()
                        .filter(|t| !to_rm.contains(t))
                        .collect();
                    let enc = if list.is_empty() { String::new() } else { json!(list).to_string() };
                    let _ = conn.execute("UPDATE subscription SET tags = ?1, updated_time = ?2 WHERE id = ?3", params![enc, now, id]);
                }
                "pin" => {
                    let _ = conn.execute("UPDATE subscription SET pinned = 1, updated_time = ?1 WHERE id = ?2", params![now, id]);
                }
                "unpin" => {
                    let _ = conn.execute("UPDATE subscription SET pinned = 0, updated_time = ?1 WHERE id = ?2", params![now, id]);
                }
                _ => continue,
            }
            updated += 1;
        }
    }
    spawn_access_sync(&state);
    ok(json!({ "updated": updated }))
}

pub async fn subscription_reset(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let new_token = Uuid::new_v4().simple().to_string();
    if let Ok(conn) = state.db.get() {
        rotate_single_credential_inbounds(&conn, id);
        // Rotating uuid/password alongside the token is what revokes
        // previously distributed client configurations.
        let _ = conn.execute(
            "UPDATE subscription SET token = ?1, uuid = ?2, password = ?3 WHERE id = ?4",
            params![
                new_token,
                Uuid::new_v4().to_string(),
                Uuid::new_v4().simple().to_string(),
                id
            ],
        );
    }
    if let (Some(Extension(u)), Ok(conn)) = (&auth, state.db.get()) {
        crate::db::record_audit(&conn, u.user_id, &u.username, "subscription.reset", "", &format!("id={id}"));
    }
    spawn_access_sync(&state);
    ok(json!({ "id": id, "token": new_token }))
}

pub async fn subscription_reset_traffic(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let now = Utc::now().timestamp_millis();
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let _ = conn.execute(
        "UPDATE subscription SET upload_bytes = 0, download_bytes = 0, traffic_since = ?1 WHERE id = ?2",
        params![now, id],
    );
    match load_subscription_item(&conn, id) {
        Some(item) => ok(item),
        None => err_msg("订阅不存在"),
    }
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
    if nodes.iter().any(|n| chain_role(n) == "landing") && nodes.iter().any(|n| chain_role(n) == "relay") {
        warnings.push("链式代理在 Loon / Quantumult X / Stash / Base64 中无法表达，这些格式将下发普通节点".into());
    }
    ok(json!({
        "items": list, "total": total, "dropped": collected.dropped,
        "scriptError": collected.script_error,
        "inactiveRelays": inactive_relays,
        "warnings": warnings,
        "templates": templates,
    }))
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
    let clean_token = token.trim();
    if !state
        .check_rate_limit_ns("sub_ip", &client_ip, 60, 60)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }
    if clean_token.is_empty() || clean_token.len() > 128 {
        return (StatusCode::NOT_FOUND, "subscription not found").into_response();
    }

    let Ok(mut conn) = state.db.get() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response();
    };
    type OpenSubRow = (i64, String, String, i32, String, String, String, String, i64, i32, i64, i64, i64, i32, i64, String, i64, i32, i64, i32);
    let row: Option<OpenSubRow> = conn
        .query_row(
            "SELECT s.id, s.uuid, s.password, s.source_all, s.inbound_ids, s.source_ids, s.group_ids, s.options, s.expire_time, s.enabled, s.upload_bytes, s.download_bytes, s.traffic_limit, s.max_pull_ips, s.ip_suspended_until, s.name,
                    s.user_id, COALESCE(u.status, 0), COALESCE(u.exp_time, 0), (u.id IS NOT NULL)
             FROM subscription s LEFT JOIN \"user\" u ON u.id = s.user_id WHERE s.token = ?1",
            params![clean_token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?, r.get(17)?, r.get(18)?, r.get(19)?)),
        )
        .optional()
        .ok()
        .flatten();

    let Some((sub_id, sub_uuid, sub_password, src_all, ib_ids, src_ids, grp_ids, opts, exp_time, enabled, up, down, limit, max_pull_ips, ip_suspended_until, sub_name, owner_id, owner_status, owner_exp, owner_exists)) = row else {
        let global_tok = crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "global_sub_token").unwrap_or_default();
        if !global_tok.trim().is_empty()
            && flyx_common::crypto::constant_time_eq(
                global_tok.trim().as_bytes(),
                clean_token.as_bytes(),
            )
        {
            if !state
                .check_rate_limit_ns("sub_tok", "global", 120, 60)
                .await
            {
                return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
            }
            let explicit = if !q.format.is_empty() { &q.format } else { &q.target };
            let fmt = detect_client_format(ua, explicit);
            let nodes = collect_subscription_nodes(&conn, "", true, "", "", "");
            let global_cred = global_client_credential(&conn);
            let (body, content_type) = render_subscription_body(
                &nodes,
                fmt,
                Some(&global_cred.uuid),
                Some(&global_cred.password),
                Some("global"),
            );
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
            return (StatusCode::OK, resp_headers, body).into_response();
        }
        return (StatusCode::NOT_FOUND, "subscription not found").into_response();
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
    let reason = if !subscription_owner_active(owner_id, owner_exists != 0, owner_status, owner_exp, now) {
        "订阅所属用户已停用或到期"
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

    let explicit = if !q.format.is_empty() { &q.format } else { &q.target };
    let fmt = detect_client_format(ua, explicit);

    let Ok(tx) = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response();
    };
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
            return (StatusCode::TOO_MANY_REQUESTS, "pull IP limit reached").into_response();
        }
    }

    if !has_recent_pull(0) {
        let _ = tx.execute(
            "INSERT INTO subscription_pull_log (subscription_id, ip, user_agent, format, blocked, created_time) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![sub_id, client_ip, ua_short, fmt, now],
        );
    }
    if tx.commit().is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response();
    }

    let nodes = collect_subscription_nodes(&conn, &grp_ids, src_all != 0, &ib_ids, &src_ids, &opts);
    // Per-subscription credentials: disabling/expiring/resetting this
    // subscription removes exactly these from kernel client lists.
    let username = format!("sub-{sub_id}");
    let (body, content_type) = render_with_template(
        &conn, &opts, ua, explicit, fmt, &nodes,
        Some(&sub_uuid), Some(&sub_password), Some(&username), Some(&info),
    );

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
    let userinfo = format!(
        "upload={up}; download={down}; total={limit}; expire={}",
        if exp_time > 0 { exp_time / 1000 } else { 0 }
    );
    if let Ok(hv) = userinfo.parse() {
        resp_headers.insert("Subscription-Userinfo", hv);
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
    let rows: Vec<(i64, String, i32, String, String, String, i32, i64, i64, i64, i64, i64, i64, i32, i64, i32)> =
        conn.prepare(
            "SELECT s.id, s.group_ids, s.source_all, s.inbound_ids, s.source_ids, s.options,
                    s.enabled, s.expire_time, s.upload_bytes, s.download_bytes, s.traffic_limit,
                    s.ip_suspended_until, s.user_id, COALESCE(u.status, 0),
                    COALESCE(u.exp_time, 0), (u.id IS NOT NULL)
             FROM subscription s LEFT JOIN \"user\" u ON u.id = s.user_id",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                    r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?,
                    r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    rows.into_iter()
        .filter(|(_, gids, ..)| parse_id_list(gids).contains(&group_id))
        .filter(|(_, _, _, _, _, _, en, exp, up, down, limit, susp, uid, ust, uexp, uexists)| {
            subscription_is_active(*en, *exp, *up, *down, *limit, *susp, now)
                && subscription_owner_active(*uid, *uexists != 0, *ust, *uexp, now)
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
) {
    let after_map: std::collections::HashMap<i64, &std::collections::HashSet<i64>> =
        after.iter().map(|(id, set)| (*id, set)).collect();
    let mut removed = std::collections::HashSet::new();
    for (sid, old_ids) in before {
        match after_map.get(sid) {
            Some(new_ids) => removed.extend(old_ids.difference(new_ids).copied()),
            None => removed.extend(old_ids.iter().copied()),
        }
    }
    rotate_single_credential_inbound_ids(conn, &removed);
}

pub async fn node_group_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    if name.is_empty() {
        return err_msg("节点组名称不能为空");
    }
    let Ok(conn) = state.db.get() else {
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

    let before = if id > 0 { group_reach_snapshot(&conn, id) } else { Vec::new() };
    let saved_id = if id > 0 {
        let _ = conn.execute(
            "UPDATE node_group SET name = ?1, source_all = ?2, inbound_ids = ?3, source_ids = ?4, options = ?5, updated_time = ?6 WHERE id = ?7",
            params![name, src_all, ibs, srcs, opts, now, id],
        );
        let after = group_reach_snapshot(&conn, id);
        rotate_group_removed(&conn, &before, &after);
        id
    } else {
        let _ = conn.execute(
            "INSERT INTO node_group (name, source_all, inbound_ids, source_ids, options, created_time, updated_time) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![name, src_all, ibs, srcs, opts, now],
        );
        conn.last_insert_rowid()
    };
    drop(conn);
    spawn_access_sync(&state);
    ok(json!({ "id": saved_id, "name": name }))
}

pub async fn node_group_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if let Ok(conn) = state.db.get() {
        let before = group_reach_snapshot(&conn, id);
        let _ = conn.execute("DELETE FROM node_group WHERE id = ?1", params![id]);
        let after = group_reach_snapshot(&conn, id);
        rotate_group_removed(&conn, &before, &after);
    }
    spawn_access_sync(&state);
    ok_empty()
}

pub async fn node_group_order(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    if let Ok(conn) = state.db.get() {
        for (idx, id) in ids.into_iter().enumerate() {
            let _ = conn.execute("UPDATE node_group SET inx = ?1 WHERE id = ?2", params![idx as i64, id]);
        }
    }
    ok_empty()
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
                "lastError": r.get::<_, String>(9)?,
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

pub async fn remote_source_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    let url = str_field(&req, &["url"]);
    let kind = {
        let k = str_field(&req, &["kind"]);
        if k == "file" { "file".to_string() } else { "url".to_string() }
    };
    let role = str_field(&req, &["role"]);
    let content = str_field(&req, &["content"]);
    if name.is_empty() || (kind != "file" && url.is_empty()) {
        return err_msg("订阅源名称和地址不能为空");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let saved_id = if id > 0 {
        let _ = conn.execute(
            "UPDATE remote_source SET name = ?1, url = ?2, interval_hours = ?3, relay_only = ?4, kind = ?5, role = ?6, enabled = ?7, user_agent = ?8, updated_time = ?9 WHERE id = ?10",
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
        );
        id
    } else {
        let _ = conn.execute(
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
        );
        conn.last_insert_rowid()
    };
    drop(conn);

    let sync_res = if kind == "file" {
        if content.trim().is_empty() {
            Ok((0, 0))
        } else {
            apply_remote_source_body(&state, saved_id, &content, "").await
        }
    } else {
        refresh_remote_source_by_id(&state, saved_id).await.map(|c| (c, 0))
    };
    let (added, removed, errs) = match sync_res {
        Ok((a, r)) => (a, r, Vec::<String>::new()),
        Err(e) => (0, 0, vec![e]),
    };
    // enabled/relayOnly changes take effect in collect immediately;
    // sync so chain referencers re-render even if refresh failed.
    spawn_access_sync(&state);
    let source = load_remote_source_item(&state, saved_id)
        .unwrap_or_else(|| json!({ "id": saved_id, "name": name }));
    ok(json!({
        "source": source,
        "result": {
            "added": added,
            "updated": 0,
            "removed": removed,
            "kept": 0,
            "errors": errs,
        }
    }))
}

pub async fn remote_source_refresh(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    match refresh_remote_source_by_id(&state, id).await {
        Ok(cnt) => {
            let source = load_remote_source_item(&state, id).unwrap_or_else(|| json!({ "id": id }));
            ok(json!({
                "source": source,
                "result": {
                    "added": cnt,
                    "updated": 0,
                    "removed": 0,
                    "kept": 0,
                    "errors": [],
                }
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
                "lastError": r.get::<_, String>(9)?,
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

pub async fn refresh_remote_source_by_id(state: &AppState, id: i64) -> Result<usize, String> {
    let (url, ua) = {
        let conn = state.db.get().map_err(|e| e.to_string())?;
        conn.query_row(
            "SELECT url, user_agent FROM remote_source WHERE id = ?1",
            params![id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .map_err(|_| "订阅源不存在".to_string())?
    };
    let ua_opt = (!ua.trim().is_empty()).then_some(ua.trim());
    let (bytes, headers) = match fetch_http_bytes(&url, ua_opt, 10 * 1024 * 1024, fetch_allow_local(state)).await {
        Ok(res) => res,
        Err(err) => {
            if let Ok(conn) = state.db.get() {
                let now = Utc::now().timestamp_millis();
                let _ = conn.execute(
                    "UPDATE remote_source SET last_error = ?1, updated_time = ?2 WHERE id = ?3",
                    params![err, now, id],
                );
            }
            return Err(err);
        }
    };
    let userinfo = headers
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = String::from_utf8_lossy(&bytes).to_string();
    let (added, _) = apply_remote_source_body(state, id, &body, &userinfo).await?;
    Ok(added)
}

async fn apply_remote_source_body(
    state: &AppState,
    id: i64,
    body: &str,
    userinfo: &str,
) -> Result<(usize, usize), String> {
    let parsed = parse_import_text(body);
    let parsed_total = parsed.len();
    let (nodes, dropped, truncated) = sanitize_remote_nodes(parsed);
    let limit_note = if dropped > 0 || truncated {
        format!(
            "远程源节点已限制: 解析 {parsed_total} 个, 入库 {} 个, 丢弃/截断 {dropped} 个 (单源上限 {MAX_REMOTE_SOURCE_NODES})",
            nodes.len()
        )
    } else {
        String::new()
    };
    let now = Utc::now().timestamp_millis();

    let mut conn = state.db.get().map_err(|e| e.to_string())?;
    // Per-node operator settings survive a refresh: relayOnly, tags
    // and enabled are keyed by stable node identity so re-fetching a
    // source does not silently clear them.
    let preserved: std::collections::HashMap<(String, String, i64, String), (i32, String, i32)> = conn
        .prepare(
            "SELECT imported_name, share_host, port, protocol, relay_only, tags, enabled
             FROM node_inbound WHERE source_id = ?1",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(params![id], |r| {
                Ok((
                    (r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?),
                    (r.get::<_, i32>(4)?, r.get::<_, String>(5)?, r.get::<_, i32>(6)?),
                ))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let removed = tx
        .execute("DELETE FROM node_inbound WHERE source_id = ?1", params![id])
        .unwrap_or(0);
    for (idx, n) in nodes.iter().enumerate() {
        let extra = json!({ "server": n.server });
        let (relay_only, tags, enabled) = preserved
            .get(&(n.name.clone(), n.server.clone(), n.port as i64, n.protocol.clone()))
            .cloned()
            .unwrap_or((0, String::new(), 1));
        let _ = tx.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_host, enabled, external, relay_only, tags, created_time, updated_time, source_id, source_order, imported_name)
             VALUES (0, 0, ?1, ?2, '::', ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, ?12, ?12, ?13, ?14, ?1)",
            params![
                n.name, n.protocol, n.port as i64, n.transport.to_string(), n.security.to_string(),
                n.settings.to_string(), extra.to_string(), n.server, enabled, relay_only, tags, now, id, idx as i64
            ],
        );
    }
    let _ = tx.execute(
        "UPDATE remote_source SET last_fetch = ?1, last_error = ?2, node_count = ?3, userinfo = ?4, updated_time = ?1 WHERE id = ?5",
        params![now, limit_note, nodes.len() as i32, userinfo, id],
    );
    tx.commit().map_err(|e| e.to_string())?;
    // Refresh replaces imported inbound rows (new ids): kernels whose
    // chain outbound referenced a replaced/deleted target must
    // re-render (now block, fail-closed) instead of keeping the stale
    // outbound dialing the old endpoint with target credentials.
    spawn_access_sync(state);
    Ok((nodes.len(), removed))
}

pub async fn remote_source_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let keep = bool_field(&req, &["keepNodes"], false);
    if let Ok(conn) = state.db.get() {
        if !keep {
            let _ = conn.execute("DELETE FROM node_inbound WHERE source_id = ?1", params![id]);
        } else {
            let _ = conn.execute("UPDATE node_inbound SET source_id = 0, external = 1 WHERE source_id = ?1", params![id]);
        }
        let _ = conn.execute("DELETE FROM remote_source WHERE id = ?1", params![id]);
    }
    // Chain referencers of removed/kept nodes re-render fail-closed.
    spawn_access_sync(&state);
    ok_empty()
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
) -> (String, &'static str) {
    let slot = {
        let e = explicit.trim().to_ascii_lowercase();
        let u = ua.to_ascii_lowercase();
        if e == "stash" || u.contains("stash") { "stash" }
        else if e == "shadowrocket" || e == "sr" || u.contains("shadowrocket") { "shadowrocket" }
        else { fmt }
    };
    let kind = match slot { "stash" | "shadowrocket" => "clash", other => other };
    if matches!(kind, "clash" | "singbox" | "surge") {
        let picked = serde_json::from_str::<Value>(opts).ok()
            .and_then(|v| v.get("templates").and_then(|t| t.get(slot)).and_then(|x| x.as_i64()));
        if let Some(id) = picked.filter(|i| *i > 0) {
            let row = conn.query_row(
                "SELECT kind, content, builder_config FROM subscription_template WHERE id = ?1",
                params![id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            ).optional().ok().flatten();
            if let Some((tkind, content, builder_raw)) = row {
                if tkind == kind {
                    let content = effective_template_content(&kind, &content, &builder_raw);
                    if let Ok(body) = apply_template_pipeline(kind, &content, nodes, uuid, pwd, username, opts, info) {
                        let ct = match kind {
                            "clash" => "text/yaml; charset=utf-8",
                            "singbox" => "application/json; charset=utf-8",
                            _ => "text/plain; charset=utf-8",
                        };
                        return (body, ct);
                    }
                }
            }
        }
    }
    render_subscription_body_pipeline(nodes, fmt, uuid, pwd, username, opts, info)
}

pub async fn template_catalog() -> ApiResult {
    ok(template_catalog_json())
}


pub async fn template_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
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
        "lastError": r.get::<_, String>(7)?,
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
    let content = match &builder {
        Some(b) => match builder_to_content(&kind, b) {
            Ok(c) => c,
            Err(e) => return err_msg(e),
        },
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
                None => collect_subscription_nodes(&conn, "", true, "", "", ""),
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
    let sample = apply_template(&kind, &content, &nodes, None, None, None).unwrap_or_default();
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
        content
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
    let saved_id = if id > 0 {
        let _ = conn.execute(
            "UPDATE subscription_template SET name = ?1, kind = ?2, content = ?3, builder_config = ?4, source_url = ?5, updated_time = ?6 WHERE id = ?7",
            params![name, kind, content, builder_cfg, source_url, now, id],
        );
        id
    } else {
        let _ = conn.execute(
            "INSERT INTO subscription_template (name, kind, content, builder_config, source_url, created_time, updated_time) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![name, kind, content, builder_cfg, source_url, now],
        );
        conn.last_insert_rowid()
    };
    let full = conn
        .query_row(
            "SELECT id, name, kind, content, builder_config, source_url, last_fetch, last_error, created_time, updated_time FROM subscription_template WHERE id = ?1",
            params![saved_id],
            template_row_to_json,
        )
        .ok()
        .unwrap_or_else(|| json!({ "id": saved_id, "name": name, "kind": kind }));
    ok(full)
}

pub async fn template_refresh(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("模板 ID 不能为空");
    }
    let source_url: String = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        match conn
            .query_row(
                "SELECT source_url FROM subscription_template WHERE id = ?1",
                params![id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
        {
            Some(u) => u,
            None => return err_msg("模板不存在"),
        }
    };
    if source_url.trim().is_empty() {
        return err_msg("该模板未配置远程订阅源 URL");
    }

    let fetched = fetch_http_bytes(&source_url, None, 2 * 1024 * 1024, fetch_allow_local(&state)).await;
    let now = Utc::now().timestamp_millis();
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    match fetched {
        Ok((bytes, _)) => {
            let content = String::from_utf8_lossy(&bytes).to_string();
            if let Err(e) = conn.execute(
                "UPDATE subscription_template SET content = ?1, last_fetch = ?2, last_error = '', updated_time = ?2 WHERE id = ?3",
                params![content, now, id],
            ) {
                return err_code(-2, format!("更新模板失败: {e}"));
            }
            let full = conn
                .query_row(
                    "SELECT id, name, kind, content, builder_config, source_url, last_fetch, last_error, created_time, updated_time FROM subscription_template WHERE id = ?1",
                    params![id],
                    template_row_to_json,
                )
                .ok()
                .unwrap_or_else(|| json!({ "id": id, "content": content }));
            ok(full)
        }
        Err(err) => {
            let _ = conn.execute(
                "UPDATE subscription_template SET last_error = ?1, updated_time = ?2 WHERE id = ?3",
                params![err, now, id],
            );
            err_msg(err)
        }
    }
}

pub async fn template_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute("DELETE FROM subscription_template WHERE id = ?1", params![id]);
    }
    ok_empty()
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
    match fetch_http_bytes(&url, None, 4 * 1024 * 1024, fetch_allow_local(&state)).await {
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
    let name = match fetch_http_bytes(&url, None, 4 * 1024 * 1024, fetch_allow_local(&state)).await {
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
    libs.retain(|l| l["url"].as_str() != Some(url.as_str()));
    if crate::db::set_config_value(&conn, "sub_icon_libraries", &json!(libs).to_string()).is_err() {
        return err_code(-2, "数据库错误");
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
                let token: String = r.get(3)?;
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
                    "uuid": r.get::<_, String>(4)?,
                    "password": r.get::<_, String>(5)?,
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
        let (kept, dropped, truncated) = sanitize_remote_nodes(vec![
            node("a", "1.2.3.4", 443, "u1"),
            node("a-copy", "1.2.3.4", 443, "u1"),
            node(&long_name, "5.6.7.8", 443, "u2"),
            node("bad-server", &"y".repeat(300), 443, "u3"),
            node("empty", "", 443, "u4"),
        ]);
        assert_eq!(kept.len(), 2);
        assert_eq!(dropped, 3);
        assert!(!truncated);
        assert_eq!(kept[1].name.chars().count(), 256);
    }

    #[test]
    fn remote_nodes_truncated_at_cap() {
        let nodes: Vec<ShareNode> = (0..(MAX_REMOTE_SOURCE_NODES + 5))
            .map(|i| node(&format!("n{i}"), "1.2.3.4", 443, &format!("u{i}")))
            .collect();
        let (kept, dropped, truncated) = sanitize_remote_nodes(nodes);
        assert_eq!(kept.len(), MAX_REMOTE_SOURCE_NODES);
        assert_eq!(dropped, 5);
        assert!(truncated);
    }
}
