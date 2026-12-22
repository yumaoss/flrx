use crate::kernel::{capabilities_json, generate_ss2022_password};
use crate::kernel::render::{
    admin_client_credential, check_port_overlap, ensure_inbound_credentials,
    inbound_port_occupancy, normalize_extra, rotate_client_credential, sync_all_kernels,
    sync_node_kernel, sync_node_port_mux, validate_advanced_extra,
    validate_inbound_combo_pub,
};
use crate::kernel::share::{
    build_share_uri, parse_import_text, resolve_share_address, ss_subscription_users_enabled,
    ShareNode,
};
use crate::kernel::subscription::render_surge_proxy_line;
use crate::middleware::AuthUser;
use crate::nft_sync::sync_node_nft_forwards;
use crate::routes::forward::{allocate_port, load_tunnel_hops, rebuild_forward_ports};
use crate::routes::helpers::{
    bool_field, encode_tags_field, err_code, err_msg, i64_field, i64_vec_field, ok, ok_empty,
    parse_tags_vec, resolve_public_host_port, str_field, ApiResult,
};
use crate::routes::monitor::configured_latency_targets;
use crate::state::AppState;
use std::collections::HashMap;
use axum::{extract::{Extension, State}, Json};

type InboundUpdateRow = (
    i64, i64, String, String, String, i64, String, i32, String, i64, String, String, String,
    String, i64,
);
type PortMuxDetailRow = (i32, String, i64, String, String, i32, String, String, String, String, i64);
type PortMuxListRow = (i64, i32, String, i64, String, String, i32, String, String, String, String, i64);
use chrono::Utc;
use flyx_common::crypto::{generate_reality_keypair, generate_reality_short_id, generate_wireguard_keypair};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashSet;
use tokio::time::Duration;
use uuid::Uuid;

pub async fn kernel_capabilities() -> ApiResult {
    ok(capabilities_json())
}

/// inboundCount comes from one GROUP BY subquery joined in, not a
/// COUNT(*) per kernel row (N+1 on the kernel page).
const KERNEL_LIST_SQL_ALL: &str =
    "SELECT k.id, k.node_id, COALESCE(n.name, ''), n.status, k.kernel_type, k.version, k.installed_version, k.status, k.last_error, k.config_hash, k.applied_hash, k.enabled, k.updated_time, COALESCE(ib.cnt, 0)
     FROM node_kernel k
     LEFT JOIN node n ON n.id = k.node_id
     LEFT JOIN (SELECT kernel_id, COUNT(*) AS cnt FROM node_inbound GROUP BY kernel_id) ib ON ib.kernel_id = k.id
     ORDER BY k.node_id ASC, k.id ASC";
const KERNEL_LIST_SQL_BY_NODE: &str =
    "SELECT k.id, k.node_id, COALESCE(n.name, ''), n.status, k.kernel_type, k.version, k.installed_version, k.status, k.last_error, k.config_hash, k.applied_hash, k.enabled, k.updated_time, COALESCE(ib.cnt, 0)
     FROM node_kernel k
     LEFT JOIN node n ON n.id = k.node_id
     LEFT JOIN (SELECT kernel_id, COUNT(*) AS cnt FROM node_inbound GROUP BY kernel_id) ib ON ib.kernel_id = k.id
     WHERE k.node_id = ?1 ORDER BY k.id ASC";

pub async fn kernel_list(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    let rows_with_counts: Vec<(Value, i64)> = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let sql = if node_id > 0 {
            KERNEL_LIST_SQL_BY_NODE
        } else {
            KERNEL_LIST_SQL_ALL
        };

        let Ok(mut stmt) = conn.prepare(sql) else {
            return err_code(-2, "数据库错误");
        };
        let mapper = |r: &rusqlite::Row<'_>| {
            let kid: i64 = r.get(0)?;
            let nid: i64 = r.get(1)?;
            let nname: String = r.get(2)?;
            let ktype: String = r.get(4)?;
            let ver: String = r.get(5)?;
            let inst_ver: String = r.get(6)?;
            let db_status: String = r.get(7)?;
            let last_err: String = r.get(8)?;
            let cfg_hash: String = r.get(9)?;
            let app_hash: String = r.get(10)?;
            let enabled: bool = r.get::<_, i32>(11)? != 0;
            let updated: i64 = r.get(12)?;
            let ib_count: i64 = r.get(13)?;
            Ok((
                kid, nid, nname, ktype, ver, inst_ver, db_status, last_err, cfg_hash, app_hash,
                enabled, updated, ib_count,
            ))
        };

        let raw_rows: Vec<_> = if node_id > 0 {
            stmt.query_map(params![node_id], mapper).ok().map(|it| it.flatten().collect()).unwrap_or_default()
        } else {
            stmt.query_map([], mapper).ok().map(|it| it.flatten().collect()).unwrap_or_default()
        };

        raw_rows
            .into_iter()
            .map(|(kid, nid, nname, ktype, ver, inst_ver, db_status, last_err, cfg_hash, app_hash, enabled, updated, ib_count)| {
                let item = json!({
                    "id": kid,
                    "nodeId": nid,
                    "nodeName": nname,
                    "kernelType": ktype,
                    "version": ver,
                    "installedVersion": inst_ver,
                    "status": db_status,
                    "lastError": last_err,
                    "synced": !cfg_hash.is_empty() && cfg_hash == app_hash,
                    "enabled": enabled,
                    "inboundCount": ib_count,
                    "updatedTime": updated,
                });
                (item, nid)
            })
            .collect()
    };

    let online_ids = state.ws.online_node_ids().await;
    let list: Vec<Value> = rows_with_counts
        .into_iter()
        .map(|(mut item, nid)| {
            let online = online_ids.contains(&nid);
            let db_status = item.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let eff_status = if db_status == "pending" || db_status.is_empty() {
                db_status
            } else if !online {
                "offline".to_string()
            } else {
                db_status
            };
            if let Some(obj) = item.as_object_mut() {
                obj.insert("nodeOnline".into(), json!(online));
                obj.insert("status".into(), json!(eff_status));
            }
            item
        })
        .collect();

    ok(json!(list))
}

/// Kernel version strings are spliced into download/API URLs;
/// same charset rule as the agent's `validate_version_str`.
fn valid_kernel_version(version: &str) -> bool {
    let v = version.trim().trim_start_matches('v');
    !v.is_empty()
        && v.len() <= 64
        && !v.contains("..")
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        && v.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

/// Resolve a kernel version and pin its release-archive SHA-256 digests
/// into the `kernel_sha256_overrides` config, so installing "latest" (or
/// a concrete version without a built-in pin) does not require the admin
/// to hand-fill version + hashes. Digests come from the GitHub release
/// API asset metadata at resolve time and are then pinned in config:
/// later installs verify against the stored pin, so a re-published or
/// tampered asset is rejected. An existing pin that disagrees with the
/// fetched digest is a hard error, never silently overwritten.
async fn resolve_and_pin_kernel(
    state: &AppState,
    kernel_type: &str,
    version: &str,
) -> Result<String, String> {
    let (repo, assets): (&str, Vec<(&str, String)>) = match kernel_type {
        "xray" => (
            "XTLS/Xray-core",
            ["64", "arm64-v8a", "32", "arm32-v7a"]
                .iter()
                .map(|a| (*a, format!("Xray-linux-{a}.zip")))
                .collect(),
        ),
        "singbox" => (
            "SagerNet/sing-box",
            ["amd64", "arm64", "armv7", "386"]
                .iter()
                .map(|a| (*a, format!("sing-box-{{VER}}-linux-{a}-musl.tar.gz")))
                .collect(),
        ),
        "mieru" => (
            "enfein/mieru",
            ["amd64", "arm64"]
                .iter()
                .map(|a| (*a, format!("mita_{{VER}}_linux_{a}.tar.gz")))
                .collect(),
        ),
        // Snell has built-in pinned hashes; "latest" resolves to the
        // pinned default so the agent receives a concrete version
        // (it rejects unresolved "latest" at install time).
        "snell" if version.trim().is_empty() || version.trim() == "latest" => {
            return Ok("5.0.1".to_string());
        }
        _ => return Ok(version.to_string()),
    };
    let want_latest = version.trim().is_empty() || version.trim() == "latest";
    if !want_latest {
        // Concrete version already pinned by admin overrides: no need
        // to consult GitHub (also keeps installs working offline and
        // respects intentionally pinned hashes).
        let ver = version.trim().trim_start_matches('v');
        if let Ok(conn) = state.db.get() {
            let existing =
                crate::db::get_config_value(&conn, crate::kernel::KERNEL_SHA256_OVERRIDES_KEY)
                    .unwrap_or_default();
            if let Ok(root) = serde_json::from_str::<Value>(&existing) {
                let covered = assets.iter().all(|(arch, _)| {
                    root.get(kernel_type)
                        .and_then(|k| k.get(ver))
                        .and_then(|v| v.get(arch))
                        .and_then(|h| h.as_str())
                        .is_some_and(|h| h.len() == 64)
                });
                if covered {
                    return Ok(ver.to_string());
                }
            }
        }
    }
    // The version is spliced into the GitHub API path; restrict
    // its charset so it cannot traverse to another repo/endpoint.
    if !want_latest && !valid_kernel_version(version) {
        return Err(format!("非法内核版本号: {version}"));
    }
    let url = if want_latest {
        format!("https://api.github.com/repos/{repo}/releases/latest")
    } else {
        format!(
            "https://api.github.com/repos/{repo}/releases/tags/v{}",
            version.trim().trim_start_matches('v')
        )
    };
    // Redirects stay on https://api.github.com (a renamed repo
    // redirect is the only legitimate hop); anything else could
    // feed the pinning code digests from a non-official origin.
    let client = reqwest::Client::builder()
        // Official GitHub API only: never route through an
        // environment proxy (HTTPS_PROXY), matching the other
        // download clients.
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() >= 3
                || url.scheme() != "https"
                || url.host_str() != Some("api.github.com")
            {
                attempt.error(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "GitHub API 重定向离开 api.github.com，拒绝跟随",
                ))
            } else {
                attempt.follow()
            }
        }))
        .user_agent(concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let mut resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("查询 {kernel_type} 官方 Release 失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "查询 {kernel_type} 官方 Release 失败: HTTP {}（版本不存在或 GitHub API 限流）",
            resp.status()
        ));
    }
    // Streamed with a hard cap: resp.json() would buffer an
    // unbounded body into panel memory.
    const MAX_RELEASE_JSON_BYTES: usize = 8 * 1024 * 1024;
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_RELEASE_JSON_BYTES as u64)
    {
        return Err("官方 Release 响应体过大，拒绝解析".into());
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取 {kernel_type} 官方 Release 失败: {e}"))?
    {
        if body.len() + chunk.len() > MAX_RELEASE_JSON_BYTES {
            return Err("官方 Release 响应体过大，拒绝解析".into());
        }
        body.extend_from_slice(&chunk);
    }
    let release: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("解析 {kernel_type} Release 信息失败: {e}"))?;
    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or("Release 信息缺少 tag_name")?;
    let resolved = tag.trim_start_matches('v').to_string();
    if !valid_kernel_version(&resolved) {
        return Err(format!("官方 Release tag 格式非法: {tag}"));
    }
    let release_assets = release
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or("Release 信息缺少 assets")?;
    let mut hashes = serde_json::Map::new();
    for (arch, pattern) in &assets {
        let name = pattern.replace("{VER}", &resolved);
        let digest = release_assets
            .iter()
            .find(|a| a.get("name").and_then(|v| v.as_str()) == Some(name.as_str()))
            .and_then(|a| a.get("digest").and_then(|v| v.as_str()))
            .and_then(|d| d.strip_prefix("sha256:"))
            .ok_or_else(|| format!("官方 Release 缺少 {name} 的 sha256 digest，无法 pin"))?;
        // Never pin a malformed digest: it would poison the
        // overrides config and fail every later install closed
        // with a confusing hash mismatch.
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("官方 Release 中 {name} 的 sha256 digest 格式非法，拒绝 pin"));
        }
        hashes.insert(arch.to_string(), json!(digest.to_ascii_lowercase()));
    }
    // Merge into overrides config; conflicting existing pin = error.
    let conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
    let existing = crate::db::get_config_value(&conn, crate::kernel::KERNEL_SHA256_OVERRIDES_KEY)
        .unwrap_or_default();
    let mut root: Value = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&existing)
            .map_err(|e| format!("现有 kernel_sha256_overrides 不是合法 JSON: {e}"))?
    };
    for (arch, hash) in &hashes {
        if let Some(prev) = root
            .get(kernel_type)
            .and_then(|k| k.get(&resolved))
            .and_then(|v| v.get(arch))
            .and_then(|h| h.as_str())
        {
            if !prev.eq_ignore_ascii_case(hash.as_str().unwrap_or_default()) {
                return Err(format!(
                    "{kernel_type} {resolved} {arch} 已 pin 的 sha256 与官方 Release digest 不一致，拒绝覆盖（资产可能已被替换）"
                ));
            }
        }
    }
    root[kernel_type][&resolved] = Value::Object(hashes);
    crate::db::set_config_value(
        &conn,
        crate::kernel::KERNEL_SHA256_OVERRIDES_KEY,
        &root.to_string(),
    )
    .map_err(|e| e.to_string())?;
    tracing::info!(kernel = kernel_type, version = %resolved, "pinned kernel release sha256 digests");
    Ok(resolved)
}

pub async fn kernel_install(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    let kernel_type = str_field(&req, &["kernelType", "type"]).to_ascii_lowercase();
    let version = {
        let v = str_field(&req, &["version"]);
        if v.is_empty() { "latest".into() } else { v }
    };
    if node_id <= 0 || kernel_type.is_empty() {
        return err_msg("服务器和内核类型不能为空");
    }
    // "latest" (or an unpinned concrete version) is resolved against the
    // official release and pinned; the admin never hand-fills hashes.
    let version = match resolve_and_pin_kernel(&state, &kernel_type, &version).await {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };

    let kernel_id = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO node_kernel (node_id, kernel_type, version, status, enabled, created_time, updated_time)
             VALUES (?1, ?2, ?3, 'pending', 1, ?4, ?4)
             ON CONFLICT(node_id, kernel_type) DO UPDATE SET version = excluded.version, updated_time = excluded.updated_time",
            params![node_id, kernel_type, version, now],
        )
        .ok();
        conn.query_row(
            "SELECT id FROM node_kernel WHERE node_id = ?1 AND kernel_type = ?2",
            params![node_id, kernel_type],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
    };

    if kernel_id <= 0 {
        return err_code(-2, "保存内核记录失败");
    }
    if state.ws.is_node_online(node_id).await {
        if let Err(e) = sync_node_kernel(&state, kernel_id).await {
            return err_msg(format!("安装/同步内核失败: {e}"));
        }
    }
    ok(json!({ "id": kernel_id }))
}

pub async fn kernel_versions(Json(req): Json<Value>) -> ApiResult {
    let ktype = str_field(&req, &["kernelType", "type"]).to_ascii_lowercase();
    let versions: Vec<Value> = match ktype.as_str() {
        "snell" => vec![
            json!({ "version": "5.0.1", "prerelease": false }),
            json!({ "version": "6.0.0", "prerelease": false }),
            json!({ "version": "4.1.1", "prerelease": false }),
        ],
        _ => vec![json!({ "version": "latest", "prerelease": false })],
    };
    ok(json!(versions))
}

pub async fn kernel_control(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let action = str_field(&req, &["action"]).to_ascii_lowercase();
    let (node_id, ktype) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT node_id, kernel_type FROM node_kernel WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((nid, kt)) = row else {
            return err_msg("内核记录不存在");
        };
        (nid, kt)
    };
    let now = Utc::now().timestamp_millis();

    if action == "remove" || action == "uninstall" {
        if state.ws.is_node_online(node_id).await {
            let _ = state
                .ws
                .send_command(
                    node_id,
                    "KernelControl",
                    json!({ "type": ktype, "action": "remove" }),
                    Duration::from_secs(15),
                )
                .await;
        }
        if let Ok(mut conn) = state.db.get() {
            if let Ok(tx) = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
                let ib_ids: Vec<i64> = tx
                    .prepare("SELECT id FROM node_inbound WHERE kernel_id = ?1")
                    .ok()
                    .and_then(|mut s| s.query_map(params![id], |r| r.get(0)).ok().map(|it| it.flatten().collect()))
                    .unwrap_or_default();
                for ibid in ib_ids {
                    let _ = tx.execute("DELETE FROM node_inbound_counter WHERE inbound_id = ?1", params![ibid]);
                    let _ = tx.execute("DELETE FROM node_inbound_relay WHERE inbound_id = ?1", params![ibid]);
                }
                let _ = tx.execute("DELETE FROM node_inbound WHERE kernel_id = ?1", params![id]);
                let _ = tx.execute("DELETE FROM node_kernel WHERE id = ?1", params![id]);
                let _ = tx.commit();
            }
        }
        return ok_empty();
    }

    let resp = state
        .ws
        .send_command(
            node_id,
            "KernelControl",
            json!({ "type": ktype, "action": action }),
            Duration::from_secs(20),
        )
        .await;
    match resp {
        Ok(r) if r.success => {
            if let Ok(conn) = state.db.get() {
                let new_status = match action.as_str() {
                    "stop" => "stopped",
                    _ => "running",
                };
                let enabled = if action == "stop" { 0 } else { 1 };
                let _ = conn.execute(
                    "UPDATE node_kernel SET status = ?1, enabled = ?2, last_error = '', updated_time = ?3 WHERE id = ?4",
                    params![new_status, enabled, now, id],
                );
            }
            ok(r.data.unwrap_or_else(|| json!({})))
        }
        Ok(r) => err_msg(r.message),
        Err(e) => err_msg(e.to_string()),
    }
}

pub async fn kernel_logs(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT node_id, kernel_type FROM node_kernel WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((node_id, ktype)) = row else {
        return err_msg("内核记录不存在");
    };
    drop(conn);

    match state
        .ws
        .send_command(
            node_id,
            "KernelControl",
            json!({ "type": ktype, "action": "logs", "lines": 150 }),
            Duration::from_secs(10),
        )
        .await
    {
        Ok(r) if r.success => ok(r.data.unwrap_or_else(|| json!({ "logs": [] }))),
        Ok(r) => err_msg(r.message),
        Err(e) => err_msg(e.to_string()),
    }
}

pub async fn inbound_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare(
            "SELECT ib.id, ib.kernel_id, COALESCE(k.kernel_type, 'external'), COALESCE(k.status, ''),
                    ib.node_id, COALESCE(n.name, ''), COALESCE(n.server_ip, ''), ib.name, ib.protocol,
                    ib.listen, ib.port, ib.transport, ib.security, ib.settings, ib.extra,
                    ib.share_address_mode, ib.share_host, ib.share_port, ib.mux_port, ib.remark,
                    ib.relay_only, ib.accept_proxy_protocol, ib.relay_whitelist, ib.whitelist_extra,
                    ib.enabled, ib.upload_bytes, ib.download_bytes, ib.created_time, ib.updated_time,
                    ib.source_id, COALESCE(rs.name, ''), ib.outbound_id, ib.split_rules, ib.default_block,
                    ib.rate_up_mbps, ib.rate_down_mbps, ib.outbound_ip_strategy, ib.tags,
                    (SELECT COUNT(*) FROM node_inbound_relay r WHERE r.inbound_id = ib.id),
                    pr.ok, pr.skipped, pr.latency_ms, pr.loss_pct, pr.error, pr.checked_at,
                    COALESCE(n.server_ip_v4, ''), COALESCE(n.server_ip_v6, '')
             FROM node_inbound ib
             LEFT JOIN node_kernel k ON k.id = ib.kernel_id
             LEFT JOIN node n ON n.id = ib.node_id
             LEFT JOIN remote_source rs ON rs.id = ib.source_id
             LEFT JOIN inbound_probe_result pr ON pr.inbound_id = ib.id
             ORDER BY ib.inx ASC, ib.id ASC",
        )
    else {
        return err_code(-2, "数据库错误");
    };

    let items: Vec<Value> = stmt
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            let source_id: i64 = r.get(29)?;
            let settings: Value = serde_json::from_str(&r.get::<_, String>(13)?).unwrap_or_else(|_| json!({}));
            let transport: Value = serde_json::from_str(&r.get::<_, String>(11)?).unwrap_or_else(|_| json!({}));
            let mut security: Value = serde_json::from_str(&r.get::<_, String>(12)?).unwrap_or_else(|_| json!({}));
            mask_acme_credentials(&mut security);
            let extra_str: String = r.get(14)?;
            let server_ip: String = r.get(6)?;
            let share_host: String = r.get(16)?;
            let share_mode: String = r.get(15)?;
            let (eff_addr, share_fell_back) = resolve_share_address(
                &share_mode,
                &share_host,
                &server_ip,
                &r.get::<_, String>(45)?,
                &r.get::<_, String>(46)?,
            );
            Ok(json!({
                "id": id,
                "kernelId": r.get::<_, i64>(1)?,
                "kernelType": r.get::<_, String>(2)?,
                "kernelStatus": r.get::<_, String>(3)?,
                "external": source_id > 0 || r.get::<_, i64>(1)? == 0,
                "nodeId": r.get::<_, i64>(4)?,
                "nodeName": r.get::<_, String>(5)?,
                "nodeServerIp": server_ip,
                "name": r.get::<_, String>(7)?,
                "protocol": r.get::<_, String>(8)?,
                "listen": r.get::<_, String>(9)?,
                "port": r.get::<_, i64>(10)?,
                "network": "tcp,udp",
                "settings": settings,
                "transport": transport,
                "security": security,
                "extra": ({
                    let v = normalize_extra(
                        &serde_json::from_str(&extra_str).unwrap_or_else(|_| json!({})),
                    );
                    if v.as_object().is_some_and(|o| o.is_empty()) {
                        String::new()
                    } else {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    }
                }),
                "shareAddressMode": share_mode,
                "shareAddress": eff_addr,
                "shareAddressFallback": share_fell_back,
                "shareHost": share_host,
                "sharePort": r.get::<_, i64>(17)?,
                "muxPort": r.get::<_, i64>(18)?,
                "remark": r.get::<_, String>(19)?,
                "relayOnly": r.get::<_, i32>(20)? != 0,
                "relayCount": r.get::<_, i64>(38)?,
                "acceptProxyProtocol": r.get::<_, i32>(21)? != 0,
                "relayWhitelist": r.get::<_, i32>(22)? != 0,
                "whitelistExtra": r.get::<_, String>(23)?,
                "enabled": r.get::<_, i32>(24)? != 0,
                "uploadBytes": r.get::<_, i64>(25)?,
                "downloadBytes": r.get::<_, i64>(26)?,
                "createdTime": r.get::<_, i64>(27)?,
                "updatedTime": r.get::<_, i64>(28)?,
                "sourceId": source_id,
                "sourceName": r.get::<_, String>(30)?,
                "outboundId": r.get::<_, i64>(31)?,
                "splitRules": serde_json::from_str::<Value>(&r.get::<_, String>(32)?).unwrap_or_else(|_| json!([])),
                "defaultBlock": r.get::<_, i32>(33)? != 0,
                "rateUpMbps": r.get::<_, i32>(34)?,
                "rateDownMbps": r.get::<_, i32>(35)?,
                "outboundIpStrategy": r.get::<_, String>(36)?,
                "tags": parse_tags_vec(&r.get::<_, String>(37)?),
                "probe": match r.get::<_, Option<i64>>(44)? {
                    Some(checked_at) if checked_at > 0 => json!({
                        "ok": r.get::<_, Option<i32>>(39)?.unwrap_or(0) != 0,
                        "skipped": r.get::<_, Option<i32>>(40)?.unwrap_or(0) != 0,
                        "latencyMs": r.get::<_, Option<f64>>(41)?,
                        "lossPct": r.get::<_, Option<f64>>(42)?,
                        "error": r.get::<_, Option<String>>(43)?.unwrap_or_default(),
                        "checkedAt": checked_at,
                    }),
                    // Never probed (e.g. just created): skipped
                    // placeholder, not null — frontend reads probe.ok.
                    _ => json!({
                        "ok": false,
                        "skipped": true,
                        "checkedAt": 0,
                    }),
                },
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();

    ok(json!(items))
}

/// VLESS Encryption: when the UI toggle is on it sends
/// `decryption: "auto"` (or `vlessEncryption: true`) without a key.
/// Generate the ML-KEM-768 key pair on the node (its installed Xray
/// binary, `xray vlessenc`) and store both halves in settings:
/// `decryption` for the server inbound, `encryption` for clients
/// (share links / subscriptions / mihomo preview). An existing stored
/// pair is kept, so edits don't rotate keys silently.
async fn ensure_vless_encryption(
    state: &AppState,
    node_id: i64,
    protocol: &str,
    settings: &mut Value,
    cur_settings: Option<&Value>,
) -> Result<(), String> {
    if protocol != "vless" {
        return Ok(());
    }
    let dec = settings.get("decryption").and_then(|v| v.as_str()).unwrap_or("");
    // Editing an existing Encryption inbound resubmits the stored
    // `decryption` (not "auto") and no `encryption` half; that must still
    // count as wanted so the stored pair is restored below instead of
    // saving settings with the client half dropped.
    let want = dec == "auto"
        || dec.starts_with("mlkem768x25519plus.")
        || settings
            .get("encryption")
            .and_then(|v| v.as_str())
            .is_some_and(|v| v.starts_with("mlkem768x25519plus."))
        || settings.get("vlessEncryption").and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(obj) = settings.as_object_mut() {
        obj.remove("vlessEncryption");
    }
    if !want {
        return Ok(());
    }
    let valid = |v: &Value, key: &str| {
        v.get(key)
            .and_then(|x| x.as_str())
            .is_some_and(|x| x.starts_with("mlkem768x25519plus."))
    };
    if valid(settings, "decryption") && valid(settings, "encryption") {
        return Ok(());
    }
    if let Some(cur) = cur_settings {
        if valid(cur, "decryption") && valid(cur, "encryption") {
            settings["decryption"] = cur["decryption"].clone();
            settings["encryption"] = cur["encryption"].clone();
            return Ok(());
        }
    }
    if node_id <= 0 {
        return Err("启用 VLESS Encryption 需要先选择服务器".into());
    }
    if !state.ws.is_node_online(node_id).await {
        return Err("节点离线，无法生成 VLESS Encryption 密钥（需节点在线且已安装 Xray）".into());
    }
    let resp = state
        .ws
        .send_command(node_id, "GenerateVlessEncryption", json!({}), Duration::from_secs(30))
        .await
        .map_err(|e| format!("生成 VLESS Encryption 密钥失败: {e}"))?;
    if !resp.success {
        return Err(format!("生成 VLESS Encryption 密钥失败: {}", resp.message));
    }
    let data = resp.data.ok_or("生成 VLESS Encryption 密钥失败: 节点无返回")?;
    let (decryption, encryption) = (
        data.get("decryption").and_then(|v| v.as_str()).unwrap_or(""),
        data.get("encryption").and_then(|v| v.as_str()).unwrap_or(""),
    );
    if !decryption.starts_with("mlkem768x25519plus.")
        || !encryption.starts_with("mlkem768x25519plus.")
    {
        return Err("生成 VLESS Encryption 密钥失败: 节点返回的密钥串无效".into());
    }
    settings["decryption"] = json!(decryption);
    settings["encryption"] = json!(encryption);
    Ok(())
}

/// Parse the advanced-config field from a create/update payload.
/// The form sends a JSON string; API clients may send an object.
/// Absent means "keep existing" on update / empty on create. The
/// stored form is always the canonical object JSON text.
fn parse_extra_payload(req: &Value, existing: Option<&str>) -> Result<String, String> {
    match req.get("extra") {
        None => Ok(existing
            .map(|e| normalize_extra(&serde_json::from_str(e).unwrap_or_else(|_| json!({}))).to_string())
            .unwrap_or_else(|| "{}".into())),
        Some(Value::Null) => Ok("{}".into()),
        Some(Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                return Ok("{}".into());
            }
            let parsed: Value = serde_json::from_str(text)
                .map_err(|_| "高级配置不是合法的 JSON".to_string())?;
            if !parsed.is_object() {
                return Err("高级配置必须是 JSON 对象".into());
            }
            validate_advanced_extra(&parsed)?;
            Ok(parsed.to_string())
        }
        Some(v @ Value::Object(_)) => {
            validate_advanced_extra(v)?;
            Ok(v.to_string())
        }
        Some(_) => Err("高级配置必须是 JSON 对象".into()),
    }
}

fn parse_share_address_mode(req: &Value, existing: Option<&str>) -> Result<String, String> {
    let mode = match req.get("shareAddressMode") {
        Some(v) => v.as_str().unwrap_or("").trim().to_ascii_lowercase(),
        None => existing.unwrap_or("auto").trim().to_ascii_lowercase(),
    };
    let mode = if mode.is_empty() { "auto".to_string() } else { mode };
    if !matches!(mode.as_str(), "auto" | "ipv4" | "ipv6" | "custom") {
        return Err(format!("分享地址模式无效: {mode}（auto/ipv4/ipv6/custom）"));
    }
    if mode == "custom" && str_field(req, &["shareHost"]).trim().is_empty() {
        // On update the stored share host may already be set; the
        // caller passes the effective host via req when it matters.
        // Only reject when the payload explicitly carries an empty host.
        if req.get("shareHost").is_some() {
            return Err("自定义分享地址模式需要填写分享地址".into());
        }
    }
    Ok(mode)
}

fn security_str<'a>(security: &'a Value, key: &str) -> &'a str {
    security
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
}

/// Mask ACME DNS credentials in an inbound-list security object:
/// the list response carries only `acmeDnsSet` (whether the
/// credentials the configured provider needs are stored), never
/// the key/secret themselves. The edit form loads empty fields
/// and an empty submit means "keep stored" (see
/// `preserve_and_validate_acme`).
fn mask_acme_credentials(security: &mut Value) {
    let Some(obj) = security.as_object_mut() else {
        return;
    };
    let provider = obj
        .get("acmeDns")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let has_key = obj
        .get("acmeDnsKey")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let has_secret = obj
        .get("acmeDnsSecret")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    obj.remove("acmeDnsKey");
    obj.remove("acmeDnsSecret");
    let set = match provider.as_str() {
        "cloudflare" => has_key,
        "alidns" => has_key && has_secret,
        _ => has_key || has_secret,
    };
    obj.insert("acmeDnsSet".into(), json!(set));
}

/// Preserve stored ACME DNS credentials across an edit and reject
/// ACME shapes that would silently downgrade at render time.
///
/// Edit口径 (mirrors the form): the list masks credentials, so an
/// edit submits empty/missing `acmeDnsKey`/`acmeDnsSecret` to keep
/// the stored ones. Backfill happens only when the provider is
/// unchanged (or omitted, meaning keep provider too); an explicit
/// empty `acmeDns` switches to HTTP-01 and clears stored
/// credentials; switching provider requires fresh credentials.
/// Without this, any edit that did not retype the token silently
/// dropped DNS-01 to HTTP-01 (render omits `dns01_challenge`
/// when the key is empty).
///
/// Validation口径: `certMode=acme` requires TLS + sing-box + a
/// domain SNI, and a named DNS provider requires its credentials.
/// Anything else is an error here instead of a saved inbound that
/// renders without TLS / without DNS-01 or fails only at sync.
fn preserve_and_validate_acme(
    security: &mut Value,
    existing: Option<&Value>,
    kernel_type: &str,
) -> Result<(), String> {
    if !security.is_object() {
        return Ok(());
    }
    // Read everything needed as owned values before mutating.
    let cert_mode = security_str(security, "certMode").to_ascii_lowercase();
    let sec_type = security_str(security, "type").to_ascii_lowercase();
    let sni = {
        let direct = security_str(security, "sni");
        if !direct.is_empty() {
            direct.to_string()
        } else {
            security_str(security, "serverName").to_string()
        }
    };
    // `acmeDns` absent = keep provider; present-but-empty (or
    // "http") = explicit HTTP-01, clearing stored credentials.
    let provider_field: Option<String> = security
        .get("acmeDns")
        .map(|v| v.as_str().unwrap_or("").trim().to_ascii_lowercase());
    let mut key = security_str(security, "acmeDnsKey").to_string();
    let mut secret = security_str(security, "acmeDnsSecret").to_string();
    let cur_provider = existing
        .map(|e| security_str(e, "acmeDns").to_ascii_lowercase())
        .unwrap_or_default();

    let obj = security.as_object_mut().expect("checked object above");
    // The mask marker is a list-response field, never stored.
    obj.remove("acmeDnsSet");
    if !matches!(cert_mode.as_str(), "" | "self" | "file" | "acme") {
        return Err(format!("certMode 无效: {cert_mode}（self/file/acme）"));
    }
    if cert_mode != "acme" {
        // Leaving ACME (or never using it) must not retain DNS
        // credentials in the stored security blob.
        obj.remove("acmeDnsKey");
        obj.remove("acmeDnsSecret");
        return Ok(());
    }
    if sec_type != "tls" {
        return Err("ACME 自动证书需要 security type 为 tls，否则将无 TLS 下发".into());
    }
    let ktype = kernel_type.trim().to_ascii_lowercase();
    if !ktype.is_empty() && ktype != "singbox" {
        return Err(
            "ACME 自动证书目前仅支持 sing-box 内核（证书在 agent 所在机器上由 sing-box 申请）"
                .into(),
        );
    }
    if sni.is_empty() || sni.parse::<std::net::IpAddr>().is_ok() {
        return Err("ACME 需要填写解析到本节点的域名（SNI），不能是 IP 或空".into());
    }

    let provider = provider_field.unwrap_or_else(|| cur_provider.clone());
    let provider = if provider == "http" {
        String::new()
    } else {
        provider
    };
    if !matches!(provider.as_str(), "" | "cloudflare" | "alidns") {
        return Err(format!(
            "ACME DNS 提供商无效: {provider}（cloudflare/alidns，留空为 HTTP 验证）"
        ));
    }
    if provider.is_empty() {
        obj.remove("acmeDns");
        obj.remove("acmeDnsKey");
        obj.remove("acmeDnsSecret");
        return Ok(());
    }
    obj.insert("acmeDns".into(), json!(provider));
    // Backfill empty credentials from the stored ones only for
    // the same provider; a provider switch must not carry the
    // old provider's token into the new provider's fields.
    if provider == cur_provider {
        if let Some(cur) = existing {
            if key.is_empty() {
                key = security_str(cur, "acmeDnsKey").to_string();
                if !key.is_empty() {
                    obj.insert("acmeDnsKey".into(), json!(key));
                }
            }
            if secret.is_empty() {
                secret = security_str(cur, "acmeDnsSecret").to_string();
                if !secret.is_empty() {
                    obj.insert("acmeDnsSecret".into(), json!(secret));
                }
            }
        }
    }
    match provider.as_str() {
        "cloudflare" if key.is_empty() => {
            Err("ACME Cloudflare DNS 验证需要填写 API Token（留空将降级为 HTTP 验证，已拒绝保存）".into())
        }
        "alidns" if key.is_empty() || secret.is_empty() => {
            Err("ACME 阿里云 DNS 验证需要填写 AccessKey ID 和 Secret（留空将降级为 HTTP 验证，已拒绝保存）".into())
        }
        _ => Ok(()),
    }
}

/// Kernel type for validation: payload first, then the kernel row.
fn resolve_kernel_type(
    conn: &rusqlite::Connection,
    kernel_id: i64,
    payload_type: &str,
) -> String {
    let t = payload_type.trim().to_ascii_lowercase();
    if !t.is_empty() {
        return t;
    }
    if kernel_id > 0 {
        return conn
            .query_row(
                "SELECT kernel_type FROM node_kernel WHERE id = ?1",
                params![kernel_id],
                |r| r.get::<_, String>(0),
            )
            .unwrap_or_default()
            .to_ascii_lowercase();
    }
    String::new()
}

/// Keys the inbound form models in settings/security/transport (plus
/// stored aliases). Mirrors MODELED_*_KEYS in the frontend presets:
/// on update, a modeled key absent from the payload was cleared by
/// the user and must not be resurrected from the stored object,
/// while every unmodeled stored key (fallbacks, imported client
/// knobs, ...) is preserved so an edit never silently deletes it.
/// An explicit `null` or `[]` in the payload clears even an
/// unmodeled key. Derived keys are never preserved: the backend
/// re-derives or dedicatedly preserves them, and a stale copy would
/// mismatch a changed private key / provider.
const MODELED_SETTINGS_KEYS: &[&str] = &[
    "uuid", "flow", "password", "method", "ssSubscriptionUsers",
    "snellVersion", "snellMode", "masquerade", "obfsPassword", "obfsType",
    "obfsMinPacketSize", "obfsMaxPacketSize", "geckoMinPacketSize",
    "geckoMaxPacketSize", "portHopping", "username",
    "alterId", "cipher", "decryption", "packetEncoding",
    "supportX25519Mlkem768", "udp", "udpOverTcp", "udpOverTcpVersion",
    "multiplex", "tcpFastOpen", "privateKey", "peerPrivateKey",
    "peerAddress", "mtu", "mieruMultiplexing", "mieruHandshakeMode",
    "paddingScheme", "idleSessionCheckInterval", "idleSessionTimeout",
    "minIdleSession", "quic", "congestionControl", "extraHeaders",
    "insecureConcurrency", "reuse", "userkey",
    "globalPadding", "authenticatedLength",
    "up", "down", "ignoreClientBandwidth", "bbrProfile", "hopInterval",
    "authTimeout", "zeroRtt", "heartbeat", "udpOverStream",
    "portRange", "trafficPattern", "dnsStrategy", "listen",
    "preSharedKey", "reserved", "keepalive", "dns", "allowedIps",
    "aid", "security", "obfs", "obfs_type", "gecko_min_packet_size",
    "gecko_max_packet_size", "minPacketSize", "maxPacketSize",
    "congestion", "congestion_control", "extra_headers",
    "insecure_concurrency", "udp-over-tcp", "udp_over_tcp",
    "userKey", "global_padding", "authenticated_length",
    "ignore_client_bandwidth", "bbr_profile", "hop_interval",
    "auth_timeout", "zero_rtt", "reduceRtt", "reduce-rtt",
    "udp_over_stream", "port-range", "traffic-pattern",
    "dns_strategy", "dns-strategy", "presharedKey", "pre_shared_key",
    "persistentKeepalive", "persistent-keepalive", "allowed_ips",
    "allowedIPs",
];
const DERIVED_SETTINGS_KEYS: &[&str] = &["publicKey", "peerPublicKey", "encryption"];
const MODELED_SECURITY_KEYS: &[&str] = &[
    "type", "sni", "alpn", "fingerprint", "certFingerprint", "certMode",
    "certFile", "keyFile", "realityDest", "realityPrivateKey",
    "realityShortIds", "realityMinClientVer", "realityXver",
    "shadowTlsPassword", "shadowTlsVersion", "shadowTlsHandshakeHost",
    "shadowTlsFingerprint", "acmeEmail", "acmeDns", "acmeDnsKey",
    "acmeDnsSecret", "serverName", "pinSHA256",
];
const DERIVED_SECURITY_KEYS: &[&str] = &["realityPublicKey", "acmeDnsSet"];
const MODELED_TRANSPORT_KEYS: &[&str] = &[
    "type", "path", "host", "headers", "maxEarlyData", "serviceName",
    "authority", "multiMode", "mode",
    "max_early_data", "max-early-data", "multi_mode",
];

fn merge_preserved_object(
    cur: &Value,
    new: Value,
    modeled: &[&str],
    derived: &[&str],
) -> Value {
    let Some(new_obj) = new.as_object() else {
        return new;
    };
    let mut out = serde_json::Map::new();
    if let Some(cur_obj) = cur.as_object() {
        for (k, v) in cur_obj {
            if modeled.contains(&k.as_str()) || derived.contains(&k.as_str()) {
                continue;
            }
            if v.is_null() {
                continue;
            }
            out.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in new_obj {
        // Explicit clear marker for modeled and unmodeled keys alike.
        // Empty string is kept: it carries meaning for some fields
        // (acmeDns "" = HTTP validation, password "" = regenerate).
        if v.is_null() || v.as_array().is_some_and(|a| a.is_empty()) {
            out.remove(k);
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    Value::Object(out)
}

/// Drop explicit-clear markers (`null` / `[]`) on create, where there
/// is nothing stored to clear.
fn strip_clear_markers(mut v: Value) -> Value {
    if let Some(obj) = v.as_object_mut() {
        obj.retain(|_, val| {
            !val.is_null() && !val.as_array().is_some_and(|a| a.is_empty())
        });
    }
    v
}

/// Saved-inbound response. A failed kernel sync (render error,
/// agent apply failure — e.g. sing-box refusing an ACME config)
/// must not read as plain success: the row is saved, so this is
/// code 0 with a warning `msg` (the form toasts non-default msg)
/// plus `syncError`, instead of silently keeping the old running
/// config while the UI claims 已下发.
fn ok_saved(id: i64, sync_error: Option<String>) -> ApiResult {
    match sync_error {
        None => ok(json!({ "id": id })),
        Some(e) => Json(flyx_common::api::ApiResponse {
            code: 0,
            msg: format!("已保存，但下发到节点失败（节点仍运行旧配置）: {e}"),
            ts: Utc::now().timestamp_millis(),
            data: Some(json!({ "id": id, "syncError": e })),
        }),
    }
}

/// Save-time same-node port overlap check: the candidate's main
/// port, Hysteria2 hopping range and Mieru portRange against
/// every other local inbound on the node (main/mux ports and
/// ranges). Enabled-vs-enabled and network-aware (TCP/UDP claims
/// on one number coexist; mux-backed inbounds share the public
/// mux port) — see render::check_port_overlap.
#[allow(clippy::too_many_arguments)]
fn validate_port_overlap(
    conn: &rusqlite::Connection,
    node_id: i64,
    candidate_id: i64,
    name: &str,
    protocol: &str,
    port: i64,
    mux_port: i64,
    transport: &Value,
    settings: &Value,
    enabled: bool,
) -> Result<(), String> {
    if node_id <= 0 {
        return Ok(());
    }
    // Mieru range must contain the main port (clients dial
    // inside the range; share links carry the main port).
    if protocol.trim().eq_ignore_ascii_case("mieru") {
        if let Some(range) = settings
            .get("portRange")
            .or_else(|| settings.get("port-range"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            let mut parts = range.split(['-', ':']);
            if let (Some(a), Some(b)) = (parts.next(), parts.next()) {
                if let (Ok(from), Ok(to)) =
                    (a.trim().parse::<i64>(), b.trim().parse::<i64>())
                {
                    if port < from || port > to {
                        return Err(format!(
                            "Mieru portRange {from}-{to} 必须包含入站端口 {port}，请调整端口或范围"
                        ));
                    }
                }
            }
        }
    }
    let candidate_occ =
        inbound_port_occupancy(protocol, port, mux_port, transport, settings)?;
    let mut stmt = conn
        .prepare(
            "SELECT id, name, protocol, port, mux_port, transport, settings, enabled
             FROM node_inbound
             WHERE node_id = ?1 AND source_id = 0 AND COALESCE(external, 0) = 0
               AND id != ?2",
        )
        .map_err(|e| format!("端口冲突检查失败: {e}"))?;
    let rows = stmt
        .query_map(params![node_id, candidate_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i32>(7)?,
            ))
        })
        .map_err(|e| format!("端口冲突检查失败: {e}"))?;
    let mut others = Vec::new();
    for row in rows {
        let (id, other_name, other_proto, other_port, other_mux, transport_s, settings_s, other_enabled) =
            row.map_err(|e| format!("端口冲突检查失败: {e}"))?;
        let other_transport: Value =
            serde_json::from_str(&transport_s).unwrap_or_else(|_| json!({}));
        let other_settings: Value =
            serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
        let occ = inbound_port_occupancy(
            &other_proto,
            other_port,
            other_mux,
            &other_transport,
            &other_settings,
        )
        .map_err(|e| format!("同节点入站 {id}（{other_name}）{e}"))?;
        others.push((id, other_name, other_enabled != 0, other_mux, occ));
    }
    check_port_overlap(
        (candidate_id, name, enabled, mux_port, &candidate_occ),
        &others,
    )
}

pub async fn inbound_create(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let mut kernel_id = i64_field(&req, &["kernelId"], 0);
    let mut node_id = i64_field(&req, &["nodeId"], 0);
    let kernel_type = str_field(&req, &["kernelType"]).to_ascii_lowercase();
    let name = str_field(&req, &["name"]);
    let protocol = str_field(&req, &["protocol"]);
    let mut port = i64_field(&req, &["port"], 0);
    if name.is_empty() || protocol.is_empty() || !(0..=65535).contains(&port) {
        return err_msg("入站名称、协议不能为空，且端口需在 1-65535 之间（留空自动分配）");
    }

    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if kernel_id <= 0 && node_id > 0 && !kernel_type.is_empty() {
        kernel_id = conn
            .query_row(
                "SELECT id FROM node_kernel WHERE node_id = ?1 AND kernel_type = ?2 LIMIT 1",
                params![node_id, kernel_type],
                |r| r.get(0),
            )
            .unwrap_or(0);
    }
    if kernel_id > 0 && node_id == 0 {
        node_id = conn
            .query_row("SELECT node_id FROM node_kernel WHERE id = ?1", params![kernel_id], |r| r.get(0))
            .unwrap_or(0);
    }

    // Port left empty in the UI: auto-allocate a free port from the
    // node's configured range (avoiding forwards/inbounds/mux/reserved).
    if port == 0 {
        if node_id <= 0 {
            return err_msg("端口留空自动分配需要先选择服务器/内核");
        }
        let port_spec: String = conn
            .query_row("SELECT port FROM node WHERE id = ?1", params![node_id], |r| r.get(0))
            .unwrap_or_else(|_| "1000-65535".into());
        match allocate_port(&conn, node_id, &port_spec, 0, None) {
            Ok(p) => port = p as i64,
            Err(e) => return err_msg(e),
        }
    }

    let now = Utc::now().timestamp_millis();
    let mut settings = strip_clear_markers(
        req.get("settings").cloned().unwrap_or_else(|| json!({})),
    );
    let mut security_val = strip_clear_markers(
        req.get("security").cloned().unwrap_or_else(|| json!({})),
    );
    ensure_inbound_credentials(&protocol, &mut settings, &mut security_val, None);
    drop(conn);
    if let Err(e) = ensure_vless_encryption(&state, node_id, &protocol, &mut settings, None).await {
        return err_msg(e);
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };

    {
        let ktype = resolve_kernel_type(&conn, kernel_id, &kernel_type);
        if let Err(e) = preserve_and_validate_acme(&mut security_val, None, &ktype) {
            return err_msg(e);
        }
    }
    let transport = strip_clear_markers(
        req.get("transport").cloned().unwrap_or_else(|| json!({})),
    )
    .to_string();
    let security = security_val.to_string();
    let extra = match parse_extra_payload(&req, None) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let share_address_mode = match parse_share_address_mode(&req, None) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    {
        let ktype = resolve_kernel_type(&conn, kernel_id, &kernel_type);
        let extra_val: Value = serde_json::from_str(&extra).unwrap_or_else(|_| json!({}));
        let transport_val: Value = serde_json::from_str(&transport).unwrap_or_else(|_| json!({}));
        if let Err(e) = validate_inbound_combo_pub(
            &ktype, &protocol, &transport_val, &security_val, &settings, &extra_val,
        ) {
            return err_msg(e);
        }
        if let Err(e) = validate_port_overlap(
            &conn,
            node_id,
            0,
            &name,
            &protocol,
            port,
            0,
            &transport_val,
            &settings,
            bool_field(&req, &["enabled"], true),
        ) {
            return err_msg(e);
        }
    }
    let outbound_id = i64_field(&req, &["outboundId"], 0);
    let split_rules = req
        .get("splitRules")
        .map(|v| v.to_string())
        .unwrap_or_else(|| "[]".into());
    let default_block = if bool_field(&req, &["defaultBlock"], false) { 1 } else { 0 };
    let outbound_ip_strategy = {
        let s = str_field(&req, &["outboundIpStrategy"]);
        if s.is_empty() { "auto".into() } else { s }
    };
    let listen = {
        let l = str_field(&req, &["listen"]);
        if l.is_empty() { "::".into() } else { l }
    };

    if let Err(e) = conn.execute(
        "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_address_mode, share_host, share_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, created_time, updated_time, rate_up_mbps, rate_down_mbps, tags, outbound_id, split_rules, default_block, outbound_ip_strategy)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
        params![
            kernel_id,
            node_id,
            name,
            protocol,
            listen,
            port,
            transport,
            security,
            settings.to_string(),
            extra,
            share_address_mode,
            str_field(&req, &["shareHost"]),
            i64_field(&req, &["sharePort"], 0),
            str_field(&req, &["remark"]),
            if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 },
            if bool_field(&req, &["acceptProxyProtocol"], false) { 1 } else { 0 },
            if bool_field(&req, &["relayWhitelist"], false) { 1 } else { 0 },
            str_field(&req, &["whitelistExtra"]),
            if bool_field(&req, &["enabled"], true) { 1 } else { 0 },
            now,
            i64_field(&req, &["rateUpMbps"], 0),
            i64_field(&req, &["rateDownMbps"], 0),
            encode_tags_field(&req),
            outbound_id,
            split_rules,
            default_block,
            outbound_ip_strategy,
        ],
    ) {
        return err_code(-2, format!("创建入站失败: {e}"));
    }
    let id = conn.last_insert_rowid();
    drop(conn);

    let mut sync_error = None;
    if kernel_id > 0 && state.ws.is_node_online(node_id).await {
        if let Err(e) = sync_node_kernel(&state, kernel_id).await {
            sync_error = Some(e.to_string());
        }
    }
    let ref_errors = sync_chain_referencers(&state, id).await;
    if sync_error.is_none() && !ref_errors.is_empty() {
        sync_error = Some(ref_errors.join("; "));
    }
    ok_saved(id, sync_error)
}

/// Transport on update: unmodeled stored keys preserved only when
/// the transport type is unchanged (they describe that transport).
fn merged_transport(req: &Value, cur_transport_s: &str) -> Value {
    let cur: Value = serde_json::from_str(cur_transport_s).unwrap_or_else(|_| json!({}));
    match req.get("transport") {
        Some(v) => {
            let same_type = v.get("type").and_then(|t| t.as_str())
                == cur.get("type").and_then(|t| t.as_str());
            if same_type {
                merge_preserved_object(&cur, v.clone(), MODELED_TRANSPORT_KEYS, &[])
            } else {
                strip_clear_markers(v.clone())
            }
        }
        None => cur,
    }
}

pub async fn inbound_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("入站ID不能为空");
    }
    let name = str_field(&req, &["name"]);
    let mut port = i64_field(&req, &["port"], 0);
    if name.is_empty() || !(0..=65535).contains(&port) {
        return err_msg("入站名称不能为空且端口需在 1-65535 之间（留空保留原端口）");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<InboundUpdateRow> = conn
        .query_row(
            "SELECT kernel_id, node_id, protocol, settings, security, outbound_id, split_rules, default_block, outbound_ip_strategy, port, extra, share_address_mode, share_host, transport, mux_port FROM node_inbound WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((kernel_id, node_id, protocol, cur_settings_s, cur_security_s, cur_outbound_id, cur_split_rules, cur_default_block, cur_ip_strategy, cur_port, cur_extra_s, cur_share_mode, cur_share_host, cur_transport_s, cur_mux_port)) = row else {
        return err_msg("入站不存在");
    };
    // Port cleared while editing keeps the current port: silently moving
    // an existing inbound would break every issued share link/subscription.
    // (Create is the path where an empty port auto-allocates.)
    if port == 0 {
        port = cur_port;
    }
    let now = Utc::now().timestamp_millis();

    let cur_settings: Value = serde_json::from_str(&cur_settings_s).unwrap_or_else(|_| json!({}));
    let cur_security: Value = serde_json::from_str(&cur_security_s).unwrap_or_else(|_| json!({}));
    // Server-side preservation (double insurance with the frontend
    // merge): unmodeled stored keys survive, modeled keys the form
    // cleared stay cleared, explicit null/[] clears anything.
    let mut settings = match req.get("settings") {
        Some(v) => merge_preserved_object(
            &cur_settings,
            v.clone(),
            MODELED_SETTINGS_KEYS,
            DERIVED_SETTINGS_KEYS,
        ),
        None => cur_settings.clone(),
    };
    if protocol == "shadowsocks" && !settings.get("method").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()) {
        if let Some(m) = cur_settings.get("method").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            settings["method"] = json!(m);
        }
    }
    let mut security_val = match req.get("security") {
        Some(v) => merge_preserved_object(
            &cur_security,
            v.clone(),
            MODELED_SECURITY_KEYS,
            DERIVED_SECURITY_KEYS,
        ),
        None => cur_security.clone(),
    };
    ensure_inbound_credentials(&protocol, &mut settings, &mut security_val, Some(&cur_security));
    // Toggling per-subscription SS users changes who knows the server
    // PSK: in shared mode every subscriber held it, in per-user mode
    // it must not remain valid for them (and vice versa). Rotate the
    // server password unless the operator already changed it.
    if protocol == "shadowsocks" {
        let cur_method = cur_settings.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let new_method = settings.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let was = ss_subscription_users_enabled(&cur_settings, cur_method);
        let now_on = ss_subscription_users_enabled(&settings, new_method);
        let cur_pw = cur_settings.get("password").and_then(|v| v.as_str()).unwrap_or("");
        let new_pw = settings.get("password").and_then(|v| v.as_str()).unwrap_or("");
        if was != now_on && !cur_pw.is_empty() && cur_pw == new_pw {
            let m = if new_method.is_empty() { "aes-256-gcm" } else { new_method };
            settings["password"] = json!(generate_ss2022_password(m));
        }
    }
    drop(conn);
    if let Err(e) =
        ensure_vless_encryption(&state, node_id, &protocol, &mut settings, Some(&cur_settings)).await
    {
        return err_msg(e);
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let outbound_id = if req.get("outboundId").is_some() {
        i64_field(&req, &["outboundId"], 0)
    } else {
        cur_outbound_id
    };
    let split_rules = req
        .get("splitRules")
        .map(|v| v.to_string())
        .unwrap_or(cur_split_rules);
    let default_block = if req.get("defaultBlock").is_some() {
        if bool_field(&req, &["defaultBlock"], false) { 1 } else { 0 }
    } else {
        cur_default_block
    };
    let outbound_ip_strategy = if req.get("outboundIpStrategy").is_some() {
        let s = str_field(&req, &["outboundIpStrategy"]);
        if s.is_empty() { "auto".into() } else { s }
    } else if cur_ip_strategy.is_empty() {
        "auto".into()
    } else {
        cur_ip_strategy
    };

    // Advanced config + share address mode: previously missing from
    // the UPDATE, so edits to both were silently discarded.
    let extra = match parse_extra_payload(&req, Some(&cur_extra_s)) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let share_host_eff = if req.get("shareHost").is_some() {
        str_field(&req, &["shareHost"])
    } else {
        cur_share_host.clone()
    };
    let share_address_mode = {
        // Validate custom mode against the effective host.
        let mut probe = req.clone();
        if let Some(obj) = probe.as_object_mut() {
            obj.insert("shareHost".into(), json!(share_host_eff));
        }
        match parse_share_address_mode(&probe, Some(&cur_share_mode)) {
            Ok(v) => v,
            Err(e) => return err_msg(e),
        }
    };
    {
        let ktype = resolve_kernel_type(
            &conn,
            kernel_id,
            &str_field(&req, &["kernelType"]),
        );
        let extra_val: Value = serde_json::from_str(&extra).unwrap_or_else(|_| json!({}));
        let transport_val = merged_transport(&req, &cur_transport_s);
        if let Err(e) = validate_inbound_combo_pub(
            &ktype, &protocol, &transport_val, &security_val, &settings, &extra_val,
        ) {
            return err_msg(e);
        }
        if let Err(e) = validate_port_overlap(
            &conn,
            node_id,
            id,
            &name,
            &protocol,
            port,
            cur_mux_port,
            &transport_val,
            &settings,
            bool_field(&req, &["enabled"], true),
        ) {
            return err_msg(e);
        }
        if let Err(e) =
            preserve_and_validate_acme(&mut security_val, Some(&cur_security), &ktype)
        {
            return err_msg(e);
        }
    }

    let _ = conn.execute(
        "UPDATE node_inbound SET name = ?1, port = ?2, listen = ?3, transport = ?4, security = ?5, settings = ?6, share_host = ?7, share_port = ?8, remark = ?9, relay_only = ?10, accept_proxy_protocol = ?11, relay_whitelist = ?12, whitelist_extra = ?13, enabled = ?14, rate_up_mbps = ?15, rate_down_mbps = ?16, tags = ?17, outbound_id = ?18, split_rules = ?19, default_block = ?20, outbound_ip_strategy = ?21, updated_time = ?22, extra = ?23, share_address_mode = ?24 WHERE id = ?25",
        params![
            name,
            port,
            {
                let l = str_field(&req, &["listen"]);
                if l.is_empty() { "::".into() } else { l }
            },
            merged_transport(&req, &cur_transport_s).to_string(),
            security_val.to_string(),
            settings.to_string(),
            str_field(&req, &["shareHost"]),
            i64_field(&req, &["sharePort"], 0),
            str_field(&req, &["remark"]),
            if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 },
            if bool_field(&req, &["acceptProxyProtocol"], false) { 1 } else { 0 },
            if bool_field(&req, &["relayWhitelist"], false) { 1 } else { 0 },
            str_field(&req, &["whitelistExtra"]),
            if bool_field(&req, &["enabled"], true) { 1 } else { 0 },
            i64_field(&req, &["rateUpMbps"], 0),
            i64_field(&req, &["rateDownMbps"], 0),
            encode_tags_field(&req),
            outbound_id,
            split_rules,
            default_block,
            outbound_ip_strategy,
            now,
            extra,
            share_address_mode,
            id,
        ],
    );
    drop(conn);

    let mut sync_error = None;
    if kernel_id > 0 && state.ws.is_node_online(node_id).await {
        if let Err(e) = sync_node_kernel(&state, kernel_id).await {
            sync_error = Some(e.to_string());
        }
    }
    let ref_errors = sync_chain_referencers(&state, id).await;
    if sync_error.is_none() && !ref_errors.is_empty() {
        sync_error = Some(ref_errors.join("; "));
    }
    ok_saved(id, sync_error)
}

/// Re-sync kernels whose inbounds chain to `target_id` (default
/// outbound or a proxy split rule). Target edit/disable/delete must
/// re-render referencers — otherwise their running config keeps the
/// stale chain outbound (old endpoint/credentials) indefinitely.
/// A deleted/disabled/SSRF-rejected target renders as block.
/// Returns one message per failed referencer sync so callers can
/// surface it instead of claiming the change was delivered.
async fn sync_chain_referencers(state: &AppState, target_id: i64) -> Vec<String> {
    let kernels: Vec<(i64, i64)> = {
        let Ok(conn) = state.db.get() else {
            return vec!["数据库错误，链式引用入站未下发".into()];
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT kernel_id, node_id, outbound_id, split_rules FROM node_inbound WHERE kernel_id > 0 AND id != ?1",
        ) else {
            return vec!["数据库错误，链式引用入站未下发".into()];
        };
        let rows: Vec<(i64, i64, i64, String)> = match stmt.query_map(params![target_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        }) {
            Ok(it) => it.flatten().collect(),
            Err(_) => return vec!["数据库错误，链式引用入站未下发".into()],
        };
        let mut seen = std::collections::HashSet::new();
        rows.into_iter()
            .filter(|(_, _, outbound_id, split_rules)| {
                *outbound_id == target_id
                    || serde_json::from_str::<Value>(split_rules)
                        .ok()
                        .and_then(|v| v.as_array().cloned())
                        .is_some_and(|rules| {
                            rules.iter().any(|r| {
                                r.get("action").and_then(|a| a.as_str()) == Some("proxy")
                                    && r.get("outboundId").and_then(|a| a.as_i64())
                                        == Some(target_id)
                            })
                        })
            })
            .map(|(kid, nid, _, _)| (kid, nid))
            .filter(|pair| seen.insert(*pair))
            .collect()
    };
    let mut errors = Vec::new();
    for (kid, nid) in kernels {
        if state.ws.is_node_online(nid).await {
            if let Err(e) = sync_node_kernel(state, kid).await {
                tracing::warn!(kernel_id = kid, target = target_id, error = %e, "sync chain referencer failed");
                errors.push(format!("链式引用入站下发失败: {e}"));
            }
        }
    }
    errors
}

pub async fn inbound_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let (row, relay_nodes) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let row: Option<(i64, i64)> = tx
            .query_row("SELECT kernel_id, node_id FROM node_inbound WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .ok()
            .flatten();

        let relays: Vec<(i64, i64)> = tx
            .prepare(
                "SELECT nir.forward_id, COALESCE(fp.node_id, 0)
                 FROM node_inbound_relay nir
                 LEFT JOIN forward_port fp ON fp.forward_id = nir.forward_id
                 WHERE nir.inbound_id = ?1 AND nir.managed = 1",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map(params![id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();

        let mut r_nodes = HashSet::new();
        for (fid, nid) in relays {
            if nid > 0 {
                r_nodes.insert(nid);
            }
            let _ = tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![fid]);
            let _ = tx.execute("DELETE FROM nft_rule_binding WHERE forward_id = ?1", params![fid]);
            let _ = tx.execute("DELETE FROM nft_counter_state WHERE forward_id = ?1", params![fid]);
            let _ = tx.execute("DELETE FROM forward WHERE id = ?1", params![fid]);
        }
        if row.is_none() {
            return err_msg("入站不存在");
        }
        let _ = tx.execute("DELETE FROM node_inbound_relay WHERE inbound_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM node_inbound_counter WHERE inbound_id = ?1", params![id]);
        match tx.execute("DELETE FROM node_inbound WHERE id = ?1", params![id]) {
            Ok(0) => return err_msg("入站不存在"),
            Ok(_) => {}
            Err(e) => return err_code(-2, format!("删除入站失败: {e}")),
        }
        if let Err(e) = tx.commit() {
            return err_code(-2, format!("提交入站删除失败: {e}"));
        }
        (row, r_nodes)
    };

    for nid in relay_nodes {
        if state.ws.is_node_online(nid).await {
            let _ = sync_node_nft_forwards(&state, nid).await;
        }
    }
    if let Some((kid, nid)) = row {
        if kid > 0 && state.ws.is_node_online(nid).await {
            let _ = sync_node_kernel(&state, kid).await;
        }
    }
    let _ = sync_chain_referencers(&state, id).await;
    ok_empty()
}

pub async fn inbound_batch_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let mut success_count = 0usize;
    let mut failures: Vec<Value> = Vec::new();
    for id in ids {
        let resp = inbound_delete(State(state.clone()), Json(json!({"id": id}))).await;
        if resp.0.code == 0 {
            success_count += 1;
        } else {
            failures.push(json!({ "id": id, "message": resp.0.msg }));
        }
    }
    ok(json!({
        "successCount": success_count,
        "failCount": failures.len(),
        "failures": failures,
    }))
}

pub async fn inbound_toggle(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let enabled = bool_field(&req, &["enabled"], true);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<(i64, i64)> = conn
        .query_row("SELECT kernel_id, node_id FROM node_inbound WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()
        .ok()
        .flatten();
    if row.is_none() {
        return err_msg("入站不存在");
    }
    match conn.execute(
        "UPDATE node_inbound SET enabled = ?1 WHERE id = ?2",
        params![if enabled { 1 } else { 0 }, id],
    ) {
        Ok(0) => return err_msg("入站不存在"),
        Ok(_) => {}
        Err(e) => return err_code(-2, format!("更新入站状态失败: {e}")),
    }
    drop(conn);
    if let Some((kid, nid)) = row {
        if kid > 0 && state.ws.is_node_online(nid).await {
            let _ = sync_node_kernel(&state, kid).await;
        }
    }
    let _ = sync_chain_referencers(&state, id).await;
    ok_empty()
}

pub async fn inbound_batch_toggle(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let enabled = bool_field(&req, &["enabled"], true);
    let mut success_count = 0usize;
    let mut failures: Vec<Value> = Vec::new();
    for id in ids {
        let resp =
            inbound_toggle(State(state.clone()), Json(json!({"id": id, "enabled": enabled}))).await;
        if resp.0.code == 0 {
            success_count += 1;
        } else {
            failures.push(json!({ "id": id, "message": resp.0.msg }));
        }
    }
    ok(json!({
        "successCount": success_count,
        "failCount": failures.len(),
        "failures": failures,
    }))
}

pub async fn inbound_tags(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let tags = encode_tags_field(&req);
    if let Ok(conn) = state.db.get() {
        for id in ids {
            let _ = conn.execute("UPDATE node_inbound SET tags = ?1 WHERE id = ?2", params![tags, id]);
        }
    }
    ok_empty()
}

pub async fn inbound_split(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("入站ID不能为空");
    }
    let rules_val = req
        .get("splitRules")
        .or_else(|| req.get("rules"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    let Some(rules_arr) = rules_val.as_array() else {
        return err_msg("分流规则必须是数组");
    };
    let default_block = if bool_field(&req, &["defaultBlock"], false) { 1 } else { 0 };
    let outbound_id = i64_field(&req, &["outboundId"], 0);
    let outbound_ip_strategy = {
        let s = str_field(&req, &["outboundIpStrategy"]);
        if s.is_empty() { "auto".into() } else { s }
    };
    // Every chain target named by the default exit or a proxy rule.
    let mut target_ids: Vec<i64> = Vec::new();
    if outbound_id > 0 {
        target_ids.push(outbound_id);
    }
    for rule in rules_arr {
        match rule.get("action").and_then(|a| a.as_str()) {
            Some("direct") | Some("block") => {}
            Some("proxy") => {
                let tid = rule.get("outboundId").and_then(|a| a.as_i64()).unwrap_or(0);
                if tid <= 0 {
                    return err_msg("分流规则的 proxy 去向缺少目标入站");
                }
                target_ids.push(tid);
            }
            _ => return err_msg("分流规则 action 必须是 direct/block/proxy"),
        }
    }
    let chain_configured = default_block == 1 || !target_ids.is_empty() || !rules_arr.is_empty();
    let (kernel_id, node_id) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let row: Option<(i64, i64)> = conn
            .query_row("SELECT kernel_id, node_id FROM node_inbound WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .ok()
            .flatten();
        let Some((kernel_id, node_id)) = row else {
            return err_msg("入站不存在");
        };
        if chain_configured {
            // Mirror the chain renderer: only xray/sing-box sources can
            // chain, and snell/mieru/wireguard can never be dialed
            // (xray also cannot dial hysteria2/tuic/anytls/naive).
            let source_kernel = resolve_kernel_type(&conn, kernel_id, "");
            let supported: &[&str] = match source_kernel.as_str() {
                "xray" => &["vless", "vmess", "trojan", "shadowsocks", "socks", "http"],
                "singbox" => &[
                    "vless", "vmess", "trojan", "shadowsocks", "socks", "http",
                    "hysteria2", "tuic", "anytls", "naive",
                ],
                _ => {
                    return err_msg(
                        "该入站的内核不支持链式代理/分流（仅 Xray / sing-box 支持），请清空去向与分流规则",
                    );
                }
            };
            for tid in &target_ids {
                if *tid == id {
                    return err_msg("链式代理目标不能是入站自身");
                }
                let proto: Option<String> = conn
                    .query_row(
                        "SELECT protocol FROM node_inbound WHERE id = ?1",
                        params![tid],
                        |r| r.get(0),
                    )
                    .optional()
                    .ok()
                    .flatten();
                let Some(proto) = proto else {
                    return err_msg(format!("链式代理目标入站 {tid} 不存在，请重新选择"));
                };
                if !supported.contains(&proto.trim().to_ascii_lowercase().as_str()) {
                    return err_msg(format!(
                        "目标入站 {tid} 的协议 {proto} 不能作为 {source_kernel} 链式出站（支持: {}）",
                        supported.join("/")
                    ));
                }
            }
        }
        match conn.execute(
            "UPDATE node_inbound SET split_rules = ?1, default_block = ?2, outbound_id = ?3, outbound_ip_strategy = ?4, updated_time = ?5 WHERE id = ?6",
            params![rules_val.to_string(), default_block, outbound_id, outbound_ip_strategy, Utc::now().timestamp_millis(), id],
        ) {
            Ok(0) => return err_msg("入站不存在"),
            Ok(_) => {}
            Err(e) => return err_code(-2, format!("保存分流失败: {e}")),
        }
        (kernel_id, node_id)
    };
    // A failed sync must not read as success: the row is saved but the
    // node still runs the old routing, so return an error the UI
    // toasts (and keeps the dialog open) instead of 已保存并下发.
    let mut errors: Vec<String> = Vec::new();
    if kernel_id > 0 && state.ws.is_node_online(node_id).await {
        if let Err(e) = sync_node_kernel(&state, kernel_id).await {
            errors.push(e.to_string());
        }
    }
    errors.extend(sync_chain_referencers(&state, id).await);
    if !errors.is_empty() {
        return err_msg(format!(
            "已保存，但下发到节点失败（节点仍运行旧配置）: {}",
            errors.join("; ")
        ));
    }
    ok_empty()
}

pub async fn inbound_reset_traffic(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE node_inbound SET upload_bytes = 0, download_bytes = 0 WHERE id = ?1",
            params![id],
        );
    }
    ok_empty()
}

pub async fn inbound_regenerate(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<(i64, i64, String, String, String)> = conn
        .query_row(
            "SELECT kernel_id, node_id, protocol, settings, security FROM node_inbound WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .ok()
        .flatten();
    if let Some((kid, nid, protocol, settings_s, security_s)) = row {
        let mut settings: Value = serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
        let mut security: Value = serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
        if settings.get("uuid").is_some() {
            settings["uuid"] = json!(Uuid::new_v4().to_string());
        }
        if protocol == "shadowsocks" {
            let method = settings
                .get("method")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("2022-blake3-aes-128-gcm")
                .to_string();
            settings["method"] = json!(&method);
            settings["password"] = json!(generate_ss2022_password(&method));
        } else if protocol == "wireguard" {
            let (sk, pk) = generate_wireguard_keypair();
            settings["privateKey"] = json!(sk);
            settings["publicKey"] = json!(pk);
        } else if settings.get("password").is_some() {
            settings["password"] = json!(Uuid::new_v4().simple().to_string());
        }
        if security
            .get("type")
            .and_then(|v| v.as_str())
            .is_some_and(|t| t.eq_ignore_ascii_case("reality"))
        {
            let (sk, pk) = generate_reality_keypair();
            security["realityPrivateKey"] = json!(sk);
            security["realityPublicKey"] = json!(pk);
            security["realityShortIds"] = json!([generate_reality_short_id()]);
        } else if security
            .get("type")
            .and_then(|v| v.as_str())
            .is_some_and(|t| t.eq_ignore_ascii_case("shadowtls"))
        {
            security["shadowTlsPassword"] = json!(Uuid::new_v4().simple().to_string());
        }
        let _ = conn.execute(
            "UPDATE node_inbound SET settings = ?1, security = ?2, updated_time = ?3 WHERE id = ?4",
            params![settings.to_string(), security.to_string(), Utc::now().timestamp_millis(), id],
        );
        drop(conn);
        if kid > 0 && state.ws.is_node_online(nid).await {
            let _ = sync_node_kernel(&state, kid).await;
        }
    }
    ok_empty()
}

pub async fn inbound_share(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row = conn
        .query_row(
            "SELECT ib.name, ib.protocol, COALESCE(ib.share_host, ''),
                    CASE WHEN ib.share_port > 0 THEN ib.share_port ELSE ib.port END,
                    ib.settings, ib.transport, ib.security, ib.extra, ib.remark,
                    ib.relay_only, ib.accept_proxy_protocol,
                    COALESCE(ib.share_address_mode, 'auto'),
                    COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''),
                    COALESCE(n.server_ip_v6, ''), ib.source_id, COALESCE(ib.external, 0)
             FROM node_inbound ib LEFT JOIN node n ON n.id = ib.node_id WHERE ib.id = ?1",
            params![id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, i32>(9)? != 0,
                    r.get::<_, i32>(10)? != 0,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                    r.get::<_, i64>(15)?,
                    r.get::<_, i32>(16)? != 0,
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    let Some((
        name, protocol, share_host, port, settings_s, transport_s, security_s, extra_s, remark,
        relay_only_flag, accept_proxy_protocol, share_mode, server_ip, server_ip_v4, server_ip_v6,
        source_id, external_flag,
    )) = row
    else {
        return err_msg("入站不存在");
    };
    // Same口径 as subscriptions: relayOnly (or PROXY-protocol accept)
    // must never expose the direct address, including to the admin
    // share preview — otherwise the preview leaks exactly what the
    // relay is meant to hide.
    let relay_only = relay_only_flag || accept_proxy_protocol;
    let settings: Value = serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
    let mut extra = normalize_extra(&serde_json::from_str(&extra_s).unwrap_or_else(|_| json!({})));
    // Imported/external nodes keep their upstream credential; the
    // admin client must never be presented to them.
    let is_external = external_flag || source_id > 0;
    if is_external {
        if !extra.is_object() {
            extra = json!({});
        }
        extra["_external"] = json!(true);
        extra["_sourceId"] = json!(source_id);
    }
    let base = ShareNode {
        id,
        name: name.clone(),
        protocol: protocol.clone(),
        server: String::new(),
        port: 0,
        settings,
        transport: serde_json::from_str(&transport_s).unwrap_or_else(|_| json!({})),
        security: serde_json::from_str(&security_s).unwrap_or_else(|_| json!({})),
        extra: extra.clone(),
        region: String::new(),
        tags: String::new(),
        remark,
    };
    // Direct-share links use the dedicated admin client credential, which
    // is rendered into every inbound's client list; the inbound's own
    // settings credential is no longer a usable client credential.
    let admin_cred = admin_client_credential(&conn);
    let (cred_uuid, cred_password, cred_username): (Option<&str>, Option<&str>, Option<&str>) =
        if is_external {
            (None, None, None)
        } else {
            (Some(&admin_cred.uuid), Some(&admin_cred.password), Some("admin"))
        };

    let make_entry = |node: &ShareNode, kind: &str, fell_back: bool| -> Value {
        // Snell has no common link format (Surge line only) and
        // WireGuard is shared as a config file; both get uri="" so
        // the UI offers the right copy action.
        let uri = if matches!(node.protocol.as_str(), "snell" | "wireguard") {
            String::new()
        } else {
            build_share_uri(node, cred_uuid, cred_password, cred_username).unwrap_or_default()
        };
        let mihomo = crate::kernel::subscription::render_mihomo_proxy_yaml(
            node, cred_uuid, cred_password, cred_username,
        );
        let surge = render_surge_proxy_line(node, cred_uuid, cred_password, cred_username);
        let conf = if node.protocol == "wireguard" {
            wireguard_client_conf(node)
        } else {
            String::new()
        };
        json!({
            "kind": kind,
            "name": node.name,
            "host": node.server,
            "port": node.port,
            "uri": uri,
            "mihomo": mihomo,
            "surge": surge,
            "conf": conf,
            "direct": kind == "direct",
            "shareAddressMode": share_mode,
            "shareAddressFallback": fell_back,
        })
    };

    let mut entries: Vec<Value> = Vec::new();
    if !relay_only {
        let (resolved, fell_back) = resolve_share_address(
            &share_mode,
            &share_host,
            &server_ip,
            &server_ip_v4,
            &server_ip_v6,
        );
        let server = if !resolved.is_empty() {
            resolved
        } else {
            extra
                .get("server")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        if !server.is_empty() && port > 0 && port <= 65535 {
            let direct = ShareNode {
                server,
                port: port as u16,
                ..base.clone()
            };
            entries.push(make_entry(&direct, "direct", fell_back));
        }
    }
    // Relay entries (enabled forwards with a hop-0 entry), same
    // selection as subscription rendering.
    let relay_rows: Vec<(String, String, i64, String, String)> = conn
        .prepare(
            "SELECT r.name, r.share_host, COALESCE(fp.port, 0),
                    COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, '')
             FROM node_inbound_relay r
             JOIN forward f ON f.id = r.forward_id AND f.status = 1
             LEFT JOIN forward_port fp ON fp.forward_id = r.forward_id AND fp.hop_index = 0
             LEFT JOIN node n ON n.id = fp.node_id
             WHERE r.inbound_id = ?1 ORDER BY r.id ASC",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(params![id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    for (relay_name, relay_share_host, relay_port, relay_ip, relay_v4) in relay_rows {
        let host = [relay_share_host, relay_v4, relay_ip]
            .into_iter()
            .map(|h| h.trim().to_string())
            .find(|h| !h.is_empty())
            .unwrap_or_default();
        if host.is_empty() || relay_port <= 0 || relay_port > 65535 {
            continue;
        }
        let mut relay_base = base.clone();
        // Port hopping is landing-side only; relay entries are a
        // single forwarded port.
        if let Some(obj) = relay_base.settings.as_object_mut() {
            obj.remove("portHopping");
            obj.remove("ports");
            obj.remove("mport");
        }
        let relay_node = ShareNode {
            name: if relay_name.trim().is_empty() {
                name.clone()
            } else {
                relay_name
            },
            server: host,
            port: relay_port as u16,
            ..relay_base
        };
        entries.push(make_entry(&relay_node, "relay", false));
    }
    ok(json!(entries))
}

/// WireGuard client config for the inbound's single peer (the peer
/// private key is the client half, rendered only into admin share /
/// subscriptions the admin entitled — same as before).
fn wireguard_client_conf(node: &ShareNode) -> String {
    let get = |key: &str| {
        node.settings
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let client_key = get("peerPrivateKey");
    let server_key = get("publicKey");
    if client_key.is_empty() || server_key.is_empty() {
        return String::new();
    }
    let address = {
        let a = get("peerAddress");
        if a.is_empty() {
            "10.0.0.2/32".to_string()
        } else if a.contains('/') {
            a
        } else if a.contains(':') {
            format!("{a}/128")
        } else {
            format!("{a}/32")
        }
    };
    let endpoint = if node.server.contains(':') && !node.server.starts_with('[') {
        format!("[{}]:{}", node.server, node.port)
    } else {
        format!("{}:{}", node.server, node.port)
    };
    let mut conf = format!(
        "[Interface]\nPrivateKey = {client_key}\nAddress = {address}\nDNS = 1.1.1.1\n"
    );
    if let Some(mtu) = node.settings.get("mtu").and_then(|v| v.as_i64()).filter(|v| *v > 0) {
        conf.push_str(&format!("MTU = {mtu}\n"));
    }
    conf.push_str(&format!(
        "\n[Peer]\nPublicKey = {server_key}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
    ));
    conf
}

pub async fn inbound_import(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let text = str_field(&req, &["text", "content", "links"]);
    let parsed = parse_import_text(&text);
    if parsed.is_empty() {
        return err_msg("未识别到有效的代理节点");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let relay_only = if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 };
    let tags = req
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|t| t.as_str())
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|| str_field(&req, &["tags"]));
    let mut created = Vec::new();
    for node in parsed {
        let extra = json!({ "server": node.server });
        if conn
            .execute(
                "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_host, enabled, external, relay_only, tags, created_time, updated_time)
                 VALUES (0, 0, ?1, ?2, '::', ?3, ?4, ?5, ?6, ?7, ?8, 1, 1, ?9, ?10, ?11, ?11)",
                params![
                    node.name,
                    node.protocol,
                    node.port as i64,
                    node.transport.to_string(),
                    node.security.to_string(),
                    node.settings.to_string(),
                    extra.to_string(),
                    node.server,
                    relay_only,
                    tags,
                    now,
                ],
            )
            .is_ok()
        {
            created.push(conn.last_insert_rowid());
        }
    }
    ok(json!({ "created": created, "errors": [] }))
}

pub async fn inbound_external_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    let host = str_field(&req, &["host", "server", "shareHost"]);
    let port = i64_field(&req, &["port"], 0);
    let remark = str_field(&req, &["remark"]);
    let relay_only = if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 };
    let tags = req
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|t| t.as_str())
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|| str_field(&req, &["tags"]));
    if let Ok(conn) = state.db.get() {
        let now = Utc::now().timestamp_millis();
        let existing_settings: String = conn
            .query_row(
                "SELECT settings FROM node_inbound WHERE id = ?1 AND (COALESCE(external, 0) = 1 OR source_id > 0)",
                params![id],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "{}".into());
        let mut settings: Value = serde_json::from_str(&existing_settings).unwrap_or_else(|_| json!({}));
        let method = str_field(&req, &["method"]);
        let password = str_field(&req, &["password"]);
        if !method.is_empty() {
            settings["method"] = json!(method);
        }
        if !password.is_empty() {
            settings["password"] = json!(password);
        }
        let _ = conn.execute(
            "UPDATE node_inbound SET name = ?1, share_host = ?2, port = ?3, remark = ?4, relay_only = ?5, settings = ?6, tags = CASE WHEN ?7 != '' THEN ?7 ELSE tags END, updated_time = ?8
             WHERE id = ?9 AND (COALESCE(external, 0) = 1 OR source_id > 0)",
            params![name, host, port, remark, relay_only, settings.to_string(), tags, now, id],
        );
    }
    ok_empty()
}

/// UDP-only inbounds have no honest TCP connect probe from the
/// panel; they are reported skipped instead of fake-failing.
fn inbound_probe_skipped(protocol: &str, transport_json: &str) -> bool {
    if matches!(protocol, "hysteria2" | "tuic" | "wireguard") {
        return true;
    }
    serde_json::from_str::<Value>(transport_json)
        .ok()
        .and_then(|v| {
            v.get("type")
                .and_then(|t| t.as_str())
                .map(|t| t.eq_ignore_ascii_case("udp"))
        })
        .unwrap_or(false)
}

/// Panel-side TCP reachability probe for inbounds (the Dashboard
/// "节点连不上"口径: from the panel server). Results persist in
/// inbound_probe_result so inbound_list / Dashboard show the last
/// check without a manual probe, across panel restarts.
pub(crate) async fn probe_and_store_inbounds(
    state: &AppState,
    ids: &[i64],
) -> serde_json::Map<String, Value> {
    // (id, host, port, protocol, transport)
    let targets: Vec<(i64, String, i64, String, String)> = if let Ok(conn) = state.db.get() {
        let base = "SELECT ib.id,
                           COALESCE(NULLIF(ib.share_host, ''), NULLIF(n.server_ip_v4, ''), n.server_ip, ''),
                           CASE WHEN ib.mux_port > 0 THEN ib.mux_port
                                WHEN ib.share_port > 0 THEN ib.share_port
                                ELSE ib.port END,
                           ib.protocol, ib.transport
                    FROM node_inbound ib LEFT JOIN node n ON n.id = ib.node_id
                    WHERE ib.enabled = 1";
        if ids.is_empty() {
            conn.prepare(&format!("{base} ORDER BY ib.id ASC LIMIT 200"))
                .ok()
                .and_then(|mut stmt| {
                    stmt.query_map([], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })
                    .ok()
                    .map(|it| it.flatten().collect())
                })
                .unwrap_or_default()
        } else {
            ids.iter()
                .filter_map(|id| {
                    conn.query_row(
                        &format!("{base} AND ib.id = ?1"),
                        params![id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .ok()
                })
                .collect()
        }
    } else {
        Vec::new()
    };

    let checked_at = Utc::now().timestamp_millis();
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(20));
    let mut join = tokio::task::JoinSet::new();
    for (id, host, port, protocol, transport) in targets {
        let sem = semaphore.clone();
        join.spawn(async move {
            let _permit = sem.acquire_owned().await;
            if inbound_probe_skipped(&protocol, &transport) {
                return (
                    id,
                    json!({
                        "ok": false, "skipped": true, "checkedAt": checked_at,
                        "error": "UDP 协议无 TCP 探测",
                    }),
                );
            }
            if host.trim().is_empty() || !(1..=65535).contains(&port) {
                return (
                    id,
                    json!({
                        "ok": false, "skipped": true, "checkedAt": checked_at,
                        "error": "缺少可探测地址或端口",
                    }),
                );
            }
            let start = std::time::Instant::now();
            let (ok_conn, error) = match resolve_public_host_port(host.trim(), port as u16).await {
                Ok(addr) => match tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                {
                    Ok(Ok(_)) => (true, String::new()),
                    Ok(Err(e)) => (false, e.to_string()),
                    Err(_) => (false, "连接超时".to_string()),
                },
                Err(e) => (false, e),
            };
            let ms = (start.elapsed().as_secs_f64() * 1000.0).round();
            (
                id,
                json!({
                    "ok": ok_conn, "skipped": false, "latencyMs": ms,
                    "error": error, "checkedAt": checked_at,
                }),
            )
        });
    }
    let mut out = serde_json::Map::new();
    while let Some(joined) = join.join_next().await {
        if let Ok((id, probe)) = joined {
            out.insert(id.to_string(), probe);
        }
    }
    if let Ok(conn) = state.db.get() {
        for (id, probe) in &out {
            let _ = conn.execute(
                "INSERT INTO inbound_probe_result
                    (inbound_id, ok, skipped, latency_ms, loss_pct, error, checked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(inbound_id) DO UPDATE SET
                    ok = excluded.ok, skipped = excluded.skipped,
                    latency_ms = excluded.latency_ms, loss_pct = excluded.loss_pct,
                    error = excluded.error, checked_at = excluded.checked_at",
                params![
                    id.parse::<i64>().unwrap_or(0),
                    if probe["ok"].as_bool().unwrap_or(false) { 1 } else { 0 },
                    if probe["skipped"].as_bool().unwrap_or(false) { 1 } else { 0 },
                    probe["latencyMs"].as_f64(),
                    probe["lossPct"].as_f64(),
                    probe["error"].as_str().unwrap_or(""),
                    checked_at,
                ],
            );
        }
    }
    out
}

static LAST_INBOUND_PROBE_ROUND_MS: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(0);

/// Periodic inbound probe for Dashboard freshness (every ~3min,
/// claimed from the minute tick in jobs.rs).
pub(crate) async fn probe_inbounds_periodic(state: &AppState) {
    let now = Utc::now().timestamp_millis();
    let prev = LAST_INBOUND_PROBE_ROUND_MS.load(std::sync::atomic::Ordering::SeqCst);
    if prev != 0 && now - prev < 180_000 {
        return;
    }
    if LAST_INBOUND_PROBE_ROUND_MS
        .compare_exchange(
            prev,
            now,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        return;
    }
    let _ = probe_and_store_inbounds(state, &[]).await;
}

pub async fn inbound_probe(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    ok(Value::Object(probe_and_store_inbounds(&state, &ids).await))
}

pub async fn inbound_sub_info(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let reset = bool_field(&req, &["reset"], false);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let mut token = crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "global_sub_token").unwrap_or_default();
    if reset {
        // Resetting only the token left previously distributed global
        // client configurations working; rotate the credential too
        // and push it to kernels.
        rotate_client_credential(&conn, "global");
        if let Some(Extension(u)) = &auth {
            crate::db::record_audit(&conn, u.user_id, &u.username, "global_subscription.reset", "", "");
        }
        drop(conn);
        let st = state.clone();
        tokio::spawn(async move {
            sync_all_kernels(&st).await;
        });
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        token = Uuid::new_v4().simple().to_string();
        if let Ok(enc) = state.master_key.encrypt_config_value("global_sub_token", &token) {
            let _ = crate::db::set_config_value(&conn, "global_sub_token", &enc);
        }
        return ok(json!({
            "token": token,
            "path": format!("/api/v1/open_api/sub/{token}"),
        }));
    }
    if token.is_empty() {
        token = Uuid::new_v4().simple().to_string();
        if let Ok(enc) = state.master_key.encrypt_config_value("global_sub_token", &token) {
            let _ = crate::db::set_config_value(&conn, "global_sub_token", &enc);
        }
    }
    ok(json!({
        "token": token,
        "path": format!("/api/v1/open_api/sub/{token}"),
    }))
}


/// Rotate the admin or global client credential (uuid+password)
/// rendered into every local inbound, then sync kernels. This is the
/// revocation path for previously distributed admin/global configs.
pub async fn credential_rotate(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let target = str_field(&req, &["target"]);
    let prefix = match target.as_str() {
        "admin" => "admin",
        "global" => "global",
        _ => return err_msg("target 必须是 admin 或 global"),
    };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    rotate_client_credential(&conn, prefix);
    if let Some(Extension(u)) = &auth {
        crate::db::record_audit(&conn, u.user_id, &u.username, "credential.rotate", "", prefix);
    }
    drop(conn);
    let st = state.clone();
    tokio::spawn(async move {
        sync_all_kernels(&st).await;
    });
    ok(json!({ "target": prefix, "rotated": true }))
}

/// One leg of a relay line to probe on demand.
struct RelayHopTarget {
    from_node_id: i64,
    from_name: String,
    to_name: String,
    host: String,
    port: u16,
}

/// Everything a relay probe needs, collected synchronously so no
/// pooled connection is held across the network probes.
struct RelayProbePlan {
    entry_node_id: i64,
    entry_name: String,
    hops: Vec<RelayHopTarget>,
    /// (name, pinned, latest entry test-point sample)
    points: Vec<(String, bool, Option<(f64, f64, bool, i64)>)>,
}

/// Split `host:port` / `[v6]:port` / bare host. Port defaults to 443.
fn parse_host_port(addr: &str) -> (String, u16) {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            return (host.to_string(), port.parse().unwrap_or(443));
        }
        return (a.trim_matches(['[', ']']).to_string(), 443);
    }
    match a.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            (host.to_string(), port.parse().unwrap_or(443))
        }
        _ => (a.to_string(), 443),
    }
}

fn relay_probe_plan(
    state: &AppState,
    conn: &rusqlite::Connection,
    tunnel_id: i64,
    forward_id: i64,
    entry_node_id: i64,
) -> RelayProbePlan {
    let hops = load_tunnel_hops(conn, tunnel_id);
    let entry_name = hops
        .first()
        .map(|h| h.node_name.clone())
        .unwrap_or_else(|| format!("#{entry_node_id}"));
    // Allocated forward port per hop index; the probe target port
    // for hop i+1 is its allocated port.
    let mut ports: HashMap<i64, i64> = HashMap::new();
    if let Ok(mut stmt) =
        conn.prepare("SELECT hop_index, port FROM forward_port WHERE forward_id = ?1")
    {
        if let Ok(rows) = stmt.query_map(params![forward_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        }) {
            for (idx, port) in rows.flatten() {
                ports.insert(idx, port);
            }
        }
    }
    let mut targets: Vec<RelayHopTarget> = Vec::new();
    for (i, pair) in hops.windows(2).enumerate() {
        let (from, to) = (&pair[0], &pair[1]);
        if from.node_id == to.node_id {
            continue;
        }
        let port = ports.get(&((i + 1) as i64)).copied().unwrap_or(0);
        targets.push(RelayHopTarget {
            from_node_id: from.node_id,
            from_name: from.node_name.clone(),
            to_name: to.node_name.clone(),
            host: to.connect_ip.clone(),
            port: if port > 0 && port <= 65535 {
                port as u16
            } else {
                443
            },
        });
    }
    // Final leg: last hop -> landing target (first of a multi-target
    // forward). The landing display name is the forward rule name
    // when set, never the remote address itself.
    let forward_row: Option<(String, String)> = conn
        .query_row(
            "SELECT COALESCE(name, ''), COALESCE(remote_addr, '') FROM forward WHERE id = ?1",
            params![forward_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    if let (Some(last), Some((fname, remote))) = (hops.last(), forward_row) {
        let first = remote
            .split([',', '\n', ';'])
            .map(str::trim)
            .find(|t| !t.is_empty())
            .unwrap_or(remote.as_str());
        let (host, port) = parse_host_port(first);
        let to_name = if !fname.trim().is_empty() && fname.trim() != remote.trim() {
            fname.trim().to_string()
        } else {
            "落地".to_string()
        };
        targets.push(RelayHopTarget {
            from_node_id: last.node_id,
            from_name: last.node_name.clone(),
            to_name,
            host,
            port,
        });
    }
    // Reference points from the entry node's configured test points.
    let mut points = Vec::new();
    if entry_node_id > 0 {
        if let Some(targets_cfg) = configured_latency_targets(state, entry_node_id) {
            for t in targets_cfg {
                let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                let pinned = t.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false);
                let row: Option<(f64, f64, bool, i64)> = conn
                    .query_row(
                        "SELECT latency_ms, loss_pct, ok, checked_at
                         FROM node_latency_history
                         WHERE node_id = ?1 AND point_name = ?2
                         ORDER BY checked_at DESC LIMIT 1",
                        params![entry_node_id, name],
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
                points.push((name.to_string(), pinned, row));
            }
        }
    }
    RelayProbePlan {
        entry_node_id,
        entry_name,
        hops: targets,
        points,
    }
}

/// Relay-line latency measured on demand: each leg is TcpPinged
/// from its from-node agent right now (no background segment
/// sampling); per-reference-point estimates add the entry node's
/// latest latency-test-point sample. Without configured points
/// the single point is the path itself ("中转路径").
async fn relay_latency_probe(state: &AppState, plan: RelayProbePlan) -> Value {
    let now = Utc::now().timestamp_millis();
    let mut hops = Vec::new();
    let mut path_ms = 0.0;
    let mut survive = 1.0f64;
    let mut path_ok = !plan.hops.is_empty();
    for hop in &plan.hops {
        let (ok, lat, loss, error) = if hop.host.trim().is_empty() {
            (false, None, None, json!("缺少连接地址"))
        } else if !state.ws.is_node_online(hop.from_node_id).await {
            (false, None, None, json!("探测服务器离线"))
        } else {
            match state
                .ws
                .send_command(
                    hop.from_node_id,
                    "TcpPing",
                    json!({ "ip": hop.host, "port": hop.port, "count": 3, "timeout": 3000, "allowPrivate": true }),
                    Duration::from_secs(10),
                )
                .await
            {
                Ok(r) if r.success => {
                    let d = r.data.unwrap_or_else(|| json!({}));
                    let ok = d.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                    let ms = d.get("averageTime").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let loss = d.get("packetLoss").and_then(|v| v.as_f64()).unwrap_or(100.0);
                    if ok {
                        (true, Some(ms), Some(loss), Value::Null)
                    } else {
                        (false, None, Some(loss), json!("分段探测失败"))
                    }
                }
                _ => (false, None, None, json!("分段探测失败")),
            }
        };
        if ok {
            path_ms += lat.unwrap_or(0.0);
            survive *= 1.0 - loss.unwrap_or(0.0).clamp(0.0, 100.0) / 100.0;
        } else {
            path_ok = false;
        }
        hops.push(json!({
            "from": hop.from_name,
            "to": hop.to_name,
            "ok": ok,
            "latencyMs": lat,
            "lossPct": loss,
            "error": error,
        }));
    }
    let path_loss = (1.0 - survive) * 100.0;
    let mut points = Vec::new();
    for (name, pinned, row) in &plan.points {
        match row {
            Some((lat, loss, true, _)) if path_ok => {
                points.push(json!({
                    "name": name, "pinned": pinned, "ok": true,
                    "latencyMs": lat + path_ms,
                    "lossPct": (1.0 - (1.0 - loss.clamp(0.0, 100.0) / 100.0)
                        * (1.0 - path_loss / 100.0)) * 100.0,
                }));
            }
            Some((_, loss, _, _)) => {
                points.push(json!({
                    "name": name, "pinned": pinned, "ok": false,
                    "lossPct": loss,
                    "error": if path_ok { "入口测试点探测失败" } else { "中转路径不通" },
                }));
            }
            None => points.push(json!({
                "name": name, "pinned": pinned, "ok": false,
                "error": "暂无入口测试点采样",
            })),
        }
    }
    if points.is_empty() {
        points.push(json!({
            "name": "中转路径", "pinned": true, "ok": path_ok,
            "latencyMs": if path_ok { json!(path_ms) } else { Value::Null },
            "lossPct": if path_ok { json!(path_loss) } else { Value::Null },
            "error": if path_ok { Value::Null } else { json!("中转路径不通") },
        }));
    }
    json!({
        "ok": path_ok,
        "skipped": false,
        "latencyMs": if path_ok { json!(path_ms) } else { Value::Null },
        "pathMs": if path_ok { json!(path_ms) } else { Value::Null },
        "lossPct": if path_ok { json!(path_loss) } else { Value::Null },
        "error": if path_ok { Value::Null } else { json!("中转路径不通") },
        "checkedAt": now,
        "entry": if plan.entry_node_id > 0 { json!(plan.entry_name) } else { Value::Null },
        "entryNodeId": plan.entry_node_id,
        "hops": hops,
        "points": points,
    })
}

pub async fn inbound_relay_list(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let inbound_id = i64_field(&req, &["inboundId"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let base_sql = "
        SELECT r.id, r.inbound_id, r.forward_id, r.name, r.share_host, r.managed, r.created_time,
               f.id, COALESCE(f.name, ''), COALESCE(f.status, 0), COALESCE(f.tunnel_id, 0),
               COALESCE(t.name, ''), COALESCE(f.remote_addr, ''),
               COALESCE(fp.port, 0), COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''),
               COALESCE(t.type, 1), COALESCE(fp.node_id, 0)
        FROM node_inbound_relay r
        LEFT JOIN forward f ON f.id = r.forward_id
        LEFT JOIN tunnel t ON t.id = f.tunnel_id
        LEFT JOIN forward_port fp ON fp.forward_id = r.forward_id AND fp.hop_index = 0
        LEFT JOIN node n ON n.id = fp.node_id";
    let sql = if inbound_id > 0 {
        format!("{base_sql} WHERE r.inbound_id = ?1 ORDER BY r.id ASC")
    } else {
        format!("{base_sql} ORDER BY r.id ASC")
    };
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return err_code(-2, "查询中转失败");
    };
    let mapper = |r: &rusqlite::Row<'_>| {
        let share_host: String = r.get(4)?;
        let fwd_row_id: Option<i64> = r.get(7)?;
        let port: i64 = r.get(13)?;
        let server_ip: String = r.get(14)?;
        let server_ip_v4: String = r.get(15)?;
        let tunnel_type: i32 = r.get(16)?;
        let host = if !share_host.trim().is_empty() {
            share_host.trim().to_string()
        } else if !server_ip_v4.trim().is_empty() {
            server_ip_v4.trim().to_string()
        } else {
            server_ip.trim().to_string()
        };
        let entries = if !host.is_empty() && port > 0 {
            vec![json!({ "Host": host, "Port": port })]
        } else {
            Vec::new()
        };
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "inboundId": r.get::<_, i64>(1)?,
            "forwardId": r.get::<_, i64>(2)?,
            "name": r.get::<_, String>(3)?,
            "shareHost": share_host,
            "managed": r.get::<_, i32>(5)? != 0,
            "mode": if tunnel_type == 2 { "tunnel" } else { "port" },
            "forwardName": r.get::<_, String>(8)?,
            "forwardStatus": r.get::<_, i32>(9)?,
            "forwardExists": fwd_row_id.is_some(),
            "tunnelId": r.get::<_, i64>(10)?,
            "tunnelName": r.get::<_, String>(11)?,
            "remoteAddr": r.get::<_, String>(12)?,
            "entries": entries,
            "createdTime": r.get::<_, i64>(6)?,
            "entryNodeId": r.get::<_, i64>(17)?,
        }))
    };
    let mut list: Vec<Value> = if inbound_id > 0 {
        stmt.query_map(params![inbound_id], mapper)
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    } else {
        stmt.query_map([], mapper)
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    };
    drop(stmt);
    // Relay latency is measured on demand (inbound_relay_probe);
    // the list carries a skipped placeholder with checkedAt 0 so a
    // fresh probe result is never overwritten by a list refresh.
    for item in &mut list {
        let tunnel_id = item["tunnelId"].as_i64().unwrap_or(0);
        let forward_id = item["forwardId"].as_i64().unwrap_or(0);
        let entry_node_id = item["entryNodeId"].as_i64().unwrap_or(0);
        if tunnel_id > 0 && forward_id > 0 {
            if let Some(obj) = item.as_object_mut() {
                obj.insert(
                    "latency".into(),
                    json!({
                        "ok": false,
                        "skipped": true,
                        "checkedAt": 0,
                        "entryNodeId": entry_node_id,
                        "hops": [],
                        "points": [],
                    }),
                );
            }
        }
    }
    ok(json!(list))
}

pub async fn inbound_relay_create(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let inbound_id = i64_field(&req, &["inboundId"], 0);
    let mut forward_id = i64_field(&req, &["forwardId"], 0);
    let tunnel_id = i64_field(&req, &["tunnelId"], 0);
    let requested_port = i64_field(&req, &["inPort"], 0);
    let name = str_field(&req, &["name"]);
    let share_host = str_field(&req, &["shareHost"]);
    if inbound_id <= 0 {
        return err_msg("入站ID无效");
    }

    let (relay_id, sync_nids) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let now = Utc::now().timestamp_millis();
        let mut sync_nids = Vec::new();
        let managed = if forward_id <= 0 && tunnel_id > 0 {
            let ib_target: Option<(i64, String, String, i64, String)> = tx
                .query_row(
                    "SELECT ib.node_id, COALESCE(ib.listen, ''), COALESCE(NULLIF(ib.share_host, ''), NULLIF(n.server_ip_v4, ''), n.server_ip, ''), ib.port, ib.name
                     FROM node_inbound ib LEFT JOIN node n ON n.id = ib.node_id WHERE ib.id = ?1",
                    params![inbound_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .ok()
                .flatten();
            let Some((ib_node_id, ib_listen, ib_host, ib_port, ib_name)) = ib_target.filter(|(_, _, h, p, _)| !h.trim().is_empty() && *p > 0) else {
                return err_msg("入站缺少可用的落地点地址或端口");
            };
            let hops = load_tunnel_hops(&tx, tunnel_id);
            if hops.is_empty() {
                return err_msg("隧道缺少入口服务器配置");
            }
            let same_exit = hops.last().is_some_and(|h| h.node_id == ib_node_id);
            let is_loopback = ib_listen == "::1" || ib_listen.starts_with("127.");
            let target_host = if same_exit && is_loopback {
                if ib_listen == "::1" { "::1".to_string() } else { "127.0.0.1".to_string() }
            } else {
                ib_host
            };
            let remote_addr = if target_host.contains(':') && !target_host.starts_with('[') {
                format!("[{target_host}]:{ib_port}")
            } else {
                format!("{target_host}:{ib_port}")
            };
            let fwd_name = if name.is_empty() {
                format!("relay-{ib_name}")
            } else {
                name.clone()
            };
            let inx: i64 = tx
                .query_row("SELECT COALESCE(MAX(inx), -1) + 1 FROM forward", [], |r| r.get(0))
                .unwrap_or(0);
            if let Err(e) = tx.execute(
                "INSERT INTO forward (user_id, user_name, name, tunnel_id, remote_addr, strategy, created_time, updated_time, status, inx)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'fifo', ?6, ?6, 1, ?7)",
                params![auth.user_id, auth.username, fwd_name, tunnel_id, remote_addr, now, inx],
            ) {
                return err_code(-2, format!("创建中转转发失败: {e}"));
            }
            forward_id = tx.last_insert_rowid();
            let (_, nodes) = match rebuild_forward_ports(&tx, forward_id, tunnel_id, requested_port, "") {
                Ok(v) => v,
                Err(e) => return err_msg(e),
            };
            sync_nids = nodes;
            1i32
        } else {
            if forward_id <= 0 {
                return err_msg("请选择转发或隧道");
            }
            0i32
        };

        if let Err(e) = tx.execute(
            "INSERT INTO node_inbound_relay (inbound_id, forward_id, name, share_host, managed, created_time) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![inbound_id, forward_id, name, share_host, managed, now],
        ) {
            return err_code(-2, format!("创建入站中转失败: {e}"));
        }
        let rid = tx.last_insert_rowid();
        if tx.commit().is_err() {
            return err_code(-2, "提交入站中转失败");
        }
        (rid, sync_nids)
    };

    for nid in sync_nids {
        if nid > 0 && state.ws.is_node_online(nid).await {
            let _ = sync_node_nft_forwards(&state, nid).await;
        }
    }
    ok(json!({ "id": relay_id }))
}

pub async fn inbound_relay_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    let share_host = str_field(&req, &["shareHost"]);
    if let Ok(mut conn) = state.db.get() {
        if let Ok(tx) = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            let now = Utc::now().timestamp_millis();
            let _ = tx.execute(
                "UPDATE node_inbound_relay SET name = ?1, share_host = ?2 WHERE id = ?3",
                params![name, share_host, id],
            );
            if !name.is_empty() {
                let _ = tx.execute(
                    "UPDATE forward SET name = ?1, updated_time = ?2 WHERE id = (SELECT forward_id FROM node_inbound_relay WHERE id = ?3 AND managed = 1)",
                    params![name, now, id],
                );
            }
            let _ = tx.commit();
        }
    }
    ok_empty()
}

pub async fn inbound_relay_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let sync_nids: Vec<i64> = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let info: Option<(i64, i32)> = tx
            .query_row(
                "SELECT forward_id, managed FROM node_inbound_relay WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        let _ = tx.execute("DELETE FROM node_inbound_relay WHERE id = ?1", params![id]);
        let mut nids = Vec::new();
        if let Some((fid, managed)) = info {
            if managed != 0 && fid > 0 {
                if let Ok(mut s) = tx.prepare("SELECT DISTINCT node_id FROM forward_port WHERE forward_id = ?1") {
                    if let Ok(rows) = s.query_map(params![fid], |r| r.get::<_, i64>(0)) {
                        nids = rows.flatten().filter(|&n| n > 0).collect();
                    }
                }
                let _ = tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![fid]);
                let _ = tx.execute("DELETE FROM nft_rule_binding WHERE forward_id = ?1", params![fid]);
                let _ = tx.execute("DELETE FROM nft_counter_state WHERE forward_id = ?1", params![fid]);
                let _ = tx.execute("DELETE FROM forward WHERE id = ?1", params![fid]);
            }
        }
        let _ = tx.commit();
        nids
    };
    for sync_nid in sync_nids {
        if sync_nid > 0 && state.ws.is_node_online(sync_nid).await {
            let _ = sync_node_nft_forwards(&state, sync_nid).await;
        }
    }
    ok_empty()
}

pub async fn inbound_relay_probe(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let rows: Vec<(i64, i64, i64, i64)> = conn
        .prepare(
            "SELECT r.id, COALESCE(f.tunnel_id, 0), r.forward_id, COALESCE(fp.node_id, 0)
             FROM node_inbound_relay r
             LEFT JOIN forward f ON f.id = r.forward_id
             LEFT JOIN forward_port fp ON fp.forward_id = r.forward_id AND fp.hop_index = 0
             ORDER BY r.id ASC",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .ok()
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    // Collect probe plans first, then release the pooled
    // connection before the network probes.
    let plans: Vec<(i64, RelayProbePlan)> = rows
        .into_iter()
        .filter(|(rid, tunnel_id, forward_id, _)| {
            (ids.is_empty() || ids.contains(rid)) && *tunnel_id > 0 && *forward_id > 0
        })
        .map(|(rid, tunnel_id, forward_id, entry_node_id)| {
            (
                rid,
                relay_probe_plan(&state, &conn, tunnel_id, forward_id, entry_node_id),
            )
        })
        .collect();
    drop(conn);
    let mut out = serde_json::Map::new();
    for (rid, plan) in plans {
        out.insert(rid.to_string(), relay_latency_probe(&state, plan).await);
    }
    ok(Value::Object(out))
}

fn load_mux_inbounds(conn: &rusqlite::Connection, node_id: i64, mux_port: i64) -> Vec<Value> {
    conn.prepare(
        "SELECT id, name, protocol, port, mux_port, security
         FROM node_inbound
         WHERE node_id = ?1 AND enabled = 1 AND (mux_port > 0 OR port = ?2)
         ORDER BY inx ASC, id ASC",
    )
    .ok()
    .and_then(|mut s| {
        s.query_map(params![node_id, mux_port], |r| {
            let sec_s: String = r.get(5)?;
            let sec: Value = serde_json::from_str(&sec_s).unwrap_or_else(|_| json!({}));
            let sni = sec
                .get("sni")
                .or_else(|| sec.get("serverName"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "protocol": r.get::<_, String>(2)?,
                "port": r.get::<_, i64>(3)?,
                "muxPort": r.get::<_, i64>(4)?,
                "sni": sni,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
    })
    .unwrap_or_default()
}

pub async fn port_mux_get(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<PortMuxDetailRow> = conn
        .query_row(
            "SELECT enabled, listen, port, rules, fallback_target, fallback_proxy, status, last_error, config_hash, applied_hash, updated_time FROM node_port_mux WHERE node_id = ?1",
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
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    match row {
        Some((en, listen, port, rules, fb_t, fb_p, status, last_err, cfg_hash, app_hash, updated_time)) => {
            let inbounds = load_mux_inbounds(&conn, node_id, port);
            ok(json!({
                "nodeId": node_id,
                "enabled": en != 0,
                "listen": listen,
                "port": port,
                "rules": serde_json::from_str::<Value>(&rules).unwrap_or_else(|_| json!([])),
                "fallbackTarget": fb_t,
                "fallbackProxy": fb_p != 0,
                "status": status,
                "lastError": last_err,
                "synced": !cfg_hash.is_empty() && cfg_hash == app_hash,
                "updatedTime": updated_time,
                "inbounds": inbounds,
            }))
        }
        None => ok(json!({
            "nodeId": node_id,
            "enabled": false,
            "listen": "::",
            "port": 443,
            "rules": [],
            "fallbackTarget": "",
            "fallbackProxy": false,
            "status": "stopped",
            "lastError": "",
            "synced": false,
            "updatedTime": 0,
            "inbounds": load_mux_inbounds(&conn, node_id, 443),
        })),
    }
}

pub async fn port_mux_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare("SELECT node_id, enabled, listen, port, rules, fallback_target, fallback_proxy, status, last_error, config_hash, applied_hash, updated_time FROM node_port_mux")
    else {
        return err_code(-2, "数据库错误");
    };
    let rows: Vec<PortMuxListRow> = stmt
        .query_map([], |r| {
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
            ))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(nid, en, listen, port, rules, fb_t, fb_p, status, last_err, cfg_hash, app_hash, updated_time)| {
            let inbounds = load_mux_inbounds(&conn, nid, port);
            json!({
                "nodeId": nid,
                "enabled": en != 0,
                "listen": listen,
                "port": port,
                "rules": serde_json::from_str::<Value>(&rules).unwrap_or_else(|_| json!([])),
                "fallbackTarget": fb_t,
                "fallbackProxy": fb_p != 0,
                "status": status,
                "lastError": last_err,
                "synced": !cfg_hash.is_empty() && cfg_hash == app_hash,
                "updatedTime": updated_time,
                "inbounds": inbounds,
            })
        })
        .collect();
    ok(json!(list))
}

/// SNI mux route/fallback targets must be loopback: the mux fronts
/// local kernel inbounds and its fallback receives unauthenticated
/// traffic, so a non-loopback target would be an open TCP relay /
/// SSRF jump host. Mirrors the agent-side validation; `localhost`
/// is normalized to 127.0.0.1. Returns the normalized target.
fn validate_mux_loopback_target(raw: &str) -> Result<String, String> {
    let val = raw.trim();
    let (host, port_str) = if let Some(rest) = val.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| format!("非法目标地址: {raw}"))?;
        (h, p)
    } else {
        val.rsplit_once(':')
            .ok_or_else(|| format!("非法目标地址: {raw}"))?
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("非法目标端口: {raw}"))?;
    if port == 0 || host.trim().is_empty() {
        return Err(format!("非法目标地址: {raw}"));
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(format!("127.0.0.1:{port}"));
    }
    let ip: std::net::IpAddr = host
        .trim()
        .parse()
        .map_err(|_| format!("SNI mux 目标必须是 loopback IP: {raw}"))?;
    let ip = match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    };
    if !ip.is_loopback() {
        return Err(format!("SNI mux 目标必须是 loopback 地址: {raw}"));
    }
    Ok(match ip {
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
    })
}

pub async fn port_mux_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    if node_id <= 0 {
        return err_msg("服务器ID不能为空");
    }
    let enabled = if bool_field(&req, &["enabled"], false) { 1 } else { 0 };
    let listen = {
        let l = str_field(&req, &["listen"]);
        if l.is_empty() { "::".into() } else { l }
    };
    let port = i64_field(&req, &["port"], 443);
    if !(1..=65535).contains(&port) {
        return err_msg("端口需在 1-65535 之间");
    }
    // Validate + normalize mux targets before persisting: routes and
    // fallback alike must be loopback (agent enforces the same).
    let mut rules_val = req.get("rules").cloned().unwrap_or_else(|| json!([]));
    if let Some(arr) = rules_val.as_array_mut() {
        for rule in arr.iter_mut() {
            if let Some(target) = rule.get("target").and_then(|v| v.as_str()) {
                if !target.trim().is_empty() {
                    match validate_mux_loopback_target(target) {
                        Ok(normalized) => rule["target"] = json!(normalized),
                        Err(e) => return err_msg(e),
                    }
                }
            }
        }
    }
    let rules = rules_val.to_string();
    let fb_raw = str_field(&req, &["fallbackTarget"]);
    let fb_target = if fb_raw.trim().is_empty() {
        String::new()
    } else {
        match validate_mux_loopback_target(&fb_raw) {
            Ok(normalized) => normalized,
            Err(e) => return err_msg(format!("fallback {e}")),
        }
    };
    let fb_proxy = if bool_field(&req, &["fallbackProxy"], false) { 1 } else { 0 };
    let now = Utc::now().timestamp_millis();

    {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let _ = conn.execute(
            "INSERT INTO node_port_mux (node_id, enabled, listen, port, rules, fallback_target, fallback_proxy, created_time, updated_time)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(node_id) DO UPDATE SET enabled = excluded.enabled, listen = excluded.listen, port = excluded.port, rules = excluded.rules, fallback_target = excluded.fallback_target, fallback_proxy = excluded.fallback_proxy, updated_time = excluded.updated_time",
            params![node_id, enabled, listen, port, rules, fb_target, fb_proxy, now],
        );
    }

    if state.ws.is_node_online(node_id).await {
        let _ = sync_node_port_mux(&state, node_id).await;
    }
    port_mux_get(State(state), Json(json!({ "nodeId": node_id }))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acme_security() -> Value {
        json!({
            "type": "tls",
            "sni": "node.example.com",
            "certMode": "acme",
            "acmeDns": "cloudflare",
            "acmeDnsKey": "cf-token",
        })
    }

    #[test]
    fn acme_mask_hides_credentials_and_marks_set() {
        let mut sec = acme_security();
        mask_acme_credentials(&mut sec);
        assert!(sec.get("acmeDnsKey").is_none());
        assert!(sec.get("acmeDnsSecret").is_none());
        assert_eq!(sec["acmeDnsSet"], json!(true));

        // AliDNS needs both halves to count as set.
        let mut sec = json!({
            "type": "tls", "certMode": "acme", "acmeDns": "alidns",
            "acmeDnsKey": "ak-id",
        });
        mask_acme_credentials(&mut sec);
        assert_eq!(sec["acmeDnsSet"], json!(false));
    }

    #[test]
    fn acme_edit_empty_credentials_keep_stored() {
        let cur = acme_security();
        // Form edit: masked fields come back empty/missing.
        let mut sec = json!({
            "type": "tls", "sni": "node.example.com", "certMode": "acme",
            "acmeDns": "cloudflare",
        });
        preserve_and_validate_acme(&mut sec, Some(&cur), "singbox").unwrap();
        assert_eq!(sec["acmeDnsKey"], json!("cf-token"));

        // Provider field omitted entirely: keep provider + creds.
        let mut sec = json!({
            "type": "tls", "sni": "node.example.com", "certMode": "acme",
        });
        preserve_and_validate_acme(&mut sec, Some(&cur), "singbox").unwrap();
        assert_eq!(sec["acmeDns"], json!("cloudflare"));
        assert_eq!(sec["acmeDnsKey"], json!("cf-token"));
    }

    #[test]
    fn acme_explicit_http_clears_credentials() {
        let cur = acme_security();
        let mut sec = json!({
            "type": "tls", "sni": "node.example.com", "certMode": "acme",
            "acmeDns": "",
        });
        preserve_and_validate_acme(&mut sec, Some(&cur), "singbox").unwrap();
        assert!(sec.get("acmeDns").is_none());
        assert!(sec.get("acmeDnsKey").is_none());
    }

    #[test]
    fn acme_provider_switch_does_not_carry_credentials() {
        let cur = acme_security();
        let mut sec = json!({
            "type": "tls", "sni": "node.example.com", "certMode": "acme",
            "acmeDns": "alidns",
        });
        // Old Cloudflare token must not fill AliDNS fields; the
        // save is rejected instead of silently downgrading.
        assert!(preserve_and_validate_acme(&mut sec, Some(&cur), "singbox").is_err());
    }

    #[test]
    fn acme_silent_downgrade_shapes_rejected() {
        // No TLS at all.
        let mut sec = json!({ "type": "none", "certMode": "acme", "sni": "a.example.com" });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Wrong kernel.
        let mut sec = acme_security();
        assert!(preserve_and_validate_acme(&mut sec, None, "xray").is_err());
        // IP SNI.
        let mut sec = json!({
            "type": "tls", "certMode": "acme", "sni": "203.0.113.7",
        });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Named provider without credentials (would render HTTP-01).
        let mut sec = json!({
            "type": "tls", "certMode": "acme", "sni": "a.example.com",
            "acmeDns": "cloudflare",
        });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Unknown provider.
        let mut sec = json!({
            "type": "tls", "certMode": "acme", "sni": "a.example.com",
            "acmeDns": "route53", "acmeDnsKey": "k",
        });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Unknown certMode.
        let mut sec = json!({ "type": "tls", "certMode": "magic" });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Leaving ACME strips stored credentials.
        let mut sec = json!({
            "type": "tls", "certMode": "self", "acmeDnsKey": "cf-token",
        });
        preserve_and_validate_acme(&mut sec, None, "singbox").unwrap();
        assert!(sec.get("acmeDnsKey").is_none());
    }

    #[test]
    fn kernel_version_charset() {
        assert!(valid_kernel_version("25.1.1"));
        assert!(valid_kernel_version("v1.11.0-beta.1"));
        assert!(!valid_kernel_version("../latest"));
        assert!(!valid_kernel_version("1.0/../../x"));
        assert!(!valid_kernel_version(""));
        assert!(!valid_kernel_version("-rf"));
    }
    #[test]
    fn relay_parse_host_port() {
        assert_eq!(parse_host_port("example.com:8443"), ("example.com".into(), 8443));
        assert_eq!(parse_host_port("[2001:db8::1]:443"), ("2001:db8::1".into(), 443));
        assert_eq!(parse_host_port("example.com"), ("example.com".into(), 443));
        assert_eq!(parse_host_port("2001:db8::1"), ("2001:db8::1".into(), 443));
    }

    #[test]
    fn kernel_list_sql_counts_inbounds_in_one_query() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, name TEXT, status INTEGER);
             CREATE TABLE node_kernel (id INTEGER PRIMARY KEY, node_id INTEGER,
                kernel_type TEXT, version TEXT, installed_version TEXT, status TEXT,
                last_error TEXT, config_hash TEXT, applied_hash TEXT,
                enabled INTEGER, updated_time INTEGER);
             CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, kernel_id INTEGER);
             INSERT INTO node VALUES (1, 'n1', 1), (2, 'n2', 0);
             INSERT INTO node_kernel VALUES
                (10, 1, 'xray', '1', '1', 'running', '', 'h', 'h', 1, 100),
                (11, 1, 'sing-box', '1', '1', 'running', '', 'h', 'h', 1, 100),
                (12, 2, 'xray', '1', '1', 'running', '', 'h', 'h', 1, 100);
             INSERT INTO node_inbound (kernel_id) VALUES (10), (10), (12);",
        )
        .unwrap();
        let counts = |sql: &str, node_id: Option<i64>| -> Vec<(i64, i64)> {
            let mut stmt = conn.prepare(sql).unwrap();
            let mapper = |r: &rusqlite::Row<'_>| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(13)?))
            };
            match node_id {
                Some(id) => stmt
                    .query_map(rusqlite::params![id], mapper)
                    .unwrap()
                    .flatten()
                    .collect(),
                None => stmt.query_map([], mapper).unwrap().flatten().collect(),
            }
        };
        // Kernel with no inbounds reports 0, not a missing row.
        assert_eq!(
            counts(KERNEL_LIST_SQL_ALL, None),
            vec![(10, 2), (11, 0), (12, 1)]
        );
        assert_eq!(
            counts(KERNEL_LIST_SQL_BY_NODE, Some(1)),
            vec![(10, 2), (11, 0)]
        );
    }
}
