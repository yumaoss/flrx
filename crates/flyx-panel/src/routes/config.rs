use crate::db::{get_config_value, record_audit, set_config_value};
use crate::middleware::AuthUser;
use crate::routes::helpers::{
    err_code, err_msg, fetch_public_http_bytes, i64_field, ok, ok_empty, str_field, ApiResult,
};
use crate::routes::node::is_valid_node_secret;
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode, Uri},
    response::IntoResponse,
    Extension, Json,
};
use chrono::Utc;
use flyx_common::crypto::{decrypt_backup, encrypt_backup, BackupEnvelope, BACKUP_ENVELOPE_FORMAT};
use flyx_common::netsec::is_forbidden_ssrf_ip;
use flyx_common::nft::parse_single_target;
use rusqlite::{params, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

const PUBLIC_CONFIG_KEYS: &[&str] = &[
    "app_name",
    "app_logo",
    "app_favicon",
    "app_bg_image",
    "app_bg_image_light",
    "app_bg_image_dark",
    "captcha_enabled",
    "captcha_type",
    "cloudflare_site_key",
    "hide_footer_brand",
    "status_page_enabled",
    // Display preference the settings copy promises applies to every
    // user; ordinary users read it through config/get.
    "forward_compact_mode",
];


// ---------------------------------------------------------------------------
// Backup trust boundary (H6/M23)
//
// A backup file is untrusted input even though import is admin-only: it may
// come from another operator or have been tampered with. Sensitive fields
// (credentials that grant access) are therefore skipped on import unless
// the admin explicitly passes confirmSensitive=true after reviewing the
// skippedSensitive list returned by a first, unconfirmed import. Exports
// can be password-encrypted; plaintext exports are labelled with the
// secret categories they contain.
// ---------------------------------------------------------------------------

/// Config keys whose values are access-granting secrets.
fn is_sensitive_config_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    matches!(
        k.as_str(),
        "jwt_secret"
            | "global_sub_token"
            | "kernel_sha256_overrides"
            | "admin_client_uuid"
            | "admin_client_password"
            | "global_client_uuid"
            | "global_client_password"
    ) || k.contains("secret")
        || k.contains("token")
        || k.contains("password")
        || k.contains("private_key")
        || k.contains("privatekey")
}

/// Node secrets must carry real entropy: panel-generated secrets are
/// 32 hex chars (128-bit). Anything shorter is rejected on import even
/// with confirmSensitive, because a 1-char secret lets anyone impersonate
/// the node.
fn node_secret_strong_enough(secret: &str) -> bool {
    secret.len() >= 32
        && is_valid_node_secret(secret)
        && secret.chars().collect::<HashSet<_>>().len() >= 8
}

/// M10 certificate-path allowlist, mirrored at import time so a backup
/// cannot plant arbitrary paths that kernels would later read.
fn cert_path_allowed(path: &str) -> bool {
    let path = path.trim();
    ["/etc/ssl/", "/etc/letsencrypt/", "/var/lib/flyx", "/opt/flyx/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
        && !path.split('/').any(|seg| seg == "..")
}

/// Strip disallowed certificate paths from an inbound `security` JSON
/// string. Returns (cleaned_json, stripped_paths).
fn strip_disallowed_cert_paths(security: &str) -> (String, Vec<String>) {
    let Ok(mut value) = serde_json::from_str::<Value>(security) else {
        return (security.to_string(), Vec::new());
    };
    let mut stripped = Vec::new();
    fn clean_obj(obj: &mut serde_json::Map<String, Value>, stripped: &mut Vec<String>) {
        for key in ["certFile", "certPath", "keyFile", "keyPath", "certificateFile", "key_file", "cert_file"] {
            if let Some(path) = obj.get(key).and_then(|v| v.as_str()) {
                if !path.trim().is_empty() && !cert_path_allowed(path) {
                    stripped.push(path.to_string());
                    obj.remove(key);
                }
            }
        }
        for v in obj.values_mut() {
            if let Value::Object(inner) = v {
                clean_obj(inner, stripped);
            }
        }
    }
    if let Value::Object(ref mut obj) = value {
        clean_obj(obj, &mut stripped);
    }
    if stripped.is_empty() {
        (security.to_string(), stripped)
    } else {
        (value.to_string(), stripped)
    }
}

/// True when a forward target is an IP literal in private/loopback/
/// link-local/metadata space. Hostnames cannot be judged statically and
/// remain subject to agent-side checks.
fn target_is_private(addr: &str) -> bool {
    let Ok((host, _port)) = parse_single_target(addr) else {
        return false;
    };
    host.parse::<std::net::IpAddr>()
        .map(is_forbidden_ssrf_ip)
        .unwrap_or(false)
}

fn skipped_entry(category: &str, identifier: &str, reason: &str) -> Value {
    json!({
        "category": category,
        "identifier": identifier,
        "reason": reason,
    })
}

fn audit_backup(
    state: &AppState,
    auth: &Option<Extension<AuthUser>>,
    action: &str,
    detail: &str,
) {
    let (actor_id, actor_name) = match auth {
        Some(Extension(u)) => (u.user_id, u.username.clone()),
        None => (0, "admin".to_string()),
    };
    tracing::info!(actor_id, actor_name = %actor_name, action, detail, "backup operation");
    if let Ok(conn) = state.db.get() {
        record_audit(&conn, actor_id, &actor_name, action, "", detail);
    }
}

/// Values as stored: the GitHub OAuth secret is AES-GCM-encrypted at
/// rest; the masked placeholder round-trips as "keep existing".
fn prepare_config_value(
    state: &AppState,
    conn: &rusqlite::Connection,
    key: &str,
    val: &str,
) -> Result<String, String> {
    if key != "github_oauth_secret" {
        return Ok(val.to_string());
    }
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed == SECRET_MASK {
        return Ok(get_config_value(conn, key).unwrap_or_default());
    }
    if crate::master_key::MasterKey::is_encrypted(trimmed) {
        // A pasted ciphertext is only kept when this panel's master
        // key can decrypt it; foreign-master-key ciphertext (e.g.
        // from a backup restored without master.key) must be
        // re-entered as plaintext instead of silently stored dead.
        if crate::routes::alt_auth::github_secret_decryptable(
            &state.master_key,
            &state.jwt_secret,
            trimmed,
        ) {
            // Re-encrypt legacy ciphertext under the master key.
            if let Some(plain) = state.master_key.decrypt(
                &state.jwt_secret,
                "github-oauth",
                b"github_oauth_secret",
                trimmed,
            )
            .ok()
            .flatten()
            {
                if let Some(enc) =
                    crate::routes::alt_auth::encrypt_github_secret(&state.master_key, &plain)
                {
                    return Ok(enc);
                }
            }
            return Ok(trimmed.to_string());
        }
        return Err(
            "该 GitHub Client Secret 密文无法用当前主密钥解密（恢复备份时未迁移 master.key/FLYX_MASTER_KEY？）；请填写明文 Secret 重新保存"
                .to_string(),
        );
    }
    crate::routes::alt_auth::encrypt_github_secret(&state.master_key, trimmed)
        .ok_or_else(|| "GitHub Client Secret 加密失败".to_string())
}

const SECRET_MASK: &str = "********";

fn mask_config_value(key: &str, val: &str) -> String {
    if key == "github_oauth_secret" && !val.trim().is_empty() {
        SECRET_MASK.to_string()
    } else {
        val.to_string()
    }
}

pub async fn config_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare("SELECT name, value FROM vite_config WHERE name != 'jwt_secret'")
    else {
        return err_code(-2, "数据库错误");
    };
    let mut map = HashMap::new();
    if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
        for (k, v) in rows.flatten() {
            let masked = mask_config_value(&k, &v);
            map.insert(k, masked);
        }
    }
    ok(json!(map))
}

pub async fn config_get(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let name = str_field(&req, &["name"]);
    if name.is_empty() || name == "jwt_secret" {
        return err_msg("配置名称无效");
    }
    let is_admin = matches!(auth, Some(Extension(ref u)) if u.role_id == 0);
    if !is_admin && !PUBLIC_CONFIG_KEYS.contains(&name.as_str()) {
        return err_code(403, "无权访问该配置");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Some(val) = get_config_value(&conn, &name) else {
        return err_code(-1, "配置不存在");
    };
    let val = if is_admin { mask_config_value(&name, &val) } else { val };
    ok(json!({ "name": name, "value": val }))
}

pub async fn public_config_get(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let name = str_field(&req, &["name"]);
    if !PUBLIC_CONFIG_KEYS.contains(&name.as_str()) {
        return ok(json!({ "name": name, "value": "" }));
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Some(val) = get_config_value(&conn, &name) else {
        return err_code(-1, "配置不存在");
    };
    ok(json!({ "name": name, "value": val }))
}


fn config_truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1")
}

/// Enabling `admin_password_login_disabled` without a working
/// alternative (bound GitHub account or registered passkey) would lock
/// the admin out. Refuse to turn it on until one exists; turning it
/// off is always allowed, and re-saving an already-enabled value is
/// allowed so other settings stay editable (login-side defense +
/// FLYX_ALLOW_PASSWORD_LOGIN=1 cover recovery).
fn password_login_disable_rejected(
    key: &str,
    new_val: &str,
    current_val: Option<&str>,
    alternative_available: bool,
) -> bool {
    key == "admin_password_login_disabled"
        && config_truthy(new_val)
        && !current_val.is_some_and(config_truthy)
        && !alternative_available
}

const PASSWORD_LOGIN_DISABLE_ERR: &str =
    "尚未绑定 GitHub 账号或注册通行证密钥，禁止密码登录会锁死管理员账号，已拒绝保存";

/// Keys whose change can strand the admin when password login is
/// disabled: the disable switch itself and the GitHub credentials
/// that form the alternative.
fn lockout_relevant_key(key: &str) -> bool {
    matches!(
        key,
        "admin_password_login_disabled"
            | "github_login_enabled"
            | "github_oauth_client_id"
            | "github_oauth_secret"
    )
}

/// Apply one config change inside `tx`, refusing any change that
/// would leave password login disabled with no working alternative
/// (GitHub secret is trial-decrypted by the availability check).
/// Shared by the batch and single update endpoints. A panel that is
/// already locked (disabled + no alternative) may still edit these
/// keys — that is how it gets fixed — as long as the edit does not
/// newly enable the disable switch.
fn apply_guarded_config(
    state: &AppState,
    tx: &rusqlite::Transaction,
    key: &str,
    val_str: &str,
) -> Result<(), String> {
    let relevant = lockout_relevant_key(key);
    let (pwd_disabled_before, alternative_before) = if relevant {
        (
            config_truthy(
                get_config_value(tx, "admin_password_login_disabled")
                    .as_deref()
                    .unwrap_or(""),
            ),
            crate::routes::alt_auth::alternative_login_available(&state.master_key, &state.jwt_secret, tx),
        )
    } else {
        (false, false)
    };
    if password_login_disable_rejected(
        key,
        val_str,
        get_config_value(tx, key).as_deref(),
        alternative_before,
    ) {
        return Err(PASSWORD_LOGIN_DISABLE_ERR.to_string());
    }
    let stored_val = prepare_config_value(state, tx, key, val_str)?;
    set_config_value(tx, key, &stored_val).map_err(|e| e.to_string())?;
    if relevant {
        let pwd_disabled_after = config_truthy(
            get_config_value(tx, "admin_password_login_disabled")
                .as_deref()
                .unwrap_or(""),
        );
        if pwd_disabled_after
            && !crate::routes::alt_auth::alternative_login_available(&state.master_key, &state.jwt_secret, tx)
            && (alternative_before || !pwd_disabled_before)
        {
            return Err(
                "密码登录已禁用，该修改会使最后一个可用的替代登录方式失效，已拒绝保存"
                    .to_string(),
            );
        }
    }
    Ok(())
}

pub async fn config_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let Some(obj) = req.as_object() else {
        return err_msg("请求参数错误");
    };
    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        for (k, v) in obj {
            let key = k.trim();
            if key.is_empty() || key == "jwt_secret" {
                continue;
            }
            let val_str = if let Some(s) = v.as_str() {
                s.to_string()
            } else {
                v.to_string()
            };
            if let Err(e) = apply_guarded_config(&state, &tx, key, &val_str) {
                return err_msg(e);
            }
        }
        if let Err(e) = tx.commit() {
            return err_code(-2, e.to_string());
        }
    }
    state.invalidate_public_status_cache().await;
    ok_empty()
}

pub async fn config_update_single(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let name = str_field(&req, &["name"]);
    if name.is_empty() || name == "jwt_secret" {
        return err_msg("配置名称无效");
    }
    let val = req
        .get("value")
        .map(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| v.to_string())
        })
        .unwrap_or_default();

    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        if let Err(e) = apply_guarded_config(&state, &tx, &name, &val) {
            return err_msg(e);
        }
        if let Err(e) = tx.commit() {
            return err_code(-2, e.to_string());
        }
    }
    state.invalidate_public_status_cache().await;
    ok_empty()
}

pub async fn storage_summary(State(state): State<AppState>) -> ApiResult {
    let db_bytes = std::fs::metadata(&state.cfg.db_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let text = if db_bytes >= 1024 * 1024 {
        format!("{:.1} MB", db_bytes as f64 / (1024.0 * 1024.0))
    } else if db_bytes >= 1024 {
        format!("{:.1} KB", db_bytes as f64 / 1024.0)
    } else {
        format!("{db_bytes} B")
    };
    ok(json!({
        "dbType": "sqlite",
        "databaseSizeBytes": db_bytes,
        "databaseSizeText": text,
    }))
}

pub async fn audit_list(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let limit = i64_field(&req, &["limit"], 200).clamp(1, 500);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, timestamp, actor_id, actor_name, action, ip, detail FROM audit_log ORDER BY id DESC LIMIT ?1",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let rows: Vec<Value> = stmt
        .query_map(params![limit], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "timestamp": r.get::<_, i64>(1)?,
                "actorId": r.get::<_, i64>(2)?,
                "actorName": r.get::<_, String>(3)?,
                "action": r.get::<_, String>(4)?,
                "ip": r.get::<_, String>(5)?,
                "detail": r.get::<_, String>(6)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    ok(json!(rows))
}

pub async fn system_version(State(state): State<AppState>) -> ApiResult {
    ok(json!({
        "currentVersion": state.cfg.version,
        "latestVersion": state.cfg.version,
        "hasUpdate": false,
        "channel": "stable",
        "reason": "原生 Rust 版本，请使用 systemd 手动升级二进制",
        "capability": {
            "capable": false,
            "reasons": ["当前为原生 Rust 无 Docker 部署，暂不支持面板内在线自升级"],
            "deployDir": "/opt/flyx-panel",
            "backendContainer": "",
        }
    }))
}

/// Parse a semver-ish version ("v4.1.0", "4.0.0-rust") into
/// (major, minor, patch, prerelease). Missing components default to 0.
fn parse_version(raw: &str) -> Option<(u64, u64, u64, String)> {
    let t = raw.trim().trim_start_matches(['v', 'V']);
    if t.is_empty() {
        return None;
    }
    let (core, pre) = match t.split_once('-') {
        Some((c, p)) => (c, p.split('+').next().unwrap_or("").to_string()),
        None => (t.split('+').next().unwrap_or(t), String::new()),
    };
    let mut parts = [0u64; 3];
    for (i, part) in core.split('.').enumerate() {
        if i >= 3 {
            return None;
        }
        parts[i] = part.parse().ok()?;
    }
    Some((parts[0], parts[1], parts[2], pre))
}

/// True when `latest` is a newer release than `current`. A release
/// without a prerelease suffix outranks the same core with one.
fn version_is_newer(current: &str, latest: &str) -> bool {
    let (Some(cur), Some(lat)) = (parse_version(current), parse_version(latest)) else {
        return false;
    };
    if (lat.0, lat.1, lat.2) != (cur.0, cur.1, cur.2) {
        return (lat.0, lat.1, lat.2) > (cur.0, cur.1, cur.2);
    }
    match (cur.3.is_empty(), lat.3.is_empty()) {
        (true, false) => false,
        (false, true) => true,
        _ => lat.3 > cur.3,
    }
}

/// Current panel version. `FLYX_VERSION` may override the display
/// version, but the legacy "4.0.0-rust" default is not the real
/// binary version, so fall back to the Cargo package version.
fn current_panel_version(cfg_version: &str) -> String {
    if cfg_version.trim().is_empty() || cfg_version.trim() == "4.0.0-rust" {
        env!("CARGO_PKG_VERSION").to_string()
    } else {
        cfg_version.trim().to_string()
    }
}

pub async fn system_check_updates(State(state): State<AppState>) -> ApiResult {
    let current = current_panel_version(&state.cfg.version);
    let capability = json!({
        "capable": false,
        "reasons": ["暂不支持面板内在线自升级，请下载新版发布包后手动升级二进制并重启服务"],
        "deployDir": "/opt/flyx-panel",
        "backendContainer": "",
    });
    // Really query GitHub; on any failure return an explicit error
    // instead of falsely reporting "already latest".
    let resp = state
        .http
        .get("https://api.github.com/repos/yumaoss/flrx/releases/latest")
        .header(header::USER_AGENT, "flyx-panel")
        .header(header::ACCEPT, "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await;
    let resp = match resp {
        Ok(r) => r,
        Err(e) => return err_msg(format!("检查更新失败：无法连接 GitHub（{e}）")),
    };
    if !resp.status().is_success() {
        return err_msg(format!(
            "检查更新失败：GitHub 返回 HTTP {}（可能触发 API 限流，请稍后再试）",
            resp.status()
        ));
    }
    let release: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return err_msg(format!("检查更新失败：解析 GitHub Release 信息失败（{e}）")),
    };
    let Some(tag) = release.get("tag_name").and_then(|v| v.as_str()) else {
        return err_msg("检查更新失败：GitHub Release 信息缺少 tag_name");
    };
    let latest = tag.trim().trim_start_matches(['v', 'V']).to_string();
    if parse_version(&latest).is_none() {
        return err_msg(format!("检查更新失败：无法解析最新版本号 {tag}"));
    }
    let has_update = version_is_newer(&current, &latest);
    let release_url = release
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/yumaoss/flrx/releases")
        .to_string();
    let notes: String = release
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(2000)
        .collect();
    let name = release
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or(tag)
        .to_string();
    let published_at = release
        .get("published_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let prerelease = release
        .get("prerelease")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    ok(json!({
        "currentVersion": current,
        "latestVersion": latest,
        "hasUpdate": has_update,
        "channel": "stable",
        "reason": if has_update {
            "发现新版本，请下载发布包后手动升级二进制并重启服务"
        } else {
            "当前已是最新版本"
        },
        "releaseUrl": release_url,
        "notes": notes,
        "capability": capability,
        "releases": [{
            "version": latest,
            "name": name,
            "publishedAt": published_at,
            "prerelease": prerelease,
            "channel": "stable",
            "releaseUrl": release_url,
            "notes": notes,
        }]
    }))
}


// ---------------------------------------------------------------------------
// GitHub download proxy (面板中转 preset: {panel}/api/v1/open_api/gh)
//
// Kernel downloads are rewritten to `{mirror}/{original github url}`.
// When the mirror is this panel, agents cannot present an admin JWT, so
// the panel signs the download URL it hands to the agent with a
// short-lived token (see sign_github_proxy_url). Direct use requires an
// admin session. Either way the proxy only serves allow-listed GitHub
// hosts, only while `github_proxy_enabled` is on, and caps the body.
// ---------------------------------------------------------------------------

const GITHUB_PROXY_MAX_BYTES: usize = 256 * 1024 * 1024;
const GITHUB_PROXY_TOKEN_TTL_SECS: i64 = 3600;

fn github_proxy_signature(secret: &str, exp: i64) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("flyx-gh-proxy-v1:{exp}:{secret}").as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Insert a signed, expiring token into a panel-mirror download URL of
/// the form `{origin}/api/v1/open_api/gh/https://github.com/...`.
/// Non-panel mirrors are returned unchanged.
pub(crate) fn sign_github_proxy_url(url: &str, secret: &str, now_secs: i64) -> String {
    let Some(idx) = url.find("/api/v1/open_api/gh/") else {
        return url.to_string();
    };
    let exp = now_secs + GITHUB_PROXY_TOKEN_TTL_SECS;
    let sig = github_proxy_signature(secret, exp);
    format!(
        "{}/api/v1/open_api/gh/t/{exp}.{sig}/{}",
        &url[..idx],
        &url[idx + "/api/v1/open_api/gh/".len()..]
    )
}

fn github_proxy_token_valid(secret: &str, token: &str, now_secs: i64) -> bool {
    let Some((exp_raw, sig)) = token.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_raw.parse::<i64>() else {
        return false;
    };
    if exp < now_secs || exp > now_secs + GITHUB_PROXY_TOKEN_TTL_SECS + 300 {
        return false;
    }
    let expected = github_proxy_signature(secret, exp);
    // Constant-time compare over equal-length hex strings.
    sig.len() == expected.len()
        && sig
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Normalize the wildcard tail into an upstream GitHub URL, accepting
/// `https://github.com/...`, the slash-collapsed `https:/github.com/...`
/// some proxies produce, and bare `github.com/...`. Only allow-listed
/// GitHub hosts over https pass.
fn github_proxy_upstream_url(tail: &str, query: Option<&str>) -> Option<String> {
    let tail = tail.trim_start_matches('/');
    let candidate = if let Some(rest) = tail.strip_prefix("https://") {
        format!("https://{rest}")
    } else if let Some(rest) = tail.strip_prefix("https:/") {
        format!("https://{rest}")
    } else {
        format!("https://{tail}")
    };
    let url = reqwest::Url::parse(&candidate).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    match url.host_str() {
        Some(
            "github.com"
            | "api.github.com"
            | "raw.githubusercontent.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "codeload.github.com",
        ) => {}
        _ => return None,
    }
    let mut out = url.to_string();
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        out.push('?');
        out.push_str(q);
    }
    Some(out)
}

fn github_proxy_admin_authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let header_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().strip_prefix("Bearer ").unwrap_or(s.trim()).to_string())
        .unwrap_or_default();
    let token = if header_token.is_empty() {
        crate::middleware::extract_cookie_token(headers).unwrap_or_default()
    } else {
        header_token
    };
    if token.is_empty() {
        return false;
    }
    let Some(claims) = flyx_common::crypto::validate_token(&token, &state.jwt_secret) else {
        return false;
    };
    if claims.role_id != 0 {
        return false;
    }
    let Ok(user_id) = claims.sub.parse::<i64>() else {
        return false;
    };
    crate::middleware::check_user_auth_state(state, user_id, &claims).is_some()
}

pub async fn github_proxy(
    State(state): State<AppState>,
    Path(tail): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let enabled = state
        .db
        .get()
        .ok()
        .and_then(|conn| get_config_value(&conn, "github_proxy_enabled"))
        .is_some_and(|v| config_truthy(&v));
    if !enabled {
        return (StatusCode::FORBIDDEN, "GitHub 加速未开启").into_response();
    }
    // Optional signed-token segment issued to agents by the panel.
    let (tail, signed_ok) = match tail.strip_prefix("t/") {
        Some(rest) => match rest.split_once('/') {
            Some((token, upstream)) => (
                upstream.to_string(),
                github_proxy_token_valid(
                    &state.jwt_secret,
                    token,
                    Utc::now().timestamp(),
                ),
            ),
            None => (tail.clone(), false),
        },
        None => (tail.clone(), false),
    };
    if !signed_ok && !github_proxy_admin_authorized(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "需要管理员登录或有效的面板签名").into_response();
    }
    let Some(upstream) = github_proxy_upstream_url(&tail, uri.query()) else {
        return (StatusCode::BAD_REQUEST, "仅代理 GitHub 域名").into_response();
    };
    match fetch_public_http_bytes(&upstream, Some("flyx-panel"), GITHUB_PROXY_MAX_BYTES).await {
        Ok((body, upstream_headers)) => {
            let mut resp_headers = HeaderMap::new();
            if let Some(ct) = upstream_headers.get(header::CONTENT_TYPE) {
                resp_headers.insert(header::CONTENT_TYPE, ct.clone());
            }
            if let Some(cd) = upstream_headers.get(header::CONTENT_DISPOSITION) {
                resp_headers.insert(header::CONTENT_DISPOSITION, cd.clone());
            }
            (StatusCode::OK, resp_headers, body).into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, format!("GitHub 代理下载失败: {e}")).into_response(),
    }
}

/// Backup type selection. The settings UI offers six legacy types;
/// selecting all six (or sending no types) is a full backup and also
/// carries subscriptions / remote sources / node groups / templates,
/// which have no dedicated checkbox yet. Explicit new type names are
/// honoured for API callers.
fn backup_type_selected(types: &[String], name: &str) -> bool {
    const LEGACY: [&str; 6] = ["users", "nodes", "tunnels", "forwards", "configs", "inbounds"];
    if types.is_empty() || types.iter().any(|t| t == name) {
        return true;
    }
    let full_legacy = LEGACY.iter().all(|t| types.iter().any(|x| x == t));
    full_legacy
        && matches!(
            name,
            "subscriptions" | "remoteSources" | "nodeGroups" | "subscriptionTemplates"
        )
}

pub async fn backup_export(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> impl IntoResponse {
    let types: Vec<String> = req
        .get("types")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let has = |name: &str| backup_type_selected(&types, name);

    let Ok(conn) = state.db.get() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"code": -2, "msg": "数据库错误"})),
        )
            .into_response();
    };

    let mut payload = serde_json::Map::new();
    payload.insert("version".into(), json!(state.cfg.version));
    payload.insert("exportedAt".into(), json!(Utc::now().timestamp_millis()));

    if has("configs") {
        let mut cfgs = serde_json::Map::new();
        if let Ok(mut stmt) = conn.prepare("SELECT name, value FROM vite_config WHERE name != 'jwt_secret'") {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for (k, v) in rows.flatten() {
                    cfgs.insert(k, json!(v));
                }
            }
        }
        payload.insert("configs".into(), Value::Object(cfgs));
    }

    if has("users") {
        payload.insert("users".into(), dump_table(&conn, "SELECT id, user, pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time FROM \"user\"", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "user": r.get::<_, String>(1)?,
                "pwd": r.get::<_, String>(2)?,
                "roleId": r.get::<_, i32>(3)?,
                "expTime": r.get::<_, i64>(4)?,
                "flow": r.get::<_, i64>(5)?,
                "flowMiB": r.get::<_, i64>(6)?,
                "inFlow": r.get::<_, i64>(7)?,
                "outFlow": r.get::<_, i64>(8)?,
                "flowResetTime": r.get::<_, i64>(9)?,
                "num": r.get::<_, i64>(10)?,
                "status": r.get::<_, i32>(11)?,
                "createdTime": r.get::<_, i64>(12)?,
            }))
        }));
    }

    if has("nodes") {
        payload.insert("nodes".into(), dump_table(&conn, "SELECT id, name, secret, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, interface_name, remark, expiry_time, renewal_cycle, tcp_listen_addr, udp_listen_addr, inx, region, group_name, public_note, price, currency, traffic_quota_gb, traffic_calc, traffic_reset_day, created_time FROM node", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "secret": r.get::<_, String>(2)?,
                "serverIp": r.get::<_, String>(3)?,
                "serverIpV4": r.get::<_, Option<String>>(4)?,
                "serverIpV6": r.get::<_, Option<String>>(5)?,
                "extraIPs": r.get::<_, Option<String>>(6)?,
                "port": r.get::<_, String>(7)?,
                "interfaceName": r.get::<_, Option<String>>(8)?,
                "remark": r.get::<_, Option<String>>(9)?,
                "expiryTime": r.get::<_, Option<i64>>(10)?,
                "renewalCycle": r.get::<_, Option<String>>(11)?,
                "tcpListenAddr": r.get::<_, String>(12)?,
                "udpListenAddr": r.get::<_, String>(13)?,
                "inx": r.get::<_, i64>(14)?,
                "region": r.get::<_, String>(15)?,
                "group": r.get::<_, String>(16)?,
                "publicNote": r.get::<_, String>(17)?,
                "price": r.get::<_, f64>(18)?,
                "currency": r.get::<_, String>(19)?,
                "trafficQuotaGb": r.get::<_, i64>(20)?,
                "trafficCalc": r.get::<_, String>(21)?,
                "trafficResetDay": r.get::<_, i64>(22)?,
                "createdTime": r.get::<_, i64>(23)?,
                "forwardMode": "agent",
            }))
        }));
    }

    if has("tunnels") {
        payload.insert("tunnels".into(), dump_table(&conn, "SELECT id, name, traffic_ratio, type, protocol, flow, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, created_time FROM tunnel", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "trafficRatio": r.get::<_, f64>(2)?,
                "type": r.get::<_, i32>(3)?,
                "protocol": r.get::<_, String>(4)?,
                "flow": r.get::<_, i64>(5)?,
                "status": r.get::<_, i32>(6)?,
                "inIp": r.get::<_, Option<String>>(7)?,
                "inx": r.get::<_, i64>(8)?,
                "ipPreference": r.get::<_, String>(9)?,
                "probeTargetHost": r.get::<_, String>(10)?,
                "probeTargetPort": r.get::<_, i64>(11)?,
                "createdTime": r.get::<_, i64>(12)?,
            }))
        }));
    }

    if has("tunnels") || has("chainTunnels") {
        payload.insert("chainTunnels".into(), dump_table(&conn, "SELECT id, tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip FROM chain_tunnel", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "tunnelId": r.get::<_, i64>(1)?,
                "chainType": r.get::<_, String>(2)?,
                "nodeId": r.get::<_, i64>(3)?,
                "port": r.get::<_, Option<i64>>(4)?,
                "strategy": r.get::<_, Option<String>>(5)?,
                "inx": r.get::<_, Option<i64>>(6)?,
                "protocol": r.get::<_, Option<String>>(7)?,
                "connectIp": r.get::<_, Option<String>>(8)?,
            }))
        }));
    }

    if has("forwards") {
        payload.insert("forwards".into(), dump_table(&conn, "SELECT id, user_id, user_name, name, tunnel_id, remote_addr, in_flow, out_flow, status, inx, created_time FROM forward", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "userId": r.get::<_, i64>(1)?,
                "userName": r.get::<_, String>(2)?,
                "name": r.get::<_, String>(3)?,
                "tunnelId": r.get::<_, i64>(4)?,
                "remoteAddr": r.get::<_, String>(5)?,
                "inFlow": r.get::<_, i64>(6)?,
                "outFlow": r.get::<_, i64>(7)?,
                "status": r.get::<_, i32>(8)?,
                "inx": r.get::<_, i64>(9)?,
                "createdTime": r.get::<_, i64>(10)?,
            }))
        }));
    }

    if has("forwards") || has("forwardPorts") {
        payload.insert("forwardPorts".into(), dump_table(&conn, "SELECT id, forward_id, node_id, port, in_ip, hop_index, target_addr FROM forward_port", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "forwardId": r.get::<_, i64>(1)?,
                "nodeId": r.get::<_, i64>(2)?,
                "port": r.get::<_, i64>(3)?,
                "inIp": r.get::<_, Option<String>>(4)?,
                "hopIndex": r.get::<_, i64>(5)?,
                "targetAddr": r.get::<_, String>(6)?,
            }))
        }));
    }

    if has("users") || has("tunnels") || has("userTunnels") {
        payload.insert("userTunnels".into(), dump_table(&conn, "SELECT id, user_id, tunnel_id, speed_id, num, flow, flow_mib, in_flow, out_flow, flow_reset_time, flow_reset_at, exp_time, status FROM user_tunnel", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "userId": r.get::<_, i64>(1)?,
                "tunnelId": r.get::<_, i64>(2)?,
                "speedId": r.get::<_, Option<i64>>(3)?,
                "num": r.get::<_, i64>(4)?,
                "flow": r.get::<_, i64>(5)?,
                "flowMiB": r.get::<_, i64>(6)?,
                "inFlow": r.get::<_, i64>(7)?,
                "outFlow": r.get::<_, i64>(8)?,
                "flowResetTime": r.get::<_, i64>(9)?,
                "flowResetAt": r.get::<_, i64>(10)?,
                "expTime": r.get::<_, i64>(11)?,
                "status": r.get::<_, i32>(12)?,
            }))
        }));
    }

    if has("nodes") || has("inbounds") || has("kernels") || has("nodeKernels") {
        payload.insert("nodeKernels".into(), dump_table(&conn, "SELECT id, node_id, kernel_type, version, enabled, created_time, updated_time FROM node_kernel", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "nodeId": r.get::<_, i64>(1)?,
                "kernelType": r.get::<_, String>(2)?,
                "version": r.get::<_, String>(3)?,
                "enabled": r.get::<_, i32>(4)?,
                "createdTime": r.get::<_, i64>(5)?,
                "updatedTime": r.get::<_, i64>(6)?,
            }))
        }));
    }

    if has("nodes") || has("inbounds") || has("kernels") || has("nodeInbounds") {
        payload.insert("nodeInbounds".into(), dump_table(&conn, "SELECT id, kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_address_mode, share_host, share_port, mux_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, inx, created_time, updated_time, outbound_id, split_rules, default_block, rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags, source_id, source_order, imported_name FROM node_inbound", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "kernelId": r.get::<_, i64>(1)?,
                "nodeId": r.get::<_, i64>(2)?,
                "name": r.get::<_, String>(3)?,
                "protocol": r.get::<_, String>(4)?,
                "listen": r.get::<_, String>(5)?,
                "port": r.get::<_, i64>(6)?,
                "transport": r.get::<_, String>(7)?,
                "security": r.get::<_, String>(8)?,
                "settings": r.get::<_, String>(9)?,
                "extra": r.get::<_, String>(10)?,
                "shareAddressMode": r.get::<_, String>(11)?,
                "shareHost": r.get::<_, String>(12)?,
                "sharePort": r.get::<_, i64>(13)?,
                "muxPort": r.get::<_, i64>(14)?,
                "remark": r.get::<_, String>(15)?,
                "relayOnly": r.get::<_, i32>(16)?,
                "acceptProxyProtocol": r.get::<_, i32>(17)?,
                "relayWhitelist": r.get::<_, i32>(18)?,
                "whitelistExtra": r.get::<_, String>(19)?,
                "enabled": r.get::<_, i32>(20)?,
                "inx": r.get::<_, i64>(21)?,
                "createdTime": r.get::<_, i64>(22)?,
                "updatedTime": r.get::<_, i64>(23)?,
                "outboundId": r.get::<_, i64>(24)?,
                "splitRules": r.get::<_, String>(25)?,
                "defaultBlock": r.get::<_, i32>(26)?,
                "rateUpMbps": r.get::<_, i64>(27)?,
                "rateDownMbps": r.get::<_, i64>(28)?,
                "outboundIpStrategy": r.get::<_, String>(29)?,
                "tags": r.get::<_, String>(30)?,
                "sourceId": r.get::<_, i64>(31)?,
                "sourceOrder": r.get::<_, i64>(32)?,
                "importedName": r.get::<_, String>(33)?,
            }))
        }));
    }


    if has("remoteSources") {
        payload.insert("remoteSources".into(), dump_table(&conn, "SELECT id, name, url, interval_hours, relay_only, kind, role, enabled, last_fetch, last_error, node_count, userinfo, user_agent, created_time, updated_time FROM remote_source", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "url": r.get::<_, String>(2)?,
                "intervalHours": r.get::<_, i64>(3)?,
                "relayOnly": r.get::<_, i32>(4)?,
                "kind": r.get::<_, String>(5)?,
                "role": r.get::<_, String>(6)?,
                "enabled": r.get::<_, i32>(7)?,
                "lastFetch": r.get::<_, i64>(8)?,
                "lastError": r.get::<_, String>(9)?,
                "nodeCount": r.get::<_, i32>(10)?,
                "userinfo": r.get::<_, String>(11)?,
                "userAgent": r.get::<_, String>(12)?,
                "createdTime": r.get::<_, i64>(13)?,
                "updatedTime": r.get::<_, i64>(14)?,
            }))
        }));
    }

    if has("nodeGroups") {
        payload.insert("nodeGroups".into(), dump_table(&conn, "SELECT id, name, source_all, inbound_ids, source_ids, options, inx, created_time, updated_time FROM node_group", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "sourceAll": r.get::<_, i32>(2)?,
                "inboundIds": r.get::<_, String>(3)?,
                "sourceIds": r.get::<_, String>(4)?,
                "options": r.get::<_, String>(5)?,
                "inx": r.get::<_, i64>(6)?,
                "createdTime": r.get::<_, i64>(7)?,
                "updatedTime": r.get::<_, i64>(8)?,
            }))
        }));
    }

    if has("subscriptionTemplates") {
        payload.insert("subscriptionTemplates".into(), dump_table(&conn, "SELECT id, name, kind, content, builder_config, source_url, last_fetch, last_error, created_time, updated_time FROM subscription_template", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "content": r.get::<_, String>(3)?,
                "builderConfig": r.get::<_, String>(4)?,
                "sourceUrl": r.get::<_, String>(5)?,
                "lastFetch": r.get::<_, i64>(6)?,
                "lastError": r.get::<_, String>(7)?,
                "createdTime": r.get::<_, i64>(8)?,
                "updatedTime": r.get::<_, i64>(9)?,
            }))
        }));
    }

    if has("subscriptions") {
        payload.insert("subscriptions".into(), dump_table(&conn, "SELECT id, name, kind, token, uuid, password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, applied_active, upload_bytes, download_bytes, traffic_limit, reset_day, traffic_reset_time, traffic_since, max_online_ips, ip_action, ip_suspend_minutes, ip_suspended_until, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, updated_time FROM subscription", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "token": r.get::<_, String>(3)?,
                "uuid": r.get::<_, String>(4)?,
                "password": r.get::<_, String>(5)?,
                "sourceAll": r.get::<_, i32>(6)?,
                "inboundIds": r.get::<_, String>(7)?,
                "sourceIds": r.get::<_, String>(8)?,
                "groupIds": r.get::<_, String>(9)?,
                "options": r.get::<_, String>(10)?,
                "expireTime": r.get::<_, i64>(11)?,
                "enabled": r.get::<_, i32>(12)?,
                "appliedActive": r.get::<_, i32>(13)?,
                "uploadBytes": r.get::<_, i64>(14)?,
                "downloadBytes": r.get::<_, i64>(15)?,
                "trafficLimit": r.get::<_, i64>(16)?,
                "resetDay": r.get::<_, i64>(17)?,
                "trafficResetTime": r.get::<_, i64>(18)?,
                "trafficSince": r.get::<_, i64>(19)?,
                "maxOnlineIps": r.get::<_, i64>(20)?,
                "ipAction": r.get::<_, String>(21)?,
                "ipSuspendMinutes": r.get::<_, i64>(22)?,
                "ipSuspendedUntil": r.get::<_, i64>(23)?,
                "maxPullIps": r.get::<_, i64>(24)?,
                "remark": r.get::<_, String>(25)?,
                "pinned": r.get::<_, i32>(26)?,
                "groupName": r.get::<_, String>(27)?,
                "tags": r.get::<_, String>(28)?,
                "userId": r.get::<_, i64>(29)?,
                "inx": r.get::<_, i64>(30)?,
                "createdTime": r.get::<_, i64>(31)?,
                "updatedTime": r.get::<_, i64>(32)?,
            }))
        }));
    }

    // M23: label exactly what this export contains. `includedTypes` is the
    // actual scope after dependency expansion, so selecting e.g. "tunnels"
    // cannot silently surprise the admin with chainTunnels/userTunnels.
    let included_types: Vec<String> = payload
        .keys()
        .filter(|k| k.as_str() != "version" && k.as_str() != "exportedAt")
        .cloned()
        .collect();
    let mut sensitive_categories: Vec<&str> = Vec::new();
    if let Some(cfgs) = payload.get("configs").and_then(|v| v.as_object()) {
        if cfgs.keys().any(|k| is_sensitive_config_key(k)) {
            sensitive_categories.push("config_secrets");
        }
    }
    let non_empty = |key: &str| {
        payload
            .get(key)
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    };
    if non_empty("users") {
        sensitive_categories.push("user_password_hashes");
    }
    if non_empty("nodes") {
        sensitive_categories.push("node_secrets");
    }
    if non_empty("nodeInbounds") {
        sensitive_categories.push("inbound_credentials_and_private_keys");
    }
    if non_empty("subscriptions") {
        sensitive_categories.push("subscription_tokens_and_credentials");
    }
    if non_empty("remoteSources") {
        // Source URLs commonly embed access tokens.
        sensitive_categories.push("remote_source_urls");
    }
    let contains_secrets = !sensitive_categories.is_empty();
    payload.insert("requestedTypes".into(), json!(types));
    payload.insert("includedTypes".into(), json!(included_types.clone()));
    payload.insert("containsSecrets".into(), json!(contains_secrets));
    payload.insert(
        "sensitiveCategories".into(),
        json!(sensitive_categories.clone()),
    );

    let password = str_field(&req, &["password", "backupPassword"]);
    let plain_body = serde_json::to_vec_pretty(&Value::Object(payload)).unwrap_or_default();
    let (body, encrypted) = if password.is_empty() {
        (plain_body, false)
    } else {
        match encrypt_backup(&plain_body, &password) {
            Ok(envelope) => {
                let mut outer = serde_json::to_value(&envelope).unwrap_or_else(|_| json!({}));
                if let Value::Object(ref mut obj) = outer {
                    obj.insert("encrypted".into(), json!(true));
                    obj.insert("containsSecrets".into(), json!(contains_secrets));
                    obj.insert(
                        "sensitiveCategories".into(),
                        json!(sensitive_categories.clone()),
                    );
                    obj.insert("exportedAt".into(), json!(Utc::now().timestamp_millis()));
                }
                (serde_json::to_vec_pretty(&outer).unwrap_or_default(), true)
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"code": -1, "msg": format!("备份加密失败: {e}（口令至少 8 位）")})),
                )
                    .into_response();
            }
        }
    };

    audit_backup(
        &state,
        &auth,
        "backup.export",
        &format!(
            "encrypted={encrypted} containsSecrets={contains_secrets} categories={} includedTypes={}",
            sensitive_categories.join(","),
            included_types.join(",")
        ),
    );

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    headers.insert(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"flyx-backup.json\"".parse().unwrap(),
    );
    headers.insert(
        "x-flyx-contains-secrets",
        if contains_secrets { "true" } else { "false" }
            .parse()
            .unwrap(),
    );
    headers.insert(
        "x-flyx-backup-encrypted",
        if encrypted { "true" } else { "false" }.parse().unwrap(),
    );
    (StatusCode::OK, headers, body).into_response()
}

pub async fn backup_import(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    // Encrypted envelope: decrypt first; control fields (types /
    // confirmSensitive) may ride on the outer object.
    let req = if req.get("format").and_then(|v| v.as_str()) == Some(BACKUP_ENVELOPE_FORMAT)
        || req.get("encrypted").and_then(|v| v.as_bool()) == Some(true)
    {
        let password = str_field(&req, &["password", "backupPassword"]);
        if password.is_empty() {
            return err_msg("这是加密备份，导入时必须提供 password");
        }
        let envelope: BackupEnvelope = match serde_json::from_value(req.clone()) {
            Ok(e) => e,
            Err(e) => return err_msg(format!("加密备份格式无效: {e}")),
        };
        let plain = match decrypt_backup(&envelope, &password) {
            Ok(p) => p,
            Err(e) => return err_msg(format!("备份解密失败（口令错误或文件损坏）: {e}")),
        };
        let mut inner: Value = match serde_json::from_slice(&plain) {
            Ok(v) => v,
            Err(e) => return err_msg(format!("解密后的备份不是有效 JSON: {e}")),
        };
        if let Value::Object(ref mut obj) = inner {
            for key in ["types", "confirmSensitive", "confirm_sensitive"] {
                if let Some(v) = req.get(key) {
                    obj.insert(key.to_string(), v.clone());
                }
            }
        }
        inner
    } else {
        req
    };
    // H6: sensitive fields land only on explicit confirmation. A first
    // unconfirmed import acts as the preview: everything non-sensitive is
    // imported and skippedSensitive lists what confirmation would add.
    let confirm_sensitive = req
        .get("confirmSensitive")
        .or_else(|| req.get("confirm_sensitive"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut skipped_sensitive: Vec<Value> = Vec::new();
    let types: Vec<String> = req
        .get("types")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let has = |name: &str| backup_type_selected(&types, name);

    let now = Utc::now().timestamp_millis();
    let mut configs_imported = 0i64;
    let mut users_imported = 0i64;
    let mut nodes_imported = 0i64;
    let mut tunnels_imported = 0i64;
    let mut chain_tunnels_imported = 0i64;
    let mut forwards_imported = 0i64;
    let mut forward_ports_imported = 0i64;
    let mut user_tunnels_imported = 0i64;
    let mut node_kernels_imported = 0i64;
    let mut node_inbounds_imported = 0i64;
    let mut admin_users_skipped = 0i64;
    let mut subscriptions_imported = 0i64;
    let mut remote_sources_imported = 0i64;
    let mut node_groups_imported = 0i64;
    let mut subscription_templates_imported = 0i64;

    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
            return err_code(-2, "开启导入事务失败");
        };

        if has("configs") {
            if let Some(cfgs) = req.get("configs").and_then(|v| v.as_object()) {
                for (k, v) in cfgs {
                    if k == "jwt_secret" {
                        // Never importable, even confirmed: a known JWT
                        // secret is instant admin forgery.
                        skipped_sensitive.push(skipped_entry(
                            "config_secret",
                            k,
                            "jwt_secret 永不从备份导入",
                        ));
                        continue;
                    }
                    if is_sensitive_config_key(k) && !confirm_sensitive {
                        skipped_sensitive.push(skipped_entry(
                            "config_secret",
                            k,
                            "敏感配置需 confirmSensitive=true 才导入",
                        ));
                        continue;
                    }
                    if let Some(s) = v.as_str() {
                        if tx
                            .execute(
                                "INSERT INTO vite_config (name, value, time) VALUES (?1, ?2, ?3)
                                 ON CONFLICT(name) DO UPDATE SET value = excluded.value, time = excluded.time",
                                params![k, s, now],
                            )
                            .is_ok()
                        {
                            configs_imported += 1;
                        }
                    }
                }
            }
        }

        if has("users") {
            if let Some(users) = req.get("users").and_then(|v| v.as_array()) {
                for u in users {
                    let id = u.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let uname = u.get("user").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let pwd = u.get("pwd").and_then(|v| v.as_str()).unwrap_or("");
                    let role_id = u.get("roleId").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    if role_id == 0 {
                        // Security stance: admin accounts (and their
                        // password hashes) are never restored from a
                        // backup, even with confirmSensitive. Report
                        // the skip instead of silently dropping it;
                        // the entry rides skippedSensitive so the UI
                        // shows it, but confirming will not restore it.
                        admin_users_skipped += 1;
                        skipped_sensitive.push(skipped_entry(
                            "admin_account",
                            if uname.is_empty() { "(unnamed admin)" } else { uname },
                            "管理员账号不从备份恢复（安全口径，确认敏感导入也不会恢复其密码）",
                        ));
                        continue;
                    }
                    if uname.is_empty() || pwd.is_empty() {
                        continue;
                    }
                    let exp_time = u.get("expTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow = u.get("flow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_mib = u.get("flowMiB").and_then(|v| v.as_i64()).unwrap_or(0);
                    let in_flow = u.get("inFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let out_flow = u.get("outFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_reset_time = u.get("flowResetTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let num = u.get("num").and_then(|v| v.as_i64()).unwrap_or(0);
                    let status = u.get("status").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let created_time = u.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);

                    // Password hashes are sensitive: unconfirmed import
                    // keeps the existing hash (and does not invalidate
                    // sessions); a brand-new user is skipped entirely
                    // rather than created with a backup-supplied password.
                    let existing: Option<(String, i64)> = if id > 0 {
                        tx.query_row(
                            "SELECT pwd, password_changed_at FROM \"user\" WHERE id = ?1 AND role_id != 0",
                            params![id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .ok()
                    } else {
                        tx.query_row(
                            "SELECT pwd, password_changed_at FROM \"user\" WHERE user = ?1 AND role_id != 0",
                            params![uname],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .ok()
                    };
                    let (effective_pwd, pwd_changed_at, token_bump): (String, i64, i64) =
                        if confirm_sensitive {
                            (pwd.to_string(), now, 1)
                        } else {
                            match existing {
                                Some((old_pwd, old_changed)) => {
                                    skipped_sensitive.push(skipped_entry(
                                        "user_password_hash",
                                        uname,
                                        "未确认：保留现有密码哈希",
                                    ));
                                    (old_pwd, old_changed, 0)
                                }
                                None => {
                                    skipped_sensitive.push(skipped_entry(
                                        "user_password_hash",
                                        uname,
                                        "未确认：新用户不以备份密码创建，整条跳过",
                                    ));
                                    continue;
                                }
                            }
                        };

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO \"user\" (id, user, pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time, updated_time, password_changed_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                             ON CONFLICT(id) DO UPDATE SET
                                user = excluded.user,
                                pwd = excluded.pwd,
                                exp_time = excluded.exp_time,
                                flow = excluded.flow,
                                flow_mib = excluded.flow_mib,
                                in_flow = excluded.in_flow,
                                out_flow = excluded.out_flow,
                                flow_reset_time = excluded.flow_reset_time,
                                num = excluded.num,
                                status = excluded.status,
                                updated_time = excluded.updated_time,
                                password_changed_at = ?15,
                                token_version = token_version + ?16
                             WHERE \"user\".role_id != 0",
                            params![id, uname, effective_pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time, now, pwd_changed_at, token_bump],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO \"user\" (user, pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time, updated_time, password_changed_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                             ON CONFLICT(user) DO UPDATE SET
                                pwd = excluded.pwd,
                                exp_time = excluded.exp_time,
                                flow = excluded.flow,
                                flow_mib = excluded.flow_mib,
                                in_flow = excluded.in_flow,
                                out_flow = excluded.out_flow,
                                flow_reset_time = excluded.flow_reset_time,
                                num = excluded.num,
                                status = excluded.status,
                                updated_time = excluded.updated_time,
                                password_changed_at = ?14
                             WHERE \"user\".role_id != 0",
                            params![uname, effective_pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time, now, pwd_changed_at],
                        )
                    };
                    if let Ok(changed) = res {
                        if changed > 0 {
                            users_imported += 1;
                        }
                    }
                }
            }
        }

        if has("nodes") {
            if let Some(nodes) = req.get("nodes").and_then(|v| v.as_array()) {
                for n in nodes {
                    let id = n.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = n.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let secret = n.get("secret").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let server_ip = n.get("serverIp").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let port = n.get("port").and_then(|v| v.as_str()).unwrap_or("1000-65535");
                    if name.is_empty() || server_ip.is_empty() || !is_valid_node_secret(secret) {
                        continue;
                    }
                    if !node_secret_strong_enough(secret) {
                        // Rejected even when confirmed: a weak secret lets
                        // anyone impersonate the node.
                        skipped_sensitive.push(skipped_entry(
                            "node_secret",
                            name,
                            "节点 secret 弱于 32 字符/熵不足，整条拒绝",
                        ));
                        continue;
                    }
                    // Unconfirmed: keep the existing node's secret; a new
                    // node is skipped rather than created with a
                    // backup-supplied secret.
                    let existing_secret: Option<String> = if id > 0 {
                        tx.query_row(
                            "SELECT secret FROM node WHERE id = ?1",
                            params![id],
                            |r| r.get(0),
                        )
                        .ok()
                    } else {
                        None
                    };
                    let effective_secret: String = if confirm_sensitive {
                        secret.to_string()
                    } else {
                        match existing_secret {
                            Some(old) => {
                                skipped_sensitive.push(skipped_entry(
                                    "node_secret",
                                    name,
                                    "未确认：保留现有节点 secret",
                                ));
                                old
                            }
                            None => {
                                skipped_sensitive.push(skipped_entry(
                                    "node_secret",
                                    name,
                                    "未确认：新节点不以备份 secret 创建，整条跳过",
                                ));
                                continue;
                            }
                        }
                    };
                    let secret = effective_secret.as_str();
                    let server_ip_v4 = n.get("serverIpV4").and_then(|v| v.as_str());
                    let server_ip_v6 = n.get("serverIpV6").and_then(|v| v.as_str());
                    let extra_ips = n.get("extraIPs").and_then(|v| v.as_str());
                    let interface_name = n.get("interfaceName").and_then(|v| v.as_str());
                    let remark = n.get("remark").and_then(|v| v.as_str());
                    let expiry_time = n.get("expiryTime").and_then(|v| v.as_i64());
                    let renewal_cycle = n.get("renewalCycle").and_then(|v| v.as_str());
                    let tcp_listen_addr = n.get("tcpListenAddr").and_then(|v| v.as_str()).unwrap_or("[::]");
                    let udp_listen_addr = n.get("udpListenAddr").and_then(|v| v.as_str()).unwrap_or("[::]");
                    let inx = n.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let region = n.get("region").and_then(|v| v.as_str()).unwrap_or("");
                    let group_name = n.get("group").and_then(|v| v.as_str()).unwrap_or("");
                    let public_note = n.get("publicNote").and_then(|v| v.as_str()).unwrap_or("");
                    let price = n.get("price").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let currency = n.get("currency").and_then(|v| v.as_str()).unwrap_or("CNY");
                    let traffic_quota_gb = n.get("trafficQuotaGb").and_then(|v| v.as_i64()).unwrap_or(0);
                    let traffic_calc = n.get("trafficCalc").and_then(|v| v.as_str()).unwrap_or("");
                    let traffic_reset_day = n.get("trafficResetDay").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = n.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);

                    let key_id = flyx_common::crypto::ws_auth_key_id(secret);

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO node (id, name, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, interface_name, remark, expiry_time, renewal_cycle, tcp_listen_addr, udp_listen_addr, inx, region, group_name, public_note, price, currency, traffic_quota_gb, traffic_calc, traffic_reset_day, created_time, updated_time, status, forward_mode)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, 0, 'agent')
                             ON CONFLICT(id) DO UPDATE SET
                                name = excluded.name,
                                secret = excluded.secret,
                                key_id = excluded.key_id,
                                server_ip = excluded.server_ip,
                                server_ip_v4 = excluded.server_ip_v4,
                                server_ip_v6 = excluded.server_ip_v6,
                                extra_ips = excluded.extra_ips,
                                port = excluded.port,
                                interface_name = excluded.interface_name,
                                remark = excluded.remark,
                                expiry_time = excluded.expiry_time,
                                renewal_cycle = excluded.renewal_cycle,
                                tcp_listen_addr = excluded.tcp_listen_addr,
                                udp_listen_addr = excluded.udp_listen_addr,
                                inx = excluded.inx,
                                region = excluded.region,
                                group_name = excluded.group_name,
                                public_note = excluded.public_note,
                                price = excluded.price,
                                currency = excluded.currency,
                                traffic_quota_gb = excluded.traffic_quota_gb,
                                traffic_calc = excluded.traffic_calc,
                                traffic_reset_day = excluded.traffic_reset_day,
                                updated_time = excluded.updated_time",
                            params![
                                id, name, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips,
                                port, interface_name, remark, expiry_time, renewal_cycle,
                                tcp_listen_addr, udp_listen_addr, inx, region, group_name,
                                public_note, price, currency, traffic_quota_gb, traffic_calc,
                                traffic_reset_day, created_time, now
                            ],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO node (name, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, interface_name, remark, expiry_time, renewal_cycle, tcp_listen_addr, udp_listen_addr, inx, region, group_name, public_note, price, currency, traffic_quota_gb, traffic_calc, traffic_reset_day, created_time, updated_time, status, forward_mode)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, 0, 'agent')
                             ON CONFLICT(secret) DO UPDATE SET
                                name = excluded.name,
                                key_id = excluded.key_id,
                                server_ip = excluded.server_ip,
                                port = excluded.port,
                                updated_time = excluded.updated_time",
                            params![
                                name, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips,
                                port, interface_name, remark, expiry_time, renewal_cycle,
                                tcp_listen_addr, udp_listen_addr, inx, region, group_name,
                                public_note, price, currency, traffic_quota_gb, traffic_calc,
                                traffic_reset_day, created_time, now
                            ],
                        )
                    };
                    if res.is_ok() {
                        nodes_imported += 1;
                    }
                }
            }
        }

        if has("tunnels") {
            if let Some(tunnels) = req.get("tunnels").and_then(|v| v.as_array()) {
                for t in tunnels {
                    let id = t.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() {
                        continue;
                    }
                    let ratio = t.get("trafficRatio").and_then(|v| v.as_f64()).unwrap_or(1.0);
                    let typ = if t.get("type").and_then(|v| v.as_i64()).unwrap_or(1) == 2 { 2 } else { 1 };
                    let flow = t.get("flow").and_then(|v| v.as_i64()).unwrap_or(1);
                    let status = t.get("status").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let in_ip = t.get("inIp").and_then(|v| v.as_str());
                    let inx = t.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let ip_preference = t.get("ipPreference").and_then(|v| v.as_str()).unwrap_or("");
                    let probe_target_host = t.get("probeTargetHost").and_then(|v| v.as_str()).unwrap_or("");
                    let probe_target_port = t.get("probeTargetPort").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = t.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO tunnel (id, name, traffic_ratio, type, protocol, flow, created_time, updated_time, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, engine)
                             VALUES (?1, ?2, ?3, ?4, 'nft', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'nft')
                             ON CONFLICT(id) DO UPDATE SET
                                name = excluded.name,
                                type = excluded.type,
                                traffic_ratio = excluded.traffic_ratio,
                                flow = excluded.flow,
                                updated_time = excluded.updated_time,
                                status = excluded.status,
                                in_ip = excluded.in_ip,
                                inx = excluded.inx,
                                ip_preference = excluded.ip_preference,
                                probe_target_host = excluded.probe_target_host,
                                probe_target_port = excluded.probe_target_port",
                            params![id, name, ratio, typ, flow, created_time, now, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO tunnel (name, traffic_ratio, type, protocol, flow, created_time, updated_time, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, engine)
                             VALUES (?1, ?2, ?3, 'nft', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'nft')",
                            params![name, ratio, typ, flow, created_time, now, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port],
                        )
                    };
                    if res.is_ok() {
                        tunnels_imported += 1;
                    }
                }
            }
        }

        if has("tunnels") || has("chainTunnels") {
            if let Some(chains) = req.get("chainTunnels").and_then(|v| v.as_array()) {
                let mut cleared_tunnels = HashSet::new();
                for ct in chains {
                    let id = ct.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let tunnel_id = ct.get("tunnelId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = ct.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let chain_type = ct.get("chainType").and_then(|v| v.as_str()).unwrap_or("1");
                    if tunnel_id <= 0 || node_id <= 0 {
                        continue;
                    }
                    if cleared_tunnels.insert(tunnel_id) {
                        let _ = tx.execute("DELETE FROM chain_tunnel WHERE tunnel_id = ?1", params![tunnel_id]);
                    }
                    let port = ct.get("port").and_then(|v| v.as_i64());
                    let strategy = ct.get("strategy").and_then(|v| v.as_str());
                    let inx = ct.get("inx").and_then(|v| v.as_i64());
                    let protocol = ct.get("protocol").and_then(|v| v.as_str());
                    let connect_ip = ct.get("connectIp").and_then(|v| v.as_str());
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO chain_tunnel (id, tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                             ON CONFLICT(id) DO UPDATE SET
                                tunnel_id = excluded.tunnel_id,
                                chain_type = excluded.chain_type,
                                node_id = excluded.node_id,
                                port = excluded.port,
                                strategy = excluded.strategy,
                                inx = excluded.inx,
                                protocol = excluded.protocol,
                                connect_ip = excluded.connect_ip",
                            params![id, tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO chain_tunnel (tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip],
                        )
                    };
                    if res.is_ok() {
                        chain_tunnels_imported += 1;
                    }
                }
            }
        }

        if has("forwards") {
            if let Some(forwards) = req.get("forwards").and_then(|v| v.as_array()) {
                for f in forwards {
                    let id = f.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let user_id = f.get("userId").and_then(|v| v.as_i64()).unwrap_or(1);
                    let user_name = f.get("userName").and_then(|v| v.as_str()).unwrap_or("admin_user");
                    let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let tunnel_id = f.get("tunnelId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let remote_addr = f.get("remoteAddr").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() || tunnel_id <= 0 || parse_single_target(remote_addr).is_err() {
                        continue;
                    }
                    if !confirm_sensitive && target_is_private(remote_addr) {
                        skipped_sensitive.push(skipped_entry(
                            "private_target_forward",
                            &format!("{name} -> {remote_addr}"),
                            "私网/回环/元数据目标需 confirmSensitive=true 才导入",
                        ));
                        continue;
                    }
                    let in_flow = f.get("inFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let out_flow = f.get("outFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let status = f.get("status").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let inx = f.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = f.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, in_flow, out_flow, created_time, updated_time, status, inx)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                             ON CONFLICT(id) DO UPDATE SET
                                user_id = excluded.user_id,
                                user_name = excluded.user_name,
                                name = excluded.name,
                                tunnel_id = excluded.tunnel_id,
                                remote_addr = excluded.remote_addr,
                                in_flow = excluded.in_flow,
                                out_flow = excluded.out_flow,
                                updated_time = excluded.updated_time,
                                status = excluded.status,
                                inx = excluded.inx",
                            params![id, user_id, user_name, name, tunnel_id, remote_addr, in_flow, out_flow, created_time, now, status, inx],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO forward (user_id, user_name, name, tunnel_id, remote_addr, in_flow, out_flow, created_time, updated_time, status, inx)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                            params![user_id, user_name, name, tunnel_id, remote_addr, in_flow, out_flow, created_time, now, status, inx],
                        )
                    };
                    if res.is_ok() {
                        forwards_imported += 1;
                    }
                }
            }
        }

        if has("forwards") || has("forwardPorts") {
            if let Some(fps) = req.get("forwardPorts").and_then(|v| v.as_array()) {
                let mut cleared_forwards = HashSet::new();
                for fp in fps {
                    let id = fp.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let forward_id = fp.get("forwardId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = fp.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let port = fp.get("port").and_then(|v| v.as_i64()).unwrap_or(0);
                    let in_ip = fp.get("inIp").and_then(|v| v.as_str());
                    let hop_index = fp.get("hopIndex").and_then(|v| v.as_i64()).unwrap_or(0);
                    let target_addr = fp.get("targetAddr").and_then(|v| v.as_str()).unwrap_or("");
                    if forward_id <= 0 || node_id <= 0 || !(1..=65535).contains(&port) {
                        continue;
                    }
                    if !confirm_sensitive
                        && !target_addr.trim().is_empty()
                        && target_is_private(target_addr)
                    {
                        skipped_sensitive.push(skipped_entry(
                            "private_target_forward_port",
                            &format!("forward {forward_id} -> {target_addr}"),
                            "私网/回环/元数据目标需 confirmSensitive=true 才导入",
                        ));
                        continue;
                    }
                    if cleared_forwards.insert(forward_id) {
                        let _ = tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![forward_id]);
                    }
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO forward_port (id, forward_id, node_id, port, in_ip, hop_index, target_addr)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                             ON CONFLICT(id) DO UPDATE SET
                                forward_id = excluded.forward_id,
                                node_id = excluded.node_id,
                                port = excluded.port,
                                in_ip = excluded.in_ip,
                                hop_index = excluded.hop_index,
                                target_addr = excluded.target_addr",
                            params![id, forward_id, node_id, port, in_ip, hop_index, target_addr],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO forward_port (forward_id, node_id, port, in_ip, hop_index, target_addr)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                            params![forward_id, node_id, port, in_ip, hop_index, target_addr],
                        )
                    };
                    if res.is_ok() {
                        forward_ports_imported += 1;
                    }
                }
            }
        }

        if has("users") || has("tunnels") || has("userTunnels") {
            if let Some(uts) = req.get("userTunnels").and_then(|v| v.as_array()) {
                for ut in uts {
                    let user_id = ut.get("userId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let tunnel_id = ut.get("tunnelId").and_then(|v| v.as_i64()).unwrap_or(0);
                    if user_id <= 0 || tunnel_id <= 0 {
                        continue;
                    }
                    let speed_id = ut.get("speedId").and_then(|v| v.as_i64());
                    let num = ut.get("num").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow = ut.get("flow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_mib = ut.get("flowMiB").and_then(|v| v.as_i64()).unwrap_or(0);
                    let in_flow = ut.get("inFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let out_flow = ut.get("outFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_reset_time = ut.get("flowResetTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_reset_at = ut.get("flowResetAt").and_then(|v| v.as_i64()).unwrap_or(0);
                    let exp_time = ut.get("expTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let status = ut.get("status").and_then(|v| v.as_i64()).unwrap_or(1) as i32;

                    if tx
                        .execute(
                            "INSERT INTO user_tunnel (user_id, tunnel_id, speed_id, num, flow, flow_mib, in_flow, out_flow, flow_reset_time, flow_reset_at, exp_time, status)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                             ON CONFLICT(user_id, tunnel_id) DO UPDATE SET
                                speed_id = excluded.speed_id,
                                num = excluded.num,
                                flow = excluded.flow,
                                flow_mib = excluded.flow_mib,
                                in_flow = excluded.in_flow,
                                out_flow = excluded.out_flow,
                                flow_reset_time = excluded.flow_reset_time,
                                flow_reset_at = excluded.flow_reset_at,
                                exp_time = excluded.exp_time,
                                status = excluded.status",
                            params![user_id, tunnel_id, speed_id, num, flow, flow_mib, in_flow, out_flow, flow_reset_time, flow_reset_at, exp_time, status],
                        )
                        .is_ok()
                    {
                        user_tunnels_imported += 1;
                    }
                }
            }
        }

        if has("nodes") || has("inbounds") || has("kernels") || has("nodeKernels") {
            if let Some(nks) = req.get("nodeKernels").and_then(|v| v.as_array()) {
                for nk in nks {
                    let id = nk.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = nk.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let kernel_type = nk.get("kernelType").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if node_id <= 0 || kernel_type.is_empty() {
                        continue;
                    }
                    let version = nk.get("version").and_then(|v| v.as_str()).unwrap_or("latest");
                    let enabled = nk.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let created_time = nk.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO node_kernel (id, node_id, kernel_type, version, enabled, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                             ON CONFLICT(node_id, kernel_type) DO UPDATE SET
                                version = excluded.version,
                                enabled = excluded.enabled,
                                updated_time = excluded.updated_time",
                            params![id, node_id, kernel_type, version, enabled, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO node_kernel (node_id, kernel_type, version, enabled, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                             ON CONFLICT(node_id, kernel_type) DO UPDATE SET
                                version = excluded.version,
                                enabled = excluded.enabled,
                                updated_time = excluded.updated_time",
                            params![node_id, kernel_type, version, enabled, created_time, now],
                        )
                    };
                    if res.is_ok() {
                        node_kernels_imported += 1;
                    }
                }
            }
        }

        if has("nodes") || has("inbounds") || has("kernels") || has("nodeInbounds") {
            if let Some(nis) = req.get("nodeInbounds").and_then(|v| v.as_array()) {
                for ni in nis {
                    let id = ni.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let kernel_id = ni.get("kernelId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = ni.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = ni.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let protocol = ni.get("protocol").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let port = ni.get("port").and_then(|v| v.as_i64()).unwrap_or(0);
                    let source_id = ni.get("sourceId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let source_order = ni.get("sourceOrder").and_then(|v| v.as_i64()).unwrap_or(0);
                    let imported_name = ni.get("importedName").and_then(|v| v.as_str()).unwrap_or("");
                    // Local inbounds need kernel+node; remote-source
                    // inbounds legitimately carry kernel_id/node_id 0
                    // with a source_id.
                    let local_ok = kernel_id > 0 && node_id > 0;
                    let remote_ok = kernel_id == 0 && node_id == 0 && source_id > 0;
                    if !(local_ok || remote_ok) || name.is_empty() || protocol.is_empty() || !(1..=65535).contains(&port) {
                        continue;
                    }
                    let listen = ni.get("listen").and_then(|v| v.as_str()).unwrap_or("::");
                    let transport = ni.get("transport").and_then(|v| v.as_str()).unwrap_or("");
                    let mut security = ni.get("security").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let mut settings = ni.get("settings").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let extra = ni.get("extra").and_then(|v| v.as_str()).unwrap_or("");
                    let share_address_mode = ni.get("shareAddressMode").and_then(|v| v.as_str()).unwrap_or("auto");
                    let share_host = ni.get("shareHost").and_then(|v| v.as_str()).unwrap_or("");
                    let share_port = ni.get("sharePort").and_then(|v| v.as_i64()).unwrap_or(0);
                    let mux_port = ni.get("muxPort").and_then(|v| v.as_i64()).unwrap_or(0);
                    let remark = ni.get("remark").and_then(|v| v.as_str()).unwrap_or("");
                    let relay_only = ni.get("relayOnly").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let accept_pp = ni.get("acceptProxyProtocol").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let relay_wl = ni.get("relayWhitelist").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let wl_extra = ni.get("whitelistExtra").and_then(|v| v.as_str()).unwrap_or("");
                    let enabled = ni.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let inx = ni.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = ni.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let outbound_id = ni.get("outboundId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let split_rules = ni.get("splitRules").and_then(|v| v.as_str()).unwrap_or("");
                    let default_block = ni.get("defaultBlock").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let rate_up_mbps = ni.get("rateUpMbps").and_then(|v| v.as_i64()).unwrap_or(0);
                    let rate_down_mbps = ni.get("rateDownMbps").and_then(|v| v.as_i64()).unwrap_or(0);
                    let outbound_ip_strategy = ni.get("outboundIpStrategy").and_then(|v| v.as_str()).unwrap_or("auto");
                    let tags = ni.get("tags").and_then(|v| v.as_str()).unwrap_or("");

                    // Certificate paths outside the M10 allowlist are
                    // stripped even when confirmed; kernels would reject
                    // them at render time anyway.
                    let (cleaned_security, stripped_paths) = strip_disallowed_cert_paths(&security);
                    if !stripped_paths.is_empty() {
                        security = cleaned_security;
                        for path in &stripped_paths {
                            skipped_sensitive.push(skipped_entry(
                                "inbound_cert_path",
                                &format!("{name}: {path}"),
                                "证书路径不在允许目录内，已剥离",
                            ));
                        }
                    }
                    // Inbound settings/security carry credentials and
                    // private keys (Reality/WireGuard/PSK). Unconfirmed:
                    // keep the existing inbound's, skip brand-new ones.
                    if !confirm_sensitive {
                        let existing: Option<(String, String)> = if id > 0 {
                            tx.query_row(
                                "SELECT settings, security FROM node_inbound WHERE id = ?1",
                                params![id],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )
                            .ok()
                        } else {
                            None
                        };
                        match existing {
                            Some((old_settings, old_security)) => {
                                skipped_sensitive.push(skipped_entry(
                                    "inbound_credentials",
                                    name,
                                    "未确认：保留现有入站 settings/security",
                                ));
                                settings = old_settings;
                                security = old_security;
                            }
                            None => {
                                skipped_sensitive.push(skipped_entry(
                                    "inbound_credentials",
                                    name,
                                    "未确认：新入站不以备份凭据创建，整条跳过",
                                ));
                                continue;
                            }
                        }
                    }

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO node_inbound (id, kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_address_mode, share_host, share_port, mux_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, inx, created_time, updated_time, outbound_id, split_rules, default_block, rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags, source_id, source_order, imported_name)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34)
                             ON CONFLICT(id) DO UPDATE SET
                                kernel_id = excluded.kernel_id,
                                node_id = excluded.node_id,
                                name = excluded.name,
                                protocol = excluded.protocol,
                                listen = excluded.listen,
                                port = excluded.port,
                                transport = excluded.transport,
                                security = excluded.security,
                                settings = excluded.settings,
                                extra = excluded.extra,
                                share_address_mode = excluded.share_address_mode,
                                share_host = excluded.share_host,
                                share_port = excluded.share_port,
                                mux_port = excluded.mux_port,
                                remark = excluded.remark,
                                relay_only = excluded.relay_only,
                                accept_proxy_protocol = excluded.accept_proxy_protocol,
                                relay_whitelist = excluded.relay_whitelist,
                                whitelist_extra = excluded.whitelist_extra,
                                enabled = excluded.enabled,
                                inx = excluded.inx,
                                updated_time = excluded.updated_time,
                                outbound_id = excluded.outbound_id,
                                split_rules = excluded.split_rules,
                                default_block = excluded.default_block,
                                rate_up_mbps = excluded.rate_up_mbps,
                                rate_down_mbps = excluded.rate_down_mbps,
                                outbound_ip_strategy = excluded.outbound_ip_strategy,
                                tags = excluded.tags,
                                source_id = excluded.source_id,
                                source_order = excluded.source_order,
                                imported_name = excluded.imported_name",
                            params![
                                id, kernel_id, node_id, name, protocol, listen, port, transport,
                                security, settings, extra, share_address_mode, share_host, share_port,
                                mux_port, remark, relay_only, accept_pp, relay_wl, wl_extra, enabled,
                                inx, created_time, now, outbound_id, split_rules, default_block,
                                rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags,
                                source_id, source_order, imported_name
                            ],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_address_mode, share_host, share_port, mux_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, inx, created_time, updated_time, outbound_id, split_rules, default_block, rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags, source_id, source_order, imported_name)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33)",
                            params![
                                kernel_id, node_id, name, protocol, listen, port, transport,
                                security, settings, extra, share_address_mode, share_host, share_port,
                                mux_port, remark, relay_only, accept_pp, relay_wl, wl_extra, enabled,
                                inx, created_time, now, outbound_id, split_rules, default_block,
                                rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags,
                                source_id, source_order, imported_name
                            ],
                        )
                    };
                    if res.is_ok() {
                        node_inbounds_imported += 1;
                    }
                }
            }
        }


        if has("remoteSources") {
            if let Some(rows) = req.get("remoteSources").and_then(|v| v.as_array()) {
                for row in rows {
                    let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let url = row.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() || !(url.starts_with("https://") || url.starts_with("http://")) {
                        continue;
                    }
                    // Source URLs often embed access tokens: unconfirmed
                    // import keeps the existing URL, new sources skip.
                    let effective_url: String = if confirm_sensitive {
                        url.to_string()
                    } else {
                        let existing: Option<String> = if id > 0 {
                            tx.query_row(
                                "SELECT url FROM remote_source WHERE id = ?1",
                                params![id],
                                |r| r.get(0),
                            )
                            .ok()
                        } else {
                            None
                        };
                        match existing {
                            Some(old) => {
                                skipped_sensitive.push(skipped_entry(
                                    "remote_source_url",
                                    name,
                                    "未确认：保留现有远程源 URL",
                                ));
                                old
                            }
                            None => {
                                skipped_sensitive.push(skipped_entry(
                                    "remote_source_url",
                                    name,
                                    "未确认：新远程源不以备份 URL 创建，整条跳过",
                                ));
                                continue;
                            }
                        }
                    };
                    let interval_hours = row.get("intervalHours").and_then(|v| v.as_i64()).unwrap_or(6).clamp(1, 720);
                    let relay_only = row.get("relayOnly").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let kind = row.get("kind").and_then(|v| v.as_str()).unwrap_or("subscription");
                    let role = row.get("role").and_then(|v| v.as_str()).unwrap_or("landing");
                    let enabled = row.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let user_agent = row.get("userAgent").and_then(|v| v.as_str()).unwrap_or("");
                    let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO remote_source (id, name, url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                             ON CONFLICT(id) DO UPDATE SET name = excluded.name, url = excluded.url,
                                interval_hours = excluded.interval_hours, relay_only = excluded.relay_only,
                                kind = excluded.kind, role = excluded.role, enabled = excluded.enabled,
                                user_agent = excluded.user_agent, updated_time = excluded.updated_time",
                            params![id, name, effective_url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO remote_source (name, url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                            params![name, effective_url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, now],
                        )
                    };
                    if res.is_ok() {
                        remote_sources_imported += 1;
                    }
                }
            }
        }

        if has("nodeGroups") {
            if let Some(rows) = req.get("nodeGroups").and_then(|v| v.as_array()) {
                for row in rows {
                    let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() {
                        continue;
                    }
                    let source_all = row.get("sourceAll").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let inbound_ids = row.get("inboundIds").and_then(|v| v.as_str()).unwrap_or("[]");
                    let source_ids = row.get("sourceIds").and_then(|v| v.as_str()).unwrap_or("[]");
                    let options = row.get("options").and_then(|v| v.as_str()).unwrap_or("{}");
                    let inx = row.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO node_group (id, name, source_all, inbound_ids, source_ids, options, inx, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                             ON CONFLICT(id) DO UPDATE SET name = excluded.name, source_all = excluded.source_all,
                                inbound_ids = excluded.inbound_ids, source_ids = excluded.source_ids,
                                options = excluded.options, inx = excluded.inx, updated_time = excluded.updated_time",
                            params![id, name, source_all, inbound_ids, source_ids, options, inx, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO node_group (name, source_all, inbound_ids, source_ids, options, inx, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![name, source_all, inbound_ids, source_ids, options, inx, created_time, now],
                        )
                    };
                    if res.is_ok() {
                        node_groups_imported += 1;
                    }
                }
            }
        }

        if has("subscriptionTemplates") {
            if let Some(rows) = req.get("subscriptionTemplates").and_then(|v| v.as_array()) {
                for row in rows {
                    let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() {
                        continue;
                    }
                    let kind = row.get("kind").and_then(|v| v.as_str()).unwrap_or("clash");
                    let content = row.get("content").and_then(|v| v.as_str()).unwrap_or("");
                    let builder_config = row.get("builderConfig").and_then(|v| v.as_str()).unwrap_or("{}");
                    // Template source URLs can embed tokens too.
                    let source_url = row.get("sourceUrl").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let effective_source_url: String = if confirm_sensitive || source_url.is_empty() {
                        source_url.to_string()
                    } else {
                        let existing: Option<String> = if id > 0 {
                            tx.query_row(
                                "SELECT source_url FROM subscription_template WHERE id = ?1",
                                params![id],
                                |r| r.get(0),
                            )
                            .ok()
                        } else {
                            None
                        };
                        match existing {
                            Some(old) => {
                                skipped_sensitive.push(skipped_entry(
                                    "template_source_url",
                                    name,
                                    "未确认：保留现有模板来源 URL",
                                ));
                                old
                            }
                            None => {
                                skipped_sensitive.push(skipped_entry(
                                    "template_source_url",
                                    name,
                                    "未确认：新模板不带备份来源 URL 导入（内容照常恢复）",
                                ));
                                String::new()
                            }
                        }
                    };
                    let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO subscription_template (id, name, kind, content, builder_config, source_url, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                             ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind,
                                content = excluded.content, builder_config = excluded.builder_config,
                                source_url = excluded.source_url, updated_time = excluded.updated_time",
                            params![id, name, kind, content, builder_config, effective_source_url, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO subscription_template (name, kind, content, builder_config, source_url, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![name, kind, content, builder_config, effective_source_url, created_time, now],
                        )
                    };
                    if res.is_ok() {
                        subscription_templates_imported += 1;
                    }
                }
            }
        }

        if has("subscriptions") {
            if let Some(rows) = req.get("subscriptions").and_then(|v| v.as_array()) {
                for row in rows {
                    let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let token = row.get("token").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let uuid = row.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let password = row.get("password").and_then(|v| v.as_str()).unwrap_or("");
                    if name.is_empty() || token.is_empty() {
                        continue;
                    }
                    // Token/uuid/password are live credentials: same
                    // confirmSensitive stance as user password hashes.
                    let (effective_token, effective_uuid, effective_password): (String, String, String) =
                        if confirm_sensitive {
                            (token.to_string(), uuid.to_string(), password.to_string())
                        } else {
                            let existing: Option<(String, String, String)> = if id > 0 {
                                tx.query_row(
                                    "SELECT token, uuid, password FROM subscription WHERE id = ?1",
                                    params![id],
                                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                                )
                                .ok()
                            } else {
                                None
                            };
                            match existing {
                                Some(old) => {
                                    skipped_sensitive.push(skipped_entry(
                                        "subscription_credentials",
                                        name,
                                        "未确认：保留现有订阅 token/uuid/password",
                                    ));
                                    old
                                }
                                None => {
                                    skipped_sensitive.push(skipped_entry(
                                        "subscription_credentials",
                                        name,
                                        "未确认：新订阅不以备份凭据创建，整条跳过",
                                    ));
                                    continue;
                                }
                            }
                        };
                    let kind = row.get("kind").and_then(|v| v.as_str()).unwrap_or("clash");
                    let source_all = row.get("sourceAll").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let inbound_ids = row.get("inboundIds").and_then(|v| v.as_str()).unwrap_or("[]");
                    let source_ids = row.get("sourceIds").and_then(|v| v.as_str()).unwrap_or("[]");
                    let group_ids = row.get("groupIds").and_then(|v| v.as_str()).unwrap_or("[]");
                    let options = row.get("options").and_then(|v| v.as_str()).unwrap_or("{}");
                    let expire_time = row.get("expireTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let enabled = row.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let traffic_limit = row.get("trafficLimit").and_then(|v| v.as_i64()).unwrap_or(0);
                    let reset_day = row.get("resetDay").and_then(|v| v.as_i64()).unwrap_or(0);
                    let max_online_ips = row.get("maxOnlineIps").and_then(|v| v.as_i64()).unwrap_or(0);
                    let ip_action = row.get("ipAction").and_then(|v| v.as_str()).unwrap_or("suspend");
                    let ip_suspend_minutes = row.get("ipSuspendMinutes").and_then(|v| v.as_i64()).unwrap_or(60);
                    let max_pull_ips = row.get("maxPullIps").and_then(|v| v.as_i64()).unwrap_or(0);
                    let remark = row.get("remark").and_then(|v| v.as_str()).unwrap_or("");
                    let pinned = row.get("pinned").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let group_name = row.get("groupName").and_then(|v| v.as_str()).unwrap_or("");
                    let tags = row.get("tags").and_then(|v| v.as_str()).unwrap_or("");
                    let user_id = row.get("userId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let inx = row.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    // applied_active resets to 0 so the reconciler
                    // re-applies access (and kernel sync) after import.
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO subscription (id, name, kind, token, uuid, password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, applied_active, traffic_limit, reset_day, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)
                             ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind,
                                token = excluded.token, uuid = excluded.uuid, password = excluded.password,
                                source_all = excluded.source_all, inbound_ids = excluded.inbound_ids,
                                source_ids = excluded.source_ids, group_ids = excluded.group_ids,
                                options = excluded.options, expire_time = excluded.expire_time,
                                enabled = excluded.enabled, applied_active = 0,
                                traffic_limit = excluded.traffic_limit, reset_day = excluded.reset_day,
                                max_online_ips = excluded.max_online_ips, ip_action = excluded.ip_action,
                                ip_suspend_minutes = excluded.ip_suspend_minutes,
                                max_pull_ips = excluded.max_pull_ips, remark = excluded.remark,
                                pinned = excluded.pinned, group_name = excluded.group_name,
                                tags = excluded.tags, user_id = excluded.user_id, inx = excluded.inx,
                                updated_time = excluded.updated_time",
                            params![id, name, kind, effective_token, effective_uuid, effective_password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, traffic_limit, reset_day, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO subscription (name, kind, token, uuid, password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, applied_active, traffic_limit, reset_day, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
                            params![name, kind, effective_token, effective_uuid, effective_password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, traffic_limit, reset_day, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, now],
                        )
                    };
                    if res.is_ok() {
                        subscriptions_imported += 1;
                    }
                }
            }
        }

        if let Err(e) = tx.commit() {
            return err_code(-2, format!("提交导入事务失败: {e}"));
        }
    }

    state.invalidate_public_status_cache().await;

    // H6: no automatic nft/kernel sync after import. Restored rules only
    // take effect when an admin reviews and manually re-syncs nodes, so a
    // tampered backup cannot silently go live on connected agents.
    audit_backup(
        &state,
        &auth,
        "backup.import",
        &format!(
            "confirmSensitive={confirm_sensitive} skippedSensitive={} configs={configs_imported} users={users_imported} nodes={nodes_imported} forwards={forwards_imported} inbounds={node_inbounds_imported}",
            skipped_sensitive.len()
        ),
    );

    ok(json!({
        "confirmSensitive": confirm_sensitive,
        "skippedSensitive": skipped_sensitive,
        "autoSync": false,
        // Imported rules only go live after a manual re-sync (H6);
        // needsSync lets the UI say so instead of implying success.
        "needsSync": true,
        "notice": "导入完成，未自动同步 nft/内核；请检查 skippedSensitive 后手动重新下发/同步节点配置。管理员账号不从备份恢复。备份不含主密钥（数据目录 master.key / FLYX_MASTER_KEY）：若本机主密钥与备份来源不同，Gist、Cloudflare、GitHub 等加密凭据将无法解密，需在对应设置中重新填写。",
        "configsImported": configs_imported,
        "usersImported": users_imported,
        "nodesImported": nodes_imported,
        "tunnelsImported": tunnels_imported,
        "chainTunnelsImported": chain_tunnels_imported,
        "forwardsImported": forwards_imported,
        "forwardPortsImported": forward_ports_imported,
        "userTunnelsImported": user_tunnels_imported,
        "nodeKernelsImported": node_kernels_imported,
        "nodeInboundsImported": node_inbounds_imported,
        // Frontend summary key for the 入站配置 type.
        "inboundsImported": node_inbounds_imported,
        "adminUsersSkipped": admin_users_skipped,
        "subscriptionsImported": subscriptions_imported,
        "remoteSourcesImported": remote_sources_imported,
        "nodeGroupsImported": node_groups_imported,
        "subscriptionTemplatesImported": subscription_templates_imported,
    }))
}

fn dump_table<F>(conn: &rusqlite::Connection, sql: &str, f: F) -> Value
where
    F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<Value>,
{
    let rows: Vec<Value> = conn
        .prepare(sql)
        .ok()
        .and_then(|mut s| s.query_map([], f).ok().map(|it| it.flatten().collect()))
        .unwrap_or_default();
    Value::Array(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_config_key_classification() {
        for key in [
            "jwt_secret",
            "global_sub_token",
            "admin_client_uuid",
            "admin_client_password",
            "global_client_password",
            "turnstile_secret_key",
            "api_token",
        ] {
            assert!(is_sensitive_config_key(key), "{key}");
        }
        for key in ["site_name", "app_name", "status_page_enabled", "captcha_enabled"] {
            assert!(!is_sensitive_config_key(key), "{key}");
        }
    }

    #[test]
    fn password_login_disable_rejected_without_alternative() {
        let key = "admin_password_login_disabled";
        // Turning it on is refused without an alternative login,
        // allowed once a GitHub binding or passkey exists.
        assert!(password_login_disable_rejected(key, "true", None, false));
        assert!(password_login_disable_rejected(key, "1", Some("false"), false));
        assert!(!password_login_disable_rejected(key, "true", None, true));
        // Turning off, and re-saving an already-on value, stay allowed.
        assert!(!password_login_disable_rejected(key, "false", Some("true"), false));
        assert!(!password_login_disable_rejected(key, "true", Some("true"), false));
        // Other keys unaffected.
        assert!(!password_login_disable_rejected("captcha_enabled", "true", None, false));
    }

    #[test]
    fn weak_node_secret_rejected() {
        assert!(!node_secret_strong_enough("x"));
        assert!(!node_secret_strong_enough("short-secret-123"));
        assert!(!node_secret_strong_enough(&"a".repeat(32)));
        assert!(node_secret_strong_enough("0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn cert_paths_stripped_outside_allowlist() {
        let security = r#"{"type":"tls","certFile":"/root/.ssh/id_rsa","keyFile":"/etc/ssl/key.pem","tls":{"certificateFile":"/etc/passwd"}}"#;
        let (cleaned, stripped) = strip_disallowed_cert_paths(security);
        assert_eq!(stripped.len(), 2);
        assert!(!cleaned.contains("id_rsa"));
        assert!(!cleaned.contains("/etc/passwd"));
        assert!(cleaned.contains("/etc/ssl/key.pem"));
        assert!(cert_path_allowed("/etc/letsencrypt/live/x/fullchain.pem"));
        assert!(!cert_path_allowed("/etc/ssl/../shadow"));
    }

    #[test]
    fn private_forward_targets_detected() {
        assert!(target_is_private("127.0.0.1:8080"));
        assert!(target_is_private("10.0.0.5:443"));
        assert!(target_is_private("169.254.169.254:80"));
        assert!(target_is_private("[::1]:443"));
        assert!(!target_is_private("1.1.1.1:443"));
        assert!(!target_is_private("example.com:443"));
    }

    #[test]
    fn version_compare_semver() {
        assert!(version_is_newer("4.0.1", "4.1.0"));
        assert!(version_is_newer("4.0.1", "v4.0.2"));
        assert!(!version_is_newer("4.0.1", "4.0.1"));
        assert!(!version_is_newer("4.1.0", "4.0.9"));
        assert!(version_is_newer("4.0.0-rust", "4.0.0"));
        assert!(!version_is_newer("4.0.0", "4.0.0-beta"));
        assert!(!version_is_newer("4.0.1", "not-a-version"));
        assert_eq!(current_panel_version("4.0.0-rust"), env!("CARGO_PKG_VERSION"));
        assert_eq!(current_panel_version(" 9.9.9 "), "9.9.9");
    }

    #[test]
    fn github_proxy_url_allowlist_and_signing() {
        assert_eq!(
            github_proxy_upstream_url("https://github.com/a/b/releases/download/v1/x.zip", None)
                .as_deref(),
            Some("https://github.com/a/b/releases/download/v1/x.zip")
        );
        assert!(github_proxy_upstream_url("https:/raw.githubusercontent.com/a/b/main/x", None).is_some());
        assert!(github_proxy_upstream_url("github.com/a/b", Some("x=1")).unwrap().ends_with("?x=1"));
        assert!(github_proxy_upstream_url("https://evil.example/a", None).is_none());
        assert!(github_proxy_upstream_url("https://github.com.evil.example/a", None).is_none());
        assert!(github_proxy_upstream_url("https://user@github.com/a", None).is_none());

        let signed = sign_github_proxy_url(
            "http://panel.example:6365/api/v1/open_api/gh/https://github.com/a/b/x.zip",
            "secret",
            1_000,
        );
        let token = signed
            .split("/gh/t/")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .unwrap();
        assert!(github_proxy_token_valid("secret", token, 1_500));
        assert!(!github_proxy_token_valid("secret", token, 1_000 + 3601));
        assert!(!github_proxy_token_valid("other", token, 1_500));
        // Public mirrors are not panel-signed.
        assert_eq!(
            sign_github_proxy_url("https://mirror.example/https://github.com/a", "secret", 1),
            "https://mirror.example/https://github.com/a"
        );
    }

    #[test]
    fn backup_type_selection_full_legacy_includes_subscriptions() {
        let legacy: Vec<String> = ["users", "nodes", "tunnels", "forwards", "configs", "inbounds"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(backup_type_selected(&legacy, "inbounds"));
        assert!(backup_type_selected(&legacy, "subscriptions"));
        assert!(backup_type_selected(&legacy, "remoteSources"));
        assert!(backup_type_selected(&legacy, "nodeGroups"));
        let only_inbounds = vec!["inbounds".to_string()];
        assert!(backup_type_selected(&only_inbounds, "inbounds"));
        assert!(!backup_type_selected(&only_inbounds, "subscriptions"));
        assert!(backup_type_selected(&[], "subscriptions"));
    }
}
