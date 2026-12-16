//! Private GitHub Gist backups.
//!
//! Settings live in a dedicated singleton table rather than
//! `vite_config`: the generic config list/export paths therefore can
//! never leak the GitHub token or backup password (even encrypted),
//! and restoring a backup cannot overwrite the Gist settings that
//! were used to fetch it. Both secrets are AES-256-GCM encrypted at
//! rest with a key derived from the panel JWT secret and distinct
//! AADs; neither is returned by any endpoint or written to logs.
//!
//! Upload reuses the local backup export (full scope, optional
//! password envelope) and restore reuses the local backup import,
//! including its sensitive-field handling. Restoring is an explicit
//! admin action against the admin's own Gist, so it confirms
//! sensitive fields; the import still never restores `jwt_secret`
//! or admin accounts.

use crate::db::record_audit;
use crate::middleware::AuthUser;
use crate::routes::config::{backup_export, backup_import};
use crate::routes::helpers::{bool_field, err_code, err_msg, i64_field, ok, str_field, ApiResult};
use crate::state::AppState;
use axum::{extract::State, response::IntoResponse, Extension, Json};
use chrono::Utc;
use flyx_common::crypto::{encrypt_backup, AesCrypto};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing::warn;

const GIST_FILENAME: &str = "flyx-backup.json";
const GIST_DESCRIPTION: &str = "FLYX panel backup (private)";
const SECRET_PREFIX: &str = "enc:v1:";
const MAX_BACKUP_BYTES: usize = 64 * 1024 * 1024;
const MAX_API_BYTES: u64 = 16 * 1024 * 1024;
const API_TIMEOUT: Duration = Duration::from_secs(30);
const ALLOWED_INTERVALS: [i64; 5] = [0, 6, 12, 24, 168];

/// Serializes uploads/restores (manual and automatic) so two writers
/// cannot race the same Gist or restore while an upload is reading
/// the database.
static BUSY: AtomicBool = AtomicBool::new(false);

struct BusyGuard;

impl BusyGuard {
    fn acquire() -> Option<Self> {
        BUSY.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Default)]
struct StoredConfig {
    token_enc: String,
    password_enc: String,
    gist_id: String,
    gist_url: String,
    interval_hours: i64,
    secret_version: i64,
    last_at: i64,
    last_upload: i64,
    last_error: String,
    last_content_hash: String,
}

fn load_config(conn: &Connection) -> StoredConfig {
    conn.query_row(
        "SELECT token_enc, password_enc, gist_id, gist_url, interval_hours,
                secret_version, last_at, last_upload, last_error, last_content_hash
         FROM gist_backup_config WHERE id = 1",
        [],
        |r| {
            Ok(StoredConfig {
                token_enc: r.get(0)?,
                password_enc: r.get(1)?,
                gist_id: r.get(2)?,
                gist_url: r.get(3)?,
                interval_hours: r.get(4)?,
                secret_version: r.get(5)?,
                last_at: r.get(6)?,
                last_upload: r.get(7)?,
                last_error: r.get(8)?,
                last_content_hash: r.get(9)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or_default()
}

fn save_config(conn: &Connection, cfg: &StoredConfig) -> Result<(), String> {
    conn.execute(
        "INSERT INTO gist_backup_config
            (id, token_enc, password_enc, gist_id, gist_url, interval_hours,
             secret_version, last_at, last_upload, last_error, last_content_hash, updated_time)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(id) DO UPDATE SET
            token_enc = excluded.token_enc,
            password_enc = excluded.password_enc,
            gist_id = excluded.gist_id,
            gist_url = excluded.gist_url,
            interval_hours = excluded.interval_hours,
            secret_version = excluded.secret_version,
            last_at = excluded.last_at,
            last_upload = excluded.last_upload,
            last_error = excluded.last_error,
            last_content_hash = excluded.last_content_hash,
            updated_time = excluded.updated_time",
        params![
            cfg.token_enc,
            cfg.password_enc,
            cfg.gist_id,
            cfg.gist_url,
            cfg.interval_hours,
            cfg.secret_version,
            cfg.last_at,
            cfg.last_upload,
            cfg.last_error,
            cfg.last_content_hash,
            Utc::now().timestamp_millis(),
        ],
    )
    .map_err(|_| "保存 Gist 备份设置失败（数据库错误）".to_string())?;
    Ok(())
}

fn secret_crypto(state: &AppState) -> Result<AesCrypto, String> {
    AesCrypto::new(&format!("{}|gist-backup", state.jwt_secret))
        .map_err(|_| "Gist 备份密钥初始化失败".to_string())
}

fn encrypt_secret(state: &AppState, kind: &str, plain: &str) -> Result<String, String> {
    let crypto = secret_crypto(state)?;
    crypto
        .encrypt_with_aad(plain.as_bytes(), format!("gist-backup:{kind}").as_bytes())
        .map(|cipher| format!("{SECRET_PREFIX}{cipher}"))
        .map_err(|_| "加密保存 Gist 备份凭据失败".to_string())
}

fn decrypt_secret(state: &AppState, kind: &str, stored: &str) -> Result<Option<String>, String> {
    if stored.is_empty() {
        return Ok(None);
    }
    let Some(cipher) = stored.strip_prefix(SECRET_PREFIX) else {
        // Never accept a plaintext row: this table only ever writes
        // encrypted values, so anything else is corruption/tampering.
        return Err("已保存的 Gist 备份凭据格式无效，请重新保存".into());
    };
    let crypto = secret_crypto(state)?;
    let (plain, _) = crypto
        .decrypt_with_aad(cipher, format!("gist-backup:{kind}").as_bytes())
        .map_err(|_| "已保存的 Gist 备份凭据无法解密，请重新保存".to_string())?;
    String::from_utf8(plain)
        .map(Some)
        .map_err(|_| "已保存的 Gist 备份凭据无法解密，请重新保存".into())
}

fn token_hint(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() < 12 {
        return "••••••••".into();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}••••••••{suffix}")
}

fn status_value(state: &AppState, cfg: &StoredConfig) -> Value {
    let hint = decrypt_secret(state, "token", &cfg.token_enc)
        .ok()
        .flatten()
        .map(|t| token_hint(&t))
        .unwrap_or_default();
    let gist_url = if !cfg.gist_url.is_empty() {
        cfg.gist_url.clone()
    } else if !cfg.gist_id.is_empty() {
        format!("https://gist.github.com/{}", cfg.gist_id)
    } else {
        String::new()
    };
    json!({
        "configured": !cfg.token_enc.is_empty(),
        "tokenHint": hint,
        "encrypted": !cfg.password_enc.is_empty(),
        "intervalHours": cfg.interval_hours,
        "gistUrl": gist_url,
        "lastAt": cfg.last_at,
        "lastUpload": cfg.last_upload,
        "lastError": cfg.last_error,
    })
}

fn require_admin(auth: &Option<Extension<AuthUser>>) -> bool {
    matches!(auth, Some(Extension(u)) if u.role_id == 0)
}

fn audit(state: &AppState, auth: &Option<Extension<AuthUser>>, action: &str, detail: &str) {
    let (actor_id, actor_name) = match auth {
        Some(Extension(u)) => (u.user_id, u.username.clone()),
        None => (0, "system".to_string()),
    };
    if let Ok(conn) = state.db.get() {
        record_audit(&conn, actor_id, &actor_name, action, "", detail);
    }
}

fn valid_interval(hours: i64) -> bool {
    ALLOWED_INTERVALS.contains(&hours)
}

fn valid_token_shape(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 512
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn valid_gist_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn valid_version(version: &str) -> bool {
    (7..=64).contains(&version.len())
        && version.chars().all(|c| c.is_ascii_hexdigit())
}

fn auto_due(interval_hours: i64, configured: bool, last_at: i64, now_ms: i64) -> bool {
    configured
        && interval_hours > 0
        && (last_at <= 0 || now_ms.saturating_sub(last_at) >= interval_hours * 3_600_000)
}

fn sanitize_error(message: &str, secret: &str) -> String {
    let mut out = message.to_string();
    if !secret.is_empty() {
        out = out.replace(secret, "[redacted]");
    }
    out.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(300)
        .collect::<String>()
        .trim()
        .to_string()
}

fn github_error(status: reqwest::StatusCode, body: &[u8], secret: &str) -> String {
    let detail = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .and_then(|m| m.as_str())
                .map(|m| sanitize_error(m, secret))
        })
        .filter(|m| !m.is_empty());
    let base = match status.as_u16() {
        401 => "GitHub 令牌无效或已过期".to_string(),
        403 => "GitHub 拒绝请求（令牌缺少 gist 权限或触发 API 限流）".to_string(),
        404 => "GitHub Gist 不存在或令牌无权访问".to_string(),
        422 => "GitHub 拒绝了 Gist 内容（校验失败）".to_string(),
        _ => format!("GitHub API 返回 HTTP {status}"),
    };
    match detail {
        Some(d) => format!("{base}：{d}"),
        None => base,
    }
}

async fn github_call(
    state: &AppState,
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let url = format!("https://api.github.com{path}");
    let mut req = state
        .http
        .request(method, &url)
        .bearer_auth(token)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header(reqwest::header::USER_AGENT, "flyx-panel")
        .timeout(API_TIMEOUT);
    if let Some(body) = body {
        req = req.json(&body);
    }
    let resp = req
        .send()
        .await
        .map_err(|_| "无法连接 GitHub API（网络错误）".to_string())?;
    let status = resp.status();
    if resp.content_length().is_some_and(|n| n > MAX_API_BYTES) {
        return Err("GitHub API 响应过大".into());
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| "读取 GitHub API 响应失败".to_string())?;
    if bytes.len() as u64 > MAX_API_BYTES {
        return Err("GitHub API 响应过大".into());
    }
    if !status.is_success() {
        return Err(github_error(status, &bytes, token));
    }
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&bytes).map_err(|_| "解析 GitHub API 响应失败".into())
}

fn parse_versions(gist: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(history) = gist.get("history").and_then(|v| v.as_array()) {
        for item in history {
            let Some(version) = item.get("version").and_then(|v| v.as_str()) else {
                continue;
            };
            if !valid_version(version) {
                continue;
            }
            let committed_at = item
                .get("committed_at")
                .and_then(|v| v.as_str())
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.timestamp_millis())
                .unwrap_or(0);
            out.push(json!({ "version": version, "committedAt": committed_at }));
        }
    }
    out
}

/// Returns (inline content, raw_url, truncated) for the backup file.
fn gist_file(gist: &Value) -> Result<(Option<String>, Option<String>, bool), String> {
    let files = gist
        .get("files")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "Gist 中没有备份文件".to_string())?;
    let file = files.get(GIST_FILENAME).or_else(|| {
        if files.len() == 1 {
            files.values().next()
        } else {
            None
        }
    });
    let Some(file) = file else {
        return Err(format!("Gist 中没有 {GIST_FILENAME} 文件"));
    };
    let content = file
        .get("content")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let raw_url = file
        .get("raw_url")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let truncated = file
        .get("truncated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok((content, raw_url, truncated))
}

fn valid_raw_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    url.scheme() == "https"
        && matches!(
            url.host_str(),
            Some("gist.githubusercontent.com") | Some("raw.githubusercontent.com")
        )
}

async fn fetch_raw(state: &AppState, token: &str, raw_url: &str) -> Result<String, String> {
    if !valid_raw_url(raw_url) {
        return Err("Gist 文件下载地址无效".into());
    }
    let resp = state
        .http
        .get(raw_url)
        .bearer_auth(token)
        .header(reqwest::header::USER_AGENT, "flyx-panel")
        .timeout(API_TIMEOUT)
        .send()
        .await
        .map_err(|_| "下载 Gist 备份文件失败（网络错误）".to_string())?;
    let status = resp.status();
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_BACKUP_BYTES as u64)
    {
        return Err("Gist 备份文件过大".into());
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| "下载 Gist 备份文件失败".to_string())?;
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err("Gist 备份文件过大".into());
    }
    if !status.is_success() {
        return Err(github_error(status, &bytes, token));
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| "Gist 备份文件不是有效 UTF-8".into())
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json(&map[k.as_str()])
                    )
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Hash of the backup content for no-op detection. `exportedAt`
/// changes on every export and is excluded; the encryption flag and
/// secret version are included so changing the password forces a
/// re-upload even when the data is unchanged.
fn content_hash(payload: &Value, encrypted: bool, secret_version: i64) -> String {
    let mut canonical = payload.clone();
    if let Value::Object(ref mut obj) = canonical {
        obj.remove("exportedAt");
    }
    let mut hasher = Sha256::new();
    hasher.update(canonical_json(&canonical).as_bytes());
    hasher.update([u8::from(encrypted)]);
    hasher.update(secret_version.to_be_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn strip_gist_config_keys(payload: &mut Value) {
    if let Value::Object(obj) = payload {
        if let Some(Value::Object(cfgs)) = obj.get_mut("configs") {
            cfgs.retain(|k, _| {
                let lower = k.to_ascii_lowercase();
                !lower.starts_with("gist_backup_") && !lower.starts_with("backup_gist_")
            });
        }
    }
}

fn record_attempt(state: &AppState, error: Option<&str>) {
    if let Ok(conn) = state.db.get() {
        let mut cfg = load_config(&conn);
        cfg.last_at = Utc::now().timestamp_millis();
        cfg.last_error = error.unwrap_or_default().to_string();
        let _ = save_config(&conn, &cfg);
    }
}

async fn upload_inner(
    state: &AppState,
    auth: &Option<Extension<AuthUser>>,
) -> Result<(bool, String), String> {
    let (mut cfg, token, password) = {
        let conn = state
            .db
            .get()
            .map_err(|_| "数据库错误".to_string())?;
        let cfg = load_config(&conn);
        let token = decrypt_secret(state, "token", &cfg.token_enc)?
            .ok_or_else(|| "尚未保存 GitHub 令牌".to_string())?;
        let password = decrypt_secret(state, "password", &cfg.password_enc)?;
        (cfg, token, password)
    };

    // Reuse the local full-backup export exactly (plaintext here;
    // encryption below mirrors the export envelope metadata).
    let response = backup_export(
        State(state.clone()),
        auth.clone(),
        Json(json!({})),
    )
    .await
    .into_response();
    if !response.status().is_success() {
        return Err("生成备份内容失败".into());
    }
    let plain = axum::body::to_bytes(response.into_body(), MAX_BACKUP_BYTES)
        .await
        .map_err(|_| "生成备份内容失败（内容过大或读取失败）".to_string())?;
    let payload: Value = serde_json::from_slice(&plain)
        .map_err(|_| "生成备份内容失败（格式无效）".to_string())?;

    let encrypted = password.is_some();
    let hash = content_hash(&payload, encrypted, cfg.secret_version);

    if !cfg.gist_id.is_empty() && hash == cfg.last_content_hash {
        // Verify the Gist still exists before declaring a no-op; a
        // deleted Gist must be recreated, not silently skipped.
        match github_call(
            state,
            &token,
            reqwest::Method::GET,
            &format!("/gists/{}", cfg.gist_id),
            None,
        )
        .await
        {
            Ok(gist) => {
                if gist_file(&gist).is_ok() {
                    record_attempt(state, None);
                    return Ok((false, "备份内容未变化，未重复上传".into()));
                }
            }
            Err(e) if e.contains("不存在") => {
                cfg.gist_id.clear();
                cfg.gist_url.clear();
            }
            Err(e) => return Err(e),
        }
    }

    let content = match &password {
        Some(pw) => {
            let envelope = encrypt_backup(&plain, pw)
                .map_err(|e| format!("备份加密失败: {e}（口令至少 8 位）"))?;
            let mut outer = serde_json::to_value(&envelope).unwrap_or_else(|_| json!({}));
            if let Value::Object(ref mut obj) = outer {
                obj.insert("encrypted".into(), json!(true));
                if let Some(v) = payload.get("containsSecrets") {
                    obj.insert("containsSecrets".into(), v.clone());
                }
                if let Some(v) = payload.get("sensitiveCategories") {
                    obj.insert("sensitiveCategories".into(), v.clone());
                }
                obj.insert(
                    "exportedAt".into(),
                    json!(Utc::now().timestamp_millis()),
                );
            }
            serde_json::to_string_pretty(&outer)
                .map_err(|_| "生成加密备份失败".to_string())?
        }
        None => String::from_utf8(plain.to_vec())
            .map_err(|_| "生成备份内容失败（格式无效）".to_string())?,
    };
    if content.len() > MAX_BACKUP_BYTES {
        return Err("备份内容过大，无法上传到 Gist".into());
    }

    let body = json!({
        "description": GIST_DESCRIPTION,
        "public": false,
        "files": { GIST_FILENAME: { "content": content } },
    });
    let result = if cfg.gist_id.is_empty() {
        github_call(state, &token, reqwest::Method::POST, "/gists", Some(body)).await
    } else {
        match github_call(
            state,
            &token,
            reqwest::Method::PATCH,
            &format!("/gists/{}", cfg.gist_id),
            Some(body.clone()),
        )
        .await
        {
            // Gist deleted (or token now belongs to another account):
            // recreate instead of failing forever.
            Err(e) if e.contains("不存在") => {
                github_call(state, &token, reqwest::Method::POST, "/gists", Some(body)).await
            }
            other => other,
        }
    }?;
    let gist_id = result
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if !valid_gist_id(&gist_id) {
        return Err("GitHub 返回的 Gist ID 无效".into());
    }
    let gist_url = result
        .get("html_url")
        .and_then(|v| v.as_str())
        .filter(|u| u.starts_with("https://gist.github.com/"))
        .map(|u| u.to_string())
        .unwrap_or_else(|| format!("https://gist.github.com/{gist_id}"));

    let now = Utc::now().timestamp_millis();
    if let Ok(conn) = state.db.get() {
        // Reload so a settings save during the upload is not clobbered.
        let mut fresh = load_config(&conn);
        fresh.gist_id = gist_id;
        fresh.gist_url = gist_url;
        fresh.last_at = now;
        fresh.last_upload = now;
        fresh.last_error.clear();
        fresh.last_content_hash = hash;
        save_config(&conn, &fresh)?;
    }
    audit(state, auth, "backup.gist.upload", "uploaded=true");
    Ok((true, "已上传到 Gist".into()))
}

async fn run_upload(
    state: &AppState,
    auth: &Option<Extension<AuthUser>>,
    automatic: bool,
) -> Result<(bool, String), String> {
    let Some(_guard) = BusyGuard::acquire() else {
        return Err("Gist 备份正在进行中，请稍后再试".into());
    };
    match upload_inner(state, auth).await {
        Ok(result) => Ok(result),
        Err(e) => {
            let clean = sanitize_error(&e, "");
            record_attempt(state, Some(&clean));
            warn!(automatic, error = %clean, "gist backup upload failed");
            Err(clean)
        }
    }
}

/// Automatic backup check, called from the minute tick. Failures
/// notify via the `backup_failed` event; the attempt time is always
/// recorded so a failing backup retries at the configured interval,
/// not every minute.
pub async fn evaluate_auto_backup(state: &AppState) {
    let due = {
        let Ok(conn) = state.db.get() else {
            return;
        };
        let cfg = load_config(&conn);
        auto_due(
            cfg.interval_hours,
            !cfg.token_enc.is_empty(),
            cfg.last_at,
            Utc::now().timestamp_millis(),
        )
    };
    if !due {
        return;
    }
    if let Err(e) = run_upload(state, &None, true).await {
        crate::notify::send_notify(
            state,
            "backup_failed",
            &format!("FLYX 自动备份到 GitHub Gist 失败：{e}"),
        )
        .await;
    }
}

pub async fn gist_status(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
) -> ApiResult {
    if !require_admin(&auth) {
        return err_code(403, "仅管理员可查看 Gist 备份设置");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    ok(status_value(&state, &load_config(&conn)))
}

pub async fn gist_save(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    if !require_admin(&auth) {
        return err_code(403, "仅管理员可修改 Gist 备份设置");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let mut cfg = load_config(&conn);
    let interval = i64_field(&req, &["intervalHours"], cfg.interval_hours);
    if !valid_interval(interval) {
        return err_msg("自动上传间隔无效（可选：关闭/6/12/24/168 小时）");
    }
    let mut secret_changed = false;
    if bool_field(&req, &["clearToken"], false) {
        if !cfg.token_enc.is_empty() {
            secret_changed = true;
        }
        cfg.token_enc.clear();
    } else {
        let token = str_field(&req, &["token"]);
        if !token.is_empty() {
            if !valid_token_shape(&token) {
                return err_msg("GitHub 令牌格式无效");
            }
            match encrypt_secret(&state, "token", &token) {
                Ok(enc) => cfg.token_enc = enc,
                Err(e) => return err_msg(e),
            }
            secret_changed = true;
        }
    }
    if bool_field(&req, &["clearPassword"], false) {
        if !cfg.password_enc.is_empty() {
            secret_changed = true;
        }
        cfg.password_enc.clear();
    } else {
        let password = str_field(&req, &["password"]);
        if !password.is_empty() {
            if password.chars().count() < 8 {
                return err_msg("备份加密密码至少 8 位");
            }
            match encrypt_secret(&state, "password", &password) {
                Ok(enc) => cfg.password_enc = enc,
                Err(e) => return err_msg(e),
            }
            secret_changed = true;
        }
    }
    cfg.interval_hours = interval;
    if secret_changed {
        cfg.secret_version = cfg.secret_version.saturating_add(1);
        cfg.last_error.clear();
    }
    if let Err(e) = save_config(&conn, &cfg) {
        return err_msg(e);
    }
    audit(
        &state,
        &auth,
        "backup.gist.save",
        &format!(
            "configured={} encrypted={} intervalHours={}",
            !cfg.token_enc.is_empty(),
            !cfg.password_enc.is_empty(),
            cfg.interval_hours
        ),
    );
    ok(status_value(&state, &cfg))
}

pub async fn gist_upload(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
) -> ApiResult {
    if !require_admin(&auth) {
        return err_code(403, "仅管理员可上传 Gist 备份");
    }
    match run_upload(&state, &auth, false).await {
        Ok((uploaded, message)) => {
            let status = match state.db.get() {
                Ok(conn) => status_value(&state, &load_config(&conn)),
                Err(_) => json!({}),
            };
            ok(json!({
                "result": { "uploaded": uploaded, "message": message },
                "status": status,
            }))
        }
        Err(e) => err_msg(e),
    }
}

fn load_token_and_gist(state: &AppState) -> Result<(StoredConfig, String), String> {
    let conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
    let cfg = load_config(&conn);
    let token = decrypt_secret(state, "token", &cfg.token_enc)?
        .ok_or_else(|| "尚未保存 GitHub 令牌".to_string())?;
    if cfg.gist_id.is_empty() {
        return Err("尚未创建 Gist，请先立即上传".into());
    }
    Ok((cfg, token))
}

pub async fn gist_versions(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
) -> ApiResult {
    if !require_admin(&auth) {
        return err_code(403, "仅管理员可查看 Gist 备份版本");
    }
    let (cfg, token) = match load_token_and_gist(&state) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    match github_call(
        &state,
        &token,
        reqwest::Method::GET,
        &format!("/gists/{}", cfg.gist_id),
        None,
    )
    .await
    {
        Ok(gist) => ok(json!(parse_versions(&gist))),
        Err(e) => err_msg(sanitize_error(&e, &token)),
    }
}

pub async fn gist_restore(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    if !require_admin(&auth) {
        return err_code(403, "仅管理员可从 Gist 恢复");
    }
    let Some(_guard) = BusyGuard::acquire() else {
        return err_msg("Gist 备份正在进行中，请稍后再试");
    };
    let version = str_field(&req, &["version"]);
    if !version.is_empty() && !valid_version(&version) {
        return err_msg("Gist 版本号无效");
    }
    let password = str_field(&req, &["password"]);
    let (cfg, token) = match load_token_and_gist(&state) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let path = if version.is_empty() {
        format!("/gists/{}", cfg.gist_id)
    } else {
        format!("/gists/{}/{}", cfg.gist_id, version)
    };
    let gist = match github_call(&state, &token, reqwest::Method::GET, &path, None).await {
        Ok(v) => v,
        Err(e) => return err_msg(sanitize_error(&e, &token)),
    };
    let (content, raw_url, truncated) = match gist_file(&gist) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let content = if truncated || content.is_none() {
        let Some(raw_url) = raw_url else {
            return err_msg("Gist 备份文件内容不完整");
        };
        match fetch_raw(&state, &token, &raw_url).await {
            Ok(c) => c,
            Err(e) => return err_msg(sanitize_error(&e, &token)),
        }
    } else {
        content.unwrap_or_default()
    };
    if content.len() > MAX_BACKUP_BYTES {
        return err_msg("Gist 备份文件过大");
    }
    let mut payload: Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => return err_msg("Gist 备份文件不是有效 JSON"),
    };
    if !payload.is_object() {
        return err_msg("Gist 备份文件格式无效");
    }
    // Gist settings live outside the backup; never let a restored
    // config blob resurrect stale Gist keys.
    strip_gist_config_keys(&mut payload);
    if let Value::Object(ref mut obj) = payload {
        if !password.is_empty() {
            obj.insert("password".into(), json!(password));
        }
        // Explicit admin restore of their own Gist: confirm sensitive
        // fields so credentials actually come back. The import still
        // refuses jwt_secret and admin accounts.
        obj.insert("confirmSensitive".into(), json!(true));
    }
    let Json(resp) = backup_import(State(state.clone()), auth.clone(), Json(payload)).await;
    if resp.code != 0 {
        return err_msg(resp.msg);
    }
    audit(
        &state,
        &auth,
        "backup.gist.restore",
        &format!("version={}", if version.is_empty() { "latest" } else { version.as_str() }),
    );
    ok(resp.data.unwrap_or_else(|| json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_and_token_validation() {
        for h in [0, 6, 12, 24, 168] {
            assert!(valid_interval(h));
        }
        for h in [-1, 1, 7, 25, 1000] {
            assert!(!valid_interval(h));
        }
        assert!(valid_token_shape("ghp_abc123XYZ"));
        assert!(valid_token_shape("github_pat_11ABC_def-123"));
        assert!(!valid_token_shape(""));
        assert!(!valid_token_shape("has space"));
        assert!(!valid_token_shape("a/b"));
        assert!(valid_gist_id("a1b2c3d4e5f6"));
        assert!(!valid_gist_id("../etc"));
        assert!(valid_version("0123456789abcdef"));
        assert!(!valid_version("xyz"));
        assert!(!valid_version("abc123"));
    }

    #[test]
    fn token_hint_masks_middle() {
        assert_eq!(token_hint("ghp_1234567890a1b2"), "ghp_••••••••a1b2");
        assert_eq!(token_hint("short"), "••••••••");
    }

    #[test]
    fn auto_due_rules() {
        let hour = 3_600_000;
        assert!(!auto_due(0, true, 0, 100 * hour));
        assert!(!auto_due(24, false, 0, 100 * hour));
        assert!(auto_due(24, true, 0, 100 * hour));
        assert!(!auto_due(24, true, 90 * hour, 100 * hour));
        assert!(auto_due(24, true, 76 * hour, 100 * hour));
        assert!(auto_due(6, true, 94 * hour, 100 * hour));
    }

    #[test]
    fn content_hash_ignores_exported_at_but_tracks_secrets() {
        let a = json!({"exportedAt": 1, "configs": {"x": "1"}, "users": []});
        let b = json!({"users": [], "configs": {"x": "1"}, "exportedAt": 999});
        assert_eq!(content_hash(&a, false, 1), content_hash(&b, false, 1));
        assert_ne!(content_hash(&a, false, 1), content_hash(&a, true, 1));
        assert_ne!(content_hash(&a, false, 1), content_hash(&a, false, 2));
        let c = json!({"exportedAt": 1, "configs": {"x": "2"}, "users": []});
        assert_ne!(content_hash(&a, false, 1), content_hash(&c, false, 1));
    }

    #[test]
    fn parse_versions_and_file() {
        let gist = json!({
            "history": [
                {"version": "0123456789abcdef", "committed_at": "2026-12-16T01:00:00Z"},
                {"version": "bad", "committed_at": "2026-12-16T02:00:00Z"},
                {"version": "fedcba9876543210", "committed_at": "junk"}
            ],
            "files": {
                "flyx-backup.json": {"content": "{}", "raw_url": "https://gist.githubusercontent.com/x", "truncated": false}
            }
        });
        let versions = parse_versions(&gist);
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0]["version"], "0123456789abcdef");
        assert!(versions[0]["committedAt"].as_i64().unwrap() > 0);
        assert_eq!(versions[1]["committedAt"], 0);
        let (content, raw, truncated) = gist_file(&gist).unwrap();
        assert_eq!(content.as_deref(), Some("{}"));
        assert!(raw.is_some());
        assert!(!truncated);
        assert!(gist_file(&json!({"files": {}})).is_err());
    }

    #[test]
    fn raw_url_allowlist_and_error_sanitizing() {
        assert!(valid_raw_url(
            "https://gist.githubusercontent.com/user/id/raw/abc/flyx-backup.json"
        ));
        assert!(!valid_raw_url("http://gist.githubusercontent.com/x"));
        assert!(!valid_raw_url("https://evil.example.com/x"));
        assert!(!valid_raw_url("not a url"));
        let err = github_error(
            reqwest::StatusCode::UNAUTHORIZED,
            br#"{"message":"Bad credentials ghp_secret"}"#,
            "ghp_secret",
        );
        assert!(!err.contains("ghp_secret"));
        assert!(err.contains("[redacted]"));
    }

    #[test]
    fn strip_gist_keys_from_restore_payload() {
        let mut payload = json!({
            "configs": {
                "app_name": "x",
                "gist_backup_token": "leak",
                "backup_gist_password": "leak",
                "notify_telegram_bot_token": "keep"
            }
        });
        strip_gist_config_keys(&mut payload);
        let cfgs = payload["configs"].as_object().unwrap();
        assert!(cfgs.contains_key("app_name"));
        assert!(cfgs.contains_key("notify_telegram_bot_token"));
        assert!(!cfgs.contains_key("gist_backup_token"));
        assert!(!cfgs.contains_key("backup_gist_password"));
    }
}
