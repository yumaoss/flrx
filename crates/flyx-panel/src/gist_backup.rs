//! Private GitHub Gist backups.
//!
//! Settings live in a dedicated singleton table rather than
//! `vite_config`: the generic config list/export paths therefore can
//! never leak the GitHub token or backup password (even encrypted),
//! and restoring a backup cannot overwrite the Gist settings that
//! were used to fetch it. Both secrets are AES-256-GCM encrypted at
//! rest under the panel master key (see master_key.rs; legacy
//! JWT-derived ciphertexts still decrypt and are migrated at
//! startup) with distinct AADs; neither is returned by any endpoint
//! or written to logs.
//!
//! Upload reuses the local backup export (full scope, optional
//! password envelope) and restore reuses the local backup import,
//! including its sensitive-field handling. Automatic upload
//! requires a backup password (never plaintext); the Gist must be
//! private and owned by the token's account for every operation.
//! Restore confirms sensitive fields only past the integrity gate:
//! a verified encrypted envelope, or explicit plaintext
//! confirmation when no password is configured (plaintext is
//! refused outright otherwise, as a downgrade). The import still
//! never restores `jwt_secret` or admin accounts.

use crate::db::record_audit;
use crate::middleware::AuthUser;
use crate::routes::config::{backup_export, backup_export_for_encrypted_envelope, backup_import};
use crate::routes::helpers::{
    bool_field, encode_url_path_segment, err_code, err_msg, i64_field, ok, str_field, ApiResult,
};
use crate::state::AppState;
use axum::{extract::State, response::IntoResponse, Extension, Json};
use chrono::Utc;
use flyx_common::crypto::{
    decrypt_backup, encrypt_backup, BackupEnvelope, BACKUP_ENVELOPE_FORMAT,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing::warn;

const GIST_FILENAME: &str = "flyx-backup.json";
const GIST_DESCRIPTION: &str = "FLYX panel backup (private)";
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

fn encrypt_secret(state: &AppState, kind: &str, plain: &str) -> Result<String, String> {
    state
        .master_key
        .encrypt("gist-backup", format!("gist-backup:{kind}").as_bytes(), plain)
        .map_err(|_| "加密保存 Gist 备份凭据失败".to_string())
}

fn decrypt_secret(state: &AppState, kind: &str, stored: &str) -> Result<Option<String>, String> {
    if stored.is_empty() {
        return Ok(None);
    }
    match state.master_key.decrypt(
        &state.jwt_secret,
        "gist-backup",
        format!("gist-backup:{kind}").as_bytes(),
        stored,
    ) {
        Ok(Some(plain)) => Ok(Some(plain)),
        // Never accept a plaintext row: this table only ever writes
        // encrypted values, so anything else is corruption/tampering.
        Ok(None) => Err("已保存的 Gist 备份凭据格式无效，请重新保存".into()),
        Err(e) => Err(e),
    }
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
    let gist_url = if valid_gist_html_url(&cfg.gist_url) {
        cfg.gist_url.clone()
    } else if !cfg.gist_id.is_empty() {
        format!("https://gist.github.com/{}", encode_segment(&cfg.gist_id))
    } else {
        String::new()
    };
    let auto_blocked = cfg.interval_hours > 0 && cfg.password_enc.is_empty();
    json!({
        "configured": !cfg.token_enc.is_empty(),
        "autoBackupEnabled": cfg.interval_hours > 0
            && !cfg.token_enc.is_empty()
            && !cfg.password_enc.is_empty(),
        "autoBackupWarning": if auto_blocked {
            "未设置备份加密密码，自动备份已禁用（明文备份不会自动上传）；请设置至少 12 位备份密码或关闭自动上传"
        } else {
            ""
        },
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

fn auto_due(
    interval_hours: i64,
    configured: bool,
    encrypted: bool,
    last_at: i64,
    now_ms: i64,
) -> bool {
    // Automatic uploads carry the full secret-bearing export; never
    // send it unencrypted. Manual upload stays an explicit choice.
    configured
        && encrypted
        && interval_hours > 0
        && (last_at <= 0 || now_ms.saturating_sub(last_at) >= interval_hours * 3_600_000)
}

fn valid_backup_password(password: &str) -> bool {
    // New passwords only; a shorter stored password keeps working
    // until the admin changes it.
    password.chars().count() >= 12
}

fn is_backup_envelope(payload: &Value) -> bool {
    payload.get("format").and_then(|v| v.as_str()) == Some(BACKUP_ENVELOPE_FORMAT)
        && payload.get("ciphertext").and_then(|v| v.as_str()).is_some()
        && payload.get("salt").and_then(|v| v.as_str()).is_some()
        && payload.get("nonce").and_then(|v| v.as_str()).is_some()
}

/// Whether a restore may proceed, and whether sensitive fields may
/// be confirmed. An encrypted envelope proves integrity via AEAD;
/// plaintext needs an explicit confirmation, and is refused outright
/// when a backup password is configured (downgrade protection).
fn restore_gate(
    has_stored_password: bool,
    envelope: bool,
    confirm_plaintext: bool,
) -> Result<(), String> {
    if envelope {
        return Ok(());
    }
    if has_stored_password {
        return Err(
            "已设置备份加密密码，但 Gist 中是明文备份，拒绝恢复（疑似被降级替换）".into(),
        );
    }
    if !confirm_plaintext {
        return Err(
            "Gist 中是未加密的明文备份，恢复需显式确认（confirmPlaintext=true）".into(),
        );
    }
    Ok(())
}


/// Freshness warning for restoring an old backup: an explicit
/// version, or an export older than the last successful upload /
/// 30 days, may resurrect revoked credentials. Returns a warning
/// the admin must explicitly confirm (confirmStale=true).
fn stale_restore_warning(exported_at: i64, last_upload: i64, explicit_version: bool, now: i64) -> Option<String> {
    if explicit_version {
        return Some("正在恢复指定的旧版本，可能复活已吊销的凭据/配置".into());
    }
    if exported_at > 0 && last_upload > 0 && exported_at < last_upload - 60_000 {
        return Some("该备份导出时间早于最近一次成功上传，可能复活已吊销的凭据/配置".into());
    }
    if exported_at > 0 && now - exported_at > 30 * 24 * 3600 * 1000 {
        return Some("该备份导出已超过 30 天，可能复活已吊销的凭据/配置".into());
    }
    None
}

fn gist_is_private(gist: &Value) -> bool {
    gist.get("public").and_then(|v| v.as_bool()) == Some(false)
}

fn gist_owner_id(gist: &Value) -> Option<i64> {
    gist.get("owner")?.get("id")?.as_i64()
}

fn encode_segment(segment: &str) -> String {
    // Also encodes `.` so a stored/returned id like `..` cannot
    // traverse out of /gists/ when spliced into the API path.
    encode_url_path_segment(segment)
}

/// The html_url GitHub returns is stored and later rendered as a
/// link; accept only a plain gist.github.com URL (no userinfo, no
/// non-default port), never a look-alike prefix.
fn valid_gist_html_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.host_str() == Some("gist.github.com")
}

/// `github_call` paths are internal constants plus encoded segments;
/// refuse anything that could turn the fixed api.github.com prefix
/// into a different origin or escape the API root.
fn valid_github_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.contains("://")
        && !path.chars().any(|c| c.is_control() || c == ' ')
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

/// Stream the body with a hard cap so a huge (or gzip-inflated)
/// response is aborted while reading, not after full download.
async fn read_body_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|n| n > cap as u64) {
        return Err("response too large".into());
    }
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "read failed".to_string())?
    {
        if out.len().saturating_add(chunk.len()) > cap {
            return Err("response too large".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn github_call(
    state: &AppState,
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    if !valid_github_path(path) {
        return Err("GitHub API 路径无效".into());
    }
    let url = format!("https://api.github.com{path}");
    let mut req = state
        .http
        .request(method, &url)
        .bearer_auth(token)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header(reqwest::header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .timeout(API_TIMEOUT);
    if let Some(body) = body {
        req = req.json(&body);
    }
    let resp = req
        .send()
        .await
        .map_err(|_| "无法连接 GitHub API（网络错误）".to_string())?;
    let status = resp.status();
    let bytes = read_body_capped(resp, MAX_API_BYTES as usize)
        .await
        .map_err(|_| "GitHub API 响应过大或读取失败".to_string())?;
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
    // Only the agreed filename counts; never fall back to an
    // arbitrary single file someone placed in the Gist.
    let file = files.get(GIST_FILENAME);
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
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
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
        .header(reqwest::header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .timeout(API_TIMEOUT)
        .send()
        .await
        .map_err(|_| "下载 Gist 备份文件失败（网络错误）".to_string())?;
    let status = resp.status();
    let bytes = read_body_capped(resp, MAX_BACKUP_BYTES)
        .await
        .map_err(|_| "Gist 备份文件过大或下载失败".to_string())?;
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

/// The Gist must be private and owned by the token's account.
/// Returns Err with a marker the caller can match for owner drift.
async fn verify_gist_ownership(
    state: &AppState,
    token: &str,
    gist: &Value,
) -> Result<(), String> {
    if !gist_is_private(gist) {
        return Err("Gist 不是私有状态，拒绝操作以免泄漏备份内容；请删除该 Gist 后重新上传".into());
    }
    let owner = gist_owner_id(gist).ok_or_else(|| "无法确认 Gist 所有者，拒绝操作".to_string())?;
    let me = github_call(state, token, reqwest::Method::GET, "/user", None).await?;
    let my_id = me
        .get("id")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "无法确认 GitHub 令牌所属账号".to_string())?;
    if owner != my_id {
        return Err("Gist 所有者与当前 GitHub 令牌账号不一致".into());
    }
    Ok(())
}

/// Full backup file content from a Gist object (inline or raw).
async fn gist_content(state: &AppState, token: &str, gist: &Value) -> Result<String, String> {
    let (content, raw_url, truncated) = gist_file(gist)?;
    if truncated || content.is_none() {
        let raw_url = raw_url.ok_or_else(|| "Gist 备份文件内容不完整".to_string())?;
        fetch_raw(state, token, &raw_url).await
    } else {
        Ok(content.unwrap_or_default())
    }
}

/// Content hash of what is actually in the Gist right now, in the
/// same terms as the local hash, or None if it cannot be verified
/// (tampered/unparseable/wrong password) — which forces re-upload.
async fn remote_content_hash(
    state: &AppState,
    token: &str,
    gist: &Value,
    password: Option<&str>,
    secret_version: i64,
) -> Option<String> {
    let content = gist_content(state, token, gist).await.ok()?;
    let payload: Value = serde_json::from_str(&content).ok()?;
    if is_backup_envelope(&payload) {
        let pw = password?;
        let envelope: BackupEnvelope = serde_json::from_value(payload).ok()?;
        let plain = decrypt_backup(&envelope, pw).ok()?;
        let inner: Value = serde_json::from_slice(&plain).ok()?;
        Some(content_hash(&inner, true, secret_version))
    } else if password.is_some() {
        // Downgraded to plaintext remotely: never a no-op.
        None
    } else {
        Some(content_hash(&payload, false, secret_version))
    }
}

/// Export the backup payload for a Gist upload. With a backup
/// password the payload is encrypted into an envelope by
/// `build_gist_content` before it leaves the panel, so it must be
/// the full-fidelity export carrying real secrets (a masked secret
/// inside the envelope would restore as a mask, i.e. lost). Without
/// a password the Gist file is plaintext, so the masked export is
/// the only safe one. This dispatch is the single place that pairs
/// the two; do not inline either export in the upload path.
async fn gist_backup_export(
    state: &AppState,
    auth: &Option<Extension<AuthUser>>,
    password: Option<&str>,
) -> axum::response::Response {
    if password.is_some() {
        backup_export_for_encrypted_envelope(State(state.clone()), auth.clone(), Json(json!({})))
            .await
            .into_response()
    } else {
        backup_export(State(state.clone()), auth.clone(), Json(json!({})))
            .await
            .into_response()
    }
}

/// The exact Gist file content for an exported payload: an
/// encrypted envelope (real secrets inside, none readable outside)
/// when a backup password is set, otherwise the plaintext export
/// as-is (already secret-masked by `gist_backup_export`'s dispatch).
fn build_gist_content(
    plain: &[u8],
    payload: &Value,
    password: Option<&str>,
) -> Result<String, String> {
    match password {
        Some(pw) => {
            let envelope = encrypt_backup(plain, pw)
                .map_err(|e| format!("备份加密失败: {e}（口令至少 8 位）"))?;
            let mut outer = serde_json::to_value(&envelope).unwrap_or_else(|_| json!({}));
            if let Value::Object(ref mut obj) = outer {
                obj.insert("encrypted".into(), json!(true));
                for key in ["containsSecrets", "secretsMasked", "sensitiveCategories"] {
                    if let Some(v) = payload.get(key) {
                        obj.insert(key.into(), v.clone());
                    }
                }
                obj.insert(
                    "exportedAt".into(),
                    json!(Utc::now().timestamp_millis()),
                );
            }
            serde_json::to_string_pretty(&outer)
                .map_err(|_| "生成加密备份失败".to_string())
        }
        None => String::from_utf8(plain.to_vec())
            .map_err(|_| "生成备份内容失败（格式无效）".to_string()),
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

    // With a backup password the payload is encrypted below, so it
    // carries real secrets inside the envelope; without one it is a
    // plaintext Gist backup and secrets stay masked.
    let response = gist_backup_export(state, auth, password.as_deref()).await;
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

    if !cfg.gist_id.is_empty() {
        // Always inspect the existing Gist before writing secrets to
        // it: it must still be private and ours.
        match github_call(
            state,
            &token,
            reqwest::Method::GET,
            &format!("/gists/{}", encode_segment(&cfg.gist_id)),
            None,
        )
        .await
        {
            Ok(gist) => {
                if !gist_is_private(&gist) {
                    return Err(
                        "现有 Gist 不是私有状态，已中止上传以免泄漏；请删除该 Gist 后重新上传"
                            .into(),
                    );
                }
                match verify_gist_ownership(state, &token, &gist).await {
                    Ok(()) => {
                        if hash == cfg.last_content_hash {
                            // No-op only if the remote content really
                            // matches; tampering forces a re-upload.
                            let remote = remote_content_hash(
                                state,
                                &token,
                                &gist,
                                password.as_deref(),
                                cfg.secret_version,
                            )
                            .await;
                            if remote.as_deref() == Some(hash.as_str()) {
                                record_attempt(state, None);
                                return Ok((false, "备份内容未变化，未重复上传".into()));
                            }
                        }
                    }
                    Err(e) if e.contains("所有者") => {
                        // Token now belongs to another account:
                        // start a fresh private Gist instead.
                        cfg.gist_id.clear();
                        cfg.gist_url.clear();
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) if e.contains("不存在") => {
                cfg.gist_id.clear();
                cfg.gist_url.clear();
            }
            Err(e) => return Err(e),
        }
    }

    let content = build_gist_content(&plain, &payload, password.as_deref())?;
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
            &format!("/gists/{}", encode_segment(&cfg.gist_id)),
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
    if !gist_is_private(&result) {
        // Never leave a secret-bearing backup in a public Gist:
        // delete what was just created and alert.
        if let Some(id) = result.get("id").and_then(|v| v.as_str()) {
            if valid_gist_id(id) {
                let _ = github_call(
                    state,
                    &token,
                    reqwest::Method::DELETE,
                    &format!("/gists/{}", encode_segment(id)),
                    None,
                )
                .await;
            }
        }
        return Err("GitHub 返回的 Gist 不是私有状态，已删除并中止；请检查令牌权限后重试".into());
    }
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
        .filter(|u| valid_gist_html_url(u))
        .map(|u| u.to_string())
        .unwrap_or_else(|| format!("https://gist.github.com/{}", encode_segment(&gist_id)));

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

enum UploadError {
    Busy,
    Failed(String),
}

async fn run_upload(
    state: &AppState,
    auth: &Option<Extension<AuthUser>>,
    automatic: bool,
) -> Result<(bool, String), UploadError> {
    let Some(_guard) = BusyGuard::acquire() else {
        return Err(UploadError::Busy);
    };
    match upload_inner(state, auth).await {
        Ok(result) => Ok(result),
        Err(e) => {
            let clean = sanitize_error(&e, "");
            record_attempt(state, Some(&clean));
            warn!(automatic, error = %clean, "gist backup upload failed");
            Err(UploadError::Failed(clean))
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
            !cfg.password_enc.is_empty(),
            cfg.last_at,
            Utc::now().timestamp_millis(),
        )
    };
    if !due {
        return;
    }
    // Busy (manual upload/restore in progress) is not a failure:
    // no notification, no attempt recorded, retry next tick.
    if let Err(UploadError::Failed(e)) = run_upload(state, &None, true).await {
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
    let mut token_changed = false;
    if bool_field(&req, &["clearToken"], false) {
        if !cfg.token_enc.is_empty() {
            secret_changed = true;
            token_changed = true;
        }
        cfg.token_enc.clear();
    } else {
        let token = str_field(&req, &["token"]);
        if !token.is_empty() {
            if !valid_token_shape(&token) {
                return err_msg("GitHub 令牌格式无效");
            }
            let old = decrypt_secret(&state, "token", &cfg.token_enc)
                .ok()
                .flatten();
            if old.as_deref() != Some(token.as_str()) {
                token_changed = true;
            }
            match encrypt_secret(&state, "token", &token) {
                Ok(enc) => cfg.token_enc = enc,
                Err(e) => return err_msg(e),
            }
            secret_changed = true;
        }
    }
    if token_changed {
        // A different token may be a different account: drop the old
        // Gist association so we never write to / restore from a
        // Gist this token does not own.
        cfg.gist_id.clear();
        cfg.gist_url.clear();
        cfg.last_content_hash.clear();
        cfg.last_upload = 0;
    }
    if bool_field(&req, &["clearPassword"], false) {
        if !cfg.password_enc.is_empty() {
            secret_changed = true;
        }
        cfg.password_enc.clear();
    } else {
        let password = str_field(&req, &["password"]);
        if !password.is_empty() {
            if !valid_backup_password(&password) {
                return err_msg("备份加密密码至少 12 位");
            }
            match encrypt_secret(&state, "password", &password) {
                Ok(enc) => cfg.password_enc = enc,
                Err(e) => return err_msg(e),
            }
            secret_changed = true;
        }
    }
    if interval > 0 && cfg.password_enc.is_empty() {
        return err_msg(
            "开启自动上传前请先设置至少 12 位备份加密密码（明文备份不会自动上传）",
        );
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
        Err(UploadError::Busy) => err_msg("Gist 备份正在进行中，请稍后再试"),
        Err(UploadError::Failed(e)) => err_msg(e),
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
    let gist = match github_call(
        &state,
        &token,
        reqwest::Method::GET,
        &format!("/gists/{}", encode_segment(&cfg.gist_id)),
        None,
    )
    .await
    {
        Ok(gist) => gist,
        Err(e) => return err_msg(sanitize_error(&e, &token)),
    };
    if let Err(e) = verify_gist_ownership(&state, &token, &gist).await {
        return err_msg(sanitize_error(&e, &token));
    }
    ok(json!(parse_versions(&gist)))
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
        format!("/gists/{}", encode_segment(&cfg.gist_id))
    } else {
        format!(
            "/gists/{}/{}",
            encode_segment(&cfg.gist_id),
            encode_segment(&version)
        )
    };
    let gist = match github_call(&state, &token, reqwest::Method::GET, &path, None).await {
        Ok(v) => v,
        Err(e) => return err_msg(sanitize_error(&e, &token)),
    };
    if let Err(e) = verify_gist_ownership(&state, &token, &gist).await {
        return err_msg(sanitize_error(&e, &token));
    }
    let content = match gist_content(&state, &token, &gist).await {
        Ok(c) => c,
        Err(e) => return err_msg(sanitize_error(&e, &token)),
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
    let envelope = is_backup_envelope(&payload);
    let stored_password = match decrypt_secret(&state, "password", &cfg.password_enc) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    // Optional preview stage: report what would be restored without
    // importing anything.
    if bool_field(&req, &["previewOnly", "preview"], false) {
        return ok(json!({
            "preview": true,
            "encrypted": envelope,
            "private": true,
            "version": if version.is_empty() { "latest" } else { version.as_str() },
            "exportedAt": payload.get("exportedAt").cloned().unwrap_or(json!(0)),
            "containsSecrets": payload.get("containsSecrets").cloned().unwrap_or(json!(false)),
            "sensitiveCategories": payload.get("sensitiveCategories").cloned().unwrap_or(json!([])),
            "requiresPlaintextConfirm": !envelope,
            "requiresSensitiveConfirm": !envelope,
            "staleWarning": stale_restore_warning(
                payload.get("exportedAt").and_then(|v| v.as_i64()).unwrap_or(0),
                cfg.last_upload,
                !version.is_empty(),
                chrono::Utc::now().timestamp_millis(),
            ),
            "downgradeBlocked": !envelope && stored_password.is_some(),
        }));
    }
    let confirm_plaintext = bool_field(&req, &["confirmPlaintext", "confirm_plaintext"], false);
    if let Err(e) = restore_gate(stored_password.is_some(), envelope, confirm_plaintext) {
        return err_msg(e);
    }
    // Plaintext confirmation and sensitive confirmation are separate
    // decisions: confirming "yes, restore plaintext" must not by
    // itself authorise planting the credentials inside it.
    let confirm_sensitive = bool_field(&req, &["confirmSensitive", "confirm_sensitive"], false);
    if !envelope && !confirm_sensitive {
        return err_msg(
            "明文备份恢复还需单独确认敏感项（confirmSensitive=true）：其中的凭据/危险配置将被写入",
        );
    }
    // For encrypted envelopes, never trust the unauthenticated outer
    // `exportedAt` for stale-restore protection: decrypt the AEAD
    // envelope first (off the Tokio worker) and read `exportedAt` from
    // the authenticated inner JSON payload.
    let effective_exported_at = if envelope {
        let effective_password = if !password.is_empty() {
            password.clone()
        } else {
            stored_password.clone().unwrap_or_default()
        };
        if effective_password.is_empty() {
            return err_msg("这是加密备份，恢复时必须提供备份密码");
        }
        let env_obj: flyx_common::crypto::BackupEnvelope =
            match serde_json::from_value(payload.clone()) {
                Ok(e) => e,
                Err(e) => return err_msg(format!("加密备份格式无效: {e}")),
            };
        let pwd_dec = effective_password.clone();
        let plain = match tokio::task::spawn_blocking(move || {
            flyx_common::crypto::decrypt_backup(&env_obj, &pwd_dec)
        })
        .await
        .map_err(|e| format!("解密任务异常: {e}"))
        .and_then(|r| r.map_err(|e| e.to_string()))
        {
            Ok(p) => p,
            Err(e) => return err_msg(format!("备份解密失败（口令错误或文件损坏）: {e}")),
        };
        serde_json::from_slice::<Value>(&plain)
            .ok()
            .and_then(|v| v.get("exportedAt").and_then(|t| t.as_i64()))
            .unwrap_or(0)
    } else {
        payload.get("exportedAt").and_then(|v| v.as_i64()).unwrap_or(0)
    };
    if let Some(warning) = stale_restore_warning(
        effective_exported_at,
        cfg.last_upload,
        !version.is_empty(),
        chrono::Utc::now().timestamp_millis(),
    ) {
        if !bool_field(&req, &["confirmStale", "confirm_stale"], false) {
            return err_msg(format!("{warning}；确认恢复请传 confirmStale=true"));
        }
    }
    // Gist settings live outside the backup; never let a restored
    // config blob resurrect stale Gist keys.
    strip_gist_config_keys(&mut payload);
    if let Value::Object(ref mut obj) = payload {
        // Envelope: explicit password wins, else the stored one
        // (AEAD decryption then proves the backup is untampered).
        let effective_password = if !password.is_empty() {
            password.clone()
        } else {
            stored_password.clone().unwrap_or_default()
        };
        if envelope && effective_password.is_empty() {
            return err_msg("这是加密备份，恢复时必须提供备份密码");
        }
        if !effective_password.is_empty() {
            obj.insert("password".into(), json!(effective_password));
        }
        // Sensitive fields are confirmed only past the gates above:
        // verified envelope (AEAD integrity), or plaintext with BOTH
        // confirmPlaintext and confirmSensitive. The import still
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
        assert!(!auto_due(0, true, true, 0, 100 * hour));
        assert!(!auto_due(24, false, true, 0, 100 * hour));
        // No backup password: automatic plaintext upload never due.
        assert!(!auto_due(24, true, false, 0, 100 * hour));
        assert!(auto_due(24, true, true, 0, 100 * hour));
        assert!(!auto_due(24, true, true, 90 * hour, 100 * hour));
        assert!(auto_due(24, true, true, 76 * hour, 100 * hour));
        assert!(auto_due(6, true, true, 94 * hour, 100 * hour));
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
        // No single-file fallback to an arbitrary planted file.
        assert!(gist_file(&json!({"files": {"evil.json": {"content": "{}"}}})).is_err());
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
    fn stale_restore_warning_cases() {
        let now = 1_800_000_000_000i64;
        assert!(stale_restore_warning(now, now, false, now).is_none());
        assert!(stale_restore_warning(now, now, true, now).is_some());
        assert!(stale_restore_warning(now - 3_600_000, now, false, now).is_some());
        assert!(stale_restore_warning(now - 31 * 24 * 3600 * 1000, 0, false, now).is_some());
        assert!(stale_restore_warning(0, 0, false, now).is_none());
    }

    #[test]
    fn restore_gate_and_envelope_detection() {
        let envelope = json!({
            "format": "flyx-backup-encrypted", "version": 1,
            "ciphertext": "x", "salt": "y", "nonce": "z"
        });
        assert!(is_backup_envelope(&envelope));
        assert!(!is_backup_envelope(&json!({"format": "flyx-backup-encrypted"})));
        assert!(!is_backup_envelope(&json!({"configs": {}})));
        // Envelope always passes the gate (AEAD verifies integrity).
        assert!(restore_gate(true, true, false).is_ok());
        assert!(restore_gate(false, true, false).is_ok());
        // Plaintext with a configured password = downgrade, refused
        // even with confirmation.
        assert!(restore_gate(true, false, true).is_err());
        // Plaintext without password needs explicit confirmation.
        assert!(restore_gate(false, false, false).is_err());
        assert!(restore_gate(false, false, true).is_ok());
    }

    #[test]
    fn password_strength_and_gist_privacy() {
        assert!(!valid_backup_password("short"));
        assert!(!valid_backup_password("12345678"));
        assert!(valid_backup_password("123456789012"));
        assert!(gist_is_private(&json!({"public": false})));
        assert!(!gist_is_private(&json!({"public": true})));
        assert!(!gist_is_private(&json!({})));
        assert_eq!(gist_owner_id(&json!({"owner": {"id": 42}})), Some(42));
        assert_eq!(gist_owner_id(&json!({})), None);
        assert_eq!(encode_segment("a/b c"), "a%2Fb%20c");
        assert_eq!(encode_segment(".."), "%2E%2E");
        assert_eq!(encode_segment("../user"), "%2E%2E%2Fuser");
        assert!(!valid_raw_url(
            "https://user@gist.githubusercontent.com/x"
        ));
        assert!(!valid_raw_url(
            "https://user:pass@gist.githubusercontent.com/x"
        ));
        assert!(!valid_raw_url(
            "https://gist.githubusercontent.com:8443/x"
        ));
        assert!(!valid_raw_url(
            "https://gist.githubusercontent.com:80/x"
        ));
        // Explicit default https port is the only port allowed.
        assert!(valid_raw_url(
            "https://gist.githubusercontent.com:443/x"
        ));
        assert!(valid_gist_html_url("https://gist.github.com/abc123"));
        for bad in [
            "https://gist.github.com@evil.example/abc",
            "https://user@gist.github.com/abc",
            "https://gist.github.com:8443/abc",
            "http://gist.github.com/abc",
            "javascript:alert(1)",
        ] {
            assert!(!valid_gist_html_url(bad), "{bad}");
        }
        assert!(valid_github_path("/gists/abc123"));
        assert!(valid_github_path("/user"));
        for bad in ["gists/abc", "//evil.example/x", "/gists\\..\\user", "https://evil.example/x", "/gists/a b"] {
            assert!(!valid_github_path(bad), "{bad}");
        }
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

    #[tokio::test]
    async fn encrypted_gist_backup_carries_real_secrets_plaintext_stays_masked() {
        // Regression: the encrypted Gist path must export through
        // backup_export_for_encrypted_envelope, or the envelope
        // wraps masked secrets and a restore loses them; the
        // plaintext path must stay masked.
        let (pool, jwt_secret) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt_secret.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt_secret);
        let bot_token = "123456:real-gist-bot-token";
        let node_secret = "real-gist-node-secret-0123456789";
        {
            let conn = state.db.get().unwrap();
            // Stored as production stores it: master-key encrypted.
            let enc = state
                .master_key
                .encrypt_config_value("notify_telegram_bot_token", bot_token)
                .unwrap();
            conn.execute(
                "INSERT INTO vite_config (name, value, time) VALUES ('notify_telegram_bot_token', ?1, 0)",
                params![enc],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node (name, secret, server_ip, created_time)
                 VALUES ('n1', ?1, '192.0.2.1', 0)",
                params![node_secret],
            )
            .unwrap();
        }

        let export = |password: Option<&'static str>| {
            let state = state.clone();
            async move {
                let response = gist_backup_export(&state, &None, password).await;
                assert!(response.status().is_success());
                axum::body::to_bytes(response.into_body(), MAX_BACKUP_BYTES)
                    .await
                    .unwrap()
            }
        };

        // Encrypted: real secrets inside the envelope, none readable
        // in the Gist file content itself.
        let password = "gist-backup-password";
        let plain = export(Some(password)).await;
        let payload: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(payload["containsSecrets"], true);
        assert_eq!(payload["secretsMasked"], false);
        assert_eq!(payload["configs"]["notify_telegram_bot_token"], bot_token);
        let content = build_gist_content(&plain, &payload, Some(password)).unwrap();
        assert!(!content.contains(bot_token), "secret readable in Gist file");
        assert!(!content.contains(node_secret), "secret readable in Gist file");
        let outer: Value = serde_json::from_str(&content).unwrap();
        assert_eq!(outer["encrypted"], true);
        assert_eq!(outer["containsSecrets"], true);
        assert_eq!(outer["secretsMasked"], false);
        let envelope: BackupEnvelope = serde_json::from_value(outer).unwrap();
        let inner = decrypt_backup(&envelope, password).unwrap();
        let inner: Value = serde_json::from_slice(&inner).unwrap();
        assert_eq!(inner["configs"]["notify_telegram_bot_token"], bot_token);
        assert_eq!(inner["nodes"][0]["secret"], node_secret);

        // Plaintext: same data, secrets masked, no envelope.
        let plain = export(None).await;
        let payload: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(payload["containsSecrets"], false);
        assert_eq!(payload["secretsMasked"], true);
        let content = build_gist_content(&plain, &payload, None).unwrap();
        assert!(!content.contains(bot_token), "secret leaked in plaintext Gist");
        assert!(!content.contains(node_secret), "secret leaked in plaintext Gist");
        let payload: Value = serde_json::from_str(&content).unwrap();
        assert_eq!(payload["configs"]["notify_telegram_bot_token"], "********");
        assert_eq!(payload["nodes"][0]["secret"], "********");
    }
}
