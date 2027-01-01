//! TOTP two-factor authentication (RFC 6238, SHA-1, 30s step, 6 digits).
//!
//! Per-user secret is stored master-key encrypted (`user_totp.secret_enc`,
//! purpose "totp-secret", AAD = user id) and never logged. Recovery
//! codes are stored only as domain-separated SHA-256 hashes and are
//! single-use. Verification accepts a ±1 step window and records the
//! last consumed step so a code cannot be replayed inside its window.
//!
//! Scope: TOTP gates *password* login only. Passkey and GitHub login
//! are already strong authentication and do not stack TOTP (the UI
//! copy says so); Cloudflare Access JWT checking happens in middleware
//! before any of this and is unchanged.

use crate::db::record_audit;
use crate::master_key::MasterKey;
use crate::middleware::{build_session_cookie, request_is_secure, AuthUser};
use crate::routes::helpers::{err_code, err_msg, i64_field, ok, str_field, ApiResult};
use crate::state::AppState;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use flyx_common::crypto::{constant_time_eq, generate_token_at, sha256_hex, verify_password};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};

pub const TOTP_STEP_SECS: i64 = 30;
const PENDING_TTL_MS: i64 = 10 * 60 * 1000;
const RECOVERY_CODE_COUNT: usize = 8;

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&Sha1::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = Sha1::digest(&inner);
    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    Sha1::digest(&outer).into()
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        let chars = (chunk.len() * 8).div_ceil(5);
        for i in 0..chars {
            let shift = 35 - 5 * i;
            out.push(BASE32[((n >> shift) & 31) as usize] as char);
        }
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for chunk in clean.as_bytes().chunks(8) {
        let mut n: u64 = 0;
        for &c in chunk {
            let v = BASE32.iter().position(|&b| b == c)? as u64;
            n = (n << 5) | v;
        }
        let bits = chunk.len() * 5;
        let bytes = bits / 8;
        let shift = bits - bytes * 8;
        let val = n >> shift;
        for i in (0..bytes).rev() {
            out.push((val >> (8 * i)) as u8);
        }
    }
    Some(out)
}

/// RFC 4226 HOTP, 6 digits.
pub fn hotp(secret: &[u8], counter: u64) -> String {
    let mac = hmac_sha1(secret, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let code = ((u32::from(mac[offset]) & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    format!("{:06}", code % 1_000_000)
}

pub fn totp_at(secret: &[u8], unix_secs: i64) -> String {
    hotp(secret, (unix_secs.div_euclid(TOTP_STEP_SECS)) as u64)
}

/// Match `code` within ±1 step; returns the matched step.
pub fn match_totp_step(secret: &[u8], code: &str, unix_secs: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = unix_secs.div_euclid(TOTP_STEP_SECS);
    for delta in [0i64, -1, 1] {
        let candidate = step + delta;
        if candidate < 0 {
            continue;
        }
        if constant_time_eq(hotp(secret, candidate as u64).as_bytes(), code.as_bytes()) {
            return Some(candidate);
        }
    }
    None
}

fn recovery_hash(user_id: i64, code: &str) -> String {
    let normalized: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    sha256_hex(format!("flyx-totp-recovery-v1:{user_id}:{normalized}").as_bytes())
}

/// 10 random bytes = 80 bits of entropy per code, rendered as
/// 16 base32 chars in 4 groups. Old 10-char codes keep verifying:
/// `recovery_hash` normalization is format-agnostic.
const RECOVERY_CODE_BYTES: usize = 10;

fn generate_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let mut raw = [0u8; RECOVERY_CODE_BYTES];
            rand::thread_rng().fill_bytes(&mut raw);
            let encoded = base32_encode(&raw); // 16 chars
            format!(
                "{}-{}-{}-{}",
                &encoded[0..4],
                &encoded[4..8],
                &encoded[8..12],
                &encoded[12..16]
            )
        })
        .collect()
}

fn aad(user_id: i64) -> Vec<u8> {
    format!("user-totp:{user_id}").into_bytes()
}

pub fn encrypt_secret(master: &MasterKey, user_id: i64, secret_b32: &str) -> Result<String, String> {
    master.encrypt("totp-secret", &aad(user_id), secret_b32)
}

fn decrypt_secret(
    master: &MasterKey,
    jwt_secret: &str,
    user_id: i64,
    stored: &str,
) -> Result<Option<String>, String> {
    master.decrypt(jwt_secret, "totp-secret", &aad(user_id), stored)
}

pub struct TotpRow {
    pub enabled: bool,
    pub secret_enc: String,
    pub pending_secret_enc: String,
    pub pending_expires_at: i64,
    pub last_used_step: i64,
    pub recovery_hashes: Vec<String>,
}

/// Load the TOTP row. `Ok(None)` means no row (2FA never set up);
/// any query/decode failure is `Err` so callers fail closed instead
/// of treating a DB error as "2FA disabled" (M1).
pub fn load_totp(conn: &rusqlite::Connection, user_id: i64) -> Result<Option<TotpRow>, String> {
    let row = conn
        .query_row(
            "SELECT enabled, secret_enc, pending_secret_enc, pending_expires_at, last_used_step, recovery_hashes
             FROM user_totp WHERE user_id = ?1",
            params![user_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? != 0,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|e| format!("查询两步验证状态失败: {e}"))?;
    match row {
        None => Ok(None),
        Some((enabled, secret_enc, pending_secret_enc, pending_expires_at, last_used_step, hashes)) => {
            let recovery_hashes: Vec<String> = serde_json::from_str(&hashes)
                .map_err(|e| format!("两步验证恢复码数据损坏: {e}"))?;
            Ok(Some(TotpRow {
                enabled,
                secret_enc,
                pending_secret_enc,
                pending_expires_at,
                last_used_step,
                recovery_hashes,
            }))
        }
    }
}

pub fn totp_enabled(conn: &rusqlite::Connection, user_id: i64) -> Result<bool, String> {
    Ok(load_totp(conn, user_id)?.map(|r| r.enabled).unwrap_or(false))
}

/// Verify a TOTP or recovery code and consume it (replay guard for
/// TOTP steps, single-use removal for recovery codes). Returns
/// Ok(true) on success. Caller handles rate limiting / lockout.
pub fn verify_and_consume(
    conn: &rusqlite::Connection,
    master: &MasterKey,
    jwt_secret: &str,
    user_id: i64,
    code: &str,
    now_ms: i64,
) -> Result<bool, String> {
    let Some(row) = load_totp(conn, user_id)? else {
        return Ok(false);
    };
    if !row.enabled {
        return Ok(false);
    }
    let code = code.trim();
    // Recovery code path: anything that is not exactly 6 digits.
    if !(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())) {
        let hash = recovery_hash(user_id, code);
        let mut remaining = Vec::new();
        let mut matched = false;
        for h in &row.recovery_hashes {
            if !matched && constant_time_eq(h.as_bytes(), hash.as_bytes()) {
                matched = true;
            } else {
                remaining.push(h.clone());
            }
        }
        if !matched {
            return Ok(false);
        }
        let changed = conn
            .execute(
                "UPDATE user_totp SET recovery_hashes = ?1, updated_at = ?2
                 WHERE user_id = ?3 AND recovery_hashes = ?4",
                params![
                    serde_json::to_string(&remaining).unwrap_or_else(|_| "[]".into()),
                    now_ms,
                    user_id,
                    serde_json::to_string(&row.recovery_hashes).unwrap_or_else(|_| "[]".into())
                ],
            )
            .map_err(|e| e.to_string())?;
        return Ok(changed > 0);
    }
    let Some(secret_b32) = decrypt_secret(master, jwt_secret, user_id, &row.secret_enc)? else {
        return Err("两步验证密钥无法解密，请联系管理员重置".into());
    };
    let Some(secret) = base32_decode(&secret_b32) else {
        return Err("两步验证密钥损坏，请联系管理员重置".into());
    };
    let Some(step) = match_totp_step(&secret, code, now_ms.div_euclid(1000)) else {
        return Ok(false);
    };
    if step <= row.last_used_step {
        return Ok(false); // replay inside the validity window
    }
    let changed = conn
        .execute(
            "UPDATE user_totp SET last_used_step = ?1, updated_at = ?2
             WHERE user_id = ?3 AND last_used_step < ?1",
            params![step, now_ms, user_id],
        )
        .map_err(|e| e.to_string())?;
    Ok(changed > 0)
}

async fn check_password(state: &AppState, user_id: i64, password: &str) -> bool {
    if password.is_empty() {
        return false;
    }
    let stored: Option<String> = state.db.get().ok().and_then(|conn| {
        conn.query_row("SELECT pwd FROM \"user\" WHERE id = ?1", params![user_id], |r| {
            r.get(0)
        })
        .optional()
        .ok()
        .flatten()
    });
    let Some(stored) = stored else { return false };
    let pwd = password.to_string();
    tokio::task::spawn_blocking(move || verify_password(&stored, &pwd).0)
        .await
        .unwrap_or(false)
}

/// Failed 2FA management attempts share the login lockout bucket
/// (keyed by username + a fixed marker, since these handlers have no
/// client IP): 5 failures lock like bad passwords.
fn totp_attempt_locked(state: &AppState, username: &str) -> Option<i64> {
    state.db.get().ok().and_then(|conn| {
        crate::routes::auth::login_locked_remaining_secs(
            &conn,
            username,
            "totp-manage",
            Utc::now().timestamp_millis(),
        )
    })
}

fn record_totp_failure(state: &AppState, username: &str) {
    if let Ok(conn) = state.db.get() {
        crate::routes::auth::record_login_failure(
            &conn,
            username,
            "totp-manage",
            Utc::now().timestamp_millis(),
        );
    }
}

fn clear_totp_failures(state: &AppState, username: &str) {
    if let Ok(conn) = state.db.get() {
        crate::routes::auth::clear_login_lockout(&conn, username, "totp-manage");
    }
}

fn audit(state: &AppState, auth: &AuthUser, action: &str, detail: &str) {
    if let Ok(conn) = state.db.get() {
        record_audit(&conn, auth.user_id, &auth.username, action, "", detail);
    }
}

pub async fn totp_status(State(state): State<AppState>, Extension(auth): Extension<AuthUser>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row = match load_totp(&conn, auth.user_id) {
        Ok(row) => row,
        Err(e) => return err_code(-2, e),
    };
    ok(json!({
        "enabled": row.as_ref().map(|r| r.enabled).unwrap_or(false),
        "recoveryRemaining": row.map(|r| r.recovery_hashes.len()).unwrap_or(0),
    }))
}

/// Begin setup: verify password, mint a pending secret (10 min TTL).
/// The secret is returned once for QR/manual entry; it only becomes
/// active after `totp_setup_confirm` proves possession.
pub async fn totp_setup_begin(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(remaining) = totp_attempt_locked(&state, &auth.username) {
        return err_code(429, format!("尝试次数过多，请 {remaining} 秒后再试"));
    }
    let password = str_field(&req, &["password"]);
    if !check_password(&state, auth.user_id, &password).await {
        record_totp_failure(&state, &auth.username);
        return err_msg("密码错误");
    }
    // Re-setup while enabled must prove the current factor too, so a
    // hijacked session + password cannot silently replace the secret.
    {
        let now = Utc::now().timestamp_millis();
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let enabled = match totp_enabled(&conn, auth.user_id) {
            Ok(v) => v,
            Err(e) => return err_code(-2, e),
        };
        if enabled {
            let code = str_field(&req, &["code"]);
            match verify_and_consume(&conn, &state.master_key, &state.jwt_secret, auth.user_id, &code, now) {
                Ok(true) => {}
                Ok(false) => {
                    drop(conn);
                    record_totp_failure(&state, &auth.username);
                    return err_msg("已启用两步验证，重新设置需输入当前验证码");
                }
                Err(e) => return err_code(-2, e),
            }
        }
    }
    clear_totp_failures(&state, &auth.username);
    let mut raw = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut raw);
    let secret_b32 = base32_encode(&raw);
    let enc = match encrypt_secret(&state.master_key, auth.user_id, &secret_b32) {
        Ok(v) => v,
        Err(e) => return err_code(-2, e),
    };
    let now = Utc::now().timestamp_millis();
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let res = conn.execute(
        "INSERT INTO user_totp (user_id, enabled, secret_enc, pending_secret_enc, pending_expires_at, last_used_step, recovery_hashes, created_at, updated_at)
         VALUES (?1, 0, '', ?2, ?3, -1, '[]', ?4, ?4)
         ON CONFLICT(user_id) DO UPDATE SET
            pending_secret_enc = excluded.pending_secret_enc,
            pending_expires_at = excluded.pending_expires_at,
            updated_at = excluded.updated_at",
        params![auth.user_id, enc, now + PENDING_TTL_MS, now],
    );
    if res.is_err() {
        return err_code(-2, "保存两步验证设置失败");
    }
    let label = urlencoding::encode(&auth.username);
    ok(json!({
        "secret": secret_b32,
        "otpauthUrl": format!(
            "otpauth://totp/FLYX:{label}?secret={secret_b32}&issuer=FLYX&algorithm=SHA1&digits=6&period=30"
        ),
        "expiresAt": now + PENDING_TTL_MS,
    }))
}

pub async fn totp_setup_confirm(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    // M2: confirm shares the login lockout bucket with the other
    // 2FA management handlers; guessing the pending code is capped.
    if let Some(remaining) = totp_attempt_locked(&state, &auth.username) {
        return err_code(429, format!("尝试次数过多，请 {remaining} 秒后再试")).into_response();
    }
    let code = str_field(&req, &["code"]);
    let now = Utc::now().timestamp_millis();
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误").into_response();
    };
    let row = match load_totp(&conn, auth.user_id) {
        Ok(Some(row)) => row,
        Ok(None) => return err_msg("请先开始设置两步验证").into_response(),
        Err(e) => return err_code(-2, e).into_response(),
    };
    if row.pending_secret_enc.is_empty() || row.pending_expires_at < now {
        return err_msg("设置已过期，请重新开始").into_response();
    }
    let secret_b32 = match decrypt_secret(&state.master_key, &state.jwt_secret, auth.user_id, &row.pending_secret_enc) {
        Ok(Some(s)) => s,
        _ => return err_code(-2, "两步验证密钥无法解密，请重新开始").into_response(),
    };
    let Some(secret) = base32_decode(&secret_b32) else {
        return err_code(-2, "两步验证密钥损坏，请重新开始").into_response();
    };
    let Some(step) = match_totp_step(&secret, &code, now.div_euclid(1000)) else {
        drop(conn);
        record_totp_failure(&state, &auth.username);
        return err_msg("验证码不正确，请核对验证器时间后重试").into_response();
    };
    let recovery = generate_recovery_codes();
    let hashes: Vec<String> = recovery.iter().map(|c| recovery_hash(auth.user_id, c)).collect();
    // Enable + bump token_version atomically: every other session
    // dies, and this session is re-issued below with the new version
    // so the user binding 2FA is not logged out mid-flow.
    let new_token_version = {
        let tx = match conn.transaction() {
            Ok(tx) => tx,
            Err(_) => return err_code(-2, "数据库错误").into_response(),
        };
        let changed = tx.execute(
            "UPDATE user_totp SET enabled = 1, secret_enc = pending_secret_enc,
                pending_secret_enc = '', pending_expires_at = 0,
                last_used_step = ?1, recovery_hashes = ?2, updated_at = ?3
             WHERE user_id = ?4 AND pending_secret_enc = ?5",
            params![
                step,
                serde_json::to_string(&hashes).unwrap_or_else(|_| "[]".into()),
                now,
                auth.user_id,
                row.pending_secret_enc
            ],
        );
        match changed {
            Ok(1) => {}
            Ok(_) => return err_msg("设置状态已变化，请重新开始").into_response(),
            Err(_) => return err_code(-2, "保存两步验证设置失败").into_response(),
        }
        if tx
            .execute(
                "UPDATE \"user\" SET token_version = token_version + 1, updated_time = ?1 WHERE id = ?2",
                params![now, auth.user_id],
            )
            .is_err()
        {
            return err_code(-2, "保存两步验证设置失败").into_response();
        }
        let version: Result<i64, _> = tx.query_row(
            "SELECT token_version FROM \"user\" WHERE id = ?1",
            params![auth.user_id],
            |r| r.get(0),
        );
        let Ok(version) = version else {
            return err_code(-2, "数据库错误").into_response();
        };
        if tx.commit().is_err() {
            return err_code(-2, "保存两步验证设置失败").into_response();
        }
        version
    };
    drop(conn);
    clear_totp_failures(&state, &auth.username);
    audit(&state, &auth, "totp.enable", "");
    // Re-issue this session at the new token_version via the HttpOnly
    // cookie only; never return the JWT in the JSON body.
    let token = generate_token_at(
        auth.user_id,
        &auth.username,
        auth.role_id,
        &state.jwt_secret,
        now,
        new_token_version,
    )
    .unwrap_or_default();
    let mut resp = ok(json!({
        "enabled": true,
        "recoveryCodes": recovery,
    }))
    .into_response();
    if !token.is_empty() {
        let cookie = build_session_cookie(
            &token,
            request_is_secure(
                &headers,
                peer.map(|Extension(ConnectInfo(a))| a),
            ),
        );
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    resp
}

pub async fn totp_disable(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    if !state
        .check_rate_limit_ns("totp_mgmt", &auth.username, 15, 60)
        .await
    {
        return err_code(429, "请求过于频繁，请稍后再试").into_response();
    }
    if let Some(remaining) = totp_attempt_locked(&state, &auth.username) {
        return err_code(429, format!("尝试次数过多，请 {remaining} 秒后再试")).into_response();
    }
    let password = str_field(&req, &["password"]);
    let code = str_field(&req, &["code"]);
    if !check_password(&state, auth.user_id, &password).await {
        record_totp_failure(&state, &auth.username);
        return err_msg("密码错误").into_response();
    }
    let now = Utc::now().timestamp_millis();
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误").into_response();
    };
    match totp_enabled(&conn, auth.user_id) {
        Ok(true) => {}
        Ok(false) => return err_msg("两步验证未启用").into_response(),
        Err(e) => return err_code(-2, e).into_response(),
    }
    match verify_and_consume(&conn, &state.master_key, &state.jwt_secret, auth.user_id, &code, now) {
        Ok(true) => {}
        Ok(false) => {
            drop(conn);
            record_totp_failure(&state, &auth.username);
            return err_msg("验证码不正确").into_response();
        }
        Err(e) => return err_code(-2, e).into_response(),
    }
    clear_totp_failures(&state, &auth.username);
    // Atomically delete TOTP and rotate token_version (mirroring
    // totp_setup_confirm): every other active session is revoked and
    // this session is re-issued at the new token_version below.
    let new_token_version = {
        let tx = match conn.transaction() {
            Ok(tx) => tx,
            Err(_) => return err_code(-2, "数据库错误").into_response(),
        };
        if let Err(e) = tx.execute("DELETE FROM user_totp WHERE user_id = ?1", params![auth.user_id]) {
            return err_code(-2, format!("关闭两步验证失败: {e}")).into_response();
        }
        if tx
            .execute(
                "UPDATE \"user\" SET token_version = token_version + 1, updated_time = ?1 WHERE id = ?2",
                params![now, auth.user_id],
            )
            .is_err()
        {
            return err_code(-2, "关闭两步验证失败").into_response();
        }
        let version: Result<i64, _> = tx.query_row(
            "SELECT token_version FROM \"user\" WHERE id = ?1",
            params![auth.user_id],
            |r| r.get(0),
        );
        let Ok(version) = version else {
            return err_code(-2, "数据库错误").into_response();
        };
        if tx.commit().is_err() {
            return err_code(-2, "关闭两步验证失败").into_response();
        }
        version
    };
    drop(conn);
    audit(&state, &auth, "totp.disable", "");
    let token = generate_token_at(
        auth.user_id,
        &auth.username,
        auth.role_id,
        &state.jwt_secret,
        now,
        new_token_version,
    )
    .unwrap_or_default();
    let mut resp = ok(json!({
        "enabled": false,
    }))
    .into_response();
    if !token.is_empty() {
        let cookie = build_session_cookie(
            &token,
            request_is_secure(
                &headers,
                peer.map(|Extension(ConnectInfo(a))| a),
            ),
        );
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    resp
}

pub async fn totp_recovery_regenerate(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if !state
        .check_rate_limit_ns("totp_mgmt", &auth.username, 15, 60)
        .await
    {
        return err_code(429, "请求过于频繁，请稍后再试");
    }
    if let Some(remaining) = totp_attempt_locked(&state, &auth.username) {
        return err_code(429, format!("尝试次数过多，请 {remaining} 秒后再试"));
    }
    let password = str_field(&req, &["password"]);
    let code = str_field(&req, &["code"]);
    if !check_password(&state, auth.user_id, &password).await {
        record_totp_failure(&state, &auth.username);
        return err_msg("密码错误");
    }
    let now = Utc::now().timestamp_millis();
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    match totp_enabled(&conn, auth.user_id) {
        Ok(true) => {}
        Ok(false) => return err_msg("两步验证未启用"),
        Err(e) => return err_code(-2, e),
    }
    match verify_and_consume(&conn, &state.master_key, &state.jwt_secret, auth.user_id, &code, now) {
        Ok(true) => {}
        Ok(false) => {
            drop(conn);
            record_totp_failure(&state, &auth.username);
            return err_msg("验证码不正确");
        }
        Err(e) => return err_code(-2, e),
    }
    clear_totp_failures(&state, &auth.username);
    let recovery = generate_recovery_codes();
    let hashes: Vec<String> = recovery.iter().map(|c| recovery_hash(auth.user_id, c)).collect();
    if let Err(e) = conn.execute(
        "UPDATE user_totp SET recovery_hashes = ?1, updated_at = ?2 WHERE user_id = ?3",
        params![
            serde_json::to_string(&hashes).unwrap_or_else(|_| "[]".into()),
            now,
            auth.user_id
        ],
    ) {
        return err_code(-2, format!("保存新恢复码失败: {e}"));
    }
    drop(conn);
    audit(&state, &auth, "totp.recovery_regenerate", "");
    ok(json!({ "recoveryCodes": recovery }))
}

/// Admin resets another user's 2FA (lost device + recovery codes).
/// Also bumps the target's token_version so live sessions die.
pub async fn totp_admin_reset(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if auth.role_id != 0 {
        return err_code(403, "仅管理员可重置他人两步验证");
    }
    let user_id = i64_field(&req, &["userId", "id"], 0);
    if user_id <= 0 {
        return err_msg("用户ID不能为空");
    }
    let now = Utc::now().timestamp_millis();
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let target: Option<String> = conn
        .query_row("SELECT user FROM \"user\" WHERE id = ?1", params![user_id], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    let Some(target_name) = target else {
        return err_msg("用户不存在");
    };
    let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(e) => return err_code(-2, format!("数据库事务开启失败: {e}")),
    };
    if let Err(e) = tx.execute("DELETE FROM user_totp WHERE user_id = ?1", params![user_id]) {
        return err_code(-2, format!("重置两步验证失败: {e}"));
    }
    if let Err(e) = tx.execute(
        "UPDATE \"user\" SET token_version = token_version + 1, updated_time = ?1 WHERE id = ?2",
        params![now, user_id],
    ) {
        return err_code(-2, format!("失效目标会话失败: {e}"));
    }
    if let Err(e) = tx.commit() {
        return err_code(-2, format!("提交重置两步验证失败: {e}"));
    }
    drop(conn);
    audit(
        &state,
        &auth,
        "totp.admin_reset",
        &format!("target_user_id={user_id} target={target_name}"),
    );
    ok(json!({ "userId": user_id, "enabled": false }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 Appendix B, SHA-1 secret "12345678901234567890".
        let secret = b"12345678901234567890";
        assert_eq!(totp_at(secret, 59), "287082");
        assert_eq!(totp_at(secret, 1111111109), "081804");
        assert_eq!(totp_at(secret, 1111111111), "050471");
        assert_eq!(totp_at(secret, 1234567890), "005924");
        assert_eq!(totp_at(secret, 2000000000), "279037");
        assert_eq!(totp_at(secret, 20000000000), "353130");
    }

    #[test]
    fn base32_roundtrip() {
        assert_eq!(base32_encode(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            b"12345678901234567890"
        );
        assert_eq!(base32_decode("gezd gnbv").unwrap(), b"12345");
        assert!(base32_decode("!!!").is_none());
        let mut raw = [0u8; 20];
        rand::thread_rng().fill_bytes(&mut raw);
        assert_eq!(base32_decode(&base32_encode(&raw)).unwrap(), raw);
        assert_eq!(base32_encode(&raw).len(), 32);
    }

    #[test]
    fn window_and_format() {
        let secret = b"12345678901234567890";
        let t = 1234567890i64;
        let code = totp_at(secret, t);
        assert!(match_totp_step(secret, &code, t).is_some());
        assert!(match_totp_step(secret, &code, t + 30).is_some());
        assert!(match_totp_step(secret, &code, t - 30).is_some());
        assert!(match_totp_step(secret, &code, t + 90).is_none());
        assert!(match_totp_step(secret, "12345", t).is_none());
        assert!(match_totp_step(secret, "12345a", t).is_none());
    }

    fn test_conn() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE user_totp (
                user_id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0,
                secret_enc TEXT NOT NULL DEFAULT '', pending_secret_enc TEXT NOT NULL DEFAULT '',
                pending_expires_at INTEGER NOT NULL DEFAULT 0,
                last_used_step INTEGER NOT NULL DEFAULT -1,
                recovery_hashes TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);",
        )
        .unwrap();
        conn
    }

    #[test]
    fn load_totp_distinguishes_missing_row_from_error() {
        // No row -> Ok(None): 2FA simply not set up.
        let conn = test_conn();
        assert!(load_totp(&conn, 1).unwrap().is_none());
        assert!(!totp_enabled(&conn, 1).unwrap());
        // Missing table (query error) -> Err, never "disabled" (M1).
        let bare = rusqlite::Connection::open_in_memory().unwrap();
        assert!(load_totp(&bare, 1).is_err());
        assert!(totp_enabled(&bare, 1).is_err());
        let master = MasterKey::from_bytes([7u8; 32], "test");
        assert!(verify_and_consume(&bare, &master, "jwt", 1, "123456", 0).is_err());
        // Corrupt recovery_hashes JSON -> Err, not silently empty.
        conn.execute(
            "INSERT INTO user_totp VALUES (2, 1, 'x', '', 0, -1, 'not-json', 0, 0)",
            [],
        )
        .unwrap();
        assert!(load_totp(&conn, 2).is_err());
        assert!(totp_enabled(&conn, 2).is_err());
    }

    #[test]
    fn recovery_codes_have_at_least_80_bits() {
        assert!(RECOVERY_CODE_BYTES * 8 >= 80);
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        for code in &codes {
            let clean: String = code.chars().filter(|c| *c != '-').collect();
            assert_eq!(clean.len(), 16, "16 base32 chars = 80 bits: {code}");
            assert_eq!(base32_decode(&clean).unwrap().len(), RECOVERY_CODE_BYTES);
            assert_eq!(code.matches('-').count(), 3);
        }
        // Hash stays domain-separated per user; old 10-char codes
        // still hash/verify through the same normalization.
        assert_ne!(recovery_hash(1, &codes[0]), recovery_hash(2, &codes[0]));
        assert_eq!(
            recovery_hash(42, "ABCDE-23456"),
            recovery_hash(42, "abcde23456")
        );
    }

    #[test]
    fn verify_consume_replay_and_recovery() {
        let master = MasterKey::from_bytes([7u8; 32], "test");
        let conn = test_conn();
        let secret_b32 = base32_encode(b"12345678901234567890");
        let enc = encrypt_secret(&master, 42, &secret_b32).unwrap();
        assert!(!enc.contains(&secret_b32));
        let recovery = vec!["ABCDE-23456".to_string()];
        let hashes = vec![recovery_hash(42, &recovery[0])];
        conn.execute(
            "INSERT INTO user_totp VALUES (42, 1, ?1, '', 0, -1, ?2, 0, 0)",
            params![enc, serde_json::to_string(&hashes).unwrap()],
        )
        .unwrap();
        let now_ms = 1234567890i64 * 1000;
        let code = totp_at(b"12345678901234567890", 1234567890);
        assert!(verify_and_consume(&conn, &master, "jwt", 42, &code, now_ms).unwrap());
        // Replay of the same code inside its window is rejected.
        assert!(!verify_and_consume(&conn, &master, "jwt", 42, &code, now_ms).unwrap());
        // Wrong code rejected.
        assert!(!verify_and_consume(&conn, &master, "jwt", 42, "000000", now_ms).unwrap());
        // Recovery code works once (case/format-insensitive), then gone.
        assert!(verify_and_consume(&conn, &master, "jwt", 42, "abcde23456", now_ms).unwrap());
        assert!(!verify_and_consume(&conn, &master, "jwt", 42, "ABCDE-23456", now_ms).unwrap());
        // Disabled / unknown user never verifies.
        assert!(!verify_and_consume(&conn, &master, "jwt", 99, &code, now_ms).unwrap());
    }
}
