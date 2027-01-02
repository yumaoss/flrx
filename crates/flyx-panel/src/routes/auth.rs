use crate::db::{get_config_value, record_audit};
use crate::middleware::{
    build_clear_session_cookie, build_session_cookie, request_is_secure, AuthUser, SessionToken,
};
use crate::kernel::render::{
    reconcile_subscription_access, sync_all_kernels,
};
use crate::nft_sync::{enforce_user_forward_quota, sync_node_nft_forwards};
use crate::routes::helpers::{
    compute_flow_limit_bytes, err_code, err_msg, extract_client_ip, i64_field, i64_vec_field, ok,
    ok_empty, str_field, traffic_range_since_sec, ApiResult,
};
use crate::state::AppState;
use crate::subscription_crypto::CredentialKind;
use axum::{
    extract::{ConnectInfo, Extension, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use tracing::{info, warn};
use flyx_common::crypto::{generate_token_at, hash_password, verify_password, JWT_EXPIRE_DAYS};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

const DUMMY_BCRYPT_HASH: &str = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";
const USERNAME_MAX_LEN: usize = 128;
const PASSWORD_MIN_LEN: usize = 8;
const PASSWORD_MAX_LEN: usize = 128;

fn audit_event(
    state: &AppState,
    actor_id: i64,
    actor_name: &str,
    action: &str,
    ip: &str,
    detail: &str,
) {
    if let Ok(conn) = state.db.get() {
        record_audit(&conn, actor_id, actor_name, action, ip, detail);
    }
}

/// Common weak passwords (lowercase). Checked exactly and after stripping
/// a trailing digit/punctuation suffix (`password123` -> `password`), so
/// substring-containing passphrases like `alice_password` are unaffected.
const WEAK_PASSWORDS: &[&str] = &[
    "password", "passw0rd", "passwd", "123456", "12345678", "123456789", "1234567890",
    "111111", "000000", "654321", "123123", "112233", "121212", "123321", "666666",
    "888888", "qwerty", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx", "qazwsx",
    "abc123", "abcd1234", "a123456", "aa123456", "iloveyou", "admin", "administrator",
    "root", "letmein", "welcome", "monkey", "dragon", "football", "baseball", "sunshine",
    "master", "shadow", "superman", "batman", "login", "princess", "solo", "starwars",
    "whatever", "freedom", "trustno1", "hello", "world", "computer", "internet",
    "server", "ubuntu", "debian", "centos", "linux", "windows", "oracle", "cisco",
    "changeme", "default", "secret", "test", "guest", "user", "demo", "flyx", "panel",
    "woaini", "5201314", "1314520", "123456a", "a123456789", "qq123456", "wo123456",
];

fn is_weak_password(pwd: &str, username: Option<&str>) -> bool {
    let lower = pwd.to_ascii_lowercase();
    if let Some(name) = username {
        let name = name.trim().to_ascii_lowercase();
        if !name.is_empty() && lower == name {
            return true;
        }
    }
    // Exact match, or match after stripping trailing digits/punctuation.
    let stripped = lower.trim_end_matches(|c: char| c.is_ascii_digit() || c.is_ascii_punctuation());
    if WEAK_PASSWORDS.contains(&lower.as_str())
        || (!stripped.is_empty() && stripped != lower && WEAK_PASSWORDS.contains(&stripped))
    {
        return true;
    }
    let chars: Vec<char> = pwd.chars().collect();
    // All digits / short all-letter passwords are trivially enumerable.
    if chars.iter().all(|c| c.is_ascii_digit()) && chars.len() < 16 {
        return true;
    }
    if chars.iter().all(|c| c.is_ascii_alphabetic()) && chars.len() < 10 {
        return true;
    }
    // Single repeated character.
    if chars.iter().all(|c| *c == chars[0]) {
        return true;
    }
    // Straight ascending/descending sequence (12345678, abcdefgh, ...).
    let seq = |step: i32| {
        chars
            .windows(2)
            .all(|w| (w[1] as i32) - (w[0] as i32) == step)
    };
    if chars.len() >= 6 && (seq(1) || seq(-1)) {
        return true;
    }
    false
}

/// Only applied when a password is created/changed; existing passwords are
/// never re-checked at login, so tightening this cannot lock anyone out.
fn password_policy_error(pwd: &str, username: Option<&str>) -> Option<&'static str> {
    if pwd.chars().count() < PASSWORD_MIN_LEN {
        Some("密码长度至少 8 位")
    } else if pwd.chars().count() > PASSWORD_MAX_LEN {
        Some("密码长度不能超过 128 位")
    } else if is_weak_password(pwd, username) {
        Some("密码过于简单（常见弱口令/与用户名相同/纯数字或过短纯字母），请更换")
    } else {
        None
    }
}

// ---- M26: progressive login lockout (persisted in login_lockout) ----
//
// Keyed by account+IP (SHA-256 of the pair, so the table does not
// enumerate usernames) so an attacker cannot lock a victim out from
// elsewhere, and a distributed guesser still hits the per-account
// 60s window in state.rs. Persisted: restarting the panel no longer
// resets the lock. After LOCKOUT_THRESHOLD consecutive failures the
// pair is locked for 60s, doubling per further failure up to 1h; a
// successful login clears the entry. Failures older than the decay
// window (and not currently locked) reset the counter.
const LOCKOUT_THRESHOLD: u32 = 5;
const LOCKOUT_BASE_SECS: i64 = 60;
const LOCKOUT_MAX_SECS: i64 = 3600;
const LOCKOUT_DECAY_MS: i64 = 3600_000;
const LOCKOUT_MAX_ENTRIES: i64 = 8192;

fn lockout_key_hash(username: &str, ip: &str) -> String {
    flyx_common::crypto::sha256_hex(format!("{username}\u{0}{ip}").as_bytes())
}

/// Lock duration after `failures` consecutive failures (0 = not locked).
fn lockout_duration_secs(failures: u32) -> i64 {
    if failures < LOCKOUT_THRESHOLD {
        return 0;
    }
    let doublings = (failures - LOCKOUT_THRESHOLD).min(16);
    (LOCKOUT_BASE_SECS << doublings).min(LOCKOUT_MAX_SECS)
}

/// Remaining lock time in seconds for this account+IP, if locked.
pub(crate) fn login_locked_remaining_secs(
    conn: &rusqlite::Connection,
    username: &str,
    ip: &str,
    now_ms: i64,
) -> Option<i64> {
    let locked_until: i64 = conn
        .query_row(
            "SELECT locked_until_ms FROM login_lockout WHERE key_hash = ?1",
            params![lockout_key_hash(username, ip)],
            |r| r.get(0),
        )
        .ok()?;
    if locked_until > now_ms {
        Some((locked_until - now_ms + 999) / 1000)
    } else {
        None
    }
}

pub(crate) fn record_login_failure(conn: &rusqlite::Connection, username: &str, ip: &str, now_ms: i64) {
    // Bound the table: drop decayed, unlocked rows; if still full of
    // active rows, evict the stalest unlocked one.
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM login_lockout", [], |r| r.get(0))
        .unwrap_or(0);
    if count >= LOCKOUT_MAX_ENTRIES {
        let _ = conn.execute(
            "DELETE FROM login_lockout WHERE locked_until_ms <= ?1 AND last_failure_ms < ?2",
            params![now_ms, now_ms - LOCKOUT_DECAY_MS],
        );
        let _ = conn.execute(
            "DELETE FROM login_lockout WHERE key_hash = (
                 SELECT key_hash FROM login_lockout
                 WHERE locked_until_ms <= ?1 ORDER BY last_failure_ms ASC LIMIT 1)
             AND (SELECT COUNT(*) FROM login_lockout) >= ?2",
            params![now_ms, LOCKOUT_MAX_ENTRIES],
        );
    }
    let key = lockout_key_hash(username, ip);
    let existing: Option<(i64, i64, i64)> = conn
        .query_row(
            "SELECT failures, locked_until_ms, last_failure_ms FROM login_lockout WHERE key_hash = ?1",
            params![key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    let (mut failures, locked_until, last_failure) = existing.unwrap_or((0, 0, 0));
    if locked_until <= now_ms && now_ms - last_failure > LOCKOUT_DECAY_MS {
        failures = 0;
    }
    failures = failures.saturating_add(1);
    let dur = lockout_duration_secs(failures.max(0) as u32);
    let new_locked_until = if dur > 0 { now_ms + dur * 1000 } else { locked_until };
    let _ = conn.execute(
        "INSERT INTO login_lockout (key_hash, failures, locked_until_ms, last_failure_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key_hash) DO UPDATE SET
            failures = excluded.failures,
            locked_until_ms = excluded.locked_until_ms,
            last_failure_ms = excluded.last_failure_ms",
        params![key, failures, new_locked_until, now_ms],
    );
}

pub(crate) fn clear_login_lockout(conn: &rusqlite::Connection, username: &str, ip: &str) {
    let _ = conn.execute(
        "DELETE FROM login_lockout WHERE key_hash = ?1",
        params![lockout_key_hash(username, ip)],
    );
}

async fn verify_turnstile_token(
    http: &reqwest::Client,
    secret_key: &str,
    token: &str,
    remote_ip: &str,
) -> Result<(), &'static str> {
    if token.trim().is_empty() {
        return Err("请完成人机验证");
    }
    let resp = http
        .post("https://challenges.cloudflare.com/turnstile/v0/siteverify")
        // Login-path external call: tighter than the shared
        // client's 30 s so a hung Turnstile cannot pin logins.
        .timeout(std::time::Duration::from_secs(10))
        .form(&[
            ("secret", secret_key.trim()),
            ("response", token.trim()),
            ("remoteip", remote_ip),
        ])
        .send()
        .await
        .map_err(|_| "人机验证服务请求失败")?;
    if !resp.status().is_success() {
        return Err("人机验证服务异常");
    }
    let body: Value = crate::routes::helpers::read_capped_json(resp, 64 * 1024)
        .await
        .map_err(|_| "人机验证响应无效")?;
    if body.get("success").and_then(|v| v.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err("人机验证未通过，请重试")
    }
}


/// Whether admin password login is blocked by
/// `admin_password_login_disabled`. Config save only allows enabling
/// this when an alternative login exists (see config.rs); this check
/// is defense-in-depth for a
/// value already in the DB (e.g. saved before the guard, or edited by
/// hand). Recovery: restart the panel with `FLYX_ALLOW_PASSWORD_LOGIN=1`
/// in its environment, or set the `admin_password_login_disabled` row
/// in the `vite_config` table back to `false`. There is no
/// `enable-password-login` CLI despite older UI copy.
fn admin_password_login_blocked(disabled_cfg: Option<&str>, env_override: Option<&str>, role_id: i32) -> bool {
    if role_id != 0 {
        return false;
    }
    if matches!(env_override.map(str::trim), Some("1") | Some("true")) {
        return false;
    }
    matches!(disabled_cfg.map(|v| v.trim().to_ascii_lowercase()).as_deref(), Some("true") | Some("1"))
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    let login_started_ms = Utc::now().timestamp_millis();
    let peer_addr = peer.as_ref().map(|Extension(ConnectInfo(a))| *a);
    let client_ip = extract_client_ip(&headers, peer_addr);

    let username = str_field(&req, &["username", "user"]);
    let password = str_field(&req, &["password", "pwd"]);
    if username.is_empty() {
        return err_code(500, "用户名不能为空").into_response();
    }
    if password.is_empty() {
        return err_code(500, "密码不能为空").into_response();
    }
    if username.chars().count() > USERNAME_MAX_LEN || password.chars().count() > PASSWORD_MAX_LEN {
        return err_msg("用户名或密码错误").into_response();
    }
    // Use the exact login name. SQLite's UNIQUE/BINARY collation is
    // case-sensitive, so a lowercased key would let a different account
    // (e.g. ADMIN_USER vs admin_user) clear the target's rate-limit bucket.
    let user_rl_key = format!("user:{}", username);
    let locked_remaining = state
        .db
        .get()
        .ok()
        .and_then(|conn| login_locked_remaining_secs(&conn, &username, &client_ip, login_started_ms));
    if let Some(remaining) = locked_remaining {
        return err_code(
            429,
            format!("登录失败次数过多，账号已临时锁定，请 {remaining} 秒后再试"),
        )
        .into_response();
    }
    if !state
        .try_reserve_login_attempt(&client_ip, &user_rl_key, 10)
        .await
    {
        return err_code(429, "登录失败次数过多，请稍后再试").into_response();
    }

    let captcha_token = str_field(&req, &["captchaId", "captchaToken", "cf-turnstile-response", "token"]);
    let (captcha_cfg, row) = {
        let Ok(conn) = state.db.get() else {
            state.release_login_attempt(&client_ip, &user_rl_key).await;
            return err_code(-2, "数据库错误").into_response();
        };
        let cap_enabled = get_config_value(&conn, "captcha_enabled")
            .map(|v| v == "true")
            .unwrap_or(false);
        let cf_secret = crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "cloudflare_secret_key").unwrap_or_default();
        let user_row: Option<(i64, String, String, i32, i32, i64, i64)> = conn
            .query_row(
                "SELECT id, user, pwd, role_id, status, password_changed_at, token_version FROM \"user\" WHERE user = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()
            .ok()
            .flatten();
        let pwd_login_disabled = get_config_value(&conn, "admin_password_login_disabled");
        ((cap_enabled, cf_secret, pwd_login_disabled), user_row)
    };

    if captcha_cfg.0 {
        if captcha_cfg.1.trim().is_empty() {
            state.release_login_attempt(&client_ip, &user_rl_key).await;
            return err_msg("人机验证未正确配置，请联系管理员").into_response();
        }
        if let Err(msg) = verify_turnstile_token(&state.http, &captcha_cfg.1, &captcha_token, &client_ip).await {
            state.release_login_attempt(&client_ip, &user_rl_key).await;
            audit_event(&state, 0, &username, "login.failed", &client_ip, "captcha");
            return err_msg(msg).into_response();
        }
    }

    let Some((user_id, db_user, stored_pwd, role_id, status, pwd_changed_at, token_version)) = row else {
        let pwd_clone = password.clone();
        let _ = tokio::task::spawn_blocking(move || verify_password(DUMMY_BCRYPT_HASH, &pwd_clone)).await;
        if let Ok(conn) = state.db.get() {
            record_login_failure(&conn, &username, &client_ip, Utc::now().timestamp_millis());
        }
        warn!(username = %username, ip = %client_ip, "login failed: unknown user");
        audit_event(&state, 0, &username, "login.failed", &client_ip, "unknown_user");
        return err_msg("用户名或密码错误").into_response();
    };

    if admin_password_login_blocked(
        captcha_cfg.2.as_deref(),
        std::env::var("FLYX_ALLOW_PASSWORD_LOGIN").ok().as_deref(),
        role_id,
    ) {
        // Match unknown-user timing and keep rate-limit slot consumed so
        // unauthenticated attackers cannot enumerate the admin username.
        let pwd_clone = password.clone();
        let _ = tokio::task::spawn_blocking(move || verify_password(DUMMY_BCRYPT_HASH, &pwd_clone))
            .await;
        warn!(username = %username, ip = %client_ip, "login blocked: admin password login disabled");
        audit_event(&state, user_id, &username, "login.blocked", &client_ip, "password_login_disabled");
        return err_msg("用户名或密码错误").into_response();
    }

    let pwd_for_verify = password.clone();
    let stored_clone = stored_pwd.clone();
    let (valid, needs_upgrade) = match tokio::task::spawn_blocking(move || {
        verify_password(&stored_clone, &pwd_for_verify)
    })
    .await
    {
        Ok(res) => res,
        Err(_) => {
            state.release_login_attempt(&client_ip, &user_rl_key).await;
            return err_code(-2, "密码校验服务异常").into_response();
        }
    };

    if !valid {
        if let Ok(conn) = state.db.get() {
            record_login_failure(&conn, &username, &client_ip, Utc::now().timestamp_millis());
        }
        warn!(username = %username, ip = %client_ip, "login failed: invalid password");
        audit_event(&state, 0, &username, "login.failed", &client_ip, "invalid_password");
        return err_msg("用户名或密码错误").into_response();
    }
    if status != 1 {
        warn!(username = %username, ip = %client_ip, "login blocked: disabled account");
        audit_event(&state, 0, &username, "login.blocked", &client_ip, "disabled_account");
        return err_msg("账号已被禁用").into_response();
    }

    // TOTP 2FA gates password login only (Passkey/GitHub are strong
    // auth and do not stack it). Same-request code: password correct
    // but no code -> requires2fa, no token issued, no failure recorded.
    // A wrong code counts toward the login lockout like a bad password.
    {
        let totp_code = str_field(&req, &["totpCode", "twoFactorCode", "recoveryCode"]);
        // Fail closed (M1): a DB/connection error must never read as
        // "2FA disabled" and let a password-only login through.
        let enabled = match state.db.get() {
            Ok(conn) => match crate::totp::totp_enabled(&conn, user_id) {
                Ok(v) => v,
                Err(e) => {
                    state.release_login_attempt(&client_ip, &user_rl_key).await;
                    return err_code(-2, e).into_response();
                }
            },
            Err(_) => {
                state.release_login_attempt(&client_ip, &user_rl_key).await;
                return err_code(-2, "数据库错误").into_response();
            }
        };
        if enabled {
            if totp_code.trim().is_empty() {
                state.release_login_attempt(&client_ip, &user_rl_key).await;
                return ok(json!({ "requires2fa": true })).into_response();
            }
            let verified = state.db.get().map(|conn| {
                crate::totp::verify_and_consume(
                    &conn,
                    &state.master_key,
                    &state.jwt_secret,
                    user_id,
                    &totp_code,
                    Utc::now().timestamp_millis(),
                )
            });
            match verified {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => {
                    if let Ok(conn) = state.db.get() {
                        record_login_failure(&conn, &username, &client_ip, Utc::now().timestamp_millis());
                    }
                    warn!(username = %username, ip = %client_ip, "login failed: invalid totp code");
                    audit_event(&state, user_id, &username, "login.failed", &client_ip, "invalid_totp");
                    return err_msg("两步验证码不正确").into_response();
                }
                Ok(Err(e)) => {
                    state.release_login_attempt(&client_ip, &user_rl_key).await;
                    return err_code(-2, e).into_response();
                }
                Err(_) => {
                    state.release_login_attempt(&client_ip, &user_rl_key).await;
                    return err_code(-2, "数据库错误").into_response();
                }
            }
        }
    }
    if needs_upgrade {
        let pwd_for_hash = password.clone();
        let new_hash = match tokio::task::spawn_blocking(move || hash_password(&pwd_for_hash)).await
        {
            Ok(Ok(h)) => h,
            _ => {
                state.release_login_attempt(&client_ip, &user_rl_key).await;
                return err_code(-2, "密码哈希服务异常").into_response();
            }
        };
        let Ok(conn) = state.db.get() else {
            state.release_login_attempt(&client_ip, &user_rl_key).await;
            return err_code(-2, "数据库错误").into_response();
        };
        // Conditional upgrade: never overwrite a password that changed while
        // this login was waiting for bcrypt.
        let changed = conn
            .execute(
                "UPDATE \"user\" SET pwd = ?1 WHERE id = ?2 AND pwd = ?3 AND password_changed_at = ?4",
                params![new_hash, user_id, stored_pwd, pwd_changed_at],
            )
            .map_err(|_| ());
        match changed {
            Ok(0) => {
                state.release_login_attempt(&client_ip, &user_rl_key).await;
                return err_msg("登录状态已变化，请重新登录").into_response();
            }
            Ok(_) => {
                warn!(username = %username, ip = %client_ip, "legacy MD5 password upgraded to bcrypt");
            }
            Err(_) => {
                state.release_login_attempt(&client_ip, &user_rl_key).await;
                return err_code(-2, "更新密码哈希失败").into_response();
            }
        }
    }

    // Only clear this account's failures and release this request's IP slot.
    // Clearing the whole IP bucket would let anyone with a valid account reset
    // the IP throttle for password guessing against other accounts.
    state.release_login_attempt(&client_ip, &user_rl_key).await;
    state.clear_login_failures(&user_rl_key).await;
    if let Ok(conn) = state.db.get() {
        clear_login_lockout(&conn, &username, &client_ip);
    }
    let token = match generate_token_at(
        user_id,
        &db_user,
        role_id,
        &state.jwt_secret,
        login_started_ms,
        token_version,
    ) {
        Ok(t) => t,
        Err(e) => {
            return err_code(-2, format!("生成令牌失败: {e}")).into_response();
        }
    };
    info!(user_id, username = %db_user, ip = %client_ip, "login succeeded");
    audit_event(&state, user_id, &db_user, "login.success", &client_ip, "password");
    let require_password_change = pwd_changed_at == 0;
    let secure = request_is_secure(&headers, peer_addr);
    let cookie = build_session_cookie(&token, secure);
    let expires_at_ms = (login_started_ms.div_euclid(1000) + JWT_EXPIRE_DAYS * 86_400) * 1000;
    let mut resp = ok(json!({
        "role_id": role_id,
        "name": db_user,
        "userId": user_id,
        "expiresAt": expires_at_ms,
        "requirePasswordChange": require_password_change
    }))
    .into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, value);
    }
    resp
}

pub async fn logout(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> Response {
    let now = Utc::now().timestamp_millis();
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE \"user\" SET token_version = token_version + 1, updated_time = ?1 WHERE id = ?2",
            params![now, auth.user_id],
        );
        record_audit(&conn, auth.user_id, &auth.username, "logout", "", "");
    }
    let secure = request_is_secure(
        &headers,
        peer.map(|Extension(ConnectInfo(a))| a),
    );
    let mut resp = ok_empty().into_response();
    if let Ok(value) = HeaderValue::from_str(&build_clear_session_cookie(secure)) {
        resp.headers_mut().append(header::SET_COOKIE, value);
    }
    resp
}


pub async fn check_captcha(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> ApiResult {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state.check_rate_limit_ns("captcha_check_ip", &client_ip, 60, 60).await {
        return err_code(429, "请求过于频繁，请稍后再试");
    }
    let enabled = state
        .db
        .get()
        .ok()
        .and_then(|c| get_config_value(&c, "captcha_enabled"))
        .map(|v| v == "true")
        .unwrap_or(false);
    ok(json!(if enabled { 1 } else { 0 }))
}

pub async fn ws_ticket(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Extension(session): Extension<SessionToken>,
) -> ApiResult {
    let token = session.0;
    if token.is_empty() {
        return err_code(401, "未登录或token已过期");
    }
    let ticket = state.issue_ws_ticket(auth.user_id, token).await;
    ok(json!({ "ticket": ticket, "expiresIn": 30 }))
}

pub async fn update_password(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let current = str_field(&req, &["currentPassword", "oldPassword"]);
    let new_pwd = str_field(&req, &["newPassword"]);
    let new_username = str_field(&req, &["newUsername"]);

    if current.is_empty() || new_pwd.is_empty() {
        return err_msg("当前密码和新密码不能为空");
    }
    let policy_user = if new_username.is_empty() {
        auth.username.as_str()
    } else {
        new_username.as_str()
    };
    if let Some(msg) = password_policy_error(&new_pwd, Some(policy_user)) {
        return err_msg(msg);
    }
    if !state
        .check_rate_limit_ns("pw_update", &auth.user_id.to_string(), 20, 60)
        .await
    {
        return err_code(429, "操作过于频繁，请稍后再试");
    }

    let stored: Option<String> = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        conn.query_row(
            "SELECT pwd FROM \"user\" WHERE id = ?1",
            params![auth.user_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    };

    let Some(stored) = stored else {
        return err_msg("用户不存在");
    };
    let stored_for_update = stored.clone();
    let (valid, _) = match tokio::task::spawn_blocking(move || verify_password(&stored, &current)).await {
        Ok(res) => res,
        Err(_) => return err_code(-2, "密码校验失败"),
    };
    if !valid {
        return err_msg("当前密码错误");
    }
    let hashed = match tokio::task::spawn_blocking(move || hash_password(&new_pwd)).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return err_code(-2, e.to_string()),
        Err(_) => return err_code(-2, "密码哈希失败"),
    };

    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let updating_username = !new_username.is_empty() && new_username != auth.username;
    if updating_username {
        if new_username.chars().count() > USERNAME_MAX_LEN {
            return err_msg("用户名长度不能超过 128 位");
        }
        let taken: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM \"user\" WHERE user = ?1 COLLATE NOCASE AND id != ?2",
                params![new_username, auth.user_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if taken > 0 {
            return err_msg("用户名已存在");
        }
    }
    // Conditional on the old hash so a concurrent password change cannot be
    // overwritten by a request that verified an older credential.
    let result = if updating_username {
        conn.execute(
            "UPDATE \"user\" SET user = ?1, pwd = ?2, password_changed_at = ?3, token_version = token_version + 1, updated_time = ?3 WHERE id = ?4 AND pwd = ?5",
            params![new_username, hashed, now, auth.user_id, stored_for_update],
        )
    } else {
        conn.execute(
            "UPDATE \"user\" SET pwd = ?1, password_changed_at = ?2, token_version = token_version + 1, updated_time = ?2 WHERE id = ?3 AND pwd = ?4",
            params![hashed, now, auth.user_id, stored_for_update],
        )
    };
    match result {
        Ok(0) => return err_msg("密码已发生变化，请重新登录"),
        Ok(_) => {}
        Err(e) => {
            return err_msg(format!(
                "更新{}失败: {e}",
                if updating_username { "用户名" } else { "密码" }
            ));
        }
    }

    record_audit(&conn, auth.user_id, &auth.username, "password.changed", "", "");
    info!(user_id = auth.user_id, "password changed");
    if auth.role_id == 0 {
        if let Some(parent) = state.cfg.db_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::remove_file(parent.join("initial-admin-password"));
            }
        }
    }

    ok_empty()
}

/// Per-user aggregates for `user_list`, fetched with three whole-table
/// queries (forward counts via GROUP BY; tunnel/subscription id lists
/// grouped in Rust) instead of three queries per user (N+1).
fn user_list_aggregates(
    conn: &rusqlite::Connection,
) -> (
    HashMap<i64, i64>,
    HashMap<i64, Vec<i64>>,
    HashMap<i64, Vec<i64>>,
) {
    let mut forward_counts: HashMap<i64, i64> = HashMap::new();
    if let Ok(mut stmt) =
        conn.prepare("SELECT user_id, COUNT(*) FROM forward GROUP BY user_id")
    {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
        {
            for (uid, count) in rows.flatten() {
                forward_counts.insert(uid, count);
            }
        }
    }
    let mut ids_by_user = |sql: &str| -> HashMap<i64, Vec<i64>> {
        let mut map: HashMap<i64, Vec<i64>> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(rows) =
                stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            {
                for (uid, id) in rows.flatten() {
                    map.entry(uid).or_default().push(id);
                }
            }
        }
        map
    };
    let tunnel_ids = ids_by_user(
        "SELECT user_id, tunnel_id FROM user_tunnel ORDER BY user_id ASC, tunnel_id ASC",
    );
    let subscription_ids =
        ids_by_user("SELECT user_id, id FROM subscription ORDER BY user_id ASC, id ASC");
    (forward_counts, tunnel_ids, subscription_ids)
}

pub async fn user_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();

    let mut stmt = match conn.prepare(
        "SELECT id, user, role_id, status, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, created_time
         FROM \"user\" WHERE role_id != 0 ORDER BY id ASC",
    ) {
        Ok(s) => s,
        Err(e) => return err_code(-2, e.to_string()),
    };

    let rows = match stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i32>(2)?,
            r.get::<_, i32>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, i64>(8)?,
            r.get::<_, i64>(9)?,
            r.get::<_, i64>(10)?,
            r.get::<_, i64>(11)?,
        ))
    }) {
        Ok(r) => r,
        Err(e) => return err_code(-2, e.to_string()),
    };
    // Collect first so the statement borrow ends before the aggregate
    // queries run on the same connection.
    let users: Vec<_> = rows.flatten().collect();
    drop(stmt);
    let (forward_counts, tunnel_ids, subscription_ids) = user_list_aggregates(&conn);

    let mut out = Vec::with_capacity(users.len());
    for (id, user, role_id, status, exp_time, flow, flow_mib, in_flow, out_flow, reset_time, num, created_time) in users {
        let flow_limit_bytes = compute_flow_limit_bytes(flow, flow_mib);
        let over_quota = flow_limit_bytes > 0 && (in_flow.saturating_add(out_flow)) >= flow_limit_bytes;
        let expired = exp_time > 0 && exp_time <= now;

        out.push(json!({
            "id": id,
            "user": user,
            "roleId": role_id,
            "status": status,
            "expTime": exp_time,
            "flow": flow,
            "flowMiB": flow_mib,
            "flowLimitBytes": flow_limit_bytes,
            "inFlow": in_flow,
            "outFlow": out_flow,
            "flowResetTime": reset_time,
            "num": num,
            "forwardCount": forward_counts.get(&id).copied().unwrap_or(0),
            "tunnelIds": tunnel_ids.get(&id).cloned().unwrap_or_default(),
            "subscriptionIds": subscription_ids.get(&id).cloned().unwrap_or_default(),
            "createdTime": created_time,
            "overQuota": over_quota,
            "expired": expired,
        }));
    }
    ok(json!(out))
}

pub async fn user_create(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let username = str_field(&req, &["user", "username"]);
    let pwd = str_field(&req, &["pwd", "password"]);
    if username.is_empty() || pwd.is_empty() {
        return err_msg("用户名和密码不能为空");
    }
    if username.chars().count() > USERNAME_MAX_LEN {
        return err_msg("用户名长度不能超过 128 位");
    }
    if let Some(msg) = password_policy_error(&pwd, Some(&username)) {
        return err_msg(msg);
    }
    let hashed = match tokio::task::spawn_blocking(move || hash_password(&pwd)).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return err_code(-2, e.to_string()),
        Err(_) => return err_code(-2, "密码哈希失败"),
    };
    let status = i64_field(&req, &["status"], 1);
    let exp_time = i64_field(&req, &["expTime"], 0);
    let flow = i64_field(&req, &["flow"], 0);
    let flow_mib = i64_field(&req, &["flowMiB"], 0);
    let flow_reset_time = i64_field(&req, &["flowResetTime"], 0);
    let num = i64_field(&req, &["num"], 0);
    let now = Utc::now().timestamp_millis();

    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(_) => return err_code(-2, "数据库事务开启失败"),
    };
    let taken: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM \"user\" WHERE user = ?1 COLLATE NOCASE",
            params![username],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if taken > 0 {
        return err_msg("用户名已存在（不区分大小写）");
    }
    if let Err(e) = tx.execute(
        "INSERT INTO \"user\" (user, pwd, role_id, exp_time, flow, flow_mib, flow_reset_time, num, created_time, updated_time, status)
         VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9)",
        params![username, hashed, exp_time, flow, flow_mib, flow_reset_time, num, now, status],
    ) {
        return err_msg(format!("创建用户失败: {e}"));
    }
    let user_id = tx.last_insert_rowid();

    for tid in i64_vec_field(&req, "tunnelIds") {
        if let Err(e) = tx.execute(
            "INSERT OR IGNORE INTO user_tunnel (user_id, tunnel_id, num, flow, flow_mib, flow_reset_time, exp_time, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)",
            params![user_id, tid, num, flow, flow_mib, flow_reset_time, exp_time],
        ) {
            return err_code(-2, format!("分配隧道失败: {e}"));
        }
    }
    for sid in i64_vec_field(&req, "subscriptionIds") {
        if let Err(e) = tx.execute(
            "UPDATE subscription SET user_id = ?1, updated_time = ?2 WHERE id = ?3",
            params![user_id, now, sid],
        ) {
            return err_code(-2, format!("分配订阅失败: {e}"));
        }
    }
    if tx.commit().is_err() {
        return err_code(-2, "提交用户创建失败");
    }
    record_audit(
        &conn,
        auth.user_id,
        &auth.username,
        "user.create",
        "",
        &format!("id={user_id}"),
    );

    ok(json!({ "id": user_id }))
}

type UserExistingRow = (String, i32, i32, i64, i64, i64, i64, i64);
type UserPackageRow = (String, i32, i32, i64, i64, i64, i64, i64, i64, i64);

/// Await subscription access delivery after a user mutation
/// (enable/disable/expiry/delete) and report failure honestly,
/// mirroring routes/subscription.rs. The old fire-and-forget
/// spawn returned plain success before (and regardless of)
/// delivery, so a disabled/expired/deleted user's credential
/// could keep working on an unsynced node under a "saved"
/// report. Reconcile rotates single-credential inbounds and
/// leaves `applied_active` pending for retry on failure;
/// offline nodes fail fast in `send_command` and a hung agent
/// is bounded by the per-kernel command timeout.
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

pub async fn user_update(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("用户ID不能为空");
    }
    let username = str_field(&req, &["user", "username"]);
    let pwd = str_field(&req, &["pwd", "password"]);
    if !pwd.is_empty() {
        let policy_user = (!username.is_empty()).then_some(username.as_str());
        if let Some(msg) = password_policy_error(&pwd, policy_user) {
            return err_msg(msg);
        }
    }
    let hashed_pwd = if !pwd.is_empty() {
        match tokio::task::spawn_blocking(move || hash_password(&pwd)).await {
            Ok(Ok(h)) => Some(h),
            Ok(Err(e)) => return err_code(-2, e.to_string()),
            Err(_) => return err_code(-2, "密码哈希失败"),
        }
    } else {
        None
    };

    let mut admin_pwd_changed = false;
    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let existing: Option<UserExistingRow> = tx
            .query_row(
                "SELECT user, role_id, status, exp_time, flow, flow_mib, flow_reset_time, num FROM \"user\" WHERE id = ?1",
                params![id],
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
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let Some((cur_user, role_id, cur_status, cur_exp, cur_flow, cur_flow_mib, cur_reset, cur_num)) =
            existing
        else {
            return err_msg("用户不存在");
        };
        admin_pwd_changed = role_id == 0 && hashed_pwd.is_some();

        let new_user = if !username.is_empty() {
            username
        } else {
            cur_user.clone()
        };
        if new_user != cur_user {
            if new_user.chars().count() > USERNAME_MAX_LEN {
                return err_msg("用户名长度不能超过 128 位");
            }
            let taken: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM \"user\" WHERE user = ?1 COLLATE NOCASE AND id != ?2",
                    params![new_user, id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if taken > 0 {
                return err_msg("用户名已存在（不区分大小写）");
            }
        }
        let new_status = if req.get("status").is_some() {
            i64_field(&req, &["status"], cur_status as i64)
        } else {
            cur_status as i64
        };
        if role_id == 0 && new_status != 1 {
            return err_msg("不能禁用管理员账号");
        }
        let new_exp = if req.get("expTime").is_some() {
            i64_field(&req, &["expTime"], cur_exp)
        } else {
            cur_exp
        };
        let new_flow = if req.get("flow").is_some() {
            i64_field(&req, &["flow"], cur_flow)
        } else {
            cur_flow
        };
        let new_flow_mib = if req.get("flowMiB").is_some() {
            i64_field(&req, &["flowMiB"], cur_flow_mib)
        } else {
            cur_flow_mib
        };
        let new_reset = if req.get("flowResetTime").is_some() {
            i64_field(&req, &["flowResetTime"], cur_reset)
        } else {
            cur_reset
        };
        let new_num = if req.get("num").is_some() {
            i64_field(&req, &["num"], cur_num)
        } else {
            cur_num
        };
        let now = Utc::now().timestamp_millis();

        if let Err(e) = tx.execute(
            "UPDATE \"user\" SET user = ?1, status = ?2, exp_time = ?3, flow = ?4, flow_mib = ?5, flow_reset_time = ?6, num = ?7, updated_time = ?8 WHERE id = ?9",
            params![
                new_user,
                new_status,
                new_exp,
                new_flow,
                new_flow_mib,
                new_reset,
                new_num,
                now,
                id
            ],
        ) {
            return err_msg(format!("更新用户失败: {e}"));
        }

        let mut tokens_bumped = false;
        if let Some(hashed) = hashed_pwd {
            if let Err(e) = tx.execute(
                "UPDATE \"user\" SET pwd = ?1, password_changed_at = ?2, token_version = token_version + 1, updated_time = ?2 WHERE id = ?3",
                params![hashed, now, id],
            ) {
                return err_code(-2, format!("更新密码失败: {e}"));
            }
            tokens_bumped = true;
        } else if new_user != cur_user {
            if let Err(e) = tx.execute(
                "UPDATE \"user\" SET password_changed_at = ?1, token_version = token_version + 1, updated_time = ?1 WHERE id = ?2",
                params![now, id],
            ) {
                return err_code(-2, format!("更新用户状态失败: {e}"));
            }
            tokens_bumped = true;
        }
        if !tokens_bumped && new_status != cur_status as i64 {
            // Disabling or re-enabling an account must revoke tokens issued
            // before the status change, so a re-enabled account does not
            // resurrect old sessions.
            if let Err(e) = tx.execute(
                "UPDATE \"user\" SET password_changed_at = ?1, token_version = token_version + 1, updated_time = ?1 WHERE id = ?2",
                params![now, id],
            ) {
                return err_code(-2, format!("更新用户状态失败: {e}"));
            }
        }

        if req.get("tunnelIds").is_some() {
            let wanted = i64_vec_field(&req, "tunnelIds");
            let wanted_set: HashSet<i64> = wanted.iter().copied().collect();
            let existing_tids: Vec<i64> = tx
                .prepare("SELECT tunnel_id FROM user_tunnel WHERE user_id = ?1")
                .ok()
                .and_then(|mut s| {
                    s.query_map(params![id], |r| r.get(0))
                        .ok()
                        .map(|it| it.flatten().collect())
                })
                .unwrap_or_default();
            for old_tid in existing_tids {
                if !wanted_set.contains(&old_tid) {
                    let _ = tx.execute(
                        "DELETE FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2",
                        params![id, old_tid],
                    );
                }
            }
            for tid in wanted {
                if let Err(e) = tx.execute(
                    "INSERT INTO user_tunnel (user_id, tunnel_id, num, flow, flow_mib, flow_reset_time, exp_time, status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)
                     ON CONFLICT(user_id, tunnel_id) DO UPDATE SET
                        num = excluded.num,
                        flow = excluded.flow,
                        flow_mib = excluded.flow_mib,
                        flow_reset_time = excluded.flow_reset_time,
                        exp_time = excluded.exp_time",
                    params![id, tid, new_num, new_flow, new_flow_mib, new_reset, new_exp],
                ) {
                    return err_code(-2, format!("更新隧道配额失败: {e}"));
                }
            }
        }

        if req.get("subscriptionIds").is_some() {
            let wanted = i64_vec_field(&req, "subscriptionIds");
            let _ = tx.execute("UPDATE subscription SET user_id = 0 WHERE user_id = ?1", params![id]);
            for sid in wanted {
                let _ = tx.execute(
                    "UPDATE subscription SET user_id = ?1, updated_time = ?2 WHERE id = ?3",
                    params![id, now, sid],
                );
            }
        }

        // Disabling/expiring a user stops their subscriptions too;
        // re-enabling the user does not silently re-enable them.
        if role_id != 0 && (new_status != 1 || (new_exp > 0 && new_exp <= now)) {
            let _ = tx.execute(
                "UPDATE subscription SET enabled = 0, updated_time = ?1 WHERE user_id = ?2 AND enabled != 0",
                params![now, id],
            );
        }

        if tx.commit().is_err() {
            return err_code(-2, "提交用户更新失败");
        }
    }
    if admin_pwd_changed {
        if let Some(parent) = state.cfg.db_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::remove_file(parent.join("initial-admin-password"));
            }
        }
    }
    enforce_user_forward_quota(&state, id).await;
    let unblock_errs = crate::nft_sync::unblock_open_forwards_for_user(&state, id).await;
    let mut sync_error = access_sync_error(&state).await;
    if !unblock_errs.is_empty() {
        let joined = format!("转发端口解封/入队失败: {}", unblock_errs.join("; "));
        sync_error = Some(match sync_error {
            Some(prev) => format!("{prev}; {joined}"),
            None => joined,
        });
    }
    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "user.update",
            "",
            &format!("id={id}"),
        );
    }
    ok_with_sync_error(json!({ "id": id }), sync_error)
}

pub async fn user_delete(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("用户ID不能为空");
    }
    let affected_nodes: Vec<i64> = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let role_id: Option<i32> = tx
            .query_row("SELECT role_id FROM \"user\" WHERE id = ?1", params![id], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        if role_id == Some(0) {
            return err_msg("不能删除管理员账号");
        }
        let nids: Vec<i64> = tx
            .prepare(
                "SELECT DISTINCT fp.node_id FROM forward_port fp JOIN forward f ON f.id = fp.forward_id WHERE f.user_id = ?1",
            )
            .ok()
            .and_then(|mut s| {
                s.query_map(params![id], |r| r.get(0))
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let _ = tx.execute(
            "DELETE FROM node_inbound_relay WHERE forward_id IN (SELECT id FROM forward WHERE user_id = ?1)",
            params![id],
        );
        let _ = tx.execute(
            "DELETE FROM forward_port WHERE forward_id IN (SELECT id FROM forward WHERE user_id = ?1)",
            params![id],
        );
        let _ = tx.execute(
            "DELETE FROM nft_rule_binding WHERE forward_id IN (SELECT id FROM forward WHERE user_id = ?1)",
            params![id],
        );
        let _ = tx.execute(
            "DELETE FROM forward_unblock_pending WHERE forward_id IN (SELECT id FROM forward WHERE user_id = ?1)",
            params![id],
        );
        let _ = tx.execute(
            "DELETE FROM nft_counter_state WHERE forward_id IN (SELECT id FROM forward WHERE user_id = ?1)",
            params![id],
        );
        let _ = tx.execute("DELETE FROM statistics_flow WHERE user_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM user_group_user WHERE user_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM user_totp WHERE user_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM user_passkey WHERE user_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM user_github WHERE user_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM forward WHERE user_id = ?1", params![id]);
        let _ = tx.execute("DELETE FROM user_tunnel WHERE user_id = ?1", params![id]);
        let _ = tx.execute("UPDATE subscription SET enabled = 0, user_id = 0, updated_time = ?2 WHERE user_id = ?1",
            params![id, Utc::now().timestamp_millis()],
        );
        let _ = tx.execute("DELETE FROM \"user\" WHERE id = ?1", params![id]);
        if tx.commit().is_err() {
            return err_code(-2, "提交用户删除失败");
        }
        nids
    };
    for nid in affected_nodes {
        if state.ws.is_node_online(nid).await {
            let _ = sync_node_nft_forwards(&state, nid).await;
        }
    }
    let sync_error = access_sync_error(&state).await;
    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            auth.user_id,
            &auth.username,
            "user.delete",
            "",
            &format!("id={id}"),
        );
    }
    ok_with_sync_error(json!({ "id": id, "removed": true }), sync_error)
}

/// Reset flow counters atomically. `typ == 2` resets one
/// user_tunnel row; otherwise the user row and all its
/// user_tunnel rows reset together. The old code ignored every
/// write result (`let _ =`): a missing id reported success, and
/// a failure between the user and tunnel updates half-reset
/// (user quota cleared, tunnel quotas still exhausted, or the
/// reverse) under a success report. Returns (user_id,
/// scoped tunnel_id) for the unblock pass.
fn reset_user_flow_tx(
    conn: &mut rusqlite::Connection,
    id: i64,
    typ: i64,
    now: i64,
) -> Result<(i64, Option<i64>), String> {
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("数据库错误: {e}"))?;
    let scope = if typ == 2 {
        let updated = tx
            .execute(
                "UPDATE user_tunnel SET in_flow = 0, out_flow = 0, flow_reset_at = ?1 WHERE id = ?2",
                params![now, id],
            )
            .map_err(|e| format!("数据库错误: {e}"))?;
        if updated != 1 {
            return Err("用户隧道不存在，未重置".to_string());
        }
        tx.query_row(
            "SELECT user_id, tunnel_id FROM user_tunnel WHERE id = ?1",
            params![id],
            |r| Ok((r.get::<_, i64>(0)?, Some(r.get::<_, i64>(1)?))),
        )
        .map_err(|e| format!("数据库错误: {e}"))?
    } else {
        let updated = tx
            .execute(
                "UPDATE \"user\" SET in_flow = 0, out_flow = 0, flow_reset_at = ?1, updated_time = ?1 WHERE id = ?2",
                params![now, id],
            )
            .map_err(|e| format!("数据库错误: {e}"))?;
        if updated != 1 {
            return Err("用户不存在，未重置".to_string());
        }
        tx.execute(
            "UPDATE user_tunnel SET in_flow = 0, out_flow = 0, flow_reset_at = ?1 WHERE user_id = ?2",
            params![now, id],
        )
        .map_err(|e| format!("数据库错误: {e}"))?;
        (id, None)
    };
    tx.commit().map_err(|e| format!("数据库错误: {e}"))?;
    Ok(scope)
}

pub async fn user_reset_flow(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let typ = i64_field(&req, &["type"], 1);
    if id <= 0 {
        return err_msg("ID 不能为空");
    }
    let to_unblock: Vec<(i64, i64, u16)> = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let now = Utc::now().timestamp_millis();
        let (uid, scope_tid): (i64, Option<i64>) =
            match reset_user_flow_tx(&mut conn, id, typ, now) {
                Ok(scope) => scope,
                Err(e) => return err_code(-2, format!("重置流量失败：{e}")),
            };
        let collect = || -> Result<Vec<(i64, i64, u16)>, String> {
            if uid <= 0 {
                return Ok(Vec::new());
            }
            let user_row: Option<(i32, i32, i64, i64, i64, i64, i64)> = conn
                .query_row(
                    "SELECT role_id, status, flow, flow_mib, in_flow, out_flow, exp_time FROM \"user\" WHERE id = ?1",
                    params![uid],
                    |r| {
                        Ok((
                            r.get::<_, i32>(0)?,
                            r.get::<_, i32>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| format!("读取用户信息失败: {e}"))?;
            let (user_ok, is_admin) = match user_row {
                Some((role, status, fg, fm, inf, outf, exp)) => {
                    if role == 0 {
                        (true, true)
                    } else {
                        let lim = compute_flow_limit_bytes(fg, fm);
                        (
                            status == 1
                                && (exp == 0 || exp > now)
                                && (lim == 0 || inf.saturating_add(outf) < lim),
                            false,
                        )
                    }
                }
                None => (false, false),
            };
            if !user_ok {
                return Ok(Vec::new());
            }
            let mut ports: Vec<(i64, i64, u16)> = Vec::new();
            let mut quota_paused: HashMap<i64, Vec<(i64, u16)>> = HashMap::new();
            {
                let mut s = conn
                    .prepare(
                        "SELECT f.id, fp.node_id, fp.port,
                                COALESCE(ut.status, 1), COALESCE(ut.flow, 0), COALESCE(ut.flow_mib, 0),
                                COALESCE(ut.in_flow, 0), COALESCE(ut.out_flow, 0), COALESCE(ut.exp_time, 0),
                                (ut.id IS NOT NULL), f.status, COALESCE(f.paused_reason, '')
                         FROM forward f
                         JOIN forward_port fp ON fp.forward_id = f.id
                         JOIN tunnel t ON t.id = f.tunnel_id
                         LEFT JOIN user_tunnel ut ON ut.user_id = f.user_id AND ut.tunnel_id = f.tunnel_id
                         WHERE f.user_id = ?1 AND t.status = 1 AND (?2 IS NULL OR f.tunnel_id = ?2)",
                    )
                    .map_err(|e| format!("查询转发失败: {e}"))?;
                let rows = s
                    .query_map(params![uid, scope_tid], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i32>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, i32>(9)?,
                            r.get::<_, i32>(10)?,
                            r.get::<_, String>(11)?,
                        ))
                    })
                    .map_err(|e| format!("查询转发失败: {e}"))?;
                for row in rows {
                    let (
                        fid,
                        n,
                        p,
                        ut_st,
                        ut_fg,
                        ut_fm,
                        ut_in,
                        ut_out,
                        ut_exp,
                        ut_exists,
                        f_status,
                        f_reason,
                    ) = row.map_err(|e| format!("读取转发行失败: {e}"))?;
                    let ut_lim = compute_flow_limit_bytes(ut_fg, ut_fm);
                    // Admins bypass tunnel grants everywhere else (plan /
                    // enforce), so a stale disabled user_tunnel row must not
                    // block their reset either. A missing row for a normal
                    // user is a revoked grant, not "no restriction".
                    let ut_ok = is_admin
                        || (ut_exists != 0
                            && ut_st == 1
                            && (ut_exp == 0 || ut_exp > now)
                            && (ut_lim == 0 || ut_in.saturating_add(ut_out) < ut_lim));
                    if !ut_ok || p <= 0 || p > 65535 {
                        continue;
                    }
                    if f_status == 1 {
                        // Active forward: clear any stale quota block, but
                        // re-verify status right before/after unblocking so
                        // a concurrent manual pause wins.
                        ports.push((fid, n, p as u16));
                    } else if f_reason == crate::db::FORWARD_PAUSE_QUOTA {
                        // Only quota-suspended forwards are restored;
                        // manual pauses (and legacy empty reasons)
                        // stay paused and blocked.
                        quota_paused.entry(fid).or_default().push((n, p as u16));
                    }
                }
            }
            for (fid, f_ports) in quota_paused {
                // The flow reset already committed; a failed status
                // restore must at least be visible, not swallowed.
                match conn.execute(
                    "UPDATE forward SET status = 1, paused_reason = '', updated_time = ?1 WHERE id = ?2 AND status = 0 AND paused_reason = ?3",
                    params![now, fid, crate::db::FORWARD_PAUSE_QUOTA],
                ) {
                    Ok(1) => ports.extend(f_ports.into_iter().map(|(n, p)| (fid, n, p))),
                    Ok(_) => {}
                    Err(e) => warn!(forward_id = fid, error = %e, "flow reset: forward status restore failed"),
                }
            }
            Ok(ports)
        };
        match collect() {
            Ok(ports) => ports,
            Err(e) => return err_code(-2, format!("流量已重置，但查询待恢复转发失败：{e}")),
        }
    };
    let mut nodes_to_sync = std::collections::HashSet::new();
    let mut unblock_errs = Vec::new();
    for (fid, nid, port) in to_unblock {
        nodes_to_sync.insert(nid);
        if let Err(e) =
            crate::nft_sync::unblock_forward_port_or_queue(&state, fid, nid, port).await
        {
            warn!(forward_id = fid, node_id = nid, port, error = %e, "flow reset: forward port unblock failed");
            unblock_errs.push(format!("转发#{fid}/节点#{nid}: {e}"));
        }
    }
    for nid in nodes_to_sync {
        if state.ws.is_node_online(nid).await {
            if let Err(e) = crate::nft_sync::sync_node_nft_forwards(&state, nid).await {
                warn!(node_id = nid, error = %e, "flow reset: nft forward resync failed");
            }
        }
    }
    if !unblock_errs.is_empty() {
        return err_code(
            -2,
            format!(
                "流量已重置，但转发端口解封/入队失败：{}",
                unblock_errs.join("; ")
            ),
        );
    }
    ok_empty()
}

pub async fn user_package(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let row: Option<UserPackageRow> = conn
        .query_row(
            "SELECT user, role_id, status, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num FROM \"user\" WHERE id = ?1",
            params![auth.user_id],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?,
                    r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?,
                ))
            },
        )
        .optional()
        .ok()
        .flatten();

    let Some((name, role_id, status, exp_time, flow, flow_mib, in_flow, out_flow, reset_time, num)) = row else {
        return err_msg("用户不存在");
    };
    let forward_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM forward WHERE user_id = ?1",
            params![auth.user_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let flow_limit_bytes = compute_flow_limit_bytes(flow, flow_mib);
    let over_quota = flow_limit_bytes > 0 && (in_flow.saturating_add(out_flow)) >= flow_limit_bytes;
    let expired = exp_time > 0 && exp_time <= now;

    let Ok(mut stmt) = conn
        .prepare(
            "SELECT ut.id, ut.tunnel_id, t.name, ut.speed_id, ut.num, ut.flow, ut.flow_mib, ut.in_flow, ut.out_flow, ut.flow_reset_time, ut.exp_time, ut.status
             FROM user_tunnel ut JOIN tunnel t ON t.id = ut.tunnel_id
             WHERE ut.user_id = ?1",
        )
    else {
        return err_code(-2, "数据库错误");
    };
    let tunnels: Vec<Value> = stmt
        .query_map(params![auth.user_id], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "tunnelId": r.get::<_, i64>(1)?,
                "tunnelName": r.get::<_, String>(2)?,
                "name": r.get::<_, String>(2)?,
                "speedId": r.get::<_, Option<i64>>(3)?,
                "num": r.get::<_, i64>(4)?,
                "flow": r.get::<_, i64>(5)?,
                "flowMiB": r.get::<_, i64>(6)?,
                "inFlow": r.get::<_, i64>(7)?,
                "outFlow": r.get::<_, i64>(8)?,
                "flowResetTime": r.get::<_, i64>(9)?,
                "expTime": r.get::<_, i64>(10)?,
                "status": r.get::<_, i32>(11)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();

    ok(json!({
        "userInfo": {
            "id": auth.user_id,
            "name": name,
            "roleId": role_id,
            "status": status,
            "expTime": exp_time,
            "flow": flow,
            "flowMiB": flow_mib,
            "flowLimitBytes": flow_limit_bytes,
            "inFlow": in_flow,
            "outFlow": out_flow,
            "flowResetTime": reset_time,
            "num": num,
            "forwardCount": forward_count,
            "overQuota": over_quota,
            "expired": expired,
        },
        "tunnels": tunnels
    }))
}

fn load_user_subscription_item(conn: &rusqlite::Connection, sub_id: i64, user_id: i64) -> Option<Value> {
    conn.query_row(
        "SELECT id, name, token, expire_time, enabled, upload_bytes, download_bytes, traffic_limit, reset_day, traffic_since, ip_suspended_until,
                source_all, inbound_ids, source_ids, group_ids, options
         FROM subscription WHERE id = ?1 AND user_id = ?2",
        params![sub_id, user_id],
        |r| user_sub_row_to_json(conn, r),
    )
    .optional()
    .ok()
    .flatten()
}

fn user_sub_row_to_json(conn: &rusqlite::Connection, r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let raw_token: String = r.get(2)?;
    let token = crate::subscription_crypto::decrypt_for_display(CredentialKind::Token, &raw_token);
    let expire_time: i64 = r.get(3)?;
    let enabled = r.get::<_, i32>(4)? == 1;
    let upload_bytes: i64 = r.get(5)?;
    let download_bytes: i64 = r.get(6)?;
    let traffic_limit: i64 = r.get(7)?;
    let ip_susp_until: i64 = r.get(10)?;
    let source_all = r.get::<_, i32>(11)? != 0;
    let inbound_ids: String = r.get(12)?;
    let source_ids: String = r.get(13)?;
    let group_ids: String = r.get(14)?;
    let options: String = r.get(15)?;
    let node_count = crate::kernel::subscription::collect_subscription_nodes(
        conn,
        &group_ids,
        source_all,
        &inbound_ids,
        &source_ids,
        &options,
    )
    .len();
    let now = Utc::now().timestamp_millis();
    let status = if !enabled {
        "disabled"
    } else if expire_time > 0 && expire_time <= now {
        "expired"
    } else if traffic_limit > 0 && upload_bytes.saturating_add(download_bytes) >= traffic_limit {
        "over_quota"
    } else if ip_susp_until > now {
        "ip_suspended"
    } else {
        "ok"
    };
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "name": r.get::<_, String>(1)?,
        "token": token,
        "path": format!("/api/v1/open_api/sub/{token}"),
        "status": status,
        "ipSuspendedUntil": ip_susp_until,
        "expireTime": expire_time,
        "nodeCount": node_count,
        "uploadBytes": upload_bytes,
        "downloadBytes": download_bytes,
        "trafficLimit": traffic_limit,
        "resetDay": r.get::<_, i32>(8)?,
        "nextResetTime": 0,
        "trafficSince": r.get::<_, i64>(9)?,
        "rules": false,
    }))
}

pub async fn user_subscriptions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare(
            "SELECT id, name, token, expire_time, enabled, upload_bytes, download_bytes, traffic_limit, reset_day, traffic_since, ip_suspended_until,
                    source_all, inbound_ids, source_ids, group_ids, options
             FROM subscription WHERE user_id = ?1 ORDER BY inx ASC, id ASC",
        )
    else {
        return err_code(-2, "数据库错误");
    };
    let list: Vec<Value> = stmt
        .query_map(params![auth.user_id], |r| user_sub_row_to_json(&conn, r))
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    ok(json!(list))
}

pub async fn user_subscription_reset(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    // Mirror the admin reset, atomically: ownership check,
    // shared single-credential rotation, and token/uuid/
    // password rotation in one transaction. Token-only rotation
    // left every previously distributed client configuration
    // working; rotating them in separate autocommitted steps
    // half-reset on any mid-way failure.
    let new_token = Uuid::new_v4().simple().to_string();
    let now = Utc::now().timestamp_millis();
    if let Err(e) = crate::routes::subscription::reset_subscription_credentials(
        &mut conn,
        state.master_key.as_ref(),
        id,
        Some(auth.user_id),
        &new_token,
        now,
        "订阅不存在或无权限",
    ) {
        return err_code(-2, format!("重置订阅失败：{e}"));
    }
    let item = load_user_subscription_item(&conn, id, auth.user_id)
        .unwrap_or_else(|| json!({ "id": id, "token": new_token }));
    drop(conn);
    let sync_error = access_sync_error(&state).await;
    ok_with_sync_error(item, sync_error)
}

pub async fn user_subscription_traffic(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let range = {
        let r = str_field(&req, &["range"]);
        if r.is_empty() { "day".into() } else { r }
    };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<(i64, i64, i64)> = conn
        .query_row(
            "SELECT upload_bytes, download_bytes, traffic_since FROM subscription WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((up_tot, down_tot, since)) = row else {
        return err_msg("订阅不存在或无权限");
    };
    let since_sec = traffic_range_since_sec(&range);
    let Ok(mut stmt) = conn
        .prepare(
            "SELECT hour, upload_bytes, download_bytes FROM subscription_traffic WHERE subscription_id = ?1 AND hour >= ?2 ORDER BY hour DESC LIMIT 240",
        )
    else {
        return err_code(-2, "数据库错误");
    };
    let mut points: Vec<Value> = stmt
        .query_map(params![id, since_sec], |r| {
            let hour: i64 = r.get(0)?;
            let up: i64 = r.get(1)?;
            let down: i64 = r.get(2)?;
            Ok(json!({ "time": hour.saturating_mul(1000), "up": up, "down": down }))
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

pub async fn resume_user_forwards_if_allowed(state: &AppState, user_id: i64) {
    enforce_user_forward_quota(state, user_id).await;
}

#[cfg(test)]
mod tests {
    use super::{
        admin_password_login_blocked, clear_login_lockout, is_weak_password,
        lockout_duration_secs, login_locked_remaining_secs, password_policy_error,
        record_login_failure, reset_user_flow_tx, user_list_aggregates, LOCKOUT_THRESHOLD,
    };

    #[test]
    fn lockout_backoff_doubles_to_cap() {
        assert_eq!(lockout_duration_secs(0), 0);
        assert_eq!(lockout_duration_secs(LOCKOUT_THRESHOLD - 1), 0);
        assert_eq!(lockout_duration_secs(LOCKOUT_THRESHOLD), 60);
        assert_eq!(lockout_duration_secs(LOCKOUT_THRESHOLD + 1), 120);
        assert_eq!(lockout_duration_secs(LOCKOUT_THRESHOLD + 2), 240);
        assert_eq!(lockout_duration_secs(LOCKOUT_THRESHOLD + 5), 1920);
        assert_eq!(lockout_duration_secs(LOCKOUT_THRESHOLD + 6), 3600);
        assert_eq!(lockout_duration_secs(10_000), 3600);
    }

    #[test]
    fn lockout_records_locks_and_clears() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE login_lockout (
                key_hash TEXT PRIMARY KEY,
                failures INTEGER NOT NULL DEFAULT 0,
                locked_until_ms INTEGER NOT NULL DEFAULT 0,
                last_failure_ms INTEGER NOT NULL DEFAULT 0
            );",
        )
        .unwrap();
        let user = "lockout-test-user";
        let ip = "203.0.113.99";
        clear_login_lockout(&conn, user, ip);
        let now = 1_700_000_000_000i64;
        for _ in 0..LOCKOUT_THRESHOLD - 1 {
            record_login_failure(&conn, user, ip, now);
        }
        assert!(login_locked_remaining_secs(&conn, user, ip, now).is_none());
        record_login_failure(&conn, user, ip, now);
        let remaining = login_locked_remaining_secs(&conn, user, ip, now).unwrap();
        assert!((59..=60).contains(&remaining));
        // Other IP for same account is not locked.
        assert!(login_locked_remaining_secs(&conn, user, "198.51.100.1", now).is_none());
        // Persisted row survives a "restart" (same DB, fresh read) and
        // does not store the username in plaintext.
        let stored_key: String = conn
            .query_row("SELECT key_hash FROM login_lockout", [], |r| r.get(0))
            .unwrap();
        assert!(!stored_key.contains(user));
        // Lock expires; next failure doubles the duration.
        let after = now + 61_000;
        assert!(login_locked_remaining_secs(&conn, user, ip, after).is_none());
        record_login_failure(&conn, user, ip, after);
        let remaining = login_locked_remaining_secs(&conn, user, ip, after).unwrap();
        assert!((119..=120).contains(&remaining));
        // Success clears.
        clear_login_lockout(&conn, user, ip);
        assert!(login_locked_remaining_secs(&conn, user, ip, after).is_none());
    }

    #[test]
    fn admin_password_login_disabled_blocks_admin_only() {
        assert!(admin_password_login_blocked(Some("true"), None, 0));
        assert!(admin_password_login_blocked(Some("1"), None, 0));
        assert!(!admin_password_login_blocked(Some("false"), None, 0));
        assert!(!admin_password_login_blocked(None, None, 0));
        // Ordinary users keep password login.
        assert!(!admin_password_login_blocked(Some("true"), None, 1));
        // Env override is the recovery path.
        assert!(!admin_password_login_blocked(Some("true"), Some("1"), 0));
        assert!(!admin_password_login_blocked(Some("true"), Some("true"), 0));
        assert!(admin_password_login_blocked(Some("true"), Some("0"), 0));
    }

    #[test]
    fn weak_password_rules() {
        // Blacklist, incl. trailing-digit variants.
        assert!(is_weak_password("password", None));
        assert!(is_weak_password("Password123", None));
        assert!(is_weak_password("qwerty123", None));
        assert!(is_weak_password("admin123", None));
        // Equal to username (case-insensitive).
        assert!(is_weak_password("Alice_2026", Some("alice_2026")));
        // Pure digits / short pure letters / repeated / sequence.
        assert!(is_weak_password("12345678", None));
        assert!(is_weak_password("87654321", None));
        assert!(is_weak_password("abcdefgh", None));
        assert!(is_weak_password("aaaaaaaa", None));
        assert!(is_weak_password("1357924680", None));
        // Acceptable passwords, incl. ones merely containing a username
        // or the word "password" as a substring.
        assert!(!is_weak_password("alice_password", Some("alice")));
        assert!(!is_weak_password("new_password_456", None));
        assert!(!is_weak_password("BobPassword!99", Some("bob")));
        assert!(!is_weak_password("correct horse battery", None));
        assert!(!is_weak_password("Tr0ub4dor&3", None));
        // Policy wrapper keeps the 8..=128 length rule.
        assert!(password_policy_error("short", None).is_some());
        assert!(password_policy_error("password123", None).is_some());
        assert!(password_policy_error("a-strong-passphrase-42", None).is_none());
    }

    #[test]
    fn user_list_aggregates_group_by_user() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE forward (id INTEGER PRIMARY KEY, user_id INTEGER);
             CREATE TABLE user_tunnel (user_id INTEGER, tunnel_id INTEGER);
             CREATE TABLE subscription (id INTEGER PRIMARY KEY, user_id INTEGER);
             INSERT INTO forward (user_id) VALUES (1), (1), (2);
             INSERT INTO user_tunnel VALUES (1, 30), (1, 10), (2, 20);
             INSERT INTO subscription (id, user_id) VALUES (7, 1), (5, 1), (9, 3);",
        )
        .unwrap();
        let (counts, tunnels, subs) = user_list_aggregates(&conn);
        assert_eq!(counts.get(&1), Some(&2));
        assert_eq!(counts.get(&2), Some(&1));
        assert_eq!(counts.get(&3), None);
        // Id lists come back sorted, grouped per user.
        assert_eq!(tunnels.get(&1), Some(&vec![10, 30]));
        assert_eq!(tunnels.get(&2), Some(&vec![20]));
        assert_eq!(subs.get(&1), Some(&vec![5, 7]));
        assert_eq!(subs.get(&3), Some(&vec![9]));
        assert!(tunnels.get(&3).is_none());
    }

    #[test]
    fn user_flow_reset_is_atomic_and_reports_missing() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE \"user\" (
                id INTEGER PRIMARY KEY, in_flow INTEGER NOT NULL,
                out_flow INTEGER NOT NULL, flow_reset_at INTEGER NOT NULL DEFAULT 0,
                updated_time INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE user_tunnel (
                id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
                tunnel_id INTEGER NOT NULL, in_flow INTEGER NOT NULL,
                out_flow INTEGER NOT NULL, flow_reset_at INTEGER NOT NULL DEFAULT 0);
             INSERT INTO \"user\" VALUES (1, 10, 20, 0, 0), (2, 30, 40, 0, 0);
             INSERT INTO user_tunnel VALUES
                (1, 1, 100, 1, 2, 0), (2, 1, 101, 3, 4, 0), (3, 2, 100, 5, 6, 0);",
        )
        .unwrap();
        let flows = |conn: &rusqlite::Connection| -> (i64, i64, i64) {
            (
                conn.query_row("SELECT in_flow FROM \"user\" WHERE id = 1", [], |r| r.get(0))
                    .unwrap(),
                conn.query_row("SELECT in_flow FROM user_tunnel WHERE id = 2", [], |r| r.get(0))
                    .unwrap(),
                conn.query_row("SELECT in_flow FROM user_tunnel WHERE id = 3", [], |r| r.get(0))
                    .unwrap(),
            )
        };
        // Missing user / tunnel: explicit error, nothing reset.
        assert!(reset_user_flow_tx(&mut conn, 99, 1, 1000).is_err());
        assert!(reset_user_flow_tx(&mut conn, 99, 2, 1000).is_err());
        assert_eq!(flows(&conn), (10, 3, 5));
        // Whole-user reset clears the user and only its tunnels.
        assert_eq!(reset_user_flow_tx(&mut conn, 1, 1, 1000).unwrap(), (1, None));
        assert_eq!(flows(&conn), (0, 0, 5));
        // Single-tunnel reset reports its scope.
        assert_eq!(
            reset_user_flow_tx(&mut conn, 3, 2, 2000).unwrap(),
            (2, Some(100))
        );
        assert_eq!(flows(&conn), (0, 0, 0));

        // Failure after the user update (tunnel table gone)
        // rolls the user reset back instead of half-resetting.
        let mut broken = rusqlite::Connection::open_in_memory().unwrap();
        broken
            .execute_batch(
                "CREATE TABLE \"user\" (
                    id INTEGER PRIMARY KEY, in_flow INTEGER NOT NULL,
                    out_flow INTEGER NOT NULL, flow_reset_at INTEGER NOT NULL DEFAULT 0,
                    updated_time INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO \"user\" VALUES (1, 10, 20, 0, 0);",
            )
            .unwrap();
        assert!(reset_user_flow_tx(&mut broken, 1, 1, 1000).is_err());
        let in_flow: i64 = broken
            .query_row("SELECT in_flow FROM \"user\" WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(in_flow, 10);
    }
}
