//! Alternative admin login: GitHub OAuth + Passkey (WebAuthn).
//!
//! GitHub: authorization-code flow against github.com; the client secret
//! is stored AES-GCM-encrypted in vite_config (see config.rs) and never
//! returned. Binding is admin-only and password-confirmed; login matches
//! the bound GitHub numeric id. OAuth `state` is server-side, one-time,
//! 10-minute expiry (the frontend also checks it in sessionStorage).
//!
//! Passkey: minimal WebAuthn relying party. Registration requests
//! attestation "none" and verifies clientData + authData + COSE key;
//! login verifies the assertion signature (ES256 / EdDSA) over
//! authData || SHA-256(clientDataJSON), RP id hash, origin, challenge
//! and signature counter. Challenges are server-side, one-time,
//! 5-minute expiry. Requires a secure context (HTTPS, or localhost).
//! When a panel domain is configured (`panel_domain`/`panel_url`/
//! `site_url`/`app_url`, or an explicit `https://domain` in the `ip`
//! panel-address config) the RP ID is pinned to that domain and the
//! request Origin must match it exactly; otherwise the RP is derived
//! from the request Origin with a warning log.

use crate::db::{get_config_value, record_audit};
use crate::master_key::MasterKey;
use crate::middleware::{build_session_cookie, extract_cookie, request_is_secure, AuthUser};
use crate::routes::helpers::{
    err_code, err_msg, extract_client_ip, ok, ok_empty, peer_is_trusted_proxy, str_field,
    ApiResult,
};
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Extension, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use flyx_common::crypto::{generate_token_at, verify_password, JWT_EXPIRE_DAYS};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use tracing::warn;

// ---------- shared helpers ----------

fn truthy(v: Option<&str>) -> bool {
    matches!(v.map(|s| s.trim().to_ascii_lowercase()).as_deref(), Some("true") | Some("1"))
}

fn random_b64url(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim()).ok()
}

fn audit(state: &AppState, actor_id: i64, actor: &str, action: &str, ip: &str, detail: &str) {
    if let Ok(conn) = state.db.get() {
        record_audit(&conn, actor_id, actor, action, ip, detail);
    }
}

/// Failure audits from unauthenticated endpoints are sampled per IP so
/// a flood cannot fill the audit table; successes always audit.
async fn audit_failure_sampled(state: &AppState, actor_id: i64, actor: &str, ip: &str, detail: &str) {
    if state.check_rate_limit_ns("alt_auth_audit", ip, 5, 60).await {
        audit(state, actor_id, actor, "login.failed", ip, detail);
    }
}

/// Per-IP cap for unauthenticated begin/finish endpoints.
async fn alt_auth_rate_ok(state: &AppState, endpoint: &str, ip: &str) -> bool {
    state.check_rate_limit_ns("alt_auth", &format!("{endpoint}:{ip}"), 20, 60).await
}

fn client_ip(headers: &HeaderMap, peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>) -> String {
    extract_client_ip(headers, peer.map(|Extension(ConnectInfo(a))| a))
}

/// Issue the same session payload/cookie as password login.
fn issue_session(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
    user_id: i64,
    username: &str,
    role_id: i32,
    pwd_changed_at: i64,
    token_version: i64,
) -> Response {
    let now = Utc::now().timestamp_millis();
    let token = match generate_token_at(user_id, username, role_id, &state.jwt_secret, now, token_version) {
        Ok(t) => t,
        Err(_) => return err_code(-2, "生成令牌失败").into_response(),
    };
    let expires_at_ms = (now.div_euclid(1000) + JWT_EXPIRE_DAYS * 86_400) * 1000;
    let mut resp = ok(json!({
        "role_id": role_id,
        "name": username,
        "userId": user_id,
        "expiresAt": expires_at_ms,
        "requirePasswordChange": pwd_changed_at == 0,
    }))
    .into_response();
    let cookie = build_session_cookie(&token, request_is_secure(headers, peer));
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, value);
    }
    resp
}

type UserRow = (i64, String, i32, i32, i64, i64); // id,user,role,status,pwd_changed,token_version

fn load_user(conn: &rusqlite::Connection, user_id: i64) -> Option<UserRow> {
    conn.query_row(
        "SELECT id, user, role_id, status, password_changed_at, token_version FROM \"user\" WHERE id = ?1",
        params![user_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
    )
    .optional()
    .ok()
    .flatten()
}

// Password-confirmation failures share a lockout bucket per admin+IP:
// a stolen session must not get unlimited guesses at the current
// password to bind an attacker's GitHub/passkey.
struct ConfirmLock {
    failures: u32,
    locked_until_ms: i64,
    last_ms: i64,
}

fn confirm_locks() -> &'static Mutex<HashMap<String, ConfirmLock>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, ConfirmLock>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

const CONFIRM_MAX_FAILURES: u32 = 5;
const CONFIRM_LOCK_MS: i64 = 10 * 60 * 1000;
const CONFIRM_WINDOW_MS: i64 = 10 * 60 * 1000;

fn confirm_locked(key: &str, now_ms: i64) -> bool {
    confirm_locks()
        .lock()
        .map(|map| map.get(key).is_some_and(|l| l.locked_until_ms > now_ms))
        .unwrap_or(false)
}

fn confirm_record_failure(key: &str, now_ms: i64) {
    if let Ok(mut map) = confirm_locks().lock() {
        if map.len() >= 4096 && !map.contains_key(key) {
            map.retain(|_, l| now_ms - l.last_ms < CONFIRM_WINDOW_MS || l.locked_until_ms > now_ms);
            if map.len() >= 4096 {
                // Hard cap: evict the stalest unlocked entry; if every
                // entry is locked, skip recording rather than grow.
                let stalest = map
                    .iter()
                    .filter(|(_, l)| l.locked_until_ms <= now_ms)
                    .min_by_key(|(_, l)| l.last_ms)
                    .map(|(k, _)| k.clone());
                match stalest {
                    Some(k) => {
                        map.remove(&k);
                    }
                    None => return,
                }
            }
        }
        let entry = map.entry(key.to_string()).or_insert(ConfirmLock { failures: 0, locked_until_ms: 0, last_ms: now_ms });
        if now_ms - entry.last_ms > CONFIRM_WINDOW_MS && entry.locked_until_ms <= now_ms {
            entry.failures = 0;
        }
        entry.failures += 1;
        entry.last_ms = now_ms;
        if entry.failures >= CONFIRM_MAX_FAILURES {
            entry.locked_until_ms = now_ms + CONFIRM_LOCK_MS;
            entry.failures = 0;
        }
    }
}

fn confirm_clear(key: &str) {
    if let Ok(mut map) = confirm_locks().lock() {
        map.remove(key);
    }
}

async fn verify_admin_password(state: &AppState, auth: &AuthUser, password: &str, ip: &str) -> Result<(), Response> {
    if auth.role_id != 0 {
        return Err(err_code(403, "仅管理员可操作").into_response());
    }
    if password.is_empty() {
        return Err(err_msg("请输入当前密码确认").into_response());
    }
    let key = format!("{}:{ip}", auth.user_id);
    let now = Utc::now().timestamp_millis();
    if confirm_locked(&key, now) {
        return Err(err_msg("密码确认失败次数过多，请稍后再试").into_response());
    }
    let stored: Option<String> = {
        let Ok(conn) = state.db.get() else {
            return Err(err_code(-2, "数据库错误").into_response());
        };
        conn.query_row("SELECT pwd FROM \"user\" WHERE id = ?1", params![auth.user_id], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    };
    // bcrypt is CPU-heavy; keep it off the async runtime.
    let password_owned = password.to_string();
    let ok = tokio::task::spawn_blocking(move || match stored {
        Some(hash) => verify_password(&hash, &password_owned).0,
        None => false,
    })
    .await
    .unwrap_or(false);
    if ok {
        confirm_clear(&key);
        Ok(())
    } else {
        confirm_record_failure(&key, now);
        Err(err_msg("当前密码不正确").into_response())
    }
}

/// Decrypt a stored GitHub secret value; None when undecryptable/empty.
/// Current ciphertexts use the master key; legacy `enc:` values use the
/// old JWT-derived key and are migrated at startup. Plaintext rows are
/// migrated to `enc2:` at startup (master_key::migrate_stored_secrets),
/// so a plaintext value seen here was written after startup (hand-edited
/// DB / unconfirmed import) and is refused, never silently accepted:
/// the admin must re-enter the secret in settings, which stores it
/// encrypted.
fn decrypt_github_secret(master: &MasterKey, jwt_secret: &str, raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    match master.decrypt(jwt_secret, "github-oauth", b"github_oauth_secret", raw) {
        Ok(Some(plain)) => Some(plain).filter(|v| !v.trim().is_empty()),
        Ok(None) => {
            warn!("github oauth secret stored as plaintext; refusing it, re-enter the Client Secret in settings so it is stored encrypted");
            None
        }
        Err(e) => {
            warn!("github oauth secret undecryptable: {e}");
            None
        }
    }
}

/// True when an admin could actually get in without a password:
/// GitHub login enabled + client id + a secret that really decrypts +
/// an enabled-admin binding, or an enabled-admin passkey whose stored
/// COSE key parses. Anything weaker must not satisfy the
/// password-login-disable guard.
pub(crate) fn alternative_login_available(master: &MasterKey, jwt_secret: &str, conn: &rusqlite::Connection) -> bool {
    let github_ready = truthy(get_config_value(conn, "github_login_enabled").as_deref())
        && get_config_value(conn, "github_oauth_client_id").is_some_and(|v| !v.trim().is_empty())
        && get_config_value(conn, "github_oauth_secret")
            .is_some_and(|v| decrypt_github_secret(master, jwt_secret, &v).is_some())
        && conn
            .query_row(
                "SELECT COUNT(*) FROM user_github g JOIN \"user\" u ON u.id = g.user_id WHERE u.role_id = 0 AND u.status = 1",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            > 0;
    if github_ready {
        return true;
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT p.public_key FROM user_passkey p JOIN \"user\" u ON u.id = p.user_id WHERE u.role_id = 0 AND u.status = 1",
    ) else {
        return false;
    };
    let keys: Vec<Vec<u8>> = match stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)) {
        Ok(rows) => rows.flatten().collect(),
        Err(_) => return false,
    };
    keys.iter().any(|key| parse_cose_key(key).is_ok())
}

fn password_login_disabled(conn: &rusqlite::Connection) -> bool {
    truthy(get_config_value(conn, "admin_password_login_disabled").as_deref())
}

// ---------- login methods / status ----------

pub async fn login_methods(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> ApiResult {
    if !alt_auth_rate_ok(&state, "login_methods", &client_ip(&headers, peer)).await {
        return err_code(429, "请求过于频繁，请稍后再试");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let admin_pwd_disabled = password_login_disabled(&conn);
    ok(json!({
        // Admin password form hidden when disabled; ordinary users keep
        // password login via userPassword.
        "password": !admin_pwd_disabled,
        "userPassword": true,
        "github": github_configured(&conn) && alternative_github_bound(&conn),
        "passkey": passkey_count(&conn) > 0,
    }))
}

fn passkey_count(conn: &rusqlite::Connection) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM user_passkey p JOIN \"user\" u ON u.id = p.user_id WHERE u.role_id = 0 AND u.status = 1",
        [],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

fn alternative_github_bound(conn: &rusqlite::Connection) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM user_github g JOIN \"user\" u ON u.id = g.user_id WHERE u.role_id = 0 AND u.status = 1",
        [],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
        > 0
}

pub async fn passkey_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> ApiResult {
    if !alt_auth_rate_ok(&state, "passkey_status", &client_ip(&headers, peer)).await {
        return err_code(429, "请求过于频繁，请稍后再试");
    }
    let enabled = state.db.get().map(|c| passkey_count(&c) > 0).unwrap_or(false);
    ok(json!({ "enabled": enabled }))
}

pub async fn github_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> ApiResult {
    if !alt_auth_rate_ok(&state, "github_status", &client_ip(&headers, peer)).await {
        return err_code(429, "请求过于频繁，请稍后再试");
    }
    let enabled = state
        .db
        .get()
        .map(|c| github_configured(&c) && alternative_github_bound(&c))
        .unwrap_or(false);
    ok(json!({ "enabled": enabled }))
}

// ---------- GitHub OAuth ----------

fn github_configured(conn: &rusqlite::Connection) -> bool {
    truthy(get_config_value(conn, "github_login_enabled").as_deref())
        && get_config_value(conn, "github_oauth_client_id").is_some_and(|v| !v.trim().is_empty())
        // A plaintext secret is not "configured": startup migration
        // encrypts legacy rows, and reads refuse plaintext (see
        // decrypt_github_secret), so it must be re-entered in settings.
        && get_config_value(conn, "github_oauth_secret")
            .is_some_and(|v| MasterKey::is_encrypted(v.trim()))
}

fn github_client_id(conn: &rusqlite::Connection) -> String {
    get_config_value(conn, "github_oauth_client_id").unwrap_or_default().trim().to_string()
}

/// Decrypt the stored client secret (config.rs stores `enc2:<b64>`
/// under the master key; legacy `enc:` still reads, plaintext is
/// refused and must be re-entered).
fn github_client_secret(state: &AppState, conn: &rusqlite::Connection) -> Option<String> {
    decrypt_github_secret(&state.master_key, &state.jwt_secret, &get_config_value(conn, "github_oauth_secret")?)
}

pub(crate) fn encrypt_github_secret(master: &MasterKey, plain: &str) -> Option<String> {
    master.encrypt("github-oauth", b"github_oauth_secret", plain).ok()
}

/// True when a pasted/stored value is an encrypted secret this panel
/// can actually decrypt (used to reject foreign-master-key ciphertext
/// instead of silently storing an unusable secret).
pub(crate) fn github_secret_decryptable(master: &MasterKey, jwt_secret: &str, raw: &str) -> bool {
    MasterKey::is_encrypted(raw.trim())
        && decrypt_github_secret(master, jwt_secret, raw).is_some()
}

/// redirect_uri must be exactly this panel's own callback: same host
/// (and port, when the request carries one) as the Host the browser
/// used to reach us, https (http only for localhost), path ending in
/// /github-callback, and — when the browser sent an Origin — the same
/// origin. An arbitrary https host is refused even though GitHub's
/// registered callback would also catch it.
fn valid_redirect_uri(uri: &str, headers: &HeaderMap, trusted_peer: bool) -> bool {
    let Ok(url) = url::Url::parse(uri.trim()) else { return false };
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return false;
    }
    if !url.path().ends_with("/github-callback") || url.path().contains("//") {
        return false;
    }
    let Some(host) = url.host_str() else { return false };
    let local = matches!(host, "localhost" | "127.0.0.1" | "::1");
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return false,
    }
    // Anchor to the host this request arrived on. X-Forwarded-Host
    // is only honoured from a configured trusted proxy (same rule
    // as X-Forwarded-For / the CSRF origin check); a direct client
    // cannot spoof it to anchor the callback to an arbitrary host.
    let forwarded_host = if trusted_peer {
        headers
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    } else {
        None
    };
    let req_host = forwarded_host
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::trim))
        .unwrap_or("");
    if req_host.is_empty() {
        return false;
    }
    let (req_name, req_port) = split_host_port(req_host);
    if !req_name.eq_ignore_ascii_case(host) {
        return false;
    }
    if let Some(port) = req_port {
        if url.port_or_known_default() != Some(port) {
            return false;
        }
    } else if url.port().is_some() && !local {
        // Host carried no port (standard 443/80 behind a proxy); a
        // non-default callback port does not match this panel origin.
        return false;
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let Ok(origin_url) = url::Url::parse(origin.trim()) else { return false };
        if origin_url.scheme() != url.scheme()
            || origin_url.host_str() != url.host_str()
            || origin_url.port_or_known_default() != url.port_or_known_default()
        {
            return false;
        }
    }
    true
}

fn split_host_port(host: &str) -> (&str, Option<u16>) {
    if let Some(rest) = host.strip_prefix('[') {
        // [::1]:8080
        if let Some((name, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse().ok());
            return (name, port);
        }
        return (host, None);
    }
    match host.rsplit_once(':') {
        Some((name, port)) => match port.parse::<u16>() {
            Ok(p) => (name, Some(p)),
            Err(_) => (host, None),
        },
        None => (host, None),
    }
}

const OAUTH_BIND_COOKIE: &str = "flyx_oauth_bind";

fn oauth_bind_cookie(value: &str, secure: bool, max_age: i64) -> String {
    let mut cookie = format!("{OAUTH_BIND_COOKIE}={value}; HttpOnly; Path=/; SameSite=Lax; Max-Age={max_age}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Constant-time equality for the browser-binding token hash.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

struct OAuthState {
    flow: &'static str, // "login" | "bind"
    user_id: i64,
    redirect_uri: String,
    /// SHA-256 of the browser-binding cookie value set at begin;
    /// finish must present the same cookie (same browser).
    bind_hash: Vec<u8>,
    expires_ms: i64,
}

fn oauth_states() -> &'static Mutex<HashMap<String, OAuthState>> {
    static STATES: OnceLock<Mutex<HashMap<String, OAuthState>>> = OnceLock::new();
    STATES.get_or_init(|| Mutex::new(HashMap::new()))
}

const MAX_PENDING_STATES: usize = 4096;

fn begin_github(state: &AppState, headers: &HeaderMap, peer: Option<std::net::SocketAddr>, flow: &'static str, user_id: i64, redirect_uri: &str) -> Response {
    let trusted_peer = peer_is_trusted_proxy(peer);
    if !valid_redirect_uri(redirect_uri, headers, trusted_peer) {
        return err_msg("回调地址无效：必须是面板域名下的 /github-callback 页面（https，本地开发可用 http://localhost）").into_response();
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误").into_response();
    };
    if !github_configured(&conn) {
        return err_msg("GitHub 登录未启用或未配置 Client ID/Secret").into_response();
    }
    let client_id = github_client_id(&conn);
    let oauth_state = random_b64url(32);
    let bind_token = random_b64url(32);
    let now = Utc::now().timestamp_millis();
    match oauth_states().lock() {
        Ok(mut map) => {
            if map.len() >= 512 {
                map.retain(|_, v| v.expires_ms > now);
            }
            if map.len() >= MAX_PENDING_STATES {
                // Evict the oldest pending state instead of refusing new
                // logins; otherwise a distributed attacker can fill the map
                // and lock legitimate admins out of GitHub login.
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                } else {
                    return err_msg("请求过于频繁，请稍后再试").into_response();
                }
            }
            map.insert(
                oauth_state.clone(),
                OAuthState {
                    flow,
                    user_id,
                    redirect_uri: redirect_uri.trim().to_string(),
                    bind_hash: Sha256::digest(bind_token.as_bytes()).to_vec(),
                    expires_ms: now + 10 * 60 * 1000,
                },
            );
        }
        Err(_) => return err_code(-2, "服务繁忙").into_response(),
    }
    let url = format!(
        "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}&state={}&scope={}",
        urlencoding::encode(&client_id),
        urlencoding::encode(redirect_uri.trim()),
        urlencoding::encode(&oauth_state),
        urlencoding::encode("read:user"),
    );
    let mut resp = ok(json!({ "url": url })).into_response();
    let secure = redirect_uri.trim().starts_with("https://") || request_is_secure(headers, peer);
    if let Ok(value) = HeaderValue::from_str(&oauth_bind_cookie(&bind_token, secure, 600)) {
        resp.headers_mut().append(header::SET_COOKIE, value);
    }
    resp
}

pub async fn github_login_begin(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    let peer_addr = peer.as_ref().map(|Extension(ConnectInfo(a))| *a);
    let ip = client_ip(&headers, peer);
    if !alt_auth_rate_ok(&state, "github_login_begin", &ip).await {
        return err_msg("请求过于频繁，请稍后再试").into_response();
    }
    begin_github(&state, &headers, peer_addr, "login", 0, &str_field(&req, &["redirectUri"]))
}

pub async fn github_bind_begin(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    let peer_addr = peer.as_ref().map(|Extension(ConnectInfo(a))| *a);
    let ip = client_ip(&headers, peer);
    if let Err(resp) = verify_admin_password(&state, &auth, &str_field(&req, &["password"]), &ip).await {
        return resp;
    }
    begin_github(&state, &headers, peer_addr, "bind", auth.user_id, &str_field(&req, &["redirectUri"]))
}

/// Verify the begin-time binding cookie and build the clear-cookie
/// header for the finish response.
fn check_oauth_bind_cookie(headers: &HeaderMap, entry: &OAuthState) -> bool {
    match extract_cookie(headers, OAUTH_BIND_COOKIE) {
        Some(token) => ct_eq(&Sha256::digest(token.as_bytes()), &entry.bind_hash),
        None => false,
    }
}

fn clear_oauth_bind_cookie(
    resp: &mut Response,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
) {
    if let Ok(value) = HeaderValue::from_str(&oauth_bind_cookie("", request_is_secure(headers, peer), 0)) {
        resp.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn take_oauth_state(state_value: &str, flow: &str) -> Option<OAuthState> {
    let now = Utc::now().timestamp_millis();
    let mut map = oauth_states().lock().ok()?;
    let entry = map.remove(state_value)?;
    if entry.flow != flow || entry.expires_ms <= now {
        return None;
    }
    Some(entry)
}

/// Exchange code -> GitHub user (id, login). Tokens never logged, and
/// the access token is revoked as soon as we have the identity — we
/// never need it again.
async fn github_user_from_code(state: &AppState, code: &str, redirect_uri: &str) -> Result<(i64, String), String> {
    let (client_id, secret) = {
        let conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
        if !github_configured(&conn) {
            return Err("GitHub 登录未启用或未配置".into());
        }
        let secret = github_client_secret(state, &conn).ok_or(
            "GitHub Client Secret 无效或以明文存储，请在系统设置中重新填写 Client Secret 后再试",
        )?;
        (github_client_id(&conn), secret)
    };
    let resp = state
        .http
        .post("https://github.com/login/oauth/access_token")
        .timeout(std::time::Duration::from_secs(15))
        .header(header::ACCEPT, "application/json")
        .json(&json!({
            "client_id": client_id,
            "client_secret": secret,
            "code": code,
            "redirect_uri": redirect_uri,
        }))
        .send()
        .await
        .map_err(|_| "无法连接 GitHub".to_string())?;
    if !resp.status().is_success() {
        return Err(format!("GitHub 授权失败（HTTP {}）", resp.status().as_u16()));
    }
    let body: Value = crate::routes::helpers::read_capped_json(resp, 256 * 1024)
        .await
        .map_err(|_| "GitHub 响应无效".to_string())?;
    let access_token = body
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|t| !t.is_empty())
        .ok_or("GitHub 授权已失效，请重新操作")?
        .to_string();
    let result = async {
        let resp = state
            .http
            .get("https://api.github.com/user")
            .timeout(std::time::Duration::from_secs(15))
            .header(header::ACCEPT, "application/vnd.github+json")
            .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
            .bearer_auth(&access_token)
            .send()
            .await
            .map_err(|_| "无法连接 GitHub".to_string())?;
        if !resp.status().is_success() {
            return Err(format!("获取 GitHub 账号失败（HTTP {}）", resp.status().as_u16()));
        }
        let user: Value = crate::routes::helpers::read_capped_json(resp, 256 * 1024)
            .await
            .map_err(|_| "GitHub 响应无效".to_string())?;
        let id = user.get("id").and_then(|v| v.as_i64()).ok_or("GitHub 响应缺少账号 id")?;
        let login = user.get("login").and_then(|v| v.as_str()).unwrap_or("").to_string();
        Ok((id, login))
    }
    .await;
    // Best-effort revocation; failure must not block a valid login.
    let _ = state
        .http
        .delete(format!("https://api.github.com/applications/{client_id}/token"))
        // Best-effort revocation must not pin the login: short
        // timeout, failure already ignored below.
        .timeout(std::time::Duration::from_secs(5))
        .header(header::ACCEPT, "application/vnd.github+json")
        .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .basic_auth(&client_id, Some(&secret))
        .json(&json!({ "access_token": access_token }))
        .send()
        .await;
    result
}

pub async fn github_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    let peer_addr = peer.as_ref().map(|Extension(ConnectInfo(a))| *a);
    let ip = client_ip(&headers, peer);
    if !alt_auth_rate_ok(&state, "github_login_finish", &ip).await {
        return err_msg("请求过于频繁，请稍后再试").into_response();
    }
    let code = str_field(&req, &["code"]);
    let state_value = str_field(&req, &["state"]);
    let Some(entry) = take_oauth_state(&state_value, "login") else {
        audit_failure_sampled(&state, 0, "", &ip, "github_state").await;
        return err_msg("GitHub 授权已失效，请重新登录").into_response();
    };
    if !check_oauth_bind_cookie(&headers, &entry) {
        audit_failure_sampled(&state, 0, "", &ip, "github_bind_cookie").await;
        return err_msg("GitHub 授权与当前浏览器不匹配，请重新登录").into_response();
    }
    let (github_id, github_login) = match github_user_from_code(&state, &code, &entry.redirect_uri).await {
        Ok(v) => v,
        Err(e) => {
            audit_failure_sampled(&state, 0, "", &ip, "github_exchange").await;
            return err_msg(e).into_response();
        }
    };
    let user = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误").into_response();
        };
        let bound: Option<i64> = conn
            .query_row("SELECT user_id FROM user_github WHERE github_id = ?1", params![github_id], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        bound.and_then(|uid| load_user(&conn, uid))
    };
    let Some((user_id, username, role_id, status, pwd_changed_at, token_version)) = user else {
        warn!(ip = %ip, "github login rejected: unbound account");
        audit_failure_sampled(&state, 0, &github_login, &ip, "github_unbound").await;
        return err_msg("该 GitHub 账号未绑定面板账号，无法登录").into_response();
    };
    if status != 1 {
        audit(&state, user_id, &username, "login.blocked", &ip, "disabled_account");
        return err_msg("账号已被禁用").into_response();
    }
    audit(&state, user_id, &username, "login.success", &ip, "github");
    let mut resp = issue_session(&state, &headers, peer_addr, user_id, &username, role_id, pwd_changed_at, token_version);
    clear_oauth_bind_cookie(&mut resp, &headers, peer_addr);
    resp
}

pub async fn github_bind_finish(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    if auth.role_id != 0 {
        return err_code(403, "仅管理员可操作").into_response();
    }
    let peer_addr = peer.as_ref().map(|Extension(ConnectInfo(a))| *a);
    let ip = client_ip(&headers, peer);
    let code = str_field(&req, &["code"]);
    let state_value = str_field(&req, &["state"]);
    let Some(entry) = take_oauth_state(&state_value, "bind") else {
        return err_msg("GitHub 授权已失效，请重新绑定").into_response();
    };
    if entry.user_id != auth.user_id || !check_oauth_bind_cookie(&headers, &entry) {
        return err_msg("GitHub 授权与当前账号或浏览器不匹配").into_response();
    }
    let (github_id, github_login) = match github_user_from_code(&state, &code, &entry.redirect_uri).await {
        Ok(v) => v,
        Err(e) => return err_msg(e).into_response(),
    };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误").into_response();
    };
    let owner: Option<i64> = conn
        .query_row("SELECT user_id FROM user_github WHERE github_id = ?1", params![github_id], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    if let Some(owner) = owner {
        if owner != auth.user_id {
            return err_msg("该 GitHub 账号已绑定其他面板账号").into_response();
        }
    }
    let now = Utc::now().timestamp_millis();
    if conn
        .execute(
            "INSERT INTO user_github (user_id, github_id, login, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_id) DO UPDATE SET github_id = excluded.github_id, login = excluded.login, created_at = excluded.created_at",
            params![auth.user_id, github_id, github_login, now],
        )
        .is_err()
    {
        return err_code(-2, "绑定失败").into_response();
    }
    audit(&state, auth.user_id, &auth.username, "github.bind", &ip, &github_login);
    let mut resp = ok(json!({ "login": github_login })).into_response();
    clear_oauth_bind_cookie(&mut resp, &headers, peer_addr);
    resp
}

pub async fn github_info(State(state): State<AppState>, Extension(auth): Extension<AuthUser>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let enabled = github_configured(&conn);
    let bound: Option<(String, i64)> = conn
        .query_row(
            "SELECT login, created_at FROM user_github WHERE user_id = ?1",
            params![auth.user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    match bound {
        Some((login, created_at)) => ok(json!({ "enabled": enabled, "bound": true, "login": login, "createdAt": created_at })),
        None => ok(json!({ "enabled": enabled, "bound": false })),
    }
}

pub async fn github_unbind(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let ip = client_ip(&headers, peer);
    if let Err(_) = verify_admin_password(&state, &auth, &str_field(&req, &["password"]), &ip).await {
        return err_msg("当前密码不正确或无权限");
    }
    // Delete and re-check the alternative-login guard in one immediate
    // transaction: concurrent removals cannot both pass and leave zero.
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(_) => return err_code(-2, "数据库事务开启失败"),
    };
    if tx.execute("DELETE FROM user_github WHERE user_id = ?1", params![auth.user_id]).is_err() {
        return err_code(-2, "解绑失败");
    }
    if password_login_disabled(&tx) && !alternative_login_available(&state.master_key, &state.jwt_secret, &tx) {
        return err_msg("密码登录已禁用，这是最后一个可用的替代登录方式，不能解绑");
    }
    if tx.commit().is_err() {
        return err_code(-2, "解绑失败");
    }
    audit(&state, auth.user_id, &auth.username, "github.unbind", &ip, "");
    ok_empty()
}

// ---------- Passkey / WebAuthn ----------

struct Challenge {
    kind: &'static str, // "register" | "login"
    user_id: i64,
    challenge: Vec<u8>,
    rp_id: String,
    origin: String,
    expires_ms: i64,
}

fn challenges() -> &'static Mutex<HashMap<String, Challenge>> {
    static CHALLENGES: OnceLock<Mutex<HashMap<String, Challenge>>> = OnceLock::new();
    CHALLENGES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Explicit panel-domain config keys, in priority order. None of these
/// shipped historically (the panel address lives in `ip`, see below),
/// but an admin can set `panel_domain` via config update to pin the
/// WebAuthn RP; the aliases cover restored/foreign configs.
const PANEL_DOMAIN_KEYS: [&str; 4] = ["panel_domain", "panel_url", "site_url", "app_url"];

/// Pick the configured panel origin to pin the RP to, if any.
///
/// An explicit panel-domain key always pins (an invalid value then
/// fails closed in `parse_configured_panel_origin`). The legacy `ip`
/// config is the *backend* address agents dial (`ip:port` or
/// `domain:port`, possibly behind CDN/proxy), so a bare host:port there
/// is not necessarily the browser origin and must not pin the RP; only
/// an explicit `https://domain[:port]` (or `http://localhost[:port]`)
/// value is an unambiguous browser origin and pins.
fn select_configured_panel_origin(
    explicit: Option<&str>,
    ip_config: Option<&str>,
) -> Option<String> {
    if let Some(v) = explicit.map(str::trim).filter(|v| !v.is_empty()) {
        return Some(v.to_string());
    }
    let ip = ip_config.map(str::trim).filter(|v| !v.is_empty())?;
    let url = url::Url::parse(ip).ok()?;
    let host = url.host_str()?;
    let local = host == "localhost";
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && local);
    // Domain hosts only: an IP literal cannot be an RP ID, and an
    // https://<ip> backend address says nothing about the browser
    // domain the admin actually uses.
    let domain_ok = local || host.parse::<std::net::IpAddr>().is_err();
    let path_ok = matches!(url.path(), "" | "/");
    if scheme_ok && domain_ok && path_ok && url.username().is_empty() && url.password().is_none() {
        Some(ip.to_string())
    } else {
        None
    }
}

fn configured_panel_origin(conn: &rusqlite::Connection) -> Option<String> {
    let explicit = PANEL_DOMAIN_KEYS
        .iter()
        .find_map(|key| get_config_value(conn, key).filter(|v| !v.trim().is_empty()));
    select_configured_panel_origin(
        explicit.as_deref(),
        get_config_value(conn, "ip").as_deref(),
    )
}

/// Parse a configured panel domain/origin into (rp_id, origin).
/// Accepts `panel.example.com`, `panel.example.com:8443`,
/// `https://panel.example.com[:port]` and the localhost http exception.
/// Anything else (IP literal, http non-localhost, path/query/userinfo)
/// is a hard error: a configured pin must never silently fall back to
/// request-derived values.
fn parse_configured_panel_origin(raw: &str) -> Result<(String, String), String> {
    let raw = raw.trim().trim_end_matches('/');
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else if raw == "localhost" || raw.starts_with("localhost:") {
        format!("http://{raw}")
    } else {
        format!("https://{raw}")
    };
    let url = url::Url::parse(&with_scheme)
        .map_err(|_| "面板域名配置无效，请在系统设置中将 panel_domain（或面板地址 ip）改为 https://面板域名".to_string())?;
    let host = url
        .host_str()
        .ok_or("面板域名配置无效，请在系统设置中将 panel_domain（或面板地址 ip）改为 https://面板域名")?
        .to_ascii_lowercase();
    let local = host == "localhost";
    if !local && host.parse::<std::net::IpAddr>().is_ok() {
        return Err("面板域名配置是 IP 地址，通行证密钥的 RP ID 必须是域名；请将 panel_domain（或面板地址 ip）改为 https://面板域名".into());
    }
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        return Err("面板域名配置必须使用 https（本地开发可用 http://localhost），请修正 panel_domain（或面板地址 ip）".into());
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err("面板域名配置只能是域名或 https://域名[:端口]，不能带路径/参数/账号".into());
    }
    let origin = match url.port() {
        // Url::port() is None for the scheme's default port, so the
        // origin is already normalized (no :443 / :80 suffix).
        Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
        None => format!("{}://{}", url.scheme(), host),
    };
    Ok((host, origin))
}

/// Normalize a request Origin header to scheme://host[:port], or None
/// when it is not a well-formed origin.
fn normalize_request_origin(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw.trim()).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    Some(match url.port() {
        Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
        None => format!("{}://{}", url.scheme(), host),
    })
}

/// (rp_id, origin) for a passkey ceremony.
///
/// When a panel domain is configured the RP ID is that domain and the
/// request Origin must match the configured origin exactly — a passkey
/// ceremony arriving on any other host (alternate domain pointing at
/// this panel, phishing mirror) is refused. Without configuration the
/// RP is derived from the request Origin (HTTPS required except
/// localhost) and a warning is logged so the operator knows to pin it.
fn resolve_rp(headers: &HeaderMap, configured: Option<&str>) -> Result<(String, String), String> {
    let request_origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .ok_or("缺少 Origin，通行证密钥需要通过面板域名访问")?
        .trim()
        .to_string();
    if let Some(configured) = configured {
        let (rp_id, origin) = parse_configured_panel_origin(configured)?;
        if normalize_request_origin(&request_origin).as_deref() != Some(origin.as_str()) {
            return Err(format!(
                "通行证密钥只能通过面板配置域名 {origin} 使用，当前访问来源与配置域名不匹配"
            ));
        }
        return Ok((rp_id, origin));
    }
    let url = url::Url::parse(&request_origin).map_err(|_| "Origin 无效".to_string())?;
    let host = url.host_str().ok_or("Origin 无效")?.to_string();
    let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        return Err("通行证密钥需要 HTTPS 域名访问面板（本地开发可用 http://localhost）".into());
    }
    let origin = normalize_request_origin(&request_origin).ok_or("Origin 无效")?;
    warn!(
        origin = %origin,
        "webauthn RP ID/origin derived from request Origin (no panel domain configured); set panel_domain or an https:// panel address in the ip config to pin it"
    );
    Ok((host, origin))
}

fn new_challenge(kind: &'static str, user_id: i64, rp_id: String, origin: String) -> Option<(String, Vec<u8>)> {
    let mut challenge = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    let session_id = random_b64url(24);
    let now = Utc::now().timestamp_millis();
    let mut map = challenges().lock().ok()?;
    if map.len() >= 512 {
        map.retain(|_, v| v.expires_ms > now);
    }
    if map.len() >= MAX_PENDING_STATES {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| v.expires_ms)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        } else {
            return None;
        }
    }
    map.insert(
        session_id.clone(),
        Challenge { kind, user_id, challenge: challenge.clone(), rp_id, origin, expires_ms: now + 5 * 60 * 1000 },
    );
    Some((session_id, challenge))
}

/// BE/BS columns were added after the table shipped; add them lazily
/// so existing databases keep working without a migration step here.
fn ensure_passkey_columns(conn: &rusqlite::Connection) {
    let mut stmt = match conn.prepare("PRAGMA table_info(user_passkey)") {
        Ok(s) => s,
        Err(_) => return,
    };
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    drop(stmt);
    for col in ["backup_eligible", "backup_state"] {
        if !cols.iter().any(|c| c == col) {
            let _ = conn.execute(&format!("ALTER TABLE user_passkey ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0"), []);
        }
    }
}

fn take_challenge(session_id: &str, kind: &str) -> Option<Challenge> {
    let now = Utc::now().timestamp_millis();
    let mut map = challenges().lock().ok()?;
    let entry = map.remove(session_id)?;
    if entry.kind != kind || entry.expires_ms <= now {
        return None;
    }
    Some(entry)
}

pub async fn passkey_register_begin(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let ip = client_ip(&headers, peer);
    if let Err(_) = verify_admin_password(&state, &auth, &str_field(&req, &["password"]), &ip).await {
        return err_msg("当前密码不正确或无权限");
    }
    let configured = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        configured_panel_origin(&conn)
    };
    let (rp_id, origin) = match resolve_rp(&headers, configured.as_deref()) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let exclude: Vec<Value> = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let mut stmt = match conn.prepare("SELECT credential_id FROM user_passkey WHERE user_id = ?1") {
            Ok(s) => s,
            Err(_) => return err_code(-2, "数据库错误"),
        };
        let rows = stmt.query_map(params![auth.user_id], |r| r.get::<_, String>(0));
        match rows {
            Ok(it) => it.flatten().map(|id| json!({ "type": "public-key", "id": id })).collect(),
            Err(_) => Vec::new(),
        }
    };
    let Some((session_id, challenge)) = new_challenge("register", auth.user_id, rp_id.clone(), origin) else {
        return err_msg("请求过于频繁，请稍后再试");
    };
    ok(json!({
        "sessionId": session_id,
        "options": { "publicKey": {
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "rp": { "id": rp_id, "name": "FLYX" },
            "user": {
                "id": URL_SAFE_NO_PAD.encode(auth.user_id.to_be_bytes()),
                "name": auth.username,
                "displayName": auth.username,
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 },
                { "type": "public-key", "alg": -8 },
            ],
            "timeout": 300000,
            "attestation": "none",
            "excludeCredentials": exclude,
            "authenticatorSelection": { "residentKey": "preferred", "userVerification": "required" },
        }}
    }))
}

pub async fn passkey_login_begin(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(_req): Json<Value>,
) -> ApiResult {
    let ip = client_ip(&headers, peer);
    if !alt_auth_rate_ok(&state, "passkey_login_begin", &ip).await {
        return err_msg("请求过于频繁，请稍后再试");
    }
    let configured = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        configured_panel_origin(&conn)
    };
    let (rp_id, origin) = match resolve_rp(&headers, configured.as_deref()) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    // Only enabled admins' credentials are offered; disabled or
    // non-admin passkeys are never enumerated to unauthenticated callers.
    let allow: Vec<Value> = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let mut stmt = match conn.prepare(
            "SELECT p.credential_id FROM user_passkey p JOIN \"user\" u ON u.id = p.user_id WHERE u.role_id = 0 AND u.status = 1",
        ) {
            Ok(s) => s,
            Err(_) => return err_code(-2, "数据库错误"),
        };
        let rows = stmt.query_map([], |r| r.get::<_, String>(0));
        match rows {
            Ok(it) => it.flatten().map(|id| json!({ "type": "public-key", "id": id })).collect(),
            Err(_) => Vec::new(),
        }
    };
    if allow.is_empty() {
        return err_msg("尚未注册通行证密钥");
    }
    let Some((session_id, challenge)) = new_challenge("login", 0, rp_id.clone(), origin) else {
        return err_msg("请求过于频繁，请稍后再试");
    };
    ok(json!({
        "sessionId": session_id,
        "options": { "publicKey": {
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "rpId": rp_id,
            "timeout": 300000,
            "allowCredentials": allow,
            "userVerification": "required",
        }}
    }))
}

fn check_client_data(client_data: &[u8], expected_type: &str, challenge: &[u8], origin: &str) -> Result<(), String> {
    let value: Value = serde_json::from_slice(client_data).map_err(|_| "clientDataJSON 无效".to_string())?;
    if value.get("type").and_then(|v| v.as_str()) != Some(expected_type) {
        return Err("通行证响应类型不匹配".into());
    }
    let got = value.get("challenge").and_then(|v| v.as_str()).and_then(b64url_decode);
    if got.as_deref() != Some(challenge) {
        return Err("通行证挑战不匹配或已过期".into());
    }
    if value.get("origin").and_then(|v| v.as_str()) != Some(origin) {
        return Err("通行证来源不匹配".into());
    }
    // crossOrigin must be absent or literally false; a truthy
    // non-boolean (e.g. "true") must not slip past the check.
    match value.get("crossOrigin") {
        None | Some(Value::Bool(false)) => {}
        Some(_) => return Err("通行证跨源响应不被接受".into()),
    }
    Ok(())
}

struct AuthData {
    flags: u8,
    sign_count: u32,
    backup_eligible: bool,
    backup_state: bool,
    credential_id: Option<Vec<u8>>,
    cose_key: Option<Vec<u8>>,
}

fn parse_auth_data(data: &[u8], rp_id: &str) -> Result<AuthData, String> {
    if data.len() < 37 {
        return Err("authenticatorData 过短".into());
    }
    let expected_hash = Sha256::digest(rp_id.as_bytes());
    if data[..32] != expected_hash[..] {
        return Err("通行证 RP ID 不匹配".into());
    }
    let flags = data[32];
    if flags & 0x01 == 0 {
        return Err("通行证未确认用户在场".into());
    }
    // Admin passkeys are a full login factor: user verification
    // (PIN/biometric), not mere presence, is mandatory.
    if flags & 0x04 == 0 {
        return Err("通行证未完成用户验证（PIN 或生物识别）".into());
    }
    let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    let mut credential_id = None;
    let mut cose_key = None;
    if flags & 0x40 != 0 {
        // Attested credential data: aaguid(16) + credIdLen(2) + credId + COSE key.
        if data.len() < 55 {
            return Err("通行证注册数据不完整".into());
        }
        let len = u16::from_be_bytes([data[53], data[54]]) as usize;
        if data.len() < 55 + len {
            return Err("通行证注册数据不完整".into());
        }
        credential_id = Some(data[55..55 + len].to_vec());
        cose_key = Some(data[55 + len..].to_vec());
    }
    Ok(AuthData {
        flags,
        sign_count,
        backup_eligible: flags & 0x08 != 0,
        backup_state: flags & 0x10 != 0,
        credential_id,
        cose_key,
    })
}

// Minimal CBOR reader: enough for attestation objects and COSE keys.
#[derive(Debug, Clone)]
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Other,
}

const CBOR_MAX_DEPTH: usize = 16;

fn cbor_read(data: &[u8], pos: &mut usize) -> Result<Cbor, String> {
    cbor_read_depth(data, pos, 0)
}

fn cbor_read_depth(data: &[u8], pos: &mut usize, depth: usize) -> Result<Cbor, String> {
    if depth > CBOR_MAX_DEPTH {
        return Err("CBOR 嵌套过深".into());
    }
    let first = *data.get(*pos).ok_or("CBOR 截断")?;
    *pos += 1;
    let major = first >> 5;
    let minor = first & 0x1f;
    let arg: u64 = match minor {
        0..=23 => minor as u64,
        24 => {
            let v = *data.get(*pos).ok_or("CBOR 截断")? as u64;
            *pos += 1;
            v
        }
        25 => {
            let b = data.get(*pos..*pos + 2).ok_or("CBOR 截断")?;
            *pos += 2;
            u16::from_be_bytes([b[0], b[1]]) as u64
        }
        26 => {
            let b = data.get(*pos..*pos + 4).ok_or("CBOR 截断")?;
            *pos += 4;
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64
        }
        27 => {
            let b = data.get(*pos..*pos + 8).ok_or("CBOR 截断")?;
            *pos += 8;
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
        _ => return Err("CBOR 长度形式不支持".into()),
    };
    match major {
        0 => {
            let n = i64::try_from(arg).map_err(|_| "CBOR 整数溢出")?;
            Ok(Cbor::Int(n))
        }
        1 => {
            let n = i64::try_from(arg).map_err(|_| "CBOR 负整数溢出")?;
            Ok(Cbor::Int(-1 - n))
        }
        2 | 3 => {
            let len = usize::try_from(arg).map_err(|_| "CBOR 长度溢出")?;
            let end = pos.checked_add(len).ok_or("CBOR 长度溢出")?;
            let bytes = data.get(*pos..end).ok_or("CBOR 截断")?.to_vec();
            *pos = end;
            if major == 2 {
                Ok(Cbor::Bytes(bytes))
            } else {
                Ok(Cbor::Text(String::from_utf8_lossy(&bytes).into_owned()))
            }
        }
        4 => {
            // Each item needs at least one byte; reject absurd counts
            // before allocating or looping.
            if arg > (data.len() - *pos) as u64 {
                return Err("CBOR 数组长度无效".into());
            }
            let mut items = Vec::new();
            for _ in 0..arg {
                items.push(cbor_read_depth(data, pos, depth + 1)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            if arg > ((data.len() - *pos) / 2) as u64 {
                return Err("CBOR 映射长度无效".into());
            }
            let mut pairs = Vec::new();
            for _ in 0..arg {
                let k = cbor_read_depth(data, pos, depth + 1)?;
                let v = cbor_read_depth(data, pos, depth + 1)?;
                pairs.push((k, v));
            }
            Ok(Cbor::Map(pairs))
        }
        _ => Ok(Cbor::Other),
    }
}

fn cbor_map_get<'a>(map: &'a [(Cbor, Cbor)], key: i64) -> Option<&'a Cbor> {
    map.iter().find_map(|(k, v)| match k {
        Cbor::Int(n) if *n == key => Some(v),
        _ => None,
    })
}

fn cbor_text_get<'a>(map: &'a [(Cbor, Cbor)], key: &str) -> Option<&'a Cbor> {
    map.iter().find_map(|(k, v)| match k {
        Cbor::Text(t) if t == key => Some(v),
        _ => None,
    })
}

enum CoseKey {
    Es256 { x: Vec<u8>, y: Vec<u8> },
    EdDsa { x: Vec<u8> },
}

fn parse_cose_key(data: &[u8]) -> Result<CoseKey, String> {
    let mut pos = 0;
    let value = cbor_read(data, &mut pos)?;
    let Cbor::Map(map) = value else {
        return Err("COSE 公钥格式无效".into());
    };
    let alg = match cbor_map_get(&map, 3) {
        Some(Cbor::Int(n)) => *n,
        _ => return Err("COSE 公钥缺少算法".into()),
    };
    let kty = match cbor_map_get(&map, 1) {
        Some(Cbor::Int(n)) => *n,
        _ => return Err("COSE 公钥缺少 kty".into()),
    };
    let crv = match cbor_map_get(&map, -1) {
        Some(Cbor::Int(n)) => *n,
        _ => return Err("COSE 公钥缺少 crv".into()),
    };
    let x = match cbor_map_get(&map, -2) {
        Some(Cbor::Bytes(b)) => b.clone(),
        _ => return Err("COSE 公钥缺少 x".into()),
    };
    match alg {
        -7 => {
            if kty != 2 || crv != 1 {
                return Err("ES256 公钥 kty/crv 不匹配".into());
            }
            let y = match cbor_map_get(&map, -3) {
                Some(Cbor::Bytes(b)) => b.clone(),
                _ => return Err("COSE 公钥缺少 y".into()),
            };
            if x.len() != 32 || y.len() != 32 {
                return Err("ES256 公钥长度无效".into());
            }
            // Reject points not on P-256 at registration time so a
            // stored passkey is always usable for login.
            let mut sec1 = vec![0x04u8];
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "ES256 公钥不在曲线上".to_string())?;
            Ok(CoseKey::Es256 { x, y })
        }
        -8 => {
            if kty != 1 || crv != 6 {
                return Err("EdDSA 公钥 kty/crv 不匹配".into());
            }
            if x.len() != 32 {
                return Err("EdDSA 公钥长度无效".into());
            }
            let key_bytes: [u8; 32] = x.clone().try_into().map_err(|_| "EdDSA 公钥无效".to_string())?;
            ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).map_err(|_| "EdDSA 公钥无效".to_string())?;
            Ok(CoseKey::EdDsa { x })
        }
        _ => Err("不支持的通行证算法（仅 ES256/EdDSA）".into()),
    }
}

fn verify_assertion(cose_key: &[u8], auth_data: &[u8], client_data: &[u8], signature: &[u8]) -> Result<(), String> {
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(client_data));
    match parse_cose_key(cose_key)? {
        CoseKey::Es256 { x, y } => {
            let mut sec1 = vec![0x04u8];
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "ES256 公钥无效".to_string())?;
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| "通行证签名格式无效".to_string())?;
            use p256::ecdsa::signature::Verifier as _;
            key.verify(&signed, &sig).map_err(|_| "通行证签名验证失败".to_string())
        }
        CoseKey::EdDsa { x } => {
            let key_bytes: [u8; 32] = x.try_into().map_err(|_| "EdDSA 公钥无效".to_string())?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).map_err(|_| "EdDSA 公钥无效".to_string())?;
            let sig_bytes: [u8; 64] = signature.try_into().map_err(|_| "通行证签名格式无效".to_string())?;
            let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            key.verify_strict(&signed, &sig).map_err(|_| "通行证签名验证失败".to_string())
        }
    }
}

fn credential_field<'a>(credential: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = credential;
    for key in path {
        cur = cur.get(key)?;
    }
    cur.as_str()
}

pub async fn passkey_register_finish(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> ApiResult {
    if auth.role_id != 0 {
        return err_code(403, "仅管理员可操作");
    }
    let ip = client_ip(&headers, peer);
    let session_id = str_field(&req, &["sessionId"]);
    let Some(challenge) = take_challenge(&session_id, "register") else {
        return err_msg("通行证注册已过期，请重试");
    };
    if challenge.user_id != auth.user_id {
        return err_msg("通行证注册与当前账号不匹配");
    }
    let credential = req.get("credential").cloned().unwrap_or(Value::Null);
    let name = {
        let n = str_field(&req, &["name"]);
        if n.trim().is_empty() { "通行证密钥".to_string() } else { n.trim().chars().take(64).collect() }
    };
    let result = (|| -> Result<(String, Vec<u8>, u32, bool, bool), String> {
        let attestation = credential_field(&credential, &["response", "attestationObject"])
            .and_then(b64url_decode)
            .ok_or("通行证注册响应无效")?;
        let client_data = credential_field(&credential, &["response", "clientDataJSON"])
            .and_then(b64url_decode)
            .ok_or("通行证注册响应无效")?;
        check_client_data(&client_data, "webauthn.create", &challenge.challenge, &challenge.origin)?;
        let mut pos = 0;
        let parsed = cbor_read(&attestation, &mut pos)?;
        let Cbor::Map(map) = parsed else {
            return Err("通行证 attestation 无效".into());
        };
        let fmt = match cbor_text_get(&map, "fmt") {
            Some(Cbor::Text(t)) => t.clone(),
            _ => return Err("通行证 attestation 无效".into()),
        };
        if fmt != "none" {
            return Err("仅支持 attestation none 的通行证注册".into());
        }
        let auth_data = match cbor_text_get(&map, "authData") {
            Some(Cbor::Bytes(b)) => b.clone(),
            _ => return Err("通行证 attestation 无效".into()),
        };
        let parsed_auth = parse_auth_data(&auth_data, &challenge.rp_id)?;
        let credential_id = parsed_auth.credential_id.ok_or("通行证注册缺少凭据 id")?;
        let cose_key = parsed_auth.cose_key.ok_or("通行证注册缺少公钥")?;
        parse_cose_key(&cose_key)?;
        Ok((
            URL_SAFE_NO_PAD.encode(&credential_id),
            cose_key,
            parsed_auth.sign_count,
            parsed_auth.backup_eligible,
            parsed_auth.backup_state,
        ))
    })();
    let (credential_id, cose_key, sign_count, backup_eligible, backup_state) = match result {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let transports = credential
        .get("response")
        .and_then(|r| r.get("transports"))
        .map(|t| t.to_string())
        .unwrap_or_else(|| "[]".into());
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    ensure_passkey_columns(&conn);
    let now = Utc::now().timestamp_millis();
    if conn
        .execute(
            "INSERT INTO user_passkey (credential_id, user_id, name, public_key, sign_count, transports, created_at, last_used_at, backup_eligible, backup_state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)",
            params![credential_id, auth.user_id, name, cose_key, sign_count as i64, transports, now, backup_eligible as i64, backup_state as i64],
        )
        .is_err()
    {
        return err_msg("该通行证密钥已注册");
    }
    audit(&state, auth.user_id, &auth.username, "passkey.register", &ip, &name);
    ok_empty()
}

pub async fn passkey_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    let peer_addr = peer.as_ref().map(|Extension(ConnectInfo(a))| *a);
    let ip = client_ip(&headers, peer);
    if !alt_auth_rate_ok(&state, "passkey_login_finish", &ip).await {
        return err_msg("请求过于频繁，请稍后再试").into_response();
    }
    let session_id = str_field(&req, &["sessionId"]);
    let Some(challenge) = take_challenge(&session_id, "login") else {
        return err_msg("通行证登录已过期，请重试").into_response();
    };
    let credential = req.get("credential").cloned().unwrap_or(Value::Null);
    let credential_id = credential_field(&credential, &["id"]).unwrap_or("").to_string();
    let stored = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误").into_response();
        };
        conn.query_row(
            "SELECT user_id, public_key, sign_count FROM user_passkey WHERE credential_id = ?1",
            params![credential_id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?)),
        )
        .optional()
        .ok()
        .flatten()
    };
    let Some((user_id, public_key, stored_count)) = stored else {
        audit_failure_sampled(&state, 0, "", &ip, "passkey_unknown").await;
        return err_msg("通行证密钥未注册").into_response();
    };
    let verified = (|| -> Result<(u32, bool, bool), String> {
        let auth_data = credential_field(&credential, &["response", "authenticatorData"])
            .and_then(b64url_decode)
            .ok_or("通行证登录响应无效")?;
        let client_data = credential_field(&credential, &["response", "clientDataJSON"])
            .and_then(b64url_decode)
            .ok_or("通行证登录响应无效")?;
        let signature = credential_field(&credential, &["response", "signature"])
            .and_then(b64url_decode)
            .ok_or("通行证登录响应无效")?;
        check_client_data(&client_data, "webauthn.get", &challenge.challenge, &challenge.origin)?;
        let parsed = parse_auth_data(&auth_data, &challenge.rp_id)?;
        verify_assertion(&public_key, &auth_data, &client_data, &signature)?;
        // Once a counter baseline exists, a 0 or non-increasing count
        // is a clone/downgrade signal, never a baseline reset.
        if stored_count > 0 && (parsed.sign_count as i64) <= stored_count {
            return Err("通行证计数器异常，可能存在克隆凭据".into());
        }
        Ok((parsed.sign_count, parsed.backup_eligible, parsed.backup_state))
    })();
    let (sign_count, backup_eligible, backup_state) = match verified {
        Ok(v) => v,
        Err(e) => {
            audit_failure_sampled(&state, user_id, "", &ip, "passkey_verify").await;
            return err_msg(e).into_response();
        }
    };
    let user = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误").into_response();
        };
        load_user(&conn, user_id)
    };
    let Some((uid, username, role_id, status, pwd_changed_at, token_version)) = user else {
        return err_msg("账号不存在").into_response();
    };
    if status != 1 {
        audit(&state, uid, &username, "login.blocked", &ip, "disabled_account");
        return err_msg("账号已被禁用").into_response();
    }
    // Atomically enforce monotonic sign_count in SQL to prevent concurrent
    // clone-detection TOCTOU races before issuing a session.
    let updated = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误").into_response();
        };
        ensure_passkey_columns(&conn);
        let now = Utc::now().timestamp_millis();
        conn.execute(
            "UPDATE user_passkey
             SET sign_count = ?1, last_used_at = ?2, backup_eligible = ?3, backup_state = ?4
             WHERE credential_id = ?5 AND ((sign_count = 0 AND ?1 >= 0) OR sign_count < ?1)",
            params![
                sign_count as i64,
                now,
                backup_eligible as i64,
                backup_state as i64,
                credential_id
            ],
        )
    };
    match updated {
        Ok(1) => {}
        Ok(_) => {
            audit_failure_sampled(&state, uid, &username, &ip, "passkey_sign_count_race").await;
            return err_msg("通行证计数器异常，可能存在克隆凭据").into_response();
        }
        Err(_) => return err_code(-2, "数据库错误").into_response(),
    }
    audit(&state, uid, &username, "login.success", &ip, "passkey");
    issue_session(&state, &headers, peer_addr, uid, &username, role_id, pwd_changed_at, token_version)
}

pub async fn passkey_list(State(state): State<AppState>, Extension(auth): Extension<AuthUser>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    ensure_passkey_columns(&conn);
    let mut stmt = match conn.prepare(
        "SELECT credential_id, name, created_at, last_used_at, backup_eligible, backup_state FROM user_passkey WHERE user_id = ?1 ORDER BY created_at ASC",
    ) {
        Ok(s) => s,
        Err(_) => return err_code(-2, "数据库错误"),
    };
    let rows = stmt.query_map(params![auth.user_id], |r| {
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "name": r.get::<_, String>(1)?,
            "createdAt": r.get::<_, i64>(2)?,
            "lastUsedAt": r.get::<_, i64>(3)?,
            "backupEligible": r.get::<_, i64>(4)? != 0,
            "backupState": r.get::<_, i64>(5)? != 0,
        }))
    });
    let items: Vec<Value> = match rows {
        Ok(it) => it.flatten().collect(),
        Err(_) => Vec::new(),
    };
    ok(json!(items))
}

pub async fn passkey_delete(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let ip = client_ip(&headers, peer);
    if let Err(_) = verify_admin_password(&state, &auth, &str_field(&req, &["password"]), &ip).await {
        return err_msg("当前密码不正确或无权限");
    }
    let id = str_field(&req, &["id"]);
    // Same immediate-transaction guard as github_unbind.
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(_) => return err_code(-2, "数据库事务开启失败"),
    };
    let changed = tx
        .execute("DELETE FROM user_passkey WHERE credential_id = ?1 AND user_id = ?2", params![id, auth.user_id])
        .unwrap_or(0);
    if changed == 0 {
        return err_msg("通行证密钥不存在");
    }
    if password_login_disabled(&tx) && !alternative_login_available(&state.master_key, &state.jwt_secret, &tx) {
        return err_msg("密码登录已禁用，这是最后一个可用的替代登录方式，不能删除");
    }
    if tx.commit().is_err() {
        return err_code(-2, "删除失败");
    }
    audit(&state, auth.user_id, &auth.username, "passkey.delete", &ip, "");
    ok_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with(host: &str, origin: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, host.parse().unwrap());
        if let Some(o) = origin {
            h.insert(header::ORIGIN, o.parse().unwrap());
        }
        h
    }

    #[test]
    fn redirect_uri_must_match_panel_host_exactly() {
        let h = headers_with("panel.example.com", Some("https://panel.example.com"));
        assert!(valid_redirect_uri("https://panel.example.com/github-callback", &h, false));
        assert!(valid_redirect_uri("https://panel.example.com/base/github-callback", &h, false));
        // Arbitrary https host no longer passes.
        assert!(!valid_redirect_uri("https://evil.example.com/github-callback", &h, false));
        assert!(!valid_redirect_uri("https://panel.example.com.evil.com/github-callback", &h, false));
        assert!(!valid_redirect_uri("http://panel.example.com/github-callback", &h, false));
        assert!(!valid_redirect_uri("https://panel.example.com/other", &h, false));
        assert!(!valid_redirect_uri("https://panel.example.com/github-callback?next=/admin", &h, false));
        assert!(!valid_redirect_uri("https://user@panel.example.com/github-callback", &h, false));
        assert!(!valid_redirect_uri("https://panel.example.com:8443/github-callback", &h, false));
        assert!(!valid_redirect_uri("javascript:alert(1)", &h, false));
        // Origin mismatch is refused even when Host matches.
        let h2 = headers_with("panel.example.com", Some("https://other.example.com"));
        assert!(!valid_redirect_uri("https://panel.example.com/github-callback", &h2, false));
        // Localhost development with explicit port.
        let hl = headers_with("localhost:5173", Some("http://localhost:5173"));
        assert!(valid_redirect_uri("http://localhost:5173/github-callback", &hl, false));
        assert!(!valid_redirect_uri("http://localhost:9999/github-callback", &hl, false));
        // X-Forwarded-Host from an untrusted peer is ignored: it
        // cannot re-anchor the callback to a spoofed host.
        let mut hx = headers_with("panel.example.com", None);
        hx.insert("x-forwarded-host", "evil.example.com".parse().unwrap());
        assert!(!valid_redirect_uri("https://evil.example.com/github-callback", &hx, false));
        assert!(valid_redirect_uri("https://panel.example.com/github-callback", &hx, false));
        // From a trusted proxy it is honoured (panel behind a
        // same-host reverse proxy / cloudflared).
        assert!(valid_redirect_uri("https://evil.example.com/github-callback", &hx, true));
        // No Host header: cannot anchor, refuse.
        assert!(!valid_redirect_uri("https://panel.example.com/github-callback", &HeaderMap::new(), false));
    }

    fn cose_es256(kty: u8, crv: u8) -> Vec<u8> {
        // P-256 generator point (on curve).
        let gx: [u8; 32] = [
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
            0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
        ];
        let gy: [u8; 32] = [
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
            0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ];
        let mut data = vec![0xa5, 0x01, kty, 0x03, 0x26, 0x20, crv, 0x21, 0x58, 0x20];
        data.extend_from_slice(&gx);
        data.extend_from_slice(&[0x22, 0x58, 0x20]);
        data.extend_from_slice(&gy);
        data
    }

    #[test]
    fn cbor_and_cose_parse() {
        match parse_cose_key(&cose_es256(2, 1)) {
            Ok(CoseKey::Es256 { x, y }) => {
                assert_eq!(x.len(), 32);
                assert_eq!(y[0], 0x4f);
            }
            _ => panic!("expected ES256"),
        }
        // kty/crv must match the algorithm.
        assert!(parse_cose_key(&cose_es256(1, 1)).is_err());
        assert!(parse_cose_key(&cose_es256(2, 6)).is_err());
        assert!(parse_cose_key(&[0xa1, 0x03, 0x38, 0x63]).is_err()); // alg -100, no kty/crv
        // Off-curve point rejected at parse time.
        let mut bad = cose_es256(2, 1);
        let n = bad.len();
        bad[n - 1] ^= 0xff;
        assert!(parse_cose_key(&bad).is_err());
    }

    #[test]
    fn cbor_depth_and_count_caps() {
        // 64 nested single-element arrays must hit the depth cap, not
        // the stack.
        let mut data = vec![0x81u8; 64];
        data.push(0x01);
        let mut pos = 0;
        assert!(cbor_read(&data, &mut pos).is_err());
        // Array claiming more items than remaining bytes.
        let mut pos = 0;
        assert!(cbor_read(&[0x9a, 0xff, 0xff, 0xff, 0xff, 0x01], &mut pos).is_err());
        // Shallow nesting still parses.
        let mut pos = 0;
        assert!(matches!(cbor_read(&[0x81, 0x81, 0x01], &mut pos), Ok(Cbor::Array(_))));
    }

    #[test]
    fn client_data_checks() {
        let challenge = vec![1u8, 2, 3];
        let body = json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": "https://panel.example.com",
        })
        .to_string();
        assert!(check_client_data(body.as_bytes(), "webauthn.get", &challenge, "https://panel.example.com").is_ok());
        assert!(check_client_data(body.as_bytes(), "webauthn.create", &challenge, "https://panel.example.com").is_err());
        assert!(check_client_data(body.as_bytes(), "webauthn.get", &[9], "https://panel.example.com").is_err());
        assert!(check_client_data(body.as_bytes(), "webauthn.get", &challenge, "https://evil.example.com").is_err());
        let cross = json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": "https://panel.example.com",
            "crossOrigin": true,
        })
        .to_string();
        assert!(check_client_data(cross.as_bytes(), "webauthn.get", &challenge, "https://panel.example.com").is_err());
        // Non-boolean truthy crossOrigin must not bypass the check,
        // and an explicit false is fine.
        let cross_str = json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": "https://panel.example.com",
            "crossOrigin": "true",
        })
        .to_string();
        assert!(check_client_data(cross_str.as_bytes(), "webauthn.get", &challenge, "https://panel.example.com").is_err());
        let same_origin = json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": "https://panel.example.com",
            "crossOrigin": false,
        })
        .to_string();
        assert!(check_client_data(same_origin.as_bytes(), "webauthn.get", &challenge, "https://panel.example.com").is_ok());
    }

    #[test]
    fn rp_pinned_to_configured_panel_domain() {
        let h = headers_with("panel.example.com", Some("https://panel.example.com"));
        // Explicit domain config (bare or URL form) pins RP + origin.
        for configured in ["panel.example.com", "https://panel.example.com", "https://panel.example.com:443/"] {
            assert_eq!(
                resolve_rp(&h, Some(configured)).unwrap(),
                ("panel.example.com".to_string(), "https://panel.example.com".to_string()),
                "{configured}"
            );
        }
        // Any other origin is refused, even a subdomain or same host
        // over http / another port.
        for origin in [
            "https://evil.example.com",
            "https://sub.panel.example.com",
            "http://panel.example.com",
            "https://panel.example.com:8443",
        ] {
            let other = headers_with("panel.example.com", Some(origin));
            assert!(resolve_rp(&other, Some("panel.example.com")).is_err(), "{origin}");
        }
        // Configured non-default port must match exactly.
        let hp = headers_with("panel.example.com:8443", Some("https://panel.example.com:8443"));
        assert_eq!(
            resolve_rp(&hp, Some("https://panel.example.com:8443")).unwrap().0,
            "panel.example.com"
        );
        assert!(resolve_rp(&h, Some("https://panel.example.com:8443")).is_err());
        // Invalid configured values fail closed, never derive.
        for bad in ["http://panel.example.com", "https://1.2.3.4", "1.2.3.4:6365", "https://panel.example.com/admin", "https://user@panel.example.com"] {
            assert!(resolve_rp(&h, Some(bad)).is_err(), "{bad}");
        }
        // Localhost http exception, pinned exactly.
        let hl = headers_with("localhost:5173", Some("http://localhost:5173"));
        assert_eq!(
            resolve_rp(&hl, Some("http://localhost:5173")).unwrap(),
            ("localhost".to_string(), "http://localhost:5173".to_string())
        );
        assert!(resolve_rp(&hl, Some("localhost:9999")).is_err());
        // No configuration: derive from Origin (https / localhost only).
        assert_eq!(resolve_rp(&h, None).unwrap().0, "panel.example.com");
        let h_http = headers_with("panel.example.com", Some("http://panel.example.com"));
        assert!(resolve_rp(&h_http, None).is_err());
        assert!(resolve_rp(&HeaderMap::new(), None).is_err());
    }

    #[test]
    fn configured_panel_origin_selection() {
        // Explicit key wins over ip.
        assert_eq!(
            select_configured_panel_origin(Some("panel.example.com"), Some("https://other.example.com")).as_deref(),
            Some("panel.example.com")
        );
        // ip as explicit https domain URL pins...
        assert_eq!(
            select_configured_panel_origin(None, Some("https://panel.example.com")).as_deref(),
            Some("https://panel.example.com")
        );
        assert_eq!(
            select_configured_panel_origin(Some("  "), Some("http://localhost:6365")).as_deref(),
            Some("http://localhost:6365")
        );
        // ...but the backend-address forms do not: bare ip:port /
        // domain:port and https://<ip> say nothing about the browser
        // origin, so the RP stays derived (with a warning log).
        for ip in ["1.2.3.4:6365", "panel.example.com:6365", "https://1.2.3.4:6365", "http://panel.example.com", ""] {
            assert_eq!(select_configured_panel_origin(None, Some(ip)), None, "{ip}");
        }
        assert_eq!(select_configured_panel_origin(None, None), None);
    }

    #[test]
    fn plaintext_github_secret_refused_on_read() {
        let master = MasterKey::from_bytes([5u8; 32], "test");
        assert_eq!(decrypt_github_secret(&master, "jwt", "plain-secret"), None);
        let enc = encrypt_github_secret(&master, "real-secret").unwrap();
        assert_eq!(
            decrypt_github_secret(&master, "jwt", &enc).as_deref(),
            Some("real-secret")
        );
        // Plaintext in the DB does not count as configured either.
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE vite_config (name TEXT PRIMARY KEY, value TEXT, time INTEGER);
             INSERT INTO vite_config VALUES ('github_login_enabled', 'true', 0);
             INSERT INTO vite_config VALUES ('github_oauth_client_id', 'cid', 0);
             INSERT INTO vite_config VALUES ('github_oauth_secret', 'plain-secret', 0);",
        )
        .unwrap();
        assert!(!github_configured(&conn));
        conn.execute(
            "UPDATE vite_config SET value = ?1 WHERE name = 'github_oauth_secret'",
            params![enc],
        )
        .unwrap();
        assert!(github_configured(&conn));
    }

    #[test]
    fn auth_data_requires_uv_and_reports_be_bs() {
        let mut data = Sha256::digest(b"panel.example.com").to_vec();
        data.push(0x05 | 0x08 | 0x10); // UP+UV+BE+BS
        data.extend_from_slice(&7u32.to_be_bytes());
        let parsed = parse_auth_data(&data, "panel.example.com").unwrap();
        assert_eq!(parsed.sign_count, 7);
        assert!(parsed.backup_eligible && parsed.backup_state);
        assert!(parse_auth_data(&data, "other.example.com").is_err());
        // UP only (touch without PIN/biometric) is refused.
        let mut up_only = Sha256::digest(b"panel.example.com").to_vec();
        up_only.push(0x01);
        up_only.extend_from_slice(&7u32.to_be_bytes());
        assert!(parse_auth_data(&up_only, "panel.example.com").is_err());
    }

    #[test]
    fn confirm_lockout_bucket() {
        let key = "test-confirm-lock";
        confirm_clear(key);
        let now = 1_000_000;
        assert!(!confirm_locked(key, now));
        for _ in 0..CONFIRM_MAX_FAILURES {
            confirm_record_failure(key, now);
        }
        assert!(confirm_locked(key, now));
        assert!(!confirm_locked(key, now + CONFIRM_LOCK_MS + 1));
        confirm_clear(key);
        assert!(!confirm_locked(key, now));
    }

    #[test]
    fn alternative_requires_decryptable_secret() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE vite_config (name TEXT PRIMARY KEY, value TEXT, time INTEGER);
             CREATE TABLE \"user\" (id INTEGER PRIMARY KEY, role_id INTEGER, status INTEGER);
             CREATE TABLE user_github (user_id INTEGER PRIMARY KEY, github_id INTEGER, login TEXT, created_at INTEGER);
             CREATE TABLE user_passkey (credential_id TEXT PRIMARY KEY, user_id INTEGER, public_key BLOB);
             INSERT INTO \"user\" VALUES (1, 0, 1);
             INSERT INTO user_github VALUES (1, 42, 'admin', 0);
             INSERT INTO vite_config VALUES ('github_login_enabled', 'true', 0);
             INSERT INTO vite_config VALUES ('github_oauth_client_id', 'cid', 0);",
        )
        .unwrap();
        // Garbage enc: secret does not satisfy the guard.
        conn.execute(
            "INSERT INTO vite_config VALUES ('github_oauth_secret', 'enc:not-valid', 0)",
            [],
        )
        .unwrap();
        let master = MasterKey::from_bytes([5u8; 32], "test");
        assert!(!alternative_login_available(&master, "jwt-secret", &conn));
        // Properly encrypted secret does.
        let enc = encrypt_github_secret(&master, "real-secret").unwrap();
        assert!(enc.starts_with("enc2:"));
        conn.execute("UPDATE vite_config SET value = ?1 WHERE name = 'github_oauth_secret'", params![enc])
            .unwrap();
        assert!(alternative_login_available(&master, "jwt-secret", &conn));
        // Rotating the JWT secret no longer orphans the secret...
        assert!(alternative_login_available(&master, "rotated-jwt", &conn));
        // ...but a different master key cannot decrypt it.
        let other = MasterKey::from_bytes([6u8; 32], "test");
        assert!(!alternative_login_available(&other, "jwt-secret", &conn));
        // Disabled GitHub login does not count even with a binding.
        conn.execute("UPDATE vite_config SET value = 'false' WHERE name = 'github_login_enabled'", [])
            .unwrap();
        assert!(!alternative_login_available(&master, "jwt-secret", &conn));
        // A parseable admin passkey counts on its own.
        conn.execute(
            "INSERT INTO user_passkey VALUES ('cred1', 1, ?1)",
            params![cose_es256(2, 1)],
        )
        .unwrap();
        assert!(alternative_login_available(&master, "jwt-secret", &conn));
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
