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

use crate::db::{get_config_value, record_audit};
use crate::middleware::{build_session_cookie, request_is_secure, AuthUser};
use crate::routes::helpers::{err_code, err_msg, extract_client_ip, ok, ok_empty, str_field, ApiResult};
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Extension, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use flyx_common::crypto::{generate_token_at, verify_password, AesCrypto, JWT_EXPIRE_DAYS};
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

fn client_ip(headers: &HeaderMap, peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>) -> String {
    extract_client_ip(headers, peer.map(|Extension(ConnectInfo(a))| a))
}

/// Issue the same session payload/cookie as password login.
fn issue_session(state: &AppState, headers: &HeaderMap, user_id: i64, username: &str, role_id: i32, pwd_changed_at: i64, token_version: i64) -> Response {
    let now = Utc::now().timestamp_millis();
    let token = match generate_token_at(user_id, username, role_id, &state.jwt_secret, now, token_version) {
        Ok(t) => t,
        Err(_) => return err_code(-2, "生成令牌失败").into_response(),
    };
    let expires_at_ms = (now.div_euclid(1000) + JWT_EXPIRE_DAYS * 86_400) * 1000;
    let mut resp = ok(json!({
        "token": token,
        "role_id": role_id,
        "name": username,
        "userId": user_id,
        "expiresAt": expires_at_ms,
        "requirePasswordChange": pwd_changed_at == 0,
    }))
    .into_response();
    let cookie = build_session_cookie(&token, request_is_secure(headers));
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

fn verify_admin_password(state: &AppState, auth: &AuthUser, password: &str) -> Result<(), Response> {
    if auth.role_id != 0 {
        return Err(err_code(403, "仅管理员可操作").into_response());
    }
    if password.is_empty() {
        return Err(err_msg("请输入当前密码确认").into_response());
    }
    let Ok(conn) = state.db.get() else {
        return Err(err_code(-2, "数据库错误").into_response());
    };
    let stored: Option<String> = conn
        .query_row("SELECT pwd FROM \"user\" WHERE id = ?1", params![auth.user_id], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    match stored {
        Some(hash) if verify_password(&hash, password).0 => Ok(()),
        _ => Err(err_msg("当前密码不正确").into_response()),
    }
}

/// True when an admin could actually get in without a password:
/// GitHub login configured + an admin binding, or an admin passkey.
pub(crate) fn alternative_login_available(conn: &rusqlite::Connection) -> bool {
    let github_ready = truthy(get_config_value(conn, "github_login_enabled").as_deref())
        && get_config_value(conn, "github_oauth_client_id").is_some_and(|v| !v.trim().is_empty())
        && get_config_value(conn, "github_oauth_secret").is_some_and(|v| !v.trim().is_empty())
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
    conn.query_row(
        "SELECT COUNT(*) FROM user_passkey p JOIN \"user\" u ON u.id = p.user_id WHERE u.role_id = 0 AND u.status = 1",
        [],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
        > 0
}

fn password_login_disabled(conn: &rusqlite::Connection) -> bool {
    truthy(get_config_value(conn, "admin_password_login_disabled").as_deref())
}

/// Refuse removing the last alternative while password login is disabled.
fn guard_last_alternative(state: &AppState, removing_github: bool, user_id: i64) -> Result<(), Response> {
    let Ok(conn) = state.db.get() else {
        return Err(err_code(-2, "数据库错误").into_response());
    };
    if !password_login_disabled(&conn) {
        return Ok(());
    }
    let passkeys: i64 = conn
        .query_row("SELECT COUNT(*) FROM user_passkey p JOIN \"user\" u ON u.id=p.user_id WHERE u.role_id=0 AND u.status=1", [], |r| r.get(0))
        .unwrap_or(0);
    let githubs: i64 = conn
        .query_row("SELECT COUNT(*) FROM user_github g JOIN \"user\" u ON u.id=g.user_id WHERE u.role_id=0 AND u.status=1", [], |r| r.get(0))
        .unwrap_or(0);
    let remaining = if removing_github {
        passkeys + (githubs - 1).max(0)
    } else {
        githubs + (passkeys - 1).max(0)
    };
    let _ = user_id;
    if remaining <= 0 {
        return Err(err_msg("密码登录已禁用，这是最后一个替代登录方式，不能移除").into_response());
    }
    Ok(())
}

// ---------- login methods / status ----------

pub async fn login_methods(State(state): State<AppState>) -> ApiResult {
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
    conn.query_row("SELECT COUNT(*) FROM user_passkey", [], |r| r.get(0)).unwrap_or(0)
}

fn alternative_github_bound(conn: &rusqlite::Connection) -> bool {
    conn.query_row("SELECT COUNT(*) FROM user_github", [], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0
}

pub async fn passkey_status(State(state): State<AppState>) -> ApiResult {
    let enabled = state.db.get().map(|c| passkey_count(&c) > 0).unwrap_or(false);
    ok(json!({ "enabled": enabled }))
}

pub async fn github_status(State(state): State<AppState>) -> ApiResult {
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
        && get_config_value(conn, "github_oauth_secret").is_some_and(|v| !v.trim().is_empty())
}

fn github_client_id(conn: &rusqlite::Connection) -> String {
    get_config_value(conn, "github_oauth_client_id").unwrap_or_default().trim().to_string()
}

/// Decrypt the stored client secret (config.rs stores `enc:<b64>`).
/// Legacy plaintext values are accepted so hand-edited DBs keep working.
fn github_client_secret(state: &AppState, conn: &rusqlite::Connection) -> Option<String> {
    let raw = get_config_value(conn, "github_oauth_secret")?;
    let raw = raw.trim();
    if let Some(enc) = raw.strip_prefix("enc:") {
        let crypto = AesCrypto::new(&format!("{}|github-oauth", state.jwt_secret)).ok()?;
        let plain = crypto.decrypt_with_aad(enc, b"github_oauth_secret").ok()?.0;
        String::from_utf8(plain).ok()
    } else if raw.is_empty() {
        None
    } else {
        Some(raw.to_string())
    }
}

pub(crate) fn encrypt_github_secret(jwt_secret: &str, plain: &str) -> Option<String> {
    let crypto = AesCrypto::new(&format!("{jwt_secret}|github-oauth")).ok()?;
    crypto.encrypt_with_aad(plain.as_bytes(), b"github_oauth_secret").ok().map(|e| format!("enc:{e}"))
}

/// redirect_uri must be our own callback page over https (http only for
/// localhost development). Anything else is an open-redirect attempt.
fn valid_redirect_uri(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri.trim()) else { return false };
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return false;
    }
    if !url.path().ends_with("/github-callback") {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => matches!(url.host_str(), Some("localhost") | Some("127.0.0.1") | Some("::1")),
        _ => false,
    }
}

struct OAuthState {
    flow: &'static str, // "login" | "bind"
    user_id: i64,
    redirect_uri: String,
    expires_ms: i64,
}

fn oauth_states() -> &'static Mutex<HashMap<String, OAuthState>> {
    static STATES: OnceLock<Mutex<HashMap<String, OAuthState>>> = OnceLock::new();
    STATES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn begin_github(state: &AppState, flow: &'static str, user_id: i64, redirect_uri: &str) -> ApiResult {
    if !valid_redirect_uri(redirect_uri) {
        return err_msg("回调地址无效：必须是面板的 /github-callback 页面（https，本地开发可用 http://localhost）");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if !github_configured(&conn) {
        return err_msg("GitHub 登录未启用或未配置 Client ID/Secret");
    }
    let client_id = github_client_id(&conn);
    let oauth_state = random_b64url(32);
    let now = Utc::now().timestamp_millis();
    if let Ok(mut map) = oauth_states().lock() {
        map.retain(|_, v| v.expires_ms > now);
        map.insert(
            oauth_state.clone(),
            OAuthState { flow, user_id, redirect_uri: redirect_uri.trim().to_string(), expires_ms: now + 10 * 60 * 1000 },
        );
    }
    let url = format!(
        "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}&state={}&scope={}",
        urlencoding::encode(&client_id),
        urlencoding::encode(redirect_uri.trim()),
        urlencoding::encode(&oauth_state),
        urlencoding::encode("read:user"),
    );
    ok(json!({ "url": url }))
}

pub async fn github_login_begin(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    begin_github(&state, "login", 0, &str_field(&req, &["redirectUri"]))
}

pub async fn github_bind_begin(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = verify_admin_password(&state, &auth, &str_field(&req, &["password"])) {
        return resp_to_api(resp);
    }
    begin_github(&state, "bind", auth.user_id, &str_field(&req, &["redirectUri"]))
}

/// Handlers returning ApiResult but reusing Response errors: wrap by
/// extracting the JSON body is overkill; these endpoints instead return
/// Response directly where needed. This shim is only used where the
/// error was produced as an ApiResult-shaped JSON response.
fn resp_to_api(_resp: Response) -> ApiResult {
    err_msg("当前密码不正确或无权限")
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

/// Exchange code -> GitHub user (id, login). Tokens never logged.
async fn github_user_from_code(state: &AppState, code: &str, redirect_uri: &str) -> Result<(i64, String), String> {
    let (client_id, secret) = {
        let conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
        if !github_configured(&conn) {
            return Err("GitHub 登录未启用或未配置".into());
        }
        let secret = github_client_secret(state, &conn).ok_or("GitHub Client Secret 无效")?;
        (github_client_id(&conn), secret)
    };
    let resp = state
        .http
        .post("https://github.com/login/oauth/access_token")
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
    let body: Value = resp.json().await.map_err(|_| "GitHub 响应无效".to_string())?;
    let access_token = body
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|t| !t.is_empty())
        .ok_or("GitHub 授权已失效，请重新操作")?
        .to_string();
    let resp = state
        .http
        .get("https://api.github.com/user")
        .header(header::ACCEPT, "application/vnd.github+json")
        .header(header::USER_AGENT, "flrx-panel")
        .bearer_auth(&access_token)
        .send()
        .await
        .map_err(|_| "无法连接 GitHub".to_string())?;
    if !resp.status().is_success() {
        return Err(format!("获取 GitHub 账号失败（HTTP {}）", resp.status().as_u16()));
    }
    let user: Value = resp.json().await.map_err(|_| "GitHub 响应无效".to_string())?;
    let id = user.get("id").and_then(|v| v.as_i64()).ok_or("GitHub 响应缺少账号 id")?;
    let login = user.get("login").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Ok((id, login))
}

pub async fn github_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> Response {
    let ip = client_ip(&headers, peer);
    let code = str_field(&req, &["code"]);
    let state_value = str_field(&req, &["state"]);
    let Some(entry) = take_oauth_state(&state_value, "login") else {
        audit(&state, 0, "", "login.failed", &ip, "github_state");
        return err_msg("GitHub 授权已失效，请重新登录").into_response();
    };
    let (github_id, github_login) = match github_user_from_code(&state, &code, &entry.redirect_uri).await {
        Ok(v) => v,
        Err(e) => {
            audit(&state, 0, "", "login.failed", &ip, "github_exchange");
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
        audit(&state, 0, &github_login, "login.failed", &ip, "github_unbound");
        return err_msg("该 GitHub 账号未绑定面板账号，无法登录").into_response();
    };
    if status != 1 {
        audit(&state, user_id, &username, "login.blocked", &ip, "disabled_account");
        return err_msg("账号已被禁用").into_response();
    }
    audit(&state, user_id, &username, "login.success", &ip, "github");
    issue_session(&state, &headers, user_id, &username, role_id, pwd_changed_at, token_version)
}

pub async fn github_bind_finish(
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
    let code = str_field(&req, &["code"]);
    let state_value = str_field(&req, &["state"]);
    let Some(entry) = take_oauth_state(&state_value, "bind") else {
        return err_msg("GitHub 授权已失效，请重新绑定");
    };
    if entry.user_id != auth.user_id {
        return err_msg("GitHub 授权与当前账号不匹配");
    }
    let (github_id, github_login) = match github_user_from_code(&state, &code, &entry.redirect_uri).await {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let owner: Option<i64> = conn
        .query_row("SELECT user_id FROM user_github WHERE github_id = ?1", params![github_id], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    if let Some(owner) = owner {
        if owner != auth.user_id {
            return err_msg("该 GitHub 账号已绑定其他面板账号");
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
        return err_code(-2, "绑定失败");
    }
    audit(&state, auth.user_id, &auth.username, "github.bind", &ip, &github_login);
    ok(json!({ "login": github_login }))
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
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(_) = verify_admin_password(&state, &auth, &str_field(&req, &["password"])) {
        return err_msg("当前密码不正确或无权限");
    }
    if guard_last_alternative(&state, true, auth.user_id).is_err() {
        return err_msg("密码登录已禁用，这是最后一个替代登录方式，不能解绑");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let _ = conn.execute("DELETE FROM user_github WHERE user_id = ?1", params![auth.user_id]);
    audit(&state, auth.user_id, &auth.username, "github.unbind", "", "");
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

/// (rp_id, origin) from the Origin header; HTTPS required except localhost.
fn rp_from_headers(headers: &HeaderMap) -> Result<(String, String), String> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .ok_or("缺少 Origin，通行证密钥需要通过面板域名访问")?
        .trim()
        .to_string();
    let url = url::Url::parse(&origin).map_err(|_| "Origin 无效".to_string())?;
    let host = url.host_str().ok_or("Origin 无效")?.to_string();
    let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        return Err("通行证密钥需要 HTTPS 域名访问面板（本地开发可用 http://localhost）".into());
    }
    Ok((host, origin.trim_end_matches('/').to_string()))
}

fn new_challenge(kind: &'static str, user_id: i64, rp_id: String, origin: String) -> (String, Vec<u8>) {
    let mut challenge = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    let session_id = random_b64url(24);
    let now = Utc::now().timestamp_millis();
    if let Ok(mut map) = challenges().lock() {
        map.retain(|_, v| v.expires_ms > now);
        map.insert(
            session_id.clone(),
            Challenge { kind, user_id, challenge: challenge.clone(), rp_id, origin, expires_ms: now + 5 * 60 * 1000 },
        );
    }
    (session_id, challenge)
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
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(_) = verify_admin_password(&state, &auth, &str_field(&req, &["password"])) {
        return err_msg("当前密码不正确或无权限");
    }
    let (rp_id, origin) = match rp_from_headers(&headers) {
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
    let (session_id, challenge) = new_challenge("register", auth.user_id, rp_id.clone(), origin);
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
            "authenticatorSelection": { "residentKey": "preferred", "userVerification": "preferred" },
        }}
    }))
}

pub async fn passkey_login_begin(State(state): State<AppState>, headers: HeaderMap, Json(_req): Json<Value>) -> ApiResult {
    let (rp_id, origin) = match rp_from_headers(&headers) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let allow: Vec<Value> = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let mut stmt = match conn.prepare("SELECT credential_id FROM user_passkey") {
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
    let (session_id, challenge) = new_challenge("login", 0, rp_id.clone(), origin);
    ok(json!({
        "sessionId": session_id,
        "options": { "publicKey": {
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "rpId": rp_id,
            "timeout": 300000,
            "allowCredentials": allow,
            "userVerification": "preferred",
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
    Ok(())
}

struct AuthData {
    flags: u8,
    sign_count: u32,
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
    Ok(AuthData { flags, sign_count, credential_id, cose_key })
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

fn cbor_read(data: &[u8], pos: &mut usize) -> Result<Cbor, String> {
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
        0 => Ok(Cbor::Int(arg as i64)),
        1 => Ok(Cbor::Int(-1 - arg as i64)),
        2 | 3 => {
            let len = arg as usize;
            let bytes = data.get(*pos..*pos + len).ok_or("CBOR 截断")?.to_vec();
            *pos += len;
            if major == 2 {
                Ok(Cbor::Bytes(bytes))
            } else {
                Ok(Cbor::Text(String::from_utf8_lossy(&bytes).into_owned()))
            }
        }
        4 => {
            let mut items = Vec::new();
            for _ in 0..arg {
                items.push(cbor_read(data, pos)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            let mut pairs = Vec::new();
            for _ in 0..arg {
                let k = cbor_read(data, pos)?;
                let v = cbor_read(data, pos)?;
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
    let x = match cbor_map_get(&map, -2) {
        Some(Cbor::Bytes(b)) => b.clone(),
        _ => return Err("COSE 公钥缺少 x".into()),
    };
    match alg {
        -7 => {
            let y = match cbor_map_get(&map, -3) {
                Some(Cbor::Bytes(b)) => b.clone(),
                _ => return Err("COSE 公钥缺少 y".into()),
            };
            if x.len() != 32 || y.len() != 32 {
                return Err("ES256 公钥长度无效".into());
            }
            Ok(CoseKey::Es256 { x, y })
        }
        -8 => {
            if x.len() != 32 {
                return Err("EdDSA 公钥长度无效".into());
            }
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
    let result = (|| -> Result<(String, Vec<u8>, u32), String> {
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
        Ok((URL_SAFE_NO_PAD.encode(&credential_id), cose_key, parsed_auth.sign_count))
    })();
    let (credential_id, cose_key, sign_count) = match result {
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
    let now = Utc::now().timestamp_millis();
    if conn
        .execute(
            "INSERT INTO user_passkey (credential_id, user_id, name, public_key, sign_count, transports, created_at, last_used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
            params![credential_id, auth.user_id, name, cose_key, sign_count as i64, transports, now],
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
    let ip = client_ip(&headers, peer);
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
        audit(&state, 0, "", "login.failed", &ip, "passkey_unknown");
        return err_msg("通行证密钥未注册").into_response();
    };
    let verified = (|| -> Result<u32, String> {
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
        if parsed.sign_count != 0 && stored_count != 0 && (parsed.sign_count as i64) <= stored_count {
            return Err("通行证计数器异常，可能存在克隆凭据".into());
        }
        Ok(parsed.sign_count)
    })();
    let sign_count = match verified {
        Ok(v) => v,
        Err(e) => {
            audit(&state, user_id, "", "login.failed", &ip, "passkey_verify");
            return err_msg(e).into_response();
        }
    };
    let user = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误").into_response();
        };
        let now = Utc::now().timestamp_millis();
        let _ = conn.execute(
            "UPDATE user_passkey SET sign_count = ?1, last_used_at = ?2 WHERE credential_id = ?3",
            params![sign_count as i64, now, credential_id],
        );
        load_user(&conn, user_id)
    };
    let Some((uid, username, role_id, status, pwd_changed_at, token_version)) = user else {
        return err_msg("账号不存在").into_response();
    };
    if status != 1 {
        audit(&state, uid, &username, "login.blocked", &ip, "disabled_account");
        return err_msg("账号已被禁用").into_response();
    }
    audit(&state, uid, &username, "login.success", &ip, "passkey");
    issue_session(&state, &headers, uid, &username, role_id, pwd_changed_at, token_version)
}

pub async fn passkey_list(State(state): State<AppState>, Extension(auth): Extension<AuthUser>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let mut stmt = match conn.prepare(
        "SELECT credential_id, name, created_at, last_used_at FROM user_passkey WHERE user_id = ?1 ORDER BY created_at ASC",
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
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(_) = verify_admin_password(&state, &auth, &str_field(&req, &["password"])) {
        return err_msg("当前密码不正确或无权限");
    }
    if guard_last_alternative(&state, false, auth.user_id).is_err() {
        return err_msg("密码登录已禁用，这是最后一个替代登录方式，不能删除");
    }
    let id = str_field(&req, &["id"]);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let changed = conn
        .execute("DELETE FROM user_passkey WHERE credential_id = ?1 AND user_id = ?2", params![id, auth.user_id])
        .unwrap_or(0);
    if changed == 0 {
        return err_msg("通行证密钥不存在");
    }
    audit(&state, auth.user_id, &auth.username, "passkey.delete", "", "");
    ok_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_validation() {
        assert!(valid_redirect_uri("https://panel.example.com/github-callback"));
        assert!(valid_redirect_uri("https://panel.example.com/base/github-callback"));
        assert!(valid_redirect_uri("http://localhost:5173/github-callback"));
        assert!(!valid_redirect_uri("http://panel.example.com/github-callback"));
        assert!(!valid_redirect_uri("https://panel.example.com/other"));
        assert!(!valid_redirect_uri("https://panel.example.com/github-callback?next=/admin"));
        assert!(!valid_redirect_uri("https://user@panel.example.com/github-callback"));
        assert!(!valid_redirect_uri("javascript:alert(1)"));
    }

    #[test]
    fn cbor_and_cose_parse() {
        // COSE EC2 key: {1:2, 3:-7, -1:1, -2:h'00..'(32), -3:h'11..'(32)}
        let mut data = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        data.extend_from_slice(&[0u8; 32]);
        data.extend_from_slice(&[0x22, 0x58, 0x20]);
        data.extend_from_slice(&[0x11u8; 32]);
        match parse_cose_key(&data) {
            Ok(CoseKey::Es256 { x, y }) => {
                assert_eq!(x.len(), 32);
                assert_eq!(y[0], 0x11);
            }
            _ => panic!("expected ES256"),
        }
        assert!(parse_cose_key(&[0xa1, 0x03, 0x38, 0x63]).is_err()); // alg -100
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
    }

    #[test]
    fn auth_data_rp_hash() {
        let mut data = Sha256::digest(b"panel.example.com").to_vec();
        data.push(0x05); // UP+UV
        data.extend_from_slice(&7u32.to_be_bytes());
        let parsed = parse_auth_data(&data, "panel.example.com").unwrap();
        assert_eq!(parsed.sign_count, 7);
        assert!(parse_auth_data(&data, "other.example.com").is_err());
    }
}
