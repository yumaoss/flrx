//! Cloudflare Zero Trust Access protection for the login surface.
//!
//! The operator puts a Cloudflare Access (Self-hosted) application in
//! front of `https://<panel-domain>/login`, so reaching the login page
//! already requires passing Cloudflare's identity check. That only
//! guards the page path, though: the login *APIs* live under
//! `/api/v1/...`, outside the Access application's path, so an attacker
//! could skip the page and call them directly (including over the
//! panel's direct IP:port, which never passes Cloudflare at all).
//!
//! When `cf_access_enabled` is on, the login APIs therefore require a
//! valid Cloudflare Access JWT, presented either as the
//! `Cf-Access-Jwt-Assertion` header (injected by Cloudflare on
//! requests that match the Access application) or as the
//! `CF_Authorization` cookie (set by Cloudflare after the identity
//! check and sent by the browser with same-domain API calls, which is
//! how the login page's own requests authenticate). The token is
//! verified locally: RS256 signature against the team's JWKS
//! (`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`,
//! fetched through the panel's public-only HTTP client and cached),
//! plus `iss` / `aud` / `exp` / `nbf` claim checks. Verification
//! failure always fails closed.
//!
//! Emergency recovery: restart the panel with
//! `FLYX_DISABLE_CF_ACCESS=1`, or set `cf_access_enabled=false` in the
//! `vite_config` table. Subscription delivery, agent channels and
//! already-authenticated sessions are unaffected either way.

use crate::db::get_config_value;
use crate::state::AppState;
use axum::http::HeaderMap;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, RwLock};

pub const CF_ACCESS_HEADER: &str = "cf-access-jwt-assertion";
pub const CF_ACCESS_COOKIE: &str = "CF_Authorization";
/// Panel-bridged cookie carrying the exact Cloudflare-signed Access JWT
/// captured from a verified `GET /login` request. Required when Cloudflare
/// Access only protects `/login` and sends `Cf-Access-Jwt-Assertion` on
/// `GET /login` without forwarding a `/`-scoped `CF_Authorization` cookie to
/// `/api/v1/*` (e.g. when only `CF_AppSession` is attached to `/api/v1/*`).
pub const FLYX_CF_ACCESS_BRIDGE_COOKIE: &str = "flyx_cf_access";

/// How long a fetched JWKS stays usable before a refresh is attempted.
const JWKS_TTL: Duration = Duration::from_secs(3600);
/// Minimum spacing between JWKS fetch attempts (success or failure),
/// so a flood of bad tokens cannot turn into a fetch flood.
const JWKS_MIN_FETCH_INTERVAL: Duration = Duration::from_secs(30);
/// Hard cap on serving a stale JWKS cache when refreshes keep
/// failing: beyond this, verification fails closed instead of
/// trusting keys Cloudflare may have rotated away long ago.
const JWKS_MAX_STALE: Duration = Duration::from_secs(24 * 3600);

/// Whether a cached JWKS of this age may still be served as a
/// fallback when a refresh is rate-limited or fails.
fn jwks_stale_usable(age: Duration) -> bool {
    age < JWKS_MAX_STALE
}
const JWKS_MAX_BYTES: usize = 256 * 1024;
/// Clock-skew allowance for `exp` / `nbf`.
const CLOCK_SKEW_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfAccessSettings {
    pub enabled: bool,
    /// Canonical team host, e.g. `myteam.cloudflareaccess.com`.
    pub team_domain: String,
    pub aud: String,
}

fn config_truthy(v: Option<&str>) -> bool {
    matches!(
        v.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("true" | "1")
    )
}

/// Normalize an operator-typed team domain to the canonical
/// `<team>.cloudflareaccess.com` host. Accepts the bare team name,
/// the full host, or the `https://` URL form copied from the
/// Cloudflare dashboard. Anything else (other suffixes, extra labels,
/// ports, paths, userinfo) is rejected: this value decides which
/// host the panel fetches signing keys from, so it must never be
/// steerable to an arbitrary origin (SSRF).
pub fn normalize_team_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if s.contains("://") {
        return None;
    }
    let s = s.strip_suffix('/').unwrap_or(&s);
    if s.is_empty() || s.contains(['/', '?', '#', '@', ':', ' ', '_']) {
        return None;
    }
    let team = s.strip_suffix(".cloudflareaccess.com").unwrap_or(s);
    if team.is_empty()
        || team.len() > 63
        || team.starts_with('-')
        || team.ends_with('-')
        || !team
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    Some(format!("{team}.cloudflareaccess.com"))
}

/// The Access application audience tag from the Cloudflare dashboard
/// (a 64-char hex string in practice). Not a secret, but it is the
/// value that binds tokens to *this* application, so require a
/// plausible shape instead of accepting an empty/typo'd string that
/// would silently never match (or match too much).
pub fn valid_aud(raw: &str) -> bool {
    let s = raw.trim();
    (8..=256).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate one `cf_access_*` config value before it is stored.
/// Returns the value to store (team domain normalized).
pub fn prepare_cf_access_value(key: &str, val: &str) -> Result<String, String> {
    match key {
        "cf_access_enabled" => Ok(if config_truthy(Some(val)) {
            "true".to_string()
        } else {
            "false".to_string()
        }),
        "cf_access_team_domain" => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Ok(String::new());
            }
            normalize_team_domain(trimmed).ok_or_else(|| {
                "cf_access_team_domain 格式非法：应为团队名或 <团队>.cloudflareaccess.com"
                    .to_string()
            })
        }
        "cf_access_aud" => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Ok(String::new());
            }
            if !valid_aud(trimmed) {
                return Err(
                    "cf_access_aud 格式非法：应为 Cloudflare Access 应用的 Audience (AUD) Tag"
                        .to_string(),
                );
            }
            Ok(trimmed.to_string())
        }
        _ => Ok(val.to_string()),
    }
}

pub fn is_cf_access_key(key: &str) -> bool {
    matches!(
        key,
        "cf_access_enabled" | "cf_access_team_domain" | "cf_access_aud"
    )
}

/// Refuse to enable CF Access without a complete team domain + AUD:
/// enabling it half-configured would reject every login (fail closed
/// is right at request time, but the operator should be stopped at
/// save time with a clear message). Checked against the post-save
/// state inside the config transaction, so the three keys can be
/// saved together in any order.
pub fn validate_cf_access_combination(
    enabled: bool,
    team_domain: &str,
    aud: &str,
) -> Result<(), String> {
    if !enabled {
        return Ok(());
    }
    if normalize_team_domain(team_domain).is_none() {
        return Err(
            "启用 Cloudflare Access 前请先填写团队域名（<团队>.cloudflareaccess.com）"
                .to_string(),
        );
    }
    if !valid_aud(aud) {
        return Err(
            "启用 Cloudflare Access 前请先填写 Access 应用的 Audience (AUD) Tag".to_string(),
        );
    }
    Ok(())
}

fn env_disabled() -> bool {
    matches!(
        std::env::var("FLYX_DISABLE_CF_ACCESS").ok().as_deref(),
        Some("1" | "true" | "TRUE")
    )
}

/// Load settings from the config table. `None` when disabled (or
/// emergency-disabled via env). A half-configured enabled state is
/// returned as-is with empty fields so request-time checks fail
/// closed instead of silently dropping the protection.
pub fn load_settings(conn: &rusqlite::Connection) -> Option<CfAccessSettings> {
    if env_disabled() {
        return None;
    }
    if !config_truthy(get_config_value(conn, "cf_access_enabled").as_deref()) {
        return None;
    }
    Some(CfAccessSettings {
        enabled: true,
        team_domain: get_config_value(conn, "cf_access_team_domain")
            .and_then(|v| normalize_team_domain(&v))
            .unwrap_or_default(),
        aud: get_config_value(conn, "cf_access_aud")
            .map(|v| v.trim().to_string())
            .unwrap_or_default(),
    })
}

/// Login-surface APIs that must carry a Cloudflare Access JWT when
/// the feature is enabled. Authenticated APIs are not listed: they
/// already require the panel session, and gating them on CF Access
/// would break direct-IP administration and non-browser clients.
/// Passkey/GitHub *status* probes are not listed either (they only
/// reveal whether the method is configured, and the profile page
/// calls them while logged in).
pub fn cf_access_protected_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/user/login"
            | "/api/v1/user/login/methods"
            | "/api/v1/user/passkey/login/begin"
            | "/api/v1/user/passkey/login/finish"
            | "/api/v1/user/github/login/begin"
            | "/api/v1/user/github/login/finish"
            | "/api/v1/captcha/check"
    )
}

/// Extract the Access JWT directly injected by Cloudflare (assertion header
/// or `CF_Authorization` cookie), excluding the panel bridge cookie.
pub fn extract_direct_cf_access_token(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers
        .get(CF_ACCESS_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return Some(v.to_string());
    }
    crate::middleware::extract_cookie(headers, CF_ACCESS_COOKIE)
}

/// Extract the Access JWT from the assertion header, the `CF_Authorization`
/// cookie, or the `flyx_cf_access` bridge cookie set on a verified `GET /login`.
pub fn extract_cf_access_token(headers: &HeaderMap) -> Option<String> {
    extract_direct_cf_access_token(headers)
        .or_else(|| crate::middleware::extract_cookie(headers, FLYX_CF_ACCESS_BRIDGE_COOKIE))
}

// ---------------------------------------------------------------------------
// JWKS cache
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Jwk {
    kid: String,
    n: Vec<u8>,
    e: Vec<u8>,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    team_domain: String,
    keys: Vec<Jwk>,
    fetched_at: Instant,
}

#[derive(Default)]
pub struct CfAccessJwksCache {
    inner: RwLock<Option<CachedJwks>>,
    /// Serializes fetches and rate-limits attempts.
    fetch_lock: Mutex<Option<Instant>>,
}

pub type CfAccessJwksCacheHandle = Arc<CfAccessJwksCache>;

fn parse_jwks(body: &str) -> Option<Vec<Jwk>> {
    let v: Value = serde_json::from_str(body).ok()?;
    let keys = v.get("keys")?.as_array()?;
    let mut out = Vec::new();
    for k in keys.iter().take(16) {
        if k.get("kty").and_then(|v| v.as_str()) != Some("RSA") {
            continue;
        }
        let (Some(kid), Some(n), Some(e)) = (
            k.get("kid").and_then(|v| v.as_str()),
            k.get("n").and_then(|v| v.as_str()),
            k.get("e").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n), URL_SAFE_NO_PAD.decode(e)) else {
            continue;
        };
        if kid.is_empty() || kid.len() > 256 || n.is_empty() || e.is_empty() {
            continue;
        }
        out.push(Jwk {
            kid: kid.to_string(),
            n,
            e,
        });
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

async fn fetch_jwks(state: &AppState, team_domain: &str) -> Result<Vec<Jwk>, String> {
    // team_domain is normalized to <team>.cloudflareaccess.com before
    // it can reach here, and state.http is the public-only client
    // (DNS screening + redirect policy), so this cannot be steered
    // at private targets.
    let url = format!("https://{team_domain}/cdn-cgi/access/certs");
    let mut resp = state
        .http
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| format!("拉取 Cloudflare Access JWKS 失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "拉取 Cloudflare Access JWKS 失败: HTTP {}",
            resp.status().as_u16()
        ));
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取 Cloudflare Access JWKS 失败: {e}"))?
    {
        if buf.len() + chunk.len() > JWKS_MAX_BYTES {
            return Err("Cloudflare Access JWKS 响应过大".to_string());
        }
        buf.extend_from_slice(&chunk);
    }
    let body = String::from_utf8(buf).map_err(|_| "Cloudflare Access JWKS 不是 UTF-8".to_string())?;
    parse_jwks(&body).ok_or_else(|| "Cloudflare Access JWKS 格式无效".to_string())
}

/// Keys for `team_domain`, from cache when fresh. When the token's
/// `kid` is unknown (key rotation) or the cache is stale, one
/// rate-limited refresh is attempted; a stale cache younger than
/// `JWKS_MAX_STALE` is used if the refresh fails (older fails
/// closed), and an unknown kid never verifies.
async fn jwks_for(state: &AppState, team_domain: &str, kid: &str) -> Result<Vec<Jwk>, String> {
    {
        let guard = state.cf_access_jwks.inner.read().await;
        if let Some(cached) = guard.as_ref() {
            if cached.team_domain == team_domain
                && cached.fetched_at.elapsed() < JWKS_TTL
                && cached.keys.iter().any(|k| k.kid == kid)
            {
                return Ok(cached.keys.clone());
            }
        }
    }
    let mut last_attempt = state.cf_access_jwks.fetch_lock.lock().await;
    // Re-check after taking the fetch lock: another request may have
    // just refreshed.
    {
        let guard = state.cf_access_jwks.inner.read().await;
        if let Some(cached) = guard.as_ref() {
            if cached.team_domain == team_domain
                && cached.fetched_at.elapsed() < JWKS_TTL
                && cached.keys.iter().any(|k| k.kid == kid)
            {
                return Ok(cached.keys.clone());
            }
        }
    }
    if last_attempt.is_some_and(|t| t.elapsed() < JWKS_MIN_FETCH_INTERVAL) {
        // Too soon to fetch again: fall back to whatever is cached
        // for this team (possibly stale); kid matching still applies.
        let guard = state.cf_access_jwks.inner.read().await;
        if let Some(cached) = guard.as_ref() {
            if cached.team_domain == team_domain && jwks_stale_usable(cached.fetched_at.elapsed()) {
                return Ok(cached.keys.clone());
            }
        }
        return Err("Cloudflare Access JWKS 暂不可用，请稍后重试".to_string());
    }
    *last_attempt = Some(Instant::now());
    match fetch_jwks(state, team_domain).await {
        Ok(keys) => {
            let mut guard = state.cf_access_jwks.inner.write().await;
            *guard = Some(CachedJwks {
                team_domain: team_domain.to_string(),
                keys: keys.clone(),
                fetched_at: Instant::now(),
            });
            Ok(keys)
        }
        Err(e) => {
            let guard = state.cf_access_jwks.inner.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.team_domain == team_domain
                    && jwks_stale_usable(cached.fetched_at.elapsed())
                {
                    return Ok(cached.keys.clone());
                }
            }
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// JWT verification (RS256)
// ---------------------------------------------------------------------------

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    // JWT segments are unpadded base64url; reject anything else
    // (including standard-base64 '+'/'/' and stray padding).
    if s.is_empty()
        || s.len() > 16 * 1024
        || !s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    URL_SAFE_NO_PAD.decode(s).ok()
}

struct ParsedJwt {
    kid: String,
    signing_input: String,
    signature: Vec<u8>,
    claims: Value,
}

fn parse_jwt(token: &str) -> Result<ParsedJwt, String> {
    let mut parts = token.trim().split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("Cloudflare Access JWT 格式无效".to_string());
    };
    let header: Value = serde_json::from_slice(
        &b64url_decode(header_b64).ok_or("Cloudflare Access JWT 头部无效")?,
    )
    .map_err(|_| "Cloudflare Access JWT 头部无效".to_string())?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("RS256") {
        return Err("Cloudflare Access JWT 算法不是 RS256".to_string());
    }
    let kid = header
        .get("kid")
        .and_then(|v| v.as_str())
        .filter(|k| !k.is_empty() && k.len() <= 256)
        .ok_or("Cloudflare Access JWT 缺少 kid")?
        .to_string();
    let claims: Value = serde_json::from_slice(
        &b64url_decode(payload_b64).ok_or("Cloudflare Access JWT 内容无效")?,
    )
    .map_err(|_| "Cloudflare Access JWT 内容无效".to_string())?;
    let signature = b64url_decode(sig_b64).ok_or("Cloudflare Access JWT 签名无效")?;
    Ok(ParsedJwt {
        kid,
        signing_input: format!("{header_b64}.{payload_b64}"),
        signature,
        claims,
    })
}

fn check_claims(claims: &Value, settings: &CfAccessSettings, now_secs: i64) -> Result<(), String> {
    let expected_iss = format!("https://{}", settings.team_domain);
    if claims.get("iss").and_then(|v| v.as_str()) != Some(expected_iss.as_str()) {
        return Err("Cloudflare Access JWT 的 iss 不匹配".to_string());
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) => s == &settings.aud,
        Some(Value::Array(items)) => items
            .iter()
            .any(|i| i.as_str() == Some(settings.aud.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err("Cloudflare Access JWT 的 aud 不匹配".to_string());
    }
    let exp = claims
        .get("exp")
        .and_then(|v| v.as_i64())
        .ok_or("Cloudflare Access JWT 缺少 exp")?;
    if exp + CLOCK_SKEW_SECS <= now_secs {
        return Err("Cloudflare Access JWT 已过期，请重新通过 Cloudflare 验证".to_string());
    }
    if let Some(nbf) = claims.get("nbf").and_then(|v| v.as_i64()) {
        if nbf - CLOCK_SKEW_SECS > now_secs {
            return Err("Cloudflare Access JWT 尚未生效".to_string());
        }
    }
    Ok(())
}

/// Verify a Cloudflare Access JWT against already-fetched keys.
/// Split from fetching so it is unit-testable with a fixed key.
fn verify_with_keys(
    token: &str,
    settings: &CfAccessSettings,
    keys: &[Jwk],
    now_secs: i64,
) -> Result<(), String> {
    let parsed = parse_jwt(token)?;
    let key = keys
        .iter()
        .find(|k| k.kid == parsed.kid)
        .ok_or("Cloudflare Access JWT 的 kid 未知（密钥可能已轮换）")?;
    if !rsa_pkcs1v15_sha256_verify(&key.n, &key.e, parsed.signing_input.as_bytes(), &parsed.signature)
    {
        return Err("Cloudflare Access JWT 签名校验失败".to_string());
    }
    check_claims(&parsed.claims, settings, now_secs)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Build the `Set-Cookie` header value bridging a verified Cloudflare Access
/// JWT to `/api/v1` login endpoints. Validates cookie-safe JWT characters and
/// caps `Max-Age` to the token's remaining lifetime (max 3600s).
fn build_cf_bridge_cookie(token: &str, exp: i64, now: i64, is_secure: bool) -> Option<String> {
    if token.is_empty()
        || token.len() > 8192
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    let remaining = exp.saturating_sub(now);
    if remaining <= 0 {
        return None;
    }
    let max_age = remaining.clamp(60, 3600);
    let secure_attr = if is_secure { "; Secure" } else { "" };
    Some(format!(
        "{FLYX_CF_ACCESS_BRIDGE_COOKIE}={token}; Path=/api/v1; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure_attr}"
    ))
}

/// Called on `GET /login`: when Cloudflare Access is enabled and Cloudflare
/// presented a valid Access JWT on the page request (`Cf-Access-Jwt-Assertion`
/// header or `CF_Authorization` cookie), verify it fully and return a
/// `Set-Cookie` bridging that exact Cloudflare-signed JWT to `/api/v1` so the
/// login page's API calls succeed even when Cloudflare only sends
/// `CF_AppSession` to `/api/v1/*`.
pub async fn maybe_bridge_cookie_for_login(
    state: &AppState,
    headers: &HeaderMap,
    is_secure: bool,
) -> Option<String> {
    let settings = {
        let conn = state.db.get().ok()?;
        load_settings(&conn)?
    };
    if settings.team_domain.is_empty() || !valid_aud(&settings.aud) {
        return None;
    }
    let token = extract_direct_cf_access_token(headers)?;
    let parsed = match parse_jwt(&token) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(reason = %e, "CF Access bridge skipped on GET /login: failed to parse JWT");
            return None;
        }
    };
    let now = now_secs();
    if let Err(e) = check_claims(&parsed.claims, &settings, now) {
        tracing::warn!(reason = %e, "CF Access bridge skipped on GET /login: invalid JWT claims");
        return None;
    }
    let keys = match jwks_for(state, &settings.team_domain, &parsed.kid).await {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(reason = %e, "CF Access bridge skipped on GET /login: JWKS fetch failed");
            return None;
        }
    };
    let token_verify = token.clone();
    let Some(exp) = parsed.claims.get("exp").and_then(|v| v.as_i64()) else {
        tracing::warn!("CF Access bridge skipped on GET /login: JWT missing numeric exp claim");
        return None;
    };
    let verified = tokio::task::spawn_blocking(move || {
        verify_with_keys(&token_verify, &settings, &keys, now)
    })
    .await;
    match verified {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(reason = %e, "CF Access bridge skipped on GET /login: JWT signature verification failed");
            return None;
        }
        Err(_) => {
            tracing::warn!("CF Access bridge skipped on GET /login: verification task aborted");
            return None;
        }
    }
    build_cf_bridge_cookie(&token, exp, now, is_secure)
}

/// Full request-time check used by the middleware. `Ok(())` when the
/// feature is disabled or the token verifies; `Err(message)` with a
/// user-facing explanation otherwise (always fail closed).
pub async fn verify_request(state: &AppState, headers: &HeaderMap) -> Result<(), String> {
    let settings = {
        let conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
        load_settings(&conn)
    };
    let Some(settings) = settings else {
        return Ok(());
    };
    if settings.team_domain.is_empty() || !valid_aud(&settings.aud) {
        return Err(
            "Cloudflare Access 已启用但配置不完整（团队域名/AUD），登录已被拒绝；请在设置中补全，或设置 FLYX_DISABLE_CF_ACCESS=1 后重启面板恢复"
                .to_string(),
        );
    }
    let Some(token) = extract_cf_access_token(headers) else {
        return Err(
            "该登录入口受 Cloudflare Zero Trust 保护：请经面板域名 /login 访问并先通过 Cloudflare 验证（直连 IP:端口登录已被拒绝）"
                .to_string(),
        );
    };
    let parsed = parse_jwt(&token)?;
    let now = now_secs();
    // Validate cheap claims (iss/aud/exp/nbf) before spending CPU on RSA.
    check_claims(&parsed.claims, &settings, now)?;
    let keys = jwks_for(state, &settings.team_domain, &parsed.kid).await?;
    // Offload BigUint RSA verification off Tokio async worker threads.
    tokio::task::spawn_blocking(move || verify_with_keys(&token, &settings, &keys, now))
        .await
        .map_err(|_| "Cloudflare Access 验签任务异常".to_string())?
}

// ---------------------------------------------------------------------------
// RSA PKCS#1 v1.5 + SHA-256 verification (public-key operation only).
//
// Implemented directly instead of pulling in an RSA crate: verification
// needs only s^e mod n with a small public exponent, and the encoded
// message is compared byte-for-byte against the single expected
// DigestInfo form, so there is no padding-oracle surface. Inputs are
// size-capped (2048–4096-bit modulus, exponent ≤ 2^64) before any
// arithmetic.
// ---------------------------------------------------------------------------

/// Minimal big-unsigned integer, little-endian u64 limbs, normalized
/// (no trailing zero limbs; zero is the empty vec).
#[derive(Clone, PartialEq, Eq)]
struct BigUint(Vec<u64>);

impl BigUint {
    fn from_bytes_be(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        let mut i = bytes.len();
        while i > 0 {
            let start = i.saturating_sub(8);
            let mut limb = 0u64;
            for &b in &bytes[start..i] {
                limb = (limb << 8) | b as u64;
            }
            limbs.push(limb);
            i = start;
        }
        let mut v = BigUint(limbs);
        v.normalize();
        v
    }

    fn normalize(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn cmp_mag(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        if self.0.len() != other.0.len() {
            return self.0.len().cmp(&other.0.len());
        }
        for i in (0..self.0.len()).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    /// self += other
    fn add_assign(&mut self, other: &Self) {
        let mut carry = 0u128;
        for i in 0..other.0.len() {
            if i >= self.0.len() {
                self.0.push(0);
            }
            let sum = self.0[i] as u128 + other.0[i] as u128 + carry;
            self.0[i] = sum as u64;
            carry = sum >> 64;
        }
        let mut i = other.0.len();
        while carry > 0 {
            if i >= self.0.len() {
                self.0.push(0);
            }
            let sum = self.0[i] as u128 + carry;
            self.0[i] = sum as u64;
            carry = sum >> 64;
            i += 1;
        }
    }

    /// self -= other; caller guarantees self >= other.
    fn sub_assign(&mut self, other: &Self) {
        let mut borrow = 0i128;
        for i in 0..self.0.len() {
            let sub = other.0.get(i).copied().unwrap_or(0) as i128 + borrow;
            let cur = self.0[i] as i128 - sub;
            if cur < 0 {
                self.0[i] = (cur + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                self.0[i] = cur as u64;
                borrow = 0;
            }
        }
        self.normalize();
    }

    fn shl1_assign(&mut self) {
        let mut carry = 0u64;
        for limb in self.0.iter_mut() {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry > 0 {
            self.0.push(carry);
        }
    }

    fn bit(&self, i: usize) -> bool {
        self.0
            .get(i / 64)
            .is_some_and(|limb| (limb >> (i % 64)) & 1 == 1)
    }

    fn bit_len(&self) -> usize {
        match self.0.last() {
            None => 0,
            Some(&top) => (self.0.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
        }
    }

    fn to_bytes_be(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, limb) in self.0.iter().enumerate() {
            let bytes = limb.to_be_bytes();
            for (j, b) in bytes.iter().enumerate() {
                let pos = len as isize - (i as isize * 8) - (8 - j as isize);
                if pos >= 0 {
                    out[pos as usize] = *b;
                }
            }
        }
        out
    }
}

/// (a + b) mod n, for a, b < n.
fn add_mod(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    let mut sum = a.clone();
    sum.add_assign(b);
    if sum.cmp_mag(n) != std::cmp::Ordering::Less {
        sum.sub_assign(n);
    }
    sum
}

/// (a * b) mod n via double-and-add; a, b < n. The modulus is at
/// most 4096 bits and this runs a few dozen times per verification
/// (small public exponent), so the simple algorithm is plenty fast.
fn mul_mod(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    let mut result = BigUint(vec![]);
    let mut cur = a.clone();
    for i in 0..b.bit_len() {
        if b.bit(i) {
            result = add_mod(&result, &cur, n);
        }
        if i + 1 < b.bit_len() {
            cur = add_mod(&cur, &cur.clone(), n);
        }
    }
    result
}

fn modpow(base: &BigUint, exp: &BigUint, n: &BigUint) -> BigUint {
    let mut result = BigUint(vec![1]);
    let mut cur = base.clone();
    for i in 0..exp.bit_len() {
        if exp.bit(i) {
            result = mul_mod(&result, &cur, n);
        }
        if i + 1 < exp.bit_len() {
            cur = mul_mod(&cur, &cur.clone(), n);
        }
    }
    result
}

/// DER DigestInfo prefix for SHA-256 (RFC 8017 §9.2 note).
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];

pub fn rsa_pkcs1v15_sha256_verify(
    n_bytes: &[u8],
    e_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    // Strip leading zero bytes JWK encodings sometimes carry.
    let n_bytes = {
        let mut s = n_bytes;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    };
    let k = n_bytes.len();
    // 2048–4096-bit modulus; Cloudflare Access keys are 2048-bit.
    if !(256..=512).contains(&k) || signature.len() != k {
        return false;
    }
    if n_bytes[k - 1] % 2 == 0 {
        return false; // modulus must be odd
    }
    if e_bytes.is_empty() || e_bytes.len() > 8 {
        return false;
    }
    let e = BigUint::from_bytes_be(e_bytes);
    if e.cmp_mag(&BigUint(vec![3])) == std::cmp::Ordering::Less || !e.bit(0) {
        return false; // exponent must be odd and >= 3
    }
    let n = BigUint::from_bytes_be(n_bytes);
    let s = BigUint::from_bytes_be(signature);
    if s.is_zero() || s.cmp_mag(&n) != std::cmp::Ordering::Less {
        return false;
    }
    let m = modpow(&s, &e, &n);
    let em = m.to_bytes_be(k);

    // Expected EM = 0x00 || 0x01 || PS(0xFF…) || 0x00 || DigestInfo || H
    let digest = Sha256::digest(message);
    let t_len = SHA256_DIGEST_INFO_PREFIX.len() + digest.len();
    if k < t_len + 11 {
        return false;
    }
    let mut expected = Vec::with_capacity(k);
    expected.push(0x00);
    expected.push(0x01);
    expected.resize(k - t_len - 1, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(&SHA256_DIGEST_INFO_PREFIX);
    expected.extend_from_slice(&digest);
    // Compare the whole block; accumulate differences instead of
    // early-returning on the first mismatch.
    let mut diff = 0u8;
    for i in 0..k {
        diff |= em[i] ^ expected[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed RSA-2048 test key (generated for this test only) and a
    // JWT signed with it, shaped like a Cloudflare Access token.
    const TEST_N_B64: &str = "sVXw2JnUlljelVfiAmBHTZAmBkjYrkLzzjhA75iIBrHANx1gWuz7GqJRmuYKst8BOfKQF_CiLFeJL61tBqLAHw-1G2WDnB2ALu-359zpBShegDBXhj_roJub8tV1gKi5powBNn3Z2g6hB_JBoEhKg6gh_fVeayK2pZgD_DwLDfYq2Dc0rblAkz3I34XdoADGcxzbwpePFhp6E9_qdoVS8m4y_IiBL1LGCxFdG8HH1MarrX6cc-TgtHSisLJsg7FRu0y0wQQ9GrhzxDo1OQFpneaI0OKsSpNcvGlN-j71dTQWmqF1jzKDJHQUSu-4viK8rICDq7atiNk6dTcr8y-3Uw";
    const TEST_E_B64: &str = "AQAB";
    const TEST_JWT: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2lkLTEiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJodHRwczovL215dGVhbS5jbG91ZGZsYXJlYWNjZXNzLmNvbSIsImF1ZCI6WyJ0ZXN0LWF1ZC10YWctMTIzNDU2Nzg5MCJdLCJleHAiOjQxMDI0NDQ4MDAsIm5iZiI6MTcwMDAwMDAwMCwiaWF0IjoxNzAwMDAwMDAwLCJzdWIiOiJ1c2VyLTEiLCJlbWFpbCI6ImFAZXhhbXBsZS5jb20iLCJ0eXBlIjoiYXBwIn0.DkfSLG0KNnvcubLYxKFAMsTvkZnFkZta7l1BmEu0LofsaJUvZxUwJDzb4KCmfbdGCxNMS17ghAIIGaXGDpyVQs_tuu9V9pesj54gfEL656PVeVjTpIVkkect7Td-Yj8If0hiTBwrPke3fDgUseAoTT1Rnp45RpVt-PBV0F9nEqgVmanS_tIfFt8i-pgOI20Fq-givcxxKIVdZlRy-nXD4Wp7zU2obgBu168G4MBahJ3ldEWycFjqTn8BYm3IK4AIjLRUSjK1azWxzK_kD-DN7GEDTqbOT9ydgwodpMDVPCZ1qXTN5U3QTvLIuXeIk_wdxV011CdxfCa0y55bFBHBcQ";

    fn test_keys() -> Vec<Jwk> {
        vec![Jwk {
            kid: "test-kid-1".to_string(),
            n: URL_SAFE_NO_PAD.decode(TEST_N_B64).unwrap(),
            e: URL_SAFE_NO_PAD.decode(TEST_E_B64).unwrap(),
        }]
    }

    fn test_settings() -> CfAccessSettings {
        CfAccessSettings {
            enabled: true,
            team_domain: "myteam.cloudflareaccess.com".to_string(),
            aud: "test-aud-tag-1234567890".to_string(),
        }
    }

    #[test]
    fn team_domain_normalization() {
        for (raw, want) in [
            ("myteam", Some("myteam.cloudflareaccess.com")),
            ("MyTeam", Some("myteam.cloudflareaccess.com")),
            (
                "myteam.cloudflareaccess.com",
                Some("myteam.cloudflareaccess.com"),
            ),
            (
                "https://myteam.cloudflareaccess.com",
                Some("myteam.cloudflareaccess.com"),
            ),
            (
                "https://myteam.cloudflareaccess.com/",
                Some("myteam.cloudflareaccess.com"),
            ),
            ("my-team1", Some("my-team1.cloudflareaccess.com")),
        ] {
            assert_eq!(normalize_team_domain(raw).as_deref(), want, "{raw}");
        }
        for bad in [
            "",
            "evil.com",
            "myteam.evil.com",
            "a.b.cloudflareaccess.com",
            "cloudflareaccess.com",
            ".cloudflareaccess.com",
            "http://myteam.cloudflareaccess.com",
            "https://myteam.cloudflareaccess.com:8443",
            "https://myteam.cloudflareaccess.com/path",
            "user@myteam.cloudflareaccess.com",
            "-myteam",
            "myteam-",
            "my_team",
            "my team",
            "127.0.0.1",
            "[::1]",
        ] {
            assert_eq!(normalize_team_domain(bad), None, "{bad}");
        }
    }

    #[test]
    fn aud_validation() {
        assert!(valid_aud("test-aud-tag-1234567890"));
        assert!(valid_aud(&"a".repeat(64)));
        assert!(!valid_aud(""));
        assert!(!valid_aud("short"));
        assert!(!valid_aud("has space in it......"));
        assert!(!valid_aud("slash/not-allowed-here"));
    }

    #[test]
    fn prepare_and_combination_validation() {
        assert_eq!(
            prepare_cf_access_value("cf_access_team_domain", "MyTeam").unwrap(),
            "myteam.cloudflareaccess.com"
        );
        assert!(prepare_cf_access_value("cf_access_team_domain", "evil.com").is_err());
        assert_eq!(
            prepare_cf_access_value("cf_access_enabled", "1").unwrap(),
            "true"
        );
        assert_eq!(
            prepare_cf_access_value("cf_access_enabled", "no").unwrap(),
            "false"
        );
        assert!(validate_cf_access_combination(false, "", "").is_ok());
        assert!(validate_cf_access_combination(true, "", "test-aud-tag-1234567890").is_err());
        assert!(validate_cf_access_combination(true, "myteam", "").is_err());
        assert!(
            validate_cf_access_combination(true, "myteam", "test-aud-tag-1234567890").is_ok()
        );
    }

    #[test]
    fn jwks_stale_cache_has_hard_cap() {
        assert!(jwks_stale_usable(Duration::from_secs(3600)));
        assert!(jwks_stale_usable(JWKS_MAX_STALE - Duration::from_secs(1)));
        assert!(!jwks_stale_usable(JWKS_MAX_STALE));
        assert!(!jwks_stale_usable(Duration::from_secs(7 * 24 * 3600)));
    }

    #[test]
    fn protected_paths_cover_login_surface_only() {
        for p in [
            "/api/v1/user/login",
            "/api/v1/user/login/methods",
            "/api/v1/user/passkey/login/begin",
            "/api/v1/user/passkey/login/finish",
            "/api/v1/user/github/login/begin",
            "/api/v1/user/github/login/finish",
            "/api/v1/captcha/check",
        ] {
            assert!(cf_access_protected_path(p), "{p}");
        }
        for p in [
            "/api/v1/node/list",
            "/api/v1/open_api/sub/abc",
            "/api/v1/user/passkey/status",
            "/api/v1/user/github/status",
            "/api/v1/user/logout",
            "/login",
            "/api/v1/captcha/verify",
        ] {
            assert!(!cf_access_protected_path(p), "{p}");
        }
    }

    #[test]
    fn valid_token_verifies() {
        // now inside [nbf, exp] of the fixture token.
        verify_with_keys(TEST_JWT, &test_settings(), &test_keys(), 1_800_000_000).unwrap();
    }

    #[test]
    fn tampered_or_mismatched_token_rejected() {
        let settings = test_settings();
        let keys = test_keys();
        // Flip a signature character.
        let mut bad = TEST_JWT.to_string();
        let last = bad.pop().unwrap();
        bad.push(if last == 'A' { 'B' } else { 'A' });
        assert!(verify_with_keys(&bad, &settings, &keys, 1_800_000_000).is_err());
        // Wrong AUD.
        let mut wrong_aud = settings.clone();
        wrong_aud.aud = "other-aud-tag-0987654321".to_string();
        assert!(verify_with_keys(TEST_JWT, &wrong_aud, &keys, 1_800_000_000).is_err());
        // Wrong team (iss mismatch).
        let mut wrong_team = settings.clone();
        wrong_team.team_domain = "other.cloudflareaccess.com".to_string();
        assert!(verify_with_keys(TEST_JWT, &wrong_team, &keys, 1_800_000_000).is_err());
        // Expired (fixture exp is 2100-01-01).
        assert!(verify_with_keys(TEST_JWT, &settings, &keys, 4_200_000_000).is_err());
        // Not yet valid (fixture nbf is 2023-11-14).
        assert!(verify_with_keys(TEST_JWT, &settings, &keys, 1_600_000_000).is_err());
        // Unknown kid.
        let mut other_keys = test_keys();
        other_keys[0].kid = "rotated-kid".to_string();
        assert!(verify_with_keys(TEST_JWT, &settings, &other_keys, 1_800_000_000).is_err());
        // Garbage shapes.
        for garbage in ["", "abc", "a.b", "a.b.c.d", "!.!.!"] {
            assert!(
                verify_with_keys(garbage, &settings, &keys, 1_800_000_000).is_err(),
                "{garbage}"
            );
        }
    }

    #[test]
    fn rsa_verify_rejects_bad_inputs() {
        let keys = test_keys();
        let (n, e) = (&keys[0].n, &keys[0].e);
        assert!(!rsa_pkcs1v15_sha256_verify(n, e, b"msg", &[0u8; 256]));
        assert!(!rsa_pkcs1v15_sha256_verify(n, e, b"msg", &[1u8; 128]));
        assert!(!rsa_pkcs1v15_sha256_verify(&[0xff; 128], e, b"msg", &[1u8; 128]));
        assert!(!rsa_pkcs1v15_sha256_verify(n, &[2], b"msg", &[1u8; 256]));
        assert!(!rsa_pkcs1v15_sha256_verify(n, &[1], b"msg", &[1u8; 256]));
    }

    #[test]
    fn jwks_parsing_filters_non_rsa() {
        let body = format!(
            r#"{{"keys":[{{"kty":"EC","kid":"ec1","n":"AA","e":"AQAB"}},{{"kty":"RSA","kid":"test-kid-1","n":"{TEST_N_B64}","e":"{TEST_E_B64}"}}]}}"#
        );
        let keys = parse_jwks(&body).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid, "test-kid-1");
        assert!(parse_jwks("{}").is_none());
        assert!(parse_jwks("not json").is_none());
    }

    #[test]
    fn token_extraction_header_then_cookie() {
        let mut headers = HeaderMap::new();
        assert!(extract_cf_access_token(&headers).is_none());
        headers.insert(
            "cookie",
            format!("{FLYX_CF_ACCESS_BRIDGE_COOKIE}=bridge-token; other=1")
                .parse()
                .unwrap(),
        );
        assert!(extract_direct_cf_access_token(&headers).is_none());
        assert_eq!(extract_cf_access_token(&headers).as_deref(), Some("bridge-token"));
        headers.insert(
            "cookie",
            format!("CF_Authorization=cookie-token; {FLYX_CF_ACCESS_BRIDGE_COOKIE}=bridge-token")
                .parse()
                .unwrap(),
        );
        assert_eq!(extract_cf_access_token(&headers).as_deref(), Some("cookie-token"));
        headers.insert(CF_ACCESS_HEADER, "header-token".parse().unwrap());
        assert_eq!(extract_cf_access_token(&headers).as_deref(), Some("header-token"));
    }

    #[test]
    fn bridge_cookie_formats_and_validates_jwt_chars() {
        let c = build_cf_bridge_cookie("aaa.bbb.ccc-1_2", 1_000_500, 1_000_000, true).unwrap();
        assert_eq!(
            c,
            "flyx_cf_access=aaa.bbb.ccc-1_2; Path=/api/v1; HttpOnly; SameSite=Lax; Max-Age=500; Secure"
        );
        // Capped at 3600s and omits Secure on plain HTTP.
        let capped = build_cf_bridge_cookie("a.b.c", 2_000_000, 1_000_000, false).unwrap();
        assert!(capped.contains("Max-Age=3600"));
        assert!(!capped.contains("Secure"));
        // Rejects expired or cookie-injectable values.
        assert!(build_cf_bridge_cookie("a.b.c", 1_000_000, 1_000_000, true).is_none());
        assert!(build_cf_bridge_cookie("a.b.c; Path=/", 1_000_500, 1_000_000, true).is_none());
        assert!(build_cf_bridge_cookie("", 1_000_500, 1_000_000, true).is_none());
    }
}
