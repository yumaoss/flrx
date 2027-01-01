use crate::state::AppState;
use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use flyx_common::api::ApiResponse;
use flyx_common::crypto::{validate_token, JwtClaims, JWT_EXPIRE_DAYS};
use rusqlite::params;

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: i64,
    pub username: String,
    pub role_id: i32,
}

/// Raw session token extracted by the auth middleware, used by endpoints
/// (such as the WebSocket ticket issuer) that need to pass the credential on.
#[derive(Debug, Clone)]
pub struct SessionToken(pub String);

pub(crate) const SESSION_COOKIE_NAME: &str = "flyx_session";

pub(crate) fn extract_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    for value in headers.get_all("cookie") {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let mut kv = part.trim().splitn(2, '=');
            let name = kv.next().unwrap_or("");
            let value = kv.next().unwrap_or("");
            if name == cookie_name && !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub(crate) fn extract_cookie_token(headers: &HeaderMap) -> Option<String> {
    extract_cookie(headers, SESSION_COOKIE_NAME)
}

/// Rejects cross-site browser mutations that authenticate with the session
/// cookie. Non-browser clients using the Authorization header are unaffected.
pub(crate) fn request_origin_allowed(req: &Request, allowed_origins: &[String]) -> bool {
    let Some(origin) = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().trim_end_matches('/'))
    else {
        return false;
    };
    allowed_origins
        .iter()
        .any(|allowed| allowed.trim().trim_end_matches('/').eq_ignore_ascii_case(origin))
}

pub(crate) fn cookie_csrf_rejected(req: &Request) -> bool {
    let method = req.method();
    if method == axum::http::Method::GET
        || method == axum::http::Method::HEAD
        || method == axum::http::Method::OPTIONS
    {
        return false;
    }
    let headers = req.headers();
    let uses_cookie = extract_cookie_token(headers).is_some()
        && headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("")
            .is_empty();
    if !uses_cookie {
        return false;
    }
    if headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("cross-site"))
        .unwrap_or(false)
    {
        return true;
    }
    // Prefer `Origin`, falling back to `Referer` when `Origin` is absent
    // (some privacy/legacy clients strip `Origin` while still sending
    // `Referer`). Both must match the expected host (and scheme when behind
    // a trusted proxy).
    let source_header = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| (v, false))
        .or_else(|| {
            headers
                .get("referer")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| (v, true))
        });
    let Some((raw, is_referer)) = source_header else {
        // No Origin/Referer on a cookie-authenticated mutation: fail
        // closed unless the browser explicitly identified the request
        // as same-origin (or user-initiated `none`). Legacy/privacy
        // clients that strip both headers cannot be CSRF-verified.
        let allowed = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .is_some_and(|v| {
                v.eq_ignore_ascii_case("same-origin") || v.eq_ignore_ascii_case("none")
            });
        return !allowed;
    };
    {
        let host = headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        // Forwarded host/proto are only honoured from a trusted
        // proxy peer; a direct client must not be able to make its
        // Origin/Referer appear same-site by spoofing them.
        let peer = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0);
        let trusted_peer = crate::routes::helpers::peer_is_trusted_proxy(peer);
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

        let (source_scheme, rest) = if let Some(r) = raw.strip_prefix("https://") {
            ("https", r)
        } else if let Some(r) = raw.strip_prefix("http://") {
            ("http", r)
        } else if is_referer {
            // Non-http(s) Referer (e.g. data:, about:, malformed) is never same-site.
            return true;
        } else {
            ("", raw)
        };
        let source_host = if is_referer {
            rest.split(['/', '?', '#']).next().unwrap_or("")
        } else {
            rest.trim_end_matches('/')
        };
        let expected = forwarded_host.unwrap_or(host);
        if expected.is_empty()
            || source_host.is_empty()
            || !source_host.eq_ignore_ascii_case(expected)
        {
            return true;
        }
        let proto = if trusted_peer {
            headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
        } else {
            None
        };
        if let Some(proto) = proto {
            if !source_scheme.eq_ignore_ascii_case(proto) {
                return true;
            }
        }
    }
    false
}

/// Whether the client request arrived over HTTPS. `X-Forwarded-Proto`
/// is only trusted when the direct peer is a configured trusted proxy
/// (loopback by default); a direct client cannot spoof it to make the
/// panel omit `Secure` or emit HSTS on plain HTTP.
pub(crate) fn request_is_secure(
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> bool {
    if !crate::routes::helpers::peer_is_trusted_proxy(peer) {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("https")
        })
        .unwrap_or(false)
}

pub(crate) fn build_session_cookie(token: &str, secure: bool) -> String {
    let max_age = JWT_EXPIRE_DAYS * 86_400;
    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={max_age}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

pub(crate) fn build_clear_session_cookie(secure: bool) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}


fn auth_reject(status: StatusCode, code: i32, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ApiResponse::<serde_json::Value>::err(code, msg)),
    )
        .into_response()
}

pub async fn jwt_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();

    // Cloudflare Zero Trust Access: when enabled, the login APIs
    // require a valid Access JWT even though they skip panel-session
    // auth below. This is what stops direct calls to the login APIs
    // (including over the panel's direct IP:port) from bypassing the
    // Access application that guards the /login page. No-op when the
    // feature is disabled.
    if crate::cf_access::cf_access_protected_path(&path) {
        let client_ip = crate::routes::helpers::extract_client_ip(
            req.headers(),
            req.extensions()
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|ci| ci.0),
        );
        if !state
            .check_rate_limit_ns("cf_access_ip", &client_ip, 60, 60)
            .await
        {
            return auth_reject(StatusCode::TOO_MANY_REQUESTS, 429, "请求过于频繁");
        }
        if let Err(msg) = crate::cf_access::verify_request(&state, req.headers()).await {
            return auth_reject(StatusCode::FORBIDDEN, 403, msg);
        }
    }

    if !path.starts_with("/api/") || should_skip(&path) {
        return next.run(req).await;
    }

    let header_token = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .map(|s| s.strip_prefix("Bearer ").unwrap_or(s).trim().to_string())
        .unwrap_or_default();
    // Authorization takes precedence for explicit API clients; browser clients
    // use the HttpOnly session cookie.
    let token = if header_token.is_empty() {
        extract_cookie_token(req.headers()).unwrap_or_default()
    } else {
        header_token
    };

    // Cross-origin browser requests are rejected (CSRF). WebView clients may
    // intentionally call a configured panel from another origin; that mode is
    // opted in by non-empty CORS_ALLOWED_ORIGINS.
    if !token.is_empty()
        && !request_origin_allowed(&req, &state.cfg.cors_allowed_origins)
        && cookie_csrf_rejected(&req)
    {
        return auth_reject(StatusCode::FORBIDDEN, 403, "跨站请求被拒绝");
    }

    if token.is_empty() {
        if allows_optional_auth(&path) {
            return next.run(req).await;
        }
        return auth_reject(StatusCode::UNAUTHORIZED, 401, "未登录或token已过期");
    }

    let Some(claims) = validate_token(&token, &state.jwt_secret) else {
        if allows_optional_auth(&path) {
            return next.run(req).await;
        }
        return auth_reject(StatusCode::UNAUTHORIZED, 401, "无效的token或token已过期");
    };

    let Ok(user_id) = claims.sub.parse::<i64>() else {
        if allows_optional_auth(&path) {
            return next.run(req).await;
        }
        return auth_reject(StatusCode::UNAUTHORIZED, 401, "无效的token或token已过期");
    };

    let Some(pwd_changed_at) = check_user_auth_state(&state, user_id, &claims) else {
        if allows_optional_auth(&path) {
            return next.run(req).await;
        }
        return auth_reject(StatusCode::UNAUTHORIZED, 401, "无效的token或token已过期");
    };

    if claims.role_id == 0 && pwd_changed_at == 0 && !allows_unchanged_admin_password(&path) {
        return auth_reject(StatusCode::FORBIDDEN, 403, "请先修改默认管理员密码");
    }

    if claims.role_id != 0 && !allows_non_admin(&path) {
        return auth_reject(StatusCode::FORBIDDEN, 403, "权限不足");
    }

    req.extensions_mut().insert(AuthUser {
        user_id,
        username: claims.user,
        role_id: claims.role_id,
    });
    req.extensions_mut().insert(SessionToken(token));

    next.run(req).await
}

pub(crate) fn check_user_auth_state(
    state: &AppState,
    user_id: i64,
    claims: &JwtClaims,
) -> Option<i64> {
    let conn = state.db.get().ok()?;
    let row: Option<(i32, i32, i64, i64)> = conn
        .query_row(
            "SELECT status, role_id, password_changed_at, token_version FROM \"user\" WHERE id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok();
    match row {
        Some((status, role_id, pwd_changed_at, token_version))
            if status == 1
                && role_id == claims.role_id
                && claims.iat_ms > pwd_changed_at
                && claims.token_version == token_version =>
        {
            Some(pwd_changed_at)
        }
        _ => None,
    }
}

fn allows_unchanged_admin_password(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/user/updatePassword"
            | "/api/v1/user/package"
            | "/api/v1/user/logout"
            | "/api/v1/config/get"
    )
}

fn should_skip(path: &str) -> bool {
    path.starts_with("/api/v1/open_api/")
        || path == "/api/v1/captcha/check"
        || path == "/api/v1/user/login"
        || path == "/api/v1/user/login/methods"
        || path == "/api/v1/user/passkey/status"
        || path == "/api/v1/user/passkey/login/begin"
        || path == "/api/v1/user/passkey/login/finish"
        || path == "/api/v1/user/github/status"
        || path == "/api/v1/user/github/login/begin"
        || path == "/api/v1/user/github/login/finish"
        || path == "/api/v1/public/config/get"
        || path == "/api/v1/public/version"
        || path == "/api/v1/public/status"
        || path == "/api/v1/public/status/history"
        || path == "/api/v1/public/status/ping-history"
        || path == "/api/v1/public/status/theme-config"
}

fn allows_optional_auth(path: &str) -> bool {
    path == "/api/v1/config/get"
}

fn allows_non_admin(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/config/get"
            | "/api/v1/user/updatePassword"
            | "/api/v1/user/logout"
            | "/api/v1/user/package"
            | "/api/v1/user/subscriptions"
            | "/api/v1/user/subscription/reset"
            | "/api/v1/user/subscription/traffic"
            | "/api/v1/user/totp/status"
            | "/api/v1/user/totp/setup/begin"
            | "/api/v1/user/totp/setup/confirm"
            | "/api/v1/user/totp/disable"
            | "/api/v1/user/totp/recovery/regenerate"
            | "/api/v1/tunnel/user/tunnel"
            | "/api/v1/forward/list"
            | "/api/v1/forward/create"
            | "/api/v1/forward/update"
            | "/api/v1/forward/delete"
            | "/api/v1/forward/force-delete"
            | "/api/v1/forward/pause"
            | "/api/v1/forward/resume"
            | "/api/v1/forward/diagnose"
            | "/api/v1/forward/diagnose/stream"
            | "/api/v1/forward/update-order"
            | "/api/v1/forward/batch-delete"
            | "/api/v1/forward/batch-pause"
            | "/api/v1/forward/batch-resume"
            | "/api/v1/forward/batch-redeploy"
            | "/api/v1/forward/batch-change-tunnel"
    )
}

#[cfg(test)]
mod tests {
    use super::{cookie_csrf_rejected, should_skip, SESSION_COOKIE_NAME};
    use axum::body::Body;
    use axum::http::Request;

    #[test]
    fn captcha_skip_is_exact_check_path_only() {
        assert!(should_skip("/api/v1/captcha/check"));
        // Prefix siblings must not bypass auth.
        assert!(!should_skip("/api/v1/captcha/verify"));
        assert!(!should_skip("/api/v1/captcha/check/extra"));
        assert!(!should_skip("/api/v1/captcha/"));
    }

    #[test]
    fn auth_reject_uses_matching_http_status() {
        assert_eq!(
            super::auth_reject(axum::http::StatusCode::UNAUTHORIZED, 401, "x").status(),
            axum::http::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            super::auth_reject(axum::http::StatusCode::FORBIDDEN, 403, "x").status(),
            axum::http::StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn request_is_secure_trusts_forwarded_proto_only_from_trusted_peer() {
        use axum::http::HeaderMap;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        let trusted = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234));
        let untrusted = Some(SocketAddr::new("192.0.2.10".parse().unwrap(), 1234));
        crate::routes::helpers::set_trusted_proxies(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        assert!(super::request_is_secure(&h, trusted));
        assert!(!super::request_is_secure(&h, untrusted));
        assert!(!super::request_is_secure(&h, None));
        h.insert("x-forwarded-proto", "http".parse().unwrap());
        assert!(!super::request_is_secure(&h, trusted));
    }

    #[test]
    fn cookie_csrf_referer_fallback_enforces_same_origin() {
        let mk_req = |referer: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/node/create")
                .header("host", "panel.example.com")
                .header("cookie", format!("{SESSION_COOKIE_NAME}=tok"))
                .header("referer", referer)
                .body(Body::empty())
                .unwrap()
        };
        assert!(!cookie_csrf_rejected(&mk_req("https://panel.example.com/nodes?tab=1")));
        assert!(cookie_csrf_rejected(&mk_req("https://evil.example.com/phish")));
        assert!(cookie_csrf_rejected(&mk_req("data:text/html,<form>")));
    }
}
