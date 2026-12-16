use axum::Json;
use flyx_common::api::ApiResponse;
use serde::Serialize;
use serde_json::Value;

pub type ApiResult<T = Value> = Json<ApiResponse<T>>;

pub fn ok<T: Serialize>(data: T) -> ApiResult<T> {
    Json(ApiResponse::ok(data))
}

pub fn ok_empty() -> ApiResult<Value> {
    Json(ApiResponse::<Value>::ok_empty())
}

pub fn err_msg(msg: impl Into<String>) -> ApiResult<Value> {
    Json(ApiResponse::err_default(msg))
}

pub fn err_code(code: i32, msg: impl Into<String>) -> ApiResult<Value> {
    Json(ApiResponse::err(code, msg))
}

pub fn str_field(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
            return s.trim().to_string();
        }
    }
    String::new()
}

pub fn opt_str_field(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(val) = v.get(*k) {
            if val.is_null() {
                return Some(String::new());
            }
            if let Some(s) = val.as_str() {
                return Some(s.trim().to_string());
            }
        }
    }
    None
}

pub fn i64_field(v: &Value, keys: &[&str], default: i64) -> i64 {
    for k in keys {
        if let Some(val) = v.get(*k) {
            if let Some(n) = val.as_i64() {
                return n;
            }
            if let Some(f) = val.as_f64() {
                return f as i64;
            }
            if let Some(s) = val.as_str() {
                if let Ok(n) = s.trim().parse::<i64>() {
                    return n;
                }
            }
        }
    }
    default
}

pub fn f64_field(v: &Value, keys: &[&str], default: f64) -> f64 {
    for k in keys {
        if let Some(val) = v.get(*k) {
            if let Some(f) = val.as_f64() {
                return f;
            }
            if let Some(s) = val.as_str() {
                if let Ok(f) = s.trim().parse::<f64>() {
                    return f;
                }
            }
        }
    }
    default
}

pub fn bool_field(v: &Value, keys: &[&str], default: bool) -> bool {
    for k in keys {
        if let Some(val) = v.get(*k) {
            if let Some(b) = val.as_bool() {
                return b;
            }
            if let Some(n) = val.as_i64() {
                return n != 0;
            }
            if let Some(s) = val.as_str() {
                let low = s.trim().to_ascii_lowercase();
                if low == "true" || low == "1" {
                    return true;
                }
                if low == "false" || low == "0" {
                    return false;
                }
            }
        }
    }
    default
}

pub fn i64_vec_field(v: &Value, key: &str) -> Vec<i64> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_i64().or_else(|| item.as_str()?.trim().parse().ok()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_port_ranges(spec: &str) -> Vec<(u16, u16)> {
    let mut ranges = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if start >= 1 && end >= start {
                    ranges.push((start, end));
                }
            }
        } else if let Ok(single) = p.parse::<u16>() {
            if single >= 1 {
                ranges.push((single, single));
            }
        }
    }
    if ranges.is_empty() {
        ranges.push((1000, 65535));
    }
    ranges
}

pub fn port_in_ranges(port: u16, spec: &str) -> bool {
    parse_port_ranges(spec)
        .into_iter()
        .any(|(s, e)| port >= s && port <= e)
}

pub fn random_token_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_tags_vec(raw: &str) -> Vec<String> {
    let t = raw.trim();
    if t.is_empty() {
        return Vec::new();
    }
    if let Ok(arr) = serde_json::from_str::<Vec<String>>(t) {
        return arr
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    t.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn encode_tags_field(req: &Value) -> String {
    match req.get("tags") {
        Some(Value::Array(arr)) => {
            let clean: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            serde_json::json!(clean).to_string()
        }
        Some(Value::String(s)) => {
            let clean = parse_tags_vec(s);
            if clean.is_empty() {
                String::new()
            } else {
                serde_json::json!(clean).to_string()
            }
        }
        _ => String::new(),
    }
}

pub fn compute_flow_limit_bytes(flow_gb: i64, flow_mib: i64) -> i64 {
    if flow_mib > 0 {
        flow_mib.saturating_mul(1024 * 1024)
    } else if flow_gb > 0 {
        flow_gb.saturating_mul(1024 * 1024 * 1024)
    } else {
        0
    }
}

pub use flyx_common::netsec::{fetch_target_ip_allowed, is_forbidden_ssrf_ip};

pub async fn resolve_public_host_port(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    resolve_fetch_host_port(host, port, false).await
}

/// Resolve a panel-fetch target. `allow_local` is the admin's explicit
/// `fetch_allow_local` opt-in for subscription/template/icon downloads:
/// loopback/private targets become reachable, while metadata and other
/// always-forbidden classes stay blocked (see netsec). Every DNS answer
/// is checked and the returned address is pinned by the caller, so a
/// rebinding answer cannot slip a second, unchecked address through.
pub async fn resolve_fetch_host_port(
    host: &str,
    port: u16,
    allow_local: bool,
) -> Result<std::net::SocketAddr, String> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return Err("目标主机不能为空".into());
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        if !fetch_target_ip_allowed(ip, allow_local) {
            return Err("禁止访问内网、回环或保留地址".into());
        }
        return Ok(std::net::SocketAddr::new(ip, port));
    }
    // Bound DNS resolution: lookup_host runs getaddrinfo on the blocking
    // pool, so an unresponsive resolver would otherwise pin threads and
    // request tasks indefinitely (forward create/update call this).
    let addrs = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        tokio::net::lookup_host((trimmed, port)),
    )
    .await
    .map_err(|_| "解析目标主机超时".to_string())?
    .map_err(|e| format!("解析目标主机失败: {e}"))?;
    let mut first_allowed = None;
    for a in addrs {
        if !fetch_target_ip_allowed(a.ip(), allow_local) {
            return Err("目标域名解析到内网或保留地址，已拒绝".into());
        }
        if first_allowed.is_none() {
            first_allowed = Some(a);
        }
    }
    first_allowed.ok_or_else(|| "无法解析目标主机".into())
}

pub async fn validate_public_http_target(
    raw: &str,
) -> Result<(reqwest::Url, String, std::net::SocketAddr), String> {
    validate_fetch_http_target(raw, false).await
}

pub async fn validate_fetch_http_target(
    raw: &str,
    allow_local: bool,
) -> Result<(reqwest::Url, String, std::net::SocketAddr), String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("URL 无效: {e}"))?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("仅支持 http/https 协议".into());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "URL 缺少主机名".to_string())?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let addr = resolve_fetch_host_port(&host, port, allow_local).await?;
    Ok((url, host, addr))
}

pub async fn validate_public_http_url(raw: &str) -> Result<reqwest::Url, String> {
    let (url, _, _) = validate_public_http_target(raw).await?;
    Ok(url)
}

fn build_pinned_public_client(
    host: &str,
    addr: std::net::SocketAddr,
    user_agent: Option<&str>,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(
            user_agent
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("flyx-panel/4.0"),
        );
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    if bare_host.parse::<std::net::IpAddr>().is_err() {
        builder = builder.resolve(bare_host, addr);
    }
    builder
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))
}

pub async fn fetch_public_http_bytes(
    raw_url: &str,
    user_agent: Option<&str>,
    max_bytes: usize,
) -> Result<(Vec<u8>, reqwest::header::HeaderMap), String> {
    fetch_http_bytes(raw_url, user_agent, max_bytes, false).await
}

/// Fetch with the admin `fetch_allow_local` opt-in applied to the
/// initial URL and every redirect hop.
pub async fn fetch_http_bytes(
    raw_url: &str,
    user_agent: Option<&str>,
    max_bytes: usize,
    allow_local: bool,
) -> Result<(Vec<u8>, reqwest::header::HeaderMap), String> {
    let mut current_url = raw_url.trim().to_string();
    for _hop in 0..=5 {
        let (url, host, addr) = validate_fetch_http_target(&current_url, allow_local).await?;
        let client = build_pinned_public_client(&host, addr, user_agent)?;
        let mut resp = client
            .get(url.clone())
            .send()
            .await
            .map_err(|e| format!("拉取请求失败: {e}"))?;

        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "重定向缺少 Location 头".to_string())?;
            let next_url = url
                .join(loc.trim())
                .map_err(|e| format!("重定向 URL 无效: {e}"))?;
            current_url = next_url.to_string();
            continue;
        }

        if !resp.status().is_success() {
            return Err(format!("上游返回 HTTP {}", resp.status()));
        }
        if let Some(len) = resp.content_length() {
            if len > max_bytes as u64 {
                return Err(format!("内容超过 {} 字节限制", max_bytes));
            }
        }
        let headers = resp.headers().clone();
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| format!("读取响应失败: {e}"))? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!("内容超过 {} 字节限制", max_bytes));
            }
            buf.extend_from_slice(&chunk);
        }
        return Ok((buf, headers));
    }
    Err("重定向次数过多".into())
}

pub async fn post_public_json(raw_url: &str, payload: &Value) -> Result<reqwest::StatusCode, String> {
    let (url, host, addr) = validate_public_http_target(raw_url).await?;
    let client = build_pinned_public_client(&host, addr, None)?;
    let resp = client
        .post(url)
        .json(payload)
        .send()
        .await
        .map_err(|e| format!("发送失败: {e}"))?;
    Ok(resp.status())
}

static TRUSTED_PROXIES: std::sync::RwLock<Option<Vec<std::net::IpAddr>>> =
    std::sync::RwLock::new(None);

pub fn set_trusted_proxies(proxies: Vec<std::net::IpAddr>) {
    if let Ok(mut guard) = TRUSTED_PROXIES.write() {
        *guard = Some(proxies);
    }
}

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        other => other,
    }
}

fn is_configured_trusted_proxy(ip: std::net::IpAddr) -> bool {
    let norm = normalize_ip(ip);
    if let Ok(guard) = TRUSTED_PROXIES.read() {
        if let Some(list) = guard.as_ref() {
            return list.iter().any(|p| normalize_ip(*p) == norm);
        }
    }
    norm.is_loopback()
}

pub fn extract_client_ip(
    headers: &axum::http::HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> String {
    let Some(peer_addr) = peer else {
        return "127.0.0.1".to_string();
    };
    let peer_ip = normalize_ip(peer_addr.ip());
    if is_configured_trusted_proxy(peer_ip) {
        if let Some(xff_raw) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            // Walk right-to-left: reverse proxies append on the right, so leftmost values can be spoofed.
            for part in xff_raw.rsplit(',') {
                if let Ok(ip) = part.trim().parse::<std::net::IpAddr>() {
                    let norm = normalize_ip(ip);
                    if !is_configured_trusted_proxy(norm) {
                        return norm.to_string();
                    }
                }
            }
        }
        if let Some(xri) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
        {
            if let Ok(ip) = xri.parse::<std::net::IpAddr>() {
                return normalize_ip(ip).to_string();
            }
        }
    }
    peer_ip.to_string()
}

pub fn billing_cycle_start_sec(reset_day: i64) -> i64 {
    use chrono::{Datelike, NaiveDate, Utc};
    let today = Utc::now().date_naive();
    let target_day = if reset_day <= 0 {
        1
    } else {
        reset_day.min(31) as u32
    };
    let days_in_month = |y: i32, m: u32| -> u32 {
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        NaiveDate::from_ymd_opt(ny, nm, 1)
            .and_then(|d| d.pred_opt())
            .map(|d| d.day())
            .unwrap_or(28)
    };
    let cur_eff = target_day.min(days_in_month(today.year(), today.month()));
    let start_date = if today.day() >= cur_eff {
        NaiveDate::from_ymd_opt(today.year(), today.month(), cur_eff).unwrap_or(today)
    } else {
        let (py, pm) = if today.month() == 1 {
            (today.year() - 1, 12)
        } else {
            (today.year(), today.month() - 1)
        };
        let prev_eff = target_day.min(days_in_month(py, pm));
        NaiveDate::from_ymd_opt(py, pm, prev_eff).unwrap_or(today)
    };
    start_date
        .and_hms_opt(0, 0, 0)
        .map(|dt| dt.and_utc().timestamp())
        .unwrap_or(0)
}

pub fn traffic_range_since_sec(range: &str) -> i64 {
    let now_sec = chrono::Utc::now().timestamp();
    let secs = match range.trim().to_ascii_lowercase().as_str() {
        "hour" | "1h" => 3_600,
        "6h" => 6 * 3_600,
        "12h" => 12 * 3_600,
        "7d" | "week" => 7 * 86_400,
        "30d" | "month" => 30 * 86_400,
        _ => 86_400,
    };
    now_sec - secs
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn extract_client_ip_handles_trusted_proxy_right_to_left_and_rejects_spoofs() {
        set_trusted_proxies(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "10.0.0.5".parse().unwrap(),
        ]);

        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "8.8.8.8, 203.0.113.9, 10.0.0.5".parse().unwrap());
        let trusted_peer = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345));
        assert_eq!(extract_client_ip(&h, trusted_peer), "203.0.113.9");

        // Untrusted peer (even RFC1918 if not configured) ignores XFF
        let untrusted_peer = Some(SocketAddr::new("192.168.1.50".parse().unwrap(), 12345));
        assert_eq!(extract_client_ip(&h, untrusted_peer), "192.168.1.50");

        // Missing peer ignores XFF
        assert_eq!(extract_client_ip(&h, None), "127.0.0.1");
    }
}
