use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use flyx_common::api::ApiResponse;
use serde::Serialize;
use serde_json::{json, Value};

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

// ---------------------------------------------------------------------------
// NDJSON diagnosis streaming (frontend: api/diagnosis-stream.ts)
//
// Wire format, one JSON object per line:
//   {"type":"start","data":{...meta,"total":N,"items":[skeletons]},"ts":ms}
//   {"type":"item","data":{"index":i,"result":{...},"progress":{...}},"ts":ms}
//   {"type":"done","data":{"progress":{...},"timedOut":bool},"ts":ms}
//   {"type":"error","data":{"code":c,"message":"..."},"ts":ms}
// Validation failures before the stream starts are returned as a plain
// HTTP error with a JSON {code,msg} body instead, so the frontend's
// designed fallback to the non-streaming endpoint kicks in.
// ---------------------------------------------------------------------------

/// Progress counters shared by the stream events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiagnosisProgress {
    pub total: usize,
    pub completed: usize,
    pub success: usize,
    pub failed: usize,
}

impl DiagnosisProgress {
    pub fn to_json(&self, timed_out: bool) -> Value {
        json!({
            "total": self.total,
            "completed": self.completed,
            "success": self.success,
            "failed": self.failed,
            "timedOut": timed_out,
        })
    }
}

/// Emits diagnosis events to the NDJSON stream. With no sender attached
/// (non-streaming endpoint) every emit is a no-op, so both endpoints run
/// the exact same probe code.
pub struct DiagnosisEmitter {
    tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    progress: DiagnosisProgress,
}

impl DiagnosisEmitter {
    pub fn detached() -> Self {
        Self {
            tx: None,
            progress: DiagnosisProgress::default(),
        }
    }

    pub fn attached(tx: tokio::sync::mpsc::UnboundedSender<String>) -> Self {
        Self {
            tx: Some(tx),
            progress: DiagnosisProgress::default(),
        }
    }

    pub fn progress(&self) -> DiagnosisProgress {
        self.progress
    }

    fn send(&self, event_type: &str, data: Value) {
        if let Some(tx) = &self.tx {
            let line = json!({
                "type": event_type,
                "data": data,
                "ts": chrono::Utc::now().timestamp_millis(),
            })
            .to_string();
            // A closed receiver means the client went away; probing
            // continues harmlessly and the results are discarded.
            let _ = tx.send(line);
        }
    }

    /// Announce the plan: total step count plus skeleton items the UI
    /// renders as "diagnosing" rows until each real item replaces one.
    pub fn start(&mut self, total: usize, meta: Value, skeletons: Vec<Value>) {
        self.progress.total = total;
        let mut data = match meta {
            Value::Object(map) => Value::Object(map),
            _ => json!({}),
        };
        if let Some(obj) = data.as_object_mut() {
            obj.insert("total".into(), json!(total));
            obj.insert("items".into(), json!(skeletons));
        }
        self.send("start", data);
    }

    /// Record one finished probe and stream it with fresh progress.
    pub fn item(&mut self, result: &Value) {
        let index = self.progress.completed;
        self.progress.completed += 1;
        if result.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
            self.progress.success += 1;
        } else {
            self.progress.failed += 1;
        }
        let progress = self.progress.to_json(false);
        self.send(
            "item",
            json!({ "index": index, "result": result, "progress": progress }),
        );
    }

    pub fn done(&self, timed_out: bool) {
        self.send(
            "done",
            json!({
                "progress": self.progress.to_json(timed_out),
                "timedOut": timed_out,
            }),
        );
    }

    pub fn error(&self, code: i32, message: &str) {
        self.send("error", json!({ "code": code, "message": message }));
    }
}

/// Turn the event channel into an NDJSON HTTP response. No buffering
/// proxies may hold lines back, hence X-Accel-Buffering: no.
pub fn ndjson_response(rx: tokio::sync::mpsc::UnboundedReceiver<String>) -> Response {
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|line| {
            (
                Ok::<_, std::io::Error>(axum::body::Bytes::from(format!("{line}\n"))),
                rx,
            )
        })
    });
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Pre-stream validation failure: real HTTP status + JSON body so the
/// frontend falls back to the non-streaming endpoint (which re-runs the
/// same validation and surfaces the message through the normal envelope).
pub fn api_error_response(code: i32, msg: impl Into<String>) -> Response {
    let status = match code {
        401 => StatusCode::UNAUTHORIZED,
        403 => StatusCode::FORBIDDEN,
        404 => StatusCode::NOT_FOUND,
        429 => StatusCode::TOO_MANY_REQUESTS,
        -2 => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    (status, Json(ApiResponse::<Value>::err(code, msg))).into_response()
}

pub fn diagnosis_stream_error(code: i32, msg: impl Into<String>) -> Response {
    api_error_response(code, msg)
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

/// Percent-encode one URL path segment. Beyond `urlencoding::encode`
/// this also encodes `.`, so a spliced value like `..` or `../x`
/// cannot traverse to a sibling API endpoint when the assembled URL
/// is parsed/normalized. Use for every id/name interpolated into a
/// request path (gist id, zone id, record id, ...).
pub fn encode_url_path_segment(segment: &str) -> String {
    urlencoding::encode(segment).replace('.', "%2E")
}

/// Shape checks applied to every panel fetch URL — the initial URL
/// and, via `fetch_http_bytes`, every redirect hop. Embedded
/// credentials are refused: they confuse host parsing
/// (`https://expected@evil/`), leak into logs, and no legitimate
/// subscription/template/icon source needs them. Custom ports stay
/// allowed here (subscription sources and the `fetch_allow_local`
/// Sub-Store opt-in routinely use them); the IP-class screen in
/// `resolve_fetch_host_port` is the SSRF boundary, and fixed-host
/// callers such as the Gist raw download apply their own
/// default-port-only rule on top.
fn validate_fetch_url_shape(url: &reqwest::Url) -> Result<(), String> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("仅支持 http/https 协议".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL 不得包含用户名或密码".into());
    }
    if url.host_str().is_none() {
        return Err("URL 缺少主机名".into());
    }
    Ok(())
}

pub async fn validate_fetch_http_target(
    raw: &str,
    allow_local: bool,
) -> Result<(reqwest::Url, String, std::net::SocketAddr), String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("URL 无效: {e}"))?;
    validate_fetch_url_shape(&url)?;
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
        // An env-configured proxy would resolve and dial outside the
        // pinned, checked address below, voiding the SSRF screen.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(FETCH_HOP_TIMEOUT_SECS))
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

/// Per-hop request timeout inside `fetch_http_bytes`.
const FETCH_HOP_TIMEOUT_SECS: u64 = 30;
/// Overall deadline for one fetch, all redirect hops and DNS
/// included. Without it, six hops at (4 s DNS + 30 s request)
/// could pin a refresh/template/icon request for ~3.5 minutes;
/// a legitimate multi-hop fetch answers each hop in well under
/// the per-hop bound, so 60 s total is still generous.
pub(crate) const FETCH_OVERALL_TIMEOUT_SECS: u64 = 60;

/// Fetch with the admin `fetch_allow_local` opt-in applied to the
/// initial URL and every redirect hop, under one overall deadline.
pub async fn fetch_http_bytes(
    raw_url: &str,
    user_agent: Option<&str>,
    max_bytes: usize,
    allow_local: bool,
) -> Result<(Vec<u8>, reqwest::header::HeaderMap), String> {
    tokio::time::timeout(
        std::time::Duration::from_secs(FETCH_OVERALL_TIMEOUT_SECS),
        fetch_http_bytes_inner(raw_url, user_agent, max_bytes, allow_local, false),
    )
    .await
    .map_err(|_| {
        format!("拉取超时（超过 {FETCH_OVERALL_TIMEOUT_SECS} 秒，含重定向与 DNS），已放弃")
    })?
}

/// HTTPS-only variant (every redirect hop must stay https unless
/// `allow_local_http` is set and the admin opted into local fetches).
/// Used by template and icon-library downloaders whose inputs were
/// validated as https URLs; a 302 to plain http must not downgrade.
pub async fn fetch_https_bytes(
    raw_url: &str,
    user_agent: Option<&str>,
    max_bytes: usize,
    allow_local: bool,
    allow_local_http: bool,
) -> Result<(Vec<u8>, reqwest::header::HeaderMap), String> {
    tokio::time::timeout(
        std::time::Duration::from_secs(FETCH_OVERALL_TIMEOUT_SECS),
        fetch_http_bytes_inner(
            raw_url,
            user_agent,
            max_bytes,
            allow_local,
            !(allow_local && allow_local_http),
        ),
    )
    .await
    .map_err(|_| {
        format!("拉取超时（超过 {FETCH_OVERALL_TIMEOUT_SECS} 秒，含重定向与 DNS），已放弃")
    })?
}

async fn fetch_http_bytes_inner(
    raw_url: &str,
    user_agent: Option<&str>,
    max_bytes: usize,
    allow_local: bool,
    require_https: bool,
) -> Result<(Vec<u8>, reqwest::header::HeaderMap), String> {
    let mut current_url = raw_url.trim().to_string();
    for _hop in 0..=5 {
        let (url, host, addr) = validate_fetch_http_target(&current_url, allow_local).await?;
        if require_https && url.scheme() != "https" {
            return Err("下载地址（含重定向）必须使用 https".to_string());
        }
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
    // DNS (4 s) + request (30 s) under one deadline, same shape
    // as fetch_http_bytes.
    tokio::time::timeout(
        std::time::Duration::from_secs(FETCH_HOP_TIMEOUT_SECS + 5),
        post_public_json_inner(raw_url, payload),
    )
    .await
    .map_err(|_| "发送超时，已放弃".to_string())?
}

async fn post_public_json_inner(raw_url: &str, payload: &Value) -> Result<reqwest::StatusCode, String> {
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

/// Append one streamed chunk refusing to grow past `cap`, so an
/// oversized external-API body is aborted while reading instead
/// of buffered whole by `resp.json()` (a request timeout bounds
/// time, not memory).
pub(crate) fn append_capped_bytes(buf: &mut Vec<u8>, chunk: &[u8], cap: usize) -> bool {
    if buf.len().saturating_add(chunk.len()) > cap {
        return false;
    }
    buf.extend_from_slice(chunk);
    true
}

/// Read a JSON response body with a hard byte cap. For fixed-host
/// external APIs (Turnstile, GitHub OAuth) whose replies are a
/// few hundred bytes; anything larger is an error, not a parse.
pub(crate) async fn read_capped_json(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Value, String> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err("外部服务响应过大".into());
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取外部服务响应失败: {e}"))?
    {
        if !append_capped_bytes(&mut buf, &chunk, max_bytes) {
            return Err("外部服务响应过大".into());
        }
    }
    serde_json::from_slice(&buf).map_err(|e| format!("外部服务响应不是合法 JSON: {e}"))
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

/// Whether forwarded headers (X-Forwarded-For/Host/Proto) from this
/// peer may be trusted: only a configured trusted proxy (loopback by
/// default, i.e. a same-host reverse proxy) qualifies.
pub fn peer_is_trusted_proxy(peer: Option<std::net::SocketAddr>) -> bool {
    peer.is_some_and(|a| is_configured_trusted_proxy(normalize_ip(a.ip())))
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

/// Effective traffic correction for the current billing cycle.
/// `traffic_adjust_period` records the billing-cycle start (epoch
/// seconds, as returned by billing_cycle_start_sec) the correction
/// was entered for — the UI copy is "填服务商显示的本期用量", i.e. a
/// current-period figure. Once the cycle rolls over the correction
/// expires instead of being added forever. Legacy rows with period = 0 are
/// stamped with the then-current cycle by the startup migration, so
/// they expire at the next rollover too.
pub fn effective_traffic_adjust(
    adjust_up: i64,
    adjust_down: i64,
    adjust_period: i64,
    cycle_start_sec: i64,
) -> (i64, i64) {
    if adjust_period == cycle_start_sec {
        (adjust_up, adjust_down)
    } else {
        (0, 0)
    }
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

    #[test]
    fn diagnosis_emitter_wire_format_and_progress() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let mut emitter = DiagnosisEmitter::attached(tx);
        emitter.start(
            2,
            serde_json::json!({ "tunnelName": "t1" }),
            vec![serde_json::json!({ "description": "a", "diagnosing": true })],
        );
        emitter.item(&serde_json::json!({ "success": true, "description": "a" }));
        emitter.item(&serde_json::json!({ "success": false, "description": "b" }));
        emitter.done(false);
        drop(emitter);

        let mut events = Vec::new();
        while let Ok(line) = rx.try_recv() {
            events.push(serde_json::from_str::<Value>(&line).unwrap());
        }
        assert_eq!(events.len(), 4);
        assert_eq!(events[0]["type"], "start");
        assert_eq!(events[0]["data"]["total"], 2);
        assert_eq!(events[0]["data"]["tunnelName"], "t1");
        assert_eq!(events[0]["data"]["items"][0]["diagnosing"], true);
        assert_eq!(events[1]["type"], "item");
        assert_eq!(events[1]["data"]["index"], 0);
        assert_eq!(events[1]["data"]["progress"]["completed"], 1);
        assert_eq!(events[1]["data"]["progress"]["success"], 1);
        assert_eq!(events[2]["data"]["index"], 1);
        assert_eq!(events[2]["data"]["progress"]["failed"], 1);
        assert_eq!(events[3]["type"], "done");
        assert_eq!(events[3]["data"]["progress"]["total"], 2);
        assert_eq!(events[3]["data"]["timedOut"], false);
        assert!(events.iter().all(|e| e["ts"].as_i64().unwrap_or(0) > 0));
    }

    #[test]
    fn diagnosis_emitter_detached_is_noop_but_counts() {
        let mut emitter = DiagnosisEmitter::detached();
        emitter.start(1, serde_json::json!({}), vec![]);
        emitter.item(&serde_json::json!({ "success": true }));
        emitter.done(true);
        assert_eq!(
            emitter.progress(),
            DiagnosisProgress {
                total: 1,
                completed: 1,
                success: 1,
                failed: 0
            }
        );
    }

    #[test]
    fn diagnosis_stream_error_maps_http_status() {
        assert_eq!(diagnosis_stream_error(403, "x").status(), StatusCode::FORBIDDEN);
        assert_eq!(
            diagnosis_stream_error(429, "x").status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            diagnosis_stream_error(-1, "x").status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            diagnosis_stream_error(-2, "x").status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn fetch_url_shape_rejects_userinfo_and_non_http() {
        let shape = |u: &str| validate_fetch_url_shape(&reqwest::Url::parse(u).unwrap());
        assert!(shape("https://example.com/sub").is_ok());
        // Custom ports stay allowed for subscription/local sources;
        // the resolved-IP screen is the boundary.
        assert!(shape("https://example.com:8443/sub").is_ok());
        assert!(shape("http://127.0.0.1:3001/sub").is_ok());
        for bad in [
            "https://user@example.com/sub",
            "https://user:pass@example.com/sub",
            "https://expected.example@evil.example/sub",
            "ftp://example.com/sub",
            "file:///etc/passwd",
        ] {
            assert!(shape(bad).is_err(), "expected {bad} to be refused");
        }
    }

    #[test]
    fn fetch_overall_deadline_bounds_all_hops() {
        // 6 hops x (4 s DNS + per-hop timeout) must not be the
        // worst case a caller can be pinned for.
        assert!(FETCH_OVERALL_TIMEOUT_SECS < 6 * (4 + FETCH_HOP_TIMEOUT_SECS));
        assert!(FETCH_OVERALL_TIMEOUT_SECS >= FETCH_HOP_TIMEOUT_SECS);
    }

    #[test]
    fn append_capped_bytes_enforces_cap() {
        let mut buf = Vec::new();
        assert!(append_capped_bytes(&mut buf, b"12345", 8));
        assert!(!append_capped_bytes(&mut buf, b"6789", 8));
        assert_eq!(buf, b"12345");
        assert!(append_capped_bytes(&mut buf, b"678", 8));
        assert_eq!(buf.len(), 8);
    }

    #[test]
    fn encode_url_path_segment_blocks_traversal() {
        assert_eq!(encode_url_path_segment("abc123_-"), "abc123_-");
        assert_eq!(encode_url_path_segment("a/b c"), "a%2Fb%20c");
        assert_eq!(encode_url_path_segment(".."), "%2E%2E");
        assert_eq!(encode_url_path_segment("../zones/x"), "%2E%2E%2Fzones%2Fx");
        assert_eq!(encode_url_path_segment("a?b#c"), "a%3Fb%23c");
    }

    #[test]
    fn traffic_adjust_expires_after_cycle_rollover() {
        let cycle = 1_700_000_000;
        assert_eq!(effective_traffic_adjust(10, 20, cycle, cycle), (10, 20));
        // Previous cycle / legacy unstamped: expired.
        assert_eq!(effective_traffic_adjust(10, 20, cycle - 2_592_000, cycle), (0, 0));
        assert_eq!(effective_traffic_adjust(10, 20, 0, cycle), (0, 0));
    }
}
