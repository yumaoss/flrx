use flyx_common::netsec::target_ip_allowed;
use flyx_common::protocol::{PingRequest, ServiceCheckRequest, TracerouteRequest};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout, Duration};

static TRACEROUTE_AVAILABLE: OnceLock<bool> = OnceLock::new();
static SAFE_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static PRIVATE_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn has_traceroute_bin() -> bool {
    *TRACEROUTE_AVAILABLE.get_or_init(|| {
        [
            "/usr/bin/traceroute",
            "/usr/sbin/traceroute",
            "/bin/traceroute",
            "/sbin/traceroute",
        ]
        .iter()
        .any(|p| Path::new(p).exists())
    })
}

/// DNS resolver enforcing the unified target policy (M5): every resolved
/// address must pass `target_ip_allowed` with the captured panel intent
/// and the agent-local policy, so hostname rebinding to metadata /
/// loopback / unauthorized private addresses fails at connect time.
#[derive(Debug, Clone)]
struct PolicyDnsResolver {
    panel_intent: bool,
    local_policy: bool,
}

impl reqwest::dns::Resolve for PolicyDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let (intent, policy) = (self.panel_intent, self.local_policy);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), 0)),
            )
            .await
            .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> {
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "DNS 解析超时",
                ))
            })??
            .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS 未返回可用地址",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            if addrs
                .iter()
                .any(|a| !target_ip_allowed(a.ip(), intent, policy))
            {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "目标地址不允许",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn build_probe_http_client(panel_intent: bool, local_policy: bool) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("flyx-agent/", env!("CARGO_PKG_VERSION")))
        .dns_resolver(std::sync::Arc::new(PolicyDnsResolver {
            panel_intent,
            local_policy,
        }))
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error(anyhow::anyhow!("重定向次数过多"));
            }
            let url = attempt.url();
            if !matches!(url.scheme(), "https" | "http") {
                return attempt.error(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "不支持的重定向协议",
                ));
            }
            // Literal-IP redirects bypass the DNS resolver; check here.
            if let Some(host) = url.host_str().map(str::trim) {
                let clean = host.trim_start_matches('[').trim_end_matches(']');
                if clean.eq_ignore_ascii_case("localhost")
                    || clean
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| !target_ip_allowed(ip, panel_intent, local_policy))
                {
                    return attempt.error(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "目标地址不允许",
                    ));
                }
            }
            attempt.follow()
        }))
        .build()
        .expect("failed to build probe HTTP client")
}

fn shared_http_client(panel_intent: bool) -> &'static reqwest::Client {
    // Private access needs panel intent AND the agent-local policy (M5);
    // the two cached clients differ only in that effective allowance.
    let local_policy = crate::config::allow_private_targets();
    if panel_intent && local_policy {
        PRIVATE_HTTP_CLIENT.get_or_init(|| build_probe_http_client(true, true))
    } else {
        SAFE_HTTP_CLIENT.get_or_init(|| build_probe_http_client(false, local_policy))
    }
}

pub async fn tcp_ping(req: PingRequest) -> serde_json::Value {
    let count = req.count.clamp(1, 20);
    let timeout_ms = req.timeout.clamp(200, 15000);
    let mut rtts = Vec::with_capacity(count);
    let mut success = 0usize;
    let mut last_err = String::new();

    let resolved = resolve_validated(&req.ip, req.port, req.allow_private, None).await;
    let target_addr = match resolved {
        Ok(addr) => addr,
        Err(err) => {
            return json!({
                "ip": req.ip,
                "port": req.port,
                "success": false,
                "errorMessage": err,
                "averageTime": 0.0,
                "packetLoss": 100.0
            });
        }
    };
    for _ in 0..count {
        let start = Instant::now();
        match timeout(
            Duration::from_millis(timeout_ms),
            TcpStream::connect(target_addr),
        )
        .await
        {
            Ok(Ok(_stream)) => {
                success += 1;
                rtts.push(start.elapsed().as_secs_f64() * 1000.0);
            }
            Ok(Err(e)) => {
                last_err = e.to_string();
            }
            Err(_) => {
                last_err = "连接超时".to_string();
            }
        }
    }

    let avg = if rtts.is_empty() {
        0.0
    } else {
        rtts.iter().sum::<f64>() / rtts.len() as f64
    };
    let loss = ((count - success) as f64 / count as f64) * 100.0;

    let min_time = rtts
        .iter()
        .copied()
        .reduce(f64::min)
        .unwrap_or(0.0);
    let max_time = rtts
        .iter()
        .copied()
        .reduce(f64::max)
        .unwrap_or(0.0);

    json!({
        "ip": req.ip,
        "port": req.port,
        "success": success > 0,
        "averageTime": (avg * 100.0).round() / 100.0,
        "packetLoss": (loss * 100.0).round() / 100.0,
        "minTime": min_time,
        "maxTime": max_time,
        "errorMessage": if success > 0 { String::new() } else { last_err },
    })
}

pub async fn udp_ping(req: PingRequest) -> serde_json::Value {
    let target_addr = match resolve_validated(&req.ip, req.port, req.allow_private, None).await {
        Ok(addr) => addr,
        Err(err) => {
            return json!({
                "ip": req.ip,
                "port": req.port,
                "success": false,
                "errorMessage": err,
                "averageTime": 0.0,
                "packetLoss": 100.0
            });
        }
    };
    let bind_addr = if target_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let start = Instant::now();
    let ok = match UdpSocket::bind(bind_addr).await {
        Ok(sock) => sock.connect(target_addr).await.is_ok(),
        Err(_) => false,
    };
    let ms = (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    json!({
        "ip": req.ip,
        "port": req.port,
        "success": ok,
        "averageTime": ms,
        "packetLoss": if ok { 0.0 } else { 100.0 },
        "errorMessage": if ok { "" } else { "UDP socket connect failed" }
    })
}

pub async fn traceroute(req: TracerouteRequest) -> serde_json::Value {
    let max_hops = if req.hops == 0 { 24 } else { req.hops.min(35) };
    let ip = req.ip.trim();
    if !is_valid_probe_host(ip) {
        return json!({ "success": false, "ip": ip, "hops": [], "route": "", "error": "非法探测目标" });
    }
    // Resolve once, validate every answer, and hand the external tool
    // only the validated IP literal (M22): passing the hostname would
    // let a TTL=0 rebinding answer steer it to a private address.
    let target_ip = match resolve_validated(ip, 0, req.allow_private, Some(req.ipv6)).await {
        Ok(addr) => addr.ip(),
        Err(err) => {
            return json!({ "success": false, "ip": ip, "hops": [], "route": "", "error": err });
        }
    };

    if !crate::privs::has_cap_mask(crate::privs::MASK_NET_RAW)
        && crate::root_daemon::socket_available()
    {
        let out = match timeout(
            Duration::from_secs(22),
            crate::root_daemon::probe_traceroute_via_daemon(target_ip, max_hops),
        )
        .await
        {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                let msg = e.to_string();
                let err = if msg.contains("超时") {
                    "traceroute 超时".to_string()
                } else {
                    msg
                };
                return json!({ "success": false, "ip": ip, "hops": [], "route": "", "error": err });
            }
            Err(_) => {
                return json!({ "success": false, "ip": ip, "hops": [], "route": "", "error": "traceroute 超时" });
            }
        };
        return traceroute_result_json(
            ip,
            &out.stdout,
            &out.stderr,
            out.success(),
            match out.exit_code {
                Some(c) => format!("traceroute exited with code {c}"),
                None => "traceroute exited with signal".to_string(),
            },
        );
    }

    let tool = if has_traceroute_bin() { "traceroute" } else { "tracepath" };
    if tool == "traceroute" && !crate::privs::has_cap_mask(crate::privs::MASK_NET_RAW) {
        return json!({
            "success": false,
            "ip": ip,
            "hops": [],
            "route": "",
            "error": format!(
                "root daemon 不可用（{}），agent 无 CAP_NET_RAW，无法执行 traceroute；请检查 flyx-agent-rootd.service",
                crate::root_daemon::ROOT_DAEMON_SOCKET
            )
        });
    }
    // traceroute receives ICMP replies on a raw socket (NET_RAW);
    // tracepath is unprivileged (UDP + IP_RECVERR) and gets nothing.
    let mask = if tool == "traceroute" {
        crate::privs::MASK_NET_RAW
    } else {
        crate::privs::MASK_NONE
    };
    let mut cmd = match crate::privs::helper_tokio(tool, mask) {
        Ok(mut c) => {
            c.args(traceroute_args(target_ip, max_hops, tool == "traceroute"));
            c
        }
        Err(e) => {
            return json!({ "success": false, "ip": ip, "hops": [], "route": "", "error": e.to_string() });
        }
    };
    cmd.kill_on_drop(true);

    match timeout(Duration::from_secs(20), cmd.output()).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            traceroute_result_json(
                ip,
                &stdout,
                &stderr,
                out.status.success(),
                format!("traceroute exited with {}", out.status),
            )
        }
        Ok(Err(e)) => json!({ "success": false, "ip": ip, "hops": [], "error": e.to_string() }),
        Err(_) => json!({ "success": false, "ip": ip, "hops": [], "error": "traceroute 超时" }),
    }
}

fn traceroute_result_json(
    ip: &str,
    stdout: &str,
    stderr: &str,
    exit_ok: bool,
    exit_desc: String,
) -> serde_json::Value {
    let hops: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|line| {
            let t = line.trim();
            let first = t.split_whitespace().next()?;
            let hop_num = first.trim_end_matches(':').parse::<i32>().ok()?;
            let hop_ip = t
                .split_whitespace()
                .skip(1)
                .find(|tok| tok.parse::<IpAddr>().is_ok())
                .unwrap_or("*")
                .to_string();
            Some(json!({ "hop": hop_num, "ip": hop_ip, "raw": t }))
        })
        .collect();
    let ok = exit_ok || !hops.is_empty();
    json!({
        "success": ok,
        "ip": ip,
        "hops": hops,
        "raw": stdout,
        "error": if ok { String::new() } else if !stderr.is_empty() { stderr.trim().to_string() } else { exit_desc }
    })
}

pub async fn service_monitor_check(req: ServiceCheckRequest) -> serde_json::Value {
    let timeout_ms = req.timeout.clamp(500, 15000);
    let start = Instant::now();
    let check_type = req.check_type.trim().to_ascii_lowercase();
    let (ok, error_msg) = match check_type.as_str() {
        "tcp" => {
            let port = if req.port == 0 { 80 } else { req.port };
            match resolve_validated(&req.target, port, req.allow_private, None).await {
                Ok(addr) => match timeout(
                    Duration::from_millis(timeout_ms),
                    TcpStream::connect(addr),
                )
                .await
                {
                    Ok(Ok(_)) => (true, String::new()),
                    Ok(Err(e)) => (false, e.to_string()),
                    Err(_) => (false, "TCP 超时".to_string()),
                },
                Err(e) => (false, e),
            }
        }
        "icmp" => {
            let target = req.target.trim();
            if !is_valid_probe_host(target) {
                (false, "非法 ICMP 目标".to_string())
            } else {
                // Resolve+validate once; ping only the IP literal (M22).
                match resolve_validated(target, 0, req.allow_private, None).await {
                    Err(reason) => (false, reason),
                    Ok(addr) => {
                        if !crate::privs::has_cap_mask(crate::privs::MASK_NET_RAW) {
                            if !crate::root_daemon::socket_available() {
                                return json!({
                                    "serviceId": req.service_id,
                                    "success": false,
                                    "latencyMs": 0,
                                    "errorMessage": format!(
                                        "root daemon 不可用（{}），agent 无 CAP_NET_RAW，无法执行 ICMP 探测",
                                        crate::root_daemon::ROOT_DAEMON_SOCKET
                                    )
                                });
                            }
                            let res = timeout(
                                Duration::from_millis(timeout_ms.saturating_add(4000)),
                                crate::root_daemon::probe_ping_via_daemon(addr.ip(), timeout_ms),
                            )
                            .await;
                            match res {
                                Ok(Ok(o)) if o.success() => (true, String::new()),
                                Ok(Ok(_)) => (false, "ICMP 无响应".to_string()),
                                Ok(Err(e)) => {
                                    let msg = e.to_string();
                                    if msg.contains("超时") {
                                        (false, "ICMP 超时".to_string())
                                    } else {
                                        (false, msg)
                                    }
                                }
                                Err(_) => (false, "ICMP 超时".to_string()),
                            }
                        } else {
                            let mut cmd = match crate::privs::helper_tokio(
                                "ping",
                                crate::privs::MASK_NET_RAW,
                            ) {
                                Ok(c) => c,
                                Err(e) => {
                                    return json!({
                                        "serviceId": req.service_id,
                                        "success": false,
                                        "latencyMs": 0,
                                        "errorMessage": e.to_string()
                                    });
                                }
                            };
                            let wait_secs = ((timeout_ms + 999) / 1000).clamp(1, 60);
                            cmd.args(ping_args(addr.ip(), wait_secs)).kill_on_drop(true);
                            let out =
                                timeout(Duration::from_millis(timeout_ms + 1000), cmd.output()).await;
                            match out {
                                Ok(Ok(o)) if o.status.success() => (true, String::new()),
                                Ok(Ok(_)) => (false, "ICMP 无响应".to_string()),
                                Ok(Err(e)) => (false, e.to_string()),
                                Err(_) => (false, "ICMP 超时".to_string()),
                            }
                        }
                    }
                }
            }
        }
        "http" | "https" => {
            let target = req.target.trim();
            let raw_url = if target.starts_with("http://") || target.starts_with("https://") {
                target.to_string()
            } else if check_type == "https" {
                format!("https://{target}")
            } else {
                format!("http://{target}")
            };
            let parsed_url = url::Url::parse(&raw_url).map(|mut u| {
                if u.port().is_none() && req.port > 0 {
                    let is_default = (u.scheme() == "http" && req.port == 80)
                        || (u.scheme() == "https" && req.port == 443);
                    if !is_default {
                        let _ = u.set_port(Some(req.port));
                    }
                }
                u
            });
            match parsed_url {
                Err(e) => (false, format!("非法 URL: {e}")),
                Ok(parsed) => {
                    let mut bad_reason: Option<String> = None;
                    if !matches!(parsed.scheme(), "http" | "https") {
                        bad_reason = Some("仅支持 http/https 协议".to_string());
                    } else if let Some(host) = parsed.host_str().map(str::trim) {
                        let clean = host.trim_start_matches('[').trim_end_matches(']');
                        let local_policy = crate::config::allow_private_targets();
                        if clean.eq_ignore_ascii_case("localhost")
                            || clean.parse::<IpAddr>().is_ok_and(|ip| {
                                !target_ip_allowed(ip, req.allow_private, local_policy)
                            })
                        {
                            bad_reason = Some("目标地址不允许".to_string());
                        }
                    } else {
                        bad_reason = Some("URL 缺少主机名".to_string());
                    }
                    if let Some(reason) = bad_reason {
                        (false, reason)
                    } else {
                        let client = shared_http_client(req.allow_private);
                        match client
                            .get(parsed)
                            .timeout(Duration::from_millis(timeout_ms))
                            .send()
                            .await
                        {
                            Ok(r) => {
                                let ok = r.status().as_u16() < 500;
                                let msg = if ok {
                                    String::new()
                                } else {
                                    format!("HTTP {}", r.status())
                                };
                                (ok, msg)
                            }
                            Err(e) => (false, e.to_string()),
                        }
                    }
                }
            }
        }
        other => (false, format!("未知探测类型: {other}")),
    };
    let latency_ms = (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    json!({
        "serviceId": req.service_id,
        "success": ok,
        "latencyMs": latency_ms,
        "errorMessage": error_msg
    })
}

/// Resolve a probe target and validate EVERY answer against the unified
/// policy (M5/M22): a mixed public+private answer set is rejected whole,
/// so rebinding cannot smuggle a forbidden address past the check.
/// `prefer_ipv6` pins the address family for external tools.
async fn resolve_validated(
    host: &str,
    port: u16,
    panel_intent: bool,
    prefer_ipv6: Option<bool>,
) -> Result<SocketAddr, String> {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return Err("目标地址不允许".to_string());
    }
    let local_policy = crate::config::allow_private_targets();
    let addrs: Vec<SocketAddr> = if let Ok(ip) = h.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let lookup = format!("{h}:{port}");
        let resolved = timeout(Duration::from_secs(5), tokio::net::lookup_host(&lookup))
            .await
            .map_err(|_| "DNS 解析超时".to_string())?
            .map_err(|e| format!("DNS 解析失败: {e}"))?;
        resolved.collect()
    };
    if addrs.is_empty() {
        return Err("无可用解析结果".to_string());
    }
    if addrs
        .iter()
        .any(|a| !target_ip_allowed(a.ip(), panel_intent, local_policy))
    {
        return Err("目标地址不允许".to_string());
    }
    let chosen = match prefer_ipv6 {
        Some(true) => addrs.iter().find(|a| a.is_ipv6()).or_else(|| addrs.first()),
        Some(false) => addrs.iter().find(|a| a.is_ipv4()).or_else(|| addrs.first()),
        None => addrs.first(),
    };
    chosen.copied().ok_or_else(|| "无可用解析结果".to_string())
}

/// External-tool arguments: always a validated IP literal plus an
/// explicit address-family flag, never a hostname (M22).
pub(crate) fn ping_args(ip: IpAddr, timeout_secs: u64) -> Vec<String> {
    vec![
        if ip.is_ipv6() { "-6" } else { "-4" }.to_string(),
        "-c".into(),
        "1".into(),
        "-W".into(),
        timeout_secs.clamp(1, 60).to_string(),
        "--".into(),
        ip.to_string(),
    ]
}

pub(crate) fn traceroute_args(ip: IpAddr, max_hops: usize, is_traceroute: bool) -> Vec<String> {
    let mut args = vec![
        if ip.is_ipv6() { "-6" } else { "-4" }.to_string(),
        "-n".into(),
        "-m".into(),
        max_hops.to_string(),
    ];
    if is_traceroute {
        args.extend(["-w".into(), "1".into(), "-q".into(), "1".into()]);
    }
    args.push("--".into());
    args.push(ip.to_string());
    args
}

fn is_valid_probe_host(raw: &str) -> bool {
    let s = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    !s.starts_with('-')
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probes_block_loopback_when_allow_private_is_false() {
        let ping_req: PingRequest =
            serde_json::from_value(json!({ "ip": "127.0.0.1", "port": 80 })).unwrap();
        assert!(!ping_req.allow_private, "allow_private must default to false");

        let tcp_res = tcp_ping(ping_req.clone()).await;
        assert_eq!(tcp_res["success"], false);
        assert_eq!(tcp_res["errorMessage"], "目标地址不允许");

        let udp_res = udp_ping(ping_req).await;
        assert_eq!(udp_res["success"], false);
        assert_eq!(udp_res["errorMessage"], "目标地址不允许");

        let svc_req: ServiceCheckRequest = serde_json::from_value(json!({
            "type": "http",
            "target": "http://169.254.169.254/latest/meta-data"
        }))
        .unwrap();
        let svc_res = service_monitor_check(svc_req).await;
        assert_eq!(svc_res["success"], false);
        assert_eq!(svc_res["errorMessage"], "目标地址不允许");
    }

    #[test]
    fn external_tool_args_contain_only_ip_literal_and_family() {
        let v4: IpAddr = "198.51.100.2".parse().unwrap();
        let args = ping_args(v4, 2);
        assert_eq!(args[0], "-4");
        assert_eq!(args.last().unwrap(), "198.51.100.2");
        assert!(args.iter().all(|a| !a.contains("example")));

        let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let args = traceroute_args(v6, 24, true);
        assert_eq!(args[0], "-6");
        assert_eq!(args.last().unwrap(), "2606:4700:4700::1111");
        let args = traceroute_args(v4, 24, false);
        assert_eq!(args[0], "-4");
        assert_eq!(args.last().unwrap(), "198.51.100.2");
    }

    #[tokio::test]
    async fn panel_intent_alone_cannot_authorize_private_or_metadata() {
        // allowPrivate=true from the panel, but the agent-local policy is
        // off by default: private and metadata targets stay blocked (M5).
        let _policy_guard = crate::config::POLICY_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::config::reset_allow_private_targets_for_test();
        let req: PingRequest = serde_json::from_value(json!({
            "ip": "192.168.1.1", "port": 80, "allowPrivate": true
        }))
        .unwrap();
        let res = tcp_ping(req).await;
        assert_eq!(res["success"], false);
        assert_eq!(res["errorMessage"], "目标地址不允许");

        let req: PingRequest = serde_json::from_value(json!({
            "ip": "169.254.169.254", "port": 80, "allowPrivate": true
        }))
        .unwrap();
        let res = tcp_ping(req).await;
        assert_eq!(res["success"], false);
        assert_eq!(res["errorMessage"], "目标地址不允许");
    }
}
