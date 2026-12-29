//! Managed one-shot iperf3 bandwidth tests between panel nodes
//! (route B: panel-orchestrated, no resident iperf3 service).
//!
//! Supply chain: ESnet publishes no Linux binaries, only the source
//! tarball + SHA-256. flrx builds static musl binaries from the
//! pinned official source (see `scripts/build-iperf3.sh`), attaches
//! them to every flrx release, and pins the artifact hashes here.
//! The agent verifies the downloaded/cached binary against the
//! compiled-in pin for its architecture before executing it, so a
//! compromised panel or download channel cannot substitute another
//! binary: the panel-supplied `KernelDownload.sha256` must equal
//! the pin, and the file content must hash to the pin.
//!
//! The binary lives isolated under `<agent data dir>/iperf3/`,
//! never touches a system iperf3, never binds the default 5201,
//! and is only ever run as a one-shot server (random high port,
//! `--one-off`, hard TTL) or a bounded client with whitelisted
//! parameters passed as an exec argument array (no shell).

use crate::netsec::{is_always_forbidden_ip, is_private_ip};
use crate::protocol::KernelDownload;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Pinned iperf3 version (official ESnet release).
pub const IPERF3_VERSION: &str = "3.22.2";
/// Official SHA-256 of `iperf-3.22.2.tar.gz` from downloads.es.net.
pub const IPERF3_SOURCE_SHA256: &str =
    "b9c1cc6c7e16152e0fff7921bd3a88d9d242c4670edf4df6ef815e89d9b260a4";
/// SHA-256 of the flrx-built static musl artifact
/// `iperf3-3.22.2-linux-amd64` (scripts/build-iperf3.sh).
pub const IPERF3_SHA256_AMD64: &str =
    "190d932b259dfae22eca39bf5b0d778c010f5beb26498d359c266da3a2bc2393";
/// SHA-256 of the flrx-built static musl artifact
/// `iperf3-3.22.2-linux-arm64` (scripts/build-iperf3.sh).
pub const IPERF3_SHA256_ARM64: &str =
    "b6c5723407542fd83606908d8039f187065a649855c58d20ea014e44fd99c97f";

/// Release asset name for an arch (`amd64` | `arm64`).
pub fn iperf3_asset_name(arch: &str) -> Option<String> {
    match arch {
        "amd64" | "arm64" => Some(format!("iperf3-{IPERF3_VERSION}-linux-{arch}")),
        _ => None,
    }
}

/// Compiled-in artifact pin for an arch (`amd64` | `arm64`).
pub fn iperf3_pinned_sha256(arch: &str) -> Option<&'static str> {
    match arch {
        "amd64" => Some(IPERF3_SHA256_AMD64),
        "arm64" => Some(IPERF3_SHA256_ARM64),
        _ => None,
    }
}

/// GitHub release download URL template for the artifacts. The
/// `{ARCH}` placeholder is expanded by the agent's KernelDownload
/// machinery; the tag is the panel's own flrx version, whose
/// release must carry the exact pinned artifacts (see the release
/// procedure in scripts/build-iperf3.sh).
pub fn iperf3_download_url(panel_version: &str) -> String {
    let v = panel_version.trim().trim_start_matches('v');
    format!(
        "https://github.com/yumaoss/flrx/releases/download/v{v}/iperf3-{IPERF3_VERSION}-linux-{{ARCH}}"
    )
}

/// Build the KernelDownload spec the panel sends to an agent.
/// `panel_tokens` stays empty here; the panel fills it (after
/// caching the file) only for `download_via_panel` nodes.
pub fn iperf3_download_spec(panel_version: &str) -> KernelDownload {
    let mut sha256 = std::collections::HashMap::new();
    sha256.insert("amd64".to_string(), IPERF3_SHA256_AMD64.to_string());
    sha256.insert("arm64".to_string(), IPERF3_SHA256_ARM64.to_string());
    KernelDownload {
        url: iperf3_download_url(panel_version),
        checksum_url: String::new(),
        archive: "raw".to_string(),
        bin_name: "iperf3".to_string(),
        arch_map: Default::default(),
        sha256,
        github: None,
        panel_tokens: Default::default(),
    }
}

// ─── Parameter whitelist ──────────────────────────────────────────────

pub const IPERF_MIN_DURATION_SECS: u32 = 5;
pub const IPERF_MAX_DURATION_SECS: u32 = 30;
pub const IPERF_MAX_PARALLEL: u32 = 8;
/// UDP target-rate ceiling. UDP tests are rate-limited by design
/// (iperf3 `-b`); an unbounded UDP blast is never offered.
pub const IPERF_MAX_UDP_MBPS: u32 = 10_000;
pub const IPERF_DEFAULT_UDP_MBPS: u32 = 100;
/// One-shot server hard lifetime ceiling (seconds). The panel
/// starts the server immediately before the client, so the public
/// exposure window is this at most, usually the test duration.
pub const IPERF_SERVER_MAX_TTL_SECS: u32 = 60;
/// Server-side idle bound: in one-off mode the server exits if no
/// client connects within this window, so an unprotected target
/// does not sit listening for the whole TTL. The panel dispatches
/// the client immediately after server start (binary pre-warmed),
/// so this is generous for the legitimate path.
pub const IPERF_SERVER_IDLE_TIMEOUT_SECS: u32 = 15;
/// Server-side test-duration ceiling (`--server-max-duration`):
/// the legitimate client duration plus setup grace. A third party
/// reaching an unprotected one-shot server cannot run a longer
/// test than the panel asked for.
pub const IPERF_SERVER_MAX_DURATION_SECS: u32 = IPERF_MAX_DURATION_SECS + 5;
/// Server-side aggregate bitrate ceiling in Mbps
/// (`--server-bitrate-limit`): aborts a test whose specified or
/// averaged rate exceeds it. UDP tests derive a tighter limit
/// from their whitelisted rate x parallel; TCP is intentionally
/// unrated for the legitimate client, so the ceiling sits above
/// plausible node links (100 Gbps) and only bounds abuse.
pub const IPERF_SERVER_MAX_BITRATE_MBPS: u32 = 100_000;
/// Random high-port range for the one-shot server. Avoids the
/// iperf3 default 5201, the kernel stats range (29100-29200) and
/// privileged/well-known ports.
pub const IPERF_PORT_RANGE_START: u16 = 32000;
pub const IPERF_PORT_RANGE_END: u16 = 60000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IperfParams {
    /// `"upload"` (source -> target) | `"download"` (target -> source, `-R`)
    pub direction: String,
    pub duration_secs: u32,
    pub parallel: u32,
    /// `"tcp"` | `"udp"`
    pub protocol: String,
    /// UDP only: target rate in Mbps (ignored for TCP).
    #[serde(default)]
    pub udp_bandwidth_mbps: u32,
    /// `"auto"` (dual-stack, panel picks the target address) |
    /// `"ipv4"` | `"ipv6"`
    pub ip_version: String,
}

impl Default for IperfParams {
    fn default() -> Self {
        Self {
            direction: "upload".into(),
            duration_secs: 10,
            parallel: 1,
            protocol: "tcp".into(),
            udp_bandwidth_mbps: IPERF_DEFAULT_UDP_MBPS,
            ip_version: "auto".into(),
        }
    }
}

impl IperfParams {
    /// Validate against the whitelist. Called by the panel before
    /// creating a task and again by the agent before exec, so a
    /// compromised panel still cannot widen the parameter space.
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.direction.as_str(), "upload" | "download") {
            bail!("iperf 方向无效: {}（须为 upload/download）", self.direction);
        }
        if !(IPERF_MIN_DURATION_SECS..=IPERF_MAX_DURATION_SECS).contains(&self.duration_secs) {
            bail!(
                "iperf 时长须在 {IPERF_MIN_DURATION_SECS}-{IPERF_MAX_DURATION_SECS} 秒之间: {}",
                self.duration_secs
            );
        }
        if !(1..=IPERF_MAX_PARALLEL).contains(&self.parallel) {
            bail!("iperf 并行流须在 1-{IPERF_MAX_PARALLEL} 之间: {}", self.parallel);
        }
        if !matches!(self.protocol.as_str(), "tcp" | "udp") {
            bail!("iperf 协议无效: {}（须为 tcp/udp）", self.protocol);
        }
        if self.protocol == "udp"
            && !(1..=IPERF_MAX_UDP_MBPS).contains(&self.udp_bandwidth_mbps)
        {
            bail!(
                "iperf UDP 带宽须在 1-{IPERF_MAX_UDP_MBPS} Mbps 之间: {}",
                self.udp_bandwidth_mbps
            );
        }
        if !matches!(self.ip_version.as_str(), "auto" | "ipv4" | "ipv6") {
            bail!("iperf IP 版本无效: {}（须为 auto/ipv4/ipv6）", self.ip_version);
        }
        Ok(())
    }

    pub fn is_udp(&self) -> bool {
        self.protocol == "udp"
    }
    pub fn is_download(&self) -> bool {
        self.direction == "download"
    }

    /// `--server-max-duration` for this test: client duration
    /// plus grace, never above the hard ceiling.
    pub fn server_max_duration_secs(&self) -> u32 {
        (self.duration_secs + 5).min(IPERF_SERVER_MAX_DURATION_SECS)
    }

    /// `--server-bitrate-limit` (Mbps) for this test. UDP: the
    /// whitelisted per-stream rate x parallel streams, +25%
    /// averaging margin. TCP: the hard ceiling (TCP tests are
    /// unrated by design; the ceiling only bounds a third party
    /// who reaches an unprotected one-shot server first).
    pub fn server_bitrate_limit_mbps(&self) -> u32 {
        if self.is_udp() {
            let aggregate = self
                .udp_bandwidth_mbps
                .saturating_mul(self.parallel.max(1));
            aggregate
                .saturating_mul(5)
                .div_ceil(4)
                .clamp(1, IPERF_SERVER_MAX_BITRATE_MBPS)
        } else {
            IPERF_SERVER_MAX_BITRATE_MBPS
        }
    }
}

// ─── Wire protocol ────────────────────────────────────────────────────

/// Panel -> either agent: download/verify the pinned binary ahead
/// of the test, so a slow first download never eats into the
/// one-shot server's exposure window (or its TTL).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IperfPrepareRequest {
    pub download: KernelDownload,
}

impl std::fmt::Debug for IperfPrepareRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IperfPrepareRequest")
            .field("download", &self.download)
            .finish()
    }
}

/// Panel -> target agent: start the one-shot server on `port`
/// (panel-allocated random high port so the temporary firewall
/// managed-port can be synced before the server listens).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IperfServerRequest {
    pub task_id: i64,
    pub port: u16,
    /// Hard lifetime in seconds (agent clamps to
    /// [`IPERF_SERVER_MAX_TTL_SECS`]); the server is force-killed
    /// when it expires even if no client ever connected.
    #[serde(default)]
    pub ttl_secs: u32,
    /// `"auto"` | `"ipv4"` | `"ipv6"`: bind family. `auto` binds
    /// dual-stack (iperf3 default).
    #[serde(default)]
    pub ip_version: String,
    /// Source node IPs the temporary firewall rule allows. Carried
    /// for agent-side logging/audit; enforcement is the firewall
    /// managed-port (iperf3 itself has no source ACL).
    #[serde(default)]
    pub expected_source_ips: Vec<String>,
    /// Server-side limits derived by the panel from the validated
    /// test params (`--server-max-duration` /
    /// `--server-bitrate-limit`). 0 = agent default ceiling; the
    /// agent clamps both to the compiled-in hard caps regardless
    /// of what the panel sends, so a compromised panel cannot
    /// widen the exposure either.
    #[serde(default)]
    pub max_duration_secs: u32,
    #[serde(default)]
    pub max_bitrate_mbps: u32,
    pub download: KernelDownload,
}

// Manual Debug: download may carry panel tokens (credentials).
impl std::fmt::Debug for IperfServerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IperfServerRequest")
            .field("task_id", &self.task_id)
            .field("port", &self.port)
            .field("ttl_secs", &self.ttl_secs)
            .field("ip_version", &self.ip_version)
            .field("expected_source_ips", &self.expected_source_ips)
            .field("max_duration_secs", &self.max_duration_secs)
            .field("max_bitrate_mbps", &self.max_bitrate_mbps)
            .field("download", &self.download)
            .finish()
    }
}

/// Panel -> source agent: run the client against the target's
/// one-shot server and return the parsed result.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IperfClientRequest {
    pub task_id: i64,
    /// Target IP literal chosen by the panel from the target
    /// node's registered addresses (never a hostname: no DNS
    /// rebinding surface, and the agent re-checks netsec policy).
    pub target_host: String,
    pub target_port: u16,
    pub params: IperfParams,
    /// Panel intent only (M5): allow an RFC1918/ULA target. The
    /// agent additionally requires its local allow_private_targets
    /// policy; metadata/loopback/link-local are always rejected.
    #[serde(default)]
    pub allow_private: bool,
    pub download: KernelDownload,
}

impl std::fmt::Debug for IperfClientRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IperfClientRequest")
            .field("task_id", &self.task_id)
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("params", &self.params)
            .field("allow_private", &self.allow_private)
            .field("download", &self.download)
            .finish()
    }
}

/// Parsed iperf3 `-J` result (client side). `sent_*` is the
/// sender-end measurement, `received_*` the receiver-end goodput;
/// which one is "upload" vs "download" follows the direction.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IperfResult {
    pub sent_mbps: f64,
    pub received_mbps: f64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    /// TCP only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmits: Option<u64>,
    /// UDP only (receiver side).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_percent: Option<f64>,
}

impl IperfResult {
    /// Receiver-end goodput: the headline rate for the tested
    /// direction.
    pub fn primary_mbps(&self) -> f64 {
        self.received_mbps
    }
}

/// Validate a client target under the netsec policy (M5): IP
/// literal only; always-forbidden classes (metadata, loopback,
/// link-local, reserved, ...) never allowed; RFC1918/ULA only
/// when both the panel intent and the agent-local policy allow it.
pub fn validate_iperf_target(
    host: &str,
    panel_allow_private: bool,
    agent_allow_private: bool,
) -> Result<IpAddr> {
    let ip: IpAddr = host
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("iperf 目标必须是 IP 字面量: {host}"))?;
    if is_always_forbidden_ip(ip) {
        bail!("iperf 目标 {ip} 属于禁止类别（元数据/回环/链路本地/保留地址），拒绝测试");
    }
    if is_private_ip(ip) && !(panel_allow_private && agent_allow_private) {
        bail!(
            "iperf 目标 {ip} 是内网地址，须面板与 agent 本地策略同时允许内网目标（allow_private_targets）"
        );
    }
    Ok(ip)
}

/// Validate the server bind port: inside the random high-port
/// range, never 5201.
pub fn validate_iperf_server_port(port: u16) -> Result<()> {
    if !(IPERF_PORT_RANGE_START..=IPERF_PORT_RANGE_END).contains(&port) {
        bail!(
            "iperf server 端口须在 {IPERF_PORT_RANGE_START}-{IPERF_PORT_RANGE_END} 之间: {port}"
        );
    }
    Ok(())
}

/// Build the client exec argument array. Every value comes from
/// the validated whitelist / parsed IP literal, and the array is
/// passed to exec directly (no shell), so command injection is
/// structurally impossible.
pub fn iperf_client_args(target: IpAddr, port: u16, params: &IperfParams) -> Vec<String> {
    let mut args = vec![
        "-c".to_string(),
        target.to_string(),
        "-p".to_string(),
        port.to_string(),
        "-t".to_string(),
        params.duration_secs.to_string(),
        "-P".to_string(),
        params.parallel.to_string(),
        "-J".to_string(),
        "--connect-timeout".to_string(),
        "5000".to_string(),
        // Bound total runtime even if the peer stalls mid-test.
        "--rcv-timeout".to_string(),
        "10000".to_string(),
    ];
    match params.ip_version.as_str() {
        "ipv4" => args.push("-4".into()),
        "ipv6" => args.push("-6".into()),
        _ => {}
    }
    if params.is_download() {
        args.push("-R".into());
    }
    if params.is_udp() {
        args.push("-u".into());
        args.push("-b".into());
        args.push(format!("{}M", params.udp_bandwidth_mbps));
    }
    args
}

/// Build the one-shot server exec argument array. The server is
/// self-limiting even if the target firewall does not restrict
/// sources: idle exit when no client connects, a max test
/// duration, an aggregate bitrate limit, and a receive timeout
/// for a connected-but-stalled client. `max_duration_secs` /
/// `max_bitrate_mbps` of 0 mean the hard ceilings; both are
/// clamped here so no caller can widen them.
pub fn iperf_server_args(
    port: u16,
    ip_version: &str,
    max_duration_secs: u32,
    max_bitrate_mbps: u32,
) -> Vec<String> {
    let max_duration = if max_duration_secs == 0 {
        IPERF_SERVER_MAX_DURATION_SECS
    } else {
        max_duration_secs.clamp(IPERF_MIN_DURATION_SECS, IPERF_SERVER_MAX_DURATION_SECS)
    };
    let max_bitrate = if max_bitrate_mbps == 0 {
        IPERF_SERVER_MAX_BITRATE_MBPS
    } else {
        max_bitrate_mbps.clamp(1, IPERF_SERVER_MAX_BITRATE_MBPS)
    };
    let mut args = vec![
        "-s".to_string(),
        "-p".to_string(),
        port.to_string(),
        "--one-off".to_string(),
        "-J".to_string(),
        "--idle-timeout".to_string(),
        IPERF_SERVER_IDLE_TIMEOUT_SECS.to_string(),
        "--server-max-duration".to_string(),
        max_duration.to_string(),
        "--server-bitrate-limit".to_string(),
        format!("{max_bitrate}M"),
        "--rcv-timeout".to_string(),
        "10000".to_string(),
    ];
    match ip_version {
        "ipv4" => args.push("-4".into()),
        "ipv6" => args.push("-6".into()),
        _ => {}
    }
    args
}

/// Parse iperf3 `-J` client output. Lossy UTF-8: some builds emit
/// a garbage byte inside `sender_tcp_congestion` (observed with
/// the arm64 artifact under qemu: `"cubi\xf1\x7f"`), which must not
/// fail an otherwise valid measurement. The `error` field, when
/// present, is surfaced as the failure reason.
pub fn parse_iperf_json(raw: &[u8]) -> Result<IperfResult> {
    let text = String::from_utf8_lossy(raw);
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("iperf3 JSON 解析失败: {e}"))?;
    if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
        if !err.trim().is_empty() {
            bail!("iperf3 测试失败: {err}");
        }
    }
    let end = v
        .get("end")
        .ok_or_else(|| anyhow::anyhow!("iperf3 JSON 缺少 end 字段"))?;
    let sent = end
        .get("sum_sent")
        .or_else(|| end.get("sum"))
        .ok_or_else(|| anyhow::anyhow!("iperf3 JSON 缺少 end.sum_sent"))?;
    let received = end.get("sum_received").unwrap_or(sent);
    let mbps = |o: &serde_json::Value| {
        o.get("bits_per_second")
            .and_then(|b| b.as_f64())
            .map(|b| b / 1_000_000.0)
            .unwrap_or(0.0)
    };
    let u64f = |o: &serde_json::Value, k: &str| o.get(k).and_then(|x| x.as_u64());
    let result = IperfResult {
        sent_mbps: mbps(sent),
        received_mbps: mbps(received),
        sent_bytes: u64f(sent, "bytes").unwrap_or(0),
        received_bytes: u64f(received, "bytes").unwrap_or(0),
        retransmits: u64f(sent, "retransmits"),
        jitter_ms: received.get("jitter_ms").and_then(|x| x.as_f64()),
        lost_packets: u64f(received, "lost_packets"),
        packets: u64f(received, "packets"),
        lost_percent: received.get("lost_percent").and_then(|x| x.as_f64()),
    };
    if result.sent_mbps <= 0.0 && result.received_mbps <= 0.0 {
        bail!("iperf3 未测得有效速率（sent/received 均为 0）");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_well_formed() {
        for arch in ["amd64", "arm64"] {
            let pin = iperf3_pinned_sha256(arch).unwrap();
            assert_eq!(pin.len(), 64);
            assert!(pin.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(
                iperf3_asset_name(arch).unwrap(),
                format!("iperf3-{IPERF3_VERSION}-linux-{arch}")
            );
        }
        assert!(iperf3_pinned_sha256("386").is_none());
        assert_eq!(IPERF3_SOURCE_SHA256.len(), 64);
        let spec = iperf3_download_spec("4.3.29");
        assert_eq!(spec.archive, "raw");
        assert_eq!(spec.sha256["amd64"], IPERF3_SHA256_AMD64);
        assert!(spec.url.contains("/v4.3.29/"), "{}", spec.url);
        assert!(spec.url.contains("{ARCH}"));
        assert!(spec.panel_tokens.is_empty());
    }

    #[test]
    fn params_whitelist() {
        assert!(IperfParams::default().validate().is_ok());
        for bad in [
            IperfParams { direction: "both".into(), ..Default::default() },
            IperfParams { duration_secs: 4, ..Default::default() },
            IperfParams { duration_secs: 31, ..Default::default() },
            IperfParams { parallel: 0, ..Default::default() },
            IperfParams { parallel: 9, ..Default::default() },
            IperfParams { protocol: "sctp".into(), ..Default::default() },
            IperfParams {
                protocol: "udp".into(),
                udp_bandwidth_mbps: 0,
                ..Default::default()
            },
            IperfParams {
                protocol: "udp".into(),
                udp_bandwidth_mbps: IPERF_MAX_UDP_MBPS + 1,
                ..Default::default()
            },
            IperfParams { ip_version: "ipv5".into(), ..Default::default() },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        // TCP ignores the UDP rate field entirely.
        assert!(IperfParams {
            udp_bandwidth_mbps: 0,
            ..Default::default()
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn target_netsec_policy() {
        assert!(validate_iperf_target("8.8.8.8", false, false).is_ok());
        assert!(validate_iperf_target("2606:4700:4700::1111", false, false).is_ok());
        // Hostnames are never accepted (no DNS surface).
        assert!(validate_iperf_target("example.com", true, true).is_err());
        // Always-forbidden classes, even with both policies on.
        for ip in ["127.0.0.1", "169.254.169.254", "100.100.100.200", "::1", "fe80::1", "0.0.0.0"] {
            assert!(validate_iperf_target(ip, true, true).is_err(), "{ip}");
        }
        // Private needs panel intent AND agent-local policy.
        assert!(validate_iperf_target("192.168.1.10", false, true).is_err());
        assert!(validate_iperf_target("192.168.1.10", true, false).is_err());
        assert!(validate_iperf_target("192.168.1.10", true, true).is_ok());
        assert!(validate_iperf_target("fd00::1", true, true).is_ok());
    }

    #[test]
    fn server_port_range() {
        assert!(validate_iperf_server_port(5201).is_err());
        assert!(validate_iperf_server_port(31999).is_err());
        assert!(validate_iperf_server_port(32000).is_ok());
        assert!(validate_iperf_server_port(60000).is_ok());
        assert!(validate_iperf_server_port(60001).is_err());
    }

    #[test]
    fn client_args_are_whitelisted_array() {
        let p = IperfParams {
            direction: "download".into(),
            duration_secs: 10,
            parallel: 4,
            protocol: "udp".into(),
            udp_bandwidth_mbps: 500,
            ip_version: "ipv6".into(),
        };
        let args = iperf_client_args("2606:4700:4700::1111".parse().unwrap(), 40000, &p);
        assert_eq!(
            args,
            vec![
                "-c", "2606:4700:4700::1111", "-p", "40000", "-t", "10", "-P", "4", "-J",
                "--connect-timeout", "5000", "--rcv-timeout", "10000", "-6", "-R", "-u", "-b",
                "500M"
            ]
        );
        // Server is self-limiting: idle exit, max duration,
        // bitrate limit, rcv timeout; panel values clamped to
        // the hard ceilings, 0 = ceiling.
        let sargs = iperf_server_args(40000, "auto", 15, 1250);
        assert_eq!(
            sargs,
            vec![
                "-s", "-p", "40000", "--one-off", "-J", "--idle-timeout", "15",
                "--server-max-duration", "15", "--server-bitrate-limit", "1250M",
                "--rcv-timeout", "10000"
            ]
        );
        let clamped = iperf_server_args(40000, "ipv4", 9999, u32::MAX);
        assert!(clamped.contains(&"35".to_string()), "{clamped:?}");
        assert!(clamped.contains(&"100000M".to_string()), "{clamped:?}");
        assert_eq!(clamped.last().unwrap(), "-4");
        let defaults = iperf_server_args(40000, "auto", 0, 0);
        assert!(defaults.contains(&"35".to_string()));
        assert!(defaults.contains(&"100000M".to_string()));
        // Derived limits: UDP tightens to rate x parallel + 25%,
        // TCP keeps the ceiling; duration is client + grace.
        assert_eq!(p.server_bitrate_limit_mbps(), 2500);
        assert_eq!(p.server_max_duration_secs(), 15);
        let tcp = IperfParams::default();
        assert_eq!(tcp.server_bitrate_limit_mbps(), IPERF_SERVER_MAX_BITRATE_MBPS);
        assert_eq!(tcp.server_max_duration_secs(), 15);
    }

    const TCP_JSON: &str = r#"{"start":{"version":"iperf 3.22.2"},"intervals":[],"end":{"streams":[],"sum_sent":{"start":0,"end":3.0,"seconds":3.0,"bytes":14142799872,"bits_per_second":37700020617.6,"retransmits":12,"sender":true},"sum_received":{"start":0,"end":3.0,"seconds":3.0,"bytes":14142799872,"bits_per_second":37699518145.5,"sender":true},"sender_tcp_congestion":"cubic"}}"#;
    const UDP_JSON: &str = r#"{"start":{"version":"iperf 3.22.2"},"intervals":[],"end":{"streams":[],"sum":{"bits_per_second":100015054.5,"bytes":37519360,"jitter_ms":0,"lost_packets":3,"packets":1145,"lost_percent":0.26,"sender":true},"sum_sent":{"bits_per_second":100015054.5,"bytes":37519360,"jitter_ms":0,"lost_packets":3,"packets":1145,"lost_percent":0.26,"sender":true},"sum_received":{"bits_per_second":99700000.0,"bytes":37400000,"jitter_ms":0.0091,"lost_packets":3,"packets":1145,"lost_percent":0.26,"sender":false}}}"#;

    #[test]
    fn parse_tcp_and_udp_json() {
        let r = parse_iperf_json(TCP_JSON.as_bytes()).unwrap();
        assert!((r.sent_mbps - 37700.0).abs() < 1.0);
        assert!((r.received_mbps - 37699.5).abs() < 1.0);
        assert_eq!(r.retransmits, Some(12));
        assert_eq!(r.jitter_ms, None);
        let r = parse_iperf_json(UDP_JSON.as_bytes()).unwrap();
        assert!((r.primary_mbps() - 99.7).abs() < 0.1);
        assert_eq!(r.lost_packets, Some(3));
        assert_eq!(r.packets, Some(1145));
        assert!(r.jitter_ms.unwrap() > 0.0);
        assert_eq!(r.retransmits, None);
    }

    #[test]
    fn parse_tolerates_garbage_byte_in_congestion_string() {
        // Observed from the arm64 artifact under qemu:
        // "sender_tcp_congestion": "cubi\xf1\x7f"
        let mut raw = TCP_JSON.as_bytes().to_vec();
        let pos = TCP_JSON.find("cubic").unwrap();
        raw[pos + 4] = 0xf1;
        raw.insert(pos + 5, 0x7f);
        let r = parse_iperf_json(&raw).unwrap();
        assert_eq!(r.retransmits, Some(12));
    }

    #[test]
    fn parse_error_field_and_garbage() {
        let err = br#"{"start":{},"intervals":[],"end":{},"error":"unable to connect to server"}"#;
        let e = parse_iperf_json(err).unwrap_err().to_string();
        assert!(e.contains("unable to connect"), "{e}");
        assert!(parse_iperf_json(b"not json").is_err());
        assert!(parse_iperf_json(br#"{"end":{}}"#).is_err());
    }
}
