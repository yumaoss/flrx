use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::nft::FLYX_DNAT_MARK;

/// Connection mark set on locally redirected packets from `table inet flyx_fw`
/// (`prerouting` -> `input`), distinct from `FLYX_DNAT_MARK` (`0x464c5958`).
pub const FLYX_FW_REDIRECT_MARK: &str = "0x464c5957";

pub const MAX_FIREWALL_RULES: usize = 256;
pub const MAX_FIREWALL_LOCAL_FORWARDS: usize = 64;
pub const MAX_FIREWALL_SOURCES_PER_RULE: usize = 64;
pub const MAX_FIREWALL_PORTS_PER_RULE: usize = 16;
pub const MAX_FIREWALL_CUSTOM_IFACES: usize = 16;
pub const DEFAULT_CONFIRM_TIMEOUT_SECS: u64 = 60;
pub const MIN_CONFIRM_TIMEOUT_SECS: u64 = 15;
pub const MAX_CONFIRM_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_MSS_CLAMP: u16 = 1420;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRateLimit {
    pub count: u32,
    /// `"second"` | `"minute"` | `"hour"`
    pub unit: String,
    #[serde(default)]
    pub burst: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `"accept"` | `"drop"`
    #[serde(default = "default_accept")]
    pub action: String,
    /// `"tcp"` | `"udp"` | `"both"` | `"any"`
    #[serde(default = "default_tcp")]
    pub protocol: String,
    /// Single port (`"443"`), range (`"8000-8100"`), or comma list (`"80,443"`).
    /// Must be empty when `protocol == "any"`.
    #[serde(default)]
    pub port: String,
    /// User-entered IPv4/IPv6 addresses or CIDRs. Empty = any source.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Panel node IDs whose IPs should be resolved and merged into `resolved_sources`.
    #[serde(default)]
    pub source_node_ids: Vec<i64>,
    /// Effective IP/CIDR sources sent to the agent (panel populates from `sources`
    /// + `source_node_ids`; if empty on agent and `sources` is non-empty, agent uses `sources`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<FirewallRateLimit>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallLocalForward {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `"tcp"` | `"udp"` | `"both"`
    #[serde(default = "default_tcp")]
    pub protocol: String,
    pub in_port: u16,
    pub to_port: u16,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub source_node_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallManagedPort {
    /// `"tcp"` | `"udp"` | `"both"`
    pub protocol: String,
    /// Single port or range, e.g. `"443"` or `"20000-30000"`
    pub port: String,
    #[serde(default)]
    pub source: String,
    /// When non-empty, the port is only opened to these source
    /// IPs/CIDRs (temporary iperf3 test ports). Empty = open to
    /// any source, the historical managed-inbound behavior.
    /// Absent on old panels/agents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FirewallConfig {
    #[serde(default)]
    pub enabled: bool,
    /// `"drop"` | `"accept"`
    #[serde(default = "default_drop")]
    pub input_policy: String,
    /// `"drop"` | `"accept"`
    #[serde(default = "default_drop")]
    pub forward_policy: String,
    #[serde(default = "default_true")]
    pub allow_icmp: bool,
    #[serde(default = "default_true")]
    pub auto_allow_inbounds: bool,
    #[serde(default = "default_true")]
    pub auto_allow_forwards: bool,
    /// TCP SYN MSS clamp for DNAT forward traffic (0 = disabled, default 1420).
    #[serde(default = "default_mss_clamp")]
    pub mss_clamp: u16,
    /// `"off"` | `"standard"` | `"strict"`
    #[serde(default = "default_off")]
    pub docker_mode: String,
    /// Optional trusted interfaces (e.g. `"tailscale0"`, `"wg0"`).
    #[serde(default)]
    pub custom_interfaces: Vec<String>,
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
    #[serde(default)]
    pub local_forwards: Vec<FirewallLocalForward>,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            input_policy: default_drop(),
            forward_policy: default_drop(),
            allow_icmp: true,
            auto_allow_inbounds: true,
            auto_allow_forwards: true,
            mss_clamp: DEFAULT_MSS_CLAMP,
            docker_mode: default_off(),
            custom_interfaces: Vec::new(),
            rules: Vec::new(),
            local_forwards: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallPlan {
    #[serde(default)]
    pub generation: String,
    #[serde(default)]
    pub config: FirewallConfig,
    #[serde(default)]
    pub managed_ports: Vec<FirewallManagedPort>,
    #[serde(default)]
    pub has_active_forwards: bool,
    #[serde(default = "default_true")]
    pub require_confirm: bool,
    #[serde(default = "default_confirm_timeout")]
    pub confirm_timeout_secs: u64,
    #[serde(default)]
    pub allow_ssh_lockout: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallApplyResult {
    pub applied: bool,
    pub pending_confirm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_in_secs: Option<u64>,
    /// Non-fatal apply warnings the operator must see (unresolved
    /// rule sources rendering nothing, established flows that may
    /// bypass a tightening, ...). `None` on older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallHostProbe {
    pub nft_available: bool,
    #[serde(default)]
    pub nft_version: String,
    pub table_active: bool,
    pub confirmed: bool,
    pub pending_confirm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_at_ms: Option<i64>,
    #[serde(default)]
    pub ssh_ports: Vec<u16>,
    pub docker_installed: bool,
    pub docker_active: bool,
    #[serde(default)]
    pub docker_interfaces: Vec<String>,
    #[serde(default)]
    pub other_interfaces: Vec<String>,
    pub ufw_installed: bool,
    pub ufw_active: bool,
    pub firewalld_installed: bool,
    pub firewalld_active: bool,
    #[serde(default)]
    pub other_nft_tables: Vec<String>,
    pub can_takeover_external: bool,
    /// Whether the agent can actually read/modify nftables (CAP_NET_ADMIN).
    /// `nft -v` succeeding only proves the binary exists; a probe that
    /// cannot list tables must say so instead of reporting a clean host.
    /// Defaults to true when an older agent does not send the field.
    #[serde(default = "default_true")]
    pub nft_permission_ok: bool,
    /// Whether the agent holds a persisted confirmed plan (enabled or
    /// disabled). `None` = older agent that does not report it. The panel
    /// uses `Some(false)` to refuse confirmation-free background syncs to
    /// an agent whose state was lost (reinstall / wiped data dir).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_confirmed_state: Option<bool>,
    #[serde(default)]
    pub last_error: String,
    /// Current effective host firewall config held by the agent (pending candidate
    /// if awaiting confirmation, else active confirmed config). Allows the panel to
    /// reconcile DB state if an apply/confirm response was lost mid-flight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_config: Option<FirewallConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallConfirmRequest {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRollbackRequest {
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallTakeoverRequest {
    /// `"ufw"` | `"firewalld"`
    pub target: String,
}

fn default_true() -> bool {
    true
}
fn default_drop() -> String {
    "drop".to_string()
}
fn default_accept() -> String {
    "accept".to_string()
}
fn default_tcp() -> String {
    "tcp".to_string()
}
fn default_off() -> String {
    "off".to_string()
}
fn default_mss_clamp() -> u16 {
    DEFAULT_MSS_CLAMP
}
fn default_confirm_timeout() -> u64 {
    DEFAULT_CONFIRM_TIMEOUT_SECS
}

/// Canonical port range `(start, end)` with `1 <= start <= end <= 65535`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    pub fn format_nft(&self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }
}

/// Merge overlapping or adjacent port ranges into sorted disjoint intervals
/// so nftables anonymous port sets never fail with interval-overlap errors.
pub fn merge_port_ranges(mut ranges: Vec<PortRange>) -> Vec<PortRange> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort();
    let mut merged: Vec<PortRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = merged.last_mut() {
            if r.start <= last.end.saturating_add(1) {
                last.end = last.end.max(r.end);
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

/// Parse a port expression like `"443"`, `"8000-8100"`, or `"80,443,8000-8100"`.
pub fn parse_port_expr(raw: &str) -> Result<Vec<PortRange>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("端口不能为空");
    }
    let mut ranges = Vec::new();
    for token in trimmed.split(',') {
        let tok = token.trim();
        if tok.is_empty() {
            bail!("端口表达式含空项: {raw:?}");
        }
        if let Some((a, b)) = tok.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| anyhow!("无效端口范围起点: {tok:?}"))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| anyhow!("无效端口范围终点: {tok:?}"))?;
            if start == 0 || end == 0 || start > end {
                bail!("端口范围不合法: {tok:?}");
            }
            ranges.push(PortRange { start, end });
        } else {
            let port: u16 = tok
                .parse()
                .map_err(|_| anyhow!("无效端口: {tok:?}"))?;
            if port == 0 {
                bail!("端口不能为 0");
            }
            ranges.push(PortRange {
                start: port,
                end: port,
            });
        }
        if ranges.len() > MAX_FIREWALL_PORTS_PER_RULE {
            bail!("单条规则最多包含 {MAX_FIREWALL_PORTS_PER_RULE} 个端口项");
        }
    }
    Ok(merge_port_ranges(ranges))
}

/// Validate and canonicalize a single IPv4/IPv6 address or CIDR prefix.
/// Returns `(canonical_nft_string, is_ipv6)`.
pub fn parse_cidr_or_ip(raw: &str) -> Result<(String, bool)> {
    let s = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if s.is_empty() {
        bail!("来源 IP/CIDR 不能为空");
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| anyhow!("无效的来源 IP/CIDR: {raw:?}"))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| anyhow!("无效的 CIDR 掩码: {raw:?}"))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    bail!("IPv4 CIDR 掩码超出 0..=32: {raw:?}");
                }
                let masked = mask_ipv4(v4, prefix);
                if prefix == 32 {
                    Ok((masked.to_string(), false))
                } else {
                    Ok((format!("{masked}/{prefix}"), false))
                }
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    bail!("IPv6 CIDR 掩码超出 0..=128: {raw:?}");
                }
                let masked = mask_ipv6(v6, prefix);
                if prefix == 128 {
                    Ok((masked.to_string(), true))
                } else {
                    Ok((format!("{masked}/{prefix}"), true))
                }
            }
        }
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| anyhow!("无效的来源 IP/CIDR: {raw:?}"))?;
        Ok((ip.to_string(), ip.is_ipv6()))
    }
}

fn mask_ipv4(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let mask = !0u32 << (32 - prefix);
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_ipv6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    if prefix == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let mask = !0u128 << (128 - prefix);
    Ipv6Addr::from(u128::from(ip) & mask)
}

/// Validate a Linux interface name or nftables wildcard prefix (e.g. `"tailscale0"`, `"wg*"`).
pub fn valid_iface_pattern(raw: &str) -> bool {
    let v = raw.trim();
    if v.is_empty() || v.len() > 15 || v == "." || v == ".." {
        return false;
    }
    // Allow at most one trailing `*` for nftables prefix match.
    let base = v.strip_suffix('*').unwrap_or(v);
    if base.is_empty() {
        return false;
    }
    base.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn effective_sources<'a>(sources: &'a [String], resolved: &'a [String]) -> &'a [String] {
    if !resolved.is_empty() {
        resolved
    } else {
        sources
    }
}

fn parse_v4_cidr_bounds(canon: &str) -> Option<(u32, u32)> {
    if let Some((ip_s, p_s)) = canon.split_once('/') {
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let p: u8 = p_s.parse().ok()?;
        let start = u32::from(mask_ipv4(ip, p));
        let host_mask = if p == 0 { u32::MAX } else { !0u32 >> p };
        Some((start, start | host_mask))
    } else {
        let ip: Ipv4Addr = canon.parse().ok()?;
        let v = u32::from(ip);
        Some((v, v))
    }
}

fn parse_v6_cidr_bounds(canon: &str) -> Option<(u128, u128)> {
    if let Some((ip_s, p_s)) = canon.split_once('/') {
        let ip: Ipv6Addr = ip_s.parse().ok()?;
        let p: u8 = p_s.parse().ok()?;
        let start = u128::from(mask_ipv6(ip, p));
        let host_mask = if p == 0 { u128::MAX } else { !0u128 >> p };
        Some((start, start | host_mask))
    } else {
        let ip: Ipv6Addr = canon.parse().ok()?;
        let v = u128::from(ip);
        Some((v, v))
    }
}

/// Remove CIDRs/IPs subsumed by a broader CIDR so anonymous nftables IP sets
/// never fail with `Set member overlaps with previous one`.
fn dedup_non_overlapping_v4(items: BTreeSet<String>) -> Vec<String> {
    let mut parsed: Vec<(u32, u32, String)> = items
        .into_iter()
        .filter_map(|s| parse_v4_cidr_bounds(&s).map(|(lo, hi)| (lo, hi, s)))
        .collect();
    // Sort by start ASC, end DESC so broader prefixes precede narrower ones.
    parsed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut out: Vec<(u32, u32, String)> = Vec::new();
    for item in parsed {
        if let Some(last) = out.last() {
            if item.0 >= last.0 && item.1 <= last.1 {
                continue;
            }
        }
        out.push(item);
    }
    out.into_iter().map(|(_, _, s)| s).collect()
}

fn dedup_non_overlapping_v6(items: BTreeSet<String>) -> Vec<String> {
    let mut parsed: Vec<(u128, u128, String)> = items
        .into_iter()
        .filter_map(|s| parse_v6_cidr_bounds(&s).map(|(lo, hi)| (lo, hi, s)))
        .collect();
    parsed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut out: Vec<(u128, u128, String)> = Vec::new();
    for item in parsed {
        if let Some(last) = out.last() {
            if item.0 >= last.0 && item.1 <= last.1 {
                continue;
            }
        }
        out.push(item);
    }
    out.into_iter().map(|(_, _, s)| s).collect()
}

fn split_v4_v6_sources(raw_sources: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    if raw_sources.len() > MAX_FIREWALL_SOURCES_PER_RULE {
        bail!("单条规则来源 IP 数量超过上限 {MAX_FIREWALL_SOURCES_PER_RULE}");
    }
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for raw in raw_sources {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (canon, is_v6) = parse_cidr_or_ip(trimmed)?;
        if is_v6 {
            v6.insert(canon);
        } else {
            v4.insert(canon);
        }
    }
    Ok((dedup_non_overlapping_v4(v4), dedup_non_overlapping_v6(v6)))
}

fn sanitize_comment(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\' && *c != '\n' && *c != '\r')
        .take(64)
        .collect()
}

pub fn validate_firewall_config(cfg: &FirewallConfig) -> Result<()> {
    if !matches!(cfg.input_policy.as_str(), "drop" | "accept") {
        bail!("无效的入站默认策略: {}", cfg.input_policy);
    }
    if !matches!(cfg.forward_policy.as_str(), "drop" | "accept") {
        bail!("无效的转发默认策略: {}", cfg.forward_policy);
    }
    if !matches!(cfg.docker_mode.as_str(), "off" | "standard" | "strict") {
        bail!("无效的 Docker 防火墙模式: {}", cfg.docker_mode);
    }
    if cfg.mss_clamp != 0 && !(536..=1460).contains(&cfg.mss_clamp) {
        bail!("MSS Clamp 必须为 0（关闭）或在 536..=1460 范围内");
    }
    if cfg.custom_interfaces.len() > MAX_FIREWALL_CUSTOM_IFACES {
        bail!("信任网卡数量超过上限 {MAX_FIREWALL_CUSTOM_IFACES}");
    }
    for iface in &cfg.custom_interfaces {
        if !valid_iface_pattern(iface) {
            bail!("无效的信任网卡名: {iface:?}");
        }
    }
    if cfg.rules.len() > MAX_FIREWALL_RULES {
        bail!("防火墙规则数量超过上限 {MAX_FIREWALL_RULES}");
    }
    for (idx, rule) in cfg.rules.iter().enumerate() {
        let label = if rule.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            rule.name.trim().to_string()
        };
        if !matches!(rule.action.as_str(), "accept" | "drop") {
            bail!("规则 {label} 动作无效: {}", rule.action);
        }
        if !matches!(rule.protocol.as_str(), "tcp" | "udp" | "both" | "any") {
            bail!("规则 {label} 协议无效: {}", rule.protocol);
        }
        if rule.protocol == "any" {
            if !rule.port.trim().is_empty() {
                bail!("规则 {label} 选择全部协议（any）时端口必须留空");
            }
            if rule.sources.iter().all(|s| s.trim().is_empty())
                && rule.resolved_sources.iter().all(|s| s.trim().is_empty())
                && rule.source_node_ids.is_empty()
            {
                bail!("规则 {label} 选择全部协议（any）时必须指定来源 IP/CIDR 或节点");
            }
        } else {
            parse_port_expr(&rule.port).map_err(|e| anyhow!("规则 {label} {e}"))?;
        }
        // Validate user-entered sources and resolved_sources
        split_v4_v6_sources(&rule.sources).map_err(|e| anyhow!("规则 {label} {e}"))?;
        split_v4_v6_sources(&rule.resolved_sources).map_err(|e| anyhow!("规则 {label} {e}"))?;
        if let Some(rl) = &rule.rate_limit {
            if rl.count == 0 || rl.count > 100_000 {
                bail!("规则 {label} 限流速率必须在 1..=100000 之间");
            }
            if !matches!(rl.unit.as_str(), "second" | "minute" | "hour") {
                bail!("规则 {label} 限流时间单位无效: {}", rl.unit);
            }
            if rl.burst > 100_000 {
                bail!("规则 {label} 限流突发值超过上限 100000");
            }
            if rule.action != "accept" {
                bail!("规则 {label} 仅允许在放行（accept）规则上配置限流");
            }
        }
    }
    if cfg.local_forwards.len() > MAX_FIREWALL_LOCAL_FORWARDS {
        bail!("本机端口转发数量超过上限 {MAX_FIREWALL_LOCAL_FORWARDS}");
    }
    let mut seen_lf: BTreeSet<(String, u16)> = BTreeSet::new();
    for (idx, lf) in cfg.local_forwards.iter().enumerate() {
        let label = if lf.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            lf.name.trim().to_string()
        };
        if !matches!(lf.protocol.as_str(), "tcp" | "udp" | "both") {
            bail!("本机端口转发 {label} 协议无效: {}", lf.protocol);
        }
        if lf.in_port == 0 || lf.to_port == 0 {
            bail!("本机端口转发 {label} 端口不能为 0");
        }
        if lf.in_port == lf.to_port {
            bail!("本机端口转发 {label} 入口端口与目标端口不能相同");
        }
        split_v4_v6_sources(&lf.sources).map_err(|e| anyhow!("本机端口转发 {label} {e}"))?;
        split_v4_v6_sources(&lf.resolved_sources)
            .map_err(|e| anyhow!("本机端口转发 {label} {e}"))?;
        if lf.enabled {
            let protos: &[&str] = if lf.protocol == "both" {
                &["tcp", "udp"]
            } else {
                &[lf.protocol.as_str()]
            };
            for p in protos {
                if !seen_lf.insert(((*p).to_string(), lf.in_port)) {
                    bail!(
                        "本机端口转发 {label} 在 {}/{} 上存在重复入口端口",
                        lf.in_port,
                        p
                    );
                }
            }
        }
    }
    Ok(())
}

pub fn validate_firewall_plan(plan: &FirewallPlan) -> Result<()> {
    validate_firewall_config(&plan.config)?;
    for mp in &plan.managed_ports {
        if !matches!(mp.protocol.as_str(), "tcp" | "udp" | "both") {
            bail!("自动放行端口协议无效: {}", mp.protocol);
        }
        parse_port_expr(&mp.port)?;
        if !mp.allow_sources.is_empty() {
            // Restricted managed port (temporary iperf3): sources
            // must be valid IPs/CIDRs and must not resolve to
            // nothing, which would silently render no rule.
            let (v4, v6) = split_v4_v6_sources(&mp.allow_sources)?;
            if v4.is_empty() && v6.is_empty() {
                bail!("自动放行端口 {} 的来源限制为空，拒绝渲染", mp.port);
            }
        }
    }
    Ok(())
}

/// Check whether at least one enabled `accept` rule in `cfg` allows TCP traffic
/// to at least one of the host's detected SSH ports (and is not shadowed by an
/// unconditional `drop` rule for that port earlier in the list).
pub fn config_allows_any_ssh_port(cfg: &FirewallConfig, ssh_ports: &[u16]) -> bool {
    if !cfg.enabled || cfg.input_policy == "accept" || ssh_ports.is_empty() {
        return true;
    }
    for &ssh_port in ssh_ports {
        for rule in &cfg.rules {
            if !rule.enabled {
                continue;
            }
            let matches_tcp = matches!(rule.protocol.as_str(), "tcp" | "both" | "any");
            if !matches_tcp {
                continue;
            }
            let matches_port = if rule.protocol == "any" {
                true
            } else {
                parse_port_expr(&rule.port)
                    .map(|rs| rs.iter().any(|r| r.contains(ssh_port)))
                    .unwrap_or(false)
            };
            if !matches_port {
                continue;
            }
            let has_sources = !effective_sources(&rule.sources, &rule.resolved_sources).is_empty()
                || !rule.source_node_ids.is_empty();
            if rule.action == "drop" && !has_sources {
                break;
            }
            if rule.action == "accept" {
                // If the rule restricted sources (e.g. via source_node_ids) that
                // resolved to zero valid IPs, render_input_rule_lines emits nothing,
                // so it must NOT count as covering SSH.
                if has_sources {
                    let eff = effective_sources(&rule.sources, &rule.resolved_sources);
                    let Ok((v4, v6)) = split_v4_v6_sources(eff) else {
                        continue;
                    };
                    if v4.is_empty() && v6.is_empty() {
                        continue;
                    }
                }
                return true;
            }
        }
    }
    false
}

/// Explicit warnings for enabled rules / local forwards whose
/// configured sources (user IPs or referenced panel nodes) resolved
/// to zero valid IPs. Such entries render NO nft rule at all — never
/// widened to any-source — which means an `accept` rule silently
/// stops allowing (lockout risk) and a `drop` rule silently stops
/// dropping (fail-open). Both directions must be surfaced at
/// apply/confirm/preview time, not discovered from traffic.
pub fn unresolved_source_warnings(cfg: &FirewallConfig) -> Vec<String> {
    if !cfg.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, rule) in cfg.rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        let restricted = !rule.source_node_ids.is_empty()
            || rule.sources.iter().any(|s| !s.trim().is_empty());
        if !restricted {
            continue;
        }
        let eff = effective_sources(&rule.sources, &rule.resolved_sources);
        let resolved_any = split_v4_v6_sources(eff)
            .map(|(v4, v6)| !v4.is_empty() || !v6.is_empty())
            .unwrap_or(false);
        if resolved_any {
            continue;
        }
        let label = if rule.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            rule.name.trim().to_string()
        };
        if rule.action == "drop" {
            out.push(format!(
                "规则 {label}（drop）的来源节点/IP 解析为空，该 drop 规则未生效（fail-open，流量按默认策略/其他规则放行）；请检查引用节点是否已登记 IP"
            ));
        } else {
            out.push(format!(
                "规则 {label}（accept）的来源节点/IP 解析为空，该放行规则未生效；请检查引用节点是否已登记 IP"
            ));
        }
    }
    for (idx, lf) in cfg.local_forwards.iter().enumerate() {
        if !lf.enabled {
            continue;
        }
        let restricted = !lf.source_node_ids.is_empty()
            || lf.sources.iter().any(|s| !s.trim().is_empty());
        if !restricted {
            continue;
        }
        let eff = effective_sources(&lf.sources, &lf.resolved_sources);
        let resolved_any = split_v4_v6_sources(eff)
            .map(|(v4, v6)| !v4.is_empty() || !v6.is_empty())
            .unwrap_or(false);
        if resolved_any {
            continue;
        }
        let label = if lf.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            lf.name.trim().to_string()
        };
        out.push(format!(
            "本机端口转发 {label} 的来源节点/IP 解析为空，该转发未生效；请检查引用节点是否已登记 IP"
        ));
    }
    out
}

fn format_port_set(ranges: &[PortRange]) -> String {
    if ranges.len() == 1 {
        ranges[0].format_nft()
    } else {
        let items: Vec<String> = ranges.iter().map(PortRange::format_nft).collect();
        format!("{{ {} }}", items.join(", "))
    }
}

fn format_addr_set(addrs: &[String]) -> String {
    if addrs.len() == 1 {
        addrs[0].clone()
    } else {
        format!("{{ {} }}", addrs.join(", "))
    }
}

/// Name of the shared named limit object for rule `idx`. Every line a
/// rate-limited rule renders (IPv4/IPv6, TCP/UDP, input chain and the
/// strict-Docker forward mirror) references this one object, so all of
/// them draw from a single token bucket instead of each inline `limit`
/// statement silently multiplying the effective rate.
fn rate_limit_object_name(rule_idx: usize) -> String {
    format!("rl_fw_{rule_idx}")
}

fn render_rate_limit_action(
    prefix: &str,
    action: &str,
    limit_name: Option<&str>,
    comment_suffix: &str,
) -> Vec<String> {
    let Some(name) = limit_name else {
        return vec![format!("    {prefix}{action}{comment_suffix}\n")];
    };
    // Named limit objects match when the shared bucket is over rate:
    // drop over-rate new flows, accept under-rate ones. (The previous
    // inline form let over-rate packets fall through to later rules in
    // drop-policy chains, which could re-accept them past the cap.)
    vec![
        format!(
            "    {prefix}ct state new limit name \"{name}\" drop{comment_suffix}\n"
        ),
        format!("    {prefix}ct state new accept{comment_suffix}\n"),
    ]
}

fn render_input_rule_lines(rule: &FirewallRule, rule_idx: usize) -> Result<Vec<String>> {
    if !rule.enabled {
        return Ok(Vec::new());
    }
    let srcs = effective_sources(&rule.sources, &rule.resolved_sources);
    let (v4_srcs, v6_srcs) = split_v4_v6_sources(srcs)?;
    // If the user configured source_node_ids (or sources) that resolved to zero IPs
    // (e.g., referenced node has no valid IP), never silently widen to any source!
    if (!rule.source_node_ids.is_empty() || !rule.sources.is_empty())
        && v4_srcs.is_empty()
        && v6_srcs.is_empty()
    {
        return Ok(Vec::new());
    }
    let comment = sanitize_comment(&rule.name);
    let comment_suffix = if comment.is_empty() {
        String::new()
    } else {
        format!(" comment \"flyx_fw: {comment}\"")
    };

    let mut addr_prefixes: Vec<String> = Vec::new();
    if v4_srcs.is_empty() && v6_srcs.is_empty() {
        addr_prefixes.push(String::new());
    } else {
        if !v4_srcs.is_empty() {
            addr_prefixes.push(format!("ip saddr {} ", format_addr_set(&v4_srcs)));
        }
        if !v6_srcs.is_empty() {
            addr_prefixes.push(format!("ip6 saddr {} ", format_addr_set(&v6_srcs)));
        }
    }

    let mut out = Vec::new();
    if rule.protocol == "any" {
        for ap in &addr_prefixes {
            out.extend(render_rate_limit_action(
                ap,
                &rule.action,
                rule.rate_limit
                    .as_ref()
                    .map(|_| rate_limit_object_name(rule_idx))
                    .as_deref(),
                &comment_suffix,
            ));
        }
        return Ok(out);
    }

    let ranges = parse_port_expr(&rule.port)?;
    let port_expr = format_port_set(&ranges);
    let protos: &[&str] = match rule.protocol.as_str() {
        "tcp" => &["tcp"],
        "udp" => &["udp"],
        "both" => &["tcp", "udp"],
        other => bail!("不支持的协议: {other}"),
    };
    for ap in &addr_prefixes {
        for proto in protos {
            let prefix = format!("{ap}{proto} dport {port_expr} ");
            out.extend(render_rate_limit_action(
                &prefix,
                &rule.action,
                rule.rate_limit
                    .as_ref()
                    .map(|_| rate_limit_object_name(rule_idx))
                    .as_deref(),
                &comment_suffix,
            ));
        }
    }
    Ok(out)
}

/// Render a user port rule mirrored onto Docker bridge egress (`oifname "docker0"` / `"br-*"`)
/// for `docker_mode == "strict"`, matching the pre-DNAT published host port via
/// `ct status dnat meta l4proto <proto> ct original proto-dst <port>`.
fn render_strict_docker_rule_lines(
    rule: &FirewallRule,
    rule_idx: usize,
) -> Result<Vec<String>> {
    if !rule.enabled || rule.protocol == "any" {
        return Ok(Vec::new());
    }
    let srcs = effective_sources(&rule.sources, &rule.resolved_sources);
    let (v4_srcs, v6_srcs) = split_v4_v6_sources(srcs)?;
    if (!rule.source_node_ids.is_empty() || !rule.sources.is_empty())
        && v4_srcs.is_empty()
        && v6_srcs.is_empty()
    {
        return Ok(Vec::new());
    }
    let ranges = parse_port_expr(&rule.port)?;
    let port_expr = format_port_set(&ranges);
    let protos: &[&str] = match rule.protocol.as_str() {
        "tcp" => &["tcp"],
        "udp" => &["udp"],
        "both" => &["tcp", "udp"],
        _ => return Ok(Vec::new()),
    };
    let mut addr_prefixes: Vec<String> = Vec::new();
    if v4_srcs.is_empty() && v6_srcs.is_empty() {
        addr_prefixes.push(String::new());
    } else {
        if !v4_srcs.is_empty() {
            addr_prefixes.push(format!("ip saddr {} ", format_addr_set(&v4_srcs)));
        }
        if !v6_srcs.is_empty() {
            addr_prefixes.push(format!("ip6 saddr {} ", format_addr_set(&v6_srcs)));
        }
    }
    let mut out = Vec::new();
    for oif in ["docker0", "br-*"] {
        for ap in &addr_prefixes {
            for proto in protos {
                let prefix = format!(
                    "oifname \"{oif}\" ct status dnat {ap}meta l4proto {proto} ct original proto-dst {port_expr} "
                );
                out.extend(render_rate_limit_action(
                    &prefix,
                    &rule.action,
                    rule.rate_limit
                        .as_ref()
                        .map(|_| rate_limit_object_name(rule_idx))
                        .as_deref(),
                    "",
                ));
            }
        }
    }
    Ok(out)
}

/// Render the atomic nftables script for `table inet flyx_fw`.
pub fn render_firewall_script(plan: &FirewallPlan) -> Result<String> {
    validate_firewall_plan(plan)?;
    let cfg = &plan.config;
    if !cfg.enabled {
        return Ok("table inet flyx_fw {}\ndelete table inet flyx_fw\n".to_string());
    }

    let mut out = String::new();
    out.push_str("add table inet flyx_fw\n");
    out.push_str("flush table inet flyx_fw\n");
    out.push_str("table inet flyx_fw {\n");
    // Shared named limit objects, one per rate-limited rule (see
    // rate_limit_object_name). Declared even if the rule currently
    // renders no lines (unresolved sources): an unused limit object is
    // valid nftables and keeps the script shape stable.
    for (idx, rule) in cfg.rules.iter().enumerate() {
        if rule.enabled {
            if let Some(rl) = &rule.rate_limit {
                let burst_part = if rl.burst > 0 {
                    format!(" burst {} packets", rl.burst)
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "  limit {} {{ rate over {}/{}{burst_part} }}\n",
                    rate_limit_object_name(idx),
                    rl.count,
                    rl.unit
                ));
            }
        }
    }

    // 1. Optional prerouting chain for local port redirects
    let enabled_lfs: Vec<&FirewallLocalForward> =
        cfg.local_forwards.iter().filter(|lf| lf.enabled).collect();
    if !enabled_lfs.is_empty() {
        out.push_str("  chain prerouting {\n");
        out.push_str("    type nat hook prerouting priority dstnat + 5; policy accept;\n");
        for lf in &enabled_lfs {
            let srcs = effective_sources(&lf.sources, &lf.resolved_sources);
            let (v4_srcs, v6_srcs) = split_v4_v6_sources(srcs)?;
            if (!lf.source_node_ids.is_empty() || !lf.sources.is_empty())
                && v4_srcs.is_empty()
                && v6_srcs.is_empty()
            {
                continue;
            }
            let protos: &[&str] = match lf.protocol.as_str() {
                "tcp" => &["tcp"],
                "udp" => &["udp"],
                "both" => &["tcp", "udp"],
                other => bail!("不支持的本机转发协议: {other}"),
            };
            let mut addr_prefixes: Vec<String> = Vec::new();
            if v4_srcs.is_empty() && v6_srcs.is_empty() {
                addr_prefixes.push(String::new());
            } else {
                if !v4_srcs.is_empty() {
                    addr_prefixes.push(format!("ip saddr {} ", format_addr_set(&v4_srcs)));
                }
                if !v6_srcs.is_empty() {
                    addr_prefixes.push(format!("ip6 saddr {} ", format_addr_set(&v6_srcs)));
                }
            }
            let comment = sanitize_comment(&lf.name);
            let cs = if comment.is_empty() {
                String::new()
            } else {
                format!(" comment \"flyx_fw_redir: {comment}\"")
            };
            for ap in &addr_prefixes {
                for proto in protos {
                    out.push_str(&format!(
                        "    fib daddr type local {ap}{proto} dport {} ct mark set {FLYX_FW_REDIRECT_MARK} redirect to :{}{cs}\n",
                        lf.in_port, lf.to_port
                    ));
                }
            }
        }
        out.push_str("  }\n\n");
    }

    // 2. Input chain
    out.push_str("  chain input {\n");
    out.push_str(&format!(
        "    type filter hook input priority filter + 5; policy {};\n",
        cfg.input_policy
    ));
    out.push_str("    iifname \"lo\" accept\n");
    out.push_str("    ct state established,related accept\n");
    out.push_str("    ct state invalid drop\n");
    // Essential IPv6 NDP / PMTU / error ICMPv6 + link-local DHCPv6 client,
    // plus IPv4 PMTUD/error ICMP so disabling ping (`allow_icmp = false`)
    // never drops IPv4 frag-needed and causes TCP blackholes.
    out.push_str("    ip6 nexthdr icmpv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n");
    out.push_str("    ip6 saddr fe80::/10 udp dport 546 accept\n");
    out.push_str("    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n");
    if cfg.allow_icmp {
        out.push_str("    ip protocol icmp accept\n");
        out.push_str("    ip6 nexthdr icmpv6 icmpv6 type { echo-request, echo-reply } accept\n");
    }
    if !enabled_lfs.is_empty() {
        out.push_str(&format!(
            "    ct mark {FLYX_FW_REDIRECT_MARK} ct status dnat accept\n"
        ));
    }
    if cfg.auto_allow_forwards {
        // Same-node FLYX DNAT forwards land in `input` instead of `forward`.
        out.push_str(&format!(
            "    ct mark {FLYX_DNAT_MARK} ct status dnat ct state new accept\n"
        ));
    }
    if cfg.docker_mode == "standard" {
        // In standard Docker mode, allow containers on local bridges to reach
        // host services (e.g. host DNS, host.docker.internal, host reverse proxy).
        out.push_str("    iifname \"docker0\" accept\n");
        out.push_str("    iifname \"br-*\" accept\n");
    }
    for iface in &cfg.custom_interfaces {
        let trimmed = iface.trim();
        out.push_str(&format!("    iifname \"{trimmed}\" accept\n"));
    }
    // User custom rules in exact configured order
    for (idx, rule) in cfg.rules.iter().enumerate() {
        for line in render_input_rule_lines(rule, idx)? {
            out.push_str(&line);
        }
    }
    // Auto-allowed FLYX managed inbound / mux / ACME ports
    // (unrestricted), plus source-restricted temporary ports
    // (iperf3 tests). Restricted ports render even when
    // auto_allow_inbounds is off: they are explicit, short-lived
    // and source-limited, not a standing inbound opening. They
    // must never be merged into the unrestricted sets.
    if !plan.managed_ports.is_empty() {
        let mut tcp_ranges: BTreeSet<PortRange> = BTreeSet::new();
        let mut udp_ranges: BTreeSet<PortRange> = BTreeSet::new();
        for mp in &plan.managed_ports {
            if !mp.allow_sources.is_empty() {
                let (v4_srcs, v6_srcs) = split_v4_v6_sources(&mp.allow_sources)?;
                let port_expr = format_port_set(&parse_port_expr(&mp.port)?);
                let protos: &[&str] = match mp.protocol.as_str() {
                    "tcp" => &["tcp"],
                    "udp" => &["udp"],
                    "both" => &["tcp", "udp"],
                    _ => &[],
                };
                let mut prefixes = Vec::new();
                if !v4_srcs.is_empty() {
                    prefixes.push(format!("ip saddr {} ", format_addr_set(&v4_srcs)));
                }
                if !v6_srcs.is_empty() {
                    prefixes.push(format!("ip6 saddr {} ", format_addr_set(&v6_srcs)));
                }
                for prefix in &prefixes {
                    for proto in protos {
                        out.push_str(&format!(
                            "    {prefix}{proto} dport {port_expr} accept comment \"flyx_managed_restricted\"\n"
                        ));
                    }
                }
                continue;
            }
            if !cfg.auto_allow_inbounds {
                continue;
            }
            let ranges = parse_port_expr(&mp.port)?;
            match mp.protocol.as_str() {
                "tcp" => tcp_ranges.extend(ranges),
                "udp" => udp_ranges.extend(ranges),
                "both" => {
                    tcp_ranges.extend(ranges.iter().copied());
                    udp_ranges.extend(ranges);
                }
                _ => {}
            }
        }
        if !tcp_ranges.is_empty() {
            let v = merge_port_ranges(tcp_ranges.into_iter().collect());
            out.push_str(&format!(
                "    tcp dport {} accept comment \"flyx_managed_inbounds\"\n",
                format_port_set(&v)
            ));
        }
        if !udp_ranges.is_empty() {
            let v = merge_port_ranges(udp_ranges.into_iter().collect());
            out.push_str(&format!(
                "    udp dport {} accept comment \"flyx_managed_inbounds\"\n",
                format_port_set(&v)
            ));
        }
    }
    out.push_str("  }\n\n");

    // 3. Forward chain
    out.push_str("  chain forward {\n");
    out.push_str(&format!(
        "    type filter hook forward priority filter + 5; policy {};\n",
        cfg.forward_policy
    ));
    if cfg.mss_clamp > 0 {
        // Clamp ONLY downward (`size > N`) and scope to FLYX DNAT flows
        // so Docker container forwards are untouched. IPv6 headers are
        // 20 bytes larger than IPv4, so subtract 20 for IPv6 (min 536)
        // to match the same effective path MTU.
        let v4_mss = cfg.mss_clamp;
        let v6_mss = cfg.mss_clamp.saturating_sub(20).max(536);
        out.push_str(&format!(
            "    meta nfproto ipv4 ct mark {FLYX_DNAT_MARK} ct status dnat tcp flags syn / syn,rst tcp option maxseg size > {v4_mss} tcp option maxseg size set {v4_mss}\n"
        ));
        out.push_str(&format!(
            "    meta nfproto ipv6 ct mark {FLYX_DNAT_MARK} ct status dnat tcp flags syn / syn,rst tcp option maxseg size > {v6_mss} tcp option maxseg size set {v6_mss}\n"
        ));
    }
    out.push_str("    ct state established,related accept\n");
    out.push_str("    ct state invalid drop\n");
    if cfg.auto_allow_forwards {
        out.push_str(&format!(
            "    ct mark {FLYX_DNAT_MARK} ct status dnat ct state new accept\n"
        ));
    }
    match cfg.docker_mode.as_str() {
        "standard" => {
            out.push_str("    iifname \"docker0\" accept\n");
            out.push_str("    oifname \"docker0\" accept\n");
            out.push_str("    iifname \"br-*\" accept\n");
            out.push_str("    oifname \"br-*\" accept\n");
            out.push_str("    ct status dnat ct state new accept\n");
        }
        "strict" => {
            // Container outbound + inter-bridge initiated by containers is allowed;
            // published `-p` ports only pass when matched by explicit user rules below.
            out.push_str("    iifname \"docker0\" accept\n");
            out.push_str("    iifname \"br-*\" accept\n");
            for (idx, rule) in cfg.rules.iter().enumerate() {
                for line in render_strict_docker_rule_lines(rule, idx)? {
                    out.push_str(&line);
                }
            }
        }
        _ => {}
    }
    for iface in &cfg.custom_interfaces {
        let trimmed = iface.trim();
        out.push_str(&format!("    iifname \"{trimmed}\" accept\n"));
        out.push_str(&format!("    oifname \"{trimmed}\" accept\n"));
    }
    out.push_str("  }\n");
    out.push_str("}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ssh_rule(port: u16) -> FirewallRule {
        FirewallRule {
            id: "ssh".into(),
            name: "SSH".into(),
            enabled: true,
            action: "accept".into(),
            protocol: "tcp".into(),
            port: port.to_string(),
            sources: Vec::new(),
            source_node_ids: Vec::new(),
            resolved_sources: Vec::new(),
            rate_limit: Some(FirewallRateLimit {
                count: 10,
                unit: "minute".into(),
                burst: 5,
            }),
        }
    }

    #[test]
    fn disabled_plan_emits_idempotent_delete() {
        let plan = FirewallPlan::default();
        let script = render_firewall_script(&plan).unwrap();
        assert_eq!(script, "table inet flyx_fw {}\ndelete table inet flyx_fw\n");
    }

    #[test]
    fn restricted_managed_port_only_opens_to_sources() {
        // Temporary iperf3 port: source-restricted, renders even
        // with auto_allow_inbounds off, and is never merged into
        // the unrestricted managed-inbound sets.
        let plan = FirewallPlan {
            config: FirewallConfig {
                enabled: true,
                input_policy: "drop".into(),
                auto_allow_inbounds: false,
                ..Default::default()
            },
            managed_ports: vec![
                FirewallManagedPort {
                    protocol: "both".into(),
                    port: "40001".into(),
                    source: "iperf:task-1".into(),
                    allow_sources: vec!["8.8.8.8".into(), "2001:db8::5".into()],
                },
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "443".into(),
                    source: "inbound:AnyTLS".into(),
                    allow_sources: Vec::new(),
                },
            ],
            ..Default::default()
        };
        let script = render_firewall_script(&plan).unwrap();
        assert!(script.contains(
            "ip saddr 8.8.8.8 tcp dport 40001 accept comment \"flyx_managed_restricted\""
        ), "{script}");
        assert!(script.contains(
            "ip saddr 8.8.8.8 udp dport 40001 accept comment \"flyx_managed_restricted\""
        ));
        assert!(script.contains(
            "ip6 saddr 2001:db8::5 tcp dport 40001 accept comment \"flyx_managed_restricted\""
        ));
        // No unrestricted opening of the test port or of 443
        // (auto_allow_inbounds off suppresses only the latter).
        assert!(!script.contains("tcp dport 40001 accept comment \"flyx_managed_inbounds\""));
        assert!(!script.contains("dport 443"));
        // Invalid / empty-after-parse sources are rejected, never
        // widened to any-source.
        let mut bad = plan.clone();
        bad.managed_ports[0].allow_sources = vec!["not-an-ip".into()];
        assert!(render_firewall_script(&bad).is_err());
        bad.managed_ports[0].allow_sources = vec!["  ".into()];
        assert!(render_firewall_script(&bad).is_err());
        // Wire compat: old agents/panels omit allowSources.
        let mp: FirewallManagedPort =
            serde_json::from_str(r#"{"protocol":"tcp","port":"443","source":"x"}"#).unwrap();
        assert!(mp.allow_sources.is_empty());
        let wire = serde_json::to_string(&mp).unwrap();
        assert!(!wire.contains("allowSources"), "{wire}");
    }

    #[test]
    fn renders_full_ruleset_with_ssh_ratelimit_sources_docker_and_redirect() {
        let plan = FirewallPlan {
            generation: "fw1".into(),
            config: FirewallConfig {
                enabled: true,
                input_policy: "drop".into(),
                forward_policy: "drop".into(),
                allow_icmp: true,
                auto_allow_inbounds: true,
                auto_allow_forwards: true,
                mss_clamp: 1420,
                docker_mode: "strict".into(),
                custom_interfaces: vec!["tailscale0".into()],
                rules: vec![
                    sample_ssh_rule(52021),
                    FirewallRule {
                        id: "relay-only".into(),
                        name: "中转入口白名单".into(),
                        enabled: true,
                        action: "accept".into(),
                        protocol: "both".into(),
                        port: "31500,50880".into(),
                        sources: vec!["10.1.0.5".into(), "2001:db8::1/64".into()],
                        source_node_ids: vec![],
                        resolved_sources: vec![],
                        rate_limit: None,
                    },
                ],
                local_forwards: vec![FirewallLocalForward {
                    id: "lf1".into(),
                    name: "8443转443".into(),
                    enabled: true,
                    protocol: "tcp".into(),
                    in_port: 8443,
                    to_port: 443,
                    sources: vec![],
                    source_node_ids: vec![],
                    resolved_sources: vec![],
                }],
            },
            managed_ports: vec![
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "443".into(),
                    source: "inbound:AnyTLS".into(),
                    allow_sources: Vec::new(),
                },
                FirewallManagedPort {
                    protocol: "udp".into(),
                    port: "20000-30000".into(),
                    source: "hop:Hy2".into(),
                    allow_sources: Vec::new(),
                },
            ],
            has_active_forwards: true,
            require_confirm: true,
            confirm_timeout_secs: 60,
            allow_ssh_lockout: false,
        };
        let script = render_firewall_script(&plan).unwrap();
        assert!(script.contains("table inet flyx_fw {"));
        assert!(script.contains("priority dstnat + 5; policy accept;"));
        assert!(script.contains("tcp dport 8443 ct mark set 0x464c5957 redirect to :443"));
        assert!(script.contains("ct mark 0x464c5957 ct status dnat accept"));
        assert!(script.contains("ct mark 0x464c5958 ct status dnat ct state new accept"));
        // Rate limit is a shared named object: one bucket for every line
        // the rule renders (input + strict-Docker mirror), not per-line.
        assert!(script.contains("limit rl_fw_0 { rate over 10/minute burst 5 packets }"));
        assert!(script.contains(
            "tcp dport 52021 ct state new limit name \"rl_fw_0\" drop"
        ));
        assert!(script.contains("tcp dport 52021 ct state new accept"));
        assert!(!script.contains("limit rate"));
        // input line + both strict-Docker mirrors share the one object.
        assert_eq!(script.matches("limit name \"rl_fw_0\"").count(), 3);
        assert!(script.contains("ip saddr 10.1.0.5 tcp dport { 31500, 50880 } accept"));
        assert!(script.contains("ip6 saddr 2001:db8::/64 udp dport { 31500, 50880 } accept"));
        assert!(script.contains("ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept"));
        assert!(script.contains("tcp dport 443 accept comment \"flyx_managed_inbounds\""));
        assert!(script.contains(
            "meta nfproto ipv4 ct mark 0x464c5958 ct status dnat tcp flags syn / syn,rst tcp option maxseg size > 1420 tcp option maxseg size set 1420"
        ));
        assert!(script.contains(
            "meta nfproto ipv6 ct mark 0x464c5958 ct status dnat tcp flags syn / syn,rst tcp option maxseg size > 1400 tcp option maxseg size set 1400"
        ));
        assert!(script.contains("udp dport 20000-30000 accept comment \"flyx_managed_inbounds\""));
        assert!(script.contains("iifname \"tailscale0\" accept"));
        assert!(script.contains("oifname \"docker0\" ct status dnat ip saddr 10.1.0.5 meta l4proto tcp ct original proto-dst { 31500, 50880 } accept"));
        assert!(!script.contains("oifname \"docker0\" accept"));
    }

    #[test]
    fn ssh_lockout_guard_detects_missing_or_shadowed_ssh_rule() {
        let mut cfg = FirewallConfig {
            enabled: true,
            input_policy: "drop".into(),
            ..Default::default()
        };
        assert!(!config_allows_any_ssh_port(&cfg, &[22]));

        cfg.rules.push(sample_ssh_rule(52021));
        assert!(!config_allows_any_ssh_port(&cfg, &[22]));
        assert!(config_allows_any_ssh_port(&cfg, &[52021]));

        // Unconditional drop before accept shadows SSH
        cfg.rules.insert(
            0,
            FirewallRule {
                id: "block".into(),
                name: "block".into(),
                enabled: true,
                action: "drop".into(),
                protocol: "tcp".into(),
                port: "52021".into(),
                ..Default::default()
            },
        );
        // Unresolved source_node_ids on an SSH rule must NOT pass lockout guard
        let empty_node_ssh = FirewallConfig {
            enabled: true,
            input_policy: "drop".into(),
            rules: vec![FirewallRule {
                id: "ssh-node".into(),
                name: "SSH from empty node".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "tcp".into(),
                port: "22".into(),
                sources: vec![],
                source_node_ids: vec![99],
                resolved_sources: vec![],
                rate_limit: None,
            }],
            ..Default::default()
        };
        assert!(!config_allows_any_ssh_port(&empty_node_ssh, &[22]));
    }

    #[test]
    fn rejects_invalid_inputs_and_injection_attempts() {
        let mut cfg = FirewallConfig {
            enabled: true,
            ..Default::default()
        };
        cfg.custom_interfaces.push("eth0\"; drop".into());
        assert!(validate_firewall_config(&cfg).is_err());

        cfg.custom_interfaces.clear();
        cfg.rules.push(FirewallRule {
            id: "r1".into(),
            name: "bad".into(),
            enabled: true,
            action: "accept".into(),
            protocol: "any".into(),
            port: "".into(),
            ..Default::default()
        });
        // protocol=any without sources must be rejected
        assert!(validate_firewall_config(&cfg).is_err());
    }

    #[test]
    fn merges_overlapping_ports_and_subsumed_cidrs() {
        let ports = parse_port_expr("20000, 20000-30000, 30001, 443").unwrap();
        assert_eq!(
            ports,
            vec![
                PortRange { start: 443, end: 443 },
                PortRange { start: 20000, end: 30001 }
            ]
        );
        let (v4, v6) = split_v4_v6_sources(&[
            "10.0.0.5".into(),
            "10.0.0.0/24".into(),
            "10.0.1.0/24".into(),
            "2001:db8::1".into(),
            "2001:db8::/64".into(),
        ])
        .unwrap();
        assert_eq!(v4, vec!["10.0.0.0/24", "10.0.1.0/24"]);
        assert_eq!(v6, vec!["2001:db8::/64"]);
    }

    #[test]
    fn unresolved_node_source_never_widens_to_any() {
        let rule = FirewallRule {
            id: "n1".into(),
            name: "空节点".into(),
            enabled: true,
            action: "accept".into(),
            protocol: "tcp".into(),
            port: "443".into(),
            sources: vec![],
            source_node_ids: vec![99],
            resolved_sources: vec![],
            rate_limit: None,
        };
        let lines = render_input_rule_lines(&rule, 0).unwrap();
        assert!(lines.is_empty(), "must fail closed instead of opening to any");

        // Both directions surface explicitly: accept unresolved is a
        // lockout risk, drop unresolved is fail-open.
        let mut drop_rule = rule.clone();
        drop_rule.action = "drop".into();
        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![rule, drop_rule],
            ..Default::default()
        };
        let warnings = unresolved_source_warnings(&cfg);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("放行规则未生效"), "{warnings:?}");
        assert!(warnings[1].contains("fail-open"), "{warnings:?}");
        // Resolved sources clear the warning.
        let mut cfg2 = cfg.clone();
        cfg2.rules[0].resolved_sources = vec!["1.2.3.4".into()];
        cfg2.rules[1].resolved_sources = vec!["5.6.7.8".into()];
        assert!(unresolved_source_warnings(&cfg2).is_empty());
    }

    #[test]
    fn rendered_scripts_pass_real_nft_dry_run_when_available() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let nft_bin = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file());
        let Some(nft) = nft_bin else {
            return;
        };

        let cases = [
            FirewallPlan::default(),
            FirewallPlan {
                generation: "dry-std".into(),
                config: FirewallConfig {
                    enabled: true,
                    input_policy: "drop".into(),
                    forward_policy: "drop".into(),
                    allow_icmp: true,
                    auto_allow_inbounds: true,
                    auto_allow_forwards: true,
                    mss_clamp: 1420,
                    docker_mode: "standard".into(),
                    custom_interfaces: vec!["tailscale0".into()],
                    rules: vec![
                        sample_ssh_rule(52021),
                        FirewallRule {
                            id: "r-multi".into(),
                            name: "多源双栈".into(),
                            enabled: true,
                            action: "accept".into(),
                            protocol: "both".into(),
                            port: "80,443,8000-8100".into(),
                            sources: vec![
                                "10.0.0.5".into(),
                                "10.0.0.0/24".into(),
                                "192.168.10.0/24".into(),
                                "2001:db8::1".into(),
                                "2001:db8::/64".into(),
                            ],
                            source_node_ids: vec![],
                            resolved_sources: vec![],
                            rate_limit: None,
                        },
                    ],
                    local_forwards: vec![FirewallLocalForward {
                        id: "lf1".into(),
                        name: "local-redir".into(),
                        enabled: true,
                        protocol: "both".into(),
                        in_port: 8443,
                        to_port: 443,
                        sources: vec!["10.1.0.1".into()],
                        source_node_ids: vec![],
                        resolved_sources: vec![],
                    }],
                },
                managed_ports: vec![
                    FirewallManagedPort {
                        protocol: "tcp".into(),
                        port: "443".into(),
                        source: "inbound:AnyTLS".into(),
                        allow_sources: Vec::new(),
                    },
                    FirewallManagedPort {
                        protocol: "udp".into(),
                        port: "20000-30000".into(),
                        source: "hop:Hy2".into(),
                        allow_sources: Vec::new(),
                    },
                    FirewallManagedPort {
                        protocol: "udp".into(),
                        port: "20000".into(),
                        source: "inbound:Hy2".into(),
                        allow_sources: Vec::new(),
                    },
                ],
                has_active_forwards: true,
                require_confirm: true,
                confirm_timeout_secs: 60,
                allow_ssh_lockout: false,
            },
            FirewallPlan {
                generation: "dry-strict".into(),
                config: FirewallConfig {
                    enabled: true,
                    input_policy: "accept".into(),
                    forward_policy: "drop".into(),
                    allow_icmp: false,
                    auto_allow_inbounds: true,
                    auto_allow_forwards: true,
                    mss_clamp: 0,
                    docker_mode: "strict".into(),
                    custom_interfaces: vec![],
                    rules: vec![
                        sample_ssh_rule(22),
                        FirewallRule {
                            id: "drop-bad".into(),
                            name: "封禁扫描源".into(),
                            enabled: true,
                            action: "drop".into(),
                            protocol: "any".into(),
                            port: "".into(),
                            sources: vec!["203.0.113.0/24".into()],
                            source_node_ids: vec![],
                            resolved_sources: vec![],
                            rate_limit: None,
                        },
                    ],
                    local_forwards: vec![],
                },
                managed_ports: vec![],
                has_active_forwards: false,
                require_confirm: true,
                confirm_timeout_secs: 60,
                allow_ssh_lockout: false,
            },
        ];

        for plan in &cases {
            let script = render_firewall_script(plan).unwrap();
            if plan.config.mss_clamp == 0 {
                assert!(
                    !script.contains("maxseg"),
                    "mss_clamp=0 should omit maxseg rules:\n{script}"
                );
            }
            let mut child = Command::new(nft)
                .args(["-c", "-f", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn nft");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "nft -c -f - failed for {}:\n{}\nstderr: {}",
                plan.generation,
                script,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
