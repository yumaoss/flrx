use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedMessage {
    pub encrypted: bool,
    pub data: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastMessage {
    pub id: i64,
    #[serde(rename = "type")]
    pub r#type: String,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostFacts {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub kernel: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub cpu_name: String,
    #[serde(default)]
    pub virtualization: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemInfo {
    #[serde(default)]
    pub uptime: u64,
    #[serde(default)]
    pub bytes_received: u64,
    #[serde(default)]
    pub bytes_transmitted: u64,
    #[serde(default)]
    pub cpu_usage: f64,
    #[serde(default)]
    pub memory_usage: f64,
    #[serde(default)]
    pub disk_usage: f64,
    #[serde(default)]
    pub load1: f64,
    #[serde(default)]
    pub load5: f64,
    #[serde(default)]
    pub load15: f64,
    #[serde(default)]
    pub tcp_conns: i64,
    #[serde(default)]
    pub udp_conns: i64,
    #[serde(default)]
    pub net_in_speed: i64,
    #[serde(default)]
    pub net_out_speed: i64,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub cpu_cores: i32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub mem_used: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub mem_total: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub disk_used: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub disk_total: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub swap_used: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub swap_total: u64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub process_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    /// Default-route interface name (e.g. "eth0"); empty when unknown.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nic: String,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsCommand {
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(default)]
    pub data: serde_json::Value,
    #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandResponse {
    #[serde(rename = "type")]
    pub r#type: String,
    pub success: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

// ─── Agent Kernel-Mode nftables Forwarding Protocol ───────────────────

/// One landing target of a (possibly multi-target) forward rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NftTarget {
    pub host: String,
    pub port: u16,
}

/// Multi-target selection strategy values stored in
/// `NftForwardRule::strategy` / `forward.strategy`.
pub const STRATEGY_FIFO: &str = "fifo"; // 主备: first healthy target
pub const STRATEGY_ROUND: &str = "round"; // 轮询: numgen inc
pub const STRATEGY_RAND: &str = "rand"; // 随机: numgen random

/// Normalize a strategy string; unknown/empty values mean 主备 (fifo),
/// matching the historical DB default.
pub fn normalized_strategy(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        STRATEGY_ROUND => STRATEGY_ROUND,
        STRATEGY_RAND => STRATEGY_RAND,
        _ => STRATEGY_FIFO,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NftForwardRule {
    pub forward_id: i64,
    pub in_port: u16,
    #[serde(default)]
    pub bind_ip: String,
    /// First target, kept for wire compatibility with older agents.
    pub target_host: String,
    pub target_port: u16,
    /// All landing targets when the forward has more than one
    /// (empty = single target in target_host/target_port). Newer
    /// agents resolve/render every entry; older agents ignore this
    /// field and keep forwarding to the first target only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<NftTarget>,
    /// Multi-target strategy: fifo | round | rand (see constants).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub strategy: String,
    #[serde(default = "default_protocols")]
    pub protocols: Vec<String>,
    #[serde(default)]
    pub paused: bool,
    /// Panel intent only (M5): the agent additionally requires its
    /// local allow_private_targets policy before a private target is
    /// authorized; metadata/loopback/link-local are always rejected.
    #[serde(default)]
    pub allow_private_target: bool,
    /// Source restriction for tunnel intermediate/landing hops:
    /// IP/CIDR entries the previous hop may connect from. Empty =
    /// unrestricted (entry hops, external previous hop in auto
    /// mode, restriction disabled). Non-empty renders an
    /// `ip/ip6 saddr {…}` match on the DNAT rule; a target family
    /// with no allowed source of that family renders no DNAT at
    /// all (fail-closed per family). Older agents ignore this
    /// field, so the restriction only takes effect once the agent
    /// is upgraded to the panel's version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_sources: Vec<String>,
}

impl NftForwardRule {
    /// Effective target list: `targets` when populated, otherwise the
    /// legacy single target_host/target_port pair.
    pub fn effective_targets(&self) -> Vec<NftTarget> {
        if self.targets.is_empty() {
            vec![NftTarget {
                host: self.target_host.clone(),
                port: self.target_port,
            }]
        } else {
            self.targets.clone()
        }
    }
}

fn default_protocols() -> Vec<String> {
    vec!["tcp".to_string(), "udp".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NftForwardPlan {
    #[serde(default)]
    pub generation: String,
    #[serde(default)]
    pub node_id: i64,
    #[serde(default)]
    pub rules: Vec<NftForwardRule>,
    /// Node egress selection (`node.interface_name`): an IP literal
    /// SNATs forwarded traffic to that source address; an interface
    /// name is resolved by the agent to that interface's primary IP
    /// and SNATs to it. Empty = masquerade (historical behavior).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub egress: String,
    /// Node TCP listen address (`node.tcp_listen_addr`): a specific IP
    /// restricts TCP DNAT to packets addressed to it; wildcard forms
    /// ("", "[::]", "0.0.0.0", "::") accept any local address.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tcp_listen_addr: String,
    /// Node UDP listen address; same semantics as tcp_listen_addr.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub udp_listen_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftBlockRequest {
    pub port: u16,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NftCounterSample {
    #[serde(default)]
    pub generation: String,
    pub forward_id: i64,
    pub direction: String, // "to-target" | "from-target"
    pub protocol: String,  // "tcp" | "udp"
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NftForwardCollectResponse {
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub samples: Vec<NftCounterSample>,
}

// ─── Proxy Kernel & SNI Mux Protocol ──────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GitHubReleaseSpec {
    pub repo: String,
    #[serde(default)]
    pub tag: String,
    pub asset: String,
    // The old `proxy` mirror/relay field is gone: restricted-network
    // downloads go through the panel file cache instead (see
    // `KernelDownload::panel_tokens`). An old panel still sending
    // `proxy` is tolerated — serde ignores unknown fields.
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct KernelDownload {
    pub url: String,
    #[serde(rename = "checksumUrl", default)]
    pub checksum_url: String,
    pub archive: String, // "zip" | "tar.gz" | "raw"
    #[serde(rename = "binName")]
    pub bin_name: String,
    #[serde(rename = "archMap", default)]
    pub arch_map: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub sha256: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<GitHubReleaseSpec>,
    /// Panel file-cache download tokens, keyed by the *mapped* arch
    /// name (the `arch_map` value for this host, same key space as
    /// `sha256`). When an entry exists for the host's mapped arch,
    /// the agent fetches the archive from its own configured panel
    /// origin — `GET {panel}/api/v1/open_api/kernel/file/{sha256}
    /// ?token=...` — instead of the GitHub/official URL, and never
    /// falls back to direct download on failure. The pinned
    /// `sha256` for that arch is both the cache key and the
    /// verification hash. Tokens are short-lived credentials.
    /// Absent on old panels (agent downloads directly).
    #[serde(rename = "panelTokens", default, skip_serializing_if = "HashMap::is_empty")]
    pub panel_tokens: HashMap<String, String>,
}

// Manual Debug: panel tokens are credentials and must never reach a
// log. Arch keys are shown (they identify which entries exist);
// values are redacted.
impl std::fmt::Debug for KernelDownload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut panel_arches: Vec<&String> = self.panel_tokens.keys().collect();
        panel_arches.sort();
        f.debug_struct("KernelDownload")
            .field("url", &self.url)
            .field("checksum_url", &self.checksum_url)
            .field("archive", &self.archive)
            .field("bin_name", &self.bin_name)
            .field("arch_map", &self.arch_map)
            .field("sha256", &self.sha256)
            .field("github", &self.github)
            .field(
                "panel_tokens",
                &format!("{{arches: {panel_arches:?}, tokens: <redacted>}}"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExtraBinary {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub download: Option<KernelDownload>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessSpec {
    pub name: String,
    #[serde(default)]
    pub bin: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub env: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelFile {
    pub name: String,
    pub content: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct GeoFile {
    pub name: String,
    pub url: String,
    /// Pinned SHA-256 of the file content; agent refuses to download
    /// without a valid hash. Default keeps old panels compatible.
    #[serde(default)]
    pub sha256: String,
    /// Panel file-cache download token. When non-empty the agent
    /// fetches the file from its own configured panel origin —
    /// `GET {panel}/api/v1/open_api/kernel/file/{sha256}?token=...`
    /// — instead of `url` (which may then be empty: panel cache
    /// direct supply), and never falls back to the URL on failure.
    /// Short-lived credential. Absent on old panels.
    #[serde(rename = "panelToken", default, skip_serializing_if = "String::is_empty")]
    pub panel_token: String,
}

// Manual Debug: the panel token is a credential and must never
// reach a log.
impl std::fmt::Debug for GeoFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoFile")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("sha256", &self.sha256)
            .field(
                "panel_token",
                &if self.panel_token.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelPort {
    #[serde(rename = "inboundId")]
    pub inbound_id: i64,
    pub port: u16,
    pub network: String,
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    #[serde(rename = "hopFrom", default)]
    pub hop_from: u16,
    #[serde(rename = "hopTo", default)]
    pub hop_to: u16,
    #[serde(rename = "limitUpMbps", default)]
    pub limit_up_mbps: i32,
    #[serde(rename = "limitDownMbps", default)]
    pub limit_down_mbps: i32,
}

/// Per-subscription traffic metering runs over each kernel's own
/// stats API (xray StatsService / sing-box v2ray_api), queried by the
/// agent on loopback. The previous SO_MARK/routing_mark + nft counter
/// scheme never counted: kernels run under a dedicated uid with only
/// CAP_NET_BIND_SERVICE, and SO_MARK requires CAP_NET_ADMIN, which a
/// kernel must never hold (it could rewrite the nft guard itself).
/// The panel picks a loopback stats port per kernel (avoiding every
/// inbound/forward/mux port on the node) and lists the subscription
/// ids to meter; the agent queries `user>>>sub-{id}>>>traffic>>>*`
/// counters, settles kernel-restart resets into monotonic totals,
/// and reports them as UserCounter samples.
pub const STATS_PORT_RANGE_START: u16 = 29100;
pub const STATS_PORT_RANGE_END: u16 = 29200;

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelApplyRequest {
    #[serde(rename = "type")]
    pub r#type: String,
    pub version: String,
    #[serde(default)]
    pub download: Option<KernelDownload>,
    #[serde(default)]
    pub files: Vec<KernelFile>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<ProcessSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extras: Vec<ExtraBinary>,
    #[serde(default)]
    pub hash: String,
    pub enabled: bool,
    #[serde(default)]
    pub ports: Vec<KernelPort>,
    /// Loopback stats API port rendered into the kernel config
    /// (0 = no stats API, e.g. snell/mieru or no metered users).
    #[serde(rename = "statsPort", default, skip_serializing_if = "is_zero_u16")]
    pub stats_port: u16,
    /// Subscription ids whose per-user stats counters the agent
    /// collects from this kernel.
    #[serde(rename = "statsUsers", default, skip_serializing_if = "Vec::is_empty")]
    pub stats_users: Vec<i64>,
    #[serde(rename = "geoData", default, skip_serializing_if = "Vec::is_empty")]
    pub geo_data: Vec<GeoFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelControlRequest {
    #[serde(rename = "type")]
    pub r#type: String,
    pub action: String, // "start" | "stop" | "restart" | "logs" | "remove"
    #[serde(default)]
    pub lines: usize,
}

/// One kernel-log deprecation warning the agent parsed out of the
/// kernel's own output (e.g. sing-box `legacy DNS servers is
/// deprecated in sing-box 1.12.0 and will be removed in sing-box
/// 1.14.0`). Structured, not raw log text: the agent normalizes and
/// truncates every field before it leaves the node, and the panel
/// re-validates/caps on ingest. `feature` is the dedupe identity
/// (same kernel + same feature notifies once per kernel version).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DeprecationWarning {
    #[serde(default)]
    pub feature: String,
    #[serde(rename = "deprecatedIn", default, skip_serializing_if = "String::is_empty")]
    pub deprecated_in: String,
    #[serde(rename = "removedIn", default, skip_serializing_if = "String::is_empty")]
    pub removed_in: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelState {
    #[serde(rename = "type")]
    pub r#type: String,
    pub running: bool,
    pub enabled: bool,
    pub pid: u32,
    pub version: String,
    #[serde(rename = "configHash")]
    pub config_hash: String,
    pub error: String,
    pub restarts: i32,
    #[serde(rename = "startedAt")]
    pub started_at: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<String>,
    /// Measured binary version: the agent runs the kernel's own
    /// version command (fixed argv, timeout) and reports what the
    /// binary says, `"unknown"` when the probe timed out or the
    /// output did not parse. Empty = old agent that never probes
    /// (panel shows 未上报, distinct from an honest unknown).
    #[serde(rename = "binaryVersion", default, skip_serializing_if = "String::is_empty")]
    pub binary_version: String,
    /// Deprecation warnings parsed from this kernel's log output,
    /// deduplicated agent-side by feature. Empty for old agents.
    #[serde(
        rename = "deprecationWarnings",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub deprecation_warnings: Vec<DeprecationWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelCounter {
    #[serde(rename = "inboundId")]
    pub inbound_id: i64,
    pub proto: String,
    pub dir: String, // "in" | "out"
    pub bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UserCounter {
    pub id: i64,
    pub dir: String, // "up" | "down"
    pub bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UserOnlineIp {
    pub id: i64,
    pub ip: String,
    #[serde(rename = "lastSeen")]
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MuxRoute {
    pub sni: String,
    pub target: String,
    #[serde(rename = "proxyProtocol", default)]
    pub proxy_protocol: bool,
    #[serde(default)]
    pub allow: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MuxConfig {
    pub enabled: bool,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub routes: Vec<MuxRoute>,
    #[serde(rename = "fallbackTarget", default)]
    pub fallback_target: String,
    #[serde(rename = "fallbackProxy", default)]
    pub fallback_proxy: bool,
    /// Source IP/CIDR allow list mirrored from a whitelisted backend
    /// inbound when the fallback target points at one; None = no
    /// fallback allowlist configured (legacy behavior).
    #[serde(rename = "fallbackAllow", default, skip_serializing_if = "Option::is_none")]
    pub fallback_allow: Option<Vec<String>>,
    #[serde(default)]
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MuxState {
    pub enabled: bool,
    pub running: bool,
    pub listen: String,
    pub port: u16,
    #[serde(rename = "configHash")]
    pub config_hash: String,
    #[serde(default)]
    pub error: String,
    #[serde(rename = "routeCount")]
    pub route_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelStatus {
    #[serde(default)]
    pub kernels: Vec<KernelState>,
    #[serde(default)]
    pub counters: Vec<KernelCounter>,
    #[serde(default)]
    pub users: Vec<UserCounter>,
    /// Why per-user stats collection failed/degraded this round
    /// (empty = healthy or nothing to meter). Surfaced so a broken
    /// metering chain is visible instead of silently billing zero.
    #[serde(rename = "statsError", default, skip_serializing_if = "String::is_empty")]
    pub stats_error: String,
    #[serde(rename = "userIps", default)]
    pub user_ips: Vec<UserOnlineIp>,
    #[serde(default)]
    pub epoch: String,
    #[serde(rename = "nftAvailable")]
    pub nft_available: bool,
    #[serde(rename = "nftError", default)]
    pub nft_error: String,
    #[serde(default)]
    pub mux: Option<MuxState>,
    /// Local TCP LISTEN / UDP bound ports observed by the agent.
    /// Option distinguishes a new agent reporting an empty set from an
    /// older agent that omits the field (panel keeps the last report).
    #[serde(rename = "listenPorts", default, skip_serializing_if = "Option::is_none")]
    pub listen_ports: Option<Vec<u16>>,
}

// ─── Probes & Tuning ──────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingRequest {
    pub ip: String,
    pub port: u16,
    #[serde(default = "default_ping_count")]
    pub count: usize,
    #[serde(default = "default_ping_timeout")]
    pub timeout: u64,
    /// Panel intent only (M5); see NftForwardRule::allow_private_target.
    #[serde(default, rename = "allowPrivate")]
    pub allow_private: bool,
}

fn default_ping_count() -> usize {
    4
}
fn default_ping_timeout() -> u64 {
    3000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracerouteRequest {
    pub ip: String,
    #[serde(default)]
    pub hops: usize,
    #[serde(default)]
    pub ipv6: bool,
    /// Panel intent only (M5); see NftForwardRule::allow_private_target.
    #[serde(default, rename = "allowPrivate")]
    pub allow_private: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceCheckRequest {
    #[serde(rename = "serviceId", default)]
    pub service_id: i64,
    #[serde(rename = "type")]
    pub check_type: String, // "tcp" | "icmp" | "http"
    pub target: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default = "default_ping_timeout")]
    pub timeout: u64,
    /// Panel intent only (M5); see NftForwardRule::allow_private_target.
    #[serde(default, rename = "allowPrivate")]
    pub allow_private: bool,
}

/// Panel-channel release download (for agents that cannot reach
/// GitHub, e.g. port 443 blocked): the panel has cached the release
/// bundle + checksums.txt and issues a short-lived token for
/// `GET {panel}/api/v1/open_api/agent/release/v{version}/{file}?token=…`.
/// Only the token and the bundle's pinned SHA-256 cross the wire —
/// never a URL: the agent builds the endpoint from its own panel
/// config, refuses redirects, and requires checksums.txt to agree
/// with `sha256` before installing anything.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct PanelDownloadRequest {
    /// Short-lived download token for the panel release endpoint.
    #[serde(default)]
    pub token: String,
    /// Expected SHA-256 (64 hex) of the release bundle for the
    /// agent's architecture, as pinned by the panel from the
    /// official checksums.txt.
    #[serde(default)]
    pub sha256: String,
}

// Manual Debug: the token is a credential and must never reach a log.
impl std::fmt::Debug for PanelDownloadRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanelDownloadRequest")
            .field("token", &"<redacted>")
            .field("sha256", &self.sha256)
            .finish()
    }
}

/// Panel -> agent: upgrade the agent binary to a published release.
/// Only the version crosses the wire; the agent constructs the
/// official GitHub release URL itself and verifies checksums.txt,
/// so a compromised panel cannot point the agent at arbitrary code.
/// When `panel_download` is present the bundle is instead fetched
/// from the panel itself (see [`PanelDownloadRequest`]); the base
/// URL still comes from the agent's own config, never the panel.
/// Absent on old panels (agent uses GitHub); ignored by old agents.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentUpgradeRequest {
    #[serde(default)]
    pub version: String,
    /// Explicit admin confirmation for installing an older release.
    #[serde(default, rename = "allowDowngrade")]
    pub allow_downgrade: bool,
    #[serde(default, rename = "panelDownload", skip_serializing_if = "Option::is_none")]
    pub panel_download: Option<PanelDownloadRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TuneApplyRequest {
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub sysctl: HashMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_upgrade_panel_download_compat() {
        // Old panel: no panelDownload field -> None (GitHub channel).
        let req: AgentUpgradeRequest =
            serde_json::from_str(r#"{"version":"4.1.0","allowDowngrade":true}"#).unwrap();
        assert!(req.panel_download.is_none());
        // New panel: panelDownload parsed.
        let req: AgentUpgradeRequest = serde_json::from_str(
            r#"{"version":"4.1.0","panelDownload":{"token":"abc123","sha256":"d7d09a548f227f1a2e87aa34abec0a46cc47f6e58d39a456ddcbd9c982adf4fb"}}"#,
        )
        .unwrap();
        let pd = req.panel_download.unwrap();
        assert_eq!(pd.token, "abc123");
        assert_eq!(pd.sha256.len(), 64);
        // Serializing without panel download omits the field, so an
        // old agent sees exactly the old wire shape.
        let wire = serde_json::to_string(&AgentUpgradeRequest {
            version: "4.1.0".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(!wire.contains("panelDownload"), "{wire}");
    }

    #[test]
    fn kernel_download_panel_tokens_compat() {
        // Old panel: no panelTokens, and the removed github.proxy
        // mirror field is still sent — both must parse (unknown
        // fields are ignored), with no panel channel selected.
        let dl: KernelDownload = serde_json::from_str(
            r#"{"url":"https://github.com/a/b/releases/download/v1/x.zip","archive":"zip","binName":"xray","sha256":{"amd64":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"github":{"repo":"a/b","tag":"v1","asset":"x.zip","proxy":"https://panel.example.com/api/v1/open_api/gh/"}}"#,
        )
        .unwrap();
        assert!(dl.panel_tokens.is_empty());
        assert_eq!(dl.github.as_ref().unwrap().repo, "a/b");
        // Re-serializing drops the dead proxy field and omits the
        // empty panelTokens, so the wire shape stays minimal.
        let wire = serde_json::to_string(&dl).unwrap();
        assert!(!wire.contains("proxy"), "{wire}");
        assert!(!wire.contains("panelTokens"), "{wire}");

        // New panel: panelTokens keyed by mapped arch.
        let dl: KernelDownload = serde_json::from_str(
            r#"{"url":"","archive":"zip","binName":"xray","archMap":{"amd64":"64"},"sha256":{"64":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"panelTokens":{"64":"tok-secret-1","arm64-v8a":"tok-secret-2"}}"#,
        )
        .unwrap();
        assert_eq!(dl.panel_tokens.get("64").map(String::as_str), Some("tok-secret-1"));
        assert_eq!(dl.panel_tokens.len(), 2);
        let wire = serde_json::to_string(&dl).unwrap();
        assert!(wire.contains("\"panelTokens\""), "{wire}");
        // Debug never leaks token values, only arch keys.
        let dbg = format!("{dl:?}");
        assert!(!dbg.contains("tok-secret"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }

    #[test]
    fn geo_file_panel_token_compat() {
        // Old panel: no panelToken field.
        let geo: GeoFile = serde_json::from_str(
            r#"{"name":"geoip.dat","url":"https://github.com/a/b/geoip.dat","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
        )
        .unwrap();
        assert!(geo.panel_token.is_empty());
        let wire = serde_json::to_string(&geo).unwrap();
        assert!(!wire.contains("panelToken"), "{wire}");

        // New panel: cache-direct supply, url may be empty.
        let geo: GeoFile = serde_json::from_str(
            r#"{"name":"geoip.dat","url":"","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","panelToken":"geo-tok-secret"}"#,
        )
        .unwrap();
        assert_eq!(geo.panel_token, "geo-tok-secret");
        let wire = serde_json::to_string(&geo).unwrap();
        assert!(wire.contains("\"panelToken\":\"geo-tok-secret\""), "{wire}");
        let dbg = format!("{geo:?}");
        assert!(!dbg.contains("geo-tok-secret"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }
}
