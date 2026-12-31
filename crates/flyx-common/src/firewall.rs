use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::nft::FLYX_DNAT_MARK;
use crate::protocol::{STATS_PORT_RANGE_END, STATS_PORT_RANGE_START};

/// Connection mark set on locally redirected packets from `table inet flyx_fw`
/// (`prerouting` -> `input`), distinct from `FLYX_DNAT_MARK` (`0x464c5958`).
pub const FLYX_FW_REDIRECT_MARK: &str = "0x464c5957";

pub const MAX_FIREWALL_RULES: usize = 256;
pub const MAX_FIREWALL_LOCAL_FORWARDS: usize = 64;
pub const MAX_FIREWALL_SOURCES_PER_RULE: usize = 64;
pub const MAX_FIREWALL_PORTS_PER_RULE: usize = 16;
pub const MAX_FIREWALL_CUSTOM_IFACES: usize = 16;
/// Detected SSH ports are few; cap the plan-supplied list so a
/// client-provided preview `sshPorts` array cannot force
/// quadratic validation/warning work.
pub const MAX_FIREWALL_SSH_PORTS: usize = 64;
pub const DEFAULT_CONFIRM_TIMEOUT_SECS: u64 = 60;
pub const MIN_CONFIRM_TIMEOUT_SECS: u64 = 15;
pub const MAX_CONFIRM_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_MSS_CLAMP: u16 = 1420;
/// Panel HTTP/WS port. A managed inbound / local forward must never
/// silently expose or redirect to it on a node that also hosts the
/// panel; explicit user rules are warned about instead.
pub const PANEL_PORT: u16 = 6365;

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
    /// Listen-address narrowing from the inbound/mux bind address:
    /// empty = all interfaces (unspecified `::`/empty listen, kept
    /// dual-stack), `["0.0.0.0"]` = IPv4 only, a specific IP =
    /// only that destination address. Absent on old panels/agents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_addrs: Vec<String>,
    /// Temporary openings (iperf3) carry an expiry; the agent
    /// strips them from the persisted plan and rendering skips
    /// expired entries, so a stale opening cannot survive a
    /// reboot or a dead panel. 0 = no expiry (standing inbound).
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub expires_at_ms: i64,
    /// Relative lifetime (seconds) for temporary openings. The
    /// agent converts this to its own clock on receipt, avoiding
    /// panel/agent wall-clock skew extending or shortening the
    /// opening. 0 = legacy absolute `expires_at_ms` only.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub ttl_secs: u32,
    /// Inbound is relay-only in subscriptions (no direct entry
    /// published). Without `relay_whitelist` the auto-allowed
    /// port is still reachable from any source, so anyone who
    /// learns the landing address can bypass the relay. Panel
    /// annotation for warnings/UI; absent on old panels/agents.
    #[serde(default, skip_serializing_if = "is_false")]
    pub relay_only: bool,
    /// Kernel-layer relay whitelist restricts this port to relay
    /// entry IPs (+extras) even though the host firewall opening
    /// itself is any-source. Panel annotation for warnings/UI.
    #[serde(default, skip_serializing_if = "is_false")]
    pub relay_whitelist: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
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
    /// Detected SSH ports (panel probe / agent detection). Managed
    /// auto-allow rendering subtracts these so an inbound/hop range
    /// overlapping SSH cannot bypass a source-restricted or
    /// rate-limited SSH rule. Absent on old panels/agents; the
    /// agent fills it from its own detection before applying.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_ports: Vec<u16>,
    /// Panel HTTP/WS listen port on the panel host
    /// (`SERVER_ADDR`), threaded by the panel so sensitive-port
    /// subtraction/warnings follow a custom panel port instead
    /// of assuming 6365 (FW-25). Absent/0 on old panels and
    /// persisted plans: `panel_port()` falls back to
    /// `PANEL_PORT`. Old agents ignore the unknown field.
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub panel_port: u16,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

impl FirewallPlan {
    pub fn panel_port(&self) -> u16 {
        if self.panel_port == 0 {
            PANEL_PORT
        } else {
            self.panel_port
        }
    }

    /// Both panel ports warnings/subtraction must cover
    /// (recheck P2-4): the default 6365 (a node may host a
    /// panel there regardless of where this panel listens)
    /// and the custom `SERVER_ADDR` port when it differs.
    /// Same set `sensitive_tcp_ports_with_panel` subtracts.
    pub fn panel_ports(&self) -> BTreeSet<u16> {
        [PANEL_PORT, self.panel_port()].into_iter().collect()
    }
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

/// Effective sshd authentication methods from `sshd -T`
/// (global config; the agent additionally scans config files
/// for `Match`-block password enables, which `sshd -T`
/// without a connection spec does not reflect — see
/// `scan_sshd_config_match_password`). `None`
/// fields mean sshd -T did not report that key (older sshd /
/// partial output); the whole probe is `None` on older agents
/// or when sshd -T could not run at all. Unknown is never
/// treated as key-only: only an explicit
/// password=no + kbdinteractive=no + pubkey=yes suppresses
/// the SSH any-source warning automatically.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct SshAuthProbe {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_authentication: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kbd_interactive_authentication: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_authentication: Option<bool>,
    /// `prohibit-password` | `forced-commands-only` | `yes` | `no`
    /// (legacy `without-password` normalized to
    /// `prohibit-password`); empty when not reported.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub permit_root_login: String,
}

/// Parse the authentication keys out of `sshd -T` output.
/// Keys are lowercase (`passwordauthentication yes`); values
/// are `yes`/`no` except `permitrootlogin`. Returns `None`
/// when none of the four keys is present, so a failed/empty
/// sshd -T run stays "unknown" instead of a fabricated probe.
/// sshd -T prints each key once; if input repeats a key the
/// last occurrence wins.
pub fn parse_sshd_t_ssh_auth(output: &str) -> Option<SshAuthProbe> {
    fn yes_no(raw: &str) -> Option<bool> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        }
    }
    let mut probe = SshAuthProbe::default();
    let mut seen = false;
    // OpenSSH < 8.7 prints `challengeresponseauthentication`
    // where newer sshd prints `kbdinteractiveauthentication`
    // (same option, renamed). Track both spellings separately:
    // a host printing both with conflicting values must not be
    // judged key-only off the `no` one.
    let mut kbd_direct: Option<Option<bool>> = None;
    let mut challenge_direct: Option<Option<bool>> = None;
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        match key.to_ascii_lowercase().as_str() {
            "passwordauthentication" => {
                probe.password_authentication = yes_no(value);
                seen = true;
            }
            "kbdinteractiveauthentication" => {
                kbd_direct = Some(yes_no(value));
                seen = true;
            }
            "challengeresponseauthentication" => {
                challenge_direct = Some(yes_no(value));
                seen = true;
            }
            "pubkeyauthentication" => {
                probe.pubkey_authentication = yes_no(value);
                seen = true;
            }
            "permitrootlogin" => {
                let v = value.trim().to_ascii_lowercase();
                probe.permit_root_login = if v == "without-password" {
                    "prohibit-password".to_string()
                } else {
                    v
                };
                seen = true;
            }
            _ => {}
        }
    }
    probe.kbd_interactive_authentication = match (kbd_direct, challenge_direct) {
        (Some(Some(a)), Some(Some(b))) => Some(a || b),
        (Some(v), None) | (None, Some(v)) => v,
        // One spelling unparseable, the other readable: the
        // unparseable one might be the `yes` — stay unknown.
        (Some(None), Some(_)) | (Some(_), Some(None)) => None,
        (None, None) => None,
    };
    seen.then_some(probe)
}

/// Why `sshd -T` could not produce the auth probe, classified
/// from its stderr (or from the probe-host-key generation that
/// precedes the retry). Reported on `FirewallHostProbe` so the
/// panel can name the concrete cause instead of a generic
/// "old agent or sshd -T unavailable". Absent on older agents
/// (that absence is exactly how the panel tells an old agent
/// from a same-version probe failure) and when `sshd -T`
/// succeeded. `code` is a stable machine tag; `message` is the
/// operator-facing explanation including a truncated stderr
/// excerpt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct SshAuthProbeError {
    /// `privsep_dir_missing` | `privsep_user_missing` |
    /// `host_key` | `probe_key_failed` | `probe_key_invalid` |
    /// `config_unreadable` | `config_syntax` | `permission` |
    /// `sshd_not_found` | `spawn_failed` | `unknown`
    pub code: String,
    pub message: String,
}

impl SshAuthProbeError {
    pub fn new(code: &str, message: String) -> Self {
        Self {
            code: code.to_string(),
            message,
        }
    }
}

/// One-line, length-capped excerpt of sshd stderr for display.
/// Control characters are dropped; sshd diagnostics carry paths
/// and line numbers, never credentials, but the cap keeps a
/// pathological config from flooding the panel.
/// Strip control / bidi / zero-width format characters from a
/// stderr excerpt before display: sshd diagnostics are
/// operator-facing text, and a hostile config path must not
/// smuggle terminal escapes or bidi overrides into the panel.
pub fn sanitize_stderr_excerpt(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        .collect()
}

fn sshd_stderr_excerpt(stderr: &str) -> String {
    let mut out = String::new();
    for line in stderr.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str(" / ");
        }
        out.push_str(line);
        if out.chars().count() >= 220 {
            break;
        }
    }
    let cleaned = sanitize_stderr_excerpt(&out);
    let mut excerpt: String = cleaned.chars().take(220).collect();
    if cleaned.chars().count() > 220 {
        excerpt.push('…');
    }
    excerpt
}

/// Classify a failed `sshd -T` run from its stderr. The head
/// suspect on old OpenSSH (e.g. Ubuntu 22.04 / OpenSSH 8.9) is
/// the missing privilege-separation directory: when `/run/sshd`
/// does not exist (tmpfs cleared, sshd never started since
/// boot, socket-activated unit not yet triggered) `sshd -T`
/// dies with "Missing privilege separation directory: /run/sshd"
/// before printing anything, even though the running sshd (or
/// the config) is perfectly key-only. Newer OpenSSH tolerates
/// the missing directory for `-T`, which is why the same agent
/// detects fine on Debian 13 and not on the older host.
pub fn classify_sshd_t_failure(stderr: &str) -> SshAuthProbeError {
    let lower = stderr.to_ascii_lowercase();
    let excerpt = sshd_stderr_excerpt(stderr);
    let with_excerpt = |base: String| -> String {
        if excerpt.is_empty() {
            base
        } else {
            format!("{base}（sshd 输出：{excerpt}）")
        }
    };
    if lower.contains("missing privilege separation directory") {
        // Extract the directory sshd named, if present.
        let dir = stderr
            .lines()
            .find_map(|l| {
                let idx = l.to_ascii_lowercase().find("directory")?;
                let rest = l[idx + "directory".len()..].trim_start_matches([':', ' ']);
                let path = rest.split_whitespace().next()?;
                path.starts_with('/')
                    .then(|| sanitize_stderr_excerpt(path))
                    .filter(|p| p.len() > 1)
            })
            .unwrap_or_else(|| "/run/sshd".to_string());
        return SshAuthProbeError::new(
            "privsep_dir_missing",
            with_excerpt(format!(
                "sshd 特权分离目录 {dir} 不存在，旧版 OpenSSH 的 sshd -T 因此直接失败（目录通常由 sshd 服务启动时创建，重启后未启动过 sshd/socket 激活未触发时缺失）；在节点上 mkdir -p {dir} 后刷新检测即可"
            )),
        );
    }
    if lower.contains("privilege separation user") && lower.contains("does not exist") {
        return SshAuthProbeError::new(
            "privsep_user_missing",
            with_excerpt(
                "sshd 特权分离用户（sshd）不存在，sshd -T 无法运行；请检查 openssh-server 安装是否完整"
                    .to_string(),
            ),
        );
    }
    if lower.contains("sshd-probe-hostkey") {
        return SshAuthProbeError::new(
            "probe_key_invalid",
            with_excerpt(
                "agent 的一次性探针 host key 无法被 sshd 加载（文件损坏或权限异常）；agent 会自动重新生成一次并重试，仍失败请检查 agent 数据目录权限"
                    .to_string(),
            ),
        );
    }
    if lower.contains("no hostkeys available")
        || lower.contains("could not load host key")
        || lower.contains("host key") && (lower.contains("permission") || lower.contains("no such"))
    {
        return SshAuthProbeError::new(
            "host_key",
            with_excerpt(
                "sshd -T 加载不到 host key（真实 host key 为 root 0600、非 root agent 读不了，且探针 host key 重试也未成功）"
                    .to_string(),
            ),
        );
    }
    // An unreadable Include target (any config path, not only
    // ones literally named sshd_config) is config_unreadable,
    // not generic permission (FW-48): permission allows the
    // config fallback判定, but a file sshd could not read may
    // carry the auth directives, so判定 from the rest could
    // suppress the SSH warning wrongly. Host-key/privsep
    // paths are classified above; a remaining absolute-path
    // open failure is a config file.
    let path_open_failure = lower.lines().any(|line| {
        line.contains('/')
            && (line.contains("permission denied")
                || line.contains("no such file")
                || line.contains("could not open")
                || line.contains("cannot open"))
    });
    if ((lower.contains("sshd_config") || lower.contains("configuration file"))
        && (lower.contains("permission denied")
            || lower.contains("no such file")
            || lower.contains("could not open")
            || lower.contains("cannot open")))
        || path_open_failure
    {
        return SshAuthProbeError::new(
            "config_unreadable",
            with_excerpt(
                "sshd 配置文件不存在或 agent 无权读取，sshd -T 无法运行；请检查 /etc/ssh/sshd_config 及 Include 文件的权限（agent 为非 root 用户）"
                    .to_string(),
            ),
        );
    }
    if lower.contains("bad configuration option")
        || lower.contains("bad configuration")
        || lower.contains("unsupported option")
        || lower.contains("invalid option")
        || lower.contains("bad value")
        || lower.contains("invalid value")
        || lower.contains("terminating,")
        || lower.contains("line ") && lower.contains("bad")
    {
        return SshAuthProbeError::new(
            "config_syntax",
            with_excerpt(
                "sshd 配置存在语法错误或未知指令，sshd -T 拒绝输出；请在节点上运行 sshd -t 按报错行修复配置"
                    .to_string(),
            ),
        );
    }
    if lower.contains("permission denied") || lower.contains("operation not permitted") {
        return SshAuthProbeError::new(
            "permission",
            with_excerpt(
                "sshd -T 因权限不足失败（agent 为非 root 用户，可能读不了配置/drop-in/host key）"
                    .to_string(),
            ),
        );
    }
    SshAuthProbeError::new(
        "unknown",
        with_excerpt("sshd -T 运行失败，原因未能自动分类".to_string()),
    )
}

/// One ordered chunk of sshd configuration for the fallback
/// auth parser: either file text (with the `Match` context the
/// include point sat in) or a marker that a file sshd would
/// read could not be read. The agent walker expands `Include`
/// directives inline, so segments arrive in exact sshd
/// first-obtained-value order: directives before an `Include`,
/// then the included file, then the rest of the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshdConfigSegment {
    Text {
        content: String,
        /// The chunk starts inside a `Match` block of its own
        /// file. `Match all` counts as a Match block too: its
        /// keywords override the global section (sshd_config(5)),
        /// they do not return to global context.
        initial_in_match: bool,
        /// The file was included from inside a `Match` block
        /// of an outer file: every directive in it is
        /// conditional on that outer match, and a `Match all`
        /// inside this file must NOT restore global判定. A
        /// conditional `no` never counts as the global first
        /// value; a conditional password `yes` forces
        /// password-enabled.
        outer_conditional: bool,
    },
    /// Main config or an `Include` target exists in the chain
    /// but could not be read (missing literal target, unreadable
    /// glob hit, oversize, include cycle/depth overflow). Any
    /// unreadable segment makes the whole verdict unknown:
    /// the unread file might be the one disabling password
    /// login — or enabling it.
    Unreadable { path: String },
}

/// Outcome of the config-file fallback auth resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshdConfigAuthOutcome {
    /// Determined effective auth, or `None` when it cannot be
    /// determined conservatively (unreadable file in the chain,
    /// non-yes/no value, `AuthenticationMethods` naming a
    /// password path, unknown/illegal directive, ...). Never a
    /// guess: `None` keeps the state unknown for manual
    /// confirmation.
    pub auth: Option<SshAuthProbe>,
    /// A `Match` block (or a conditionally included file)
    /// enables password/keyboard-interactive login somewhere
    /// readable. Reported even when `auth` is `None`, because
    /// that alone proves a password path exists (manual
    /// confirmation must not cover it).
    pub match_password_enabled: bool,
}

/// Whether a classified `sshd -T` failure still allows the
/// config-file fallback判定. Only failures that say nothing
/// about the config's validity — missing privilege-separation
/// dir/user, host-key loading, probe-key generation, plain
/// permission failure — may fall back. A config sshd itself
/// rejected (`config_syntax`), an unreadable config, a missing
/// sshd binary, a spawn failure, or an unclassified failure
/// must stay unknown: the running sshd may be serving an older
/// config than the file on disk, so judging key-only from that
/// file could suppress the SSH any-source warning wrongly.
pub fn sshd_t_failure_allows_config_fallback(code: &str) -> bool {
    matches!(
        code,
        "privsep_dir_missing"
            | "privsep_user_missing"
            | "host_key"
            | "probe_key_failed"
            | "probe_key_invalid"
            | "permission"
            // sshd -T ran and accepted the config but printed
            // no auth fields (ancient sshd): the config chain
            // is sshd-valid, so resolving from it is sound.
            | "auth_fields_missing"
    )
}

/// Whether the config fallback判定 may run given BOTH sshd -T
/// attempts: the plain run (`plain_code`, `None` when it
/// succeeded or was never retried past a missing/spawn-failed
/// sshd) and the final reported failure (`final_code`, from
/// the probe-key retry or probe-key generation). A probe-key
/// failure (`probe_key_failed` / `probe_key_invalid`) says
/// nothing about the config, so it is neutral: the plain
/// error decides — if the plain run already rejected the
/// config (`config_syntax` etc.), a probe-key failure on the
/// retry must not launder that into a fallback判定. Any
/// other final failure must itself be fallback-eligible, and
/// a non-eligible plain error vetoes regardless of how the
/// retry classified.
pub fn sshd_t_fallback_allowed(plain_code: Option<&str>, final_code: &str) -> bool {
    let probe_key = matches!(final_code, "probe_key_failed" | "probe_key_invalid");
    let plain_ok = plain_code.is_none_or(|c| {
        sshd_t_failure_allows_config_fallback(c)
            && !matches!(c, "probe_key_failed" | "probe_key_invalid")
    });
    if probe_key {
        // Neutral final: only a fallback-eligible plain error
        // (privsep/host-key/permission) permits the判定.
        return plain_code.is_some() && plain_ok;
    }
    plain_ok && sshd_t_failure_allows_config_fallback(final_code)
}

/// Split one sshd_config line into `(keyword, value)` with sshd
/// spellings: `Key value`, `Key=value`, `Key = value`.
/// Returns `None` for blank/comment lines. The value is the
/// raw remainder; callers tokenize it with
/// [`split_sshd_arguments`].
pub fn split_sshd_directive(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (key, value) = match line.split_once('=') {
        Some((k, v)) if !k.trim().contains(char::is_whitespace) => {
            (k.trim(), v.trim())
        }
        _ => match line.split_once(char::is_whitespace) {
            Some((k, v)) => (k.trim(), v.trim().trim_start_matches('=').trim()),
            None => (line, ""),
        },
    };
    Some((key.to_ascii_lowercase(), value.to_string()))
}

/// Tokenize an sshd_config argument string the way sshd does:
/// arguments may be enclosed in double quotes to contain
/// spaces (`Include "/etc/ssh/my dir/*.conf"`,
/// `AuthenticationMethods "publickey,password"`), and the
/// quotes are stripped. `None` on an unbalanced quote — the
/// caller must treat the directive as undeterminable rather
/// than guessing at the intended argument.
pub fn split_sshd_arguments(value: &str) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' => in_quotes = false,
                '\\' if matches!(chars.peek(), Some('"') | Some('\\')) => {
                    cur.push(chars.next().unwrap());
                }
                _ => cur.push(c),
            }
        } else if c == '"' {
            in_quotes = true;
            in_token = true;
        } else if c == '#' && !in_token {
            // sshd treats an unquoted '#' at the start of an
            // argument (after whitespace) as a comment: stop
            // tokenizing instead of turning the comment text
            // into bogus arguments/directives.
            break;
        } else if c.is_whitespace() {
            if in_token {
                out.push(std::mem::take(&mut cur));
                in_token = false;
            }
        } else {
            cur.push(c);
            in_token = true;
        }
    }
    if in_quotes {
        return None;
    }
    if in_token {
        out.push(cur);
    }
    Some(out)
}

/// sshd_config keywords this parser recognizes (OpenSSH 8.x–10.x
/// set, lowercased). An unrecognized keyword makes the fallback
/// verdict unknown: sshd would reject the config
/// (`Bad configuration option`), so the file on disk may not be
/// what the running sshd serves. A keyword newer than this list
/// also lands unknown — conservative, never a guessed key-only.
const SSHD_KNOWN_DIRECTIVES: &[&str] = &[
    "acceptenv", "addressfamily", "allowagentforwarding", "allowgroups",
    "allowstreamlocalforwarding", "allowtcpforwarding", "allowusers",
    "authenticationmethods", "authorizedkeyscommand",
    "authorizedkeyscommanduser", "authorizedkeysfile",
    "authorizedprincipalscommand", "authorizedprincipalscommanduser",
    "authorizedprincipalsfile", "banner", "casignaturealgorithms",
    "challengeresponseauthentication", "channeltimeout", "chrootdirectory",
    "ciphers", "clientalivecountmax", "clientaliveinterval",
    "compression", "denygroups", "denyusers", "disableforwarding",
    "exposeauthinfo", "fingerprinthash", "forcecommand", "gatewayports",
    "gssapiauthentication", "gssapicleanupcredentials",
    "gssapikeyexchange", "gssapistrictacceptorcheck", "hostbasedacceptedalgorithms",
    "hostbasedauthentication", "hostbasedusesnamefrompacketonly",
    "hostcertificate", "hostkey", "hostkeyagent", "hostkeyalgorithms",
    "ignorerhosts", "ignoreuserknownhosts", "include", "ipqos",
    "kbdinteractiveauthentication", "kerberosauthentication",
    "kerberosgetafstoken", "kerberosorlocalpasswd", "kerberosticketcleanup",
    "gssapistorecredentialsonrekey", "kerberosusekuserok",
    "kexalgorithms", "listenaddress", "logingracetime", "loglevel",
    "logverbose", "macs",
    "match", "maxauthtries", "maxsessions", "maxstartups",
    "passwordauthentication", "permitemptypasswords", "permitlisten",
    "permitopen", "permitrootlogin", "permittty", "permittunnel",
    "permituserenvironment", "permituserrc", "persourcemaxstartups",
    "persourcenetblocksize", "persourcepenalties", "persourcepenaltyexemptlist",
    "pidfile", "port", "printlastlog", "printmotd", "protocol",
    "pubkeyacceptedalgorithms", "pubkeyauthentication", "pubkeyauthoptions",
    "rdomain", "refuseconnection", "rekeylimit", "requiredrsasize",
    "revokedkeys", "securitykeyprovider", "setenv", "streamlocalbindmask",
    "streamlocalbindunlink", "strictmodes", "subsystem", "syslogfacility",
    "tcpkeepalive", "trustedusercakeys", "unusedconnectiontimeout",
    "usedns", "usepam", "versionaddendum", "x11displayoffset",
    "x11forwarding", "x11uselocalhost",
];

/// Keywords sshd allows inside a `Match` block (including a
/// file included from inside one). Anything else there is a
/// config sshd rejects, so the fallback verdict is unknown.
const SSHD_MATCH_DIRECTIVES: &[&str] = &[
    "acceptenv", "allowagentforwarding", "allowgroups",
    "allowstreamlocalforwarding", "allowtcpforwarding", "allowusers",
    "authenticationmethods", "authorizedkeyscommand",
    "authorizedkeyscommanduser", "authorizedkeysfile",
    "authorizedprincipalscommand", "authorizedprincipalscommanduser",
    "authorizedprincipalsfile", "banner", "casignaturealgorithms",
    "challengeresponseauthentication", "channeltimeout", "chrootdirectory",
    "clientalivecountmax", "clientaliveinterval", "denygroups",
    "denyusers", "disableforwarding", "exposeauthinfo", "forcecommand",
    "gatewayports", "gssapiauthentication", "hostbasedacceptedalgorithms",
    "hostbasedauthentication", "hostbasedusesnamefrompacketonly",
    "ignorerhosts", "include", "ipqos", "kbdinteractiveauthentication",
    "kerberosauthentication", "loglevel", "maxauthtries", "maxsessions",
    "passwordauthentication", "permitemptypasswords", "permitlisten",
    "permitopen", "permitrootlogin", "permittty", "permittunnel",
    "permituserenvironment", "permituserrc", "pubkeyacceptedalgorithms",
    "pubkeyauthentication", "pubkeyauthoptions", "rdomain", "rekeylimit",
    "revokedkeys", "setenv", "streamlocalbindmask",
    "streamlocalbindunlink", "trustedusercakeys",
    "unusedconnectiontimeout", "x11displayoffset", "x11forwarding",
    "x11uselocalhost",
];

/// Validate a `Match` criteria line. Returns `Some(true)` for
/// `Match all`, `Some(false)` for a conditional match, `None`
/// for a line sshd would reject (no criteria, unknown
/// criterion, missing pattern) — the fallback then stays
/// unknown instead of guessing the block's extent.
fn parse_sshd_match_line(value: &str) -> Option<bool> {
    let tokens = split_sshd_arguments(value)?;
    if tokens.is_empty() {
        return None;
    }
    if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("all") {
        return Some(true);
    }
    // sshd_config(5) criteria only: `all` / `invalid-user`
    // single-token flags (invalid-user may combine with
    // criteria-pattern pairs) and the pattern criteria below
    // (`version` since OpenSSH 10.0). Client-only ssh_config
    // criteria (`canonical`, `final`, `exec`, `tagged`,
    // `command`, `sessiontype`, ...) are config sshd rejects,
    // so accepting them could judge key-only from a file the
    // running sshd never loaded. Criterion negation is
    // pattern-level in sshd (`Match User *,!root`); a
    // `!criterion` prefix is ssh_config syntax sshd rejects,
    // so it stays invalid here (conservative unknown).
    // `criterion=pattern` (and `criterion = pattern`) is
    // accepted by sshd and supported.
    const PATTERN_CRITERIA: &[&str] = &[
        "user", "group", "host", "localaddress", "localport", "address",
        "rdomain", "version",
    ];
    let mut i = 0;
    let mut saw_criterion = false;
    while i < tokens.len() {
        let token = tokens[i].as_str();
        if token.eq_ignore_ascii_case("invalid-user") {
            saw_criterion = true;
            i += 1;
            continue;
        }
        // `criterion=pattern` in one token.
        if let Some((crit, pattern)) = token.split_once('=') {
            if !PATTERN_CRITERIA
                .iter()
                .any(|c| c.eq_ignore_ascii_case(crit))
                || pattern.is_empty()
            {
                return None;
            }
            saw_criterion = true;
            i += 1;
            continue;
        }
        if !PATTERN_CRITERIA
            .iter()
            .any(|c| c.eq_ignore_ascii_case(token))
        {
            return None;
        }
        // `criterion pattern` or `criterion = pattern`.
        let mut j = i + 1;
        if j < tokens.len() && tokens[j] == "=" {
            j += 1;
        }
        if j >= tokens.len() || tokens[j].is_empty() {
            return None;
        }
        saw_criterion = true;
        i = j + 1;
    }
    saw_criterion.then_some(false)
}

/// Resolve effective sshd authentication from config segments
/// when `sshd -T` cannot run, following sshd semantics:
///
/// - `Include` order is the segment order (agent expands
///   inline); for global directives the first obtained value
///   wins, later duplicates are ignored.
/// - `ChallengeResponseAuthentication` is the pre-8.7 name of
///   `KbdInteractiveAuthentication`. The two spellings are
///   tracked separately and a conflicting pair (one `no`, one
///   `yes`) is judged password-enabled: on an old sshd the
///   newer spelling is a config error, on a new one first
///   obtained wins — the fallback cannot tell which sshd will
///   serve the file, so it never guesses key-only off the
///   `no` spelling.
/// - `Match all` is a Match block whose keywords override the
///   global section, not a return to it: a password `yes`
///   under `Match all` forces password-enabled even after a
///   global `no`, non-Match directives under it are illegal,
///   and an `Include` under it is conditional. A `no` under
///   `Match all` is not counted as a global first value
///   (conservative: only a global `no` proves key-only).
/// - Defaults are password=yes, kbd-interactive=yes,
///   pubkey=yes, so a readable config that never mentions
///   password login means password login is ON, not unknown.
/// - A `Match` block (or a file included from inside one,
///   whose inner `Match all` does not restore global context)
///   enabling password/kbd forces password-enabled regardless
///   of the global value (match criteria are not evaluated —
///   conservative, same as the `sshd -T` companion scan);
///   conditional `no` values never count as global first
///   values.
/// - Conservative unknown (`auth: None`): any unreadable
///   segment, any auth directive with a value other than
///   yes/no (or with extra arguments sshd would reject), an
///   invalid `PermitRootLogin`, an unknown directive, a
///   directive sshd forbids inside `Match`, an invalid
///   `Match` line, or `AuthenticationMethods` naming
///   `password` / `keyboard-interactive` / `any` (or an
///   unrecognized method) anywhere — its interaction with the
///   toggles is exactly what cannot be judged safely here.
pub fn resolve_sshd_config_auth(segments: &[SshdConfigSegment]) -> SshdConfigAuthOutcome {
    let mut outcome = SshdConfigAuthOutcome::default();
    let mut password: Option<bool> = None;
    let mut kbd_direct: Option<bool> = None;
    let mut challenge_direct: Option<bool> = None;
    let mut pubkey: Option<bool> = None;
    let mut permit_root: Option<String> = None;
    let mut methods_password_path = false;
    let mut unknown = segments.is_empty();
    for segment in segments {
        let (content, initial_in_match, outer_conditional) = match segment {
            SshdConfigSegment::Unreadable { .. } => {
                unknown = true;
                continue;
            }
            SshdConfigSegment::Text {
                content,
                initial_in_match,
                outer_conditional,
            } => (content, *initial_in_match, *outer_conditional),
        };
        let mut in_match = initial_in_match;
        for line in content.lines() {
            let Some((key, value)) = split_sshd_directive(line) else {
                continue;
            };
            let conditional = outer_conditional || in_match;
            if key == "match" {
                match parse_sshd_match_line(&value) {
                    // `Match all` included: it overrides the
                    // global section, never returns to it.
                    Some(_) => in_match = true,
                    None => unknown = true,
                }
                continue;
            }
            // Unknown keyword, a keyword sshd forbids inside
            // Match (incl. conditionally included files), or a
            // missing argument: sshd rejects this config, so
            // the file may not reflect the running sshd.
            if !SSHD_KNOWN_DIRECTIVES
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&key))
                || (conditional
                    && !SSHD_MATCH_DIRECTIVES
                        .iter()
                        .any(|k| k.eq_ignore_ascii_case(&key)))
            {
                unknown = true;
                continue;
            }
            let Some(tokens) = split_sshd_arguments(&value) else {
                unknown = true;
                continue;
            };
            if tokens.is_empty() {
                unknown = true;
                continue;
            }
            match key.as_str() {
                "include" => {
                    // The agent walker expands includes into
                    // segments; a raw Include reaching the parser
                    // means expansion did not happen, so the
                    // included directives are unseen: unknown.
                    unknown = true;
                }
                "passwordauthentication"
                | "kbdinteractiveauthentication"
                | "challengeresponseauthentication"
                | "pubkeyauthentication" => {
                    let parsed = match tokens.as_slice() {
                        [v] if v.eq_ignore_ascii_case("yes") => Some(true),
                        [v] if v.eq_ignore_ascii_case("no") => Some(false),
                        _ => None,
                    };
                    let Some(parsed) = parsed else {
                        unknown = true;
                        continue;
                    };
                    if conditional {
                        if parsed && key != "pubkeyauthentication" {
                            outcome.match_password_enabled = true;
                        }
                        continue;
                    }
                    let slot = match key.as_str() {
                        "passwordauthentication" => &mut password,
                        "pubkeyauthentication" => &mut pubkey,
                        "challengeresponseauthentication" => &mut challenge_direct,
                        _ => &mut kbd_direct,
                    };
                    if slot.is_none() {
                        *slot = Some(parsed);
                    }
                }
                "permitrootlogin" => {
                    let parsed = match tokens.as_slice() {
                        [v] => {
                            let v = v.to_ascii_lowercase();
                            match v.as_str() {
                                "yes" | "no" | "prohibit-password"
                                | "forced-commands-only" => Some(v),
                                "without-password" => {
                                    Some("prohibit-password".to_string())
                                }
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    let Some(parsed) = parsed else {
                        unknown = true;
                        continue;
                    };
                    if !conditional && permit_root.is_none() {
                        permit_root = Some(parsed);
                    }
                }
                "authenticationmethods" => {
                    // Any password-path method (or `any`) makes
                    // the verdict unsafe to judge from toggles
                    // alone. A pubkey-only list does not create
                    // a password path and is ignored. Quoted
                    // values are unquoted by the tokenizer; an
                    // unrecognized method is a config sshd
                    // rejects, so it is unknown too.
                    for token in &tokens {
                        for method in token.split(',') {
                            let method = method.trim().to_ascii_lowercase();
                            let base = method
                                .split(':')
                                .next()
                                .unwrap_or("")
                                .to_string();
                            match base.as_str() {
                                "any" | "password" | "keyboard-interactive" => {
                                    methods_password_path = true;
                                    unknown = true;
                                }
                                "publickey" | "hostbased" | "gssapi-with-mic" => {}
                                _ => unknown = true,
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Conflicting alias spellings: a password path may be on.
    let kbd = match (kbd_direct, challenge_direct) {
        (Some(a), Some(b)) => {
            if a != b {
                outcome.match_password_enabled = true;
            }
            Some(a || b)
        }
        (Some(v), None) | (None, Some(v)) => Some(v),
        (None, None) => None,
    };
    // If any password path is positively known (explicit
    // PasswordAuthentication yes, keyboard/challenge yes, or
    // AuthenticationMethods allowing password unless both
    // toggles are explicitly off), an otherwise-unknown config
    // must still report password-enabled: manual key-only
    // confirmation must never cover it.
    let password_toggled_off = password == Some(false) && kbd == Some(false);
    if methods_password_path && !password_toggled_off {
        outcome.match_password_enabled = true;
    }
    if unknown {
        // Only explicit positive toggles prove a password path
        // here; a conditional Match enable stays in
        // `match_password_enabled` with auth None (callers
        // treat that flag as proof too).
        let password_known = password == Some(true)
            || kbd == Some(true)
            || kbd_direct == Some(true)
            || challenge_direct == Some(true);
        if password_known {
            let mut probe = SshAuthProbe {
                password_authentication: Some(true),
                ..Default::default()
            };
            probe.kbd_interactive_authentication = kbd;
            probe.pubkey_authentication = pubkey;
            probe.permit_root_login =
                permit_root.unwrap_or_else(|| "prohibit-password".to_string());
            outcome.auth = Some(probe);
        }
        return outcome;
    }
    let mut auth = SshAuthProbe {
        password_authentication: Some(password.unwrap_or(true)),
        kbd_interactive_authentication: Some(kbd.unwrap_or(true)),
        pubkey_authentication: Some(pubkey.unwrap_or(true)),
        permit_root_login: permit_root.unwrap_or_else(|| "prohibit-password".to_string()),
    };
    if outcome.match_password_enabled {
        auth.password_authentication = Some(true);
    }
    outcome.auth = Some(auth);
    outcome
}

/// Result of scanning one sshd_config file for `Match`-block
/// password enables (the blind spot of `sshd -T` without a
/// connection spec: a global key-only config can still enable
/// password login for a matched user/address).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshdConfigMatchScan {
    /// A `Match` block (or a file included from inside one)
    /// sets `PasswordAuthentication`,
    /// `KbdInteractiveAuthentication` or its alias
    /// `ChallengeResponseAuthentication` to `yes`: a
    /// password-based login path exists for some connection,
    /// so the host must not be treated as key-only and a
    /// manual confirmation must not cover it. Conservative:
    /// match criteria are not evaluated (a localhost-only
    /// `Match` also trips this), and first-obtained-value
    /// ordering between `Match` blocks is not resolved.
    pub match_password_enabled: bool,
    /// `Include` patterns in order (quotes stripped), each
    /// with whether the include point is conditional (inside
    /// a `Match` block of this file or of an outer file).
    pub includes: Vec<(String, bool)>,
    /// The scan could not faithfully follow this file (an
    /// `Include` line whose quoting cannot be parsed, an
    /// invalid `Match` line): a password enable may hide in
    /// the unscanned part, so a key-only verdict must not
    /// stand on this scan.
    pub incomplete: bool,
}

/// Scan sshd_config text for `Match`-block password enables
/// and `Include` directives. `initial_in_match` is this file's
/// own starting match context; `outer_conditional` means the
/// file was included from inside an outer `Match`, so all its
/// directives stay conditional. `Match all` is a Match block
/// (its keywords override the global section), so a password
/// `yes` under it trips the scan and an `Include` under it is
/// conditional. Global (non-`Match`) directives are
/// deliberately not judged here: `sshd -T` settles those
/// (first-obtained-value / `Include` ordering), and when it
/// cannot run the state stays unknown for manual confirmation
/// instead of a naive any-`yes` guess.
pub fn scan_sshd_config_match_password(
    content: &str,
    initial_in_match: bool,
    outer_conditional: bool,
) -> SshdConfigMatchScan {
    let mut scan = SshdConfigMatchScan::default();
    let mut in_match = initial_in_match;
    for line in content.lines() {
        let Some((key, value)) = split_sshd_directive(line) else {
            continue;
        };
        let conditional = outer_conditional || in_match;
        match key.as_str() {
            "match" => match parse_sshd_match_line(&value) {
                Some(_) => in_match = true,
                None => scan.incomplete = true,
            },
            "include" => match split_sshd_arguments(&value) {
                Some(patterns) if !patterns.is_empty() => {
                    for pattern in patterns {
                        scan.includes.push((pattern, conditional));
                    }
                }
                _ => scan.incomplete = true,
            },
            "passwordauthentication"
            | "kbdinteractiveauthentication"
            | "challengeresponseauthentication"
                if conditional =>
            {
                match split_sshd_arguments(&value).as_deref() {
                    Some([v]) if v.eq_ignore_ascii_case("yes") => {
                        scan.match_password_enabled = true;
                    }
                    Some([v]) if v.eq_ignore_ascii_case("no") => {}
                    // A conditional auth directive we cannot
                    // parse might be the password enable.
                    _ => scan.incomplete = true,
                }
            }
            _ => {}
        }
    }
    scan
}

/// Key-only SSH login: password and keyboard-interactive are
/// both explicitly disabled and public-key is explicitly
/// enabled. Any unknown field is not key-only.
pub fn ssh_auth_key_only(auth: Option<&SshAuthProbe>) -> bool {
    matches!(
        auth,
        Some(a)
            if a.password_authentication == Some(false)
                && a.kbd_interactive_authentication == Some(false)
                && a.pubkey_authentication == Some(true)
    )
}

/// A password-based login path is explicitly enabled
/// (password or keyboard-interactive). A manual "key login"
/// confirmation must never cover this state.
pub fn ssh_auth_password_enabled(auth: Option<&SshAuthProbe>) -> bool {
    matches!(
        auth,
        Some(a)
            if a.password_authentication == Some(true)
                || a.kbd_interactive_authentication == Some(true)
    )
}

/// Panel-facing SSH authentication state for one node.
/// Serialized as `key_only_detected` / `key_only_confirmed` /
/// `password_enabled` / `unknown` in API responses.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SshAuthState {
    KeyOnlyDetected,
    KeyOnlyConfirmed,
    PasswordEnabled,
    Unknown,
}

impl SshAuthState {
    pub fn as_str(&self) -> &'static str {
        match self {
            SshAuthState::KeyOnlyDetected => "key_only_detected",
            SshAuthState::KeyOnlyConfirmed => "key_only_confirmed",
            SshAuthState::PasswordEnabled => "password_enabled",
            SshAuthState::Unknown => "unknown",
        }
    }

    /// Whether the SSH any-source warning is suppressed
    /// (detected key-only, or a still-valid manual confirmation).
    pub fn is_key_only(&self) -> bool {
        matches!(
            self,
            SshAuthState::KeyOnlyDetected | SshAuthState::KeyOnlyConfirmed
        )
    }
}

/// Resolve the state from the agent probe plus whether a
/// stored manual confirmation still matches the live SSH
/// port set and source-rule fingerprint. Detected
/// password-enabled wins over a manual confirmation: the
/// confirmation can only fill the "unknown" gap, never
/// override a positive detection.
pub fn ssh_auth_state(
    auth: Option<&SshAuthProbe>,
    manual_confirmed_valid: bool,
) -> SshAuthState {
    if ssh_auth_key_only(auth) {
        SshAuthState::KeyOnlyDetected
    } else if ssh_auth_password_enabled(auth) {
        SshAuthState::PasswordEnabled
    } else if manual_confirmed_valid {
        SshAuthState::KeyOnlyConfirmed
    } else {
        SshAuthState::Unknown
    }
}

/// Fingerprint of everything that decides who can reach SSH
/// under `cfg`: the SSH port set, enabled rules covering an
/// SSH port (action — a covering drop rule removed later
/// widens exposure just as an accept change does — protocol,
/// port expression, literal sources, referenced source
/// nodes), local forwards redirecting to an SSH port, trusted
/// interfaces (blanket accept incl. SSH), the input/forward
/// default policies, Docker mode, the auto-allow flags and
/// the enabled flag. Rule names/ids and rate limits are excluded
/// (renaming or re-tuning the limiter does not change the
/// source exposure a manual key-login confirmation was made
/// under); unrelated rules are excluded too. Panel-resolved
/// sources are ignored so the panel-stored config and the
/// agent's resolved copy fingerprint identically — a
/// referenced node's IP change keeps the node-whitelist
/// restriction in place, it does not widen to any-source.
pub fn ssh_source_rules_fingerprint(cfg: &FirewallConfig, ssh_ports: &[u16]) -> String {
    fn norm_sources(sources: &[String]) -> Vec<String> {
        let mut out: Vec<String> = sources
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        out.sort();
        out.dedup();
        out
    }
    fn norm_node_ids(ids: &[i64]) -> Vec<i64> {
        let mut out = ids.to_vec();
        out.sort_unstable();
        out.dedup();
        out
    }
    fn norm_port_expr(raw: &str) -> String {
        match parse_port_expr(raw) {
            Ok(ranges) => merge_port_ranges(ranges)
                .iter()
                .map(PortRange::format_nft)
                .collect::<Vec<_>>()
                .join(","),
            Err(_) => raw.trim().to_ascii_lowercase(),
        }
    }
    let mut ports: Vec<u16> = ssh_ports.iter().copied().filter(|p| *p > 0).collect();
    ports.sort_unstable();
    ports.dedup();
    let mut rules: Vec<String> = cfg
        .rules
        .iter()
        .filter(|r| {
            r.enabled
                && ports
                    .iter()
                    .any(|p| rule_covers_port_any_action(r, "tcp", *p))
        })
        .map(|r| {
            format!(
                "rule|{}|{}|{}|{}|{:?}",
                r.action.trim().to_ascii_lowercase(),
                r.protocol.trim().to_ascii_lowercase(),
                norm_port_expr(&r.port),
                norm_sources(&r.sources).join(","),
                norm_node_ids(&r.source_node_ids),
            )
        })
        .collect();
    // FW-17: rule order is semantic (first match wins): an
    // accept moved before a covering drop widens SSH
    // exposure, so the fingerprint keeps configured order
    // instead of sorting it away.
    let forwards: Vec<String> = cfg
        .local_forwards
        .iter()
        .filter(|lf| {
            lf.enabled
                && ports.contains(&lf.to_port)
                && matches!(
                    lf.protocol.trim().to_ascii_lowercase().as_str(),
                    "tcp" | "both" | "any"
                )
        })
        .map(|lf| {
            format!(
                "fwd|{}|{}|{}|{}|{:?}",
                lf.protocol.trim().to_ascii_lowercase(),
                lf.in_port,
                lf.to_port,
                norm_sources(&lf.sources).join(","),
                norm_node_ids(&lf.source_node_ids),
            )
        })
        .collect();
    let mut ifaces: Vec<String> = cfg
        .custom_interfaces
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    ifaces.sort();
    ifaces.dedup();
    let canonical = format!(
        "v3|enabled={}|input={}|forward={}|docker={}|auto_in={}|auto_fwd={}|ports={:?}|ifaces={}|{}|{}",
        cfg.enabled,
        cfg.input_policy.trim().to_ascii_lowercase(),
        cfg.forward_policy.trim().to_ascii_lowercase(),
        cfg.docker_mode.trim().to_ascii_lowercase(),
        cfg.auto_allow_inbounds,
        cfg.auto_allow_forwards,
        ports,
        ifaces.join(","),
        rules.join(";"),
        forwards.join(";"),
    );
    crate::crypto::sha256_hex(canonical.as_bytes())
}

/// Whether a stored manual key-login confirmation still
/// applies: same SSH port set and same source-rule
/// fingerprint as when it was recorded. Any port-set or
/// SSH source-rule change invalidates it and the warning
/// (plus the confirm affordance) returns.
pub fn ssh_key_login_confirmation_valid(
    confirmed_ports: &[u16],
    confirmed_fingerprint: &str,
    cfg: &FirewallConfig,
    ssh_ports: &[u16],
) -> bool {
    if confirmed_fingerprint.trim().is_empty() || ssh_ports.is_empty() {
        return false;
    }
    let mut a: Vec<u16> = confirmed_ports.iter().copied().filter(|p| *p > 0).collect();
    let mut b: Vec<u16> = ssh_ports.iter().copied().filter(|p| *p > 0).collect();
    a.sort_unstable();
    a.dedup();
    b.sort_unstable();
    b.dedup();
    a == b && confirmed_fingerprint == ssh_source_rules_fingerprint(cfg, ssh_ports)
}

/// Whether a warning segment is the SSH any-source risk
/// warning (the one key-only login suppresses). Other
/// warnings mentioning SSH (lockout, port-set change,
/// local-forward redirect, trusted interface) stay visible.
pub fn is_ssh_any_source_warning(segment: &str) -> bool {
    // Match only the fixed message shape `规则「…」将 SSH 端口 … 对任意来源放行`
    // so an operator-controlled rule name containing these words cannot
    // masquerade as (or filter out) this warning.
    let seg = segment.trim();
    let Some(rest) = seg.strip_prefix("规则「") else {
        return false;
    };
    let Some(end) = rest.find('」') else {
        return false;
    };
    let body = &rest[end + '」'.len_utf8()..];
    body.starts_with("将 SSH 端口 ") && body.contains("对任意来源放行")
}

/// Whole seconds remaining until `rollback_at_ms` on the
/// same (agent) clock that produced it, rounded up so the
/// countdown never shows 0 while the candidate is still
/// confirmable; 0 once the deadline has passed (FW-13).
pub fn rollback_in_secs_from(rollback_at_ms: i64, now_ms: i64) -> u64 {
    ((rollback_at_ms - now_ms).max(0) as u64).div_ceil(1000)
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
    /// Relative seconds until the pending candidate rolls
    /// back, computed on the agent's own clock (FW-13). The
    /// panel/browser countdown must anchor on this
    /// (`Date.now() + rollbackInSecs * 1000`), never compare
    /// the browser clock against the agent wall-clock
    /// `rollbackAtMs`: a browser clock ahead of the agent by
    /// more than the confirm window made the countdown expire
    /// instantly and re-probe in a 1s loop. `None` from older
    /// agents (fall back to `rollbackAtMs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_in_secs: Option<u64>,
    #[serde(default)]
    pub ssh_ports: Vec<u16>,
    /// Where `ssh_ports` came from: `"sshd -T"` (effective config,
    /// authoritative), `"sshd -T+socket"`, `"config+socket"` /
    /// `"config"` (file-parse fallback union), or `"default"`.
    /// Empty from older agents. The lockout guard requires every
    /// detected port covered, so the source tells the operator
    /// whether a surprising port is real (sshd -T) or a stale
    /// config-file leftover to clean up.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_ports_source: String,
    /// SSH ports the agent's confirmed plan was applied with.
    /// The panel compares against the live `ssh_ports` to pause
    /// background sync and notify when the SSH port set changed
    /// under a confirmed drop policy. Empty from older agents /
    /// no confirmed plan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmed_ssh_ports: Vec<u16>,
    /// Effective sshd authentication methods from the same
    /// `sshd -T` run that produced `ssh_ports`. `None` from
    /// older agents or when sshd -T could not run (auth state
    /// unknown; the panel then offers manual confirmation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_auth: Option<SshAuthProbe>,
    /// Where `ssh_auth` came from: `"sshd -T"` (effective
    /// config printed by sshd), `"config"` (config-file
    /// fallback resolution when sshd -T could not run), or
    /// empty (older agent / auth unknown). Lets the panel say
    /// "已按 sshd 配置文件判定" instead of implying sshd -T ran.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_auth_source: String,
    /// Why `sshd -T` failed, classified from stderr / probe
    /// key generation. `None` when sshd -T succeeded and on
    /// older agents (absence + unknown auth = old agent, the
    /// panel keeps the generic wording only then). Present
    /// even when the config fallback still determined auth, so
    /// the operator sees both the sshd -T failure cause and
    /// the fallback verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_auth_probe_error: Option<SshAuthProbeError>,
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
/// Returns `(canonical_nft_string, is_ipv6)`. A `/0` prefix is
/// rejected: it means "any source", which must be spelled as an
/// empty source list — as a listed source it silently bypassed
/// every any-source guard (protocol-`any` source requirement,
/// sensitive-port local-forward rejection, high-risk warnings,
/// SSH drop-shadow lockout check).
pub fn parse_cidr_or_ip(raw: &str) -> Result<(String, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("来源 IP/CIDR 不能为空");
    }
    let (ip_part, prefix_part): (&str, Option<&str>) =
        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some((inside, after)) = rest.split_once(']') else {
                bail!("无效的来源 IP/CIDR: {raw:?}");
            };
            let after = after.trim();
            let prefix = if after.is_empty() {
                None
            } else {
                Some(
                    after
                        .strip_prefix('/')
                        .ok_or_else(|| anyhow!("无效的来源 IP/CIDR: {raw:?}"))?
                        .trim(),
                )
            };
            (inside.trim(), prefix)
        } else {
            if trimmed.contains('[') || trimmed.contains(']') {
                bail!("无效的来源 IP/CIDR: {raw:?}");
            }
            match trimmed.split_once('/') {
                Some((ip, p)) => (ip.trim(), Some(p.trim())),
                None => (trimmed, None),
            }
        };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| anyhow!("无效的来源 IP/CIDR: {raw:?}"))?;
    let Some(prefix_part) = prefix_part else {
        return Ok((ip.to_string(), ip.is_ipv6()));
    };
    let prefix: u8 = prefix_part
        .parse()
        .map_err(|_| anyhow!("无效的 CIDR 掩码: {raw:?}"))?;
    if prefix == 0 {
        bail!(
            "来源 CIDR 不能为 /0（任意来源）: {raw:?}；任意来源请留空来源，全部协议（any）规则必须限制具体来源网段"
        );
    }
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
}

/// Inclusive bounds of one source entry without canonicalizing
/// the textual form. `/0` is included here (validation rejects
/// it, but the any-source guards still need to see it).
fn source_family_bounds(raw: &str) -> Option<(bool, u128, u128)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (ip_part, prefix_part): (&str, Option<&str>) =
        if let Some(rest) = s.strip_prefix('[') {
            let (inside, after) = rest.split_once(']')?;
            let after = after.trim();
            let prefix = if after.is_empty() {
                None
            } else {
                Some(after.strip_prefix('/')?.trim())
            };
            (inside.trim(), prefix)
        } else {
            if s.contains('[') || s.contains(']') {
                return None;
            }
            match s.split_once('/') {
                Some((ip, p)) => (ip.trim(), Some(p.trim())),
                None => (s, None),
            }
        };
    if let Ok(ip) = ip_part.parse::<Ipv4Addr>() {
        let p: u8 = match prefix_part {
            Some(p) => p.parse().ok()?,
            None => 32,
        };
        if p > 32 {
            return None;
        }
        let start = u32::from(mask_ipv4(ip, p));
        let host_mask = if p == 0 {
            u32::MAX
        } else if p == 32 {
            0
        } else {
            !0u32 >> p
        };
        return Some((false, start as u128, (start | host_mask) as u128));
    }
    if let Ok(ip) = ip_part.parse::<Ipv6Addr>() {
        let p: u8 = match prefix_part {
            Some(p) => p.parse().ok()?,
            None => 128,
        };
        if p > 128 {
            return None;
        }
        let start = u128::from(mask_ipv6(ip, p));
        let host_mask = if p == 0 {
            u128::MAX
        } else if p == 128 {
            0
        } else {
            !0u128 >> p
        };
        return Some((true, start, start | host_mask));
    }
    None
}

fn ranges_cover_family(ranges: &mut Vec<(u128, u128)>, family_max: u128) -> bool {
    if ranges.is_empty() {
        return false;
    }
    ranges.sort_by_key(|(lo, _)| *lo);
    let mut next: u128 = 0;
    for (lo, hi) in ranges.iter().copied() {
        if lo > next {
            return false;
        }
        if hi >= next {
            if hi >= family_max {
                return true;
            }
            next = hi + 1;
        }
    }
    false
}

/// Whether the source list covers all of IPv4 or all of IPv6.
/// Split prefixes such as `0.0.0.0/1` + `128.0.0.0/1` (or
/// `::/1` + `8000::/1`) are just as unrestricted as `/0` and
/// must trip the same guards.
fn sources_contain_anywhere(sources: &[String], resolved: &[String]) -> bool {
    let mut v4: Vec<(u128, u128)> = Vec::new();
    let mut v6: Vec<(u128, u128)> = Vec::new();
    for raw in sources.iter().chain(resolved.iter()) {
        if let Some((is_v6, lo, hi)) = source_family_bounds(raw) {
            if is_v6 {
                v6.push((lo, hi));
            } else {
                v4.push((lo, hi));
            }
        }
    }
    ranges_cover_family(&mut v4, u32::MAX as u128)
        || ranges_cover_family(&mut v6, u128::MAX)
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

fn has_nonblank_source(sources: &[String]) -> bool {
    sources.iter().any(|s| !s.trim().is_empty())
}

fn effective_sources<'a>(sources: &'a [String], resolved: &'a [String]) -> &'a [String] {
    // A resolved list holding only blanks (`[""]`) is no
    // resolution at all (FW-20): fall back to the entered
    // sources instead of rendering zero rules.
    if has_nonblank_source(resolved) {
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
        let host_mask = if p == 0 {
            u32::MAX
        } else if p == 32 {
            0
        } else {
            !0u32 >> p
        };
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
        let host_mask = if p == 0 {
            u128::MAX
        } else if p == 128 {
            0
        } else {
            !0u128 >> p
        };
        Some((start, start | host_mask))
    } else {
        let ip: Ipv6Addr = canon.parse().ok()?;
        let v = u128::from(ip);
        Some((v, v))
    }
}

/// Remove CIDRs/IPs subsumed by a broader CIDR so anonymous nftables IP sets
/// never fail with `Set member overlaps with previous one`.
pub(crate) fn dedup_non_overlapping_v4(items: BTreeSet<String>) -> Vec<String> {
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

pub(crate) fn dedup_non_overlapping_v6(items: BTreeSet<String>) -> Vec<String> {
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
    // Braces are stripped too: a rule name like `a{b` in a
    // comment would corrupt brace-depth accounting when the
    // live listing is parsed back (chain_rule_counts).
    // Corner brackets go as well (FW-37): warning texts quote
    // names in `「…」`, and an unclosed `「` in a name must
    // not swallow the segment tail when stored text is split.
    // Truncation is by UTF-8 bytes on a char boundary
    // (FW-15): nft caps comments at 128 bytes, and 64 CJK
    // chars (192 bytes) blew past it and failed the whole
    // apply. 100 bytes leaves room for the longest prefix
    // (`flyx_fw_redir: `, 15 bytes) under the cap.
    let mut out = String::new();
    for c in raw.chars().filter(|c| {
        !c.is_control()
            && !matches!(c, '"' | '\\' | '\n' | '\r' | '{' | '}' | '「' | '」')
    }) {
        if out.len() + c.len_utf8() > 100 {
            break;
        }
        out.push(c);
    }
    out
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
        // Disabled rules are never rendered; allow saving an
        // incomplete draft while it is switched off (enabling it
        // re-runs full validation).
        if !rule.enabled {
            continue;
        }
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
        // Blank source elements (`[""]`) are rejected, not
        // silently dropped (FW-20): dropping them rendered
        // zero nft rules for the rule — a drop rule turned
        // fail-open with no warning. Empty list = any source.
        if rule.sources.iter().any(|x| x.trim().is_empty())
            || rule.resolved_sources.iter().any(|x| x.trim().is_empty())
        {
            bail!("规则 {label} 来源 IP/CIDR 含空白项，请删除空白项（任意来源请将来源留空）");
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
        if !lf.enabled {
            continue;
        }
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
        // Redirecting arbitrary sources onto the panel port or a
        // kernel stats API port exposes a loopback-only service to
        // the whole internet. Default-reject the any-source form;
        // a source-restricted redirect stays possible and is
        // surfaced as a strong warning at apply/preview time.
        let lf_any_source = (lf.sources.iter().all(|x| x.trim().is_empty())
            && lf.resolved_sources.iter().all(|x| x.trim().is_empty())
            && lf.source_node_ids.is_empty())
            || sources_contain_anywhere(&lf.sources, &lf.resolved_sources);
        if lf.enabled
            && lf_any_source
            && (lf.to_port == PANEL_PORT
                || (STATS_PORT_RANGE_START..=STATS_PORT_RANGE_END).contains(&lf.to_port))
        {
            bail!(
                "本机端口转发 {label} 将任意来源重定向到敏感端口 {}（面板/内核 stats），已默认拒绝；如确需使用请先限制来源 IP/节点",
                lf.to_port
            );
        }
        if lf.sources.iter().any(|x| x.trim().is_empty())
            || lf.resolved_sources.iter().any(|x| x.trim().is_empty())
        {
            bail!("本机端口转发 {label} 来源 IP/CIDR 含空白项，请删除空白项（任意来源请将来源留空）");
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
    if plan.ssh_ports.len() > MAX_FIREWALL_SSH_PORTS {
        bail!(
            "SSH 端口数量超过上限 {}（收到 {} 个）",
            MAX_FIREWALL_SSH_PORTS,
            plan.ssh_ports.len()
        );
    }
    // Custom panel port (FW-25): validate_firewall_config only
    // knows the default 6365; an any-source redirect onto the
    // actual panel port is rejected here too.
    for lf in &plan.config.local_forwards {
        if !lf.enabled {
            continue;
        }
        let lf_any_source = (lf.sources.iter().all(|x| x.trim().is_empty())
            && lf.resolved_sources.iter().all(|x| x.trim().is_empty())
            && lf.source_node_ids.is_empty())
            || sources_contain_anywhere(&lf.sources, &lf.resolved_sources);
        if lf.enabled && lf_any_source && lf.to_port == plan.panel_port() {
            bail!(
                "本机端口转发将任意来源重定向到面板端口 {}，已默认拒绝；如确需使用请先限制来源 IP/节点",
                plan.panel_port()
            );
        }
    }
    for mp in &plan.managed_ports {
        if !matches!(mp.protocol.as_str(), "tcp" | "udp" | "both") {
            bail!("自动放行端口协议无效: {}", mp.protocol);
        }
        parse_port_expr(&mp.port)?;
        if mp.expires_at_ms < 0 {
            bail!("自动放行端口 {} 的过期时间无效", mp.port);
        }
        for addr in &mp.listen_addrs {
            let clean = addr.trim().trim_start_matches('[').trim_end_matches(']');
            match clean.parse::<IpAddr>() {
                Ok(ip) if ip.is_loopback() => {
                    bail!("自动放行端口 {} 的监听地址为回环地址，拒绝放行", mp.port)
                }
                Ok(_) => {}
                Err(_) => bail!("自动放行端口 {} 的监听地址无效: {addr:?}", mp.port),
            }
        }
        if mp.allow_sources.iter().any(|x| x.trim().is_empty()) {
            bail!("自动放行端口 {} 的来源限制含空白项，拒绝渲染", mp.port);
        }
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

/// Detected SSH ports NOT covered by an enabled `accept` rule in
/// `cfg` (an unconditional `drop` earlier in the list shadows the
/// accept for that port; a source-restricted accept that resolved
/// to zero IPs renders nothing and covers nothing). Empty when
/// the firewall is disabled, the input policy is accept, or every
/// detected port is covered. The lockout guard uses this — ALL
/// detected ports must be covered, not just any one: sshd may
/// listen on several ports and the operator's working entry may
/// be the uncovered one.
pub fn config_uncovered_ssh_ports(cfg: &FirewallConfig, ssh_ports: &[u16]) -> Vec<u16> {
    if !cfg.enabled || cfg.input_policy == "accept" || ssh_ports.is_empty() {
        return Vec::new();
    }
    // Enabled local forwards redirect traffic to these local
    // ports in prerouting (before input), so an accept rule for
    // the SSH port never sees that traffic. Treat the hijacked
    // port as uncovered regardless of the input rules.
    let hijacked: BTreeSet<u16> = cfg
        .local_forwards
        .iter()
        .filter(|lf| lf.enabled && matches!(lf.protocol.as_str(), "tcp" | "both"))
        .map(|lf| lf.in_port)
        .collect();
    let mut uncovered = Vec::new();
    let mut seen: BTreeSet<u16> = BTreeSet::new();
    for &ssh_port in ssh_ports {
        if !seen.insert(ssh_port) {
            continue;
        }
        if hijacked.contains(&ssh_port) {
            uncovered.push(ssh_port);
            continue;
        }
        let mut covered = false;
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
            // A `/0` source is any-source: such a drop shadows
            // the accept below exactly like an unrestricted
            // drop (validation rejects `/0`, but the lockout
            // guard must not be bypassable by a stock config).
            let drop_anywhere = sources_contain_anywhere(
                &rule.sources,
                &rule.resolved_sources,
            );
            if rule.action == "drop" && (!has_sources || drop_anywhere) {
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
                covered = true;
                break;
            }
        }
        if !covered && !uncovered.contains(&ssh_port) {
            uncovered.push(ssh_port);
        }
    }
    uncovered
}

/// Whether every detected SSH port is covered (see
/// `config_uncovered_ssh_ports`).
pub fn config_allows_all_ssh_ports(cfg: &FirewallConfig, ssh_ports: &[u16]) -> bool {
    config_uncovered_ssh_ports(cfg, ssh_ports).is_empty()
}

/// Legacy any-port check, kept for callers that only need "some
/// SSH entry survives". Lockout guards must use
/// `config_allows_all_ssh_ports` instead.
pub fn config_allows_any_ssh_port(cfg: &FirewallConfig, ssh_ports: &[u16]) -> bool {
    if !cfg.enabled || cfg.input_policy == "accept" || ssh_ports.is_empty() {
        return true;
    }
    config_uncovered_ssh_ports(cfg, ssh_ports).len() < ssh_ports.len()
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
        let restricted = !rule.source_node_ids.is_empty() || !rule.sources.is_empty();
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
        let raw_label = if rule.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            rule.name.trim().to_string()
        };
        let label = warning_label(&raw_label);
        if rule.action == "drop" {
            out.push(format!(
                "规则「{label}」（drop）的来源节点/IP 解析为空，该 drop 规则未生效（fail-open，流量按默认策略/其他规则放行）；请检查引用节点是否已登记 IP"
            ));
        } else {
            out.push(format!(
                "规则「{label}」（accept）的来源节点/IP 解析为空，该放行规则未生效；请检查引用节点是否已登记 IP"
            ));
        }
    }
    for (idx, lf) in cfg.local_forwards.iter().enumerate() {
        if !lf.enabled {
            continue;
        }
        let restricted = !lf.source_node_ids.is_empty() || !lf.sources.is_empty();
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
        let raw_label = if lf.name.trim().is_empty() {
            format!("#{}", idx + 1)
        } else {
            lf.name.trim().to_string()
        };
        let label = warning_label(&raw_label);
        out.push(format!(
            "本机端口转发「{label}」的来源节点/IP 解析为空，该转发未生效；请检查引用节点是否已登记 IP"
        ));
    }
    out
}


/// TCP ports a managed auto-allow must never open on its own:
/// the panel port, the kernel stats API range, and detected SSH
/// ports. An inbound/hop range overlapping them is narrowed by
/// subtraction (with a warning) so it cannot bypass a
/// source-restricted / rate-limited SSH rule or expose loopback
/// services. UDP is unaffected (SSH/panel/stats are TCP).
pub fn sensitive_tcp_ports(ssh_ports: &[u16]) -> BTreeSet<u16> {
    sensitive_tcp_ports_with_panel(ssh_ports, PANEL_PORT)
}

/// `sensitive_tcp_ports` with the panel's actual listen port
/// (FW-25): a custom `SERVER_ADDR` port is subtracted/warned
/// exactly like the default 6365. The default port stays in
/// the set too — a node may host a panel on 6365 regardless
/// of where this panel listens, and subtracting one extra
/// port from managed ranges is the safe direction.
pub fn sensitive_tcp_ports_with_panel(ssh_ports: &[u16], panel_port: u16) -> BTreeSet<u16> {
    let mut set: BTreeSet<u16> = ssh_ports.iter().copied().filter(|p| *p != 0).collect();
    set.insert(PANEL_PORT);
    if panel_port != 0 {
        set.insert(panel_port);
    }
    set.extend(STATS_PORT_RANGE_START..=STATS_PORT_RANGE_END);
    set
}

/// Remove single ports from port ranges, splitting ranges as
/// needed. Returns the remaining ranges.
pub fn subtract_ports(ranges: &[PortRange], excluded: &BTreeSet<u16>) -> Vec<PortRange> {
    let mut out = Vec::new();
    for r in ranges {
        let mut start = r.start as u32;
        let end = r.end as u32;
        for &ex in excluded.iter().filter(|&&ex| r.contains(ex)) {
            let ex = ex as u32;
            if ex > start {
                out.push(PortRange { start: start as u16, end: (ex - 1) as u16 });
            }
            start = ex + 1;
        }
        if start <= end {
            out.push(PortRange { start: start as u16, end: end as u16 });
        }
    }
    merge_port_ranges(out)
}

fn rule_covers_port(rule: &FirewallRule, proto: &str, port: u16) -> bool {
    if !rule.enabled || rule.action != "accept" {
        return false;
    }
    rule_covers_port_any_action(rule, proto, port)
}

/// Port coverage ignoring the rule action (and enabled flag,
/// which callers check): a covering drop rule shapes SSH
/// exposure just as an accept rule does.
fn rule_covers_port_any_action(rule: &FirewallRule, proto: &str, port: u16) -> bool {
    let proto_ok = rule.protocol == "any"
        || rule.protocol == "both"
        || rule.protocol == proto;
    if !proto_ok {
        return false;
    }
    if rule.protocol == "any" {
        return true;
    }
    parse_port_expr(&rule.port)
        .map(|rs| rs.iter().any(|r| r.contains(port)))
        .unwrap_or(false)
}

fn rule_any_source(rule: &FirewallRule) -> bool {
    (rule.sources.iter().all(|x| x.trim().is_empty())
        && rule.resolved_sources.iter().all(|x| x.trim().is_empty())
        && rule.source_node_ids.is_empty())
        || sources_contain_anywhere(&rule.sources, &rule.resolved_sources)
}

/// Well-known database / management service ports that must
/// never be silently opened to any source by a generic rule.
pub const SENSITIVE_SERVICE_PORTS: &[(u16, &str)] = &[
    (2375, "Docker API 未加密"),
    (2379, "etcd"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (5984, "CouchDB"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (10250, "kubelet"),
    (11211, "Memcached"),
    (27017, "MongoDB"),
];

/// One standing firewall risk warning with a stable identity:
/// `kind` names the risk class, `fingerprint` binds an
/// operator's "已知悉" acknowledgement to the exact config
/// slice that produced the warning (any change to that slice
/// changes the fingerprint and the warning re-prompts), and
/// `ackable` says whether acknowledgement is offered at all.
/// Functional failures (unresolved sources rendering nothing,
/// sync/precheck failures) are NOT risk warnings: they stay
/// errors and can never be acknowledged away.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallWarning {
    pub kind: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    #[serde(default)]
    pub ackable: bool,
}

impl FirewallWarning {
    pub fn ackable(kind: &str, message: String, fingerprint_material: &str) -> Self {
        Self {
            kind: kind.to_string(),
            message,
            fingerprint: crate::crypto::sha256_hex(
                format!("fw-warning-v1|{kind}|{fingerprint_material}").as_bytes(),
            ),
            ackable: true,
        }
    }

    /// A warning that must stay visible until its cause is
    /// fixed (old-agent degradation, legacy stored segment
    /// whose config slice is unknown): no acknowledgement.
    pub fn unackable(kind: &str, message: String) -> Self {
        Self {
            kind: kind.to_string(),
            message,
            fingerprint: String::new(),
            ackable: false,
        }
    }
}

/// Which display tier a stored `last_error` segment belongs
/// to. Historically risk warnings and notices were merged
/// into `last_error` alongside real failures, so a standing
/// ACME-80 warning rendered as a red error box and a permanent
/// node-list badge. New writes keep only errors in
/// `last_error`; this classifier partitions legacy stored
/// text (and agent-reported text from older agents) at read
/// time. Unknown segments are errors: never hide a failure
/// behind a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallSegmentClass {
    Error,
    Warning,
    Notice,
}

/// Remove operator-supplied text inside 「…」 quotes before
/// matching fixed message phrases, so a rule named
/// `已采纳 agent` cannot make a real failure classify as a notice.
fn strip_quoted_labels(segment: &str) -> String {
    let mut out = String::new();
    let mut in_quote = false;
    for c in segment.chars() {
        if c == '「' {
            in_quote = true;
        } else if c == '」' {
            in_quote = false;
        } else if !in_quote {
            out.push(c);
        }
    }
    out
}

pub fn classify_firewall_segment(segment: &str) -> FirewallSegmentClass {
    let seg = segment.trim();
    if seg.is_empty() {
        return FirewallSegmentClass::Notice;
    }
    let notice_text = strip_quoted_labels(seg);
    // Notices: something changed under the operator and was
    // handled; visible in the modal, never a badge. The
    // conntrack-tightening family (policy flip / Docker mode /
    // auto-allow off / trusted iface removed) warns that
    // established flows survive until timeout — a notice, not
    // a failure; an actual cleanup failure stays an error.
    if notice_text.contains("已采纳 agent")
        || notice_text.contains("确认后将自动按最新 IP 重新同步")
        || notice_text.contains("防火墙变更超时未确认，已自动回滚")
        || notice_text.contains("已回滚至上一次确认状态")
        || notice_text.contains("已接管外部防火墙")
        || notice_text.contains("已自动重新应用已确认")
        || (notice_text.contains("存量连接")
            && (notice_text.contains("不受新策略影响")
                || notice_text.contains("可能持续到超时"))
            && !notice_text.contains("清理未完全完成")
            && !notice_text.contains("清理失败"))
    {
        return FirewallSegmentClass::Notice;
    }
    // Standing risk warnings (the firewall_risk_warnings set)
    // plus old-agent degradation. Unresolved-source segments
    // deliberately do NOT match: a rule rendering nothing is
    // a functional failure (fail-open for drop), not a risk
    // the operator can acknowledge away.
    // Continuation fragments: several warning messages
    // contain `；` themselves, so stored text splits them
    // into a head segment plus a tail fragment. The tail is
    // part of the warning, not a standalone error.
    if is_warning_continuation(seg) {
        return FirewallSegmentClass::Warning;
    }
    let is_risk_warning = seg.starts_with("入站默认策略为 accept")
        || seg.starts_with("转发默认策略为 accept")
        || seg.starts_with("Docker 模式为「标准放行」")
        || seg.starts_with("信任网卡 ")
        || seg.starts_with("ACME HTTP-01 需要 80/tcp")
        || (seg.starts_with("规则「") && seg.contains("对任意来源放行"))
        || (seg.starts_with("本机端口转发「")
            && (seg.contains("重定向到敏感端口")
                || seg.contains("重定向到敏感服务端口")
                || seg.contains("碰撞，会劫持")))
        || (seg.starts_with("自动放行「")
            && (seg.contains("未开启中转白名单")
                || seg.contains("碰撞，已从自动放行中剔除")))
        || seg.contains("入站监听地址收窄（listenAddrs）");
    if is_risk_warning {
        return FirewallSegmentClass::Warning;
    }
    FirewallSegmentClass::Error
}

/// Tail fragments of risk-warning messages that contain `；`
/// (see `classify_firewall_segment`). `请升级 agent…` is the
/// tail of the old-agent degradation warning (and of the
/// old-agent refusal error — `partition_firewall_segments`
/// attaches a tail to its actual head segment either way).
fn is_warning_continuation(seg: &str) -> bool {
    seg.starts_with("不需要时请改用 DNS-01")
        || seg.starts_with("建议限制来源")
        || seg.starts_with("建议改回 drop")
        || seg.starts_with("建议改用「严格」")
        || seg.starts_with("请确认这些网卡")
        || seg.starts_with("面板应只经隧道")
        || seg.starts_with("stats 只应回环")
        || seg.starts_with("数据库/管理类服务不应")
        || seg.starts_with("请在入站设置开启")
        || seg.starts_with("请确认来源限制")
        || seg.starts_with("请限制来源")
        || seg.starts_with("请确认这是有意为之")
        || seg.starts_with("SSH 仍由你的 SSH 规则决定")
        || seg.starts_with("请升级 agent")
}

/// Display label for a user-named rule/forward/inbound inside
/// a `「…」`-quoted warning (R-14): corner brackets in the
/// name itself are escaped to `『`/`』`, so a name carrying an
/// unclosed `「` (or a stray `」`) cannot unbalance the quote
/// pairing `split_firewall_segments` relies on when the
/// warning is later stored `；`-joined with other segments.
/// Fingerprints keep using the raw name; only display text
/// is escaped.
fn warning_label(raw: &str) -> String {
    raw.replace('「', "『").replace('」', "』")
}

/// Whether the `「` at `chars[i]` opens a quoted name at a
/// segment head: at the start of the text or right after a
/// `；`/`;` separator (spaces aside), optionally preceded by
/// one of the known segment heads that quote a user name
/// (`规则「…」`, `本机端口转发「…」`, `自动放行「…」`,
/// `上一跳节点「…」`, or a bare `「…」引用的…`). A `「`
/// anywhere else — inside a name, or in fixed phrases like
/// `「严格」` that contain no `；` — never suppresses
/// splitting.
fn is_segment_head_quote(chars: &[char], i: usize) -> bool {
    let mut head_start = i;
    for head in ["规则", "本机端口转发", "自动放行", "上一跳节点"] {
        let head_chars: Vec<char> = head.chars().collect();
        if chars[..i].ends_with(&head_chars) {
            head_start = i - head_chars.len();
            break;
        }
    }
    let mut k = head_start;
    while k > 0 && matches!(chars[k - 1], ' ' | '\t' | '\n' | '\r') {
        k -= 1;
    }
    k == 0 || matches!(chars[k - 1], '；' | ';')
}

/// Split a `；`-joined stored text into segments without
/// splitting inside `「…」` quoted names: a rule/inbound name
/// may itself contain `；` (`规则「a；b」将 SSH 端口…`), and
/// cutting there turned the warning's fragments into errors.
pub fn split_firewall_segments(text: &str) -> Vec<String> {
    // Only *paired* segment-head `「…」` quotes suppress
    // splitting (FW-37 + R-14): a name containing an unclosed
    // `「` used to keep quote_depth > 0 for the rest of the
    // text, swallowing the tail (a real Error segment) into
    // the warning segment where it was silently dropped; and
    // with two names carrying opposite stray brackets
    // (`规则「a「」…；<Error>；规则「b」」…`) the cross-segment
    // stack pairing still swallowed the Error between them
    // into the first warning. Restricting honored opens to
    // segment heads makes each quoted name pair with its own
    // closing bracket (stray brackets inside a name are
    // ordinary characters), which also covers legacy stored
    // text generated before `warning_label` escaping.
    // Precompute the paired quote positions with a stack;
    // unpaired brackets are ordinary characters.
    let chars: Vec<char> = text.chars().collect();
    let mut paired = vec![false; chars.len()];
    let mut stack: Vec<usize> = Vec::new();
    for (i, c) in chars.iter().enumerate() {
        match c {
            '「' if is_segment_head_quote(&chars, i) => stack.push(i),
            '」' => {
                if let Some(open) = stack.pop() {
                    paired[open] = true;
                    paired[i] = true;
                }
            }
            _ => {}
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quote_depth: usize = 0;
    for (i, c) in chars.iter().enumerate() {
        match c {
            '「' if paired[i] => {
                quote_depth += 1;
                cur.push(*c);
            }
            '」' if paired[i] => {
                quote_depth = quote_depth.saturating_sub(1);
                cur.push(*c);
            }
            '；' | ';' if quote_depth == 0 => {
                let seg = cur.trim().to_string();
                if !seg.is_empty() {
                    out.push(seg);
                }
                cur = String::new();
            }
            _ => cur.push(*c),
        }
    }
    let seg = cur.trim().to_string();
    if !seg.is_empty() {
        out.push(seg);
    }
    out
}

/// Split a `；`-joined stored text into `(errors, warnings,
/// notices)` segment lists, deduplicated, order preserved.
/// A tail fragment (`；建议…`, `；请升级 agent…`) reattaches
/// to its head segment in whichever tier the head landed —
/// the old-agent degradation tail is a warning, the same
/// tail on an old-agent refusal stays an error. A warning
/// fragment whose head was cut by a `；` inside a name
/// containing `」` rejoins its head and the merged segment
/// is reclassified as one warning.
pub fn partition_firewall_segments(
    text: &str,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    // (class, message) in order; dedup at the end.
    let mut segments: Vec<(FirewallSegmentClass, String)> = Vec::new();
    for seg in split_firewall_segments(text) {
        if is_warning_continuation(&seg) {
            if let Some((_, last)) = segments.last_mut() {
                if !last.contains(&seg) {
                    *last = format!("{last}；{seg}");
                }
                continue;
            }
        }
        // Name-with-`」` fragment: the head (`规则「a」`) alone
        // classifies as an error and this fragment carries the
        // actual warning predicate. Rejoin and reclassify.
        let looks_like_warning_fragment = seg.contains("」")
            && (seg.contains("对任意来源放行")
                || seg.contains("重定向到敏感")
                || seg.contains("未开启中转白名单")
                || seg.contains("碰撞，已从自动放行中剔除")
                || seg.contains("碰撞，会劫持"));
        if looks_like_warning_fragment {
            if let Some((class, last)) = segments.last_mut() {
                // Only an incomplete head (no warning predicate
                // of its own yet) is a cut fragment; a complete
                // preceding warning stays separate.
                let head_incomplete = (last.starts_with("规则「")
                    || last.starts_with("本机端口转发「")
                    || last.starts_with("自动放行「"))
                    && !last.contains("对任意来源放行")
                    && !last.contains("重定向到敏感")
                    && !last.contains("未开启中转白名单")
                    && !last.contains("碰撞");
                if head_incomplete {
                    *last = format!("{last}；{seg}");
                    *class = classify_firewall_segment(last);
                    continue;
                }
            }
        }
        segments.push((classify_firewall_segment(&seg), seg));
    }
    let (mut errors, mut warnings, mut notices): (Vec<String>, Vec<String>, Vec<String>) =
        (Vec::new(), Vec::new(), Vec::new());
    for (class, seg) in segments {
        let bucket = match class {
            FirewallSegmentClass::Error => &mut errors,
            FirewallSegmentClass::Warning => &mut warnings,
            FirewallSegmentClass::Notice => &mut notices,
        };
        if !bucket.iter().any(|b| b == &seg) {
            bucket.push(seg);
        }
    }
    (errors, warnings, notices)
}

/// Infer the warning kind of a legacy stored warning segment
/// (for seeding the warning snapshot from pre-partition
/// `last_error` text). The fingerprint stays empty — the
/// config slice is unknown from text alone — so legacy
/// entries are unackable until a live recompute replaces
/// them with fingerprinted warnings.
pub fn legacy_warning_kind(segment: &str) -> &'static str {
    let seg = segment.trim();
    if seg.starts_with("ACME HTTP-01") {
        "acme_http_80"
    } else if is_ssh_any_source_warning(seg) {
        "ssh_any_source"
    } else if seg.starts_with("入站默认策略为 accept") {
        "input_policy_accept"
    } else if seg.starts_with("转发默认策略为 accept") {
        "forward_policy_accept"
    } else if seg.starts_with("Docker 模式为") {
        "docker_standard"
    } else if seg.starts_with("信任网卡") {
        "trusted_interfaces"
    } else if seg.contains("未开启中转白名单") {
        "relay_only_unprotected"
    } else if seg.contains("入站监听地址收窄") {
        "old_agent_degraded"
    } else if seg.starts_with("本机端口转发") {
        "local_forward_sensitive"
    } else if seg.starts_with("自动放行") {
        "managed_sensitive_collision"
    } else {
        "sensitive_port_any_source"
    }
}

fn rule_fingerprint_slice(rule: &FirewallRule) -> String {
    let rate = match &rule.rate_limit {
        Some(rl) => format!("{}/{}/{}", rl.count, rl.unit, rl.burst),
        None => "none".to_string(),
    };
    format!(
        "id={}|name={}|action={}|proto={}|port={}|sources={}|nodes={:?}|rate={}",
        rule.id.trim(),
        rule.name.trim(),
        rule.action.trim().to_ascii_lowercase(),
        rule.protocol.trim().to_ascii_lowercase(),
        rule.port.trim(),
        rule.sources.join(","),
        rule.source_node_ids,
        rate
    )
}

fn local_forward_fingerprint_slice(lf: &FirewallLocalForward) -> String {
    format!(
        "id={}|name={}|proto={}|in={}|to={}|sources={}|nodes={:?}",
        lf.id.trim(),
        lf.name.trim(),
        lf.protocol.trim().to_ascii_lowercase(),
        lf.in_port,
        lf.to_port,
        lf.sources.join(","),
        lf.source_node_ids
    )
}

fn managed_port_fingerprint_slice(mp: &FirewallManagedPort) -> String {
    format!(
        "source={}|proto={}|port={}|allow={}|listen={}|relay_only={}|relay_whitelist={}",
        mp.source.trim(),
        mp.protocol.trim().to_ascii_lowercase(),
        mp.port.trim(),
        mp.allow_sources.join(","),
        mp.listen_addrs.join(","),
        mp.relay_only,
        mp.relay_whitelist
    )
}

/// Risk warnings for a plan that must be visible at preview /
/// apply / background-sync time, not discovered from traffic:
/// accept default policies, broad Docker standard mode, SSH
/// open to any source, explicit rules or local forwards hitting
/// sensitive ports, managed-port collisions that rendering
/// narrows away, and the permanent ACME HTTP-01 opening.
/// `ssh_ports` may be empty when the caller has not probed yet;
/// panel-port/stats checks still run. `ssh_key_only` (detected
/// key-only sshd auth, or a still-valid manual confirmation)
/// suppresses only the SSH any-source rule warning: with
/// password login disabled there is nothing to brute-force,
/// and the per-source rate limit still applies. Every other
/// warning (panel/stats/sensitive ports, local forwards to
/// SSH, trusted interfaces, relay-only bypass) is unaffected.
///
/// Structured form: each warning carries a kind and a
/// fingerprint of its config slice for acknowledgement
/// binding. All standing risk warnings are ackable — the
/// operator may explicitly accept the risk (warning drops to
/// a weak hint, badge clears) until the bound slice changes.
pub fn firewall_risk_warnings_structured(
    plan: &FirewallPlan,
    ssh_ports: &[u16],
    ssh_key_only: bool,
) -> Vec<FirewallWarning> {
    let cfg = &plan.config;
    if !cfg.enabled {
        return Vec::new();
    }
    let mut out: Vec<FirewallWarning> = Vec::new();
    if cfg.input_policy == "accept" {
        out.push(FirewallWarning::ackable(
            "input_policy_accept",
            "入站默认策略为 accept（默认放行）：未被规则命中的入站流量全部放行，防火墙基本不提供入站保护；建议改回 drop".into(),
            "input=accept",
        ));
    }
    if cfg.forward_policy == "accept" {
        out.push(FirewallWarning::ackable(
            "forward_policy_accept",
            "转发默认策略为 accept（默认放行）：未被规则命中的转发流量全部放行；建议改回 drop".into(),
            "forward=accept",
        ));
    }
    if cfg.docker_mode == "standard" {
        out.push(FirewallWarning::ackable(
            "docker_standard",
            "Docker 模式为「标准放行」：容器桥可访问除 SSH/面板/stats 外的宿主机全部服务、任意已发布（-p）端口对任意来源放行；建议改用「严格」并按端口加规则".into(),
            "docker=standard",
        ));
    }
    if !cfg.custom_interfaces.is_empty() {
        let mut ifaces: Vec<String> = cfg
            .custom_interfaces
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        ifaces.sort();
        ifaces.dedup();
        out.push(FirewallWarning::ackable(
            "trusted_interfaces",
            format!(
                "信任网卡 {} 对入站与转发全部放行（包括 SSH/面板/stats）；请确认这些网卡只连接可信网络",
                cfg.custom_interfaces.join(", ")
            ),
            &format!("ifaces={}", ifaces.join(",")),
        ));
    }
    let ssh: Vec<u16> = if ssh_ports.is_empty() { plan.ssh_ports.clone() } else { ssh_ports.to_vec() };
    for rule in &cfg.rules {
        if !rule.enabled || rule.action != "accept" || !rule_any_source(rule) {
            continue;
        }
        let label = warning_label(if rule.name.trim().is_empty() {
            "未命名规则"
        } else {
            rule.name.trim()
        });
        let slice = rule_fingerprint_slice(rule);
        for &sp in &ssh {
            if !ssh_key_only && rule_covers_port(rule, "tcp", sp) {
                out.push(FirewallWarning::ackable(
                    "ssh_any_source",
                    format!(
                        "规则「{label}」将 SSH 端口 {sp} 对任意来源放行{}；建议限制来源 IP/节点，避免全网扫描与爆破",
                        if rule.rate_limit.is_some() { "（已配置按来源限流）" } else { "且未配置限流" }
                    ),
                    &format!("{slice}|ssh_port={sp}"),
                ));
            }
        }
        // Both panel ports (recheck P2-4): with a custom
        // panel port, an any-source rule covering the
        // default 6365 warns too, matching the sensitive
        // subtraction set.
        for port in plan.panel_ports() {
            if rule_covers_port(rule, "tcp", port) {
                out.push(FirewallWarning::ackable(
                    "sensitive_port_any_source",
                    format!(
                        "规则「{label}」将面板端口 {port} 对任意来源放行；面板应只经隧道/反代访问，请确认这是有意为之"
                    ),
                    &format!("{slice}|port={port}"),
                ));
            }
        }
        let stats_hit = (STATS_PORT_RANGE_START..=STATS_PORT_RANGE_END)
            .any(|port| rule_covers_port(rule, "tcp", port));
        if stats_hit {
            out.push(FirewallWarning::ackable(
                "sensitive_port_any_source",
                format!("规则「{label}」覆盖内核 stats API 端口段 {STATS_PORT_RANGE_START}-{STATS_PORT_RANGE_END} 并对任意来源放行；stats 只应回环访问"),
                &format!("{slice}|stats={STATS_PORT_RANGE_START}-{STATS_PORT_RANGE_END}"),
            ));
        }
        for (port, svc) in SENSITIVE_SERVICE_PORTS {
            if rule_covers_port(rule, "tcp", *port) {
                out.push(FirewallWarning::ackable(
                    "sensitive_port_any_source",
                    format!(
                        "规则「{label}」将敏感服务端口 {port}（{svc}）对任意来源放行；数据库/管理类服务不应暴露全网，请限制来源 IP/节点或改走隧道"
                    ),
                    &format!("{slice}|port={port}"),
                ));
            }
        }
    }
    for lf in &cfg.local_forwards {
        if !lf.enabled {
            continue;
        }
        let label = warning_label(if lf.name.trim().is_empty() {
            "未命名转发"
        } else {
            lf.name.trim()
        });
        let slice = local_forward_fingerprint_slice(lf);
        // Source-restricted forwards to either panel port
        // warn (recheck P2-4); any-source ones are rejected
        // by validation for both ports already.
        let sensitive = plan.panel_ports().contains(&lf.to_port)
            || (STATS_PORT_RANGE_START..=STATS_PORT_RANGE_END).contains(&lf.to_port)
            || ssh.contains(&lf.to_port);
        if sensitive {
            out.push(FirewallWarning::ackable(
                "local_forward_sensitive",
                format!(
                    "本机端口转发「{label}」将 {} 端口重定向到敏感端口 {}（SSH/面板/stats）；请确认来源限制足够严格",
                    lf.in_port, lf.to_port
                ),
                &format!("{slice}|target=sensitive"),
            ));
        }
        let lf_any = (lf.sources.iter().all(|x| x.trim().is_empty())
            && lf.resolved_sources.iter().all(|x| x.trim().is_empty())
            && lf.source_node_ids.is_empty())
            || sources_contain_anywhere(&lf.sources, &lf.resolved_sources);
        if lf_any {
            for (port, svc) in SENSITIVE_SERVICE_PORTS {
                if lf.to_port == *port {
                    out.push(FirewallWarning::ackable(
                        "local_forward_sensitive",
                        format!(
                            "本机端口转发「{label}」将任意来源重定向到敏感服务端口 {port}（{svc}）；请限制来源 IP/节点"
                        ),
                        &format!("{slice}|target={port}"),
                    ));
                }
            }
        }
        if plan.panel_ports().contains(&lf.in_port)
            || (STATS_PORT_RANGE_START..=STATS_PORT_RANGE_END).contains(&lf.in_port)
            || ssh.contains(&lf.in_port)
        {
            out.push(FirewallWarning::ackable(
                "local_forward_sensitive",
                format!(
                    "本机端口转发「{label}」入口端口 {} 与 SSH/面板/stats 碰撞，会劫持该端口的入站流量；请确认这是有意为之",
                    lf.in_port
                ),
                &format!("{slice}|entry_collision"),
            ));
        }
    }
    let sensitive = sensitive_tcp_ports_with_panel(&ssh, plan.panel_port());
    // The ACME opening is one standing exposure however many
    // inbounds need it: one warning whose fingerprint covers
    // every ACME managed entry (the panel further binds it to
    // the ACME inbound set, which only it can see).
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let renders_unrestricted = |mp: &FirewallManagedPort| -> bool {
        if mp.expires_at_ms > 0 && mp.expires_at_ms <= now_ms {
            return false;
        }
        !mp.allow_sources.is_empty() || cfg.auto_allow_inbounds
    };
    let mut acme_entries: Vec<String> = plan
        .managed_ports
        .iter()
        .filter(|mp| mp.source.contains("ACME") && renders_unrestricted(mp))
        .map(managed_port_fingerprint_slice)
        .collect();
    // Order-independent fingerprint (FW-48): managed-port
    // collection order must not re-prompt an acknowledged
    // ACME warning.
    acme_entries.sort();
    acme_entries.dedup();
    if !acme_entries.is_empty() {
        out.push(FirewallWarning::ackable(
            "acme_http_80",
            "ACME HTTP-01 需要 80/tcp 对任意来源永久放行（证书续期时机由内核决定，无法只在校验窗口开放）；不需要时请改用 DNS-01 验证".into(),
            &format!("acme={}", acme_entries.join(";")),
        ));
    }
    for mp in &plan.managed_ports {
        if !renders_unrestricted(mp) {
            continue;
        }
        if mp.relay_only && !mp.relay_whitelist && cfg.auto_allow_inbounds && mp.allow_sources.is_empty() {
            out.push(FirewallWarning::ackable(
                "relay_only_unprotected",
                format!(
                    "自动放行「{}」({}/{}) 是仅中转入站但未开启中转白名单：宿主机防火墙对任意来源放行，知道落地地址即可绕过中转直连；请在入站设置开启「仅允许中转机访问」，或确认直连可接受",
                    warning_label(&mp.source), mp.protocol, mp.port
                ),
                &managed_port_fingerprint_slice(mp),
            ));
        }
        if mp.protocol == "udp" {
            continue;
        }
        if let Ok(ranges) = parse_port_expr(&mp.port) {
            let hit: Vec<u16> = sensitive
                .iter()
                .copied()
                .filter(|port| ranges.iter().any(|r| r.contains(*port)))
                .collect();
            if !hit.is_empty() {
                let shown: Vec<String> = hit.iter().take(6).map(|p| p.to_string()).collect();
                out.push(FirewallWarning::ackable(
                    "managed_sensitive_collision",
                    format!(
                        "自动放行「{}」({}/{}) 与敏感端口 {} 碰撞，已从自动放行中剔除这些端口（SSH 仍由你的 SSH 规则决定，面板/stats 不经自动放行暴露）",
                        warning_label(&mp.source), mp.protocol, mp.port, shown.join(", ")
                    ),
                    &format!(
                        "{}|hit={}",
                        managed_port_fingerprint_slice(mp),
                        hit.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
                    ),
                ));
            }
        }
    }
    out.sort_by(|a, b| a.message.cmp(&b.message).then(a.kind.cmp(&b.kind)));
    out.dedup_by(|a, b| a.kind == b.kind && a.fingerprint == b.fingerprint && a.message == b.message);
    out
}

/// Message-only form of [`firewall_risk_warnings_structured`]
/// for agent apply results and other text channels.
pub fn firewall_risk_warnings(
    plan: &FirewallPlan,
    ssh_ports: &[u16],
    ssh_key_only: bool,
) -> Vec<String> {
    let mut out: Vec<String> = firewall_risk_warnings_structured(plan, ssh_ports, ssh_key_only)
        .into_iter()
        .map(|w| w.message)
        .collect();
    out.sort();
    out.dedup();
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

/// Per-source rate limiting via nftables meters: each source IP
/// gets its own token bucket (`meter rl_fw_<idx>_v4 { ip saddr
/// limit rate over ... }`), so one abusive source cannot exhaust
/// a shared bucket and starve the administrator (the previous
/// single named limit object did exactly that for SSH). The same
/// meter name is reused on every line a rule renders (TCP/UDP,
/// input chain, strict-Docker mirror) so the per-source budget is
/// shared across them, not multiplied per line.
// Idle lifetime of a per-source rate-limit set element. The
// sets are size-capped (65535); without a timeout a spoofed-
// source flood fills the set permanently and every new
// source's `add @set` then fails, skipping the drop and
// falling through to accept (permanent fail-open until the
// next apply). With `flags dynamic, timeout` + `update @set`
// idle buckets expire and the set self-heals; the timeout
// comfortably exceeds the rate window so an active bucket's
// token refill is never reset early. `timeout`/`update`
// syntax is nft 1.0.9-era (dynamic set timeouts predate it).
fn rate_limit_set_timeout(unit: &str) -> &'static str {
    match unit {
        "second" => "1m",
        "hour" => "2h",
        _ => "5m",
    }
}

fn render_rate_limit_action(
    prefix: &str,
    action: &str,
    rule_idx: usize,
    rate_limit: Option<&FirewallRateLimit>,
    comment_suffix: &str,
) -> Vec<String> {
    let Some(rl) = rate_limit else {
        return vec![format!("    {prefix}{action}{comment_suffix}\n")];
    };
    let burst_part = if rl.burst > 0 {
        format!(" burst {} packets", rl.burst)
    } else {
        String::new()
    };
    // Family from the source prefix: a v4-source line only needs
    // the v4 meter, v6-source only v6, any-source needs both
    // (a v4 packet never matches the ip6 meter line and vice
    // versa, then falls through to the accept line).
    // IPv6 meters aggregate by /64: a host normally owns the
    // whole /64 and can rotate privacy addresses inside it, so a
    // per-address bucket is trivially bypassed. IPv4 stays
    // per-address (a /32 is the host; NAT sharing is inherent).
    let families: &[(&str, &str)] = if prefix.contains("ip6 saddr") {
        &[("v6", "ip6 saddr & ffff:ffff:ffff:ffff::")]
    } else if prefix.contains("ip saddr") {
        &[("v4", "ip saddr")]
    } else {
        &[("v4", "ip saddr"), ("v6", "ip6 saddr & ffff:ffff:ffff:ffff::")]
    };
    let mut out: Vec<String> = families
        .iter()
        .map(|(fam, key)| {
            format!(
                "    {prefix}ct state new update @rl_fw_{rule_idx}_{fam} {{ {key} limit rate over {}/{}{burst_part} }} drop{comment_suffix}\n",
                rl.count, rl.unit
            )
        })
        .collect();
    out.push(format!("    {prefix}ct state new accept{comment_suffix}\n"));
    out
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
                rule_idx,
                rule.rate_limit.as_ref(),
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
                rule_idx,
                rule.rate_limit.as_ref(),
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
    exclude_flyx_dnat: bool,
) -> Result<Vec<String>> {
    if !rule.enabled {
        return Ok(Vec::new());
    }
    let flyx_exclude = if exclude_flyx_dnat {
        format!("ct mark != {FLYX_DNAT_MARK} ")
    } else {
        String::new()
    };
    let srcs = effective_sources(&rule.sources, &rule.resolved_sources);
    let (v4_srcs, v6_srcs) = split_v4_v6_sources(srcs)?;
    if (!rule.source_node_ids.is_empty() || !rule.sources.is_empty())
        && v4_srcs.is_empty()
        && v6_srcs.is_empty()
    {
        return Ok(Vec::new());
    }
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
        // FW-16: an any-protocol blacklist/allowlist must
        // mirror onto Docker published ports too — skipping it
        // left a source drop ineffective for container ports.
        // No port match (any has none); DNAT + source decide.
        for oif in ["docker0", "br-*"] {
            for ap in &addr_prefixes {
                let prefix = format!("oifname \"{oif}\" ct status dnat {flyx_exclude}{ap}");
                out.extend(render_rate_limit_action(
                    &prefix,
                    &rule.action,
                    rule_idx,
                    rule.rate_limit.as_ref(),
                    "",
                ));
            }
        }
        return Ok(out);
    }
    let ranges = parse_port_expr(&rule.port)?;
    let port_expr = format_port_set(&ranges);
    let protos: &[&str] = match rule.protocol.as_str() {
        "tcp" => &["tcp"],
        "udp" => &["udp"],
        "both" => &["tcp", "udp"],
        _ => return Ok(Vec::new()),
    };
    for oif in ["docker0", "br-*"] {
        for ap in &addr_prefixes {
            for proto in protos {
                let prefix = format!(
                    "oifname \"{oif}\" ct status dnat {flyx_exclude}{ap}meta l4proto {proto} ct original proto-dst {port_expr} "
                );
                out.extend(render_rate_limit_action(
                    &prefix,
                    &rule.action,
                    rule_idx,
                    rule.rate_limit.as_ref(),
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
    // Atomic replace: delete + recreate in one transaction.
    // `flush table` keeps named sets (and their elements with the
    // limit cloned at insert time), and resetting them with a
    // same-file `flush set` breaks old nft (1.0.9: the set is not
    // in the kernel yet at parse/check time, "No such file or
    // directory", whole script rejected — rc54 regression on KFC).
    // Deleting the table removes sets with it, so buckets reset
    // per apply on every nft version with no flush-set needed.
    out.push_str("table inet flyx_fw {}\n");
    out.push_str("delete table inet flyx_fw\n");
    out.push_str("table inet flyx_fw {\n");
    // Per-source rate-limit buckets are declared as named dynamic
    // sets and referenced with `update @set { ... }`, never the legacy
    // `meter name { ... }` statement: nftables 1.1.0 translated
    // meters into named dynamic sets but rejected re-adding a meter
    // whose set already existed ("meter 'icmp_echo_v4' overlaps an
    // existing set"), and `flush table` does not remove named sets,
    // so the SECOND apply on such a host always failed precheck
    // (KFC, 2026-12-30; fixed upstream in 1.1.1 by reusing the set).
    // The table is deleted + recreated above, so stock meter sets
    // vanish with it and explicit declarations start clean; bucket
    // elements (with insert-time limits) never survive an apply,
    // so tightened rates take effect and a spoof-filled set cannot
    // fail open forever. Set names/types match the meter form.
    if cfg.allow_icmp {
        out.push_str("  set icmp_echo_v4 { type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1m; }\n");
        out.push_str("  set icmp_echo_v6 { type ipv6_addr; size 65535; flags dynamic, timeout; timeout 1m; }\n");
    }
    for (idx, rule) in cfg.rules.iter().enumerate() {
        if let (true, Some(rl)) = (rule.enabled, &rule.rate_limit) {
            let timeout = rate_limit_set_timeout(&rl.unit);
            out.push_str(&format!(
                "  set rl_fw_{idx}_v4 {{ type ipv4_addr; size 65535; flags dynamic, timeout; timeout {timeout}; }}\n"
            ));
            out.push_str(&format!(
                "  set rl_fw_{idx}_v6 {{ type ipv6_addr; size 65535; flags dynamic, timeout; timeout {timeout}; }}\n"
            ));
        }
    }
    // 1. Optional prerouting chain for local port redirects.
    // Lines are pre-rendered: enabled forwards whose sources
    // all resolved to nothing render no redirect, and then
    // neither the (empty) prerouting chain nor the input
    // mark-accept below may be emitted.
    let enabled_lfs: Vec<&FirewallLocalForward> =
        cfg.local_forwards.iter().filter(|lf| lf.enabled).collect();
    let mut prerouting_lines: Vec<String> = Vec::new();
    {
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
                    prerouting_lines.push(format!(
                        "    fib daddr type local {ap}{proto} dport {} ct mark set {FLYX_FW_REDIRECT_MARK} redirect to :{}{cs}\n",
                        lf.in_port, lf.to_port
                    ));
                }
            }
        }
    }
    let has_redirect = !prerouting_lines.is_empty();
    if has_redirect {
        out.push_str("  chain prerouting {\n");
        out.push_str("    type nat hook prerouting priority dstnat + 5; policy accept;\n");
        for line in &prerouting_lines {
            out.push_str(line);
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
    // Anti-spoof: a packet arriving on a real interface claiming
    // a local source address is forged (or misrouted anycast).
    // Without this, a container / LAN peer spoofing the host IP
    // matches source-restricted rules (SSH allowlist) verbatim.
    // Same-node relay traffic is unaffected: DNAT'd packets keep
    // the external relay source; locally originated traffic to
    // the host's own addresses arrives via lo (accepted above).
    // Placed before established so a spoofed tuple cannot ride
    // an existing conntrack entry either.
    out.push_str("    fib saddr type local iifname != \"lo\" counter drop comment \"flyx_antispoof\"\n");
    if cfg.allow_icmp {
        // Ping only, per-source metered (v6 by /64 like rule rate
        // limits): the old blanket `ip protocol icmp accept` also
        // admitted timestamp / address-mask / redirect types, and
        // unlimited echo is a free reflection/amplification and
        // scan surface. Placed BEFORE established: conntrack
        // treats repeated echo requests with one ICMP id as an
        // established flow, so a meter below established never
        // fires (verified in netns). Essential error/PMTUD types
        // below stay unmetered — dropping those blackholes real
        // traffic.
        // Echo-request only (FW-18): metering/accepting
        // echo-reply here admitted unsolicited replies and
        // rate-limited replies to our own pings; legitimate
        // replies ride `ct state established,related` below.
        // `meta l4proto icmpv6` (not `ip6 nexthdr`) so
        // packets carrying Hop-by-Hop/extension headers still
        // match instead of falling to the drop policy.
        out.push_str("    ip protocol icmp icmp type echo-request update @icmp_echo_v4 { ip saddr limit rate over 5/second burst 10 packets } drop\n");
        out.push_str("    ip protocol icmp icmp type echo-request accept\n");
        out.push_str("    meta l4proto icmpv6 icmpv6 type echo-request update @icmp_echo_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 5/second burst 10 packets } drop\n");
        out.push_str("    meta l4proto icmpv6 icmpv6 type echo-request accept\n");
    }
    out.push_str("    ct state established,related accept\n");
    out.push_str("    ct state invalid drop\n");
    // Essential IPv6 NDP / PMTU / error ICMPv6 + link-local DHCPv6 client,
    // plus IPv4 PMTUD/error ICMP so disabling ping (`allow_icmp = false`)
    // never drops IPv4 frag-needed and causes TCP blackholes.
    out.push_str("    meta l4proto icmpv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query, mld-listener-report, mld-listener-done } accept\n");
    out.push_str("    ip6 saddr fe80::/10 udp dport 546 accept\n");
    out.push_str("    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n");
    // User custom rules in exact configured order. They render
    // BEFORE the DNAT mark-accepts below (and the blanket
    // Docker-standard / trusted-interface accepts further
    // down): a redirected/forwarded packet arrives here with
    // its post-DNAT destination port, so an explicit user
    // drop blacklist or a rate-limited SSH accept must decide
    // it — the mark-accepts used to shadow both, letting a
    // local forward or same-node DNAT bypass the blacklist
    // and the SSH per-source rate limit entirely.
    for (idx, rule) in cfg.rules.iter().enumerate() {
        for line in render_input_rule_lines(rule, idx)? {
            out.push_str(&line);
        }
    }
    if has_redirect {
        out.push_str(&format!(
            "    ct mark {FLYX_FW_REDIRECT_MARK} ct status dnat ct state new accept\n"
        ));
    }
    if cfg.auto_allow_forwards {
        // Same-node FLYX DNAT forwards land in `input` instead of `forward`.
        out.push_str(&format!(
            "    ct mark {FLYX_DNAT_MARK} ct status dnat ct state new accept\n"
        ));
    }
    if cfg.docker_mode == "standard" {
        // Standard Docker mode lets containers reach host
        // services (host DNS, host.docker.internal, host reverse
        // proxy) — but never SSH / panel / stats: a compromised
        // container must not get a free path to management ports.
        let sensitive = sensitive_tcp_ports_with_panel(&plan.ssh_ports, plan.panel_port());
        let mut sens_ranges: Vec<PortRange> = sensitive
            .iter()
            .map(|port| PortRange { start: *port, end: *port })
            .collect();
        sens_ranges = merge_port_ranges(sens_ranges);
        for iface in ["docker0", "br-*"] {
            out.push_str(&format!(
                "    iifname \"{iface}\" tcp dport {} drop comment \"flyx_docker_sensitive\"\n",
                format_port_set(&sens_ranges)
            ));
            out.push_str(&format!("    iifname \"{iface}\" accept\n"));
        }
    }
    for iface in &cfg.custom_interfaces {
        let trimmed = iface.trim();
        out.push_str(&format!("    iifname \"{trimmed}\" accept\n"));
    }
    // Auto-allowed FLYX managed inbound / mux / ACME ports
    // (unrestricted), plus source-restricted temporary ports
    // (iperf3 tests). Restricted ports render even when
    // auto_allow_inbounds is off: they are explicit, short-lived
    // and source-limited, not a standing inbound opening. They
    // must never be merged into the unrestricted sets.
    // Narrowing applied here, for every managed port:
    //  - expired temporary openings render nothing;
    //  - TCP ranges have sensitive ports (SSH/panel/stats)
    //    subtracted, so a hop/inbound range cannot bypass a
    //    source-restricted SSH rule or expose loopback services;
    //  - listen_addrs scopes the opening to the bound address /
    //    family instead of every interface and both stacks.
    if !plan.managed_ports.is_empty() {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let sensitive = sensitive_tcp_ports_with_panel(&plan.ssh_ports, plan.panel_port());
        let mut lines: BTreeSet<String> = BTreeSet::new();
        for mp in &plan.managed_ports {
            if mp.expires_at_ms > 0 && mp.expires_at_ms <= now_ms {
                continue;
            }
            let restricted = !mp.allow_sources.is_empty();
            if !restricted && !cfg.auto_allow_inbounds {
                continue;
            }
            // Destination scopes from the listen address.
            let mut scopes: Vec<String> = Vec::new();
            if mp.listen_addrs.is_empty() {
                scopes.push(String::new());
            } else {
                for addr in &mp.listen_addrs {
                    let clean = addr.trim().trim_start_matches('[').trim_end_matches(']');
                    match clean.parse::<IpAddr>() {
                        Ok(IpAddr::V4(v4)) if v4.is_unspecified() => {
                            scopes.push("meta nfproto ipv4 ".into())
                        }
                        Ok(IpAddr::V6(v6)) if v6.is_unspecified() => {
                            scopes.push("meta nfproto ipv6 ".into())
                        }
                        Ok(IpAddr::V4(v4)) => scopes.push(format!("ip daddr {v4} ")),
                        Ok(IpAddr::V6(v6)) => scopes.push(format!("ip6 daddr {v6} ")),
                        Err(_) => {}
                    }
                }
                if scopes.is_empty() {
                    continue;
                }
            }
            let mut src_prefixes: Vec<String> = vec![String::new()];
            if restricted {
                let (v4_srcs, v6_srcs) = split_v4_v6_sources(&mp.allow_sources)?;
                src_prefixes.clear();
                if !v4_srcs.is_empty() {
                    src_prefixes.push(format!("ip saddr {} ", format_addr_set(&v4_srcs)));
                }
                if !v6_srcs.is_empty() {
                    src_prefixes.push(format!("ip6 saddr {} ", format_addr_set(&v6_srcs)));
                }
            }
            let ranges = parse_port_expr(&mp.port)?;
            let protos: &[&str] = match mp.protocol.as_str() {
                "tcp" => &["tcp"],
                "udp" => &["udp"],
                "both" => &["tcp", "udp"],
                _ => &[],
            };
            let comment = if restricted {
                "flyx_managed_restricted"
            } else {
                "flyx_managed_inbounds"
            };
            for proto in protos {
                let effective = if *proto == "tcp" {
                    subtract_ports(&ranges, &sensitive)
                } else {
                    ranges.clone()
                };
                if effective.is_empty() {
                    continue;
                }
                let port_expr = format_port_set(&effective);
                for scope in &scopes {
                    for src in &src_prefixes {
                        // Skip family-mismatched saddr/daddr pairs.
                        let src_v6 = src.starts_with("ip6 ");
                        let src_v4 = src.starts_with("ip ");
                        let scope_v6 = scope.contains("ipv6") || scope.starts_with("ip6 ");
                        let scope_v4 = scope.contains("ipv4") || scope.starts_with("ip ");
                        if (src_v6 && scope_v4) || (src_v4 && scope_v6) {
                            continue;
                        }
                        lines.insert(format!(
                            "    {src}{scope}{proto} dport {port_expr} accept comment \"{comment}\"\n"
                        ));
                    }
                }
            }
        }
        for line in lines {
            out.push_str(&line);
        }
    }
    out.push_str("  }\n\n");

    // 3. Forward chain
    out.push_str("  chain forward {\n");
    out.push_str(&format!(
        "    type filter hook forward priority filter + 5; policy {};\n",
        cfg.forward_policy
    ));
    // Anti-spoof on forwarded traffic too: an external packet
    // claiming a local source must not be relayed onward (it
    // would bypass next-hop source restrictions that trust this
    // node's addresses). Genuine relay/DNAT flows keep their
    // external source; container egress sources are bridge
    // addresses, not local ones.
    out.push_str("    fib saddr type local iifname != \"lo\" counter drop comment \"flyx_antispoof\"\n");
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
            // Narrowed standard: container-initiated traffic and
            // DNAT-published ports pass, but there is no blanket
            // oifname bridge accept (that also forwarded
            // arbitrary external traffic toward container IPs).
            out.push_str("    iifname \"docker0\" accept\n");
            out.push_str("    iifname \"br-*\" accept\n");
            // Published-port DNAT passes on any egress bridge
            // (recheck P2-3): narrowing to oifname
            // docker0/br-* broke published ports on custom
            // bridge names (user-defined networks with a
            // custom `com.docker.network.bridge.name`, podman,
            // …). The only exclusion is FLYX's own DNAT mark
            // when auto-allow-forwards is off — the
            // unconditional form re-opened FLYX forwards under
            // standard mode (FW-16). Strict mode below keeps
            // its oifname-mirrored user rules.
            let flyx_exclude = if cfg.auto_allow_forwards {
                String::new()
            } else {
                format!("ct mark != {FLYX_DNAT_MARK} ")
            };
            out.push_str(&format!(
                "    ct status dnat {flyx_exclude}ct state new accept\n"
            ));
        }
        "strict" => {
            // Container outbound + inter-bridge initiated by containers is allowed;
            // published `-p` ports only pass when matched by explicit user rules below.
            out.push_str("    iifname \"docker0\" accept\n");
            out.push_str("    iifname \"br-*\" accept\n");
            for (idx, rule) in cfg.rules.iter().enumerate() {
                for line in
                    render_strict_docker_rule_lines(rule, idx, !cfg.auto_allow_forwards)?
                {
                    out.push_str(&line);
                }
            }
        }
        _ => {}
    }
    for iface in &cfg.custom_interfaces {
        let trimmed = iface.trim();
        // Ingress only (FW-19): an `oifname` accept forwarded
        // unsolicited external traffic INTO the trusted
        // interface (tailscale0/wg0). Replies to flows the
        // trusted side initiated ride established,related.
        out.push_str(&format!("    iifname \"{trimmed}\" accept\n"));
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
                    ..Default::default()
                },
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "443".into(),
                    source: "inbound:AnyTLS".into(),
                    allow_sources: Vec::new(),
                    ..Default::default()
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
                    ..Default::default()
                },
                FirewallManagedPort {
                    protocol: "udp".into(),
                    port: "20000-30000".into(),
                    source: "hop:Hy2".into(),
                    allow_sources: Vec::new(),
                    ..Default::default()
                },
            ],
            has_active_forwards: true,
            require_confirm: true,
            confirm_timeout_secs: 60,
            allow_ssh_lockout: false,
            ..Default::default()
        };
        let script = render_firewall_script(&plan).unwrap();
        assert!(script.contains("table inet flyx_fw {"));
        assert!(script.contains("priority dstnat + 5; policy accept;"));
        assert!(script.contains("tcp dport 8443 ct mark set 0x464c5957 redirect to :443"));
        assert!(script.contains("ct mark 0x464c5957 ct status dnat ct state new accept"));
        assert!(script.contains("ct mark 0x464c5958 ct status dnat ct state new accept"));
        // Rate limit is per-source (meter keyed by saddr): one
        // abusive source cannot exhaust a shared bucket and
        // starve the administrator. Any-source rule renders both
        // family meters; the same meter name is reused on the
        // strict-Docker mirrors.
        assert!(script.contains(
            "tcp dport 52021 ct state new update @rl_fw_0_v4 { ip saddr limit rate over 10/minute burst 5 packets } drop"
        ), "{script}");
        assert!(script.contains(
            "tcp dport 52021 ct state new update @rl_fw_0_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 10/minute burst 5 packets } drop"
        ));
        assert!(script.contains("tcp dport 52021 ct state new accept"));
        assert!(!script.contains("limit name"));
        // input v4+v6 lines + both strict-Docker mirrors (v4+v6 each).
        assert_eq!(script.matches("update @rl_fw_0_v4").count(), 3);
        assert_eq!(script.matches("update @rl_fw_0_v6").count(), 3);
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

        // ALL detected ports must be covered: covering one of two
        // sshd ports is a lockout for whoever uses the other.
        let mut two = FirewallConfig {
            enabled: true,
            input_policy: "drop".into(),
            rules: vec![sample_ssh_rule(52021)],
            ..Default::default()
        };
        assert!(config_allows_any_ssh_port(&two, &[22, 52021]));
        assert!(!config_allows_all_ssh_ports(&two, &[22, 52021]));
        assert_eq!(config_uncovered_ssh_ports(&two, &[22, 52021]), vec![22]);
        two.rules[0].port = "22,52021".into();
        assert!(config_allows_all_ssh_ports(&two, &[22, 52021]));
        assert!(config_uncovered_ssh_ports(&two, &[22, 52021]).is_empty());
    }

    #[test]
    fn render_antispoof_icmp_narrowing_and_v6_meter_64() {
        let plan = FirewallPlan {
            config: FirewallConfig {
                enabled: true,
                input_policy: "drop".into(),
                forward_policy: "drop".into(),
                allow_icmp: true,
                rules: vec![sample_ssh_rule(22)],
                ..Default::default()
            },
            ..Default::default()
        };
        let script = render_firewall_script(&plan).unwrap();
        // Anti-spoof in both input and forward, before established.
        assert_eq!(
            script.matches("fib saddr type local iifname != \"lo\"").count(),
            2,
            "{script}"
        );
        let antispoof_at = script.find("fib saddr type local").unwrap();
        let established_at = script.find("ct state established").unwrap();
        assert!(antispoof_at < established_at, "{script}");
        // ICMP narrowed to echo + per-source meter; no blanket accept.
        assert!(!script.contains("ip protocol icmp accept"), "{script}");
        assert!(script.contains(
            "icmp type echo-request update @icmp_echo_v4 { ip saddr limit rate over 5/second"
        ), "{script}");
        assert!(script.contains("update @icmp_echo_v6 { ip6 saddr & ffff:ffff:ffff:ffff::"), "{script}");
        // SSH rate-limit v6 meter aggregates by /64.
        assert!(script.contains(
            "update @rl_fw_0_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 10/minute"
        ), "{script}");
        // Rate-limit buckets are explicit dynamic-set declarations
        // referenced via `update @set`, never the legacy `meter name`
        // statement: nft 1.1.0 rejects re-adding a meter whose set
        // survived `flush table` ("overlaps an existing set"), so
        // every second apply failed precheck on such hosts.
        assert!(!script.contains(" meter "), "{script}");
        for decl in [
            "set icmp_echo_v4 { type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1m; }",
            "set icmp_echo_v6 { type ipv6_addr; size 65535; flags dynamic, timeout; timeout 1m; }",
            "set rl_fw_0_v4 { type ipv4_addr; size 65535; flags dynamic, timeout; timeout 5m; }",
            "set rl_fw_0_v6 { type ipv6_addr; size 65535; flags dynamic, timeout; timeout 5m; }",
        ] {
            assert_eq!(script.matches(decl).count(), 1, "{decl}\n{script}");
        }
        // No same-file `flush set`: nft 1.0.9 resolves it against
        // the live kernel at parse/check time and rejects the whole
        // script when the set is not there yet (rc54 regression).
        // Bucket reset comes from delete+recreate of the table.
        assert!(!script.contains("flush set"), "{script}");
        assert!(script.starts_with(
            "table inet flyx_fw {}\ndelete table inet flyx_fw\ntable inet flyx_fw {\n"
        ), "{script}");
        // allow_icmp=false: no echo opening at all, PMTUD stays.
        let mut no_icmp = plan.clone();
        no_icmp.config.allow_icmp = false;
        let script = render_firewall_script(&no_icmp).unwrap();
        assert!(!script.contains("echo-request"), "{script}");
        assert!(!script.contains("icmp_echo"), "{script}");
        assert!(script.contains("destination-unreachable"), "{script}");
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
    fn slash_zero_sources_rejected_and_treated_as_anywhere() {
        // FW-03: /0 in any spelling is rejected at parse time.
        for raw in ["0.0.0.0/0", "::/0", "1.2.3.4/0", "2001:db8::1/0"] {
            assert!(parse_cidr_or_ip(raw).is_err(), "{raw}");
        }
        assert!(parse_cidr_or_ip("0.0.0.0/1").is_ok());
        // 1. protocol-any rule cannot use /0 as its "source".
        let mut cfg = FirewallConfig {
            enabled: true,
            input_policy: "drop".into(),
            rules: vec![FirewallRule {
                id: "any".into(),
                enabled: true,
                action: "accept".into(),
                protocol: "any".into(),
                sources: vec!["0.0.0.0/0".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(validate_firewall_config(&cfg).is_err());
        // 2. Local forward to the panel port cannot hide
        // behind a /0 source list.
        cfg.rules.clear();
        cfg.local_forwards = vec![FirewallLocalForward {
            id: "lf".into(),
            enabled: true,
            protocol: "tcp".into(),
            in_port: 8443,
            to_port: PANEL_PORT,
            sources: vec!["::/0".into()],
            ..Default::default()
        }];
        assert!(validate_firewall_config(&cfg).is_err());
        // 3. High-risk warning: an SSH accept with /0 sources
        // warns as any-source (and validation rejects it).
        cfg.local_forwards.clear();
        cfg.rules = vec![FirewallRule {
            id: "ssh".into(),
            name: "SSH".into(),
            enabled: true,
            action: "accept".into(),
            protocol: "tcp".into(),
            port: "22".into(),
            sources: vec!["0.0.0.0/0".into()],
            ..Default::default()
        }];
        assert!(validate_firewall_config(&cfg).is_err());
        let plan = FirewallPlan { config: cfg.clone(), ..Default::default() };
        let warned = firewall_risk_warnings(&plan, &[22], false);
        assert!(warned.iter().any(|w| is_ssh_any_source_warning(w)), "{warned:?}");
        // 4. SSH drop-shadow: a /0 drop before the SSH accept
        // shadows it in the lockout guard.
        cfg.rules.insert(
            0,
            FirewallRule {
                id: "block".into(),
                enabled: true,
                action: "drop".into(),
                protocol: "tcp".into(),
                port: "22".into(),
                sources: vec!["0.0.0.0/0".into(), "::/0".into()],
                ..Default::default()
            },
        );
        cfg.rules[1].sources.clear();
        assert_eq!(config_uncovered_ssh_ports(&cfg, &[22]), vec![22]);
    }

    #[test]
    fn user_rules_decide_redirected_and_forwarded_traffic() {
        // FW-04: user drop/rate-limit rules render before the
        // DNAT mark-accepts; redirect accept is ct-state-new
        // and only emitted when a redirect actually renders.
        let plan = FirewallPlan {
            config: FirewallConfig {
                enabled: true,
                input_policy: "drop".into(),
                auto_allow_forwards: true,
                rules: vec![
                    FirewallRule {
                        id: "block".into(),
                        name: "黑名单".into(),
                        enabled: true,
                        action: "drop".into(),
                        protocol: "tcp".into(),
                        port: "443".into(),
                        sources: vec!["203.0.113.0/24".into()],
                        ..Default::default()
                    },
                    sample_ssh_rule(22),
                ],
                local_forwards: vec![FirewallLocalForward {
                    id: "lf".into(),
                    enabled: true,
                    protocol: "tcp".into(),
                    in_port: 8443,
                    to_port: 443,
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let script = render_firewall_script(&plan).unwrap();
        let drop_at = script.find("tcp dport 443 drop").unwrap();
        let ssh_rl_at = script.find("update @rl_fw_1_v4").unwrap();
        let redir_at = script
            .find("ct mark 0x464c5957 ct status dnat ct state new accept")
            .unwrap();
        let dnat_at = script
            .find("ct mark 0x464c5958 ct status dnat ct state new accept")
            .unwrap();
        assert!(drop_at < redir_at && drop_at < dnat_at, "{script}");
        assert!(ssh_rl_at < redir_at && ssh_rl_at < dnat_at, "{script}");
        // Enabled forward with unresolved sources renders no
        // redirect: no empty prerouting chain, no mark accept.
        let mut unresolved = plan.clone();
        unresolved.config.local_forwards[0].source_node_ids = vec![99];
        let script = render_firewall_script(&unresolved).unwrap();
        assert!(!script.contains("chain prerouting"), "{script}");
        assert!(!script.contains("0x464c5957 ct status dnat"), "{script}");
        // Rate-limit set timeout follows the unit (FW-02).
        let mut hourly = plan.clone();
        hourly.config.rules[1].rate_limit = Some(FirewallRateLimit {
            count: 5,
            unit: "hour".into(),
            burst: 0,
        });
        let script = render_firewall_script(&hourly).unwrap();
        assert!(
            script.contains("set rl_fw_1_v4 { type ipv4_addr; size 65535; flags dynamic, timeout; timeout 2h; }"),
            "{script}"
        );
        // Braces in rule names never reach comments (FW-09).
        assert_eq!(sanitize_comment("a{b}c"), "abc");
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
    fn managed_ports_narrowed_by_collision_listen_and_expiry() {
        let plan = FirewallPlan {
            config: FirewallConfig { enabled: true, ..Default::default() },
            ssh_ports: vec![52021],
            managed_ports: vec![
                // Hop-style range overlapping SSH + panel + stats:
                // sensitive TCP ports are subtracted, UDP untouched.
                FirewallManagedPort {
                    protocol: "both".into(),
                    port: "29098-29102".into(),
                    source: "hop:x".into(),
                    ..Default::default()
                },
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "52020-52022".into(),
                    source: "inbound:y".into(),
                    ..Default::default()
                },
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "6365".into(),
                    source: "inbound:panel-collision".into(),
                    ..Default::default()
                },
                // Listen narrowing: v4-only and specific daddr.
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "8443".into(),
                    source: "inbound:v4".into(),
                    listen_addrs: vec!["0.0.0.0".into()],
                    ..Default::default()
                },
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "9443".into(),
                    source: "inbound:specific".into(),
                    listen_addrs: vec!["203.0.113.9".into()],
                    ..Default::default()
                },
                // Expired temporary opening renders nothing.
                FirewallManagedPort {
                    protocol: "both".into(),
                    port: "40001".into(),
                    source: "iperf:old".into(),
                    allow_sources: vec!["8.8.8.8".into()],
                    expires_at_ms: 1,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let script = render_firewall_script(&plan).unwrap();
        assert!(script.contains("tcp dport 29098-29099 accept"), "{script}");
        assert!(script.contains("udp dport 29098-29102 accept"), "{script}");
        assert!(script.contains("tcp dport { 52020, 52022 } accept"), "{script}");
        assert!(!script.contains("dport 6365"), "{script}");
        assert!(!script.contains("52021 accept"), "{script}");
        assert!(script.contains("meta nfproto ipv4 tcp dport 8443 accept"), "{script}");
        assert!(script.contains("ip daddr 203.0.113.9 tcp dport 9443 accept"), "{script}");
        assert!(!script.contains("40001"), "{script}");
        let warnings = firewall_risk_warnings(&plan, &[52021], false);
        assert!(warnings.iter().any(|w| w.contains("碰撞")), "{warnings:?}");
        // Wire compat: new fields omitted when empty/zero.
        let wire = serde_json::to_string(&plan.managed_ports[0]).unwrap();
        assert!(!wire.contains("listenAddrs") && !wire.contains("expiresAtMs"), "{wire}");
    }

    #[test]
    fn risk_warnings_and_local_forward_sensitive_reject() {
        let mut cfg = FirewallConfig {
            enabled: true,
            input_policy: "accept".into(),
            docker_mode: "standard".into(),
            rules: vec![sample_ssh_rule(22)],
            ..Default::default()
        };
        let plan = FirewallPlan { config: cfg.clone(), ..Default::default() };
        let warnings = firewall_risk_warnings(&plan, &[22], false);
        assert!(warnings.iter().any(|w| w.contains("入站默认策略为 accept")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("标准放行")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("SSH 端口 22 对任意来源")), "{warnings:?}");
        // Standard Docker: bridges cannot reach SSH/panel/stats,
        // and no blanket oifname bridge accept in forward.
        let mut plan_std = plan.clone();
        plan_std.ssh_ports = vec![22];
        let script = render_firewall_script(&plan_std).unwrap();
        assert!(script.contains("flyx_docker_sensitive"), "{script}");
        assert!(script.contains("6365"), "{script}");
        assert!(!script.contains("oifname \"docker0\" accept"), "{script}");
        // Any-source redirect to panel/stats is rejected;
        // source-restricted is allowed (warned at apply time).
        cfg.local_forwards = vec![FirewallLocalForward {
            id: "lf".into(), enabled: true, protocol: "tcp".into(),
            in_port: 18080, to_port: PANEL_PORT, ..Default::default()
        }];
        assert!(validate_firewall_config(&cfg).is_err());
        cfg.local_forwards[0].sources = vec!["203.0.113.1".into()];
        assert!(validate_firewall_config(&cfg).is_ok());
        let plan2 = FirewallPlan { config: cfg, ..Default::default() };
        assert!(firewall_risk_warnings(&plan2, &[22], false).iter().any(|w| w.contains("敏感端口 6365")));
    }

    #[test]
    fn relay_only_unprotected_and_sensitive_service_warnings() {
        let mut cfg = FirewallConfig {
            enabled: true,
            docker_mode: "standard".into(),
            custom_interfaces: vec!["tailscale0".into()],
            rules: vec![FirewallRule {
                id: "db".into(), name: "db".into(), enabled: true,
                action: "drop".into(), protocol: "tcp".into(),
                port: "3306".into(), sources: vec!["203.0.113.0/24".into()],
                ..Default::default()
            }, FirewallRule {
                id: "redis".into(), name: "redis".into(), enabled: true,
                action: "accept".into(), protocol: "tcp".into(),
                port: "6379".into(), ..Default::default()
            }],
            ..Default::default()
        };
        let plan = FirewallPlan {
            config: cfg.clone(),
            managed_ports: vec![FirewallManagedPort {
                protocol: "tcp".into(), port: "8443".into(),
                source: "入站:落地".into(), relay_only: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let w = firewall_risk_warnings(&plan, &[22], false);
        assert!(w.iter().any(|x| x.contains("绕过中转直连")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("6379") && x.contains("Redis")), "{w:?}");
        // Whitelist on: no relay bypass warning. Wire compat: flags
        // omitted when false, parsed when present.
        let mut plan2 = plan.clone();
        plan2.managed_ports[0].relay_whitelist = true;
        assert!(!firewall_risk_warnings(&plan2, &[22], false).iter().any(|x| x.contains("绕过中转")));
        let wire = serde_json::to_string(&plan.managed_ports[0]).unwrap();
        assert!(wire.contains("relayOnly") && !wire.contains("relayWhitelist"), "{wire}");
        let back: FirewallManagedPort = serde_json::from_str(
            r#"{"protocol":"tcp","port":"443","source":"x"}"#).unwrap();
        assert!(!back.relay_only && !back.relay_whitelist);
        // Explicit user drop renders before blanket docker/trusted
        // accepts so it is not shadowed for bridge sources.
        cfg.rules[0].action = "drop".into();
        let script = render_firewall_script(&FirewallPlan { config: cfg, ..Default::default() }).unwrap();
        let drop_at = script.find("tcp dport 3306 drop").unwrap();
        let docker_at = script.find("iifname \"docker0\" accept").unwrap();
        let trust_at = script.find("iifname \"tailscale0\" accept").unwrap();
        assert!(drop_at < docker_at && drop_at < trust_at, "{script}");
        assert!(script.contains("mld-listener-query"), "{script}");
    }

    #[test]
    fn sshd_t_ssh_auth_parse_and_key_only_matrix() {
        // Realistic sshd -T excerpt: lowercase keys, yes/no,
        // permitrootlogin enum, unrelated keys ignored.
        let auth = parse_sshd_t_ssh_auth(
            "port 52021\nlistenaddress 0.0.0.0:52021\npermitrootlogin prohibit-password\npubkeyauthentication yes\npasswordauthentication no\nkbdinteractiveauthentication no\nauthenticationmethods any\n",
        )
        .unwrap();
        assert_eq!(auth.password_authentication, Some(false));
        assert_eq!(auth.kbd_interactive_authentication, Some(false));
        assert_eq!(auth.pubkey_authentication, Some(true));
        assert_eq!(auth.permit_root_login, "prohibit-password");
        assert!(ssh_auth_key_only(Some(&auth)));
        assert!(!ssh_auth_password_enabled(Some(&auth)));
        // OpenSSH < 8.7 spelling (FW-06): challengeresponse
        // is the kbd-interactive value, both directions.
        let old = parse_sshd_t_ssh_auth(
            "passwordauthentication no\nchallengeresponseauthentication no\npubkeyauthentication yes\n",
        )
        .unwrap();
        assert!(ssh_auth_key_only(Some(&old)), "{old:?}");
        let old_on = parse_sshd_t_ssh_auth(
            "passwordauthentication no\nchallengeresponseauthentication yes\npubkeyauthentication yes\n",
        )
        .unwrap();
        assert_eq!(old_on.kbd_interactive_authentication, Some(true));
        assert!(ssh_auth_password_enabled(Some(&old_on)));
        // Both spellings, conflicting: never key-only.
        let both = parse_sshd_t_ssh_auth(
            "passwordauthentication no\nkbdinteractiveauthentication no\nchallengeresponseauthentication yes\npubkeyauthentication yes\n",
        )
        .unwrap();
        assert_eq!(both.kbd_interactive_authentication, Some(true));
        // Legacy spelling normalized; forced-commands-only kept.
        let legacy = parse_sshd_t_ssh_auth("permitrootlogin without-password\n").unwrap();
        assert_eq!(legacy.permit_root_login, "prohibit-password");
        let forced = parse_sshd_t_ssh_auth("permitrootlogin forced-commands-only\n").unwrap();
        assert_eq!(forced.permit_root_login, "forced-commands-only");
        // No auth keys at all -> unknown, not a fabricated probe.
        assert!(parse_sshd_t_ssh_auth("port 22\nlistenaddress 0.0.0.0:22\n").is_none());
        assert!(parse_sshd_t_ssh_auth("").is_none());
        // Garbage value -> field unknown, key still seen.
        let partial = parse_sshd_t_ssh_auth("passwordauthentication maybe\n").unwrap();
        assert_eq!(partial.password_authentication, None);

        let mk = |pw: Option<bool>, kbd: Option<bool>, pk: Option<bool>| SshAuthProbe {
            password_authentication: pw,
            kbd_interactive_authentication: kbd,
            pubkey_authentication: pk,
            permit_root_login: String::new(),
        };
        // Key-only requires all three explicit values.
        assert!(ssh_auth_key_only(Some(&mk(Some(false), Some(false), Some(true)))));
        for a in [
            mk(Some(true), Some(false), Some(true)),
            mk(Some(false), Some(true), Some(true)),
            mk(Some(false), Some(false), Some(false)),
            mk(None, Some(false), Some(true)),
            mk(Some(false), None, Some(true)),
            mk(Some(false), Some(false), None),
            mk(None, None, None),
        ] {
            assert!(!ssh_auth_key_only(Some(&a)), "{a:?}");
        }
        assert!(!ssh_auth_key_only(None));
        // Password-enabled: either password path explicitly on.
        assert!(ssh_auth_password_enabled(Some(&mk(Some(true), Some(false), Some(true)))));
        assert!(ssh_auth_password_enabled(Some(&mk(Some(false), Some(true), Some(true)))));
        assert!(!ssh_auth_password_enabled(Some(&mk(Some(false), Some(false), Some(false)))));
        assert!(!ssh_auth_password_enabled(Some(&mk(None, None, Some(true)))));
        assert!(!ssh_auth_password_enabled(None));

        // State resolution: detection wins, manual confirmation
        // only fills unknown, never covers password-enabled.
        let key_only = mk(Some(false), Some(false), Some(true));
        let pw_on = mk(Some(true), Some(false), Some(true));
        assert_eq!(ssh_auth_state(Some(&key_only), false), SshAuthState::KeyOnlyDetected);
        assert_eq!(ssh_auth_state(Some(&pw_on), true), SshAuthState::PasswordEnabled);
        assert_eq!(ssh_auth_state(None, true), SshAuthState::KeyOnlyConfirmed);
        assert_eq!(ssh_auth_state(None, false), SshAuthState::Unknown);
        assert_eq!(ssh_auth_state(Some(&mk(None, None, None)), true), SshAuthState::KeyOnlyConfirmed);
        assert!(SshAuthState::KeyOnlyDetected.is_key_only());
        assert!(SshAuthState::KeyOnlyConfirmed.is_key_only());
        assert!(!SshAuthState::PasswordEnabled.is_key_only());
        assert!(!SshAuthState::Unknown.is_key_only());
        assert_eq!(SshAuthState::KeyOnlyDetected.as_str(), "key_only_detected");
        assert_eq!(SshAuthState::KeyOnlyConfirmed.as_str(), "key_only_confirmed");
        assert_eq!(SshAuthState::PasswordEnabled.as_str(), "password_enabled");
        assert_eq!(SshAuthState::Unknown.as_str(), "unknown");

        // Wire compat: old probe JSON without sshAuth parses;
        // sshAuth omitted when None, camelCase when present.
        let old: FirewallHostProbe = serde_json::from_str(
            r#"{"nftAvailable":true,"tableActive":false,"confirmed":false,"pendingConfirm":false,"dockerInstalled":false,"dockerActive":false,"ufwInstalled":false,"ufwActive":false,"firewalldInstalled":false,"firewalldActive":false,"canTakeoverExternal":false}"#,
        )
        .unwrap();
        assert!(old.ssh_auth.is_none());
        // FW-13: old probe JSON has no rollbackInSecs; the
        // relative-seconds helper rounds up and floors at 0.
        assert_eq!(old.rollback_in_secs, None);
        assert_eq!(rollback_in_secs_from(61_500, 1_500), 60);
        assert_eq!(rollback_in_secs_from(61_501, 1_500), 61);
        assert_eq!(rollback_in_secs_from(1_500, 1_500), 0);
        assert_eq!(rollback_in_secs_from(1_000, 61_500), 0);
        let mut with_rollback = old.clone();
        with_rollback.rollback_in_secs = Some(42);
        assert!(serde_json::to_string(&with_rollback)
            .unwrap()
            .contains("\"rollbackInSecs\":42"));
        assert!(!serde_json::to_string(&old).unwrap().contains("sshAuth"));
        let mut with_auth = old.clone();
        with_auth.ssh_auth = Some(auth);
        let wire = serde_json::to_string(&with_auth).unwrap();
        assert!(wire.contains("\"sshAuth\"") && wire.contains("\"passwordAuthentication\":false"), "{wire}");
    }

    #[test]
    fn sshd_config_match_password_scan() {
        // Global directives are sshd -T's job, not judged here.
        let global = scan_sshd_config_match_password(
            "PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n",
            false,
            false,
        );
        assert!(!global.match_password_enabled);
        // Match-block enables (incl. alias and `=` spelling,
        // case-insensitive) trip the scan.
        for cfg in [
            "PasswordAuthentication no\nMatch User admin\n    PasswordAuthentication yes\n",
            "match address 203.0.113.0/24\n  KbdInteractiveAuthentication=yes\n",
            "Match User backup\n  ChallengeResponseAuthentication YES\n",
            "# comment\nMatch Group ops\n  passwordauthentication  yes\n",
        ] {
            assert!(
                scan_sshd_config_match_password(cfg, false, false).match_password_enabled,
                "{cfg}"
            );
        }
        // Match all overrides the global section (it is not a
        // return to global): a `yes` under it trips the scan
        // even after a conditional Match, and an Include under
        // it is conditional.
        assert!(scan_sshd_config_match_password(
            "Match User admin\n  PasswordAuthentication no\nMatch all\n  PasswordAuthentication yes\n",
            false,
            false,
        )
        .match_password_enabled);
        let scan = scan_sshd_config_match_password(
            "Match all\nInclude extra.conf\n",
            false,
            false,
        );
        assert_eq!(scan.includes, vec![("extra.conf".to_string(), true)]);
        // Included from inside a Match: top-level directives in
        // the included file are conditional on that match.
        assert!(scan_sshd_config_match_password("PasswordAuthentication yes\n", false, true)
            .match_password_enabled);
        // Include patterns carry their match context.
        let scan = scan_sshd_config_match_password(
            "Include /etc/ssh/sshd_config.d/*.conf\nMatch User admin\nInclude extra.conf\n",
            false,
            false,
        );
        assert_eq!(
            scan.includes,
            vec![
                ("/etc/ssh/sshd_config.d/*.conf".to_string(), false),
                ("extra.conf".to_string(), true),
            ]
        );
        assert!(!scan.match_password_enabled);
    }

    #[test]
    fn ssh_key_only_suppresses_only_any_source_warning() {
        let cfg = FirewallConfig {
            enabled: true,
            rules: vec![
                sample_ssh_rule(22),
                FirewallRule {
                    id: "redis".into(),
                    name: "redis".into(),
                    enabled: true,
                    action: "accept".into(),
                    protocol: "tcp".into(),
                    port: "6379".into(),
                    ..Default::default()
                },
            ],
            local_forwards: vec![FirewallLocalForward {
                id: "lf".into(),
                enabled: true,
                protocol: "tcp".into(),
                in_port: 18022,
                to_port: 22,
                sources: vec!["203.0.113.1".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let plan = FirewallPlan { config: cfg, ..Default::default() };
        let warned = firewall_risk_warnings(&plan, &[22], false);
        assert!(warned.iter().any(|w| is_ssh_any_source_warning(w)), "{warned:?}");
        let suppressed = firewall_risk_warnings(&plan, &[22], true);
        assert!(!suppressed.iter().any(|w| is_ssh_any_source_warning(w)), "{suppressed:?}");
        // Sensitive-service and local-forward-to-SSH warnings stay.
        assert!(suppressed.iter().any(|w| w.contains("6379")), "{suppressed:?}");
        assert!(suppressed.iter().any(|w| w.contains("重定向到敏感端口 22")), "{suppressed:?}");
        assert!(!is_ssh_any_source_warning("检测到 SSH 端口集已变更"));
        assert!(!is_ssh_any_source_warning("规则将面板端口 6365 对任意来源放行"));
    }

    #[test]
    fn sshd_t_failure_classification() {
        // Head suspect: old OpenSSH + missing privsep dir.
        let e = classify_sshd_t_failure(
            "Missing privilege separation directory: /run/sshd\n",
        );
        assert_eq!(e.code, "privsep_dir_missing");
        assert!(e.message.contains("/run/sshd") && e.message.contains("mkdir -p"), "{}", e.message);
        let e = classify_sshd_t_failure("Missing privilege separation directory: /var/run/sshd");
        assert!(e.message.contains("/var/run/sshd"), "{}", e.message);
        assert_eq!(
            classify_sshd_t_failure("Privilege separation user sshd does not exist").code,
            "privsep_user_missing"
        );
        assert_eq!(classify_sshd_t_failure("sshd: no hostkeys available -- exiting.").code, "host_key");
        assert_eq!(
            classify_sshd_t_failure("Could not load host key: /data/sshd-probe-hostkey").code,
            "probe_key_invalid"
        );
        assert_eq!(
            classify_sshd_t_failure("/etc/ssh/sshd_config: Permission denied").code,
            "config_unreadable"
        );
        assert_eq!(
            classify_sshd_t_failure("/etc/ssh/sshd_config line 12: Bad configuration option: Foo").code,
            "config_syntax"
        );
        assert_eq!(classify_sshd_t_failure("open: Permission denied").code, "permission");
        let e = classify_sshd_t_failure("something entirely new");
        assert_eq!(e.code, "unknown");
        assert!(e.message.contains("something entirely new"), "{}", e.message);
        // Excerpt is capped and single-lined.
        let long = "x".repeat(1000);
        let e = classify_sshd_t_failure(&long);
        assert!(e.message.chars().count() < 320, "{}", e.message.len());
    }

    fn seg(content: &str) -> SshdConfigSegment {
        SshdConfigSegment::Text {
            content: content.to_string(),
            initial_in_match: false,
            outer_conditional: false,
        }
    }

    #[test]
    fn sshd_config_auth_fallback_matrix() {
        // Key-only determined from config alone.
        let out = resolve_sshd_config_auth(&[seg(
            "Port 52021\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n",
        )]);
        let auth = out.auth.expect("determined");
        assert!(ssh_auth_key_only(Some(&auth)), "{auth:?}");
        // Alias shares the kbd slot.
        let out = resolve_sshd_config_auth(&[seg(
            "PasswordAuthentication no\nChallengeResponseAuthentication no\n",
        )]);
        assert!(ssh_auth_key_only(out.auth.as_ref()), "{out:?}");
        // Defaults are yes: silence means password login ON.
        let out = resolve_sshd_config_auth(&[seg("Port 22\n")]);
        let auth = out.auth.expect("defaults determined");
        assert_eq!(auth.password_authentication, Some(true));
        assert_eq!(auth.kbd_interactive_authentication, Some(true));
        assert_eq!(auth.pubkey_authentication, Some(true));
        assert!(ssh_auth_password_enabled(Some(&auth)));
        // First obtained value wins, Include order = segment
        // order: drop-in (included first) beats the main file's
        // later directive, and vice versa.
        let out = resolve_sshd_config_auth(&[
            seg("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"),
            seg("PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n"),
        ]);
        assert!(ssh_auth_key_only(out.auth.as_ref()), "{out:?}");
        let out = resolve_sshd_config_auth(&[
            seg("PasswordAuthentication yes\n"),
            seg("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"),
        ]);
        assert_eq!(out.auth.unwrap().password_authentication, Some(true));
        // `=` spelling + case-insensitivity.
        let out = resolve_sshd_config_auth(&[seg(
            "passwordauthentication=no\nKBDINTERACTIVEAUTHENTICATION = No\n",
        )]);
        assert!(ssh_auth_key_only(out.auth.as_ref()), "{out:?}");
        // Match-block enable forces password-enabled over a
        // global key-only config (alias included).
        for cfg in [
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User admin\n  PasswordAuthentication yes\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch Address 203.0.113.0/24\n  ChallengeResponseAuthentication yes\n",
        ] {
            let out = resolve_sshd_config_auth(&[seg(cfg)]);
            assert!(out.match_password_enabled, "{cfg}");
            assert_eq!(out.auth.unwrap().password_authentication, Some(true), "{cfg}");
        }
        // Match all overrides the global section: a `yes`
        // under it forces password-enabled over a global `no`
        // (the FW-30 hole), and a `no` under it does not prove
        // key-only (defaults/global decide, conservatively).
        let out = resolve_sshd_config_auth(&[seg(
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch all\nPasswordAuthentication yes\n",
        )]);
        assert!(out.match_password_enabled, "{out:?}");
        assert_eq!(out.auth.unwrap().password_authentication, Some(true));
        let out = resolve_sshd_config_auth(&[seg(
            "Match User admin\n  PasswordAuthentication no\nMatch all\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        )]);
        assert!(!ssh_auth_key_only(out.auth.as_ref()), "{out:?}");
        assert_eq!(out.auth.unwrap().password_authentication, Some(true));
        // Non-Match directives under Match all are illegal.
        let out = resolve_sshd_config_auth(&[seg(
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch all\nPort 2222\n",
        )]);
        assert!(out.auth.is_none(), "{out:?}");
        // Conflicting alias spellings (FW-31): never key-only
        // off the `no` spelling, either order.
        for cfg in [
            "PasswordAuthentication no\nChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication yes\n",
        ] {
            let out = resolve_sshd_config_auth(&[seg(cfg)]);
            assert!(out.match_password_enabled, "{cfg} -> {out:?}");
            assert_eq!(
                out.auth.unwrap().kbd_interactive_authentication,
                Some(true),
                "{cfg}"
            );
        }
        // Agreeing spellings still determine key-only.
        let out = resolve_sshd_config_auth(&[seg(
            "PasswordAuthentication no\nChallengeResponseAuthentication no\nKbdInteractiveAuthentication no\n",
        )]);
        assert!(ssh_auth_key_only(out.auth.as_ref()), "{out:?}");
        let out = resolve_sshd_config_auth(&[seg(
            "PasswordAuthentication yes\nMatch User admin\n  PasswordAuthentication no\n",
        )]);
        assert_eq!(out.auth.unwrap().password_authentication, Some(true));
        // Included from inside a Match: conditional directives.
        let out = resolve_sshd_config_auth(&[
            seg("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"),
            SshdConfigSegment::Text {
                content: "PasswordAuthentication yes\n".to_string(),
                initial_in_match: false,
                outer_conditional: true,
            },
        ]);
        assert!(out.match_password_enabled, "{out:?}");
        // Unreadable main or Include target: unknown, never guessed.
        for segments in [
            vec![SshdConfigSegment::Unreadable { path: "/etc/ssh/sshd_config".into() }],
            vec![
                seg("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"),
                SshdConfigSegment::Unreadable { path: "/etc/ssh/sshd_config.d/50.conf".into() },
            ],
            vec![],
        ] {
            let out = resolve_sshd_config_auth(&segments);
            assert!(out.auth.is_none(), "{segments:?} -> {out:?}");
        }
        // ...but a readable Match enable still proves a
        // password path even when another file is unreadable.
        let out = resolve_sshd_config_auth(&[
            seg("Match User admin\n  PasswordAuthentication yes\n"),
            SshdConfigSegment::Unreadable { path: "/etc/ssh/extra.conf".into() },
        ]);
        assert!(out.auth.is_none() && out.match_password_enabled, "{out:?}");
        // Non-yes/no values and extra arguments: unknown.
        for cfg in [
            "PasswordAuthentication maybe\n",
            "PasswordAuthentication no extra\n",
            "PasswordAuthentication\n",
            "PermitRootLogin sometimes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        ] {
            assert!(resolve_sshd_config_auth(&[seg(cfg)]).auth.is_none(), "{cfg}");
        }
        // AuthenticationMethods naming a password path: unknown
        // even with toggles off; pubkey-only list is fine.
        for cfg in [
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods publickey,password\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods keyboard-interactive\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods any\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User admin\n  AuthenticationMethods publickey password\n",
        ] {
            assert!(resolve_sshd_config_auth(&[seg(cfg)]).auth.is_none(), "{cfg}");
        }
        let out = resolve_sshd_config_auth(&[seg(
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods publickey\n",
        )]);
        assert!(ssh_auth_key_only(out.auth.as_ref()), "{out:?}");
        // Raw Include reaching the parser = unexpanded = unknown.
        assert!(resolve_sshd_config_auth(&[seg(
            "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        )])
        .auth
        .is_none());
        // PermitRootLogin normalization.
        let out = resolve_sshd_config_auth(&[seg(
            "PermitRootLogin without-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        )]);
        assert_eq!(out.auth.unwrap().permit_root_login, "prohibit-password");
    }


    #[test]
    fn sshd_config_auth_conditional_include_and_invalid_config() {
        let conditional = |content: &str| SshdConfigSegment::Text {
            content: content.to_string(),
            initial_in_match: false,
            outer_conditional: true,
        };
        // Conditional Include + inner Match all must not
        // restore global判定: the conditional `yes` after
        // Match all still forces password-enabled.
        let out = resolve_sshd_config_auth(&[
            seg("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"),
            conditional("Match all\nPasswordAuthentication yes\n"),
        ]);
        assert!(out.match_password_enabled, "{out:?}");
        assert_eq!(out.auth.unwrap().password_authentication, Some(true));
        // Conditional `no` never counts as the global first
        // value: defaults (yes) apply.
        let out = resolve_sshd_config_auth(&[conditional(
            "Match all\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        )]);
        let auth = out.auth.expect("determined");
        assert_eq!(auth.password_authentication, Some(true), "{auth:?}");
        assert!(!ssh_auth_key_only(Some(&auth)));
        // Scan side: same conditionality, quoted Include.
        let scan = scan_sshd_config_match_password(
            "Match all\nPasswordAuthentication yes\n",
            false,
            true,
        );
        assert!(scan.match_password_enabled);
        let scan = scan_sshd_config_match_password(
            "Include \"/etc/ssh/sshd_config.d/*.conf\"\nMatch User admin\nInclude \"extra dir/x.conf\"\n",
            false,
            false,
        );
        assert_eq!(
            scan.includes,
            vec![
                ("/etc/ssh/sshd_config.d/*.conf".to_string(), false),
                ("extra dir/x.conf".to_string(), true),
            ]
        );
        assert!(!scan.incomplete);
        // Unbalanced Include quoting: scan incomplete.
        assert!(scan_sshd_config_match_password(
            "Include \"/etc/ssh/x.conf\n",
            false,
            false,
        )
        .incomplete);
        // Unknown directive / Match-illegal directive / invalid
        // Match line: fallback unknown, never key-only.
        for cfg in [
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nBogusDirective yes\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User admin\n  Port 2222\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch BogusCriterion x\n  PasswordAuthentication no\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPort\n",
        ] {
            assert!(resolve_sshd_config_auth(&[seg(cfg)]).auth.is_none(), "{cfg}");
        }
        // Global-only directive in a conditionally included
        // file is Match-illegal too.
        let out = resolve_sshd_config_auth(&[
            seg("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"),
            conditional("Port 2222\n"),
        ]);
        assert!(out.auth.is_none(), "{out:?}");
        // Quoted AuthenticationMethods (password path and
        // pubkey-only), quoted yes/no values.
        for cfg in [
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods \"publickey,password\"\n",
            "PasswordAuthentication \"no\"\nKbdInteractiveAuthentication no\nAuthenticationMethods \"keyboard-interactive\"\n",
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods bogusmethod\n",
        ] {
            assert!(resolve_sshd_config_auth(&[seg(cfg)]).auth.is_none(), "{cfg}");
        }
        let out = resolve_sshd_config_auth(&[seg(
            "PasswordAuthentication \"no\"\nKbdInteractiveAuthentication \"no\"\nAuthenticationMethods \"publickey\"\n",
        )]);
        assert!(ssh_auth_key_only(out.auth.as_ref()), "{out:?}");
        // Fallback gating by failure class.
        for code in [
            "privsep_dir_missing",
            "privsep_user_missing",
            "host_key",
            "probe_key_failed",
            "probe_key_invalid",
            "permission",
            "auth_fields_missing",
        ] {
            assert!(sshd_t_failure_allows_config_fallback(code), "{code}");
        }
        for code in [
            "config_syntax",
            "config_unreadable",
            "sshd_not_found",
            "spawn_failed",
            "unknown",
            "match_scan_incomplete",
        ] {
            assert!(!sshd_t_failure_allows_config_fallback(code), "{code}");
        }
        // Two-attempt gate: a probe-key failure on the retry is
        // neutral — the plain error decides. A plain
        // config_syntax must not be laundered into a fallback
        //判定 by probe_key_failed/probe_key_invalid.
        for plain in ["privsep_dir_missing", "host_key", "permission"] {
            for fin in ["probe_key_failed", "probe_key_invalid"] {
                assert!(sshd_t_fallback_allowed(Some(plain), fin), "{plain}/{fin}");
            }
        }
        for plain in [
            "config_syntax",
            "config_unreadable",
            "sshd_not_found",
            "spawn_failed",
            "unknown",
        ] {
            for fin in ["probe_key_failed", "probe_key_invalid", "permission"] {
                assert!(!sshd_t_fallback_allowed(Some(plain), fin), "{plain}/{fin}");
            }
        }
        // Retry revealing a config problem vetoes even when the
        // plain failure was fallback-eligible.
        assert!(!sshd_t_fallback_allowed(Some("host_key"), "config_syntax"));
        assert!(sshd_t_fallback_allowed(
            Some("host_key"),
            "privsep_dir_missing"
        ));
        // No plain error: auth_fields_missing (sshd -T ran,
        // config accepted) may fall back; a bare probe-key
        // failure without a plain error may not.
        assert!(sshd_t_fallback_allowed(None, "auth_fields_missing"));
        assert!(!sshd_t_fallback_allowed(None, "probe_key_failed"));
        assert!(!sshd_t_fallback_allowed(None, "config_syntax"));
        // stderr excerpt strips control/bidi characters.
        let e = classify_sshd_t_failure("boom\u{1b}[31m\u{202e}evil\u{7}\n");
        assert!(
            !e.message.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{}",
            e.message
        );
    }

    #[test]
    fn partition_legacy_tails_names_and_conntrack_notices() {
        // Old-agent degradation tail stays with its warning.
        let (errors, warnings, notices) = partition_firewall_segments(
            "agent v4.3.30 过旧，入站监听地址收窄（listenAddrs）与 SSH 端口自动剔除不生效，自动放行将按全部接口/未剔除形态下发；请升级 agent 到 v4.3.36",
        );
        assert!(errors.is_empty() && notices.is_empty(), "{errors:?} {notices:?}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("请升级 agent"), "{warnings:?}");
        assert_eq!(legacy_warning_kind(&warnings[0]), "old_agent_degraded");
        // The same tail on an old-agent refusal stays an error.
        let (errors, warnings, _) = partition_firewall_segments(
            "agent v4.3.30 过旧，不支持受限临时放行，已拒绝下发；请升级 agent 到 v4.3.36",
        );
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(warnings.is_empty(), "{warnings:?}");
        // Conntrack-tightening family is notice tier; an
        // actual cleanup failure stays an error.
        for notice in [
            "防火墙默认 drop 策略已生效，但此前已建立的存量连接不受新策略影响、可能持续到超时（如需立即断开请手动清理 conntrack）",
            "入站默认策略已由 accept 收紧为 drop：此前已建立的存量连接不受新策略影响、可能持续到超时（如需立即断开请手动清理 conntrack）",
            "转发默认策略已由 accept 收紧为 drop：此前已建立的转发存量连接不受新策略影响、可能持续到超时",
            "Docker 防火墙模式已由 standard 收紧为 strict：此前已建立的容器发布端口/桥接存量连接可能持续到超时",
            "已关闭转发自动放行：此前已建立的转发存量连接可能持续到超时",
            "已移除信任网卡 tailscale0：经该网卡已建立的存量连接可能持续到超时",
            "检测到 flyx_fw 表缺失/为空，已自动重新应用已确认防火墙规则",
            "已接管外部防火墙（ufw 已停用，flyx_fw 保持生效）",
            "已回滚至上一次确认状态",
        ] {
            let (errors, warnings, notices) = partition_firewall_segments(notice);
            assert!(
                errors.is_empty() && warnings.is_empty() && notices.len() == 1,
                "{notice} -> {errors:?} {warnings:?} {notices:?}"
            );
        }
        let (errors, _, notices) = partition_firewall_segments(
            "新增 drop/移除放行的存量连接清理未完全完成（未找到 conntrack 工具，无法清理存量连接），已建立连接可能持续到超时",
        );
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(notices.is_empty(), "{notices:?}");
        // Rule/inbound names containing ； do not fragment
        // warnings into errors.
        let (errors, warnings, _) = partition_firewall_segments(
            "规则「a；b」将 SSH 端口 52021 对任意来源放行且未配置限流；建议限制来源 IP/节点，避免全网扫描与爆破；自动放行「in；x」(tcp/443) 是仅中转入站但未开启中转白名单：宿主机防火墙对任意来源放行；请在入站设置开启「仅允许中转机访问」",
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("规则「a；b」"), "{warnings:?}");
        // Name containing 」 before the ； still rejoins.
        let (errors, warnings, _) = partition_firewall_segments(
            "规则「a」；b」将 SSH 端口 22 对任意来源放行且未配置限流；建议限制来源 IP/节点",
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }

    #[test]
    fn opposite_corner_brackets_do_not_swallow_error_segment() {
        // R-14 legacy stored text: two rule names carrying
        // opposite stray brackets used to pair across
        // segments and swallow the Error between them into
        // the first warning.
        let legacy = "规则「a「」将 SSH 端口 22 对任意来源放行且未配置限流；建议限制来源 IP/节点；后台同步防火墙失败：超时；规则「b」」将 SSH 端口 2202 对任意来源放行且未配置限流；建议限制来源";
        let (errors, warnings, notices) = partition_firewall_segments(legacy);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("后台同步防火墙失败"), "{errors:?}");
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(notices.is_empty(), "{notices:?}");
        assert!(warnings[0].contains("规则「a「」将 SSH 端口 22"), "{warnings:?}");
        assert!(warnings[0].contains("建议限制来源"), "{warnings:?}");
        assert!(warnings[1].contains("规则「b」」将 SSH 端口 2202"), "{warnings:?}");

        // Generation escapes brackets in rule/forward/
        // managed-port labels, so freshly produced warnings
        // carry exactly their own quote pair.
        let mut r1 = sample_ssh_rule(22);
        r1.id = "a".into();
        r1.name = "a「".into();
        let mut r2 = sample_ssh_rule(2202);
        r2.id = "b".into();
        r2.name = "b」".into();
        let plan = FirewallPlan {
            config: FirewallConfig {
                enabled: true,
                auto_allow_inbounds: true,
                rules: vec![r1, r2],
                local_forwards: vec![FirewallLocalForward {
                    id: "lf".into(),
                    name: "x「y」".into(),
                    enabled: true,
                    protocol: "tcp".into(),
                    in_port: 9000,
                    to_port: 22,
                    sources: vec!["203.0.113.1".into()],
                    source_node_ids: vec![],
                    resolved_sources: vec![],
                }],
                ..Default::default()
            },
            managed_ports: vec![FirewallManagedPort {
                protocol: "tcp".into(),
                port: "443".into(),
                source: "入站:z「w」".into(),
                relay_only: true,
                relay_whitelist: false,
                ..Default::default()
            }],
            ..Default::default()
        };
        let messages = firewall_risk_warnings(&plan, &[22, 2202], false);
        assert!(
            messages.iter().any(|m| m.contains("规则「a『」将 SSH 端口 22")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("规则「b』」将 SSH 端口 2202")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("本机端口转发「x『y』」")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("自动放行「入站:z『w』」")),
            "{messages:?}"
        );
        // Joined with an Error segment between the two SSH
        // warnings, the Error stays an error.
        let ssh_warnings: Vec<&String> = messages
            .iter()
            .filter(|m| m.starts_with("规则「"))
            .collect();
        assert_eq!(ssh_warnings.len(), 2, "{messages:?}");
        let joined = format!(
            "{}；后台同步防火墙失败：超时；{}",
            ssh_warnings[0], ssh_warnings[1]
        );
        let (errors, warnings, _) = partition_firewall_segments(&joined);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("后台同步防火墙失败"), "{errors:?}");
        assert_eq!(warnings.len(), 2, "{warnings:?}");
    }

    #[test]
    fn structured_warnings_kinds_fingerprints_and_partition() {
        let cfg = FirewallConfig {
            enabled: true,
            input_policy: "accept".into(),
            docker_mode: "standard".into(),
            custom_interfaces: vec!["tailscale0".into()],
            rules: vec![sample_ssh_rule(52021)],
            ..Default::default()
        };
        let plan = FirewallPlan {
            config: cfg.clone(),
            managed_ports: vec![
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "80".into(),
                    source: "ACME HTTP-01 证书校验（80 永久放行，续期需要；可改 DNS-01 免放行）".into(),
                    ..Default::default()
                },
                FirewallManagedPort {
                    protocol: "tcp".into(),
                    port: "443".into(),
                    source: "入站:落地".into(),
                    relay_only: true,
                    relay_whitelist: false,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let warnings = firewall_risk_warnings_structured(&plan, &[52021], false);
        let kinds: Vec<&str> = warnings.iter().map(|w| w.kind.as_str()).collect();
        for kind in [
            "input_policy_accept",
            "docker_standard",
            "trusted_interfaces",
            "ssh_any_source",
            "acme_http_80",
            "relay_only_unprotected",
        ] {
            assert!(kinds.contains(&kind), "{kind} missing in {kinds:?}");
        }
        assert!(warnings.iter().all(|w| w.ackable && !w.fingerprint.is_empty()));
        // Fingerprint stability + invalidation on slice change.
        let again = firewall_risk_warnings_structured(&plan, &[52021], false);
        assert_eq!(warnings, again);
        let fp = |ws: &[FirewallWarning], kind: &str| {
            ws.iter().find(|w| w.kind == kind).unwrap().fingerprint.clone()
        };
        let mut cfg2 = cfg.clone();
        cfg2.custom_interfaces = vec!["wg0".into()];
        let plan2 = FirewallPlan { config: cfg2, ..plan.clone() };
        let warnings2 = firewall_risk_warnings_structured(&plan2, &[52021], false);
        assert_ne!(fp(&warnings, "trusted_interfaces"), fp(&warnings2, "trusted_interfaces"));
        assert_eq!(fp(&warnings, "acme_http_80"), fp(&warnings2, "acme_http_80"));
        // ACME slice change (allow_sources) invalidates.
        let mut plan3 = plan.clone();
        plan3.managed_ports[0].allow_sources = vec!["203.0.113.1".into()];
        let warnings3 = firewall_risk_warnings_structured(&plan3, &[52021], false);
        assert_ne!(fp(&warnings, "acme_http_80"), fp(&warnings3, "acme_http_80"));
        // Message form stays the sorted deduped text set.
        let messages = firewall_risk_warnings(&plan, &[52021], false);
        assert_eq!(messages.len(), warnings.len());
        assert!(messages.iter().any(|m| m.starts_with("ACME HTTP-01")));

        // Legacy last_error partition: errors stay errors,
        // risk warnings and notices split out, unresolved
        // sources remain errors (never ackable).
        let legacy = "后台同步防火墙失败：超时；ACME HTTP-01 需要 80/tcp 对任意来源永久放行（证书续期时机由内核决定，无法只在校验窗口开放）；不需要时请改用 DNS-01 验证；已采纳 agent 已确认的防火墙配置（与面板原配置不一致，未后台推回旧配置）；规则「x」（drop）的来源节点/IP 解析为空，该 drop 规则未生效（fail-open，流量按默认策略/其他规则放行）；请检查引用节点是否已登记 IP";
        let (errors, warns, notices) = partition_firewall_segments(legacy);
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors[0].contains("后台同步防火墙失败"));
        assert!(errors[1].contains("解析为空"));
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert_eq!(legacy_warning_kind(&warns[0]), "acme_http_80");
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(
            classify_firewall_segment("规则「SSH」将 SSH 端口 22 对任意来源放行且未配置限流；建议限制来源 IP/节点"),
            FirewallSegmentClass::Warning
        );
        assert_eq!(
            classify_firewall_segment("启动恢复防火墙失败: x"),
            FirewallSegmentClass::Error
        );
    }

    #[test]
    fn ssh_confirmation_fingerprint_invalidation() {
        let base = FirewallConfig {
            enabled: true,
            rules: vec![sample_ssh_rule(52021)],
            ..Default::default()
        };
        let fp = ssh_source_rules_fingerprint(&base, &[52021]);
        assert!(ssh_key_login_confirmation_valid(&[52021], &fp, &base, &[52021]));
        // Port set change invalidates.
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &base, &[22]));
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &base, &[52021, 22]));
        // SSH source restriction added/changed invalidates.
        let mut restricted = base.clone();
        restricted.rules[0].sources = vec!["203.0.113.10".into()];
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &restricted, &[52021]));
        let mut node_src = base.clone();
        node_src.rules[0].source_node_ids = vec![3];
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &node_src, &[52021]));
        // SSH rule port expression change invalidates.
        let mut widened = base.clone();
        widened.rules[0].port = "52021,52022".into();
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &widened, &[52021]));
        // Local forward to SSH, trusted iface, accept policy,
        // disabling: all change who can reach SSH.
        let mut fwd = base.clone();
        fwd.local_forwards = vec![FirewallLocalForward {
            id: "lf".into(),
            enabled: true,
            protocol: "tcp".into(),
            in_port: 18022,
            to_port: 52021,
            ..Default::default()
        }];
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &fwd, &[52021]));
        let mut trusted = base.clone();
        trusted.custom_interfaces = vec!["tailscale0".into()];
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &trusted, &[52021]));
        let mut accept = base.clone();
        accept.input_policy = "accept".into();
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &accept, &[52021]));
        let mut disabled = base.clone();
        disabled.enabled = false;
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &disabled, &[52021]));
        // Unrelated rule, rename, rate-limit retune and
        // panel-resolved sources do not invalidate.
        let mut unrelated = base.clone();
        unrelated.rules.push(FirewallRule {
            id: "web".into(),
            name: "web".into(),
            enabled: true,
            action: "accept".into(),
            protocol: "tcp".into(),
            port: "443".into(),
            ..Default::default()
        });
        unrelated.rules[0].name = "renamed".into();
        unrelated.rules[0].rate_limit = Some(FirewallRateLimit {
            count: 3,
            unit: "minute".into(),
            burst: 1,
        });
        unrelated.rules[0].resolved_sources = vec!["198.51.100.1".into()];
        assert!(ssh_key_login_confirmation_valid(&[52021], &fp, &unrelated, &[52021]));
        // A covering drop rule, forward policy, Docker mode and
        // auto-allow flags shape SSH reachability too.
        let mut drop_rule = base.clone();
        drop_rule.rules.push(FirewallRule {
            id: "drop-ssh".into(),
            enabled: true,
            action: "drop".into(),
            protocol: "tcp".into(),
            port: "52021".into(),
            sources: vec!["198.51.100.0/24".into()],
            ..Default::default()
        });
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &drop_rule, &[52021]));
        for mutate in [
            (|c: &mut FirewallConfig| c.forward_policy = "accept".into()) as fn(&mut FirewallConfig),
            |c: &mut FirewallConfig| c.docker_mode = "standard".into(),
            |c: &mut FirewallConfig| c.auto_allow_inbounds = false,
            |c: &mut FirewallConfig| c.auto_allow_forwards = false,
        ] {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &changed, &[52021]));
        }
        // Empty fingerprint / empty live ports never validate.
        assert!(!ssh_key_login_confirmation_valid(&[52021], "", &base, &[52021]));
        assert!(!ssh_key_login_confirmation_valid(&[52021], &fp, &base, &[]));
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
                        ..Default::default()
                    },
                    FirewallManagedPort {
                        protocol: "udp".into(),
                        port: "20000-30000".into(),
                        source: "hop:Hy2".into(),
                        allow_sources: Vec::new(),
                        ..Default::default()
                    },
                    FirewallManagedPort {
                        protocol: "udp".into(),
                        port: "20000".into(),
                        source: "inbound:Hy2".into(),
                        allow_sources: Vec::new(),
                        ..Default::default()
                    },
                ],
                has_active_forwards: true,
                require_confirm: true,
                confirm_timeout_secs: 60,
                allow_ssh_lockout: false,
                ..Default::default()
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
                ..Default::default()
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
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("Unable to initialize Netlink socket")
                || stderr.contains("cache initialization failed")
                || stderr.contains("Operation not permitted")
            {
                // Sandbox without netlink permission: nft
                // cannot even start the dry-run here (syntax
                // is still verified on the build machine).
                return;
            }
            assert!(
                out.status.success(),
                "nft -c -f - failed for {}:\n{}\nstderr: {}",
                plan.generation,
                script,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn batch4_common_fixes() {
        // FW-15: 60 CJK chars comment fits nft 128-byte cap.
        let long_name = "汉".repeat(60);
        let mut cfg = FirewallConfig {
            enabled: true,
            rules: vec![FirewallRule {
                id: "r".into(), name: long_name.clone(), enabled: true,
                action: "accept".into(), protocol: "tcp".into(), port: "443".into(),
                sources: vec![], source_node_ids: vec![], resolved_sources: vec![],
                rate_limit: None,
            }],
            local_forwards: vec![FirewallLocalForward {
                id: "lf".into(), name: long_name, enabled: true,
                protocol: "tcp".into(), in_port: 8443, to_port: 443,
                sources: vec![], source_node_ids: vec![], resolved_sources: vec![],
            }],
            ..Default::default()
        };
        let script = render_firewall_script(&FirewallPlan { config: cfg.clone(), ..Default::default() }).unwrap();
        for line in script.lines() {
            if let Some(idx) = line.find("comment \"") {
                let comment = &line[idx + 9..line.len() - 1];
                assert!(comment.len() <= 128, "{} bytes: {comment}", comment.len());
            }
        }
        assert!(sanitize_comment(&"汉".repeat(60)).len() <= 100);
        assert!(!sanitize_comment("a「b」c").contains('「'));

        // FW-20: blank source elements rejected; blank resolved
        // falls back to entered sources.
        cfg.rules[0].sources = vec!["".into()];
        assert!(validate_firewall_config(&cfg).is_err());
        cfg.rules[0].sources = vec!["203.0.113.7".into()];
        cfg.rules[0].resolved_sources = vec![" ".into()];
        assert!(validate_firewall_config(&cfg).is_err());
        cfg.rules[0].resolved_sources = vec![];
        let blank = vec!["".to_string()];
        let eff = effective_sources(&cfg.rules[0].sources, &blank);
        assert_eq!(eff, &cfg.rules[0].sources[..]);
        // Unresolved warning fires for blank-only sources.
        let mut blank_cfg = cfg.clone();
        blank_cfg.rules[0].sources = vec!["".into()];
        blank_cfg.local_forwards.clear();
        assert!(!unresolved_source_warnings(&blank_cfg).is_empty());

        // FW-17: swapping drop/accept order changes fingerprint.
        let mk = |action: &str| FirewallRule {
            id: action.into(), name: action.into(), enabled: true,
            action: action.into(), protocol: "tcp".into(), port: "22".into(),
            sources: vec![], source_node_ids: vec![], resolved_sources: vec![],
            rate_limit: None,
        };
        let mut c1 = FirewallConfig { enabled: true, rules: vec![mk("drop"), mk("accept")], ..Default::default() };
        let fp1 = ssh_source_rules_fingerprint(&c1, &[22]);
        c1.rules.reverse();
        assert_ne!(fp1, ssh_source_rules_fingerprint(&c1, &[22]));

        // FW-16/19 + recheck P2-3: strict mirrors any-protocol
        // drop onto bridge egress (oifname kept); standard
        // DNAT has no oifname narrowing (custom bridge names
        // keep published ports) and only excludes the FLYX
        // mark when auto_allow_forwards off; trusted iface
        // ingress only.
        let any_drop = FirewallRule {
            id: "blk".into(), name: "blk".into(), enabled: true,
            action: "drop".into(), protocol: "any".into(), port: "".into(),
            sources: vec!["198.51.100.0/24".into()], source_node_ids: vec![],
            resolved_sources: vec![], rate_limit: None,
        };
        let strict = FirewallPlan { config: FirewallConfig {
            enabled: true, docker_mode: "strict".into(),
            custom_interfaces: vec!["tailscale0".into()],
            rules: vec![any_drop], ..Default::default()
        }, ..Default::default() };
        let script = render_firewall_script(&strict).unwrap();
        assert!(script.contains("oifname \"docker0\" ct status dnat ip saddr 198.51.100.0/24 drop"), "{script}");
        assert!(script.contains("iifname \"tailscale0\" accept"), "{script}");
        assert!(!script.contains("oifname \"tailscale0\""), "{script}");
        let standard = FirewallPlan { config: FirewallConfig {
            enabled: true, docker_mode: "standard".into(),
            auto_allow_forwards: false, ..Default::default()
        }, ..Default::default() };
        let script = render_firewall_script(&standard).unwrap();
        assert!(script.contains("\n    ct status dnat ct mark != 0x464c5958 ct state new accept\n"), "{script}");
        assert!(!script.contains("oifname \"docker0\" ct status dnat"), "{script}");
        assert!(!script.contains("oifname \"br-*\" ct status dnat"), "{script}");
        // auto_allow_forwards on: no mark exclusion (FLYX DNAT
        // already accepted above), still no oifname narrowing.
        let standard_on = FirewallPlan { config: FirewallConfig {
            enabled: true, docker_mode: "standard".into(),
            auto_allow_forwards: true, ..Default::default()
        }, ..Default::default() };
        let script = render_firewall_script(&standard_on).unwrap();
        assert!(script.contains("\n    ct status dnat ct state new accept\n"), "{script}");
        assert!(!script.contains("oifname"), "{script}");

        // FW-18: echo-request only, meta l4proto.
        let icmp = FirewallPlan { config: FirewallConfig {
            enabled: true, allow_icmp: true, ..Default::default()
        }, ..Default::default() };
        let script = render_firewall_script(&icmp).unwrap();
        assert!(!script.contains("echo-reply"), "{script}");
        assert!(!script.contains("ip6 nexthdr icmpv6"), "{script}");
        assert!(script.contains("meta l4proto icmpv6 icmpv6 type { destination-unreachable"), "{script}");

        // FW-37: unclosed corner bracket does not swallow tail.
        let segs = split_firewall_segments("规则「未闭合 将 SSH 端口 22 对任意来源放行；后台同步防火墙失败：超时");
        assert_eq!(segs.len(), 2, "{segs:?}");
        let (errors, _w, _n) = partition_firewall_segments(
            "规则「未闭合 将 SSH 端口 22 对任意来源放行；后台同步防火墙失败：超时");
        assert!(errors.iter().any(|e| e.contains("后台同步防火墙失败")), "{errors:?}");
        // Paired name with ； inside still one segment.
        assert_eq!(split_firewall_segments("规则「a；b」将 SSH 端口 22 对任意来源放行；建议限制来源").len(), 2);

        // FW-40: sshd Match criteria.
        assert_eq!(parse_sshd_match_line("all"), Some(true));
        assert_eq!(parse_sshd_match_line("User alice"), Some(false));
        assert_eq!(parse_sshd_match_line("User=alice"), Some(false));
        assert_eq!(parse_sshd_match_line("User = alice"), Some(false));
        assert_eq!(parse_sshd_match_line("Version OpenSSH_*"), Some(false));
        assert_eq!(parse_sshd_match_line("invalid-user"), Some(false));
        assert_eq!(parse_sshd_match_line("invalid-user User alice"), Some(false));
        assert_eq!(parse_sshd_match_line("User *,!root"), Some(false));
        for bad in ["canonical", "final", "exec true", "tagged x", "command x",
                    "sessiontype shell", "!User alice", "User", "User=",
                    "User \"\"", "all User alice", "bogus x"] {
            assert_eq!(parse_sshd_match_line(bad), None, "{bad}");
        }

        // FW-48(3): unreadable non-sshd_config include path.
        assert_eq!(
            classify_sshd_t_failure("/etc/ssh/extra.conf: Permission denied").code,
            "config_unreadable");
        assert_eq!(classify_sshd_t_failure("open: Permission denied").code, "permission");

        // FW-25(2): custom panel port in sensitive set + lf reject.
        assert!(sensitive_tcp_ports_with_panel(&[22], 18080).contains(&18080));
        assert!(sensitive_tcp_ports_with_panel(&[22], 18080).contains(&PANEL_PORT));
        let plan = FirewallPlan { panel_port: 18080, config: FirewallConfig {
            enabled: true,
            local_forwards: vec![FirewallLocalForward {
                id: "x".into(), name: "x".into(), enabled: true,
                protocol: "tcp".into(), in_port: 9000, to_port: 18080,
                sources: vec![], source_node_ids: vec![], resolved_sources: vec![],
            }], ..Default::default()
        }, ..Default::default() };
        assert!(validate_firewall_plan(&plan).is_err());
        assert_eq!(plan.panel_port(), 18080);
        assert_eq!(FirewallPlan::default().panel_port(), PANEL_PORT);

        // Recheck P2-4: with a custom panel port, warnings
        // cover BOTH {6365, custom} — any-source rules and
        // source-restricted forwards (target and entry
        // collision) — matching the subtraction set.
        assert_eq!(
            plan.panel_ports(),
            [PANEL_PORT, 18080].into_iter().collect::<BTreeSet<_>>()
        );
        assert_eq!(
            FirewallPlan::default().panel_ports(),
            [PANEL_PORT].into_iter().collect::<BTreeSet<_>>()
        );
        let mk_accept = |port: &str| FirewallRule {
            id: "r".into(), name: "r".into(), enabled: true,
            action: "accept".into(), protocol: "tcp".into(),
            port: port.into(), sources: vec![],
            source_node_ids: vec![], resolved_sources: vec![],
            rate_limit: None,
        };
        let warn_plan = FirewallPlan { panel_port: 18080, config: FirewallConfig {
            enabled: true,
            rules: vec![mk_accept("6365"), mk_accept("18080"), mk_accept("6000-19000")],
            local_forwards: vec![
                FirewallLocalForward {
                    id: "a".into(), name: "a".into(), enabled: true,
                    protocol: "tcp".into(), in_port: 9001, to_port: 6365,
                    sources: vec!["203.0.113.1".into()],
                    source_node_ids: vec![], resolved_sources: vec![],
                },
                FirewallLocalForward {
                    id: "b".into(), name: "b".into(), enabled: true,
                    protocol: "tcp".into(), in_port: 9002, to_port: 18080,
                    sources: vec!["203.0.113.1".into()],
                    source_node_ids: vec![], resolved_sources: vec![],
                },
                FirewallLocalForward {
                    id: "c".into(), name: "c".into(), enabled: true,
                    protocol: "tcp".into(), in_port: 6365, to_port: 443,
                    sources: vec!["203.0.113.1".into()],
                    source_node_ids: vec![], resolved_sources: vec![],
                },
                FirewallLocalForward {
                    id: "d".into(), name: "d".into(), enabled: true,
                    protocol: "tcp".into(), in_port: 18080, to_port: 443,
                    sources: vec!["203.0.113.1".into()],
                    source_node_ids: vec![], resolved_sources: vec![],
                },
            ],
            ..Default::default()
        }, ..Default::default() };
        let warnings = firewall_risk_warnings(&warn_plan, &[22], false);
        // Any-source rule warnings for both ports (the range
        // rule produces one per port; messages dedup by port
        // text only across identical labels, so count >= 2
        // distinct port mentions).
        assert!(warnings.iter().any(|w| w.contains("面板端口 6365 对任意来源")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("面板端口 18080 对任意来源")), "{warnings:?}");
        // Source-restricted forward target warnings both ports.
        assert!(warnings.iter().any(|w| w.contains("重定向到敏感端口 6365")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("重定向到敏感端口 18080")), "{warnings:?}");
        // Entry-collision warnings both ports.
        assert!(warnings.iter().any(|w| w.contains("入口端口 6365 与")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("入口端口 18080 与")), "{warnings:?}");
        // Default panel port: exactly one panel-port warning
        // per covering rule (no duplicate for 6365 == custom).
        let default_plan = FirewallPlan { config: FirewallConfig {
            enabled: true, rules: vec![mk_accept("6365")], ..Default::default()
        }, ..Default::default() };
        let warnings = firewall_risk_warnings(&default_plan, &[22], false);
        assert_eq!(
            warnings.iter().filter(|w| w.contains("面板端口 6365")).count(),
            1,
            "{warnings:?}"
        );

        // FW-48(4): empty-id rules with different names get
        // different warning fingerprints; ACME order-free.
        let mk_rule = |name: &str| FirewallRule {
            id: "".into(), name: name.into(), enabled: true,
            action: "accept".into(), protocol: "tcp".into(), port: "22".into(),
            sources: vec![], source_node_ids: vec![], resolved_sources: vec![],
            rate_limit: None,
        };
        assert_ne!(rule_fingerprint_slice(&mk_rule("a")), rule_fingerprint_slice(&mk_rule("b")));
    }
}
