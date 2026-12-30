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
                probe.kbd_interactive_authentication = yes_no(value);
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
    seen.then_some(probe)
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
    /// `Include` patterns in order, each with whether the
    /// include point sits inside a `Match` block (directives
    /// in such a file are conditional on that match).
    pub includes: Vec<(String, bool)>,
}

/// Scan sshd_config text for `Match`-block password enables
/// and `Include` directives. `initial_in_match` is the match
/// context of the including file. Global (non-`Match`)
/// directives are deliberately not judged here: `sshd -T`
/// settles those (first-obtained-value / `Include` ordering),
/// and when it cannot run the state stays unknown for manual
/// confirmation instead of a naive any-`yes` guess.
pub fn scan_sshd_config_match_password(
    content: &str,
    initial_in_match: bool,
) -> SshdConfigMatchScan {
    let mut scan = SshdConfigMatchScan::default();
    let mut in_match = initial_in_match;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Directive and value are separated by whitespace or
        // optional whitespace around `=`.
        let (key, value) = match line.split_once('=') {
            Some((k, v)) if !k.trim().contains(char::is_whitespace) => {
                (k.trim(), v.trim())
            }
            _ => match line.split_once(char::is_whitespace) {
                Some((k, v)) => (k.trim(), v.trim().trim_start_matches('=').trim()),
                None => (line, ""),
            },
        };
        match key.to_ascii_lowercase().as_str() {
            "match" => {
                in_match = !value.eq_ignore_ascii_case("all");
            }
            "include" => {
                for pattern in value.split_whitespace() {
                    scan.includes.push((pattern.to_string(), in_match));
                }
            }
            "passwordauthentication"
            | "kbdinteractiveauthentication"
            | "challengeresponseauthentication"
                if in_match && value.eq_ignore_ascii_case("yes") =>
            {
                scan.match_password_enabled = true;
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
    rules.sort();
    let mut forwards: Vec<String> = cfg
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
    forwards.sort();
    let mut ifaces: Vec<String> = cfg
        .custom_interfaces
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    ifaces.sort();
    ifaces.dedup();
    let canonical = format!(
        "v2|enabled={}|input={}|forward={}|docker={}|auto_in={}|auto_fwd={}|ports={:?}|ifaces={}|{}|{}",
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
    segment.contains("SSH 端口") && segment.contains("对任意来源放行")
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
        // Redirecting arbitrary sources onto the panel port or a
        // kernel stats API port exposes a loopback-only service to
        // the whole internet. Default-reject the any-source form;
        // a source-restricted redirect stays possible and is
        // surfaced as a strong warning at apply/preview time.
        let lf_any_source = lf.sources.iter().all(|x| x.trim().is_empty())
            && lf.resolved_sources.iter().all(|x| x.trim().is_empty())
            && lf.source_node_ids.is_empty();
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
    let mut uncovered = Vec::new();
    for &ssh_port in ssh_ports {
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


/// TCP ports a managed auto-allow must never open on its own:
/// the panel port, the kernel stats API range, and detected SSH
/// ports. An inbound/hop range overlapping them is narrowed by
/// subtraction (with a warning) so it cannot bypass a
/// source-restricted / rate-limited SSH rule or expose loopback
/// services. UDP is unaffected (SSH/panel/stats are TCP).
pub fn sensitive_tcp_ports(ssh_ports: &[u16]) -> BTreeSet<u16> {
    let mut set: BTreeSet<u16> = ssh_ports.iter().copied().filter(|p| *p != 0).collect();
    set.insert(PANEL_PORT);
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
    rule.sources.iter().all(|x| x.trim().is_empty())
        && rule.resolved_sources.iter().all(|x| x.trim().is_empty())
        && rule.source_node_ids.is_empty()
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
pub fn firewall_risk_warnings(
    plan: &FirewallPlan,
    ssh_ports: &[u16],
    ssh_key_only: bool,
) -> Vec<String> {
    let cfg = &plan.config;
    if !cfg.enabled {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    if cfg.input_policy == "accept" {
        out.push("入站默认策略为 accept（默认放行）：未被规则命中的入站流量全部放行，防火墙基本不提供入站保护；建议改回 drop".into());
    }
    if cfg.forward_policy == "accept" {
        out.push("转发默认策略为 accept（默认放行）：未被规则命中的转发流量全部放行；建议改回 drop".into());
    }
    if cfg.docker_mode == "standard" {
        out.push("Docker 模式为「标准放行」：容器桥可访问除 SSH/面板/stats 外的宿主机全部服务、任意已发布（-p）端口对任意来源放行；建议改用「严格」并按端口加规则".into());
    }
    if !cfg.custom_interfaces.is_empty() {
        out.push(format!(
            "信任网卡 {} 对入站与转发全部放行（包括 SSH/面板/stats）；请确认这些网卡只连接可信网络",
            cfg.custom_interfaces.join(", ")
        ));
    }
    let ssh: Vec<u16> = if ssh_ports.is_empty() { plan.ssh_ports.clone() } else { ssh_ports.to_vec() };
    for rule in &cfg.rules {
        if !rule.enabled || rule.action != "accept" || !rule_any_source(rule) {
            continue;
        }
        let label = if rule.name.trim().is_empty() { "未命名规则" } else { rule.name.trim() };
        for &sp in &ssh {
            if !ssh_key_only && rule_covers_port(rule, "tcp", sp) {
                out.push(format!(
                    "规则「{label}」将 SSH 端口 {sp} 对任意来源放行{}；建议限制来源 IP/节点，避免全网扫描与爆破",
                    if rule.rate_limit.is_some() { "（已配置按来源限流）" } else { "且未配置限流" }
                ));
            }
        }
        if rule_covers_port(rule, "tcp", PANEL_PORT) {
            out.push(format!("规则「{label}」将面板端口 {PANEL_PORT} 对任意来源放行；面板应只经隧道/反代访问，请确认这是有意为之"));
        }
        let stats_hit = (STATS_PORT_RANGE_START..=STATS_PORT_RANGE_END)
            .any(|port| rule_covers_port(rule, "tcp", port));
        if stats_hit {
            out.push(format!("规则「{label}」覆盖内核 stats API 端口段 {STATS_PORT_RANGE_START}-{STATS_PORT_RANGE_END} 并对任意来源放行；stats 只应回环访问"));
        }
        for (port, svc) in SENSITIVE_SERVICE_PORTS {
            if rule_covers_port(rule, "tcp", *port) {
                out.push(format!(
                    "规则「{label}」将敏感服务端口 {port}（{svc}）对任意来源放行；数据库/管理类服务不应暴露全网，请限制来源 IP/节点或改走隧道"
                ));
            }
        }
    }
    for lf in &cfg.local_forwards {
        if !lf.enabled {
            continue;
        }
        let label = if lf.name.trim().is_empty() { "未命名转发" } else { lf.name.trim() };
        let sensitive = lf.to_port == PANEL_PORT
            || (STATS_PORT_RANGE_START..=STATS_PORT_RANGE_END).contains(&lf.to_port)
            || ssh.contains(&lf.to_port);
        if sensitive {
            out.push(format!(
                "本机端口转发「{label}」将 {} 端口重定向到敏感端口 {}（SSH/面板/stats）；请确认来源限制足够严格",
                lf.in_port, lf.to_port
            ));
        }
        let lf_any = lf.sources.iter().all(|x| x.trim().is_empty())
            && lf.resolved_sources.iter().all(|x| x.trim().is_empty())
            && lf.source_node_ids.is_empty();
        if lf_any {
            for (port, svc) in SENSITIVE_SERVICE_PORTS {
                if lf.to_port == *port {
                    out.push(format!(
                        "本机端口转发「{label}」将任意来源重定向到敏感服务端口 {port}（{svc}）；请限制来源 IP/节点"
                    ));
                }
            }
        }
        if lf.in_port == PANEL_PORT
            || (STATS_PORT_RANGE_START..=STATS_PORT_RANGE_END).contains(&lf.in_port)
            || ssh.contains(&lf.in_port)
        {
            out.push(format!(
                "本机端口转发「{label}」入口端口 {} 与 SSH/面板/stats 碰撞，会劫持该端口的入站流量；请确认这是有意为之",
                lf.in_port
            ));
        }
    }
    let sensitive = sensitive_tcp_ports(&ssh);
    for mp in &plan.managed_ports {
        if mp.relay_only && !mp.relay_whitelist && cfg.auto_allow_inbounds && mp.allow_sources.is_empty() {
            out.push(format!(
                "自动放行「{}」({}/{}) 是仅中转入站但未开启中转白名单：宿主机防火墙对任意来源放行，知道落地地址即可绕过中转直连；请在入站设置开启「仅允许中转机访问」，或确认直连可接受",
                mp.source, mp.protocol, mp.port
            ));
        }
        if mp.source.contains("ACME") {
            out.push("ACME HTTP-01 需要 80/tcp 对任意来源永久放行（证书续期时机由内核决定，无法只在校验窗口开放）；不需要时请改用 DNS-01 验证".into());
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
                out.push(format!(
                    "自动放行「{}」({}/{}) 与敏感端口 {} 碰撞，已从自动放行中剔除这些端口（SSH 仍由你的 SSH 规则决定，面板/stats 不经自动放行暴露）",
                    mp.source, mp.protocol, mp.port, shown.join(", ")
                ));
            }
        }
    }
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
                "    {prefix}ct state new add @rl_fw_{rule_idx}_{fam} {{ {key} limit rate over {}/{}{burst_part} }} drop{comment_suffix}\n",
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
    out.push_str("add table inet flyx_fw\n");
    out.push_str("flush table inet flyx_fw\n");
    out.push_str("table inet flyx_fw {\n");
    // Per-source rate-limit buckets are declared as named dynamic
    // sets and referenced with `add @set { ... }`, never the legacy
    // `meter name { ... }` statement: nftables 1.1.0 translated
    // meters into named dynamic sets but rejected re-adding a meter
    // whose set already existed ("meter 'icmp_echo_v4' overlaps an
    // existing set"), and `flush table` does not remove named sets,
    // so the SECOND apply on such a host always failed precheck
    // (KFC, 2026-12-30; fixed upstream in 1.1.1 by reusing the set).
    // Explicit set declarations merge idempotently with the stock
    // meter-created sets of the same name/type, so stock machines
    // upgrade in one apply and re-applies stay clean on every nft
    // version. Set names/types match what the meter form created.
    let mut rate_limit_sets: Vec<String> = Vec::new();
    if cfg.allow_icmp {
        out.push_str("  set icmp_echo_v4 { type ipv4_addr; size 65535; flags dynamic; }\n");
        out.push_str("  set icmp_echo_v6 { type ipv6_addr; size 65535; flags dynamic; }\n");
        rate_limit_sets.push("icmp_echo_v4".into());
        rate_limit_sets.push("icmp_echo_v6".into());
    }
    for (idx, rule) in cfg.rules.iter().enumerate() {
        if rule.enabled && rule.rate_limit.is_some() {
            out.push_str(&format!(
                "  set rl_fw_{idx}_v4 {{ type ipv4_addr; size 65535; flags dynamic; }}\n"
            ));
            out.push_str(&format!(
                "  set rl_fw_{idx}_v6 {{ type ipv6_addr; size 65535; flags dynamic; }}\n"
            ));
            rate_limit_sets.push(format!("rl_fw_{idx}_v4"));
            rate_limit_sets.push(format!("rl_fw_{idx}_v6"));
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
        out.push_str("    ip protocol icmp icmp type { echo-request, echo-reply } add @icmp_echo_v4 { ip saddr limit rate over 5/second burst 10 packets } drop\n");
        out.push_str("    ip protocol icmp icmp type { echo-request, echo-reply } accept\n");
        out.push_str("    ip6 nexthdr icmpv6 icmpv6 type { echo-request, echo-reply } add @icmp_echo_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 5/second burst 10 packets } drop\n");
        out.push_str("    ip6 nexthdr icmpv6 icmpv6 type { echo-request, echo-reply } accept\n");
    }
    out.push_str("    ct state established,related accept\n");
    out.push_str("    ct state invalid drop\n");
    // Essential IPv6 NDP / PMTU / error ICMPv6 + link-local DHCPv6 client,
    // plus IPv4 PMTUD/error ICMP so disabling ping (`allow_icmp = false`)
    // never drops IPv4 frag-needed and causes TCP blackholes.
    out.push_str("    ip6 nexthdr icmpv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query, mld-listener-report, mld-listener-done } accept\n");
    out.push_str("    ip6 saddr fe80::/10 udp dport 546 accept\n");
    out.push_str("    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n");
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
    // User custom rules in exact configured order. They render
    // BEFORE the blanket Docker-standard / trusted-interface
    // accepts below so an explicit user drop rule also blocks
    // bridge/trusted-interface sources instead of being shadowed.
    for (idx, rule) in cfg.rules.iter().enumerate() {
        for line in render_input_rule_lines(rule, idx)? {
            out.push_str(&line);
        }
    }
    if cfg.docker_mode == "standard" {
        // Standard Docker mode lets containers reach host
        // services (host DNS, host.docker.internal, host reverse
        // proxy) — but never SSH / panel / stats: a compromised
        // container must not get a free path to management ports.
        let sensitive = sensitive_tcp_ports(&plan.ssh_ports);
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
        let sensitive = sensitive_tcp_ports(&plan.ssh_ports);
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
    // Named sets (and their elements) survive `flush table`, unlike
    // the anonymous sets the old meter form created on nft < 1.1.0.
    // A surviving element keeps the limit expression cloned at
    // insert time, so without this reset a tightened rate would not
    // apply to sources already in the set, an idx reused by another
    // rule would inherit the old bucket, and a set filled by spoofed
    // sources would fail open for every new source forever. Flush
    // each declared set in the same transaction (quota table
    // precedent) to restore per-apply bucket reset semantics.
    for name in &rate_limit_sets {
        out.push_str(&format!("flush set inet flyx_fw {name}\n"));
    }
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
        assert!(script.contains("ct mark 0x464c5957 ct status dnat accept"));
        assert!(script.contains("ct mark 0x464c5958 ct status dnat ct state new accept"));
        // Rate limit is per-source (meter keyed by saddr): one
        // abusive source cannot exhaust a shared bucket and
        // starve the administrator. Any-source rule renders both
        // family meters; the same meter name is reused on the
        // strict-Docker mirrors.
        assert!(script.contains(
            "tcp dport 52021 ct state new add @rl_fw_0_v4 { ip saddr limit rate over 10/minute burst 5 packets } drop"
        ), "{script}");
        assert!(script.contains(
            "tcp dport 52021 ct state new add @rl_fw_0_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 10/minute burst 5 packets } drop"
        ));
        assert!(script.contains("tcp dport 52021 ct state new accept"));
        assert!(!script.contains("limit name"));
        // input v4+v6 lines + both strict-Docker mirrors (v4+v6 each).
        assert_eq!(script.matches("add @rl_fw_0_v4").count(), 3);
        assert_eq!(script.matches("add @rl_fw_0_v6").count(), 3);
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
            "icmp type { echo-request, echo-reply } add @icmp_echo_v4 { ip saddr limit rate over 5/second"
        ), "{script}");
        assert!(script.contains("add @icmp_echo_v6 { ip6 saddr & ffff:ffff:ffff:ffff::"), "{script}");
        // SSH rate-limit v6 meter aggregates by /64.
        assert!(script.contains(
            "add @rl_fw_0_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 10/minute"
        ), "{script}");
        // Rate-limit buckets are explicit dynamic-set declarations
        // referenced via `add @set`, never the legacy `meter name`
        // statement: nft 1.1.0 rejects re-adding a meter whose set
        // survived `flush table` ("overlaps an existing set"), so
        // every second apply failed precheck on such hosts.
        assert!(!script.contains(" meter "), "{script}");
        for decl in [
            "set icmp_echo_v4 { type ipv4_addr; size 65535; flags dynamic; }",
            "set icmp_echo_v6 { type ipv6_addr; size 65535; flags dynamic; }",
            "set rl_fw_0_v4 { type ipv4_addr; size 65535; flags dynamic; }",
            "set rl_fw_0_v6 { type ipv6_addr; size 65535; flags dynamic; }",
        ] {
            assert_eq!(script.matches(decl).count(), 1, "{decl}\n{script}");
        }
        for name in ["icmp_echo_v4", "icmp_echo_v6", "rl_fw_0_v4", "rl_fw_0_v6"] {
            assert_eq!(
                script.matches(&format!("flush set inet flyx_fw {name}")).count(),
                1,
                "{name}\n{script}"
            );
        }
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
                scan_sshd_config_match_password(cfg, false).match_password_enabled,
                "{cfg}"
            );
        }
        // Match all resets to global; a Match `no` does not trip.
        assert!(!scan_sshd_config_match_password(
            "Match User admin\n  PasswordAuthentication no\nMatch all\n  PasswordAuthentication yes\n",
            false,
        )
        .match_password_enabled);
        // Included from inside a Match: top-level directives in
        // the included file are conditional on that match.
        assert!(scan_sshd_config_match_password("PasswordAuthentication yes\n", true)
            .match_password_enabled);
        // Include patterns carry their match context.
        let scan = scan_sshd_config_match_password(
            "Include /etc/ssh/sshd_config.d/*.conf\nMatch User admin\nInclude extra.conf\n",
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
