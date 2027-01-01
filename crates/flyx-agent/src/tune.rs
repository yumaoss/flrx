use flyx_common::protocol::TuneApplyRequest;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

/// Persisted tune conf. The `99-zz-` name sorts after
/// `99-sysctl.conf` (Debian/Ubuntu symlink to /etc/sysctl.conf)
/// and almost every other `99-*` file in sysctl.d lexicographic
/// load order, so a stock user file no longer overrides the tune
/// at boot. The legacy `99-flyx-tune.conf` name is kept as an
/// identical mirror of the new file so a downgraded old agent
/// (which only reads the legacy name) still sees the tune;
/// migration/mirroring happens on agent startup / apply, see
/// `reapply_persisted_tune_on_startup`.
pub(crate) const SYSCTL_CONF_PATH: &str = "/etc/sysctl.d/99-zz-flyx-tune.conf";
pub(crate) const LEGACY_SYSCTL_CONF_PATH: &str = "/etc/sysctl.d/99-flyx-tune.conf";
const SYSCTL_CONF_NAME: &str = "99-zz-flyx-tune.conf";
const LEGACY_SYSCTL_CONF_NAME: &str = "99-flyx-tune.conf";
const SNAPSHOT_FILE_NAME: &str = "tune-snapshot.conf";
const CONNTRACK_HASHSIZE_PATH: &str = "/sys/module/nf_conntrack/parameters/hashsize";

/// Keys a panel-supplied custom tune may set (typed validation below).
const ALLOWED_TUNE_KEYS: &[&str] = &[
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.core.somaxconn",
    "net.ipv4.tcp_fastopen",
    "net.netfilter.nf_conntrack_max",
    "net.netfilter.nf_conntrack_tcp_be_liberal",
    "net.netfilter.nf_conntrack_tcp_timeout_established",
    "net.netfilter.nf_conntrack_tcp_timeout_time_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_fin_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_close_wait",
    "net.ipv4.tcp_tw_reuse",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_max_syn_backlog",
    "net.core.netdev_max_backlog",
    "net.ipv4.tcp_mtu_probing",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_notsent_lowat",
];

/// Every key FLYX tune may write, including the accept_ra pair the
/// agent adds itself when IPv6 forwarding is enabled. Snapshot,
/// restore, cutover and override scans cover this full set; custom
/// requests stay limited to ALLOWED_TUNE_KEYS.
const MANAGED_TUNE_KEYS: &[&str] = &[
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.ipv6.conf.all.accept_ra",
    "net.ipv6.conf.default.accept_ra",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.core.somaxconn",
    "net.ipv4.tcp_fastopen",
    "net.netfilter.nf_conntrack_max",
    "net.netfilter.nf_conntrack_tcp_be_liberal",
    "net.netfilter.nf_conntrack_tcp_timeout_established",
    "net.netfilter.nf_conntrack_tcp_timeout_time_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_fin_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_close_wait",
    "net.ipv4.tcp_tw_reuse",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_max_syn_backlog",
    "net.core.netdev_max_backlog",
    "net.ipv4.tcp_mtu_probing",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_notsent_lowat",
];

const INSPECT_KEYS: &[&str] = &[
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.ipv6.conf.all.accept_ra",
    "net.ipv6.conf.default.accept_ra",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.core.somaxconn",
    "net.core.netdev_max_backlog",
    "net.ipv4.tcp_max_syn_backlog",
    "net.ipv4.tcp_fastopen",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_mtu_probing",
    "net.ipv4.tcp_notsent_lowat",
    "net.ipv4.tcp_tw_reuse",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.netfilter.nf_conntrack_max",
    "net.netfilter.nf_conntrack_tcp_be_liberal",
    "net.netfilter.nf_conntrack_tcp_timeout_established",
    "net.netfilter.nf_conntrack_tcp_timeout_time_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_fin_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_close_wait",
];

pub(crate) fn is_tune_conf_path(path: &str) -> bool {
    path == SYSCTL_CONF_PATH || path == LEGACY_SYSCTL_CONF_PATH
}

/// Root-daemon validation for persisted tune conf content (written to
/// /etc/sysctl.d and loaded by root at boot). Only FLYX-managed keys
/// with typed values and comment/blank lines are accepted, so a
/// compromised agent cannot persist arbitrary sysctl settings such as
/// kernel.core_pattern through the root daemon.
pub(crate) fn validate_tune_conf_content(content: &str) -> Result<(), String> {
    if content.len() > 64 * 1024 {
        return Err("调优持久化配置过大".to_string());
    }
    if content.bytes().any(|b| b == 0) {
        return Err("调优持久化配置包含 NUL".to_string());
    }
    let mut seen = std::collections::BTreeSet::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(format!("调优持久化配置第 {} 行不是 key=value", idx + 1));
        };
        let key = key.trim();
        let value = value.trim();
        if !MANAGED_TUNE_KEYS.contains(&key) {
            return Err(format!("调优持久化配置含非受管键: {key}"));
        }
        if !seen.insert(key.to_string()) {
            return Err(format!("调优持久化配置含重复键: {key}"));
        }
        validate_persisted_managed_entry(key, value)?;
    }
    Ok(())
}

/// Forwarding switches have more than one owner: Docker sets
/// ip_forward=1 itself, and nft_forward.rs `ensure_ip_forwarding`
/// writes ip_forward=1 (and IPv6 forwarding when a v6 forward
/// exists) at runtime whenever forwards are synced — that side is
/// another surface and is not changed here. Tune therefore never
/// turns forwarding OFF implicitly: the exit profile does not write
/// these keys at all, profile cutover does not restore them, and
/// restore/uninstall skip writing 0 over a live 1 when Docker is
/// present (reported, never silent).
const FORWARDING_KEYS: &[&str] = &[
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.ipv6.conf.all.accept_ra",
    "net.ipv6.conf.default.accept_ra",
];

/// Ceiling knobs built with at_least_u64: a higher host value is
/// preserved, never downgraded.
const CEILING_KEYS: &[&str] = &[
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.core.somaxconn",
    "net.ipv4.tcp_max_syn_backlog",
    "net.core.netdev_max_backlog",
    "net.netfilter.nf_conntrack_max",
    "net.netfilter.nf_conntrack_tcp_timeout_established",
];

fn normalize_tune_profile(profile: &str) -> &'static str {
    if profile.trim() == "exit" {
        "exit"
    } else {
        "relay"
    }
}

fn proc_sys_path(key: &str) -> String {
    format!("/proc/sys/{}", key.replace('.', "/"))
}

/// Paths the root daemon may write on behalf of the agent: only the
/// managed tune keys plus per-interface IPv6 accept_ra (set alongside
/// forwarding by tune/forward logic; interface names may contain dots
/// so these are matched by path, not dotted sysctl key).
pub(crate) fn sysctl_path_allowed_for_daemon(path: &str) -> bool {
    for key in MANAGED_TUNE_KEYS {
        if path == format!("/proc/sys/{}", key.replace('.', "/")) {
            return true;
        }
    }
    if let Some(rest) = path.strip_prefix("/proc/sys/net/ipv6/conf/") {
        if let Some(iface) = rest.strip_suffix("/accept_ra") {
            return !iface.is_empty()
                && iface.len() <= 64
                && iface != "."
                && iface != ".."
                && iface
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        }
    }
    false
}

fn read_proc_sys(key: &str) -> Option<String> {
    let v = fs::read_to_string(proc_sys_path(key)).ok()?;
    let trimmed = v.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Writability precheck: opening a sysctl O_WRONLY without writing
/// already reflects the net-namespace permission check
/// (net_ctl_permissions grants write mode only with CAP_NET_ADMIN
/// in the owning user namespace) and read-only /proc mounts in
/// containers (EROFS), so a successful open means the write below
/// is expected to land; a failed open is reported as a skip with
/// the reason instead of a half-applied tune.
fn key_writable(key: &str) -> Result<(), String> {
    let path = proc_sys_path(key);
    if !Path::new(&path).exists() {
        return Err("内核无此键".to_string());
    }
    crate::root_daemon::probe_proc_sys_writable(&path)
}

fn write_sysctl_key(key: &str, value: &str) -> std::io::Result<()> {
    crate::root_daemon::write_proc_sys(
        Path::new(&proc_sys_path(key)),
        format!("{value}\n").as_bytes(),
    )
}

fn docker_present() -> bool {
    Path::new("/var/run/docker.sock").exists()
        || Path::new("/run/docker.sock").exists()
        || Path::new("/sys/class/net/docker0").exists()
}

/// Runtime vs persisted comparison: whitespace-insensitive, and
/// numeric tokens compare by value (kernel may echo a triple with
/// different spacing than the conf wrote).
fn values_equal(a: &str, b: &str) -> bool {
    let ta: Vec<&str> = a.split_whitespace().collect();
    let tb: Vec<&str> = b.split_whitespace().collect();
    if ta.len() != tb.len() {
        return false;
    }
    ta.iter().zip(tb.iter()).all(|(x, y)| {
        x == y
            || matches!(
                (x.parse::<u64>(), y.parse::<u64>()),
                (Ok(nx), Ok(ny)) if nx == ny
            )
    })
}

/// Numeric equality for switch values: a persisted `00`/`01`
/// is zero/one, not a distinct non-zero string. Forwarding
/// guards must judge by value, or a hand-edited `forwarding =
/// 00` would slip past the "never write 0 over a live 1" rule.
fn numeric_value_eq(value: &str, n: u64) -> bool {
    value.trim().parse::<u64>().is_ok_and(|v| v == n)
}

fn is_zero_value(value: &str) -> bool {
    numeric_value_eq(value, 0)
}

fn is_nonzero_value(value: &str) -> bool {
    value.trim().parse::<u64>().is_ok_and(|v| v != 0)
}

/// Parse a sysctl conf file into key -> value (last assignment
/// wins, matching sysctl --system). Handles `#`/`;` comments, the
/// systemd-sysctl `-` ignore-error prefix and `/`-separated keys.
fn parse_sysctl_conf(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_start_matches('-').trim().replace('/', ".");
        let value = value.trim();
        if !key.is_empty() && !value.is_empty() {
            map.insert(key, value.to_string());
        }
    }
    map
}

/// Which persisted tune file(s) hold managed keys right now.
/// Both files normally hold the *same* content: the new
/// `99-zz-` name is authoritative for current agents, and the
/// legacy `99-flyx-tune.conf` is kept as an identical mirror so
/// downgrading to an old agent (which only reads the legacy
/// name) still sees the tune. Identical content applying twice
/// at boot is harmless. When the two diverge (manual edit, a
/// mirror write that failed, an old agent rewriting only the
/// legacy file), the effective conf is the union of managed
/// keys. Conflicts are decided by mtime: the legacy file wins
/// only when it is clearly newer than the new file (see
/// `LEGACY_WINS_MTIME_TOLERANCE_SECS`) — the downgrade shape,
/// where an old agent's apply (or a manual edit) rewrote only
/// the legacy name after the mirror was synced, and silently
/// letting `99-zz-` win on upgrade would drop that tune.
/// Close/equal mtimes (a mirror sync writes both files back
/// to back) and a newer new file keep the new file winning,
/// which is also what boot loading produces (legacy loads
/// first, `99-zz-` overrides shared keys, legacy-only keys
/// still land) until the startup reapply enforces the winner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TuneConfSource {
    /// New `99-zz-flyx-tune.conf` holds managed keys (the legacy
    /// file is its mirror, empty/absent, or divergent).
    New,
    /// Only the legacy `99-flyx-tune.conf` holds managed keys
    /// (migration to the new name still pending).
    Legacy,
    /// Neither file holds a managed key. Comment-only or
    /// unknown-key-only files do not count: they must not shadow
    /// a real tune in the other file.
    None,
}

/// Read state of one persisted conf file. `Unreadable` is kept
/// distinct from `Absent`: treating a present-but-unreadable
/// conf as "no tune" would let apply capture already-tuned
/// runtime values as the pre-tune snapshot and let a fallback
/// write be shadowed by the unreadable file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfFileState {
    Absent,
    Present(String),
    Unreadable(String),
}

impl ConfFileState {
    fn text(&self) -> Option<&str> {
        match self {
            ConfFileState::Present(t) => Some(t),
            _ => None,
        }
    }
    fn has_managed(&self) -> bool {
        self.text().is_some_and(conf_has_managed_key)
    }
    fn is_absent(&self) -> bool {
        matches!(self, ConfFileState::Absent)
    }
    /// Present with any content at all (comments/unknown keys
    /// included), or present but unreadable.
    fn has_residue(&self) -> bool {
        match self {
            ConfFileState::Absent => false,
            ConfFileState::Present(t) => !t.trim().is_empty(),
            ConfFileState::Unreadable(_) => true,
        }
    }
}

fn read_conf_file(path: &Path) -> ConfFileState {
    match fs::read_to_string(path) {
        Ok(text) => ConfFileState::Present(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfFileState::Absent,
        Err(e) => ConfFileState::Unreadable(e.to_string()),
    }
}

/// Managed keys parsed from a conf text.
fn managed_conf_entries(text: &str) -> BTreeMap<String, String> {
    parse_sysctl_conf(text)
        .into_iter()
        .filter(|(k, _)| MANAGED_TUNE_KEYS.contains(&k.as_str()))
        .collect()
}

/// "Non-empty" for a tune conf means it parses to at least one
/// managed key. The install scripts use the same definition
/// (grep for managed keys), so a comment/unknown-key file never
/// shadows the real tune in the other file on either side.
fn conf_has_managed_key(text: &str) -> bool {
    parse_sysctl_conf(text)
        .keys()
        .any(|k| MANAGED_TUNE_KEYS.contains(&k.as_str()))
}

/// Effective conf selection by managed-key presence: a new file
/// holding managed keys wins, otherwise fall back to legacy.
fn effective_conf_source(new_has_managed: bool, legacy_has_managed: bool) -> TuneConfSource {
    if new_has_managed {
        TuneConfSource::New
    } else if legacy_has_managed {
        TuneConfSource::Legacy
    } else {
        TuneConfSource::None
    }
}

/// The `# Generated by flyx-agent ...` header line of a conf,
/// wherever it sits (first one wins). The install scripts'
/// awk merge uses the same rule.
fn header_from_conf_text(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| l.starts_with("# Generated by flyx-agent"))
        .map(str::to_string)
}

fn profile_from_header(header: Option<&str>) -> String {
    match header {
        Some(h) if h.contains("profile=exit") => "exit".to_string(),
        Some(h) if h.contains("profile=relay") => "relay".to_string(),
        _ => String::new(),
    }
}

/// How much newer (whole seconds, matching the install
/// scripts' `stat -c %Y`) the legacy file must be before it
/// wins managed-key conflicts over the new file. A mirror
/// sync writes the new file then the legacy file back to
/// back, so their mtimes land within this window and the new
/// file stays authoritative; a downgrade-era apply/manual
/// edit of the legacy file happens well after the sync.
const LEGACY_WINS_MTIME_TOLERANCE_SECS: i64 = 2;

/// Both persisted files analysed together: union conf, source,
/// mirror/divergence state and the key sets status/apply must
/// report instead of silently dropping.
#[derive(Debug, Clone)]
struct TuneConfFiles {
    new_state: ConfFileState,
    legacy_state: ConfFileState,
    profile: String,
    /// Header line selected from a file holding managed keys
    /// (conflict winner first, then the other managed file);
    /// a header in a comment/unknown-only file never revives.
    header: Option<String>,
    /// Union of both files' parsed keys, conflict winner
    /// winning shared keys (unknown keys included so
    /// restore/status can report them; managed-only views
    /// filter as needed).
    conf: BTreeMap<String, String>,
    source: TuneConfSource,
    /// Both files hold the same managed keys with equal values
    /// (numeric/whitespace-insensitive): the downgrade mirror
    /// is in sync, not a pending migration. Header, key order
    /// or comment differences alone are not divergence.
    mirror_consistent: bool,
    /// The legacy file wins managed-key conflicts (both files
    /// managed and legacy mtime clearly newer; see
    /// `LEGACY_WINS_MTIME_TOLERANCE_SECS`).
    legacy_wins_conflict: bool,
    /// Managed keys only in the legacy file (divergent state).
    legacy_only_keys: Vec<String>,
    /// Managed keys only in the new file (divergent state).
    new_only_keys: Vec<String>,
    /// Managed keys in both files with different values.
    differing_keys: Vec<String>,
    /// Non-managed keys present in either file; migration/apply
    /// drop them (logged/reported), restore clears them.
    unknown_keys: Vec<String>,
    /// Skipped-key marker union from files holding managed keys.
    skipped_keys: Vec<String>,
}

impl TuneConfFiles {
    fn has_managed(&self) -> bool {
        self.source != TuneConfSource::None
    }
    fn divergent(&self) -> bool {
        self.new_state.has_managed()
            && self.legacy_state.has_managed()
            && !self.mirror_consistent
    }
    /// (path, error) for each present-but-unreadable file.
    fn unreadable(&self) -> Vec<(&'static str, &str)> {
        let mut out = Vec::new();
        if let ConfFileState::Unreadable(e) = &self.new_state {
            out.push((SYSCTL_CONF_PATH, e.as_str()));
        }
        if let ConfFileState::Unreadable(e) = &self.legacy_state {
            out.push((LEGACY_SYSCTL_CONF_PATH, e.as_str()));
        }
        out
    }
}

fn analyze_tune_conf(new_state: ConfFileState, legacy_state: ConfFileState) -> TuneConfFiles {
    analyze_tune_conf_with_mtimes(new_state, legacy_state, None, None)
}

/// `new_mtime_secs` / `legacy_mtime_secs` are whole-second
/// mtimes (the install scripts compare `stat -c %Y` the same
/// way); unknown mtimes keep the new file winning.
fn analyze_tune_conf_with_mtimes(
    new_state: ConfFileState,
    legacy_state: ConfFileState,
    new_mtime_secs: Option<i64>,
    legacy_mtime_secs: Option<i64>,
) -> TuneConfFiles {
    let new_managed = new_state
        .text()
        .map(managed_conf_entries)
        .unwrap_or_default();
    let legacy_managed = legacy_state
        .text()
        .map(managed_conf_entries)
        .unwrap_or_default();
    let source = effective_conf_source(!new_managed.is_empty(), !legacy_managed.is_empty());
    let legacy_wins_conflict = !new_managed.is_empty()
        && !legacy_managed.is_empty()
        && matches!(
            (new_mtime_secs, legacy_mtime_secs),
            (Some(new_m), Some(legacy_m))
                if legacy_m > new_m + LEGACY_WINS_MTIME_TOLERANCE_SECS
        );
    // Mirror consistency is judged on managed key/value sets,
    // not bytes: header, ordering, spacing or a `00` vs `0`
    // spelling difference is not divergence.
    let mirror_consistent = !new_managed.is_empty()
        && new_managed.len() == legacy_managed.len()
        && new_managed.iter().all(|(k, v)| {
            legacy_managed
                .get(k)
                .is_some_and(|lv| values_equal(lv, v))
        });
    let legacy_only_keys: Vec<String> = legacy_managed
        .keys()
        .filter(|k| !new_managed.contains_key(*k))
        .cloned()
        .collect();
    let new_only_keys: Vec<String> = new_managed
        .keys()
        .filter(|k| !legacy_managed.contains_key(*k))
        .cloned()
        .collect();
    let differing_keys: Vec<String> = legacy_managed
        .iter()
        .filter(|(k, v)| {
            new_managed
                .get(*k)
                .is_some_and(|nv| !values_equal(nv, v))
        })
        .map(|(k, _)| k.clone())
        .collect();
    // Union, loser first so the conflict winner's values land.
    let (first_state, second_state) = if legacy_wins_conflict {
        (&new_state, &legacy_state)
    } else {
        (&legacy_state, &new_state)
    };
    let mut conf = BTreeMap::new();
    if let Some(text) = first_state.text() {
        conf.extend(parse_sysctl_conf(text));
    }
    if let Some(text) = second_state.text() {
        conf.extend(parse_sysctl_conf(text));
    }
    let unknown_keys: Vec<String> = conf
        .keys()
        .filter(|k| !MANAGED_TUNE_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    // Header/profile and skipped markers only count from a
    // file holding managed keys: a comment/unknown-only file
    // must not revive a stale profile or skipped set over the
    // real tune in the other file (install-script awk merge
    // uses the same rule). Header preference follows the
    // conflict winner, then the other managed file — so a
    // valid new file without a header keeps the legacy
    // file's header (and profile) instead of dropping it.
    let header_candidates: [(&ConfFileState, bool); 2] = if legacy_wins_conflict {
        [
            (&legacy_state, !legacy_managed.is_empty()),
            (&new_state, !new_managed.is_empty()),
        ]
    } else {
        [
            (&new_state, !new_managed.is_empty()),
            (&legacy_state, !legacy_managed.is_empty()),
        ]
    };
    let header = header_candidates
        .iter()
        .filter(|(_, has_managed)| *has_managed)
        .find_map(|(state, _)| state.text().and_then(header_from_conf_text));
    let profile = profile_from_header(header.as_deref());
    let mut skipped_keys: Vec<String> = Vec::new();
    for state in [&legacy_state, &new_state] {
        if state.has_managed() {
            for key in parse_skipped_marker(state.text().unwrap_or_default()) {
                if !skipped_keys.contains(&key) {
                    skipped_keys.push(key);
                }
            }
        }
    }
    TuneConfFiles {
        new_state,
        legacy_state,
        profile,
        header,
        conf,
        source,
        mirror_consistent,
        legacy_wins_conflict,
        legacy_only_keys,
        new_only_keys,
        differing_keys,
        unknown_keys,
        skipped_keys,
    }
}

/// Human-readable divergence summary shared by status and
/// apply: which keys only one file holds (kept by union),
/// which keys conflict, and which file wins them and why.
/// Never a silent drop.
fn divergent_description(files: &TuneConfFiles) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !files.legacy_only_keys.is_empty() {
        parts.push(format!(
            "旧文件独有键（{}）按并集保留",
            files.legacy_only_keys.join(", ")
        ));
    }
    if !files.new_only_keys.is_empty() {
        parts.push(format!(
            "新文件独有键（{}）按并集保留",
            files.new_only_keys.join(", ")
        ));
    }
    if !files.differing_keys.is_empty() {
        parts.push(format!(
            "两文件不同值冲突键（{}）{}",
            files.differing_keys.join(", "),
            if files.legacy_wins_conflict {
                "以旧文件为准（旧文件修改时间明显较新，疑似降级期间旧版 agent 应用或手动修改旧文件）"
            } else {
                "以新文件为准（两文件修改时间接近或新文件较新）"
            }
        ));
    }
    if parts.is_empty() {
        parts.push("两文件受管键不一致".to_string());
    }
    parts.join("；")
}

/// Signed whole-second epoch time, matching the install
/// scripts' `stat -c %Y` (which prints negative seconds for
/// pre-1970 mtimes). The fractional part floors toward
/// negative infinity, like the `tv_sec` stat reports: half a
/// second before the epoch is -1, not 0.
fn system_time_epoch_secs(time: std::time::SystemTime) -> Option<i64> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => {
            let d = e.duration();
            let secs = i64::try_from(d.as_secs()).ok()?;
            let magnitude = if d.subsec_nanos() == 0 {
                secs
            } else {
                secs.checked_add(1)?
            };
            magnitude.checked_neg()
        }
    }
}

/// Whole-second mtime of a conf path, `None` when absent or
/// unstatable. Follows symlinks (the target's mtime is what a
/// writer would have touched); writers refuse symlinks anyway.
fn conf_mtime_secs(path: &Path) -> Option<i64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    system_time_epoch_secs(modified)
}

fn read_tune_conf_files_at(new_path: &Path, legacy_path: &Path) -> TuneConfFiles {
    analyze_tune_conf_with_mtimes(
        read_conf_file(new_path),
        read_conf_file(legacy_path),
        conf_mtime_secs(new_path),
        conf_mtime_secs(legacy_path),
    )
}

fn read_tune_conf_files() -> TuneConfFiles {
    read_tune_conf_files_at(
        Path::new(SYSCTL_CONF_PATH),
        Path::new(LEGACY_SYSCTL_CONF_PATH),
    )
}

/// Sanitized conf content for migration/mirroring: header and
/// skipped marker preserved (only from files holding managed
/// keys, conflict winner's header first), managed keys only
/// (union, conflict winner winning), unknown keys dropped.
/// `None` when no managed key exists in either file.
fn sanitized_tune_conf_content(files: &TuneConfFiles) -> Option<String> {
    if !files.has_managed() {
        return None;
    }
    let header = files.header.clone().unwrap_or_else(|| {
        if files.profile.is_empty() {
            "# Generated by flyx-agent".to_string()
        } else {
            format!("# Generated by flyx-agent (profile={})", files.profile)
        }
    });
    let mut out = format!("{header}\n");
    if !files.skipped_keys.is_empty() {
        out.push_str(&format!("# flyx-skipped: {}\n", files.skipped_keys.join(",")));
    }
    for (k, v) in files
        .conf
        .iter()
        .filter(|(k, _)| MANAGED_TUNE_KEYS.contains(&k.as_str()))
    {
        out.push_str(&format!("{k} = {v}\n"));
    }
    Some(out)
}

/// True when two paths resolve to the same physical file
/// (hardlink, or one symlinked to the other). Writing one name
/// then writes both; clearing the "legacy residue" would erase
/// the just-written new conf.
fn same_physical_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

fn path_is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Existing path that is not a regular file (directory, fifo,
/// device...). Symlinks are reported separately by
/// `path_is_symlink`; a symlink to a regular file is not
/// "non-regular" here but is still refused by writers.
fn path_is_non_regular(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && !m.is_file())
        .unwrap_or(false)
}

#[cfg(unix)]
fn path_nlink(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| m.nlink())
}

#[cfg(not(unix))]
fn path_nlink(_path: &Path) -> Option<u64> {
    None
}

/// Why a persist write failed, as operator advice. The classic
/// case is a panel self-upgrade where the installed unit still
/// only allows the legacy file under ReadWritePaths; a missing
/// file (deleted after install, so the `-`-prefixed unit entry
/// never bind-mounted it) and a symlinked/hardlinked path need
/// different handling, so the wording branches on the cause.
fn persist_failure_advice(path: &Path, err: &std::io::Error) -> String {
    use std::io::ErrorKind;
    if err.kind() == ErrorKind::InvalidInput {
        format!(
            "{} 为符号链接/非普通文件/多硬链接路径，请手动移除该路径后重跑安装脚本",
            path.display()
        )
    } else if err.kind() == ErrorKind::NotFound {
        format!(
            "{} 或其目录缺失，请重跑安装脚本预创建调优持久化文件",
            path.display()
        )
    } else if err.kind() == ErrorKind::PermissionDenied || err.raw_os_error() == Some(30) {
        // EROFS (30): parent read-only under ProtectSystem=strict
        // because the unit does not list this file yet.
        "unit 可能尚未放行该文件或文件属主/权限损坏，请重跑安装脚本更新 unit 并修复属主".to_string()
    } else {
        "请重跑安装脚本修复调优持久化文件后重试".to_string()
    }
}

/// Truncate a persisted conf file in place if it exists. A
/// missing file is not created: on a unit that only allows the
/// legacy file, creating the new one would fail anyway, and an
/// absent mirror stays absent until install recreates it. An
/// already-empty regular file counts as cleared without a
/// write attempt, so restore still succeeds when the file is
/// empty but no longer writable.
fn truncate_conf_if_exists(path: &Path, allow_shared_inode: bool) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_file() && meta.len() == 0 {
                return Ok(true);
            }
            write_tune_conf_in_place_inner(path, b"", allow_shared_inode)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Persist an applied tune: write the new conf name, then sync
/// the legacy file to identical content as the downgrade
/// mirror (a mirror failure is a note, not a rollback — the
/// new file is authoritative, but a downgraded old agent would
/// read the stale legacy copy). When the new file cannot be
/// written — the classic case is a panel self-upgrade where
/// the installed unit still only allows the legacy file under
/// ReadWritePaths and the sysctl.d parent is read-only — fall
/// back to the legacy file and say plainly that migration is
/// pending (re-run the install script to update the unit);
/// the startup reapply covers boot ordering in the meantime.
/// Returns notes for the apply response.
fn persist_tune_conf_to(
    new_path: &Path,
    legacy_path: &Path,
    content: &[u8],
) -> Result<Vec<String>, String> {
    // Shared-inode allowance is only for the exact new/legacy
    // pair; a third hard link must not be clobbered.
    let same_inode = same_physical_file(new_path, legacy_path)
        && path_nlink(new_path) == Some(2);
    match write_tune_conf_in_place_inner(new_path, content, same_inode) {
        Ok(()) => {
            if same_inode {
                return Ok(vec![format!(
                    "新旧调优持久化文件 {} 与 {} 为同一文件（硬链接），写入已同时生效于两个名字；建议移除该硬链接并重跑安装脚本恢复双文件镜像",
                    new_path.display(),
                    legacy_path.display()
                )]);
            }
            let legacy_before = read_conf_file(legacy_path);
            match write_tune_conf_in_place(legacy_path, content) {
                Ok(()) => {
                    let mut notes = Vec::new();
                    if legacy_before.is_absent() {
                        notes.push(format!(
                            "已创建旧文件 {} 作为与新文件内容一致的镜像（降级旧版 agent 仍可读到调优）",
                            legacy_path.display()
                        ));
                    } else if legacy_before.has_managed()
                        && legacy_before.text().map(str::as_bytes) != Some(content)
                    {
                        notes.push(format!(
                            "旧文件 {} 已同步为与新文件 {} 内容一致的镜像（降级旧版 agent 仍可读到调优）",
                            legacy_path.display(),
                            new_path.display()
                        ));
                    }
                    Ok(notes)
                }
                Err(mirror_err) => Ok(vec![format!(
                    "已写入新持久化文件 {}，但同步旧文件 {} 镜像失败（{mirror_err}；{}）；有效配置以新文件为准，降级旧版 agent 可能读到旧配置，agent 下次启动或下次应用调优时会再尝试同步",
                    new_path.display(),
                    legacy_path.display(),
                    persist_failure_advice(legacy_path, &mirror_err)
                )]),
            }
        }
        Err(new_err) => {
            if same_inode {
                return Err(format!(
                    "写入 {} 失败（{new_err}；{}），且新旧文件为同一文件、回退写入 {} 无效；请重跑安装脚本修复后重试",
                    new_path.display(),
                    persist_failure_advice(new_path, &new_err),
                    legacy_path.display()
                ));
            }
            // A new file holding managed keys that we could not
            // overwrite would shadow the legacy fallback
            // (effective-conf precedence). Clear it first; if
            // that is impossible too, fail the apply instead of
            // persisting into a file nothing will read. A
            // comment/unknown-key-only new file does not shadow
            // (managed-key precedence), so clearing it is
            // best-effort only.
            let new_state = read_conf_file(new_path);
            let mut cleared_stale_new = false;
            let mut residue_note = String::new();
            if new_state.has_residue() {
                match write_tune_conf_in_place(new_path, b"") {
                    Ok(()) => cleared_stale_new = true,
                    Err(clear_err) => {
                        if new_state.has_managed()
                            || matches!(new_state, ConfFileState::Unreadable(_))
                        {
                            return Err(format!(
                                "写入 {} 失败（{new_err}），且无法清空其中旧配置（{clear_err}）；为避免旧配置遮蔽回退写入，未回退写入 {}。{}",
                                new_path.display(),
                                legacy_path.display(),
                                persist_failure_advice(new_path, &new_err)
                            ));
                        }
                        let unknown: Vec<String> = new_state
                            .text()
                            .map(|t| {
                                parse_sysctl_conf(t)
                                    .keys()
                                    .filter(|k| !MANAGED_TUNE_KEYS.contains(&k.as_str()))
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !unknown.is_empty() {
                            residue_note = format!(
                                "；新文件中非受管键（{}）未能清空，开机时仍会被加载，请手动清理该文件",
                                unknown.join(", ")
                            );
                        }
                    }
                }
            }
            match write_tune_conf_in_place(legacy_path, content) {
                Ok(()) => Ok(vec![format!(
                    "新持久化文件 {} 写入失败（{new_err}），已回退写入旧文件 {}；迁移待完成：{}，之后重启 agent 或重新应用调优完成迁移并同步镜像；在此之前 agent 每次启动会自动重应用调优值兜底{residue_note}",
                    new_path.display(),
                    legacy_path.display(),
                    persist_failure_advice(new_path, &new_err)
                )]),
                Err(legacy_err) => Err(format!(
                    "写入 {} 失败（{new_err}），回退写入 {} 亦失败：{legacy_err}。{}；{}。请重跑安装脚本预创建并放行两个调优持久化文件后重试{}",
                    new_path.display(),
                    legacy_path.display(),
                    persist_failure_advice(new_path, &new_err),
                    persist_failure_advice(legacy_path, &legacy_err),
                    if cleared_stale_new {
                        "（新文件中的旧配置已清空以避免遮蔽回退写入）"
                    } else {
                        ""
                    }
                )),
            }
        }
    }
}

/// Clear both persisted tune files (restore). Missing or
/// already-empty files are success; new/legacy sharing one
/// inode are cleared once. Every other existing file is
/// attempted and failures are aggregated so one stuck file
/// does not hide the other.
fn clear_tune_conf_files_at(new_path: &Path, legacy_path: &Path) -> Result<(), String> {
    if same_physical_file(new_path, legacy_path) && path_nlink(new_path) == Some(2) {
        return truncate_conf_if_exists(new_path, true)
            .map(|_| ())
            .map_err(|e| {
                format!(
                    "清空 {} 失败: {e}（{}）",
                    new_path.display(),
                    persist_failure_advice(new_path, &e)
                )
            });
    }
    let mut failures = Vec::new();
    for path in [new_path, legacy_path] {
        if let Err(e) = truncate_conf_if_exists(path, false) {
            failures.push(format!(
                "清空 {} 失败: {e}（{}）",
                path.display(),
                persist_failure_advice(path, &e)
            ));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("；"))
    }
}

fn clear_tune_conf_files() -> Result<(), String> {
    clear_tune_conf_files_at(
        Path::new(SYSCTL_CONF_PATH),
        Path::new(LEGACY_SYSCTL_CONF_PATH),
    )
}

/// Skipped keys from the last partial apply, persisted as a conf
/// header comment so a later status read still reports
/// applied=false/partial with the skipped set instead of
/// forgetting them once the apply response is gone.
fn parse_skipped_marker(text: &str) -> Vec<String> {
    // Union of every marker line, matching the install
    // scripts' awk merge.
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("# flyx-skipped:") {
            for key in rest.split(',').map(str::trim).filter(|k| !k.is_empty()) {
                if !out.iter().any(|k| k == key) {
                    out.push(key.to_string());
                }
            }
        }
    }
    out
}

/// Restore key set: union of the current conf keys and the full
/// snapshot key set. Keys tuned by an earlier profile, cut over,
/// skipped on a later apply, or manually removed from the conf
/// still have tuned runtime values; restoring only the current
/// conf would strand them.
fn restore_key_set(
    conf: &BTreeMap<String, String>,
    snapshot: Option<&TuneSnapshot>,
) -> Vec<String> {
    let mut keys: std::collections::BTreeSet<String> = conf.keys().cloned().collect();
    if let Some(snap) = snapshot {
        keys.extend(snap.values.keys().cloned());
    }
    keys.into_iter().collect()
}

/// Kernel-default values used only when no pre-tune snapshot exists
/// (legacy installs tuned before snapshots, or a lost snapshot).
/// These are the documented upstream defaults; a distro kernel may
/// differ, and every caller reports them as 推定 (estimated), never
/// as the machine's original values. Keep in sync with the table
/// in scripts/uninstall-agent.sh. `nf_conntrack_max` has no fixed
/// default: the kernel derives it as hashsize*4 at module load, so
/// it is only estimated when hashsize is readable.
fn kernel_default_value(key: &str, conntrack_hashsize: Option<u64>) -> Option<String> {
    let v = match key {
        "net.core.default_qdisc" => "fq_codel",
        "net.ipv4.tcp_congestion_control" => "cubic",
        "net.ipv4.ip_forward" | "net.ipv6.conf.all.forwarding" => "0",
        "net.ipv6.conf.all.accept_ra" | "net.ipv6.conf.default.accept_ra" => "1",
        "net.core.rmem_max" | "net.core.wmem_max" => "212992",
        "net.ipv4.tcp_rmem" => "4096 131072 6291456",
        "net.ipv4.tcp_wmem" => "4096 16384 4194304",
        "net.core.somaxconn" => "4096",
        "net.core.netdev_max_backlog" => "1000",
        "net.ipv4.tcp_max_syn_backlog" => "512",
        "net.ipv4.tcp_fastopen" => "1",
        "net.ipv4.tcp_slow_start_after_idle" => "1",
        "net.ipv4.tcp_mtu_probing" => "0",
        "net.ipv4.tcp_notsent_lowat" => "4294967295",
        "net.ipv4.tcp_tw_reuse" => "2",
        "net.ipv4.tcp_fin_timeout" => "60",
        "net.ipv4.tcp_keepalive_time" => "7200",
        "net.ipv4.tcp_keepalive_intvl" => "75",
        "net.ipv4.tcp_keepalive_probes" => "9",
        "net.netfilter.nf_conntrack_max" => {
            return conntrack_hashsize.map(|h| (h.saturating_mul(4)).to_string());
        }
        "net.netfilter.nf_conntrack_tcp_be_liberal" => "0",
        "net.netfilter.nf_conntrack_tcp_timeout_established" => "432000",
        "net.netfilter.nf_conntrack_tcp_timeout_time_wait" => "120",
        "net.netfilter.nf_conntrack_tcp_timeout_fin_wait" => "120",
        "net.netfilter.nf_conntrack_tcp_timeout_close_wait" => "60",
        _ => return None,
    };
    Some(v.to_string())
}

fn read_conntrack_hashsize() -> Option<u64> {
    fs::read_to_string(CONNTRACK_HASHSIZE_PATH)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
}

// ---------------------------------------------------------------------
// Pre-tune snapshot
// ---------------------------------------------------------------------

/// Original values of every managed key, captured before the first
/// apply and persisted in the agent data directory so restore can
/// write back what the machine actually had — including values the
/// user set in their own sysctl.d files, which tune overwrites at
/// runtime. Plain `key=value` lines so uninstall-agent.sh can
/// replay it without a JSON parser.
#[derive(Debug, Default, PartialEq)]
struct TuneSnapshot {
    values: BTreeMap<String, String>,
    /// Managed keys the kernel did not expose at capture time.
    absent: Vec<String>,
    /// A tune conf already existed when snapshots were introduced:
    /// current runtime values are already tuned, so capturing them
    /// as "original" would make restore a fake. The marker records
    /// that no original exists; restore falls back to kernel
    /// defaults and says so.
    legacy_no_original: bool,
}

fn serialize_snapshot(snap: &TuneSnapshot) -> String {
    let mut out = String::from("# flyx tune snapshot v1\n");
    if snap.legacy_no_original {
        out.push_str("# legacy_no_original=1\n");
    }
    if !snap.absent.is_empty() {
        out.push_str(&format!("# absent: {}\n", snap.absent.join(" ")));
    }
    for (k, v) in &snap.values {
        out.push_str(&format!("{k}={v}\n"));
    }
    out
}

fn parse_snapshot(text: &str) -> Result<TuneSnapshot, String> {
    let mut snap = TuneSnapshot::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            let comment = comment.trim();
            if comment == "legacy_no_original=1" {
                snap.legacy_no_original = true;
            } else if let Some(rest) = comment.strip_prefix("absent:") {
                snap.absent = rest.split_whitespace().map(str::to_string).collect();
            }
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(format!("快照行无法解析: {trimmed:?}"));
        };
        let key = key.trim();
        if !MANAGED_TUNE_KEYS.contains(&key) {
            return Err(format!("快照含未知键: {key}"));
        }
        snap.values.insert(key.to_string(), value.trim().to_string());
    }
    Ok(snap)
}

/// Agent data directory, mirroring config.rs resolution as far as
/// tune can see it: FLYX_DATA_DIR, then `data_dir` in the canonical
/// config file, then the default. A `--data-dir` CLI flag is not
/// visible here; the canonical unit passes only --config, and the
/// install scripts write data_dir into that file.
fn agent_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("FLYX_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir.trim());
        }
    }
    if let Ok(text) = fs::read_to_string("/etc/flyx-agent/config.json") {
        if let Ok(cfg) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(dir) = cfg.get("data_dir").and_then(|v| v.as_str()) {
                if !dir.trim().is_empty() {
                    return PathBuf::from(dir.trim());
                }
            }
        }
    }
    PathBuf::from("/var/lib/flyx-agent")
}

fn snapshot_path() -> PathBuf {
    agent_data_dir().join(SNAPSHOT_FILE_NAME)
}

enum SnapshotState {
    Missing,
    Present(TuneSnapshot),
    Corrupt(String),
}

fn load_snapshot() -> SnapshotState {
    match fs::read_to_string(snapshot_path()) {
        Ok(text) => match parse_snapshot(&text) {
            Ok(snap) => SnapshotState::Present(snap),
            Err(e) => SnapshotState::Corrupt(e),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SnapshotState::Missing,
        Err(e) => SnapshotState::Corrupt(format!("读取快照失败: {e}")),
    }
}

fn write_snapshot(snap: &TuneSnapshot) -> Result<(), String> {
    let dir = agent_data_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录 {} 失败: {e}", dir.display()))?;
    let path = dir.join(SNAPSHOT_FILE_NAME);
    // The data dir is fully writable under the unit (unlike the
    // sysctl.d parent), so tmp+rename atomicity is available here.
    let tmp = dir.join(format!(".{SNAPSHOT_FILE_NAME}.tmp"));
    fs::write(&tmp, serialize_snapshot(snap))
        .map_err(|e| format!("写入调优快照失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("保存调优快照失败: {e}"))
}

fn capture_snapshot() -> TuneSnapshot {
    let mut snap = TuneSnapshot::default();
    for key in MANAGED_TUNE_KEYS {
        match read_proc_sys(key) {
            Some(v) => {
                snap.values.insert((*key).to_string(), v);
            }
            None => snap.absent.push((*key).to_string()),
        }
    }
    snap
}

// ---------------------------------------------------------------------
// Override scan: user sysctl files tune interacts with
// ---------------------------------------------------------------------

/// How a user sysctl file interacts with the FLYX tune conf at
/// boot. Load order facts this encodes: systemd-sysctl reads
/// only the sysctl.d directories in lexicographic basename order
/// (same basename in a higher-precedence directory masks lower
/// ones) and never reads /etc/sysctl.conf directly — Debian/
/// Ubuntu reach it through the sysctl.d/99-sysctl.conf symlink,
/// which sorts before 99-zz-flyx-tune.conf. procps
/// `sysctl --system` follows the same sysctl.d order but reads
/// /etc/sysctl.conf last, so it always has the final word there.
/// The agent's startup reapply (see
/// `reapply_persisted_tune_on_startup`) covers the cases where a
/// user file still lands after the tune conf, so none of these
/// need manual cleanup anymore. Classification is against the
/// *effective* tune file: while only the legacy
/// 99-flyx-tune.conf holds the tune (migration pending, e.g.
/// the unit does not allow the new name yet), files sorting
/// after the legacy name — 99-sysctl.conf included — can still
/// override it at boot until the startup reapply runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverrideKind {
    /// Basename sorts before the effective tune conf: FLYX wins
    /// at boot, normal sysctl layering.
    BeforeFlyx,
    /// Basename sorts after the effective tune conf: may
    /// override the tune during boot, until the agent starts
    /// and reapplies.
    AfterFlyx,
    /// /etc/sysctl.conf itself: procps reads it last under
    /// `sysctl --system`; systemd-sysctl reaches it only via a
    /// sysctl.d symlink such as 99-sysctl.conf.
    SysctlConf,
}

impl OverrideKind {
    /// Strongest classification wins when the same inode is
    /// reachable under several names (e.g. /etc/sysctl.conf and
    /// its 99-sysctl.conf symlink): the procps last-read path is
    /// the one that can override the tune.
    fn rank(self) -> u8 {
        match self {
            OverrideKind::BeforeFlyx => 0,
            OverrideKind::AfterFlyx => 1,
            OverrideKind::SysctlConf => 2,
        }
    }
}

/// Basename of the effective tune conf for override
/// classification/wording: the legacy name while only it holds
/// managed keys, otherwise the new name.
fn effective_conf_name(source: TuneConfSource) -> &'static str {
    match source {
        TuneConfSource::Legacy => LEGACY_SYSCTL_CONF_NAME,
        _ => SYSCTL_CONF_NAME,
    }
}

/// Classification of a sysctl.d basename against the effective
/// tune conf name. `99-sysctl.conf` sorts before
/// `99-zz-flyx-tune.conf` but after legacy `99-flyx-tune.conf`.
fn override_kind_for_basename(name: &str, effective_name: &str) -> OverrideKind {
    if name > effective_name {
        OverrideKind::AfterFlyx
    } else {
        OverrideKind::BeforeFlyx
    }
}

struct OverrideCandidate {
    path: String,
    kind: OverrideKind,
    /// (dev, ino) of the file behind the path (symlinks
    /// followed), for de-duplicating the same physical file
    /// reached under several names.
    identity: Option<(u64, u64)>,
    text: String,
}

struct OverrideFile {
    /// Display path; merged duplicates name every alias, e.g.
    /// "/etc/sysctl.conf（与 /etc/sysctl.d/99-sysctl.conf 为同一文件）".
    path: String,
    kind: OverrideKind,
    identity: Option<(u64, u64)>,
    keys: Vec<String>,
}

/// Pure core of the scan: list candidate files setting managed
/// keys, de-duplicated by (dev, ino) so the same physical file
/// (classically /etc/sysctl.conf and its 99-sysctl.conf symlink)
/// is reported once, with all its names in the display path and
/// the strongest classification among them.
fn scan_override_files(candidates: &[OverrideCandidate]) -> Vec<OverrideFile> {
    let mut out: Vec<OverrideFile> = Vec::new();
    for cand in candidates {
        let conf = parse_sysctl_conf(&cand.text);
        let keys: Vec<String> = conf
            .keys()
            .filter(|k| MANAGED_TUNE_KEYS.contains(&k.as_str()))
            .cloned()
            .collect();
        if keys.is_empty() {
            continue;
        }
        let existing = cand.identity.and_then(|id| {
            out.iter_mut()
                .find(|f| f.identity == Some(id))
        });
        match existing {
            Some(file) => {
                if !file.path.contains(&cand.path) {
                    file.path = format!("{}（与 {} 为同一文件）", file.path, cand.path);
                }
                if cand.kind.rank() > file.kind.rank() {
                    file.kind = cand.kind;
                }
                for key in keys {
                    if !file.keys.contains(&key) {
                        file.keys.push(key);
                    }
                }
                file.keys.sort();
            }
            None => out.push(OverrideFile {
                path: cand.path.clone(),
                kind: cand.kind,
                identity: cand.identity,
                keys,
            }),
        }
    }
    out
}

fn file_identity(path: &str) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn collect_override_files(source: TuneConfSource) -> Vec<OverrideFile> {
    let mut candidates: Vec<OverrideCandidate> = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/sysctl.conf") {
        candidates.push(OverrideCandidate {
            path: "/etc/sysctl.conf".to_string(),
            kind: OverrideKind::SysctlConf,
            identity: file_identity("/etc/sysctl.conf"),
            text,
        });
    }
    // sysctl.d precedence: /etc > /run > /usr/local/lib >
    // /usr/lib > /lib; a basename seen in a higher-precedence dir
    // masks the same basename below it.
    let mut seen_basenames: Vec<String> = Vec::new();
    for dir in [
        "/etc/sysctl.d",
        "/run/sysctl.d",
        "/usr/local/lib/sysctl.d",
        "/usr/lib/sysctl.d",
        "/lib/sysctl.d",
    ] {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".conf"))
            .collect();
        names.sort();
        for name in names {
            if seen_basenames.contains(&name) {
                continue;
            }
            seen_basenames.push(name.clone());
            // Our own persisted files (new and legacy) are not
            // user overrides.
            if dir == "/etc/sysctl.d"
                && (name == SYSCTL_CONF_NAME || name == LEGACY_SYSCTL_CONF_NAME)
            {
                continue;
            }
            let path = format!("{dir}/{name}");
            if let Ok(text) = fs::read_to_string(&path) {
                candidates.push(OverrideCandidate {
                    kind: override_kind_for_basename(&name, effective_conf_name(source)),
                    identity: file_identity(&path),
                    path,
                    text,
                });
            }
        }
    }
    scan_override_files(&candidates)
}

/// Override files are notices, never warnings: every case is
/// handled automatically (FLYX sorts later, or the agent
/// reapplies the tune on startup), so the wording explains the
/// mechanism instead of asking for manual cleanup.
/// `tune_persisted` keeps the wording honest when no tune has
/// been applied yet — nothing has been reapplied then.
fn override_notices(
    files: &[OverrideFile],
    tune_persisted: bool,
    source: TuneConfSource,
    divergent: bool,
) -> Vec<String> {
    let effective_name = effective_conf_name(source);
    // Where 99-sysctl.conf (the Debian/Ubuntu /etc/sysctl.conf
    // symlink) sorts relative to the effective tune file.
    let sysctl_conf_order = if source == TuneConfSource::Legacy {
        format!(
            "如 Debian/Ubuntu 经 99-sysctl.conf 符号链接加载，排序在旧文件 {LEGACY_SYSCTL_CONF_NAME} 之后（迁移到 {SYSCTL_CONF_NAME} 后将排在其之前）"
        )
    } else {
        format!("如 Debian/Ubuntu 经 99-sysctl.conf 符号链接加载，排序在 {SYSCTL_CONF_NAME} 之前")
    };
    let mut notices = Vec::new();
    for f in files {
        let shown: Vec<&str> = f.keys.iter().take(6).map(String::as_str).collect();
        let extra = if f.keys.len() > 6 {
            format!(" 等 {} 个键", f.keys.len())
        } else {
            String::new()
        };
        let keys = format!("{}{}", shown.join(", "), extra);
        let notice = match (f.kind, tune_persisted) {
            (OverrideKind::BeforeFlyx, true) => format!(
                "{} 设置了受管参数（{}），其加载顺序在 {} 之前，重启时 FLYX 调优值优先；该文件本身不改动",
                f.path, keys, effective_name
            ),
            (OverrideKind::BeforeFlyx, false) => format!(
                "{} 设置了受管参数（{}），其加载顺序在 FLYX 调优文件 {} 之前，应用调优后重启时 FLYX 调优值优先；该文件本身不改动",
                f.path, keys, effective_name
            ),
            (OverrideKind::AfterFlyx, true) => format!(
                "{} 设置了受管参数（{}），其重启加载顺序在 {} 之后，开机时可能先覆盖 FLYX 调优值；agent 启动时会自动重应用调优值，无需清理该文件。手动执行 sysctl --system 后，需重新应用调优或重启 agent 才能恢复调优值",
                f.path, keys, effective_name
            ),
            (OverrideKind::AfterFlyx, false) => format!(
                "{} 设置了受管参数（{}），其重启加载顺序在 FLYX 调优文件 {} 之后；当前尚未应用调优，如后续应用，开机时该文件可能先覆盖调优值，agent 启动时会自动重应用调优值，无需清理该文件。应用调优后手动执行 sysctl --system，需重新应用调优或重启 agent 才能恢复调优值",
                f.path, keys, effective_name
            ),
            (OverrideKind::SysctlConf, true) => format!(
                "{} 设置了受管参数（{}）；systemd-sysctl 不直接读取 /etc/sysctl.conf（{sysctl_conf_order}），但 procps sysctl --system 会最后读取它，开机时可能先覆盖 FLYX 调优值；agent 启动时会自动重应用调优值，无需清理该文件。手动执行 sysctl --system 后，需重新应用调优或重启 agent 才能恢复调优值",
                f.path, keys
            ),
            (OverrideKind::SysctlConf, false) => format!(
                "{} 设置了受管参数（{}）；systemd-sysctl 不直接读取 /etc/sysctl.conf（{sysctl_conf_order}），但 procps sysctl --system 会最后读取它；当前尚未应用调优，如后续应用，开机时它可能先覆盖调优值，agent 启动时会自动重应用调优值，无需清理该文件。应用调优后手动执行 sysctl --system，需重新应用调优或重启 agent 才能恢复调优值",
                f.path, keys
            ),
        };
        // While the two tune files diverge, the effective
        // conf is their managed-key union and boot loading
        // alone does not reproduce it (a file sorting between
        // the legacy and new names can override legacy-only
        // keys, and `99-zz-` overrides a newer legacy file's
        // conflict values): say that the startup migration +
        // reapply is what enforces the union/winner.
        let notice = if divergent && tune_persisted {
            format!(
                "{notice}；当前新旧调优持久化文件内容不一致，有效配置为两文件受管键并集（冲突按修改时间判胜方），agent 启动时会迁移同步镜像并重应用调优值"
            )
        } else {
            notice
        };
        notices.push(notice);
    }
    notices
}

fn detect_tune_warnings(values: &HashMap<&str, String>) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(est) = values
        .get("net.netfilter.nf_conntrack_tcp_timeout_established")
        .and_then(|v| v.parse::<u64>().ok())
    {
        if est < 1800 {
            warnings.push(format!(
                "当前 nf_conntrack_tcp_timeout_established 过短（{est} 秒），空闲 TCP / SSH / 长连接极易断流，建议应用调优"
            ));
        }
    }
    if values
        .get("net.netfilter.nf_conntrack_tcp_be_liberal")
        .is_some_and(|v| is_zero_value(v))
    {
        warnings.push(
            "当前 nf_conntrack_tcp_be_liberal = 0，开启状态防火墙时可能误杀合法连接包，建议应用调优开启"
                .to_string(),
        );
    }
    warnings
}

// ---------------------------------------------------------------------
// Status: persisted expectation vs live runtime, per key
// ---------------------------------------------------------------------

struct SettingStatus {
    key: String,
    current: String,
    target: String,
    supported: bool,
    writable: bool,
    in_conf: bool,
    ok: bool,
}

/// Pure comparison core: ok means the key is persisted in the tune
/// conf AND the live runtime value equals the persisted one. A key
/// absent from the conf is never "ok" — nothing was applied for it.
fn compare_settings(
    conf: &BTreeMap<String, String>,
    runtime: &HashMap<String, String>,
    writable: &HashMap<String, bool>,
) -> Vec<SettingStatus> {
    let mut keys: Vec<String> = INSPECT_KEYS.iter().map(|k| (*k).to_string()).collect();
    for k in conf.keys() {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    keys.sort();
    keys.into_iter()
        .map(|key| {
            let current = runtime.get(&key).cloned().unwrap_or_default();
            let in_conf = conf.contains_key(&key);
            let target = conf.get(&key).cloned().unwrap_or_else(|| current.clone());
            let ok = in_conf
                && runtime
                    .get(&key)
                    .is_some_and(|cur| values_equal(cur, &target));
            SettingStatus {
                supported: runtime.contains_key(&key),
                writable: writable.get(&key).copied().unwrap_or(false),
                key,
                current,
                target,
                in_conf,
                ok,
            }
        })
        .collect()
}

pub fn get_tune_status() -> serde_json::Value {
    build_tune_status(Vec::new(), false, &[])
}

/// BBR missing from the available list usually just means the
/// tcp_bbr module is not loaded yet: writing
/// tcp_congestion_control=bbr autoloads it, so the status warning
/// must not claim the kernel lacks BBR or that apply will skip the
/// key. When the last apply already skipped the key, the skipped
/// warning above carries the reason — do not report BBR twice.
fn bbr_unavailable_warning(bbr_available: bool, skipped_keys: &[String]) -> Option<String> {
    if bbr_available
        || skipped_keys
            .iter()
            .any(|k| k == "net.ipv4.tcp_congestion_control")
    {
        return None;
    }
    Some(
        "当前未加载 BBR（可用列表无 bbr），应用调优时将尝试加载，失败则保留现值".to_string(),
    )
}

/// Mirror-not-synced warning, or `None` when the mirror is
/// fine or its state is already reported another way. An
/// unreadable legacy file is NOT "empty/no managed keys":
/// the unreadable warning covers it, and claiming the mirror
/// is empty would misstate what a downgrade would read.
fn mirror_missing_warning(files: &TuneConfFiles) -> Option<String> {
    if files.source != TuneConfSource::New
        || files.legacy_state.has_managed()
        || matches!(files.legacy_state, ConfFileState::Unreadable(_))
    {
        return None;
    }
    Some(format!(
        "旧文件 {LEGACY_SYSCTL_CONF_PATH} {}，与新文件的降级镜像未同步：降级旧版 agent 将读不到调优；请重跑安装脚本预创建该文件后重启 agent 或重新应用调优同步镜像",
        if files.legacy_state.is_absent() {
            "缺失"
        } else {
            "为空/无受管键"
        }
    ))
}

/// Both persisted files missing while a snapshot exists: the
/// tune was applied once but both confs are gone (deleted by
/// hand, or a downgrade restore plus manual cleanup). The
/// unit's `-` prefix lets the agent start, but it cannot
/// recreate the files under the read-only parent, so say
/// plainly to re-run the install script instead of only
/// noting the snapshot.
fn both_confs_missing_snapshot_warning(
    files: &TuneConfFiles,
    has_snapshot: bool,
) -> Option<String> {
    if !has_snapshot
        || !files.new_state.is_absent()
        || !files.legacy_state.is_absent()
    {
        return None;
    }
    Some(format!(
        "新旧调优持久化文件（{SYSCTL_CONF_PATH} 与 {LEGACY_SYSCTL_CONF_PATH}）均缺失，但首次调优前快照仍存在：调优不会在重启后加载，agent 也无法在只读父目录下自行重建这两文件；请重跑安装脚本预创建两文件并更新 unit，之后重新应用调优（或执行恢复原配置按快照写回运行时值）"
    ))
}

/// `skipped_detail` carries the apply-time skip reasons
/// (unwritable / algorithm rejected); a later status read only
/// has the persisted marker keys, so the warning lists keys then.
fn build_tune_status(
    notes: Vec<String>,
    partial: bool,
    skipped_detail: &[String],
) -> serde_json::Value {
    let mut runtime: HashMap<String, String> = HashMap::new();
    let mut inspect_values: HashMap<&str, String> = HashMap::new();
    for key in INSPECT_KEYS {
        if let Some(v) = read_proc_sys(key) {
            runtime.insert((*key).to_string(), v.clone());
            inspect_values.insert(key, v);
        }
    }
    let conf_files = read_tune_conf_files();
    let profile = conf_files.profile.clone();
    let conf = &conf_files.conf;
    let conf_nonempty = conf_files.has_managed();
    let conf_source = conf_files.source;
    for key in conf.keys() {
        if !runtime.contains_key(key) {
            if let Some(v) = read_proc_sys(key) {
                runtime.insert(key.clone(), v);
            }
        }
    }
    let mut writable: HashMap<String, bool> = HashMap::new();
    for key in INSPECT_KEYS {
        writable.insert((*key).to_string(), key_writable(key).is_ok());
    }
    for key in conf.keys() {
        writable
            .entry(key.clone())
            .or_insert_with(|| key_writable(key).is_ok());
    }
    // Tune is supported when /proc/sys/net is actually writable
    // (host netns + CAP_NET_ADMIN), not merely readable: in a
    // container with a read-only /proc/sys every apply would skip.
    let net_writable = writable
        .get("net.ipv4.ip_forward")
        .copied()
        .unwrap_or(false)
        || writable
            .get("net.ipv4.tcp_congestion_control")
            .copied()
            .unwrap_or(false);
    let avail_cc = fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default()
        .trim()
        .to_string();
    let bbr_available = avail_cc.split_whitespace().any(|a| a == "bbr");

    let settings = compare_settings(conf, &runtime, &writable);
    let drift: Vec<String> = settings
        .iter()
        .filter(|s| s.in_conf && !s.ok)
        .map(|s| {
            format!(
                "{}（运行时 {} ≠ 持久化 {}）",
                s.key,
                if s.current.is_empty() { "无此键" } else { &s.current },
                s.target
            )
        })
        .collect();
    let skipped_keys = conf_files.skipped_keys.clone();
    let partial = partial || !skipped_keys.is_empty();
    let applied = conf_nonempty && !conf.is_empty() && drift.is_empty() && !partial;

    let (has_snapshot, snapshot_legacy, snapshot_corrupt) = match load_snapshot() {
        SnapshotState::Present(s) => (true, s.legacy_no_original, None),
        SnapshotState::Missing => (false, false, None),
        SnapshotState::Corrupt(e) => (false, false, Some(e)),
    };

    // Warnings need action (drift, skipped keys, unwritable
    // /proc, BBR not loaded, corrupt snapshot, Docker forwarding
    // conflict, hashsize ratio); notices are informational state
    // the user should know but that does not block or undo the
    // tune (user sysctl files — handled by load order plus the
    // startup reapply — legacy conf pending migration,
    // legacy/no snapshot, snapshot without conf).
    let mut warnings = detect_tune_warnings(&inspect_values);
    let mut notices: Vec<String> = Vec::new();
    if !skipped_keys.is_empty() {
        let listed = if skipped_detail.is_empty() {
            skipped_keys.join(", ")
        } else {
            skipped_detail.join("；")
        };
        warnings.push(format!(
            "以下参数上次应用时未能写入、未持久化，运行时保持现值：{listed}；修复可写性后重新应用调优可重试"
        ));
    }
    // Present-but-unreadable persisted files are a warning, not
    // "no tune": apply aborts on them, and the readable file's
    // union view below may be incomplete.
    for (path, err) in conf_files.unreadable() {
        warnings.push(format!(
            "调优持久化文件 {path} 存在但不可读（{err}），状态可能不完整、应用调优将中止；请修复文件属主/权限或重跑安装脚本"
        ));
    }
    // The apply response already says migration is pending in
    // its notes when it just fell back to the legacy file; do
    // not report the same state twice in one response. An
    // identical legacy mirror is in sync and reports nothing.
    if conf_source == TuneConfSource::Legacy
        && !notes.iter().any(|n| n.contains("迁移待完成"))
    {
        notices.push(format!(
            "调优持久化配置仍在旧文件 {LEGACY_SYSCTL_CONF_PATH}，尚未迁移到 {SYSCTL_CONF_PATH}{}；agent 启动时会自动尝试迁移并重应用调优值，如因 unit 未放行新文件迁移失败，请重跑安装脚本后重启 agent 或重新应用调优",
            if conf_files.new_state.is_absent() {
                "（新文件缺失）"
            } else {
                ""
            }
        ));
    }
    if conf_files.divergent() {
        // Both files hold managed keys but their managed
        // key/value sets differ: the union is effective
        // (conflict winner by mtime) and the next startup
        // migration / apply re-mirrors; name the keys and the
        // winner instead of silently dropping either side.
        warnings.push(format!(
            "新旧调优持久化文件内容不一致：{}；agent 启动时会按上述胜方迁移同步为一致镜像并重应用调优值，重新应用调优亦会同步镜像",
            divergent_description(&conf_files)
        ));
    }
    if let Some(warning) = mirror_missing_warning(&conf_files) {
        warnings.push(warning);
    }
    if !conf_files.unknown_keys.is_empty() {
        notices.push(format!(
            "调优持久化文件含非 FLYX 受管键（{}），开机时仍会被加载；agent 启动迁移或重新应用调优时会丢弃这些键，恢复原配置会一并清空{}",
            conf_files.unknown_keys.join(", "),
            if conf_files.unreadable().is_empty() {
                ""
            } else {
                "（存在不可读持久化文件时迁移/应用会先中止，修复可读性后才会丢弃）"
            }
        ));
    }
    notices.extend(override_notices(
        &collect_override_files(conf_source),
        conf_nonempty,
        conf_source,
        conf_files.divergent(),
    ));
    if !net_writable {
        warnings.push(
            "当前环境 /proc/sys/net 不可写（容器只读挂载、root daemon 不可用或缺少 CAP_NET_ADMIN），调优参数无法应用；请在宿主机上运行 agent 并确保 root daemon 正常"
                .to_string(),
        );
    }
    if let Some(warning) = bbr_unavailable_warning(bbr_available, &skipped_keys) {
        warnings.push(warning);
    }
    if !drift.is_empty() {
        warnings.push(format!(
            "以下参数运行时值与持久化配置不一致（可能被其他工具改动，或重启后未被加载）：{}；如刚手动执行 sysctl --system，请重新应用调优或重启 agent 恢复调优值",
            drift.join("；")
        ));
    }
    if conf_nonempty && !has_snapshot && snapshot_corrupt.is_none() {
        notices.push(
            "存在已持久化的调优配置但没有首次调优前快照（旧版本调优或快照丢失），恢复原配置时只能写入内核默认推定值，未必是本机原值"
                .to_string(),
        );
    }
    if snapshot_legacy {
        notices.push(
            "调优快照标记为无原始值（快照功能上线前已应用调优），恢复原配置时将写入内核默认推定值，未必是本机原值"
                .to_string(),
        );
    }
    if let Some(e) = &snapshot_corrupt {
        warnings.push(format!(
            "调优快照损坏（{e}），恢复时将改用内核默认推定值；快照文件位于数据目录 {SNAPSHOT_FILE_NAME}"
        ));
    }
    if let Some(warning) =
        both_confs_missing_snapshot_warning(&conf_files, has_snapshot)
    {
        warnings.push(warning);
    }
    // A legacy snapshot holds no values: the legacy notice above
    // already covers it, and restore would not write per-snapshot.
    if has_snapshot
        && !conf_nonempty
        && !snapshot_legacy
        && !(conf_files.new_state.is_absent() && conf_files.legacy_state.is_absent())
    {
        // Both-absent is covered by the rerun-install warning
        // above; do not report the same state twice.
        notices.push(
            "存在首次调优前快照但持久化配置为空（配置可能被手动清空），恢复原配置将按快照逐键写回运行时值"
                .to_string(),
        );
    }
    if docker_present()
        && conf
            .get("net.ipv4.ip_forward")
            .is_some_and(|v| is_zero_value(v))
    {
        warnings.push(
            "检测到 Docker，但持久化配置含 ip_forward=0（旧版纯落地档写入），重启后可能中断 Docker 转发；重新应用调优即可移除该键（新版纯落地档不再写 ip_forward）"
                .to_string(),
        );
    }
    if let (Some(max), Some(hashsize)) = (
        runtime
            .get("net.netfilter.nf_conntrack_max")
            .and_then(|v| v.parse::<u64>().ok()),
        read_conntrack_hashsize(),
    ) {
        if max > hashsize.saturating_mul(16) {
            warnings.push(format!(
                "nf_conntrack_max={max} 远超哈希表桶数 hashsize={hashsize} 的 16 倍，连接追踪查找链过长；hashsize 需 root/CAP_SYS_ADMIN 才能调大（/sys/module/nf_conntrack/parameters/hashsize），agent 无法代写"
            ));
        }
    }

    json!({
        "supported": net_writable,
        "bbrAvailable": bbr_available,
        "availableCongestionControls": avail_cc.split_whitespace().collect::<Vec<_>>(),
        "sysctl": runtime,
        "settings": settings.iter().map(|s| json!({
            "key": s.key,
            "current": s.current,
            "target": s.target,
            "supported": s.supported,
            "writable": s.writable,
            "inConf": s.in_conf,
            "ok": s.ok,
        })).collect::<Vec<_>>(),
        "applied": applied,
        "profile": profile,
        "warnings": warnings,
        "notices": notices,
        "notes": notes,
        "partial": partial,
        "skippedKeys": skipped_keys,
        "hasSnapshot": has_snapshot,
        "snapshotLegacy": snapshot_legacy,
        "dockerPresent": docker_present(),
        // The install scripts pre-create the (empty) tune files
        // so the unit's ReadWritePaths works, and restore
        // truncates instead of deleting — existence alone does not
        // mean a tune is persisted.
        "confExists": conf_nonempty,
    })
}

// ---------------------------------------------------------------------
// Memory sizing (host RAM capped by cgroup limits)
// ---------------------------------------------------------------------

fn parse_cgroup_memory_limit(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed == "max" || trimmed.is_empty() {
        return None;
    }
    // cgroup v1 reports a near-u64 sentinel for "unlimited".
    trimmed
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && *n < (1u64 << 60))
}

fn effective_mem_mb(total_mb: u64, cgroup_limits_bytes: &[u64]) -> u64 {
    let mut mem = total_mb.max(1);
    for limit in cgroup_limits_bytes {
        mem = mem.min((limit / (1024 * 1024)).max(1));
    }
    mem
}

fn detect_total_mem_mb() -> u64 {
    let mut total_mb = 2048u64;
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                    total_mb = (kb / 1024).max(1);
                }
            }
        }
    }
    // In a memory-capped container MemTotal is the host's RAM;
    // sizing buffers/conntrack from it overcommits the cgroup.
    // Walk our cgroup (v2 memory.max, v1 memory.limit_in_bytes)
    // and every ancestor, taking the smallest finite limit.
    let mut limits: Vec<u64> = Vec::new();
    if let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") {
        for line in cgroup.lines() {
            let mut parts = line.splitn(3, ':');
            let (_id, controllers, path) = (parts.next(), parts.next(), parts.next());
            let (Some(controllers), Some(path)) = (controllers, path) else {
                continue;
            };
            let (base, file) = if controllers.is_empty() {
                ("/sys/fs/cgroup", "memory.max")
            } else if controllers.split(',').any(|c| c == "memory") {
                ("/sys/fs/cgroup/memory", "memory.limit_in_bytes")
            } else {
                continue;
            };
            let mut dir = PathBuf::from(base).join(path.trim_start_matches('/'));
            loop {
                if let Ok(text) = fs::read_to_string(dir.join(file)) {
                    if let Some(limit) = parse_cgroup_memory_limit(&text) {
                        limits.push(limit);
                    }
                }
                if dir == Path::new(base) || !dir.pop() {
                    break;
                }
            }
        }
    }
    effective_mem_mb(total_mb, &limits)
}

/// nf_conntrack_max floor tied to RAM: a conntrack entry costs
/// roughly 320 bytes, and the table should stay within ~1/16 of
/// RAM when full, i.e. one entry per 5120 bytes of RAM. The old
/// fixed floors (262144 on a ≤1 GiB relay) could pin ~84 MiB —
/// a sixth of a 512 MiB VPS — in conntrack alone.
fn conntrack_floor(mem_mb: u64, is_exit: bool) -> u64 {
    let raw = mem_mb.saturating_mul(1024 * 1024) / 5120;
    let relay = (raw / 16384 * 16384).clamp(32768, 1_048_576);
    if is_exit {
        (relay / 2).clamp(16384, 524_288)
    } else {
        relay
    }
}

fn at_least_u64(existing: &HashMap<String, String>, key: &str, floor: u64, _cap: u64) -> String {
    // A host value above the old cap is the host's deliberate
    // setting: keep it instead of silently resetting to the floor.
    // The cap only ever bounded what we would newly introduce, and
    // every floor passed here is already within it.
    let cur = existing
        .get(key)
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    cur.max(floor).to_string()
}

/// Existing values used for ceiling preservation. When the runtime
/// value of a ceiling key exactly matches our own persisted conf,
/// it is our previous tune talking, not a host setting: fall back
/// to the snapshot original so re-applying can lower a floor that
/// a newer version reduced. With no snapshot original the value is
/// masked to "0" (at_least then lands on the floor) but the key
/// stays present: presence decides optional-key inclusion in
/// default_tune_params_for_mem, and dropping it excluded
/// nf_conntrack_max / timeout_established from a legacy
/// re-apply entirely, sending them down the cutover path instead.
/// Presence of non-ceiling keys is untouched.
fn effective_existing(
    runtime: &HashMap<String, String>,
    conf: &BTreeMap<String, String>,
    snapshot: Option<&TuneSnapshot>,
) -> HashMap<String, String> {
    let mut existing = runtime.clone();
    for key in CEILING_KEYS {
        let (Some(cur), Some(persisted)) = (runtime.get(*key), conf.get(*key)) else {
            continue;
        };
        if values_equal(cur, persisted) {
            match snapshot.and_then(|s| s.values.get(*key)) {
                Some(original) => {
                    existing.insert((*key).to_string(), original.clone());
                }
                None => {
                    existing.insert((*key).to_string(), "0".to_string());
                }
            }
        }
    }
    existing
}

/// Build the default BBR + TCP + conntrack sysctl profile scaled to host RAM.
/// `existing` maps currently readable `/proc/sys/...` keys to their trimmed
/// host values: optional knobs (e.g. `nf_conntrack_max` when nf_conntrack is
/// not loaded yet) are only included when present in `existing`, and ceiling
/// knobs (`rmem_max`, `wmem_max`, `somaxconn`, `nf_conntrack_max`, backlogs)
/// are never downgraded below a higher valid host setting.
fn default_tune_params_for_mem(
    mem_mb: u64,
    profile: &str,
    existing: &HashMap<String, String>,
) -> HashMap<String, String> {
    let is_exit = profile.trim() == "exit";
    let (buf_max, rmem_def): (u64, u64) = if mem_mb <= 1024 {
        (16 * 1024 * 1024, 87380)
    } else if mem_mb <= 4096 {
        (32 * 1024 * 1024, 87380)
    } else {
        (64 * 1024 * 1024, 131_072)
    };
    let rmem_max = at_least_u64(existing, "net.core.rmem_max", buf_max, 1 << 30);
    let wmem_max = at_least_u64(existing, "net.core.wmem_max", buf_max, 1 << 30);

    let mut params = HashMap::new();
    params.insert("net.core.default_qdisc".into(), "fq".into());
    params.insert("net.ipv4.tcp_congestion_control".into(), "bbr".into());
    if !is_exit {
        // Relay owns forwarding and persists both families. The
        // exit profile deliberately writes neither forwarding key:
        // ip_forward has other owners (Docker, nft_forward's
        // runtime ensure_ip_forwarding), and forcing 0 broke them
        // while buying little exposure reduction on a host whose
        // proxy inbounds listen anyway. Apply reports the live
        // value it left untouched.
        params.insert("net.ipv4.ip_forward".into(), "1".into());
        if existing.contains_key("net.ipv6.conf.all.forwarding") {
            params.insert("net.ipv6.conf.all.forwarding".into(), "1".into());
        }
    }
    params.insert("net.core.rmem_max".into(), rmem_max.clone());
    params.insert("net.core.wmem_max".into(), wmem_max.clone());
    params.insert(
        "net.ipv4.tcp_rmem".into(),
        format!("4096 {rmem_def} {rmem_max}"),
    );
    params.insert(
        "net.ipv4.tcp_wmem".into(),
        format!("4096 65536 {wmem_max}"),
    );
    params.insert(
        "net.core.somaxconn".into(),
        at_least_u64(existing, "net.core.somaxconn", 65535, 1_048_576),
    );

    // Optional TCP/conntrack refinements: include only when the host kernel
    // exposes the knob so containers / nodes without nf_conntrack never fail.
    let mut optional: Vec<(&str, String)> = vec![
        ("net.ipv4.tcp_slow_start_after_idle", "0".into()),
        ("net.ipv4.tcp_mtu_probing", "1".into()),
        ("net.ipv4.tcp_notsent_lowat", "131072".into()),
        ("net.ipv4.tcp_tw_reuse", "1".into()),
        ("net.ipv4.tcp_fin_timeout", "15".into()),
        ("net.ipv4.tcp_fastopen", "3".into()),
        ("net.ipv4.tcp_keepalive_time", "300".into()),
        ("net.ipv4.tcp_keepalive_intvl", "30".into()),
        ("net.ipv4.tcp_keepalive_probes", "5".into()),
        (
            "net.ipv4.tcp_max_syn_backlog",
            at_least_u64(existing, "net.ipv4.tcp_max_syn_backlog", 8192, 1_048_576),
        ),
        (
            "net.core.netdev_max_backlog",
            at_least_u64(existing, "net.core.netdev_max_backlog", 16384, 1_048_576),
        ),
        (
            "net.netfilter.nf_conntrack_max",
            at_least_u64(
                existing,
                "net.netfilter.nf_conntrack_max",
                conntrack_floor(mem_mb, is_exit),
                67_108_864,
            ),
        ),
        ("net.netfilter.nf_conntrack_tcp_be_liberal", "1".into()),
        (
            "net.netfilter.nf_conntrack_tcp_timeout_established",
            at_least_u64(
                existing,
                "net.netfilter.nf_conntrack_tcp_timeout_established",
                7200,
                432_000,
            ),
        ),
    ];
    if !is_exit {
        optional.push(("net.netfilter.nf_conntrack_tcp_timeout_time_wait", "30".into()));
        optional.push(("net.netfilter.nf_conntrack_tcp_timeout_fin_wait", "60".into()));
        optional.push(("net.netfilter.nf_conntrack_tcp_timeout_close_wait", "60".into()));
    }
    for (k, v) in optional {
        if existing.contains_key(k) {
            params.insert(k.to_string(), v);
        }
    }
    params
}

/// Roll already-written keys back to their pre-apply runtime
/// values. Returns per-key rollback failures (empty = clean).
fn rollback_writes(written: &[(String, Option<String>)]) -> Vec<String> {
    let mut failures = Vec::new();
    for (key, previous) in written.iter().rev() {
        match previous {
            Some(value) => {
                if let Err(e) = write_sysctl_key(key, value) {
                    failures.push(format!("{key} 回滚失败: {e}"));
                }
            }
            None => failures.push(format!("{key} 应用前无此键，无法回滚")),
        }
    }
    failures
}

pub async fn apply_tune(req: TuneApplyRequest) -> Result<serde_json::Value, String> {
    if !matches!(
        req.profile.trim(),
        "" | "bbr" | "default" | "custom" | "auto" | "deep" | "relay" | "exit"
    ) {
        return Err(format!("未知 tune profile: {}", req.profile.trim()));
    }
    let normalized_profile = normalize_tune_profile(&req.profile);
    let old_files = read_tune_conf_files();
    // A present-but-unreadable persisted conf aborts the apply
    // before anything changes: proceeding could capture
    // already-tuned runtime values as the pre-tune snapshot
    // (when the unreadable file is the only tune record) or
    // persist into a file the unreadable one shadows.
    if let Some((path, err)) = old_files.unreadable().into_iter().next() {
        return Err(format!(
            "调优持久化文件 {path} 存在但不可读（{err}），为避免误抓首次调优前快照或被旧配置遮蔽已中止应用，未做任何改动；请修复文件属主/权限或重跑安装脚本后重试"
        ));
    }
    // Old conf is the union of both files (conflict winner
    // by mtime): legacy-only keys enter cutover instead of
    // being silently dropped when the mirror is re-synced,
    // and a downgrade-era legacy rewrite is the old conf,
    // not the stale mirror in the new file.
    let old_conf = old_files.conf.clone();
    let old_conf_nonempty = old_files.has_managed();
    let snapshot_state = load_snapshot();
    let snapshot_ref = match &snapshot_state {
        SnapshotState::Present(s) => Some(s),
        _ => None,
    };

    let mut runtime: HashMap<String, String> = HashMap::new();
    for key in MANAGED_TUNE_KEYS {
        if let Some(val) = read_proc_sys(key) {
            runtime.insert((*key).to_string(), val);
        }
    }

    let mut params: HashMap<String, String> = HashMap::new();
    if matches!(
        req.profile.trim(),
        "" | "bbr" | "default" | "auto" | "deep" | "relay" | "exit"
    ) || req.sysctl.is_empty()
    {
        let existing = effective_existing(&runtime, &old_conf, snapshot_ref);
        params.extend(default_tune_params_for_mem(
            detect_total_mem_mb(),
            normalized_profile,
            &existing,
        ));
    }
    // Every panel-supplied entry must validate for its specific key;
    // a malformed entry rejects the whole request instead of being
    // silently dropped (which would report success for a tune that
    // never applied) or persisted into the sysctl conf (which would
    // fail every future `sysctl -p`/boot apply).
    for (k, v) in &req.sysctl {
        let key = k.trim();
        validate_sysctl_entry(key, v.trim())?;
        params.insert(key.to_string(), v.trim().to_string());
    }

    let mut notes: Vec<String> = Vec::new();
    if old_files.divergent() {
        notes.push(format!(
            "新旧调优持久化文件内容不一致：{}；旧配置已按该胜方并集纳入切档/恢复口径，本次应用后两文件将同步为一致镜像",
            divergent_description(&old_files)
        ));
    }
    if !old_files.unknown_keys.is_empty() {
        notes.push(format!(
            "旧调优持久化文件中的非受管键（{}）将在本次应用后丢弃，不再开机加载",
            old_files.unknown_keys.join(", ")
        ));
    }
    let is_exit = normalized_profile == "exit" && req.profile.trim() == "exit";
    if is_exit && !params.contains_key("net.ipv4.ip_forward") {
        let current = runtime
            .get("net.ipv4.ip_forward")
            .map(String::as_str)
            .unwrap_or("未知");
        if is_nonzero_value(current) || docker_present() {
            notes.push(format!(
                "纯落地档不再写 ip_forward：当前 ip_forward={current} 将保持不变{}；如确认本机无需任何转发（Docker / nft 转发 / 隧道），请自行执行 sysctl -w net.ipv4.ip_forward=0 并持久化",
                if docker_present() { "（检测到 Docker，关闭会中断其转发）" } else { "" }
            ));
        } else {
            notes.push(format!(
                "纯落地档不再写 ip_forward：当前 ip_forward={current}，保持现值"
            ));
        }
    }

    // IPv6 forwarding needs accept_ra=2 persisted alongside it so
    // SLAAC VPSes keep their default route across reboots; the
    // runtime accept_ra writes happen in the write phase, before
    // the forwarding key itself.
    let enable_v6_fwd = params
        .get("net.ipv6.conf.all.forwarding")
        .is_some_and(|v| is_nonzero_value(v));
    if enable_v6_fwd {
        params
            .entry("net.ipv6.conf.all.accept_ra".into())
            .or_insert_with(|| "2".into());
        params
            .entry("net.ipv6.conf.default.accept_ra".into())
            .or_insert_with(|| "2".into());
    }

    // Precheck every key's writability up front: in a container
    // half the keys may be read-only, and the honest outcome is
    // "these applied, these were skipped and why" — not a success
    // response over a silently partial tune, and not persisting
    // keys the kernel refused.
    let mut writable_params: BTreeMap<String, String> = BTreeMap::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut param_keys: Vec<String> = params.keys().cloned().collect();
    param_keys.sort();
    for key in &param_keys {
        match key_writable(key) {
            Ok(()) => {
                writable_params.insert(key.clone(), params[key].clone());
            }
            Err(reason) => skipped.push(format!("{key}（{reason}）")),
        }
    }
    // Algorithm keys (tcp_congestion_control=bbr,
    // default_qdisc=fq) are deliberately NOT pre-skipped when the
    // module is unloaded: bbr absent from
    // tcp_available_congestion_control (or sch_fq unloaded) is the
    // normal not-yet-loaded state, and the write itself triggers
    // the kernel's module autoload (request_module tcp_bbr /
    // sch_fq). Pre-skipping on the available list would never
    // attempt the write, so autoload could never happen. A write
    // the kernel still rejects (module not built, autoload
    // disabled) lands in algorithm_skipped below: current value
    // kept, key not persisted, partial reported, other keys not
    // rolled back.
    if writable_params.is_empty() {
        return Err(format!(
            "所有调优参数均不可写，未做任何改动：{}",
            skipped.join("；")
        ));
    }
    // accept_ra only makes sense if forwarding itself will land.
    if enable_v6_fwd && !writable_params.contains_key("net.ipv6.conf.all.forwarding") {
        writable_params.remove("net.ipv6.conf.all.accept_ra");
        writable_params.remove("net.ipv6.conf.default.accept_ra");
        notes.push("IPv6 转发键不可写，accept_ra 未随之改动".to_string());
    }

    // Snapshot originals before the first write. Without a
    // snapshot there is no honest restore, so failing to persist
    // one aborts the apply before anything changes.
    match &snapshot_state {
        SnapshotState::Present(_) => {}
        SnapshotState::Corrupt(e) => {
            return Err(format!(
                "调优快照损坏（{e}），为避免无法恢复原配置已中止应用；请检查数据目录 {SNAPSHOT_FILE_NAME}"
            ));
        }
        SnapshotState::Missing => {
            let snap = if old_conf_nonempty {
                // No apply note: build_tune_status reports the
                // legacy/no-original state as a notice.
                TuneSnapshot {
                    legacy_no_original: true,
                    ..Default::default()
                }
            } else {
                let snap = capture_snapshot();
                notes.push(format!(
                    "已保存首次调优前快照（{} 个受管键原值），恢复原配置将逐键写回",
                    snap.values.len()
                ));
                snap
            };
            write_snapshot(&snap)?;
        }
    }
    let snapshot = match load_snapshot() {
        SnapshotState::Present(s) => Some(s),
        _ => None,
    };

    // Cutover: keys the old conf persisted that this profile no
    // longer sets (e.g. relay-only conntrack timeouts after
    // switching to exit) are written back to their snapshot or
    // kernel-default value instead of lingering tuned forever.
    // Forwarding keys are exempt (see FORWARDING_KEYS).
    let hashsize = read_conntrack_hashsize();
    let mut cutover_writes: Vec<(String, String)> = Vec::new();
    let mut cutover_kept: Vec<String> = Vec::new();
    let mut forwarding_kept: Vec<String> = Vec::new();
    for key in old_conf.keys() {
        if writable_params.contains_key(key) {
            continue;
        }
        if FORWARDING_KEYS.contains(&key.as_str()) {
            // The exit-profile note above already covers
            // ip_forward itself; listing it again here duplicated it.
            if !(is_exit && key == "net.ipv4.ip_forward") {
                if let Some(cur) = runtime.get(key) {
                    forwarding_kept.push(format!("{key}={cur}"));
                }
            }
            continue;
        }
        if params.contains_key(key) {
            // Wanted but unwritable: already in the skip list,
            // which the status warning reports; no extra note.
            continue;
        }
        let target = snapshot
            .as_ref()
            .and_then(|s| s.values.get(key).cloned())
            .or_else(|| kernel_default_value(key, hashsize));
        match target {
            Some(value) => match key_writable(key) {
                Ok(()) => cutover_writes.push((key.clone(), value)),
                // Cannot write the old-profile key back: it leaves
                // the persisted conf and keeps its runtime value.
                // That is not a partial apply of the new profile,
                // so it stays out of skipped/partial and is
                // reported once, aggregated, below.
                Err(reason) => {
                    cutover_kept.push(format!("{key}（不可写：{reason}）"));
                }
            },
            None => {
                cutover_kept.push(format!("{key}（无快照且无法推定内核默认）"));
            }
        }
    }
    if !cutover_kept.is_empty() {
        notes.push(format!(
            "旧档参数已从持久化移除，运行时保持现值（未能写回原值/推定值）：{}",
            cutover_kept.join("；")
        ));
    }
    if !forwarding_kept.is_empty() {
        notes.push(format!(
            "转发相关键保持现值不自动恢复（Docker / nft 转发共同所有）：{}",
            forwarding_kept.join(", ")
        ));
    }

    // Write phase. accept_ra first so enabling IPv6 forwarding
    // does not drop SLAAC default routes, then the rest sorted.
    let mut write_order: Vec<String> = Vec::new();
    for key in [
        "net.ipv6.conf.all.accept_ra",
        "net.ipv6.conf.default.accept_ra",
        "net.ipv6.conf.all.forwarding",
    ] {
        if writable_params.contains_key(key) {
            write_order.push(key.to_string());
        }
    }
    for key in writable_params.keys() {
        if !write_order.contains(key) {
            write_order.push(key.clone());
        }
    }

    let mut written: Vec<(String, Option<String>)> = Vec::new();
    let mut applied_params: BTreeMap<String, String> = BTreeMap::new();
    let mut algorithm_skipped: Vec<String> = Vec::new();
    let mut fatal: Option<String> = None;
    for key in &write_order {
        let value = &writable_params[key];
        if key == "net.ipv6.conf.all.forwarding" && is_nonzero_value(value) {
            // Also set accept_ra=2 on every already-up non-loopback
            // interface so enabling forwarding does not immediately
            // drop SLAAC routes; best effort, failures noted.
            if let Ok(entries) = fs::read_dir("/proc/sys/net/ipv6/conf") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if matches!(name.to_str(), Some("all" | "default" | "lo")) {
                        continue;
                    }
                    if let Err(e) = crate::root_daemon::write_proc_sys(&entry.path().join("accept_ra"), b"2\n") {
                        notes.push(format!(
                            "接口 {} accept_ra=2 写入失败: {e}",
                            name.to_string_lossy()
                        ));
                    }
                }
            }
        }
        match write_sysctl_key(key, value) {
            Ok(()) => {
                written.push((key.clone(), runtime.get(key).cloned()));
                applied_params.insert(key.clone(), value.clone());
            }
            Err(e)
                if matches!(
                    key.as_str(),
                    "net.core.default_qdisc" | "net.ipv4.tcp_congestion_control"
                ) =>
            {
                // Algorithm keys can pass the open precheck yet be
                // rejected even after the write's module-autoload
                // attempt (module not built / autoload disabled).
                // Skip with the reason and keep them out of the
                // conf; the rest of the tune is still valid and is
                // not rolled back for an algorithm-key failure.
                algorithm_skipped.push(format!("{key}={value}（{e}，保留现值）"));
            }
            Err(e) => {
                fatal = Some(format!("{key}: {e}"));
                break;
            }
        }
    }
    if fatal.is_none() {
        for (key, value) in &cutover_writes {
            match write_sysctl_key(key, value) {
                Ok(()) => written.push((key.clone(), runtime.get(key).cloned())),
                Err(e) => {
                    fatal = Some(format!("切档恢复 {key}: {e}"));
                    break;
                }
            }
        }
    }
    if let Some(err) = fatal {
        let rollback_failures = rollback_writes(&written);
        return Err(format!(
            "写入 sysctl 内核参数失败，已回滚本次已写 {} 个键、未持久化：{err}{}",
            written.len(),
            if rollback_failures.is_empty() {
                String::new()
            } else {
                format!("；回滚亦有失败：{}", rollback_failures.join("；"))
            }
        ));
    }
    if !algorithm_skipped.is_empty() {
        skipped.extend(algorithm_skipped);
    }
    if applied_params.is_empty() {
        return Err(format!(
            "没有参数成功写入，未持久化：{}",
            skipped.join("；")
        ));
    }

    // Persist exactly what landed. No `sysctl -p` afterwards: the
    // runtime values were written directly above, so re-applying
    // the file is redundant, and its failure previously turned a
    // successful apply into a reported failure (or vice versa).
    let mut content = format!("# Generated by flyx-agent (profile={normalized_profile})\n");
    if !skipped.is_empty() {
        let skipped_keys: Vec<&str> = skipped
            .iter()
            .map(|entry| {
                entry
                    .split(['（', '='])
                    .next()
                    .unwrap_or(entry.as_str())
                    .trim()
            })
            .collect();
        content.push_str(&format!("# flyx-skipped: {}\n", skipped_keys.join(",")));
    }
    for (k, v) in &applied_params {
        content.push_str(&format!("{k} = {v}\n"));
    }
    // Write the new conf name and sync the legacy mirror, or
    // fall back to the legacy name with a migration-pending
    // note when the unit does not allow the new file yet.
    match persist_tune_conf_to(
        Path::new(SYSCTL_CONF_PATH),
        Path::new(LEGACY_SYSCTL_CONF_PATH),
        content.as_bytes(),
    ) {
        Ok(persist_notes) => notes.extend(persist_notes),
        Err(e) => {
            let rollback_failures = rollback_writes(&written);
            return Err(format!(
                "持久化调优配置失败，已回滚运行时改动：{e}{}",
                if rollback_failures.is_empty() {
                    String::new()
                } else {
                    format!("；回滚亦有失败：{}", rollback_failures.join("；"))
                }
            ));
        }
    }

    // Conntrack hash buckets: raising nf_conntrack_max without
    // hashsize lengthens lookup chains. hashsize is a module
    // parameter (root/CAP_SYS_ADMIN, not persisted by sysctl.d),
    // so try to raise it when writable and say so either way when
    // the ratio is bad.
    if let Some(max) = applied_params
        .get("net.netfilter.nf_conntrack_max")
        .and_then(|v| v.parse::<u64>().ok())
    {
        if let Some(current_hashsize) = read_conntrack_hashsize() {
            let desired = (max / 4).clamp(16384, 262_144);
            if current_hashsize < desired {
                match fs::write(CONNTRACK_HASHSIZE_PATH, format!("{desired}\n")) {
                    Ok(()) => notes.push(format!(
                        "nf_conntrack hashsize 已由 {current_hashsize} 提升到 {desired}（运行时生效，重启后回内核默认，状态页会再提示）"
                    )),
                    // Failure with a bad ratio is reported once by
                    // the status hashsize warning; no duplicate note.
                    Err(_) => {}
                }
            }
        }
    }

    // No partial note: the status skipped warning already lists
    // the unwritten/unpersisted keys.
    let partial = !skipped.is_empty();
    Ok(build_tune_status(notes, partial, &skipped))
}

/// One planned restore write: where the target value came from is
/// part of the report, because a kernel-default estimate must
/// never be presented as the machine's original value.
#[derive(Debug, PartialEq)]
enum RestoreSource {
    Snapshot,
    KernelDefault,
    NoDefault,
}

fn plan_restore(
    keys: &[String],
    snapshot: Option<&TuneSnapshot>,
    conntrack_hashsize: Option<u64>,
) -> Vec<(String, Option<String>, RestoreSource)> {
    keys.iter()
        .map(|key| {
            if let Some(value) = snapshot.and_then(|s| s.values.get(key)) {
                (key.clone(), Some(value.clone()), RestoreSource::Snapshot)
            } else if let Some(value) = kernel_default_value(key, conntrack_hashsize) {
                (key.clone(), Some(value), RestoreSource::KernelDefault)
            } else {
                (key.clone(), None, RestoreSource::NoDefault)
            }
        })
        .collect()
}

pub async fn restore_tune() -> Result<serde_json::Value, String> {
    // Union of both persisted files (mirror or divergent):
    // legacy-only keys restore too, never silently stranded.
    let conf_files = read_tune_conf_files();
    let conf = conf_files.conf.clone();
    let unreadable_notes: Vec<String> = conf_files
        .unreadable()
        .into_iter()
        .map(|(path, err)| {
            format!(
                "调优持久化文件 {path} 存在但不可读（{err}），其中键无法核对；恢复按可读文件与快照的并集执行并尝试清空两文件"
            )
        })
        .collect();
    let (snapshot, snapshot_corrupt) = match load_snapshot() {
        SnapshotState::Present(s) => (Some(s), None),
        SnapshotState::Missing => (None, None),
        SnapshotState::Corrupt(e) => (None, Some(e)),
    };

    // Restore the union of the current conf keys and the full
    // snapshot key set: profile-switch/cutover/skipped keys and
    // keys manually removed from the conf may still hold tuned
    // runtime values and must be written back too.
    let keys: Vec<String> = restore_key_set(&conf, snapshot.as_ref());
    if keys.is_empty() {
        // Even with no effective conf keys, clear both persisted
        // files: a legacy residue (or comment/unknown-only file)
        // must not resurrect a tune at the next boot or startup
        // migration.
        let had_residue =
            conf_files.new_state.has_residue() || conf_files.legacy_state.has_residue();
        let clear_result = clear_tune_conf_files();
        if let Some(e) = &snapshot_corrupt {
            let mut notes = unreadable_notes.clone();
            notes.push(format!(
                "无调优持久化配置，但调优快照损坏（{e}），未改动运行时参数；快照保留供检查"
            ));
            if let Err(clear_err) = clear_result {
                notes.push(format!(
                    "清空调优持久化配置未完成（重启后可能重新加载）：{clear_err}"
                ));
            }
            return Ok(build_tune_status(notes, true, &[]));
        }
        // A legacy snapshot with no originals and no conf keys is
        // dead state: clear it so the next apply captures fresh
        // originals instead of forever estimating defaults.
        let mut notes = unreadable_notes.clone();
        notes.push(
            "无 FLYX 调优持久化配置，未改动任何运行时参数（不再执行 sysctl --system 全量重载）"
                .to_string(),
        );
        let mut partial = !unreadable_notes.is_empty();
        match clear_result {
            Ok(()) if had_residue => {
                notes.push("已清空新旧调优持久化文件残留".to_string());
            }
            Ok(()) => {}
            Err(e) => {
                partial = true;
                notes.push(format!(
                    "清空调优持久化配置未完成（重启后可能重新加载）：{e}"
                ));
            }
        }
        if snapshot.is_some() {
            match fs::remove_file(snapshot_path()) {
                Ok(()) => notes.push("已清除无原始值的旧调优快照标记".to_string()),
                Err(e) => {
                    partial = true;
                    notes.push(format!("清除旧调优快照标记失败: {e}"));
                }
            }
        }
        return Ok(build_tune_status(notes, partial, &[]));
    }

    let mut notes: Vec<String> = unreadable_notes.clone();
    let (keys, unknown_keys): (Vec<String>, Vec<String>) = keys
        .into_iter()
        .partition(|k| MANAGED_TUNE_KEYS.contains(&k.as_str()));
    if !unknown_keys.is_empty() {
        notes.push(format!(
            "持久化配置含非 FLYX 受管键（{}），未改动其运行时值，清空配置后重启不再加载",
            unknown_keys.join(", ")
        ));
    }
    let legacy = snapshot.as_ref().is_some_and(|s| s.legacy_no_original);
    let plan = plan_restore(&keys, snapshot.as_ref(), read_conntrack_hashsize());
    let docker = docker_present();
    let mut failures: Vec<String> = Vec::new();
    let mut restored = 0usize;
    let mut from_snapshot = 0usize;
    let mut from_default: Vec<String> = Vec::new();
    let mut docker_guard: Vec<String> = Vec::new();
    let mut nodefault_skipped: Vec<String> = Vec::new();
    for (key, target, source) in &plan {
        let Some(value) = target else {
            // NoDefault (only nf_conntrack_max without a readable
            // hashsize): keep the current value and finish as a
            // partial restore with the conf cleared, instead of
            // erroring forever with conf+snapshot retained.
            nodefault_skipped.push(key.clone());
            continue;
        };
        // Never pull forwarding out from under a running Docker:
        // skip with an explicit note, everything else still
        // restores and the conf is cleared.
        if docker
            && FORWARDING_KEYS.contains(&key.as_str())
            && is_zero_value(value)
            && read_proc_sys(key).is_some_and(|cur| is_nonzero_value(&cur))
        {
            docker_guard.push(format!("{key} 保持 1（检测到 Docker）"));
            continue;
        }
        match write_sysctl_key(key, value) {
            Ok(()) => {
                restored += 1;
                match source {
                    RestoreSource::Snapshot => from_snapshot += 1,
                    RestoreSource::KernelDefault => {
                        from_default.push(format!("{key}={value}"))
                    }
                    RestoreSource::NoDefault => {}
                }
            }
            Err(e) => failures.push(format!("{key} 写回 {value} 失败: {e}")),
        }
    }
    if !failures.is_empty() {
        // Any failure means restore did not complete: report it as
        // an error and keep conf + snapshot so the state stays
        // visible and the restore can be retried. The old code
        // cleared the conf, swallowed sysctl --system errors and
        // always reported success while tuned values stayed live.
        return Err(format!(
            "恢复原配置未完成：已写回 {restored} 个键，{} 个失败（持久化配置与快照保留，可修复后重试）：{}",
            failures.len(),
            failures.join("；")
        ));
    }

    // Truncate both persisted files in place instead of
    // deleting: unlink needs a writable parent dir, which the
    // unit deliberately does not grant (see
    // write_tune_conf_in_place), and the empty files must remain
    // for the next apply/mirror sync. Clearing only one file
    // would let the other (mirror or residue) resurrect the
    // tune at boot — including after a downgrade, where the old
    // agent's restore only clears the legacy name and a
    // leftover 99-zz- file must be removed manually or by
    // re-running the new install script (see CHANGELOG).
    clear_tune_conf_files().map_err(|e| {
        format!("运行时参数已恢复，但清空调优持久化配置未完成（重启后调优可能重新加载）：{e}")
    })?;
    // Estimated defaults and untouched unknown keys are partial
    // restores, said plainly — never a clean "restored original".
    let mut partial = !unreadable_notes.is_empty()
        || !docker_guard.is_empty()
        || !nodefault_skipped.is_empty()
        || snapshot_corrupt.is_some()
        || !from_default.is_empty()
        || !unknown_keys.is_empty();
    if snapshot.is_some() {
        if docker_guard.is_empty()
            && nodefault_skipped.is_empty()
            && snapshot_corrupt.is_none()
        {
            // Delete only after a restore that actually wrote
            // every key back. Docker-guarded keys need the
            // snapshot for a later retry; NoDefault keys need it
            // retained so the next apply does not capture their
            // still-tuned runtime value as the "original".
            if let Err(e) = fs::remove_file(snapshot_path()) {
                partial = true;
                notes.push(format!("删除调优快照失败（不影响已恢复的运行时值）: {e}"));
            }
        } else {
            if !docker_guard.is_empty() {
                notes.push(
                    "调优快照保留（仍有未写回的转发键），可再次执行恢复重试".to_string(),
                );
            }
            if !nodefault_skipped.is_empty() {
                notes.push(
                    "调优快照保留，避免下次应用把未写回参数的现值误记为原值；再次执行恢复不会写回无法推定的键，需手动 sysctl 调整，或重新应用调优后在 hashsize 可读时再恢复"
                        .to_string(),
                );
            }
        }
    }
    if from_snapshot > 0 {
        notes.push(format!(
            "已按首次调优前快照逐键写回 {from_snapshot} 个参数原值"
        ));
    }
    if !from_default.is_empty() {
        notes.push(format!(
            "以下 {} 个参数{}，已写入内核默认推定值（未必是本机原值）：{}",
            from_default.len(),
            if legacy {
                "在快照功能上线前已被调优、无原始值记录"
            } else {
                "无快照记录"
            },
            from_default.join(", ")
        ));
    }
    if !docker_guard.is_empty() {
        notes.push(format!(
            "以下转发键未写回 0、保持现值，如确认无需转发请自行关闭：{}",
            docker_guard.join("；")
        ));
    }
    if !nodefault_skipped.is_empty() {
        notes.push(format!(
            "以下参数无快照且无法推定内核默认，未写回、保持现值：{}",
            nodefault_skipped.join(", ")
        ));
    }
    Ok(build_tune_status(notes, partial, &[]))
}

// ---------------------------------------------------------------------
// Startup migration + reapply
// ---------------------------------------------------------------------

/// Validate a value read back from our own persisted conf before
/// reapplying it at startup. Managed keys only, with typed
/// ranges. Differences from panel-input validation
/// (`validate_sysctl_entry`): accept_ra is agent-managed and
/// allows 0/1/2; congestion control is not gated on the kernel's
/// available list (tcp_bbr may simply not be loaded yet — the
/// write autoloads it, as in apply); ceiling keys accept the
/// higher host values apply deliberately preserves instead of
/// downgrading, up to a generous sanity bound.
pub(crate) fn validate_persisted_managed_entry(key: &str, value: &str) -> Result<(), String> {
    if !MANAGED_TUNE_KEYS.contains(&key) {
        return Err(format!("非 FLYX 受管键: {key}"));
    }
    if !is_valid_sysctl_value(value) {
        return Err(format!("sysctl {key} 值格式无效: {value:?}"));
    }
    let ok = match key {
        "net.ipv6.conf.all.accept_ra" | "net.ipv6.conf.default.accept_ra" => {
            parse_uint_in(value, 0, 2).is_some()
        }
        "net.ipv4.tcp_congestion_control" => !value.contains(' '),
        // Preserved host ceilings (see CEILING_KEYS): wider caps
        // than panel input, still bounded against garbage.
        "net.core.rmem_max" | "net.core.wmem_max" => {
            parse_uint_in(value, 1024, 1 << 36).is_some()
        }
        "net.core.somaxconn" | "net.ipv4.tcp_max_syn_backlog"
        | "net.core.netdev_max_backlog" => {
            parse_uint_in(value, 128, u64::from(u32::MAX)).is_some()
        }
        "net.netfilter.nf_conntrack_max" => {
            parse_uint_in(value, 1024, u64::from(u32::MAX)).is_some()
        }
        "net.netfilter.nf_conntrack_tcp_timeout_established" => {
            parse_uint_in(value, 60, u64::from(u32::MAX)).is_some()
        }
        "net.ipv4.tcp_rmem" | "net.ipv4.tcp_wmem" => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            parts.len() == 3
                && parts
                    .iter()
                    .map(|p| parse_uint_in(p, 256, 1 << 36))
                    .collect::<Option<Vec<_>>>()
                    .is_some_and(|n| n[0] <= n[1] && n[1] <= n[2])
        }
        _ => return validate_sysctl_entry(key, value),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("sysctl {key} 值超出允许范围: {value:?}"))
    }
}

/// Root daemon enforcement for `/proc/sys` writes: the daemon path
/// allowlist plus the same typed/range validation used for FLYX tune
/// values, so a compromised agent cannot bypass agent-side validation
/// with raw SysctlWrite RPCs.
pub(crate) fn validate_daemon_sysctl_write(path: &str, value: &str) -> Result<(), String> {
    if !sysctl_path_allowed_for_daemon(path) {
        return Err(format!("sysctl 路径不在允许范围内: {path}"));
    }
    if let Some(rest) = path.strip_prefix("/proc/sys/net/ipv6/conf/") {
        if let Some(iface) = rest.strip_suffix("/accept_ra") {
            if iface == "all" || iface == "default" {
                return validate_persisted_managed_entry(
                    &format!("net.ipv6.conf.{iface}.accept_ra"),
                    value,
                );
            }
            return if matches!(value, "0" | "1" | "2") {
                Ok(())
            } else {
                Err(format!("sysctl {path} 值超出允许范围: {value:?}"))
            };
        }
    }
    let key = MANAGED_TUNE_KEYS
        .iter()
        .find(|key| proc_sys_path(key) == path)
        .ok_or_else(|| format!("sysctl 路径不在允许范围内: {path}"))?;
    validate_persisted_managed_entry(key, value)
}

struct StartupReapplyPlan {
    /// (key, value) writes in execution order: accept_ra before
    /// IPv6 forwarding, then the rest sorted.
    writes: Vec<(String, String)>,
    /// Human-readable reasons for keys deliberately not written
    /// (unknown/illegal persisted entries, absent kernel keys,
    /// Docker forwarding guard). Logged, never fatal.
    skipped: Vec<String>,
}

/// Pure core of the startup reapply: only keys whose runtime
/// value differs from the persisted tune are written, so a
/// normal boot where sysctl.d already applied the conf is a
/// no-op. This is the backstop for boot paths that still land
/// after the tune conf — procps `sysctl --system` reading
/// /etc/sysctl.conf last, or a sysctl.d file sorting after
/// 99-zz-flyx-tune.conf — without modifying any user file.
fn plan_startup_reapply(
    conf: &BTreeMap<String, String>,
    runtime: &HashMap<String, String>,
    docker: bool,
) -> StartupReapplyPlan {
    let mut ordered_keys: Vec<&str> = Vec::new();
    for key in [
        "net.ipv6.conf.all.accept_ra",
        "net.ipv6.conf.default.accept_ra",
        "net.ipv6.conf.all.forwarding",
    ] {
        if conf.contains_key(key) {
            ordered_keys.push(key);
        }
    }
    for key in conf.keys() {
        if !ordered_keys.contains(&key.as_str()) {
            ordered_keys.push(key.as_str());
        }
    }

    let mut writes = Vec::new();
    let mut skipped = Vec::new();
    for key in ordered_keys {
        let value = &conf[key];
        if let Err(reason) = validate_persisted_managed_entry(key, value) {
            skipped.push(format!("{key}={value}（{reason}）"));
            continue;
        }
        let Some(current) = runtime.get(key) else {
            skipped.push(format!("{key}（内核无此键或不可读）"));
            continue;
        };
        if values_equal(current, value) {
            continue;
        }
        // Forwarding=0 is never written over a live non-zero at
        // startup: ip_forward/IPv6 forwarding have other owners
        // (Docker, and nft_forward's ensure_ip_forwarding, which
        // runs right after this hook and would flip it back to
        // 1 — writing 0 first only flaps forwarding and can
        // drop transit traffic in between). The persisted 0
        // stays visible as drift in status; an explicit apply
        // still writes it. accept_ra=0 gets the same guard when
        // Docker is present (restore parity: FORWARDING_KEYS).
        let forwarding_switch = matches!(
            key,
            "net.ipv4.ip_forward" | "net.ipv6.conf.all.forwarding"
        );
        let accept_ra = matches!(
            key,
            "net.ipv6.conf.all.accept_ra" | "net.ipv6.conf.default.accept_ra"
        );
        if is_zero_value(value)
            && is_nonzero_value(current)
            && (forwarding_switch || (docker && accept_ra))
        {
            skipped.push(format!(
                "{key}={value}（当前 {current}，转发由 Docker / nft 转发共同所有，启动重应用不写 0 以免抖动；如确认无需转发请重新应用调优或手动关闭）"
            ));
            continue;
        }
        writes.push((key.to_string(), value.clone()));
    }
    StartupReapplyPlan { writes, skipped }
}

/// Whether startup must ensure per-interface accept_ra=2:
/// persisted IPv6 forwarding on plus accept_ra=2 persisted
/// (all or default). Checked unconditionally, not only when
/// the global keys differ — boot loading may have applied the
/// globals while an interface that came up later (or a
/// per-interface override) still sits at accept_ra=1, which
/// drops SLAAC default routes once forwarding is on.
fn should_ensure_per_interface_accept_ra(conf: &BTreeMap<String, String>) -> bool {
    conf.get("net.ipv6.conf.all.forwarding")
        .is_some_and(|v| is_nonzero_value(v))
        && ["net.ipv6.conf.all.accept_ra", "net.ipv6.conf.default.accept_ra"]
            .iter()
            .any(|k| conf.get(*k).is_some_and(|v| numeric_value_eq(v, 2)))
}

/// accept_ra=2 on every already-up non-loopback interface
/// whose current value differs. Best effort; failures logged.
fn ensure_per_interface_accept_ra() {
    let Ok(entries) = fs::read_dir("/proc/sys/net/ipv6/conf") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if matches!(name.to_str(), Some("all" | "default" | "lo")) {
            continue;
        }
        let path = entry.path().join("accept_ra");
        let current = fs::read_to_string(&path).unwrap_or_default();
        if numeric_value_eq(&current, 2) {
            continue;
        }
        if let Err(e) = crate::root_daemon::write_proc_sys(&path, b"2\n") {
            warn!(
                interface = %name.to_string_lossy(),
                error = %e,
                "per-interface accept_ra=2 write failed"
            );
        }
    }
}

/// Best-effort migration/mirror sync of the persisted tune:
/// the union of both files' managed keys (conflict winner by
/// mtime, unknown keys dropped and logged, header/skipped
/// marker preserved from managed files only) is written to
/// the new name and mirrored byte-identically to the legacy
/// name, so a downgraded old agent still reads the tune.
/// Unknown-key-only files (no managed key anywhere) are
/// cleared, matching the install scripts' merge producing an
/// empty conf — otherwise status would promise a discard the
/// startup migration never performs and the unknown keys
/// would keep loading at boot. Failure to write the new file
/// (unit still only allows the legacy file, read-only parent)
/// leaves the legacy file untouched as the effective fallback
/// — the mirror logic must never break the rollback path.
/// A mirror-write failure after the new file landed is logged;
/// the new file stays authoritative.
fn migrate_tune_conf_at(new_path: &Path, legacy_path: &Path) {
    // A symlinked/non-regular conf, or a hardlink to a third
    // file (nlink > 1 without new/legacy being the same inode),
    // makes copy/mirror writes destructive outside the tune
    // files. Leave both untouched; the reapply below still
    // reads the union.
    let same_inode = same_physical_file(new_path, legacy_path);
    for path in [new_path, legacy_path] {
        if path_is_symlink(path) || path_is_non_regular(path) {
            warn!(
                path = %path.display(),
                "tune conf is a symlink or non-regular file; skipping conf migration/mirror sync"
            );
            return;
        }
        if path_nlink(path).is_some_and(|n| n > 1 && !(same_inode && n == 2)) {
            warn!(
                path = %path.display(),
                "tune conf has multiple hard links; skipping conf migration/mirror sync"
            );
            return;
        }
    }
    let files = read_tune_conf_files_at(new_path, legacy_path);
    // An unreadable file must not be treated as empty: syncing
    // the mirror from the readable side could destroy the only
    // copy of keys the unreadable side holds.
    for (path, err) in files.unreadable() {
        warn!(
            path,
            error = err,
            "tune conf exists but is unreadable; skipping conf migration/mirror sync"
        );
    }
    if !files.unreadable().is_empty() {
        return;
    }
    let Some(content) = sanitized_tune_conf_content(&files) else {
        // No managed key in either file. Unknown keys here are
        // not a tune; clear both files so they stop loading at
        // boot (the install scripts' awk merge does the same:
        // empty merge output written to both names). Comment/
        // header/skipped-only residue goes with them — it must
        // not revive over a later real tune. A clear failure
        // is logged and leaves that file for status/restore
        // to report.
        if !files.unknown_keys.is_empty() {
            warn!(
                keys = %files.unknown_keys.join(", "),
                "dropping unknown-key-only tune conf residue during migration"
            );
            if same_inode {
                if let Err(e) = truncate_conf_if_exists(new_path, true) {
                    warn!(
                        path = %new_path.display(),
                        error = %e,
                        "failed to clear unknown-key-only tune conf"
                    );
                }
            } else {
                for path in [new_path, legacy_path] {
                    if let Err(e) = truncate_conf_if_exists(path, false) {
                        warn!(
                            path = %path.display(),
                            error = %e,
                            "failed to clear unknown-key-only tune conf"
                        );
                    }
                }
            }
        }
        return;
    };
    if files.divergent() {
        info!(
            divergence = %divergent_description(&files),
            "tune conf files diverge; migrating by managed-key union with mtime conflict winner"
        );
    }
    if !files.unknown_keys.is_empty() {
        warn!(
            keys = %files.unknown_keys.join(", "),
            "dropping non-managed keys from tune conf during migration/mirror sync"
        );
    }
    if same_inode {
        if files.new_state.text() != Some(content.as_str()) {
            match write_tune_conf_in_place_inner(new_path, content.as_bytes(), true) {
                Ok(()) => info!(
                    path = %new_path.display(),
                    "sanitized shared-inode tune conf (new/legacy are the same file)"
                ),
                Err(e) => warn!(
                    path = %new_path.display(),
                    error = %e,
                    "failed to sanitize shared-inode tune conf"
                ),
            }
        }
        return;
    }
    // Early return only when BOTH files already hold the
    // sanitized content byte-for-byte. Mirror consistency is
    // judged on managed keys alone, so a legacy file with the
    // same managed keys plus unknown keys or a different
    // header is "consistent" yet still carries residue that
    // loads at boot; gating on the new file alone would leave
    // that residue in place forever.
    if files.new_state.text() == Some(content.as_str())
        && files.legacy_state.text() == Some(content.as_str())
    {
        return;
    }
    if let Err(e) = write_tune_conf_in_place(new_path, content.as_bytes()) {
        warn!(
            from = %legacy_path.display(),
            to = %new_path.display(),
            error = %e,
            advice = %persist_failure_advice(new_path, &e),
            "tune conf migration failed; existing conf files remain effective (union/mtime winner on read, startup reapply enforces it)"
        );
        return;
    }
    match write_tune_conf_in_place(legacy_path, content.as_bytes()) {
        Ok(()) => info!(
            new = %new_path.display(),
            legacy = %legacy_path.display(),
            legacy_only = %files.legacy_only_keys.join(","),
            new_only = %files.new_only_keys.join(","),
            differing = %files.differing_keys.join(","),
            legacy_wins_conflict = files.legacy_wins_conflict,
            "migrated persisted tune conf and synced legacy mirror"
        ),
        Err(e) => warn!(
            path = %legacy_path.display(),
            error = %e,
            advice = %persist_failure_advice(legacy_path, &e),
            "failed to sync legacy tune conf mirror; new conf holds the union/winner content, downgrade may read stale tune"
        ),
    }
}

fn migrate_tune_conf_on_startup() {
    migrate_tune_conf_at(
        Path::new(SYSCTL_CONF_PATH),
        Path::new(LEGACY_SYSCTL_CONF_PATH),
    );
}

/// Agent startup hook: migrate/mirror-sync the persisted tune
/// conf if needed, then reapply its managed keys whose runtime
/// values differ. Covers boot-time overrides that load after
/// the tune conf (procps reading /etc/sysctl.conf last, a
/// later-sorting sysctl.d file) without touching user files.
/// Every failure is logged only — this must never block agent
/// startup.
pub fn reapply_persisted_tune_on_startup() {
    migrate_tune_conf_on_startup();

    let files = read_tune_conf_files();
    for (path, err) in files.unreadable() {
        warn!(
            path,
            error = err,
            "startup tune reapply: persisted conf unreadable, reapplying readable union only"
        );
    }
    if !files.has_managed() {
        return;
    }
    if files.divergent() {
        // Migration could not sync the mirror (e.g. unit does
        // not allow the new file yet): the reapply below still
        // enforces the union with the mtime conflict winner,
        // so a downgrade-era legacy rewrite is not overridden
        // by the stale new file at runtime.
        warn!(
            divergence = %divergent_description(&files),
            "startup tune reapply: conf files still divergent after migration attempt; reapplying union with mtime conflict winner"
        );
    }
    let conf = &files.conf;
    let mut runtime: HashMap<String, String> = HashMap::new();
    for key in conf.keys() {
        if let Some(v) = read_proc_sys(key) {
            runtime.insert(key.clone(), v);
        }
    }
    let plan = plan_startup_reapply(conf, &runtime, docker_present());
    for skipped in &plan.skipped {
        warn!(key = %skipped, "startup tune reapply skipped persisted key");
    }
    // Unconditional per-interface accept_ra when the persisted
    // tune forwards IPv6 with accept_ra=2, before any forwarding
    // write below; the write loop's own per-interface pass then
    // only covers forwarding writes without a persisted
    // accept_ra=2.
    let mut per_interface_done = false;
    if should_ensure_per_interface_accept_ra(conf) {
        ensure_per_interface_accept_ra();
        per_interface_done = true;
    }
    let mut written = 0usize;
    let mut failures = 0usize;
    for (key, value) in &plan.writes {
        if !per_interface_done
            && key == "net.ipv6.conf.all.forwarding"
            && is_nonzero_value(value)
        {
            // Mirror apply: accept_ra=2 on every already-up
            // non-loopback interface before enabling forwarding,
            // so SLAAC default routes survive. Best effort.
            ensure_per_interface_accept_ra();
            per_interface_done = true;
        }
        match write_sysctl_key(key, value) {
            Ok(()) => written += 1,
            Err(e) => {
                failures += 1;
                warn!(
                    key = %key,
                    value = %value,
                    error = %e,
                    "startup tune reapply write failed"
                );
            }
        }
    }
    if written > 0 || failures > 0 || !plan.skipped.is_empty() {
        info!(
            written,
            failures,
            skipped = plan.skipped.len(),
            source = ?files.source,
            "startup tune reapply finished"
        );
    }
}

/// Persist the tune conf by truncating the existing file in
/// place. Production paths under /etc/sysctl.d are root-owned and
/// not writable by the agent: those writes go through the root
/// daemon's typed TuneConf RPC (managed keys/values validated on
/// the daemon side), which rewrites the pre-created file in
/// place. Temp paths used by tests keep the direct-write path.
/// A symlinked/non-regular conf is refused, and so is a file
/// with extra hard links (nlink > 1), whose other name would
/// silently change too, unless the caller verified the extra
/// link is exactly the other tune file (`allow_shared_inode`).
fn write_tune_conf_in_place(path: &Path, content: &[u8]) -> std::io::Result<()> {
    write_tune_conf_in_place_inner(path, content, false)
}

fn write_tune_conf_in_place_inner(
    path: &Path,
    content: &[u8],
    allow_shared_inode: bool,
) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    if let Some(path_str) = path.to_str() {
        if is_tune_conf_path(path_str) {
            let text = std::str::from_utf8(content).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "调优持久化配置不是 UTF-8",
                )
            })?;
            return crate::root_daemon::tune_conf_write_sync(path_str, text)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} 不是真实文件，拒绝写入", path.display()),
            ));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    // Check the opened file (not just the path) before
    // truncating: a hardlink swapped in after the path check
    // must not be clobbered through this name.
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} 不是真实文件，拒绝写入", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 && !allow_shared_inode {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} 有 {} 个硬链接，拒绝写入以免影响其他文件",
                    path.display(),
                    meta.nlink()
                ),
            ));
        }
    }
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(content)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Best effort: a root-owned conf from a legacy install may
        // be writable via group/other bits but not chmod-able.
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn is_valid_sysctl_key(k: &str) -> bool {
    ALLOWED_TUNE_KEYS.contains(&k.trim())
}

fn is_valid_sysctl_value(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '\t' | '.' | '_' | '-'))
}

fn parse_uint_in(v: &str, lo: u64, hi: u64) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<u64>().ok().filter(|n| (lo..=hi).contains(n))
}

/// Per-key typed validation. The generic charset check alone let
/// through values the kernel rejects (`ip_forward=999999`,
/// `tcp_congestion_control=xyz`, `tcp_rmem=1`) or that are dangerous
/// if accepted (`rmem_max` near u64 max). Ranges are generous
/// operational bounds, not tuning opinions.
fn validate_sysctl_entry(key: &str, value: &str) -> Result<(), String> {
    if !is_valid_sysctl_key(key) {
        return Err(format!("不允许的 sysctl 键: {key}"));
    }
    if !is_valid_sysctl_value(value) {
        return Err(format!("sysctl {key} 值格式无效: {value:?}"));
    }
    let ok = match key {
        // Boolean switches.
        "net.ipv4.ip_forward" | "net.ipv6.conf.all.forwarding"
        | "net.ipv4.tcp_slow_start_after_idle"
        | "net.netfilter.nf_conntrack_tcp_be_liberal" => parse_uint_in(value, 0, 1).is_some(),
        "net.ipv4.tcp_tw_reuse" => parse_uint_in(value, 0, 2).is_some(),
        // Small enums. tcp_fastopen is client|server bits only;
        // the extra kernel flags (NO_COOKIE etc.) are not tuning
        // surface we expose.
        "net.ipv4.tcp_fastopen" => parse_uint_in(value, 0, 3).is_some(),
        "net.ipv4.tcp_mtu_probing" => parse_uint_in(value, 0, 2).is_some(),
        // Byte/count ceilings: at most 1 GiB buffers, sane table sizes.
        "net.core.rmem_max" | "net.core.wmem_max" => {
            parse_uint_in(value, 1024, 1 << 30).is_some()
        }
        "net.core.somaxconn" | "net.ipv4.tcp_max_syn_backlog"
        | "net.core.netdev_max_backlog" => parse_uint_in(value, 128, 1_048_576).is_some(),
        "net.netfilter.nf_conntrack_max" => {
            parse_uint_in(value, 1024, 67_108_864).is_some()
        }
        "net.netfilter.nf_conntrack_tcp_timeout_established" => {
            parse_uint_in(value, 60, 432_000).is_some()
        }
        "net.netfilter.nf_conntrack_tcp_timeout_time_wait"
        | "net.netfilter.nf_conntrack_tcp_timeout_fin_wait"
        | "net.netfilter.nf_conntrack_tcp_timeout_close_wait" => {
            parse_uint_in(value, 1, 600).is_some()
        }
        "net.ipv4.tcp_fin_timeout" => parse_uint_in(value, 1, 3600).is_some(),
        "net.ipv4.tcp_keepalive_time" => parse_uint_in(value, 1, 86400).is_some(),
        "net.ipv4.tcp_keepalive_intvl" => parse_uint_in(value, 1, 3600).is_some(),
        "net.ipv4.tcp_keepalive_probes" => parse_uint_in(value, 1, 100).is_some(),
        // Kernel-reported snapshots can carry the full u32 range
        // (e.g. tcp_notsent_lowat=4294967295 means "unlimited").
        "net.ipv4.tcp_notsent_lowat" => {
            parse_uint_in(value, 0, u64::from(u32::MAX)).is_some()
        }
        // "min default max" triples, non-decreasing.
        "net.ipv4.tcp_rmem" | "net.ipv4.tcp_wmem" => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            parts.len() == 3
                && parts
                    .iter()
                    .map(|p| parse_uint_in(p, 256, u64::from(u32::MAX)))
                    .collect::<Option<Vec<_>>>()
                    .is_some_and(|n| n[0] <= n[1] && n[1] <= n[2])
        }
        // Qdiscs we are willing to make the system default; an
        // arbitrary token would either fail the write or install
        // a scheduler nobody reviewed.
        "net.core.default_qdisc" => matches!(
            value,
            "fq" | "fq_codel" | "cake" | "pfifo_fast" | "noqueue" | "bfq"
        ),
        // Congestion control must be in the kernel's available
        // list when that list is readable.
        "net.ipv4.tcp_congestion_control" => {
            !value.contains(' ')
                && fs::read_to_string(
                    "/proc/sys/net/ipv4/tcp_available_congestion_control",
                )
                .map(|avail| avail.split_whitespace().any(|a| a == value))
                .unwrap_or(true)
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!("sysctl {key} 值超出允许范围: {value:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_allowlist_blocks_unsafe_keys_and_invalid_values() {
        assert!(is_valid_sysctl_key("net.core.default_qdisc"));
        assert!(is_valid_sysctl_key("net.ipv4.tcp_rmem"));
        assert!(!is_valid_sysctl_key("net.ipv4.conf.all.route_localnet"));
        assert!(!is_valid_sysctl_key("kernel.core_pattern"));
        // accept_ra is agent-managed only, never panel-supplied.
        assert!(!is_valid_sysctl_key("net.ipv6.conf.all.accept_ra"));
        assert!(MANAGED_TUNE_KEYS.contains(&"net.ipv6.conf.all.accept_ra"));

        assert!(is_valid_sysctl_value("bbr"));
        assert!(is_valid_sysctl_value("4096 87380 6291456"));
        assert!(!is_valid_sysctl_value(""));
        assert!(!is_valid_sysctl_value("1\nkernel.core_pattern=|/tmp/x"));
        assert!(!is_valid_sysctl_value("1;id"));
    }

    #[test]
    fn restore_values_accept_u32_max_and_tab_separated_vectors() {
        assert!(validate_persisted_managed_entry(
            "net.ipv4.tcp_notsent_lowat",
            "4294967295"
        )
        .is_ok());
        assert!(validate_persisted_managed_entry(
            "net.ipv4.tcp_rmem",
            "4096\t87380\t6291456"
        )
        .is_ok());
        assert!(validate_sysctl_entry(
            "net.ipv4.tcp_wmem",
            "4096\t16384\t4194304"
        )
        .is_ok());
        assert!(validate_persisted_managed_entry(
            "net.ipv4.tcp_notsent_lowat",
            "4294967296"
        )
        .is_err());
    }

    #[test]
    fn tune_conf_content_validator_allows_only_managed_keys() {
        assert!(is_tune_conf_path(SYSCTL_CONF_PATH));
        assert!(is_tune_conf_path(LEGACY_SYSCTL_CONF_PATH));
        assert!(!is_tune_conf_path("/etc/sysctl.d/99-evil.conf"));
        let good = "# Generated by flyx-agent (profile=relay)\n# flyx-skipped: x\nnet.ipv4.ip_forward = 1\nnet.ipv4.tcp_rmem = 4096\t87380\t6291456\nnet.ipv4.tcp_notsent_lowat = 4294967295\n";
        assert!(validate_tune_conf_content(good).is_ok());
        assert!(validate_tune_conf_content("").is_ok());
        assert!(validate_tune_conf_content("net.ipv4.ip_forward = 1\n").is_ok());
        for bad in [
            "kernel.core_pattern = |/tmp/x\n",
            "net.ipv4.ip_forward = 999\n",
            "net.ipv4.ip_forward = 1\nnet.ipv4.ip_forward = 0\n",
            "net.ipv4.ip_forward\n",
            "net.ipv4.tcp_rmem = 1\n",
            "net.ipv4.ip_forward = 1\u{0}\n",
        ] {
            assert!(validate_tune_conf_content(bad).is_err(), "accepted {bad:?}");
        }
        let huge = format!("# {}\n", "x".repeat(65 * 1024));
        assert!(validate_tune_conf_content(&huge).is_err());
    }

    #[test]
    fn tune_conf_written_in_place() {
        // Same inode across writes (no tmp+rename): under the
        // unit's single-file ReadWritePaths the parent dir is
        // read-only, so only in-place truncate can persist.
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!(
            "flyx-tune-inplace-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("99-flyx-tune.conf");
        write_tune_conf_in_place(&path, b"net.ipv4.ip_forward = 1\n").unwrap();
        let ino = fs::metadata(&path).unwrap().ino();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        write_tune_conf_in_place(&path, b"").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), ino);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        // No tmp litter in the parent dir.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        // Symlinked conf refused, target untouched.
        let target = dir.join("target");
        fs::write(&target, b"keep").unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(write_tune_conf_in_place(&path, b"x").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sysctl_entry_typed_validation() {
        // Valid operational values.
        for (k, v) in [
            ("net.ipv4.ip_forward", "1"),
            ("net.core.rmem_max", "33554432"),
            ("net.ipv4.tcp_rmem", "4096 87380 6291456"),
            ("net.core.default_qdisc", "fq"),
            ("net.core.default_qdisc", "fq_codel"),
            ("net.ipv4.tcp_fastopen", "3"),
            ("net.netfilter.nf_conntrack_max", "1048576"),
        ] {
            assert!(validate_sysctl_entry(k, v).is_ok(), "{k}={v}");
        }
        // Malformed / out-of-range values the charset check allowed.
        for (k, v) in [
            ("net.ipv4.ip_forward", "999999"),
            ("net.ipv4.ip_forward", "-1"),
            ("net.core.rmem_max", "18446744073709551615"),
            ("net.core.rmem_max", "10"),
            ("net.ipv4.tcp_rmem", "1"),
            ("net.ipv4.tcp_rmem", "6291456 87380 4096"),
            ("net.ipv4.tcp_rmem", "a b c"),
            ("net.core.somaxconn", "0"),
            ("net.ipv4.tcp_mtu_probing", "99"),
            // fastopen beyond client|server bits, qdisc off-whitelist.
            ("net.ipv4.tcp_fastopen", "1027"),
            ("net.core.default_qdisc", "fq extra"),
            ("net.core.default_qdisc", "whatever"),
            ("kernel.core_pattern", "|/tmp/x"),
        ] {
            assert!(validate_sysctl_entry(k, v).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn default_tune_scales_by_ram_preserves_higher_ceilings_and_has_no_empty_kv() {
        let mut host = HashMap::new();
        for k in ALLOWED_TUNE_KEYS {
            host.insert((*k).to_string(), "1".to_string());
        }
        host.insert("net.netfilter.nf_conntrack_max".into(), "10485760".into());
        host.insert("net.core.somaxconn".into(), "131072".into());

        // Small VPS (512 MiB) relay mode: 16 MiB TCP windows, both
        // forwarding families persisted, raises dangerous 30s
        // conntrack timeout to 7200s, never downgrades higher ceilings.
        host.insert("net.netfilter.nf_conntrack_tcp_timeout_established".into(), "30".into());
        let small = default_tune_params_for_mem(512, "relay", &host);
        assert_eq!(small.get("net.ipv4.ip_forward").map(String::as_str), Some("1"));
        assert_eq!(small.get("net.ipv6.conf.all.forwarding").map(String::as_str), Some("1"));
        assert_eq!(small.get("net.core.rmem_max").map(String::as_str), Some("16777216"));
        assert_eq!(small.get("net.ipv4.tcp_wmem").map(String::as_str), Some("4096 65536 16777216"));
        // Host value above the old cap is kept, not reset to floor.
        assert_eq!(small.get("net.netfilter.nf_conntrack_max").map(String::as_str), Some("10485760"));
        assert_eq!(small.get("net.core.somaxconn").map(String::as_str), Some("131072"));
        assert_eq!(small.get("net.ipv4.tcp_slow_start_after_idle").map(String::as_str), Some("0"));
        assert_eq!(small.get("net.ipv4.tcp_mtu_probing").map(String::as_str), Some("1"));
        assert_eq!(small.get("net.ipv4.tcp_notsent_lowat").map(String::as_str), Some("131072"));
        assert_eq!(small.get("net.ipv4.tcp_fastopen").map(String::as_str), Some("3"));
        assert_eq!(small.get("net.ipv4.tcp_keepalive_time").map(String::as_str), Some("300"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_tcp_timeout_established").map(String::as_str), Some("7200"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_tcp_timeout_time_wait").map(String::as_str), Some("30"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_tcp_timeout_fin_wait").map(String::as_str), Some("60"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_tcp_timeout_close_wait").map(String::as_str), Some("60"));

        // Exit mode writes no forwarding key at all (Docker /
        // nft_forward own ip_forward), preserves higher conntrack
        // timeout (21600s), and omits relay short-state GC overrides.
        host.insert("net.netfilter.nf_conntrack_tcp_timeout_established".into(), "21600".into());
        let exit_p = default_tune_params_for_mem(2048, "exit", &host);
        assert!(!exit_p.contains_key("net.ipv4.ip_forward"));
        assert!(!exit_p.contains_key("net.ipv6.conf.all.forwarding"));
        assert_eq!(exit_p.get("net.netfilter.nf_conntrack_tcp_timeout_established").map(String::as_str), Some("21600"));
        assert!(!exit_p.contains_key("net.netfilter.nf_conntrack_tcp_timeout_time_wait"));
        assert!(!exit_p.contains_key("net.netfilter.nf_conntrack_tcp_timeout_fin_wait"));
        assert!(!exit_p.contains_key("net.netfilter.nf_conntrack_tcp_timeout_close_wait"));

        // Large VPS (8192 MiB) without nf_conntrack loaded: 64 MiB windows, omits nf_conntrack_max.
        host.remove("net.netfilter.nf_conntrack_max");
        let large = default_tune_params_for_mem(8192, "relay", &host);
        assert_eq!(large.get("net.core.rmem_max").map(String::as_str), Some("67108864"));
        assert_eq!(large.get("net.ipv4.tcp_rmem").map(String::as_str), Some("4096 131072 67108864"));
        assert!(!large.contains_key("net.netfilter.nf_conntrack_max"));

        // Zero empty keys or empty values across every tier & profile, and every entry passes validation.
        for profile in ["relay", "exit"] {
            for mem in [512, 2048, 8192] {
                let p = default_tune_params_for_mem(mem, profile, &host);
                assert!(!p.is_empty());
                for (k, v) in &p {
                    assert!(!k.trim().is_empty(), "empty sysctl key");
                    assert!(!v.trim().is_empty(), "empty sysctl value for {k}");
                    if k != "net.ipv4.tcp_congestion_control" {
                        assert!(validate_sysctl_entry(k, v).is_ok(), "{profile}/{mem}: {k}={v}");
                    }
                }
            }
        }
    }

    #[test]
    fn conntrack_floor_scales_with_ram_share() {
        // ~1/16 of RAM at ~320 B/entry, rounded down to 16k steps.
        assert_eq!(conntrack_floor(512, false), 98304);
        assert_eq!(conntrack_floor(512, true), 49152);
        assert_eq!(conntrack_floor(1024, false), 196608);
        assert_eq!(conntrack_floor(4096, false), 835584);
        assert_eq!(conntrack_floor(16384, false), 1_048_576);
        assert_eq!(conntrack_floor(16384, true), 524_288);
        // Tiny hosts still get a usable table.
        assert_eq!(conntrack_floor(128, false), 32768);
        assert_eq!(conntrack_floor(128, true), 16384);
    }

    #[test]
    fn cgroup_memory_limit_caps_host_ram() {
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("536870912\n"), Some(536870912));
        assert_eq!(parse_cgroup_memory_limit("9223372036854771712"), None);
        assert_eq!(parse_cgroup_memory_limit(""), None);
        // 8 GiB host capped to 512 MiB by cgroup sizes as 512 MiB.
        assert_eq!(effective_mem_mb(8192, &[512 * 1024 * 1024]), 512);
        assert_eq!(effective_mem_mb(512, &[8 * 1024 * 1024 * 1024]), 512);
        assert_eq!(effective_mem_mb(8192, &[]), 8192);
    }

    #[test]
    fn snapshot_roundtrip_and_legacy_marker() {
        let mut snap = TuneSnapshot::default();
        snap.values.insert("net.ipv4.ip_forward".into(), "0".into());
        snap.values
            .insert("net.ipv4.tcp_rmem".into(), "4096 131072 6291456".into());
        snap.absent.push("net.netfilter.nf_conntrack_max".into());
        let parsed = parse_snapshot(&serialize_snapshot(&snap)).unwrap();
        assert_eq!(parsed, snap);

        let legacy = TuneSnapshot {
            legacy_no_original: true,
            ..Default::default()
        };
        let parsed = parse_snapshot(&serialize_snapshot(&legacy)).unwrap();
        assert!(parsed.legacy_no_original);
        assert!(parsed.values.is_empty());

        // Unknown keys / garbage lines are corruption, not ignored.
        assert!(parse_snapshot("kernel.core_pattern=/tmp/x\n").is_err());
        assert!(parse_snapshot("not a kv line\n").is_err());
    }

    #[test]
    fn restore_plan_prefers_snapshot_then_kernel_default() {
        let mut snap = TuneSnapshot::default();
        snap.values.insert("net.ipv4.ip_forward".into(), "1".into());
        snap.values
            .insert("net.netfilter.nf_conntrack_max".into(), "262144".into());
        let keys = vec![
            "net.ipv4.ip_forward".to_string(),
            "net.core.somaxconn".to_string(),
            "net.netfilter.nf_conntrack_max".to_string(),
        ];
        let plan = plan_restore(&keys, Some(&snap), Some(16384));
        assert_eq!(
            plan[0],
            (
                "net.ipv4.ip_forward".to_string(),
                Some("1".to_string()),
                RestoreSource::Snapshot
            )
        );
        assert_eq!(plan[1].1.as_deref(), Some("4096"));
        assert_eq!(plan[1].2, RestoreSource::KernelDefault);
        assert_eq!(plan[2].1.as_deref(), Some("262144"));

        // No snapshot: conntrack_max estimated as hashsize*4, and
        // un-estimable without hashsize instead of guessed.
        let plan = plan_restore(&keys, None, Some(16384));
        assert_eq!(plan[2].1.as_deref(), Some("65536"));
        let plan = plan_restore(&keys, None, None);
        assert_eq!(plan[2].1, None);
        assert_eq!(plan[2].2, RestoreSource::NoDefault);
        // Every managed key except conntrack_max has a default.
        for key in MANAGED_TUNE_KEYS {
            if *key != "net.netfilter.nf_conntrack_max" {
                assert!(kernel_default_value(key, None).is_some(), "{key}");
            }
        }
    }

    #[test]
    fn compare_settings_requires_conf_and_runtime_match() {
        let mut conf = BTreeMap::new();
        conf.insert("net.ipv4.ip_forward".to_string(), "1".to_string());
        conf.insert("net.ipv4.tcp_rmem".to_string(), "4096 87380 16777216".to_string());
        conf.insert("net.core.somaxconn".to_string(), "65535".to_string());
        let mut runtime = HashMap::new();
        runtime.insert("net.ipv4.ip_forward".to_string(), "1".to_string());
        // Kernel echoes triples tab-separated: still equal.
        runtime.insert(
            "net.ipv4.tcp_rmem".to_string(),
            "4096\t87380\t16777216".to_string(),
        );
        runtime.insert("net.core.somaxconn".to_string(), "4096".to_string());
        runtime.insert("net.ipv4.tcp_fastopen".to_string(), "1".to_string());
        let writable = HashMap::new();
        let settings = compare_settings(&conf, &runtime, &writable);
        let by_key: HashMap<&str, &SettingStatus> =
            settings.iter().map(|s| (s.key.as_str(), s)).collect();
        assert!(by_key["net.ipv4.ip_forward"].ok);
        assert!(by_key["net.ipv4.tcp_rmem"].ok);
        // Persisted but runtime drifted: not ok, target shown.
        assert!(!by_key["net.core.somaxconn"].ok);
        assert_eq!(by_key["net.core.somaxconn"].target, "65535");
        // Runtime-only key was never applied by tune: not ok.
        assert!(!by_key["net.ipv4.tcp_fastopen"].ok);
        assert!(!by_key["net.ipv4.tcp_fastopen"].in_conf);
        // Absent key: unsupported, not ok.
        assert!(!by_key["net.netfilter.nf_conntrack_max"].supported);
    }

    fn override_candidate(
        path: &str,
        kind: OverrideKind,
        identity: Option<(u64, u64)>,
        text: &str,
    ) -> OverrideCandidate {
        OverrideCandidate {
            path: path.to_string(),
            kind,
            identity,
            text: text.to_string(),
        }
    }

    fn tune_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "flyx-tune-{name}-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn effective_conf_source_prefers_new_then_legacy() {
        assert_eq!(effective_conf_source(true, true), TuneConfSource::New);
        assert_eq!(effective_conf_source(true, false), TuneConfSource::New);
        assert_eq!(effective_conf_source(false, true), TuneConfSource::Legacy);
        assert_eq!(effective_conf_source(false, false), TuneConfSource::None);
        // Non-empty means at least one managed key: comments and
        // unknown keys alone never shadow the other file.
        assert!(conf_has_managed_key("net.core.somaxconn = 1\n"));
        assert!(conf_has_managed_key("-net/ipv4/ip_forward = 1\n"));
        assert!(!conf_has_managed_key("# net.core.somaxconn = 1\n"));
        assert!(!conf_has_managed_key("vm.swappiness = 10\n"));
        assert!(!conf_has_managed_key("  \n"));
        assert!(!conf_has_managed_key(""));
    }

    #[test]
    fn analyze_tune_conf_union_mirror_and_divergence() {
        let present = |t: &str| ConfFileState::Present(t.to_string());
        // Identical files: mirror consistent, source New, no
        // divergence to report.
        let text = "# Generated by flyx-agent (profile=relay)\nnet.core.somaxconn = 65535\n";
        let files = analyze_tune_conf(present(text), present(text));
        assert_eq!(files.source, TuneConfSource::New);
        assert!(files.mirror_consistent);
        assert!(!files.divergent());
        assert_eq!(files.profile, "relay");

        // Both managed but different: union with new winning,
        // legacy-only and differing keys named.
        let files = analyze_tune_conf(
            present("net.core.somaxconn = 65535\nnet.ipv4.tcp_fastopen = 3\n"),
            present("net.core.somaxconn = 4096\nnet.ipv4.tcp_fin_timeout = 15\n"),
        );
        assert_eq!(files.source, TuneConfSource::New);
        assert!(files.divergent());
        assert_eq!(files.legacy_only_keys, vec!["net.ipv4.tcp_fin_timeout"]);
        assert_eq!(files.differing_keys, vec!["net.core.somaxconn"]);
        assert_eq!(files.conf["net.core.somaxconn"], "65535");
        assert_eq!(files.conf["net.ipv4.tcp_fin_timeout"], "15");
        assert_eq!(files.conf["net.ipv4.tcp_fastopen"], "3");

        // Comment/unknown-only new file does not shadow a real
        // legacy tune; unknown keys are still reported.
        let files = analyze_tune_conf(
            present("# hello\nvm.swappiness = 10\n"),
            present("net.core.somaxconn = 65535\n"),
        );
        assert_eq!(files.source, TuneConfSource::Legacy);
        assert_eq!(files.unknown_keys, vec!["vm.swappiness"]);
        assert_eq!(files.conf["net.core.somaxconn"], "65535");

        // Unreadable is distinct from absent and from empty.
        let files = analyze_tune_conf(
            ConfFileState::Unreadable("Permission denied".into()),
            present("net.core.somaxconn = 65535\n"),
        );
        assert_eq!(files.source, TuneConfSource::Legacy);
        assert_eq!(files.unreadable().len(), 1);
        assert_eq!(files.unreadable()[0].0, SYSCTL_CONF_PATH);

        // Sanitized content: header + skipped preserved, managed
        // union only, unknown dropped.
        let files = analyze_tune_conf(
            present("# Generated by flyx-agent (profile=exit)\n# flyx-skipped: net.core.default_qdisc\nnet.core.somaxconn = 65535\nvm.swappiness = 10\n"),
            present("net.ipv4.tcp_fin_timeout = 15\n"),
        );
        let content = sanitized_tune_conf_content(&files).unwrap();
        assert!(content.starts_with("# Generated by flyx-agent (profile=exit)\n"));
        assert!(content.contains("# flyx-skipped: net.core.default_qdisc\n"));
        assert!(content.contains("net.core.somaxconn = 65535\n"));
        assert!(content.contains("net.ipv4.tcp_fin_timeout = 15\n"));
        assert!(!content.contains("swappiness"));
        // No managed keys anywhere: nothing to migrate.
        let files = analyze_tune_conf(present("# only a comment\n"), ConfFileState::Absent);
        assert_eq!(files.source, TuneConfSource::None);
        assert!(sanitized_tune_conf_content(&files).is_none());
    }

    #[test]
    fn header_and_skipped_only_from_managed_files() {
        let present = |t: &str| ConfFileState::Present(t.to_string());
        // Legacy header/skipped/profile with NO managed key
        // must not revive over the real new tune.
        let files = analyze_tune_conf(
            present("net.core.somaxconn = 65535\n"),
            present("# Generated by flyx-agent (profile=exit)\n# flyx-skipped: net.core.default_qdisc\nvm.swappiness = 10\n"),
        );
        assert_eq!(files.profile, "");
        assert!(files.skipped_keys.is_empty(), "{:?}", files.skipped_keys);
        let content = sanitized_tune_conf_content(&files).unwrap();
        assert!(content.starts_with("# Generated by flyx-agent\n"), "{content}");
        assert!(!content.contains("profile=exit"), "{content}");
        assert!(!content.contains("flyx-skipped"), "{content}");

        // Mirror image: new header/skipped without managed
        // keys does not revive over a legacy tune.
        let files = analyze_tune_conf(
            present("# Generated by flyx-agent (profile=exit)\n# flyx-skipped: net.core.default_qdisc\n# placeholder\n"),
            present("# Generated by flyx-agent (profile=relay)\nnet.core.somaxconn = 65535\n"),
        );
        assert_eq!(files.profile, "relay");
        assert!(files.skipped_keys.is_empty(), "{:?}", files.skipped_keys);

        // New file valid but headerless, legacy valid with a
        // header: the legacy header/profile/skipped are kept
        // (same rule as the install scripts' awk merge).
        let files = analyze_tune_conf(
            present("net.core.somaxconn = 65535\n"),
            present("# Generated by flyx-agent (profile=exit)\n# flyx-skipped: net.core.default_qdisc\nnet.ipv4.tcp_fin_timeout = 15\n"),
        );
        assert_eq!(files.profile, "exit");
        assert_eq!(files.skipped_keys, vec!["net.core.default_qdisc"]);
        let content = sanitized_tune_conf_content(&files).unwrap();
        assert!(
            content.starts_with("# Generated by flyx-agent (profile=exit)\n"),
            "{content}"
        );
        assert!(content.contains("# flyx-skipped: net.core.default_qdisc\n"));
    }

    #[test]
    fn conflict_winner_by_mtime_legacy_only_when_clearly_newer() {
        let present = |t: &str| ConfFileState::Present(t.to_string());
        let new_text = "net.core.somaxconn = 65535\nnet.ipv4.tcp_fastopen = 3\n";
        let legacy_text = "net.core.somaxconn = 4096\nnet.ipv4.tcp_fin_timeout = 15\n";
        // Downgrade shape: legacy rewritten long after the
        // mirror sync -> legacy conflict value wins, union
        // keeps both sides' exclusive keys, winner is named.
        let files = analyze_tune_conf_with_mtimes(
            present(new_text),
            present(legacy_text),
            Some(1_000),
            Some(1_000 + 3_600),
        );
        assert!(files.legacy_wins_conflict);
        assert_eq!(files.conf["net.core.somaxconn"], "4096");
        assert_eq!(files.conf["net.ipv4.tcp_fastopen"], "3");
        assert_eq!(files.conf["net.ipv4.tcp_fin_timeout"], "15");
        assert_eq!(files.differing_keys, vec!["net.core.somaxconn"]);
        let desc = divergent_description(&files);
        assert!(desc.contains("net.core.somaxconn"), "{desc}");
        assert!(desc.contains("以旧文件为准"), "{desc}");
        assert!(desc.contains("net.ipv4.tcp_fin_timeout"), "{desc}");
        assert!(desc.contains("net.ipv4.tcp_fastopen"), "{desc}");

        // Mirror-sync-close mtimes (legacy written just after
        // new), equal mtimes, newer new file, and unknown
        // mtimes all keep the new file winning.
        for (new_m, legacy_m) in [
            (Some(1_000), Some(1_001)),
            (Some(1_000), Some(1_002)),
            (Some(1_000), Some(1_000)),
            (Some(2_000), Some(1_000)),
            (None, Some(9_999)),
            (Some(1_000), None),
            (None, None),
        ] {
            let files = analyze_tune_conf_with_mtimes(
                present(new_text),
                present(legacy_text),
                new_m,
                legacy_m,
            );
            assert!(!files.legacy_wins_conflict, "{new_m:?}/{legacy_m:?}");
            assert_eq!(files.conf["net.core.somaxconn"], "65535");
            assert!(
                divergent_description(&files).contains("以新文件为准"),
                "{new_m:?}/{legacy_m:?}"
            );
        }
    }

    #[test]
    fn epoch_secs_signed_like_stat_percent_y() {
        use std::time::{Duration, UNIX_EPOCH};
        assert_eq!(system_time_epoch_secs(UNIX_EPOCH), Some(0));
        assert_eq!(
            system_time_epoch_secs(UNIX_EPOCH + Duration::new(1, 900_000_000)),
            Some(1)
        );
        // Pre-1970 mtimes are negative, as `stat -c %Y` prints
        // them, flooring like tv_sec: -0.5s is -1, -1.5s is -2.
        assert_eq!(
            system_time_epoch_secs(UNIX_EPOCH - Duration::from_secs(1)),
            Some(-1)
        );
        assert_eq!(
            system_time_epoch_secs(UNIX_EPOCH - Duration::new(0, 500_000_000)),
            Some(-1)
        );
        assert_eq!(
            system_time_epoch_secs(UNIX_EPOCH - Duration::new(1, 500_000_000)),
            Some(-2)
        );
    }

    #[test]
    fn mirror_consistency_by_managed_values_not_bytes() {
        let present = |t: &str| ConfFileState::Present(t.to_string());
        // Header/order/spacing and `00` vs `0` differences are
        // not divergence.
        let files = analyze_tune_conf(
            present("# Generated by flyx-agent (profile=relay)\nnet.ipv4.ip_forward = 00\nnet.core.somaxconn = 65535\n"),
            present("net.core.somaxconn=65535\nnet.ipv4.ip_forward = 0\n# a comment\n"),
        );
        assert!(files.mirror_consistent);
        assert!(!files.divergent());
        assert!(files.differing_keys.is_empty());
        // A managed key present on only one side is divergence
        // even when shared values agree.
        let files = analyze_tune_conf(
            present("net.core.somaxconn = 65535\nnet.ipv4.tcp_fastopen = 3\n"),
            present("net.core.somaxconn = 65535\n"),
        );
        assert!(!files.mirror_consistent);
        assert!(files.divergent());
        assert_eq!(files.new_only_keys, vec!["net.ipv4.tcp_fastopen"]);
    }

    #[test]
    fn mirror_and_missing_file_warnings() {
        let present = |t: &str| ConfFileState::Present(t.to_string());
        // Legacy unreadable: no "mirror empty" misreport.
        let files = analyze_tune_conf(
            present("net.core.somaxconn = 65535\n"),
            ConfFileState::Unreadable("Permission denied".into()),
        );
        assert_eq!(mirror_missing_warning(&files), None);
        // Legacy absent/empty with a new tune: mirror warning.
        let files = analyze_tune_conf(
            present("net.core.somaxconn = 65535\n"),
            ConfFileState::Absent,
        );
        assert!(
            mirror_missing_warning(&files)
                .is_some_and(|w| w.contains("缺失") && w.contains("重跑安装脚本"))
        );
        // Both files absent + snapshot: rerun-install warning;
        // without a snapshot it stays silent.
        let files = analyze_tune_conf(ConfFileState::Absent, ConfFileState::Absent);
        assert!(
            both_confs_missing_snapshot_warning(&files, true)
                .is_some_and(|w| w.contains("均缺失") && w.contains("重跑安装脚本"))
        );
        assert_eq!(both_confs_missing_snapshot_warning(&files, false), None);
        let files = analyze_tune_conf(present(""), ConfFileState::Absent);
        assert_eq!(both_confs_missing_snapshot_warning(&files, true), None);
    }

    #[test]
    fn migrate_tune_conf_mirrors_union_and_sanitizes() {
        let dir = tune_test_dir("migrate-mirror");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        // Legacy-only tune with an unknown key: new file gets
        // the sanitized tune and legacy becomes its mirror.
        fs::write(
            &legacy_path,
            "# Generated by flyx-agent (profile=relay)\nnet.core.somaxconn = 65535\nvm.swappiness = 10\n",
        )
        .unwrap();
        migrate_tune_conf_at(&new_path, &legacy_path);
        let new_text = fs::read_to_string(&new_path).unwrap();
        assert_eq!(new_text, fs::read_to_string(&legacy_path).unwrap());
        assert!(new_text.contains("net.core.somaxconn = 65535"));
        assert!(!new_text.contains("swappiness"));

        // Divergent pair: union merged, new wins conflicts,
        // both files end identical.
        fs::write(&new_path, "net.core.somaxconn = 65535\n").unwrap();
        fs::write(
            &legacy_path,
            "net.core.somaxconn = 4096\nnet.ipv4.tcp_fin_timeout = 15\n",
        )
        .unwrap();
        migrate_tune_conf_at(&new_path, &legacy_path);
        let new_text = fs::read_to_string(&new_path).unwrap();
        assert_eq!(new_text, fs::read_to_string(&legacy_path).unwrap());
        assert!(new_text.contains("net.core.somaxconn = 65535"));
        assert!(new_text.contains("net.ipv4.tcp_fin_timeout = 15"));

        // Comment-only new file does not block migration.
        fs::write(&new_path, "# placeholder\n").unwrap();
        fs::write(&legacy_path, "net.core.somaxconn = 65535\n").unwrap();
        migrate_tune_conf_at(&new_path, &legacy_path);
        assert_eq!(
            fs::read_to_string(&new_path).unwrap(),
            fs::read_to_string(&legacy_path).unwrap()
        );
        assert!(fs::read_to_string(&new_path)
            .unwrap()
            .contains("net.core.somaxconn = 65535"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_sanitizes_legacy_residue_when_managed_keys_match() {
        // New file already holds the sanitized content and the
        // legacy file has the same managed keys, so the pair is
        // mirror-consistent — but the legacy file also carries
        // an unknown key and a different header. Startup
        // migration must still rewrite it: gating the early
        // return on the new file alone would leave the unknown
        // key loading at boot forever.
        let dir = tune_test_dir("migrate-legacy-residue");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        let sanitized =
            "# Generated by flyx-agent (profile=relay)\nnet.core.somaxconn = 65535\n";
        // Legacy first so its mtime is not clearly newer and
        // the new file's header stays the sanitized one.
        fs::write(
            &legacy_path,
            "# Generated by flyx-agent (profile=exit)\nnet.core.somaxconn = 65535\nvm.swappiness = 10\n",
        )
        .unwrap();
        fs::write(&new_path, sanitized).unwrap();
        migrate_tune_conf_at(&new_path, &legacy_path);
        assert_eq!(fs::read(&new_path).unwrap(), sanitized.as_bytes());
        assert_eq!(fs::read(&legacy_path).unwrap(), sanitized.as_bytes());
        assert!(!fs::read_to_string(&legacy_path)
            .unwrap()
            .contains("swappiness"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_tune_conf_failure_leaves_legacy_fallback() {
        // New file unwritable (unit only allows legacy): the
        // legacy tune must stay byte-identical for the old
        // agent / rollback path.
        let dir = tune_test_dir("migrate-fallback");
        let new_path = dir.join("missing-dir").join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        let legacy_text = "net.core.somaxconn = 65535\nvm.swappiness = 10\n";
        fs::write(&legacy_path, legacy_text).unwrap();
        migrate_tune_conf_at(&new_path, &legacy_path);
        assert_eq!(fs::read_to_string(&legacy_path).unwrap(), legacy_text);
        assert!(!new_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_clears_unknown_key_only_residue() {
        // No managed key anywhere, unknown keys present:
        // startup migration clears both files (install-script
        // merge parity) instead of leaving them loading at
        // boot while status promises a discard.
        let dir = tune_test_dir("migrate-unknown-only");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::write(&new_path, "# Generated by flyx-agent (profile=exit)\nvm.swappiness = 10\n")
            .unwrap();
        fs::write(&legacy_path, "kernel.printk = 4 4 1 7\n").unwrap();
        migrate_tune_conf_at(&new_path, &legacy_path);
        assert_eq!(fs::read_to_string(&new_path).unwrap(), "");
        assert_eq!(fs::read_to_string(&legacy_path).unwrap(), "");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_legacy_newer_conflict_wins_and_resyncs() {
        // Downgrade apply rewrote only the legacy file (B)
        // after the mirror sync (A in both): on upgrade the
        // migration must adopt B into both files, not let the
        // stale zz mirror overwrite it.
        let dir = tune_test_dir("migrate-legacy-newer");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::write(&new_path, "net.core.somaxconn = 65535\n").unwrap();
        fs::write(&legacy_path, "net.core.somaxconn = 4096\n").unwrap();
        let touch = |path: &Path, secs: u64| {
            let ok = std::process::Command::new("touch")
                .arg("-d")
                .arg(format!("@{secs}"))
                .arg(path)
                .status()
                .unwrap()
                .success();
            assert!(ok, "touch {path:?}");
        };
        touch(&new_path, 1_700_000_000);
        touch(&legacy_path, 1_700_003_600);
        migrate_tune_conf_at(&new_path, &legacy_path);
        let new_text = fs::read_to_string(&new_path).unwrap();
        assert_eq!(new_text, fs::read_to_string(&legacy_path).unwrap());
        assert!(new_text.contains("net.core.somaxconn = 4096"), "{new_text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn override_scan_lists_managed_keys_per_file() {
        let files = vec![
            override_candidate(
                "/etc/sysctl.conf",
                OverrideKind::SysctlConf,
                Some((1, 100)),
                "net.core.somaxconn = 4096\nvm.swappiness = 10\n",
            ),
            override_candidate(
                "/etc/sysctl.d/10-user.conf",
                OverrideKind::BeforeFlyx,
                Some((1, 101)),
                "# net.ipv4.ip_forward = 1\nnet/ipv4/tcp_fastopen = 3\n",
            ),
            override_candidate(
                "/usr/lib/sysctl.d/50-default.conf",
                OverrideKind::BeforeFlyx,
                Some((1, 102)),
                "kernel.printk = 4 4 1 7\n",
            ),
        ];
        let found = scan_override_files(&files);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, OverrideKind::SysctlConf);
        assert_eq!(found[0].keys, vec!["net.core.somaxconn"]);
        assert_eq!(found[1].kind, OverrideKind::BeforeFlyx);
        // Slash-separated keys normalize to dotted form.
        assert_eq!(found[1].keys, vec!["net.ipv4.tcp_fastopen"]);
    }

    #[test]
    fn override_scan_dedupes_same_inode_and_merges_aliases() {
        // The KFC-style case: /etc/sysctl.conf and its
        // 99-sysctl.conf symlink are one physical file and must
        // be reported once, under the sysctl.conf classification
        // (procps reads it last), naming both paths.
        let text = "net.core.somaxconn = 4096\nnet.ipv4.ip_forward = 0\n";
        let files = vec![
            override_candidate(
                "/etc/sysctl.conf",
                OverrideKind::SysctlConf,
                Some((7, 42)),
                text,
            ),
            override_candidate(
                "/etc/sysctl.d/99-sysctl.conf",
                override_kind_for_basename("99-sysctl.conf", SYSCTL_CONF_NAME),
                Some((7, 42)),
                text,
            ),
            override_candidate(
                "/etc/sysctl.d/99-zzz-user.conf",
                override_kind_for_basename("99-zzz-user.conf", SYSCTL_CONF_NAME),
                Some((7, 43)),
                "net.ipv4.tcp_fastopen = 1\n",
            ),
        ];
        let found = scan_override_files(&files);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, OverrideKind::SysctlConf);
        assert!(found[0].path.contains("/etc/sysctl.conf"), "{}", found[0].path);
        assert!(
            found[0].path.contains("/etc/sysctl.d/99-sysctl.conf"),
            "{}",
            found[0].path
        );
        assert!(found[0].path.contains("同一文件"), "{}", found[0].path);
        assert_eq!(found[0].keys.len(), 2);
        assert_eq!(found[1].kind, OverrideKind::AfterFlyx);

        // Same basename content on a different inode is a
        // different file and is not merged.
        let files = vec![
            override_candidate(
                "/etc/sysctl.conf",
                OverrideKind::SysctlConf,
                Some((7, 42)),
                text,
            ),
            override_candidate(
                "/etc/sysctl.d/99-sysctl.conf",
                OverrideKind::BeforeFlyx,
                Some((7, 99)),
                text,
            ),
        ];
        assert_eq!(scan_override_files(&files).len(), 2);
    }

    #[test]
    fn override_kind_classification_against_new_name() {
        // 99-sysctl.conf sorts before 99-zz-flyx-tune.conf: the
        // whole point of the rename.
        assert_eq!(
            override_kind_for_basename("99-sysctl.conf", SYSCTL_CONF_NAME),
            OverrideKind::BeforeFlyx
        );
        assert_eq!(
            override_kind_for_basename("10-user.conf", SYSCTL_CONF_NAME),
            OverrideKind::BeforeFlyx
        );
        assert_eq!(
            override_kind_for_basename("99-zzz-user.conf", SYSCTL_CONF_NAME),
            OverrideKind::AfterFlyx
        );
        assert_eq!(
            override_kind_for_basename("zz-user.conf", SYSCTL_CONF_NAME),
            OverrideKind::AfterFlyx
        );
        // While only the legacy file is effective, classification
        // is against the legacy name: 99-sysctl.conf sorts after
        // it and can override at boot until migration/reapply.
        assert_eq!(
            override_kind_for_basename("99-sysctl.conf", LEGACY_SYSCTL_CONF_NAME),
            OverrideKind::AfterFlyx
        );
        assert_eq!(
            override_kind_for_basename("10-user.conf", LEGACY_SYSCTL_CONF_NAME),
            OverrideKind::BeforeFlyx
        );
        assert_eq!(effective_conf_name(TuneConfSource::Legacy), LEGACY_SYSCTL_CONF_NAME);
        assert_eq!(effective_conf_name(TuneConfSource::New), SYSCTL_CONF_NAME);
        assert_eq!(effective_conf_name(TuneConfSource::None), SYSCTL_CONF_NAME);
    }

    #[test]
    fn override_notices_never_suggest_cleanup() {
        let files = vec![
            override_candidate(
                "/etc/sysctl.conf",
                OverrideKind::SysctlConf,
                Some((7, 42)),
                "net.core.somaxconn = 4096\n",
            ),
            override_candidate(
                "/etc/sysctl.d/99-zzz-user.conf",
                OverrideKind::AfterFlyx,
                Some((7, 43)),
                "net.ipv4.tcp_fastopen = 1\n",
            ),
            override_candidate(
                "/etc/sysctl.d/10-user.conf",
                OverrideKind::BeforeFlyx,
                Some((7, 44)),
                "net.ipv4.tcp_fin_timeout = 60\n",
            ),
        ];
        let found = scan_override_files(&files);

        // Tune applied: after/sysctl.conf explain the startup
        // reapply and the manual sysctl --system recovery, all
        // as notices with no cleanup request.
        let notices = override_notices(&found, true, TuneConfSource::New, false);
        assert_eq!(notices.len(), 3);
        for notice in &notices {
            assert!(!notice.contains("建议清理"), "{notice}");
        }
        for notice in &notices[..2] {
            assert!(notice.contains("无需清理"), "{notice}");
            assert!(notice.contains("agent 启动时会自动重应用调优值"), "{notice}");
            assert!(notice.contains("sysctl --system"), "{notice}");
            assert!(
                notice.contains("重新应用调优或重启 agent"),
                "{notice}"
            );
        }
        assert!(notices[2].contains("FLYX 调优值优先"), "{}", notices[2]);

        // Tune not applied yet: wording must not claim a reapply
        // already protects anything.
        let notices = override_notices(&found, false, TuneConfSource::New, false);
        assert_eq!(notices.len(), 3);
        for notice in &notices {
            assert!(!notice.contains("建议清理"), "{notice}");
        }
        for notice in &notices[..2] {
            assert!(notice.contains("尚未应用调优"), "{notice}");
            assert!(notice.contains("无需清理"), "{notice}");
        }
        assert!(notices[2].contains("应用调优后"), "{}", notices[2]);

        // Legacy-effective wording names the legacy file and
        // says 99-sysctl.conf sorts after it (boot may override
        // first, startup reapply restores).
        let notices = override_notices(&found, true, TuneConfSource::Legacy, false);
        assert!(notices[0].contains("排序在旧文件 99-flyx-tune.conf 之后"), "{}", notices[0]);
        assert!(notices[1].contains("99-flyx-tune.conf"), "{}", notices[1]);
        assert!(notices[1].contains("开机时可能先覆盖"), "{}", notices[1]);

        // Divergent tune files: every override notice must
        // say the effective conf is the union and the startup
        // migration + reapply enforces it (boot loading alone
        // does not reproduce the union/winner).
        let notices = override_notices(&found, true, TuneConfSource::New, true);
        for notice in &notices {
            assert!(notice.contains("受管键并集"), "{notice}");
            assert!(notice.contains("启动时会迁移同步镜像并重应用"), "{notice}");
        }
    }

    #[test]
    fn persist_tune_conf_writes_new_and_mirrors_legacy() {
        let dir = tune_test_dir("persist-new");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::write(&legacy_path, "net.core.somaxconn = 4096\n").unwrap();
        let notes = persist_tune_conf_to(
            &new_path,
            &legacy_path,
            b"net.core.somaxconn = 65535\n",
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&new_path).unwrap(),
            "net.core.somaxconn = 65535\n"
        );
        // Legacy becomes a byte-identical downgrade mirror,
        // not an empty residue.
        assert_eq!(
            fs::read_to_string(&legacy_path).unwrap(),
            "net.core.somaxconn = 65535\n"
        );
        assert!(
            notes.iter().any(|n| n.contains("镜像")),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_tune_conf_falls_back_to_legacy_when_new_unwritable() {
        // Panel self-upgrade shape: the new file cannot be
        // created/written (unit still only allows the legacy
        // file, parent read-only), the legacy file can.
        let dir = tune_test_dir("persist-fallback");
        let new_path = dir.join("missing-dir").join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::write(&legacy_path, "").unwrap();
        let notes = persist_tune_conf_to(
            &new_path,
            &legacy_path,
            b"net.core.somaxconn = 65535\n",
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&legacy_path).unwrap(),
            "net.core.somaxconn = 65535\n"
        );
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("回退写入旧文件"), "{}", notes[0]);
        assert!(notes[0].contains("迁移待完成"), "{}", notes[0]);
        assert!(notes[0].contains("重跑安装脚本"), "{}", notes[0]);
        assert!(notes[0].contains("自动重应用"), "{}", notes[0]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_tune_conf_refuses_shadowed_fallback() {
        // A non-empty new conf that cannot be overwritten or
        // cleared would shadow a legacy fallback write (and
        // startup migration would clear the fallback as
        // residue): fail instead, legacy untouched. A directory
        // stands in for the unclearable stale file.
        let dir = tune_test_dir("persist-shadowed");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        fs::create_dir_all(&new_path).unwrap();
        fs::write(new_path.join("occupant"), "x").unwrap();
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::write(&legacy_path, "net.core.somaxconn = 4096\n").unwrap();
        let err = persist_tune_conf_to(
            &new_path,
            &legacy_path,
            b"net.core.somaxconn = 65535\n",
        )
        .unwrap_err();
        assert!(err.contains("遮蔽"), "{err}");
        assert_eq!(
            fs::read_to_string(&legacy_path).unwrap(),
            "net.core.somaxconn = 4096\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_tune_conf_same_inode_legacy_not_cleared() {
        // Hardlinked new/legacy: clearing "legacy residue" would
        // erase the just-written conf through the shared inode.
        let dir = tune_test_dir("persist-hardlink");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::write(&legacy_path, "net.core.somaxconn = 4096\n").unwrap();
        fs::hard_link(&legacy_path, &new_path).unwrap();
        let notes = persist_tune_conf_to(
            &new_path,
            &legacy_path,
            b"net.core.somaxconn = 65535\n",
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&new_path).unwrap(),
            "net.core.somaxconn = 65535\n"
        );
        assert!(
            notes.iter().any(|n| n.contains("同一文件")),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_tune_conf_files_clears_both_and_tolerates_missing() {
        let dir = tune_test_dir("clear-both");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::write(&new_path, "net.core.somaxconn = 65535\n").unwrap();
        fs::write(&legacy_path, "net.core.somaxconn = 4096\n").unwrap();
        clear_tune_conf_files_at(&new_path, &legacy_path).unwrap();
        assert_eq!(fs::read_to_string(&new_path).unwrap(), "");
        assert_eq!(fs::read_to_string(&legacy_path).unwrap(), "");
        // Missing files are not recreated and do not error.
        fs::remove_file(&legacy_path).unwrap();
        clear_tune_conf_files_at(&new_path, &legacy_path).unwrap();
        assert!(!legacy_path.exists());
        // Already-empty files count as cleared even when no
        // longer writable (restore must not fail on them).
        use std::os::unix::fs::PermissionsExt;
        fs::write(&legacy_path, "").unwrap();
        fs::set_permissions(&new_path, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o444)).unwrap();
        clear_tune_conf_files_at(&new_path, &legacy_path).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_reapply_plan_orders_and_filters() {
        let mut conf = BTreeMap::new();
        for (k, v) in [
            ("net.ipv6.conf.all.accept_ra", "2"),
            ("net.ipv6.conf.default.accept_ra", "2"),
            ("net.ipv6.conf.all.forwarding", "1"),
            ("net.ipv4.ip_forward", "0"),
            ("net.core.somaxconn", "65535"),
            ("net.core.rmem_max", "2147483648"),
            ("net.ipv4.tcp_fastopen", "3"),
            ("net.ipv4.tcp_mtu_probing", "99"),
            ("net.netfilter.nf_conntrack_max", "262144"),
            ("kernel.core_pattern", "core"),
        ] {
            conf.insert(k.to_string(), v.to_string());
        }
        let mut runtime = HashMap::new();
        for (k, v) in [
            ("net.ipv6.conf.all.accept_ra", "1"),
            ("net.ipv6.conf.default.accept_ra", "2"),
            ("net.ipv6.conf.all.forwarding", "0"),
            ("net.ipv4.ip_forward", "1"),
            ("net.core.somaxconn", "4096"),
            ("net.core.rmem_max", "212992"),
            ("net.ipv4.tcp_fastopen", "3"),
            ("net.ipv4.tcp_mtu_probing", "0"),
            // nf_conntrack_max absent from the kernel.
        ] {
            runtime.insert(k.to_string(), v.to_string());
        }

        let plan = plan_startup_reapply(&conf, &runtime, true);
        // accept_ra before IPv6 forwarding; only differing keys;
        // preserved ceiling above the panel-input cap still
        // reapplies; equal keys are no-ops.
        assert_eq!(
            plan.writes,
            vec![
                ("net.ipv6.conf.all.accept_ra".to_string(), "2".to_string()),
                (
                    "net.ipv6.conf.all.forwarding".to_string(),
                    "1".to_string()
                ),
                ("net.core.rmem_max".to_string(), "2147483648".to_string()),
                ("net.core.somaxconn".to_string(), "65535".to_string()),
            ]
        );
        // Docker guard, illegal value, unknown key and absent
        // kernel key are skipped with reasons, not written.
        assert_eq!(plan.skipped.len(), 4, "{:?}", plan.skipped);
        assert!(
            plan.skipped.iter().any(|s| s.contains("Docker")),
            "{:?}",
            plan.skipped
        );
        assert!(
            plan.skipped
                .iter()
                .any(|s| s.contains("net.ipv4.tcp_mtu_probing")),
            "{:?}",
            plan.skipped
        );
        assert!(
            plan.skipped
                .iter()
                .any(|s| s.contains("kernel.core_pattern")),
            "{:?}",
            plan.skipped
        );
        assert!(
            plan.skipped
                .iter()
                .any(|s| s.contains("nf_conntrack_max") && s.contains("内核无此键")),
            "{:?}",
            plan.skipped
        );

        // Even without Docker, forwarding=0 is not written over
        // a live 1 at startup: nft_forward runs right after and
        // would flip it back, flapping transit traffic.
        let plan = plan_startup_reapply(&conf, &runtime, false);
        assert!(
            !plan
                .writes
                .contains(&("net.ipv4.ip_forward".to_string(), "0".to_string())),
            "{:?}",
            plan.writes
        );
        assert!(
            plan.skipped
                .iter()
                .any(|s| s.contains("net.ipv4.ip_forward") && s.contains("抖动")),
            "{:?}",
            plan.skipped
        );
    }

    #[test]
    fn persisted_managed_entry_validation() {
        // accept_ra is agent-managed: 0/1/2 legal, beyond is not.
        for v in ["0", "1", "2"] {
            assert!(
                validate_persisted_managed_entry("net.ipv6.conf.all.accept_ra", v).is_ok(),
                "{v}"
            );
        }
        assert!(validate_persisted_managed_entry("net.ipv6.conf.all.accept_ra", "3").is_err());
        // BBR reapplies even when the module is not loaded yet
        // (no available-list gate; the write autoloads it).
        assert!(
            validate_persisted_managed_entry("net.ipv4.tcp_congestion_control", "bbr").is_ok()
        );
        assert!(
            validate_persisted_managed_entry("net.ipv4.tcp_congestion_control", "bbr extra")
                .is_err()
        );
        // Preserved host ceilings above panel-input caps are
        // legal persisted values; absurd magnitudes are not.
        assert!(validate_persisted_managed_entry("net.core.rmem_max", "2147483648").is_ok());
        assert!(
            validate_persisted_managed_entry("net.core.rmem_max", "1099511627776").is_err()
        );
        assert!(
            validate_persisted_managed_entry(
                "net.ipv4.tcp_rmem",
                "4096 131072 2147483648"
            )
            .is_ok()
        );
        assert!(
            validate_persisted_managed_entry("net.ipv4.tcp_rmem", "2147483648 131072 4096")
                .is_err()
        );
        // Unknown keys and out-of-range switches are rejected.
        assert!(validate_persisted_managed_entry("kernel.core_pattern", "core").is_err());
        assert!(validate_persisted_managed_entry("net.ipv4.ip_forward", "999").is_err());
        assert!(validate_persisted_managed_entry("net.core.default_qdisc", "fq").is_ok());
        assert!(
            validate_persisted_managed_entry("net.core.default_qdisc", "whatever").is_err()
        );
    }

    #[test]
    fn parse_sysctl_conf_handles_comments_prefixes_and_last_wins() {
        let conf = parse_sysctl_conf(
            "# comment\n; another\n-net.ipv4.ip_forward = 1\nnet.core.somaxconn=4096\nnet.core.somaxconn = 8192\nbroken line\n",
        );
        assert_eq!(conf.get("net.ipv4.ip_forward").map(String::as_str), Some("1"));
        assert_eq!(conf.get("net.core.somaxconn").map(String::as_str), Some("8192"));
        assert_eq!(conf.len(), 2);
    }

    #[test]
    fn effective_existing_unmasks_own_previous_tune() {
        let mut runtime = HashMap::new();
        runtime.insert("net.netfilter.nf_conntrack_max".into(), "262144".into());
        runtime.insert("net.core.somaxconn".into(), "131072".into());
        runtime.insert("net.ipv4.tcp_fastopen".into(), "3".into());
        let mut conf = BTreeMap::new();
        conf.insert("net.netfilter.nf_conntrack_max".into(), "262144".into());
        conf.insert("net.core.somaxconn".into(), "65535".into());
        conf.insert("net.ipv4.tcp_fastopen".into(), "3".into());

        // conntrack runtime == our conf, no snapshot: masked to
        // "0" so the new lower floor applies on re-apply, but the
        // key stays present (presence gates optional inclusion).
        // somaxconn runtime is above our conf (host raised it):
        // preserved. Non-ceiling presence is never dropped.
        let eff = effective_existing(&runtime, &conf, None);
        assert_eq!(
            eff.get("net.netfilter.nf_conntrack_max").map(String::as_str),
            Some("0")
        );
        assert_eq!(eff.get("net.core.somaxconn").map(String::as_str), Some("131072"));
        assert_eq!(eff.get("net.ipv4.tcp_fastopen").map(String::as_str), Some("3"));

        // With a snapshot, the original host value is the ceiling.
        let mut snap = TuneSnapshot::default();
        snap.values
            .insert("net.netfilter.nf_conntrack_max".into(), "524288".into());
        let eff = effective_existing(&runtime, &conf, Some(&snap));
        assert_eq!(
            eff.get("net.netfilter.nf_conntrack_max").map(String::as_str),
            Some("524288")
        );
    }

    #[test]
    fn legacy_reapply_keeps_masked_ceiling_keys_in_default_params() {
        // Legacy machine, no snapshot: runtime == old conf for the
        // optional ceiling keys. Masking must keep them present so
        // default params still include them at the floor, instead
        // of excluding them into the cutover path (which then
        // could not estimate conntrack_max without hashsize and
        // reported a spurious partial apply).
        let mut runtime = HashMap::new();
        runtime.insert("net.netfilter.nf_conntrack_max".into(), "1048576".into());
        runtime.insert(
            "net.netfilter.nf_conntrack_tcp_timeout_established".into(),
            "432000".into(),
        );
        let mut conf = BTreeMap::new();
        conf.insert("net.netfilter.nf_conntrack_max".into(), "1048576".into());
        conf.insert(
            "net.netfilter.nf_conntrack_tcp_timeout_established".into(),
            "432000".into(),
        );
        let eff = effective_existing(&runtime, &conf, None);
        let params = default_tune_params_for_mem(2048, "relay", &eff);
        assert_eq!(
            params.get("net.netfilter.nf_conntrack_max").map(String::as_str),
            Some(conntrack_floor(2048, false).to_string().as_str())
        );
        assert_eq!(
            params
                .get("net.netfilter.nf_conntrack_tcp_timeout_established")
                .map(String::as_str),
            Some("7200")
        );
    }

    #[test]
    fn at_least_keeps_host_value_above_cap() {
        let mut existing = HashMap::new();
        existing.insert("net.netfilter.nf_conntrack_max".into(), "10485760".into());
        assert_eq!(
            at_least_u64(&existing, "net.netfilter.nf_conntrack_max", 262144, 67_108_864),
            "10485760"
        );
        existing.insert("net.netfilter.nf_conntrack_max".into(), "1000".into());
        assert_eq!(
            at_least_u64(&existing, "net.netfilter.nf_conntrack_max", 262144, 67_108_864),
            "262144"
        );
    }
    #[test]
    fn restore_key_set_unions_conf_and_snapshot() {
        let mut conf = BTreeMap::new();
        conf.insert("net.core.somaxconn".into(), "65535".into());
        let mut snap = TuneSnapshot::default();
        snap.values.insert("net.core.somaxconn".into(), "4096".into());
        snap.values
            .insert("net.netfilter.nf_conntrack_max".into(), "262144".into());
        let keys = restore_key_set(&conf, Some(&snap));
        assert_eq!(
            keys,
            vec![
                "net.core.somaxconn".to_string(),
                "net.netfilter.nf_conntrack_max".to_string()
            ]
        );
        assert_eq!(restore_key_set(&conf, None), vec!["net.core.somaxconn"]);
    }

    #[test]
    fn skipped_marker_round_trips() {
        let text = "# Generated by flyx-agent (profile=relay)\n# flyx-skipped: net.ipv4.tcp_congestion_control,net.core.default_qdisc\nnet.core.somaxconn = 65535\n";
        assert_eq!(
            parse_skipped_marker(text),
            vec![
                "net.ipv4.tcp_congestion_control".to_string(),
                "net.core.default_qdisc".to_string()
            ]
        );
        assert!(parse_skipped_marker("net.core.somaxconn = 1\n").is_empty());
    }


    #[test]
    fn startup_reapply_accept_ra_docker_guard_and_per_interface_condition() {
        let mut conf = BTreeMap::new();
        conf.insert("net.ipv6.conf.all.accept_ra".into(), "0".into());
        conf.insert("net.ipv6.conf.all.forwarding".into(), "0".into());
        let mut runtime = HashMap::new();
        runtime.insert("net.ipv6.conf.all.accept_ra".into(), "2".into());
        runtime.insert("net.ipv6.conf.all.forwarding".into(), "1".into());
        // Docker present: accept_ra=0 and forwarding=0 both held.
        let plan = plan_startup_reapply(&conf, &runtime, true);
        assert!(plan.writes.is_empty(), "{:?}", plan.writes);
        assert_eq!(plan.skipped.len(), 2, "{:?}", plan.skipped);
        // No Docker: accept_ra=0 writes, forwarding=0 still held
        // (nft forwarding may own it).
        let plan = plan_startup_reapply(&conf, &runtime, false);
        assert_eq!(
            plan.writes,
            vec![("net.ipv6.conf.all.accept_ra".to_string(), "0".to_string())]
        );

        // Per-interface ensure is unconditional when forwarding
        // is persisted on with accept_ra=2 (all or default).
        let mut conf = BTreeMap::new();
        conf.insert("net.ipv6.conf.all.forwarding".into(), "1".into());
        conf.insert("net.ipv6.conf.default.accept_ra".into(), "2".into());
        assert!(should_ensure_per_interface_accept_ra(&conf));
        conf.insert("net.ipv6.conf.default.accept_ra".into(), "1".into());
        assert!(!should_ensure_per_interface_accept_ra(&conf));
        conf.insert("net.ipv6.conf.all.accept_ra".into(), "2".into());
        conf.insert("net.ipv6.conf.all.forwarding".into(), "0".into());
        assert!(!should_ensure_per_interface_accept_ra(&conf));

        // Non-canonical zero/one spellings judge by value:
        // forwarding=00 is held like 0, forwarding=01 with
        // accept_ra=02 still ensures per-interface accept_ra.
        let mut conf = BTreeMap::new();
        conf.insert("net.ipv4.ip_forward".into(), "00".into());
        conf.insert("net.ipv6.conf.all.forwarding".into(), "00".into());
        conf.insert("net.ipv6.conf.all.accept_ra".into(), "00".into());
        let mut runtime = HashMap::new();
        runtime.insert("net.ipv4.ip_forward".into(), "1".into());
        runtime.insert("net.ipv6.conf.all.forwarding".into(), "1".into());
        runtime.insert("net.ipv6.conf.all.accept_ra".into(), "2".into());
        let plan = plan_startup_reapply(&conf, &runtime, true);
        assert!(plan.writes.is_empty(), "{:?}", plan.writes);
        assert_eq!(plan.skipped.len(), 3, "{:?}", plan.skipped);
        conf.insert("net.ipv6.conf.all.forwarding".into(), "01".into());
        conf.insert("net.ipv6.conf.all.accept_ra".into(), "02".into());
        assert!(should_ensure_per_interface_accept_ra(&conf));
        assert!(is_zero_value("00") && !is_zero_value("01"));
        assert!(is_nonzero_value("01") && !is_nonzero_value("00"));
    }

    #[test]
    fn persist_mirror_failure_and_double_failure_advice() {
        // Mirror target is a directory: new file still lands,
        // failure is a note with cause-specific advice.
        let dir = tune_test_dir("persist-mirror-fail");
        let new_path = dir.join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::create_dir_all(&legacy_path).unwrap();
        let notes = persist_tune_conf_to(
            &new_path,
            &legacy_path,
            b"net.core.somaxconn = 65535\n",
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&new_path).unwrap(),
            "net.core.somaxconn = 65535\n"
        );
        assert!(
            notes.iter().any(|n| n.contains("镜像失败") && n.contains("符号链接/非普通文件")),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&dir);

        // Both writes fail: error names both and tells the
        // operator to re-run the install script.
        let dir = tune_test_dir("persist-double-fail");
        let new_path = dir.join("missing-a").join(SYSCTL_CONF_NAME);
        let legacy_path = dir.join("missing-b").join(LEGACY_SYSCTL_CONF_NAME);
        let err = persist_tune_conf_to(
            &new_path,
            &legacy_path,
            b"net.core.somaxconn = 65535\n",
        )
        .unwrap_err();
        assert!(err.contains("亦失败"), "{err}");
        assert!(err.contains("重跑安装脚本"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tune_conf_write_refuses_third_hardlink() {
        // nlink > 1 to a file that is not the other tune conf:
        // writing through this name would clobber that file.
        let dir = tune_test_dir("write-nlink");
        let path = dir.join(SYSCTL_CONF_NAME);
        let other = dir.join("other.conf");
        fs::write(&path, "net.core.somaxconn = 4096\n").unwrap();
        fs::hard_link(&path, &other).unwrap();
        assert!(write_tune_conf_in_place(&path, b"net.core.somaxconn = 65535\n").is_err());
        assert_eq!(
            fs::read_to_string(&other).unwrap(),
            "net.core.somaxconn = 4096\n"
        );
        // Clearing a non-empty third-hardlinked file also fails
        // instead of truncating the shared inode.
        let legacy_path = dir.join(LEGACY_SYSCTL_CONF_NAME);
        fs::write(&legacy_path, "").unwrap();
        assert!(clear_tune_conf_files_at(&path, &legacy_path).is_err());
        assert_eq!(
            fs::read_to_string(&other).unwrap(),
            "net.core.somaxconn = 4096\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bbr_warning_dedupes_against_skipped_key() {
        // Module not loaded yet: warn once, with the autoload
        // wording — never "kernel does not provide BBR / will skip".
        let warning = bbr_unavailable_warning(false, &[]).expect("warning when bbr unloaded");
        assert!(warning.contains("当前未加载 BBR"), "{warning}");
        assert!(warning.contains("应用调优时将尝试加载"), "{warning}");
        assert!(warning.contains("失败则保留现值"), "{warning}");
        // Last apply already skipped the key: the skipped warning
        // carries the reason, no second BBR warning.
        assert_eq!(
            bbr_unavailable_warning(
                false,
                &["net.ipv4.tcp_congestion_control".to_string()]
            ),
            None
        );
        // An unrelated skipped key does not suppress the warning.
        assert!(bbr_unavailable_warning(false, &["net.core.default_qdisc".to_string()]).is_some());
        // Loaded: no warning regardless of skipped state.
        assert_eq!(bbr_unavailable_warning(true, &[]), None);
        assert_eq!(
            bbr_unavailable_warning(true, &["net.ipv4.tcp_congestion_control".to_string()]),
            None
        );
    }
}
