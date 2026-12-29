use flyx_common::protocol::TuneApplyRequest;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

const SYSCTL_CONF_PATH: &str = "/etc/sysctl.d/99-flyx-tune.conf";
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
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map(|_| ())
        .map_err(|e| e.to_string())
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

fn read_tune_conf() -> (String, BTreeMap<String, String>, bool) {
    let Ok(text) = fs::read_to_string(SYSCTL_CONF_PATH) else {
        return (String::new(), BTreeMap::new(), false);
    };
    let profile = match text.lines().next() {
        Some(first) if first.contains("profile=exit") => "exit".to_string(),
        Some(first) if first.contains("profile=relay") => "relay".to_string(),
        _ => String::new(),
    };
    let nonempty = !text.trim().is_empty();
    (profile, parse_sysctl_conf(&text), nonempty)
}

/// Skipped keys from the last partial apply, persisted as a conf
/// header comment so a later status read still reports
/// applied=false/partial with the skipped set instead of
/// forgetting them once the apply response is gone.
fn parse_skipped_marker(text: &str) -> Vec<String> {
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("# flyx-skipped:") {
            return rest
                .split(',')
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty())
                .collect();
        }
    }
    Vec::new()
}

fn read_tune_skipped() -> Vec<String> {
    fs::read_to_string(SYSCTL_CONF_PATH)
        .map(|t| parse_skipped_marker(&t))
        .unwrap_or_default()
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

struct OverrideFile {
    path: String,
    /// True when this file is applied after 99-flyx-tune.conf at
    /// boot (basename sorts later, or /etc/sysctl.conf via the
    /// 99-sysctl.conf symlink), so it wins over FLYX after reboot.
    wins_over_flyx: bool,
    keys: Vec<String>,
}

/// Pure core of the scan: given (path, wins_over_flyx, text) for
/// candidate files, list those setting managed keys.
fn scan_override_files(files: &[(String, bool, String)]) -> Vec<OverrideFile> {
    let mut out = Vec::new();
    for (path, wins, text) in files {
        let conf = parse_sysctl_conf(text);
        let keys: Vec<String> = conf
            .keys()
            .filter(|k| MANAGED_TUNE_KEYS.contains(&k.as_str()))
            .cloned()
            .collect();
        if !keys.is_empty() {
            out.push(OverrideFile {
                path: path.clone(),
                wins_over_flyx: *wins,
                keys,
            });
        }
    }
    out
}

fn collect_override_files() -> Vec<OverrideFile> {
    let mut candidates: Vec<(String, bool, String)> = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/sysctl.conf") {
        // On Debian/Ubuntu /etc/sysctl.d/99-sysctl.conf symlinks
        // here and loads after 99-flyx-tune.conf.
        candidates.push(("/etc/sysctl.conf".to_string(), true, text));
    }
    // sysctl --system precedence: /etc > /run > /usr/local/lib >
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
            if dir == "/etc/sysctl.d" && name == "99-flyx-tune.conf" {
                continue;
            }
            let path = format!("{dir}/{name}");
            if let Ok(text) = fs::read_to_string(&path) {
                let wins = name.as_str() > "99-flyx-tune.conf";
                candidates.push((path, wins, text));
            }
        }
    }
    scan_override_files(&candidates)
}

/// Split override files by severity: a file loading after
/// 99-flyx-tune.conf wins at boot and defeats the tune (warning);
/// a file loading before it is normal sysctl layering — FLYX
/// values take precedence and the file is untouched (notice).
fn override_warnings(files: &[OverrideFile]) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut notices = Vec::new();
    for f in files {
        let shown: Vec<&str> = f.keys.iter().take(6).map(String::as_str).collect();
        let extra = if f.keys.len() > 6 {
            format!(" 等 {} 个键", f.keys.len())
        } else {
            String::new()
        };
        if f.wins_over_flyx {
            warnings.push(format!(
                "{} 设置了受管参数（{}{}），其重启加载顺序在 99-flyx-tune.conf 之后，重启后会覆盖 FLYX 调优值；建议清理该文件中的这些项",
                f.path,
                shown.join(", "),
                extra
            ));
        } else {
            notices.push(format!(
                "{} 设置了受管参数（{}{}），其加载顺序在 99-flyx-tune.conf 之前，重启时 FLYX 调优值优先；该文件本身不改动",
                f.path,
                shown.join(", "),
                extra
            ));
        }
    }
    (warnings, notices)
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
        .is_some_and(|v| v == "0")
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
    let (profile, conf, conf_nonempty) = read_tune_conf();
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

    let settings = compare_settings(&conf, &runtime, &writable);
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
    let skipped_keys = read_tune_skipped();
    let partial = partial || !skipped_keys.is_empty();
    let applied = conf_nonempty && !conf.is_empty() && drift.is_empty() && !partial;

    let (has_snapshot, snapshot_legacy, snapshot_corrupt) = match load_snapshot() {
        SnapshotState::Present(s) => (true, s.legacy_no_original, None),
        SnapshotState::Missing => (false, false, None),
        SnapshotState::Corrupt(e) => (false, false, Some(e)),
    };

    // Warnings need action (drift, skipped keys, a file that wins
    // over FLYX at boot, unwritable /proc, BBR not loaded, corrupt
    // snapshot, Docker forwarding conflict, hashsize ratio);
    // notices are informational state the user should know but
    // that does not block or undo the tune (normal sysctl
    // layering, legacy/no snapshot, snapshot without conf).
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
    let (override_warn, override_notice) = override_warnings(&collect_override_files());
    warnings.extend(override_warn);
    notices.extend(override_notice);
    if !net_writable {
        warnings.push(
            "当前环境 /proc/sys/net 不可写（容器只读挂载或缺少 CAP_NET_ADMIN），调优参数无法应用；请在宿主机上运行 agent 或授予网络管理能力"
                .to_string(),
        );
    }
    if let Some(warning) = bbr_unavailable_warning(bbr_available, &skipped_keys) {
        warnings.push(warning);
    }
    if !drift.is_empty() {
        warnings.push(format!(
            "以下参数运行时值与持久化配置不一致（可能被其他工具改动，或重启后未被加载）：{}",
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
    // A legacy snapshot holds no values: the legacy notice above
    // already covers it, and restore would not write per-snapshot.
    if has_snapshot && !conf_nonempty && !snapshot_legacy {
        notices.push(
            "存在首次调优前快照但持久化配置为空（配置可能被手动清空），恢复原配置将按快照逐键写回运行时值"
                .to_string(),
        );
    }
    if docker_present() && conf.get("net.ipv4.ip_forward").is_some_and(|v| v == "0") {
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
        // The install scripts pre-create the (empty) tune file so
        // the unit's single-file ReadWritePaths works, and restore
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
                if let Err(e) = fs::write(proc_sys_path(key), format!("{value}\n")) {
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
    let (_old_profile, old_conf, old_conf_nonempty) = read_tune_conf();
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
    let is_exit = normalized_profile == "exit" && req.profile.trim() == "exit";
    if is_exit && !params.contains_key("net.ipv4.ip_forward") {
        let current = runtime
            .get("net.ipv4.ip_forward")
            .map(String::as_str)
            .unwrap_or("未知");
        if current == "1" || docker_present() {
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
        .is_some_and(|v| v.trim() != "0");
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
        if key == "net.ipv6.conf.all.forwarding" && value.trim() != "0" {
            // Also set accept_ra=2 on every already-up non-loopback
            // interface so enabling forwarding does not immediately
            // drop SLAAC routes; best effort, failures noted.
            if let Ok(entries) = fs::read_dir("/proc/sys/net/ipv6/conf") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if matches!(name.to_str(), Some("all" | "default" | "lo")) {
                        continue;
                    }
                    if let Err(e) = fs::write(entry.path().join("accept_ra"), b"2\n") {
                        notes.push(format!(
                            "接口 {} accept_ra=2 写入失败: {e}",
                            name.to_string_lossy()
                        ));
                    }
                }
            }
        }
        match fs::write(proc_sys_path(key), format!("{value}\n")) {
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
            match fs::write(proc_sys_path(key), format!("{value}\n")) {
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
    if let Err(e) = write_tune_conf_in_place(Path::new(SYSCTL_CONF_PATH), content.as_bytes()) {
        let rollback_failures = rollback_writes(&written);
        return Err(format!(
            "写入 {SYSCTL_CONF_PATH} 失败，已回滚运行时改动：{e}{}",
            if rollback_failures.is_empty() {
                String::new()
            } else {
                format!("；回滚亦有失败：{}", rollback_failures.join("；"))
            }
        ));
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
    let (_profile, conf, conf_nonempty) = read_tune_conf();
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
        if let Some(e) = &snapshot_corrupt {
            return Ok(build_tune_status(
                vec![format!(
                    "无调优持久化配置，但调优快照损坏（{e}），未改动运行时参数；快照保留供检查"
                )],
                true,
                &[],
            ));
        }
        // A legacy snapshot with no originals and no conf keys is
        // dead state: clear it so the next apply captures fresh
        // originals instead of forever estimating defaults.
        let mut notes = vec![
            "无 FLYX 调优持久化配置，未改动任何运行时参数（不再执行 sysctl --system 全量重载）"
                .to_string(),
        ];
        let mut partial = false;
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

    let mut notes: Vec<String> = Vec::new();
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
            && value == "0"
            && read_proc_sys(key).is_some_and(|cur| cur == "1")
        {
            docker_guard.push(format!("{key} 保持 1（检测到 Docker）"));
            continue;
        }
        match fs::write(proc_sys_path(key), format!("{value}\n")) {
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

    // Truncate in place instead of deleting: unlink needs a
    // writable parent dir, which the unit deliberately does not
    // grant (see write_tune_conf_in_place), and the empty file
    // must remain for the next apply.
    if conf_nonempty || fs::symlink_metadata(SYSCTL_CONF_PATH).is_ok() {
        write_tune_conf_in_place(Path::new(SYSCTL_CONF_PATH), b"").map_err(|e| {
            format!(
                "运行时参数已恢复，但清空 {SYSCTL_CONF_PATH} 失败（重启后调优会重新加载）: {e}"
            )
        })?;
    }
    // Estimated defaults and untouched unknown keys are partial
    // restores, said plainly — never a clean "restored original".
    let mut partial = !docker_guard.is_empty()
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

/// Persist the tune conf by truncating the existing file in
/// place. The canonical unit narrows ReadWritePaths to this single
/// file under ProtectSystem=strict, so the parent directory is
/// read-only in the agent's mount namespace: an atomic
/// tmp-file+rename (write_file_atomic) or an unlink would fail
/// EROFS. The install scripts pre-create the file agent-owned
/// 0600; create is only a fallback for writable-parent installs.
/// A symlinked conf is refused — in-place write would follow it
/// outside /etc/sysctl.d.
fn write_tune_conf_in_place(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} 不是真实文件，拒绝写入", path.display()),
            ));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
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
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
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
        "net.ipv4.tcp_notsent_lowat" => parse_uint_in(value, 0, 1 << 30).is_some(),
        // "min default max" triples, non-decreasing.
        "net.ipv4.tcp_rmem" | "net.ipv4.tcp_wmem" => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            parts.len() == 3
                && parts
                    .iter()
                    .map(|p| parse_uint_in(p, 256, 1 << 30))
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

    #[test]
    fn override_scan_lists_managed_keys_per_file() {
        let files = vec![
            (
                "/etc/sysctl.conf".to_string(),
                true,
                "net.core.somaxconn = 4096\nvm.swappiness = 10\n".to_string(),
            ),
            (
                "/etc/sysctl.d/10-user.conf".to_string(),
                false,
                "# net.ipv4.ip_forward = 1\nnet/ipv4/tcp_fastopen = 3\n".to_string(),
            ),
            (
                "/usr/lib/sysctl.d/50-default.conf".to_string(),
                false,
                "kernel.printk = 4 4 1 7\n".to_string(),
            ),
        ];
        let found = scan_override_files(&files);
        assert_eq!(found.len(), 2);
        assert!(found[0].wins_over_flyx);
        assert_eq!(found[0].keys, vec!["net.core.somaxconn"]);
        assert!(!found[1].wins_over_flyx);
        // Slash-separated keys normalize to dotted form.
        assert_eq!(found[1].keys, vec!["net.ipv4.tcp_fastopen"]);
        // Wins-over-FLYX is a warning; normal layering (loads
        // before 99-flyx-tune.conf) is only a notice.
        let (warnings, notices) = override_warnings(&found);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("覆盖 FLYX"));
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("FLYX 调优值优先"));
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
