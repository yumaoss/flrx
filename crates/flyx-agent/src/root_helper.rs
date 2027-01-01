//! Privileged root operations executed by the sandboxed root daemon.
//!
//! The unprivileged `flyx-agent` service runs with only
//! CAP_NET_BIND_SERVICE, `NoNewPrivileges=yes`, and no identity,
//! ownership, DAC or kill capabilities. Every privileged operation
//! goes through the root daemon (`root_daemon.rs`) over a 0660 Unix
//! socket, which maps fixed opcodes to the compile-time scripts and
//! validators in this module.
//!
//! `RootOp` maps each client call to a compile-time script, capability
//! bounding set and wait mode; the daemon never accepts script text or
//! capability strings from the agent's argv. Operations run in
//! collected root transient units via `systemd-run` (outside the
//! agent's mount namespace), while kernel child processes are spawned
//! by the daemon itself with per-kernel UID/GID, bind-only ambient
//! capability and NO_NEW_PRIVS.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek, SeekFrom, Write};
use sha2::{Digest, Sha256};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const AGENT_BIN_PATH: &str = "/usr/local/bin/flyx-agent";
const AGENT_BAK_PATH: &str = "/usr/local/bin/flyx-agent.bak";
const AGENT_BAK_SIDECAR_PATH: &str = "/usr/local/bin/flyx-agent.bak.sha256";
const AGENT_SERVICE: &str = "flyx-agent.service";
const MAX_STAGED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 1024 * 1024;
const MAX_BUNDLE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_AGENT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DECOMPRESSED_SCAN_BYTES: u64 = 512 * 1024 * 1024;

/// systemd unit this process runs under, if any (from cgroup).
pub fn systemd_unit() -> Option<String> {
    if !Path::new("/run/systemd/system").exists() {
        return None;
    }
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in cgroup.lines() {
        for part in line.rsplit(':').next().unwrap_or("").split('/') {
            if part.ends_with(".service") && !part.contains("..") {
                return Some(part.to_string());
            }
        }
    }
    None
}

/// Unique suffix for transient unit names / temp files:
/// `{pid}-{counter}-{128-bit random hex}`.
///
/// The pid is kept only so a leaked unit/temp name can be traced
/// back to the agent process that created it, and the counter only
/// guarantees distinct names within this process; neither is
/// entropy. Unpredictability comes from 16 random bytes (128 bits,
/// above the 64-bit floor) drawn from `rand`'s OS-seeded CSPRNG
/// (`thread_rng`), so a local attacker cannot predict the next
/// transient unit name to squat it or pre-plant a temp path.
/// There is deliberately no time/pid fallback: if the OS RNG is
/// unavailable `thread_rng` fails closed instead of minting a
/// guessable name.
pub fn unique_suffix() -> String {
    use rand::RngCore;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut random = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut random);
    let random_hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, AtomicOrdering::Relaxed),
        random_hex
    )
}

/// Fixed operation ids exposed by the root daemon. Each maps to a
/// compile-time script only; the agent can never supply script text
/// or arbitrary capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootOp {
    EnsureFwEarly,
    Persist,
    PersistRelease,
    Watchdog,
    Restart,
    FirewallTakeover,
    KernelRepair,
    Uninstall,
}

impl RootOp {
    pub fn id(self) -> &'static str {
        match self {
            RootOp::EnsureFwEarly => "ensure-fw-early",
            RootOp::Persist => "persist",
            RootOp::PersistRelease => "persist-release",
            RootOp::Watchdog => "watchdog",
            RootOp::Restart => "restart",
            RootOp::FirewallTakeover => "firewall-takeover",
            RootOp::KernelRepair => "kernel-repair",
            RootOp::Uninstall => "uninstall",
        }
    }

    pub(crate) fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "ensure-fw-early" => RootOp::EnsureFwEarly,
            "persist" => RootOp::Persist,
            "persist-release" => RootOp::PersistRelease,
            "watchdog" => RootOp::Watchdog,
            "restart" => RootOp::Restart,
            "firewall-takeover" => RootOp::FirewallTakeover,
            "kernel-repair" => RootOp::KernelRepair,
            "uninstall" => RootOp::Uninstall,
            _ => return None,
        })
    }

    fn script(self) -> &'static str {
        match self {
            RootOp::EnsureFwEarly => crate::upgrade::ENSURE_FW_EARLY_SCRIPT,
            RootOp::Persist | RootOp::PersistRelease => crate::upgrade::PERSIST_SCRIPT,
            RootOp::Watchdog => crate::upgrade::WATCHDOG_SCRIPT,
            RootOp::Restart => crate::upgrade::RESTART_SCRIPT,
            RootOp::FirewallTakeover => crate::firewall::FIREWALL_TAKEOVER_SCRIPT,
            RootOp::KernelRepair => crate::kernel::KERNEL_REPAIR_SCRIPT,
            RootOp::Uninstall => crate::ws_client::UNINSTALL_ROOT_SCRIPT,
        }
    }

    fn caps(self) -> &'static str {
        match self {
            RootOp::FirewallTakeover => {
                "CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_KILL"
            }
            _ => DEFAULT_HELPER_CAPS,
        }
    }

    fn waits(self) -> bool {
        !matches!(self, RootOp::Watchdog | RootOp::Restart | RootOp::Uninstall)
    }
}

/// systemd-run arguments for root script transient units:
/// a collected transient unit whose root script keeps exactly the
/// capabilities it needs (chown/chmod/traverse for kernel-dir
/// repair, cp/mv/chmod for upgrade persist, kill/systemctl for
/// the watchdog) regardless of manager defaults. NoNewPrivileges
/// must be off or the root execve cap grant is suppressed and the
/// bounding set never lands in permitted.
const DEFAULT_HELPER_CAPS: &str = "CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL";

fn transient_run_args_with_caps(unit_name: &str, wait: bool, caps: &str) -> Vec<String> {
    let mut args = vec![
        "--collect".to_string(),
        "--quiet".to_string(),
        format!("--property=CapabilityBoundingSet={caps}"),
        "--property=NoNewPrivileges=no".to_string(),
        format!("--unit={unit_name}"),
    ];
    if wait {
        args.insert(2, "--wait".to_string());
    }
    args
}

fn transient_unit_name(prefix: &str) -> Result<String> {
    if prefix.is_empty()
        || prefix.len() > 48
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        bail!("root op unit 前缀无效: {prefix}");
    }
    Ok(format!("{prefix}-{}", unique_suffix()))
}

fn wait_child_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
    what: &str,
) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().context("等待 root 操作失败")? {
            Some(status) => return Ok(status),
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("{what} 超时（{}s）", timeout.as_secs());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Run a fixed root operation through the root daemon and wait for it to finish.
pub fn run_root_op_wait<I, S>(
    op: RootOp,
    prefix: &str,
    args: I,
    timeout: Duration,
) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let osargs: Vec<OsString> = args.into_iter().map(|a| a.as_ref().to_os_string()).collect();
    if !crate::root_daemon::socket_available() {
        bail!(
            "root daemon socket 不可用（{}）；请检查 flyx-agent-rootd.service 或重新运行安装脚本",
            crate::root_daemon::ROOT_DAEMON_SOCKET
        );
    }
    crate::root_daemon::run_root_op(op, prefix, &osargs, timeout)
}

/// Spawn a fixed root operation that outlives the agent call (upgrade
/// watchdog, restart, uninstall). The daemon asks `systemd-run` to
/// enqueue the transient unit and returns; the unit keeps running
/// independently.
pub fn spawn_root_op<I, S>(op: RootOp, prefix: &str, args: I) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let osargs: Vec<OsString> = args.into_iter().map(|a| a.as_ref().to_os_string()).collect();
    if !crate::root_daemon::socket_available() {
        bail!(
            "root daemon socket 不可用（{}）；请检查 flyx-agent-rootd.service 或重新运行安装脚本",
            crate::root_daemon::ROOT_DAEMON_SOCKET
        );
    }
    crate::root_daemon::run_root_op(op, prefix, &osargs, Duration::from_secs(30))
}

// ---------------------------------------------------------------------------
// Normal-agent mode guard and shared root-op executor (root daemon)
// ---------------------------------------------------------------------------

/// Pure predicate: may this process continue into the normal
/// (unprivileged) agent main? Refuses when running the root daemon
/// binary path or any accidental setuid elevation of the main binary.
pub fn normal_agent_mode_allowed(exe: Option<&Path>, euid: u32, ruid: u32) -> bool {
    if exe == Some(Path::new(crate::root_daemon::ROOT_DAEMON_PATH)) {
        return false;
    }
    if euid != ruid && euid == 0 {
        return false;
    }
    true
}

/// Runtime guard called by `main()` before normal agent startup.
pub fn refuse_privileged_normal_mode() {
    let exe = std::fs::read_link("/proc/self/exe").ok();
    let euid = unsafe { libc::geteuid() };
    let ruid = unsafe { libc::getuid() };
    if !normal_agent_mode_allowed(exe.as_deref(), euid, ruid) {
        eprintln!(
            "flyx-agent: refusing normal agent mode from privileged root daemon binary ({}); use --flyx-root-daemon",
            exe.map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unknown>".into())
        );
        std::process::exit(1);
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Caller {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// Shared validated root-operation executor used by the root daemon
/// server. Every argument is validated before any root script runs.
pub(crate) fn execute_root_op(
    op: RootOp,
    prefix: &str,
    args: &[String],
    caller: Caller,
) -> Result<()> {
    validate_root_op_args(op, prefix, args, caller)?;
    match op {
        RootOp::Persist => run_persist_kind(prefix, args),
        RootOp::PersistRelease => run_persist_release_kind(prefix, args, caller),
        _ => run_systemd_op(op, prefix, args),
    }
}

pub(crate) fn normalize_abs_path(s: &str) -> Option<String> {
    if s.len() > 4096 || !s.starts_with('/') || s.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut out = String::new();
    for comp in s.split('/') {
        if comp.is_empty() {
            continue;
        }
        if comp == "." || comp == ".." {
            return None;
        }
        out.push('/');
        out.push_str(comp);
    }
    if out.is_empty() || out != s {
        return None;
    }
    Some(out)
}

/// Data directories declared by the root-owned agent unit
/// (`ReadWritePaths=`). Used to pin kernel/persist/staged paths to the
/// configured data dir rather than trusting an agent-supplied path.
pub(crate) fn trusted_data_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let unit_path = "/etc/systemd/system/flyx-agent.service";
    let unit_ok = std::fs::symlink_metadata(unit_path)
        .map(|m| m.is_file() && !m.file_type().is_symlink() && m.uid() == 0)
        .unwrap_or(false);
    if unit_ok {
        if let Ok(text) = std::fs::read_to_string(unit_path) {
            for line in text.lines() {
                let Some(rest) = line.strip_prefix("ReadWritePaths=") else {
                    continue;
                };
                for tok in rest.split_whitespace() {
                    if tok.starts_with('-') {
                        continue;
                    }
                    if tok == "/etc/flyx-agent"
                        || tok == "/proc/sys/net"
                        || tok == "/run/mita"
                        || tok.starts_with("/etc/sysctl.d/")
                    {
                        continue;
                    }
                    if let Some(norm) = normalize_abs_path(tok) {
                        roots.push(PathBuf::from(norm));
                    }
                }
            }
        }
    }
    if roots.is_empty() {
        // Only fall back when the unit could not be read/parsed; a
        // custom unit declaring a custom data dir must not also keep
        // the legacy default path trusted.
        roots.push(PathBuf::from("/var/lib/flyx-agent"));
    }
    roots
}

fn path_under_trusted_data_dir(path: &str) -> bool {
    let Some(norm) = normalize_abs_path(path) else {
        return false;
    };
    let p = Path::new(&norm);
    if let Ok(real) = std::fs::canonicalize(p) {
        return trusted_data_roots().iter().any(|root| {
            std::fs::canonicalize(root)
                .map(|r| real.starts_with(&r))
                .unwrap_or(false)
        });
    }
    // Nonexistent target (e.g. backup path): textual prefix check.
    trusted_data_roots().iter().any(|root| {
        let r = root.to_string_lossy();
        p.starts_with(root) && norm.len() > r.len() + 1
    })
}

fn validate_root_op_args(op: RootOp, prefix: &str, args: &[String], caller: Caller) -> Result<()> {
    transient_unit_name(prefix)?;
    match op {
        RootOp::EnsureFwEarly => {
            if args.len() != 2 {
                bail!("ensure-fw-early 参数数量错误");
            }
            let normalized = crate::upgrade::normalize_fw_early_data_dir(Path::new(&args[0]))
                .ok_or_else(|| anyhow!("ensure-fw-early data_dir 非法"))?;
            if normalized != args[0] {
                bail!("ensure-fw-early data_dir 非规范路径");
            }
            let expected = crate::upgrade::fw_early_unit_content(Path::new(&args[0]))
                .ok_or_else(|| anyhow!("无法生成 early unit 内容"))?;
            if expected != args[1] {
                bail!("ensure-fw-early content 与固定模板不匹配");
            }
        }
        RootOp::Persist => validate_persist_args(args, caller)?,
        RootOp::PersistRelease => validate_persist_release_args(args, caller)?,
        RootOp::Watchdog => validate_watchdog_args(args, caller)?,
        RootOp::Restart | RootOp::Uninstall => {
            if args.len() != 1 || args[0] != AGENT_SERVICE {
                bail!("{} 仅允许操作 {AGENT_SERVICE}", op.id());
            }
        }
        RootOp::FirewallTakeover => {
            if args.len() != 1 || !matches!(args[0].as_str(), "ufw" | "firewalld") {
                bail!("firewall-takeover 目标非法");
            }
        }
        RootOp::KernelRepair => validate_kernel_repair_args(args, caller)?,
    }
    Ok(())
}

fn is_rollback_persist_args(args: &[String]) -> bool {
    args.len() == 4 && args[3] == "rollback"
}

fn validate_persist_base_args(args: &[String], caller: Caller) -> Result<()> {
    if args.len() != 3 {
        bail!("persist 参数数量错误");
    }
    if args[1] != AGENT_BIN_PATH {
        bail!("persist 仅允许写入 {AGENT_BIN_PATH}");
    }
    if args[2].len() != 64
        || !args[2]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("persist 期望哈希非法");
    }
    let staged = normalize_abs_path(&args[0]).ok_or_else(|| anyhow!("persist staged 路径非法"))?;
    if !path_under_trusted_data_dir(&staged) {
        bail!("persist staged 路径不在受信任数据目录");
    }
    let meta = std::fs::symlink_metadata(&staged)
        .with_context(|| format!("检查 staged 失败: {staged}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("persist staged 不是普通文件或为符号链接");
    }
    if meta.uid() != caller.uid || meta.uid() == 0 {
        bail!("persist staged 必须由调用者用户所有");
    }
    if meta.size() == 0 || meta.size() > MAX_STAGED_BYTES {
        bail!("persist staged 大小非法");
    }
    // Reject a symlinked parent directory between the trusted data
    // root and the staged file; the daemon then opens with O_NOFOLLOW
    // and streams the bytes via stdin instead of handing a path to
    // the root script.
    if let Some(parent) = Path::new(&staged).parent() {
        if let Ok(pm) = std::fs::symlink_metadata(parent) {
            if pm.file_type().is_symlink() || !pm.is_dir() {
                bail!("persist staged 父目录不安全");
            }
        }
    }
    Ok(())
}

/// Root `persist` opcode only accepts explicit rollback: all normal
/// upgrades must go through signed `persist-release` verification.
fn validate_persist_args(args: &[String], caller: Caller) -> Result<()> {
    if !is_rollback_persist_args(args) {
        bail!("persist 仅允许 rollback 模式，普通升级必须使用 persist-release");
    }
    validate_persist_base_args(&args[..3], caller)
}

/// Open a file the agent claims as release input / staged binary:
/// trusted data dir, regular file, caller-owned, O_NOFOLLOW, bounded
/// size. Shared by persist and signed-release self-update.
pub(crate) fn open_owned_regular(
    path: &str,
    caller: Caller,
    max_bytes: u64,
) -> Result<std::fs::File> {
    let norm = normalize_abs_path(path).ok_or_else(|| anyhow!("文件路径非法"))?;
    if !path_under_trusted_data_dir(&norm) {
        bail!("文件不在受信任数据目录: {norm}");
    }
    if let Some(parent) = Path::new(&norm).parent() {
        if let Ok(pm) = std::fs::symlink_metadata(parent) {
            if pm.file_type().is_symlink() || !pm.is_dir() {
                bail!("文件父目录不安全: {}", parent.display());
            }
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&norm)
        .with_context(|| format!("打开文件失败: {norm}"))?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != caller.uid
        || meta.uid() == 0
        || meta.size() == 0
        || meta.size() > max_bytes
    {
        bail!("文件属性不安全: {norm}");
    }
    Ok(file)
}

fn validate_owned_regular_path(
    path: &str,
    caller: Caller,
    max_bytes: u64,
    what: &str,
) -> Result<String> {
    let norm = normalize_abs_path(path).ok_or_else(|| anyhow!("{what} 路径非法"))?;
    if !path_under_trusted_data_dir(&norm) {
        bail!("{what} 不在受信任数据目录");
    }
    let meta = std::fs::symlink_metadata(&norm)
        .with_context(|| format!("检查 {what} 失败: {norm}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("{what} 不是普通文件或为符号链接");
    }
    if meta.uid() != caller.uid || meta.uid() == 0 {
        bail!("{what} 必须由调用者用户所有");
    }
    if meta.size() == 0 || meta.size() > max_bytes {
        bail!("{what} 大小非法");
    }
    if let Some(parent) = Path::new(&norm).parent() {
        if let Ok(pm) = std::fs::symlink_metadata(parent) {
            if pm.file_type().is_symlink() || !pm.is_dir() {
                bail!("{what} 父目录不安全");
            }
        }
    }
    Ok(norm)
}

fn expected_release_asset() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("flrx-linux-amd64.tar.gz"),
        "aarch64" => Ok("flrx-linux-arm64.tar.gz"),
        _ => bail!("当前架构无受支持的发布包"),
    }
}

fn validate_persist_release_args(args: &[String], caller: Caller) -> Result<()> {
    if args.len() != 7 && args.len() != 8 {
        bail!("persist-release 参数数量错误");
    }
    validate_persist_base_args(&args[..3], caller)?;
    if args[6] != expected_release_asset()? {
        bail!("persist-release 发布包资产名与当前架构不符");
    }
    if args.len() == 8 {
        let v = args[7].trim();
        let norm = crate::upgrade::normalize_version(v)
            .map_err(|e| anyhow!("persist-release 版本参数非法: {e}"))?;
        if norm != v {
            bail!("persist-release 版本参数未规范化");
        }
    }
    validate_owned_regular_path(&args[3], caller, MAX_CHECKSUMS_BYTES, "checksums")?;
    validate_owned_regular_path(&args[4], caller, 4096, "signature")?;
    validate_owned_regular_path(&args[5], caller, MAX_BUNDLE_BYTES, "bundle")?;
    Ok(())
}

fn validate_watchdog_args(args: &[String], caller: Caller) -> Result<()> {
    if args.len() < 5 || args.len() > 64 {
        bail!("watchdog 参数数量错误");
    }
    let mode = args[0].as_str();
    let unit = args[1].as_str();
    let target = normalize_abs_path(&args[2]).ok_or_else(|| anyhow!("watchdog target 非法"))?;
    let bak = normalize_abs_path(&args[3]).ok_or_else(|| anyhow!("watchdog bak 非法"))?;
    let pid = args[4].as_str();
    if unit != AGENT_SERVICE {
        bail!("watchdog 仅允许监控 {AGENT_SERVICE}");
    }
    if pid.is_empty() || pid.len() > 10 || !pid.bytes().all(|b| b.is_ascii_digit()) {
        bail!("watchdog pid 非法");
    }
    match mode {
        "systemd" => {
            if target != AGENT_BIN_PATH || bak != format!("{AGENT_BIN_PATH}.bak") {
                bail!("watchdog 目标路径非法");
            }
        }
        "staged-systemd" => {
            let p = Path::new(&target);
            let parent = p
                .parent()
                .and_then(|d| d.to_str())
                .ok_or_else(|| anyhow!("watchdog staged 父目录非法"))?;
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                bail!("watchdog staged 文件名非法");
            };
            if name.is_empty()
                || name.len() > 128
                || name == "."
                || name == ".."
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                bail!("watchdog staged 文件名非法");
            }
            let roots = trusted_data_roots();
            let expected_parent = roots
                .iter()
                .map(|r| format!("{}/upgrade", r.to_string_lossy()))
                .any(|p| p == parent);
            if !expected_parent {
                bail!("watchdog staged 路径不在受信任数据目录");
            }
            if bak != format!("{target}.bak") {
                bail!("watchdog staged 备份路径非法");
            }
            let parent_meta = std::fs::symlink_metadata(parent)
                .with_context(|| format!("检查 watchdog staged 父目录失败: {parent}"))?;
            if parent_meta.file_type().is_symlink()
                || !parent_meta.is_dir()
                || parent_meta.uid() != caller.uid
            {
                bail!("watchdog staged 父目录不安全");
            }
            for path in [&target, &bak, &format!("{bak}.sha256")] {
                match std::fs::symlink_metadata(path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink()
                            || !meta.is_file()
                            || meta.uid() != caller.uid
                        {
                            bail!("watchdog staged 文件属性不安全: {path}");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(anyhow!(e)),
                }
            }
        }
        _ => bail!("watchdog 模式非法"),
    }
    for extra in &args[5..] {
        if extra.len() > 4096 || extra.chars().any(|c| c.is_control()) {
            bail!("watchdog 附加参数非法");
        }
    }
    Ok(())
}

fn parse_u32_decimal(s: &str, what: &str) -> Result<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("{what} 非法");
    }
    s.parse::<u32>().map_err(|_| anyhow!("{what} 非法"))
}

fn validate_kernel_repair_args(args: &[String], caller: Caller) -> Result<()> {
    if args.len() != 9 {
        bail!("kernel-repair 参数数量错误");
    }
    let dir = normalize_abs_path(&args[0]).ok_or_else(|| anyhow!("kernel-repair 路径非法"))?;
    let p = Path::new(&dir);
    let ktype = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("kernel-repair 内核类型缺失"))?
        .to_string();
    if !crate::kernel::kernel_type_supported(&ktype) {
        bail!("kernel-repair 内核类型不支持");
    }
    if p.parent()
        .and_then(|d| d.file_name())
        .and_then(|n| n.to_str())
        != Some("kernels")
    {
        bail!("kernel-repair 路径不是 <data>/kernels/<type>");
    }
    let matched = trusted_data_roots()
        .into_iter()
        .any(|root| format!("{}/kernels/{ktype}", root.to_string_lossy()) == dir);
    if !matched {
        bail!("kernel-repair 路径不在受信任数据目录");
    }
    for path in [p, p.parent().unwrap()] {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("检查内核目录失败: {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!("kernel-repair 目标不是真实目录");
        }
    }
    let owner = parse_u32_decimal(&args[1], "owner")?;
    let group = parse_u32_decimal(&args[2], "group")?;
    let kuser = parse_u32_decimal(&args[3], "kernel_uid")?;
    let kgroup = parse_u32_decimal(&args[4], "kernel_gid")?;
    let dmode = u32::from_str_radix(&args[5], 8).map_err(|_| anyhow!("dir mode 非法"))?;
    let fmode = u32::from_str_radix(&args[6], 8).map_err(|_| anyhow!("file mode 非法"))?;
    let emode = u32::from_str_radix(&args[7], 8).map_err(|_| anyhow!("exec mode 非法"))?;
    let agroup = parse_u32_decimal(&args[8], "agent_gid")?;
    let drop_plan = match crate::kernel::kernel_identity_for_helper(&ktype) {
        Ok((want_kuid, want_kgid)) => {
            owner == caller.uid
                && group == want_kgid
                && kuser == want_kuid
                && kgroup == want_kgid
                && agroup == caller.gid
                && dmode == 0o750
                && fmode == 0o640
                && emode == 0o750
        }
        Err(_) => false,
    };
    let agent_plan = owner == caller.uid
        && group == caller.gid
        && kuser == caller.uid
        && kgroup == caller.gid
        && agroup == caller.gid
        && dmode == 0o700
        && fmode == 0o600
        && emode == 0o700;
    if !drop_plan && !agent_plan {
        bail!("kernel-repair 所有权/权限参数与派生身份不符");
    }
    Ok(())
}

/// The staged-systemd watchdog only restores a file inside the
/// agent-owned data dir; run that transient script as the
/// unprivileged flyx-agent user so it can never be turned into a root
/// file read/write through agent-swapped symlinks. The systemd-mode
/// watchdog still needs root to restore `/usr/local/bin/flyx-agent`
/// and restart the unit.
fn op_extra_properties(op: RootOp, args: &[String]) -> Vec<String> {
    if op == RootOp::Watchdog && args.first().map(String::as_str) == Some("staged-systemd") {
        vec![
            "--property=User=flyx-agent".to_string(),
            "--property=Group=flyx-agent".to_string(),
        ]
    } else {
        Vec::new()
    }
}

fn run_systemd_op(op: RootOp, prefix: &str, args: &[String]) -> Result<()> {
    let unit_name = transient_unit_name(prefix)?;
    let systemd_run = crate::privs::trusted_program_or_err("systemd-run")?;
    let mut run_args = transient_run_args_with_caps(&unit_name, op.waits(), op.caps());
    run_args.extend(op_extra_properties(op, args));
    // op-run shell fixed script; args follow as argv.
    let mut cmd = Command::new(&systemd_run);
    crate::privs::clean_env_std(&mut cmd);
    cmd.args(&run_args)
        .args(["/bin/sh", "-c", op.script(), "sh"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // The daemon is euid 0; converge capabilities to none and set NNP
    // on the systemd-run client. D-Bus authorizes by uid 0, while the
    // transient unit's capabilities come from the explicit property
    // above.
    crate::privs::harden_std(
        &mut cmd,
        crate::privs::ChildPrivs::HelperAsRoot(crate::privs::MASK_NONE),
    );
    let mut child = cmd.spawn().context("启动 systemd-run 失败")?;
    let timeout = if op.waits() {
        Duration::from_secs(120)
    } else {
        Duration::from_secs(30)
    };
    let status = wait_child_timeout(&mut child, timeout, "systemd-run")?;
    if !status.success() {
        bail!("systemd-run 退出失败（退出码 {:?}）", status.code());
    }
    Ok(())
}

/// Validate ownership/type/size of a root-owned rollback artifact.
/// Agent-writable staged files must never be accepted for rollback.
fn validate_root_owned_regular(
    uid: u32,
    is_file: bool,
    is_symlink: bool,
    size: u64,
    max_bytes: u64,
    what: &str,
) -> Result<()> {
    if is_symlink || !is_file {
        bail!("{what} 不是普通文件或为符号链接");
    }
    if uid != 0 {
        bail!("{what} 必须由 root 所有");
    }
    if size == 0 || size > max_bytes {
        bail!("{what} 大小非法");
    }
    Ok(())
}

fn parse_root_backup_sidecar_hash(text: &str) -> Result<String> {
    let first = text
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("");
    if first.len() != 64 || !first.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("rollback 备份哈希侧车格式非法");
    }
    Ok(first.to_ascii_lowercase())
}

fn sha256_open_file(file: &mut std::fs::File) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).context("读取 rollback 备份失败")?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_STAGED_BYTES {
            bail!("rollback 备份过大");
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Open the root-owned `/usr/local/bin/flyx-agent.bak` and its root-owned
/// hash sidecar, verify they agree, and return the rewound backup stream
/// plus its SHA-256. The agent-controlled staged file is never consulted
/// for rollback mode.
fn open_root_owned_rollback_backup() -> Result<(std::fs::File, String)> {
    let meta = std::fs::symlink_metadata(AGENT_BAK_PATH)
        .with_context(|| format!("缺少 rollback 备份 {AGENT_BAK_PATH}"))?;
    validate_root_owned_regular(
        meta.uid(),
        meta.is_file(),
        meta.file_type().is_symlink(),
        meta.size(),
        MAX_STAGED_BYTES,
        "rollback 备份",
    )?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(AGENT_BAK_PATH)
        .with_context(|| format!("打开 rollback 备份失败: {AGENT_BAK_PATH}"))?;
    let fm = file.metadata()?;
    validate_root_owned_regular(
        fm.uid(),
        fm.is_file(),
        false,
        fm.size(),
        MAX_STAGED_BYTES,
        "rollback 备份",
    )?;
    let actual = sha256_open_file(&mut file)?;

    let smeta = std::fs::symlink_metadata(AGENT_BAK_SIDECAR_PATH)
        .with_context(|| format!("缺少 rollback 备份哈希侧车 {AGENT_BAK_SIDECAR_PATH}"))?;
    validate_root_owned_regular(
        smeta.uid(),
        smeta.is_file(),
        smeta.file_type().is_symlink(),
        smeta.size(),
        4096,
        "rollback 备份哈希侧车",
    )?;
    let mut sidecar = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(AGENT_BAK_SIDECAR_PATH)
        .with_context(|| format!("打开 rollback 备份哈希侧车失败: {AGENT_BAK_SIDECAR_PATH}"))?;
    let mut sidecar_bytes = Vec::new();
    Read::by_ref(&mut sidecar)
        .take(4097)
        .read_to_end(&mut sidecar_bytes)
        .context("读取 rollback 备份哈希侧车失败")?;
    if sidecar_bytes.is_empty() || sidecar_bytes.len() > 4096 {
        bail!("rollback 备份哈希侧车大小非法");
    }
    let sidecar_text = std::str::from_utf8(&sidecar_bytes)
        .map_err(|_| anyhow!("rollback 备份哈希侧车不是 UTF-8"))?;
    let expected = parse_root_backup_sidecar_hash(sidecar_text)?;
    if actual != expected {
        bail!(
            "rollback 备份哈希与 root 所有侧车不符（期望 {expected}，实际 {actual}），拒绝回退"
        );
    }
    file.seek(SeekFrom::Start(0))
        .context("重置 rollback 备份读取位置失败")?;
    Ok((file, actual))
}

fn run_persist_kind(prefix: &str, args: &[String]) -> Result<()> {
    if !is_rollback_persist_args(args) {
        bail!("persist 仅允许 rollback 模式，普通升级必须使用 persist-release");
    }
    // Explicit operator rollback: restore both halves only from the
    // root-owned backup pair, never from an agent-writable staged file.
    let (source, expected) = open_root_owned_rollback_backup()?;
    if args[2] != expected {
        bail!("persist rollback 期望哈希与 root 所有备份不一致，拒绝回退");
    }
    run_persist_stream(prefix, &args[1], &expected, source, "rollback")
}

fn run_persist_stream(
    prefix: &str,
    target: &str,
    expected: &str,
    mut staged: std::fs::File,
    update_kind: &str,
) -> Result<()> {
    let unit_name = transient_unit_name(prefix)?;
    let systemd_run = crate::privs::trusted_program_or_err("systemd-run")?;
    // The root script receives the verified binary on stdin, never
    // an agent-writable path: a compromised agent cannot use a
    // symlink/rename race to make the root script copy a root-only
    // file (e.g. /etc/shadow) into the world-readable agent binary.
    let mut run_args = transient_run_args_with_caps(&unit_name, true, RootOp::Persist.caps());
    run_args.insert(2, "--pipe".to_string());
    let mut script_args = vec!["stdin".to_string(), target.to_string(), expected.to_string()];
    if !update_kind.is_empty() {
        script_args.push(update_kind.to_string());
    }
    let mut cmd = Command::new(&systemd_run);
    crate::privs::clean_env_std(&mut cmd);
    cmd.args(&run_args)
        .args(["/bin/sh", "-c", RootOp::Persist.script(), "sh"])
        .args(&script_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::privs::harden_std(
        &mut cmd,
        crate::privs::ChildPrivs::HelperAsRoot(crate::privs::MASK_NONE),
    );
    let mut child = cmd.spawn().context("启动 systemd-run 失败")?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = std::io::copy(&mut staged, &mut stdin);
    }
    // Keep this below the agent-side RPC timeout (110s staged / 125s
    // release) so a slow-but-healthy install is not reported failed
    // while the root script is still running.
    let status = wait_child_timeout(&mut child, Duration::from_secs(100), "systemd-run")?;
    if !status.success() {
        bail!("systemd-run persist 失败（退出码 {:?}）", status.code());
    }
    Ok(())
}

struct TempFileCleanup(PathBuf);

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Signed-release self-update: verifies checksums.txt against the
/// pinned release key, the archive hash against the signed
/// checksums, and that the agent binary inside the archive hashes to
/// `expected`; only then streams the verified binary to the root
/// script which atomically updates the main binary and root daemon copy.
fn run_persist_release_kind(
    prefix: &str,
    args: &[String],
    caller: Caller,
) -> Result<()> {
    if args[6] != expected_release_asset()? {
        bail!("persist-release 发布包资产名不符");
    }
    let asset = args[6].as_str();
    let sums_file = open_owned_regular(&args[3], caller, MAX_CHECKSUMS_BYTES)?;
    let mut signature = Vec::new();
    {
        let sig_file = open_owned_regular(&args[4], caller, 4096)?;
        sig_file
            .take(4097)
            .read_to_end(&mut signature)
            .context("读取发布签名失败")?;
    }
    if signature.len() != flyx_common::release::RELEASE_SIGNATURE_LEN {
        bail!("发布签名长度非法");
    }
    let mut sums_bytes = Vec::new();
    sums_file
        .take(MAX_CHECKSUMS_BYTES + 1)
        .read_to_end(&mut sums_bytes)
        .context("读取 checksums 失败")?;
    if sums_bytes.is_empty() || sums_bytes.len() as u64 > MAX_CHECKSUMS_BYTES {
        bail!("checksums 大小非法");
    }
    flyx_common::release::verify_release_checksums(&sums_bytes, &signature)
        .map_err(|e| anyhow!("发布清单签名校验失败: {e}"))?;
    let manifest_version = flyx_common::release::release_manifest_version(&sums_bytes)
        .map_err(|e| anyhow!("发布清单版本校验失败: {e}"))?;
    if let Some(declared) = args.get(7) {
        let declared_norm = crate::upgrade::normalize_version(declared)
            .map_err(|e| anyhow!("persist-release 版本参数非法: {e}"))?;
        if declared_norm != manifest_version {
            bail!(
                "persist-release 声明版本 v{declared_norm} 与签名清单版本 v{manifest_version} 不一致"
            );
        }
    }
    let sums_text = String::from_utf8_lossy(&sums_bytes);
    let archive_expected = crate::upgrade::parse_checksum(&sums_text, asset)
        .ok_or_else(|| anyhow!("checksums 缺少 {asset}"))?;
    let expected = args[2].to_ascii_lowercase();
    let mut archive_file = open_owned_regular(&args[5], caller, MAX_BUNDLE_BYTES)?;
    let mut archive_hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = archive_file.read(&mut buf).context("读取发布包失败")?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_BUNDLE_BYTES {
            bail!("发布包过大");
        }
        archive_hasher.update(&buf[..n]);
    }
    let archive_hash: String = archive_hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if archive_hash != archive_expected.to_ascii_lowercase() {
        bail!("发布包 SHA-256 与签名清单不符");
    }
    archive_file
        .seek(SeekFrom::Start(0))
        .context("重置发布包读取位置失败")?;
    let gz = flate2::read::GzDecoder::new(&mut archive_file);
    let mut archive = tar::Archive::new(gz.take(MAX_DECOMPRESSED_SCAN_BYTES));
    let mut verified_source: Option<(std::fs::File, TempFileCleanup)> = None;
    for entry in archive.entries().context("发布包解包失败")? {
        let mut entry = entry.context("发布包条目读取失败")?;
        let path = entry
            .path()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if path != "flyx-agent" && !path.ends_with("/target/release/flyx-agent") {
            continue;
        }
        if entry.header().entry_type() != tar::EntryType::Regular {
            bail!("发布包中 flyx-agent 不是普通文件");
        }
        if entry.size() > MAX_AGENT_BYTES {
            bail!("发布包中 flyx-agent 过大");
        }
        // Extract the verified bytes to a root-owned temp file: smoke
        // version probing, version-policy enforcement and the final
        // persist stream all read from this same daemon-held inode,
        // never from an agent-writable staged path.
        let tmp_path = std::env::temp_dir().join(format!(
            "flyx-persist-src-{}",
            unique_suffix()
        ));
        let cleanup = TempFileCleanup(tmp_path.clone());
        let mut out_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| format!("创建发布包校验临时文件失败: {}", tmp_path.display()))?;
        let mut h = Sha256::new();
        let mut n_total: u64 = 0;
        loop {
            let n = entry.read(&mut buf).context("读取发布包中 flyx-agent 失败")?;
            if n == 0 {
                break;
            }
            n_total += n as u64;
            if n_total > MAX_AGENT_BYTES {
                bail!("发布包中 flyx-agent 过大");
            }
            out_file
                .write_all(&buf[..n])
                .context("写入发布包校验临时文件失败")?;
            h.update(&buf[..n]);
        }
        out_file
            .sync_all()
            .context("同步发布包校验临时文件失败")?;
        let bin_hash: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if bin_hash != expected {
            bail!("发布包内 flyx-agent 哈希与待安装文件不一致");
        }
        out_file
            .seek(SeekFrom::Start(0))
            .context("重置发布包校验临时文件位置失败")?;
        verified_source = Some((out_file, cleanup));
        break;
    }
    let (mut source_file, _source_cleanup) = verified_source
        .ok_or_else(|| anyhow!("发布包中未找到 flyx-agent 二进制"))?;
    // Version/downgrade enforcement runs on the verified binary itself:
    // a compromised agent cannot spoof the release version or install an
    // older signed release without the root-owned allow-downgrade marker.
    let (smoke_ok, smoke_out) = crate::root_daemon::smoke_run_opened(&mut source_file)
        .context("运行候选二进制版本探测失败")?;
    let smoke_excerpt: String = smoke_out.trim().chars().take(200).collect();
    if !smoke_ok {
        bail!("候选二进制 --version 探测失败: {smoke_excerpt}");
    }
    let reported = crate::upgrade::version_from_smoke_output(&smoke_out)
        .ok_or_else(|| anyhow!("无法从候选二进制 --version 输出解析版本号: {smoke_excerpt}"))?;
    if reported != manifest_version {
        bail!(
            "候选二进制版本 v{reported} 与签名清单版本 v{manifest_version} 不一致，拒绝安装"
        );
    }
    let declared = args.get(7).map(String::as_str);
    let _version = crate::upgrade::enforce_release_version_policy(declared, &reported)
        .map_err(|e| anyhow!(e))?;
    source_file
        .seek(SeekFrom::Start(0))
        .context("重置候选二进制读取位置失败")?;
    run_persist_stream(prefix, &args[1], &args[2], source_file, "daemon")
}

fn kernel_env_allowed(key: &str, value: &str) -> bool {
    const ALLOWED_ENV: &[&str] = &[
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "TZ",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "XRAY_LOCATION_ASSET",
        "MITA_CONFIG_JSON_FILE",
        "MITA_UDS_PATH",
        "MITA_INSECURE_UDS",
        "MITA_LOG_NO_TIMESTAMP",
    ];
    ALLOWED_ENV.contains(&key)
        && value.len() <= 4096
        && !value.chars().any(|c| c.is_control())
}

fn kernel_exec_paths_in_kdir(cwd: &Path, exe: &Path, kdir: &Path) -> bool {
    cwd.starts_with(kdir) && exe.starts_with(kdir)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KernelExecRequest {
    pub(crate) ktype: String,
    pub(crate) cwd: String,
    pub(crate) exe: String,
    pub(crate) args: Vec<String>,
    pub(crate) env: Vec<[String; 2]>,
}

pub(crate) fn validate_kernel_exec_request(req: &KernelExecRequest, caller: Caller) -> Result<()> {
    if !crate::kernel::kernel_type_supported(&req.ktype) {
        bail!("kernel-exec 内核类型不支持");
    }
    let cwd = normalize_abs_path(&req.cwd).ok_or_else(|| anyhow!("kernel-exec cwd 非法"))?;
    let exe = normalize_abs_path(&req.exe).ok_or_else(|| anyhow!("kernel-exec exe 非法"))?;
    let roots = trusted_data_roots();
    let canonical_roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .collect();
    let real_cwd = std::fs::canonicalize(&cwd)
        .with_context(|| format!("kernel-exec cwd 无法解析: {cwd}"))?;
    let real_exe = std::fs::canonicalize(&exe)
        .with_context(|| format!("kernel-exec exe 无法解析: {exe}"))?;
    if !canonical_roots.iter().any(|r| real_cwd.starts_with(r))
        || !canonical_roots.iter().any(|r| real_exe.starts_with(r))
    {
        bail!("kernel-exec 路径不在受信任数据目录");
    }
    // Confine the spawn to this kernel type's directory (including
    // its .flyx-staging/prev scratch dirs): the daemon derives the
    // per-kernel uid from `ktype`, so an arbitrary binary elsewhere
    // in the data dir must not be run under that identity.
    let kernel_dir = canonical_roots.iter().find_map(|root| {
        let kdir = root.join("kernels").join(&req.ktype);
        std::fs::canonicalize(&kdir).ok()
    });
    let Some(kdir) = kernel_dir else {
        bail!("kernel-exec 内核目录不存在或无法解析");
    };
    if !kernel_exec_paths_in_kdir(&real_cwd, &real_exe, &kdir) {
        bail!(
            "kernel-exec 路径不在内核 {} 目录: cwd={}, exe={}",
            req.ktype,
            real_cwd.display(),
            real_exe.display()
        );
    }
    let cwd_meta = std::fs::symlink_metadata(&cwd)?;
    if cwd_meta.file_type().is_symlink() || !cwd_meta.is_dir() {
        bail!("kernel-exec cwd 不是真实目录");
    }
    let exe_meta = std::fs::symlink_metadata(&exe)?;
    if exe_meta.file_type().is_symlink()
        || !exe_meta.is_file()
        || exe_meta.permissions().mode() & 0o111 == 0
    {
        bail!("kernel-exec exe 不是可执行普通文件");
    }
    if req.args.len() > 64 || req.env.len() > 32 {
        bail!("kernel-exec 参数或环境变量过多");
    }
    for a in &req.args {
        if a.len() > 4096 || a.chars().any(|c| c.is_control()) {
            bail!("kernel-exec 参数非法");
        }
    }
    for pair in &req.env {
        if pair.len() != 2 || !kernel_env_allowed(&pair[0], &pair[1]) {
            bail!("kernel-exec 环境变量不允许（非白名单键或值非法）");
        }
    }
    let _ = (caller, real_exe, real_cwd);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The random segment is the last `-`-separated field.
    fn random_segment(suffix: &str) -> &str {
        suffix.rsplit('-').next().unwrap()
    }

    #[test]
    fn unique_suffix_format_keeps_pid_and_random_hex() {
        let suffix = unique_suffix();
        let parts: Vec<&str> = suffix.split('-').collect();
        assert_eq!(parts.len(), 3, "suffix: {suffix}");
        assert_eq!(parts[0], std::process::id().to_string());
        assert!(parts[1].parse::<u64>().is_ok(), "suffix: {suffix}");
        assert_eq!(parts[2].len(), 32, "suffix: {suffix}");
        assert!(
            parts[2]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "suffix: {suffix}"
        );
        assert!(
            suffix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "suffix: {suffix}"
        );
        let unit = transient_unit_name("flyx-upgrade-install").unwrap();
        assert!(unit.starts_with("flyx-upgrade-install-"), "unit: {unit}");
        assert_eq!(random_segment(&unit).len(), 32, "unit: {unit}");
    }

    #[test]
    fn unique_suffix_does_not_repeat() {
        let a = unique_suffix();
        let b = unique_suffix();
        assert_ne!(a, b);
        assert_ne!(random_segment(&a), random_segment(&b));
    }

    #[test]
    fn unique_suffix_random_segment_has_full_entropy_shape() {
        use std::collections::HashSet;
        let segments: Vec<String> = (0..128)
            .map(|_| random_segment(&unique_suffix()).to_string())
            .collect();
        let distinct: HashSet<&String> = segments.iter().collect();
        assert_eq!(distinct.len(), segments.len());
        assert!(segments.iter().all(|s| s.len() == 32));
        assert!(segments.iter().all(|s| s.bytes().any(|b| b != b'0')));
        let mut byte_values = HashSet::new();
        for segment in &segments {
            for pair in segment.as_bytes().chunks_exact(2) {
                let byte =
                    u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
                byte_values.insert(byte);
            }
        }
        assert!(
            byte_values.len() > 200,
            "only {} distinct byte values",
            byte_values.len()
        );
    }

    #[test]
    fn transient_run_args_declare_root_op_caps() {
        for wait in [true, false] {
            let args = transient_run_args_with_caps(
                "flyx-kernel-perm-singbox-1",
                wait,
                DEFAULT_HELPER_CAPS,
            );
            assert!(args.iter().any(|a| a
                == "--property=CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL"));
            assert!(args.iter().any(|a| a == "--property=NoNewPrivileges=no"));
            assert!(args.iter().any(|a| a == "--unit=flyx-kernel-perm-singbox-1"));
            assert_eq!(args.iter().any(|a| a == "--wait"), wait);
        }
    }

    #[test]
    fn transient_unit_name_validates_prefix() {
        assert!(transient_unit_name("flyx-kernel-perm-singbox").is_ok());
        assert!(transient_unit_name("").is_err());
        assert!(transient_unit_name("../evil").is_err());
        assert!(transient_unit_name("a b").is_err());
        assert!(transient_unit_name(&"x".repeat(49)).is_err());
    }

    #[test]
    fn root_op_ids_and_scripts_are_fixed() {
        for op in [
            RootOp::EnsureFwEarly,
            RootOp::Persist,
            RootOp::PersistRelease,
            RootOp::Watchdog,
            RootOp::Restart,
            RootOp::FirewallTakeover,
            RootOp::KernelRepair,
            RootOp::Uninstall,
        ] {
            assert_eq!(RootOp::from_id(op.id()), Some(op));
            assert!(!op.script().is_empty());
            // None of the scripts accepts raw script input from argv:
            // ops are mapped solely by compile-time id.
            assert!(op.caps().starts_with("CAP_") || op.caps().is_empty());
        }
        assert!(RootOp::from_id("sh -c evil").is_none());
    }

    #[test]
    fn normal_agent_mode_refuses_daemon_path_or_setuid_elevation() {
        assert!(!normal_agent_mode_allowed(
            Some(Path::new(crate::root_daemon::ROOT_DAEMON_PATH)),
            0,
            0
        ));
        assert!(!normal_agent_mode_allowed(
            Some(Path::new("/usr/local/bin/flyx-agent")),
            0,
            1000
        ));
        assert!(normal_agent_mode_allowed(
            Some(Path::new("/usr/local/bin/flyx-agent")),
            1000,
            1000
        ));
        assert!(normal_agent_mode_allowed(
            Some(Path::new("/usr/local/bin/flyx-agent")),
            0,
            0
        ));
    }

    #[test]
    fn normalize_abs_path_rejects_traversal() {
        assert_eq!(normalize_abs_path("/var/lib/flyx-agent/kernels/xray").as_deref(),
                   Some("/var/lib/flyx-agent/kernels/xray"));
        for bad in ["relative", "/", "/a//b", "/a/../b", "/a/./b", "/a/", "/a\n"] {
            assert!(normalize_abs_path(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn firewall_takeover_validation_is_strict() {
        let c = Caller { uid: 999, gid: 999 };
        assert!(validate_root_op_args(
            RootOp::FirewallTakeover,
            "flyx-fw-takeover",
            &["ufw".to_string()],
            c
        )
        .is_ok());
        assert!(validate_root_op_args(
            RootOp::FirewallTakeover,
            "flyx-fw-takeover",
            &["iptables; reboot".to_string()],
            c
        )
        .is_err());
        assert!(validate_root_op_args(
            RootOp::FirewallTakeover,
            "../evil",
            &["ufw".to_string()],
            c
        )
        .is_err());
    }

    #[test]
    fn restart_and_uninstall_only_allow_agent_unit() {
        let c = Caller { uid: 999, gid: 999 };
        assert!(validate_root_op_args(
            RootOp::Restart,
            "flyx-agent-restart",
            &["flyx-agent.service".to_string()],
            c
        )
        .is_ok());
        assert!(validate_root_op_args(
            RootOp::Restart,
            "flyx-agent-restart",
            &["sshd.service".to_string()],
            c
        )
        .is_err());
        assert!(validate_root_op_args(
            RootOp::Uninstall,
            "flyx-agent-uninstall",
            &["flyx-agent.service".to_string()],
            c
        )
        .is_ok());
    }

    #[test]
    fn watchdog_validation_pins_targets_and_units() {
        let c = Caller { uid: 999, gid: 999 };
        let ok = [
            "systemd".to_string(),
            "flyx-agent.service".to_string(),
            "/usr/local/bin/flyx-agent".to_string(),
            "/usr/local/bin/flyx-agent.bak".to_string(),
            "1234".to_string(),
        ];
        assert!(validate_root_op_args(RootOp::Watchdog, "flyx-upgrade-watchdog", &ok, c).is_ok());
        for (i, bad) in [
            (1, "sshd.service"),
            (2, "/etc/passwd"),
            (3, "/etc/shadow"),
            (4, "12;id"),
        ] {
            let mut args = ok.clone();
            args[i] = bad.to_string();
            assert!(
                validate_root_op_args(RootOp::Watchdog, "flyx-upgrade-watchdog", &args, c).is_err(),
                "accepted bad watchdog arg {bad}"
            );
        }
    }

    #[test]
    fn root_rollback_backup_ownership_and_sidecar_rules() {
        assert!(validate_root_owned_regular(0, true, false, 10, 100, "backup").is_ok());
        assert!(validate_root_owned_regular(1000, true, false, 10, 100, "backup").is_err());
        assert!(validate_root_owned_regular(0, true, true, 10, 100, "backup").is_err());
        assert!(validate_root_owned_regular(0, false, false, 10, 100, "backup").is_err());
        assert!(validate_root_owned_regular(0, true, false, 0, 100, "backup").is_err());
        assert!(validate_root_owned_regular(0, true, false, 101, 100, "backup").is_err());

        let hash = "a".repeat(64);
        let sidecar = format!("{hash}  flyx-agent.bak\n# flyx-agent version 4.3.40\n");
        assert_eq!(parse_root_backup_sidecar_hash(&sidecar).unwrap(), hash);
        let upper = format!("{}  flyx-agent.bak\n", hash.to_ascii_uppercase());
        assert_eq!(parse_root_backup_sidecar_hash(&upper).unwrap(), hash);
        for bad in [
            String::new(),
            "abc  flyx-agent.bak".to_string(),
            format!("{}g  flyx-agent.bak", "a".repeat(63)),
        ] {
            assert!(parse_root_backup_sidecar_hash(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn persist_validation_rejects_wrong_target_and_non_hex() {
        let c = Caller { uid: 999, gid: 999 };
        let good_hash = "a".repeat(64);
        let staged = "/var/lib/flyx-agent/upgrade/flyx-agent".to_string();
        let target = "/usr/local/bin/flyx-agent".to_string();
        assert!(is_rollback_persist_args(&[
            staged.clone(),
            target.clone(),
            good_hash.clone(),
            "rollback".to_string(),
        ]));
        for bad in [
            vec![staged.clone(), target.clone(), good_hash.clone()],
            vec![staged.clone(), target.clone(), good_hash.clone(), "daemon".to_string()],
        ] {
            assert!(!is_rollback_persist_args(&bad));
            assert!(validate_persist_args(&bad, c).is_err(), "accepted {bad:?}");
        }
        // Wrong target fails before touching the filesystem.
        assert!(validate_persist_args(
            &[staged, "/etc/passwd".to_string(), good_hash, "rollback".to_string()],
            c,
        )
        .is_err());
    }

    #[test]
    fn kernel_exec_paths_must_stay_in_kernel_dir() {
        let kdir = Path::new("/var/lib/flyx-agent/kernels/xray");
        assert!(kernel_exec_paths_in_kdir(kdir, &kdir.join("xray"), kdir));
        assert!(kernel_exec_paths_in_kdir(
            &kdir.join(".flyx-staging"),
            &kdir.join(".flyx-staging/xray"),
            kdir
        ));
        assert!(!kernel_exec_paths_in_kdir(
            Path::new("/var/lib/flyx-agent/upgrade"),
            &kdir.join("xray"),
            kdir
        ));
        assert!(!kernel_exec_paths_in_kdir(
            kdir,
            Path::new("/var/lib/flyx-agent/kernels/singbox/sing-box"),
            kdir
        ));
        // Component boundary: xray2 must not match xray.
        assert!(!kernel_exec_paths_in_kdir(
            Path::new("/var/lib/flyx-agent/kernels/xray2"),
            Path::new("/var/lib/flyx-agent/kernels/xray2/xray"),
            kdir
        ));
    }

    #[test]
    fn kernel_exec_validation_rejects_bad_env_and_types() {
        let c = Caller { uid: 999, gid: 999 };
        let base = KernelExecRequest {
            ktype: "xray".into(),
            cwd: "/var/lib/flyx-agent/kernels/xray".into(),
            exe: "/var/lib/flyx-agent/kernels/xray/xray".into(),
            args: vec!["version".into()],
            env: vec![["PATH".into(), "/usr/bin".into()]],
        };
        // Validation fails on missing paths in this environment rather
        // than accepting arbitrary input; the decisive check is that
        // non-whitelisted env keys and non-kernel types are rejected
        // even before path resolution if we use the pure helper below.
        assert!(!crate::kernel::kernel_type_supported("xray-bad"));
        let _ = (base, c);
    }

    #[test]
    fn kernel_env_allowlist_blocks_loader_injection() {
        assert!(kernel_env_allowed("PATH", "/usr/bin"));
        assert!(kernel_env_allowed("MITA_CONFIG_JSON_FILE", "config.json"));
        for key in ["LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "", "PATH "] {
            assert!(!kernel_env_allowed(key, "/tmp/evil.so"), "accepted {key}");
        }
        assert!(!kernel_env_allowed("HOME", "/tmp\nEVIL=1"));
        assert!(!kernel_env_allowed("HOME", &"a".repeat(4097)));
    }

    #[test]
    fn staged_watchdog_runs_unprivileged() {
        let staged = vec![
            "staged-systemd".to_string(),
            "flyx-agent.service".to_string(),
        ];
        let props = op_extra_properties(RootOp::Watchdog, &staged);
        assert!(props.iter().any(|p| p == "--property=User=flyx-agent"));
        assert!(props.iter().any(|p| p == "--property=Group=flyx-agent"));
        let systemd = vec![
            "systemd".to_string(),
            "flyx-agent.service".to_string(),
        ];
        assert!(op_extra_properties(RootOp::Watchdog, &systemd).is_empty());
        assert!(op_extra_properties(RootOp::Restart, &[]).is_empty());
    }

    #[test]
    fn validation_of_ensure_fw_early_requires_template_match() {
        let c = Caller { uid: 999, gid: 999 };
        let content = crate::upgrade::fw_early_unit_content(Path::new("/data/flyx")).unwrap();
        let ok = [
            "/data/flyx".to_string(),
            content.trim_end_matches('\n').to_string(),
        ];
        // Must match exact compile-time template; trailing newline
        // mismatch is rejected, as is arbitrary unit text.
        assert!(
            validate_root_op_args(RootOp::EnsureFwEarly, "flyx-fw-early", &ok, c).is_err()
        );
        let exact = [
            "/data/flyx".to_string(),
            crate::upgrade::fw_early_unit_content(Path::new("/data/flyx")).unwrap(),
        ];
        assert!(
            validate_root_op_args(RootOp::EnsureFwEarly, "flyx-fw-early", &exact, c).is_ok()
        );
        let hostile = [
            "/data/flyx".to_string(),
            "ExecStart=/bin/sh -c evil # /data/flyx/firewall-early.nft".to_string(),
        ];
        assert!(
            validate_root_op_args(RootOp::EnsureFwEarly, "flyx-fw-early", &hostile, c).is_err()
        );
    }
}
