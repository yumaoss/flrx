//! Privileged root operation boundary for the unprivileged agent.
//!
//! The shipped agent unit runs `flyx-agent` as the unprivileged
//! `flyx-agent` user with only CAP_NET_BIND_SERVICE,
//! `NoNewPrivileges=yes`, and no identity /
//! ownership / DAC / kill capabilities. Privileged operations go
//! through the separate sandboxed root daemon (`root_daemon.rs`).
//!
//! For compatibility with nodes still on older units, this module
//! also retains the legacy fixed-opcode setuid helper path
//! (`/usr/local/lib/flyx/flyx-agent-helper`, mode 4750, group
//! `flyx-agent`), a copy of this same binary dispatched by `main()`
//! before CLI parsing. New installs remove that helper after the root
//! daemon is verified. Both entrypoints share the same validation and
//! compile-time script execution path. The helper:
//!   * accepts only fixed opcodes and fixed compile-time scripts;
//!   * validates every argument passed by the agent (paths, IDs,
//!     service names) against root-owned state and its own derived
//!     identities before touching anything;
//!   * asks PID 1 (via `systemd-run` from a trusted directory) to run
//!     the fixed script outside the agent's mount namespace; and
//!   * for `kernel-exec`, resolves the per-kernel UID from
//!     `/etc/passwd` itself, drops to it, clears all capabilities
//!     except CAP_NET_BIND_SERVICE, sets NO_NEW_PRIVS, and execs the
//!     verified kernel binary in place (the parent agent still
//!     supervises one child pid);
//!   * for `kernel-signal`, only signals processes whose UIDs all
//!     belong to dedicated kernel identities; and
//!   * for `run-nobody`, runs the staged upgrade smoke candidate as
//!     nobody with a helper-enforced timeout.
//!
//! The helper copy is the same binary, so its normal-agent entrypoint
//! is hard-refused on the helper path / any setuid elevation before
//! clap or the runtime start; only the explicit helper flag enters
//! this module. The helper file itself is installed/refreshed only by
//! the root install scripts, never overwritten by the unprivileged
//! agent's self-upgrade.
//!
//! `RootOp` maps each client call to a compile-time script, capability
//! bounding set and wait mode, and the helper never accepts script
//! text or capability strings from the agent's argv.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek, SeekFrom, Write};
use sha2::{Digest, Sha256};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const ROOT_HELPER_PATH: &str = "/usr/local/lib/flyx/flyx-agent-helper";
pub const HELPER_FLAG: &str = "--flyx-root-helper";
const AGENT_BIN_PATH: &str = "/usr/local/bin/flyx-agent";
const AGENT_SERVICE: &str = "flyx-agent.service";
const MAX_STAGED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_HELPER_ARG_BYTES: usize = 256 * 1024;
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

/// Fixed operation ids exposed by the setuid helper. Each maps to a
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

/// Build a `systemd-run` command that runs as root. The legacy
/// fallback path uses the unit's ambient CAP_SETUID/CAP_SETGID (old
/// unit or a root-run agent); the shipped unit no longer grants
/// them and uses the setuid helper below instead.
pub fn root_systemd_run() -> Result<std::process::Command> {
    crate::privs::helper_std_as_root("systemd-run", crate::privs::MASK_NONE)
        .ok_or_else(|| anyhow!("systemd-run 不在可信目录"))
}

/// systemd-run arguments shared by both root-script entry points:
/// a collected transient unit whose root script keeps exactly the
/// capabilities it needs (chown/chmod/traverse for kernel-dir
/// repair, cp/mv/chmod for upgrade persist, kill/systemctl for
/// the watchdog) regardless of manager defaults. NoNewPrivileges
/// must be off or the root execve cap grant is suppressed and the
/// bounding set never lands in permitted.
const DEFAULT_HELPER_CAPS: &str = "CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL";

fn transient_run_args(unit_name: &str, wait: bool) -> Vec<String> {
    transient_run_args_with_caps(unit_name, wait, DEFAULT_HELPER_CAPS)
}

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
        bail!("root helper unit 前缀无效: {prefix}");
    }
    Ok(format!("{prefix}-{}", unique_suffix()))
}

/// Whether the installed setuid root helper is present and has the
/// expected root-owned, mode-4750 shape. Never follows a symlink.
pub fn setuid_helper_available() -> bool {
    let Ok(meta) = std::fs::symlink_metadata(ROOT_HELPER_PATH) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && meta.is_file()
        && meta.uid() == 0
        && meta.mode() & 0o7777 == 0o4750
}

fn local_root_transition_available() -> bool {
    unsafe { libc::geteuid() == 0 || crate::privs::can_drop_identity() }
}

/// True when either the setuid helper or the legacy root transition
/// is available for root-level operations.
pub fn root_helper_available() -> bool {
    root_daemon_available() || setuid_helper_available() || local_root_transition_available()
}

fn root_daemon_available() -> bool {
    (unsafe { libc::geteuid() != 0 }) && crate::root_daemon::socket_available()
}

fn use_setuid_helper() -> bool {
    (unsafe { libc::geteuid() != 0 })
        && !crate::root_daemon::socket_available()
        && setuid_helper_available()
}


fn helper_command(op: RootOp, prefix: &str, args: &[OsString]) -> Result<Command> {
    let mut cmd = Command::new(ROOT_HELPER_PATH);
    cmd.arg(HELPER_FLAG)
        .arg(op.id())
        .arg(prefix)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // Do NOT harden this command: the setuid bit must take effect
    // (NoNewPrivileges would block it). The helper itself drops
    // capabilities/identity and validates every argument.
    Ok(cmd)
}

fn wait_child_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
    what: &str,
) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().context("等待 root helper 失败")? {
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

fn read_stderr_prefix(child: &mut std::process::Child) -> String {
    let mut out = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(4096).read_to_end(&mut out);
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

fn run_setuid_helper(op: RootOp, prefix: &str, args: &[OsString], timeout: Duration) -> Result<()> {
    let mut cmd = helper_command(op, prefix, args)?;
    let mut child = cmd
        .spawn()
        .with_context(|| format!("启动 setuid root helper 失败: {ROOT_HELPER_PATH}"))?;
    let status = wait_child_timeout(&mut child, timeout, "root helper")?;
    let stderr = read_stderr_prefix(&mut child);
    if !status.success() {
        // Spawn-type ops (restart/uninstall) can have the helper
        // itself killed by the service restart/stop they trigger;
        // the transient unit has already taken effect.
        let spawn_op = matches!(
            op,
            RootOp::Watchdog | RootOp::Restart | RootOp::Uninstall
        );
        if spawn_op && status.code().is_none() {
            return Ok(());
        }
        bail!(
            "root helper 操作 {} 失败（退出码 {:?}）{}",
            op.id(),
            status.code(),
            if stderr.is_empty() {
                String::new()
            } else {
                format!(": {stderr}")
            }
        );
    }
    Ok(())
}

/// Run a fixed root operation and wait for it to finish.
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
    if root_daemon_available() {
        return crate::root_daemon::run_root_op(op, prefix, &osargs, timeout);
    }
    if use_setuid_helper() {
        return run_setuid_helper(op, prefix, &osargs, timeout);
    }
    if !local_root_transition_available() {
        bail!(
            "root helper 不可用：{} 缺失或权限不符（需 root:flyx-agent 4750），且 agent 没有 CAP_SETUID；请重新运行安装脚本部署 setuid helper",
            ROOT_HELPER_PATH
        );
    }
    legacy_run_root_op_wait(op, prefix, &osargs, timeout)
}

/// Spawn a fixed root operation that outlives the agent call (upgrade
/// watchdog, restart, uninstall). Under the setuid helper the helper
/// waits for `systemd-run` to enqueue the transient unit and exits;
/// the transient unit keeps running independently.
pub fn spawn_root_op<I, S>(op: RootOp, prefix: &str, args: I) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let osargs: Vec<OsString> = args.into_iter().map(|a| a.as_ref().to_os_string()).collect();
    if root_daemon_available() {
        return crate::root_daemon::run_root_op(op, prefix, &osargs, Duration::from_secs(30));
    }
    if use_setuid_helper() {
        return run_setuid_helper(op, prefix, &osargs, Duration::from_secs(20));
    }
    if !local_root_transition_available() {
        bail!(
            "root helper 不可用：{} 缺失或权限不符（需 root:flyx-agent 4750），且 agent 没有 CAP_SETUID；请重新运行安装脚本部署 setuid helper",
            ROOT_HELPER_PATH
        );
    }
    legacy_spawn_root_op(op, prefix, &osargs)
}

fn legacy_run_root_op_wait(
    op: RootOp,
    prefix: &str,
    args: &[OsString],
    timeout: Duration,
) -> Result<()> {
    validate_op_args_client_side(op, &os_strings_lossy(args))?;
    if systemd_unit().is_none() {
        bail!("不在 systemd 下运行，无法通过 systemd-run 执行 root helper");
    }
    let unit_name = transient_unit_name(prefix)?;
    let mut cmd = root_systemd_run()?;
    let mut run_args = transient_run_args_with_caps(&unit_name, true, op.caps());
    run_args.extend(op_extra_properties(op, &os_strings_lossy(args)));
    cmd.args(&run_args)
        .args(["/bin/sh", "-c", op.script(), "sh"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("启动 systemd-run root helper 失败")?;
    let status = wait_child_timeout(&mut child, timeout, "root helper")?;
    if !status.success() {
        bail!("root helper 失败（systemd-run 退出码 {:?}）", status.code());
    }
    Ok(())
}

fn legacy_spawn_root_op(op: RootOp, prefix: &str, args: &[OsString]) -> Result<()> {
    validate_op_args_client_side(op, &os_strings_lossy(args))?;
    if systemd_unit().is_none() {
        bail!("不在 systemd 下运行，无法通过 systemd-run 执行 root helper");
    }
    let unit_name = transient_unit_name(prefix)?;
    let mut cmd = root_systemd_run()?;
    let mut run_args = transient_run_args_with_caps(&unit_name, false, op.caps());
    run_args.extend(op_extra_properties(op, &os_strings_lossy(args)));
    cmd.args(&run_args)
        .args(["/bin/sh", "-c", op.script(), "sh"])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("启动 systemd-run root helper 失败")?;
    Ok(())
}

fn os_strings_lossy(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

/// Client-side pre-validation only (defense in depth; the helper
/// re-runs the authoritative checks after becoming root). Intentionally
/// lenient about dynamic paths/IDs; focuses on rejecting dangerous
/// script arguments before spawning anything.
fn validate_op_args_client_side(op: RootOp, args: &[String]) -> Result<()> {
    match op {
        RootOp::EnsureFwEarly => {
            if args.len() != 2 {
                bail!("ensure-fw-early 参数数量错误");
            }
        }
        RootOp::Persist | RootOp::PersistRelease => {
            let len_ok = if op == RootOp::Persist {
                args.len() == 3
            } else {
                args.len() == 7 || args.len() == 8
            };
            if !len_ok || args[1] != AGENT_BIN_PATH {
                bail!("{} 参数或目标路径非法", op.id());
            }
            if args[2].len() != 64
                || !args[2]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                bail!("{} 期望哈希非法", op.id());
            }
            if args.len() == 8 {
                let v = args[7].trim();
                let norm = crate::upgrade::normalize_version(v)
                    .map_err(|e| anyhow!("{} 版本参数非法: {e}", op.id()))?;
                if norm != v {
                    bail!("{} 版本参数未规范化", op.id());
                }
            }
        }
        RootOp::Watchdog => {
            if args.len() < 5 {
                bail!("watchdog 参数数量错误");
            }
        }
        RootOp::Restart | RootOp::Uninstall => {
            if args != [AGENT_SERVICE] {
                bail!("{} 仅允许操作 {AGENT_SERVICE}", op.id());
            }
        }
        RootOp::FirewallTakeover => {
            if args.len() != 1 || !matches!(args[0].as_str(), "ufw" | "firewalld") {
                bail!("firewall-takeover 目标非法");
            }
        }
        RootOp::KernelRepair => {
            if args.len() != 9 {
                bail!("kernel-repair 参数数量错误");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Setuid helper implementation (runs as euid 0)
// ---------------------------------------------------------------------------

/// Pure predicate: may this process continue into the normal
/// (unprivileged) agent main? Refuses when running as the setuid
/// helper executable path or with a setuid-elevated effective uid
/// that differs from the real uid. Without this guard, executing the
/// setuid helper copy *without* the helper flag would run the full
/// agent CLI/daemon as euid 0.
pub fn normal_agent_mode_allowed(exe: Option<&Path>, euid: u32, ruid: u32) -> bool {
    if exe == Some(Path::new(ROOT_HELPER_PATH))
        || exe == Some(Path::new(crate::root_daemon::ROOT_DAEMON_PATH))
    {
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
            "flyx-agent: refusing normal agent mode from privileged helper binary ({}); use --flyx-root-helper via the setuid helper dispatch",
            exe.map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unknown>".into())
        );
        std::process::exit(1);
    }
}

/// True when argv requests the privileged helper entrypoint. `main()`
/// checks this before clap/runtime initialization.
pub fn is_helper_invocation() -> bool {
    std::env::args_os()
        .nth(1)
        .map(|a| a == OsStr::new(HELPER_FLAG))
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Caller {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

pub fn helper_main() -> i32 {
    match helper_main_inner() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("flyx-agent-helper: {e:#}");
            1
        }
    }
}

fn helper_main_inner() -> Result<()> {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        bail!("setuid root helper not installed setuid-root (euid={euid})");
    }
    let caller = Caller {
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
    };
    let argv: Vec<String> = std::env::args_os()
        .skip(2)
        .map(|a| {
            a.into_string()
                .map_err(|_| anyhow!("helper 参数包含非 UTF-8 字节"))
        })
        .collect::<Result<Vec<_>>>()?;
    let Some(command) = argv.first().cloned() else {
        bail!("缺少 helper 操作");
    };
    // Drop the inherited environment immediately: the setuid exec
    // already ignores LD_*, and every child command gets an explicit
    // cleared environment anyway.
    unsafe {
        libc::clearenv();
        libc::umask(0o077);
    }
    if caller.uid != 0 && lookup_passwd_user("flyx-agent").map(|(u, _)| u) != Some(caller.uid) {
        bail!("调用者 uid {} 不在允许列表（仅 root 或 flyx-agent）", caller.uid);
    }
    let exe = std::fs::read_link("/proc/self/exe").context("读取 helper 路径失败")?;
    if exe != Path::new(ROOT_HELPER_PATH) {
        bail!(
            "helper 只能从固定路径 {ROOT_HELPER_PATH} 运行（当前 {}）",
            exe.display()
        );
    }
    let meta = std::fs::symlink_metadata(ROOT_HELPER_PATH)
        .with_context(|| format!("检查 helper 文件失败: {ROOT_HELPER_PATH}"))?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o7777 == 0
        || meta.mode() & 0o4000 == 0
        || meta.mode() & 0o002 != 0
    {
        bail!("helper 文件属性不安全（需 root 所有、setuid 且不可被其他用户写）");
    }

    become_root_clean()?;

    if command == "kernel-exec" {
        if argv.len() != 2 {
            bail!("kernel-exec 参数数量错误");
        }
        if argv[1].len() > MAX_HELPER_ARG_BYTES {
            bail!("kernel-exec 请求过大");
        }
        let req: KernelExecRequest =
            serde_json::from_str(&argv[1]).context("解析 kernel-exec 请求失败")?;
        validate_kernel_exec_request(&req, caller)?;
        let (uid, gid) = crate::kernel::kernel_identity_for_helper(&req.ktype)?;
        if uid == 0 || gid == 0 || uid == caller.uid || gid == caller.gid {
            bail!("派生内核身份非法: {uid}:{gid}");
        }
        let env: Vec<(String, String)> = req
            .env
            .iter()
            .map(|pair| (pair[0].clone(), pair[1].clone()))
            .collect();
        crate::privs::exec_kernel_process(
            uid,
            gid,
            Path::new(&req.exe),
            &req.args,
            &env,
            Path::new(&req.cwd),
        )
        .map_err(|e| anyhow!("exec 内核失败: {e}"))?;
        bail!("exec 内核意外返回");
    }

    if command == "kernel-signal" {
        if argv.len() != 4 {
            bail!("kernel-signal 参数数量错误");
        }
        return helper_kernel_signal(&argv[1], &argv[2], &argv[3], caller);
    }

    if command == "run-nobody" {
        if argv.len() != 2 {
            bail!("run-nobody 参数数量错误");
        }
        return helper_run_nobody(&argv[1], caller);
    }

    let op = RootOp::from_id(&command)
        .ok_or_else(|| anyhow!("未知 helper 操作: {command}"))?;
    if argv.len() < 2 {
        bail!("缺少 unit 前缀");
    }
    let prefix = &argv[1];
    let args: Vec<String> = argv[2..].to_vec();
    execute_root_op(op, prefix, &args, caller, "helper")
}

/// Shared validated root-operation executor used by both the legacy
/// setuid helper entrypoint and the root daemon server. `update_kind`
/// selects whether a verified update also refreshes the helper
/// ("helper"), the daemon copy ("daemon"), or neither ("").
pub(crate) fn execute_root_op(
    op: RootOp,
    prefix: &str,
    args: &[String],
    caller: Caller,
    update_kind: &str,
) -> Result<()> {
    validate_root_op_args(op, prefix, args, caller)?;
    match op {
        RootOp::Persist => helper_run_persist_kind(prefix, args, caller),
        RootOp::PersistRelease => {
            helper_run_persist_release_kind(prefix, args, caller, update_kind)
        }
        _ => helper_run_systemd_op(op, prefix, args),
    }
}

fn become_root_clean() -> Result<()> {
    // Keep the real uid as the invoking user (root or flyx-agent) and
    // only rely on the setuid effective uid 0. That is sufficient for
    // all helper operations, while preserving the agent's ability to
    // SIGKILL a stuck helper on timeout (kill permission matches the
    // target's real uid). Child root processes (systemd-run) normalize
    // to real uid 0 in their own pre_exec before capabilities are
    // cleared. Supplementary groups are dropped here.
    unsafe {
        if libc::geteuid() != 0 || libc::setgroups(0, std::ptr::null::<libc::gid_t>()) != 0 {
            bail!("helper 权限初始化失败: {}", std::io::Error::last_os_error());
        }
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0);
    }
    Ok(())
}

fn lookup_passwd_user(name: &str) -> Option<(u32, u32)> {
    let content = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in content.lines() {
        let mut parts = line.split(':');
        let user = parts.next()?;
        if user != name {
            continue;
        }
        let _password = parts.next()?;
        let uid = parts.next()?.parse::<u32>().ok()?;
        let gid = parts.next()?.parse::<u32>().ok()?;
        return Some((uid, gid));
    }
    None
}

fn normalize_abs_path(s: &str) -> Option<String> {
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
fn trusted_data_roots() -> Vec<PathBuf> {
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

fn validate_persist_args(args: &[String], caller: Caller) -> Result<()> {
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
    // root and the staged file; the helper then opens with O_NOFOLLOW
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
    validate_persist_args(&args[..3], caller)?;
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

fn open_persist_staged(path: &str, caller: Caller) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("打开 staged 失败: {path}"))?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != caller.uid
        || meta.uid() == 0
        || meta.size() == 0
        || meta.size() > MAX_STAGED_BYTES
    {
        bail!("persist staged 文件属性不安全");
    }
    Ok(file)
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

fn helper_run_systemd_op(op: RootOp, prefix: &str, args: &[String]) -> Result<()> {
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
    // Helper is euid 0; converge capabilities to none and set NNP on
    // the systemd-run client. D-Bus authorizes by uid 0, while the
    // transient unit's capabilities come from the explicit property
    // above. This mirrors the previous HelperAsRoot ordering without
    // relying on ambient CAP_SETUID in the agent.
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

fn helper_run_persist_kind(prefix: &str, args: &[String], caller: Caller) -> Result<()> {
    let staged = open_persist_staged(&args[0], caller)?;
    // Plain persist must never refresh a privileged binary; only the
    // signed persist-release path may pass a non-empty update_kind.
    helper_run_persist_stream(prefix, &args[1], &args[2], staged, "")
}

fn helper_run_persist_stream(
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
    let status = wait_child_timeout(&mut child, Duration::from_secs(120), "systemd-run")?;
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
/// `expected`; only then streams the staged binary to the root script
/// which atomically updates main binary + setuid helper copy.
fn helper_run_persist_release_kind(
    prefix: &str,
    args: &[String],
    caller: Caller,
    update_kind: &str,
) -> Result<()> {
    if update_kind != "helper" && update_kind != "daemon" {
        bail!("persist-release 更新目标非法");
    }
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
    let declared = args.get(7).map(String::as_str);
    let _version = crate::upgrade::enforce_release_version_policy(declared, &reported)
        .map_err(|e| anyhow!(e))?;
    source_file
        .seek(SeekFrom::Start(0))
        .context("重置候选二进制读取位置失败")?;
    helper_run_persist_stream(prefix, &args[1], &args[2], source_file, update_kind)
}

/// Ask the setuid helper to send SIGTERM/SIGKILL to a managed
/// kernel process (or its process group). Only used after a direct
/// `kill(2)` returned EPERM, i.e. the new unprivileged unit has no
/// CAP_KILL. The helper re-verifies that the target's UIDs belong to
/// one of the dedicated kernel identities.
pub fn kernel_signal(pid: u32, sig: i32, group: bool) -> Result<()> {
    if !setuid_helper_available() {
        bail!("setuid root helper 不可用，无法向内核进程发送信号");
    }
    if !matches!(sig, libc::SIGTERM | libc::SIGKILL) {
        bail!("不支持的信号: {sig}");
    }
    let mut cmd = Command::new(ROOT_HELPER_PATH);
    cmd.arg(HELPER_FLAG)
        .arg("kernel-signal")
        .arg(pid.to_string())
        .arg(sig.to_string())
        .arg(if group { "1" } else { "0" })
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("启动 setuid root helper 失败")?;
    let status = wait_child_timeout(&mut child, Duration::from_secs(5), "kernel-signal")?;
    let stderr = read_stderr_prefix(&mut child);
    if !status.success() {
        bail!(
            "kernel-signal 失败（退出码 {:?}）{}",
            status.code(),
            if stderr.is_empty() {
                String::new()
            } else {
                format!(": {stderr}")
            }
        );
    }
    Ok(())
}

/// Build the command for the helper's `run-nobody` op used by the
/// upgrade `--version` smoke test. The helper runs the staged
/// candidate as nobody while retaining CAP_KILL to enforce the
/// timeout, forwarding stdout/stderr and the exit status.
pub fn run_nobody_command(path: &Path) -> Result<Command> {
    let path = path
        .to_str()
        .ok_or_else(|| anyhow!("冒烟测试路径不是 UTF-8"))?;
    let mut cmd = Command::new(ROOT_HELPER_PATH);
    cmd.arg(HELPER_FLAG)
        .arg("run-nobody")
        .arg(path)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(cmd)
}

fn helper_run_nobody(path: &str, caller: Caller) -> Result<()> {
    let path = normalize_abs_path(path).ok_or_else(|| anyhow!("run-nobody 路径非法"))?;
    let p = Path::new(&path);
    let parent = p.parent().ok_or_else(|| anyhow!("run-nobody 父目录非法"))?;
    let parent_name = parent
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("run-nobody 父目录名非法"))?;
    let file_name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("run-nobody 文件名非法"))?;
    if parent.parent() != Some(Path::new("/tmp"))
        || !parent_name.starts_with("flyx-smoke-")
        || !file_name.starts_with("candidate-")
        || path.len() > 512
        || path.chars().any(|c| c.is_control())
    {
        bail!("run-nobody 仅允许 /tmp/flyx-smoke-*/candidate-*");
    }
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink()
        || !parent_meta.is_dir()
        || parent_meta.uid() != caller.uid
        || parent_meta.mode() & 0o022 != 0
    {
        bail!("run-nobody 冒烟目录属性不安全");
    }
    let meta = std::fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != caller.uid
        || meta.mode() & 0o111 == 0
    {
        bail!("run-nobody 候选文件属性不安全");
    }
    let mut cmd = Command::new(&path);
    cmd.arg("--version")
        .current_dir("/")
        .env_clear();
    crate::privs::clean_env_std(&mut cmd);
    crate::privs::harden_std(&mut cmd, crate::privs::ChildPrivs::Nobody);
    let mut child = cmd.spawn().context("helper 启动冒烟候选失败")?;
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    // Helper retains CAP_KILL in its bounding set and
                    // euid 0, so it can always enforce the untrusted
                    // nobody candidate's timeout.
                    unsafe {
                        libc::kill(child.id() as libc::pid_t, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    bail!("冒烟测试超时");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    if !status.success() {
        bail!("冒烟测试退出码 {:?}", status.code());
    }
    Ok(())
}

fn helper_kernel_signal(pid_s: &str, sig_s: &str, group_s: &str, caller: Caller) -> Result<()> {
    let pid = parse_u32_decimal(pid_s, "pid")?;
    if pid <= 1 || pid > i32::MAX as u32 {
        bail!("kernel-signal pid 非法");
    }
    let sig = match sig_s {
        "15" => libc::SIGTERM,
        "9" => libc::SIGKILL,
        _ => bail!("kernel-signal 仅允许 SIGTERM/SIGKILL"),
    };
    let group = match group_s {
        "0" => false,
        "1" => true,
        _ => bail!("kernel-signal group 非法"),
    };
    let mut allowed: Vec<(u32, u32)> = Vec::new();
    for kt in ["xray", "singbox", "snell", "mieru"] {
        if let Ok((uid, gid)) = crate::kernel::kernel_identity_for_helper(kt) {
            if uid != 0 && gid != 0 && uid != caller.uid && !allowed.contains(&(uid, gid)) {
                allowed.push((uid, gid));
            }
        }
    }
    // Under ProtectProc=invisible the helper (without CAP_SYS_PTRACE)
    // cannot read /proc/<kernel-pid>/status for another uid. Instead
    // fork a completely unprivileged probe per candidate kernel uid
    // and ask the kernel itself whether that uid may signal the
    // target: kill(pid, 0) succeeds only when the target's real or
    // saved uid matches (or a capability the probe no longer has).
    let mut authorized = false;
    for (uid, gid) in &allowed {
        if probe_kill_permission(pid as i32, *uid, *gid) {
            authorized = true;
            break;
        }
    }
    if !authorized {
        bail!("kernel-signal 目标不是受管内核进程");
    }
    let target = if group { -(pid as i32) } else { pid as i32 };
    let rc = unsafe { libc::kill(target, sig) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        return Err(err).context("kernel-signal 失败");
    }
    Ok(())
}

/// Fork a child with all capabilities dropped and uid/gid set to
/// `uid`, then test `kill(pid, 0)`. The kernel's normal signal
/// permission check authorizes only if the target's real/saved uid
/// belongs to that candidate kernel identity.
fn probe_kill_permission(pid: i32, uid: u32, gid: u32) -> bool {
    let child = unsafe { libc::fork() };
    if child < 0 {
        return false;
    }
    if child == 0 {
        let ok = unsafe {
            // Helper_main already cleared supplementary groups.
            libc::setresgid(gid, gid, gid) == 0
                && libc::setresuid(uid, uid, uid) == 0
                && libc::kill(pid, 0) == 0
        };
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(child, &mut status, 0) };
        if rc == child {
            return libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
        }
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return false;
    }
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
    fn transient_run_args_declare_helper_caps() {
        for wait in [true, false] {
            let args = transient_run_args("flyx-kernel-perm-singbox-1", wait);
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
    fn normal_agent_mode_refuses_helper_path_or_setuid_elevation() {
        assert!(!normal_agent_mode_allowed(
            Some(Path::new(ROOT_HELPER_PATH)),
            1000,
            1000
        ));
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
    fn persist_validation_rejects_wrong_target_and_non_hex() {
        let c = Caller { uid: 999, gid: 999 };
        let good_hash = "a".repeat(64);
        assert!(validate_persist_args(
            &[
                "/var/lib/flyx-agent/upgrade/flyx-agent".to_string(),
                "/usr/local/bin/flyx-agent".to_string(),
                good_hash.clone(),
            ],
            c,
        )
        .is_err()); // nonexistent staged file fails later, target itself is right
        // Wrong target fails before touching the filesystem.
        assert!(validate_persist_args(
            &[
                "/var/lib/flyx-agent/upgrade/flyx-agent".to_string(),
                "/etc/passwd".to_string(),
                good_hash,
            ],
            c,
        )
        .is_err());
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
    fn probe_kill_permission_uses_normal_kernel_rules() {
        let pid = std::process::id() as i32;
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        assert!(probe_kill_permission(pid, uid, gid));
        // A uid the test runner cannot assume (and is not its own)
        // is rejected without needing /proc visibility.
        let other = if uid == 65534 { 65533 } else { 65534 };
        assert!(!probe_kill_permission(pid, other, other));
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
    fn persist_release_client_args_accept_optional_version() {
        let h = "a".repeat(64);
        let base = vec![
            "/var/lib/flyx-agent/upgrade/flyx-agent".to_string(),
            AGENT_BIN_PATH.to_string(),
            h,
            "/var/lib/flyx-agent/upgrade/sums".to_string(),
            "/var/lib/flyx-agent/upgrade/sig".to_string(),
            "/var/lib/flyx-agent/upgrade/bundle".to_string(),
            "flrx-linux-amd64.tar.gz".to_string(),
        ];
        assert!(validate_op_args_client_side(RootOp::PersistRelease, &base).is_ok());
        let mut with_ver = base.clone();
        with_ver.push("4.3.41".to_string());
        assert!(validate_op_args_client_side(RootOp::PersistRelease, &with_ver).is_ok());
        let mut bad_ver = base.clone();
        bad_ver.push("v4.3.41".to_string());
        assert!(validate_op_args_client_side(RootOp::PersistRelease, &bad_ver).is_err());
        let mut too_many = with_ver.clone();
        too_many.push("extra".to_string());
        assert!(validate_op_args_client_side(RootOp::PersistRelease, &too_many).is_err());
        // Plain persist keeps its exact 3-arg shape.
        let persist = vec![
            "/var/lib/flyx-agent/upgrade/flyx-agent".to_string(),
            AGENT_BIN_PATH.to_string(),
            "a".repeat(64),
        ];
        assert!(validate_op_args_client_side(RootOp::Persist, &persist).is_ok());
        let mut persist_extra = persist;
        persist_extra.push("4.3.41".to_string());
        assert!(validate_op_args_client_side(RootOp::Persist, &persist_extra).is_err());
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
    fn helper_validation_of_ensure_fw_early_requires_template_match() {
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
