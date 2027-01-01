//! Child-process privilege hardening shared by kernel, helper and
//! smoke-test execution paths.
//!
//! The shipped systemd unit grants the agent only
//! CAP_NET_BIND_SERVICE. Ambient capabilities survive execve, so any
//! binary the agent executes directly would inherit them; every child
//! must therefore have its ambient/permitted/effective/inheritable
//! sets converged in pre_exec, before exec, to the minimum its work
//! needs: trusted system helpers keep only the mask their call site
//! declares (see [`ChildPrivs::Helper`]), third-party binaries keep at
//! most CAP_NET_BIND_SERVICE or nothing, and smoke tests drop to
//! nobody. NO_NEW_PRIVS is always set, so neither setuid/file-cap
//! files nor the root-uid execve special case can grant back
//! capabilities that were converged away (the bounding set is left
//! alone: dropping from it needs CAP_SETPCAP, which the unit
//! deliberately does not grant, and NO_NEW_PRIVS already blocks
//! execve from re-raising permitted from it). The legacy
//! `HelperAsRoot`/`become_root` path remains only for root-run agents
//! and old units that still carry ambient CAP_SETUID/CAP_SETGID; the
//! shipped unit uses the fixed-opcode setuid helper in
//! `root_helper.rs` instead.

use std::path::PathBuf;

pub const CAP_CHOWN: u32 = 0;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;

/// Capability masks a helper call site may declare. The mask is the
/// *entire* set the child keeps across exec (ambient, permitted,
/// effective and inheritable all converge to it, intersected with
/// what the agent actually holds); everything else the unit granted
/// — in particular CAP_SETUID/SETGID/CHOWN/KILL — is dropped.
pub const MASK_NONE: u64 = 0;
/// nftables rule changes, conntrack deletion, net.* sysctl writes.
pub const MASK_NET_ADMIN: u64 = 1u64 << CAP_NET_ADMIN;
/// Raw ICMP sockets (ping, traceroute).
pub const MASK_NET_RAW: u64 = 1u64 << CAP_NET_RAW;

/// Hard ceiling for helper masks, enforced in the plan regardless of
/// what a call site passes: no trusted helper needs identity,
/// ownership, kill, DAC or sys-admin capabilities across exec, so a
/// future call site cannot accidentally reintroduce them.
const HELPER_ALLOWED_MASK: u64 = MASK_NET_ADMIN | MASK_NET_RAW;

/// Directories trusted to hold system helpers. Bare-name PATH lookup
/// is never used for privileged helpers: a writable PATH entry would
/// turn `nft`/`ping`/... into arbitrary code execution with the
/// agent's ambient capabilities.
const TRUSTED_DIRS: [&str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// Resolve a system helper to an absolute path in a trusted
/// directory. Returns None when not installed there; callers must
/// fail rather than fall back to PATH lookup.
pub fn trusted_program(name: &str) -> Option<PathBuf> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    TRUSTED_DIRS
        .iter()
        .map(|d| PathBuf::from(d).join(name))
        .find(|p| p.is_file())
}

pub fn trusted_program_or_err(name: &str) -> anyhow::Result<PathBuf> {
    trusted_program(name).ok_or_else(|| {
        anyhow::anyhow!("系统工具 {name} 未在可信目录（/usr/sbin:/usr/bin:/sbin:/bin）中找到，拒绝经 PATH 执行")
    })
}

/// Permitted capability mask of this process (CapPrm), 0 when unknown.
pub fn permitted_caps() -> u64 {
    cap_field("CapPrm:")
}

pub fn effective_caps() -> u64 {
    cap_field("CapEff:")
}

/// True when the process currently holds every capability in `mask`
/// in its permitted set (`MASK_NONE` is trivially held).
pub fn has_cap_mask(mask: u64) -> bool {
    permitted_caps() & mask == mask
}

/// Drop one capability from this process's effective/permitted/inheritable
/// sets. Used by the root daemon after it binds and chowns its runtime socket
/// so CAP_CHOWN is not held for the daemon's lifetime.
#[cfg(target_os = "linux")]
pub fn drop_permitted_capability(cap: u32) -> std::io::Result<()> {
    let keep = permitted_caps() & !(1u64 << cap);
    linux::clear_ambient()?;
    linux::capset_mask(keep)
}

#[cfg(not(target_os = "linux"))]
pub fn drop_permitted_capability(_cap: u32) -> std::io::Result<()> {
    Ok(())
}

fn cap_field(prefix: &str) -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(value) = line.strip_prefix(prefix) {
            return u64::from_str_radix(value.trim(), 16).unwrap_or(0);
        }
    }
    0
}

/// Can this process setuid/setgid to another uid (root, or ambient
/// CAP_SETUID+CAP_SETGID from the systemd unit)?
pub fn can_drop_identity() -> bool {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return true;
    }
    let caps = effective_caps();
    caps & (1u64 << CAP_SETUID) != 0 && caps & (1u64 << CAP_SETGID) != 0
}

/// nobody uid/gid from /etc/passwd, falling back to 65534.
pub fn nobody_ids() -> (u32, u32) {
    if let Ok(content) = std::fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let mut parts = line.split(':');
            if parts.next() == Some("nobody") {
                let _ = parts.next();
                if let (Some(uid), Some(gid)) = (
                    parts.next().and_then(|v| v.parse::<u32>().ok()),
                    parts.next().and_then(|v| v.parse::<u32>().ok()),
                ) {
                    if uid != 0 && gid != 0 {
                        return (uid, gid);
                    }
                }
            }
        }
    }
    (65534, 65534)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    pub const PR_SET_KEEPCAPS: libc::c_int = 8;
    pub const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    pub const PR_CAP_AMBIENT: libc::c_int = 47;
    pub const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
    pub const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    fn prctl(option: libc::c_int, arg2: libc::c_ulong, arg3: libc::c_ulong) -> std::io::Result<()> {
        if unsafe { libc::prctl(option, arg2, arg3, 0 as libc::c_ulong, 0 as libc::c_ulong) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn clear_ambient() -> std::io::Result<()> {
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0)
    }

    pub fn set_no_new_privs() -> std::io::Result<()> {
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0)
    }

    pub fn set_keepcaps() -> std::io::Result<()> {
        prctl(PR_SET_KEEPCAPS, 1, 0)
    }

    /// capset permitted/effective/inheritable to exactly `mask`
    /// (must be a subset of the current permitted set).
    pub fn capset_mask(mask: u64) -> std::io::Result<()> {
        let header = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [
            CapUserData {
                effective: (mask & 0xffff_ffff) as u32,
                permitted: (mask & 0xffff_ffff) as u32,
                inheritable: (mask & 0xffff_ffff) as u32,
            },
            CapUserData {
                effective: (mask >> 32) as u32,
                permitted: (mask >> 32) as u32,
                inheritable: (mask >> 32) as u32,
            },
        ];
        if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn raise_ambient(cap: u32) -> std::io::Result<()> {
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap as libc::c_ulong)
    }

    pub fn drop_to(uid: u32, gid: u32) -> std::io::Result<()> {
        unsafe {
            if libc::setgroups(0, std::ptr::null::<libc::gid_t>()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgid(gid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Become root using CAP_SETGID/CAP_SETUID (the helper's bounding
    /// set or the legacy unit's ambient caps). Must run *before* any
    /// capability convergence: clearing ambient/permitted first would
    /// drop exactly the capabilities setresgid/setresuid(0,0,0) need.
    /// Normalizes real/effective/saved IDs and clears supplementary
    /// groups (the caller's supplementary groups must not survive into
    /// the root transient-unit client). EPERM when the capabilities
    /// are absent, which callers treat as "privileged helper
    /// unavailable".
    pub fn become_root() -> std::io::Result<()> {
        unsafe {
            // Skip id transitions that are already no-ops so a
            // capability-restricted root agent (euid/uid 0, empty
            // supplementary groups) does not need SETUID/SETGID in
            // its bounding set just to run a root transient unit.
            let ngroups = libc::getgroups(0, std::ptr::null_mut());
            if ngroups > 0 && libc::setgroups(0, std::ptr::null::<libc::gid_t>()) != 0 {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            let (mut rg, mut eg, mut sg) = (0, 0, 0);
            if libc::getresgid(&mut rg, &mut eg, &mut sg) != 0
                || (rg != 0 || eg != 0 || sg != 0)
                    && libc::setresgid(0, 0, 0) != 0
            {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            let (mut ru, mut eu, mut su) = (0, 0, 0);
            if libc::getresuid(&mut ru, &mut eu, &mut su) != 0
                || (ru != 0 || eu != 0 || su != 0)
                    && libc::setresuid(0, 0, 0) != 0
            {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            if libc::geteuid() != 0 || libc::getuid() != 0 {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
        }
        Ok(())
    }

    #[cfg(target_env = "musl")]
    pub type RlimitResource = libc::c_int;
    #[cfg(not(target_env = "musl"))]
    pub type RlimitResource = libc::__rlimit_resource_t;

    pub fn set_rlimit(resource: RlimitResource, wanted: libc::rlim_t) -> std::io::Result<()> {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource, &mut lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        lim.rlim_cur = wanted.min(lim.rlim_max);
        if unsafe { libc::setrlimit(resource, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Execute `exe` in the current process after dropping to the
/// dedicated per-kernel uid/gid exactly like `configure_child`,
/// used by the privileged setuid root helper (`kernel-exec` op).
/// Runs in the helper process itself so the parent agent still
/// supervises a single child pid (the helper image is replaced by
/// the kernel via execve). Must be called with euid 0 and the
/// helper's bounding set containing CAP_SETUID/CAP_SETGID; never
/// returns on success.
#[cfg(target_os = "linux")]
pub fn exec_kernel_process(
    uid: u32,
    gid: u32,
    exe: &std::path::Path,
    args: &[String],
    env: &[(String, String)],
    cwd: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    use std::os::unix::fs::PermissionsExt;
    if uid == 0 || gid == 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    let meta = std::fs::symlink_metadata(exe)?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.permissions().mode() & 0o111 == 0
    {
        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
    }
    unsafe {
        libc::umask(0o077);
        if libc::setpgid(0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    linux::set_rlimit(libc::RLIMIT_NOFILE, 65_536)?;
    linux::set_rlimit(libc::RLIMIT_NPROC, 4_096)?;
    linux::set_rlimit(libc::RLIMIT_FSIZE, 512 * 1024 * 1024)?;
    linux::set_rlimit(libc::RLIMIT_CORE, 0)?;
    std::env::set_current_dir(cwd)?;
    let parent_pid = unsafe { libc::getppid() };
    let keep_mask = if permitted_caps() & (1u64 << CAP_NET_BIND_SERVICE) != 0 {
        1u64 << CAP_NET_BIND_SERVICE
    } else {
        0
    };
    linux::clear_ambient()?;
    linux::set_keepcaps()?;
    linux::drop_to(uid, gid)?;
    linux::capset_mask(keep_mask)?;
    if keep_mask != 0 {
        linux::raise_ambient(CAP_NET_BIND_SERVICE)?;
    }
    // Set after the credential change: a credential transition can
    // clear PR_SET_PDEATHSIG, and the kernel must still be signalled
    // if the agent dies.
    unsafe {
        if libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGTERM as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if parent_pid != 0 && libc::getppid() != parent_pid {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    linux::set_no_new_privs()?;
    // Rust ignores SIGPIPE process-wide at startup; restore the
    // default for the exec'd third-party kernel (std's spawn path
    // resets it, direct execve does not).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args).env_clear();
    for (k, v) in env {
        cmd.env(k, v);
    }
    let err = cmd.exec();
    Err(err)
}

/// What a child process may keep across exec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildPrivs {
    /// Trusted system helper (nft/ip/sysctl/...): absolute path is
    /// the caller's job. Ambient/permitted/effective/inheritable
    /// converge to exactly the declared mask (a `MASK_*` constant,
    /// further intersected with the helper ceiling
    /// (NET_ADMIN|NET_RAW only) and with
    /// the caps the agent actually holds), re-raised as ambient so
    /// it — and only it — survives execve. NO_NEW_PRIVS blocks
    /// setuid/file-cap escalation.
    Helper(u64),
    /// Trusted system helper that must run as root (systemd-run
    /// asking PID 1 for a transient unit): the child first becomes
    /// root with the ambient CAP_SETGID/CAP_SETUID, *then* converges
    /// to the declared mask exactly like [`ChildPrivs::Helper`].
    /// The ordering lives in this one pre_exec closure on purpose:
    /// converging first would drop the setuid/setgid capabilities
    /// the root transition needs, and registering two closures
    /// would make correctness depend on pre_exec registration
    /// order. After the transition the helper needs no capability
    /// of its own — PID 1 authorizes by uid 0 — so callers pass
    /// [`MASK_NONE`]; the root uid itself is the privilege, and
    /// NO_NEW_PRIVS stops execve from re-granting permitted caps
    /// for it.
    HelperAsRoot(u64),
    /// Third-party binary run as the agent uid: clear ambient and
    /// permitted/effective/inheritable to at most
    /// CAP_NET_BIND_SERVICE (only when already permitted).
    ClearCapsKeepBind,
    /// Third-party binary: clear every capability.
    ClearCaps,
    /// Third-party binary: drop to nobody when possible (root or
    /// CAP_SETUID/SETGID), then clear every capability. When the
    /// drop is impossible the caps are still cleared.
    Nobody,
}

/// Privilege plan decided in the parent, applied in pre_exec.
/// Pure data so the mask arithmetic is unit-testable without
/// forking or reading /proc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChildPlan {
    /// Exact mask ambient/permitted/effective/inheritable converge
    /// to. Never exceeds the agent's permitted set: a helper whose
    /// cap the agent does not hold runs without it and fails its
    /// own operation, instead of the spawn failing in capset.
    keep_mask: u64,
    drop_ids: Option<(u32, u32)>,
    /// Become root before converging (see
    /// [`ChildPrivs::HelperAsRoot`]).
    become_root: bool,
}

fn plan_for(
    mode: ChildPrivs,
    permitted: u64,
    can_drop: bool,
    nobody: (u32, u32),
) -> ChildPlan {
    let (keep_mask, drop_ids, become_root) = match mode {
        ChildPrivs::Helper(mask) => (mask & HELPER_ALLOWED_MASK & permitted, None, false),
        ChildPrivs::HelperAsRoot(mask) => (mask & HELPER_ALLOWED_MASK & permitted, None, true),
        ChildPrivs::ClearCapsKeepBind => {
            (permitted & (1u64 << CAP_NET_BIND_SERVICE), None, false)
        }
        ChildPrivs::ClearCaps => (0, None, false),
        ChildPrivs::Nobody => (0, can_drop.then_some(nobody), false),
    };
    ChildPlan {
        keep_mask,
        drop_ids,
        become_root,
    }
}

fn plan(mode: ChildPrivs) -> ChildPlan {
    plan_for(mode, permitted_caps(), can_drop_identity(), nobody_ids())
}

#[cfg(target_os = "linux")]
fn converge_caps(keep_mask: u64) -> std::io::Result<()> {
    linux::clear_ambient()?;
    // capset permitted/effective/inheritable to exactly keep_mask
    // (a subset of the current permitted set by construction).
    linux::capset_mask(keep_mask)?;
    // Re-raise the surviving caps as ambient so they — alone —
    // survive execve; ambient must be a subset of both permitted
    // and inheritable, which capset_mask just made equal to
    // keep_mask.
    for cap in 0..64u32 {
        if keep_mask & (1u64 << cap) != 0 {
            linux::raise_ambient(cap)?;
        }
    }
    linux::set_no_new_privs()
}

#[cfg(target_os = "linux")]
fn apply_child_privs(mode: ChildPrivs, plan: ChildPlan) -> std::io::Result<()> {
    // Root transition first, while ambient CAP_SETGID/CAP_SETUID
    // are still held; convergence afterwards cannot undo the uid
    // change and leaves the root child with only keep_mask.
    if plan.become_root {
        linux::become_root()?;
    }
    match mode {
        ChildPrivs::Helper(_)
        | ChildPrivs::HelperAsRoot(_)
        | ChildPrivs::ClearCapsKeepBind
        | ChildPrivs::ClearCaps => converge_caps(plan.keep_mask),
        ChildPrivs::Nobody => {
            linux::clear_ambient()?;
            if let Some((uid, gid)) = plan.drop_ids {
                linux::drop_to(uid, gid)?;
            }
            linux::capset_mask(0)?;
            linux::set_rlimit(libc::RLIMIT_NOFILE, 1024)?;
            linux::set_rlimit(libc::RLIMIT_FSIZE, 16 * 1024 * 1024)?;
            linux::set_rlimit(libc::RLIMIT_CORE, 0)?;
            linux::set_rlimit(libc::RLIMIT_CPU, 30)?;
            linux::set_no_new_privs()?;
            // Untrusted candidate: die with the parent (helper or
            // agent) even if the helper is SIGKILLed on timeout.
            // Set after the credential change, which would clear it.
            if unsafe {
                libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
    }
}

/// Harden a tokio child command (pre_exec privilege shaping).
pub fn harden_tokio(cmd: &mut tokio::process::Command, mode: ChildPrivs) {
    #[cfg(target_os = "linux")]
    {
        let plan = plan(mode);
        unsafe {
            cmd.pre_exec(move || apply_child_privs(mode, plan));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, mode);
    }
}

/// Harden a std child command (pre_exec privilege shaping).
pub fn harden_std(cmd: &mut std::process::Command, mode: ChildPrivs) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let plan = plan(mode);
        unsafe {
            cmd.pre_exec(move || apply_child_privs(mode, plan));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, mode);
    }
}

/// Environment for helper/third-party children: cleared, with only a
/// fixed trusted PATH (never the agent's inherited environment, which
/// may carry FLYX_SECRET or loader variables).
pub fn clean_env_tokio(cmd: &mut tokio::process::Command) {
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
}

pub fn clean_env_std(cmd: &mut std::process::Command) {
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
}

/// Build a hardened tokio command for a trusted system helper:
/// absolute path from a trusted directory, cleared environment,
/// NO_NEW_PRIVS, and capabilities converged to `mask` (the minimum
/// the caller's use needs — `MASK_NET_ADMIN` for nft/conntrack/
/// sysctl writes, `MASK_NET_RAW` for ping/traceroute, `MASK_NONE`
/// for read-only or D-Bus helpers). PATH lookup is never used.
pub fn helper_tokio(name: &str, mask: u64) -> anyhow::Result<tokio::process::Command> {
    let path = trusted_program_or_err(name)?;
    let mut cmd = tokio::process::Command::new(path);
    clean_env_tokio(&mut cmd);
    harden_tokio(&mut cmd, ChildPrivs::Helper(mask));
    Ok(cmd)
}

pub fn helper_std(name: &str, mask: u64) -> Option<std::process::Command> {
    let path = trusted_program(name)?;
    let mut cmd = std::process::Command::new(path);
    clean_env_std(&mut cmd);
    harden_std(&mut cmd, ChildPrivs::Helper(mask));
    Some(cmd)
}

/// Like [`helper_std`], but the child becomes root before its
/// capabilities converge to `mask` (see
/// [`ChildPrivs::HelperAsRoot`] for why the order is encapsulated
/// here rather than left to a second pre_exec closure).
pub fn helper_std_as_root(name: &str, mask: u64) -> Option<std::process::Command> {
    let path = trusted_program(name)?;
    let mut cmd = std::process::Command::new(path);
    clean_env_std(&mut cmd);
    harden_std(&mut cmd, ChildPrivs::HelperAsRoot(mask));
    Some(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_program_rejects_paths_and_unknown() {
        assert!(trusted_program("../bin/sh").is_none());
        assert!(trusted_program("/bin/sh").is_none());
        assert!(trusted_program("").is_none());
        assert!(trusted_program("definitely-not-a-real-tool-xyz").is_none());
        if let Some(p) = trusted_program("sh") {
            assert!(p.is_absolute());
            assert!(TRUSTED_DIRS.iter().any(|d| p.starts_with(d)));
        }
    }

    #[test]
    fn nobody_ids_non_root() {
        let (uid, gid) = nobody_ids();
        assert_ne!(uid, 0);
        assert_ne!(gid, 0);
    }

    /// Synthetic capability set used to exercise masking. The shipped
    /// unit's ambient set is only the network caps; the legacy unit
    /// and the setuid root helper's bounding set also carry identity
    /// and cleanup caps, which this covers so helper plans prove they
    /// are stripped.
    const UNIT_CAPS: u64 = MASK_NET_ADMIN
        | MASK_NET_RAW
        | (1u64 << CAP_NET_BIND_SERVICE)
        | (1u64 << CAP_SETUID)
        | (1u64 << CAP_SETGID)
        | (1u64 << 0) // CAP_CHOWN
        | (1u64 << 5); // CAP_KILL

    #[test]
    fn helper_mask_constants_match_kernel_cap_numbers() {
        assert_eq!(CAP_NET_BIND_SERVICE, 10);
        assert_eq!(CAP_NET_ADMIN, 12);
        assert_eq!(CAP_NET_RAW, 13);
        assert_eq!(MASK_NONE, 0);
        assert_eq!(MASK_NET_ADMIN, 1u64 << 12);
        assert_eq!(MASK_NET_RAW, 1u64 << 13);
    }

    #[test]
    fn helper_plan_keeps_only_declared_mask() {
        let nobody = (65534, 65534);
        for (mask, want) in [
            (MASK_NONE, 0),
            (MASK_NET_ADMIN, MASK_NET_ADMIN),
            (MASK_NET_RAW, MASK_NET_RAW),
            (MASK_NET_ADMIN | MASK_NET_RAW, MASK_NET_ADMIN | MASK_NET_RAW),
        ] {
            let plan = plan_for(ChildPrivs::Helper(mask), UNIT_CAPS, true, nobody);
            assert_eq!(plan.keep_mask, want, "mask {mask:#x}");
            assert_eq!(plan.drop_ids, None);
            assert!(!plan.become_root);
            // Identity/ownership/kill caps never survive, whatever
            // the declared mask.
            assert_eq!(plan.keep_mask & UNIT_CAPS & !HELPER_ALLOWED_MASK, 0);
        }
    }

    #[test]
    fn helper_plan_strips_disallowed_and_unheld_caps() {
        let nobody = (65534, 65534);
        // A call site asking for everything (or for identity caps
        // directly) still only gets the allowed subset it holds:
        // SETUID/SETGID/CHOWN/KILL/DAC_OVERRIDE/SYS_ADMIN/SETPCAP
        // and NET_BIND_SERVICE are all stripped for helpers.
        let greedy = u64::MAX;
        let plan = plan_for(ChildPrivs::Helper(greedy), UNIT_CAPS, true, nobody);
        assert_eq!(plan.keep_mask, MASK_NET_ADMIN | MASK_NET_RAW);
        // Caps the agent does not hold are dropped from the plan
        // (helper runs degraded) rather than failing capset at
        // spawn; a mask the agent cannot satisfy at all becomes 0.
        let plan = plan_for(ChildPrivs::Helper(MASK_NET_ADMIN), MASK_NET_RAW, true, nobody);
        assert_eq!(plan.keep_mask, 0);
        let plan = plan_for(
            ChildPrivs::Helper(MASK_NET_ADMIN | MASK_NET_RAW),
            MASK_NET_RAW,
            true,
            nobody,
        );
        assert_eq!(plan.keep_mask, MASK_NET_RAW);
        let plan = plan_for(ChildPrivs::Helper(MASK_NET_RAW), 0, false, nobody);
        assert_eq!(plan.keep_mask, 0);
    }

    #[test]
    fn helper_as_root_plan_becomes_root_then_converges() {
        let nobody = (65534, 65534);
        // systemd-run path: root transition is planned, and the
        // mask converged to afterwards is still only the declared
        // (here: empty) set — SETUID/SETGID are used pre-exec and
        // do not survive it.
        let plan = plan_for(ChildPrivs::HelperAsRoot(MASK_NONE), UNIT_CAPS, true, nobody);
        assert!(plan.become_root);
        assert_eq!(plan.keep_mask, 0);
        assert_eq!(plan.drop_ids, None);
        let plan = plan_for(
            ChildPrivs::HelperAsRoot(u64::MAX),
            UNIT_CAPS,
            true,
            nobody,
        );
        assert!(plan.become_root);
        assert_eq!(plan.keep_mask, MASK_NET_ADMIN | MASK_NET_RAW);
    }

    #[test]
    fn non_helper_plans_unchanged() {
        let nobody = (65534, 65534);
        let plan = plan_for(ChildPrivs::ClearCapsKeepBind, UNIT_CAPS, true, nobody);
        assert_eq!(plan.keep_mask, 1u64 << CAP_NET_BIND_SERVICE);
        assert!(!plan.become_root);
        // Bind is only kept when actually permitted.
        let plan = plan_for(ChildPrivs::ClearCapsKeepBind, MASK_NET_ADMIN, true, nobody);
        assert_eq!(plan.keep_mask, 0);
        let plan = plan_for(ChildPrivs::ClearCaps, UNIT_CAPS, true, nobody);
        assert_eq!(plan.keep_mask, 0);
        assert_eq!(plan.drop_ids, None);
        let plan = plan_for(ChildPrivs::Nobody, UNIT_CAPS, true, nobody);
        assert_eq!(plan.keep_mask, 0);
        assert_eq!(plan.drop_ids, Some(nobody));
        let plan = plan_for(ChildPrivs::Nobody, UNIT_CAPS, false, nobody);
        assert_eq!(plan.keep_mask, 0);
        assert_eq!(plan.drop_ids, None);
    }

    /// Run `sh -c <script>` hardened with `mode`; return stdout.
    /// None when no trusted sh exists on this host.
    #[cfg(target_os = "linux")]
    fn hardened_sh(mode: ChildPrivs, script: &str) -> Option<String> {
        let sh = trusted_program("sh")?;
        let mut cmd = std::process::Command::new(sh);
        cmd.args(["-c", script]);
        clean_env_std(&mut cmd);
        harden_std(&mut cmd, mode);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "hardened sh failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Parse CapAmb/CapPrm/CapEff from /proc/self/status output.
    #[cfg(target_os = "linux")]
    fn cap_sets(text: &str) -> (u64, u64, u64) {
        let get = |name: &str| {
            text.lines()
                .find(|l| l.starts_with(name))
                .and_then(|l| l.split(':').nth(1))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
                .unwrap_or(u64::MAX)
        };
        (get("CapAmb:"), get("CapPrm:"), get("CapEff:"))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn clear_caps_child_has_no_ambient() {
        // /bin/sh is a trusted absolute path; after hardening the
        // child must report zero ambient/permitted caps even if the
        // test runner itself carries ambient caps (or runs as root:
        // NO_NEW_PRIVS blocks the root execve cap re-grant).
        let Some(text) = hardened_sh(
            ChildPrivs::ClearCaps,
            "grep -E '^Cap(Amb|Prm|Eff):' /proc/self/status",
        ) else {
            return;
        };
        assert_eq!(cap_sets(&text), (0, 0, 0), "caps not cleared: {text}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn helper_none_child_has_no_caps() {
        // systemctl/ip/systemd-detect-virt/watchdog shape: a
        // trusted helper that needs nothing keeps nothing, even
        // when the parent carries the unit's ambient set.
        let Some(text) = hardened_sh(
            ChildPrivs::Helper(MASK_NONE),
            "grep -E '^Cap(Amb|Prm|Eff):' /proc/self/status; grep '^NoNewPrivs:' /proc/self/status",
        ) else {
            return;
        };
        assert_eq!(cap_sets(&text), (0, 0, 0), "caps not converged: {text}");
        assert!(text.contains("NoNewPrivs:\t1"), "no_new_privs not set: {text}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn helper_mask_child_keeps_exactly_the_planned_mask() {
        // nft/ping shape: ambient, permitted and effective all
        // converge to the planned mask (declared ∩ allowed ∩
        // held) and nothing else — in particular no SETUID. On a
        // runner holding neither NET_ADMIN nor NET_RAW the plan is
        // 0 and this still pins the convergence; on the unit (or
        // root with those caps) it also exercises the ambient
        // re-raise that carries the mask across execve.
        let mode = ChildPrivs::Helper(MASK_NET_ADMIN | MASK_NET_RAW);
        let want = plan(mode).keep_mask;
        assert_eq!(want & !HELPER_ALLOWED_MASK, 0);
        let Some(text) = hardened_sh(
            mode,
            "grep -E '^Cap(Amb|Prm|Eff):' /proc/self/status",
        ) else {
            return;
        };
        assert_eq!(
            cap_sets(&text),
            (want, want, want),
            "helper caps did not converge to {want:#x}: {text}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn clear_caps_keep_bind_child_keeps_at_most_bind() {
        // Exercises the ambient re-raise path on runners that hold
        // CAP_NET_BIND_SERVICE (root or unit) and the empty plan
        // elsewhere.
        let want = plan(ChildPrivs::ClearCapsKeepBind).keep_mask;
        assert!(want == 0 || want == 1u64 << CAP_NET_BIND_SERVICE);
        let Some(text) = hardened_sh(
            ChildPrivs::ClearCapsKeepBind,
            "grep -E '^Cap(Amb|Prm|Eff):' /proc/self/status",
        ) else {
            return;
        };
        assert_eq!(cap_sets(&text), (want, want, want), "{text}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn helper_as_root_child_is_root_with_no_caps() {
        // systemd-run shape, ordering included: setgid/setuid(0)
        // must happen before convergence drops CAP_SETGID/SETUID,
        // and the exec'd child is uid 0 with zero caps (NO_NEW_PRIVS
        // blocks the root execve re-grant). Only runnable where
        // the transition is possible: already root, or holding
        // ambient SETUID+SETGID like the unit.
        if unsafe { libc::geteuid() } != 0 && !can_drop_identity() {
            return;
        }
        let Some(text) = hardened_sh(
            ChildPrivs::HelperAsRoot(MASK_NONE),
            "id -u; grep -E '^Cap(Amb|Prm|Eff):' /proc/self/status",
        ) else {
            return;
        };
        assert_eq!(text.lines().next().unwrap_or("").trim(), "0", "{text}");
        assert_eq!(cap_sets(&text), (0, 0, 0), "root child kept caps: {text}");
    }
}
