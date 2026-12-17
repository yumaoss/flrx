//! Child-process privilege hardening shared by kernel, helper and
//! smoke-test execution paths.
//!
//! The systemd unit grants the agent ambient capabilities
//! (CAP_SETUID/SETGID/CHOWN/KILL/NET_ADMIN/...). Ambient capabilities
//! survive execve, so any third-party binary the agent executes
//! directly would inherit them and could `setuid(0)`. Every child
//! that is not a trusted system helper must therefore have its
//! ambient/permitted sets cleared (or be dropped to nobody / the
//! per-kernel uid) in pre_exec, before exec.

use std::path::PathBuf;

pub const CAP_NET_BIND_SERVICE: u32 = 10;
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;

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

    pub fn set_rlimit(resource: libc::__rlimit_resource_t, wanted: libc::rlim_t) -> std::io::Result<()> {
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

/// What a child process may keep across exec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildPrivs {
    /// Trusted system helper (nft/ip/sysctl/...): absolute path is
    /// the caller's job; caps needed for its work are kept, but
    /// NO_NEW_PRIVS blocks setuid/file-cap escalation.
    Helper,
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

#[cfg(target_os = "linux")]
fn apply_child_privs(mode: ChildPrivs, keep_mask: u64, drop_ids: Option<(u32, u32)>) -> std::io::Result<()> {
    match mode {
        ChildPrivs::Helper => {
            linux::set_no_new_privs()?;
        }
        ChildPrivs::ClearCapsKeepBind | ChildPrivs::ClearCaps => {
            linux::clear_ambient()?;
            linux::capset_mask(keep_mask)?;
            if keep_mask & (1u64 << CAP_NET_BIND_SERVICE) != 0 {
                // Re-raise bind as ambient so it survives execve for
                // low-port binds; it is the only cap left.
                linux::raise_ambient(CAP_NET_BIND_SERVICE)?;
            }
            linux::set_no_new_privs()?;
        }
        ChildPrivs::Nobody => {
            linux::clear_ambient()?;
            if let Some((uid, gid)) = drop_ids {
                linux::drop_to(uid, gid)?;
            }
            linux::capset_mask(0)?;
            linux::set_rlimit(libc::RLIMIT_NOFILE, 1024)?;
            linux::set_rlimit(libc::RLIMIT_FSIZE, 16 * 1024 * 1024)?;
            linux::set_rlimit(libc::RLIMIT_CORE, 0)?;
            linux::set_rlimit(libc::RLIMIT_CPU, 30)?;
            linux::set_no_new_privs()?;
        }
    }
    Ok(())
}

fn plan(mode: ChildPrivs) -> (u64, Option<(u32, u32)>) {
    let keep_mask = match mode {
        ChildPrivs::ClearCapsKeepBind => {
            if unsafe { libc::geteuid() } == 0 {
                1u64 << CAP_NET_BIND_SERVICE
            } else {
                permitted_caps() & (1u64 << CAP_NET_BIND_SERVICE)
            }
        }
        _ => 0,
    };
    let drop_ids = match mode {
        ChildPrivs::Nobody if can_drop_identity() => Some(nobody_ids()),
        _ => None,
    };
    (keep_mask, drop_ids)
}

/// Harden a tokio child command (pre_exec privilege shaping).
pub fn harden_tokio(cmd: &mut tokio::process::Command, mode: ChildPrivs) {
    #[cfg(target_os = "linux")]
    {
        let (keep_mask, drop_ids) = plan(mode);
        unsafe {
            cmd.pre_exec(move || apply_child_privs(mode, keep_mask, drop_ids));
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
        let (keep_mask, drop_ids) = plan(mode);
        unsafe {
            cmd.pre_exec(move || apply_child_privs(mode, keep_mask, drop_ids));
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
/// NO_NEW_PRIVS. Capabilities the helper needs (NET_ADMIN for nft,
/// NET_RAW for ping) are kept; PATH lookup is never used.
pub fn helper_tokio(name: &str) -> anyhow::Result<tokio::process::Command> {
    let path = trusted_program_or_err(name)?;
    let mut cmd = tokio::process::Command::new(path);
    clean_env_tokio(&mut cmd);
    harden_tokio(&mut cmd, ChildPrivs::Helper);
    Ok(cmd)
}

pub fn helper_std(name: &str) -> Option<std::process::Command> {
    let path = trusted_program(name)?;
    let mut cmd = std::process::Command::new(path);
    clean_env_std(&mut cmd);
    harden_std(&mut cmd, ChildPrivs::Helper);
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

    #[cfg(target_os = "linux")]
    #[test]
    fn clear_caps_child_has_no_ambient() {
        // /bin/sh is a trusted absolute path; after hardening the
        // child must report zero ambient/permitted caps even if the
        // test runner itself carries ambient caps.
        let Some(sh) = trusted_program("sh") else {
            return;
        };
        let mut cmd = std::process::Command::new(sh);
        cmd.args(["-c", "grep -E '^Cap(Amb|Prm|Eff):' /proc/self/status"]);
        clean_env_std(&mut cmd);
        harden_std(&mut cmd, ChildPrivs::ClearCaps);
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let hex = line.split(':').nth(1).unwrap_or("").trim();
            assert_eq!(
                u64::from_str_radix(hex, 16).unwrap_or(1),
                0,
                "caps not cleared: {text}"
            );
        }
    }
}
