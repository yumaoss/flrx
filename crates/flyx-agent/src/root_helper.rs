//! Shared root transient-unit helper.
//!
//! The shipped systemd unit runs the agent as the unprivileged
//! `flyx-agent` user with ambient CAP_SETUID and `ProtectSystem=strict`.
//! A few operations still need real root outside the agent's mount
//! namespace (installing an upgraded binary over `/usr/local/bin`,
//! repairing kernel-dir ownership left behind by a root-run era).
//! Both go through the same narrow channel: the child becomes root
//! via the ambient capability, then asks PID 1 (via `systemd-run`
//! from a trusted directory) to run a fixed script as a transient
//! unit. Callers supply only a compile-time script and argv values
//! they derived themselves — never panel input — and every script
//! re-validates its arguments before touching the filesystem.

use anyhow::{anyhow, bail, Context, Result};
use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;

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

/// Unique suffix for transient unit names / temp files.
pub fn unique_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{}-{}-{}",
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, AtomicOrdering::Relaxed)
    )
}

/// Become root in the child before exec (ambient CAP_SETUID from
/// the unit), so `systemd-run` talks to PID 1 as root and the
/// transient unit is allowed. No-op when already root; hard error
/// when the capability is absent, which callers treat as
/// "privileged helper unavailable" and fall back accordingly.
#[cfg(unix)]
fn root_pre_exec(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(|| {
            if libc::geteuid() != 0 {
                if libc::setgid(0) != 0 || libc::setuid(0) != 0 || libc::geteuid() != 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
            }
            Ok(())
        });
    }
}

/// Build a `systemd-run` command that runs as root (see
/// [`root_pre_exec`]). The binary is resolved only from trusted
/// system directories; environment is cleared.
pub fn root_systemd_run() -> Result<std::process::Command> {
    let mut cmd = crate::privs::helper_std("systemd-run")
        .ok_or_else(|| anyhow!("systemd-run 不在可信目录"))?;
    crate::privs::clean_env_std(&mut cmd);
    #[cfg(unix)]
    root_pre_exec(&mut cmd);
    Ok(cmd)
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

/// Run a fixed script as a root transient unit and wait for it, so
/// the caller knows the outcome before proceeding. `script` must be
/// a compile-time constant; `args` are passed as argv (`$1`, `$2`,
/// ...), never interpolated into the script text.
pub fn run_root_script_wait<I, S>(
    unit_prefix: &str,
    script: &str,
    args: I,
    timeout: Duration,
) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    if systemd_unit().is_none() {
        bail!("不在 systemd 下运行，无法通过 systemd-run 执行 root helper");
    }
    let unit_name = transient_unit_name(unit_prefix)?;
    let mut cmd = root_systemd_run()?;
    cmd.args([
        "--collect",
        "--quiet",
        "--wait",
        &format!("--unit={unit_name}"),
        "/bin/sh",
        "-c",
        script,
        "sh",
    ])
    .args(args)
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().context("启动 systemd-run root helper 失败")?;
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait().context("等待 root helper 失败")? {
            Some(status) => break status,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("root helper 超时（{}s）", timeout.as_secs());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };
    if !status.success() {
        bail!("root helper 失败（systemd-run 退出码 {:?}）", status.code());
    }
    Ok(())
}

/// Spawn a fixed script as a detached root transient unit (used by
/// the upgrade watchdog, which must outlive the agent restart it
/// watches). Same argv discipline as [`run_root_script_wait`].
pub fn spawn_root_script<I, S>(unit_prefix: &str, script: &str, args: I) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let unit_name = transient_unit_name(unit_prefix)?;
    let mut cmd = root_systemd_run()?;
    cmd.args([
        "--collect",
        "--quiet",
        &format!("--unit={unit_name}"),
        "/bin/sh",
        "-c",
        script,
        "sh",
    ])
    .args(args)
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::null())
    .spawn()
    .context("启动 systemd-run root helper 失败")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_unit_name_validates_prefix() {
        assert!(transient_unit_name("flyx-kernel-perm-singbox").is_ok());
        assert!(transient_unit_name("").is_err());
        assert!(transient_unit_name("../evil").is_err());
        assert!(transient_unit_name("a b").is_err());
        assert!(transient_unit_name(&"x".repeat(49)).is_err());
    }
}
