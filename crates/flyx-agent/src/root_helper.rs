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

/// Build a `systemd-run` command that runs as root, so it talks
/// to PID 1 as root and the transient unit is allowed. The binary
/// is resolved only from trusted system directories; environment
/// is cleared.
///
/// Ordering is load-bearing and encapsulated in
/// `privs::helper_std_as_root`'s single pre_exec closure: the
/// child first becomes root with the ambient CAP_SETGID/CAP_SETUID
/// (converging capabilities first would drop exactly those), and
/// only then are ambient/permitted converged — to MASK_NONE,
/// because PID 1 authorizes by uid 0 and `systemd-run` needs no
/// capability of its own. Spawn fails with EPERM when the
/// capabilities are absent, which callers treat as "privileged
/// helper unavailable" and fall back accordingly.
///
/// The transient unit itself is a fresh root service created by
/// PID 1, not a child of the agent: its capabilities come from
/// the unit properties, not from the (zero-cap) systemd-run
/// client. They are declared explicitly below so a manager
/// default (`DefaultCapabilityBoundingSet=`, a restricted
/// `NoNewPrivileges=` default) cannot silently strip the
/// CAP_CHOWN/CAP_FOWNER the repair/persist scripts need — the
/// agent's own capability-restricted unit (root without
/// CAP_CHOWN) is exactly the deployment that relies on this.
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
    run_root_script_wait_with_caps(unit_prefix, script, args, DEFAULT_HELPER_CAPS, timeout)
}

/// Variant of [`run_root_script_wait`] allowing a compile-time capability
/// bounding set (e.g. adding `CAP_NET_ADMIN CAP_NET_RAW` for UFW/firewalld
/// takeover). Callers must pass only fixed capability constants.
pub fn run_root_script_wait_with_caps<I, S>(
    unit_prefix: &str,
    script: &str,
    args: I,
    caps: &str,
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
    cmd.args(transient_run_args_with_caps(&unit_name, true, caps))
        .args(["/bin/sh", "-c", script, "sh"])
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
    cmd.args(transient_run_args(&unit_name, false))
        .args(["/bin/sh", "-c", script, "sh"])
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

    /// The random segment is the last `-`-separated field.
    fn random_segment(suffix: &str) -> &str {
        suffix.rsplit('-').next().unwrap()
    }

    #[test]
    fn unique_suffix_format_keeps_pid_and_random_hex() {
        let suffix = unique_suffix();
        let parts: Vec<&str> = suffix.split('-').collect();
        assert_eq!(parts.len(), 3, "suffix: {suffix}");
        // Pid segment retained for tracing leaked names.
        assert_eq!(parts[0], std::process::id().to_string());
        // Counter segment is a plain decimal.
        assert!(parts[1].parse::<u64>().is_ok(), "suffix: {suffix}");
        // Random segment: 32 lowercase hex chars = 128 bits.
        assert_eq!(parts[2].len(), 32, "suffix: {suffix}");
        assert!(
            parts[2]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "suffix: {suffix}"
        );
        // Whole suffix stays within systemd unit / filename charset.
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
        // Not just the counter moving: the random segments differ
        // too (a 128-bit collision here is negligible).
        assert_ne!(random_segment(&a), random_segment(&b));
    }

    #[test]
    fn unique_suffix_random_segment_has_full_entropy_shape() {
        use std::collections::HashSet;
        // Length is the entropy guarantee (32 hex chars = 128
        // bits, checked in the format test); this sample checks
        // the wiring: segments are neither constant/zero-filled
        // nor drawn from a tiny space.
        let segments: Vec<String> = (0..128)
            .map(|_| random_segment(&unique_suffix()).to_string())
            .collect();
        let distinct: HashSet<&String> = segments.iter().collect();
        assert_eq!(distinct.len(), segments.len());
        assert!(segments.iter().all(|s| s.len() == 32));
        assert!(segments.iter().all(|s| s.bytes().any(|b| b != b'0')));
        // 128 samples x 16 bytes: a real RNG yields ~all 256 byte
        // values; a stuck/truncated source would not clear 200.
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
        // The root script's caps must not depend on manager
        // defaults: a capability-restricted agent (root without
        // CAP_CHOWN) relies on the transient unit for chown.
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
}
