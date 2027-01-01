//! Agent self-upgrade / rollback (node upgrade feature).
//!
//! Security model: the panel only sends a version string. The agent
//! constructs the download URL itself from the fixed official repo
//! (github.com/yumaoss/flrx), fetches `checksums.txt` from the same
//! release, and refuses to install anything whose SHA-256 does not
//! match the pinned checksum. No URL or mirror is accepted from the
//! panel.
//!
//! Panel channel: agents that cannot reach GitHub (e.g. port 443
//! blocked) may instead fetch the same release files from the panel
//! itself, which caches them. The panel then also sends a
//! short-lived download token and the bundle's pinned SHA-256, but
//! still no URL: the endpoint is built from the agent's own panel
//! config, redirects are refused outright (so the panel cannot
//! bounce the agent to an external host), and `checksums.txt` from
//! the panel must agree with the pinned hash before the bundle is
//! even downloaded. The token never appears in logs or errors.
//!
//! Install strategy: back up the running binary to `<exe>.bak`, then
//! atomically rename the verified new binary over `<exe>` and restart
//! (systemd unit restart when running under systemd, otherwise exec
//! self with the original arguments). The bundle download, checksum,
//! tar extraction, and every install copy are streamed through temp
//! files on disk: a 256 MiB bundle/binary is never held in memory,
//! let alone copied several times over.
//!
//! Sandbox caveat: the shipped systemd unit runs the agent as the
//! unprivileged `flyx-agent` user with `ProtectSystem=strict`,
//! `NoNewPrivileges=yes` and no identity capabilities, so
//! `/usr/local/bin` is read-only inside the namespace. The verified
//! binary is staged under `<data_dir>/upgrade/` and handed to the root
//! daemon through the fixed `persist` opcode and path, with the binary
//! streamed to the transient root script over stdin so an agent-writable
//! path cannot be symlink-raced; the script re-verifies SHA-256 and
//! atomically installs it over the install path keeping a `.bak` for
//! rollback; the service restart then runs the new binary persistently.
//! Only when that privileged path is unavailable (no systemd-run / no
//! root daemon) does the agent fall back to exec'ing the staged binary,
//! with a response message saying plainly that a service restart would
//! revert until an operator installs it in place. The privileged
//! counterpart is refreshed by the `persist-release` opcode: the root
//! daemon independently verifies the signed checksums, archive hash and
//! archive-inner binary hash before installing the same verified bytes
//! to both the main binary and `/usr/local/lib/flyx/flyx-agent-rootd`
//! (0700), backing up the prior copy for watchdog rollback. The rootd
//! service has `PartOf=flyx-agent.service`, so the agent restart also
//! reloads the refreshed daemon.

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use crate::root_helper::{run_root_op_wait, spawn_root_op, systemd_unit, unique_suffix};
use tracing::{info, warn};

const RELEASE_REPO: &str = "yumaoss/flrx";
const MAX_BUNDLE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_AGENT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 1024 * 1024;
/// Backup/rollback copies of an already-installed binary may exceed
/// the release cap; streaming keeps memory flat regardless.
const MAX_BACKUP_BYTES: u64 = 1024 * 1024 * 1024;
/// Cap on decompressed bytes scanned while looking for the agent
/// entry, so a gzip bomb in a non-target entry cannot burn unbounded
/// CPU (the bundle itself is already capped at 256 MiB compressed).
const MAX_DECOMPRESSED_SCAN_BYTES: u64 = 1024 * 1024 * 1024;

// Timeout alignment with the panel (routes/node.rs): the panel waits
// 300s for the AgentUpgrade command response (120s for rollback,
// which is local file work plus the 10s smoke test). The agent's
// whole download+verify+install budget stays explicitly below the
// panel's 300s so the panel hears the real outcome instead of a
// command timeout while the agent keeps going.
const PANEL_UPGRADE_TIMEOUT: Duration = Duration::from_secs(300);
const AGENT_UPGRADE_BUDGET: Duration = Duration::from_secs(270);
const CHECKSUMS_TIMEOUT: Duration = Duration::from_secs(30);
/// Reserved out of the budget for extraction, the smoke test, and
/// the install copies after the bundle download finishes.
const INSTALL_RESERVE: Duration = Duration::from_secs(30);
const SMOKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bundle download timeout given time already spent (checksums):
/// whatever remains of the agent budget after reserving install
/// time. Worst case 30s checksums + 210s bundle + 30s install =
/// 270s < the panel's 300s.
fn bundle_download_timeout(elapsed: Duration) -> Result<Duration> {
    AGENT_UPGRADE_BUDGET
        .checked_sub(elapsed + INSTALL_RESERVE)
        .filter(|t| *t >= Duration::from_secs(10))
        .ok_or_else(|| {
            anyhow!(
                "升级总预算已耗尽（已用 {}s，上限 {}s，面板等待上限 {}s），已中止",
                elapsed.as_secs(),
                AGENT_UPGRADE_BUDGET.as_secs(),
                PANEL_UPGRADE_TIMEOUT.as_secs()
            )
        })
}

static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn set_data_dir(dir: PathBuf) {
    let _ = DATA_DIR.set(dir);
}

fn staging_dir() -> PathBuf {
    data_dir().join("upgrade")
}

fn data_dir() -> PathBuf {
    DATA_DIR
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("/var/lib/flyx-agent"))
}

/// Early-boot firewall unit, embedded verbatim from
/// `scripts/flyx-fw-early.service` (same text the installers
/// write). Stock nodes installed before the unit existed only
/// ever replaced the binary on self-upgrade, so they never
/// got early-boot protection and nothing told the operator
/// (FW-08): every successful upgrade now (re)installs and
/// enables it via the root daemon, and the firewall probe
/// warns while it is missing/disabled on a confirmed node.
/// The upgrade-time install alone lags one version (R-03):
/// it runs in the *old* process, embedding the old unit
/// text, so a node that just self-upgraded to a build with a
/// changed unit keeps the previous text until the next
/// upgrade. The new process therefore re-checks its own
/// embedded unit once at startup
/// (`ensure_fw_early_unit_on_startup`), idempotently.
const FW_EARLY_UNIT: &str = include_str!("../../../scripts/flyx-fw-early.service");
const FW_EARLY_UNIT_PATH: &str = "/etc/systemd/system/flyx-fw-early.service";

/// Normalized data dir for the early unit, or `None` for a
/// data dir we refuse to hand to a root script / systemd
/// unit (relative, or characters outside the plain path
/// charset — the same discipline as `persist_target` and
/// the installers' custom-data_dir validation, recheck
/// P2-2: `+ @ , = : ~` are legal path characters and safe in
/// every quoted/systemd/sed use; shell, sed, specifier and
/// JSON metacharacters stay rejected). Trailing and repeated
/// `/` are normalized away (R-16①: `/data/flyx/` used to
/// render `//firewall-early.nft` and fight the installers'
/// normalized text on every upgrade); `/` itself and any
/// `.` / `..` component are refused outright rather than
/// resolved, so the unit never points at a directory the
/// operator did not literally configure.
pub(crate) fn normalize_fw_early_data_dir(dir: &Path) -> Option<String> {
    if !dir.is_absolute() {
        return None;
    }
    let text = dir.to_string_lossy();
    if text.len() > 512
        || !text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b'@' | b',' | b'=' | b':' | b'~')
        })
    {
        return None;
    }
    let mut normalized = String::new();
    for component in text.split('/').filter(|c| !c.is_empty()) {
        if component == "." || component == ".." {
            return None;
        }
        normalized.push('/');
        normalized.push_str(component);
    }
    if normalized.is_empty() {
        return None;
    }
    Some(normalized)
}

/// Unit text with the normalized agent data dir substituted.
pub(crate) fn fw_early_unit_content(dir: &Path) -> Option<String> {
    let normalized = normalize_fw_early_data_dir(dir)?;
    Some(FW_EARLY_UNIT.replace("/var/lib/flyx-agent", &normalized))
}

/// Root script installing/enabling the early unit. Args:
/// normalized data_dir unit_content (both derived by the
/// agent itself, never panel input; re-validated here,
/// including that the content actually references this
/// data dir's early fragment, so `$1` is a binding check
/// and not dead validation — R-16①). An existing unit
/// whose content differs (older shipped version) is replaced
/// atomically — the installers overwrite it unconditionally
/// too; a symlinked, directory, or otherwise non-regular
/// unit path is refused, never followed and never `mv`'d
/// into.
pub(crate) const ENSURE_FW_EARLY_SCRIPT: &str = r#"
data_dir="$1"; content="$2"
case "$data_dir" in /*) ;; *) exit 2 ;; esac
case "$data_dir" in *[!A-Za-z0-9/._+@,=:~-]*) exit 2 ;; esac
case "$data_dir" in /|*/|*//*|*/./*|*/.|*/../*|*/..) exit 2 ;; esac
case "$content" in *"$data_dir/firewall-early.nft"*) ;; *) exit 2 ;; esac
unit=/etc/systemd/system/flyx-fw-early.service
[ ! -L "$unit" ] || exit 3
[ ! -d "$unit" ] || exit 3
[ ! -e "$unit" ] || [ -f "$unit" ] || exit 3
tmp=$(mktemp /etc/systemd/system/.flyx-fw-early.XXXXXX) || exit 4
printf '%s' "$content" > "$tmp" || { rm -f "$tmp"; exit 4; }
chmod 644 "$tmp" || { rm -f "$tmp"; exit 4; }
if [ -f "$unit" ] && cmp -s "$tmp" "$unit"; then
  rm -f "$tmp"
else
  mv -f "$tmp" "$unit" || { rm -f "$tmp"; exit 4; }
fi
systemctl daemon-reload || exit 5
systemctl enable flyx-fw-early.service || exit 6
exit 0
"#;

fn fw_early_unit_enabled() -> bool {
    let Some(mut cmd) = crate::privs::helper_std("systemctl", crate::privs::MASK_NONE)
    else {
        return false;
    };
    match cmd.args(["is-enabled", "flyx-fw-early.service"]).output() {
        Ok(out) => matches!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "enabled" | "enabled-runtime"
        ),
        Err(_) => false,
    }
}

/// Direct unit install for a root agent. Refuses a symlinked
/// or non-regular unit path (a directory there must not be
/// written into or replaced); writes only when content
/// differs.
fn ensure_fw_early_unit_direct(content: &str) -> bool {
    if let Ok(meta) = std::fs::symlink_metadata(FW_EARLY_UNIT_PATH) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
    }
    if !std::fs::read_to_string(FW_EARLY_UNIT_PATH).is_ok_and(|cur| cur == content) {
        if std::fs::write(FW_EARLY_UNIT_PATH, content).is_err() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                FW_EARLY_UNIT_PATH,
                std::fs::Permissions::from_mode(0o644),
            );
        }
    }
    for args in [
        ["daemon-reload"].as_slice(),
        ["enable", "flyx-fw-early.service"].as_slice(),
    ] {
        let Some(mut cmd) = crate::privs::helper_std("systemctl", crate::privs::MASK_NONE)
        else {
            return false;
        };
        if !cmd.args(args).output().is_ok_and(|o| o.status.success()) {
            return false;
        }
    }
    true
}

/// Best-effort early-unit install/enable, run after a
/// successful upgrade install (in-place, persisted, or
/// staged) and once at agent startup (R-03). Idempotent:
/// a unit already carrying this build's exact text and
/// enabled is left untouched, with no root daemon
/// round-trip. Failure never fails the upgrade or startup —
/// but is logged with the operator remedy, and the firewall
/// probe keeps warning until the unit is present and
/// enabled. A non-root agent whose root daemon is unavailable
/// cannot install it; that stays a warning telling the operator
/// to re-run the install script as root, never a silent skip.
fn ensure_fw_early_unit_best_effort() {
    if systemd_unit().is_none() {
        return;
    }
    let dir = data_dir();
    let Some(normalized_dir) = normalize_fw_early_data_dir(&dir) else {
        warn!(data_dir = %dir.display(), "data dir not usable for flyx-fw-early unit; skipping early-unit install (fix data_dir, or re-run the install script as root)");
        return;
    };
    let Some(content) = fw_early_unit_content(Path::new(&normalized_dir)) else {
        return;
    };
    // Already current and enabled: no root daemon round-trip.
    if std::fs::read_to_string(FW_EARLY_UNIT_PATH).is_ok_and(|cur| cur == content)
        && fw_early_unit_enabled()
    {
        return;
    }
    // Root-form agent: write directly (euid 0 can write the unit
    // and talk to PID 1).
    if unsafe { libc::geteuid() } == 0 && ensure_fw_early_unit_direct(&content) {
        info!("flyx-fw-early.service installed/enabled");
        return;
    }
    match run_root_op_wait(
        crate::root_helper::RootOp::EnsureFwEarly,
        "flyx-fw-early-install",
        [
            std::ffi::OsStr::new(&normalized_dir),
            std::ffi::OsStr::new(&content),
        ],
        Duration::from_secs(30),
    ) {
        Ok(()) => info!("flyx-fw-early.service installed/enabled"),
        Err(e) => warn!(%e, "failed to install/enable flyx-fw-early.service; early-boot firewall restore may be missing (probe will warn; re-run the install script as root if this agent lacks the privilege to install it)"),
    }
}

/// Startup self-check (R-03): install/enable this build's
/// embedded early unit if it is missing or stale, so a
/// self-upgrade takes effect for the unit in the same
/// version instead of lagging one behind. Runs on a
/// detached thread: the check may wait on the root daemon
/// (30s cap), and startup — firewall restore, panel
/// reconnect, and the upgrade watchdog's health window —
/// must never block on it. `systemctl enable` does not
/// start the early unit and `daemon-reload` does not
/// restart the agent unit, so this cannot disturb the
/// running firewall, a staged-exec upgrade still inside
/// its unit cgroup, or the watchdog. Outside systemd it
/// is a no-op, exactly like the upgrade-time install.
/// Call after `set_data_dir`; `--version` smoke tests exit
/// in CLI parsing before this is reached.
pub fn ensure_fw_early_unit_on_startup() {
    if systemd_unit().is_none() {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("flyx-fw-early-ensure".into())
        .spawn(ensure_fw_early_unit_best_effort);
    if let Err(e) = spawned {
        warn!(%e, "failed to spawn flyx-fw-early startup check; early-boot firewall restore may be missing (probe will warn; re-run the install script as root)");
    }
}

/// Validate and normalize a release version: `v4.1.0` / `4.1.0` /
/// `4.1.0-rc.1` -> `4.1.0` / `4.1.0-rc.1`. Anything else (paths,
/// URLs, shell metacharacters, `latest`) is rejected.
pub fn normalize_version(raw: &str) -> Result<String> {
    let v = raw.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || p.len() > 6 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        bail!("版本号格式无效: {raw}");
    }
    if let Some(pre) = pre {
        if pre.is_empty()
            || pre.len() > 32
            || !pre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            || pre.starts_with('.')
            || pre.ends_with('.')
            || pre.contains("..")
        {
            bail!("版本号格式无效: {raw}");
        }
        return Ok(format!("{core}-{pre}"));
    }
    Ok(core.to_string())
}

fn version_key(v: &str) -> ((u64, u64, u64), Option<Vec<String>>) {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let mut nums = [0u64; 3];
    for (i, part) in core.split('.').take(3).enumerate() {
        nums[i] = part.parse().unwrap_or(0);
    }
    (
        (nums[0], nums[1], nums[2]),
        pre.map(|p| p.split('.').map(|x| x.to_string()).collect()),
    )
}

fn split_alpha_num(s: &str) -> Option<(&str, u64)> {
    let idx = s.find(|c: char| c.is_ascii_digit())?;
    let (prefix, rest) = s.split_at(idx);
    if prefix.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((prefix, rest.parse::<u64>().ok()?))
}

/// Compare one prerelease dot-separated token naturally so `"rc18"` >
/// `"rc9"` and `"rc10"` > `"rc9"` instead of ASCII `'1' < '9'`
/// (same ordering as flyx-panel's self_upgrade::compare_versions and
/// the installer scripts' release_version_lt).
fn compare_prerelease_ident(x: &str, y: &str) -> Ordering {
    match (x.parse::<u64>(), y.parse::<u64>()) {
        (Ok(nx), Ok(ny)) => return nx.cmp(&ny),
        (Ok(_), Err(_)) => return Ordering::Less,
        (Err(_), Ok(_)) => return Ordering::Greater,
        (Err(_), Err(_)) => {}
    }
    if let (Some((px, nx)), Some((py, ny))) = (split_alpha_num(x), split_alpha_num(y)) {
        match px.to_ascii_lowercase().cmp(&py.to_ascii_lowercase()) {
            Ordering::Equal => return nx.cmp(&ny),
            other => return other,
        }
    }
    x.cmp(y)
}

/// Semver-ish ordering (release > prerelease of same core; prerelease
/// tokens compare numerically / alpha+number naturally).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (core_a, pre_a) = version_key(a);
    let (core_b, pre_b) = version_key(b);
    match core_a.cmp(&core_b) {
        Ordering::Equal => {}
        other => return other,
    }
    match (pre_a, pre_b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            for i in 0..pa.len().max(pb.len()) {
                match (pa.get(i), pb.get(i)) {
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(x), Some(y)) => {
                        let ord = compare_prerelease_ident(x, y);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    (None, None) => break,
                }
            }
            Ordering::Equal
        }
    }
}

pub fn is_downgrade(target: &str, current: &str) -> bool {
    compare_versions(target, current) == Ordering::Less
}
/// Agent-side anti-downgrade gate: root must create a non-symlink,
/// root-owned, non-group/other-writable marker
/// `/etc/flyx-agent/allow-downgrade` inside a trusted root-owned
/// config directory. A compromised panel (or stolen panel credentials)
/// therefore cannot silently roll agents back to old releases with
/// known bugs.
pub(crate) fn allow_downgrade_marker_present() -> bool {
    crate::config::local_policy_file_is_trusted(Path::new(
        "/etc/flyx-agent/allow-downgrade",
    ))
}

/// Extract the version reported by a candidate's `--version` output.
pub(crate) fn version_from_smoke_output(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("flyx-agent ") {
            if let Ok(v) = normalize_version(rest.trim()) {
                return Some(v);
            }
        }
    }
    None
}

/// Daemon-side release version policy for `persist-release`:
/// - the binary's reported version must be valid semver;
/// - if the caller supplied a declared version (protocol >= 2), it
///   must match the binary exactly;
/// - a downgrade below the daemon's compiled version requires the
///   root-owned `/etc/flyx-agent/allow-downgrade` marker.
pub(crate) fn enforce_release_version_policy(
    declared_version: Option<&str>,
    reported_version: &str,
) -> std::result::Result<String, String> {
    let reported = normalize_version(reported_version)
        .map_err(|e| format!("候选二进制版本号无效: {e}"))?;
    if let Some(declared) = declared_version {
        let declared_norm = normalize_version(declared)
            .map_err(|e| format!("persist-release 版本参数无效: {e}"))?;
        if declared_norm != reported {
            return Err(format!(
                "persist-release 版本参数与候选二进制不一致：声明 v{declared_norm}，实际 v{reported}"
            ));
        }
    }
    let current = crate::config::AGENT_VERSION;
    if is_downgrade(&reported, current) && !allow_downgrade_marker_present() {
        return Err(format!(
            "persist-release 拒绝降级到 v{reported}（当前 v{current}）：节点禁止未经 root 本地授权的降级，请在节点创建 root 拥有的 /etc/flyx-agent/allow-downgrade 后重试"
        ));
    }
    Ok(reported)
}

/// (EI_CLASS, EI_DATA, e_machine) from an ELF header.
pub fn parse_elf_header(bytes: &[u8]) -> Result<(u8, u8, u16)> {
    if bytes.len() < 20 || &bytes[..4] != b"\x7fELF" {
        bail!("不是 ELF 可执行文件");
    }
    let class = bytes[4];
    let data = bytes[5];
    let machine = match data {
        1 => u16::from_le_bytes([bytes[18], bytes[19]]),
        2 => u16::from_be_bytes([bytes[18], bytes[19]]),
        _ => bail!("ELF 字节序标识无效"),
    };
    let e_type = match data {
        1 => u16::from_le_bytes([bytes[16], bytes[17]]),
        _ => u16::from_be_bytes([bytes[16], bytes[17]]),
    };
    if e_type != 2 && e_type != 3 {
        bail!("ELF 类型不是可执行文件/PIE（e_type={e_type}）");
    }
    Ok((class, data, machine))
}

fn host_elf_machine() -> Result<u16> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(62),   // EM_X86_64
        "aarch64" => Ok(183), // EM_AARCH64
        other => bail!("不支持的架构 {other}，无官方发布包，请从源码构建"),
    }
}

/// Candidate must be a 64-bit little-endian ELF for this host's
/// architecture — a wrong-arch binary must never reach the replace
/// step, where it would brick the agent on restart.
pub fn validate_elf_for_host(bytes: &[u8]) -> Result<()> {
    let (class, data, machine) = parse_elf_header(bytes)?;
    let want = host_elf_machine()?;
    if class != 2 || data != 1 || machine != want {
        bail!(
            "发布包中 flyx-agent 架构不匹配（class={class} data={data} machine={machine}，本机需要 64 位小端 machine={want}），拒绝安装"
        );
    }
    Ok(())
}

/// Release asset architecture suffix for this host.
pub fn release_arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        other => bail!("不支持的架构 {other}，无官方发布包，请从源码构建"),
    }
}

pub fn asset_name(arch: &str) -> String {
    format!("flrx-linux-{arch}.tar.gz")
}

/// Official release download URL. Only ever built from a validated
/// version + fixed repo; never from panel-supplied input.
pub fn release_url(version: &str, file: &str) -> String {
    format!("https://github.com/{RELEASE_REPO}/releases/download/v{version}/{file}")
}

/// Parse `checksums.txt` (`<sha256>  <filename>` per line, optional
/// `*` binary marker / `./` prefix) and return the pinned hash for
/// `asset`. Returns None when the asset is not listed.
pub fn parse_checksum(text: &str, asset: &str) -> Option<String> {
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(hash), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        let name = name.trim_start_matches('*').trim_start_matches("./");
        if name == asset
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Panel-channel upgrade download: fetch the release bundle and
/// `checksums.txt` from the panel's cache instead of GitHub.
/// `base_url` MUST come from the agent's own config
/// (`AgentConfig::http_base_url`, same origin as the WS connection);
/// only `token`/`sha256` are panel-supplied, and no panel-supplied
/// URL is ever accepted.
pub struct PanelDownload {
    pub base_url: String,
    pub token: String,
    pub sha256: String,
}

// Manual Debug: the token is a credential and must never reach a log.
impl std::fmt::Debug for PanelDownload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanelDownload")
            .field("base_url", &self.base_url)
            .field("token", &"<redacted>")
            .field("sha256", &self.sha256)
            .finish()
    }
}

/// Validate a panel-pinned SHA-256: exactly 64 hex chars, returned
/// lowercased. Anything else is rejected before any download.
pub fn validate_sha256_hex(raw: &str) -> Result<String> {
    let v = raw.trim();
    if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("面板下发的 sha256 格式无效（须为 64 位十六进制），拒绝升级");
    }
    Ok(v.to_ascii_lowercase())
}

/// Validate the download token's charset. Tokens are expected to be
/// URL-safe already; whitespace/control/non-ASCII is rejected, and
/// anything outside the RFC 3986 unreserved set is percent-encoded
/// when the URL is built, so a token can never break out of its
/// query parameter.
fn validate_panel_token(token: &str) -> Result<()> {
    if token.is_empty() || token.len() > 1024 {
        bail!("面板下发的下载令牌为空或过长，拒绝升级");
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("面板下发的下载令牌含非法字符，拒绝升级");
    }
    Ok(())
}

fn percent_encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Validate the panel base URL (agent's own config): http(s) origin
/// with no query/fragment/userinfo, returned without trailing `/`.
fn normalize_panel_base_url(raw: &str) -> Result<String> {
    let base = raw.trim().trim_end_matches('/');
    let rest = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("https://"))
        .ok_or_else(|| anyhow!("面板地址不是 http(s) URL，无法走面板通道升级"))?;
    if rest.is_empty()
        || rest.bytes().any(|b| !b.is_ascii_graphic())
        || rest.contains(['?', '#', '@'])
    {
        bail!("面板地址格式无效，无法走面板通道升级");
    }
    Ok(base.to_string())
}

/// Panel release endpoint for one file:
/// `{base}/api/v1/open_api/agent/release/v{version}/{file}?token={token}`.
/// `version` is normalized here so the `v` prefix is added exactly
/// once; `file` is restricted to the two release files the agent
/// ever fetches. The returned URL contains the token — never log it;
/// use [`panel_release_label`] for messages.
pub fn panel_release_url(base_url: &str, version: &str, file: &str, token: &str) -> Result<String> {
    if file != "checksums.txt"
        && file != flyx_common::release::RELEASE_SIGNATURE_FILE
        && file != asset_name("amd64")
        && file != asset_name("arm64")
    {
        bail!("面板通道不允许下载文件 {file}");
    }
    validate_panel_token(token)?;
    let base = normalize_panel_base_url(base_url)?;
    let version = normalize_version(version)?;
    Ok(format!(
        "{base}/api/v1/open_api/agent/release/v{version}/{file}?token={}",
        percent_encode_query_value(token)
    ))
}

/// Token-free form of the panel endpoint, safe for logs/errors.
fn panel_release_label(base_url: &str, version: &str, file: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    format!("{base}/api/v1/open_api/agent/release/v{version}/{file}?token=<redacted>")
}

/// Cross-check panel-served `checksums.txt` against the hash the
/// panel pinned in the upgrade command. Both must agree: this stops
/// a stale/poisoned panel cache (or a checksums file swapped
/// independently of the command) from re-pinning a different bundle
/// than the one the panel announced. Returns the expected bundle
/// hash on success.
pub fn verify_panel_checksum(
    checksums_text: &str,
    asset: &str,
    panel_sha256: &str,
) -> Result<String> {
    let pinned = validate_sha256_hex(panel_sha256)?;
    let listed = parse_checksum(checksums_text, asset).ok_or_else(|| {
        anyhow!(
            "面板通道 checksums.txt 不含 {asset}（面板缓存可能未就绪或架构不符），拒绝升级"
        )
    })?;
    if listed != pinned {
        bail!(
            "面板通道哈希不一致：checksums.txt 中 {asset} 为 {listed}，面板下发 sha256 为 {pinned}，拒绝升级（请检查面板发布包缓存）"
        );
    }
    Ok(pinned)
}

fn hex_digest(hasher: Sha256) -> String {
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Stream-copy at most `cap` bytes; one byte over the cap is an
/// error. Memory stays flat regardless of the sizes involved.
fn copy_capped(reader: &mut impl Read, writer: &mut impl Write, cap: u64) -> Result<u64> {
    let copied = std::io::copy(&mut reader.take(cap + 1), writer)?;
    if copied > cap {
        bail!("文件超过大小上限 {cap} 字节");
    }
    Ok(copied)
}

/// Files proving an upgrade candidate came from a signed release
/// archive. They live in the agent-owned data dir and are passed to
/// the root daemon's persist-release op, which independently verifies
/// the signature, archive hash and inner binary hash.
struct ReleaseProof {
    asset: String,
    sums: PathBuf,
    sig: PathBuf,
    archive: PathBuf,
}

/// Temp file removed on drop, including error paths.
struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Create a uniquely-named file with O_EXCL (never follows a
/// pre-planted symlink) under `dir`.
fn create_unique_file(dir: &Path, prefix: &str, mode: u32) -> Result<(TempFileGuard, std::fs::File)> {
    std::fs::create_dir_all(dir).with_context(|| format!("创建目录失败: {}", dir.display()))?;
    #[cfg(not(unix))]
    let _ = mode;
    for _ in 0..16 {
        let path = dir.join(format!("{prefix}{}", unique_suffix()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        match opts.open(&path) {
            Ok(file) => {
                // OpenOptions mode is masked by umask; a hardened
                // service umask (e.g. 0027) would leave the upgraded
                // binary 0o750 and non-executable by the service user.
                // Pin the exact mode the caller asked for.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(std::fs::Permissions::from_mode(mode))
                        .with_context(|| format!("设置临时文件权限失败: {}", path.display()))?;
                }
                return Ok((TempFileGuard(path), file));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("创建临时文件失败: {}", path.display()))
            }
        }
    }
    bail!("无法在 {} 创建唯一临时文件", dir.display())
}

/// `label` is what error messages show; it differs from `url` on
/// the panel channel, where the URL carries the download token.
/// reqwest errors are stripped of their URL for the same reason.
async fn download_capped(
    client: &reqwest::Client,
    url: &str,
    label: &str,
    cap: u64,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let mut resp = client
        .get(url)
        .header(reqwest::header::USER_AGENT, concat!("flyx-agent/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| e.without_url())
        .with_context(|| format!("下载失败: {label}"))?;
    if !resp.status().is_success() {
        bail!("下载失败: {label} 返回 HTTP {}", resp.status());
    }
    if let Some(len) = resp.content_length() {
        if len > cap {
            bail!("下载文件过大（{len} 字节，上限 {cap}）: {label}");
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| e.without_url())
        .context("读取下载内容失败")?
    {
        if buf.len() as u64 + chunk.len() as u64 > cap {
            bail!("下载文件超过大小上限 {cap} 字节: {label}");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Stream a download straight to `file`, hashing as bytes arrive;
/// returns the SHA-256 hex digest. The bundle never enters memory.
async fn download_to_file_capped(
    client: &reqwest::Client,
    url: &str,
    label: &str,
    cap: u64,
    timeout: Duration,
    file: &mut std::fs::File,
) -> Result<String> {
    let mut resp = client
        .get(url)
        .header(reqwest::header::USER_AGENT, concat!("flyx-agent/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| e.without_url())
        .with_context(|| format!("下载失败: {label}"))?;
    if !resp.status().is_success() {
        bail!("下载失败: {label} 返回 HTTP {}", resp.status());
    }
    if let Some(len) = resp.content_length() {
        if len > cap {
            bail!("下载文件过大（{len} 字节，上限 {cap}）: {label}");
        }
    }
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| e.without_url())
        .context("读取下载内容失败")?
    {
        total += chunk.len() as u64;
        if total > cap {
            bail!("下载文件超过大小上限 {cap} 字节: {label}");
        }
        hasher.update(&chunk);
        file.write_all(&chunk).context("写入下载临时文件失败")?;
    }
    file.sync_all().context("fsync 下载临时文件失败")?;
    Ok(hex_digest(hasher))
}

/// ELF identity from the first bytes of a file (no whole-file read).
fn read_elf_header_file(path: &Path) -> Result<(u8, u8, u16)> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("打开文件失败: {}", path.display()))?;
    let mut head = Vec::with_capacity(64);
    std::io::Read::by_ref(&mut file)
        .take(64)
        .read_to_end(&mut head)
        .with_context(|| format!("读取文件头失败: {}", path.display()))?;
    parse_elf_header(&head)
}

fn validate_elf_file_for_host(path: &Path) -> Result<()> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("打开文件失败: {}", path.display()))?;
    let mut head = Vec::with_capacity(64);
    std::io::Read::by_ref(&mut file)
        .take(64)
        .read_to_end(&mut head)
        .with_context(|| format!("读取文件头失败: {}", path.display()))?;
    validate_elf_for_host(&head)
}

/// Extract `flyx-agent` from the release bundle tar.gz on disk,
/// streaming only that entry to a temp file in `dest_dir`. Only a
/// regular file whose path ends with `target/release/flyx-agent`
/// (bundle layout) or is exactly `flyx-agent` is accepted; links
/// and oversized entries are rejected.
fn extract_agent_binary_file(bundle_path: &Path, dest_dir: &Path) -> Result<TempFileGuard> {
    let bundle = std::fs::File::open(bundle_path)
        .with_context(|| format!("打开发布包失败: {}", bundle_path.display()))?;
    let gz = flate2::read::GzDecoder::new(bundle);
    let mut archive = tar::Archive::new(gz.take(MAX_DECOMPRESSED_SCAN_BYTES));
    for entry in archive.entries().context("发布包解包失败")? {
        let mut entry = entry.context("发布包条目读取失败")?;
        let path = entry
            .path()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let is_agent = path == "flyx-agent" || path.ends_with("/target/release/flyx-agent");
        if !is_agent {
            continue;
        }
        if entry.header().entry_type() != tar::EntryType::Regular {
            bail!("发布包中 flyx-agent 不是普通文件，拒绝安装");
        }
        if entry.size() > MAX_AGENT_BYTES {
            bail!("发布包中 flyx-agent 过大，拒绝安装");
        }
        let (guard, mut file) = create_unique_file(dest_dir, ".candidate-", 0o755)?;
        copy_capped(&mut entry, &mut file, MAX_AGENT_BYTES)
            .context("读取发布包中 flyx-agent 失败")?;
        file.sync_all().context("fsync 新版 agent 候选文件失败")?;
        drop(file);
        validate_elf_file_for_host(guard.path())
            .map_err(|e| anyhow!("发布包中 flyx-agent 校验失败：{e}"))?;
        return Ok(guard);
    }
    bail!("发布包中未找到 flyx-agent 二进制")
}

/// Sidecar next to a `.bak`: `<bak>.sha256` in `sha256sum -c`
/// format plus the version that was running when the backup was
/// taken. Rollback (and the watchdog) verify the hash before the
/// backup is installed, so a corrupted/tampered `.bak` is refused
/// instead of executed. Backups written by older agents have no
/// sidecar and fall back to ELF + smoke-test checks only.
fn bak_sidecar_path(bak: &Path) -> PathBuf {
    let mut p = bak.as_os_str().to_owned();
    p.push(".sha256");
    PathBuf::from(p)
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("打开文件失败: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("读取文件失败: {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_digest(hasher))
}

/// Record hash+version for a freshly written backup. Rollback now
/// requires the sidecar, so failing to write it makes the backup
/// unusable and must fail the in-place upgrade before target swap.
fn write_bak_sidecar(bak: &Path) -> Result<()> {
    let version = crate::config::AGENT_VERSION;
    let hash = sha256_file(bak)
        .with_context(|| format!("计算备份哈希失败: {}", bak.display()))?;
    let name = bak
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let content = format!("{hash}  {name}\n# flyx-agent version {version}\n");
    crate::config::write_file_atomic(&bak_sidecar_path(bak), content.as_bytes())
        .with_context(|| format!("写入备份哈希侧车失败: {}", bak.display()))
}

/// Verify a backup against its sidecar when one exists. Returns the
/// recorded version (if any) for reporting/smoke-test matching.
fn verify_bak_sidecar(bak: &Path) -> Result<Option<String>> {
    let sidecar = bak_sidecar_path(bak);
    let Ok(content) = std::fs::read_to_string(&sidecar) else {
        warn!(bak = %bak.display(), "backup has no hash sidecar (written by an older agent); relying on ELF/smoke checks");
        return Ok(None);
    };
    let mut expected_hash: Option<String> = None;
    let mut version: Option<String> = None;
    for line in content.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("# flyx-agent version ") {
            version = Some(v.trim().to_string());
        } else if expected_hash.is_none() {
            if let Some(hash) = line.split_whitespace().next() {
                if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    expected_hash = Some(hash.to_ascii_lowercase());
                }
            }
        }
    }
    let Some(expected) = expected_hash else {
        bail!("备份哈希侧车 {} 格式无效，拒绝回退", sidecar.display());
    };
    let actual = sha256_file(bak)?;
    if actual != expected {
        bail!(
            "备份二进制哈希不符（期望 {expected}，实际 {actual}），.bak 可能已损坏或被篡改，拒绝回退"
        );
    }
    Ok(version)
}

/// Rollback may only install a backup produced by the root persistence
/// path and owned by root, never an agent-writable staged `.bak`.
fn validate_rollback_backup_owner(
    uid: u32,
    is_file: bool,
    is_symlink: bool,
    what: &str,
) -> Result<()> {
    if is_symlink || !is_file {
        bail!("{what} 不是普通文件或为符号链接，拒绝回退");
    }
    if uid != 0 {
        bail!("{what} 必须由 root 所有，拒绝回退");
    }
    Ok(())
}

fn verify_root_owned_bak_sidecar(bak: &Path) -> Result<Option<String>> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(bak)
        .with_context(|| format!("检查回退备份失败: {}", bak.display()))?;
    validate_rollback_backup_owner(
        meta.uid(),
        meta.is_file(),
        meta.file_type().is_symlink(),
        "回退备份",
    )?;
    let sidecar = bak_sidecar_path(bak);
    let smeta = std::fs::symlink_metadata(&sidecar)
        .with_context(|| format!("回退备份缺少 root 所有的哈希侧车: {}", sidecar.display()))?;
    validate_rollback_backup_owner(
        smeta.uid(),
        smeta.is_file(),
        smeta.file_type().is_symlink(),
        "回退备份哈希侧车",
    )?;
    if smeta.size() == 0 || smeta.size() > 4096 {
        bail!("回退备份哈希侧车大小非法: {}", sidecar.display());
    }
    verify_bak_sidecar(bak)
}

fn bak_path(exe: &Path) -> PathBuf {
    let mut name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "flyx-agent".into());
    name.push_str(".bak");
    exe.with_file_name(name)
}

/// Stream-copy `src` to a uniquely-named temp file in `dir`
/// (O_EXCL, never follows a pre-planted symlink), fsync, atomically
/// rename over `dir/file_name`, then fsync the directory so a crash
/// cannot leave a torn binary behind.
fn write_executable_atomic_from(
    dir: &Path,
    file_name: &str,
    src: &Path,
    cap: u64,
) -> Result<PathBuf> {
    let (tmp, mut file) =
        create_unique_file(dir, &format!(".{file_name}.tmp-"), 0o755)?;
    let mut source = std::fs::File::open(src)
        .with_context(|| format!("打开源文件失败: {}", src.display()))?;
    copy_capped(&mut source, &mut file, cap)
        .with_context(|| format!("复制 {} 失败", src.display()))?;
    file.sync_all()
        .with_context(|| format!("fsync 失败: {}", tmp.path().display()))?;
    drop(file);
    let dest = dir.join(file_name);
    std::fs::rename(tmp.path(), &dest)
        .with_context(|| format!("原子替换失败: {}", dest.display()))?;
    #[cfg(unix)]
    {
        if let Ok(dir_file) = std::fs::File::open(dir) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(dest)
}

/// Stream-copy `src` into a fresh temp file in `dir` (used so the
/// rollback source backup is never overwritten before it is read).
fn stage_copy(src: &Path, dir: &Path, prefix: &str, cap: u64) -> Result<TempFileGuard> {
    let (guard, mut file) = create_unique_file(dir, prefix, 0o755)?;
    let mut source = std::fs::File::open(src)
        .with_context(|| format!("打开源文件失败: {}", src.display()))?;
    copy_capped(&mut source, &mut file, cap)
        .with_context(|| format!("复制 {} 失败", src.display()))?;
    file.sync_all()
        .with_context(|| format!("fsync 失败: {}", guard.path().display()))?;
    Ok(guard)
}

/// Run the candidate binary with `--version` before it replaces
/// anything. A binary that cannot even start (wrong interpreter,
/// missing libs, corrupt) is rejected while the old agent is still
/// intact. When `expected` is known the reported version must match.
struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn smoke_test_binary(path: &Path, expected: Option<&str>) -> Result<()> {
    // Root daemon mode (shipped unit): the agent has no CAP_KILL and
    // its /tmp is private, so the daemon copies the candidate into its
    // own nobody-executable temp dir, runs `--version` with a timeout
    // and returns the capped output.
    if crate::root_daemon::socket_available() {
        let smoke_copy = stage_copy(path, &staging_dir(), ".smoke-", MAX_BACKUP_BYTES)
            .context("暂存冒烟测试候选二进制失败")?;
        let text = crate::root_daemon::smoke_run(smoke_copy.path())?;
        if let Some(version) = expected {
            if !text.contains(version) {
                bail!(
                    "新版 agent 版本不符：期望 v{version}，--version 输出为「{}」，拒绝安装",
                    text.trim().chars().take(200).collect::<String>()
                );
            }
        }
        return Ok(());
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!(
            "root daemon socket 不可用（{}），无法在隔离身份下执行 --version 冒烟测试；请检查 flyx-agent-rootd.service 或重新运行安装脚本",
            crate::root_daemon::ROOT_DAEMON_SOCKET
        );
    }
    // Root-run agent without a daemon (development/root deployment):
    // run the candidate dropped to nobody with all capabilities cleared,
    // NO_NEW_PRIVS, cleared environment and rlimits. The candidate lives
    // under the agent's 0700 data dir, unreachable by nobody; copy it
    // into a fresh 0711 world-traversable temp dir so nobody can exec it
    // without ever running untrusted code as root.
    let smoke_dir = PathBuf::from("/tmp").join(format!("flyx-smoke-{}", unique_suffix()));
    std::fs::create_dir(&smoke_dir)
        .with_context(|| format!("创建冒烟测试目录失败: {}", smoke_dir.display()))?;
    let _smoke_dir_guard = TempDirGuard(smoke_dir.clone());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&smoke_dir, std::fs::Permissions::from_mode(0o711));
    }
    let smoke_copy = stage_copy(path, &smoke_dir, "candidate-", MAX_BACKUP_BYTES)
        .context("暂存冒烟测试候选二进制失败")?;
    let run_path = smoke_copy.path().to_path_buf();
    let spawn = |mode: crate::privs::ChildPrivs| {
        let mut cmd = std::process::Command::new(&run_path);
        cmd.arg("--version")
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        crate::privs::clean_env_std(&mut cmd);
        crate::privs::harden_std(&mut cmd, mode);
        cmd.spawn()
    };
    let mut child = spawn(crate::privs::ChildPrivs::Nobody)
        .with_context(|| format!("新版 agent 冒烟测试无法启动: {}", path.display()))?;
    // Drain both pipes concurrently with a cap so a chatty candidate
    // cannot deadlock on a full pipe buffer or exhaust memory.
    let drain = |pipe: Option<std::process::ChildStdout>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let mut chunk = [0u8; 4096];
                loop {
                    match p.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() < 64 * 1024 {
                                let take = n.min(64 * 1024 - buf.len());
                                buf.extend_from_slice(&chunk[..take]);
                            }
                        }
                    }
                }
            }
            buf
        })
    };
    let out_thread = drain(child.stdout.take());
    let err_pipe = child.stderr.take();
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = err_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match p.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if buf.len() < 64 * 1024 {
                            let take = n.min(64 * 1024 - buf.len());
                            buf.extend_from_slice(&chunk[..take]);
                        }
                    }
                }
            }
        }
        buf
    });
    let deadline = std::time::Instant::now() + SMOKE_TIMEOUT;
    let status = loop {
        match child.try_wait().context("新版 agent 冒烟测试等待失败")? {
            Some(status) => break status,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!(
                        "新版 agent --version 冒烟测试超时（{}s），拒绝安装",
                        SMOKE_TIMEOUT.as_secs()
                    );
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    if !status.success() {
        bail!(
            "新版 agent --version 冒烟测试失败（退出码 {:?}）：{}",
            status.code(),
            text.trim().chars().take(200).collect::<String>()
        );
    }
    if let Some(version) = expected {
        if !text.contains(version) {
            bail!(
                "新版 agent 版本不符：期望 v{version}，--version 输出为「{}」，拒绝安装",
                text.trim().chars().take(200).collect::<String>()
            );
        }
    }
    Ok(())
}
pub(crate) const WATCHDOG_SCRIPT: &str = r#"
mode="$1"; unit="$2"; target="$3"; bak="$4"; pid="$5"; shift 5
restore_file() {
  [ -f "$bak" ] && [ ! -L "$bak" ] || return 1
  # Root persistent rollback may only restore root-owned backup and
  # sidecar; staged-systemd runs as the agent user and keeps its own.
  if [ "$mode" = "systemd" ]; then
    [ "$(stat -c %u "$bak" 2>/dev/null)" = "0" ] || return 1
    [ -f "$bak.sha256" ] && [ ! -L "$bak.sha256" ] || return 1
    [ "$(stat -c %u "$bak.sha256" 2>/dev/null)" = "0" ] || return 1
  fi
  # Verify the hash sidecar recorded at backup time; a corrupted or
  # tampered .bak must not be restored and executed.
  expected=""
  if [ -f "$bak.sha256" ]; then
    [ ! -L "$bak.sha256" ] || return 1
    expected=$(awk 'NR==1 {print $1}' "$bak.sha256")
    actual=$(sha256sum "$bak" 2>/dev/null | awk '{print $1}')
    [ -n "$expected" ] && [ "$expected" = "$actual" ] || return 1
  fi
  # mktemp in the target's own directory: O_EXCL creation with an
  # unpredictable name, so a pre-planted symlink at a guessed
  # predictable (e.g. PID-based) path cannot redirect this
  # (possibly root) cp/chmod onto another file, and the final mv
  # stays an atomic same-filesystem rename.
  tmp=$(mktemp "$(dirname "$target")/.flyx-agent.rollback.XXXXXX") || return 1
  if cp "$bak" "$tmp" && chmod 755 "$tmp" && mv -f "$tmp" "$target"; then
    [ "$mode" = "systemd" ] || return 0
    [ -n "$expected" ] || return 1
    restore_update_dest "$expected" || return 1
    return 0
  fi
  rm -f "$tmp"
  return 1
}
# A signed upgrade also refreshes the root daemon copy from the same
# verified bytes. A rollback must revert that copy too: otherwise
# restarting the unit (PartOf / After=rootd) starts the broken new
# privileged binary next to the restored old agent. The persist script
# writes <dest>.bak before replacing the counterpart.
restore_one() {
  dest="$1"; owner="$2"; group="$3"; mode="$4"; expected="$5"
  ubak="$dest.bak"
  if [ ! -e "$dest" ] && [ ! -L "$dest" ]; then
    return 0
  fi
  # Restoring a privileged pair must be complete: refuse a missing,
  # non-root-owned, or mismatched root daemon backup instead of
  # leaving the new root daemon next to the restored old agent.
  [ -f "$ubak" ] && [ ! -L "$ubak" ] || return 1
  [ "$(stat -c %u "$ubak" 2>/dev/null)" = "0" ] || return 1
  [ -f "$dest" ] && [ ! -L "$dest" ] || return 1
  ubak_hash=$(sha256sum "$ubak" 2>/dev/null | awk '{print $1}')
  [ -n "$expected" ] && [ "$ubak_hash" = "$expected" ] || return 1
  tmp=$(mktemp "$(dirname "$dest")/.flyx-rollback.XXXXXX") || return 1
  if cp "$ubak" "$tmp" && chown "$owner:$group" "$tmp" && chmod "$mode" "$tmp" && mv -f "$tmp" "$dest"; then
    return 0
  fi
  rm -f "$tmp"
  return 1
}
restore_update_dest() {
  expected="$1"
  restore_one /usr/local/lib/flyx/flyx-agent-rootd root root 700 "$expected" || return 1
}
case "$mode" in
  systemd)
    ok=0; i=0
    while [ $i -lt 15 ]; do
      sleep 3; i=$((i+1))
      state=$(systemctl is-active "$unit" 2>/dev/null)
      if [ "$state" = "active" ]; then
        ok=$((ok+1)); [ $ok -ge 3 ] && exit 0
      elif [ "$state" = "failed" ]; then
        restore_file && systemctl restart "$unit"
        exit 0
      else
        ok=0
      fi
    done
    if [ "$(systemctl is-active "$unit" 2>/dev/null)" != "active" ]; then
      restore_file && systemctl restart "$unit"
    fi
    ;;
  staged-systemd)
    # Unit ExecStart still points at the old binary, so systemd's
    # own restart already reverts; only fix the staged file so a
    # later manual install does not install the bad build.
    ok=0; i=0
    while [ $i -lt 15 ]; do
      sleep 3; i=$((i+1))
      state=$(systemctl is-active "$unit" 2>/dev/null)
      mainpid=$(systemctl show -p MainPID --value "$unit" 2>/dev/null)
      if [ -n "$mainpid" ] && [ "$mainpid" != "0" ] && [ "$mainpid" != "$pid" ]; then
        # Unit restarted into the old binary: staged build crashed.
        restore_file
        exit 0
      fi
      if [ "$state" = "active" ]; then
        ok=$((ok+1)); [ $ok -ge 3 ] && exit 0
      elif [ "$state" = "failed" ]; then
        restore_file
        exit 0
      else
        ok=0
      fi
    done
    ;;
  exec)
    i=0
    while [ $i -lt 10 ]; do
      sleep 2; i=$((i+1))
      if ! kill -0 "$pid" 2>/dev/null; then
        if restore_file; then
          setsid "$target" "$@" >/dev/null 2>&1 &
        fi
        exit 0
      fi
    done
    ;;
esac
exit 0
"#;


/// Fixed install path used when the running binary is itself the
/// staged copy (a previous staged upgrade exec'd from the data
/// dir): the unit's ExecStart still points here.
const DEFAULT_INSTALL_PATH: &str = "/usr/local/bin/flyx-agent";

/// Normalize `current_exe`: after an in-place replace the kernel
/// reports the old inode as `<path> (deleted)`.
fn normalize_exe_path(exe: &Path) -> PathBuf {
    let s = exe.to_string_lossy();
    PathBuf::from(s.strip_suffix(" (deleted)").unwrap_or(&s).to_string())
}

/// Where a staged upgrade must be persisted to survive a service
/// restart. Derived only from the running binary's own path (or the
/// fixed default when running staged); never from panel input.
/// Returns None for paths we refuse to hand to a root daemon:
/// relative paths, shell-hostile characters, or a symlinked target.
fn persist_target(exe: &Path, staging: &Path) -> Option<PathBuf> {
    let exe = normalize_exe_path(exe);
    let target = if exe.starts_with(staging) {
        PathBuf::from(DEFAULT_INSTALL_PATH)
    } else {
        exe
    };
    if !target.is_absolute() {
        return None;
    }
    let text = target.to_string_lossy();
    if text.len() > 512
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return None;
    }
    // A symlinked target must not redirect the root install.
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
    }
    Some(target)
}

/// Root install script run as a transient systemd unit (outside
/// the agent's mount namespace, so ProtectSystem does not apply).
/// Args: staged target expected_sha256. Fixed paths only, passed
/// as argv and quoted; re-verifies the staged hash, refuses
/// symlinks, backs the current target up to `<target>.bak` with a
/// hash sidecar, then atomically installs 0755 and re-verifies.
pub(crate) const PERSIST_SCRIPT: &str = r#"
staged="$1"; target="$2"; expected="$3"; update_kind="${4:-}"
update_tmp=""
update_bak_tmp=""
bak_tmp=""
sidecar_tmp=""
cleanup_tmp() {
  if [ -n "$update_tmp" ]; then rm -f "$update_tmp"; fi
  if [ -n "$update_bak_tmp" ]; then rm -f "$update_bak_tmp"; fi
  if [ -n "$bak_tmp" ]; then rm -f "$bak_tmp"; fi
  if [ -n "$sidecar_tmp" ]; then rm -f "$sidecar_tmp"; fi
}
trap cleanup_tmp 0
if [ "$staged" != "stdin" ]; then
  [ -f "$staged" ] && [ ! -L "$staged" ] || exit 10
  actual=$(sha256sum "$staged" 2>/dev/null | awk '{print $1}')
  [ -n "$actual" ] && [ "$actual" = "$expected" ] || exit 12
fi
[ ! -L "$target" ] || exit 11
dir=$(dirname "$target")
# Every temp file is mktemp-created (O_EXCL, unpredictable name)
# in the target's own directory: a pre-planted symlink at a
# guessed predictable (e.g. PID-based) path must not redirect
# this root cp / sidecar redirection onto another file, and each
# final mv stays an atomic same-filesystem rename (which also
# replaces, never follows, a symlink planted at the destination).
tmp=$(mktemp "$dir/.flyx-agent.install.XXXXXX") || exit 14
if [ "$staged" = "stdin" ]; then
  # Root daemon path: the verified binary is streamed on stdin via
  # systemd-run --pipe, never named by an agent-writable path, so a
  # symlink/rename race cannot redirect this root script at a
  # root-only file.
  cat > "$tmp" || { rm -f "$tmp"; exit 14; }
else
  cp "$staged" "$tmp" || { rm -f "$tmp"; exit 14; }
fi
chmod 755 "$tmp" || { rm -f "$tmp"; exit 15; }
installed=$(sha256sum "$tmp" 2>/dev/null | awk '{print $1}')
[ "$installed" = "$expected" ] || { rm -f "$tmp"; exit 16; }
# Prepare the privileged root daemon counterpart without touching any
# installed path yet; the final swaps happen together at the end.
update_dest=""
if [ "$update_kind" = "daemon" ]; then
  update_dest=/usr/local/lib/flyx/flyx-agent-rootd
  update_owner=root:root
  update_mode=0700
  update_dir=$(dirname "$update_dest")
  [ -d "$update_dir" ] && [ ! -L "$update_dir" ] || { rm -f "$tmp"; exit 18; }
  [ ! -L "$update_dest" ] || { rm -f "$tmp"; exit 18; }
  update_tmp=$(mktemp "$update_dir/.flyx-update.XXXXXX") || { rm -f "$tmp"; exit 18; }
  cp "$tmp" "$update_tmp" || { rm -f "$tmp"; exit 18; }
  chown "$update_owner" "$update_tmp" || { rm -f "$tmp"; exit 18; }
  chmod "$update_mode" "$update_tmp" || { rm -f "$tmp"; exit 18; }
  update_hash=$(sha256sum "$update_tmp" 2>/dev/null | awk '{print $1}')
  [ "$update_hash" = "$expected" ] || { rm -f "$tmp"; exit 18; }
  if [ -f "$update_dest" ]; then
    update_bak_tmp=$(mktemp "$update_dir/.flyx-update-bak.XXXXXX") || { rm -f "$tmp"; exit 18; }
    cp "$update_dest" "$update_bak_tmp" && chmod 600 "$update_bak_tmp" \
      || { rm -f "$update_bak_tmp" "$tmp"; exit 18; }
  fi
elif [ "$update_kind" = "rollback" ]; then
  update_dest=/usr/local/lib/flyx/flyx-agent-rootd
  update_owner=root:root
  update_mode=0700
  update_dir=$(dirname "$update_dest")
  [ -d "$update_dir" ] && [ ! -L "$update_dir" ] || { rm -f "$tmp"; exit 18; }
  if [ -f "$update_dest" ]; then
    # A paired rollback must restore both halves: refuse to leave the
    # new root daemon next to the restored agent if its backup is
    # missing or not root-owned.
    [ -f "$update_dest.bak" ] || { rm -f "$tmp"; exit 18; }
    [ ! -L "$update_dest" ] || { rm -f "$tmp"; exit 18; }
    [ ! -L "$update_dest.bak" ] || { rm -f "$tmp"; exit 18; }
    [ "$(stat -c %u "$update_dest.bak" 2>/dev/null)" = "0" ] || { rm -f "$tmp"; exit 18; }
    update_src_hash=$(sha256sum "$update_dest.bak" 2>/dev/null | awk '{print $1}')
    # The paired root daemon backup must match the backup main binary
    # being installed; otherwise roll back nothing rather than leave
    # mixed privileged versions.
    [ -n "$update_src_hash" ] && [ "$update_src_hash" = "$expected" ] || { rm -f "$tmp"; exit 18; }
    update_tmp=$(mktemp "$update_dir/.flyx-update.XXXXXX") || { rm -f "$tmp"; exit 18; }
    cp "$update_dest.bak" "$update_tmp" || { rm -f "$tmp"; exit 18; }
    chown "$update_owner" "$update_tmp" || { rm -f "$tmp"; exit 18; }
    chmod "$update_mode" "$update_tmp" || { rm -f "$tmp"; exit 18; }
    update_bak_tmp=$(mktemp "$update_dir/.flyx-update-bak.XXXXXX") || { rm -f "$tmp"; exit 18; }
    cp "$update_dest" "$update_bak_tmp" && chmod 600 "$update_bak_tmp" \
      || { rm -f "$update_bak_tmp" "$tmp"; exit 18; }
  fi
else
  rm -f "$tmp"
  exit 18
fi
# Prepare the main-binary backup + sidecar before swapping anything.
if [ -f "$target" ]; then
  bak_tmp=$(mktemp "$dir/.flyx-agent.bak.XXXXXX") || { rm -f "$tmp"; exit 13; }
  cp "$target" "$bak_tmp" && chmod 755 "$bak_tmp" \
    || { rm -f "$bak_tmp" "$tmp"; exit 13; }
  bak_hash=$(sha256sum "$bak_tmp" 2>/dev/null | awk '{print $1}')
  [ -n "$bak_hash" ] || { rm -f "$bak_tmp" "$tmp"; exit 13; }
  # The sidecar is mandatory: rollback and the systemd watchdog refuse
  # to restore a backup without it. Never write through a guessed path;
  # chmod 644 so a non-root watchdog fallback can read it.
  sidecar_tmp=$(mktemp "$dir/.flyx-agent.bak.sha256.XXXXXX") || { rm -f "$bak_tmp" "$tmp"; exit 13; }
  printf '%s  %s\n' "$bak_hash" "$(basename "$target").bak" > "$sidecar_tmp" \
    && chmod 644 "$sidecar_tmp" \
    || { rm -f "$sidecar_tmp" "$bak_tmp" "$tmp"; exit 13; }
fi
# Commit backups first (installed targets stay unchanged if any backup
# step fails), then swap in the main binary and daemon copy last.
if [ -n "$bak_tmp" ]; then
  mv -f "$bak_tmp" "$target.bak" || { rm -f "$bak_tmp" "$tmp"; exit 13; }
  bak_tmp=""
fi
if [ -n "$sidecar_tmp" ]; then
  mv -f "$sidecar_tmp" "$target.bak.sha256" || { rm -f "$sidecar_tmp" "$tmp"; exit 13; }
  sidecar_tmp=""
fi
if [ -n "$update_bak_tmp" ]; then
  mv -f "$update_bak_tmp" "$update_dest.bak" || { rm -f "$update_bak_tmp" "$tmp"; exit 18; }
  update_bak_tmp=""
fi
mv -f "$tmp" "$target" || { rm -f "$tmp"; exit 17; }
if [ -n "$update_tmp" ]; then
  mv -f "$update_tmp" "$update_dest" || exit 18
  update_tmp=""
fi
sync
exit 0
"#;

/// Synchronously persist the staged binary over `target` via a
/// root transient unit, so the outcome is known before replying
/// to the panel. Returns the `.bak` path for the watchdog.
fn persist_staged_install(
    staged: &Path,
    target: &Path,
) -> Result<PathBuf> {
    if systemd_unit().is_none() {
        bail!("不在 systemd 下运行，无法通过 systemd-run 持久化安装");
    }
    let expected = sha256_file(staged)?;
    validate_sha256_hex(&expected)?;
    let root_args: Vec<&std::ffi::OsStr> = vec![
        staged.as_os_str(),
        target.as_os_str(),
        std::ffi::OsStr::new(&expected),
        std::ffi::OsStr::new("rollback"),
    ];
    run_root_op_wait(
        crate::root_helper::RootOp::Persist,
        "flyx-upgrade-install",
        root_args,
        // The daemon's systemd-run wait is 100s; leave headroom for the
        // copy/verification around it.
        Duration::from_secs(110),
    )
    .context("持久化安装失败")?;
    // Confirm from our side too: the target now hashes to the
    // verified staged binary.
    let installed = sha256_file(target)
        .with_context(|| format!("持久化后无法读取 {}", target.display()))?;
    if installed != expected {
        bail!("持久化后目标哈希不符，拒绝确认升级");
    }
    Ok(bak_path(target))
}

/// Persist a signed-release candidate AND refresh the root daemon
/// copy from the same verified bytes. The daemon re-verifies the
/// release signature/checksums/archive independently before touching
/// either privileged file.
fn persist_release_install(
    staged: &Path,
    target: &Path,
    proof: &ReleaseProof,
    version: &str,
) -> Result<PathBuf> {
    if systemd_unit().is_none() {
        bail!("不在 systemd 下运行，无法通过 root daemon 持久化安装");
    }
    if !crate::root_daemon::socket_available() {
        bail!(
            "root daemon socket 不可用（{}），无法执行签名特权组件自更新；请检查 flyx-agent-rootd.service 或重新运行安装脚本",
            crate::root_daemon::ROOT_DAEMON_SOCKET
        );
    }
    // Protocol compatibility: only negotiate the declared-version argument
    // with protocol >= 2 daemons. A legacy protocol-1 daemon receives the
    // 7-arg form and enforces the policy from the verified binary's own
    // --version output instead.
    let peer = crate::root_daemon::check_protocol_compatible()
        .context("升级前 root daemon 协议兼容检查失败")?;
    if !peer.legacy
        && !peer.version.is_empty()
        && peer.version != crate::config::AGENT_VERSION
    {
        warn!(
            daemon_version = %peer.version,
            agent_version = crate::config::AGENT_VERSION,
            "root daemon 与 agent 版本不一致，升级后将同步"
        );
    }
    let send_declared_version = peer.protocol >= 2;
    let expected = sha256_file(staged)?;
    validate_sha256_hex(&expected)?;
    let mut root_args: Vec<&std::ffi::OsStr> = vec![
        staged.as_os_str(),
        target.as_os_str(),
        std::ffi::OsStr::new(&expected),
        proof.sums.as_os_str(),
        proof.sig.as_os_str(),
        proof.archive.as_os_str(),
        std::ffi::OsStr::new(&proof.asset),
    ];
    if send_declared_version {
        root_args.push(std::ffi::OsStr::new(version));
    }
    run_root_op_wait(
        crate::root_helper::RootOp::PersistRelease,
        "flyx-upgrade-install",
        root_args,
        // Archive verification + version smoke + 100s persist wait; keep
        // this above the daemon's worst-case execution budget.
        Duration::from_secs(125),
    )
    .context("签名发布包持久化安装失败")?;
    let installed = sha256_file(target)
        .with_context(|| format!("持久化后无法读取 {}", target.display()))?;
    if installed != expected {
        bail!("持久化后目标哈希不符，拒绝确认升级");
    }
    // The root daemon copy is root:root 0700 and intentionally unreadable
    // to the agent; the daemon verified the signed release, re-hashed the
    // copy before rename, and reported success for the op, which is the
    // authoritative confirmation.
    Ok(bak_path(target))
}

/// Spawn a detached watchdog that health-checks the restarted agent
/// and restores `.bak` if the new binary does not stay up. Best
/// effort: under systemd we try `systemd-run` so the watchdog
/// escapes the unit cgroup (a plain child would be killed by the
/// very restart it is watching); unprivileged agents may be denied,
/// in which case we fall back to a setsid child.
fn spawn_watchdog(mode: &str, unit: &str, target: &Path, bak: &Path) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let pid = std::process::id().to_string();
    let mut script_args: Vec<String> = vec![
        "sh".into(),
        mode.into(),
        unit.into(),
        target.to_string_lossy().into_owned(),
        bak.to_string_lossy().into_owned(),
        pid,
    ];
    script_args.extend(args);

    if mode != "exec" {
        // Root transient unit first: a watchdog inside the agent
        // sandbox could not restore `.bak` over the read-only
        // binary path, so rollback would silently fail there.
        // script_args[0] is the $0 placeholder the setsid fallback
        // needs; the root daemon supplies its own.
        match spawn_root_op(crate::root_helper::RootOp::Watchdog, "flyx-upgrade-watchdog", &script_args[1..]) {
            Ok(()) => {
                info!("upgrade watchdog started via systemd-run ({mode})");
                return;
            }
            Err(e) => warn!(%e, "systemd-run watchdog failed; falling back to setsid child"),
        }
    }
    let mut cmd = std::process::Command::new("/bin/sh");
    crate::privs::clean_env_std(&mut cmd);
    // The watchdog script needs no capability: systemctl is
    // authorized by uid over D-Bus, restore_file works by file
    // ownership, and kill -0 targets the agent's own uid. It must
    // not inherit the ambient set (CAP_SETUID would make this
    // long-lived shell a root-equivalent), so converge to none.
    crate::privs::harden_std(
        &mut cmd,
        crate::privs::ChildPrivs::Helper(crate::privs::MASK_NONE),
    );
    cmd.arg("-c")
        .arg(WATCHDOG_SCRIPT)
        .args(&script_args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                // New session: survives our exec/exit and terminal
                // hangups. (Escaping the systemd cgroup needs
                // systemd-run, attempted above.)
                libc::setsid();
                Ok(())
            });
        }
    }
    match cmd.spawn() {
        Ok(_) => info!("upgrade watchdog started ({mode})"),
        Err(e) => warn!(%e, "failed to spawn upgrade watchdog; relying on --version smoke test"),
    }
}

/// Fixed restart script run via the root daemon. NoNewPrivileges=no
/// on the transient unit is not needed here (no caps requested beyond
/// the helper default set, and systemctl needs only uid 0).
pub(crate) const RESTART_SCRIPT: &str = r#"set -eu
u="$1"
case "$u" in
  flyx-agent.service) ;;
  *) exit 2 ;;
esac
# Delay so the daemon can reply before PartOf restarts it along with
# flyx-agent.service (and the watchdog/upgrade state is armed).
sleep 1
systemctl restart "$u"
"#;

/// Restart into `exec_path` after a short delay so the command
/// response reaches the panel first. Under systemd with the binary
/// replaced in place, ask systemd to restart the unit; otherwise
/// exec the (possibly staged) binary with the original arguments.
/// A watchdog is armed first and restores `bak` if the new binary
/// fails its post-restart health check.
fn schedule_restart(exec_path: PathBuf, in_place: bool, bak: PathBuf) {
    let unit = systemd_unit();
    let (mode, unit_name) = match (&unit, in_place) {
        (Some(u), true) => ("systemd", u.clone()),
        (Some(u), false) => ("staged-systemd", u.clone()),
        (None, _) => ("exec", String::new()),
    };
    spawn_watchdog(mode, &unit_name, &exec_path, &bak);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        if in_place {
            if let Some(unit) = unit {
                info!(%unit, "restarting agent via systemd after upgrade");
                // Under User=flyx-agent, direct systemctl fails D-Bus auth;
                // use the root transient-unit helper when non-root so PID 1
                // authorizes uid 0 and executes the restart cleanly.
                let is_root = unsafe { libc::geteuid() } == 0;
                if !is_root {
                    if crate::root_helper::spawn_root_op(
                        crate::root_helper::RootOp::Restart,
                        "flyx-agent-restart",
                        [unit.as_str()],
                    )
                    .is_ok()
                    {
                        return;
                    }
                    warn!(%unit, "root_helper systemctl restart failed, trying direct systemctl");
                }
                let out = match crate::privs::helper_tokio("systemctl", crate::privs::MASK_NONE) {
                    Ok(mut c) => c.args(["restart", &unit]).output().await,
                    Err(e) => Err(std::io::Error::new(std::io::ErrorKind::NotFound, e.to_string())),
                };
                match out {
                    Ok(o) if o.status.success() => return,
                    Ok(o) => warn!(
                        "systemctl restart {unit} failed ({}), falling back to exec",
                        o.status
                    ),
                    Err(e) => warn!(%e, "systemctl restart failed, falling back to exec"),
                }
            }
        }
        info!(path = %exec_path.display(), "exec-ing agent binary after upgrade");
        let args: Vec<String> = std::env::args().skip(1).collect();
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let err = std::process::Command::new(&exec_path).args(&args).exec();
            warn!(%err, "exec of upgraded agent failed; exiting so the supervisor restarts us");
        }
        std::process::exit(0);
    });
}

pub struct UpgradeOutcome {
    pub version: String,
    pub message: String,
    pub staged: bool,
}

/// Download, verify and install `version`, then schedule a restart.
/// The caller replies to the panel before the restart fires.
pub async fn upgrade_agent(raw_version: &str) -> Result<UpgradeOutcome> {
    upgrade_agent_with_options(raw_version, false, None).await
}

/// Downgrades require explicit confirmation (`allow_downgrade`),
/// enforced here on the agent as well as in the panel: an old
/// release may reintroduce fixed vulnerabilities.
///
/// `panel`: when present, checksums + bundle are fetched from the
/// panel's release cache instead of GitHub (see [`PanelDownload`]).
/// There is deliberately no fallback between channels: a panel
/// channel failure is reported as such, never silently retried
/// against GitHub (which is exactly what these agents cannot reach).
pub async fn upgrade_agent_with_options(
    raw_version: &str,
    allow_downgrade: bool,
    panel: Option<PanelDownload>,
) -> Result<UpgradeOutcome> {
    let version = normalize_version(raw_version)?;
    let current = crate::config::AGENT_VERSION;
    if is_downgrade(&version, current) {
        if !allow_downgrade {
            bail!(
                "目标版本 v{version} 低于当前版本 v{current}，降级需要显式确认（allowDowngrade），已拒绝"
            );
        }
        if !allow_downgrade_marker_present() {
            bail!(
                "目标版本 v{version} 低于当前版本 v{current}：节点禁止未经 root 本地授权的降级，请在节点创建 root 拥有的 /etc/flyx-agent/allow-downgrade 后重试"
            );
        }
    }
    // Validate panel inputs up front (pinned hash format, token
    // charset, base URL) so a malformed command fails before any
    // network traffic. The pinned hash is normalized once here.
    let panel = match panel {
        Some(mut pd) => {
            pd.sha256 = validate_sha256_hex(&pd.sha256)?;
            pd.base_url = normalize_panel_base_url(&pd.base_url)?;
            validate_panel_token(&pd.token)?;
            Some(pd)
        }
        None => None,
    };
    let started = std::time::Instant::now();
    let arch = release_arch()?;
    let asset = asset_name(arch);
    // Panel channel: no redirects at all — the panel must serve the
    // file itself, never bounce the agent to an external host.
    // GitHub channel: only official release hosts (see policy).
    let redirect_policy = if panel.is_some() {
        reqwest::redirect::Policy::none()
    } else {
        reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error(anyhow!("下载重定向次数过多"));
            }
            let url = attempt.url();
            let host_ok = url.scheme() == "https"
                && url.host_str().is_some_and(|h| {
                    matches!(
                        h.to_ascii_lowercase().as_str(),
                        "github.com"
                            | "objects.githubusercontent.com"
                            | "release-assets.githubusercontent.com"
                    )
                })
                && url.username().is_empty()
                && url.password().is_none();
            if !host_ok {
                return attempt.error(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "升级下载重定向到非官方主机，拒绝",
                ));
            }
            attempt.follow()
        })
    };
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(15))
        .timeout(AGENT_UPGRADE_BUDGET)
        .redirect(redirect_policy)
        .build()
        .context("创建下载客户端失败")?;

    // (url, token-free label) for one release file on the active
    // channel. The label is the only form allowed in messages.
    let file_endpoint = |file: &str| -> Result<(String, String)> {
        match &panel {
            Some(pd) => Ok((
                panel_release_url(&pd.base_url, &version, file, &pd.token)?,
                panel_release_label(&pd.base_url, &version, file),
            )),
            None => {
                let url = release_url(&version, file);
                Ok((url.clone(), url))
            }
        }
    };
    if panel.is_some() {
        info!(%version, %asset, "agent upgrade via panel channel");
    }

    // Checksums first: a missing asset line (e.g. arm64 before an
    // arm64 bundle exists) is an explicit error, never a fallback.
    // On the panel channel checksums.txt must additionally agree
    // with the hash pinned in the upgrade command.
    let (sums_url, sums_label) = file_endpoint("checksums.txt")?;
    // Inner errors carry only the token-free label, so embedding
    // them keeps the HTTP status visible in the reported message.
    let sums = match download_capped(
        &client,
        &sums_url,
        &sums_label,
        MAX_CHECKSUMS_BYTES,
        CHECKSUMS_TIMEOUT,
    )
    .await
    {
        Ok(sums) => sums,
        Err(e) if panel.is_some() => bail!(
            "面板通道下载 v{version} 的 checksums.txt 失败：{e}；请检查面板发布包缓存是否就绪、下载令牌是否过期"
        ),
        Err(e) => {
            return Err(
                e.context(format!("获取 v{version} 的 checksums.txt 失败，该版本可能不存在"))
            )
        }
    };
    let (sig_url, sig_label) =
        file_endpoint(flyx_common::release::RELEASE_SIGNATURE_FILE)?;
    let signature = match download_capped(
        &client,
        &sig_url,
        &sig_label,
        4096,
        CHECKSUMS_TIMEOUT,
    )
    .await
    {
        Ok(sig) => sig,
        Err(e) if panel.is_some() => bail!(
            "面板通道下载 v{version} 的发布清单签名失败：{e}；请检查面板发布包缓存是否就绪"
        ),
        Err(e) => {
            return Err(e.context(format!(
                "获取 v{version} 的发布清单签名 {} 失败",
                flyx_common::release::RELEASE_SIGNATURE_FILE
            )))
        }
    };
    flyx_common::release::verify_release_checksums_for_version(&sums, &signature, &version)
        .map_err(|e| anyhow!("v{version} {e}"))?;
    let sums_text = String::from_utf8_lossy(&sums);
    let expected = match &panel {
        Some(pd) => verify_panel_checksum(&sums_text, &asset, &pd.sha256)?,
        None => parse_checksum(&sums_text, &asset).ok_or_else(|| {
            anyhow!("v{version} 发布包不含 {asset}（{arch} 架构暂无官方发布包），无法升级")
        })?,
    };

    // Stream the bundle to a staging temp file, hashing on the way;
    // extract only the agent entry, also streamed to a temp file.
    let dir = staging_dir();
    let (bundle_guard, mut bundle_file) = create_unique_file(&dir, ".bundle-", 0o600)?;
    let (bundle_url, bundle_label) = file_endpoint(&asset)?;
    let bundle_result = download_to_file_capped(
        &client,
        &bundle_url,
        &bundle_label,
        MAX_BUNDLE_BYTES,
        bundle_download_timeout(started.elapsed())?,
        &mut bundle_file,
    )
    .await;
    // Panel failures get an explicit channel hint; GitHub failures
    // keep their original message (URL + HTTP status) untouched.
    let actual = match (&panel, bundle_result) {
        (Some(_), Err(e)) => bail!(
            "面板通道下载 v{version} 发布包 {asset} 失败：{e}；请检查面板发布包缓存是否就绪、下载令牌是否过期"
        ),
        (_, result) => result?,
    };
    drop(bundle_file);
    if actual != expected {
        bail!("SHA-256 校验失败：期望 {expected}，实际 {actual}，拒绝安装");
    }
    let candidate = extract_agent_binary_file(bundle_guard.path(), &dir)?;
    // Keep the signed checksums/signature/archive alongside the
    // extracted candidate so the root daemon can independently
    // verify them before refreshing its own root daemon copy.
    let (sums_guard, mut sums_file) = create_unique_file(&dir, ".release-sums-", 0o600)?;
    sums_file
        .write_all(&sums)
        .context("写入 release checksums 证明失败")?;
    sums_file.sync_all().context("fsync release checksums 证明失败")?;
    drop(sums_file);
    let (sig_guard, mut sig_file) = create_unique_file(&dir, ".release-sig-", 0o600)?;
    sig_file
        .write_all(&signature)
        .context("写入 release signature 证明失败")?;
    sig_file.sync_all().context("fsync release signature 证明失败")?;
    drop(sig_file);
    let proof = ReleaseProof {
        asset: asset.clone(),
        sums: sums_guard.path().to_path_buf(),
        sig: sig_guard.path().to_path_buf(),
        archive: bundle_guard.path().to_path_buf(),
    };
    let result = install_binary_file(
        candidate.path(),
        &version,
        Some(&version),
        MAX_AGENT_BYTES,
        Some(&proof),
    );
    drop(candidate);
    drop(bundle_guard);
    drop(sums_guard);
    drop(sig_guard);
    result
}

/// Verify candidate ELF matches the running binary's ELF identity,
/// then smoke-test the candidate file. Nothing is replaced until
/// both pass.
fn verify_candidate_file(candidate: &Path, exe: &Path, expected: Option<&str>) -> Result<()> {
    validate_elf_file_for_host(candidate)?;
    if let Ok(current) = read_elf_header_file(exe) {
        let (class, data, machine) = read_elf_header_file(candidate)?;
        if (class, data, machine) != current {
            let (c_class, c_data, c_machine) = current;
            bail!(
                "新版 agent ELF 与当前二进制不一致（class={class} data={data} machine={machine}，当前 class={c_class} data={c_data} machine={c_machine}），拒绝安装"
            );
        }
    }
    smoke_test_binary(candidate, expected)
}

fn install_binary_file(
    binary_path: &Path,
    version: &str,
    expected_version: Option<&str>,
    max_candidate_bytes: u64,
    proof: Option<&ReleaseProof>,
) -> Result<UpgradeOutcome> {
    let exe = normalize_exe_path(&std::env::current_exe().context("无法确定当前 agent 二进制路径")?);
    let exe_dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
    let exe_name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "flyx-agent".into());

    verify_candidate_file(binary_path, &exe, expected_version)?;

    // Preferred: back up + atomically replace in place (all copies
    // streamed file-to-file).
    let in_place = (|| -> Result<PathBuf> {
        let bak = bak_path(&exe);
        let bak_written = write_executable_atomic_from(
            &exe_dir,
            &format!("{exe_name}.bak"),
            &exe,
            MAX_BACKUP_BYTES,
        )
        .with_context(|| format!("备份当前二进制失败: {}", bak.display()))?;
        write_bak_sidecar(&bak_written)?;
        write_executable_atomic_from(&exe_dir, &exe_name, binary_path, max_candidate_bytes)?;
        Ok(bak_written)
    })();

    match in_place {
        Ok(bak) => {
            info!(%version, exe = %exe.display(), "agent upgraded in place");
            ensure_fw_early_unit_best_effort();
            schedule_restart(exe, true, bak);
            Ok(UpgradeOutcome {
                version: version.to_string(),
                message: format!("已升级到 v{version}，agent 正在重启"),
                staged: false,
            })
        }
        Err(e) => {
            // Read-only binary dir (systemd sandbox): stage under the
            // data dir, keep the backup there too, and exec the staged
            // binary so the upgrade applies now. Say plainly that a
            // service restart reverts until it is installed in place.
            warn!(%e, "in-place agent replace failed; staging upgrade in data dir");
            let dir = staging_dir();
            let mut staged_bak = dir.join(format!("{exe_name}.bak"));
            if let Ok(written) = write_executable_atomic_from(
                &dir,
                &format!("{exe_name}.bak"),
                &exe,
                MAX_BACKUP_BYTES,
            ) {
                if let Err(e) = write_bak_sidecar(&written) {
                    warn!(%e, "failed to write staged backup sidecar");
                }
                staged_bak = written;
            }
            let staged =
                write_executable_atomic_from(&dir, &exe_name, binary_path, max_candidate_bytes)
                    .context("暂存新版 agent 二进制失败")?;
            // Persist automatically: root transient unit installs
            // the hash-verified staged binary over the fixed target
            // (with .bak), then the normal systemd restart runs it
            // for good. No manual install step.
            if let Some(target) = persist_target(&exe, &dir) {
                let persist_result = match proof {
                    Some(proof) => persist_release_install(&staged, &target, proof, &version),
                    None => persist_staged_install(&staged, &target),
                };
                match persist_result {
                    Ok(bak) => {
                        info!(%version, target = %target.display(), "agent upgrade persisted via systemd-run");
                        ensure_fw_early_unit_best_effort();
                        schedule_restart(target, true, bak);
                        return Ok(UpgradeOutcome {
                            version: version.to_string(),
                            message: format!("已升级到 v{version} 并持久化安装，agent 正在重启"),
                            staged: false,
                        });
                    }
                    Err(e) => {
                        warn!(%e, "privileged persist install unavailable; falling back to staged exec");
                    }
                }
            }
            ensure_fw_early_unit_best_effort();
            schedule_restart(staged.clone(), false, staged_bak);
            Ok(UpgradeOutcome {
                version: version.to_string(),
                message: format!(
                    "已下载并校验 v{version}，但二进制目录只读且自动持久化不可用，已暂存到 {} 并立即运行新版；服务重启后会回到旧版，请将暂存文件安装到 {} 以持久化",
                    staged.display(),
                    persist_target(&exe, &dir)
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_INSTALL_PATH))
                        .display()
                ),
                staged: true,
            })
        }
    }
}

/// Roll back to the root-owned persisted `<install-target>.bak`,
/// swapping current and backup so a second rollback toggles back.
pub async fn rollback_agent() -> Result<UpgradeOutcome> {
    let exe = normalize_exe_path(&std::env::current_exe().context("无法确定当前 agent 二进制路径")?);
    let staging = staging_dir();
    let Some(backup_path) = persist_target(&exe, &staging).map(|t| bak_path(&t)) else {
        bail!("无法确定 root 持久化备份路径，拒绝回退");
    };
    if !backup_path.is_file() {
        bail!(
            "没有可回退的 root 持久化备份二进制（{} 不存在），请先完成一次持久化升级或手动恢复",
            backup_path.display()
        );
    }
    // Hash-verify against the root-owned sidecar recorded at backup time;
    // agent-writable staged `.bak`/sidecar files are never trusted.
    let recorded_version = verify_root_owned_bak_sidecar(&backup_path)?;
    validate_elf_file_for_host(&backup_path)
        .map_err(|e| anyhow!("备份二进制校验失败，拒绝回退：{e}"))?;
    // Copy the backup aside first (streamed): the install path
    // overwrites `.bak` with the current binary, which must not
    // destroy the rollback source before it is installed.
    let candidate = stage_copy(
        &backup_path,
        &staging,
        ".rollback-candidate-",
        MAX_BACKUP_BYTES,
    )
    .context("暂存备份二进制失败")?;
    // Reuse install path: it backs up the current binary first, so
    // rollback is itself reversible, and smoke-tests the backup.
    let mut outcome = install_binary_file(
        candidate.path(),
        "rollback",
        recorded_version.as_deref(),
        MAX_BACKUP_BYTES,
        None,
    )?;
    if let Some(v) = &recorded_version {
        outcome.version = v.clone();
    }
    outcome.message = if outcome.staged {
        "已回退到备份版本（暂存运行，自动持久化不可用，服务重启后回到当前版本，请手动安装暂存文件以持久化），agent 正在重启".into()
    } else {
        "已回退到备份版本，agent 正在重启".into()
    };
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_normalization() {
        assert_eq!(normalize_version("v4.1.0").unwrap(), "4.1.0");
        assert_eq!(normalize_version("4.1.0").unwrap(), "4.1.0");
        assert_eq!(normalize_version(" v4.1.0-rc.1 ").unwrap(), "4.1.0-rc.1");
        for bad in ["", "latest", "4.1", "4.1.0.1", "../4.1.0", "4.1.0;rm", "v4.1.x", "4.1.0-"] {
            assert!(normalize_version(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn release_url_is_official_only() {
        assert_eq!(
            release_url("4.1.0", "flrx-linux-amd64.tar.gz"),
            "https://github.com/yumaoss/flrx/releases/download/v4.1.0/flrx-linux-amd64.tar.gz"
        );
        assert_eq!(asset_name("amd64"), "flrx-linux-amd64.tar.gz");
        assert_eq!(asset_name("arm64"), "flrx-linux-arm64.tar.gz");
    }

    #[test]
    fn release_version_policy_and_smoke_parse() {
        assert_eq!(
            version_from_smoke_output("noise\nflyx-agent 4.3.41\n").as_deref(),
            Some("4.3.41")
        );
        assert_eq!(version_from_smoke_output("flyx-agent 4.3.41-rc.1").as_deref(), Some("4.3.41-rc.1"));
        assert_eq!(version_from_smoke_output("flyx-agent garbage"), None);
        assert_eq!(version_from_smoke_output(""), None);
        // Newer/current versions are accepted; declared version must match.
        let newer = "99.0.0";
        assert_eq!(
            enforce_release_version_policy(Some(newer), newer).unwrap(),
            newer
        );
        assert_eq!(
            enforce_release_version_policy(None, newer).unwrap(),
            newer
        );
        assert!(enforce_release_version_policy(Some("99.0.1"), "99.0.0").is_err());
        assert!(enforce_release_version_policy(Some("bad"), "99.0.0").is_err());
        // Downgrade below current requires the root-owned marker (absent here).
        assert!(enforce_release_version_policy(Some("0.0.1"), "0.0.1").is_err());
        assert!(enforce_release_version_policy(None, "0.0.1").is_err());
    }

    #[test]
    fn checksum_parsing() {
        let text = "abc123  other.tar.gz\n\
                    d7d09a548f227f1a2e87aa34abec0a46cc47f6e58d39a456ddcbd9c982adf4fb  flrx-linux-amd64.tar.gz\n\
                    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA *flrx-linux-arm64.tar.gz\n";
        assert_eq!(
            parse_checksum(text, "flrx-linux-amd64.tar.gz").as_deref(),
            Some("d7d09a548f227f1a2e87aa34abec0a46cc47f6e58d39a456ddcbd9c982adf4fb")
        );
        assert_eq!(
            parse_checksum(text, "flrx-linux-arm64.tar.gz").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(parse_checksum(text, "missing.tar.gz"), None);
        assert_eq!(parse_checksum("notahash  flrx-linux-amd64.tar.gz", "flrx-linux-amd64.tar.gz"), None);
    }

    #[test]
    fn panel_release_url_building() {
        // Version normalized, exactly one `v` prefix; trailing slash
        // on the base tolerated.
        assert_eq!(
            panel_release_url(
                "http://203.0.113.7:6365/",
                "v4.1.0",
                "checksums.txt",
                "tok123"
            )
            .unwrap(),
            "http://203.0.113.7:6365/api/v1/open_api/agent/release/v4.1.0/checksums.txt?token=tok123"
        );
        assert_eq!(
            panel_release_url(
                "https://panel.example.com",
                "4.1.0-rc.1",
                "flrx-linux-amd64.tar.gz",
                "a-b_c.d~e"
            )
            .unwrap(),
            "https://panel.example.com/api/v1/open_api/agent/release/v4.1.0-rc.1/flrx-linux-amd64.tar.gz?token=a-b_c.d~e"
        );
        // Token is percent-encoded: it cannot break out of the query.
        let url = panel_release_url(
            "http://panel:6365",
            "4.1.0",
            "checksums.txt",
            "a&b=c+d/e",
        )
        .unwrap();
        assert!(url.ends_with("?token=a%26b%3Dc%2Bd%2Fe"), "{url}");
        // Only the two release files; no path traversal via file,
        // version, or base URL.
        for (base, version, file, token) in [
            ("http://panel:6365", "4.1.0", "../secret", "tok"),
            ("http://panel:6365", "4.1.0", "flrx-linux-amd64.tar.gz/../x", "tok"),
            ("http://panel:6365", "../4.1.0", "checksums.txt", "tok"),
            ("ftp://panel", "4.1.0", "checksums.txt", "tok"),
            ("http://panel:6365?x=1", "4.1.0", "checksums.txt", "tok"),
            ("http://user@panel:6365", "4.1.0", "checksums.txt", "tok"),
            ("http://panel:6365", "4.1.0", "checksums.txt", ""),
            ("http://panel:6365", "4.1.0", "checksums.txt", "has space"),
            ("http://panel:6365", "4.1.0", "checksums.txt", "line\nbreak"),
        ] {
            assert!(
                panel_release_url(base, version, file, token).is_err(),
                "{base} {version} {file} {token:?}"
            );
        }
        // Label never contains the token.
        let label = panel_release_label("http://panel:6365/", "4.1.0", "checksums.txt");
        assert_eq!(
            label,
            "http://panel:6365/api/v1/open_api/agent/release/v4.1.0/checksums.txt?token=<redacted>"
        );
        // Debug output redacts the token too.
        let pd = PanelDownload {
            base_url: "http://panel:6365".into(),
            token: "supersecrettoken".into(),
            sha256: "a".repeat(64),
        };
        assert!(!format!("{pd:?}").contains("supersecrettoken"));
    }

    #[test]
    fn panel_sha256_format_validation() {
        let good = "d7d09a548f227f1a2e87aa34abec0a46cc47f6e58d39a456ddcbd9c982adf4fb";
        assert_eq!(validate_sha256_hex(good).unwrap(), good);
        assert_eq!(validate_sha256_hex(&good.to_ascii_uppercase()).unwrap(), good);
        for bad in [
            String::new(),
            "abc123".to_string(),
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
            format!("sha256:{good}"),
        ] {
            assert!(validate_sha256_hex(&bad).is_err(), "{bad:?}");
        }
        // Surrounding whitespace is trimmed before validation.
        assert!(validate_sha256_hex(&format!(" {good} ")).is_ok());
    }

    #[test]
    fn panel_checksum_must_match_pinned_hash() {
        let asset = "flrx-linux-amd64.tar.gz";
        let pinned = "d7d09a548f227f1a2e87aa34abec0a46cc47f6e58d39a456ddcbd9c982adf4fb";
        let sums = format!("{pinned}  {asset}\n");
        assert_eq!(verify_panel_checksum(&sums, asset, pinned).unwrap(), pinned);
        // Uppercase pinned hash from the panel still matches.
        assert!(verify_panel_checksum(&sums, asset, &pinned.to_ascii_uppercase()).is_ok());
        // checksums.txt disagrees with the pinned hash: refuse.
        let other = "a".repeat(64);
        let err = verify_panel_checksum(&format!("{other}  {asset}\n"), asset, pinned)
            .unwrap_err()
            .to_string();
        assert!(err.contains("哈希不一致"), "{err}");
        // Asset missing from panel checksums: refuse, no fallback.
        assert!(verify_panel_checksum(&sums, "flrx-linux-arm64.tar.gz", pinned).is_err());
        // Malformed pinned hash: refuse before trusting checksums.
        assert!(verify_panel_checksum(&sums, asset, "not-a-hash").is_err());
    }

    fn elf_header(class: u8, data: u8, e_type: u16, machine: u16) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = class;
        b[5] = data;
        b[16..18].copy_from_slice(&e_type.to_le_bytes());
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b
    }

    #[test]
    fn elf_arch_validation() {
        let host = host_elf_machine().unwrap();
        assert!(validate_elf_for_host(&elf_header(2, 1, 3, host)).is_ok());
        assert!(validate_elf_for_host(&elf_header(2, 1, 2, host)).is_ok());
        // Wrong arch, 32-bit, big-endian, relocatable, non-ELF.
        let other = if host == 62 { 183 } else { 62 };
        assert!(validate_elf_for_host(&elf_header(2, 1, 3, other)).is_err());
        assert!(validate_elf_for_host(&elf_header(1, 1, 3, host)).is_err());
        assert!(validate_elf_for_host(&elf_header(2, 2, 3, host)).is_err());
        assert!(validate_elf_for_host(&elf_header(2, 1, 1, host)).is_err());
        assert!(validate_elf_for_host(b"#!/bin/sh\necho hi\n").is_err());
        assert!(validate_elf_for_host(&[0x7f, b'E', b'L']).is_err());
    }

    #[test]
    fn downgrade_detection() {
        assert!(is_downgrade("4.0.0", "4.1.0"));
        assert!(is_downgrade("4.1.0-rc.1", "4.1.0"));
        assert!(is_downgrade("4.1.0-rc.1", "4.1.0-rc.2"));
        assert!(is_downgrade("4.4.0-rc59", "4.4.0"));
        assert!(!is_downgrade("4.4.0", "4.4.0-rc59"));
        assert!(!is_downgrade("4.4.0-rc10", "4.4.0-rc9"));
        assert!(is_downgrade("4.4.0-rc9", "4.4.0-rc10"));
        assert!(!is_downgrade("4.1.0", "4.1.0"));
        assert!(!is_downgrade("4.1.1", "4.1.0"));
        assert!(!is_downgrade("4.2.0-rc.1", "4.1.0"));
        assert_eq!(compare_versions("v4.1.0", "4.1.0"), Ordering::Equal);
    }

    #[test]
    fn timeout_budget_stays_below_panel() {
        // Panel waits 300s; agent budget is explicitly smaller.
        assert!(AGENT_UPGRADE_BUDGET < PANEL_UPGRADE_TIMEOUT);
        assert_eq!(
            CHECKSUMS_TIMEOUT + INSTALL_RESERVE + bundle_download_timeout(CHECKSUMS_TIMEOUT).unwrap(),
            AGENT_UPGRADE_BUDGET
        );
        assert_eq!(
            bundle_download_timeout(Duration::ZERO).unwrap(),
            Duration::from_secs(240)
        );
        // Budget exhausted: explicit error, no unbounded download.
        assert!(bundle_download_timeout(Duration::from_secs(250)).is_err());
        assert!(SMOKE_TIMEOUT <= INSTALL_RESERVE);
    }

    #[test]
    fn copy_capped_enforces_limit() {
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(copy_capped(&mut &b"abc"[..], &mut out, 3).unwrap(), 3);
        assert_eq!(out, b"abc");
        let mut out: Vec<u8> = Vec::new();
        assert!(copy_capped(&mut &b"abcd"[..], &mut out, 3).is_err());
    }

    fn temp_test_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("flyx-upgrade-test-{}", unique_suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_bundle(dir: &Path, entries: &[(&str, &[u8])]) -> PathBuf {
        let bundle_path = dir.join("bundle.tar.gz");
        let file = std::fs::File::create(&bundle_path).unwrap();
        let gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut builder = tar::Builder::new(gz);
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, path, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
        bundle_path
    }

    #[test]
    fn extract_streams_only_agent_entry_to_file() {
        let dir = temp_test_dir();
        let host = host_elf_machine().unwrap();
        let mut agent = elf_header(2, 1, 3, host);
        agent.extend_from_slice(b"payload");
        let bundle = make_bundle(
            &dir,
            &[
                ("flrx/target/release/flyx-panel", b"not the agent"),
                ("flrx/target/release/flyx-agent", &agent),
                ("flrx/README.md", b"docs"),
            ],
        );
        let candidate = extract_agent_binary_file(&bundle, &dir).unwrap();
        assert_eq!(std::fs::read(candidate.path()).unwrap(), agent);
        let candidate_path = candidate.path().to_path_buf();
        drop(candidate);
        assert!(!candidate_path.exists(), "temp candidate cleaned up");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_rejects_missing_and_non_elf_agent() {
        let dir = temp_test_dir();
        let bundle = make_bundle(&dir, &[("flrx/README.md", b"docs")]);
        assert!(extract_agent_binary_file(&bundle, &dir).is_err());
        let bundle = make_bundle(&dir, &[("flyx-agent", b"#!/bin/sh\necho hi\n")]);
        assert!(extract_agent_binary_file(&bundle, &dir).is_err());
        // Wrong-arch ELF is rejected at extraction, before install.
        let other = if host_elf_machine().unwrap() == 62 { 183 } else { 62 };
        let bundle = make_bundle(
            &dir,
            &[("flrx/target/release/flyx-agent", &elf_header(2, 1, 3, other))],
        );
        assert!(extract_agent_binary_file(&bundle, &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_install_copy_from_file() {
        let dir = temp_test_dir();
        let src = dir.join("candidate");
        std::fs::write(&src, b"new-binary").unwrap();
        std::fs::write(dir.join("flyx-agent"), b"old").unwrap();
        let dest =
            write_executable_atomic_from(&dir, "flyx-agent", &src, MAX_AGENT_BYTES).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new-binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        // Cap is enforced on the streamed copy.
        assert!(write_executable_atomic_from(&dir, "flyx-agent", &src, 4).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"new-binary");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_target_rules() {
        let staging = Path::new("/var/lib/flyx-agent/upgrade");
        // Normal install path is its own target; (deleted) stripped.
        assert_eq!(
            persist_target(Path::new("/usr/local/bin/flyx-agent"), staging).unwrap(),
            PathBuf::from("/usr/local/bin/flyx-agent")
        );
        assert_eq!(
            persist_target(Path::new("/usr/local/bin/flyx-agent (deleted)"), staging).unwrap(),
            PathBuf::from("/usr/local/bin/flyx-agent")
        );
        // Running the staged copy: persist to the fixed install path.
        assert_eq!(
            persist_target(Path::new("/var/lib/flyx-agent/upgrade/flyx-agent"), staging).unwrap(),
            PathBuf::from(DEFAULT_INSTALL_PATH)
        );
        // Relative / shell-hostile paths refused for the root daemon.
        assert!(persist_target(Path::new("relative/flyx-agent"), staging).is_none());
        assert!(persist_target(Path::new("/usr/local/bin/flyx agent"), staging).is_none());
        assert!(persist_target(Path::new("/usr/local/bin/$(reboot)"), staging).is_none());
    }

    #[test]
    fn persist_target_refuses_symlink() {
        let dir = temp_test_dir();
        let real = dir.join("real-agent");
        std::fs::write(&real, b"bin").unwrap();
        let link = dir.join("flyx-agent");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(persist_target(&link, Path::new("/nonexistent-staging")).is_none());
        assert_eq!(
            persist_target(&real, Path::new("/nonexistent-staging")).unwrap(),
            real
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_script_verifies_hash_and_backs_up() {
        // Script contract: hash check, symlink refusal, .bak backup,
        // atomic mv, fixed argv positions — no panel input.
        assert!(PERSIST_SCRIPT.contains("sha256sum \"$staged\""));
        assert!(PERSIST_SCRIPT.contains("[ ! -L \"$target\" ]"));
        assert!(PERSIST_SCRIPT.contains("$target.bak"));
        assert!(PERSIST_SCRIPT.contains("chmod 755"));
        assert!(PERSIST_SCRIPT.contains("mv -f \"$tmp\" \"$target\""));
        // No predictable PID-based temp names anywhere: a symlink
        // pre-planted at a guessed path must not redirect the root
        // cp or the sidecar redirection. All three temps (backup,
        // sidecar, install) are mktemp-created in the target dir.
        assert!(!PERSIST_SCRIPT.contains("$$"));
        for template in [
            "mktemp \"$dir/.flyx-agent.bak.XXXXXX\"",
            "mktemp \"$dir/.flyx-agent.bak.sha256.XXXXXX\"",
            "mktemp \"$dir/.flyx-agent.install.XXXXXX\"",
        ] {
            assert!(PERSIST_SCRIPT.contains(template), "missing {template}");
        }
        // The sidecar is mandatory (rollback/watchdog require it),
        // written only into the mktemp file (never redirected onto a
        // guessed path), and made world-readable: mktemp's 0600 would
        // lock out a non-root watchdog fallback verifying the backup.
        assert!(PERSIST_SCRIPT.contains("> \"$sidecar_tmp\""));
        assert!(PERSIST_SCRIPT.contains("chmod 644 \"$sidecar_tmp\""));
        assert!(PERSIST_SCRIPT.contains("mv -f \"$sidecar_tmp\" \"$target.bak.sha256\""));
        assert!(!PERSIST_SCRIPT.contains("Best-effort sidecar"));
        assert!(PERSIST_SCRIPT.contains(
            "rm -f \"$sidecar_tmp\" \"$bak_tmp\" \"$tmp\"; exit 13"
        ));
        // Failure exits keep their codes and clean up their temp.
        assert!(PERSIST_SCRIPT.contains("rm -f \"$bak_tmp\" \"$tmp\"; exit 13"));
        assert!(PERSIST_SCRIPT.contains("rm -f \"$tmp\"; exit 14"));
        assert!(PERSIST_SCRIPT.contains("rm -f \"$tmp\"; exit 18"));
        // Root daemon path streams the candidate on stdin instead
        // of naming an agent-writable staged path to the root script.
        assert!(PERSIST_SCRIPT.contains("[ \"$staged\" = \"stdin\" ]"));
        assert!(PERSIST_SCRIPT.contains("cat > \"$tmp\""));
        // Signed-release path refreshes only the root daemon copy from
        // the same verified bytes with exact root:root 0700 ownership.
        assert!(PERSIST_SCRIPT.contains("update_kind=\"${4:-}\""));
        assert!(!PERSIST_SCRIPT.contains("update_kind != \"no\""));
        assert!(PERSIST_SCRIPT.contains("update_dest=/usr/local/lib/flyx/flyx-agent-rootd"));
        assert!(PERSIST_SCRIPT.contains("chown \"$update_owner\" \"$update_tmp\""));
        assert!(PERSIST_SCRIPT.contains("chmod \"$update_mode\" \"$update_tmp\""));
        assert!(PERSIST_SCRIPT.contains("mv -f \"$update_tmp\" \"$update_dest\""));
        assert!(!PERSIST_SCRIPT.contains("flyx-agent-helper"));
        // The previous privileged copy is backed up next to it so the
        // watchdog can revert both halves together.
        assert!(PERSIST_SCRIPT.contains("mktemp \"$update_dir/.flyx-update-bak.XXXXXX\""));
        assert!(PERSIST_SCRIPT.contains("mv -f \"$update_bak_tmp\" \"$update_dest.bak\""));
        // Explicit rollback restores only the matching root daemon
        // backup and refuses mismatched pairs.
        assert!(PERSIST_SCRIPT.contains("elif [ \"$update_kind\" = \"rollback\" ]"));
        assert!(PERSIST_SCRIPT.contains("update_src_hash=$(sha256sum \"$update_dest.bak\""));
        assert!(PERSIST_SCRIPT.contains("[ \"$update_src_hash\" = \"$expected\" ]"));
        assert!(PERSIST_SCRIPT.contains("[ -f \"$update_dest.bak\" ] || { rm -f \"$tmp\"; exit 18; }"));
        assert!(PERSIST_SCRIPT.contains("stat -c %u \"$update_dest.bak\""));
    }

    #[test]
    fn fw_early_unit_content_and_ensure_script() {
        // Default data dir: verbatim embedded unit, carrying
        // the FW-07 mount ordering.
        let content = fw_early_unit_content(Path::new("/var/lib/flyx-agent")).unwrap();
        assert_eq!(content, FW_EARLY_UNIT);
        for needle in [
            "After=local-fs.target",
            "RequiresMountsFor=/var/lib/flyx-agent",
            "Conflicts=shutdown.target",
            "Before=network-pre.target shutdown.target",
            "ConditionPathExists=/var/lib/flyx-agent/firewall-early.nft",
        ] {
            assert!(content.contains(needle), "missing {needle}");
        }
        // Custom data dir substitutes everywhere, mount
        // requirement included.
        let content = fw_early_unit_content(Path::new("/data/flyx")).unwrap();
        assert!(content.contains("RequiresMountsFor=/data/flyx"), "{content}");
        assert!(content.contains("ConditionPathExists=/data/flyx/firewall-early.nft"));
        assert!(!content.contains("/var/lib/flyx-agent"), "{content}");
        // Hostile / relative data dirs refused.
        for bad in ["relative/dir", "/data/flyx agent", "/data/$(reboot)", "/data/a;b",
                    "/data/a&b", "/data/%h", "/data/a'b"] {
            assert!(fw_early_unit_content(Path::new(bad)).is_none(), "{bad}");
        }
        // R-16①: trailing/repeated slashes normalize to the
        // same unit text (no `//firewall-early.nft`, no
        // installer-vs-agent rewrite fight); `/` and `.`/`..`
        // components are refused, not resolved.
        assert_eq!(
            fw_early_unit_content(Path::new("/data/flyx/")).unwrap(),
            fw_early_unit_content(Path::new("/data/flyx")).unwrap()
        );
        assert_eq!(
            fw_early_unit_content(Path::new("/data//flyx///")).unwrap(),
            fw_early_unit_content(Path::new("/data/flyx")).unwrap()
        );
        assert!(!fw_early_unit_content(Path::new("/data/flyx/"))
            .unwrap()
            .contains("//firewall-early.nft"));
        for bad in ["/", "//", "/data/../etc", "/data/..", "/..", "/data/./flyx"] {
            assert!(fw_early_unit_content(Path::new(bad)).is_none(), "{bad}");
            assert!(normalize_fw_early_data_dir(Path::new(bad)).is_none(), "{bad}");
        }
        assert_eq!(
            normalize_fw_early_data_dir(Path::new("/data/flyx/")).as_deref(),
            Some("/data/flyx")
        );
        // Recheck P2-2: single-segment and +-style legal
        // paths accepted, same charset as the installers.
        let content = fw_early_unit_content(Path::new("/data+flyx@x")).unwrap();
        assert!(content.contains("RequiresMountsFor=/data+flyx@x"), "{content}");
        assert!(ENSURE_FW_EARLY_SCRIPT.contains("[!A-Za-z0-9/._+@,=:~-]"));
        // R-16①: the script re-validates the normalized
        // data dir (no `/`, trailing slash, `//`, `.`/`..`)
        // and actually uses $1, binding the content to this
        // data dir's fragment; a directory / non-regular
        // unit path is refused before any mv.
        assert!(ENSURE_FW_EARLY_SCRIPT.contains("/|*/|*//*|*/./*|*/.|*/../*|*/.."));
        assert!(ENSURE_FW_EARLY_SCRIPT
            .contains("*\"$data_dir/firewall-early.nft\"*"));
        assert!(ENSURE_FW_EARLY_SCRIPT.contains("[ ! -d \"$unit\" ]"));
        assert!(ENSURE_FW_EARLY_SCRIPT.contains("[ ! -e \"$unit\" ] || [ -f \"$unit\" ]"));
        // Ensure script contract: symlink refusal, mktemp
        // atomic replace, daemon-reload + enable, no $$ temps.
        assert!(ENSURE_FW_EARLY_SCRIPT.contains("[ ! -L \"$unit\" ]"));
        assert!(ENSURE_FW_EARLY_SCRIPT
            .contains("mktemp /etc/systemd/system/.flyx-fw-early.XXXXXX"));
        assert!(ENSURE_FW_EARLY_SCRIPT.contains("systemctl daemon-reload"));
        assert!(ENSURE_FW_EARLY_SCRIPT.contains("systemctl enable flyx-fw-early.service"));
        assert!(!ENSURE_FW_EARLY_SCRIPT.contains("$$"));
    }

    #[test]
    fn watchdog_script_rollback_uses_mktemp() {
        // Same rule for the rollback restore: no predictable
        // PID-based temp name a pre-planted symlink could hijack;
        // mktemp in the target's directory, atomic mv, cleanup and
        // a failing return on any step.
        assert!(!WATCHDOG_SCRIPT.contains("$$"));
        assert!(WATCHDOG_SCRIPT
            .contains("mktemp \"$(dirname \"$target\")/.flyx-agent.rollback.XXXXXX\""));
        assert!(WATCHDOG_SCRIPT.contains("mv -f \"$tmp\" \"$target\""));
        assert!(WATCHDOG_SCRIPT.contains("rm -f \"$tmp\""));
        // Systemd-mode rollback restores the root daemon copy from its
        // .bak as well.
        assert!(WATCHDOG_SCRIPT.contains("restore_update_dest \"$expected\""));
        assert!(WATCHDOG_SCRIPT.contains("stat -c %u \"$bak\""));
        assert!(WATCHDOG_SCRIPT.contains("stat -c %u \"$ubak\""));
        assert!(WATCHDOG_SCRIPT.contains("ubak_hash=$(sha256sum \"$ubak\""));
        assert!(WATCHDOG_SCRIPT.contains("[ \"$ubak_hash\" = \"$expected\" ]"));
        assert!(WATCHDOG_SCRIPT.contains("/usr/local/lib/flyx/flyx-agent-rootd"));
        assert!(WATCHDOG_SCRIPT.contains("root root 700"));
        assert!(!WATCHDOG_SCRIPT.contains("flyx-agent-helper"));
        assert!(WATCHDOG_SCRIPT.contains("[ \"$mode\" = \"systemd\" ]"));
    }

    #[test]
    fn rollback_backup_owner_and_path_rules() {
        assert!(validate_rollback_backup_owner(0, true, false, "回退备份").is_ok());
        assert!(validate_rollback_backup_owner(1000, true, false, "回退备份").is_err());
        assert!(validate_rollback_backup_owner(0, true, true, "回退备份").is_err());
        assert!(validate_rollback_backup_owner(0, false, false, "回退备份").is_err());

        let staging = Path::new("/var/lib/flyx-agent/upgrade");
        assert_eq!(
            persist_target(
                Path::new("/var/lib/flyx-agent/upgrade/flyx-agent"),
                staging
            )
            .map(|t| bak_path(&t)),
            Some(PathBuf::from("/usr/local/bin/flyx-agent.bak"))
        );
        assert_eq!(
            persist_target(Path::new("/usr/local/bin/flyx-agent"), staging)
                .map(|t| bak_path(&t)),
            Some(PathBuf::from("/usr/local/bin/flyx-agent.bak"))
        );
    }

    #[test]
    fn bak_sidecar_hash_verification() {
        let dir = temp_test_dir();
        let bak = dir.join("flyx-agent.bak");
        std::fs::write(&bak, b"old-binary-bytes").unwrap();
        // No sidecar (older agent): allowed, no recorded version.
        assert_eq!(verify_bak_sidecar(&bak).unwrap(), None);
        write_bak_sidecar(&bak).unwrap();
        assert_eq!(
            verify_bak_sidecar(&bak).unwrap().as_deref(),
            Some(crate::config::AGENT_VERSION)
        );
        // Tampered backup is refused.
        std::fs::write(&bak, b"evil-binary-bytes").unwrap();
        assert!(verify_bak_sidecar(&bak).is_err());
        // Malformed sidecar is refused, not ignored.
        std::fs::write(bak_sidecar_path(&bak), "not-a-hash\n").unwrap();
        assert!(verify_bak_sidecar(&bak).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
