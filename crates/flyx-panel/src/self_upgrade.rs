//! Panel self-upgrade (online upgrade from the settings page).
//!
//! The panel runs as the unprivileged `flyx` user under a strict
//! systemd sandbox (`ProtectSystem=strict`, empty capability set,
//! `NoNewPrivileges`), so it cannot replace its own root-owned binary
//! at `/usr/local/bin/flyx-panel`, swap `/opt/flyx-panel/frontend`, or
//! restart its unit. The upgrade therefore splits in two:
//!
//! 1. Panel side (this module, admin API): verify the target is a
//!    published, non-draft GitHub release, download the official
//!    package through [`crate::agent_cache::ensure_cached`] (https
//!    github.com/yumaoss/flrx only, `checksums.txt` SHA-256 mandatory,
//!    256 MiB cap, screened HTTP client), safely extract it under
//!    `<data>/upgrade/staging-<rand>/`, check the package structure,
//!    ELF magic and a `--version` smoke run, then atomically write
//!    `<data>/upgrade/request.json`. A root systemd *path* unit
//!    (`flyx-panel-upgrade.path`) watching that fixed file triggers
//!    the root oneshot helper. When the panel itself runs as root it
//!    spawns the helper directly instead.
//! 2. Root helper (`flyx-panel --self-upgrade-apply`, euid 0 only):
//!    claims the request by renaming it to `request.processing.json`,
//!    re-verifies the staged package hash against the request and
//!    re-extracts it itself into a root-only temp dir (the panel's
//!    extraction result is never trusted), smoke-runs the new binary
//!    as `nobody`, backs up every target it is about to replace,
//!    installs to a fixed whitelist of paths, restarts the panel and
//!    health-checks it (local `/login` 200 plus the running
//!    MainPID's exe hash). Any failure after install starts rolls
//!    every backup back and re-verifies. The outcome lands in
//!    `<data>/upgrade/result.json` for the status API.
//!
//! Trust boundary: the request file is written by the unprivileged
//! panel, so the helper treats it as untrusted input — it carries
//! only a version, a package SHA-256 and a staging *name*; every
//! install target is a compile-time constant below and no path from
//! the request is ever followed outside the upgrade directory.
//! `checksums.txt` must carry a valid Ed25519 detached signature
//! (`checksums.txt.sig`) verified against the public key pinned in
//! `flyx-common::release`; TLS is only transport protection. (Legacy
//! note: before release signing this file documented the unsigned
//! residual; that residual is now closed.) Integrity rests on TLS
//! to GitHub plus the release account not being compromised (same
//!口径 as agent/kernel downloads).

use crate::agent_cache::{self, normalize_version, RELEASE_PACKAGE};
use crate::config::PanelConfig;
use crate::state::AppState;
use axum::http::header;
use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Fixed install layout (whitelist). The helper installs to exactly
// these paths; nothing in request.json can redirect them.
// ---------------------------------------------------------------------------

pub const PANEL_BIN: &str = "/usr/local/bin/flyx-panel";
pub const AGENT_BIN: &str = "/usr/local/bin/flyx-agent";
pub const FRONTEND_DIR: &str = "/opt/flyx-panel/frontend";
pub const STATUS_THEME_DIR: &str = "/opt/flyx-panel/status-theme";
pub const INSTALL_ROOT: &str = "/opt/flyx-panel";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/flyx-panel";
pub const PANEL_ENV_FILE: &str = "/etc/flyx-panel/env";
pub const SYSTEMD_UNIT_DIR: &str = "/etc/systemd/system";
pub const UPGRADE_PATH_UNIT: &str = "/etc/systemd/system/flyx-panel-upgrade.path";
pub const PANEL_SERVICE_UNIT: &str = "/etc/systemd/system/flyx-panel.service";
/// Unit files the helper may install from the package `scripts/`
/// directory. Any other name in the package is ignored.
pub const UNIT_WHITELIST: [&str; 3] = [
    "flyx-panel.service",
    "flyx-panel-upgrade.service",
    "flyx-panel-upgrade.path",
];
/// Capabilities the root upgrade helper declares explicitly, same
/// caliber as the agent root helper: replacing root-owned
/// binaries/frontend needs chown (root:flyx) + chmod/traverse and
/// rollback may kill. Declared on both root channels — the
/// path-triggered `flyx-panel-upgrade.service` unit file and the
/// manual `systemd-run` transient unit below — so a manager
/// `DefaultCapabilityBoundingSet=` restriction cannot silently
/// strip them and abort the upgrade mid-flight. NoNewPrivileges
/// must stay off or the root execve cap grant is suppressed and
/// the bounding set never lands in permitted.
pub const ROOT_HELPER_CAPABILITY_BOUNDING_SET: &str =
    "CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL CAP_SETUID CAP_SETGID CAP_SYS_PTRACE";

const REQUEST_FILE: &str = "request.json";
const PROCESSING_FILE: &str = "request.processing.json";
const RESULT_FILE: &str = "result.json";
const STAGED_PACKAGE_FILE: &str = "package.tar.gz";

const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTRACTED_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_EXTRACTED_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Decompressed stream cap (tar headers/padding on top of file data)
/// so a gzip bomb cannot keep the decoder busy unbounded.
const MAX_DECOMPRESSED_BYTES: u64 = 1280 * 1024 * 1024;
const MAX_TAR_ENTRIES: usize = 20_000;
const MAX_REQUEST_BYTES: u64 = 64 * 1024;
/// A request older than this is stale (e.g. left behind across a
/// reboot) and must not be applied unexpectedly.
const REQUEST_MAX_AGE_SECS: i64 = 2 * 3600;
/// Exceeds `flyx-panel-upgrade.service` `TimeoutStartSec=900`: a
/// pending request/processing marker older than this cannot still be
/// actively running and must not wedge the UI or block retries.
const PROCESSING_STALE_SECS: i64 = 960;
const SMOKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(60);

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Data directory = parent of `DB_PATH` (same derivation as the
/// agent cache; in-memory DB falls back next to `agent_bin_dir`).
pub fn data_dir(cfg: &PanelConfig) -> PathBuf {
    let db_path = cfg.db_path.as_os_str();
    if !db_path.is_empty() && db_path != ":memory:" {
        return match cfg.db_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
    }
    match cfg.agent_bin_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ if !cfg.agent_bin_dir.as_os_str().is_empty() => cfg.agent_bin_dir.clone(),
        _ => PathBuf::from(DEFAULT_DATA_DIR),
    }
}

pub fn upgrade_dir(cfg: &PanelConfig) -> PathBuf {
    data_dir(cfg).join("upgrade")
}

fn watched_upgrade_dir() -> PathBuf {
    Path::new(DEFAULT_DATA_DIR).join("upgrade")
}

// ---------------------------------------------------------------------------
// Version comparison (downgrade gate)
// ---------------------------------------------------------------------------

fn parse_version_parts(raw: &str) -> Option<([u64; 3], Vec<String>)> {
    let normalized = normalize_version(raw)?;
    let (core, pre) = match normalized.split_once('-') {
        Some((c, p)) => (c, p.split('.').map(|s| s.to_string()).collect()),
        None => (normalized.as_str(), Vec::new()),
    };
    let mut parts = [0u64; 3];
    for (i, part) in core.split('.').enumerate() {
        parts[i] = part.parse().ok()?;
    }
    Some((parts, pre))
}

fn split_alpha_num(s: &str) -> Option<(&str, u64)> {
    let idx = s.find(|c: char| c.is_ascii_digit())?;
    let (prefix, rest) = s.split_at(idx);
    if prefix.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((prefix, rest.parse::<u64>().ok()?))
}

/// Compare one prerelease dot-separated token naturally so `"rc18"` > `"rc9"`
/// and `"rc10"` > `"rc9"` instead of ASCII `'1' < '9'`.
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

/// Semver-ish ordering: core first, a release outranks the same core
/// with a prerelease suffix, prerelease identifiers compare
/// numerically when both numeric or alpha+number (e.g. `rc18` > `rc9`).
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let (core_a, pre_a) = parse_version_parts(a)?;
    let (core_b, pre_b) = parse_version_parts(b)?;
    match core_a.cmp(&core_b) {
        Ordering::Equal => {}
        other => return Some(other),
    }
    match (pre_a.is_empty(), pre_b.is_empty()) {
        (true, true) => Some(Ordering::Equal),
        (true, false) => Some(Ordering::Greater),
        (false, true) => Some(Ordering::Less),
        (false, false) => {
            for i in 0..pre_a.len().max(pre_b.len()) {
                let (Some(x), Some(y)) = (pre_a.get(i), pre_b.get(i)) else {
                    return Some(pre_a.len().cmp(&pre_b.len()));
                };
                let ord = compare_prerelease_ident(x, y);
                if ord != Ordering::Equal {
                    return Some(ord);
                }
            }
            Some(Ordering::Equal)
        }
    }
}

/// True when `target` is older than `current` (same version is a
/// reinstall, not a downgrade). Unparseable versions are not a
/// downgrade here; they are rejected by `normalize_version` earlier.
pub fn is_downgrade(current: &str, target: &str) -> bool {
    compare_versions(target, current) == Some(Ordering::Less)
}

// ---------------------------------------------------------------------------
// Capability probe
// ---------------------------------------------------------------------------

/// Inputs to the capability decision, gathered from the real system
/// by [`capability_json`] and injected directly in unit tests.
#[derive(Debug, Clone)]
pub struct CapabilityInputs {
    pub is_root: bool,
    pub current_exe_matches: bool,
    pub frontend_dir_matches: bool,
    pub upgrade_dir_matches_watched: bool,
    pub upgrade_dir_writable: bool,
    pub path_unit_exists: bool,
    pub path_unit_active: bool,
    pub panel_service_exists: bool,
    pub systemctl_exists: bool,
}

/// Pure capability decision. Root panels spawn the helper directly
/// and are always capable; unprivileged panels need the exact
/// installed layout plus the root path unit that install-panel.sh
/// sets up. Every unmet item contributes its own honest reason.
pub fn evaluate_capability(inputs: &CapabilityInputs) -> (bool, Vec<String>) {
    if inputs.is_root {
        return (true, Vec::new());
    }
    let mut reasons = Vec::new();
    if !inputs.current_exe_matches {
        reasons.push(format!(
            "当前面板二进制不在 {PANEL_BIN}（非标准安装布局），无法在线升级"
        ));
    }
    if !inputs.frontend_dir_matches {
        reasons.push(format!(
            "前端目录不在 {FRONTEND_DIR}（非标准安装布局），无法在线升级"
        ));
    }
    if !inputs.upgrade_dir_matches_watched {
        reasons.push(format!(
            "数据目录不在 {DEFAULT_DATA_DIR}，自升级触发单元监听的升级目录与面板不一致，无法在线升级"
        ));
    } else if !inputs.upgrade_dir_writable {
        reasons.push(
            "升级目录不存在或不可写，请以 root 重跑一次 install-panel.sh 启用在线升级".to_string(),
        );
    }
    if !inputs.path_unit_exists {
        reasons.push(
            "未安装面板自升级触发单元（flyx-panel-upgrade.path），请以 root 重跑一次 install-panel.sh 启用在线升级"
                .to_string(),
        );
    } else if inputs.systemctl_exists && !inputs.path_unit_active {
        reasons.push(
            "面板自升级触发单元未启用或未运行，请以 root 重跑一次 install-panel.sh 启用在线升级"
                .to_string(),
        );
    }
    if !inputs.panel_service_exists {
        reasons.push(
            "未找到 flyx-panel.service，升级后无法自动重启面板，无法在线升级".to_string(),
        );
    }
    if !inputs.systemctl_exists {
        reasons.push("未找到 systemctl，无法在线升级".to_string());
    }
    (reasons.is_empty(), reasons)
}

fn systemctl_path() -> Option<PathBuf> {
    ["/usr/bin/systemctl", "/bin/systemctl"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

fn probe_upgrade_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(".capability-probe-{}", agent_cache::random_hex(6)));
    let ok = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok();
    if ok {
        let _ = std::fs::remove_file(&probe);
    }
    ok
}

/// Effective uid from `/proc/self/status` (no libc dependency in
/// this crate). Pure parser for tests.
pub fn parse_euid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // real, effective, saved, fs
            let mut fields = rest.split_whitespace();
            let _real = fields.next()?;
            return fields.next()?.parse().ok();
        }
    }
    None
}

pub fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_euid(&status)
}

fn is_root() -> bool {
    effective_uid() == Some(0)
}

/// Real capability for the version/check-updates/status payloads.
/// Keeps the legacy fields (`deployDir`, `backendContainer`) the
/// frontend already reads.
pub fn capability_json(cfg: &PanelConfig) -> Value {
    let exe = std::env::current_exe().ok();
    let deploy_dir = exe
        .as_ref()
        .and_then(|p| p.parent().map(|d| d.display().to_string()))
        .unwrap_or_default();
    let current_exe_matches = exe.as_deref().is_some_and(|p| {
        p == Path::new(PANEL_BIN)
            || std::fs::canonicalize(p)
                .ok()
                .is_some_and(|c| c == Path::new(PANEL_BIN))
    });
    let up_dir = upgrade_dir(cfg);
    let systemctl = systemctl_path();
    let path_unit_exists = Path::new(UPGRADE_PATH_UNIT).is_file();
    let path_unit_active = match (&systemctl, path_unit_exists) {
        (Some(bin), true) => run_command_timeout(
            bin,
            &["is-active", "--quiet", "flyx-panel-upgrade.path"],
            Duration::from_secs(2),
            None,
        )
        .is_ok_and(|out| out.success),
        _ => false,
    };
    let inputs = CapabilityInputs {
        is_root: is_root(),
        current_exe_matches,
        frontend_dir_matches: cfg.frontend_dir == Path::new(FRONTEND_DIR),
        upgrade_dir_matches_watched: up_dir == watched_upgrade_dir(),
        upgrade_dir_writable: probe_upgrade_dir_writable(&up_dir),
        path_unit_exists,
        path_unit_active,
        panel_service_exists: Path::new(PANEL_SERVICE_UNIT).is_file(),
        systemctl_exists: systemctl.is_some(),
    };
    let (capable, reasons) = evaluate_capability(&inputs);
    json!({
        "capable": capable,
        "reasons": reasons,
        "deployDir": deploy_dir,
        "backendContainer": "",
        "mode": if inputs.is_root { "root" } else if capable { "path-unit" } else { "unavailable" },
        "upgradeDir": up_dir.display().to_string(),
    })
}

// ---------------------------------------------------------------------------
// In-memory upgrade state (single flight) + request/result files
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UpgradeStatus {
    pub state: String,
    pub version: String,
    pub message: String,
    pub updated_at: i64,
}

impl Default for UpgradeStatus {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            version: String::new(),
            message: String::new(),
            updated_at: 0,
        }
    }
}

impl UpgradeStatus {
    fn is_active(&self) -> bool {
        matches!(
            self.state.as_str(),
            "downloading" | "verifying" | "applying" | "restarting"
        )
    }
}

fn status_slot() -> &'static Mutex<UpgradeStatus> {
    static SLOT: std::sync::OnceLock<Mutex<UpgradeStatus>> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(UpgradeStatus::default()))
}

fn set_status(state: &str, version: &str, message: impl Into<String>) {
    let mut guard = status_slot().lock().unwrap_or_else(|e| e.into_inner());
    *guard = UpgradeStatus {
        state: state.to_string(),
        version: version.to_string(),
        message: message.into(),
        updated_at: Utc::now().timestamp_millis(),
    };
}

fn memory_status() -> UpgradeStatus {
    status_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Claim the single-flight slot. Terminal states (success / failed /
/// rolled_back), idle, or a stale `applying` slot whose helper
/// exceeded `TimeoutStartSec` may start a new upgrade.
fn try_begin(version: &str) -> bool {
    let mut guard = status_slot().lock().unwrap_or_else(|e| e.into_inner());
    let now_ms = Utc::now().timestamp_millis();
    let stale_applying = guard.state == "applying"
        && now_ms.saturating_sub(guard.updated_at) > PROCESSING_STALE_SECS * 1000;
    if guard.is_active() && !stale_applying {
        return false;
    }
    *guard = UpgradeStatus {
        state: "downloading".to_string(),
        version: version.to_string(),
        message: "正在确认发布版本并下载发布包".to_string(),
        updated_at: now_ms,
    };
    true
}

/// The request the panel hands to the root helper. Deliberately
/// carries no install paths: version + package hash + staging name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeRequest {
    pub version: String,
    pub package_sha256: String,
    pub staging: String,
    pub requested_at: i64,
    pub actor: String,
}

impl UpgradeRequest {
    pub fn to_json(&self) -> Value {
        json!({
            "version": self.version,
            "packageSha256": self.package_sha256,
            "staging": self.staging,
            "requestedAt": self.requested_at,
            "actor": self.actor,
        })
    }
}

/// Staging names are a single path component minted by the panel
/// (`staging-<hex>`); anything else — separators, `..`, absolute
/// paths — is refused by the helper.
pub fn valid_staging_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("staging-") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 64
        && suffix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn parse_request_json(value: &Value) -> Result<UpgradeRequest, String> {
    let version_raw = value
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let version = normalize_version(version_raw)
        .ok_or_else(|| format!("升级请求版本号无效: {version_raw}"))?;
    let package_sha256 = value
        .get("packageSha256")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if package_sha256.len() != 64
        || !package_sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("升级请求缺少合法的发布包 SHA-256".to_string());
    }
    let staging = value
        .get("staging")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !valid_staging_name(&staging) {
        return Err(format!("升级请求 staging 名称无效: {staging}"));
    }
    let requested_at = value
        .get("requestedAt")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let actor: String = value
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(128)
        .collect();
    Ok(UpgradeRequest {
        version,
        package_sha256,
        staging,
        requested_at,
        actor,
    })
}

/// Helper outcome persisted to result.json (`status` is one of
/// success / failed / rolled_back).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeResult {
    pub status: String,
    pub version: String,
    pub message: String,
    pub finished_at: i64,
}

impl UpgradeResult {
    pub fn to_json(&self) -> Value {
        json!({
            "status": self.status,
            "version": self.version,
            "message": self.message,
            "finishedAt": self.finished_at,
        })
    }
}

pub fn parse_result_json(value: &Value) -> Option<UpgradeResult> {
    let status = value.get("status")?.as_str()?.trim().to_string();
    if !matches!(status.as_str(), "success" | "failed" | "rolled_back") {
        return None;
    }
    Some(UpgradeResult {
        status,
        version: value
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        message: value
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        finished_at: value
            .get("finishedAt")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
    })
}

fn read_json_file(path: &Path, max_bytes: u64) -> Option<Value> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    let raw = {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .ok()?;
        let mut buf = String::new();
        f.take(max_bytes + 1).read_to_string(&mut buf).ok()?;
        if buf.len() as u64 > max_bytes {
            return None;
        }
        buf
    };
    #[cfg(not(unix))]
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn file_mtime_ms(path: &Path) -> i64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn is_pending_stale(path: &Path) -> bool {
    let mtime = file_mtime_ms(path);
    mtime > 0 && Utc::now().timestamp_millis().saturating_sub(mtime) > PROCESSING_STALE_SECS * 1000
}

/// Status for the API: in-memory state merged with the helper's
/// request/result files, so progress survives the panel restart
/// that the upgrade itself causes.
pub fn status_json(cfg: &PanelConfig) -> Value {
    let dir = upgrade_dir(cfg);
    let memory = memory_status();
    let request_path = dir.join(REQUEST_FILE);
    let processing_path = dir.join(PROCESSING_FILE);
    let pending = if processing_path.exists() {
        Some(processing_path)
    } else if request_path.exists() {
        Some(request_path)
    } else {
        None
    };

    let status = if matches!(memory.state.as_str(), "downloading" | "verifying") {
        memory.clone()
    } else if let Some(pending_path) = pending {
        if is_pending_stale(&pending_path) {
            let version = read_json_file(&pending_path, MAX_REQUEST_BYTES)
                .and_then(|v| parse_request_json(&v).ok())
                .map(|r| r.version)
                .unwrap_or_else(|| memory.version.clone());
            UpgradeStatus {
                state: "failed".to_string(),
                version,
                message: "root 升级助手执行超时或异常中断（超过 15 分钟未返回结果），请查看 journalctl -u flyx-panel-upgrade.service 后重试".to_string(),
                updated_at: file_mtime_ms(&pending_path),
            }
        } else if memory.is_active() {
            memory.clone()
        } else {
            // Panel restarted mid-apply (or another panel instance
            // started it): the pending request is the truth.
            let version = read_json_file(&pending_path, MAX_REQUEST_BYTES)
                .and_then(|v| parse_request_json(&v).ok())
                .map(|r| r.version)
                .unwrap_or_else(|| memory.version.clone());
            UpgradeStatus {
                state: "applying".to_string(),
                version,
                message: "root 升级助手正在应用升级并重启面板".to_string(),
                updated_at: file_mtime_ms(&pending_path),
            }
        }
    } else if let Some(result) = read_json_file(&dir.join(RESULT_FILE), MAX_REQUEST_BYTES)
        .and_then(|v| parse_result_json(&v))
        .filter(|r| !memory.is_active() || r.finished_at >= memory.updated_at)
    {
        UpgradeStatus {
            state: result.status,
            version: result.version,
            message: result.message,
            updated_at: result.finished_at,
        }
    } else {
        memory.clone()
    };

    json!({
        "state": status.state,
        "version": status.version,
        "message": status.message,
        "updatedAt": status.updated_at,
        "currentVersion": current_version(),
        "capability": capability_json(cfg),
    })
}

// ---------------------------------------------------------------------------
// Safe package extraction (shared by panel pre-verify and helper)
// ---------------------------------------------------------------------------

/// Validate one tar entry path for a release package. Returns the
/// normalized relative path (`flrx-v{version}/...`), or `None` for
/// the bare `.` entry. Absolute paths, `..`, backslashes, empty
/// components smuggling and anything outside the single top-level
/// `flrx-v{version}` directory are refused.
pub fn validate_tar_entry_path(raw: &str, version: &str) -> Result<Option<PathBuf>, String> {
    if raw.is_empty() || raw.contains('\\') || raw.contains('\0') {
        return Err(format!("发布包内路径无效: {raw:?}"));
    }
    if raw.starts_with('/') {
        return Err(format!("发布包内不允许绝对路径: {raw}"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => continue,
            ".." => return Err(format!("发布包内路径穿越: {raw}")),
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let top = format!("flrx-v{version}");
    if parts[0] != top {
        return Err(format!(
            "发布包结构异常：条目不在 {top}/ 下: {raw}"
        ));
    }
    Ok(Some(parts.iter().collect()))
}

/// Only regular files, directories and tar metadata headers
/// (pax/longname, handled by the tar reader and never extracted)
/// may appear. Links, devices, FIFOs and sparse entries are refused
/// outright: a link entry followed by a file through it is the
/// classic extraction escape.
pub fn tar_entry_type_allowed(entry_type: tar::EntryType) -> bool {
    entry_type.is_file()
        || entry_type.is_dir()
        || entry_type == tar::EntryType::XHeader
        || entry_type == tar::EntryType::XGlobalHeader
        || entry_type == tar::EntryType::GNULongName
        || entry_type == tar::EntryType::GNULongLink
}

#[derive(Debug)]
pub struct ExtractedPackage {
    /// `<dest>/flrx-v{version}`
    pub root: PathBuf,
    pub panel_bin: PathBuf,
    pub agent_bin: Option<PathBuf>,
    pub frontend_dir: PathBuf,
    pub status_theme_dir: Option<PathBuf>,
    pub scripts_dir: PathBuf,
    /// Relative paths (from `root`) whose tar mode had an execute
    /// bit. Package modes are otherwise ignored; this only decides
    /// 0750 vs 0640 when the helper installs frontend assets.
    pub exec_paths: HashSet<PathBuf>,
}

/// Safely extract a release `.tar.gz` into a fresh `dest` directory.
/// Entry count, per-file and total sizes are capped on *declared*
/// sizes before decompressing each entry, modes/owners/xattrs from
/// the package are never applied (dirs 0700, files 0600), duplicates
/// and file/dir conflicts are refused, and every write stays under
/// `dest` by construction (validated relative paths, `create_new`,
/// no links ever created).
pub fn extract_package_safely(
    package_path: &Path,
    dest: &Path,
    version: &str,
) -> Result<ExtractedPackage, String> {
    let file = std::fs::File::open(package_path)
        .map_err(|e| format!("打开发布包失败 {}: {e}", package_path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("读取发布包信息失败: {e}"))?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_PACKAGE_BYTES {
        return Err("发布包大小异常，拒绝解包".to_string());
    }
    std::fs::create_dir_all(dest)
        .map_err(|e| format!("创建解包目录失败 {}: {e}", dest.display()))?;
    agent_cache::set_perms(dest, 0o700);

    let gz = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(gz.take(MAX_DECOMPRESSED_BYTES));
    let entries = archive
        .entries()
        .map_err(|e| format!("发布包读取失败: {e}"))?;

    let mut seen_entries = 0usize;
    let mut declared_total: u64 = 0;
    let mut files: HashSet<PathBuf> = HashSet::new();
    let mut dirs: HashSet<PathBuf> = HashSet::new();
    let mut exec_paths: HashSet<PathBuf> = HashSet::new();
    let top = PathBuf::from(format!("flrx-v{version}"));

    for entry in entries {
        let mut entry = entry.map_err(|e| format!("发布包读取失败: {e}"))?;
        seen_entries += 1;
        if seen_entries > MAX_TAR_ENTRIES {
            return Err(format!("发布包条目过多（上限 {MAX_TAR_ENTRIES}），拒绝解包"));
        }
        let entry_type = entry.header().entry_type();
        if !tar_entry_type_allowed(entry_type) {
            return Err("发布包包含链接/设备/FIFO 等特殊条目，拒绝解包".to_string());
        }
        if !entry_type.is_file() && !entry_type.is_dir() {
            // pax / longname metadata: consumed by the tar reader,
            // never materialized.
            continue;
        }
        let raw_path = entry
            .path()
            .map_err(|e| format!("发布包路径无效: {e}"))?
            .to_str()
            .ok_or_else(|| "发布包内路径不是合法 UTF-8".to_string())?
            .to_string();
        let declared = entry
            .header()
            .size()
            .map_err(|e| format!("发布包条目大小无效: {e}"))?;
        let Some(rel) = validate_tar_entry_path(&raw_path, version)? else {
            if declared != 0 {
                return Err(format!("发布包内条目路径无效: {raw_path}"));
            }
            continue;
        };
        // No ancestor may be a regular file, and a path may not be
        // both file and directory.
        let mut ancestor = rel.parent().map(|p| p.to_path_buf());
        while let Some(a) = ancestor {
            if files.contains(&a) {
                return Err(format!("发布包内路径冲突（文件下有子条目）: {raw_path}"));
            }
            ancestor = a.parent().map(|p| p.to_path_buf());
        }
        if entry_type.is_dir() {
            if declared != 0 {
                return Err(format!("发布包内目录条目声明了非零大小: {raw_path}"));
            }
            if files.contains(&rel) {
                return Err(format!("发布包内路径冲突: {raw_path}"));
            }
            let target = dest.join(&rel);
            std::fs::create_dir_all(&target)
                .map_err(|e| format!("创建解包目录失败 {}: {e}", target.display()))?;
            agent_cache::set_perms(&target, 0o700);
            dirs.insert(rel);
            continue;
        }
        // Regular file.
        if declared > MAX_EXTRACTED_FILE_BYTES {
            return Err(format!("发布包内文件过大: {raw_path}"));
        }
        declared_total = declared_total.saturating_add(declared);
        if declared_total > MAX_EXTRACTED_TOTAL_BYTES {
            return Err("发布包解压后总大小超过上限，拒绝解包".to_string());
        }
        if dirs.contains(&rel) || !files.insert(rel.clone()) {
            return Err(format!("发布包内路径重复或冲突: {raw_path}"));
        }
        if entry.header().mode().unwrap_or(0) & 0o111 != 0 {
            if let Ok(from_root) = rel.strip_prefix(&top) {
                exec_paths.insert(from_root.to_path_buf());
            }
        }
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建解包目录失败 {}: {e}", parent.display()))?;
        }
        let mut out = open_new_file(&target, 0o600)
            .map_err(|e| format!("创建解包文件失败 {}: {e}", target.display()))?;
        let copied = std::io::copy(&mut entry.by_ref().take(declared + 1), &mut out)
            .map_err(|e| format!("解包写入失败 {}: {e}", target.display()))?;
        if copied != declared {
            return Err(format!(
                "发布包条目大小不一致: {raw_path}（声明 {declared}，实际 {copied}）"
            ));
        }
        out.sync_all()
            .map_err(|e| format!("解包文件落盘失败 {}: {e}", target.display()))?;
    }

    let root = dest.join(&top);
    let panel_bin = root.join("target/release/flyx-panel");
    let frontend_dir = root.join("vite-frontend/dist");
    if !panel_bin.is_file() {
        return Err(format!(
            "发布包结构异常：缺少 flrx-v{version}/target/release/flyx-panel"
        ));
    }
    let index = frontend_dir.join("index.html");
    if !index.is_file() || std::fs::metadata(&index).map(|m| m.len()).unwrap_or(0) == 0 {
        return Err(format!(
            "发布包结构异常：缺少 flrx-v{version}/vite-frontend/dist/index.html"
        ));
    }
    let agent_candidate = root.join("target/release/flyx-agent");
    let theme_candidate = root.join("vite-frontend/dist-status-theme");
    Ok(ExtractedPackage {
        panel_bin,
        agent_bin: agent_candidate.is_file().then_some(agent_candidate),
        frontend_dir,
        status_theme_dir: theme_candidate
            .join("index.html")
            .is_file()
            .then_some(theme_candidate),
        scripts_dir: root.join("scripts"),
        root,
        exec_paths,
    })
}

fn open_new_file(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    opts.open(path)
}

/// ELF magic check: the panel/agent binaries must be real ELF
/// executables, not scripts or truncated downloads.
pub fn check_elf_magic(path: &Path) -> Result<(), String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| format!("{} 过小，不是合法 ELF 二进制", path.display()))?;
    if magic != [0x7f, b'E', b'L', b'F'] {
        return Err(format!("{} 不是 ELF 二进制，拒绝升级", path.display()));
    }
    Ok(())
}

pub fn sha256_file_sync(path: &Path) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

// ---------------------------------------------------------------------------
// Subprocess runner with timeout (smoke test, systemctl, chown)
// ---------------------------------------------------------------------------

pub struct CommandOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

impl CommandOutput {
    fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_string()
    }
    fn describe_failure(&self, what: &str) -> String {
        if self.timed_out {
            return format!("{what}超时");
        }
        let stderr = String::from_utf8_lossy(&self.stderr).trim().to_string();
        let stdout = self.stdout_text();
        let detail = if !stderr.is_empty() {
            stderr
        } else {
            stdout
        };
        if detail.is_empty() {
            format!("{what}失败")
        } else {
            format!("{what}失败: {}", detail.chars().take(512).collect::<String>())
        }
    }
}

/// Run a fixed-argv command with a cleared environment (plus a
/// minimal PATH), capped captured output and a hard timeout.
/// `uid_gid` drops privileges in the child (smoke test as nobody).
pub fn run_command_timeout(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    uid_gid: Option<(u32, u32)>,
) -> Result<CommandOutput, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some((uid, gid)) = uid_gid {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.uid(uid).gid(gid);
        }
        #[cfg(not(unix))]
        let _ = (uid, gid);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 {} 失败: {e}", program.display()))?;
    // Drain both pipes concurrently (capped) so a chatty child
    // cannot deadlock on a full pipe before the timeout.
    let mut readers = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        readers.push(std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.by_ref().take(1024 * 1024).read_to_end(&mut buf);
            buf
        }));
    }
    if let Some(mut err) = child.stderr.take() {
        readers.push(std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.by_ref().take(1024 * 1024).read_to_end(&mut buf);
            buf
        }));
    }
    let deadline = Instant::now() + timeout;
    let (success, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.success(), false),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break (false, true);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("等待 {} 失败: {e}", program.display())),
        }
    };
    let mut outputs = readers
        .into_iter()
        .map(|h| h.join().unwrap_or_default())
        .collect::<Vec<_>>();
    let stderr = if outputs.len() > 1 { outputs.remove(1) } else { Vec::new() };
    let stdout = if outputs.is_empty() { Vec::new() } else { outputs.remove(0) };
    Ok(CommandOutput {
        success,
        stdout,
        stderr,
        timed_out,
    })
}

/// Parse `user:passwd:uid:gid:...` lines from /etc/passwd content.
pub fn parse_passwd_uid_gid(content: &str, user: &str) -> Option<(u32, u32)> {
    for line in content.lines() {
        let mut fields = line.split(':');
        if fields.next() != Some(user) {
            continue;
        }
        let _passwd = fields.next()?;
        let uid: u32 = fields.next()?.parse().ok()?;
        let gid: u32 = fields.next()?.parse().ok()?;
        return Some((uid, gid));
    }
    None
}

fn nobody_uid_gid() -> (u32, u32) {
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|c| parse_passwd_uid_gid(&c, "nobody"))
        .unwrap_or((65534, 65534))
}

/// Smoke-run `bin --version` with an empty environment and require
/// the exact `flyx-panel {expected}` line. As root the binary runs
/// dropped to `nobody` (via setpriv with cleared supplementary
/// groups when available) so a hostile/broken package never
/// executes with privileges before install.
pub fn smoke_test_version(bin: &Path, expected_version: &str, drop_to_nobody: bool) -> Result<(), String> {
    let output = if drop_to_nobody {
        let setpriv = ["/usr/bin/setpriv", "/bin/setpriv"]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file());
        match setpriv {
            Some(setpriv) => {
                let (uid, gid) = nobody_uid_gid();
                let reuid = format!("--reuid={uid}");
                let regid = format!("--regid={gid}");
                let bin_str = bin.to_string_lossy().to_string();
                run_command_timeout(
                    &setpriv,
                    &[
                        &reuid,
                        &regid,
                        "--clear-groups",
                        "--no-new-privs",
                        "--",
                        &bin_str,
                        "--version",
                    ],
                    SMOKE_TIMEOUT,
                    None,
                )?
            }
            None => run_command_timeout(bin, &["--version"], SMOKE_TIMEOUT, Some(nobody_uid_gid()))?,
        }
    } else {
        run_command_timeout(bin, &["--version"], SMOKE_TIMEOUT, None)?
    };
    if !output.success {
        if output.timed_out {
            return Err(
                "新版面板二进制冒烟运行（--version）超时：目标版本可能不支持 --version（无法在线降级到引入在线升级之前的版本），拒绝升级"
                    .to_string(),
            );
        }
        return Err(output.describe_failure("新版面板二进制冒烟运行（--version）"));
    }
    let reported = output.stdout_text();
    let expected = format!("flyx-panel {expected_version}");
    if reported != expected {
        return Err(format!(
            "新版面板二进制版本不符：期望 {expected}，实际输出 {reported:?}，拒绝升级"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Atomic file writes
// ---------------------------------------------------------------------------

fn sync_dir(dir: &Path) {
    if let Ok(file) = std::fs::File::open(dir) {
        let _ = file.sync_all();
    }
}

/// Write `bytes` to `path` atomically (temp file in the same
/// directory + fsync + rename + directory fsync) with `mode`.
pub fn write_file_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("路径无效: {}", path.display()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{name}.tmp-{}", agent_cache::random_hex(8)));
    let result = (|| -> Result<(), String> {
        let mut file = open_new_file(&tmp, mode)
            .map_err(|e| format!("创建临时文件失败 {}: {e}", tmp.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("写入临时文件失败 {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("临时文件落盘失败 {}: {e}", tmp.display()))?;
        drop(file);
        agent_cache::set_perms(&tmp, mode);
        std::fs::rename(&tmp, path)
            .map_err(|e| format!("原子替换 {} 失败: {e}", path.display()))?;
        sync_dir(parent);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Stream-copy `src` to `dst` atomically with `mode`, optionally
/// chowning to `owner` (`user:group`) before the rename so the
/// target never appears with wrong ownership.
fn install_file_atomic(
    src: &Path,
    dst: &Path,
    mode: u32,
    owner: Option<&str>,
) -> Result<(), String> {
    let parent = dst
        .parent()
        .ok_or_else(|| format!("路径无效: {}", dst.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("创建目录失败 {}: {e}", parent.display()))?;
    let name = dst
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{name}.new-{}", agent_cache::random_hex(8)));
    let result = (|| -> Result<(), String> {
        let mut input = std::fs::File::open(src)
            .map_err(|e| format!("打开 {} 失败: {e}", src.display()))?;
        let mut out = open_new_file(&tmp, mode)
            .map_err(|e| format!("创建临时文件失败 {}: {e}", tmp.display()))?;
        std::io::copy(&mut input, &mut out)
            .map_err(|e| format!("复制 {} 失败: {e}", src.display()))?;
        out.sync_all()
            .map_err(|e| format!("临时文件落盘失败 {}: {e}", tmp.display()))?;
        drop(out);
        agent_cache::set_perms(&tmp, mode);
        if let Some(owner) = owner {
            chown_path(&tmp, owner, false)?;
        }
        std::fs::rename(&tmp, dst)
            .map_err(|e| format!("原子安装 {} 失败: {e}", dst.display()))?;
        sync_dir(parent);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn chown_path(path: &Path, owner: &str, recursive: bool) -> Result<(), String> {
    let chown = ["/usr/bin/chown", "/bin/chown"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .ok_or_else(|| "未找到 chown，无法设置文件属主".to_string())?;
    let path_str = path.to_string_lossy().to_string();
    let mut args: Vec<&str> = Vec::new();
    if recursive {
        args.push("-R");
    }
    args.push(owner);
    args.push(&path_str);
    let out = run_command_timeout(&chown, &args, Duration::from_secs(60), None)?;
    if out.success {
        Ok(())
    } else {
        Err(out.describe_failure(&format!("chown {owner} {}", path.display())))
    }
}

// ---------------------------------------------------------------------------
// Panel side: start an upgrade (admin API backend)
// ---------------------------------------------------------------------------

/// Confirm `version` is a published, non-draft GitHub release with
/// the expected assets. 404 / draft / missing assets all refuse:
/// the panel never upgrades to something that was not released.
async fn verify_published_release(state: &AppState, version: &str) -> Result<(), String> {
    let url = format!("https://api.github.com/repos/yumaoss/flrx/releases/tags/v{version}");
    let resp = state
        .http
        .get(&url)
        .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .header(header::ACCEPT, "application/vnd.github+json")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("确认 v{version} 发布状态失败：无法连接 GitHub（{e}）"))?;
    if resp.status().as_u16() == 404 {
        return Err(format!(
            "v{version} 不是已发布的 GitHub Release，拒绝升级"
        ));
    }
    if !resp.status().is_success() {
        return Err(format!(
            "确认 v{version} 发布状态失败：GitHub 返回 HTTP {}（可能触发 API 限流，请稍后再试）",
            resp.status()
        ));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 GitHub Release 信息失败（{e}）"))?;
    if body.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(format!("v{version} 仍是草稿 Release，拒绝升级"));
    }
    let tag = body.get("tag_name").and_then(|v| v.as_str()).unwrap_or("");
    if normalize_version(tag).as_deref() != Some(version) {
        return Err(format!(
            "GitHub Release 标签与目标版本不一致（标签 {tag}，目标 v{version}），拒绝升级"
        ));
    }
    if let Some(assets) = body.get("assets").and_then(|v| v.as_array()) {
        let names: Vec<&str> = assets
            .iter()
            .filter_map(|a| a.get("name").and_then(|n| n.as_str()))
            .collect();
        for required in [RELEASE_PACKAGE, agent_cache::CHECKSUMS_FILE] {
            if !names.contains(&required) {
                return Err(format!(
                    "v{version} Release 缺少 {required}，拒绝升级"
                ));
            }
        }
    }
    Ok(())
}

/// Validate and launch an upgrade. Synchronous prechecks (version,
/// downgrade gate, capability, single flight) return `Err` for the
/// API to surface; the download/verify/trigger work runs async and
/// reports through [`status_json`].
pub fn start_upgrade(
    state: AppState,
    version_raw: &str,
    confirm_downgrade: bool,
    actor_name: &str,
) -> Result<Value, String> {
    let version = normalize_version(version_raw)
        .ok_or_else(|| format!("版本号格式无效: {version_raw}"))?;
    if is_downgrade(current_version(), &version) && !confirm_downgrade {
        return Err(format!(
            "目标版本 v{version} 低于当前版本 v{}，降级需确认（confirmDowngrade=true）后重试",
            current_version()
        ));
    }
    let capability = capability_json(&state.cfg);
    if capability.get("capable").and_then(|v| v.as_bool()) != Some(true) {
        let reasons = capability
            .get("reasons")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join("；")
            })
            .unwrap_or_default();
        return Err(if reasons.is_empty() {
            "当前部署不支持面板内在线升级".to_string()
        } else {
            reasons
        });
    }
    let dir = upgrade_dir(&state.cfg);
    let req_active = dir.join(REQUEST_FILE).exists() && !is_pending_stale(&dir.join(REQUEST_FILE));
    let proc_active =
        dir.join(PROCESSING_FILE).exists() && !is_pending_stale(&dir.join(PROCESSING_FILE));
    if req_active || proc_active {
        return Err("已有升级正在进行中，请等待其完成后再试".to_string());
    }
    if !try_begin(&version) {
        return Err("已有升级正在进行中，请等待其完成后再试".to_string());
    }
    let actor = actor_name.to_string();
    let version_for_task = version.clone();
    tokio::spawn(async move {
        run_upgrade_task(state, version_for_task, actor).await;
    });
    Ok(json!({
        "started": true,
        "state": "downloading",
        "version": version,
        "message": "升级已开始，正在确认发布版本并下载发布包",
        "updatedAt": Utc::now().timestamp_millis(),
        "currentVersion": current_version(),
        "capability": capability,
    }))
}

async fn run_upgrade_task(state: AppState, version: String, actor: String) {
    let result = run_upgrade_task_inner(&state, &version, &actor).await;
    if let Err(message) = result {
        tracing::warn!(version = %version, error = %message, "panel self-upgrade failed before apply");
        set_status("failed", &version, message);
    }
}

async fn run_upgrade_task_inner(
    state: &AppState,
    version: &str,
    actor: &str,
) -> Result<(), String> {
    // 1. Published-release gate, then the verified download (https
    //    github.com/yumaoss/flrx, checksums.txt SHA-256 mandatory,
    //    256 MiB cap, screened client — all inside ensure_cached).
    verify_published_release(state, version).await?;
    let cached = agent_cache::ensure_cached(state, version).await?;
    let cached_package = agent_cache::cache_dir(&state.cfg)
        .join(format!("v{version}"))
        .join(RELEASE_PACKAGE);

    // 2. Stage + pre-verify on a blocking thread: copy the package
    //    into upgrade/staging-<rand>/, re-hash the copy, safely
    //    extract, check structure/ELF and smoke-run --version, then
    //    atomically write request.json for the root helper.
    set_status("verifying", version, "发布包已下载，正在校验完整性与结构");
    let cfg = state.cfg.clone();
    let version_owned = version.to_string();
    let actor_owned = actor.to_string();
    let expected_sha = cached.sha256.clone();
    let staging_dir = tokio::task::spawn_blocking(move || {
        stage_and_request(&cfg, &version_owned, &actor_owned, &cached_package, &expected_sha)
    })
    .await
    .map_err(|e| format!("升级校验任务异常终止: {e}"))??;

    // 3. Trigger. Root panels spawn the helper directly; otherwise
    //    the systemd path unit fires on request.json appearing.
    set_status(
        "applying",
        version,
        "校验通过，root 升级助手正在应用升级，面板即将重启",
    );
    if is_root() {
        let dir = upgrade_dir(&state.cfg);
        let spawn_error = spawn_root_helper(state).err();
        // Confirm the helper actually claimed the request; a helper
        // that never starts must not leave the status stuck at
        // "applying" with a pending request nobody will consume.
        // (The path unit claiming it instead is equally fine.)
        let mut claimed = false;
        for _ in 0..40 {
            if !dir.join(REQUEST_FILE).exists() {
                claimed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        if !claimed && dir.join(REQUEST_FILE).exists() {
            let _ = std::fs::remove_file(dir.join(REQUEST_FILE));
            let _ = std::fs::remove_dir_all(&staging_dir);
            return Err(match spawn_error {
                Some(e) => format!("启动 root 升级助手失败: {e}"),
                None => "root 升级助手未在 10 秒内认领升级请求，已撤回，请重试".to_string(),
            });
        }
    }
    Ok(())
}

/// Blocking stage/verify/request step. On any error the staging
/// directory is removed and no request is left behind.
fn stage_and_request(
    cfg: &PanelConfig,
    version: &str,
    actor: &str,
    cached_package: &Path,
    expected_sha: &str,
) -> Result<PathBuf, String> {
    let dir = upgrade_dir(cfg);
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("创建升级目录失败 {}: {e}", dir.display()))?;
    agent_cache::set_perms(&dir, 0o750);
    let req_active = dir.join(REQUEST_FILE).exists() && !is_pending_stale(&dir.join(REQUEST_FILE));
    let proc_active =
        dir.join(PROCESSING_FILE).exists() && !is_pending_stale(&dir.join(PROCESSING_FILE));
    if req_active || proc_active {
        return Err("已有升级正在进行中，请等待其完成后再试".to_string());
    }
    let staging_name = format!("staging-{}", agent_cache::random_hex(8));
    let staging_dir = dir.join(&staging_name);
    let result = (|| -> Result<(), String> {
        std::fs::create_dir(&staging_dir)
            .map_err(|e| format!("创建 staging 目录失败 {}: {e}", staging_dir.display()))?;
        agent_cache::set_perms(&staging_dir, 0o700);

        // Copy (never move: the agent cache keeps serving nodes)
        // and re-hash the copy that the helper will verify again.
        let staged_package = staging_dir.join(STAGED_PACKAGE_FILE);
        {
            let mut input = std::fs::File::open(cached_package).map_err(|e| {
                format!("打开缓存发布包失败 {}: {e}", cached_package.display())
            })?;
            let mut out = open_new_file(&staged_package, 0o600)
                .map_err(|e| format!("创建 staging 发布包失败: {e}"))?;
            let copied = std::io::copy(
                &mut std::io::Read::by_ref(&mut input).take(MAX_PACKAGE_BYTES + 1),
                &mut out,
            )
            .map_err(|e| format!("复制发布包到 staging 失败: {e}"))?;
            if copied == 0 || copied > MAX_PACKAGE_BYTES {
                return Err("发布包大小异常，拒绝升级".to_string());
            }
            out.sync_all()
                .map_err(|e| format!("staging 发布包落盘失败: {e}"))?;
        }
        let actual_sha = sha256_file_sync(&staged_package)?;
        if actual_sha != expected_sha {
            return Err(format!(
                "发布包 SHA-256 校验失败（期望 {expected_sha}，实际 {actual_sha}），拒绝升级"
            ));
        }

        let extracted = extract_package_safely(
            &staged_package,
            &staging_dir.join("extracted"),
            version,
        )?;
        check_elf_magic(&extracted.panel_bin)?;
        if let Some(agent_bin) = &extracted.agent_bin {
            check_elf_magic(agent_bin)?;
        }
        // Smoke-run as the panel user with an empty environment.
        // The extracted files are 0600 by design; make just the
        // panel binary executable for the smoke run.
        agent_cache::set_perms(&extracted.panel_bin, 0o700);
        smoke_test_version(&extracted.panel_bin, version, false)?;

        let request = UpgradeRequest {
            version: version.to_string(),
            package_sha256: actual_sha,
            staging: staging_name.clone(),
            requested_at: Utc::now().timestamp(),
            actor: actor.chars().take(128).collect(),
        };
        let body = serde_json::to_vec(&request.to_json())
            .map_err(|e| format!("序列化升级请求失败: {e}"))?;
        write_file_atomic(&dir.join(REQUEST_FILE), &body, 0o600)
    })();
    match result {
        Ok(()) => Ok(staging_dir),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging_dir);
            Err(e)
        }
    }
}

/// Root panels run the helper detached from themselves. When
/// systemd is available the helper goes into its own transient unit
/// via systemd-run: a plain child would sit in the panel service's
/// cgroup and be killed by the very `systemctl restart flyx-panel`
/// the helper issues. result.json carries the outcome either way.
fn spawn_root_helper(state: &AppState) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("无法定位当前面板二进制: {e}"))?;
    let systemd_run = ["/usr/bin/systemd-run", "/bin/systemd-run"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file());
    let mut cmd = match systemd_run {
        Some(systemd_run) => {
            let mut cmd = Command::new(systemd_run);
            cmd.arg("--collect")
                .arg("--no-block")
                .arg(format!(
                    "--property=CapabilityBoundingSet={ROOT_HELPER_CAPABILITY_BOUNDING_SET}"
                ))
                .arg("--property=NoNewPrivileges=no")
                .arg(format!(
                    "--unit=flyx-panel-upgrade-manual-{}",
                    agent_cache::random_hex(6)
                ))
                .arg(format!(
                    "--setenv=DB_PATH={}",
                    state.cfg.db_path.display()
                ))
                .arg(format!("--setenv=SERVER_ADDR={}", state.cfg.addr))
                .arg(&exe)
                .arg("--self-upgrade-apply");
            cmd
        }
        None => {
            let mut cmd = Command::new(&exe);
            cmd.arg("--self-upgrade-apply")
                .env("DB_PATH", state.cfg.db_path.as_os_str())
                .env("SERVER_ADDR", &state.cfg.addr);
            cmd
        }
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 root 升级助手失败: {e}"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// Root helper: `flyx-panel --self-upgrade-apply`
// ---------------------------------------------------------------------------

/// Parse a systemd-style env file (`KEY=value`, `#` comments,
/// optional quotes). Only DB_PATH / SERVER_ADDR are consumed.
pub fn parse_env_file(content: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            continue;
        }
        let mut value = value.trim();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = &value[1..value.len() - 1];
        }
        out.insert(key.to_string(), value.to_string());
    }
    out
}

/// Extract the port from a `SERVER_ADDR` value (`127.0.0.1:6365`,
/// `0.0.0.0:6365`, `[::1]:6365`, `:6365`).
pub fn parse_server_port(addr: &str) -> Option<u16> {
    let addr = addr.trim();
    if addr.is_empty() {
        return None;
    }
    let port_str = if let Some(rest) = addr.strip_prefix('[') {
        let (_, after) = rest.split_once(']')?;
        after.strip_prefix(':')?
    } else {
        addr.rsplit_once(':')?.1
    };
    match port_str.trim().parse::<u32>() {
        Ok(port) if (1..=65535).contains(&port) => Some(port as u16),
        _ => None,
    }
}

/// Health-check URL for a listen address: always loopback, whatever
/// interface the panel binds.
pub fn health_check_url(addr: &str) -> Option<String> {
    parse_server_port(addr).map(|port| format!("http://127.0.0.1:{port}/login"))
}

/// Parse the status code out of an HTTP response head.
pub fn parse_http_status(head: &str) -> Option<u16> {
    let first_line = head.lines().next()?;
    let mut fields = first_line.split_whitespace();
    let version = fields.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    fields.next()?.parse().ok()
}

fn group_exists(group: &str) -> bool {
    std::fs::read_to_string("/etc/group")
        .map(|content| {
            content
                .lines()
                .any(|line| line.split(':').next() == Some(group))
        })
        .unwrap_or(false)
}

struct HelperContext {
    data_dir: PathBuf,
    upgrade_dir: PathBuf,
    server_addr: Option<String>,
}

fn helper_context() -> Result<HelperContext, String> {
    let env_file = std::fs::read_to_string(PANEL_ENV_FILE)
        .map(|c| parse_env_file(&c))
        .unwrap_or_default();
    let pick = |key: &str| -> Option<String> {
        std::env::var(key)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| env_file.get(key).cloned().filter(|v| !v.trim().is_empty()))
    };
    let db_path = pick("DB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(DEFAULT_DATA_DIR).join("flyx.db"));
    let data_dir_raw = db_path
        .parent()
        .map(|p| p.to_path_buf())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    // Canonicalize so every later containment check compares real
    // paths; the data dir must exist for a request to be pending.
    let data_dir = std::fs::canonicalize(&data_dir_raw).map_err(|e| {
        format!("数据目录不存在或无法解析 {}: {e}", data_dir_raw.display())
    })?;
    if data_dir == Path::new("/") {
        return Err("数据目录解析为根目录，拒绝执行自升级".to_string());
    }
    let upgrade_dir_raw = data_dir.join("upgrade");
    let meta = std::fs::symlink_metadata(&upgrade_dir_raw).map_err(|e| {
        format!("升级目录不存在 {}: {e}", upgrade_dir_raw.display())
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "升级目录不是真实目录 {}，拒绝执行自升级",
            upgrade_dir_raw.display()
        ));
    }
    let upgrade_dir = std::fs::canonicalize(&upgrade_dir_raw)
        .map_err(|e| format!("升级目录无法解析 {}: {e}", upgrade_dir_raw.display()))?;
    Ok(HelperContext {
        data_dir,
        upgrade_dir,
        server_addr: pick("SERVER_ADDR"),
    })
}

/// Entry point for `--self-upgrade-apply`. Exit code 0 only on a
/// successful upgrade (or when there was nothing to do — the path
/// unit and a root panel can race to claim one request).
pub fn run_self_upgrade_apply() -> i32 {
    if effective_uid() != Some(0) {
        eprintln!("flyx-panel --self-upgrade-apply 仅允许 root 运行，已拒绝");
        return 1;
    }
    match apply_inner() {
        Ok(None) => {
            eprintln!("flyx-panel self-upgrade: 无待处理升级请求");
            0
        }
        Ok(Some(result)) => {
            eprintln!(
                "flyx-panel self-upgrade: {} v{} {}",
                result.status, result.version, result.message
            );
            if result.status == "success" {
                0
            } else {
                1
            }
        }
        Err(message) => {
            eprintln!("flyx-panel self-upgrade: {message}");
            1
        }
    }
}

fn apply_inner() -> Result<Option<UpgradeResult>, String> {
    let ctx = helper_context()?;
    let request_path = ctx.upgrade_dir.join(REQUEST_FILE);
    let processing_path = ctx.upgrade_dir.join(PROCESSING_FILE);
    if !request_path.exists() {
        return Ok(None);
    }
    // A leftover processing file means a previous helper died
    // mid-apply; park it aside so this request can proceed (the
    // panel's single-flight gate normally prevents a fresh request
    // while one is processing).
    let mut stale_path: Option<PathBuf> = None;
    if processing_path.exists() {
        let stale = ctx
            .upgrade_dir
            .join(format!("request.processing.stale-{}.json", agent_cache::random_hex(6)));
        if std::fs::rename(&processing_path, &stale).is_ok() {
            stale_path = Some(stale);
        }
    }
    // Claim atomically: renaming the request away is what stops the
    // path unit (or a racing root-spawned helper) re-triggering.
    match std::fs::rename(&request_path, &processing_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("认领升级请求失败: {e}")),
    }
    sync_dir(&ctx.upgrade_dir);

    let request = read_json_file(&processing_path, MAX_REQUEST_BYTES)
        .ok_or_else(|| "升级请求文件无法读取或过大".to_string())
        .and_then(|v| parse_request_json(&v));
    let (result, staging_name) = match request {
        Ok(request) => {
            let staging = request.staging.clone();
            let req_ver = request.version.clone();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                apply_request(&ctx, &request)
            }))
            .unwrap_or_else(|payload| {
                let detail = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".to_string());
                failed_result(&req_ver, format!("root 升级助手内部异常中止: {detail}"))
            });
            (outcome, Some(staging))
        }
        Err(message) => (
            UpgradeResult {
                status: "failed".to_string(),
                version: String::new(),
                message,
                finished_at: Utc::now().timestamp_millis(),
            },
            None,
        ),
    };

    // Persist the outcome where the (possibly restarted) panel can
    // read it, then clean the staging/processing artifacts.
    let body = serde_json::to_vec(&result.to_json())
        .map_err(|e| format!("序列化升级结果失败: {e}"))?;
    write_file_atomic(&ctx.upgrade_dir.join(RESULT_FILE), &body, 0o644)?;
    if let Some(staging) = staging_name {
        remove_staging(&ctx.upgrade_dir, &staging);
    }
    let _ = std::fs::remove_file(&processing_path);
    if let Some(stale) = stale_path {
        let _ = std::fs::remove_file(stale);
    }
    sync_dir(&ctx.upgrade_dir);
    Ok(Some(result))
}

fn remove_staging(upgrade_dir: &Path, staging: &str) {
    if !valid_staging_name(staging) {
        return;
    }
    let path = upgrade_dir.join(staging);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            let _ = std::fs::remove_file(&path);
        }
        Ok(_) => {
            // Only ever delete a direct child of the upgrade dir.
            if std::fs::canonicalize(&path)
                .ok()
                .is_some_and(|c| c.parent() == Some(upgrade_dir))
            {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
        Err(_) => {}
    }
}

fn failed_result(version: &str, message: String) -> UpgradeResult {
    UpgradeResult {
        status: "failed".to_string(),
        version: version.to_string(),
        message,
        finished_at: Utc::now().timestamp_millis(),
    }
}

/// Everything after the request is claimed. Never returns Err: the
/// outcome (success / failed / rolled_back) is the return value.
fn apply_request(ctx: &HelperContext, request: &UpgradeRequest) -> UpgradeResult {
    let version = request.version.clone();
    match apply_request_inner(ctx, request) {
        Ok(message) => UpgradeResult {
            status: "success".to_string(),
            version,
            message,
            finished_at: Utc::now().timestamp_millis(),
        },
        Err(ApplyFailure::Failed(message)) => failed_result(&version, message),
        Err(ApplyFailure::RolledBack(message)) => UpgradeResult {
            status: "rolled_back".to_string(),
            version,
            message,
            finished_at: Utc::now().timestamp_millis(),
        },
    }
}

enum ApplyFailure {
    /// Nothing was installed (or rollback itself failed).
    Failed(String),
    /// Install started, failed, and every backup was restored and
    /// re-verified.
    RolledBack(String),
}

fn trusted_root_marker_file_metadata(uid: u32, mode: u32, is_file: bool) -> bool {
    is_file && uid == 0 && mode & 0o022 == 0
}

fn trusted_root_marker_dir_metadata(uid: u32, mode: u32, is_dir: bool) -> bool {
    is_dir && uid == 0 && mode & 0o022 == 0
}

/// Whether `path` is a root-owned, non-group/other-writable regular
/// file directly inside a root-owned directory that is likewise not
/// group/other-writable (no symlink at either component).
fn trusted_root_marker(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(dir_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if !trusted_root_marker_dir_metadata(
        dir_meta.uid(),
        dir_meta.mode(),
        dir_meta.file_type().is_dir(),
    ) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    trusted_root_marker_file_metadata(meta.uid(), meta.mode(), meta.file_type().is_file())
}

/// Intentional version rollback requires a root-owned non-symlink
/// marker file at `/etc/flyx-panel/allow-downgrade` that group/others
/// cannot write and that sits in a trusted root-owned directory.
fn allow_downgrade_marker_present() -> bool {
    trusted_root_marker(Path::new("/etc/flyx-panel/allow-downgrade"))
}

fn apply_request_inner(
    ctx: &HelperContext,
    request: &UpgradeRequest,
) -> Result<String, ApplyFailure> {
    let fail = |m: String| ApplyFailure::Failed(m);

    // Freshness: a request left across a reboot must not apply
    // hours later without the admin asking again.
    let now = Utc::now().timestamp();
    if request.requested_at <= 0
        || now - request.requested_at > REQUEST_MAX_AGE_SECS
        || request.requested_at - now > 300
    {
        return Err(fail(
            "升级请求已过期（超过 2 小时或时钟异常），已拒绝，请在面板重新发起升级".to_string(),
        ));
    }
    // Root-enforced anti-downgrade gate: a compromised `flyx` user
    // must not be able to roll `/usr/local/bin/flyx-panel` back to an
    // older release with patched vulnerabilities unless root created
    // an explicit non-symlink marker `/etc/flyx-panel/allow-downgrade`.
    if is_downgrade(current_version(), &request.version) && !allow_downgrade_marker_present() {
        return Err(fail(format!(
            "拒绝降级（当前 v{} -> 请求 v{}）：root 升级助手禁止未经授权的版本回退",
            current_version(),
            request.version
        )));
    }
    let port = match &ctx.server_addr {
        Some(addr) => parse_server_port(addr).ok_or_else(|| {
            fail(format!("无法从 SERVER_ADDR 解析面板端口: {addr}，拒绝升级"))
        })?,
        None => 6365,
    };
    let systemctl = systemctl_path()
        .ok_or_else(|| fail("未找到 systemctl，无法重启面板，拒绝升级".to_string()))?;
    if !group_exists("flyx") {
        return Err(fail(
            "系统不存在 flyx 组，安装布局异常，拒绝升级".to_string(),
        ));
    }

    // Staging must be a real direct child of the upgrade directory.
    let staging_dir = ctx.upgrade_dir.join(&request.staging);
    let staging_meta = std::fs::symlink_metadata(&staging_dir)
        .map_err(|e| fail(format!("staging 目录不存在 {}: {e}", staging_dir.display())))?;
    if staging_meta.file_type().is_symlink() || !staging_meta.is_dir() {
        return Err(fail("staging 不是真实目录，拒绝升级".to_string()));
    }
    let staging_canon = std::fs::canonicalize(&staging_dir)
        .map_err(|e| fail(format!("staging 目录无法解析: {e}")))?;
    if staging_canon.parent() != Some(ctx.upgrade_dir.as_path()) {
        return Err(fail("staging 不在升级目录内，拒绝升级".to_string()));
    }
    let package_path = staging_canon.join(STAGED_PACKAGE_FILE);
    let package_meta = std::fs::symlink_metadata(&package_path)
        .map_err(|e| fail(format!("staging 发布包不存在: {e}")))?;
    if package_meta.file_type().is_symlink()
        || !package_meta.is_file()
        || package_meta.len() == 0
        || package_meta.len() > MAX_PACKAGE_BYTES
    {
        return Err(fail("staging 发布包异常，拒绝升级".to_string()));
    }
    // Copy the staged tarball via O_NOFOLLOW into a root-only 0700
    // temp dir BEFORE hashing, verifying, and extracting so an
    // unprivileged `flyx` process cannot swap the file (TOCTOU) or
    // trick root into following a symlink.
    let tmp_root = PathBuf::from(format!(
        "/tmp/flyx-panel-upgrade-{}",
        agent_cache::random_hex(8)
    ));
    std::fs::create_dir(&tmp_root)
        .map_err(|e| fail(format!("创建 root 临时目录失败: {e}")))?;
    agent_cache::set_perms(&tmp_root, 0o700);
    let root_package = tmp_root.join(STAGED_PACKAGE_FILE);
    let copy_res = copy_regular_nofollow_capped(
        &package_path,
        &root_package,
        MAX_PACKAGE_BYTES,
        "staging 发布包",
        None,
    );
    if let Err(e) = copy_res {
        let _ = std::fs::remove_dir_all(&tmp_root);
        return Err(fail(e));
    }
    let package_sha = match sha256_file_sync(&root_package) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_root);
            return Err(fail(e));
        }
    };
    if package_sha != request.package_sha256 {
        let _ = std::fs::remove_dir_all(&tmp_root);
        return Err(fail(format!(
            "发布包 SHA-256 与升级请求不一致（请求 {}，实际 {package_sha}），拒绝升级",
            request.package_sha256
        )));
    }
    // Never trust a self-attested SHA-256 from the unprivileged
    // `flyx`-writable request.json alone: verify the root-owned copy's
    // hash independently against the official GitHub Release
    // checksums.txt over pinned HTTPS (no proxy, GitHub-only redirects).
    if let Err(e) = verify_package_sha_against_upstream(&request.version, &package_sha) {
        let _ = std::fs::remove_dir_all(&tmp_root);
        return Err(fail(e));
    }

    let outcome = apply_extracted(ctx, request, &root_package, &tmp_root, &systemctl, port);
    let _ = std::fs::remove_dir_all(&tmp_root);
    outcome
}

/// Copy a regular file without following a final-component symlink,
/// enforcing a strict byte cap so an unprivileged stager cannot swap
/// the file between check and use or point root at a special file.
fn copy_regular_nofollow_capped(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
    label: &str,
    required_uid: Option<u32>,
) -> Result<(), String> {
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    const O_NOFOLLOW: i32 = 0o100000;
    #[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
    const O_NOFOLLOW: i32 = 0o400000;
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: i32 = 0x0100;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    opts.custom_flags(O_NOFOLLOW);
    let mut in_f = opts
        .open(src)
        .map_err(|e| format!("打开 {label} 失败（禁止符号链接）: {e}"))?;
    let meta = in_f
        .metadata()
        .map_err(|e| format!("读取 {label} 元数据失败: {e}"))?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes {
        return Err(format!("{label} 异常，拒绝升级"));
    }
    #[cfg(unix)]
    if let Some(uid) = required_uid {
        if meta.uid() != uid {
            return Err(format!("{label} 必须由 uid {uid} 所有，拒绝操作"));
        }
    }
    let mut out_f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| format!("创建 root 临时包失败: {e}"))?;
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = in_f
            .read(&mut buf)
            .map_err(|e| format!("读取 {label} 失败: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(format!("{label} 超过体积上限，拒绝升级"));
        }
        out_f
            .write_all(&buf[..n])
            .map_err(|e| format!("写入 root 临时包失败: {e}"))?;
    }
    if total == 0 {
        return Err(format!("{label} 为空，拒绝升级"));
    }
    out_f
        .sync_all()
        .map_err(|e| format!("落盘 root 临时包失败: {e}"))?;
    Ok(())
}

/// Independently fetch the official GitHub Release `checksums.txt`
/// for `version` inside the root helper and require `package_sha` to
/// match `RELEASE_PACKAGE`. This prevents a compromised unprivileged
/// `flyx` user from escalating to root by staging a forged tarball
/// with a matching self-attested `request.package_sha256`.
fn verify_package_sha_against_upstream(version: &str, package_sha: &str) -> Result<(), String> {
    let Some(norm_ver) = agent_cache::normalize_version(version) else {
        return Err(format!("非法升级版本号: {version}"));
    };
    let base = format!("https://github.com/yumaoss/flrx/releases/download/v{norm_ver}");
    let checksums_url = format!("{base}/checksums.txt");
    let signature_url = format!("{base}/{}", flyx_common::release::RELEASE_SIGNATURE_FILE);
    let expected_version = norm_ver.clone();
    // Run the isolated current_thread Tokio runtime on a dedicated OS
    // thread so this helper can never panic with "Cannot start a
    // runtime from within a runtime" even if called inside an async
    // context.
    let body = std::thread::spawn(move || -> Result<String, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("初始化上游校验运行时失败: {e}"))?;
        rt.block_on(async {
            let client = reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(30))
                .user_agent(format!("flyx-panel-upgrade/{}", current_version()))
                .redirect(reqwest::redirect::Policy::custom(|attempt| {
                    if attempt.previous().len() >= 5 {
                        return attempt.error("too many redirects");
                    }
                    let url = attempt.url();
                    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
                    let allowed = url.scheme() == "https"
                        && (host == "github.com"
                            || host == "objects.githubusercontent.com"
                            || host == "release-assets.githubusercontent.com"
                            || host.ends_with(".githubusercontent.com"));
                    if allowed {
                        attempt.follow()
                    } else {
                        attempt.error("disallowed redirect host")
                    }
                }))
                .build()
                .map_err(|e| format!("创建上游校验 HTTP 客户端失败: {e}"))?;
            let fetch = |url: &str, label: &str, cap: usize| {
                let url = url.to_string();
                let label = label.to_string();
                let client = &client;
                async move {
                    let resp = client
                        .get(&url)
                        .send()
                        .await
                        .map_err(|e| format!("root 助手独立校验 {label} 失败: {e}"))?;
                    if !resp.status().is_success() {
                        return Err(format!(
                            "root 助手独立校验 {label} 返回 HTTP {}",
                            resp.status().as_u16()
                        ));
                    }
                    let bytes = resp
                        .bytes()
                        .await
                        .map_err(|e| format!("读取 {label} 失败: {e}"))?;
                    if bytes.len() > cap {
                        return Err(format!("{label} 体积异常，拒绝升级"));
                    }
                    Ok::<Vec<u8>, String>(bytes.to_vec())
                }
            };
            let checksums = fetch(&checksums_url, "checksums.txt", 256 * 1024).await?;
            let signature = fetch(
                &signature_url,
                flyx_common::release::RELEASE_SIGNATURE_FILE,
                4096,
            )
            .await?;
            flyx_common::release::verify_release_checksums_for_version(
                &checksums,
                &signature,
                &expected_version,
            )?;
            String::from_utf8(checksums)
                .map_err(|_| "checksums.txt 非 UTF-8 文本，拒绝升级".to_string())
        })
    })
    .join()
    .map_err(|_| "上游校验线程异常终止".to_string())??;
    let expected = body
        .lines()
        .find_map(|line| {
            let mut it = line.split_whitespace();
            let hash = it.next()?;
            let name = it.next()?.trim_start_matches('*');
            if name == RELEASE_PACKAGE
                && hash.len() == 64
                && hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                Some(hash.to_ascii_lowercase())
            } else {
                None
            }
        })
        .ok_or_else(|| format!("官方 checksums.txt 中未找到 {RELEASE_PACKAGE}，拒绝升级"))?;
    if !expected.eq_ignore_ascii_case(package_sha) {
        return Err(format!(
            "发布包 SHA-256 与官方 checksums.txt 不一致（官方 {expected}，实际 {package_sha}），拒绝升级"
        ));
    }
    Ok(())
}

fn apply_extracted(
    ctx: &HelperContext,
    request: &UpgradeRequest,
    package_path: &Path,
    tmp_root: &Path,
    systemctl: &Path,
    port: u16,
) -> Result<String, ApplyFailure> {
    let fail = |m: String| ApplyFailure::Failed(m);
    let version = &request.version;

    let extracted = extract_package_safely(package_path, &tmp_root.join("extracted"), version)
        .map_err(fail)?;
    check_elf_magic(&extracted.panel_bin).map_err(fail)?;
    if let Some(agent_bin) = &extracted.agent_bin {
        check_elf_magic(agent_bin).map_err(fail)?;
    }
    let new_panel_sha = sha256_file_sync(&extracted.panel_bin).map_err(fail)?;
    for name in UNIT_WHITELIST {
        let unit_src = extracted.scripts_dir.join(name);
        if let Ok(meta) = std::fs::metadata(&unit_src) {
            if meta.is_file() && meta.len() > 64 * 1024 {
                return Err(fail(format!(
                    "发布包内 unit 文件 {name} 过大（{} 字节），拒绝升级",
                    meta.len()
                )));
            }
        }
    }

    // Smoke-run the new binary as nobody from a world-traversable
    // copy (the extraction tree itself stays root-only).
    let smoke_dir = PathBuf::from(format!(
        "/tmp/flyx-panel-smoke-{}",
        agent_cache::random_hex(8)
    ));
    let smoke_result = (|| -> Result<(), String> {
        std::fs::create_dir(&smoke_dir).map_err(|e| format!("创建冒烟目录失败: {e}"))?;
        agent_cache::set_perms(&smoke_dir, 0o711);
        let smoke_bin = smoke_dir.join("flyx-panel");
        install_file_atomic(&extracted.panel_bin, &smoke_bin, 0o755, Some("root:root"))?;
        smoke_test_version(&smoke_bin, version, true)
    })();
    let _ = std::fs::remove_dir_all(&smoke_dir);
    smoke_result.map_err(fail)?;

    // Backups + prepared frontend trees, all before touching any
    // live target (other than refreshing the .bak copies).
    let mut state = BackupState::prepare(ctx, &extracted).map_err(fail)?;

    let install_result = install_all(ctx, &extracted, &mut state, systemctl, port, &new_panel_sha);
    match install_result {
        Ok(()) => {
            state.keep_as_last_backup();
            Ok(format!(
                "已升级到 v{version} 并通过健康检查（/login 200 且运行二进制哈希一致）"
            ))
        }
        Err(message) => {
            if !state.install_started {
                state.discard_prepared();
                return Err(fail(message));
            }
            match state.rollback(ctx, systemctl, port) {
                Ok(()) => Err(ApplyFailure::RolledBack(format!(
                    "升级到 v{version} 失败，已自动回滚到原版本并通过健康检查。失败原因: {message}"
                ))),
                Err(rollback_error) => Err(fail(format!(
                    "升级到 v{version} 失败且自动回滚未完全成功，请人工检查（备份保留在 {}）。失败原因: {message}；回滚问题: {rollback_error}",
                    state.backup_dir.display()
                ))),
            }
        }
    }
}

/// Copy a frontend/theme tree into a prepared sibling directory with
/// install modes (dirs 0750, files 0640, package-executable files
/// 0750) and `root:flyx` ownership. Symlinks in the source (which
/// extraction already forbids) are refused again here.
fn prepare_tree(
    src: &Path,
    dst: &Path,
    exec_paths: &HashSet<PathBuf>,
    exec_prefix: &Path,
) -> Result<(), String> {
    std::fs::create_dir(dst).map_err(|e| format!("创建 {} 失败: {e}", dst.display()))?;
    agent_cache::set_perms(dst, 0o750);
    copy_tree_inner(src, dst, exec_paths, exec_prefix, Path::new(""))?;
    chown_path(dst, "root:flyx", true)
}

fn copy_tree_inner(
    src: &Path,
    dst: &Path,
    exec_paths: &HashSet<PathBuf>,
    exec_prefix: &Path,
    rel: &Path,
) -> Result<(), String> {
    let entries = std::fs::read_dir(src)
        .map_err(|e| format!("读取目录失败 {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取目录失败 {}: {e}", src.display()))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("读取文件类型失败 {}: {e}", entry.path().display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "前端资源包含符号链接，拒绝安装: {}",
                entry.path().display()
            ));
        }
        let child_rel = rel.join(entry.file_name());
        let child_dst = dst.join(entry.file_name());
        if file_type.is_dir() {
            std::fs::create_dir(&child_dst)
                .map_err(|e| format!("创建目录失败 {}: {e}", child_dst.display()))?;
            agent_cache::set_perms(&child_dst, 0o750);
            copy_tree_inner(&entry.path(), &child_dst, exec_paths, exec_prefix, &child_rel)?;
        } else if file_type.is_file() {
            let mode = if exec_paths.contains(&exec_prefix.join(&child_rel)) {
                0o750
            } else {
                0o640
            };
            install_file_atomic(&entry.path(), &child_dst, mode, None)?;
        } else {
            return Err(format!(
                "前端资源包含特殊文件，拒绝安装: {}",
                entry.path().display()
            ));
        }
    }
    Ok(())
}


/// Parse the gid of `group` from `/etc/group` content.
fn parse_group_gid(content: &str, group: &str) -> Option<u32> {
    content.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _password = fields.next()?;
        let gid = fields.next()?.parse::<u32>().ok()?;
        (name == group).then_some(gid)
    })
}

fn flyx_gid() -> Result<u32, String> {
    let content = std::fs::read_to_string("/etc/group")
        .map_err(|e| format!("读取 /etc/group 失败: {e}"))?;
    parse_group_gid(&content, "flyx")
        .ok_or_else(|| "系统不存在 flyx 组，拒绝升级".to_string())
}

fn cstring_path(path: &Path, what: &str) -> Result<std::ffi::CString, String> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{what} 路径包含 NUL 字节"))
}

/// Directory handle for the root-owned `agent-bin` cache entry inside
/// the panel-writable data dir. All operations use openat/renameat/
/// unlinkat against the pinned directory fd (O_NOFOLLOW at every
/// step), so the panel user cannot swap the path with a symlink to
/// redirect a root read or write outside the trusted directory.
struct AgentBinDir {
    fd: std::os::fd::OwnedFd,
    gid: u32,
}

impl AgentBinDir {
    fn open(data_dir: &Path, create: bool) -> Result<Option<Self>, String> {
        use std::os::fd::FromRawFd;
        let data_c = cstring_path(data_dir, "数据目录")?;
        let data_fd = unsafe {
            libc::open(
                data_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if data_fd < 0 {
            return Err(format!(
                "打开数据目录 {} 失败: {}",
                data_dir.display(),
                std::io::Error::last_os_error()
            ));
        }
        let name_c = std::ffi::CString::new("agent-bin").unwrap();
        let mut created = false;
        let mut fd = unsafe {
            libc::openat(
                data_fd,
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                if !create {
                    unsafe { libc::close(data_fd) };
                    return Ok(None);
                }
                let rc = unsafe { libc::mkdirat(data_fd, name_c.as_ptr(), 0o750) };
                if rc != 0 {
                    let mkerr = std::io::Error::last_os_error();
                    if mkerr.raw_os_error() != Some(libc::EEXIST) {
                        unsafe { libc::close(data_fd) };
                        return Err(format!(
                            "创建 agent-bin 目录失败: {mkerr}"
                        ));
                    }
                } else {
                    created = true;
                }
                fd = unsafe {
                    libc::openat(
                        data_fd,
                        name_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                    )
                };
            }
        }
        unsafe { libc::close(data_fd) };
        if fd < 0 {
            return Err(format!(
                "打开 agent-bin 目录失败（不允许符号链接）: {}",
                std::io::Error::last_os_error()
            ));
        }
        let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let gid = flyx_gid()?;
        if created {
            if unsafe { libc::fchmod(owned.as_raw_fd(), 0o750) } != 0
                || unsafe { libc::fchown(owned.as_raw_fd(), 0, gid) } != 0
            {
                return Err(format!(
                    "设置 agent-bin 目录权限失败: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        let meta = std::fs::File::from(owned.try_clone().map_err(|e| e.to_string())?)
            .metadata()
            .map_err(|e| format!("读取 agent-bin 目录属性失败: {e}"))?;
        use std::os::unix::fs::MetadataExt;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(format!(
                "agent-bin 目录属性不安全（必须为 root 所有、非组/其他可写的真实目录）: mode={:o} uid={}",
                meta.mode(),
                meta.uid()
            ));
        }
        Ok(Some(Self { fd: owned, gid }))
    }

    fn open_existing(&self, name: &str, max_bytes: u64) -> Result<Option<std::fs::File>, String> {
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::MetadataExt;
        let name_c = std::ffi::CString::new(name).map_err(|_| "文件名包含 NUL".to_string())?;
        let fd = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(format!("打开 agent-bin/{name} 失败: {err}"));
        }
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let meta = file
            .metadata()
            .map_err(|e| format!("读取 agent-bin/{name} 属性失败: {e}"))?;
        if !meta.is_file() || meta.uid() != 0 || meta.len() == 0 || meta.len() > max_bytes {
            return Err(format!(
                "agent-bin/{name} 属性不安全（必须为 root 所有的普通文件且大小受限）"
            ));
        }
        Ok(Some(file))
    }

    fn copy_existing_to(&self, name: &str, dst: &Path, max_bytes: u64) -> Result<bool, String> {
        let Some(mut src) = self.open_existing(name, max_bytes)? else {
            return Ok(false);
        };
        let mut out = open_new_file(dst, 0o600)
            .map_err(|e| format!("创建备份文件失败 {}: {e}", dst.display()))?;
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| format!("读取 agent-bin/{name} 失败: {e}"))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                return Err(format!("agent-bin/{name} 超过大小上限，拒绝升级"));
            }
            out.write_all(&buf[..n])
                .map_err(|e| format!("写入 agent-bin 备份失败: {e}"))?;
        }
        out.sync_all()
            .map_err(|e| format!("agent-bin 备份落盘失败: {e}"))?;
        Ok(true)
    }

    fn install_from_path(
        &self,
        src: &Path,
        name: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        max_bytes: u64,
    ) -> Result<(), String> {
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut input = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(src)
            .map_err(|e| format!("打开安装源 {} 失败: {e}", src.display()))?;
        let meta = input
            .metadata()
            .map_err(|e| format!("读取安装源 {} 属性失败: {e}", src.display()))?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.len() == 0
            || meta.len() > max_bytes
        {
            return Err(format!(
                "安装源 {} 属性不安全（必须为 root 所有的普通文件且大小受限）",
                src.display()
            ));
        }
        let tmp_name = format!(".{name}.new-{}", agent_cache::random_hex(8));
        let tmp_c = std::ffi::CString::new(tmp_name.as_str())
            .map_err(|_| "临时文件名包含 NUL".to_string())?;
        let fd = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW,
                0o600,
            )
        };
        if fd < 0 {
            return Err(format!(
                "创建 agent-bin 临时文件失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut out = unsafe { std::fs::File::from_raw_fd(fd) };
        let cleanup = |tmp_c: &std::ffi::CString| unsafe {
            libc::unlinkat(self.fd.as_raw_fd(), tmp_c.as_ptr(), 0);
        };
        let result = (|| -> Result<(), String> {
            let mut buf = [0u8; 64 * 1024];
            let mut total: u64 = 0;
            loop {
                let n = input
                    .read(&mut buf)
                    .map_err(|e| format!("读取安装源失败: {e}"))?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    return Err("安装源超过大小上限".to_string());
                }
                out.write_all(&buf[..n])
                    .map_err(|e| format!("写入 agent-bin 临时文件失败: {e}"))?;
            }
            out.sync_all()
                .map_err(|e| format!("agent-bin 临时文件落盘失败: {e}"))?;
            if unsafe { libc::fchmod(out.as_raw_fd(), mode as libc::mode_t) } != 0 {
                return Err(format!("设置 agent-bin 文件权限失败: {}", std::io::Error::last_os_error()));
            }
            if unsafe { libc::fchown(out.as_raw_fd(), uid, gid) } != 0 {
                return Err(format!("设置 agent-bin 文件属主失败: {}", std::io::Error::last_os_error()));
            }
            drop(out);
            let name_c = std::ffi::CString::new(name).map_err(|_| "文件名包含 NUL".to_string())?;
            if unsafe {
                libc::renameat(
                    self.fd.as_raw_fd(),
                    tmp_c.as_ptr(),
                    self.fd.as_raw_fd(),
                    name_c.as_ptr(),
                )
            } != 0
            {
                return Err(format!("原子安装 agent-bin/{name} 失败: {}", std::io::Error::last_os_error()));
            }
            unsafe { libc::fsync(self.fd.as_raw_fd()) };
            Ok(())
        })();
        if result.is_err() {
            cleanup(&tmp_c);
        }
        result
    }

    fn remove_file(&self, name: &str) -> Result<(), String> {
        let name_c = std::ffi::CString::new(name).map_err(|_| "文件名包含 NUL".to_string())?;
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), name_c.as_ptr(), 0) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(format!("删除 agent-bin/{name} 失败: {err}"));
            }
        }
        Ok(())
    }
}

/// Backups of everything the install may replace, plus the prepared
/// new frontend trees. Lives under root-owned `/opt/flyx-panel`
/// (never in the flyx-writable data dir, so the panel user cannot
/// tamper with what a rollback would install as root).
struct BackupState {
    backup_dir: PathBuf,
    old_panel_sha: Option<String>,
    panel_existed: bool,
    agent_bin_existed: bool,
    agent_usr_existed: bool,
    frontend_existed: bool,
    status_theme_existed: bool,
    units_existed: HashMap<String, bool>,
    prepared_frontend: Option<PathBuf>,
    prepared_status_theme: Option<PathBuf>,
    install_started: bool,
    replaced_frontend: bool,
    replaced_status_theme: bool,
    installed_agent_bin: bool,
    installed_agent_usr: bool,
    installed_units: Vec<String>,
}

impl BackupState {
    fn prepare(ctx: &HelperContext, extracted: &ExtractedPackage) -> Result<Self, String> {
        let install_root = Path::new(INSTALL_ROOT);
        match std::fs::symlink_metadata(install_root) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(format!("{INSTALL_ROOT} 不是真实目录，拒绝升级"));
            }
            Ok(_) => {}
            Err(_) => {
                std::fs::create_dir_all(install_root)
                    .map_err(|e| format!("创建 {INSTALL_ROOT} 失败: {e}"))?;
                agent_cache::set_perms(install_root, 0o755);
            }
        }
        let backup_dir = install_root.join(format!(
            ".upgrade-backup-{}",
            agent_cache::random_hex(8)
        ));
        std::fs::create_dir(&backup_dir)
            .map_err(|e| format!("创建备份目录失败 {}: {e}", backup_dir.display()))?;
        agent_cache::set_perms(&backup_dir, 0o700);
        // Mint prepared-tree names up front so a prepare failure can
        // clean them up by exact path.
        let prepared_frontend_path = install_root.join(format!(
            ".frontend.new-{}",
            agent_cache::random_hex(8)
        ));
        let prepared_theme_path = install_root.join(format!(
            ".status-theme.new-{}",
            agent_cache::random_hex(8)
        ));

        let result = (|| -> Result<Self, String> {
            // Panel binary: persistent .bak + sha256 sidecar.
            let panel_existed = Path::new(PANEL_BIN).exists();
            let old_panel_sha = if panel_existed {
                let sha = sha256_file_sync(Path::new(PANEL_BIN))?;
                install_file_atomic(
                    Path::new(PANEL_BIN),
                    &PathBuf::from(format!("{PANEL_BIN}.bak")),
                    0o755,
                    Some("root:root"),
                )?;
                write_file_atomic(
                    &PathBuf::from(format!("{PANEL_BIN}.bak.sha256")),
                    format!("{sha}  flyx-panel.bak\n").as_bytes(),
                    0o644,
                )?;
                Some(sha)
            } else {
                None
            };
            // Existing /usr/local/bin/flyx-agent: same .bak treatment.
            let agent_usr_existed = Path::new(AGENT_BIN).exists();
            if agent_usr_existed {
                let sha = sha256_file_sync(Path::new(AGENT_BIN))?;
                install_file_atomic(
                    Path::new(AGENT_BIN),
                    &PathBuf::from(format!("{AGENT_BIN}.bak")),
                    0o755,
                    Some("root:root"),
                )?;
                write_file_atomic(
                    &PathBuf::from(format!("{AGENT_BIN}.bak.sha256")),
                    format!("{sha}  flyx-agent.bak\n").as_bytes(),
                    0o644,
                )?;
            }
            // agent-bin copy served to nodes for one-click install.
            // Access through pinned directory fds (openat/O_NOFOLLOW)
            // because the data dir itself is panel-writable.
            let agent_bin_existed = match AgentBinDir::open(&ctx.data_dir, false)? {
                Some(dir) => dir.copy_existing_to(
                    "flyx-agent",
                    &backup_dir.join("agent-bin-flyx-agent"),
                    MAX_PACKAGE_BYTES,
                )?,
                None => false,
            };
            // Unit files (whitelist only).
            let mut units_existed = HashMap::new();
            std::fs::create_dir(backup_dir.join("units"))
                .map_err(|e| format!("创建 unit 备份目录失败: {e}"))?;
            for name in UNIT_WHITELIST {
                let unit_path = Path::new(SYSTEMD_UNIT_DIR).join(name);
                let existed = unit_path.exists();
                if existed {
                    install_file_atomic(
                        &unit_path,
                        &backup_dir.join("units").join(name),
                        0o644,
                        Some("root:root"),
                    )?;
                }
                units_existed.insert(name.to_string(), existed);
            }
            // Prepared new frontend / status-theme trees (swapped in
            // by rename during install; the old trees move into the
            // backup dir at swap time).
            let prepared_frontend = prepared_frontend_path.clone();
            prepare_tree(
                &extracted.frontend_dir,
                &prepared_frontend,
                &extracted.exec_paths,
                Path::new("vite-frontend/dist"),
            )?;
            let prepared_status_theme = match &extracted.status_theme_dir {
                Some(theme_dir) => {
                    let prepared = prepared_theme_path.clone();
                    prepare_tree(
                        theme_dir,
                        &prepared,
                        &extracted.exec_paths,
                        Path::new("vite-frontend/dist-status-theme"),
                    )?;
                    Some(prepared)
                }
                None => None,
            };
            Ok(Self {
                backup_dir: backup_dir.clone(),
                old_panel_sha,
                panel_existed,
                agent_bin_existed,
                agent_usr_existed,
                frontend_existed: Path::new(FRONTEND_DIR).exists(),
                status_theme_existed: Path::new(STATUS_THEME_DIR).exists(),
                units_existed,
                prepared_frontend: Some(prepared_frontend),
                prepared_status_theme,
                install_started: false,
                replaced_frontend: false,
                replaced_status_theme: false,
                installed_agent_bin: false,
                installed_agent_usr: false,
                installed_units: Vec::new(),
            })
        })();
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&backup_dir);
            let _ = std::fs::remove_dir_all(&prepared_frontend_path);
            let _ = std::fs::remove_dir_all(&prepared_theme_path);
        }
        result
    }

    fn discard_prepared(&mut self) {
        if let Some(dir) = self.prepared_frontend.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
        if let Some(dir) = self.prepared_status_theme.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
        let _ = std::fs::remove_dir_all(&self.backup_dir);
    }

    /// On success keep one generation of backups for manual
    /// recovery (`/opt/flyx-panel/.upgrade-backup-last`, root-only;
    /// the panel binary backup is the `.bak` next to the binary).
    fn keep_as_last_backup(&mut self) {
        let last = Path::new(INSTALL_ROOT).join(".upgrade-backup-last");
        if let Ok(meta) = std::fs::symlink_metadata(&last) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                let _ = std::fs::remove_file(&last);
            } else {
                let _ = std::fs::remove_dir_all(&last);
            }
        }
        let _ = std::fs::rename(&self.backup_dir, &last);
    }

    fn rollback(
        &mut self,
        ctx: &HelperContext,
        systemctl: &Path,
        port: u16,
    ) -> Result<(), String> {
        let mut errors: Vec<String> = Vec::new();
        let mut note = |r: Result<(), String>| {
            if let Err(e) = r {
                errors.push(e);
            }
        };

        // Panel binary from the verified .bak.
        if self.panel_existed {
            note(restore_bak(PANEL_BIN, 0o755, "root:root"));
        } else {
            let _ = std::fs::remove_file(PANEL_BIN);
        }
        // Agent binaries.
        if self.agent_bin_existed {
            note((|| -> Result<(), String> {
                let dir = AgentBinDir::open(&ctx.data_dir, true)?
                    .ok_or_else(|| "无法创建 agent-bin 目录".to_string())?;
                let gid = dir.gid;
                dir.install_from_path(
                    &self.backup_dir.join("agent-bin-flyx-agent"),
                    "flyx-agent",
                    0o755,
                    0,
                    gid,
                    MAX_PACKAGE_BYTES,
                )
            })());
        } else if self.installed_agent_bin {
            match AgentBinDir::open(&ctx.data_dir, false) {
                Ok(Some(dir)) => note(dir.remove_file("flyx-agent")),
                Ok(None) => {}
                Err(e) => note(Err(e)),
            }
        }
        if self.agent_usr_existed {
            note(restore_bak(AGENT_BIN, 0o755, "root:root"));
        } else if self.installed_agent_usr {
            let _ = std::fs::remove_file(AGENT_BIN);
        }
        // Frontend / status-theme trees.
        note(restore_dir(
            Path::new(FRONTEND_DIR),
            &self.backup_dir.join("frontend"),
            self.frontend_existed,
            self.replaced_frontend,
        ));
        note(restore_dir(
            Path::new(STATUS_THEME_DIR),
            &self.backup_dir.join("status-theme"),
            self.status_theme_existed,
            self.replaced_status_theme,
        ));
        // Unit files.
        for name in UNIT_WHITELIST {
            let unit_path = Path::new(SYSTEMD_UNIT_DIR).join(name);
            if self.units_existed.get(name).copied().unwrap_or(false) {
                note(install_file_atomic(
                    &self.backup_dir.join("units").join(name),
                    &unit_path,
                    0o644,
                    Some("root:root"),
                ));
            } else if self.installed_units.iter().any(|u| u == name) {
                let _ = std::fs::remove_file(&unit_path);
            }
        }
        self.discard_prepared_trees_only();

        note(systemctl_run(systemctl, &["daemon-reload"], Duration::from_secs(30)));
        // Best effort: the path unit must stay armed for the next
        // attempt, but a failure here does not undo the rollback.
        let _ = systemctl_run(
            systemctl,
            &["enable", "--now", "flyx-panel-upgrade.path"],
            Duration::from_secs(30),
        );
        note(systemctl_run(
            systemctl,
            &["restart", "flyx-panel"],
            Duration::from_secs(90),
        ));
        if let Some(old_sha) = &self.old_panel_sha {
            note(health_check(systemctl, port, old_sha, HEALTH_TIMEOUT));
        }
        if errors.is_empty() {
            let _ = std::fs::remove_dir_all(&self.backup_dir);
            Ok(())
        } else {
            Err(errors.join("；"))
        }
    }

    fn discard_prepared_trees_only(&mut self) {
        if let Some(dir) = self.prepared_frontend.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
        if let Some(dir) = self.prepared_status_theme.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn validate_root_backup_entry(
    uid: u32,
    is_file: bool,
    is_symlink: bool,
    size: u64,
    max_bytes: u64,
    what: &str,
) -> Result<(), String> {
    if is_symlink || !is_file {
        return Err(format!("{what} 不是普通文件或为符号链接，拒绝恢复"));
    }
    if uid != 0 {
        return Err(format!("{what} 必须由 root 所有，拒绝恢复"));
    }
    if size == 0 || size > max_bytes {
        return Err(format!("{what} 大小非法，拒绝恢复"));
    }
    Ok(())
}

/// Restore `<bin>` from `<bin>.bak` after verifying the sidecar
/// hash, so a tampered backup is never installed as root.
fn restore_bak(bin: &str, mode: u32, owner: &str) -> Result<(), String> {
    let bak = PathBuf::from(format!("{bin}.bak"));
    let sidecar = PathBuf::from(format!("{bin}.bak.sha256"));
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(&bak)
            .map_err(|e| format!("检查备份文件失败 {}: {e}", bak.display()))?;
        validate_root_backup_entry(
            meta.uid(),
            meta.is_file(),
            meta.file_type().is_symlink(),
            meta.size(),
            MAX_PACKAGE_BYTES,
            "备份文件",
        )?;
        let smeta = std::fs::symlink_metadata(&sidecar)
            .map_err(|e| format!("读取备份校验文件失败 {}: {e}", sidecar.display()))?;
        validate_root_backup_entry(
            smeta.uid(),
            smeta.is_file(),
            smeta.file_type().is_symlink(),
            smeta.size(),
            4096,
            "备份校验文件",
        )?;
    }
    let expected = std::fs::read_to_string(&sidecar)
        .map_err(|e| format!("读取备份校验文件失败 {}: {e}", sidecar.display()))?
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let actual = sha256_file_sync(&bak)?;
    if expected.len() != 64 || actual != expected {
        return Err(format!(
            "备份 {bin}.bak SHA-256 与侧车不一致（期望 {expected}，实际 {actual}），拒绝恢复"
        ));
    }
    install_file_atomic(&bak, Path::new(bin), mode, Some(owner))
}

fn restore_dir(
    target: &Path,
    backup: &Path,
    existed: bool,
    replaced: bool,
) -> Result<(), String> {
    if backup.exists() {
        remove_path_any(target)?;
        std::fs::rename(backup, target).map_err(|e| {
            format!("恢复目录 {} 失败: {e}", target.display())
        })?;
        if let Some(parent) = target.parent() {
            sync_dir(parent);
        }
        Ok(())
    } else if !existed && replaced {
        remove_path_any(target)
    } else {
        Ok(())
    }
}

fn remove_path_any(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            std::fs::remove_dir_all(path)
                .map_err(|e| format!("删除目录失败 {}: {e}", path.display()))
        }
        Ok(_) => std::fs::remove_file(path)
            .map_err(|e| format!("删除文件失败 {}: {e}", path.display())),
        Err(_) => Ok(()),
    }
}

/// Swap a prepared tree into place, moving the old tree into the
/// backup dir. Returns once the new tree is live.
fn swap_dir(prepared: &Path, target: &Path, backup: &Path) -> Result<(), String> {
    if target.exists() || std::fs::symlink_metadata(target).is_ok() {
        std::fs::rename(target, backup).map_err(|e| {
            format!("备份旧目录 {} 失败: {e}", target.display())
        })?;
    }
    match std::fs::rename(prepared, target) {
        Ok(()) => {
            if let Some(parent) = target.parent() {
                sync_dir(parent);
            }
            Ok(())
        }
        Err(e) => {
            // Put the old tree back before reporting failure.
            if backup.exists() && !target.exists() {
                let _ = std::fs::rename(backup, target);
            }
            Err(format!("安装新目录 {} 失败: {e}", target.display()))
        }
    }
}

fn install_all(
    ctx: &HelperContext,
    extracted: &ExtractedPackage,
    state: &mut BackupState,
    systemctl: &Path,
    port: u16,
    new_panel_sha: &str,
) -> Result<(), String> {
    // Panel binary (atomic rename over the running executable is
    // safe on Linux; the old inode keeps serving until restart).
    // Until this lands nothing live has changed, so a failure here
    // needs no rollback/restart.
    install_file_atomic(
        &extracted.panel_bin,
        Path::new(PANEL_BIN),
        0o755,
        Some("root:root"),
    )?;
    state.install_started = true;

    // Agent binaries, when the package carries one.
    if let Some(agent_bin) = &extracted.agent_bin {
        let dir = AgentBinDir::open(&ctx.data_dir, true)?
            .ok_or_else(|| "无法创建 agent-bin 目录".to_string())?;
        let gid = dir.gid;
        dir.install_from_path(
            agent_bin,
            "flyx-agent",
            0o755,
            0,
            gid,
            MAX_PACKAGE_BYTES,
        )?;
        state.installed_agent_bin = true;
        if state.agent_usr_existed {
            install_file_atomic(agent_bin, Path::new(AGENT_BIN), 0o755, Some("root:root"))?;
            state.installed_agent_usr = true;
        }
    }

    // Frontend / status-theme swaps.
    if let Some(prepared) = state.prepared_frontend.take() {
        swap_dir(
            &prepared,
            Path::new(FRONTEND_DIR),
            &state.backup_dir.join("frontend"),
        )?;
        state.replaced_frontend = true;
    }
    if let Some(prepared) = state.prepared_status_theme.take() {
        swap_dir(
            &prepared,
            Path::new(STATUS_THEME_DIR),
            &state.backup_dir.join("status-theme"),
        )?;
        state.replaced_status_theme = true;
    }

    // Unit files from the package, whitelist names only. A package
    // predating the upgrade units (downgrade) simply keeps the
    // installed ones, so online upgrade stays available afterwards.
    for name in UNIT_WHITELIST {
        let src = extracted.scripts_dir.join(name);
        if src.is_file() {
            install_file_atomic(
                &src,
                &Path::new(SYSTEMD_UNIT_DIR).join(name),
                0o644,
                Some("root:root"),
            )?;
            state.installed_units.push(name.to_string());
        }
    }

    systemctl_run(systemctl, &["daemon-reload"], Duration::from_secs(30))?;
    // Arm the path unit for the next upgrade. Best effort: the
    // current upgrade must not roll back solely because re-arming
    // failed (capability checks will surface it honestly).
    if let Err(e) = systemctl_run(
        systemctl,
        &["enable", "--now", "flyx-panel-upgrade.path"],
        Duration::from_secs(30),
    ) {
        eprintln!("flyx-panel self-upgrade: 启用 flyx-panel-upgrade.path 失败: {e}");
    }

    systemctl_run(systemctl, &["restart", "flyx-panel"], Duration::from_secs(90))?;
    health_check(systemctl, port, new_panel_sha, HEALTH_TIMEOUT)
}

fn systemctl_run(systemctl: &Path, args: &[&str], timeout: Duration) -> Result<(), String> {
    let out = run_command_timeout(systemctl, args, timeout, None)?;
    if out.success {
        Ok(())
    } else {
        Err(out.describe_failure(&format!("systemctl {}", args.join(" "))))
    }
}

fn panel_main_pid(systemctl: &Path) -> Option<u32> {
    let out = run_command_timeout(
        systemctl,
        &["show", "-p", "MainPID", "--value", "flyx-panel"],
        Duration::from_secs(5),
        None,
    )
    .ok()?;
    if !out.success {
        return None;
    }
    out.stdout_text().parse::<u32>().ok().filter(|pid| *pid > 0)
}

fn http_login_ok(port: u16) -> Result<(), String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    let mut last_err = String::new();
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let addr = SocketAddr::new(ip, port);
        let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("连接 {addr} 失败: {e}");
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let request = format!(
            "GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        if let Err(e) = stream.write_all(request.as_bytes()) {
            last_err = format!("发送健康检查请求失败: {e}");
            continue;
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() >= 8192
                        || buf.windows(4).any(|w| w == b"\r\n\r\n")
                    {
                        break;
                    }
                }
                Err(e) => {
                    last_err = format!("读取健康检查响应失败: {e}");
                    break;
                }
            }
        }
        let head = String::from_utf8_lossy(&buf);
        match parse_http_status(&head) {
            Some(200) => return Ok(()),
            Some(code) => last_err = format!("/login 返回 HTTP {code}"),
            None => {
                if last_err.is_empty() {
                    last_err = "/login 响应无法解析".to_string();
                }
            }
        }
    }
    Err(last_err)
}

/// Poll until the restarted panel both serves `/login` with 200 and
/// is verifiably running the expected binary (MainPID's
/// `/proc/<pid>/exe` content hash — hashing through /proc reads the
/// running inode, not whatever the path points to now).
fn health_check(
    systemctl: &Path,
    port: u16,
    expected_sha: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut last = "面板尚未启动".to_string();
    loop {
        match panel_main_pid(systemctl) {
            Some(pid) => {
                let exe_path = PathBuf::from(format!("/proc/{pid}/exe"));
                match sha256_file_sync(&exe_path) {
                    Ok(sha) if sha == expected_sha => match http_login_ok(port) {
                        Ok(()) => {
                            if panel_main_pid(systemctl) == Some(pid) {
                                return Ok(());
                            }
                            last = "面板进程在健康检查期间重启".to_string();
                        }
                        Err(e) => last = e,
                    },
                    Ok(_) => {
                        last = format!("运行中的面板二进制哈希与目标不一致（MainPID {pid}）")
                    }
                    Err(e) => last = e,
                }
            }
            None => last = "flyx-panel 服务无 MainPID（未运行）".to_string(),
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "健康检查超时（{}s）: {last}",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_helper_caps_declared_on_both_channels() {
        // Same caliber as the agent root helper; a manager
        // DefaultCapabilityBoundingSet= restriction must not
        // silently strip the caps the upgrade/rollback needs.
        assert_eq!(
            ROOT_HELPER_CAPABILITY_BOUNDING_SET,
            "CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL CAP_SETUID CAP_SETGID CAP_SYS_PTRACE"
        );
        // Path-triggered channel: the shipped unit file declares
        // the same set (and NoNewPrivileges off, or the bounding
        // set never lands in permitted for root).
        let unit = include_str!("../../../scripts/flyx-panel-upgrade.service");
        assert!(unit.contains(&format!(
            "CapabilityBoundingSet={ROOT_HELPER_CAPABILITY_BOUNDING_SET}"
        )));
        assert!(unit.contains("NoNewPrivileges=no"));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "flyx-self-upgrade-test-{}-{}-{}",
            std::process::id(),
            tag,
            agent_cache::random_hex(4)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_package(entries: &[(String, tar::EntryType, Vec<u8>, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            for (path, etype, data, mode) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(*etype);
                hdr.set_size(data.len() as u64);
                hdr.set_mode(*mode);
                if *etype == tar::EntryType::Symlink {
                    hdr.set_link_name("/etc/passwd").unwrap();
                }
                builder.append_data(&mut hdr, path, &data[..]).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        out
    }

    fn valid_entries(version: &str) -> Vec<(String, tar::EntryType, Vec<u8>, u32)> {
        let top = format!("flrx-v{version}");
        vec![
            (
                format!("{top}/target/release/flyx-panel"),
                tar::EntryType::Regular,
                b"\x7fELFpanel".to_vec(),
                0o755,
            ),
            (
                format!("{top}/target/release/flyx-agent"),
                tar::EntryType::Regular,
                b"\x7fELFagent".to_vec(),
                0o755,
            ),
            (
                format!("{top}/vite-frontend/dist/index.html"),
                tar::EntryType::Regular,
                b"<html>panel</html>".to_vec(),
                0o644,
            ),
            (
                format!("{top}/vite-frontend/dist/assets/app.js"),
                tar::EntryType::Regular,
                b"console.log(1)".to_vec(),
                0o644,
            ),
            (
                format!("{top}/scripts/flyx-panel.service"),
                tar::EntryType::Regular,
                b"[Unit]\n".to_vec(),
                0o644,
            ),
        ]
    }

    fn write_package(dir: &Path, bytes: &[u8]) -> PathBuf {
        let path = dir.join("package.tar.gz");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn tar_entry_path_validation() {
        assert_eq!(
            validate_tar_entry_path("flrx-v4.2.0/target/release/flyx-panel", "4.2.0")
                .unwrap(),
            Some(PathBuf::from("flrx-v4.2.0/target/release/flyx-panel"))
        );
        assert_eq!(
            validate_tar_entry_path("./flrx-v4.2.0/", "4.2.0").unwrap(),
            Some(PathBuf::from("flrx-v4.2.0"))
        );
        assert_eq!(validate_tar_entry_path(".", "4.2.0").unwrap(), None);
        for bad in [
            "/etc/passwd",
            "../evil",
            "flrx-v4.2.0/../../evil",
            "flrx-v4.2.0/..\\evil",
            "other-v4.2.0/target/release/flyx-panel",
            "flrx-v4.1.0/target/release/flyx-panel",
            "",
        ] {
            assert!(
                validate_tar_entry_path(bad, "4.2.0").is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn tar_entry_types() {
        assert!(tar_entry_type_allowed(tar::EntryType::Regular));
        assert!(tar_entry_type_allowed(tar::EntryType::Directory));
        for bad in [
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::Char,
            tar::EntryType::Block,
            tar::EntryType::Fifo,
        ] {
            assert!(!tar_entry_type_allowed(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn extract_valid_package() {
        let dir = temp_dir("valid");
        let package = write_package(&dir, &make_package(&valid_entries("4.2.0")));
        let extracted =
            extract_package_safely(&package, &dir.join("out"), "4.2.0").unwrap();
        assert!(extracted.panel_bin.ends_with("target/release/flyx-panel"));
        assert!(extracted.agent_bin.is_some());
        assert!(extracted.frontend_dir.join("index.html").is_file());
        assert!(extracted.status_theme_dir.is_none());
        assert!(extracted
            .exec_paths
            .contains(&PathBuf::from("target/release/flyx-panel")));
        assert!(!extracted
            .exec_paths
            .contains(&PathBuf::from("vite-frontend/dist/index.html")));
        check_elf_magic(&extracted.panel_bin).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_rejects_links_wrong_top_duplicates_and_missing_structure() {
        let dir = temp_dir("evil");

        // Symlink entry anywhere refuses the whole package.
        let mut entries = valid_entries("4.2.0");
        entries.push((
            "flrx-v4.2.0/vite-frontend/dist/evil".to_string(),
            tar::EntryType::Symlink,
            Vec::new(),
            0o777,
        ));
        let package = write_package(&dir, &make_package(&entries));
        let err = extract_package_safely(&package, &dir.join("out1"), "4.2.0").unwrap_err();
        assert!(err.contains("特殊条目"), "{err}");

        // Wrong top-level directory (version mismatch).
        let package = write_package(&dir, &make_package(&valid_entries("4.1.0")));
        assert!(extract_package_safely(&package, &dir.join("out2"), "4.2.0").is_err());

        // Duplicate path.
        let mut entries = valid_entries("4.2.0");
        entries.push(entries[2].clone());
        let package = write_package(&dir, &make_package(&entries));
        let err = extract_package_safely(&package, &dir.join("out3"), "4.2.0").unwrap_err();
        assert!(err.contains("重复"), "{err}");

        // Missing frontend index.
        let entries: Vec<_> = valid_entries("4.2.0")
            .into_iter()
            .filter(|(p, _, _, _)| !p.ends_with("index.html"))
            .collect();
        let package = write_package(&dir, &make_package(&entries));
        let err = extract_package_safely(&package, &dir.join("out4"), "4.2.0").unwrap_err();
        assert!(err.contains("index.html"), "{err}");

        // Missing panel binary.
        let entries: Vec<_> = valid_entries("4.2.0")
            .into_iter()
            .filter(|(p, _, _, _)| !p.ends_with("flyx-panel"))
            .collect();
        let package = write_package(&dir, &make_package(&entries));
        assert!(extract_package_safely(&package, &dir.join("out5"), "4.2.0").is_err());

        // Non-ELF panel binary is caught by the magic check.
        let not_elf = dir.join("not-elf");
        std::fs::write(&not_elf, b"#!/bin/sh\necho hi\n").unwrap();
        assert!(check_elf_magic(&not_elf).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn downgrade_detection() {
        assert!(is_downgrade("4.1.6", "4.1.5"));
        assert!(is_downgrade("4.2.0", "4.1.9"));
        assert!(!is_downgrade("4.1.6", "4.1.6")); // reinstall allowed
        assert!(!is_downgrade("4.1.6", "4.2.0"));
        assert!(is_downgrade("4.2.0", "4.2.0-rc1"));
        assert!(!is_downgrade("4.2.0-rc1", "4.2.0"));
        assert!(is_downgrade("4.2.0-rc2", "4.2.0-rc1"));
        assert!(!is_downgrade("4.2.0-rc1", "4.2.0-rc2"));
        assert_eq!(compare_versions("v4.2.0", "4.2.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("latest", "4.2.0"), None);
    }

    fn capable_inputs() -> CapabilityInputs {
        CapabilityInputs {
            is_root: false,
            current_exe_matches: true,
            frontend_dir_matches: true,
            upgrade_dir_matches_watched: true,
            upgrade_dir_writable: true,
            path_unit_exists: true,
            path_unit_active: true,
            panel_service_exists: true,
            systemctl_exists: true,
        }
    }

    #[test]
    fn capability_decision() {
        let (capable, reasons) = evaluate_capability(&capable_inputs());
        assert!(capable && reasons.is_empty());

        // Root is capable even off-layout (direct helper spawn).
        let mut inputs = capable_inputs();
        inputs.is_root = true;
        inputs.current_exe_matches = false;
        inputs.path_unit_exists = false;
        inputs.systemctl_exists = false;
        assert!(evaluate_capability(&inputs).0);

        // Missing path unit: honest reinstall hint.
        let mut inputs = capable_inputs();
        inputs.path_unit_exists = false;
        inputs.path_unit_active = false;
        let (capable, reasons) = evaluate_capability(&inputs);
        assert!(!capable);
        assert!(
            reasons.iter().any(|r| r.contains("install-panel.sh")),
            "{reasons:?}"
        );

        // Path unit present but not running.
        let mut inputs = capable_inputs();
        inputs.path_unit_active = false;
        let (capable, reasons) = evaluate_capability(&inputs);
        assert!(!capable && reasons.iter().any(|r| r.contains("未启用")));

        // Each layout item reports separately.
        let mut inputs = capable_inputs();
        inputs.current_exe_matches = false;
        inputs.frontend_dir_matches = false;
        inputs.upgrade_dir_writable = false;
        inputs.panel_service_exists = false;
        inputs.systemctl_exists = false;
        let (capable, reasons) = evaluate_capability(&inputs);
        assert!(!capable);
        assert_eq!(reasons.len(), 5, "{reasons:?}");

        // Data dir mismatch suppresses the writable complaint (the
        // watched dir is a different directory entirely).
        let mut inputs = capable_inputs();
        inputs.upgrade_dir_matches_watched = false;
        inputs.upgrade_dir_writable = false;
        let (_, reasons) = evaluate_capability(&inputs);
        assert_eq!(reasons.len(), 1, "{reasons:?}");
    }

    #[test]
    fn request_and_result_json() {
        let request = UpgradeRequest {
            version: "4.2.0".to_string(),
            package_sha256: "a".repeat(64),
            staging: "staging-0123abcd".to_string(),
            requested_at: 1_700_000_000,
            actor: "admin".to_string(),
        };
        assert_eq!(parse_request_json(&request.to_json()).unwrap(), request);

        for bad in [
            json!({"version": "../4.2.0", "packageSha256": "a".repeat(64), "staging": "staging-x", "requestedAt": 1}),
            json!({"version": "4.2.0", "packageSha256": "xyz", "staging": "staging-x", "requestedAt": 1}),
            json!({"version": "4.2.0", "packageSha256": "a".repeat(64), "staging": "../staging-x", "requestedAt": 1}),
            json!({"version": "4.2.0", "packageSha256": "a".repeat(64), "staging": "/var/lib/flyx-panel/upgrade/staging-x", "requestedAt": 1}),
            json!({"version": "4.2.0", "packageSha256": "a".repeat(64), "staging": "staging-", "requestedAt": 1}),
        ] {
            assert!(parse_request_json(&bad).is_err(), "{bad}");
        }
        assert!(valid_staging_name("staging-abc123"));
        assert!(!valid_staging_name("staging-abc/def"));
        assert!(!valid_staging_name("other-abc"));

        let result = UpgradeResult {
            status: "rolled_back".to_string(),
            version: "4.2.0".to_string(),
            message: "boom".to_string(),
            finished_at: 1_700_000_000_000,
        };
        assert_eq!(parse_result_json(&result.to_json()).unwrap(), result);
        assert!(parse_result_json(&json!({"status": "applying"})).is_none());
        assert!(parse_result_json(&json!({})).is_none());
    }

    #[test]
    fn root_marker_trust_requires_root_and_non_writable_path() {
        assert!(trusted_root_marker_file_metadata(0, 0o100600, true));
        assert!(trusted_root_marker_file_metadata(0, 0o100644, true));
        assert!(!trusted_root_marker_file_metadata(1000, 0o100600, true));
        assert!(!trusted_root_marker_file_metadata(0, 0o100660, true));
        assert!(!trusted_root_marker_file_metadata(0, 0o100646, true));
        assert!(!trusted_root_marker_file_metadata(0, 0o100600, false));
        assert!(trusted_root_marker_dir_metadata(0, 0o40750, true));
        assert!(!trusted_root_marker_dir_metadata(1000, 0o40750, true));
        assert!(!trusted_root_marker_dir_metadata(0, 0o40770, true));
        assert!(!trusted_root_marker_dir_metadata(0, 0o40750, false));
    }

    #[test]
    fn group_gid_parsing() {
        let groups = "root:x:0:\nflyx:x:998:\nwheel:x:10:flyx\n";
        assert_eq!(parse_group_gid(groups, "flyx"), Some(998));
        assert_eq!(parse_group_gid(groups, "missing"), None);
        assert_eq!(parse_group_gid("badline", "badline"), None);
    }

    #[test]
    fn root_backup_entry_validation_rejects_owner_symlink_and_size() {
        assert!(validate_root_backup_entry(0, true, false, 100, 200, "备份").is_ok());
        assert!(validate_root_backup_entry(1000, true, false, 100, 200, "备份").is_err());
        assert!(validate_root_backup_entry(0, true, true, 100, 200, "备份").is_err());
        assert!(validate_root_backup_entry(0, false, false, 100, 200, "备份").is_err());
        assert!(validate_root_backup_entry(0, true, false, 0, 200, "备份").is_err());
        assert!(validate_root_backup_entry(0, true, false, 201, 200, "备份").is_err());
    }

    #[test]
    fn health_check_parsing() {
        assert_eq!(parse_server_port("127.0.0.1:6365"), Some(6365));
        assert_eq!(parse_server_port("0.0.0.0:8080"), Some(8080));
        assert_eq!(parse_server_port("[::1]:6365"), Some(6365));
        assert_eq!(parse_server_port("[::]:443"), Some(443));
        assert_eq!(parse_server_port(":6365"), Some(6365));
        assert_eq!(parse_server_port("127.0.0.1"), None);
        assert_eq!(parse_server_port("127.0.0.1:0"), None);
        assert_eq!(parse_server_port("127.0.0.1:70000"), None);
        assert_eq!(parse_server_port(""), None);
        assert_eq!(
            health_check_url("0.0.0.0:6365").as_deref(),
            Some("http://127.0.0.1:6365/login")
        );
        assert_eq!(parse_http_status("HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(parse_http_status("HTTP/1.0 404 Not Found"), Some(404));
        assert_eq!(parse_http_status("garbage"), None);
        assert_eq!(parse_http_status(""), None);
    }

    #[test]
    fn env_passwd_and_euid_parsing() {
        let env = parse_env_file(
            "# comment\nSERVER_ADDR=127.0.0.1:6365\nDB_PATH=\"/var/lib/flyx-panel/flyx.db\"\nBAD LINE\nJWT_SECRET=abc=def\n",
        );
        assert_eq!(env.get("SERVER_ADDR").map(|s| s.as_str()), Some("127.0.0.1:6365"));
        assert_eq!(
            env.get("DB_PATH").map(|s| s.as_str()),
            Some("/var/lib/flyx-panel/flyx.db")
        );
        assert_eq!(
            parse_passwd_uid_gid("root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n", "nobody"),
            Some((65534, 65534))
        );
        assert_eq!(parse_passwd_uid_gid("root:x:0:0::/root:/bin/bash\n", "nobody"), None);
        assert_eq!(parse_euid("Name:\tflyx-panel\nUid:\t1000\t0\t0\t0\n"), Some(0));
        assert_eq!(parse_euid("Uid:\t0\t1000\t1000\t1000\n"), Some(1000));
        assert_eq!(parse_euid("Name:\tx\n"), None);
    }

    #[tokio::test]
    async fn upstream_sha_verifier_does_not_panic_inside_tokio_runtime() {
        // Regression test: previously `main` used `#[tokio::main]` and
        // `verify_package_sha_against_upstream` called `rt.block_on`
        // directly on the same thread, panicking before writing
        // `result.json` or removing `request.processing.json`.
        assert!(verify_package_sha_against_upstream("../bad", &"0".repeat(64)).is_err());
        let ok = std::thread::spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async { 42usize })
        })
        .join()
        .unwrap();
        assert_eq!(ok, 42);
    }
}
