//! Panel-side cache of official agent release packages.
//!
//! Some nodes sit behind networks that block outbound 80/443, so the
//! agent cannot download its own upgrade (or a fresh install) from
//! GitHub. For nodes flagged `download_via_panel` the panel — which
//! can reach GitHub — downloads the release package once, verifies it
//! against the release `checksums.txt`, caches it next to the panel
//! database, and serves it to the agent over the panel channel
//! (`GET /api/v1/open_api/agent/release/{version}/{file}?token=...`).
//!
//! Download tokens are stateless HMAC-style signatures (SHA-256 over a
//! domain-separated string keyed by the panel JWT secret) bound to one
//! node and one version, with a short TTL and an in-memory use limit.

use crate::config::PanelConfig;
use crate::db::{get_config_value, record_audit};
use crate::routes::helpers::extract_client_ip;
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Extension, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const RELEASE_PACKAGE_AMD64: &str = "flrx-linux-amd64.tar.gz";
pub const RELEASE_PACKAGE_ARM64: &str = "flrx-linux-arm64.tar.gz";
#[cfg(target_arch = "aarch64")]
pub const RELEASE_PACKAGE: &str = RELEASE_PACKAGE_ARM64;
#[cfg(not(target_arch = "aarch64"))]
pub const RELEASE_PACKAGE: &str = RELEASE_PACKAGE_AMD64;
pub const CHECKSUMS_FILE: &str = "checksums.txt";
pub const SIGNATURE_FILE: &str = flyx_common::release::RELEASE_SIGNATURE_FILE;

pub fn is_allowed_release_package(file: &str) -> bool {
    file == RELEASE_PACKAGE_AMD64 || file == RELEASE_PACKAGE_ARM64
}
/// TTL for upgrade download tokens.
pub const TOKEN_TTL_SECS: i64 = 900;
/// TTL for install-script download tokens (the operator may take a
/// while to paste the install command).
pub const INSTALL_TOKEN_TTL_SECS: i64 = 3600;
/// A token may fetch at most this many files (checksums + package,
/// with room for one retry of each).
pub const TOKEN_MAX_USES: u32 = 4;

const MAX_CHECKSUMS_BYTES: usize = 1024 * 1024;
const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;
const KEEP_CACHED_VERSIONS: usize = 3;
const MAX_CONCURRENT_DOWNLOADS: usize = 4;

/// Normalize a release version (`v4.1.0` -> `4.1.0`, prerelease
/// suffixes kept). Anything else — path traversal, shell metachars,
/// partial versions — is rejected. This is the single validator for
/// versions that end up in URLs and cache directory names.
pub fn normalize_version(raw: &str) -> Option<String> {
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
        return None;
    }
    match pre {
        None => Some(core.to_string()),
        Some(pre)
            if !pre.is_empty()
                && pre.len() <= 32
                && pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                && !pre.starts_with('.')
                && !pre.ends_with('.')
                && !pre.contains("..") =>
        {
            Some(format!("{core}-{pre}"))
        }
        _ => None,
    }
}

/// Validate/normalize a panel base URL of the form
/// `http://panel-ip:6365` (https also accepted): scheme + host +
/// optional port only, no userinfo, path, query or fragment. Returns
/// the URL without a trailing slash.
pub fn normalize_panel_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let url = url::Url::parse(trimmed).ok()?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }
    if url.host_str().is_none_or(|h| h.is_empty())
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return None;
    }
    Some(url.to_string().trim_end_matches('/').to_string())
}

/// The admin-configured direct panel address (`panel_direct_url`),
/// e.g. `http://203.0.113.10:6365`, that domestic agents dial
/// directly when the public https address is unreachable/blocked.
pub fn panel_direct_base(conn: &Connection) -> Option<String> {
    get_config_value(conn, "panel_direct_url")
        .and_then(|v| normalize_panel_base_url(&v))
}

/// The panel public address from the `ip` config (bare hosts are
/// assumed https), as used by the classic install flow.
pub fn panel_public_base(conn: &Connection) -> Option<String> {
    let ip = get_config_value(conn, "ip")?;
    let trimmed = ip.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Some(trimmed.to_string())
    } else {
        Some(format!("https://{trimmed}"))
    }
}

/// Base URL a `download_via_panel` node should use to reach the
/// panel: the direct address when configured, else the public one.
pub fn panel_download_base(conn: &Connection) -> Option<String> {
    panel_direct_base(conn).or_else(|| panel_public_base(conn))
}

/// Cache root: `agent-cache` next to the panel database. With an
/// in-memory DB (tests) it sits next to `agent_bin_dir` instead.
pub fn cache_dir(cfg: &PanelConfig) -> PathBuf {
    let db_path = cfg.db_path.as_os_str();
    if !db_path.is_empty() && db_path != ":memory:" {
        return match cfg.db_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("agent-cache"),
            _ => PathBuf::from("agent-cache"),
        };
    }
    match cfg.agent_bin_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("agent-cache"),
        _ if !cfg.agent_bin_dir.as_os_str().is_empty() => cfg.agent_bin_dir.join("agent-cache"),
        _ => PathBuf::from("agent-cache"),
    }
}

#[derive(Debug, Clone)]
pub struct CachedRelease {
    pub version: String,
    pub size: u64,
    pub sha256: String,
    pub cached_at: i64,
}

impl CachedRelease {
    pub fn to_json(&self) -> Value {
        json!({
            "version": self.version,
            "size": self.size,
            "sha256": self.sha256,
            "cachedAt": self.cached_at,
        })
    }
}

fn version_dir(dir: &FsPath, version: &str) -> PathBuf {
    dir.join(format!("v{version}"))
}

pub(crate) fn set_perms(path: &FsPath, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

pub(crate) fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Expected SHA-256 of `package` from a `checksums.txt` body.
/// Lines are `<sha256>  <name>` (name may carry a `*` binary marker
/// or a directory prefix; only the basename must match).
pub fn parse_checksums_for(body: &[u8], package: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(sha), Some(name)) = (fields.next(), fields.next()) else {
            continue;
        };
        let base = name.trim_start_matches('*').rsplit('/').next().unwrap_or("");
        if base == package
            && sha.len() == 64
            && sha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(sha.to_ascii_lowercase());
        }
    }
    None
}

fn parse_checksums(body: &[u8]) -> Option<String> {
    parse_checksums_for(body, RELEASE_PACKAGE)
}

/// Read the expected SHA-256 of `package` (e.g. `flrx-linux-arm64.tar.gz`)
/// from a version's cached `checksums.txt` without downloading the archive.
pub fn cached_package_sha256(state: &AppState, version: &str, package: &str) -> Option<String> {
    if !is_allowed_release_package(package) {
        return None;
    }
    let version = normalize_version(version)?;
    let checksums_path = version_dir(&cache_dir(&state.cfg), &version).join(CHECKSUMS_FILE);
    let meta = std::fs::metadata(&checksums_path).ok()?;
    if !meta.is_file() || meta.len() > MAX_CHECKSUMS_BYTES as u64 {
        return None;
    }
    let bytes = std::fs::read(&checksums_path).ok()?;
    parse_checksums_for(&bytes, package)
}

struct CacheMeta {
    cached_at: i64,
    sha256: String,
}

fn read_meta(vdir: &FsPath) -> Option<CacheMeta> {
    let raw = std::fs::read_to_string(vdir.join("meta.json")).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    let cached_at = value.get("cachedAt").and_then(|v| v.as_i64()).unwrap_or(0);
    if cached_at <= 0 {
        return None;
    }
    Some(CacheMeta {
        cached_at,
        sha256: value
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

fn mtime_secs(path: &FsPath) -> i64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Cached releases under `dir`, newest first. Reads `meta.json`
/// (falling back to checksums + file metadata); it does not re-hash
/// packages — `ensure_cached` is the integrity gate.
fn list_cached_in(dir: &FsPath) -> Vec<CachedRelease> {
    let mut items = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return items;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let Some(version) = name
            .strip_prefix('v')
            .and_then(normalize_version)
            .filter(|v| format!("v{v}") == name)
        else {
            continue;
        };
        let package = path.join(RELEASE_PACKAGE);
        let Ok(meta) = std::fs::metadata(&package) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 {
            continue;
        }
        let (sha256, cached_at) = match read_meta(&path) {
            Some(m) if m.sha256.len() == 64 => (m.sha256, m.cached_at),
            _ => {
                let checksums_path = path.join(CHECKSUMS_FILE);
                let sha = std::fs::metadata(&checksums_path)
                    .ok()
                    .filter(|m| m.len() <= MAX_CHECKSUMS_BYTES as u64)
                    .and_then(|_| std::fs::read(&checksums_path).ok())
                    .and_then(|b| parse_checksums(&b))
                    .unwrap_or_default();
                (sha, mtime_secs(&package))
            }
        };
        items.push(CachedRelease {
            version,
            size: meta.len(),
            sha256,
            cached_at,
        });
    }
    items.sort_by(|a, b| {
        b.cached_at
            .cmp(&a.cached_at)
            .then_with(|| b.version.cmp(&a.version))
    });
    items
}

pub fn list_cached(state: &AppState) -> Vec<CachedRelease> {
    list_cached_in(&cache_dir(&state.cfg))
}

/// Drop all but the newest `KEEP_CACHED_VERSIONS` version dirs,
/// always keeping `keep_version` (the one just ensured, even when an
/// admin refreshes an old release for a rollback).
fn prune_cache(dir: &FsPath, keep_version: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut versions: Vec<(i64, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let Some(version) = name
            .strip_prefix('v')
            .and_then(normalize_version)
            .filter(|v| format!("v{v}") == name)
        else {
            continue;
        };
        let cached_at = read_meta(&path)
            .map(|m| m.cached_at)
            .unwrap_or_else(|| mtime_secs(&path));
        versions.push((cached_at, version, path));
    }
    if versions.len() <= KEEP_CACHED_VERSIONS {
        return;
    }
    versions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let others_to_keep = if versions.iter().any(|(_, v, _)| v == keep_version) {
        KEEP_CACHED_VERSIONS - 1
    } else {
        KEEP_CACHED_VERSIONS
    };
    let mut kept_others = 0usize;
    for (_, version, path) in versions {
        if version == keep_version {
            continue;
        }
        if kept_others < others_to_keep {
            kept_others += 1;
            continue;
        }
        if let Err(e) = std::fs::remove_dir_all(&path) {
            tracing::warn!(path = %path.display(), error = %e, "failed to prune old agent release cache");
        }
    }
}

pub(crate) async fn sha256_file(path: &FsPath) -> Option<String> {
    let mut file = tokio::fs::File::open(path).await.ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = file.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// A cache entry is only trusted when the package on disk hashes to
/// exactly what its `checksums.txt` promises.
async fn valid_cached_entry_for(
    dir: &FsPath,
    version: &str,
    package_name: &str,
) -> Option<CachedRelease> {
    let vdir = version_dir(dir, version);
    let checksums_path = vdir.join(CHECKSUMS_FILE);
    if tokio::fs::metadata(&checksums_path).await.ok()?.len() > MAX_CHECKSUMS_BYTES as u64 {
        return None;
    }
    let checksums = tokio::fs::read(&checksums_path).await.ok()?;
    let sig_path = vdir.join(SIGNATURE_FILE);
    if tokio::fs::metadata(&sig_path).await.ok()?.len() > 4096 {
        return None;
    }
    let sig = tokio::fs::read(&sig_path).await.ok()?;
    flyx_common::release::verify_release_checksums_for_version(&checksums, &sig, version).ok()?;
    let expected = parse_checksums_for(&checksums, package_name)?;
    let package = vdir.join(package_name);
    let meta = tokio::fs::metadata(&package).await.ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_PACKAGE_BYTES {
        return None;
    }
    let actual = sha256_file(&package).await?;
    if actual != expected {
        return None;
    }
    let cached_at = read_meta(&vdir)
        .map(|m| m.cached_at)
        .unwrap_or_else(|| mtime_secs(&package));
    Some(CachedRelease {
        version: version.to_string(),
        size: meta.len(),
        sha256: actual,
        cached_at,
    })
}

fn version_lock(key: String) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = locks.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(key)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Ensure the official release package for `version` is cached and
/// hash-verified, downloading it from GitHub when needed. Concurrent
/// calls for the same version share one download. On any failure the
/// error is explicit and no unverified package is left in place.
pub async fn ensure_cached(state: &AppState, version: &str) -> Result<CachedRelease, String> {
    ensure_cached_package(state, version, RELEASE_PACKAGE).await
}

pub async fn ensure_cached_package(
    state: &AppState,
    version: &str,
    package_name: &str,
) -> Result<CachedRelease, String> {
    if !is_allowed_release_package(package_name) {
        return Err(format!("不支持的发布包文件名: {package_name}"));
    }
    let version = normalize_version(version)
        .ok_or_else(|| format!("版本号格式无效: {version}"))?;
    let dir = cache_dir(&state.cfg);
    // Serialize per (cache dir, version): a batch upgrade of many
    // panel-channel nodes must not stampede GitHub with duplicates.
    let lock = version_lock(format!("{}|{version}", dir.display()));
    let _guard = lock.lock().await;

    let vdir = version_dir(&dir, &version);
    tokio::fs::create_dir_all(&vdir)
        .await
        .map_err(|e| format!("创建 agent 发布包缓存目录失败 {}: {e}", vdir.display()))?;
    set_perms(&dir, 0o700);
    set_perms(&vdir, 0o700);

    if let Some(entry) = valid_cached_entry_for(&dir, &version, package_name).await {
        for name in [package_name, CHECKSUMS_FILE, SIGNATURE_FILE, "meta.json"] {
            set_perms(&vdir.join(name), 0o600);
        }
        prune_cache(&dir, &version);
        return Ok(entry);
    }

    // Only remove the requested package if corrupt/missing; keep any
    // already-verified companion architecture package intact.
    let _ = tokio::fs::remove_file(vdir.join(package_name)).await;

    let base = format!("https://github.com/yumaoss/flrx/releases/download/v{version}");
    // The shared client is no_proxy with a public-only resolver and
    // redirect screening (see state.rs); per-request timeouts below
    // override its 30s default for the large package body.
    let mut checksums_resp = state
        .http
        .get(format!("{base}/{CHECKSUMS_FILE}"))
        .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(60))
        .send()
        .await
        .map_err(|e| format!("面板下载 v{version} checksums.txt 失败：无法连接 GitHub（{e}）"))?;
    if !checksums_resp.status().is_success() {
        return Err(format!(
            "面板下载 v{version} checksums.txt 失败：GitHub 返回 HTTP {}（该版本可能不存在）",
            checksums_resp.status()
        ));
    }
    if checksums_resp
        .content_length()
        .is_some_and(|n| n > MAX_CHECKSUMS_BYTES as u64)
    {
        return Err(format!("v{version} checksums.txt 过大，拒绝缓存"));
    }
    let mut checksums: Vec<u8> = Vec::new();
    while let Some(chunk) = checksums_resp
        .chunk()
        .await
        .map_err(|e| format!("面板读取 v{version} checksums.txt 失败（{e}）"))?
    {
        if checksums.len().saturating_add(chunk.len()) > MAX_CHECKSUMS_BYTES {
            return Err(format!("v{version} checksums.txt 过大，拒绝缓存"));
        }
        checksums.extend_from_slice(&chunk);
    }
    // Fetch and verify the detached Ed25519 signature before trusting
    // any hash in checksums.txt.
    let mut sig_resp = state
        .http
        .get(format!("{base}/{SIGNATURE_FILE}"))
        .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(60))
        .send()
        .await
        .map_err(|e| format!("面板下载 v{version} {SIGNATURE_FILE} 失败：无法连接 GitHub（{e}）"))?;
    if !sig_resp.status().is_success() {
        return Err(format!(
            "面板下载 v{version} {SIGNATURE_FILE} 失败：GitHub 返回 HTTP {}（发布清单未签名，拒绝缓存）",
            sig_resp.status()
        ));
    }
    if sig_resp.content_length().is_some_and(|n| n > 4096) {
        return Err(format!("v{version} {SIGNATURE_FILE} 过大，拒绝缓存"));
    }
    let mut signature: Vec<u8> = Vec::new();
    while let Some(chunk) = sig_resp
        .chunk()
        .await
        .map_err(|e| format!("面板读取 v{version} {SIGNATURE_FILE} 失败（{e}）"))?
    {
        if signature.len().saturating_add(chunk.len()) > 4096 {
            return Err(format!("v{version} {SIGNATURE_FILE} 过大，拒绝缓存"));
        }
        signature.extend_from_slice(&chunk);
    }
    flyx_common::release::verify_release_checksums_for_version(&checksums, &signature, &version)
        .map_err(|e| format!("v{version} 发布清单签名/版本校验失败，拒绝缓存: {e}"))?;
    let expected_sha = parse_checksums_for(&checksums, package_name).ok_or_else(|| {
        format!("v{version} checksums.txt 中缺少 {package_name} 的 SHA-256，拒绝缓存")
    })?;

    let tmp_package = vdir.join(format!(".tmp-package-{}", random_hex(8)));
    let download_result = download_package(state, &base, &version, package_name, &tmp_package).await;
    let (size, actual_sha) = match download_result {
        Ok(v) => v,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_package).await;
            return Err(e);
        }
    };
    if actual_sha != expected_sha {
        let _ = tokio::fs::remove_file(&tmp_package).await;
        return Err(format!(
            "v{version} 发布包 SHA-256 校验失败（期望 {expected_sha}，实际 {actual_sha}），已丢弃，不缓存坏包"
        ));
    }

    let entry = CachedRelease {
        version: version.clone(),
        size,
        sha256: actual_sha,
        cached_at: Utc::now().timestamp(),
    };
    let tmp_checksums = vdir.join(format!(".tmp-checksums-{}", random_hex(8)));
    let tmp_sig = vdir.join(format!(".tmp-sig-{}", random_hex(8)));
    let tmp_meta = vdir.join(format!(".tmp-meta-{}", random_hex(8)));
    let write_meta = package_name == RELEASE_PACKAGE || !vdir.join("meta.json").exists();
    let meta_json = json!({
        "version": entry.version,
        "size": entry.size,
        "sha256": entry.sha256,
        "cachedAt": entry.cached_at,
    })
    .to_string();
    let write_result = async {
        tokio::fs::write(&tmp_checksums, &checksums).await?;
        tokio::fs::write(&tmp_sig, &signature).await?;
        set_perms(&tmp_package, 0o600);
        set_perms(&tmp_checksums, 0o600);
        set_perms(&tmp_sig, 0o600);
        tokio::fs::rename(&tmp_checksums, vdir.join(CHECKSUMS_FILE)).await?;
        tokio::fs::rename(&tmp_sig, vdir.join(SIGNATURE_FILE)).await?;
        if write_meta {
            tokio::fs::write(&tmp_meta, meta_json.as_bytes()).await?;
            set_perms(&tmp_meta, 0o600);
            tokio::fs::rename(&tmp_meta, vdir.join("meta.json")).await?;
        }
        // Package lands last: its presence marks a complete entry.
        tokio::fs::rename(&tmp_package, vdir.join(package_name)).await?;
        Ok::<(), std::io::Error>(())
    }
    .await;
    if let Err(e) = write_result {
        for tmp in [&tmp_package, &tmp_checksums, &tmp_sig, &tmp_meta] {
            let _ = tokio::fs::remove_file(tmp).await;
        }
        return Err(format!("写入 agent 发布包缓存失败 {}: {e}", vdir.display()));
    }

    prune_cache(&dir, &version);
    tracing::info!(
        version = %entry.version,
        package = package_name,
        size = entry.size,
        "agent release package cached on panel"
    );
    Ok(entry)
}

/// Stream the package to `tmp_path`, hashing as it arrives and
/// refusing bodies over the cap while reading (not after).
async fn download_package(
    state: &AppState,
    base: &str,
    version: &str,
    package_name: &str,
    tmp_path: &FsPath,
) -> Result<(u64, String), String> {
    let mut resp = state
        .http
        .get(format!("{base}/{package_name}"))
        .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(600))
        .send()
        .await
        .map_err(|e| format!("面板下载 v{version} 发布包失败：无法连接 GitHub（{e}）"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "面板下载 v{version} 发布包失败：GitHub 返回 HTTP {}（该版本可能不存在）",
            resp.status()
        ));
    }
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_PACKAGE_BYTES)
    {
        return Err(format!("v{version} 发布包超过 256MiB 上限，拒绝缓存"));
    }
    let mut file = tokio::fs::File::create(tmp_path)
        .await
        .map_err(|e| format!("创建缓存临时文件失败 {}: {e}", tmp_path.display()))?;
    set_perms(tmp_path, 0o600);
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("面板读取 v{version} 发布包失败（{e}）"))?
    {
        total = total.saturating_add(chunk.len() as u64);
        if total > MAX_PACKAGE_BYTES {
            return Err(format!("v{version} 发布包超过 256MiB 上限，拒绝缓存"));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|e| format!("写入缓存临时文件失败 {}: {e}", tmp_path.display()))?;
    }
    file.flush()
        .await
        .map_err(|e| format!("写入缓存临时文件失败 {}: {e}", tmp_path.display()))?;
    let _ = file.sync_all().await;
    if total == 0 {
        return Err(format!("v{version} 发布包为空，拒绝缓存"));
    }
    let sha = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((total, sha))
}

// ---------------------------------------------------------------------------
// Download tokens: {nodeId}.{exp}.{nonce}.{sig}
// sig = sha256hex("flyx-agent-dl-v1:{nodeId}:{exp}:{nonce}:{version}:{jwt_secret}")
// ---------------------------------------------------------------------------

pub fn issue_download_token(
    secret: &str,
    node_id: i64,
    version: &str,
    ttl_secs: i64,
    now_secs: i64,
) -> String {
    let version = normalize_version(version).unwrap_or_else(|| version.trim().to_string());
    let exp = now_secs + ttl_secs.max(1);
    let nonce = random_hex(16);
    let sig = flyx_common::crypto::sha256_hex(
        format!("flyx-agent-dl-v1:{node_id}:{exp}:{nonce}:{version}:{secret}").as_bytes(),
    );
    format!("{node_id}.{exp}.{nonce}.{sig}")
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    Invalid,
    Expired,
}

/// Verify a token's signature, node/version binding and expiry.
/// Returns `(node_id, exp)`; use-count limiting is separate
/// (`consume_download_token`) so a 404/429 before serving does not
/// burn one of the token's uses.
pub fn verify_download_token(
    secret: &str,
    token: &str,
    version: &str,
    now_secs: i64,
) -> Result<(i64, i64), TokenError> {
    let version = normalize_version(version).ok_or(TokenError::Invalid)?;
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 4 {
        return Err(TokenError::Invalid);
    }
    let node_id: i64 = parts[0].parse().map_err(|_| TokenError::Invalid)?;
    let exp: i64 = parts[1].parse().map_err(|_| TokenError::Invalid)?;
    // Reject non-canonical encodings like `+7` or `007` so the raw token
    // string cannot mint distinct keys in `token_uses` for the same signature.
    if parts[0] != node_id.to_string() || parts[1] != exp.to_string() {
        return Err(TokenError::Invalid);
    }
    let nonce = parts[2];
    let sig = parts[3];
    if node_id <= 0
        || !(8..=64).contains(&nonce.len())
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || sig.len() != 64
        || !sig.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(TokenError::Invalid);
    }
    let expected = flyx_common::crypto::sha256_hex(
        format!("flyx-agent-dl-v1:{node_id}:{exp}:{nonce}:{version}:{secret}").as_bytes(),
    );
    // Constant-time compare over equal-length hex strings.
    let sig_ok = sig
        .bytes()
        .zip(expected.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0;
    if !sig_ok {
        return Err(TokenError::Invalid);
    }
    if exp < now_secs {
        return Err(TokenError::Expired);
    }
    // Panel-issued TTLs are 900s/3600s; anything far beyond that was
    // not minted by the current issuance paths.
    if exp > now_secs + INSTALL_TOKEN_TTL_SECS + 300 {
        return Err(TokenError::Invalid);
    }
    Ok((node_id, exp))
}

fn token_uses() -> &'static Mutex<HashMap<String, (u32, i64)>> {
    static USES: OnceLock<Mutex<HashMap<String, (u32, i64)>>> = OnceLock::new();
    USES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record one use of a verified token; false once it has been used
/// `TOKEN_MAX_USES` times. Counts live in memory only — a panel
/// restart resets them, but tokens expire within the hour anyway.
pub fn consume_download_token(token: &str, exp: i64, now_secs: i64) -> bool {
    let mut guard = token_uses().lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, (_, e)| *e >= now_secs);
    if let Some((count, _)) = guard.get_mut(token) {
        if *count >= TOKEN_MAX_USES {
            return false;
        }
        *count += 1;
        return true;
    }
    if guard.len() >= 4096 {
        if let Some(oldest) = guard
            .iter()
            .min_by_key(|(_, (_, e))| *e)
            .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
    }
    guard.insert(token.to_string(), (1, exp));
    true
}

// ---------------------------------------------------------------------------
// GET /api/v1/open_api/agent/release/{version}/{file}?token=...
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ReleaseDownloadQuery {
    #[serde(default)]
    pub token: String,
}

fn download_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DOWNLOADS)))
}

pub async fn agent_release_download(
    State(state): State<AppState>,
    Path((version_raw, file)): Path<(String, String)>,
    Query(query): Query<ReleaseDownloadQuery>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit_ns("agent_dl_ip", &client_ip, 30, 60)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, "请求过于频繁，请稍后再试").into_response();
    }
    // Whitelists first: version and file become path components.
    let Some(version) = normalize_version(&version_raw) else {
        return (StatusCode::BAD_REQUEST, "版本号格式无效").into_response();
    };
    if !is_allowed_release_package(&file) && file != CHECKSUMS_FILE && file != SIGNATURE_FILE {
        return (StatusCode::NOT_FOUND, "文件不存在").into_response();
    }
    let token = query.token.trim().to_string();
    if token.is_empty() || token.len() > 256 {
        return (StatusCode::FORBIDDEN, "下载令牌无效").into_response();
    }
    let now = Utc::now().timestamp();
    let (node_id, exp) = match verify_download_token(&state.jwt_secret, &token, &version, now) {
        Ok(v) => v,
        Err(TokenError::Expired) => {
            return (StatusCode::FORBIDDEN, "下载令牌已过期，请重新下发升级/安装").into_response();
        }
        Err(TokenError::Invalid) => {
            return (StatusCode::FORBIDDEN, "下载令牌无效").into_response();
        }
    };
    // The token is bound to a node that must still exist and still be
    // on the panel channel; turning the flag off revokes downloads.
    let node_via_panel: Option<bool> = state.db.get().ok().and_then(|conn| {
        conn.query_row(
            "SELECT COALESCE(download_via_panel, 0) FROM node WHERE id = ?1",
            params![node_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten()
        .map(|v| v != 0)
    });
    if node_via_panel != Some(true) {
        return (StatusCode::FORBIDDEN, "节点不存在或未开启面板下载通道").into_response();
    }

    let path = version_dir(&cache_dir(&state.cfg), &version).join(&file);
    // Lazily cache companion architecture (e.g. arm64 node served by an amd64
    // panel, or vice versa) on first request when the release already exists.
    if !path.is_file()
        && (is_allowed_release_package(&file)
            || file == CHECKSUMS_FILE
            || file == SIGNATURE_FILE)
    {
        let package_for_fetch = if is_allowed_release_package(&file) {
            file.as_str()
        } else {
            RELEASE_PACKAGE
        };
        if let Err(e) = ensure_cached_package(&state, &version, package_for_fetch).await {
            return (
                StatusCode::BAD_GATEWAY,
                format!("面板拉取 {file} 缓存失败: {e}"),
            )
                .into_response();
        }
    }
    let Ok(opened) = tokio::fs::File::open(&path).await else {
        return (
            StatusCode::NOT_FOUND,
            "发布包尚未在面板缓存，请先在面板刷新 agent 缓存后重试",
        )
            .into_response();
    };
    let Ok(permit) = download_semaphore().clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "面板下载并发已满，请稍后重试",
        )
            .into_response();
    };
    if !consume_download_token(&token, exp, now) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "下载令牌使用次数已达上限，请重新下发升级/安装",
        )
            .into_response();
    }
    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            0,
            "agent-download",
            "node.agent_release_downloaded",
            &client_ip,
            &format!("node_id={node_id} version={version} file={file}"),
        );
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        if file == CHECKSUMS_FILE {
            "text/plain; charset=utf-8"
        } else if file == SIGNATURE_FILE {
            "application/octet-stream"
        } else {
            "application/gzip"
        }
        .parse()
        .unwrap(),
    );
    if let Ok(meta) = opened.metadata().await {
        if let Ok(val) = meta.len().to_string().parse() {
            resp_headers.insert(header::CONTENT_LENGTH, val);
        }
    }
    if let Ok(val) = format!("attachment; filename=\"{file}\"").parse() {
        resp_headers.insert(header::CONTENT_DISPOSITION, val);
    }
    // The semaphore permit rides along in the stream state so the
    // concurrency cap covers the whole body transfer, not just setup.
    let stream = futures_util::stream::unfold((opened, permit), |(mut f, permit)| async move {
        let mut buf = vec![0u8; 65_536];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((
                    Ok::<_, std::io::Error>(axum::body::Bytes::from(buf)),
                    (f, permit),
                ))
            }
            Err(e) => Some((Err(e), (f, permit))),
        }
    });
    (
        StatusCode::OK,
        resp_headers,
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_binds_node_and_version() {
        let now = 1_700_000_000;
        let token = issue_download_token("secret", 7, "4.1.0", TOKEN_TTL_SECS, now);
        assert_eq!(
            verify_download_token("secret", &token, "4.1.0", now + 10),
            Ok((7, now + TOKEN_TTL_SECS))
        );
        // v-prefixed version in the path normalizes to the same binding.
        assert!(verify_download_token("secret", &token, "v4.1.0", now + 10).is_ok());
        // Another version: signature no longer matches.
        assert_eq!(
            verify_download_token("secret", &token, "4.2.0", now + 10),
            Err(TokenError::Invalid)
        );
        // Tampered node id: signature no longer matches.
        let tampered = token.replacen("7.", "8.", 1);
        assert_eq!(
            verify_download_token("secret", &tampered, "4.1.0", now + 10),
            Err(TokenError::Invalid)
        );
        // Wrong secret / garbage shapes.
        assert_eq!(
            verify_download_token("other", &token, "4.1.0", now + 10),
            Err(TokenError::Invalid)
        );
        for bad in ["", "1.2.3", "x.y.z.w", "7.9999999999.short.abc"] {
            assert_eq!(
                verify_download_token("secret", bad, "4.1.0", now),
                Err(TokenError::Invalid),
                "{bad}"
            );
        }
    }

    #[test]
    fn token_expiry_and_use_limit() {
        let now = 1_700_000_000;
        let token = issue_download_token("secret", 3, "4.1.0-rc", TOKEN_TTL_SECS, now);
        assert!(verify_download_token("secret", &token, "4.1.0-rc", now + TOKEN_TTL_SECS).is_ok());
        assert_eq!(
            verify_download_token("secret", &token, "4.1.0-rc", now + TOKEN_TTL_SECS + 1),
            Err(TokenError::Expired)
        );
        let exp = now + TOKEN_TTL_SECS;
        for _ in 0..TOKEN_MAX_USES {
            assert!(consume_download_token(&token, exp, now));
        }
        assert!(!consume_download_token(&token, exp, now));
        assert!(!consume_download_token(&token, exp, now));
    }

    #[test]
    fn version_and_panel_url_validation() {
        assert_eq!(normalize_version("v4.1.0").as_deref(), Some("4.1.0"));
        assert_eq!(normalize_version("4.1.0-rc").as_deref(), Some("4.1.0-rc"));
        for bad in ["", "4.1", "../4.1.0", "4.1.0/x", "latest", "4.1.0;id"] {
            assert_eq!(normalize_version(bad), None, "{bad}");
        }
        assert_eq!(
            normalize_panel_base_url("http://203.0.113.10:6365/").as_deref(),
            Some("http://203.0.113.10:6365")
        );
        assert_eq!(
            normalize_panel_base_url("https://panel.example.com").as_deref(),
            Some("https://panel.example.com")
        );
        for bad in [
            "",
            "203.0.113.10:6365",
            "ftp://203.0.113.10",
            "http://user:pw@203.0.113.10:6365",
            "http://203.0.113.10:6365/path",
            "http://203.0.113.10:6365/?x=1",
            "http://203.0.113.10:6365/#frag",
            "http://203.0.113.10:6365;id",
        ] {
            assert_eq!(normalize_panel_base_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn checksums_parsing() {
        let sha_amd = "a".repeat(64);
        let sha_arm = "b".repeat(64);
        let body = format!("{sha_amd}  flrx-linux-amd64.tar.gz\n{sha_arm}  flrx-linux-arm64.tar.gz\n");
        assert_eq!(
            parse_checksums_for(body.as_bytes(), RELEASE_PACKAGE_AMD64).as_deref(),
            Some(sha_amd.as_str())
        );
        assert_eq!(
            parse_checksums_for(body.as_bytes(), RELEASE_PACKAGE_ARM64).as_deref(),
            Some(sha_arm.as_str())
        );
        let starred = format!("{} *{RELEASE_PACKAGE}\n", "C".repeat(64));
        assert_eq!(
            parse_checksums(starred.as_bytes()).as_deref(),
            Some("c".repeat(64).as_str())
        );
        assert_eq!(parse_checksums(b"deadbeef  flrx-linux-amd64.tar.gz\n"), None);
        assert_eq!(parse_checksums(b""), None);
    }

    #[test]
    fn cache_dir_locations() {
        let mut cfg = PanelConfig {
            addr: String::new(),
            db_path: PathBuf::new(),
            jwt_secret: String::new(),
            frontend_dir: PathBuf::new(),
            builtin_status_theme_dir: PathBuf::new(),
            status_themes_dir: PathBuf::new(),
            version: String::new(),
            agent_bin_dir: PathBuf::new(),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        cfg.db_path = PathBuf::from("/srv/flyx/data/flyx.db");
        assert_eq!(cache_dir(&cfg), PathBuf::from("/srv/flyx/data/agent-cache"));
        cfg.db_path = PathBuf::from(":memory:");
        cfg.agent_bin_dir = PathBuf::from("/srv/flyx/data/agent-bin");
        assert_eq!(cache_dir(&cfg), PathBuf::from("/srv/flyx/data/agent-cache"));
        cfg.agent_bin_dir = PathBuf::from("agent-bin");
        assert_eq!(cache_dir(&cfg), PathBuf::from("agent-bin/agent-cache"));
    }

    #[test]
    fn prune_keeps_newest_three_and_requested() {
        let root = std::env::temp_dir().join(format!(
            "flyx-agent-cache-test-{}-{}",
            std::process::id(),
            random_hex(4)
        ));
        for (version, cached_at) in [
            ("4.0.0", 100),
            ("4.1.0", 200),
            ("4.2.0", 300),
            ("4.3.0", 400),
            ("4.4.0", 500),
        ] {
            let vdir = version_dir(&root, version);
            std::fs::create_dir_all(&vdir).unwrap();
            std::fs::write(vdir.join(RELEASE_PACKAGE), b"pkg").unwrap();
            std::fs::write(
                vdir.join("meta.json"),
                json!({"version": version, "size": 3, "sha256": "a".repeat(64), "cachedAt": cached_at})
                    .to_string(),
            )
            .unwrap();
        }
        // Refreshing the oldest keeps it plus the two newest.
        prune_cache(&root, "4.0.0");
        let kept: Vec<String> = list_cached_in(&root).into_iter().map(|i| i.version).collect();
        assert_eq!(kept, vec!["4.4.0", "4.3.0", "4.0.0"]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
