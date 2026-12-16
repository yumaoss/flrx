//! Agent self-upgrade / rollback (node upgrade feature).
//!
//! Security model: the panel only sends a version string. The agent
//! constructs the download URL itself from the fixed official repo
//! (github.com/yumaoss/flrx), fetches `checksums.txt` from the same
//! release, and refuses to install anything whose SHA-256 does not
//! match the pinned checksum. No URL, mirror, or hash is accepted
//! from the panel.
//!
//! Install strategy: back up the running binary to `<exe>.bak`, then
//! atomically rename the verified new binary over `<exe>` and restart
//! (systemd unit restart when running under systemd, otherwise exec
//! self with the original arguments).
//!
//! Sandbox caveat: the shipped systemd unit runs the agent as the
//! unprivileged `flyx-agent` user with `ProtectSystem=strict`, so
//! `/usr/local/bin` is read-only inside the namespace and the atomic
//! replace will fail there. In that case the verified binary is
//! staged under `<data_dir>/upgrade/` and exec'd from there so the
//! upgrade takes effect immediately; the response message says so
//! explicitly because a later service restart would revert to the
//! old binary until an operator installs the staged file (or the
//! unit is adjusted to make the binary path writable).

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{info, warn};

const RELEASE_REPO: &str = "yumaoss/flrx";
const MAX_BUNDLE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_AGENT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 1024 * 1024;

static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn set_data_dir(dir: PathBuf) {
    let _ = DATA_DIR.set(dir);
}

fn staging_dir() -> PathBuf {
    DATA_DIR
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("/var/lib/flyx-agent"))
        .join("upgrade")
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

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn download_capped(client: &reqwest::Client, url: &str, cap: u64) -> Result<Vec<u8>> {
    let mut resp = client
        .get(url)
        .header(reqwest::header::USER_AGENT, "flyx-agent")
        .send()
        .await
        .with_context(|| format!("下载失败: {url}"))?;
    if !resp.status().is_success() {
        bail!("下载失败: {url} 返回 HTTP {}", resp.status());
    }
    if let Some(len) = resp.content_length() {
        if len > cap {
            bail!("下载文件过大（{len} 字节，上限 {cap}）: {url}");
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("读取下载内容失败")? {
        if buf.len() as u64 + chunk.len() as u64 > cap {
            bail!("下载文件超过大小上限 {cap} 字节: {url}");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Extract `flyx-agent` from the release bundle tar.gz. Only a
/// regular file whose path ends with `target/release/flyx-agent`
/// (bundle layout) or is exactly `flyx-agent` is accepted; links
/// and oversized entries are rejected.
fn extract_agent_binary(bundle: &[u8]) -> Result<Vec<u8>> {
    let gz = flate2::read::GzDecoder::new(bundle);
    let mut archive = tar::Archive::new(gz);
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
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry
            .by_ref()
            .take(MAX_AGENT_BYTES + 1)
            .read_to_end(&mut buf)
            .context("读取发布包中 flyx-agent 失败")?;
        if buf.len() as u64 > MAX_AGENT_BYTES {
            bail!("发布包中 flyx-agent 过大，拒绝安装");
        }
        if buf.len() < 4 || &buf[..4] != b"\x7fELF" {
            bail!("发布包中 flyx-agent 不是 ELF 可执行文件，拒绝安装");
        }
        return Ok(buf);
    }
    bail!("发布包中未找到 flyx-agent 二进制")
}

fn bak_path(exe: &Path) -> PathBuf {
    let mut name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "flyx-agent".into());
    name.push_str(".bak");
    exe.with_file_name(name)
}

fn write_executable_atomic(dir: &Path, file_name: &str, bytes: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("创建目录失败: {}", dir.display()))?;
    let tmp = dir.join(format!(".{file_name}.tmp-{}", std::process::id()));
    std::fs::write(&tmp, bytes).with_context(|| format!("写入失败: {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("设置可执行权限失败: {}", tmp.display()))?;
    }
    let dest = dir.join(file_name);
    std::fs::rename(&tmp, &dest)
        .with_context(|| format!("原子替换失败: {}", dest.display()))?;
    Ok(dest)
}

/// systemd unit this process runs under, if any (from cgroup).
fn systemd_unit() -> Option<String> {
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

/// Restart into `exec_path` after a short delay so the command
/// response reaches the panel first. Under systemd with the binary
/// replaced in place, ask systemd to restart the unit; otherwise
/// exec the (possibly staged) binary with the original arguments.
fn schedule_restart(exec_path: PathBuf, in_place: bool) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        if in_place {
            if let Some(unit) = systemd_unit() {
                info!(%unit, "restarting agent via systemd after upgrade");
                let out = tokio::process::Command::new("systemctl")
                    .args(["restart", &unit])
                    .output()
                    .await;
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
    let version = normalize_version(raw_version)?;
    let arch = release_arch()?;
    let asset = asset_name(arch);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(240))
        .build()
        .context("创建下载客户端失败")?;

    // Checksums first: a missing asset line (e.g. arm64 before an
    // arm64 bundle exists) is an explicit error, never a fallback.
    let sums_url = release_url(&version, "checksums.txt");
    let sums = download_capped(&client, &sums_url, MAX_CHECKSUMS_BYTES)
        .await
        .with_context(|| format!("获取 v{version} 的 checksums.txt 失败，该版本可能不存在"))?;
    let sums_text = String::from_utf8_lossy(&sums);
    let expected = parse_checksum(&sums_text, &asset).ok_or_else(|| {
        anyhow!("v{version} 发布包不含 {asset}（{arch} 架构暂无官方发布包），无法升级")
    })?;

    let bundle_url = release_url(&version, &asset);
    let bundle = download_capped(&client, &bundle_url, MAX_BUNDLE_BYTES).await?;
    let actual = sha256_hex(&bundle);
    if actual != expected {
        bail!("SHA-256 校验失败：期望 {expected}，实际 {actual}，拒绝安装");
    }
    let binary = extract_agent_binary(&bundle)?;
    install_binary(&binary, &version)
}

fn install_binary(binary: &[u8], version: &str) -> Result<UpgradeOutcome> {
    let exe = std::env::current_exe().context("无法确定当前 agent 二进制路径")?;
    let exe_dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
    let exe_name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "flyx-agent".into());

    // Preferred: back up + atomically replace in place.
    let in_place = (|| -> Result<()> {
        let bak = bak_path(&exe);
        let current = std::fs::read(&exe)
            .with_context(|| format!("读取当前二进制失败: {}", exe.display()))?;
        write_executable_atomic(&exe_dir, &format!("{exe_name}.bak"), &current)
            .with_context(|| format!("备份当前二进制失败: {}", bak.display()))?;
        write_executable_atomic(&exe_dir, &exe_name, binary)?;
        Ok(())
    })();

    match in_place {
        Ok(()) => {
            info!(%version, exe = %exe.display(), "agent upgraded in place");
            schedule_restart(exe, true);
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
            if let Ok(current) = std::fs::read(&exe) {
                let _ = write_executable_atomic(&dir, &format!("{exe_name}.bak"), &current);
            }
            let staged = write_executable_atomic(&dir, &exe_name, binary)
                .context("暂存新版 agent 二进制失败")?;
            schedule_restart(staged.clone(), false);
            Ok(UpgradeOutcome {
                version: version.to_string(),
                message: format!(
                    "已下载并校验 v{version}，但二进制目录只读（systemd 沙箱），已暂存到 {} 并立即运行新版；服务重启后会回到旧版，请将暂存文件安装到 {} 以持久化",
                    staged.display(),
                    exe.display()
                ),
                staged: true,
            })
        }
    }
}

/// Roll back to `<exe>.bak` (or the staged backup), swapping current
/// and backup so a second rollback toggles back.
pub async fn rollback_agent() -> Result<UpgradeOutcome> {
    let exe = std::env::current_exe().context("无法确定当前 agent 二进制路径")?;
    let exe_dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
    let exe_name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "flyx-agent".into());
    let bak = bak_path(&exe);
    let staged_bak = staging_dir().join(format!("{exe_name}.bak"));
    let backup_bytes = std::fs::read(&bak)
        .or_else(|_| std::fs::read(&staged_bak))
        .map_err(|_| anyhow!("没有可回退的备份二进制（{} 不存在），请先升级一次或手动恢复", bak.display()))?;
    if backup_bytes.len() < 4 || &backup_bytes[..4] != b"\x7fELF" {
        bail!("备份二进制损坏（不是 ELF），拒绝回退");
    }
    // Reuse install path: it backs up the current binary first, so
    // rollback is itself reversible.
    let mut outcome = install_binary(&backup_bytes, "rollback")?;
    outcome.message = if outcome.staged {
        "已回退到备份版本（暂存运行，服务重启后回到当前版本，请手动安装暂存文件以持久化），agent 正在重启".into()
    } else {
        "已回退到备份版本，agent 正在重启".into()
    };
    let _ = exe_dir;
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
}
