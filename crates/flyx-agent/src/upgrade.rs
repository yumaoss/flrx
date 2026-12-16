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
use std::cmp::Ordering;
use std::io::{Read, Write};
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

/// Semver-ish ordering (release > prerelease of same core).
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
                        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                            (Ok(nx), Ok(ny)) => nx.cmp(&ny),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            _ => x.cmp(y),
                        };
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
        validate_elf_for_host(&buf)
            .map_err(|e| anyhow!("发布包中 flyx-agent 校验失败：{e}"))?;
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

fn unique_suffix() -> String {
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

/// Write via a uniquely-named temp file created with O_EXCL (never
/// follows a pre-planted symlink), fsync the file, atomically rename
/// over the destination, then fsync the directory so a crash cannot
/// leave a torn binary behind.
fn write_executable_atomic(dir: &Path, file_name: &str, bytes: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("创建目录失败: {}", dir.display()))?;
    let tmp = dir.join(format!(".{file_name}.tmp-{}", unique_suffix()));
    let write_result = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("创建临时文件失败: {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("写入失败: {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("fsync 失败: {}", tmp.display()))?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let dest = dir.join(file_name);
    if let Err(e) = std::fs::rename(&tmp, &dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("原子替换失败: {}", dest.display()));
    }
    #[cfg(unix)]
    {
        if let Ok(dir_file) = std::fs::File::open(dir) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(dest)
}

/// Run the candidate binary with `--version` before it replaces
/// anything. A binary that cannot even start (wrong interpreter,
/// missing libs, corrupt) is rejected while the old agent is still
/// intact. When `expected` is known the reported version must match.
fn smoke_test_binary(path: &Path, expected: Option<&str>) -> Result<()> {
    let mut child = std::process::Command::new(path)
        .arg("--version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("新版 agent 冒烟测试无法启动: {}", path.display()))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait().context("新版 agent 冒烟测试等待失败")? {
            Some(status) => break status,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("新版 agent --version 冒烟测试超时（10s），拒绝安装");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    let output = child
        .wait_with_output()
        .context("新版 agent 冒烟测试输出读取失败")?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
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

const WATCHDOG_SCRIPT: &str = r#"
mode="$1"; unit="$2"; target="$3"; bak="$4"; pid="$5"; shift 5
restore_file() {
  [ -f "$bak" ] || return 1
  tmp="$target.rollback.$$"
  cp "$bak" "$tmp" && chmod 755 "$tmp" && mv -f "$tmp" "$target"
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
        let unit_name = format!("flyx-upgrade-watchdog-{}", unique_suffix());
        let spawned = std::process::Command::new("systemd-run")
            .args(["--collect", "--quiet", &format!("--unit={unit_name}"), "/bin/sh", "-c", WATCHDOG_SCRIPT])
            .args(&script_args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        match spawned {
            Ok(_) => {
                info!("upgrade watchdog started via systemd-run ({mode})");
                return;
            }
            Err(e) => warn!(%e, "systemd-run watchdog failed; falling back to setsid child"),
        }
    }
    let mut cmd = std::process::Command::new("/bin/sh");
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
    upgrade_agent_with_options(raw_version, false).await
}

/// Downgrades require explicit confirmation (`allow_downgrade`),
/// enforced here on the agent as well as in the panel: an old
/// release may reintroduce fixed vulnerabilities.
pub async fn upgrade_agent_with_options(
    raw_version: &str,
    allow_downgrade: bool,
) -> Result<UpgradeOutcome> {
    let version = normalize_version(raw_version)?;
    let current = crate::config::AGENT_VERSION;
    if is_downgrade(&version, current) && !allow_downgrade {
        bail!(
            "目标版本 v{version} 低于当前版本 v{current}，降级需要显式确认（allowDowngrade），已拒绝"
        );
    }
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
    install_binary(&binary, &version, Some(&version))
}

/// Verify candidate ELF matches the running binary's ELF identity,
/// then smoke-test it from the staging dir. Nothing is replaced
/// until both pass.
fn verify_candidate(binary: &[u8], exe: &Path, expected: Option<&str>) -> Result<()> {
    validate_elf_for_host(binary)?;
    if let Ok(current) = std::fs::read(exe) {
        let (c_class, c_data, c_machine) = parse_elf_header(&current)
            .unwrap_or((2, 1, host_elf_machine().unwrap_or(0)));
        let (class, data, machine) = parse_elf_header(binary)?;
        if (class, data, machine) != (c_class, c_data, c_machine) {
            bail!(
                "新版 agent ELF 与当前二进制不一致（class={class} data={data} machine={machine}，当前 class={c_class} data={c_data} machine={c_machine}），拒绝安装"
            );
        }
    }
    let dir = staging_dir();
    let candidate_name = format!(".candidate-{}", unique_suffix());
    let candidate = write_executable_atomic(&dir, &candidate_name, binary)
        .context("写入新版 agent 候选文件失败")?;
    let result = smoke_test_binary(&candidate, expected);
    let _ = std::fs::remove_file(&candidate);
    result
}

fn install_binary(
    binary: &[u8],
    version: &str,
    expected_version: Option<&str>,
) -> Result<UpgradeOutcome> {
    let exe = std::env::current_exe().context("无法确定当前 agent 二进制路径")?;
    let exe_dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
    let exe_name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "flyx-agent".into());

    verify_candidate(binary, &exe, expected_version)?;

    // Preferred: back up + atomically replace in place.
    let in_place = (|| -> Result<PathBuf> {
        let bak = bak_path(&exe);
        let current = std::fs::read(&exe)
            .with_context(|| format!("读取当前二进制失败: {}", exe.display()))?;
        let bak_written =
            write_executable_atomic(&exe_dir, &format!("{exe_name}.bak"), &current)
                .with_context(|| format!("备份当前二进制失败: {}", bak.display()))?;
        write_executable_atomic(&exe_dir, &exe_name, binary)?;
        Ok(bak_written)
    })();

    match in_place {
        Ok(bak) => {
            info!(%version, exe = %exe.display(), "agent upgraded in place");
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
            if let Ok(current) = std::fs::read(&exe) {
                if let Ok(written) =
                    write_executable_atomic(&dir, &format!("{exe_name}.bak"), &current)
                {
                    staged_bak = written;
                }
            }
            let staged = write_executable_atomic(&dir, &exe_name, binary)
                .context("暂存新版 agent 二进制失败")?;
            schedule_restart(staged.clone(), false, staged_bak);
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
    let exe_name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "flyx-agent".into());
    let bak = bak_path(&exe);
    let staged_bak = staging_dir().join(format!("{exe_name}.bak"));
    let backup_bytes = std::fs::read(&bak)
        .or_else(|_| std::fs::read(&staged_bak))
        .map_err(|_| anyhow!("没有可回退的备份二进制（{} 不存在），请先升级一次或手动恢复", bak.display()))?;
    validate_elf_for_host(&backup_bytes)
        .map_err(|e| anyhow!("备份二进制校验失败，拒绝回退：{e}"))?;
    // Reuse install path: it backs up the current binary first, so
    // rollback is itself reversible, and smoke-tests the backup.
    let mut outcome = install_binary(&backup_bytes, "rollback", None)?;
    outcome.message = if outcome.staged {
        "已回退到备份版本（暂存运行，服务重启后回到当前版本，请手动安装暂存文件以持久化），agent 正在重启".into()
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
        assert!(!is_downgrade("4.1.0", "4.1.0"));
        assert!(!is_downgrade("4.1.1", "4.1.0"));
        assert!(!is_downgrade("4.2.0-rc.1", "4.1.0"));
        assert_eq!(compare_versions("v4.1.0", "4.1.0"), Ordering::Equal);
    }
}
