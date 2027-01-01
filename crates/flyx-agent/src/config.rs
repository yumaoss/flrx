use clap::Parser;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_CONFIG_PATH: &str = "/etc/flyx-agent/config.json";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/flyx-agent";

#[derive(Debug, Parser)]
#[command(name = "flyx-agent", version = AGENT_VERSION, about = "FLYX Rust Agent (kernel-mode nftables)")]
pub struct Cli {
    /// Panel address (host:port or URL)
    #[arg(short = 'a', long = "addr", env = "FLYX_PANEL_ADDR")]
    pub addr: Option<String>,

    /// Node secret token. Prefer --secret-file, FLYX_SECRET, or the
    /// config file: a value on the command line is visible in
    /// /proc/<pid>/cmdline and shell history.
    #[arg(short = 's', long = "secret", env = "FLYX_SECRET")]
    pub secret: Option<String>,

    /// File containing the node secret (first line). Takes precedence
    /// over --secret/FLYX_SECRET; keep it 0600.
    #[arg(long = "secret-file", env = "FLYX_SECRET_FILE")]
    pub secret_file: Option<PathBuf>,

    /// WebSocket scheme: ws or wss
    #[arg(long = "scheme", env = "FLYX_SCHEME")]
    pub scheme: Option<String>,

    /// Config JSON file path
    #[arg(short = 'c', long = "config", default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Persistent agent state & kernel data directory
    #[arg(short = 'd', long = "data-dir", env = "FLYX_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Allow plaintext ws:// connection to non-loopback panel hosts
    #[arg(long = "allow-insecure-ws", env = "FLYX_ALLOW_INSECURE_WS", default_value_t = false)]
    pub allow_insecure_ws: bool,

    /// Local policy: allow agent forwards/probes to RFC1918/ULA private targets
    /// when the panel also requests it (M5). Proxy-kernel outbound connections
    /// to RFC1918/ULA remain blocked by default (see allow_kernel_private_egress).
    /// Metadata/loopback/link-local targets are always rejected regardless of
    /// this setting.
    #[arg(long = "allow-private-targets", env = "FLYX_ALLOW_PRIVATE_TARGETS", default_value_t = false)]
    pub allow_private_targets: bool,

    /// Local policy: allow proxy kernels (sing-box/xray/snell/mieru) to
    /// initiate NEW outbound connections to RFC1918/ULA private addresses.
    /// Inbound replies to private peers (e.g. IX/VPC entry forwarding into a
    /// local inbound) are always allowed regardless of this setting, while
    /// metadata/loopback/link-local targets are always rejected.
    #[arg(
        long = "allow-kernel-private-egress",
        env = "FLYX_ALLOW_KERNEL_PRIVATE_EGRESS",
        default_value_t = false
    )]
    pub allow_kernel_private_egress: bool,

    /// Extra kernel/geodata download hosts (comma-separated host or
    /// host:port) explicitly allowed in addition to the official
    /// release hosts. Needed for admin-configured download mirrors;
    /// panel-supplied URLs to any other host are refused.
    #[arg(long = "download-hosts", env = "FLYX_DOWNLOAD_HOSTS")]
    pub download_hosts: Option<String>,
}

/// Effective runtime private-target policy (M5). Read by probe/nft_forward
/// so a panel request field alone can never authorize reaching the node's
/// LAN.
static ALLOW_PRIVATE_TARGETS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Local administrator approval for private-target access, loaded from the
/// agent config/CLI at startup (or a root-owned local marker). The panel may
/// turn the effective policy OFF at runtime, but may only turn it ON when
/// this local approval exists — a compromised panel cannot grant itself LAN
/// access or persist an enable into the agent config.
static LOCAL_ALLOW_PRIVATE_TARGETS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Root-owned local opt-in marker for private-target access. Created by the
/// node administrator (e.g. `sudo install -m 600 -o root -g root /dev/null
/// /etc/flyx-agent/allow-private-targets`) to let the panel enable the
/// runtime policy without editing config.json.
const PRIVATE_TARGETS_MARKER_PATH: &str = "/etc/flyx-agent/allow-private-targets";

/// Serializes tests that flip the process-global private-target policy
/// with probe tests asserting the default-off behavior.
#[cfg(test)]
pub(crate) static POLICY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn reset_allow_private_targets_for_test() {
    ALLOW_PRIVATE_TARGETS.store(false, std::sync::atomic::Ordering::Relaxed);
    LOCAL_ALLOW_PRIVATE_TARGETS.store(false, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn set_local_private_policy_for_test(allow: bool) {
    LOCAL_ALLOW_PRIVATE_TARGETS.store(allow, std::sync::atomic::Ordering::Relaxed);
}

/// Agent-local proxy-kernel private egress policy, set once from config
/// at startup. Kept separate from `ALLOW_PRIVATE_TARGETS` so enabling
/// agent forwarding/probing over a private IX/VPC interconnect does not
/// let proxy landing clients initiate connections to or scan private IPs.
static ALLOW_KERNEL_PRIVATE_EGRESS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Agent-local download host allowlist additions (mirror hosts),
/// set once from config at startup. A panel request alone can never
/// widen where kernel binaries are fetched from.
static DOWNLOAD_HOSTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
static CONFIG_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub fn download_hosts() -> &'static [String] {
    DOWNLOAD_HOSTS.get_or_init(Vec::new)
}

/// Parse a comma/space separated host list into normalized
/// `host` / `host:port` entries. Invalid entries are dropped with
/// the valid ones kept (a typo must not widen or break the list).
pub fn parse_download_hosts(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let e = entry.trim().trim_end_matches('/').to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        let (host, port_ok) = match e.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => {
                (h.to_string(), p.parse::<u16>().is_ok_and(|v| v != 0))
            }
            _ => (e.clone(), true),
        };
        let host_ok = !host.is_empty()
            && (!host.contains(':') || (host.starts_with('[') && host.ends_with(']')))
            && host.len() <= 253
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':'));
        if host_ok && port_ok && !out.contains(&e) {
            out.push(e);
        }
    }
    out
}

pub fn allow_private_targets() -> bool {
    ALLOW_PRIVATE_TARGETS.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn trusted_local_policy_file_metadata(uid: u32, mode: u32, is_file: bool) -> bool {
    is_file && uid == 0 && mode & 0o022 == 0
}

pub(crate) fn trusted_local_policy_dir_metadata(uid: u32, mode: u32, is_dir: bool) -> bool {
    is_dir && uid == 0 && mode & 0o022 == 0
}

/// Whether `path` is a root-owned, non-group/other-writable regular file
/// inside a root-owned directory that is likewise not writable by group
/// or others. Local policy approvals (allow-private marker, node-local
/// config.json) must not be replaceable by the unprivileged agent or any
/// other non-root user even when an install predates the root-owned
/// config baseline.
pub(crate) fn local_policy_file_is_trusted(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(dir_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if !trusted_local_policy_dir_metadata(
        dir_meta.uid(),
        dir_meta.mode(),
        dir_meta.file_type().is_dir(),
    ) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    trusted_local_policy_file_metadata(meta.uid(), meta.mode(), meta.file_type().is_file())
}

fn private_targets_marker_present() -> bool {
    local_policy_file_is_trusted(Path::new(PRIVATE_TARGETS_MARKER_PATH))
}

/// Apply a panel-requested runtime `allow_private_targets` change.
/// Disabling is always allowed; enabling requires local administrator
/// approval (config/CLI at startup or the root-owned marker file). Remote
/// changes are never persisted into config.json.
pub fn set_allow_private_targets_from_panel(allow: bool) -> anyhow::Result<()> {
    if allow
        && !LOCAL_ALLOW_PRIVATE_TARGETS.load(std::sync::atomic::Ordering::Relaxed)
        && !private_targets_marker_present()
    {
        anyhow::bail!(
            "本地策略 allow_private_targets 未授权：面板不能远程开启内网转发/探测；请由节点管理员在本地 config.json/启动参数开启，或创建 root 所有的 {PRIVATE_TARGETS_MARKER_PATH} 后重试"
        );
    }
    ALLOW_PRIVATE_TARGETS.store(allow, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

pub fn allow_kernel_private_egress() -> bool {
    ALLOW_KERNEL_PRIVATE_EGRESS.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileConfig {
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub http: i32,
    #[serde(default)]
    pub tls: i32,
    #[serde(default)]
    pub socks: i32,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub data_dir: String,
    #[serde(default)]
    pub allow_insecure_ws: bool,
    #[serde(default)]
    pub allow_private_targets: bool,
    #[serde(default)]
    pub allow_kernel_private_egress: bool,
    #[serde(default)]
    pub download_hosts: String,
}

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub addr: String,
    pub secret: String,
    pub scheme: String,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub allow_insecure_ws: bool,
    pub allow_private_targets: bool,
    pub allow_kernel_private_egress: bool,
    pub download_hosts: Vec<String>,
    /// Security-relevant flags exactly as found in the config file.
    /// `save_if_writable` writes these back, never the CLI/env-merged
    /// values: a one-off `--allow-insecure-ws` (or env var) on a
    /// manual run must not silently become permanent policy.
    persisted_allow_insecure_ws: bool,
    persisted_allow_private_targets: bool,
    persisted_allow_kernel_private_egress: bool,
    persisted_download_hosts: String,
}

/// True when the secret was passed as a literal argv value
/// (`-s X`, `--secret X`, `--secret=X`), as opposed to env/config.
/// clap merges env into the same field, so argv is inspected
/// directly. Only the flag names are looked at, never logged.
fn secret_passed_via_argv() -> bool {
    std::env::args_os().skip(1).any(|a| {
        let a = a.to_string_lossy();
        a == "-s" || a == "--secret" || a.starts_with("--secret=")
    })
}

/// Read the node secret from `path` (first line, trimmed). Refuses
/// world/group-readable files on unix: a secret file anyone can read
/// is no better than argv.
fn read_secret_file(path: &Path) -> anyhow::Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| anyhow::anyhow!("读取 --secret-file {} 失败: {e}", path.display()))?;
        if !meta.is_file() {
            anyhow::bail!("--secret-file {} 不是普通文件", path.display());
        }
        if meta.permissions().mode() & 0o077 != 0 {
            anyhow::bail!(
                "--secret-file {} 权限过宽（{:o}），请 chmod 600 后重试",
                path.display(),
                meta.permissions().mode() & 0o777
            );
        }
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("读取 --secret-file {} 失败: {e}", path.display()))?;
    let secret = raw.lines().next().unwrap_or("").trim().to_string();
    if secret.is_empty() {
        anyhow::bail!("--secret-file {} 为空", path.display());
    }
    Ok(secret)
}

impl AgentConfig {
    pub fn load(cli: Cli) -> anyhow::Result<Self> {
        let mut file_cfg = FileConfig::default();
        if cli.config.exists() {
            if let Ok(raw) = std::fs::read_to_string(&cli.config) {
                if let Ok(parsed) = serde_json::from_str::<FileConfig>(&raw) {
                    file_cfg = parsed;
                }
            }
        }

        let raw_addr = cli
            .addr
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(file_cfg.addr);
        // Precedence: --secret-file > --secret/FLYX_SECRET > config
        // file. argv is the least safe channel (world-readable via
        // /proc, persisted in shell history), so warn loudly.
        if secret_passed_via_argv() {
            tracing::warn!(
                "节点 secret 通过命令行参数传入，会暴露于 /proc/<pid>/cmdline 与 shell 历史；请改用 --secret-file、FLYX_SECRET 环境变量或配置文件"
            );
        }
        let secret = match &cli.secret_file {
            Some(path) => read_secret_file(path)?,
            None => cli
                .secret
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| file_cfg.secret.clone()),
        };

        let (parsed_scheme, normalized_addr) = parse_panel_addr(&raw_addr);
        let scheme = cli
            .scheme
            .filter(|s| !s.trim().is_empty())
            .or(parsed_scheme)
            .or_else(|| (!file_cfg.scheme.trim().is_empty()).then_some(file_cfg.scheme))
            .unwrap_or_else(|| "wss".to_string());

        if normalized_addr.is_empty() {
            anyhow::bail!("missing panel address (--addr or config.json)");
        }
        if secret.is_empty() {
            anyhow::bail!("missing node secret (--secret or config.json)");
        }
        // M24: the WS session keys are derived from the secret with a fast
        // KDF, so a weak secret is offline-crackable from a captured
        // key_id/MAC. Refuse to start with one. Panel-generated secrets
        // are 128-bit hex (32 chars) and pass.
        validate_node_secret(&secret).map_err(|reason| {
            anyhow::anyhow!(
                "node secret 强度不足: {reason}。请在面板重新生成节点 secret（128-bit）后更新 agent 配置"
            )
        })?;

        let data_dir = cli
            .data_dir
            .or_else(|| {
                (!file_cfg.data_dir.trim().is_empty()).then(|| PathBuf::from(&file_cfg.data_dir))
            })
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));

        std::fs::create_dir_all(&data_dir)?;

        let cfg = Self {
            addr: normalized_addr,
            secret,
            scheme,
            config_path: cli.config,
            data_dir,
            allow_insecure_ws: cli.allow_insecure_ws || file_cfg.allow_insecure_ws,
            allow_private_targets: cli.allow_private_targets || file_cfg.allow_private_targets,
            allow_kernel_private_egress: cli.allow_kernel_private_egress
                || file_cfg.allow_kernel_private_egress,
            download_hosts: parse_download_hosts(
                cli.download_hosts
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&file_cfg.download_hosts),
            ),
            persisted_allow_insecure_ws: file_cfg.allow_insecure_ws,
            persisted_allow_private_targets: file_cfg.allow_private_targets,
            persisted_allow_kernel_private_egress: file_cfg.allow_kernel_private_egress,
            persisted_download_hosts: file_cfg.download_hosts.clone(),
        };
        let _ = CONFIG_PATH.set(cfg.config_path.clone());
        let _ = DOWNLOAD_HOSTS.set(cfg.download_hosts.clone());
        if !cfg.download_hosts.is_empty() {
            tracing::warn!(
                hosts = ?cfg.download_hosts,
                "本地配置 download_hosts 已开启：内核/geodata 下载额外放行这些镜像主机（哈希 pin 仍强制）"
            );
        }
        ALLOW_PRIVATE_TARGETS.store(
            cfg.allow_private_targets,
            std::sync::atomic::Ordering::Relaxed,
        );
        LOCAL_ALLOW_PRIVATE_TARGETS.store(
            cfg.allow_private_targets,
            std::sync::atomic::Ordering::Relaxed,
        );
        ALLOW_KERNEL_PRIVATE_EGRESS.store(
            cfg.allow_kernel_private_egress,
            std::sync::atomic::Ordering::Relaxed,
        );
        if cfg.allow_private_targets {
            tracing::warn!(
                "本地策略 allow_private_targets 已开启：面板请求可转发/探测 RFC1918/ULA 私网目标（代理内核主动私网出站仍默认拒绝，元数据/loopback/link-local 永远拒绝）"
            );
        }
        if cfg.allow_kernel_private_egress {
            tracing::warn!(
                "本地策略 allow_kernel_private_egress 已开启：代理内核允许主动向 RFC1918/ULA 私网发起出站连接（元数据/loopback/link-local 仍永远拒绝）"
            );
        }
        let url = cfg.ws_url()?;
        validate_ws_url(&url, cfg.allow_insecure_ws).map_err(|_| {
            anyhow::anyhow!(
                "拒绝向非本地面板 ({}) 使用明文 ws:// 连接；请改用 wss://，或显式传入 --allow-insecure-ws / FLYX_ALLOW_INSECURE_WS=1",
                cfg.addr
            )
        })?;
        Ok(cfg)
    }

    pub fn ws_url(&self) -> anyhow::Result<String> {
        let scheme = match self.scheme.trim().to_ascii_lowercase().as_str() {
            "https" | "wss" => "wss",
            "http" | "ws" => "ws",
            other => anyhow::bail!("不支持的协议 scheme '{other}'，仅支持 wss 或 ws"),
        };
        Ok(format!("{}://{}/system-info?type=1", scheme, self.addr))
    }

    pub fn http_base_url(&self) -> anyhow::Result<String> {
        let scheme = match self.scheme.trim().to_ascii_lowercase().as_str() {
            "https" | "wss" => "https",
            "http" | "ws" => "http",
            other => anyhow::bail!("不支持的协议 scheme '{other}'，仅支持 https 或 http"),
        };
        Ok(format!("{scheme}://{}", self.addr))
    }

    /// Best-effort write used by development/manual runs. In the shipped
    /// service /etc/flyx-agent/config.json is root-owned read-only, so
    /// this silently does nothing there (local policy cannot be rewritten
    /// by the agent).
    pub fn save_if_writable(&self) {
        let fc = FileConfig {
            addr: self.addr.clone(),
            secret: self.secret.clone(),
            scheme: self.scheme.clone(),
            data_dir: self.data_dir.to_string_lossy().to_string(),
            // Only file-origin policy is written back. CLI/env flags
            // apply to this run only; persisting them would turn a
            // one-off operator override into permanent policy (and
            // there would be no way to turn it off from the CLI).
            allow_insecure_ws: self.persisted_allow_insecure_ws,
            allow_private_targets: self.persisted_allow_private_targets,
            allow_kernel_private_egress: self.persisted_allow_kernel_private_egress,
            download_hosts: self.persisted_download_hosts.clone(),
            ..Default::default()
        };
        if let Some(parent) = self.config_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&fc) {
            let _ = write_file_atomic(&self.config_path, json.as_bytes());
        }
    }
}

/// M24: node secret strength gate.
///
/// Rules (panel-generated 128-bit hex secrets pass):
/// - at least 32 characters;
/// - at least 8 distinct characters (kills `aaaa...`, `ababab...`);
/// - not all digits (human-chosen numeric strings);
/// - not a short pattern repeated to length (period <= 16 repeated >= 2x).
pub fn validate_node_secret(secret: &str) -> Result<(), &'static str> {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() < 32 {
        return Err("长度至少 32 个字符（面板生成的 secret 为 32 位十六进制）");
    }
    let distinct: std::collections::HashSet<char> = chars.iter().copied().collect();
    if distinct.len() < 8 {
        return Err("不同字符少于 8 个，熵不足");
    }
    if chars.iter().all(|c| c.is_ascii_digit()) {
        return Err("不能为纯数字");
    }
    for period in 1..=16usize {
        if chars.len() >= period * 2
            && chars.iter().enumerate().all(|(i, c)| *c == chars[i % period])
        {
            return Err("不能为短字符串重复拼接");
        }
    }
    Ok(())
}

/// M24: plaintext ws:// is only allowed to loopback panel hosts, or when
/// the operator explicitly opted in (`--allow-insecure-ws` /
/// `FLYX_ALLOW_INSECURE_WS=1` / config `allow_insecure_ws`). A captured
/// plaintext handshake can be relayed to impersonate the node, and the
/// challenge fetch itself leaks over http.
pub fn validate_ws_url(url: &str, allow_insecure_ws: bool) -> Result<(), &'static str> {
    if url.starts_with("wss://") {
        return Ok(());
    }
    if !url.starts_with("ws://") {
        return Err("不支持的 WebSocket scheme，仅支持 wss:// 或 ws://");
    }
    if allow_insecure_ws {
        return Ok(());
    }
    let is_loopback = url::Url::parse(url)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
        })
        .map(|h| {
            h.eq_ignore_ascii_case("localhost")
                || h.parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    if is_loopback {
        Ok(())
    } else {
        Err("明文 ws:// 仅允许连接本地面板")
    }
}

pub fn parse_panel_addr(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        return (Some("wss".to_string()), rest.trim_end_matches('/').to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        return (Some("ws".to_string()), rest.trim_end_matches('/').to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        return (Some("wss".to_string()), rest.trim_end_matches('/').to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("ws://") {
        return (Some("ws".to_string()), rest.trim_end_matches('/').to_string());
    }
    (None, trimmed.to_string())
}

pub fn write_file_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let suffix: u64 = rand::random();
    let tmp = path.with_file_name(format!(
        ".{file_name}.{}.{suffix:016x}.tmp",
        std::process::id()
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(content)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::{allow_private_targets, parse_download_hosts, read_secret_file, set_allow_private_targets_from_panel, validate_node_secret, validate_ws_url, write_file_atomic, AgentConfig, Cli};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn parse_download_hosts_normalizes_and_drops_invalid() {
        assert_eq!(
            parse_download_hosts("Mirror.Example.com, mirror.example.com:8443  bad/host ../x a:b:c"),
            vec!["mirror.example.com".to_string(), "mirror.example.com:8443".to_string()]
        );
        assert!(parse_download_hosts("").is_empty());
    }

    #[test]
    fn local_policy_trust_requires_root_and_non_writable_path() {
        assert!(super::trusted_local_policy_file_metadata(0, 0o100640, true));
        assert!(super::trusted_local_policy_file_metadata(0, 0o100600, true));
        assert!(!super::trusted_local_policy_file_metadata(1000, 0o100600, true));
        assert!(!super::trusted_local_policy_file_metadata(0, 0o100660, true));
        assert!(!super::trusted_local_policy_file_metadata(0, 0o100646, true));
        assert!(!super::trusted_local_policy_file_metadata(0, 0o100600, false));
        assert!(super::trusted_local_policy_dir_metadata(0, 0o40750, true));
        assert!(!super::trusted_local_policy_dir_metadata(1000, 0o40750, true));
        assert!(!super::trusted_local_policy_dir_metadata(0, 0o40770, true));
        assert!(!super::trusted_local_policy_dir_metadata(0, 0o40755, false));
    }

    #[test]
    fn write_file_atomic_sets_0600_permissions() {
        let dir = std::env::temp_dir().join(format!("flyx-agent-perm-test-{}", std::process::id()));
        let path = dir.join("config.json");
        write_file_atomic(&path, b"{\"secret\":\"test\"}").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_loopback_plaintext_ws_fails_fast_on_load() {
        let dir = std::env::temp_dir().join(format!("flyx-agent-cfg-test-{}", std::process::id()));
        let missing_cfg = dir.join("missing.json");

        let err_cli = Cli {
            addr: Some("203.0.113.10:6365".into()),
            secret: Some("9f2ac41bd807e653a1c94f07d25b8e6a".into()),
            scheme: Some("ws".into()),
            config: missing_cfg.clone(),
            data_dir: Some(dir.clone()),
            allow_insecure_ws: false,
            allow_private_targets: false,
            allow_kernel_private_egress: false,
            download_hosts: None,
            secret_file: None,
        };
        assert!(AgentConfig::load(err_cli).is_err());

        let loopback_cli = Cli {
            addr: Some("127.0.0.1:6365".into()),
            secret: Some("9f2ac41bd807e653a1c94f07d25b8e6a".into()),
            scheme: Some("ws".into()),
            config: missing_cfg.clone(),
            data_dir: Some(dir.clone()),
            allow_insecure_ws: false,
            allow_private_targets: false,
            allow_kernel_private_egress: false,
            download_hosts: None,
            secret_file: None,
        };
        assert!(AgentConfig::load(loopback_cli).is_ok());

        let allowed_cli = Cli {
            addr: Some("203.0.113.10:6365".into()),
            secret: Some("9f2ac41bd807e653a1c94f07d25b8e6a".into()),
            scheme: Some("ws".into()),
            config: missing_cfg,
            data_dir: Some(dir.clone()),
            allow_insecure_ws: true,
            allow_private_targets: false,
            allow_kernel_private_egress: false,
            download_hosts: None,
            secret_file: None,
        };
        assert!(AgentConfig::load(allowed_cli).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_secret_strength_rules() {
        // Panel-generated 128-bit hex passes.
        assert!(validate_node_secret("9f2ac41bd807e653a1c94f07d25b8e6a").is_ok());
        // Too short.
        assert!(validate_node_secret("sec123").is_err());
        assert!(validate_node_secret("0123456789abcdef0123456789abcde").is_err());
        // All same / low distinct.
        assert!(validate_node_secret(&"a".repeat(64)).is_err());
        assert!(validate_node_secret(&"ab".repeat(32)).is_err());
        // All digits, even long.
        assert!(validate_node_secret("12345678901234567890123456789012").is_err());
        // Short pattern repeated (distinct >= 8 but periodic).
        assert!(validate_node_secret(&"a1b2c3d4e5f6g7h8".repeat(4)).is_err());
        // Long passphrase with enough distinct chars passes.
        assert!(validate_node_secret("correct horse battery staple 2026!").is_ok());
    }

    #[test]
    fn weak_secret_fails_fast_on_load() {
        let dir = std::env::temp_dir().join(format!("flyx-agent-weak-secret-{}", std::process::id()));
        let cli = Cli {
            addr: Some("127.0.0.1:6365".into()),
            secret: Some("weaksecret".into()),
            scheme: Some("wss".into()),
            config: dir.join("missing.json"),
            data_dir: Some(dir.clone()),
            allow_insecure_ws: false,
            allow_private_targets: false,
            allow_kernel_private_egress: false,
            download_hosts: None,
            secret_file: None,
        };
        assert!(AgentConfig::load(cli).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ws_scheme_rules() {
        assert!(validate_ws_url("wss://203.0.113.10:6365/system-info?type=1", false).is_ok());
        assert!(validate_ws_url("ws://127.0.0.1:6365/system-info?type=1", false).is_ok());
        assert!(validate_ws_url("ws://[::1]:6365/system-info?type=1", false).is_ok());
        assert!(validate_ws_url("ws://localhost:6365/system-info?type=1", false).is_ok());
        assert!(validate_ws_url("ws://203.0.113.10:6365/system-info?type=1", false).is_err());
        assert!(validate_ws_url("ws://panel.example.com/system-info?type=1", false).is_err());
        assert!(validate_ws_url("ws://203.0.113.10:6365/system-info?type=1", true).is_ok());
        assert!(validate_ws_url("http://203.0.113.10:6365/", true).is_err());
    }

    fn test_cli(dir: &std::path::Path) -> Cli {
        Cli {
            addr: Some("127.0.0.1:6365".into()),
            secret: Some("9f2ac41bd807e653a1c94f07d25b8e6a".into()),
            scheme: Some("ws".into()),
            config: dir.join("config.json"),
            data_dir: Some(dir.to_path_buf()),
            allow_insecure_ws: false,
            allow_private_targets: false,
            allow_kernel_private_egress: false,
            download_hosts: None,
            secret_file: None,
        }
    }

    #[test]
    fn panel_cannot_enable_private_targets_without_local_approval() {
        let _policy_guard = super::POLICY_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        super::reset_allow_private_targets_for_test();
        assert!(!allow_private_targets());
        // No local approval: remote enable is refused and changes nothing.
        assert!(set_allow_private_targets_from_panel(true).is_err());
        assert!(!allow_private_targets());
        // Local approval (file/CLI at startup) lets the panel toggle the
        // runtime policy; disabling is always allowed.
        super::set_local_private_policy_for_test(true);
        assert!(set_allow_private_targets_from_panel(true).is_ok());
        assert!(allow_private_targets());
        assert!(set_allow_private_targets_from_panel(false).is_ok());
        assert!(!allow_private_targets());
        // Remote disable works even without local approval.
        assert!(set_allow_private_targets_from_panel(false).is_ok());
        assert!(!allow_private_targets());
        super::reset_allow_private_targets_for_test();
    }

    #[test]
    fn cli_security_flags_are_not_persisted() {
        let _policy_guard = super::POLICY_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("flyx-agent-flag-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // One-off CLI overrides apply to this run...
        let mut cli = test_cli(&dir);
        cli.allow_insecure_ws = true;
        cli.allow_private_targets = true;
        cli.allow_kernel_private_egress = true;
        cli.download_hosts = Some("mirror.example.com".into());
        let cfg = AgentConfig::load(cli).unwrap();
        assert!(cfg.allow_insecure_ws && cfg.allow_private_targets && cfg.allow_kernel_private_egress);
        assert_eq!(cfg.download_hosts, vec!["mirror.example.com".to_string()]);
        // ...but save_if_writable must not bake them into the file.
        cfg.save_if_writable();
        let saved: super::FileConfig =
            serde_json::from_str(&std::fs::read_to_string(dir.join("config.json")).unwrap())
                .unwrap();
        assert!(!saved.allow_insecure_ws);
        assert!(!saved.allow_private_targets);
        assert!(!saved.allow_kernel_private_egress);
        assert!(saved.download_hosts.is_empty());
        // File-origin policy round-trips unchanged; enabling allow_private_targets
        // does not implicitly enable allow_kernel_private_egress.
        let mut cli = test_cli(&dir);
        cli.secret = None;
        cli.addr = None;
        cli.allow_private_targets = true;
        let cfg = AgentConfig::load(cli).unwrap();
        assert!(cfg.allow_private_targets);
        assert!(!cfg.allow_kernel_private_egress);
        cfg.save_if_writable();
        let saved: super::FileConfig =
            serde_json::from_str(&std::fs::read_to_string(dir.join("config.json")).unwrap())
                .unwrap();
        assert!(
            !saved.allow_insecure_ws
                && !saved.allow_private_targets
                && !saved.allow_kernel_private_egress
        );
        let _ = std::fs::remove_dir_all(&dir);
        super::reset_allow_private_targets_for_test();
    }

    #[test]
    fn secret_file_precedence_and_permissions() {
        let dir = std::env::temp_dir().join(format!("flyx-agent-secret-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let secret_path = dir.join("secret.txt");
        std::fs::write(&secret_path, "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6\n").unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_secret_file(&secret_path).unwrap(),
            "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        );
        // Group/world-readable secret files are refused.
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_secret_file(&secret_path).is_err());
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // --secret-file wins over --secret.
        let mut cli = test_cli(&dir);
        cli.secret_file = Some(secret_path);
        let cfg = AgentConfig::load(cli).unwrap();
        assert_eq!(cfg.secret, "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
