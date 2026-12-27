use crate::config::write_file_atomic;
use crate::nft_forward::{NftCommandExecutor, SystemNftExecutor};
use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use flyx_common::crypto::constant_time_eq;
use flyx_common::firewall::{
    config_allows_any_ssh_port, render_firewall_script, validate_firewall_plan,
    FirewallApplyResult, FirewallHostProbe, FirewallPlan, MAX_CONFIRM_TIMEOUT_SECS,
    MIN_CONFIRM_TIMEOUT_SECS,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::task::AbortHandle;
use tokio::time::Duration;
use tracing::{info, warn};

const FLYX_FW_DELETE_SCRIPT: &str = "table inet flyx_fw {}\ndelete table inet flyx_fw\n";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedFirewallState {
    #[serde(default)]
    confirmed_plan: Option<FirewallPlan>,
}

struct PendingConfirm {
    token: String,
    candidate_plan: FirewallPlan,
    rollback_plan: Option<FirewallPlan>,
    rollback_at_ms: i64,
    abort_handle: AbortHandle,
}

struct FirewallRuntime {
    confirmed_plan: Option<FirewallPlan>,
    pending: Option<PendingConfirm>,
    last_error: String,
}

#[derive(Clone)]
pub struct FirewallManager {
    executor: Arc<dyn NftCommandExecutor>,
    state_path: PathBuf,
    runtime: Arc<Mutex<FirewallRuntime>>,
    apply_mu: Arc<Mutex<()>>,
}

impl FirewallManager {
    pub fn new(data_dir: &Path) -> Self {
        Self::with_executor(data_dir, Arc::new(SystemNftExecutor))
    }

    pub fn with_executor(data_dir: &Path, executor: Arc<dyn NftCommandExecutor>) -> Self {
        let state_path = data_dir.join("firewall-state.json");
        let persisted = load_persisted_state(&state_path);
        Self {
            executor,
            state_path,
            runtime: Arc::new(Mutex::new(FirewallRuntime {
                confirmed_plan: persisted.confirmed_plan,
                pending: None,
                last_error: String::new(),
            })),
            apply_mu: Arc::new(Mutex::new(())),
        }
    }

    /// Re-apply the last confirmed firewall plan on agent startup so protection
    /// survives host reboots immediately, even before the panel reconnects.
    /// Unconfirmed plans are never persisted, so a reboot during a bad change
    /// automatically restores the previous confirmed state.
    pub async fn restore_on_startup(&self) {
        let _guard = self.apply_mu.lock().await;
        let plan_opt = { self.runtime.lock().await.confirmed_plan.clone() };
        let Some(plan) = plan_opt else {
            return;
        };
        if !plan.config.enabled {
            return;
        }
        match render_firewall_script(&plan) {
            Ok(script) => {
                if let Err(e) = self.executor.run(Some(&script), &["-f", "-"]).await {
                    warn!(%e, "failed to restore persisted flyx_fw table on startup");
                    self.runtime.lock().await.last_error = format!("启动恢复防火墙失败: {e}");
                } else {
                    info!("restored persisted flyx_fw host firewall on startup");
                    self.runtime.lock().await.last_error.clear();
                }
            }
            Err(e) => {
                warn!(%e, "invalid persisted firewall plan skipped on startup");
                self.runtime.lock().await.last_error = format!("持久化防火墙规则无效: {e}");
            }
        }
    }

    /// Live probe of the host environment (never cached across calls so
    /// newly installed Docker / UFW / firewalld / SSH port changes are
    /// always reflected immediately).
    pub async fn probe_host(&self) -> FirewallHostProbe {
        let (nft_available, nft_version) = match self.executor.run(None, &["-v"]).await {
            Ok(v) => (true, v.trim().to_string()),
            Err(_) => (false, String::new()),
        };

        let (table_active, other_nft_tables, has_ufw_nft_chain) = if nft_available {
            let tables_out = self
                .executor
                .run(None, &["list", "tables"])
                .await
                .unwrap_or_default();
            let (active, others) = parse_nft_tables(&tables_out);
            let mut has_ufw_chain = false;
            for (fam, tbl) in [("ip", "filter"), ("inet", "filter")] {
                if others.iter().any(|t| t == &format!("{fam} {tbl}")) {
                    let filter_out = self
                        .executor
                        .run(None, &["list", "table", fam, tbl])
                        .await
                        .unwrap_or_default();
                    if filter_out.contains("ufw-before-input") {
                        has_ufw_chain = true;
                        break;
                    }
                }
            }
            (active, others, has_ufw_chain)
        } else {
            (false, Vec::new(), false)
        };

        let has_firewalld_table = other_nft_tables.iter().any(|t| t == "inet firewalld");
        let (
            ssh_ports,
            docker_installed,
            docker_active,
            docker_interfaces,
            other_interfaces,
            ufw_installed,
            ufw_active,
            firewalld_installed,
            firewalld_active,
            can_takeover_external,
        ) = tokio::task::spawn_blocking(move || {
            let ssh_ports = detect_ssh_ports();
            let (docker_interfaces, other_interfaces) = scan_network_interfaces();
            let docker_installed = bin_exists(&["/usr/bin/dockerd", "/usr/local/bin/dockerd"])
                || Path::new("/run/docker.sock").exists()
                || !docker_interfaces.is_empty();
            let docker_active =
                Path::new("/run/docker.sock").exists() || systemd_unit_active("docker");

            let ufw_installed = bin_exists(&["/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw"]);
            let ufw_active = if ufw_installed {
                detect_ufw_active(has_ufw_nft_chain)
            } else {
                has_ufw_nft_chain
            };

            let firewalld_installed =
                bin_exists(&["/usr/sbin/firewalld", "/usr/bin/firewalld"]);
            let firewalld_active =
                (firewalld_installed && systemd_unit_active("firewalld")) || has_firewalld_table;

            let is_root = unsafe { libc::geteuid() } == 0;
            let can_takeover = is_root || crate::root_helper::systemd_unit().is_some();

            (
                ssh_ports,
                docker_installed,
                docker_active,
                docker_interfaces,
                other_interfaces,
                ufw_installed,
                ufw_active,
                firewalld_installed,
                firewalld_active,
                can_takeover,
            )
        })
        .await
        .unwrap_or_else(|_| {
            (
                vec![22],
                false,
                false,
                Vec::new(),
                Vec::new(),
                false,
                false,
                false,
                false,
                false,
            )
        });

        let rt = self.runtime.lock().await;
        let confirmed = rt
            .confirmed_plan
            .as_ref()
            .is_some_and(|p| p.config.enabled)
            && rt.pending.is_none();
        let (pending_confirm, confirm_token, rollback_at_ms, active_config) = match &rt.pending {
            Some(p) => (
                true,
                Some(p.token.clone()),
                Some(p.rollback_at_ms),
                Some(p.candidate_plan.config.clone()),
            ),
            None => (
                false,
                None,
                None,
                if table_active {
                    rt.confirmed_plan
                        .as_ref()
                        .filter(|p| p.config.enabled)
                        .map(|p| p.config.clone())
                } else {
                    None
                },
            ),
        };
        FirewallHostProbe {
            nft_available,
            nft_version,
            table_active,
            confirmed,
            pending_confirm,
            confirm_token,
            rollback_at_ms,
            ssh_ports,
            docker_installed,
            docker_active,
            docker_interfaces,
            other_interfaces,
            ufw_installed,
            ufw_active,
            firewalld_installed,
            firewalld_active,
            other_nft_tables,
            can_takeover_external,
            last_error: rt.last_error.clone(),
            active_config,
        }
    }

    pub async fn apply_plan(&self, plan: FirewallPlan) -> Result<FirewallApplyResult> {
        validate_firewall_plan(&plan)?;
        let _guard = self.apply_mu.lock().await;

        if plan.config.enabled && plan.config.input_policy == "drop" && !plan.allow_ssh_lockout {
            let ssh_ports = tokio::task::spawn_blocking(detect_ssh_ports)
                .await
                .unwrap_or_else(|_| vec![22]);
            if !config_allows_any_ssh_port(&plan.config, &ssh_ports) {
                let list: Vec<String> = ssh_ports.iter().map(|p| p.to_string()).collect();
                bail!(
                    "安全拦截：当前防火墙规则未放行检测到的 SSH 端口（{}），为防止锁死已拒绝应用；请先添加 SSH 放行规则",
                    list.join(", ")
                );
            }
        }

        let script = render_firewall_script(&plan)?;

        // Pre-flight dry-run validation before touching live kernel rules.
        self.executor
            .run(Some(&script), &["-c", "-f", "-"])
            .await
            .map_err(|e| anyhow!("nftables 规则预检失败: {e}"))?;

        // Disabling firewall: cancel any pending rollback, delete table, persist disabled state.
        if !plan.config.enabled {
            self.executor
                .run(Some(&script), &["-f", "-"])
                .await
                .map_err(|e| anyhow!("关闭防火墙失败: {e}"))?;
            let mut rt = self.runtime.lock().await;
            if let Some(old) = rt.pending.take() {
                old.abort_handle.abort();
            }
            rt.confirmed_plan = Some(plan);
            rt.last_error.clear();
            let snapshot = PersistedFirewallState {
                confirmed_plan: rt.confirmed_plan.clone(),
            };
            drop(rt);
            persist_state(&self.state_path, &snapshot)?;
            return Ok(FirewallApplyResult {
                applied: true,
                pending_confirm: false,
                confirm_token: None,
                rollback_at_ms: None,
                rollback_in_secs: None,
            });
        }

        // Background / non-confirm sync: never trample an active unconfirmed change.
        if !plan.require_confirm {
            {
                let rt = self.runtime.lock().await;
                if rt.pending.is_some() {
                    bail!("当前存在待确认的防火墙变更，请先确认保留或回滚后再同步");
                }
            }
            self.executor
                .run(Some(&script), &["-f", "-"])
                .await
                .map_err(|e| anyhow!("应用防火墙规则失败: {e}"))?;
            let mut rt = self.runtime.lock().await;
            rt.confirmed_plan = Some(plan);
            rt.last_error.clear();
            let snapshot = PersistedFirewallState {
                confirmed_plan: rt.confirmed_plan.clone(),
            };
            drop(rt);
            persist_state(&self.state_path, &snapshot)?;
            return Ok(FirewallApplyResult {
                applied: true,
                pending_confirm: false,
                confirm_token: None,
                rollback_at_ms: None,
                rollback_in_secs: None,
            });
        }

        // Interactive apply with dead-man's-switch auto-rollback window.
        let timeout_secs = plan
            .confirm_timeout_secs
            .clamp(MIN_CONFIRM_TIMEOUT_SECS, MAX_CONFIRM_TIMEOUT_SECS);
        let rollback_plan = {
            let rt = self.runtime.lock().await;
            if let Some(existing_pending) = &rt.pending {
                // Keep the original pre-change confirmed plan as rollback target.
                existing_pending.rollback_plan.clone()
            } else {
                rt.confirmed_plan.clone()
            }
        };

        self.executor
            .run(Some(&script), &["-f", "-"])
            .await
            .map_err(|e| anyhow!("应用防火墙规则失败: {e}"))?;

        let token = random_token_hex();
        let rollback_at_ms = Utc::now().timestamp_millis() + (timeout_secs as i64) * 1000;

        let mgr = self.clone();
        let timer_token = token.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(timeout_secs)).await;
            mgr.execute_timeout_rollback(&timer_token).await;
        });

        let mut rt = self.runtime.lock().await;
        if let Some(old) = rt.pending.take() {
            old.abort_handle.abort();
        }
        rt.pending = Some(PendingConfirm {
            token: token.clone(),
            candidate_plan: plan,
            rollback_plan,
            rollback_at_ms,
            abort_handle: handle.abort_handle(),
        });
        rt.last_error.clear();

        Ok(FirewallApplyResult {
            applied: true,
            pending_confirm: true,
            confirm_token: Some(token),
            rollback_at_ms: Some(rollback_at_ms),
            rollback_in_secs: Some(timeout_secs),
        })
    }

    pub async fn confirm(&self, token: &str) -> Result<flyx_common::firewall::FirewallConfig> {
        let _guard = self.apply_mu.lock().await;
        let (snapshot, confirmed_cfg) = {
            let rt = self.runtime.lock().await;
            let Some(pending) = &rt.pending else {
                bail!("当前没有待确认的防火墙变更（可能已超时自动回滚或已确认）");
            };
            if !constant_time_eq(pending.token.as_bytes(), token.trim().as_bytes()) {
                bail!("确认令牌不匹配（规则已更新或已回滚）");
            }
            (
                PersistedFirewallState {
                    confirmed_plan: Some(pending.candidate_plan.clone()),
                },
                pending.candidate_plan.config.clone(),
            )
        };
        // Persist first so a disk error keeps the pending timer alive instead of
        // silently losing confirmation state on restart.
        persist_state(&self.state_path, &snapshot)?;
        let mut rt = self.runtime.lock().await;
        if let Some(pending) = rt.pending.take() {
            pending.abort_handle.abort();
            rt.confirmed_plan = Some(pending.candidate_plan);
            rt.last_error.clear();
        }
        info!("host firewall configuration confirmed and persisted");
        Ok(confirmed_cfg)
    }

    pub async fn rollback(&self, token_opt: Option<&str>) -> Result<bool> {
        let _guard = self.apply_mu.lock().await;
        let rollback_plan = {
            let rt = self.runtime.lock().await;
            let Some(pending) = &rt.pending else {
                return Ok(false);
            };
            if let Some(tok) = token_opt.filter(|t| !t.trim().is_empty()) {
                if !constant_time_eq(pending.token.as_bytes(), tok.trim().as_bytes()) {
                    bail!("回滚令牌不匹配");
                }
            }
            pending.rollback_plan.clone()
        };
        // Apply rollback before clearing pending state so a transient nft error
        // still allows retrying rollback or letting the dead-man timer retry.
        self.apply_rollback_plan(rollback_plan.as_ref()).await?;
        let mut rt = self.runtime.lock().await;
        if let Some(pending) = rt.pending.take() {
            pending.abort_handle.abort();
        }
        info!("host firewall rolled back to previous confirmed state");
        Ok(true)
    }

    async fn execute_timeout_rollback(&self, token: &str) {
        let _guard = self.apply_mu.lock().await;
        let rollback_plan = {
            let mut rt = self.runtime.lock().await;
            let Some(pending) = &rt.pending else {
                return;
            };
            if !constant_time_eq(pending.token.as_bytes(), token.as_bytes()) {
                return;
            }
            let pending = rt.pending.take().unwrap();
            pending.rollback_plan
        };
        warn!("host firewall confirmation timed out; automatically rolling back");
        if let Err(e) = self.apply_rollback_plan(rollback_plan.as_ref()).await {
            warn!(%e, "automatic firewall rollback failed");
            self.runtime.lock().await.last_error = format!("自动回滚失败: {e}");
        } else {
            self.runtime.lock().await.last_error =
                "防火墙变更超时未确认，已自动回滚至上一次确认状态".to_string();
        }
    }

    async fn apply_rollback_plan(&self, rollback_plan: Option<&FirewallPlan>) -> Result<()> {
        let script = match rollback_plan {
            Some(plan) if plan.config.enabled => render_firewall_script(plan)?,
            _ => FLYX_FW_DELETE_SCRIPT.to_string(),
        };
        self.executor
            .run(Some(&script), &["-f", "-"])
            .await
            .map_err(|e| anyhow!("回滚防火墙规则失败: {e}"))?;
        Ok(())
    }

    /// Safely disable UFW or firewalld AFTER `flyx_fw` is active and confirmed.
    pub async fn takeover_external(&self, target: &str) -> Result<FirewallHostProbe> {
        let target_norm = target.trim().to_ascii_lowercase();
        if !matches!(target_norm.as_str(), "ufw" | "firewalld") {
            bail!("不支持的接管目标（仅允许 ufw 或 firewalld）: {target}");
        }

        let _guard = self.apply_mu.lock().await;
        let confirmed_plan = {
            let rt = self.runtime.lock().await;
            if rt.pending.is_some() {
                bail!("请先确认当前待确认的 FLYX 防火墙规则，再执行外部防火墙接管");
            }
            match &rt.confirmed_plan {
                Some(p) if p.config.enabled => p.clone(),
                _ => bail!("请先启用并确认 FLYX 防火墙，再停用外部防火墙，避免主机裸奔"),
            }
        };

        // Ensure flyx_fw is actually active in kernel before touching external firewall.
        let tables_out = self
            .executor
            .run(None, &["list", "tables"])
            .await
            .unwrap_or_default();
        let (table_active, _) = parse_nft_tables(&tables_out);
        if !table_active {
            let script = render_firewall_script(&confirmed_plan)?;
            self.executor
                .run(Some(&script), &["-f", "-"])
                .await
                .map_err(|e| anyhow!("重新激活 flyx_fw 失败，已中止接管: {e}"))?;
        }

        const TAKEOVER_SCRIPT: &str = r#"set -eu
target="$1"
case "$target" in
  ufw)
    if command -v ufw >/dev/null 2>&1; then
      ufw --force disable
    fi
    if systemctl list-unit-files ufw.service >/dev/null 2>&1; then
      systemctl disable --now ufw
    fi
    ;;
  firewalld)
    if systemctl list-unit-files firewalld.service >/dev/null 2>&1; then
      systemctl disable --now firewalld
    fi
    ;;
  *)
    exit 2
    ;;
esac
"#;

        let target_arg = target_norm.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let is_root = unsafe { libc::geteuid() } == 0;
            if is_root {
                let status = std::process::Command::new("/bin/sh")
                    .args(["-c", TAKEOVER_SCRIPT, "sh", &target_arg])
                    .status()
                    .map_err(|e| anyhow!("执行外部防火墙接管失败: {e}"))?;
                if !status.success() {
                    bail!("外部防火墙接管脚本退出异常: {status}");
                }
                Ok(())
            } else {
                crate::root_helper::run_root_script_wait_with_caps(
                    "flyx-fw-takeover",
                    TAKEOVER_SCRIPT,
                    [target_arg.as_str()],
                    "CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_KILL",
                    Duration::from_secs(30),
                )
            }
        })
        .await
        .map_err(|e| anyhow!("外部防火墙接管任务异常: {e}"))??;

        // Re-apply flyx_fw right after external firewall shutdown in case
        // ufw/firewalld teardown touched netfilter hooks.
        let script = render_firewall_script(&confirmed_plan)?;
        if let Err(e) = self.executor.run(Some(&script), &["-f", "-"]).await {
            warn!(%e, "re-applying flyx_fw after external firewall takeover failed");
        }

        drop(_guard);
        Ok(self.probe_host().await)
    }

    pub async fn clear(&self) -> Result<()> {
        let _guard = self.apply_mu.lock().await;
        {
            let mut rt = self.runtime.lock().await;
            if let Some(old) = rt.pending.take() {
                old.abort_handle.abort();
            }
            rt.confirmed_plan = None;
            rt.last_error.clear();
        }
        let _ = std::fs::remove_file(&self.state_path);
        let _ = self.executor.run(Some(FLYX_FW_DELETE_SCRIPT), &["-f", "-"]).await;
        Ok(())
    }
}

fn load_persisted_state(path: &Path) -> PersistedFirewallState {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn persist_state(path: &Path, state: &PersistedFirewallState) -> Result<()> {
    let raw = serde_json::to_vec_pretty(state)?;
    write_file_atomic(path, &raw)
        .map_err(|e| anyhow!("保存防火墙持久化状态失败: {e}"))
}

fn random_token_hex() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse `nft list tables` output into `(flyx_fw_active, other_non_flyx_tables)`.
pub fn parse_nft_tables(output: &str) -> (bool, Vec<String>) {
    let mut fw_active = false;
    let mut others = BTreeSet::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[0] == "table" {
            let family = parts[1];
            let name = parts[2];
            if family == "inet" && name == "flyx_fw" {
                fw_active = true;
                continue;
            }
            if family == "inet" && matches!(name, "flyx" | "flyx_quota" | "flyx_kernel") {
                continue;
            }
            others.insert(format!("{family} {name}"));
        }
    }
    (fw_active, others.into_iter().collect())
}

/// Parse top-level `Port <n>` lines from sshd_config text (stopping at any `Match` block).
pub fn parse_sshd_config_ports(content: &str) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        if key.eq_ignore_ascii_case("match") {
            break;
        }
        if key.eq_ignore_ascii_case("port") {
            if let Some(val) = parts.next() {
                if let Ok(p) = val.parse::<u16>() {
                    if p > 0 {
                        ports.insert(p);
                    }
                }
            }
        }
    }
    ports.into_iter().collect()
}

/// Parse `Listen=...` output from `systemctl show -p Listen ssh.socket sshd.socket`.
pub fn parse_systemd_ssh_socket_ports(output: &str) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    for line in output.lines() {
        let Some(rest) = line.strip_prefix("Listen=") else {
            continue;
        };
        for token in rest.split_whitespace() {
            // Examples: "[::]:22", "0.0.0.0:52021", "22"
            let port_str = token.rsplit(':').next().unwrap_or(token);
            if let Ok(p) = port_str.parse::<u16>() {
                if p > 0 {
                    ports.insert(p);
                }
            }
        }
    }
    ports.into_iter().collect()
}

fn detect_ssh_ports() -> Vec<u16> {
    let mut ports = BTreeSet::new();
    // 1. sshd_config.d/*.conf (loaded first on Debian/Ubuntu OpenSSH)
    if let Ok(rd) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
            .collect();
        files.sort();
        for f in files {
            if let Ok(content) = std::fs::read_to_string(&f) {
                ports.extend(parse_sshd_config_ports(&content));
            }
        }
    }
    // 2. Main /etc/ssh/sshd_config
    if let Ok(content) = std::fs::read_to_string("/etc/ssh/sshd_config") {
        ports.extend(parse_sshd_config_ports(&content));
    }
    // 3. Ubuntu 22.10+/24.04 systemd socket-activated ssh.socket
    if let Some(mut cmd) = crate::privs::helper_std("systemctl", crate::privs::MASK_NONE) {
        if let Ok(out) = cmd
            .args(["show", "-p", "Listen", "ssh.socket", "sshd.socket"])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout);
                let sock_ports = parse_systemd_ssh_socket_ports(&s);
                // If ssh.socket is active and specifies ports, include them.
                if systemd_unit_active("ssh.socket") || systemd_unit_active("sshd.socket") {
                    ports.extend(sock_ports);
                }
            }
        }
    }
    if ports.is_empty() {
        ports.insert(22);
    }
    ports.into_iter().collect()
}

fn scan_network_interfaces() -> (Vec<String>, Vec<String>) {
    let mut docker_ifaces = BTreeSet::new();
    let mut other_ifaces = BTreeSet::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "docker0" || name.starts_with("br-") {
                docker_ifaces.insert(name);
            } else if name.starts_with("tailscale")
                || name.starts_with("wg")
                || name.starts_with("podman")
                || name.starts_with("cni")
                || name.starts_with("flannel")
                || name.starts_with("virbr")
            {
                other_ifaces.insert(name);
            }
        }
    }
    (
        docker_ifaces.into_iter().collect(),
        other_ifaces.into_iter().collect(),
    )
}

fn bin_exists(paths: &[&str]) -> bool {
    paths.iter().any(|p| Path::new(p).is_file())
}

fn systemd_unit_active(unit: &str) -> bool {
    let Some(mut cmd) = crate::privs::helper_std("systemctl", crate::privs::MASK_NONE) else {
        return false;
    };
    cmd.args(["is-active", "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

fn detect_ufw_active(has_ufw_nft_chain: bool) -> bool {
    if has_ufw_nft_chain {
        return true;
    }
    if let Ok(conf) = std::fs::read_to_string("/etc/ufw/ufw.conf") {
        let enabled = conf.lines().any(|line| {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            trimmed.eq_ignore_ascii_case("ENABLED=yes")
        });
        return enabled && systemd_unit_active("ufw");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use flyx_common::firewall::{FirewallConfig, FirewallRule};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex as StdMutex;

    struct FakeNft {
        scripts: Arc<StdMutex<Vec<(Vec<String>, String)>>>,
        fail_next: Arc<StdMutex<Option<String>>>,
    }

    impl FakeNft {
        fn new() -> Self {
            Self {
                scripts: Arc::new(StdMutex::new(Vec::new())),
                fail_next: Arc::new(StdMutex::new(None)),
            }
        }
    }

    impl NftCommandExecutor for FakeNft {
        fn run<'a>(
            &'a self,
            stdin: Option<&'a str>,
            args: &'a [&'a str],
        ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>> {
            let args_vec: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let input = stdin.unwrap_or("").to_string();
            let scripts = self.scripts.clone();
            let fail_next = self.fail_next.clone();
            Box::pin(async move {
                if let Some(err) = fail_next.lock().unwrap().take() {
                    bail!("{err}");
                }
                scripts.lock().unwrap().push((args_vec.clone(), input));
                if args_vec == ["-v"] {
                    return Ok("nftables v1.1.3".into());
                }
                if args_vec == ["list", "tables"] {
                    return Ok("table inet flyx_fw\ntable ip my_fw\ntable inet flyx\n".into());
                }
                Ok(String::new())
            })
        }
    }

    fn enabled_plan(port: u16, require_confirm: bool) -> FirewallPlan {
        FirewallPlan {
            generation: "g1".into(),
            config: FirewallConfig {
                enabled: true,
                input_policy: "drop".into(),
                forward_policy: "drop".into(),
                rules: vec![FirewallRule {
                    id: "ssh".into(),
                    name: "SSH".into(),
                    enabled: true,
                    action: "accept".into(),
                    protocol: "tcp".into(),
                    port: port.to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            managed_ports: vec![],
            has_active_forwards: false,
            require_confirm,
            confirm_timeout_secs: 60,
            allow_ssh_lockout: true,
        }
    }

    #[test]
    fn parses_sshd_config_and_nft_tables() {
        let conf = r#"
#Port 2222
Port 52021
Port 22
Match User backup
    Port 9999
"#;
        assert_eq!(parse_sshd_config_ports(conf), vec![22, 52021]);
        assert_eq!(
            parse_systemd_ssh_socket_ports("Listen=[::]:2222 (Stream)\nListen=0.0.0.0:22\n"),
            vec![22, 2222]
        );
        let (active, others) = parse_nft_tables(
            "table inet flyx\ntable inet flyx_quota\ntable inet flyx_kernel\ntable inet flyx_fw\ntable ip my_fw\ntable inet firewalld\n",
        );
        assert!(active);
        assert_eq!(others, vec!["inet firewalld", "ip my_fw"]);
    }

    #[tokio::test]
    async fn confirm_and_rollback_lifecycle_persists_only_confirmed() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-fw-test-{}-{}",
            std::process::id(),
            random_token_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());

        // Apply with confirmation required -> NOT persisted yet
        let res = mgr.apply_plan(enabled_plan(52021, true)).await.unwrap();
        assert!(res.pending_confirm);
        let token = res.confirm_token.clone().unwrap();
        assert!(!dir.join("firewall-state.json").exists());

        // Background non-confirm apply must be refused while pending
        assert!(mgr.apply_plan(enabled_plan(52021, false)).await.is_err());

        // Rollback removes table inet flyx_fw
        assert!(mgr.rollback(Some(&token)).await.unwrap());
        {
            let calls = fake.scripts.lock().unwrap();
            assert!(calls.last().unwrap().1.contains("delete table inet flyx_fw"));
        }

        // Apply again and confirm -> persisted to disk
        let res2 = mgr.apply_plan(enabled_plan(52021, true)).await.unwrap();
        let tok2 = res2.confirm_token.unwrap();
        mgr.confirm(&tok2).await.unwrap();
        assert!(dir.join("firewall-state.json").exists());

        // Wrong token fails when nothing pending
        assert!(mgr.confirm("bad").await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
