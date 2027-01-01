use crate::config::write_file_atomic;
use crate::nft_forward::{
    chain_rule_counts, listing_matches_expected_script_exact, NftCommandExecutor,
    SystemNftExecutor,
};
use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use flyx_common::crypto::constant_time_eq;
use flyx_common::firewall::{
    classify_sshd_t_failure, config_uncovered_ssh_ports, firewall_risk_warnings,
    parse_cidr_or_ip, parse_port_expr, parse_sshd_t_ssh_auth, partition_firewall_segments,
    render_firewall_script, resolve_sshd_config_auth, rollback_in_secs_from,
    sanitize_stderr_excerpt, scan_sshd_config_match_password, split_firewall_segments,
    split_sshd_arguments, split_sshd_directive, sshd_t_fallback_allowed,
    sshd_t_failure_allows_config_fallback, ssh_auth_key_only, unresolved_source_warnings,
    validate_firewall_plan, FirewallApplyResult, FirewallConfig, FirewallHostProbe,
    FirewallPlan, SshAuthProbe, SshAuthProbeError, SshdConfigSegment,
    MAX_CONFIRM_TIMEOUT_SECS, MIN_CONFIRM_TIMEOUT_SECS,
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

pub(crate) const FIREWALL_TAKEOVER_SCRIPT: &str = r#"set -eu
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
    /// R-13: the confirmed plan changed in memory (expired
    /// temporary openings reclaimed) but persisting it
    /// failed, so the state file / early fragment may not
    /// match `confirmed_plan`. The next reclaim pass
    /// retries the persist even though no expired opening
    /// remains to trigger it; cleared by any successful
    /// persist of the confirmed state.
    persist_dirty: bool,
    /// (generation, expiry) a temporary-port reaper is already
    /// armed for, so heartbeat background syncs do not spawn a
    /// sleeper task per sync.
    reaper_armed: Option<(String, i64)>,
    /// The persisted state file exists but could not be read or
    /// parsed. Startup must not treat this as "no confirmed
    /// plan" (which would delete the live table and overwrite
    /// the early-boot fragment with the delete script).
    state_load_failed: bool,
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
        let (mut persisted, state_load_failed) = persisted_state_load_status(&state_path);
        // Temporary openings (iperf3 / expiring) never survive a
        // restart, including ones persisted by older agents.
        if let Some(plan) = persisted.confirmed_plan.take() {
            persisted.confirmed_plan = Some(strip_temporary_managed_ports(plan));
        }
        Self {
            executor,
            state_path,
            runtime: Arc::new(Mutex::new(FirewallRuntime {
                confirmed_plan: persisted.confirmed_plan,
                pending: None,
                last_error: String::new(),
                persist_dirty: false,
                reaper_armed: None,
                state_load_failed,
            })),
            apply_mu: Arc::new(Mutex::new(())),
        }
    }

    /// Directory holding the throwaway sshd probe host key
    /// (the agent data dir, beside the firewall state file).
    fn ssh_probe_dir(&self) -> PathBuf {
        self.state_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// Re-apply the last confirmed firewall plan on agent startup so protection
    /// survives host reboots immediately, even before the panel reconnects.
    /// Unconfirmed plans are never persisted, so a reboot during a bad change
    /// automatically restores the previous confirmed state. When there is no
    /// confirmed *enabled* plan, any residual `flyx_fw` table is deleted: a
    /// candidate applied before an agent restart (never confirmed, so its
    /// rollback timer died with the old process) must not keep enforcing
    /// rules nobody confirmed.
    pub async fn restore_on_startup(&self) {
        let _guard = self.apply_mu.lock().await;
        if self.runtime.lock().await.state_load_failed {
            warn!(
                "persisted firewall state is unreadable/corrupt; keeping live table and early-boot fragment untouched"
            );
            self.runtime.lock().await.last_error = format!(
                "读取防火墙持久化状态失败（文件损坏或不可读），已保留当前内核规则与开机早期片段；请检查 {} 后重新应用并确认防火墙",
                self.state_path.display()
            );
            return;
        }
        let mut plan_opt = { self.runtime.lock().await.confirmed_plan.clone() };
        // Plans persisted by older versions omitted ssh_ports.
        // Rendering them without SSH-port subtraction / Docker
        // sensitive-port protection would open SSH to any source
        // until the next panel sync, so detect it once here.
        if let Some(plan) = plan_opt.as_mut() {
            if plan.config.enabled && plan.ssh_ports.is_empty() {
                let probe_dir = self.ssh_probe_dir();
                let ports = tokio::task::spawn_blocking(move || {
                    detect_ssh_with_source(&probe_dir).ports
                })
                .await
                .ok()
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| vec![22]);
                plan.ssh_ports = ports;
                self.runtime.lock().await.confirmed_plan = plan_opt.clone();
            }
        }
        // Keep the early-boot nft fragment in step with the
        // confirmed plan (covers upgrades where the plan was
        // confirmed before the fragment existed).
        let mut fragment_error: Option<String> = None;
        if let Err(e) = write_early_fragment(&self.state_path, plan_opt.as_ref()) {
            warn!(%e, "failed to sync early-boot firewall fragment on startup");
            let msg = format!("同步开机早期防火墙片段失败: {e}");
            self.runtime.lock().await.last_error = msg.clone();
            fragment_error = Some(msg);
        }
        let Some(plan) = plan_opt.filter(|p| p.config.enabled) else {
            self.delete_residual_table_on_startup().await;
            return;
        };
        match render_firewall_script(&plan) {
            Ok(script) => {
                if let Err(e) = self.executor.run(Some(&script), &["-f", "-"]).await {
                    warn!(%e, "failed to restore persisted flyx_fw table on startup");
                    let msg = format!("启动恢复防火墙失败: {e}");
                    let mut rt = self.runtime.lock().await;
                    rt.last_error = match fragment_error {
                        Some(fe) => format!("{fe}；{msg}"),
                        None => msg,
                    };
                } else {
                    info!("restored persisted flyx_fw host firewall on startup");
                    let warning = self.cleanup_confirmed_flows(&plan).await;
                    let text = error_and_notice_text(&warning.unwrap_or_default());
                    let mut rt = self.runtime.lock().await;
                    // Startup restore may retain a rollback
                    // notice from before the restart (R-07).
                    let merged = merge_last_error_notices(&rt.last_error, &text, false);
                    // merge_last_error_notices drops old error segments on
                    // success; a failed early-fragment write is still a live
                    // boot-window protection gap, so keep it visible.
                    rt.last_error = match fragment_error {
                        Some(fe) if !merged.contains(&fe) => {
                            if merged.trim().is_empty() {
                                fe
                            } else {
                                format!("{fe}；{merged}")
                            }
                        }
                        _ => merged,
                    };
                }
            }
            Err(e) => {
                warn!(%e, "invalid persisted firewall plan skipped on startup");
                let msg = format!("持久化防火墙规则无效: {e}");
                self.runtime.lock().await.last_error = match fragment_error {
                    Some(fe) => format!("{fe}；{msg}"),
                    None => msg,
                };
            }
        }
    }

    /// Delete a residual `flyx_fw` table when no confirmed enabled plan
    /// exists. Only a table that is actually present (or a permission
    /// failure that prevents even checking) is surfaced; hosts without
    /// nftables and without a table stay quiet.
    async fn delete_residual_table_on_startup(&self) {
        match self.executor.run(None, &["list", "tables"]).await {
            Ok(out) => {
                let (active, _) = parse_nft_tables(&out);
                if !active {
                    return;
                }
                match self.executor.run(Some(FLYX_FW_DELETE_SCRIPT), &["-f", "-"]).await {
                    Ok(_) => {
                        info!("deleted residual unconfirmed flyx_fw table on startup");
                    }
                    Err(e) => {
                        warn!(%e, "failed to delete residual flyx_fw table on startup");
                        self.runtime.lock().await.last_error =
                            format!("启动清理残留未确认防火墙表失败: {e}");
                    }
                }
            }
            Err(e) => {
                if nft_permission_denied(&e.to_string()) {
                    warn!(%e, "cannot check for residual flyx_fw table on startup: permission denied");
                    self.runtime.lock().await.last_error =
                        format!("无 nftables 权限（需要 CAP_NET_ADMIN），无法检查/清理残留防火墙表: {e}");
                }
            }
        }
    }

    /// Live probe of the host environment (never cached across calls so
    /// newly installed Docker / UFW / firewalld / SSH port changes are
    /// always reflected immediately).
    pub async fn probe_host(&self) -> FirewallHostProbe {
        // Reclaim expired temporary openings before the health
        // check (FW-21): an expired-but-present restricted port
        // otherwise reads as an externally tampered table and
        // the probe reports a false flush/heal cycle.
        self.reclaim_expired_temporary(None).await;
        let (nft_available, nft_version) = match self.executor.run(None, &["-v"]).await {
            Ok(v) => (true, v.trim().to_string()),
            Err(_) => (false, String::new()),
        };

        // `nft -v` only proves the binary exists. Listing tables is the
        // capability check: without CAP_NET_ADMIN it fails, and the probe
        // must report that instead of a clean-looking empty host.
        let mut nft_permission_ok = nft_available;
        let mut probe_error = String::new();
        let (mut table_active, other_nft_tables, has_ufw_nft_chain) = if nft_available {
            let tables_out = match self.executor.run(None, &["list", "tables"]).await {
                Ok(out) => out,
                Err(e) => {
                    if nft_permission_denied(&e.to_string()) {
                        nft_permission_ok = false;
                        probe_error = format!(
                            "无 nftables 权限（需要 CAP_NET_ADMIN），宿主防火墙无法读取/应用: {e}"
                        );
                    } else {
                        probe_error = format!("读取 nftables 表列表失败: {e}");
                    }
                    String::new()
                }
            };
            let (present, others) = parse_nft_tables(&tables_out);
            // A table that exists but was externally flushed (no chains)
            // enforces nothing: it must not count as active.
            let active = present && self.flyx_fw_table_healthy().await;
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
            ssh_ports_source,
            ssh_auth,
            ssh_auth_source,
            ssh_probe_error,
            docker_installed,
            docker_active,
            docker_interfaces,
            other_interfaces,
            ufw_installed,
            ufw_active,
            firewalld_installed,
            firewalld_active,
            can_takeover_external,
            early_unit_failed,
            early_unit_enabled,
            systemd_present,
        ) = tokio::task::spawn_blocking({
            let probe_dir = self.ssh_probe_dir();
            move || {
                let ssh = detect_ssh_with_source(&probe_dir);
                let (ssh_ports, ssh_ports_source, ssh_auth) =
                    (ssh.ports, ssh.ports_source, ssh.auth);
                let (ssh_auth_source, ssh_probe_error) =
                    (ssh.auth_source, ssh.probe_error);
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
            let can_takeover = is_root || crate::root_daemon::socket_available();
            // A failed early-restore unit means the boot window
            // before the agent started was fail-open; surface it
            // until the operator resets the unit state.
            let early_unit_failed = systemd_unit_failed("flyx-fw-early");
            let early_unit_enabled = systemd_unit_enabled("flyx-fw-early");
            let systemd_present = Path::new("/run/systemd/system").exists();

            (
                ssh_ports,
                ssh_ports_source,
                ssh_auth,
                ssh_auth_source,
                ssh_probe_error,
                docker_installed,
                docker_active,
                docker_interfaces,
                other_interfaces,
                ufw_installed,
                ufw_active,
                firewalld_installed,
                firewalld_active,
                can_takeover,
                early_unit_failed,
                early_unit_enabled,
                systemd_present,
                )
            }
        })
        .await
        .unwrap_or_else(|_| {
            (
                vec![22],
                "default".to_string(),
                None,
                String::new(),
                None,
                false,
                false,
                Vec::new(),
                Vec::new(),
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
            )
        });

        if early_unit_failed {
            let msg = "开机早期防火墙恢复单元 flyx-fw-early 处于 failed 状态（开机至 agent 启动窗口未受早期规则保护，当前表由 agent 恢复/对账兜底；修复后 systemctl reset-failed flyx-fw-early）";
            if probe_error.is_empty() {
                probe_error = msg.to_string();
            } else if !probe_error.contains(msg) {
                probe_error = format!("{probe_error}; {msg}");
            }
        }

        // External flush self-heal: a confirmed enabled plan whose table
        // vanished (or was flushed empty) is re-applied on probe, so the
        // host does not stay unprotected until the next panel sync.
        if nft_available && nft_permission_ok && !table_active {
            let (healed, heal_error) = self.heal_confirmed_table().await;
            if healed {
                table_active = true;
            } else if let Some(e) = heal_error {
                if probe_error.is_empty() {
                    probe_error = e;
                }
            }
        }
        if nft_available && nft_permission_ok {
            // Residual table with no confirmed enabled plan and no
            // pending change (e.g. candidate from before a restart
            // that startup cleanup could not delete, possibly only
            // a forward-drop chain surviving): remove it so
            // unconfirmed rules do not keep enforcing. The delete
            // helper itself re-checks confirmed/pending/presence,
            // so a confirmed/pending table is never touched here.
            if self.delete_residual_table_if_unconfirmed().await {
                table_active = false;
            }
        }

        let rt = self.runtime.lock().await;
        // Confirmed means the confirmed rules are actually live in the
        // kernel, not merely remembered by the agent.
        let confirmed = table_active
            && rt
                .confirmed_plan
                .as_ref()
                .is_some_and(|p| p.config.enabled)
            && rt.pending.is_none();
        let has_confirmed_state = rt.confirmed_plan.is_some();
        // FW-08: a confirmed enabled firewall without the
        // early-boot unit (stock node upgraded in place before
        // the unit existed, or unit disabled/removed) must be
        // visible, not silently unprotected at every boot
        // until the agent starts. Non-systemd hosts are exempt
        // (no unit could run there).
        if let Some(msg) = early_unit_missing_warning(
            rt.confirmed_plan
                .as_ref()
                .is_some_and(|p| p.config.enabled),
            systemd_present,
            early_unit_enabled,
            early_unit_failed,
        ) {
            if probe_error.is_empty() {
                probe_error = msg.to_string();
            } else if !probe_error.contains(msg) {
                probe_error = format!("{probe_error}; {msg}");
            }
        }
        let (pending_confirm, confirm_token, rollback_at_ms, rollback_in_secs, active_config) =
            match &rt.pending {
                Some(p) => (
                    true,
                    Some(p.token.clone()),
                    Some(p.rollback_at_ms),
                    // Relative remaining time on this (agent) clock
                    // so the browser countdown never compares its
                    // own clock against rollback_at_ms (FW-13).
                    Some(rollback_in_secs_from(
                        p.rollback_at_ms,
                        Utc::now().timestamp_millis(),
                    )),
                    Some(p.candidate_plan.config.clone()),
                ),
                None => (
                    false,
                    None,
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
            rollback_in_secs,
            ssh_ports,
            ssh_ports_source,
            confirmed_ssh_ports: rt
                .confirmed_plan
                .as_ref()
                .filter(|p| p.config.enabled)
                .map(|p| p.ssh_ports.clone())
                .unwrap_or_default(),
            ssh_auth,
            ssh_auth_source,
            ssh_auth_probe_error: ssh_probe_error,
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
            nft_permission_ok,
            has_confirmed_state: Some(has_confirmed_state),
            // Errors + notices only: a runtime last_error
            // written by an older agent (risk warnings merged
            // in) is partitioned at read so standing warnings
            // cannot resurrect the red box / badge after
            // upgrade, while event notices (auto-rollback)
            // stay visible for the panel's notice tier.
            last_error: {
                let (errors, _warnings, notices) =
                    partition_firewall_segments(&rt.last_error);
                let stored = errors
                    .into_iter()
                    .chain(notices)
                    .collect::<Vec<_>>()
                    .join("；");
                if stored.is_empty() {
                    probe_error
                } else if probe_error.is_empty() || stored.contains(&probe_error) {
                    stored
                } else {
                    format!("{stored}; {probe_error}")
                }
            },
            active_config,
        }
    }

    /// Whether `table inet flyx_fw` exists *and* still carries the
    /// full chain set with its rules. An externally flushed table
    /// exists but enforces nothing; a surviving input chain beside a
    /// flushed forward chain (or rules deleted one by one) is just
    /// as unprotected. When a plan is known, live chain rule counts
    /// must cover the rendered script's; otherwise input+forward
    /// must both exist with rules.
    async fn flyx_fw_table_healthy(&self) -> bool {
        let plan = {
            let rt = self.runtime.lock().await;
            match &rt.pending {
                Some(p) => Some(p.candidate_plan.clone()),
                None => rt.confirmed_plan.clone(),
            }
        };
        self.flyx_fw_table_healthy_for(plan.as_ref()).await
    }

    async fn flyx_fw_table_healthy_for(&self, plan: Option<&FirewallPlan>) -> bool {
        let out = match self
            .executor
            .run(None, &["list", "table", "inet", "flyx_fw"])
            .await
        {
            Ok(out) => out,
            Err(_) => return false,
        };
        flyx_fw_listing_healthy(&out, plan)
    }

    /// Re-apply the confirmed enabled plan when its table is missing or
    /// flushed empty. Returns `(table_now_active, error_to_surface)`.
    /// No-op (false, None) when a change is pending confirmation or no
    /// confirmed enabled plan exists.
    async fn heal_confirmed_table(&self) -> (bool, Option<String>) {
        let _guard = self.apply_mu.lock().await;
        let plan = {
            let rt = self.runtime.lock().await;
            if rt.pending.is_some() {
                return (false, None);
            }
            match &rt.confirmed_plan {
                Some(p) if p.config.enabled => p.clone(),
                _ => return (false, None),
            }
        };
        if self.flyx_fw_table_healthy().await {
            return (true, None);
        }
        let script = match render_firewall_script(&plan) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("已确认防火墙规则无效，无法自动恢复: {e}");
                self.runtime.lock().await.last_error = msg.clone();
                return (false, Some(msg));
            }
        };
        match self.executor.run(Some(&script), &["-f", "-"]).await {
            Ok(_) => {
                warn!("flyx_fw table was missing/empty; re-applied confirmed plan (external flush self-heal)");
                let warning = self.cleanup_confirmed_flows(&plan).await;
                // The heal itself is a notice the operator
                // should see (something flushed the table);
                // merge it with the cleanup text and preserve
                // prior notices instead of overwriting them.
                let heal_text = join_warnings_opt(&[
                    Some(
                        "检测到 flyx_fw 表缺失/为空，已自动重新应用已确认防火墙规则"
                            .to_string(),
                    ),
                    warning,
                ])
                .unwrap_or_default();
                let heal_text = error_and_notice_text(&heal_text);
                {
                    let mut rt = self.runtime.lock().await;
                    rt.last_error = merge_last_error_notices(&rt.last_error, &heal_text, true);
                }
                self.arm_reaper_for_confirmed().await;
                (true, None)
            }
            Err(e) => {
                let msg = format!("检测到 flyx_fw 表缺失/为空且自动恢复失败: {e}");
                warn!(%e, "failed to self-heal flyx_fw table after external flush");
                self.runtime.lock().await.last_error = msg.clone();
                (false, Some(msg))
            }
        }
    }

    /// Delete `flyx_fw` when neither a confirmed enabled plan nor a
    /// pending change justifies its existence. Returns true when the
    /// table was deleted.
    async fn delete_residual_table_if_unconfirmed(&self) -> bool {
        let _guard = self.apply_mu.lock().await;
        {
            let rt = self.runtime.lock().await;
            if rt.pending.is_some()
                || rt
                    .confirmed_plan
                    .as_ref()
                    .is_some_and(|p| p.config.enabled)
            {
                return false;
            }
        }
        // Presence, not health: a residual table whose input chain
        // was flushed but whose forward chain still policy-drops
        // blackholes forwarded traffic just the same and must go.
        match self.executor.run(None, &["list", "tables"]).await {
            Ok(out) => {
                let (present, _) = parse_nft_tables(&out);
                if !present {
                    return false;
                }
            }
            Err(e) => {
                if nft_permission_denied(&e.to_string()) {
                    self.runtime.lock().await.last_error = format!(
                        "无 nftables 权限（需要 CAP_NET_ADMIN），无法检查/清理残留防火墙表: {e}"
                    );
                }
                return false;
            }
        }
        match self
            .executor
            .run(Some(FLYX_FW_DELETE_SCRIPT), &["-f", "-"])
            .await
        {
            Ok(_) => {
                warn!("deleted residual flyx_fw table with no confirmed plan");
                true
            }
            Err(e) => {
                warn!(%e, "failed to delete residual flyx_fw table");
                self.runtime.lock().await.last_error =
                    format!("清理残留未确认防火墙表失败: {e}");
                false
            }
        }
    }

    /// Periodic reconciliation on the agent background cadence
    /// (not only when the panel probes): a confirmed table flushed
    /// externally is re-applied, and a residual table with no
    /// confirmed/pending justification is deleted, even while the
    /// panel is disconnected.
    pub async fn reconcile_periodic(&self) {
        // Expired temporary openings are reclaimed here too, so a
        // missed/dead reaper task cannot leave an iperf opening
        // live until the next panel sync.
        self.reclaim_expired_temporary(None).await;
        // Cheap presence/permission gate first so hosts without
        // nftables or without the table stay quiet.
        match self.executor.run(None, &["list", "tables"]).await {
            Ok(_) => {}
            Err(e) => {
                if nft_permission_denied(&e.to_string()) {
                    let (has_confirmed, has_pending) = {
                        let rt = self.runtime.lock().await;
                        (
                            rt.confirmed_plan
                                .as_ref()
                                .is_some_and(|p| p.config.enabled),
                            rt.pending.is_some(),
                        )
                    };
                    if has_confirmed || has_pending {
                        self.runtime.lock().await.last_error = format!(
                            "无 nftables 权限（需要 CAP_NET_ADMIN），宿主防火墙无法读取/应用: {e}"
                        );
                    }
                }
                return;
            }
        }
        if self.flyx_fw_table_healthy().await {
            self.delete_residual_table_if_unconfirmed().await;
            return;
        }
        let (healed, heal_error) = self.heal_confirmed_table().await;
        if !healed {
            if heal_error.is_none() {
                // No confirmed plan to heal (or a change is pending):
                // a present-but-unhealthy residual still goes.
                self.delete_residual_table_if_unconfirmed().await;
            }
        }
    }

    pub async fn apply_plan(&self, mut plan: FirewallPlan) -> Result<FirewallApplyResult> {
        validate_firewall_plan(&plan)?;
        let _guard = self.apply_mu.lock().await;
        // Convert relative temporary-port TTLs onto the agent's
        // own clock so panel/agent wall-clock skew (up to ±5 min
        // on the WS auth check) cannot extend or pre-expire an
        // opening. Legacy absolute timestamps are clamped to at
        // most 180s from receipt for the same reason.
        let now_ms = Utc::now().timestamp_millis();
        for mp in &mut plan.managed_ports {
            if mp.ttl_secs > 0 {
                mp.expires_at_ms =
                    now_ms + i64::from(mp.ttl_secs.min(3600)) * 1000;
            } else if mp.expires_at_ms > 0 {
                mp.expires_at_ms = mp.expires_at_ms.min(now_ms + 180_000);
            }
        }

        // The SSH lockout guard may only be waived by an explicit
        // interactive apply that carries the dead-man confirm
        // window. A background (require_confirm=false) sync must
        // never inherit a stored allow_ssh_lockout=true: if the SSH
        // accept rule's sources resolved to nothing, the background
        // sync pauses with an explicit reason instead of applying a
        // drop policy that locks SSH out with no rollback.
        let ssh_waiver = plan.allow_ssh_lockout && plan.require_confirm;
        // Always detect SSH ports on an enabled apply (not only
        // for the lockout guard): managed-port rendering subtracts
        // them and risk warnings name them. Agent detection wins
        // over a stale panel-supplied list.
        let ssh_detection = if plan.config.enabled {
            tokio::task::spawn_blocking({
                let probe_dir = self.ssh_probe_dir();
                move || detect_ssh_with_source(&probe_dir)
            })
            .await
            .unwrap_or_default()
        } else {
            SshDetection {
                ports: Vec::new(),
                ports_source: String::new(),
                ..Default::default()
            }
        };
        let (detected_ssh_ports, ssh_ports_source, ssh_auth) = (
            ssh_detection.ports,
            ssh_detection.ports_source,
            ssh_detection.auth,
        );
        if !detected_ssh_ports.is_empty() {
            plan.ssh_ports = detected_ssh_ports.clone();
        }
        if plan.config.enabled && plan.config.input_policy == "drop" && !ssh_waiver {
            // ALL detected SSH ports must be covered, not any one:
            // sshd may listen on several and the operator's entry
            // may be the uncovered one.
            let uncovered = config_uncovered_ssh_ports(&plan.config, &detected_ssh_ports);
            if !uncovered.is_empty() {
                let list: Vec<String> =
                    detected_ssh_ports.iter().map(|p| p.to_string()).collect();
                let missing: Vec<String> =
                    uncovered.iter().map(|p| p.to_string()).collect();
                let unresolved = unresolved_source_warnings(&plan.config);
                bail!(
                    "安全拦截：当前防火墙规则未放行全部检测到的 SSH 端口（检测到 {}，来源 {}，未覆盖 {}），为防止锁死已拒绝应用{}；请先添加 SSH 放行规则或修复引用节点 IP",
                    list.join(", "),
                    ssh_ports_source,
                    missing.join(", "),
                    if unresolved.is_empty() {
                        String::new()
                    } else {
                        format!("（{}）", unresolved.join("；"))
                    }
                );
            }
        }
        // Background sync pauses when the SSH port set changed
        // under the confirmed plan (sshd moved / socket unit
        // changed / detection source flipped): silently re-applying
        // could lock out the new entry or keep a stale opening,
        // and only an interactive apply+confirm should adopt the
        // new set as the baseline. An empty confirmed set (plan
        // persisted by an older agent) is an unknown baseline and
        // is adopted without pausing, so upgrades do not strand
        // every node. The panel mirrors this check on the probe
        // and the paused last_error drives the firewall_error
        // notification.
        if plan.config.enabled && !plan.require_confirm {
            let confirmed_ssh: Vec<u16> = {
                let rt = self.runtime.lock().await;
                rt.confirmed_plan
                    .as_ref()
                    .filter(|p| p.config.enabled)
                    .map(|p| p.ssh_ports.clone())
                    .unwrap_or_default()
            };
            if ssh_port_set_changed(&confirmed_ssh, &detected_ssh_ports) {
                bail!(
                    "检测到 SSH 端口集已变更（已确认 {:?} → 当前 {:?}，来源 {}），已暂停免确认后台同步；请在防火墙页核对 SSH 规则后手动应用并确认",
                    confirmed_ssh,
                    detected_ssh_ports,
                    ssh_ports_source
                );
            }
        }

        // Unresolved-source warnings ride the apply result and the
        // probe last_error surface in every direction (accept =
        // not allowing, drop = fail-open), never silently.
        let mut source_warnings = unresolved_source_warnings(&plan.config);
        for w in firewall_risk_warnings(
            &plan,
            &detected_ssh_ports,
            ssh_auth_key_only(ssh_auth.as_ref()),
        ) {
            if !source_warnings.contains(&w) {
                source_warnings.push(w);
            }
        }
        let source_warning = if source_warnings.is_empty() {
            None
        } else {
            Some(source_warnings.join("；"))
        };

        let script = render_firewall_script(&plan)?;

        // Pre-flight dry-run validation before touching live kernel rules.
        self.executor
            .run(Some(&script), &["-c", "-f", "-"])
            .await
            .map_err(|e| anyhow!("nftables 规则预检失败: {e}"))?;

        // Effective plan before this apply (pending candidate wins over
        // confirmed): newly added drop rules are diffed against it so
        // established flows matching them can be conntrack-cleaned.
        let old_effective: Option<FirewallPlan> = {
            let rt = self.runtime.lock().await;
            match &rt.pending {
                Some(p) => Some(p.candidate_plan.clone()),
                None => rt.confirmed_plan.clone(),
            }
        };

        // Disabling firewall: persist the disabled state FIRST,
        // then delete the table. The old order (kernel first)
        // diverged on persist failure: table gone now, old
        // confirmed plan resurrected on restart. Persist-first
        // failure changes nothing; a kernel-delete failure
        // restores the old persisted snapshot and reports.
        if !plan.config.enabled {
            let old_persisted = {
                let rt = self.runtime.lock().await;
                PersistedFirewallState {
                    confirmed_plan: rt.confirmed_plan.clone(),
                }
            };
            persist_state(
                &self.state_path,
                &PersistedFirewallState {
                    confirmed_plan: Some(plan.clone()),
                },
            )
            .map_err(|e| anyhow!("关闭防火墙失败（持久化禁用状态失败，内核规则未改动）: {e}"))?;
            if let Err(e) = self.executor.run(Some(&script), &["-f", "-"]).await {
                let restore = persist_state(&self.state_path, &old_persisted);
                let msg = match restore {
                    Ok(()) => format!(
                        "关闭防火墙失败（删除 flyx_fw 表失败，已恢复旧持久化状态，规则仍在生效）: {e}"
                    ),
                    Err(re) => format!(
                        "关闭防火墙失败且恢复旧持久化状态失败（degraded：内核旧规则仍在生效，重启后将按禁用状态清理）: {e}；恢复失败: {re}"
                    ),
                };
                self.runtime.lock().await.last_error = msg.clone();
                bail!("{msg}");
            }
            let mut rt = self.runtime.lock().await;
            if let Some(old) = rt.pending.take() {
                old.abort_handle.abort();
            }
            rt.confirmed_plan = Some(plan);
            rt.persist_dirty = false;
            rt.reaper_armed = None;
            rt.last_error.clear();
            drop(rt);
            return Ok(FirewallApplyResult {
                applied: true,
                pending_confirm: false,
                confirm_token: None,
                rollback_at_ms: None,
                rollback_in_secs: None,
                warning: None,
            });
        }

        // Background / non-confirm sync: never trample an active unconfirmed change.
        if !plan.require_confirm {
            {
                let rt = self.runtime.lock().await;
                if rt.pending.is_some() {
                    bail!("当前存在待确认的防火墙变更，请先确认保留或回滚后再同步");
                }
                // Confirmation-free sync is only for re-applying the
                // SAME user configuration that was already confirmed
                // interactively (managed ports / resolved IPs may
                // move). An agent with no confirmed enabled plan
                // (reinstall, wiped state, fresh machine reusing the
                // node) or a different confirmed configuration must
                // go through apply+confirm once — otherwise a drop
                // policy lands with no dead-man rollback, or a stale
                // panel copy silently overwrites the live config.
                match &rt.confirmed_plan {
                    Some(confirmed) if confirmed.config.enabled => {
                        if !firewall_configs_match(&confirmed.config, &plan.config) {
                            bail!(
                                "免确认后台同步的防火墙配置与 agent 已确认配置不一致，已暂停同步；请在防火墙页核对后手动应用并确认"
                            );
                        }
                    }
                    _ => {
                        bail!(
                            "agent 无已确认启用的防火墙状态，已暂停免确认后台同步；请在防火墙页手动应用并确认一次"
                        );
                    }
                }
            }
            // Persist FIRST, then apply to the kernel. The old
            // order diverged on persist failure (new rules live,
            // old plan resurrected on restart, reported as a
            // plain failure). Background sync only re-applies the
            // already-confirmed config, so a crash between persist
            // and kernel apply self-heals on restart/reconcile
            // with the intended plan; a kernel failure restores
            // the old persisted snapshot before reporting.
            let old_persisted = {
                let rt = self.runtime.lock().await;
                PersistedFirewallState {
                    confirmed_plan: rt.confirmed_plan.clone(),
                }
            };
            persist_state(
                &self.state_path,
                &PersistedFirewallState {
                    confirmed_plan: Some(plan.clone()),
                },
            )
            .map_err(|e| {
                anyhow!("后台同步防火墙失败（持久化失败，内核规则未改动）: {e}")
            })?;
            if let Err(e) = self.executor.run(Some(&script), &["-f", "-"]).await {
                let restore = persist_state(&self.state_path, &old_persisted);
                let msg = match restore {
                    Ok(()) => format!(
                        "应用防火墙规则失败（已恢复旧持久化状态，旧规则仍在生效）: {e}"
                    ),
                    Err(re) => format!(
                        "应用防火墙规则失败且恢复旧持久化状态失败（degraded：重启后将应用新计划，请检查磁盘）: {e}；恢复失败: {re}"
                    ),
                };
                self.runtime.lock().await.last_error = msg.clone();
                bail!("{msg}");
            }
            let cleanup_warning = self
                .cleanup_new_drop_flows(old_effective.as_ref(), &plan)
                .await;
            let warning = join_warnings_opt(&[source_warning.clone(), cleanup_warning]);
            let generation = plan.generation.clone();
            let next_expiry = next_temporary_expiry(&plan);
            {
                let mut rt = self.runtime.lock().await;
                rt.confirmed_plan = Some(plan);
                rt.persist_dirty = false;
                let text = error_and_notice_text(&warning.clone().unwrap_or_default());
                // Clean re-apply supersedes a stale rollback
                // notice even with nothing new to report (R-07).
                rt.last_error = merge_last_error_notices(&rt.last_error, &text, true);
            }
            // Temporary (iperf) openings must be reclaimed at
            // expiry even if the panel never syncs again — arm
            // the reaper on every path that makes them live.
            if let Some(expires_at_ms) = next_expiry {
                self.spawn_temporary_port_reaper(generation, expires_at_ms)
                    .await;
            }
            return Ok(FirewallApplyResult {
                applied: true,
                pending_confirm: false,
                confirm_token: None,
                rollback_at_ms: None,
                rollback_in_secs: None,
                warning,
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
        let cleanup_warning = self
            .cleanup_new_drop_flows(old_effective.as_ref(), &plan)
            .await;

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
        let warning = join_warnings_opt(&[source_warning, cleanup_warning]);
        let text = error_and_notice_text(&warning.clone().unwrap_or_default());
        // A fresh candidate applied cleanly supersedes the
        // previous rollback notice (R-07); if this candidate
        // itself rolls back, that records a new one.
        rt.last_error = merge_last_error_notices(&rt.last_error, &text, true);

        Ok(FirewallApplyResult {
            applied: true,
            pending_confirm: true,
            confirm_token: Some(token),
            rollback_at_ms: Some(rollback_at_ms),
            rollback_in_secs: Some(timeout_secs),
            warning,
        })
    }

    /// Arm the temporary-port reaper for a generation/expiry
    /// (deduplicated: heartbeat syncs re-arming the same window
    /// do not spawn a sleeper each time).
    async fn spawn_temporary_port_reaper(&self, generation: String, expires_at_ms: i64) {
        {
            let mut rt = self.runtime.lock().await;
            if rt.reaper_armed.as_ref() == Some(&(generation.clone(), expires_at_ms)) {
                return;
            }
            rt.reaper_armed = Some((generation.clone(), expires_at_ms));
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            // Sleep in <=1h slices and re-check (FW-28): an
            // expiry more than 1h out used to wake after the
            // 1h clamp, find nothing expired, and never re-arm,
            // leaving the opening to the periodic backstop.
            loop {
                let now = Utc::now().timestamp_millis();
                if expires_at_ms <= now {
                    break;
                }
                let wait_ms = (expires_at_ms - now).clamp(0, 3_600_000) as u64 + 1000;
                tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                // Superseded by a newer generation/expiry: the
                // newer reaper owns reclaim now.
                let rt = mgr.runtime.lock().await;
                if rt.reaper_armed.as_ref() != Some(&(generation.clone(), expires_at_ms)) {
                    return;
                }
            }
            {
                let mut rt = mgr.runtime.lock().await;
                if rt.reaper_armed.as_ref() == Some(&(generation.clone(), expires_at_ms)) {
                    rt.reaper_armed = None;
                }
            }
            // Retry a transient nft failure a few times; the
            // periodic reconcile is the backstop after that.
            for attempt in 0..3 {
                if mgr.reclaim_expired_temporary(Some(&generation)).await {
                    return;
                }
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            }
        });
    }

    /// Arm the reaper for whatever temporary openings the live
    /// confirmed plan currently carries (confirm / rollback /
    /// heal paths that make a plan live without a fresh sync).
    // Boxed future: reclaim_expired_temporary re-arms the
    // reaper for remaining openings, and the reaper task
    // calls reclaim — an unboxed async fn cycle the compiler
    // cannot prove Send for.
    fn arm_reaper_for_confirmed(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let armed = {
                let rt = self.runtime.lock().await;
                rt.confirmed_plan
                    .as_ref()
                    .filter(|p| p.config.enabled)
                    .and_then(|p| {
                        next_temporary_expiry(p).map(|e| (p.generation.clone(), e))
                    })
            };
            if let Some((generation, expires_at_ms)) = armed {
                self.spawn_temporary_port_reaper(generation, expires_at_ms)
                    .await;
            }
        })
    }

    /// Reclaim expired temporary managed openings from the live
    /// confirmed plan: re-apply it stripped and persist. Returns
    /// true when nothing (left) to reclaim for the generation —
    /// no expired entries, a newer generation superseded it, or
    /// an interactive change is pending (confirm re-arms the
    /// reaper, rollback restores a plan without the candidate's
    /// temporary ports). False only on an actual reclaim or
    /// persist failure (surfaced in last_error), so callers
    /// may retry: a persist failure after the kernel/runtime
    /// reclaim sets `persist_dirty` (R-13), and the retry
    /// below re-attempts the persist even though the expired
    /// entries are already gone — previously the retry saw
    /// nothing expired, returned true, and never persisted
    /// or re-armed the reaper for remaining openings.
    async fn reclaim_expired_temporary(&self, generation: Option<&str>) -> bool {
        let _guard = self.apply_mu.lock().await;
        let dirty_snapshot = {
            let rt = self.runtime.lock().await;
            if rt.pending.is_some() {
                // Confirm persists the candidate (clearing
                // dirty); rollback leaves dirty set for the
                // next reclaim pass.
                return true;
            }
            if rt.persist_dirty {
                Some(PersistedFirewallState {
                    confirmed_plan: rt.confirmed_plan.clone(),
                })
            } else {
                None
            }
        };
        if let Some(snapshot) = dirty_snapshot {
            match persist_state(&self.state_path, &snapshot) {
                Ok(()) => {
                    let mut rt = self.runtime.lock().await;
                    rt.persist_dirty = false;
                    // Only a successful persist clears the
                    // persist-failure segment (R-13); other
                    // segments survive.
                    rt.last_error = without_segments_containing(
                        &rt.last_error,
                        RECLAIM_PERSIST_FAILURE_MARKER,
                    );
                }
                Err(e) => {
                    warn!(%e, "retrying firewall state persist after expiry reclaim failed again");
                    {
                        let mut rt = self.runtime.lock().await;
                        rt.last_error = with_segment_replaced(
                            &rt.last_error,
                            RECLAIM_PERSIST_FAILURE_MARKER,
                            &format!(
                                "{RECLAIM_PERSIST_FAILURE_MARKER}（临时放行已回收，重启不会恢复）: {e}"
                            ),
                        );
                    }
                    // Remaining unexpired openings keep their
                    // reaper even while persisting keeps
                    // failing (R-13).
                    self.arm_reaper_for_confirmed().await;
                    return false;
                }
            }
            // Fall through: newly expired openings may also
            // need reclaiming in the same pass.
        }
        let (old_plan, stripped) = {
            let rt = self.runtime.lock().await;
            match &rt.confirmed_plan {
                Some(plan)
                    if plan.config.enabled
                        && generation.is_none_or(|g| plan.generation == g)
                        && plan.managed_ports.iter().any(|mp| {
                            mp.expires_at_ms > 0
                                && mp.expires_at_ms <= Utc::now().timestamp_millis()
                        }) =>
                {
                    // Only the expired entries go (FW-22): a
                    // concurrent unexpired temporary opening
                    // (another iperf test) must survive.
                    let now = Utc::now().timestamp_millis();
                    let mut next = plan.clone();
                    next.managed_ports
                        .retain(|mp| !(mp.expires_at_ms > 0 && mp.expires_at_ms <= now));
                    (plan.clone(), next)
                }
                _ => return true,
            }
        };
        let script = match render_firewall_script(&stripped) {
            Ok(script) => script,
            Err(e) => {
                warn!(%e, "failed to render stripped firewall plan for expiry reclaim");
                self.runtime.lock().await.last_error =
                    format!("回收过期临时防火墙放行失败（渲染）: {e}");
                return false;
            }
        };
        if let Err(e) = self.executor.run(Some(&script), &["-f", "-"]).await {
            warn!(%e, "failed to reclaim expired temporary firewall ports");
            self.runtime.lock().await.last_error =
                format!("回收过期临时防火墙放行失败: {e}");
            return false;
        }
        // Established flows through the reclaimed opening must
        // not ride established-accept until timeout (FW-22).
        let cleanup_warning = self
            .cleanup_new_drop_flows(Some(&old_plan), &stripped)
            .await;
        // Commit the stripped plan to the runtime before
        // persisting: reverting it on a persist failure would
        // let the table heal resurrect the expired opening.
        // The cleaned last_error is only committed once the
        // persist outcome is known (R-13).
        let (snapshot, cleaned_last_error) = {
            let mut rt = self.runtime.lock().await;
            rt.confirmed_plan = Some(stripped);
            // A successful reclaim clears its own earlier
            // failure segment (FW-28) instead of badging until
            // some unrelated sync overwrites last_error.
            let (errors, _w, notices) = partition_firewall_segments(&rt.last_error);
            let mut parts: Vec<String> = errors
                .into_iter()
                .filter(|e| !e.contains("回收过期临时"))
                .chain(notices)
                .collect();
            if let Some(w) = cleanup_warning {
                let text = error_and_notice_text(&w);
                for seg in split_firewall_segments(&text) {
                    if !parts.contains(&seg) {
                        parts.push(seg);
                    }
                }
            }
            (
                PersistedFirewallState {
                    confirmed_plan: rt.confirmed_plan.clone(),
                },
                parts.join("；"),
            )
        };
        if let Err(e) = persist_state(&self.state_path, &snapshot) {
            // Kernel + runtime are already stripped and the
            // persisted plan never carried temporary ports, so a
            // restart cannot resurrect them; still surface the
            // persist failure instead of logging it away, mark
            // the state dirty so the retry actually re-persists
            // (R-13), and keep the reaper armed for any
            // remaining unexpired openings.
            warn!(%e, "failed to persist firewall state after expiry reclaim");
            {
                let mut rt = self.runtime.lock().await;
                rt.persist_dirty = true;
                rt.last_error = with_segment_replaced(
                    &cleaned_last_error,
                    RECLAIM_PERSIST_FAILURE_MARKER,
                    &format!(
                        "{RECLAIM_PERSIST_FAILURE_MARKER}（临时放行已回收，重启不会恢复）: {e}"
                    ),
                );
            }
            self.arm_reaper_for_confirmed().await;
            return false;
        }
        {
            let mut rt = self.runtime.lock().await;
            rt.persist_dirty = false;
            rt.last_error = cleaned_last_error;
        }
        info!("reclaimed expired temporary firewall managed ports");
        // Remaining unexpired openings keep their reaper.
        self.arm_reaper_for_confirmed().await;
        true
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
        // The candidate table may have been externally flushed during the
        // confirmation window: never persist a confirmation for rules that
        // are not actually live. Re-apply first; on failure the pending
        // state (and its rollback timer) stays intact.
        let mut cleanup_warning: Option<String> = None;
        if let Some(candidate) = &snapshot.confirmed_plan {
            if candidate.config.enabled && !self.flyx_fw_table_healthy().await {
                let script = render_firewall_script(candidate)?;
                self.executor
                    .run(Some(&script), &["-f", "-"])
                    .await
                    .map_err(|e| {
                        anyhow!("确认前检测到防火墙表缺失/为空且重新应用失败，未确认: {e}")
                    })?;
                cleanup_warning = self.cleanup_confirmed_flows(candidate).await;
            }
        }
        // Persist first so a disk error keeps the pending timer alive instead of
        // silently losing confirmation state on restart.
        persist_state(&self.state_path, &snapshot)?;
        // Live sshd auth for the risk-warning set below: a
        // key-only sshd must not leave a stale SSH any-source
        // warning in last_error after confirmation.
        let ssh_key_only = tokio::task::spawn_blocking({
            let probe_dir = self.ssh_probe_dir();
            move || detect_ssh_with_source(&probe_dir)
        })
        .await
            .map(|d| ssh_auth_key_only(d.auth.as_ref()))
            .unwrap_or(false);
        let mut rt = self.runtime.lock().await;
        if let Some(pending) = rt.pending.take() {
            pending.abort_handle.abort();
            rt.confirmed_plan = Some(pending.candidate_plan);
            // Keep conntrack-cleanup / unresolved-source warnings
            // visible; confirming does not retroactively kill those
            // flows or resolve those sources.
            let mut source_warnings = unresolved_source_warnings(&confirmed_cfg);
            if let Some(candidate) = &snapshot.confirmed_plan {
                for w in firewall_risk_warnings(candidate, &candidate.ssh_ports, ssh_key_only) {
                    if !source_warnings.contains(&w) {
                        source_warnings.push(w);
                    }
                }
            }
            let warning = join_warnings_opt(&[
                if source_warnings.is_empty() {
                    None
                } else {
                    Some(source_warnings.join("；"))
                },
                cleanup_warning,
            ]);
            // Errors + notices (unresolved sources, conntrack
            // cleanup/tightening) stay in last_error; risk
            // warnings are the panel's structured warning set.
            // Prior notices survive a confirm with nothing
            // new, except a stale rollback notice, which a
            // clean confirm supersedes (R-07).
            rt.persist_dirty = false;
            let text = error_and_notice_text(&warning.unwrap_or_default());
            rt.last_error = merge_last_error_notices(&rt.last_error, &text, true);
        }
        drop(rt);
        // A candidate carrying temporary (iperf) openings only
        // becomes reclaimable once confirmed; arm the reaper now
        // (an expiry already past during the confirm window
        // reclaims ~1s later).
        self.arm_reaper_for_confirmed().await;
        info!("host firewall configuration confirmed and persisted");
        Ok(confirmed_cfg)
    }

    pub async fn rollback(&self, token_opt: Option<&str>) -> Result<bool> {
        let _guard = self.apply_mu.lock().await;
        let (rollback_plan, candidate_plan) = {
            let rt = self.runtime.lock().await;
            let Some(pending) = &rt.pending else {
                return Ok(false);
            };
            if let Some(tok) = token_opt.filter(|t| !t.trim().is_empty()) {
                if !constant_time_eq(pending.token.as_bytes(), tok.trim().as_bytes()) {
                    bail!("回滚令牌不匹配");
                }
            }
            (
                pending.rollback_plan.clone(),
                pending.candidate_plan.clone(),
            )
        };
        // Apply rollback before clearing pending state so a transient nft error
        // still allows retrying rollback or letting the dead-man timer retry.
        self.apply_rollback_plan(rollback_plan.as_ref()).await?;
        let cleanup_warning = match &rollback_plan {
            Some(plan) => {
                self.cleanup_new_drop_flows(Some(&candidate_plan), plan)
                    .await
            }
            None => None,
        };
        let mut rt = self.runtime.lock().await;
        if let Some(pending) = rt.pending.take() {
            pending.abort_handle.abort();
        }
        // Rollback notice + cleanup errors/notices, merged
        // with prior notices instead of replacing them. The
        // restored confirmed plan's unresolved-source errors must
        // stay visible too (they were dropped by the candidate's
        // apply response).
        let restored_unresolved = rollback_plan
            .as_ref()
            .map(|p| unresolved_source_warnings(&p.config).join("；"))
            .filter(|s| !s.is_empty());
        let rollback_text = join_warnings_opt(&[
            Some("已回滚至上一次确认状态".to_string()),
            cleanup_warning,
            restored_unresolved,
        ])
        .unwrap_or_default();
        let rollback_text = error_and_notice_text(&rollback_text);
        rt.last_error = merge_last_error_notices(&rt.last_error, &rollback_text, false);
        drop(rt);
        self.arm_reaper_for_confirmed().await;
        info!("host firewall rolled back to previous confirmed state");
        Ok(true)
    }

    async fn execute_timeout_rollback(&self, token: &str) {
        self.execute_timeout_rollback_with_delay(token, Duration::from_secs(30))
            .await;
    }

    /// Dead-man rollback with retry: a transient nft failure must not
    /// strand the unconfirmed candidate forever. Pending state is only
    /// cleared after the rollback actually applies (or a confirm / new
    /// apply supersedes this token); between attempts the apply lock is
    /// released so the user can still confirm or roll back manually.
    async fn execute_timeout_rollback_with_delay(&self, token: &str, retry_delay: Duration) {
        loop {
            {
                let _guard = self.apply_mu.lock().await;
                let (rollback_plan, candidate_plan) = {
                    let rt = self.runtime.lock().await;
                    let Some(pending) = &rt.pending else {
                        return;
                    };
                    if !constant_time_eq(pending.token.as_bytes(), token.as_bytes()) {
                        return;
                    }
                    (
                        pending.rollback_plan.clone(),
                        pending.candidate_plan.clone(),
                    )
                };
                warn!("host firewall confirmation timed out; automatically rolling back");
                match self.apply_rollback_plan(rollback_plan.as_ref()).await {
                    Ok(()) => {
                        let cleanup_warning = match &rollback_plan {
                            Some(plan) => {
                                self.cleanup_new_drop_flows(Some(&candidate_plan), plan)
                                    .await
                            }
                            None => None,
                        };
                        let mut rt = self.runtime.lock().await;
                        if let Some(pending) = &rt.pending {
                            if constant_time_eq(pending.token.as_bytes(), token.as_bytes()) {
                                rt.pending = None;
                            }
                        }
                        let restored_unresolved = rollback_plan
                            .as_ref()
                            .map(|p| unresolved_source_warnings(&p.config).join("；"))
                            .filter(|s| !s.is_empty());
                        let rollback_text = join_warnings_opt(&[
                            Some(
                                "防火墙变更超时未确认，已自动回滚至上一次确认状态"
                                    .to_string(),
                            ),
                            cleanup_warning,
                            restored_unresolved,
                        ])
                        .unwrap_or_default();
                        let rollback_text = error_and_notice_text(&rollback_text);
                        rt.last_error =
                            merge_last_error_notices(&rt.last_error, &rollback_text, false);
                        drop(rt);
                        self.arm_reaper_for_confirmed().await;
                        return;
                    }
                    Err(e) => {
                        warn!(%e, "automatic firewall rollback failed; will retry");
                        self.runtime.lock().await.last_error = format!(
                            "自动回滚失败，将自动重试（待确认规则仍在生效）: {e}"
                        );
                    }
                }
            }
            tokio::time::sleep(retry_delay).await;
        }
    }

    async fn apply_rollback_plan(&self, rollback_plan: Option<&FirewallPlan>) -> Result<()> {
        let script = match rollback_plan {
            Some(plan) if plan.config.enabled => match render_firewall_script(plan) {
                Ok(script) => script,
                // A persisted confirmed plan can become unrepresentable
                // after an upgrade (tightened validation). Retrying its
                // render forever would strand the unconfirmed candidate
                // and defeat the dead-man rollback, so fail closed by
                // removing the flyx_fw table instead.
                Err(e) => {
                    warn!(
                        %e,
                        "rollback plan failed validation/render; falling back to deleting flyx_fw table"
                    );
                    FLYX_FW_DELETE_SCRIPT.to_string()
                }
            },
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

        // Ensure flyx_fw is actually healthy in kernel (full chain
        // set + rules + policies, not merely a table name) before
        // touching the external firewall; re-apply and re-verify
        // first, aborting the takeover if it cannot be made live.
        if !self.flyx_fw_table_healthy_for(Some(&confirmed_plan)).await {
            let script = render_firewall_script(&confirmed_plan)?;
            self.executor
                .run(Some(&script), &["-f", "-"])
                .await
                .map_err(|e| anyhow!("重新激活 flyx_fw 失败，已中止接管: {e}"))?;
            if !self.flyx_fw_table_healthy_for(Some(&confirmed_plan)).await {
                bail!("flyx_fw 表重新应用后仍不完整（chain/规则/策略与已确认配置不一致），已中止接管，外部防火墙未改动");
            }
        }

        let target_arg = target_norm.clone();
        let script_result = tokio::task::spawn_blocking(move || -> Result<()> {
            let is_root = unsafe { libc::geteuid() } == 0;
            if is_root {
                let mut cmd = std::process::Command::new("/bin/sh");
                cmd.args(["-c", FIREWALL_TAKEOVER_SCRIPT, "sh", &target_arg])
                    .env_clear()
                    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
                let out = output_with_timeout(&mut cmd, Duration::from_secs(30))
                    .map_err(|e| anyhow!("执行外部防火墙接管失败: {e}"))?;
                if !out.status.success() {
                    bail!("外部防火墙接管脚本退出异常: {}", out.status);
                }
                Ok(())
            } else {
                crate::root_helper::run_root_op_wait(
                    crate::root_helper::RootOp::FirewallTakeover,
                    "flyx-fw-takeover",
                    [target_arg.as_str()],
                    Duration::from_secs(30),
                )
            }
        })
        .await
        .map_err(|e| anyhow!("外部防火墙接管任务异常: {e}"))
        .and_then(|r| r);

        // Re-apply flyx_fw right after the external firewall
        // shutdown attempt in case ufw/firewalld teardown touched
        // netfilter hooks — including when the takeover script
        // itself failed partway. If this fails the host may be
        // left with neither firewall: report failure, never a
        // clean takeover success.
        let script = render_firewall_script(&confirmed_plan)?;
        if let Err(e) = self.executor.run(Some(&script), &["-f", "-"]).await {
            warn!(%e, "re-applying flyx_fw after external firewall takeover failed");
            let msg = format!(
                "外部防火墙接管后重新应用 flyx_fw 失败，主机当前可能无防火墙防护: {e}{}",
                match &script_result {
                    Ok(()) => String::new(),
                    Err(se) => format!("；接管脚本亦失败: {se}"),
                }
            );
            self.runtime.lock().await.last_error = msg.clone();
            bail!("{msg}");
        }
        if let Err(e) = script_result {
            let msg = format!(
                "外部防火墙接管脚本失败（flyx_fw 已重新应用并保持生效）: {e}"
            );
            self.runtime.lock().await.last_error = msg.clone();
            bail!("{msg}");
        }
        // Verify the external firewall actually stopped; a script
        // exit-0 with ufw/firewalld still active (unit masked,
        // chains reloaded by another manager) is not a takeover.
        if let Some(still) = self.external_firewall_still_active(&target_norm).await {
            let msg = format!(
                "接管后校验发现 {target_norm} 仍在运行（{still}），接管未完成；flyx_fw 已重新应用保持生效，请手动停用 {target_norm} 后重试"
            );
            self.runtime.lock().await.last_error = msg.clone();
            bail!("{msg}");
        }
        if !self.flyx_fw_table_healthy_for(Some(&confirmed_plan)).await {
            let msg =
                "接管后 flyx_fw 表不完整（chain/规则/策略与已确认配置不一致），接管未完成，请检查 nftables 状态"
                    .to_string();
            self.runtime.lock().await.last_error = msg.clone();
            bail!("{msg}");
        }

        // Flows established while the external firewall was in charge
        // must not bypass flyx_fw drop rules after takeover.
        // The takeover itself is a notice; cleanup
        // errors/notices ride along, prior notices preserved.
        let cleanup_warning = self.cleanup_new_drop_flows(None, &confirmed_plan).await;
        let takeover_text = join_warnings_opt(&[
            Some(format!(
                "已接管外部防火墙（{target_norm} 已停用，flyx_fw 保持生效）"
            )),
            cleanup_warning,
        ])
        .unwrap_or_default();
        let takeover_text = error_and_notice_text(&takeover_text);
        {
            let mut rt = self.runtime.lock().await;
            rt.last_error = merge_last_error_notices(&rt.last_error, &takeover_text, true);
        }

        drop(_guard);
        Ok(self.probe_host().await)
    }

    /// Post-takeover verification: `Some(reason)` when the target
    /// external firewall is still active by unit state or by its
    /// nft chains/table surviving.
    async fn external_firewall_still_active(&self, target: &str) -> Option<String> {
        let tables_out = self
            .executor
            .run(None, &["list", "tables"])
            .await
            .unwrap_or_default();
        let (_, others) = parse_nft_tables(&tables_out);
        let mut has_ufw_chain = false;
        if target == "ufw" {
            for (fam, tbl) in [("ip", "filter"), ("inet", "filter")] {
                if others.iter().any(|t| t == &format!("{fam} {tbl}")) {
                    let out = self
                        .executor
                        .run(None, &["list", "table", fam, tbl])
                        .await
                        .unwrap_or_default();
                    if out.contains("ufw-before-input") {
                        has_ufw_chain = true;
                    }
                }
            }
        }
        let target_owned = target.to_string();
        let unit_active = tokio::task::spawn_blocking(move || {
            systemd_unit_active(&target_owned)
                || (target_owned == "ufw" && detect_ufw_active(false))
        })
        .await
        .unwrap_or(false);
        external_still_active_reason(target, &others, has_ufw_chain, unit_active)
    }

    /// Delete conntrack entries matching drop rules that are new in
    /// `new_plan` relative to `old_plan`. The input/forward chains accept
    /// established flows before user rules, so without this a freshly
    /// added drop rule would not affect already-established connections
    /// until they time out. Returns a warning to surface (probe
    /// `last_error`) when cleanup could not be done completely.
    async fn cleanup_new_drop_flows(
        &self,
        old_plan: Option<&FirewallPlan>,
        new_plan: &FirewallPlan,
    ) -> Option<String> {
        self.cleanup_new_drop_flows_inner(old_plan, new_plan, true)
            .await
    }

    /// Startup restore / self-heal variant (FW-21): re-applying
    /// the already-confirmed plan is not a tightening, so the
    /// `tightening_warnings(None, …)` "存量连接" notice must not
    /// be minted (it reappeared on every startup/heal and, via
    /// notice preservation, never left). Conntrack cleanup of
    /// flows matching the confirmed drop rules still runs.
    async fn cleanup_confirmed_flows(&self, plan: &FirewallPlan) -> Option<String> {
        self.cleanup_new_drop_flows_inner(None, plan, false).await
    }

    async fn cleanup_new_drop_flows_inner(
        &self,
        old_plan: Option<&FirewallPlan>,
        new_plan: &FirewallPlan,
        report_tightening: bool,
    ) -> Option<String> {
        let local_ips = local_ip_addresses();
        let tightening = if report_tightening {
            tightening_warnings(old_plan, new_plan)
        } else {
            Vec::new()
        };
        if local_ips.is_empty() {
            let (would_clean, _) = conntrack_delete_calls(
                old_plan,
                new_plan,
                &[std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            );
            if would_clean.is_empty() {
                return if tightening.is_empty() {
                    None
                } else {
                    Some(tightening.join("；"))
                };
            }
            let mut parts = tightening;
            parts.push(
                "无法枚举本机地址，未执行 conntrack 清理（避免误删出站/转发连接），已建立连接可能持续到超时"
                    .to_string(),
            );
            return Some(parts.join("；"));
        }
        let (calls, partial) = conntrack_delete_calls(old_plan, new_plan, &local_ips);
        if calls.is_empty() && !partial {
            return if tightening.is_empty() {
                None
            } else {
                Some(tightening.join("；"))
            };
        }
        let mut problems: Vec<String> = Vec::new();
        if partial {
            problems.push("drop 规则范围过大，仅清理了部分端口".to_string());
        }
        // Bounded total time: cleanup runs under the apply lock, so a
        // hanging conntrack must not stall confirm/rollback handling.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        for args in &calls {
            if std::time::Instant::now() >= deadline {
                problems.push("conntrack 清理超时，仅清理了部分连接".to_string());
                break;
            }
            if !crate::root_daemon::has_local_net_cap(crate::privs::MASK_NET_ADMIN) {
                if !crate::root_daemon::socket_available() {
                    problems.push(
                        "root daemon 不可用且 agent 无 CAP_NET_ADMIN，无法清理存量连接"
                            .to_string(),
                    );
                    break;
                }
                match crate::root_daemon::conntrack_via_daemon(args.clone(), 2000).await {
                    Ok(out) if out.success() => {}
                    Ok(out) => {
                        let stderr = out.stderr;
                        // conntrack exits non-zero when nothing matched.
                        if !stderr.contains("0 flow entries") && problems.is_empty() {
                            problems.push(format!(
                                "conntrack 清理失败: {}",
                                stderr.trim().chars().take(160).collect::<String>()
                            ));
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("未在可信目录") || msg.contains("系统工具 conntrack") {
                            problems.push(
                                "未找到 conntrack 工具，无法清理存量连接".to_string(),
                            );
                            break;
                        }
                        if msg.contains("超时") {
                            if problems.is_empty() {
                                problems.push("conntrack 清理超时".to_string());
                            }
                        } else if problems.is_empty() {
                            problems.push(format!("conntrack 清理失败: {msg}"));
                        }
                    }
                }
                continue;
            }
            let mut cmd = match crate::privs::helper_tokio(
                "conntrack",
                crate::privs::MASK_NET_ADMIN,
            ) {
                Ok(c) => c,
                Err(_) => {
                    problems.push(
                        "未找到 conntrack 工具，无法清理存量连接".to_string(),
                    );
                    break;
                }
            };
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                cmd.args(args.iter().map(String::as_str))
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .output(),
            )
            .await;
            match result {
                Ok(Ok(output)) if output.status.success() => {}
                Ok(Ok(output)) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    // conntrack exits non-zero when nothing matched.
                    if !stderr.contains("0 flow entries") && problems.is_empty() {
                        problems.push(format!(
                            "conntrack 清理失败: {}",
                            stderr.trim().chars().take(160).collect::<String>()
                        ));
                    }
                }
                Ok(Err(e)) => {
                    if problems.is_empty() {
                        problems.push(format!("conntrack 清理失败: {e}"));
                    }
                }
                Err(_) => {
                    if problems.is_empty() {
                        problems.push("conntrack 清理超时".to_string());
                    }
                }
            }
        }
        let cleanup_problem = if problems.is_empty() {
            None
        } else {
            Some(format!(
                "新增 drop/移除放行的存量连接清理未完全完成（{}），已建立连接可能持续到超时",
                problems.join("、")
            ))
        };
        join_warnings_opt(&[
            cleanup_problem,
            if tightening.is_empty() {
                None
            } else {
                Some(tightening.join("；"))
            },
        ])
    }

    /// Remove the host firewall entirely. The kernel table is deleted
    /// first and any failure is reported with state intact, so a failed
    /// clear never leaves a live drop table that the agent has forgotten
    /// (the uninstall path depends on this error to abort).
    pub async fn clear(&self) -> Result<()> {
        let _guard = self.apply_mu.lock().await;
        if let Err(e) = self
            .executor
            .run(Some(FLYX_FW_DELETE_SCRIPT), &["-f", "-"])
            .await
        {
            let msg = format!("删除 flyx_fw 防火墙表失败，规则可能仍在生效: {e}");
            self.runtime.lock().await.last_error = msg.clone();
            bail!("{msg}");
        }
        // Both persisted artifacts must go: the state file
        // (agent startup restore) AND the early-boot fragment
        // (flyx-fw-early.service applies it before the agent
        // starts). Deleting only the state file left a
        // confirmed drop policy resurrecting at every reboot
        // after clear/uninstall — with no agent state left to
        // explain or remove it. Attempt both even if the
        // first removal fails, then report.
        let mut remove_error: Option<String> = None;
        for path in [early_fragment_path(&self.state_path), self.state_path.clone()] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    if remove_error.is_none() {
                        remove_error = Some(format!("{}: {e}", path.display()));
                    }
                }
            }
        }
        // The kernel table is gone: clear runtime confirmed/pending
        // state before reporting file-removal errors, otherwise the
        // next probe/reconcile would heal and resurrect the firewall.
        {
            let mut rt = self.runtime.lock().await;
            if let Some(old) = rt.pending.take() {
                old.abort_handle.abort();
            }
            rt.confirmed_plan = None;
            rt.persist_dirty = false;
            rt.reaper_armed = None;
            rt.last_error.clear();
        }
        if let Some(e) = remove_error {
            let msg = format!(
                "flyx_fw 表已删除，但删除持久化状态/开机早期片段失败，重启后可能恢复旧规则: {e}"
            );
            self.runtime.lock().await.last_error = msg.clone();
            bail!("{msg}");
        }
        Ok(())
    }
}

/// The error+notice portion of a warning text for
/// `last_error`: standing risk warnings no longer ride
/// `last_error` (they rendered as a red error box and a
/// permanent node-list badge; the panel recomputes them as
/// structured warnings), but errors (unresolved sources,
/// conntrack-cleanup failures) and event notices
/// (conntrack-tightening, auto-rollback, heal, takeover)
/// must keep a channel to the panel's error/notice tiers
/// instead of being silently dropped on the agent. The full
/// warning text still returns in the apply result.
/// Marker segment for a failed persist after expiry
/// reclaim (R-13); kept as a constant so the failure, its
/// retry, and its clearing all match on the same text.
const RECLAIM_PERSIST_FAILURE_MARKER: &str = "回收过期临时放行后持久化失败";

/// `text` with every segment containing `needle` removed,
/// other segments preserved in order.
fn without_segments_containing(text: &str, needle: &str) -> String {
    split_firewall_segments(text)
        .into_iter()
        .filter(|seg| !seg.contains(needle))
        .collect::<Vec<_>>()
        .join("；")
}

/// `text` with any segment containing `needle` replaced by
/// `segment` (appended when none was present).
fn with_segment_replaced(text: &str, needle: &str, segment: &str) -> String {
    let base = without_segments_containing(text, needle);
    if base.is_empty() {
        segment.to_string()
    } else {
        format!("{base}；{segment}")
    }
}

fn error_and_notice_text(warning: &str) -> String {
    let (errors, _warnings, notices) = partition_firewall_segments(warning);
    errors.into_iter().chain(notices).collect::<Vec<_>>().join("；")
}

/// Merge a new error/notice text into the stored `last_error`
/// without dropping notices already there (an auto-rollback
/// or tightening notice must survive a later confirm/heal
/// that has nothing new to report). Errors from the new text
/// replace old errors; old notices are preserved, except
/// the historical rollback notice once superseded (below).
///
/// `supersede_rollback` is explicit (R-07): a successful
/// apply/confirm/heal/takeover with nothing new to report
/// (`new_text` empty) must still clear a stale "已自动回滚"
/// notice instead of leaving it resident forever — the old
/// `!new_text.is_empty()` heuristic only cleared it when
/// the clean success happened to carry some other segment.
/// Callers that merely restore state at startup, or that
/// are themselves recording a fresh rollback, pass `false`;
/// any non-empty new text supersedes regardless, as before.
fn merge_last_error_notices(
    existing: &str,
    new_text: &str,
    supersede_rollback: bool,
) -> String {
    let (new_errors, _w, new_notices) = partition_firewall_segments(new_text);
    let (_e, _w2, old_notices) = partition_firewall_segments(existing);
    let supersede_rollback = supersede_rollback || !new_text.trim().is_empty();
    let mut parts: Vec<String> = Vec::new();
    for part in new_errors
        .into_iter()
        .chain(new_notices)
        .chain(old_notices.into_iter().filter(|n| {
            !supersede_rollback
                || !(n.contains("已自动回滚") || n.contains("已回滚至上一次确认状态"))
        }))
    {
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    parts.join("；")
}

fn join_warnings_opt(parts: &[Option<String>]) -> Option<String> {
    let joined: Vec<&str> = parts
        .iter()
        .filter_map(|p| p.as_deref())
        .filter(|p| !p.is_empty())
        .collect();
    if joined.is_empty() {
        return None;
    }
    // Error-first budgeting (FW-37): the 1024-char cap must
    // never cut a tail Error segment off behind long warning
    // text. Segments are kept whole, errors first, then
    // notices, then warnings, until the budget fills.
    let (errors, warnings, notices) =
        partition_firewall_segments(&joined.join("；"));
    let mut out = String::new();
    let ordered = errors
        .iter()
        .map(|seg| (true, seg))
        .chain(notices.iter().map(|seg| (false, seg)))
        .chain(warnings.iter().map(|seg| (false, seg)));
    for (is_error, seg) in ordered {
        let extra = if out.is_empty() {
            seg.chars().count()
        } else {
            seg.chars().count() + 1
        };
        if out.chars().count() + extra > 1024 {
            if out.is_empty() && is_error {
                // A single oversized error segment is kept
                // truncated rather than dropped entirely.
                return Some(seg.chars().take(1024).collect());
            }
            // R-08: an oversized warning/notice is dropped
            // whole, never truncated. Truncating it cut the
            // classifying tail predicate (e.g. "对任意来源
            // 放行" behind a long rule name), so the fragment
            // reclassified as an Error and rode `last_error`
            // as a red failure. Standing warnings are
            // recomputed by the panel as structured warnings,
            // so dropping the oversized text loses no signal.
            continue;
        }
        if !out.is_empty() {
            out.push('；');
        }
        out.push_str(seg);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn external_still_active_reason(
    target: &str,
    other_tables: &[String],
    has_ufw_chain: bool,
    unit_active: bool,
) -> Option<String> {
    match target {
        "ufw" => {
            if has_ufw_chain {
                Some("ufw nft chain 仍存在".to_string())
            } else if unit_active {
                Some("ufw 服务/配置仍启用".to_string())
            } else {
                None
            }
        }
        "firewalld" => {
            if other_tables.iter().any(|t| t == "inet firewalld") {
                Some("inet firewalld 表仍存在".to_string())
            } else if unit_active {
                Some("firewalld 服务仍在运行".to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Whether the listing carries a `flyx_managed_restricted` rule
/// whose dport expression overlaps `port_expr` (single port,
/// range, or `{ a, b-c }` set as nft lists them).
fn listing_restricted_port_present(listing: &str, port_expr: &str) -> bool {
    let Ok(want) = parse_port_expr(port_expr) else {
        return false;
    };
    for line in listing.lines() {
        if !line.contains("flyx_managed_restricted") {
            continue;
        }
        let Some(rest) = line.split("dport ").nth(1) else {
            continue;
        };
        let expr = rest
            .trim()
            .trim_start_matches('{')
            .split(['}', ' '])
            .next()
            .unwrap_or("")
            .trim_end_matches(',');
        // Set form lists several items; check each comma item in
        // the brace group too.
        let mut candidates: Vec<&str> = vec![expr];
        if rest.trim_start().starts_with('{') {
            if let Some(group) = rest.split('}').next() {
                candidates.extend(group.split(',').map(|x| x.trim().trim_start_matches('{').trim()));
            }
        }
        for cand in candidates {
            if let Ok(ranges) = parse_port_expr(cand) {
                if ranges.iter().any(|r| {
                    want.iter()
                        .any(|w| r.start <= w.end && w.start <= r.end)
                }) {
                    return true;
                }
            }
        }
    }
    false
}

/// Pure core of the flyx_fw health check (see
/// `flyx_fw_table_healthy_for`).
fn flyx_fw_listing_healthy(listing: &str, plan: Option<&FirewallPlan>) -> bool {
    if let Some(plan) = plan.filter(|p| p.config.enabled) {
        if let Ok(script) = render_firewall_script(plan) {
            // Policies are part of health: a forward chain flipped
            // to accept (or input to accept) beside intact rules is
            // not the confirmed protection.
            let counts = chain_rule_counts(listing);
            let policy_ok = |chain: &str, policy: &str| {
                let mut in_chain = false;
                for line in listing.lines() {
                    let t = line.trim();
                    if t.starts_with("chain ") {
                        in_chain = t
                            .strip_prefix("chain ")
                            .and_then(|r| r.split_whitespace().next())
                            == Some(chain);
                    } else if in_chain && t.starts_with("type ") {
                        return t.contains(&format!("policy {policy}"));
                    }
                }
                false
            };
            // Exact rule-count match, not live >= expected: an
            // extra live rule (expired temporary opening not yet
            // reclaimed, externally added accept) is not the
            // confirmed protection either, and must trigger
            // heal/reclaim instead of reading healthy. The table
            // is exclusively ours (render flushes it atomically)
            // and nft lists one rule per line, so counts are
            // directly comparable (verified against real nft
            // listings on the build machine).
            if !(counts.contains_key("input")
                && counts.contains_key("forward")
                && policy_ok("input", &plan.config.input_policy)
                && policy_ok("forward", &plan.config.forward_policy)
                && listing_matches_expected_script_exact(listing, &script))
            {
                return false;
            }
            // Temporary openings checked by identity, not just
            // count: an expired restricted port still present in
            // the listing (count could coincidentally match if
            // another rule vanished) is unhealthy; a live
            // unexpired one must be present.
            let now_ms = Utc::now().timestamp_millis();
            for mp in &plan.managed_ports {
                if mp.expires_at_ms == 0 {
                    continue;
                }
                let present = listing_restricted_port_present(listing, &mp.port);
                if mp.expires_at_ms <= now_ms && present {
                    return false;
                }
                // A TCP-only temporary port colliding with a
                // sensitive port renders nothing by design
                // (subtraction); do not heal-loop over it.
                let subtracted_away = mp.protocol == "tcp"
                    && parse_port_expr(&mp.port).is_ok_and(|ranges| {
                        let sensitive =
                            flyx_common::firewall::sensitive_tcp_ports(&plan.ssh_ports);
                        ranges.iter().all(|r| {
                            (r.start..=r.end).all(|port| sensitive.contains(&port))
                        })
                    });
                if mp.expires_at_ms > now_ms
                    && !mp.allow_sources.is_empty()
                    && !present
                    && !subtracted_away
                {
                    return false;
                }
            }
            return true;
        }
        // An enabled plan that fails validation/render is not
        // healthy; never fall through to the generic rule-count
        // fallback (which would mask a broken persisted plan and
        // let takeover stop the external firewall before failing).
        return false;
    }
    let counts = chain_rule_counts(listing);
    counts.get("input").is_some_and(|n| *n > 0)
        && counts.get("forward").is_some_and(|n| *n > 0)
}

/// Config equality ignoring panel-resolved sources (managed ports
/// and resolved IPs legitimately change between background syncs;
/// the user configuration must not).
fn firewall_configs_match(a: &FirewallConfig, b: &FirewallConfig) -> bool {
    fn normalized(cfg: &FirewallConfig) -> FirewallConfig {
        let mut out = cfg.clone();
        for rule in &mut out.rules {
            rule.resolved_sources.clear();
        }
        for lf in &mut out.local_forwards {
            lf.resolved_sources.clear();
        }
        out
    }
    normalized(a) == normalized(b)
}

/// Whether an nft error message indicates missing CAP_NET_ADMIN rather
/// than a missing table/binary.
pub fn nft_permission_denied(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("operation not permitted")
        || low.contains("permission denied")
        || low.contains("you must be root")
}

/// Local interface addresses, used to scope conntrack cleanup to flows
/// whose original destination is this host. Without the destination
/// filter `--orig-port-dst 443` also deletes unrelated outbound/forwarded
/// connections to remote port 443.
fn local_ip_addresses() -> Vec<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut out: Vec<IpAddr> = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                let family = (*ifa.ifa_addr).sa_family as i32;
                if family == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        sin.sin_addr.s_addr,
                    ))));
                } else if family == libc::AF_INET6 {
                    let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    out.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out.sort();
    out.dedup();
    out
}

/// One drop-rule matcher for conntrack cleanup. `port_from == 0` means
/// all ports (protocol `any`); `source` empty means any source.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DropMatcher {
    proto: String,
    port_from: u16,
    port_to: u16,
    source: String,
    source_is_v6: bool,
}

fn drop_matchers(plan: Option<&FirewallPlan>) -> BTreeSet<DropMatcher> {
    rule_matchers(plan, "drop")
}

fn rule_matchers(plan: Option<&FirewallPlan>, action: &str) -> BTreeSet<DropMatcher> {
    let mut out = BTreeSet::new();
    let Some(plan) = plan.filter(|p| p.config.enabled) else {
        return out;
    };
    for rule in &plan.config.rules {
        if !rule.enabled || rule.action != action {
            continue;
        }
        let srcs: &[String] = if rule.resolved_sources.iter().any(|x| !x.trim().is_empty()) {
            &rule.resolved_sources
        } else {
            &rule.sources
        };
        // A source-restricted rule that resolved to zero IPs renders no
        // nft rule at all; there is nothing to clean up for it.
        if (!rule.source_node_ids.is_empty() || !rule.sources.is_empty()) && srcs.is_empty() {
            continue;
        }
        let mut sources: Vec<(String, bool)> = Vec::new();
        if srcs.is_empty() {
            sources.push((String::new(), false));
        } else {
            for raw in srcs {
                if let Ok((canon, is_v6)) = parse_cidr_or_ip(raw) {
                    sources.push((canon, is_v6));
                }
            }
            if sources.is_empty() {
                continue;
            }
        }
        let (protos, ranges): (&[&str], Vec<(u16, u16)>) = match rule.protocol.as_str() {
            // `any` also drops ICMP etc.; conntrack cleanup covers the
            // TCP/UDP flows that carry established sessions.
            "any" => (&["tcp", "udp"], vec![(0, 0)]),
            "tcp" | "udp" => {
                let proto: &[&str] = if rule.protocol == "tcp" {
                    &["tcp"]
                } else {
                    &["udp"]
                };
                let ranges = parse_port_expr(&rule.port)
                    .map(|rs| rs.iter().map(|r| (r.start, r.end)).collect())
                    .unwrap_or_default();
                (proto, ranges)
            }
            "both" => {
                let ranges = parse_port_expr(&rule.port)
                    .map(|rs| rs.iter().map(|r| (r.start, r.end)).collect())
                    .unwrap_or_default();
                (&["tcp", "udp"], ranges)
            }
            _ => continue,
        };
        for proto in protos {
            for (from, to) in &ranges {
                for (source, is_v6) in &sources {
                    out.insert(DropMatcher {
                        proto: (*proto).to_string(),
                        port_from: *from,
                        port_to: *to,
                        source: source.clone(),
                        source_is_v6: *is_v6,
                    });
                }
            }
        }
    }
    out
}

/// Flows the plan explicitly lets in: accept rules, auto-allowed
/// managed ports, and local-forward entry ports. Removing any of
/// these under a drop policy (or a new drop rule) must clean the
/// established flows, exactly like adding a drop rule — the
/// established-accept at the top of the chain otherwise keeps them
/// alive until timeout.
fn accept_matchers(plan: Option<&FirewallPlan>) -> BTreeSet<DropMatcher> {
    let mut out = rule_matchers(plan, "accept");
    let Some(plan) = plan.filter(|p| p.config.enabled) else {
        return out;
    };
    for mp in &plan.managed_ports {
        // Source-restricted temporary openings render even
        // with auto_allow_inbounds off, so their flows are
        // accept-matched for cleanup regardless (FW-22);
        // unrestricted managed ports only when auto-allowed.
        if !plan.config.auto_allow_inbounds && mp.allow_sources.is_empty() {
            continue;
        }
        let protos: &[&str] = match mp.protocol.as_str() {
            "tcp" => &["tcp"],
            "udp" => &["udp"],
            "both" => &["tcp", "udp"],
            _ => continue,
        };
        // Restricted openings match only their sources, so
        // reclaim cleanup does not delete unrelated flows to
        // the same port.
        let mut sources: Vec<(String, bool)> = Vec::new();
        if mp.allow_sources.is_empty() {
            sources.push((String::new(), false));
        } else {
            for raw in &mp.allow_sources {
                if let Ok((canon, is_v6)) = parse_cidr_or_ip(raw) {
                    sources.push((canon, is_v6));
                }
            }
            if sources.is_empty() {
                continue;
            }
        }
        if let Ok(ranges) = parse_port_expr(&mp.port) {
            for proto in protos {
                for r in &ranges {
                    for (source, is_v6) in &sources {
                        out.insert(DropMatcher {
                            proto: (*proto).to_string(),
                            port_from: r.start,
                            port_to: r.end,
                            source: source.clone(),
                            source_is_v6: *is_v6,
                        });
                    }
                }
            }
        }
    }
    for lf in &plan.config.local_forwards {
        if !lf.enabled {
            continue;
        }
        let srcs: &[String] = if lf.resolved_sources.iter().any(|x| !x.trim().is_empty()) {
            &lf.resolved_sources
        } else {
            &lf.sources
        };
        if (!lf.source_node_ids.is_empty() || !lf.sources.is_empty()) && srcs.is_empty() {
            continue;
        }
        let mut sources: Vec<(String, bool)> = Vec::new();
        if srcs.is_empty() {
            sources.push((String::new(), false));
        } else {
            for raw in srcs {
                if let Ok((canon, is_v6)) = parse_cidr_or_ip(raw) {
                    sources.push((canon, is_v6));
                }
            }
        }
        let protos: &[&str] = match lf.protocol.as_str() {
            "tcp" => &["tcp"],
            "udp" => &["udp"],
            "both" => &["tcp", "udp"],
            _ => continue,
        };
        for proto in protos {
            for (source, is_v6) in &sources {
                out.insert(DropMatcher {
                    proto: (*proto).to_string(),
                    port_from: lf.in_port,
                    port_to: lf.in_port,
                    source: source.clone(),
                    source_is_v6: *is_v6,
                });
            }
        }
    }
    out
}

/// Tightenings whose established flows cannot be enumerated for
/// targeted conntrack cleanup (a policy flip covers every port;
/// deleting all conntrack would also kill the panel/agent/kernel
/// outbound flows). These are explicit warnings instead of silent
/// bypass-until-timeout.
fn tightening_warnings(old_plan: Option<&FirewallPlan>, new_plan: &FirewallPlan) -> Vec<String> {
    let mut out = Vec::new();
    if !new_plan.config.enabled {
        return out;
    }
    let old = old_plan.filter(|p| p.config.enabled);
    match old {
        None => {
            if new_plan.config.input_policy == "drop"
                || new_plan.config.forward_policy == "drop"
            {
                out.push(
                    "防火墙默认 drop 策略已生效，但此前已建立的存量连接不受新策略影响、可能持续到超时（如需立即断开请手动清理 conntrack）"
                        .to_string(),
                );
            }
        }
        Some(old) => {
            if old.config.input_policy == "accept" && new_plan.config.input_policy == "drop" {
                out.push(
                    "入站默认策略已由 accept 收紧为 drop：此前已建立的存量连接不受新策略影响、可能持续到超时（如需立即断开请手动清理 conntrack）"
                        .to_string(),
                );
            }
            if old.config.forward_policy == "accept"
                && new_plan.config.forward_policy == "drop"
            {
                out.push(
                    "转发默认策略已由 accept 收紧为 drop：此前已建立的转发存量连接不受新策略影响、可能持续到超时"
                        .to_string(),
                );
            }
            let docker_rank = |m: &str| match m {
                "standard" => 0,
                "strict" => 1,
                _ => 2,
            };
            if docker_rank(&new_plan.config.docker_mode)
                > docker_rank(&old.config.docker_mode)
            {
                out.push(format!(
                    "Docker 防火墙模式已由 {} 收紧为 {}：此前已建立的容器发布端口/桥接存量连接可能持续到超时",
                    old.config.docker_mode, new_plan.config.docker_mode
                ));
            }
            if old.config.auto_allow_forwards && !new_plan.config.auto_allow_forwards {
                out.push(
                    "已关闭转发自动放行：此前已建立的转发存量连接可能持续到超时".to_string(),
                );
            }
            let removed_ifaces: Vec<&String> = old
                .config
                .custom_interfaces
                .iter()
                .filter(|i| !new_plan.config.custom_interfaces.contains(i))
                .collect();
            if !removed_ifaces.is_empty() {
                out.push(format!(
                    "已移除信任网卡 {}：经该网卡已建立的存量连接可能持续到超时",
                    removed_ifaces
                        .iter()
                        .map(|i| i.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
    out
}

/// Upper bound on conntrack invocations per apply; wider drop ranges
/// are partially cleaned and reported instead of stalling the apply.
const MAX_CONNTRACK_DELETE_CALLS: usize = 256;

/// Build `conntrack -D` argument lists for drop matchers present in
/// `new_plan` but not in `old_plan`. Returns `(calls, truncated)`.
fn conntrack_delete_calls(
    old_plan: Option<&FirewallPlan>,
    new_plan: &FirewallPlan,
    local_ips: &[std::net::IpAddr],
) -> (Vec<Vec<String>>, bool) {
    if local_ips.is_empty() {
        // Fail closed: without local destination addresses a port-only
        // conntrack delete would also kill outbound/forwarded flows.
        return (Vec::new(), false);
    }
    let old = drop_matchers(old_plan);
    let new = drop_matchers(Some(new_plan));
    let mut targets: BTreeSet<DropMatcher> = new.difference(&old).cloned().collect();
    // Removed accept/managed/local-forward entries: clean their
    // established flows when the new plan would drop them (drop
    // input policy, or any drop rule now covering the surface).
    if new_plan.config.enabled
        && (new_plan.config.input_policy == "drop" || !new.is_empty())
    {
        let old_accept = accept_matchers(old_plan);
        let new_accept = accept_matchers(Some(new_plan));
        targets.extend(old_accept.difference(&new_accept).cloned());
    }
    let mut calls: Vec<Vec<String>> = Vec::new();
    let mut truncated = false;
    for m in &targets {
        let families: &[&str] = if m.source.is_empty() {
            &["ipv4", "ipv6"]
        } else if m.source_is_v6 {
            &["ipv6"]
        } else {
            &["ipv4"]
        };
        let ports: Vec<Option<u16>> = if m.port_from == 0 {
            vec![None]
        } else {
            (m.port_from..=m.port_to).map(Some).collect()
        };
        for family in families {
            let family_ips: Vec<std::net::IpAddr> = local_ips
                .iter()
                .copied()
                .filter(|ip| match family {
                    &"ipv4" => ip.is_ipv4(),
                    _ => ip.is_ipv6(),
                })
                .collect();
            // If enumeration failed entirely keep the legacy broad
            // cleanup (caller adds a warning); when local addresses are
            // known, skip families with none (no local destination).
            let dests: Vec<Option<std::net::IpAddr>> = if local_ips.is_empty() {
                vec![None]
            } else {
                family_ips.into_iter().map(Some).collect()
            };
            for port in &ports {
                for dest in &dests {
                    if calls.len() >= MAX_CONNTRACK_DELETE_CALLS {
                        truncated = true;
                        return (calls, truncated);
                    }
                    let mut args = vec![
                        "-D".to_string(),
                        "-f".to_string(),
                        (*family).to_string(),
                        "-p".to_string(),
                        m.proto.clone(),
                    ];
                    if let Some(dest) = dest {
                        args.push("-d".to_string());
                        args.push(dest.to_string());
                    }
                    if let Some(port) = port {
                        args.push("--orig-port-dst".to_string());
                        args.push(port.to_string());
                    }
                    if !m.source.is_empty() {
                        args.push("-s".to_string());
                        args.push(m.source.clone());
                    }
                    calls.push(args);
                }
            }
        }
    }
    (calls, truncated)
}

fn persisted_state_load_status(path: &Path) -> (PersistedFirewallState, bool) {
    match std::fs::read_to_string(path) {
        Ok(raw) => match serde_json::from_str::<PersistedFirewallState>(&raw) {
            Ok(state) => (state, false),
            Err(_) => (PersistedFirewallState::default(), true),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (PersistedFirewallState::default(), false)
        }
        Err(_) => (PersistedFirewallState::default(), true),
    }
}

fn load_persisted_state(path: &Path) -> PersistedFirewallState {
    persisted_state_load_status(path).0
}

/// Plan as persisted: temporary managed openings (source-
/// restricted iperf3 ports and anything with an expiry) are
/// stripped, so they cannot reappear after a reboot or agent
/// restart. The live table keeps them until expiry / the next
/// sync; the panel's periodic reconcile re-adds them only while
/// the task is actually active.
fn strip_temporary_managed_ports(mut plan: FirewallPlan) -> FirewallPlan {
    plan.managed_ports
        .retain(|mp| mp.allow_sources.is_empty() && mp.expires_at_ms == 0);
    plan
}

/// Early-boot nft fragment beside the state file, applied by
/// `flyx-fw-early.service` before network-pre.target so a
/// confirmed drop policy is live before interfaces come up
/// (closing the fail-open window until the agent starts). Only
/// ever holds the confirmed plan (temporary ports stripped) or
/// the delete script when disabled/unconfirmed — a pending
/// candidate is never written here.
fn early_fragment_path(state_path: &Path) -> PathBuf {
    state_path.with_file_name("firewall-early.nft")
}

fn early_fragment_script(plan: Option<&FirewallPlan>) -> Result<String> {
    match plan {
        Some(p) if p.config.enabled => {
            render_firewall_script(&strip_temporary_managed_ports(p.clone()))
        }
        _ => Ok(FLYX_FW_DELETE_SCRIPT.to_string()),
    }
}

fn write_early_fragment(state_path: &Path, plan: Option<&FirewallPlan>) -> Result<()> {
    let script = early_fragment_script(plan)?;
    write_file_atomic(&early_fragment_path(state_path), script.as_bytes())
        .map_err(|e| anyhow!("写入开机早期防火墙片段失败: {e}"))
}

fn persist_state(path: &Path, state: &PersistedFirewallState) -> Result<()> {
    let stripped = PersistedFirewallState {
        confirmed_plan: state
            .confirmed_plan
            .clone()
            .map(strip_temporary_managed_ports),
    };
    // Pre-render the early fragment before touching either
    // file (FW-21): a render failure changes nothing.
    let early_script = early_fragment_script(stripped.confirmed_plan.as_ref())?;
    let raw = serde_json::to_vec_pretty(&stripped)?;
    // Snapshot the old state file so a fragment-write failure
    // rolls the JSON back instead of leaving state and
    // fragment describing different plans (reboot would
    // early-apply one and agent-restore the other).
    let old_raw = std::fs::read(path).ok();
    write_file_atomic(path, &raw)
        .map_err(|e| anyhow!("保存防火墙持久化状态失败: {e}"))?;
    if let Err(e) = write_file_atomic(&early_fragment_path(path), early_script.as_bytes())
        .map_err(|e| anyhow!("写入开机早期防火墙片段失败: {e}"))
    {
        let rollback = match &old_raw {
            Some(old) => write_file_atomic(path, old),
            None => match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(re) if re.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(re) => Err(re),
            },
        };
        return Err(match rollback {
            Ok(()) => e,
            Err(re) => anyhow!("{e}；且回滚防火墙持久化状态失败: {re}"),
        });
    }
    Ok(())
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
        let Some((key, value)) = split_sshd_directive(raw) else {
            continue;
        };
        if key == "match" {
            break;
        }
        if key == "port" {
            // Supports `Port 2222`, `Port=2222`, `Port "2222"`
            // and trailing comments the same way sshd does.
            if let Some(tokens) = split_sshd_arguments(&value) {
                for tok in tokens {
                    if let Ok(p) = tok.parse::<u16>() {
                        if p > 0 {
                            ports.insert(p);
                        }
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

/// Parse `sshd -T` effective-config output: one `port <n>` line
/// per listening port, with Include directives and defaults
/// already resolved by sshd itself.
pub fn parse_sshd_t_ports(output: &str) -> Vec<u16> {
    parse_sshd_config_ports(output)
}

/// Combine SSH port sources. `sshd -T` (effective config:
/// Include, multiple Port lines and defaults resolved by sshd
/// itself) is authoritative when it succeeds — config-file Port
/// lines it does not report are stale leftovers (a file sshd no
/// longer includes, an overridden drop-in) and must not widen
/// the lockout guard's required set or keep a dead opening
/// alive. An active ssh.socket still unions in both cases:
/// socket activation listens where systemd says, whatever sshd
/// config claims. Without sshd -T, the config-file union is the
/// fallback. The returned label names the source so a surprising
/// port can be judged real vs leftover.
fn combine_ssh_port_sources(
    sshd_t: Option<Vec<u16>>,
    config: Vec<u16>,
    socket: Vec<u16>,
) -> (Vec<u16>, String) {
    let socket_set: BTreeSet<u16> = socket.into_iter().filter(|p| *p > 0).collect();
    if let Some(effective) = sshd_t.filter(|v| !v.is_empty()) {
        let mut ports: BTreeSet<u16> = effective.into_iter().filter(|p| *p > 0).collect();
        let extra_socket = socket_set.iter().any(|p| !ports.contains(p));
        ports.extend(socket_set);
        let source = if extra_socket {
            "sshd -T+socket"
        } else {
            "sshd -T"
        };
        return (ports.into_iter().collect(), source.to_string());
    }
    let mut ports: BTreeSet<u16> = config.into_iter().filter(|p| *p > 0).collect();
    let had_socket = !socket_set.is_empty();
    ports.extend(socket_set);
    if ports.is_empty() {
        return (vec![22], "default".to_string());
    }
    let source = if had_socket { "config+socket" } else { "config" };
    (ports.into_iter().collect(), source.to_string())
}

/// Whether the live SSH port set differs from the confirmed
/// plan's baseline. An empty baseline (plan persisted by an
/// older agent that did not record it) is unknown, not a change.
fn ssh_port_set_changed(confirmed: &[u16], detected: &[u16]) -> bool {
    if confirmed.is_empty() {
        return false;
    }
    let a: BTreeSet<u16> = confirmed.iter().copied().collect();
    let b: BTreeSet<u16> = detected.iter().copied().collect();
    a != b
}

/// Earliest temporary-opening expiry in a plan, if any.
fn next_temporary_expiry(plan: &FirewallPlan) -> Option<i64> {
    plan.managed_ports
        .iter()
        .map(|mp| mp.expires_at_ms)
        .filter(|e| *e > 0)
        .min()
}

/// Result of one SSH detection pass: ports (+source), the
/// sshd auth verdict (+where it came from), and why `sshd -T`
/// failed when it did. The probe error is reported even when
/// the config fallback still determined auth, so the panel
/// can show both facts instead of a generic unknown.
struct SshDetection {
    ports: Vec<u16>,
    ports_source: String,
    auth: Option<SshAuthProbe>,
    auth_source: String,
    probe_error: Option<SshAuthProbeError>,
}

impl Default for SshDetection {
    fn default() -> Self {
        Self {
            ports: vec![22],
            ports_source: "default".to_string(),
            auth: None,
            auth_source: String::new(),
            probe_error: None,
        }
    }
}

/// One `sshd -T` attempt: stdout on success, classified
/// failure otherwise. stderr is captured, never swallowed —
/// it is the only evidence distinguishing a missing privsep
/// directory from a broken config from a host-key problem.
fn run_sshd_t(probe_key: Option<&Path>) -> Result<String, SshAuthProbeError> {
    let Some(mut cmd) = crate::privs::helper_std("sshd", crate::privs::MASK_NONE) else {
        return Err(SshAuthProbeError::new(
            "sshd_not_found",
            "sshd 不在可信目录（/usr/sbin:/usr/bin:/sbin:/bin）中，未找到 OpenSSH 服务端（或其安装位置不受信任，拒绝经 PATH 执行）"
                .to_string(),
        ));
    };
    cmd.args(["-T", "-f", "/etc/ssh/sshd_config"]);
    if let Some(key) = probe_key {
        cmd.arg("-h").arg(key);
    }
    match output_with_timeout(&mut cmd, Duration::from_secs(10)) {
        Ok(out) if out.status.success() => {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        Ok(out) => Err(classify_sshd_t_failure(&String::from_utf8_lossy(
            &out.stderr,
        ))),
        Err(e) => Err(SshAuthProbeError::new(
            "spawn_failed",
            format!("sshd -T 无法启动: {e}"),
        )),
    }
}

fn detect_ssh_with_source(probe_dir: &Path) -> SshDetection {
    // 0. `sshd -T` effective config. May fail as the non-root
    // agent (host keys / privilege-separation dir / config
    // permissions); the config-file resolution below is the
    // fallback for auth, the config-file/socket parses for
    // ports. Every failure is classified from stderr and
    // reported — a same-version agent must never leave the
    // panel guessing between "old agent" and a concrete cause
    // like the missing /run/sshd on old OpenSSH.
    let mut sshd_t: Option<Vec<u16>> = None;
    let mut ssh_auth: Option<SshAuthProbe> = None;
    let mut auth_source = String::new();
    let mut probe_error: Option<SshAuthProbeError> = None;
    // Plain `sshd -T` first (root agent: real host keys load).
    // As the canonical non-root agent it always fails with
    // "no hostkeys available" (host keys are 0600 root), which
    // would make auth detection permanently unknown; retry
    // with a throwaway probe host key (`-h` overrides the
    // configured HostKey list for this print-only run, the
    // auth/port output is unaffected). The plain failure is
    // expected in that shape and is not reported when the
    // retry succeeds; when both fail, the retry's stderr is
    // the diagnostic one (host keys already taken care of).
    let mut sshd_t_output: Option<String> = None;
    // The plain run's error is kept alongside the retry's: it
    // decides whether a probe-key failure may fall back to
    // config判定 (a plain config_syntax must not be laundered
    // by probe_key_failed/probe_key_invalid) and is reported
    // when it is the more fundamental failure.
    let mut plain_error: Option<SshAuthProbeError> = None;
    match run_sshd_t(None) {
        Ok(text) => sshd_t_output = Some(text),
        Err(plain_err) => {
            if plain_err.code == "sshd_not_found" || plain_err.code == "spawn_failed" {
                probe_error = Some(plain_err);
            } else {
                plain_error = Some(plain_err);
                match ensure_sshd_probe_hostkey_existed(probe_dir) {
                    Ok((probe_key, existed)) => match run_sshd_t(Some(&probe_key)) {
                        Ok(text) => sshd_t_output = Some(text),
                        Err(retry_err) if retry_err.code == "probe_key_invalid" && existed => {
                            // Pre-existing probe key is corrupt /
                            // unloadable: regenerate it once and
                            // retry, instead of leaving detection
                            // broken until manual deletion.
                            match regenerate_sshd_probe_hostkey(probe_dir) {
                                Ok(probe_key) => match run_sshd_t(Some(&probe_key)) {
                                    Ok(text) => sshd_t_output = Some(text),
                                    Err(retry_err) => probe_error = Some(retry_err),
                                },
                                Err(key_err) => probe_error = Some(key_err),
                            }
                        }
                        Err(retry_err) => probe_error = Some(retry_err),
                    },
                    Err(key_err) => probe_error = Some(key_err),
                }
            }
        }
    }
    if sshd_t_output.is_none() {
        if let (Some(plain), Some(final_err)) = (plain_error.clone(), probe_error.take()) {
            probe_error = Some(reported_probe_error(plain, final_err));
        }
    }
    if let Some(text) = &sshd_t_output {
        sshd_t = Some(parse_sshd_t_ports(text));
        ssh_auth = parse_sshd_t_ssh_auth(text);
        if ssh_auth.is_some() {
            auth_source = "sshd -T".to_string();
        } else {
            // sshd -T ran but printed no auth keys (ancient
            // sshd?): fall through to config resolution.
            probe_error = Some(SshAuthProbeError::new(
                "auth_fields_missing",
                "sshd -T 输出缺少认证方式字段（passwordauthentication 等），无法据此判定"
                    .to_string(),
            ));
        }
    }
    // 1. Config files. When sshd -T determined auth, scan for
    // Match-block password enables it cannot see. When it
    // could not, resolve auth from the config chain itself
    // (Include inline order, first value wins, defaults yes)
    // — strictly the files sshd would read, so a stale
    // non-included drop-in cannot fabricate or veto a verdict.
    // The fallback判定 only runs for failures that say
    // nothing about config validity (privsep/host-key/
    // permission): a config sshd rejected, an unreadable
    // config, or a missing sshd stays unknown, because the
    // running sshd may serve an older config than the file.
    let config_scan = collect_sshd_config_files();
    let config_files = &config_scan.files;
    if ssh_auth.is_some() {
        let mut match_password = false;
        let mut scan_incomplete = !config_scan.complete;
        for (content, in_match, outer_conditional) in config_files {
            let scan =
                scan_sshd_config_match_password(content, *in_match, *outer_conditional);
            match_password |= scan.match_password_enabled;
            scan_incomplete |= scan.incomplete;
        }
        if match_password {
            let mut auth = ssh_auth.unwrap_or_default();
            auth.password_authentication = Some(true);
            ssh_auth = Some(auth);
        } else if scan_incomplete && ssh_auth_key_only(ssh_auth.as_ref()) {
            // The Match scan could not faithfully cover the
            // config chain (unreadable/oversize file, include
            // overflow, unparseable Include): a Match password
            // enable may hide in the unscanned part, so the
            // sshd -T key-only verdict must not suppress the
            // SSH any-source warning (and a manual confirmation
            // must not cover it either). Force password-enabled
            // and name the reason.
            let mut auth = ssh_auth.unwrap_or_default();
            auth.password_authentication = Some(true);
            ssh_auth = Some(auth);
            probe_error = Some(SshAuthProbeError::new(
                "match_scan_incomplete",
                "sshd -T 显示密钥登录，但 Match 块扫描未能完整覆盖 sshd 配置链（文件不可读/过大、Include 超限或无法解析），可能漏看 Match 内开启的密码登录；已按密码登录开启保留警告，请检查 /etc/ssh/sshd_config 及 Include 文件权限与数量"
                    .to_string(),
            ));
        }
    } else {
        // Gate on BOTH attempts: probe_key_failed/invalid is
        // neutral and defers to the plain error (only a plain
        // privsep/host-key/permission failure permits判定; a
        // plain config_syntax etc. vetoes). The reported
        // probe_error may already be the plain error merged
        // back in, so pass plain_error explicitly.
        let fallback_allowed = probe_error.as_ref().is_some_and(|e| {
            sshd_t_fallback_allowed(plain_error.as_ref().map(|p| p.code.as_str()), &e.code)
        });
        let segments = collect_sshd_config_auth_segments();
        let outcome = resolve_sshd_config_auth(&segments);
        if fallback_allowed {
            match outcome.auth {
                Some(auth) => {
                    ssh_auth = Some(auth);
                    auth_source = "config".to_string();
                }
                None if outcome.match_password_enabled => {
                    // A readable Match enable proves a password
                    // path even when the rest is undeterminable.
                    ssh_auth = Some(SshAuthProbe {
                        password_authentication: Some(true),
                        ..Default::default()
                    });
                    auth_source = "config".to_string();
                }
                None => {}
            }
        } else if outcome.match_password_enabled {
            // No fallback判定 (invalid/missing sshd/config),
            // but a readable Match password enable still
            // proves a password path in the file sshd would
            // serve once fixed: keep the warning, never let a
            // manual confirmation cover it.
            ssh_auth = Some(SshAuthProbe {
                password_authentication: Some(true),
                ..Default::default()
            });
            auth_source = "config".to_string();
        }
    }
    let mut config_ports = BTreeSet::new();
    if sshd_t.as_ref().is_none_or(|v| v.is_empty()) {
        for (content, _, _) in config_files {
            config_ports.extend(parse_sshd_config_ports(content));
        }
    }
    // 2. Ubuntu 22.10+/24.04 systemd socket-activated ssh.socket
    let mut socket_ports = Vec::new();
    if let Some(mut cmd) = crate::privs::helper_std("systemctl", crate::privs::MASK_NONE) {
        if let Ok(out) = output_with_timeout(
            cmd.args(["show", "-p", "Listen", "ssh.socket", "sshd.socket"]),
            Duration::from_secs(5),
        ) {
            if out.status.success()
                && (systemd_unit_active("ssh.socket") || systemd_unit_active("sshd.socket"))
            {
                socket_ports =
                    parse_systemd_ssh_socket_ports(&String::from_utf8_lossy(&out.stdout));
            }
        }
    }
    let (ports, source) = combine_ssh_port_sources(
        sshd_t,
        config_ports.into_iter().collect(),
        socket_ports,
    );
    SshDetection {
        ports,
        ports_source: source,
        auth: ssh_auth,
        auth_source,
        probe_error,
    }
}

/// Which failure to report when both sshd -T attempts failed.
/// A probe-key failure on the retry is the diagnostic one
/// only when the plain failure was itself fallback-eligible
/// (host key / privsep / permission — the retry was the
/// expected remedy). When the plain run already rejected the
/// config (config_syntax, config_unreadable, unknown, ...),
/// that is the fundamental failure: report it, with the
/// probe-key failure appended, instead of letting
/// probe_key_failed/probe_key_invalid hide it.
fn reported_probe_error(
    plain: SshAuthProbeError,
    final_err: SshAuthProbeError,
) -> SshAuthProbeError {
    let probe_key = matches!(
        final_err.code.as_str(),
        "probe_key_failed" | "probe_key_invalid"
    );
    if probe_key && !sshd_t_failure_allows_config_fallback(&plain.code) {
        return SshAuthProbeError::new(
            &plain.code,
            format!(
                "{}（探针 host key 重试亦失败：{}）",
                plain.message, final_err.message
            ),
        );
    }
    final_err
}

/// Throwaway host key used only so a non-root agent can run
/// `sshd -T -h <key>` (see detect_ssh_with_source). Generated
/// once into the agent data dir (0600, agent-owned, clearly
/// named/commented as a probe key — the real sshd never loads
/// it); reused afterwards. Serialized in-process so parallel
/// probes cannot race ssh-keygen's overwrite prompt. Failure
/// carries its concrete reason for the panel instead of a
/// silent unknown.
fn probe_hostkey_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    &LOCK
}

fn ensure_sshd_probe_hostkey(dir: &Path) -> Result<PathBuf, SshAuthProbeError> {
    ensure_sshd_probe_hostkey_existed(dir).map(|(path, _)| path)
}

/// Like `ensure_sshd_probe_hostkey`, also reporting whether
/// the key already existed (a pre-existing key sshd refuses
/// to load is corrupt and gets regenerated once; a freshly
/// generated one failing is a permissions/environment issue
/// regeneration would not fix).
fn ensure_sshd_probe_hostkey_existed(dir: &Path) -> Result<(PathBuf, bool), SshAuthProbeError> {
    let _guard = probe_hostkey_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let path = dir.join("sshd-probe-hostkey");
    // Validate the existing key's shape (FW-28): a symlink,
    // empty file, or non-0600 mode is not a usable probe key
    // (sshd refuses too-open host keys; an empty/symlinked
    // file is residue or tampering in the data dir). Repair
    // the mode when possible, otherwise regenerate
    // atomically instead of handing sshd a broken key and
    // relying on the failure-retry path.
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() && meta.len() > 0 => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o777 != 0o600
                    && std::fs::set_permissions(
                        &path,
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .is_err()
                {
                    return generate_sshd_probe_hostkey(dir).map(|path| (path, false));
                }
            }
            return Ok((path, true));
        }
        Ok(_) => {
            return generate_sshd_probe_hostkey(dir).map(|path| (path, false));
        }
        Err(_) => {}
    }
    generate_sshd_probe_hostkey(dir).map(|path| (path, false))
}

/// Delete a corrupt pre-existing probe key and generate a
/// fresh one, under the same lock so parallel probes cannot
/// race the remove/generate pair.
fn regenerate_sshd_probe_hostkey(dir: &Path) -> Result<PathBuf, SshAuthProbeError> {
    let _guard = probe_hostkey_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // Atomic rename-over in generate: no window with the key
    // missing or half-written (FW-28).
    generate_sshd_probe_hostkey(dir)
}

/// Generate the probe key atomically (FW-28): ssh-keygen
/// writes a unique temp file in the same directory, then it
/// is chmod 0600 and renamed over the final path, so a crash
/// or concurrent reader never sees a partial key and an
/// existing key is replaced without an overwrite prompt.
/// Caller holds `probe_hostkey_lock`.
fn generate_sshd_probe_hostkey(dir: &Path) -> Result<PathBuf, SshAuthProbeError> {
    let fail = |message: String| SshAuthProbeError::new("probe_key_failed", message);
    let path = dir.join("sshd-probe-hostkey");
    let tmp_path = dir.join(format!(
        ".sshd-probe-hostkey.tmp-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(dir).map_err(|e| {
        fail(format!(
            "无法创建 agent 数据目录 {} 以生成 sshd 探针 host key: {e}",
            dir.display()
        ))
    })?;
    let Some(mut cmd) = crate::privs::helper_std("ssh-keygen", crate::privs::MASK_NONE) else {
        return Err(fail(
            "ssh-keygen 不在可信目录（/usr/sbin:/usr/bin:/sbin:/bin）中，无法生成 sshd 探针 host key，非 root agent 因此跑不了 sshd -T"
                .to_string(),
        ));
    };
    let out = cmd
        .args(["-t", "ed25519", "-N", "", "-q", "-C"])
        .arg("flyx sshd -T probe key (not a real host key)")
        .arg("-f")
        .arg(&tmp_path)
        .output()
        .map_err(|e| fail(format!("ssh-keygen 无法启动，探针 host key 生成失败: {e}")))?;
    if !out.status.success() || !tmp_path.is_file() {
        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::remove_file(format!("{}.pub", tmp_path.display()));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let excerpt: String = stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" / ");
        let excerpt: String = sanitize_stderr_excerpt(&excerpt)
            .chars()
            .take(200)
            .collect();
        return Err(fail(format!(
            "ssh-keygen 生成 sshd 探针 host key 失败（{}）{}",
            out.status,
            if excerpt.is_empty() {
                String::new()
            } else {
                format!(": {excerpt}")
            }
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) =
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&tmp_path);
            let _ = std::fs::remove_file(format!("{}.pub", tmp_path.display()));
            return Err(fail(format!(
                "无法将 sshd 探针 host key 权限设为 0600: {e}"
            )));
        }
    }
    if let Err(e) = std::fs::rename(&tmp_path, &path) {
        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::remove_file(format!("{}.pub", tmp_path.display()));
        return Err(fail(format!(
            "无法原子替换 sshd 探针 host key {}: {e}",
            path.display()
        )));
    }
    // The .pub beside the temp name is not used; the final
    // .pub (if any) is refreshed best-effort for operators.
    let tmp_pub = format!("{}.pub", tmp_path.display());
    let _ = std::fs::rename(&tmp_pub, dir.join("sshd-probe-hostkey.pub"));
    Ok(path)
}

/// Ordered sshd config segments for the auth fallback: the
/// main config with `Include` directives expanded inline
/// (relative patterns resolve under `/etc/ssh`, filename globs
/// expand sorted, as sshd does). Unlike the port/Match union
/// scan, only files sshd would actually read participate, in
/// first-obtained-value order. A literal Include target or
/// glob hit that cannot be read, an include cycle, or a
/// bound overflow becomes an `Unreadable` segment, which
/// makes the verdict unknown rather than guessed. A glob
/// matching nothing (empty sshd_config.d) is normal and
/// contributes nothing.
fn collect_sshd_config_auth_segments() -> Vec<SshdConfigSegment> {
    let mut segments = Vec::new();
    let mut stack: Vec<PathBuf> = Vec::new();
    walk_sshd_config_file(
        Path::new("/etc/ssh/sshd_config"),
        false,
        false,
        0,
        &mut stack,
        &mut segments,
    );
    segments
}

/// Read an sshd config file bounded and regular-file-only
/// (FW-36): an `Include` glob hitting a FIFO would hang
/// `read_to_string` forever and a `/dev/zero` symlink would
/// OOM the agent — `metadata().len()` is 0 for both, so the
/// old size pre-check saw nothing. Open first, verify the
/// opened file is regular, then read at most `max + 1` bytes.
fn read_sshd_config_file(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    // O_NONBLOCK: opening a FIFO O_RDONLY otherwise blocks
    // until a writer appears -- the hang this guard exists to
    // prevent would happen at open, before the type check.
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn walk_sshd_config_file(
    path: &Path,
    initial_in_match: bool,
    outer_conditional: bool,
    depth: usize,
    stack: &mut Vec<PathBuf>,
    segments: &mut Vec<SshdConfigSegment>,
) {
    const MAX_DEPTH: usize = 8;
    const MAX_SEGMENTS: usize = 128;
    const MAX_FILE_BYTES: u64 = 1024 * 1024;
    let unreadable = |segments: &mut Vec<SshdConfigSegment>| {
        segments.push(SshdConfigSegment::Unreadable {
            path: path.display().to_string(),
        });
    };
    if depth > MAX_DEPTH || segments.len() >= MAX_SEGMENTS {
        unreadable(segments);
        return;
    }
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if stack.contains(&canonical) {
        unreadable(segments);
        return;
    }
    let Some(content) = read_sshd_config_file(path, MAX_FILE_BYTES) else {
        unreadable(segments);
        return;
    };
    let start_len = segments.len();
    stack.push(canonical);
    // Accumulate text chunks between Include directives so
    // segment order is exact inline order. `chunk_in_match`
    // is the Match context at the chunk's first line; an
    // included file inherits conditionality from the include
    // point as `outer_conditional` (`Match all` is a Match
    // block overriding the global section, so an Include
    // under it is conditional too), and its own Match blocks
    // do not leak back to the parent.
    let mut chunk = String::new();
    let mut chunk_in_match = initial_in_match;
    let mut in_match = initial_in_match;
    for line in content.lines() {
        let directive = flyx_common::firewall::split_sshd_directive(line);
        match directive.as_ref().map(|(k, v)| (k.as_str(), v.as_str())) {
            Some(("include", patterns)) => {
                if !chunk.trim().is_empty() {
                    segments.push(SshdConfigSegment::Text {
                        content: std::mem::take(&mut chunk),
                        initial_in_match: chunk_in_match,
                        outer_conditional,
                    });
                } else {
                    chunk.clear();
                }
                match split_sshd_arguments(patterns) {
                    Some(patterns) if !patterns.is_empty() => {
                        for pattern in &patterns {
                            expand_sshd_include_for_auth(
                                pattern,
                                outer_conditional || in_match,
                                depth,
                                stack,
                                segments,
                            );
                        }
                    }
                    // Unbalanced quoting / no pattern: sshd
                    // would reject or read something we cannot
                    // name — undeterminable, never skipped.
                    _ => unreadable(segments),
                }
                chunk_in_match = in_match;
            }
            Some(("match", _value)) => {
                // Mirror the parser's Match handling for the
                // include-point context: every Match line,
                // `Match all` included, opens a Match block
                // (its keywords override the global section);
                // an invalid Match line stays in the chunk and
                // the parser marks the verdict unknown.
                in_match = true;
                chunk.push_str(line);
                chunk.push('\n');
            }
            _ => {
                chunk.push_str(line);
                chunk.push('\n');
            }
        }
        if segments.len() >= MAX_SEGMENTS {
            // Truncated chain: undeterminable, never judged
            // from a partial read.
            segments.push(SshdConfigSegment::Unreadable {
                path: path.display().to_string(),
            });
            break;
        }
    }
    if !chunk.trim().is_empty() {
        segments.push(SshdConfigSegment::Text {
            content: chunk,
            initial_in_match: chunk_in_match,
            outer_conditional,
        });
    } else if segments.len() == start_len {
        // Readable but empty/comment-only file: still a
        // determined segment (sshd defaults apply), not an
        // unreadable chain.
        segments.push(SshdConfigSegment::Text {
            content: String::new(),
            initial_in_match,
            outer_conditional,
        });
    }
    stack.pop();
}

/// Whether a glob pattern is malformed in a way glob(7)
/// would treat differently than this walker (unclosed or
/// empty character class, trailing escape), or uses a form
/// this walker cannot faithfully expand: a trailing slash
/// (glob returns directories only, this walker would read
/// files), a POSIX character class / collating / equivalence
/// construct (`[[:alpha:]]`, `[[.ch.]]`, `[[=a=]]` — the
/// class parser here would misread them), or an explicit-dot
/// filename component (`[.]hidden.conf`, `[.a]hidden` — the
/// leading-dot rule interaction is not reproduced). An
/// escaped leading dot (`\.hidden.conf`) is NOT malformed:
/// glibc glob matches the dotfile and `wildcard_match`
/// reproduces that faithfully. The chain is then
/// undeterminable (unknown/incomplete) rather than partially
/// read, over-read, or silently skipped.
fn sshd_glob_malformed(pattern: &str) -> bool {
    if pattern.ends_with('/') {
        return true;
    }
    let filename = pattern.rsplit('/').next().unwrap_or(pattern);
    if filename.starts_with("[.") {
        return true;
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                if i + 1 >= chars.len() {
                    return true;
                }
                i += 2;
            }
            '[' => {
                // glob(7) class: [!...] / [^...], a ']' right
                // after the opener (or negation) is literal.
                let mut j = i + 1;
                if j < chars.len() && (chars[j] == '!' || chars[j] == '^') {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                let start = j;
                // `\]` inside a class is a literal member, not
                // the closer (FW-39): scanning past it as the
                // closer hid unclosed classes (`[a\]b`) and
                // diverged from glibc glob / wildcard_match.
                while j < chars.len() && chars[j] != ']' {
                    if chars[j] == '\\' {
                        j += 1;
                        if j >= chars.len() {
                            break;
                        }
                    }
                    j += 1;
                }
                if j >= chars.len() || j == start {
                    return true;
                }
                // POSIX class/collating/equivalence construct
                // inside the class (`[[:alpha:]]` scans here
                // as class content `[:alpha:`): cannot expand
                // faithfully, never misread as literal chars.
                if chars[start..j]
                    .windows(2)
                    .any(|w| w[0] == '[' && matches!(w[1], ':' | '.' | '='))
                {
                    return true;
                }
                i = j + 1;
            }
            _ => i += 1,
        }
    }
    false
}

fn sshd_glob_has_meta(name: &str) -> bool {
    name.contains(['*', '?', '[', '\\'])
}

/// Collect glob hits from directory entries, reporting
/// whether the listing was faithful. A `read_dir` entry
/// error or a non-UTF-8 filename makes it unfaithful: sshd's
/// glob operates on bytes and could match such an entry
/// (e.g. a non-UTF-8 `*.conf` drop-in), so silently skipping
/// it could miss a file sshd reads. Hits found are still
/// returned (sorted, as sshd expands) so callers can scan
/// what is readable while marking the chain
/// unknown/incomplete.
fn glob_hits_from_entries(
    entries: impl IntoIterator<Item = Result<(std::ffi::OsString, PathBuf), ()>>,
    name_pattern: &str,
) -> (Vec<PathBuf>, bool) {
    let mut hits = Vec::new();
    let mut faithful = true;
    for entry in entries {
        match entry {
            Ok((file_name, path)) => match file_name.to_str() {
                Some(name) => {
                    if wildcard_match(name_pattern, name) {
                        hits.push(path);
                    }
                }
                None => faithful = false,
            },
            Err(()) => faithful = false,
        }
    }
    // Byte order = C-locale glob order (FW-48). PathBuf's
    // component-wise Ord and char order can differ from the
    // byte order sshd's glob(3) returns under LC_COLLATE=C;
    // a non-C locale sshd remains a known residual (the
    // agent cannot know sshd's locale).
    hits.sort_by(|a, b| a.as_os_str().as_encoded_bytes().cmp(b.as_os_str().as_encoded_bytes()));
    (hits, faithful)
}

/// `glob_hits_from_entries` over a real directory listing.
fn read_dir_glob_hits(dir: &Path, name_pattern: &str) -> std::io::Result<(Vec<PathBuf>, bool)> {
    let rd = std::fs::read_dir(dir)?;
    Ok(glob_hits_from_entries(
        rd.map(|e| e.map(|e| (e.file_name(), e.path())).map_err(|_| ())),
        name_pattern,
    ))
}

fn expand_sshd_include_for_auth(
    pattern: &str,
    conditional: bool,
    depth: usize,
    stack: &mut Vec<PathBuf>,
    segments: &mut Vec<SshdConfigSegment>,
) {
    let unreadable = |segments: &mut Vec<SshdConfigSegment>| {
        segments.push(SshdConfigSegment::Unreadable {
            path: pattern.to_string(),
        });
    };
    if sshd_glob_malformed(pattern) {
        unreadable(segments);
        return;
    }
    let path = if Path::new(pattern).is_absolute() {
        PathBuf::from(pattern)
    } else {
        Path::new("/etc/ssh").join(pattern)
    };
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        unreadable(segments);
        return;
    };
    // Directory-segment glob check before the literal fast
    // path (FW-48): `Include /etc/ssh/*.d/sshd.conf` has a
    // literal filename but a glob directory sshd expands.
    if path
        .parent()
        .is_some_and(|dir| sshd_glob_has_meta(&dir.to_string_lossy()))
    {
        unreadable(segments);
        return;
    }
    if !sshd_glob_has_meta(name) {
        // Literal target: sshd ignores an Include target that
        // does not exist (verified against OpenSSH), while an
        // existing-but-unreadable file leaves the chain
        // undeterminable. Mirror that distinction.
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                walk_sshd_config_file(&path, false, conditional, depth + 1, stack, segments);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unreadable(segments),
        }
        return;
    }
    let Some(dir) = path.parent() else {
        unreadable(segments);
        return;
    };
    if sshd_glob_has_meta(&dir.to_string_lossy()) {
        // Glob in a directory component: sshd's glob(3) would
        // expand it; this walker cannot, so the chain is
        // undeterminable rather than partially read.
        unreadable(segments);
        return;
    }
    match read_dir_glob_hits(dir, name) {
        Ok((hits, faithful)) => {
            for hit in hits {
                walk_sshd_config_file(&hit, false, conditional, depth + 1, stack, segments);
            }
            if !faithful {
                // Entry error / non-UTF-8 filename in the
                // include directory: sshd's byte glob could
                // match an entry this walker cannot name, so
                // the chain is undeterminable, never silently
                // partial.
                unreadable(segments);
            }
        }
        // A nonexistent include directory matches nothing,
        // exactly like sshd's glob; other errors (permission)
        // leave the chain undeterminable.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => unreadable(segments),
    }
}

/// sshd_config files reachable from the system config for the
/// Match/port union scan, plus whether the scan faithfully
/// covered the chain. `complete` is false when anything sshd
/// would read could not be scanned (unreadable/oversize file,
/// depth/file-count overflow, directory-component glob,
/// malformed glob, unreadable include directory): a key-only
/// verdict must not stand on an incomplete scan.
struct SshdConfigScan {
    /// `(content, initial_in_match, outer_conditional)`.
    files: Vec<(String, bool, bool)>,
    complete: bool,
}

fn collect_sshd_config_files() -> SshdConfigScan {
    // Only files reachable from the main config (via Include)
    // are read by sshd; do not seed stale drop-ins from
    // /etc/ssh/sshd_config.d when sshd_config never includes
    // them.
    collect_sshd_config_files_from(Path::new("/etc/ssh/sshd_config"), false)
}

fn collect_sshd_config_files_from(main: &Path, seed_dropin_dir: bool) -> SshdConfigScan {
    const MAX_FILES: usize = 64;
    const MAX_DEPTH: usize = 4;
    const MAX_FILE_BYTES: u64 = 1024 * 1024;
    let mut out: Vec<(String, bool, bool)> = Vec::new();
    let mut complete = true;
    let mut visited: BTreeSet<(PathBuf, bool)> = BTreeSet::new();
    // Queue entries carry conditionality of the include point;
    // a file's own initial match context is always global
    // (its Match blocks are inside the file).
    let mut queue: Vec<(PathBuf, bool, usize)> = vec![(main.to_path_buf(), false, 0)];
    if seed_dropin_dir {
        match read_dir_glob_hits(Path::new("/etc/ssh/sshd_config.d"), "*.conf") {
            Ok((files, faithful)) => {
                if !faithful {
                    // Entry error / non-UTF-8 filename: a
                    // drop-in sshd reads may be unscanned.
                    complete = false;
                }
                queue.extend(files.into_iter().map(|f| (f, false, 0)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => complete = false,
        }
    }
    while let Some((path, conditional, depth)) = queue.pop() {
        let key = (
            std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone()),
            conditional,
        );
        if !visited.insert(key) {
            continue;
        }
        if out.len() >= MAX_FILES {
            complete = false;
            break;
        }
        let Some(content) = read_sshd_config_file(&path, MAX_FILE_BYTES) else {
            complete = false;
            continue;
        };
        let scan = scan_sshd_config_match_password(&content, false, conditional);
        if scan.incomplete {
            complete = false;
        }
        if scan.includes.is_empty() {
            // nothing to follow
        } else if depth >= MAX_DEPTH {
            complete = false;
        } else {
            for (pattern, include_conditional) in &scan.includes {
                let (targets, faithful) = expand_sshd_include_pattern(pattern);
                if !faithful {
                    complete = false;
                }
                for target in targets {
                    // sshd silently ignores a missing Include target
                    // (literal or vanished glob hit); only an existing
                    // but unreadable path makes the scan incomplete.
                    match std::fs::symlink_metadata(&target) {
                        Ok(_) => queue.push((target, *include_conditional, depth + 1)),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(_) => complete = false,
                    }
                }
            }
        }
        out.push((content, false, conditional));
    }
    SshdConfigScan {
        files: out,
        complete,
    }
}

/// Expand one Include pattern for the union scan, returning
/// `(targets, faithful)`. Unfaithful = cannot faithfully
/// expand (malformed glob incl. trailing slash / POSIX class
/// / explicit-dot component, glob in a directory component,
/// unreadable include directory, entry error or non-UTF-8
/// filename in it): the scan is incomplete, never silently
/// partial; readable hits are still returned for scanning.
/// A glob whose directory does not exist matches nothing,
/// like sshd.
fn expand_sshd_include_pattern(pattern: &str) -> (Vec<PathBuf>, bool) {
    if sshd_glob_malformed(pattern) {
        return (Vec::new(), false);
    }
    let path = if Path::new(pattern).is_absolute() {
        PathBuf::from(pattern)
    } else {
        Path::new("/etc/ssh").join(pattern)
    };
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return (Vec::new(), false);
    };
    if path
        .parent()
        .is_some_and(|dir| sshd_glob_has_meta(&dir.to_string_lossy()))
    {
        return (Vec::new(), false);
    }
    if !sshd_glob_has_meta(name) {
        return (vec![path], true);
    }
    let Some(dir) = path.parent() else {
        return (Vec::new(), false);
    };
    if sshd_glob_has_meta(&dir.to_string_lossy()) {
        return (Vec::new(), false);
    }
    match read_dir_glob_hits(dir, name) {
        Ok((hits, faithful)) => (hits, faithful),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), true),
        Err(_) => (Vec::new(), false),
    }
}

/// glob(7) filename match as sshd's Include expansion uses:
/// `*`/`?`/`[...]` (ranges, `[!...]`/`[^...]` negation,
/// literal `]` first, `\` escapes inside the class too and an
/// escaped character can be a range endpoint, as glibc glob
/// does: `[a-\z]` and `[\a-z]` are the range a-z, `[a\-z]`
/// is the set {a, -, z}), `\` escapes the next character, and
/// a leading `.` in the filename is matched only by an
/// explicit `.` in the pattern — plain or escaped (so
/// `*.conf` never reads `.hidden.conf` or `.conf`, while
/// `\.hidden.conf` and `\.*.conf` do, exactly like sshd).
///
/// Iterative DP over pattern tokens × filename characters —
/// O(tokens × chars), never the exponential backtracking a
/// recursive `*` split gives on a many-`*` pattern against a
/// long filename (an Include pattern is operator config, but
/// a pathological one must not hang detection).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Leading-dot gate: glibc glob matches a leading '.' only
    // against an explicit '.' in the pattern, and an escaped
    // `\.` is explicit (`Include .../\.hidden.conf` really
    // reads the dotfile in sshd; silently skipping it here
    // would miss a file sshd reads). A bracket expression
    // containing '.' is not explicit and does not match.
    let explicit_dot = p.first() == Some(&'.')
        || (p.first() == Some(&'\\') && p.get(1) == Some(&'.'));
    if t.first() == Some(&'.') && !explicit_dot {
        return false;
    }
    enum Token {
        Star,
        Any,
        Lit(char),
        /// (negate, inclusive ranges; single chars are
        /// degenerate ranges).
        Class(bool, Vec<(char, char)>),
    }
    impl Token {
        fn matches(&self, c: char) -> bool {
            match self {
                Token::Any => true,
                Token::Lit(l) => *l == c,
                Token::Class(negate, ranges) => {
                    ranges.iter().any(|(lo, hi)| *lo <= c && c <= *hi) != *negate
                }
                Token::Star => false,
            }
        }
    }
    // Tokenize; a malformed class degrades to a literal '['
    // (callers reject malformed patterns before here).
    let mut tokens: Vec<Token> = Vec::new();
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '*' => {
                if !matches!(tokens.last(), Some(Token::Star)) {
                    tokens.push(Token::Star);
                }
                i += 1;
            }
            '?' => {
                tokens.push(Token::Any);
                i += 1;
            }
            '\\' if i + 1 < p.len() => {
                tokens.push(Token::Lit(p[i + 1]));
                i += 2;
            }
            '[' => {
                let mut j = i + 1;
                let negate = j < p.len() && (p[j] == '!' || p[j] == '^');
                if negate {
                    j += 1;
                }
                // Collect class elements first, remembering
                // which were escaped: an unescaped '-' between
                // two elements forms a range whose endpoints
                // may themselves be escaped (`[a-\z]`,
                // `[\a-z]`, `[\--0]` are ranges in glibc
                // glob), while an escaped '-' is a literal
                // member (`[a\-z]`). Parsing ranges inline
                // misread the escaped-endpoint forms and
                // silently missed files sshd reads.
                let mut elements: Vec<(char, bool)> = Vec::new();
                let mut closed = false;
                while j < p.len() {
                    if p[j] == ']' && !elements.is_empty() {
                        closed = true;
                        j += 1;
                        break;
                    }
                    if p[j] == '\\' && j + 1 < p.len() {
                        elements.push((p[j + 1], true));
                        j += 2;
                    } else {
                        elements.push((p[j], false));
                        j += 1;
                    }
                }
                if closed {
                    let mut ranges: Vec<(char, char)> = Vec::new();
                    let mut k = 0;
                    while k < elements.len() {
                        if k + 2 < elements.len()
                            && elements[k + 1] == ('-', false)
                        {
                            ranges.push((elements[k].0, elements[k + 2].0));
                            k += 3;
                        } else {
                            ranges.push((elements[k].0, elements[k].0));
                            k += 1;
                        }
                    }
                    tokens.push(Token::Class(negate, ranges));
                    i = j;
                } else {
                    tokens.push(Token::Lit('['));
                    i += 1;
                }
            }
            c => {
                tokens.push(Token::Lit(c));
                i += 1;
            }
        }
    }
    // dp[j] = tokens processed so far match t[..j].
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for token in &tokens {
        let mut next = vec![false; t.len() + 1];
        match token {
            Token::Star => {
                // Star matches empty (dp[j]) or consumes one
                // more char (next[j-1]).
                for j in 0..=t.len() {
                    next[j] = dp[j] || (j > 0 && next[j - 1]);
                }
            }
            _ => {
                for j in 1..=t.len() {
                    next[j] = dp[j - 1] && token.matches(t[j - 1]);
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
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

/// Run a short diagnostic command with a hard timeout so a hung
/// sshd/systemctl cannot pin `apply_mu` and defeat the dead-man
/// rollback. Output is collected after process exit (small
/// diagnostic outputs only).
fn output_with_timeout(
    cmd: &mut std::process::Command,
    timeout: Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            if let Some(mut out) = child.stdout.take() {
                let _ = out.read_to_end(&mut stdout);
            }
            if let Some(mut err) = child.stderr.take() {
                let _ = err.read_to_end(&mut stderr);
            }
            return Ok(std::process::Output {
                status,
                stdout,
                stderr,
            });
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "command timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn systemd_unit_failed(unit: &str) -> bool {
    let Some(mut cmd) = crate::privs::helper_std("systemctl", crate::privs::MASK_NONE) else {
        return false;
    };
    cmd.args(["is-failed", "--quiet", unit]);
    output_with_timeout(&mut cmd, Duration::from_secs(5))
        .is_ok_and(|o| o.status.success())
}

fn systemd_unit_enabled(unit: &str) -> bool {
    let Some(mut cmd) = crate::privs::helper_std("systemctl", crate::privs::MASK_NONE)
    else {
        return false;
    };
    match output_with_timeout(cmd.args(["is-enabled", unit]), Duration::from_secs(5)) {
        Ok(out) => matches!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "enabled" | "enabled-runtime"
        ),
        Err(_) => false,
    }
}

/// FW-08 probe warning for a confirmed enabled firewall
/// whose early-boot unit is not enabled (missing, disabled,
/// or masked) on a systemd host. A failed unit already has
/// its own, more specific warning.
fn early_unit_missing_warning(
    confirmed_enabled: bool,
    systemd_present: bool,
    early_unit_enabled: bool,
    early_unit_failed: bool,
) -> Option<&'static str> {
    if confirmed_enabled && systemd_present && !early_unit_enabled && !early_unit_failed {
        Some("已确认开启宿主机防火墙，但开机早期恢复单元 flyx-fw-early 未安装/未启用，开机至 agent 启动窗口无早期规则保护（当前表由 agent 恢复/对账兜底；重启 agent 会自动补装，若 agent 无权限安装请以 root 重跑安装脚本）")
    } else {
        None
    }
}

fn systemd_unit_active(unit: &str) -> bool {
    let Some(mut cmd) = crate::privs::helper_std("systemctl", crate::privs::MASK_NONE) else {
        return false;
    };
    cmd.args(["is-active", "--quiet", unit]);
    output_with_timeout(&mut cmd, Duration::from_secs(5))
        .is_ok_and(|o| o.status.success())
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
        tables_output: Arc<StdMutex<String>>,
        table_listing: Arc<StdMutex<String>>,
        list_tables_error: Arc<StdMutex<Option<String>>>,
        fail_apply_once: Arc<StdMutex<bool>>,
    }

    impl FakeNft {
        fn new() -> Self {
            Self {
                scripts: Arc::new(StdMutex::new(Vec::new())),
                fail_next: Arc::new(StdMutex::new(None)),
                tables_output: Arc::new(StdMutex::new(
                    "table inet flyx_fw\ntable ip my_fw\ntable inet flyx\n".into(),
                )),
                table_listing: Arc::new(StdMutex::new(
                    "table inet flyx_fw {\n chain input {\n }\n}\n".into(),
                )),
                list_tables_error: Arc::new(StdMutex::new(None)),
                fail_apply_once: Arc::new(StdMutex::new(false)),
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
            let tables_output = self.tables_output.clone();
            let table_listing = self.table_listing.clone();
            let list_tables_error = self.list_tables_error.clone();
            let fail_apply_once = self.fail_apply_once.clone();
            Box::pin(async move {
                if let Some(err) = fail_next.lock().unwrap().take() {
                    bail!("{err}");
                }
                if args_vec == ["-f", "-"]
                    && input.contains("chain input")
                    && std::mem::take(&mut *fail_apply_once.lock().unwrap())
                {
                    bail!("nft: simulated apply failure");
                }
                scripts.lock().unwrap().push((args_vec.clone(), input));
                if args_vec == ["-v"] {
                    return Ok("nftables v1.1.3".into());
                }
                if args_vec == ["list", "tables"] {
                    if let Some(err) = list_tables_error.lock().unwrap().clone() {
                        bail!("{err}");
                    }
                    return Ok(tables_output.lock().unwrap().clone());
                }
                if args_vec == ["list", "table", "inet", "flyx_fw"] {
                    let listing = table_listing.lock().unwrap().clone();
                    if listing.is_empty() {
                        bail!("Error: No such file or directory");
                    }
                    return Ok(listing);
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
            ..Default::default()
        }
    }

    async fn apply_and_confirm(mgr: &FirewallManager, plan: FirewallPlan) {
        let res = mgr.apply_plan(plan).await.unwrap();
        let token = res.confirm_token.unwrap();
        mgr.confirm(&token).await.unwrap();
    }

    #[test]
    fn sshd_probe_hostkey_generated_once() {
        if crate::privs::trusted_program("ssh-keygen").is_none() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "flyx-sshd-probe-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key = ensure_sshd_probe_hostkey(&dir).expect("probe key generated");
        assert!(key.is_file());
        let first = std::fs::read(&key).unwrap();
        assert!(first.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
        // Second call reuses the same key instead of regenerating.
        let again = ensure_sshd_probe_hostkey(&dir).unwrap();
        assert_eq!(std::fs::read(&again).unwrap(), first);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sshd_config_auth_segments_inline_include_order() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-sshd-auth-segments-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let drop = dir.join("sshd_config.d");
        std::fs::create_dir_all(&drop).unwrap();
        // Drop-in sorts first and disables password login; the
        // main file's later `yes` must lose (first value wins).
        std::fs::write(
            drop.join("10-key-only.conf"),
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        )
        .unwrap();
        std::fs::write(drop.join("20-later.conf"), "PasswordAuthentication yes\n").unwrap();
        let main = dir.join("sshd_config");
        std::fs::write(
            &main,
            format!(
                "Include {}/*.conf\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\n",
                drop.display()
            ),
        )
        .unwrap();
        let mut segments = Vec::new();
        let mut stack = Vec::new();
        walk_sshd_config_file(&main, false, false, 0, &mut stack, &mut segments);
        let outcome = resolve_sshd_config_auth(&segments);
        assert!(
            flyx_common::firewall::ssh_auth_key_only(outcome.auth.as_ref()),
            "{segments:?} -> {outcome:?}"
        );

        // Include in the middle: directives before it win over
        // the included file, directives after it lose to it.
        std::fs::write(
            &main,
            format!(
                "PasswordAuthentication yes\nInclude {}\nKbdInteractiveAuthentication yes\n",
                drop.join("10-key-only.conf").display()
            ),
        )
        .unwrap();
        let mut segments = Vec::new();
        walk_sshd_config_file(&main, false, false, 0, &mut stack, &mut segments);
        let auth = resolve_sshd_config_auth(&segments).auth.unwrap();
        assert_eq!(auth.password_authentication, Some(true));
        assert_eq!(auth.kbd_interactive_authentication, Some(false));

        // Missing literal Include target: sshd silently ignores it,
        // so the remaining directives determine the verdict.
        std::fs::write(
            &main,
            format!(
                "Include {}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
                dir.join("nope.conf").display()
            ),
        )
        .unwrap();
        let mut segments = Vec::new();
        walk_sshd_config_file(&main, false, false, 0, &mut stack, &mut segments);
        assert!(
            flyx_common::firewall::ssh_auth_key_only(
                resolve_sshd_config_auth(&segments).auth.as_ref()
            ),
            "{segments:?}"
        );

        // Glob matching nothing is normal (empty drop-in dir).
        let empty = dir.join("empty.d");
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(
            &main,
            format!(
                "Include {}/*.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
                empty.display()
            ),
        )
        .unwrap();
        let mut segments = Vec::new();
        walk_sshd_config_file(&main, false, false, 0, &mut stack, &mut segments);
        assert!(
            flyx_common::firewall::ssh_auth_key_only(
                resolve_sshd_config_auth(&segments).auth.as_ref()
            ),
            "{segments:?}"
        );

        // Include cycle: undeterminable, no infinite loop.
        let a = dir.join("a.conf");
        std::fs::write(&a, format!("Include {}\n", a.display())).unwrap();
        std::fs::write(&main, format!("Include {}\n", a.display())).unwrap();
        let mut segments = Vec::new();
        walk_sshd_config_file(&main, false, false, 0, &mut stack, &mut segments);
        assert!(resolve_sshd_config_auth(&segments).auth.is_none(), "{segments:?}");

        // Include inside a Match block: included password
        // enable is conditional and forces password-enabled.
        std::fs::write(
            drop.join("match.conf"),
            "PasswordAuthentication yes\n",
        )
        .unwrap();
        std::fs::write(
            &main,
            format!(
                "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User admin\nInclude {}\n",
                drop.join("match.conf").display()
            ),
        )
        .unwrap();
        let mut segments = Vec::new();
        walk_sshd_config_file(&main, false, false, 0, &mut stack, &mut segments);
        let outcome = resolve_sshd_config_auth(&segments);
        assert!(outcome.match_password_enabled, "{segments:?}");
        assert_eq!(outcome.auth.unwrap().password_authentication, Some(true));

        // Empty main config: determined defaults (password on).
        std::fs::write(&main, "").unwrap();
        let mut segments = Vec::new();
        walk_sshd_config_file(&main, false, false, 0, &mut stack, &mut segments);
        let auth = resolve_sshd_config_auth(&segments).auth.unwrap();
        assert_eq!(auth.password_authentication, Some(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sshd_probe_hostkey_failure_carries_reason() {
        // A regular file where the data dir should be makes
        // create_dir_all fail deterministically.
        let file = std::env::temp_dir().join(format!(
            "flyx-sshd-probe-notdir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&file, b"x").unwrap();
        let err = ensure_sshd_probe_hostkey(&file.join("sub")).unwrap_err();
        assert_eq!(err.code, "probe_key_failed");
        assert!(err.message.contains("探针 host key"), "{}", err.message);
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn sshd_include_wildcard_match() {
        assert!(wildcard_match("*.conf", "50-cloud-init.conf"));
        // glob(7): a leading dot is matched only by an
        // explicit dot — sshd never reads dotfiles via *.conf.
        assert!(!wildcard_match("*.conf", ".conf"));
        assert!(!wildcard_match("*.conf", ".hidden.conf"));
        assert!(wildcard_match(".*.conf", ".hidden.conf"));
        assert!(!wildcard_match("*.conf", "50-cloud-init.conf.bak"));
        assert!(wildcard_match("?.conf", "a.conf"));
        assert!(!wildcard_match("?.conf", "ab.conf"));
        assert!(wildcard_match("sshd_*", "sshd_"));
        assert!(!wildcard_match("sshd_*", "ssh_"));
        // Character classes: ranges, negation, literal ].
        assert!(wildcard_match("[0-9]*.conf", "50-cloud-init.conf"));
        assert!(!wildcard_match("[0-9]*.conf", "cloud-init.conf"));
        assert!(wildcard_match("[!0-9]*.conf", "cloud-init.conf"));
        assert!(wildcard_match("[^0-9]*.conf", "cloud-init.conf"));
        assert!(!wildcard_match("[!0-9]*.conf", "50.conf"));
        assert!(wildcard_match("[]a].conf", "].conf"));
        assert!(wildcard_match("[a-c]x.conf", "bx.conf"));
        assert!(!wildcard_match("[a-c]x.conf", "dx.conf"));
        // Backslash escapes the next character.
        assert!(wildcard_match(r"a\*.conf", "a*.conf"));
        assert!(!wildcard_match(r"a\*.conf", "ab.conf"));
        // Escaped explicit dot: glibc glob really matches the
        // dotfile (`Include .../\.hidden.conf` in sshd), so
        // the walker must read it, not silently skip it.
        assert!(wildcard_match(r"\.hidden.conf", ".hidden.conf"));
        assert!(wildcard_match(r"\.*.conf", ".hidden.conf"));
        assert!(!wildcard_match(r"\.hidden.conf", "hidden.conf"));
        assert!(!wildcard_match(r"\\.hidden.conf", ".hidden.conf"));
        assert!(wildcard_match(r"\\.hidden.conf", r"\.hidden.conf"));
        assert!(!sshd_glob_malformed(r"/etc/ssh/sshd_config.d/\.hidden.conf"));
        assert!(!sshd_glob_malformed(r"\.*.conf"));
        // Other escaped literals match only the literal name:
        // `\*` is a file literally named `*.conf`, never a
        // wildcard; same for `\?`, `\[`, `\\`.
        assert!(wildcard_match(r"\*.conf", "*.conf"));
        assert!(!wildcard_match(r"\*.conf", "x.conf"));
        assert!(wildcard_match(r"\?.conf", "?.conf"));
        assert!(!wildcard_match(r"\?.conf", "x.conf"));
        assert!(wildcard_match(r"\[x\].conf", "[x].conf"));
        assert!(!wildcard_match(r"\[x\].conf", "x.conf"));
        assert!(wildcard_match(r"back\\slash.conf", r"back\slash.conf"));
        assert!(!wildcard_match(r"back\\slash.conf", "backslash.conf"));
        assert!(wildcard_match(r"\visible.conf", "visible.conf"));
        // Escapes inside a class: escaped range endpoints
        // still form the range (glibc), an escaped '-' is a
        // literal member, descending ranges match nothing.
        assert!(wildcard_match(r"[a-\z].conf", "b.conf"));
        assert!(wildcard_match(r"[\a-z].conf", "b.conf"));
        assert!(!wildcard_match(r"[a-\z].conf", "].conf"));
        assert!(wildcard_match(r"[a\-z].conf", "-.conf"));
        assert!(!wildcard_match(r"[a\-z].conf", "b.conf"));
        assert!(wildcard_match(r"[\--0].conf", "-.conf"));
        assert!(wildcard_match(r"[\*].conf", "*.conf"));
        assert!(wildcard_match(r"[\\].conf", r"\.conf"));
        assert!(wildcard_match(r"[\]].conf", "].conf"));
        assert!(!wildcard_match("[z-a].conf", "x.conf"));
        assert!(!sshd_glob_malformed(r"[a-\z].conf"));
        assert!(sshd_glob_malformed("[0-9.conf"));
        assert!(sshd_glob_malformed("[]"));
        assert!(!sshd_glob_malformed("[0-9]*.conf"));
        assert!(!sshd_glob_malformed("*.conf"));
        // Residual glob forms this walker cannot faithfully
        // expand are malformed (unknown/incomplete), never
        // partially read: explicit-dot component, POSIX
        // class/collating/equivalence, trailing slash.
        assert!(sshd_glob_malformed("[.]hidden.conf"));
        assert!(sshd_glob_malformed("/etc/ssh/sshd_config.d/[.]hidden.conf"));
        assert!(sshd_glob_malformed("[.a]hidden.conf"));
        assert!(sshd_glob_malformed("[[:alpha:]]*.conf"));
        assert!(sshd_glob_malformed("/etc/ssh/[[:digit:]]0-*.conf"));
        assert!(sshd_glob_malformed("[[.ch.]]*.conf"));
        assert!(sshd_glob_malformed("[[=a=]]*.conf"));
        assert!(sshd_glob_malformed("*.conf/"));
        assert!(sshd_glob_malformed("/etc/ssh/sshd_config.d/"));
        assert!(sshd_glob_malformed("10-key-only.conf/"));
        // Ordinary classes containing a dot stay faithful.
        assert!(!sshd_glob_malformed("a[.]conf"));
        assert!(!sshd_glob_malformed("[a.]x.conf"));
        assert!(wildcard_match("a[.]conf", "a.conf"));
    }

    #[test]
    fn wildcard_match_many_stars_long_name_no_exponential() {
        // Regression: recursive *-split backtracking explodes
        // on many stars against a long non-matching name; the
        // DP matcher must answer immediately.
        let pattern = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let text = "a".repeat(255);
        let started = std::time::Instant::now();
        assert!(!wildcard_match(pattern, &text));
        assert!(wildcard_match("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*", &text));
        assert!(!wildcard_match(
            &format!("{}y", "*x".repeat(64)),
            &"x".repeat(200)
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn sshd_include_quoted_charclass_dotfile_and_conditional() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-sshd-include-forms-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let drop = dir.join("sshd_config.d");
        std::fs::create_dir_all(&drop).unwrap();
        std::fs::write(
            drop.join("10-key-only.conf"),
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        )
        .unwrap();
        // Dotfile must not be read via *.conf (it would
        // re-enable password if sshd read it — it does not).
        std::fs::write(drop.join(".hidden.conf"), "PasswordAuthentication yes\n").unwrap();
        let main = dir.join("sshd_config");
        let walk = |main: &Path| {
            let mut segments = Vec::new();
            let mut stack = Vec::new();
            walk_sshd_config_file(main, false, false, 0, &mut stack, &mut segments);
            resolve_sshd_config_auth(&segments)
        };
        // Quoted glob include.
        std::fs::write(
            &main,
            format!(
                "Include \"{}/*.conf\"\nPasswordAuthentication yes\n",
                drop.display()
            ),
        )
        .unwrap();
        let out = walk(&main);
        assert!(
            flyx_common::firewall::ssh_auth_key_only(out.auth.as_ref()),
            "{out:?}"
        );
        // Character-class glob include.
        std::fs::write(
            &main,
            format!(
                "Include {}/[0-9]*.conf\nPasswordAuthentication yes\n",
                drop.display()
            ),
        )
        .unwrap();
        let out = walk(&main);
        assert!(
            flyx_common::firewall::ssh_auth_key_only(out.auth.as_ref()),
            "{out:?}"
        );
        // Conditional Include whose file starts with Match all:
        // still conditional, password yes forces enabled.
        std::fs::write(
            drop.join("match-all.conf"),
            "Match all\nPasswordAuthentication yes\n",
        )
        .unwrap();
        std::fs::write(
            &main,
            format!(
                "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User admin\nInclude {}\n",
                drop.join("match-all.conf").display()
            ),
        )
        .unwrap();
        let out = walk(&main);
        assert!(out.match_password_enabled, "{out:?}");
        assert_eq!(out.auth.unwrap().password_authentication, Some(true));
        // Conditional Include with Match all + no: the no is
        // not a global first value, defaults keep password on.
        std::fs::write(
            drop.join("match-all.conf"),
            "Match all\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        )
        .unwrap();
        std::fs::write(
            &main,
            format!(
                "Match User admin\nInclude {}\n",
                drop.join("match-all.conf").display()
            ),
        )
        .unwrap();
        let out = walk(&main);
        assert_eq!(
            out.auth.as_ref().unwrap().password_authentication,
            Some(true),
            "{out:?}"
        );
        // Include under `Match all` in the main file (FW-30):
        // Match all overrides the global section, so the
        // included password enable must not be discarded as
        // a later global duplicate.
        std::fs::write(
            drop.join("match-all.conf"),
            "PasswordAuthentication yes\n",
        )
        .unwrap();
        std::fs::write(
            &main,
            format!(
                "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch all\nInclude {}\n",
                drop.join("match-all.conf").display()
            ),
        )
        .unwrap();
        let out = walk(&main);
        assert!(out.match_password_enabled, "{out:?}");
        assert_eq!(out.auth.unwrap().password_authentication, Some(true));
        // Malformed glob / unbalanced quote: undeterminable.
        for include in [
            format!("Include {}/[0-9.conf\n", drop.display()),
            format!("Include \"{}/10-key-only.conf\n", drop.display()),
        ] {
            std::fs::write(
                &main,
                format!(
                    "{include}PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                ),
            )
            .unwrap();
            assert!(walk(&main).auth.is_none(), "{include}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sshd_match_scan_completeness() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-sshd-scan-complete-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("sshd_config");
        // Plain readable chain: complete.
        std::fs::write(&main, "PasswordAuthentication no\n").unwrap();
        assert!(collect_sshd_config_files_from(&main, false).complete);
        // Missing main config: incomplete (key-only must not
        // stand on an unscanned chain).
        assert!(!collect_sshd_config_files_from(&dir.join("nope"), false).complete);
        // Directory-component glob: cannot faithfully expand.
        std::fs::write(
            &main,
            format!("Include {}/sub/*.conf\n", dir.display()),
        )
        .unwrap();
        // (sub does not exist yet; the glob is in the filename
        // component here, so this is a faithful no-match.)
        assert!(collect_sshd_config_files_from(&main, false).complete);
        std::fs::write(&main, format!("Include {}/*/x.conf\n", dir.display())).unwrap();
        assert!(!collect_sshd_config_files_from(&main, false).complete);
        // Oversize included file: incomplete.
        std::fs::write(dir.join("big.conf"), "x".repeat(1024 * 1024 + 1)).unwrap();
        std::fs::write(
            &main,
            format!("Include {}\n", dir.join("big.conf").display()),
        )
        .unwrap();
        assert!(!collect_sshd_config_files_from(&main, false).complete);
        // Quoted + character-class includes scan faithfully.
        std::fs::write(
            dir.join("10-match.conf"),
            "Match User admin\nPasswordAuthentication yes\n",
        )
        .unwrap();
        std::fs::write(
            &main,
            format!("Include \"{}/[0-9]*.conf\"\n", dir.display()),
        )
        .unwrap();
        let scan = collect_sshd_config_files_from(&main, false);
        assert!(scan.complete, "{:?}", scan.files.len());
        assert!(scan.files.iter().any(|(content, in_match, outer)| {
            scan_sshd_config_match_password(content, *in_match, *outer)
                .match_password_enabled
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sshd_include_glob_residual_forms_unknown_and_incomplete() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-sshd-glob-residual-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let drop = dir.join("sshd_config.d");
        std::fs::create_dir_all(&drop).unwrap();
        std::fs::write(drop.join(".hidden.conf"), "PasswordAuthentication yes\n").unwrap();
        std::fs::write(
            drop.join("10-key-only.conf"),
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        )
        .unwrap();
        let main = dir.join("sshd_config");
        let walk_auth = |main: &Path| {
            let mut segments = Vec::new();
            let mut stack = Vec::new();
            walk_sshd_config_file(main, false, false, 0, &mut stack, &mut segments);
            resolve_sshd_config_auth(&segments)
        };
        // Explicit-dot, POSIX-class and trailing-slash
        // patterns: auth verdict unknown (never a guessed
        // key-only from a partial read, never over-reading
        // the dotfile / files behind a trailing slash), and
        // the Match union scan incomplete — same caliber.
        for pattern in [
            format!("{}/[.]hidden.conf", drop.display()),
            format!("{}/[[:alpha:]]*.conf", drop.display()),
            format!("{}/*.conf/", drop.display()),
            format!("{}/10-key-only.conf/", drop.display()),
            format!("{}/", drop.display()),
        ] {
            std::fs::write(
                &main,
                format!(
                    "Include {pattern}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                ),
            )
            .unwrap();
            assert!(walk_auth(&main).auth.is_none(), "{pattern}");
            assert!(
                !collect_sshd_config_files_from(&main, false).complete,
                "{pattern}"
            );
        }
        // Entry error / non-UTF-8 filename in the include
        // directory: unfaithful listing, hits still returned.
        let (hits, faithful) = glob_hits_from_entries(
            vec![
                Ok((
                    std::ffi::OsString::from("10-key-only.conf"),
                    drop.join("10-key-only.conf"),
                )),
                Err(()),
            ],
            "*.conf",
        );
        assert_eq!(hits.len(), 1);
        assert!(!faithful);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = std::ffi::OsString::from_vec(vec![0xff, b'.', b'c', b'o', b'n', b'f']);
            let (hits, faithful) = glob_hits_from_entries(
                vec![Ok((non_utf8.clone(), drop.join(&non_utf8)))],
                "*.conf",
            );
            assert!(hits.is_empty());
            assert!(!faithful);
            // Real non-UTF-8 drop-in sshd's byte glob would
            // read via *.conf: auth unknown + scan incomplete,
            // not silently skipped into a key-only verdict.
            std::fs::write(drop.join(&non_utf8), "PasswordAuthentication yes\n").unwrap();
            std::fs::write(
                &main,
                format!(
                    "Include {}/*.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
                    drop.display()
                ),
            )
            .unwrap();
            assert!(walk_auth(&main).auth.is_none());
            assert!(!collect_sshd_config_files_from(&main, false).complete);
            let _ = std::fs::remove_file(drop.join(&non_utf8));
        }
        // Escaped explicit dot: glibc glob matches the
        // dotfile, so sshd reads it — the auth walker must
        // read it too (its password-yes wins as first value)
        // and the Match union scan must cover it completely,
        // never silently skip it into a key-only verdict.
        std::fs::write(
            &main,
            format!(
                "Include {}/\\.hidden.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
                drop.display()
            ),
        )
        .unwrap();
        let out = walk_auth(&main);
        assert_eq!(
            out.auth.as_ref().unwrap().password_authentication,
            Some(true),
            "{out:?}"
        );
        let scan = collect_sshd_config_files_from(&main, false);
        assert!(scan.complete);
        assert!(scan
            .files
            .iter()
            .any(|(content, _, _)| content.contains("PasswordAuthentication yes")));
        // Escaped literal star: only the file literally named
        // `*.conf` is read, not every drop-in.
        std::fs::write(drop.join("*.conf"), "PasswordAuthentication yes\n").unwrap();
        std::fs::write(
            &main,
            format!(
                "Include {}/\\*.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
                drop.display()
            ),
        )
        .unwrap();
        let out = walk_auth(&main);
        assert_eq!(
            out.auth.as_ref().unwrap().password_authentication,
            Some(true),
            "{out:?}"
        );
        assert!(collect_sshd_config_files_from(&main, false).complete);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sshd_probe_key_regenerate_and_reported_error() {
        // Corrupt pre-existing probe key: regeneration
        // replaces it with a fresh valid key; ensure then
        // reuses the regenerated one.
        let dir = std::env::temp_dir().join(format!(
            "flyx-sshd-probe-regen-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sshd-probe-hostkey"), b"corrupt").unwrap();
        let (path, existed) = ensure_sshd_probe_hostkey_existed(&dir).unwrap();
        assert!(existed);
        assert_eq!(std::fs::read(&path).unwrap(), b"corrupt");
        let regenerated = regenerate_sshd_probe_hostkey(&dir).unwrap();
        let content = std::fs::read(&regenerated).unwrap();
        assert!(
            content.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"),
            "{}",
            String::from_utf8_lossy(&content)
        );
        let (again, existed) = ensure_sshd_probe_hostkey_existed(&dir).unwrap();
        assert!(existed);
        assert_eq!(std::fs::read(&again).unwrap(), content);
        let _ = std::fs::remove_dir_all(&dir);

        // Reported error: probe-key failure must not hide a
        // plain config rejection; with a fallback-eligible
        // plain error the probe-key failure is diagnostic.
        let plain = SshAuthProbeError::new("config_syntax", "plain syntax".into());
        let fin = SshAuthProbeError::new("probe_key_failed", "keygen failed".into());
        let reported = reported_probe_error(plain, fin);
        assert_eq!(reported.code, "config_syntax");
        assert!(reported.message.contains("plain syntax"));
        assert!(reported.message.contains("keygen failed"));
        let plain = SshAuthProbeError::new("host_key", "no hostkeys".into());
        let fin = SshAuthProbeError::new("probe_key_invalid", "bad probe key".into());
        let reported = reported_probe_error(plain, fin);
        assert_eq!(reported.code, "probe_key_invalid");
        // Non-probe-key retry failure is reported as-is.
        let plain = SshAuthProbeError::new("host_key", "no hostkeys".into());
        let fin = SshAuthProbeError::new("config_syntax", "retry syntax".into());
        assert_eq!(reported_probe_error(plain, fin).code, "config_syntax");
    }

    #[test]
    fn agent_notice_channel_preserved() {
        // Tightening notices survive error_and_notice_text;
        // risk warnings do not ride last_error.
        let text = error_and_notice_text(
            "入站默认策略为 accept（默认放行）：未被规则命中的入站流量全部放行；建议改回 drop；转发默认策略已由 accept 收紧为 drop：此前已建立的转发存量连接不受新策略影响、可能持续到超时；规则「x」引用的来源节点 3 无可用 IP，该来源未生效",
        );
        assert!(!text.contains("入站默认策略为 accept"), "{text}");
        assert!(text.contains("转发存量连接"), "{text}");
        assert!(text.contains("无可用 IP"), "{text}");
        // Prior notices survive a later merge with nothing new
        // (confirm/heal after auto-rollback).
        // R-07: retained when not superseded (startup
        // restore), cleared by a clean apply/confirm even
        // with no new text, other notices preserved.
        let merged = merge_last_error_notices(
            "防火墙变更超时未确认，已自动回滚至上一次确认状态",
            "",
            false,
        );
        assert!(merged.contains("已自动回滚"), "{merged}");
        let merged = merge_last_error_notices(
            "已接管外部防火墙（ufw 已停用，flyx_fw 保持生效）；防火墙变更超时未确认，已自动回滚至上一次确认状态",
            "",
            true,
        );
        assert!(!merged.contains("已自动回滚"), "{merged}");
        assert!(merged.contains("已接管外部防火墙"), "{merged}");
        let merged = merge_last_error_notices(
            "已接管外部防火墙（ufw 已停用，flyx_fw 保持生效）；旧错误",
            "已回滚至上一次确认状态",
            false,
        );
        assert!(merged.contains("已接管外部防火墙"), "{merged}");
        assert!(merged.contains("已回滚"), "{merged}");
        assert!(!merged.contains("旧错误"), "{merged}");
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
        // sshd -T effective output: every listening port, one per line.
        assert_eq!(
            parse_sshd_t_ports("port 22\nport 52021\nlistenaddress 0.0.0.0:22\npermitrootlogin without-password\n"),
            vec![22, 52021]
        );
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


    #[test]
    fn persist_strips_temporary_ports_and_writes_early_fragment() {
        let dir = std::env::temp_dir().join(format!("flyx-fw-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("firewall-state.json");
        let mut plan = enabled_plan(52021, false);
        plan.managed_ports = vec![
            flyx_common::firewall::FirewallManagedPort {
                protocol: "tcp".into(), port: "443".into(), source: "inbound:x".into(),
                ..Default::default()
            },
            flyx_common::firewall::FirewallManagedPort {
                protocol: "both".into(), port: "40001".into(), source: "iperf:1".into(),
                allow_sources: vec!["8.8.8.8".into()], expires_at_ms: 9999999999999,
                ..Default::default()
            },
        ];
        persist_state(&state_path, &PersistedFirewallState { confirmed_plan: Some(plan) }).unwrap();
        let loaded = load_persisted_state(&state_path);
        let ports = &loaded.confirmed_plan.as_ref().unwrap().managed_ports;
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, "443");
        let fragment = std::fs::read_to_string(dir.join("firewall-early.nft")).unwrap();
        assert!(fragment.contains("tcp dport 443 accept"), "{fragment}");
        assert!(!fragment.contains("40001"), "{fragment}");
        crate::root_daemon::validate_nft_script(&fragment).unwrap();
        // Disabled plan: fragment becomes the delete script.
        let mut disabled = enabled_plan(52021, false);
        disabled.config.enabled = false;
        persist_state(&state_path, &PersistedFirewallState { confirmed_plan: Some(disabled) }).unwrap();
        let fragment = std::fs::read_to_string(dir.join("firewall-early.nft")).unwrap();
        assert!(fragment.contains("delete table inet flyx_fw"), "{fragment}");
        crate::root_daemon::validate_nft_script(&fragment).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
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

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "flyx-fw-{tag}-{}-{}",
            std::process::id(),
            random_token_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn restore_without_confirmed_plan_deletes_residual_table() {
        let dir = temp_dir("residual");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        // No persisted confirmed plan, but a candidate table is live:
        // startup must delete it instead of leaving it enforcing.
        mgr.restore_on_startup().await;
        {
            let calls = fake.scripts.lock().unwrap();
            assert!(
                calls
                    .iter()
                    .any(|(_, input)| input.contains("delete table inet flyx_fw")),
                "residual table must be deleted: {calls:?}"
            );
        }
        // No table present -> no delete attempt.
        *fake.tables_output.lock().unwrap() = "table ip my_fw\n".into();
        fake.scripts.lock().unwrap().clear();
        mgr.restore_on_startup().await;
        assert!(fake
            .scripts
            .lock()
            .unwrap()
            .iter()
            .all(|(_, input)| !input.contains("delete table inet flyx_fw")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clear_failure_reports_and_keeps_state() {
        let dir = temp_dir("clear");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        apply_and_confirm(&mgr, enabled_plan(52021, true)).await;
        assert!(dir.join("firewall-state.json").exists());
        assert!(dir.join("firewall-early.nft").exists());

        *fake.fail_next.lock().unwrap() = Some("nft: Operation not permitted".into());
        assert!(mgr.clear().await.is_err(), "delete failure must surface");
        assert!(
            dir.join("firewall-state.json").exists(),
            "state must survive a failed clear so the table is not forgotten"
        );
        assert!(dir.join("firewall-early.nft").exists());
        let probe = mgr.probe_host().await;
        assert!(probe.confirmed && probe.table_active);
        // FW-38: the probe's heal re-applied the confirmed
        // plan, superseding the clear-failure error instead
        // of preserving it forever beside the heal notice.
        assert!(!probe.last_error.contains("删除 flyx_fw"), "{}", probe.last_error);

        // FW-01: a successful clear removes BOTH persisted
        // artifacts (state + early-boot fragment) and disarms
        // the temporary-port reaper, so nothing resurrects
        // the deleted drop policy at reboot.
        mgr.runtime.lock().await.reaper_armed =
            Some(("gen".to_string(), i64::MAX));
        mgr.clear().await.unwrap();
        assert!(!dir.join("firewall-state.json").exists());
        assert!(!dir.join("firewall-early.nft").exists());
        assert!(mgr.runtime.lock().await.reaper_armed.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn early_unit_missing_warning_matrix() {
        // Confirmed + systemd + not enabled -> warn.
        assert!(early_unit_missing_warning(true, true, false, false).is_some());
        // Enabled, failed (own warning), unconfirmed, and
        // non-systemd hosts stay quiet.
        assert!(early_unit_missing_warning(true, true, true, false).is_none());
        assert!(early_unit_missing_warning(true, true, false, true).is_none());
        assert!(early_unit_missing_warning(false, true, false, false).is_none());
        assert!(early_unit_missing_warning(true, false, false, false).is_none());
    }

    #[tokio::test]
    async fn timeout_rollback_retries_until_it_applies() {
        let dir = temp_dir("rollback-retry");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        let res = mgr.apply_plan(enabled_plan(52021, true)).await.unwrap();
        let token = res.confirm_token.unwrap();
        // First rollback attempt fails transiently; pending must be kept
        // and the retry must eventually roll back.
        *fake.fail_next.lock().unwrap() = Some("nft: transient failure".into());
        mgr.execute_timeout_rollback_with_delay(&token, Duration::from_millis(10))
            .await;
        let probe = mgr.probe_host().await;
        assert!(!probe.pending_confirm);
        assert!(probe.last_error.contains("已自动回滚"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn probe_reports_permission_and_heals_flushed_table() {
        let dir = temp_dir("probe");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        apply_and_confirm(&mgr, enabled_plan(52021, true)).await;

        // Externally flushed: table gone from listing. Probe re-applies
        // the confirmed plan and reports confirmed only once live again.
        *fake.tables_output.lock().unwrap() = "table ip my_fw\n".into();
        *fake.table_listing.lock().unwrap() = String::new();
        fake.scripts.lock().unwrap().clear();
        let probe = mgr.probe_host().await;
        assert!(probe.table_active && probe.confirmed, "{probe:?}");
        assert!(fake
            .scripts
            .lock()
            .unwrap()
            .iter()
            .any(|(_, input)| input.contains("chain input")));

        // Permission denied listing tables: reported, not a clean host,
        // and confirmed must not claim live rules.
        *fake.list_tables_error.lock().unwrap() =
            Some("nft: Operation not permitted".into());
        let probe = mgr.probe_host().await;
        assert!(!probe.nft_permission_ok);
        assert!(!probe.confirmed);
        assert!(probe.last_error.contains("CAP_NET_ADMIN"), "{}", probe.last_error);
        assert_eq!(probe.has_confirmed_state, Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conntrack_calls_only_for_new_drop_rules() {
        let mut old = enabled_plan(52021, false);
        let mut new = old.clone();
        new.config.rules.push(FirewallRule {
            id: "block".into(),
            name: "block".into(),
            enabled: true,
            action: "drop".into(),
            protocol: "tcp".into(),
            port: "8443".into(),
            sources: vec!["203.0.113.0/24".into()],
            ..Default::default()
        });
        let local_ips = ["192.0.2.10".parse().unwrap()];
        let (calls, truncated) = conntrack_delete_calls(Some(&old), &new, &local_ips);
        assert!(!truncated);
        assert_eq!(calls.len(), 1);
        assert!(calls[0].contains(&"8443".to_string()));
        assert!(calls[0].contains(&"203.0.113.0/24".to_string()));
        let d_pos = calls[0].iter().position(|a| a == "-d").expect("destination filter");
        assert_eq!(calls[0][d_pos + 1], "192.0.2.10");
        // Same plan again: nothing new to clean.
        old = new.clone();
        let (calls, _) = conntrack_delete_calls(Some(&old), &new, &local_ips);
        assert!(calls.is_empty());
        // Unknown local addresses: fail closed instead of broad port-only delete.
        let (calls, _) = conntrack_delete_calls(None, &new, &[]);
        assert!(calls.is_empty());
        // Unresolved source-node drop renders nothing and cleans nothing.
        let mut unresolved = enabled_plan(52021, false);
        unresolved.config.rules.push(FirewallRule {
            id: "block2".into(),
            enabled: true,
            action: "drop".into(),
            protocol: "tcp".into(),
            port: "9443".into(),
            source_node_ids: vec![99],
            ..Default::default()
        });
        let (calls, _) = conntrack_delete_calls(None, &unresolved, &local_ips);
        assert!(calls.is_empty());
        assert!(nft_permission_denied("Error: Operation not permitted"));
        assert!(!nft_permission_denied("No such file or directory"));
    }

    #[tokio::test]
    async fn background_sync_requires_same_confirmed_config() {
        let dir = temp_dir("bg-gate");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        // No confirmed state: confirmation-free enable refused even
        // with allow_ssh_lockout set.
        assert!(mgr.apply_plan(enabled_plan(52021, false)).await.is_err());
        // Allow both common SSH ports so the (unwaivable in
        // background) SSH guard passes on any test host.
        let mut confirmed = enabled_plan(52021, true);
        confirmed.config.rules.push(FirewallRule {
            id: "ssh22".into(),
            enabled: true,
            action: "accept".into(),
            protocol: "tcp".into(),
            port: "22".into(),
            ..Default::default()
        });
        apply_and_confirm(&mgr, confirmed.clone()).await;
        // Same config background sync proceeds (managed/resolved may move).
        let mut same = confirmed.clone();
        same.require_confirm = false;
        same.managed_ports = vec![flyx_common::firewall::FirewallManagedPort {
            protocol: "tcp".into(),
            port: "443".into(),
            source: "inbound:x".into(),
            allow_sources: Vec::new(),
            ..Default::default()
        }];
        mgr.apply_plan(same).await.unwrap();
        // Different config background sync refused.
        let mut different = confirmed.clone();
        different.require_confirm = false;
        different.config.rules[0].port = "2222".into();
        assert!(mgr.apply_plan(different).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unresolved_drop_warns_and_ssh_guard_not_waived_in_background() {
        let dir = temp_dir("unresolved");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        let mut plan = enabled_plan(52021, true);
        plan.config.rules.push(FirewallRule {
            id: "block-node".into(),
            name: "封禁节点".into(),
            enabled: true,
            action: "drop".into(),
            protocol: "tcp".into(),
            port: "8443".into(),
            source_node_ids: vec![99],
            ..Default::default()
        });
        let res = mgr.apply_plan(plan).await.unwrap();
        assert!(
            res.warning.as_deref().is_some_and(|w| w.contains("fail-open")),
            "{:?}",
            res.warning
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn healthy_listing_requires_chains_rules_and_policies() {
        let plan = enabled_plan(52021, true);
        let script = render_firewall_script(&plan).unwrap();
        assert!(flyx_fw_listing_healthy(&script, Some(&plan)));
        // Forward chain flushed.
        let flushed = script.replacen(
            "chain forward {",
            "chain forward {\n  }\n  chain forward_flushed {",
            1,
        );
        assert!(!flyx_fw_listing_healthy(&flushed, Some(&plan)));
        // Policy flipped.
        let flipped = script.replacen("policy drop;", "policy accept;", 1);
        assert!(!flyx_fw_listing_healthy(&flipped, Some(&plan)));
        assert!(external_still_active_reason("ufw", &[], true, false).is_some());
        assert!(external_still_active_reason("ufw", &[], false, false).is_none());
        assert!(external_still_active_reason(
            "firewalld",
            &["inet firewalld".into()],
            false,
            false
        )
        .is_some());
    }

    #[test]
    fn conntrack_cleans_removed_accept_and_warns_policy_tightening() {
        let mut old = enabled_plan(52021, false);
        old.config.input_policy = "accept".into();
        old.managed_ports = vec![flyx_common::firewall::FirewallManagedPort {
            protocol: "tcp".into(),
            port: "443".into(),
            source: "inbound:x".into(),
            allow_sources: Vec::new(),
            ..Default::default()
        }];
        let mut new = enabled_plan(52021, false);
        // Managed 443 removed + policy accept->drop.
        let local_ips = ["192.0.2.10".parse().unwrap()];
        let (calls, _) = conntrack_delete_calls(Some(&old), &new, &local_ips);
        assert!(
            calls.iter().any(|c| c.contains(&"443".to_string())),
            "{calls:?}"
        );
        let warnings = tightening_warnings(Some(&old), &new);
        assert!(
            warnings.iter().any(|w| w.contains("accept 收紧为 drop")),
            "{warnings:?}"
        );
        // Docker standard->strict warns too.
        old.config.docker_mode = "standard".into();
        new.config.docker_mode = "strict".into();
        new.config.input_policy = "accept".into();
        let warnings = tightening_warnings(Some(&old), &new);
        assert!(warnings.iter().any(|w| w.contains("Docker")), "{warnings:?}");
    }

    #[tokio::test]
    async fn residual_forward_drop_table_deleted_by_reconcile() {
        let dir = temp_dir("residual-fwd");
        let fake = Arc::new(FakeNft::new());
        // Only a forward-drop chain survives; input chain gone.
        *fake.table_listing.lock().unwrap() =
            "table inet flyx_fw {\n chain forward {\n  type filter hook forward priority filter + 5; policy drop;\n }\n}\n"
                .into();
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        mgr.reconcile_periodic().await;
        assert!(
            fake.scripts
                .lock()
                .unwrap()
                .iter()
                .any(|(_, input)| input.contains("delete table inet flyx_fw")),
            "residual forward-drop table must be deleted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_source_combination_and_change_detection() {
        // sshd -T authoritative: stale config Port not unioned.
        let (ports, source) =
            combine_ssh_port_sources(Some(vec![52021]), vec![22, 52021], vec![]);
        assert_eq!(ports, vec![52021]);
        assert_eq!(source, "sshd -T");
        // Active socket unions even over sshd -T.
        let (ports, source) =
            combine_ssh_port_sources(Some(vec![52021]), vec![22], vec![2222]);
        assert_eq!(ports, vec![2222, 52021]);
        assert_eq!(source, "sshd -T+socket");
        // Fallback union + default.
        let (ports, source) = combine_ssh_port_sources(None, vec![22], vec![2222]);
        assert_eq!(ports, vec![22, 2222]);
        assert_eq!(source, "config+socket");
        let (ports, source) = combine_ssh_port_sources(Some(vec![]), vec![], vec![]);
        assert_eq!(ports, vec![22]);
        assert_eq!(source, "default");
        // Change detection: empty baseline is unknown, not a change.
        assert!(!ssh_port_set_changed(&[], &[22]));
        assert!(!ssh_port_set_changed(&[22, 52021], &[52021, 22]));
        assert!(ssh_port_set_changed(&[22], &[52021]));
    }

    #[test]
    fn healthy_listing_exact_counts_and_temporary_identity() {
        let mut plan = enabled_plan(52021, true);
        plan.managed_ports = vec![flyx_common::firewall::FirewallManagedPort {
            protocol: "both".into(),
            port: "40001".into(),
            source: "iperf:1".into(),
            allow_sources: vec!["8.8.8.8".into()],
            expires_at_ms: Utc::now().timestamp_millis() + 60_000,
            ..Default::default()
        }];
        let script = render_firewall_script(&plan).unwrap();
        assert!(flyx_fw_listing_healthy(&script, Some(&plan)));
        // Extra live rule: live > expected no longer reads healthy.
        let extra = script.replacen(
            "chain forward {",
            "chain input_extra {\n    tcp dport 1 accept\n  }\n  chain forward {",
            1,
        );
        assert!(!flyx_fw_listing_healthy(&extra, Some(&plan)));
        // Expired temporary still present in listing: unhealthy
        // even though the rendered (expired-skipping) script is
        // what a count-only check would compare against.
        let mut expired = plan.clone();
        expired.managed_ports[0].expires_at_ms = Utc::now().timestamp_millis() - 1000;
        assert!(!flyx_fw_listing_healthy(&script, Some(&expired)));
        // Unexpired temporary missing from listing: unhealthy.
        let stripped = render_firewall_script(&strip_temporary_managed_ports(plan.clone()))
            .unwrap();
        assert!(!flyx_fw_listing_healthy(&stripped, Some(&plan)));
    }

    fn plan_covering_common_ssh(require_confirm: bool) -> FirewallPlan {
        let mut plan = enabled_plan(52021, require_confirm);
        plan.config.rules.push(FirewallRule {
            id: "ssh22".into(),
            enabled: true,
            action: "accept".into(),
            protocol: "tcp".into(),
            port: "22".into(),
            ..Default::default()
        });
        plan
    }

    fn temp_managed_port(expires_at_ms: i64) -> flyx_common::firewall::FirewallManagedPort {
        flyx_common::firewall::FirewallManagedPort {
            protocol: "both".into(),
            port: "40001".into(),
            source: "iperf:1".into(),
            allow_sources: vec!["8.8.8.8".into()],
            expires_at_ms,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn temporary_reaper_armed_on_background_and_confirm() {
        // Background sync path.
        let dir = temp_dir("reaper-bg");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        apply_and_confirm(&mgr, plan_covering_common_ssh(true)).await;
        let mut sync = plan_covering_common_ssh(false);
        sync.generation = "g-temp".into();
        sync.managed_ports = vec![temp_managed_port(
            Utc::now().timestamp_millis() + 300,
        )];
        mgr.apply_plan(sync).await.unwrap();
        assert!(fake
            .scripts
            .lock()
            .unwrap()
            .iter()
            .any(|(_, input)| input.contains("40001")));
        tokio::time::sleep(Duration::from_millis(1800)).await;
        {
            let rt = mgr.runtime.lock().await;
            assert!(
                rt.confirmed_plan
                    .as_ref()
                    .unwrap()
                    .managed_ports
                    .iter()
                    .all(|mp| mp.port != "40001"),
                "expired temporary port must be reclaimed without another sync"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);

        // Confirm path.
        let dir = temp_dir("reaper-confirm");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        let mut candidate = enabled_plan(52021, true);
        candidate.generation = "g-temp2".into();
        candidate.managed_ports = vec![temp_managed_port(
            Utc::now().timestamp_millis() + 300,
        )];
        apply_and_confirm(&mgr, candidate).await;
        tokio::time::sleep(Duration::from_millis(1800)).await;
        {
            let rt = mgr.runtime.lock().await;
            assert!(
                rt.confirmed_plan
                    .as_ref()
                    .unwrap()
                    .managed_ports
                    .is_empty(),
                "confirmed temporary port must be reclaimed at expiry"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn persist_failure_divergence_is_prevented() {
        let dir = temp_dir("persist-first");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        apply_and_confirm(&mgr, plan_covering_common_ssh(true)).await;

        // Kernel apply failure after persist: old persisted
        // snapshot restored, runtime untouched.
        let mut sync = plan_covering_common_ssh(false);
        sync.generation = "g2".into();
        sync.managed_ports = vec![flyx_common::firewall::FirewallManagedPort {
            protocol: "tcp".into(),
            port: "443".into(),
            source: "inbound:x".into(),
            ..Default::default()
        }];
        *fake.fail_apply_once.lock().unwrap() = true;
        let err = mgr.apply_plan(sync.clone()).await.unwrap_err();
        assert!(err.to_string().contains("已恢复旧持久化状态"), "{err}");
        let loaded = load_persisted_state(&dir.join("firewall-state.json"));
        assert!(
            loaded.confirmed_plan.as_ref().unwrap().managed_ports.is_empty(),
            "persisted plan must be the old one after kernel failure"
        );
        assert!(
            mgr.runtime
                .lock()
                .await
                .confirmed_plan
                .as_ref()
                .unwrap()
                .managed_ports
                .is_empty()
        );

        // Persist failure: kernel never touched, runtime unchanged.
        std::fs::remove_file(dir.join("firewall-state.json")).unwrap();
        std::fs::create_dir(dir.join("firewall-state.json")).unwrap();
        fake.scripts.lock().unwrap().clear();
        let err = mgr.apply_plan(sync).await.unwrap_err();
        assert!(err.to_string().contains("持久化失败"), "{err}");
        assert!(
            fake.scripts
                .lock()
                .unwrap()
                .iter()
                .all(|(args, _)| args != &vec!["-f".to_string(), "-".to_string()]),
            "no kernel apply may happen when persist fails"
        );

        // Disable with persist failure: table not deleted.
        let mut disable = plan_covering_common_ssh(false);
        disable.config.enabled = false;
        fake.scripts.lock().unwrap().clear();
        assert!(mgr.apply_plan(disable).await.is_err());
        assert!(
            fake.scripts
                .lock()
                .unwrap()
                .iter()
                .all(|(args, input)| {
                    args != &vec!["-f".to_string(), "-".to_string()]
                        || !input.contains("delete table inet flyx_fw")
                }),
            "disable must not delete the table when persist fails (preflight -c excepted)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn batch4_agent_fixes() {
        use flyx_common::firewall::FirewallManagedPort;
        // FW-22/28: reclaim removes only expired, keeps
        // unexpired, clears its own failure segment, re-arms.
        let dir = temp_dir("batch4-reclaim");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        let now = Utc::now().timestamp_millis();
        let mut plan = enabled_plan(52021, false);
        plan.config.auto_allow_inbounds = false;
        plan.managed_ports = vec![
            FirewallManagedPort {
                protocol: "both".into(), port: "5201".into(),
                source: "iperf".into(), allow_sources: vec!["203.0.113.7".into()],
                expires_at_ms: now - 1000, ..Default::default()
            },
            FirewallManagedPort {
                protocol: "both".into(), port: "5202".into(),
                source: "iperf".into(), allow_sources: vec!["203.0.113.8".into()],
                expires_at_ms: now + 3_600_000, ..Default::default()
            },
        ];
        {
            let mut rt = mgr.runtime.lock().await;
            rt.confirmed_plan = Some(plan.clone());
            rt.last_error = "回收过期临时防火墙放行失败: boom".into();
        }
        // accept_matchers includes restricted even with
        // auto_allow_inbounds off, source-scoped.
        let matchers = accept_matchers(Some(&plan));
        assert!(matchers.iter().any(|m| m.port_from == 5201 && m.source == "203.0.113.7"));
        assert!(mgr.reclaim_expired_temporary(None).await);
        {
            let rt = mgr.runtime.lock().await;
            let ports: Vec<&str> = rt.confirmed_plan.as_ref().unwrap()
                .managed_ports.iter().map(|m| m.port.as_str()).collect();
            assert_eq!(ports, vec!["5202"], "unexpired opening must survive");
            assert!(!rt.last_error.contains("回收过期临时"), "{}", rt.last_error);
            assert!(rt.reaper_armed.is_some(), "remaining opening re-armed");
        }
        let _ = std::fs::remove_dir_all(&dir);

        // FW-21(1): persist rolls JSON back when fragment
        // write fails (fragment path is a directory).
        let dir = temp_dir("batch4-persist");
        let state = dir.join("firewall-state.json");
        std::fs::write(&state, "{\"confirmedPlan\":null}").unwrap();
        std::fs::create_dir(dir.join("firewall-early.nft")).unwrap();
        let plan = enabled_plan(52021, false);
        assert!(persist_state(&state, &PersistedFirewallState {
            confirmed_plan: Some(plan),
        }).is_err());
        assert_eq!(std::fs::read_to_string(&state).unwrap(), "{\"confirmedPlan\":null}");
        let _ = std::fs::remove_dir_all(&dir);

        // FW-38: merge supersedes rollback notice + old errors;
        // join keeps tail error under cap.
        let merged = merge_last_error_notices(
            "旧错误；防火墙变更超时未确认，已自动回滚至上一次确认状态",
            "检测到 flyx_fw 表缺失/为空，已自动重新应用已确认防火墙规则",
            true,
        );
        assert!(!merged.contains("旧错误"), "{merged}");
        assert!(!merged.contains("已自动回滚"), "{merged}");
        assert!(merged.contains("已自动重新应用"), "{merged}");
        let long_warning = format!("规则「{}」将 SSH 端口 22 对任意来源放行", "x".repeat(900));
        let joined = join_warnings_opt(&[
            Some(long_warning),
            Some("后台同步防火墙失败：超时".into()),
        ]).unwrap();
        assert!(joined.contains("后台同步防火墙失败"), "{joined}");
        assert!(joined.chars().count() <= 1024);

        // FW-36: FIFO / non-regular rejected without hanging;
        // oversize rejected.
        let dir = temp_dir("batch4-read");
        let fifo = dir.join("fifo.conf");
        #[cfg(unix)]
        {
            let cpath = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
            assert!(read_sshd_config_file(&fifo, 1024).is_none());
            assert!(read_sshd_config_file(Path::new("/dev/zero"), 1024).is_none());
        }
        let big = dir.join("big.conf");
        std::fs::write(&big, "x".repeat(2048)).unwrap();
        assert!(read_sshd_config_file(&big, 1024).is_none());
        let ok = dir.join("ok.conf");
        std::fs::write(&ok, "Port 22\n").unwrap();
        assert_eq!(read_sshd_config_file(&ok, 1024).as_deref(), Some("Port 22\n"));
        let _ = std::fs::remove_dir_all(&dir);

        // FW-39: escaped ] in class.
        assert!(sshd_glob_malformed(r"[a\]b.conf"), "unclosed class");
        // `[a\]` alone is an unclosed class (the escaped ]
        // is a member, not the closer): malformed, not a
        // faithful glob. With a real closer it expands.
        assert!(sshd_glob_malformed(r"[a\]*.conf"));
        assert!(!sshd_glob_malformed(r"[a\]]*.conf"));
        assert!(wildcard_match(r"[a\]]*.conf", "].conf"));
        assert!(wildcard_match(r"[a\]]*.conf", "ax.conf"));
        // The escaped ] keeps the class open, so the
        // [:alpha:] inside it is a POSIX construct the
        // expander cannot faithfully reproduce: malformed
        // (the old scan closed at \] and missed it).
        assert!(sshd_glob_malformed(r"[a\][:alpha:]].conf"));

        // FW-48(2): directory-segment glob not literal.
        let (_t, faithful) = expand_sshd_include_pattern("/etc/ssh/*.d/sshd.conf");
        assert!(!faithful);
        let (targets, faithful) = expand_sshd_include_pattern("/etc/ssh/sshd.conf");
        assert!(faithful && targets.len() == 1);

        // FW-28(2): empty/symlink probe key regenerated shape;
        // mode repaired. (ssh-keygen may be absent: skip then.)
        if crate::privs::trusted_program("ssh-keygen").is_some() {
            let dir = temp_dir("batch4-hostkey");
            std::fs::write(dir.join("sshd-probe-hostkey"), "").unwrap();
            let (key, existed) = ensure_sshd_probe_hostkey_existed(&dir).unwrap();
            assert!(!existed);
            assert!(std::fs::metadata(&key).unwrap().len() > 0);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
                let (key2, existed2) = ensure_sshd_probe_hostkey_existed(&dir).unwrap();
                assert!(existed2 && key2 == key);
                assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
            }
            // No temp residue.
            assert!(std::fs::read_dir(&dir).unwrap().flatten()
                .all(|e| !e.file_name().to_string_lossy().contains(".tmp-")));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn r07_clean_apply_confirm_clears_rollback_notice() {
        let dir = temp_dir("r07-clean-confirm");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        mgr.runtime.lock().await.last_error =
            "防火墙变更超时未确认，已自动回滚至上一次确认状态".into();
        // Normal re-apply + clean confirm with nothing new
        // to report must not leave the rollback notice
        // resident.
        apply_and_confirm(&mgr, enabled_plan(52021, true)).await;
        let last_error = mgr.runtime.lock().await.last_error.clone();
        assert!(!last_error.contains("已自动回滚"), "{last_error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r08_oversized_warning_not_truncated_into_error() {
        // Single warning over the 1024 cap: the classifying
        // tail predicate sits past the cut, so truncating
        // reclassified it as a red Error in last_error.
        let long_warning = format!(
            "规则「{}」将 SSH 端口 22 对任意来源放行",
            "x".repeat(1100)
        );
        assert!(long_warning.chars().count() > 1024);
        let joined = join_warnings_opt(&[Some(long_warning.clone())]);
        assert!(joined.is_none(), "{joined:?}");
        assert_eq!(
            error_and_notice_text(&joined.unwrap_or_default()),
            ""
        );
        // With a real error beside it, the error survives
        // whole and the warning is dropped, not truncated.
        let joined = join_warnings_opt(&[
            Some(long_warning),
            Some("后台同步防火墙失败：超时".into()),
        ])
        .unwrap();
        assert_eq!(joined, "后台同步防火墙失败：超时");
        let (errors, warnings, _notices) = partition_firewall_segments(&joined);
        assert_eq!(errors.len(), 1, "{joined}");
        assert!(warnings.is_empty(), "{joined}");
        // An oversized notice is likewise dropped whole; a
        // smaller warning behind it still fits.
        let long_notice = format!(
            "已接管外部防火墙（{} 已停用，flyx_fw 保持生效）",
            "y".repeat(1100)
        );
        let joined = join_warnings_opt(&[
            Some(long_notice),
            Some("规则「a」将 SSH 端口 22 对任意来源放行".into()),
        ])
        .unwrap();
        assert_eq!(joined, "规则「a」将 SSH 端口 22 对任意来源放行");
        // An oversized error is still kept truncated rather
        // than dropped entirely.
        let long_error = format!("后台同步防火墙失败：{}", "z".repeat(1100));
        let joined = join_warnings_opt(&[Some(long_error)]).unwrap();
        assert_eq!(joined.chars().count(), 1024);
        assert!(joined.contains("后台同步防火墙失败"), "{joined}");
    }

    #[tokio::test]
    async fn r13_reclaim_persist_failure_retries_and_rearms() {
        use flyx_common::firewall::FirewallManagedPort;
        let dir = temp_dir("r13-reclaim-persist");
        let fake = Arc::new(FakeNft::new());
        let mgr = FirewallManager::with_executor(&dir, fake.clone());
        let now = Utc::now().timestamp_millis();
        let mut plan = enabled_plan(52021, false);
        plan.config.auto_allow_inbounds = false;
        plan.managed_ports = vec![
            FirewallManagedPort {
                protocol: "both".into(), port: "5201".into(),
                source: "iperf".into(), allow_sources: vec!["203.0.113.7".into()],
                expires_at_ms: now - 1000, ..Default::default()
            },
            FirewallManagedPort {
                protocol: "both".into(), port: "5202".into(),
                source: "iperf".into(), allow_sources: vec!["203.0.113.8".into()],
                expires_at_ms: now + 3_600_000, ..Default::default()
            },
        ];
        {
            let mut rt = mgr.runtime.lock().await;
            rt.confirmed_plan = Some(plan);
            rt.last_error =
                "回收过期临时防火墙放行失败: boom；已接管外部防火墙（ufw 已停用，flyx_fw 保持生效）"
                    .into();
        }
        // Persist fails: the state path is a directory.
        std::fs::create_dir(dir.join("firewall-state.json")).unwrap();
        assert!(!mgr.reclaim_expired_temporary(None).await);
        {
            let rt = mgr.runtime.lock().await;
            let ports: Vec<&str> = rt.confirmed_plan.as_ref().unwrap()
                .managed_ports.iter().map(|m| m.port.as_str()).collect();
            assert_eq!(ports, vec!["5202"], "expired reclaimed, unexpired kept");
            assert!(rt.persist_dirty, "persist failure must mark dirty");
            assert!(
                rt.reaper_armed.is_some(),
                "remaining opening re-armed despite persist failure"
            );
            assert!(
                rt.last_error.contains(RECLAIM_PERSIST_FAILURE_MARKER),
                "{}",
                rt.last_error
            );
            assert!(
                !rt.last_error.contains("boom"),
                "stale reclaim failure cleared: {}",
                rt.last_error
            );
            assert!(
                rt.last_error.contains("已接管外部防火墙"),
                "other notices preserved: {}",
                rt.last_error
            );
        }
        // Retry while persist still fails: must not early-
        // return true just because nothing is expired now.
        assert!(!mgr.reclaim_expired_temporary(None).await);
        assert!(mgr.runtime.lock().await.persist_dirty);
        // Persist recovers: the retry lands it, clears dirty
        // and only the persist-failure segment.
        std::fs::remove_dir(dir.join("firewall-state.json")).unwrap();
        assert!(mgr.reclaim_expired_temporary(None).await);
        {
            let rt = mgr.runtime.lock().await;
            assert!(!rt.persist_dirty);
            assert!(
                !rt.last_error.contains(RECLAIM_PERSIST_FAILURE_MARKER),
                "{}",
                rt.last_error
            );
            assert!(rt.last_error.contains("已接管外部防火墙"), "{}", rt.last_error);
            assert!(rt.reaper_armed.is_some(), "remaining opening still armed");
        }
        let persisted = std::fs::read_to_string(dir.join("firewall-state.json")).unwrap();
        assert!(persisted.contains("52021"), "{persisted}");
        assert!(
            !persisted.contains("\"5202\""),
            "temporary ports never persisted: {persisted}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
