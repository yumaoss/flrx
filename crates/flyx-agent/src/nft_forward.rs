use crate::config::write_file_atomic;
use anyhow::{anyhow, bail, Result};
use flyx_common::netsec::target_ip_allowed;
use flyx_common::nft::{
    normalized_protocols, parse_nft_json_counters, render_atomic_apply_script,
    render_atomic_apply_with_blocked_script,
    validate_forward_plan, QUOTA_TABLE_SCRIPT,
};
use flyx_common::protocol::{
    normalized_strategy, NftCounterSample, NftForwardCollectResponse, NftForwardPlan,
    NftForwardRule, NftTarget, STRATEGY_FIFO,
};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tracing::{info, warn};

pub trait NftCommandExecutor: Send + Sync {
    fn run<'a>(
        &'a self,
        stdin: Option<&'a str>,
        args: &'a [&'a str],
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>>;
}

pub struct SystemNftExecutor;

impl NftCommandExecutor for SystemNftExecutor {
    fn run<'a>(
        &'a self,
        stdin: Option<&'a str>,
        args: &'a [&'a str],
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>> {
        Box::pin(async move {
            if !crate::root_daemon::has_local_net_cap(crate::privs::MASK_NET_ADMIN)
                && crate::root_daemon::socket_available()
            {
                let out = crate::root_daemon::nft_exec_via_daemon(
                    args.iter().map(|a| a.to_string()).collect(),
                    stdin.map(|s| s.to_string()),
                )
                .await
                .map_err(|e| {
                    let msg = e.to_string();
                    if msg.contains("超时") {
                        anyhow!("nft 命令执行超时")
                    } else {
                        anyhow!("无法执行 nft 命令（请确认已安装 nftables）: {e}")
                    }
                })?;
                if out.success() {
                    return Ok(out.stdout);
                }
                let stderr = out.stderr.trim().to_string();
                if stderr.is_empty() {
                    bail!("nft exited with status {:?}", out.exit_code);
                }
                bail!("nft: {stderr}");
            }
            if !crate::root_daemon::has_local_net_cap(crate::privs::MASK_NET_ADMIN) {
                bail!(
                    "root daemon 不可用（{}），agent 无 CAP_NET_ADMIN，无法执行 nft 命令；请检查 flyx-agent-rootd.service 或重跑安装脚本",
                    crate::root_daemon::ROOT_DAEMON_SOCKET
                );
            }
            let mut cmd = crate::privs::helper_tokio("nft", crate::privs::MASK_NET_ADMIN)
                .map_err(|e| anyhow!("无法执行 nft 命令（请确认已安装 nftables）: {e}"))?;
            cmd.args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            if stdin.is_some() {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }
            let mut child = cmd
                .spawn()
                .map_err(|e| anyhow!("无法执行 nft 命令（请确认已安装 nftables）: {e}"))?;

            let stdin_task = child.stdin.take().zip(stdin.map(|s| s.to_owned())).map(
                |(mut child_stdin, input)| {
                    tokio::spawn(async move {
                        if let Err(e) = child_stdin.write_all(input.as_bytes()).await {
                            if e.kind() != std::io::ErrorKind::BrokenPipe {
                                return Err(e);
                            }
                        }
                        if let Err(e) = child_stdin.shutdown().await {
                            if e.kind() != std::io::ErrorKind::BrokenPipe {
                                return Err(e);
                            }
                        }
                        Ok(())
                    })
                },
            );

            let output = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                child.wait_with_output(),
            )
            .await
            .map_err(|_| anyhow!("nft 命令执行超时"))??;

            if let Some(handle) = stdin_task {
                if let Ok(Err(e)) = handle.await {
                    warn!(%e, "nft stdin write failed");
                }
            }

            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if !output.status.success() {
                if stderr.is_empty() {
                    bail!("nft exited with status {}", output.status);
                }
                bail!("nft: {stderr}");
            }
            Ok(stdout)
        })
    }
}

const DNS_CONCURRENCY: usize = 32;
const DNS_PER_HOST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const DNS_TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone)]
pub struct NftForwardManager {
    executor: Arc<dyn NftCommandExecutor>,
    state_path: PathBuf,
    mu: Arc<Mutex<ForwardState>>,
    /// Serializes plan applies/clear. DNS resolution happens before this
    /// lock is taken, and set_blocked never takes it (M18).
    apply_mu: Arc<Mutex<()>>,
    /// Serializes quota-table mutations: apply's atomic script vs
    /// set_blocked element add/delete.
    quota_mu: Arc<Mutex<()>>,
    /// Serializes counter capture/settlement vs collect_counters.
    counter_mu: Arc<Mutex<()>>,
    /// Agent-local private-target policy (M5): private DNAT targets need
    /// this AND the rule's panel-side allow_private_target intent.
    allow_private_targets: Arc<std::sync::atomic::AtomicBool>,
}

/// Cumulative counter bookkeeping per (forward, direction, protocol).
/// `offset` holds bytes settled from table incarnations that have been
/// flushed away; reported samples are offset + current raw counter, so
/// they stay monotonic across applies/DNS refreshes (M1).
/// Number of consecutive telemetry polls an absent (removed/cleared)
/// settled counter continues to be reported before being pruned, so
/// its final tail is safely ingested by the panel without growing
/// `counters` unboundedly past `MAX_TELEMETRY_SAMPLES` (8192).
const SETTLED_ABSENT_GRACE_POLLS: u32 = 18;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CounterState {
    #[serde(default)]
    offset_bytes: u64,
    #[serde(default)]
    offset_packets: u64,
    #[serde(default)]
    last_raw_bytes: u64,
    #[serde(default)]
    last_raw_packets: u64,
    #[serde(default)]
    absent_polls: u32,
}

fn counter_key(forward_id: i64, direction: &str, protocol: &str) -> String {
    format!("{forward_id}|{direction}|{protocol}")
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default)]
    plan: Option<NftForwardPlan>,
    /// Quota-blocked ports, persisted independently of plan `paused`
    /// flags; effective block = paused ∪ quota (M4).
    #[serde(default)]
    quota_blocked_ports: BTreeSet<u16>,
    /// Stable generation reported to the panel for counter samples.
    /// Plan generations change on every panel sync; reporting those would
    /// make the panel treat each post-flush counter as a fresh delta and
    /// lose the unreported tail. A stable generation + settled offsets
    /// keeps samples monotonic.
    #[serde(default)]
    counter_generation: String,
    #[serde(default)]
    counters: BTreeMap<String, CounterState>,
}

/// Previously resolved IP for one declared target, keyed by the
/// declared (host, port) identity. DNS-failure fallback may only reuse
/// the IP that this exact target resolved to before — never another
/// target's IP from the same forward (fifo/multi-target cross-talk).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrevTarget {
    declared_host: String,
    declared_port: u16,
    ip: IpAddr,
}

fn normalize_declared_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[derive(Default)]
struct ForwardState {
    desired_plan: Option<NftForwardPlan>,
    quota_blocked_ports: BTreeSet<u16>,
    counter_generation: String,
    counters: BTreeMap<String, CounterState>,
    last_applied_targets: HashMap<i64, Vec<PrevTarget>>,
    last_applied_rules: Vec<NftForwardRule>,
    plan_version: u64,
    last_error: String,
    /// Non-FLYX forward-hook policy-drop warning (Docker/UFW), kept
    /// separate so apply-time warning joins cannot overwrite it; merged
    /// into the collect error surface on every report.
    forward_drop_warning: String,
    /// ip_forward / IPv6-forwarding warning, kept separate like
    /// `forward_drop_warning` so a DNS refresh with no rule change
    /// cannot clear it while forwarding is still off; rechecked on
    /// the collect cadence.
    ip_forward_warning: String,
    last_warning_recheck: Option<std::time::Instant>,
    last_heal_attempt: Option<std::time::Instant>,
    nft_checked: bool,
    nft_available: bool,
}

fn load_persisted_state(path: &Path) -> PersistedState {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return PersistedState::default();
    };
    // Pre-M4 state files are a bare NftForwardPlan JSON object.
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) {
        if value.get("rules").is_some() {
            if let Ok(plan) = serde_json::from_value::<NftForwardPlan>(value) {
                let counter_generation = plan.generation.clone();
                return PersistedState {
                    plan: Some(plan),
                    counter_generation,
                    ..Default::default()
                };
            }
        }
    }
    serde_json::from_str::<PersistedState>(&raw).unwrap_or_default()
}

impl NftForwardManager {
    pub fn new(data_dir: &Path) -> Self {
        Self::with_executor(data_dir, Arc::new(SystemNftExecutor))
            .with_allow_private_targets(crate::config::allow_private_targets())
    }

    pub fn with_allow_private_targets(self, allow: bool) -> Self {
        self.allow_private_targets
            .store(allow, std::sync::atomic::Ordering::Relaxed);
        self
    }

    pub fn set_allow_private_targets(&self, allow: bool) {
        self.allow_private_targets
            .store(allow, std::sync::atomic::Ordering::Relaxed);
    }

    fn allow_private_targets_enabled(&self) -> bool {
        self.allow_private_targets
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn with_executor(data_dir: &Path, executor: Arc<dyn NftCommandExecutor>) -> Self {
        let state_path = data_dir.join("nft-forwards.json");
        let persisted = load_persisted_state(&state_path);
        Self {
            executor,
            state_path,
            mu: Arc::new(Mutex::new(ForwardState {
                desired_plan: persisted.plan,
                quota_blocked_ports: persisted.quota_blocked_ports,
                counter_generation: persisted.counter_generation,
                counters: persisted.counters,
                ..Default::default()
            })),
            apply_mu: Arc::new(Mutex::new(())),
            quota_mu: Arc::new(Mutex::new(())),
            counter_mu: Arc::new(Mutex::new(())),
            allow_private_targets: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn persist_locked(&self, guard: &mut ForwardState) -> Result<()> {
        let persisted = PersistedState {
            plan: guard.desired_plan.clone(),
            quota_blocked_ports: guard.quota_blocked_ports.clone(),
            counter_generation: guard.counter_generation.clone(),
            counters: guard.counters.clone(),
        };
        let json = serde_json::to_string_pretty(&persisted)
            .map_err(|e| anyhow!("序列化 nft 转发状态失败: {e}"))?;
        write_file_atomic(&self.state_path, json.as_bytes())
            .map_err(|e| anyhow!("持久化 nft 转发状态失败: {e}"))?;
        Ok(())
    }

    pub async fn restore_on_startup(&self) {
        let (plan, has_quota, has_counters) = {
            let guard = self.mu.lock().await;
            (
                guard.desired_plan.clone(),
                !guard.quota_blocked_ports.is_empty(),
                !guard.counters.is_empty(),
            )
        };
        match plan {
            Some(plan) => {
                // Even an empty plan is applied: it flushes residual
                // DNAT rules while preserving quota blocks (M4).
                info!(rules = plan.rules.len(), "restoring persisted nft forward plan");
                if let Err(err) = self.apply_plan(plan).await {
                    warn!(%err, "failed to restore persisted nft forward plan");
                }
            }
            None if has_quota || has_counters => {
                if let Err(err) = self
                    .apply_plan_inner(NftForwardPlan::default(), false)
                    .await
                {
                    warn!(%err, "failed to reconcile nft tables on startup");
                }
            }
            None => {
                // No persisted state at all: any flyx tables are residual
                // from a previous install and must not keep forwarding.
                if self.probe().await.is_ok() {
                    let _apply_guard = self.apply_mu.lock().await;
                    let _quota_guard = self.quota_mu.lock().await;
                    if let Err(err) = self.delete_tables_locked().await {
                        warn!(%err, "failed to delete residual nft tables on startup");
                    }
                }
            }
        }
    }

    async fn delete_tables_locked(&self) -> Result<()> {
        for table in ["flyx", "flyx_quota"] {
            match self
                .executor
                .run(None, &["list", "table", "inet", table])
                .await
            {
                Ok(_) => {
                    self.executor
                        .run(None, &["delete", "table", "inet", table])
                        .await
                        .map_err(|e| anyhow!("删除 nft 表 inet {table} 失败，规则可能仍在生效: {e}"))?;
                }
                // Only a genuinely absent table is a no-op. A
                // permission failure must surface and keep the
                // desired state: reporting a clean clear while the
                // DNAT/quota rules may still be live (and forgetting
                // the plan that would re-apply/heal them) is exactly
                // the silent-stranding this guards against.
                Err(e) if nft_table_absent(&e.to_string()) => {}
                Err(e) => {
                    bail!("无法确认 nft 表 inet {table} 是否存在（非表不存在错误），未清理期望状态: {e}");
                }
            }
        }
        Ok(())
    }

    pub async fn probe(&self) -> Result<()> {
        let mut guard = self.mu.lock().await;
        match self.executor.run(None, &["list", "tables"]).await {
            Ok(_) => {
                guard.nft_checked = true;
                guard.nft_available = true;
                drop(guard);
                // A non-FLYX forward chain with policy drop (Docker/UFW)
                // can silently eat DNAT forwarded traffic. That must ride
                // the sync warning surface (collect error / panel
                // nft_error), not just the agent log.
                if let Ok(chains) = self.executor.run(None, &["list", "chains"]).await {
                    let warning = forward_drop_warning(&chains);
                    if let Some(w) = &warning {
                        warn!("{w}");
                    }
                    // Only the dedicated field updates here; clearing
                    // last_error on a clean probe would erase an
                    // unrelated apply/DNS/ip_forward warning that is
                    // still true. Collect merges the fields.
                    self.mu.lock().await.forward_drop_warning =
                        warning.unwrap_or_default();
                }
                Ok(())
            }
            Err(err) => {
                let msg = friendly_nft_error(&err.to_string());
                guard.nft_checked = true;
                guard.nft_available = false;
                guard.last_error = msg.clone();
                bail!("{msg}");
            }
        }
    }

    pub async fn apply_plan(&self, plan: NftForwardPlan) -> Result<()> {
        self.apply_plan_inner(plan, true).await
    }

    async fn apply_plan_inner(&self, plan: NftForwardPlan, prune_quota: bool) -> Result<()> {
        self.apply_plan_inner_versioned(plan, prune_quota, None).await
    }

    async fn apply_plan_inner_versioned(
        &self,
        plan: NftForwardPlan,
        prune_quota: bool,
        expected_version: Option<u64>,
    ) -> Result<()> {
        // Semantic validation + rule cap before any work (M14/M18).
        validate_forward_plan(&plan)?;
        self.probe().await?;

        // DNS resolution runs without the apply lock, with bounded
        // concurrency and a total deadline, so set_blocked/clear are
        // never stuck behind a slow plan (M18).
        let prev_targets = self.mu.lock().await.last_applied_targets.clone();
        let (resolved, mut warnings, new_prev) =
            resolve_plan_hosts(&plan, &prev_targets, self.allow_private_targets_enabled()).await?;
        for w in &warnings {
            warn!("{w}");
        }
        if !resolved.rules.is_empty() {
            let has_ipv6 = resolved.rules.iter().any(|r| {
                r.effective_targets().iter().any(|t| {
                    t.host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<IpAddr>()
                        .map(|ip| ip.is_ipv6())
                        .unwrap_or(false)
                })
            });
            warnings.extend(ensure_ip_forwarding(has_ipv6));
        }
        {
            let guard = self.mu.lock().await;
            if !guard.forward_drop_warning.is_empty()
                && !warnings.contains(&guard.forward_drop_warning)
            {
                warnings.push(guard.forward_drop_warning.clone());
            }
        }

        let _apply_guard = self.apply_mu.lock().await;
        if let Some(expected) = expected_version {
            // Self-heal must not resurrect a plan that was cleared or
            // replaced while DNS resolution was in flight.
            let guard = self.mu.lock().await;
            if guard.plan_version != expected {
                return Ok(());
            }
        }
        self.apply_resolved(plan, resolved, prune_quota, warnings, new_prev)
            .await
    }

    /// Caller must hold apply_mu. Lock order: apply -> quota -> counter -> mu.
    async fn apply_resolved(
        &self,
        plan: NftForwardPlan,
        resolved: NftForwardPlan,
        prune_quota: bool,
        mut warnings: Vec<String>,
        new_prev: HashMap<i64, Vec<PrevTarget>>,
    ) -> Result<()> {
        let _quota_guard = self.quota_mu.lock().await;
        let _counter_guard = self.counter_mu.lock().await;

        let (quota_snapshot, old_rules) = {
            let guard = self.mu.lock().await;
            // Quota blocks for forwards no longer in the plan are stale
            // (deleted forward / reused port) and are pruned on commit.
            let plan_ports: HashSet<u16> = plan.rules.iter().map(|r| r.in_port).collect();
            let quota: BTreeSet<u16> = guard
                .quota_blocked_ports
                .iter()
                .copied()
                .filter(|port| !prune_quota || plan_ports.contains(port))
                .collect();
            (quota, guard.last_applied_rules.clone())
        };

        // Capture counters before the flush destroys them; the captured
        // values are settled into offsets only after a successful apply.
        let captured = self.raw_counter_samples().await.unwrap_or_else(|err| {
            warn!(%err, "failed to capture nft counters before apply; unreported tail may be lost");
            warnings.push(format!(
                "apply 前抓取 nft 计数失败，自上次上报以来的尾部流量可能少计: {err}"
            ));
            Vec::new()
        });

        let script = render_atomic_apply_with_blocked_script(&resolved, &quota_snapshot);
        if let Err(err) = self.executor.run(Some(&script), &["-f", "-"]).await {
            self.mu.lock().await.last_error = err.to_string();
            return Err(err);
        }

        let persist_result = {
            let mut guard = self.mu.lock().await;
            settle_counters(&mut guard.counters, &captured);
            // Samples carry the latest applied plan generation so the
            // panel can bind them to its last dispatch; the settled
            // offsets keep byte totals monotonic across generations.
            // An empty generation (startup reconcile of a cleared
            // state) must not wipe the settled counters' generation.
            if !plan.generation.is_empty() {
                guard.counter_generation = plan.generation.clone();
            }
            guard.quota_blocked_ports = quota_snapshot;
            guard.last_applied_targets = new_prev;
            guard.last_applied_rules = resolved.rules.clone();
            guard.desired_plan = Some(plan);
            guard.plan_version = guard.plan_version.saturating_add(1);
            // Partial failures (a rule dropped on DNS/bind errors, a
            // prev-IP fallback, a non-local bind/egress) are explicit:
            // they ride collect_counters' error field to the panel's
            // nft_error instead of vanishing into the agent log while
            // the apply reports plain success.
            guard.last_error = join_warnings(&warnings);
            guard.ip_forward_warning = join_warnings(
                &warnings
                    .iter()
                    .filter(|w| {
                        w.contains("ip_forward")
                            || w.contains("IPv6 forwarding")
                            || w.contains("accept_ra")
                    })
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            // Persistence failure is surfaced, not swallowed (M4). The
            // nft state is already live; the panel retrying the sync (or
            // the next apply) re-persists.
            self.persist_locked(&mut guard)
        };
        drop(_counter_guard);
        drop(_quota_guard);

        cleanup_conntrack(&old_rules, &resolved.rules).await;
        persist_result
    }

    async fn raw_counter_samples(&self) -> Result<Vec<NftCounterSample>> {
        match self
            .executor
            .run(None, &["-j", "list", "table", "inet", "flyx"])
            .await
        {
            Ok(raw) => parse_nft_json_counters(&raw),
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("No such file or directory") || msg.contains("does not exist") {
                    Ok(Vec::new())
                } else {
                    Err(err)
                }
            }
        }
    }

    /// Quota block/unblock. Independent of plan `paused` flags and of the
    /// apply lock: a plan apply with paused=false cannot lift this, and
    /// DNS-slow applies cannot delay it (M4/M18).
    pub async fn set_blocked(&self, port: u16, blocked: bool) -> Result<()> {
        if port == 0 {
            bail!("invalid port");
        }
        let _quota_guard = self.quota_mu.lock().await;
        if blocked {
            // Check membership AFTER taking quota_mu: apply_resolved
            // holds apply -> quota and replaces desired_plan while
            // holding it, so a concurrent plan apply can no longer
            // remove the port between this check and the quota write.
            // The quota table drops by port number alone (tcp+udp,
            // any local destination), so blocking a port that is not
            // a forward in_port would also kill whatever else listens
            // there (kernel inbound, panel, SSH) on a panel bug or
            // compromise. Only forward ports may be blocked; unblock
            // is always allowed so stale entries can be cleaned up.
            let guard = self.mu.lock().await;
            let in_plan = guard
                .desired_plan
                .as_ref()
                .is_some_and(|plan| plan.rules.iter().any(|r| r.in_port == port))
                || guard.last_applied_rules.iter().any(|r| r.in_port == port);
            if !in_plan {
                bail!(
                    "拒绝封锁端口 {port}：它不在当前转发计划中（配额封锁按端口号生效，封锁非转发端口会误伤同端口其他服务）"
                );
            }
        }
        if blocked {
            self.ensure_quota_table_locked().await?;
            self.set_blocked_locked(port, true).await?;
        } else {
            // Unblock: only a genuinely absent quota table is a
            // no-op. A permission failure must surface BEFORE the
            // persisted blocked set is cleared, or the panel would
            // believe the port is unblocked while the live quota
            // table may still be dropping it.
            match self
                .executor
                .run(None, &["list", "table", "inet", "flyx_quota"])
                .await
            {
                Ok(_) => self.set_blocked_locked(port, false).await?,
                Err(e) if nft_table_absent(&e.to_string()) => {}
                Err(e) => {
                    bail!("无法确认配额表 inet flyx_quota 是否存在（非表不存在错误），未解除端口 {port} 的封锁状态: {e}");
                }
            }
        }
        let mut guard = self.mu.lock().await;
        if blocked {
            guard.quota_blocked_ports.insert(port);
        } else {
            guard.quota_blocked_ports.remove(&port);
        }
        guard.plan_version = guard.plan_version.saturating_add(1);
        self.persist_locked(&mut guard)
    }

    pub async fn clear(&self) -> Result<()> {
        let _apply_guard = self.apply_mu.lock().await;
        let _quota_guard = self.quota_mu.lock().await;
        let _counter_guard = self.counter_mu.lock().await;
        let old_rules = self.mu.lock().await.last_applied_rules.clone();
        // Capture + settle the counter tail before the tables go away,
        // and keep the settled offsets/generation: the next collect
        // reports the final totals (delta vs the panel baseline bills
        // the tail) instead of the clear silently discarding them.
        let mut clear_warnings = Vec::new();
        let captured = self.raw_counter_samples().await.unwrap_or_else(|err| {
            warn!(%err, "failed to capture nft counters before clear; unreported tail may be lost");
            clear_warnings.push(format!(
                "clear 前抓取 nft 计数失败，自上次上报以来的尾部流量可能少计: {err}"
            ));
            Vec::new()
        });
        self.delete_tables_locked().await?;
        let persist_result = {
            let mut guard = self.mu.lock().await;
            settle_counters(&mut guard.counters, &captured);
            guard.desired_plan = None;
            guard.quota_blocked_ports.clear();
            guard.last_applied_targets.clear();
            guard.last_applied_rules.clear();
            guard.plan_version = guard.plan_version.saturating_add(1);
            guard.last_error = join_warnings(&clear_warnings);
            guard.ip_forward_warning.clear();
            self.persist_locked(&mut guard)
        };
        drop(_counter_guard);
        drop(_quota_guard);
        cleanup_conntrack(&old_rules, &[]).await;
        persist_result
    }

    async fn heal_external_flush_if_needed(&self) {
        let (plan, quota_ports, last_applied, plan_version) = {
            let guard = self.mu.lock().await;
            if guard
                .last_heal_attempt
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(30))
            {
                return;
            }
            (
                guard.desired_plan.clone(),
                guard.quota_blocked_ports.clone(),
                guard.last_applied_rules.clone(),
                guard.plan_version,
            )
        };
        let has_active = plan
            .as_ref()
            .is_some_and(|p| p.rules.iter().any(|r| !r.paused));
        // Effective blocked set = paused-plan ports ∪ quota ports.
        let mut blocked_ports: BTreeSet<u16> = quota_ports;
        if let Some(p) = &plan {
            blocked_ports.extend(
                p.rules
                    .iter()
                    .filter(|r| r.paused && r.in_port > 0)
                    .map(|r| r.in_port),
            );
        }
        let mut needs_heal = false;
        // flyx table: expected exactly when active rules exist, and
        // then every rendered chain (prerouting/postrouting/
        // forward/input/output) must still carry its rules — a
        // surviving prerouting chain beside flushed counter/forward
        // chains is not healthy.
        match self.executor.run(None, &["list", "table", "inet", "flyx"]).await {
            Ok(out) => {
                if !has_active {
                    // Residual DNAT table with no desired active
                    // plan (external/manual residue, or a clear that
                    // only partially landed): reconcile-delete it
                    // instead of letting it keep forwarding.
                    needs_heal = true;
                } else {
                    let mut expected_plan = plan.clone().unwrap_or_default();
                    if !last_applied.is_empty() {
                        expected_plan.rules = last_applied.clone();
                    }
                    // flyx table only: the quota table is
                    // health-checked separately below, and its
                    // chains must not make this listing look
                    // incomplete (that would heal-reapply on
                    // every collect and double-settle counters).
                    let script = render_atomic_apply_script(&expected_plan);
                    if !listing_matches_expected_script(&out, &script) {
                        needs_heal = true;
                    }
                }
            }
            Err(e) => {
                if has_active || !nft_table_absent(&e.to_string()) {
                    needs_heal = true;
                }
            }
        }
        match self
            .executor
            .run(None, &["list", "table", "inet", "flyx_quota"])
            .await
        {
            Ok(out) => {
                if blocked_ports.is_empty() {
                    needs_heal = true;
                } else {
                    let counts = chain_rule_counts(&out);
                    let chains_ok = ["incoming", "transit", "outgoing"]
                        .iter()
                        .all(|c| counts.get(*c).is_some_and(|n| *n >= 1));
                    let elements_ok = parse_quota_blocked_ports(&out)
                        .is_some_and(|actual| actual == blocked_ports);
                    if !out.contains("blocked_ports") || !chains_ok || !elements_ok {
                        needs_heal = true;
                    }
                }
            }
            Err(e) => {
                if !blocked_ports.is_empty() || !nft_table_absent(&e.to_string()) {
                    needs_heal = true;
                }
            }
        }
        if !needs_heal {
            return;
        }
        {
            let mut guard = self.mu.lock().await;
            // Re-check throttle under lock so concurrent collects heal once.
            if guard
                .last_heal_attempt
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(30))
            {
                return;
            }
            guard.last_heal_attempt = Some(std::time::Instant::now());
        }
        warn!("flyx nft table missing/empty/residual vs desired plan; reconciling (external flush self-heal)");
        let result = match plan {
            Some(plan) => {
                self.apply_plan_inner_versioned(plan, true, Some(plan_version))
                    .await
            }
            None => {
                // No desired plan at all: delete residual tables
                // directly instead of inventing an empty desired
                // plan (which would change persisted state).
                let _apply_guard = self.apply_mu.lock().await;
                let _quota_guard = self.quota_mu.lock().await;
                if self.mu.lock().await.plan_version != plan_version {
                    return;
                }
                self.delete_tables_locked().await
            }
        };
        if let Err(err) = result {
            warn!(%err, "failed to self-heal nft forward table after external flush");
            self.mu.lock().await.last_error =
                format!("检测到转发 nft 表缺失/为空/残留且自动恢复失败: {err}");
        }
    }

    /// Periodic warning recheck on the collect cadence (throttled):
    /// a Docker/UFW forward-drop chain or an ip_forward=0 that
    /// appeared (or disappeared) after the last apply must not leave
    /// a stale warning — or a missing one — on the panel surface.
    async fn recheck_warnings_if_due(&self) {
        {
            let mut guard = self.mu.lock().await;
            if guard
                .last_warning_recheck
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(30))
            {
                return;
            }
            guard.last_warning_recheck = Some(std::time::Instant::now());
        }
        if let Ok(chains) = self.executor.run(None, &["list", "chains"]).await {
            let warning = forward_drop_warning(&chains).unwrap_or_default();
            self.mu.lock().await.forward_drop_warning = warning;
        }
        let (active, has_ipv6) = {
            let guard = self.mu.lock().await;
            let active: Vec<&NftForwardRule> = guard
                .last_applied_rules
                .iter()
                .filter(|r| !r.paused)
                .collect();
            let has_ipv6 = active.iter().any(|r| {
                r.effective_targets().iter().any(|t| {
                    t.host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<IpAddr>()
                        .map(|ip| ip.is_ipv6())
                        .unwrap_or(false)
                })
            });
            (!active.is_empty(), has_ipv6)
        };
        let mut warnings = Vec::new();
        if active {
            let v4 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
                .map(|v| v.trim().to_string())
                .unwrap_or_default();
            if v4 != "1" {
                warnings.push(format!(
                    "IPv4 ip_forward 当前为 {v4:?}（期望 1），转发可能不通"
                ));
            }
            if has_ipv6 {
                let v6 = std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
                    .map(|v| v.trim().to_string())
                    .unwrap_or_default();
                if v6 != "1" {
                    warnings.push(format!(
                        "IPv6 forwarding 当前为 {v6:?}（期望 1），转发可能不通"
                    ));
                }
            }
        }
        self.mu.lock().await.ip_forward_warning = join_warnings(&warnings);
    }

    /// Periodic reconciliation on the agent's own 60s cadence,
    /// independent of panel connectivity: heal a flushed/residual
    /// forward (`flyx`) or quota (`flyx_quota`) table and recheck
    /// forward-drop / ip_forward warnings. Previously this only
    /// ran on the panel-driven collect cadence, so an external
    /// flush while the panel was disconnected left forwarding /
    /// quota enforcement down (or a residual table enforcing)
    /// until reconnect.
    pub async fn reconcile_periodic(&self) {
        self.heal_external_flush_if_needed().await;
        self.recheck_warnings_if_due().await;
    }

    pub async fn collect_counters(&self) -> NftForwardCollectResponse {
        // External flush self-heal on the telemetry cadence: if the
        // desired plan's table (or the quota table) vanished or was
        // flushed empty, re-apply instead of reporting settled counters
        // while forwarding is silently down.
        self.heal_external_flush_if_needed().await;
        self.recheck_warnings_if_due().await;
        let _counter_guard = self.counter_mu.lock().await;
        {
            let guard = self.mu.lock().await;
            if guard.nft_checked && !guard.nft_available {
                return NftForwardCollectResponse {
                    available: false,
                    error: guard.last_error.clone(),
                    samples: Vec::new(),
                };
            }
        }

        let raw_samples = match self.raw_counter_samples().await {
            Ok(samples) => samples,
            Err(err) => {
                return NftForwardCollectResponse {
                    available: false,
                    error: friendly_nft_error(&err.to_string()),
                    samples: Vec::new(),
                };
            }
        };

        let mut guard = self.mu.lock().await;
        let generation = if guard.counter_generation.is_empty() {
            guard
                .desired_plan
                .as_ref()
                .map(|p| p.generation.clone())
                .unwrap_or_default()
        } else {
            guard.counter_generation.clone()
        };
        let (samples, counters_changed, _must_persist_now) =
            merge_counter_samples(&mut guard.counters, &raw_samples, &generation);
        // Persist last_raw together with the reported samples before the
        // response is sent: after a reboot the table is gone, and a
        // persisted last_raw older than the panel baseline (from an
        // unpersisted intermediate report) would make the panel see a
        // rollback and re-bill the total. Idle nodes have
        // counters_changed=false and write nothing; active nodes incur
        // one small atomic write per 10s telemetry tick.
        let mut error = merge_error(
            &merge_error(&guard.last_error, &guard.forward_drop_warning),
            &guard.ip_forward_warning,
        );
        if counters_changed {
            if let Err(err) = self.persist_locked(&mut guard) {
                warn!(%err, "failed to persist settled nft counter offsets");
                error = err.to_string();
            }
        }
        NftForwardCollectResponse {
            available: true,
            error,
            samples,
        }
    }

    /// Best-effort shutdown capture: persist the current raw counters as
    /// `last_raw` (without waiting for a panel collect) so a clean
    /// machine reboot or service stop does not lose the traffic tail
    /// since the last 10s telemetry tick. On startup the persisted
    /// `last_raw` is folded into settled offsets and reported once the
    /// panel reconnects.
    pub async fn persist_counters_for_shutdown(&self) {
        let raw_samples = match self.raw_counter_samples().await {
            Ok(samples) => samples,
            Err(err) => {
                warn!(%err, "shutdown counter capture failed; unreported tail may be lost");
                return;
            }
        };
        let mut guard = self.mu.lock().await;
        let generation = if guard.counter_generation.is_empty() {
            guard
                .desired_plan
                .as_ref()
                .map(|p| p.generation.clone())
                .unwrap_or_default()
        } else {
            guard.counter_generation.clone()
        };
        let (_samples, counters_changed, _must_persist_now) =
            merge_counter_samples(&mut guard.counters, &raw_samples, &generation);
        if counters_changed {
            if let Err(err) = self.persist_locked(&mut guard) {
                warn!(%err, "failed to persist nft counters on shutdown");
            }
        }
    }

    /// Re-resolves domain targets every 60s and re-applies nftables if an IP changed.
    pub async fn refresh_dns_if_changed(&self) {
        let (plan, version, prev_targets) = {
            let guard = self.mu.lock().await;
            let Some(p) = guard.desired_plan.clone() else {
                return;
            };
            (p, guard.plan_version, guard.last_applied_targets.clone())
        };
        if plan.rules.is_empty() {
            return;
        }
        // Also re-probes 主备 (fifo) multi-target health, so a dead
        // primary fails over (and a recovered primary fails back)
        // within one refresh tick.
        let (resolved, mut warnings, new_prev) =
            match resolve_plan_hosts(&plan, &prev_targets, self.allow_private_targets_enabled()).await {
                Ok(v) => v,
                Err(err) => {
                    warn!(%err, "failed to resolve nft forward plan on refresh");
                    self.mu.lock().await.last_error =
                        format!("转发目标解析刷新失败，保留上一版规则: {err}");
                    return;
                }
            };
        for w in &warnings {
            warn!("{w}");
        }
        // Recheck ip_forward on every refresh tick, changed or not:
        // the no-change path below rewrites last_error from these
        // warnings, and must not clear a still-true forwarding
        // warning just because DNS did not move.
        if resolved.rules.iter().any(|r| !r.paused) {
            let has_ipv6 = resolved.rules.iter().any(|r| {
                r.effective_targets().iter().any(|t| {
                    t.host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<IpAddr>()
                        .map(|ip| ip.is_ipv6())
                        .unwrap_or(false)
                })
            });
            warnings.extend(ensure_ip_forwarding(has_ipv6));
        }

        let _apply_guard = self.apply_mu.lock().await;
        {
            let mut guard = self.mu.lock().await;
            if guard.plan_version != version || guard.desired_plan.is_none() {
                return;
            }
            // A rule that no longer resolves must count as a change:
            // re-applying drops it fail-closed (with the warning
            // surfaced) instead of the stale DNAT living on silently.
            let resolved_ids: HashSet<i64> =
                resolved.rules.iter().map(|r| r.forward_id).collect();
            let dropped = guard
                .last_applied_rules
                .iter()
                .any(|old| !resolved_ids.contains(&old.forward_id));
            let changed = dropped
                || resolved.rules.iter().any(|r| {
                    guard
                        .last_applied_rules
                        .iter()
                        .find(|old| old.forward_id == r.forward_id)
                        .map(|old| old.effective_targets() != r.effective_targets())
                        .unwrap_or(true)
                });
            if !changed {
                // No re-apply, but warnings (prev-IP fallback, non-local
                // bind/egress, ip_forward rechecked above) still
                // surface via collect's error field; a clean refresh
                // clears a stale warning.
                guard.last_error = join_warnings(&warnings);
                guard.ip_forward_warning = join_warnings(
                    &warnings
                        .iter()
                        .filter(|w| {
                            w.contains("ip_forward")
                                || w.contains("IPv6 forwarding")
                                || w.contains("accept_ra")
                        })
                        .cloned()
                        .collect::<Vec<_>>(),
                );
                return;
            }
        }
        // Generation stays stable across DNS refreshes; counter offsets
        // settled in apply_resolved keep samples monotonic, so flipping
        // a target domain's DNS no longer creates a counting loss window.
        info!("target DNS resolved IP changed, re-applying nftables forward rules");
        if let Err(err) = self
            .apply_resolved(plan, resolved, true, warnings, new_prev)
            .await
        {
            warn!(%err, "failed to re-apply nftables rules after DNS change");
        }
    }

    async fn ensure_quota_table_locked(&self) -> Result<()> {
        match self
            .executor
            .run(None, &["list", "table", "inet", "flyx_quota"])
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if nft_table_absent(&e.to_string()) => {
                let script = format!("add table inet flyx_quota\nflush table inet flyx_quota\n{QUOTA_TABLE_SCRIPT}");
                self.executor.run(Some(&script), &["-f", "-"]).await?;
                Ok(())
            }
            Err(e) => {
                bail!("无法确认配额表 inet flyx_quota 是否存在（非表不存在错误）: {e}")
            }
        }
    }

    async fn set_blocked_locked(&self, port: u16, blocked: bool) -> Result<()> {
        let elem = format!("{{ {port} }}");
        if blocked {
            self.executor
                .run(
                    None,
                    &["add", "element", "inet", "flyx_quota", "blocked_ports", &elem],
                )
                .await?;
        } else {
            match self
                .executor
                .run(
                    None,
                    &["get", "element", "inet", "flyx_quota", "blocked_ports", &elem],
                )
                .await
            {
                Ok(_) => {
                    self.executor
                        .run(
                            None,
                            &[
                                "delete",
                                "element",
                                "inet",
                                "flyx_quota",
                                "blocked_ports",
                                &elem,
                            ],
                        )
                        .await?;
                }
                Err(e) if nft_table_absent(&e.to_string()) => {}
                Err(e) => {
                    bail!("无法确认端口 {port} 的配额封锁元素是否存在（非不存在错误），未解除封锁: {e}");
                }
            }
        }
        Ok(())
    }
}

/// Whether an nft error means the table/element simply does not
/// exist, as opposed to a permission or other failure that leaves
/// the live state unknown. Only the former may be treated as a
/// successful no-op delete/unblock.
pub(crate) fn nft_table_absent(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("no such file or directory")
        || low.contains("does not exist")
        || low.contains("no such file")
}

/// Rule-line count per chain in an nft script or `nft list table`
/// output. Chain headers and the `type ... policy ...;` line are
/// not rules; set/limit/counter objects outside chains are ignored.
/// Live listings print one rule per line, matching the rendered
/// scripts, so counts are comparable across the two.
// Remove double-quoted strings from one listing line so
// braces inside a rule comment (`comment "flyx_fw: a{b"`)
// cannot corrupt chain brace-depth accounting — an
// unbalanced `{` in a name used to keep the parser inside
// the chain forever (self-heal loop / blinded tamper
// checks), an unbalanced `}` closed it early. Backslash
// escapes inside quotes are honored.
fn strip_quoted_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    let mut in_quote = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quote => {
                let _ = chars.next();
            }
            '"' => in_quote = !in_quote,
            _ if !in_quote => out.push(c),
            _ => {}
        }
    }
    out
}

pub(crate) fn chain_rule_counts(text: &str) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut depth: i32 = 0;
    for raw in text.lines() {
        let stripped = strip_quoted_strings(raw);
        let line = stripped.trim();
        if current.is_none() {
            if let Some(rest) = line.strip_prefix("chain ") {
                let name = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('{')
                    .to_string();
                if !name.is_empty() && line.contains('{') {
                    counts.entry(name.clone()).or_insert(0);
                    current = Some(name);
                    depth = line.matches('{').count() as i32
                        - line.matches('}').count() as i32;
                    if depth <= 0 {
                        current = None;
                    }
                }
            }
            continue;
        }
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
        if depth <= 0 {
            current = None;
            continue;
        }
        if line.is_empty()
            || line.starts_with("type ")
            || line == "}"
            || line.starts_with('#')
        {
            continue;
        }
        if let Some(name) = &current {
            *counts.entry(name.clone()).or_insert(0) += 1;
        }
    }
    counts
}

/// Whether a live table listing still carries every chain (with at
/// least the expected rule count) of the script that applied it.
/// A chain that merely exists but was flushed of its rules — or a
/// missing forward/input chain beside a surviving prerouting —
/// enforces nothing and must trigger self-heal, not read healthy.
pub(crate) fn listing_matches_expected_script(listing: &str, script: &str) -> bool {
    let expected = chain_rule_counts(script);
    if expected.is_empty() {
        return false;
    }
    let live = chain_rule_counts(listing);
    expected
        .iter()
        .all(|(chain, count)| live.get(chain).is_some_and(|live_count| live_count >= count))
}

/// Exact variant for tables that are exclusively rendered by one
/// script (host firewall `flyx_fw`): an extra live rule — an
/// expired temporary opening, an externally added accept — is
/// just as much a divergence as a missing one, and the `>=`
/// check above would call it healthy. Chain sets must match
/// exactly too (a surviving extra chain enforces rules nobody
/// confirmed).
pub(crate) fn listing_matches_expected_script_exact(listing: &str, script: &str) -> bool {
    let expected = chain_rule_counts(script);
    if expected.is_empty() {
        return false;
    }
    chain_rule_counts(listing) == expected
}

/// Warning for non-FLYX forward-hook chains with policy drop, parsed
/// from `nft list chains` output. `None` when no such chain exists.
fn forward_drop_warning(chains_output: &str) -> Option<String> {
    let mut in_flyx_table = false;
    let mut drop_chains: Vec<String> = Vec::new();
    for line in chains_output.lines() {
        let t = line.trim();
        if t.starts_with("table ") {
            in_flyx_table = t.contains(" flyx");
        } else if !in_flyx_table && t.contains("hook forward") && t.contains("policy drop") {
            drop_chains.push(t.chars().take(120).collect());
        }
    }
    if drop_chains.is_empty() {
        None
    } else {
        Some(format!(
            "检测到非 FLYX nftables forward 链 policy drop（{}），Docker/UFW 等外部防火墙可能丢弃转发流量，请放行或由 FLYX 接管",
            drop_chains.join("; ")
        ))
    }
}

fn merge_error(base: &str, extra: &str) -> String {
    if base.is_empty() {
        extra.to_string()
    } else if extra.is_empty() || base.contains(extra) {
        base.to_string()
    } else {
        format!("{base}; {extra}")
    }
}

/// Join partial-failure warnings for the collect error field (the
/// panel caps what lands in nft_error; cap here too so a plan with
/// thousands of bad rules cannot produce an unbounded string).
fn join_warnings(warnings: &[String]) -> String {
    warnings.join("; ").chars().take(1024).collect()
}

/// Fold captured pre-flush counters into persistent offsets. Counters
/// missing from the capture (table already flushed externally, capture
/// failed, reboot) settle their last reported raw value instead, so
/// totals stay monotonic and only the tail since the last collect is
/// lost — never the whole already-reported history.
fn settle_counters(
    counters: &mut BTreeMap<String, CounterState>,
    captured: &[NftCounterSample],
) {
    let mut captured_keys: HashSet<String> = HashSet::new();
    for sample in captured {
        let key = counter_key(sample.forward_id, &sample.direction, &sample.protocol);
        captured_keys.insert(key.clone());
        let entry = counters.entry(key).or_default();
        entry.offset_bytes = entry.offset_bytes.saturating_add(sample.bytes);
        entry.offset_packets = entry.offset_packets.saturating_add(sample.packets);
        entry.last_raw_bytes = 0;
        entry.last_raw_packets = 0;
    }
    for (key, entry) in counters.iter_mut() {
        if !captured_keys.contains(key)
            && (entry.last_raw_bytes > 0 || entry.last_raw_packets > 0)
        {
            entry.offset_bytes = entry.offset_bytes.saturating_add(entry.last_raw_bytes);
            entry.offset_packets =
                entry.offset_packets.saturating_add(entry.last_raw_packets);
            entry.last_raw_bytes = 0;
            entry.last_raw_packets = 0;
        }
    }
}

/// Merge raw table counters with settled offsets into monotonic samples.
/// Also emits settled-only samples for rules whose counters no longer
/// exist in the table (removed/paused/cleared), so their final tail is
/// reported. Returns (samples, whether counter state changed and
/// should be persisted — including last_raw, for reboot monotonicity).
fn merge_counter_samples(
    counters: &mut BTreeMap<String, CounterState>,
    raw_samples: &[NftCounterSample],
    generation: &str,
) -> (Vec<NftCounterSample>, bool, bool) {
    let mut counters_changed = false;
    let mut must_persist_now = false;
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for raw in raw_samples {
        let key = counter_key(raw.forward_id, &raw.direction, &raw.protocol);
        seen.insert(key.clone());
        let entry = counters.entry(key).or_default();
        if raw.bytes < entry.last_raw_bytes || raw.packets < entry.last_raw_packets {
            // Counter reset outside our apply path (external flush,
            // reboot): settle the last seen raw value so reported
            // samples never go backwards.
            entry.offset_bytes = entry.offset_bytes.saturating_add(entry.last_raw_bytes);
            entry.offset_packets = entry.offset_packets.saturating_add(entry.last_raw_packets);
            counters_changed = true;
            must_persist_now = true;
        }
        if entry.last_raw_bytes != raw.bytes
            || entry.last_raw_packets != raw.packets
            || entry.absent_polls != 0
        {
            counters_changed = true;
        }
        entry.last_raw_bytes = raw.bytes;
        entry.last_raw_packets = raw.packets;
        entry.absent_polls = 0;
        out.push(NftCounterSample {
            generation: generation.to_string(),
            forward_id: raw.forward_id,
            direction: raw.direction.clone(),
            protocol: raw.protocol.clone(),
            bytes: entry.offset_bytes.saturating_add(raw.bytes),
            packets: entry.offset_packets.saturating_add(raw.packets),
        });
    }
    let mut to_prune: Vec<String> = Vec::new();
    for (key, entry) in counters.iter_mut() {
        if seen.contains(key) {
            continue;
        }
        entry.absent_polls = entry.absent_polls.saturating_add(1);
        counters_changed = true;
        // Settled total includes last_raw when the counter vanished
        // without an apply-time settle (external flush): that total
        // was already reported, so emitting it bills delta 0 and
        // keeps the panel baseline anchored instead of dropping it.
        let total_bytes = entry.offset_bytes.saturating_add(entry.last_raw_bytes);
        let total_packets = entry
            .offset_packets
            .saturating_add(entry.last_raw_packets);
        if (total_bytes == 0 && total_packets == 0)
            || entry.absent_polls > SETTLED_ABSENT_GRACE_POLLS
        {
            to_prune.push(key.clone());
            continue;
        }
        let mut parts = key.split('|');
        let (Some(fid), Some(direction), Some(protocol)) =
            (parts.next(), parts.next(), parts.next())
        else {
            to_prune.push(key.clone());
            continue;
        };
        let Ok(forward_id) = fid.parse::<i64>() else {
            to_prune.push(key.clone());
            continue;
        };
        out.push(NftCounterSample {
            generation: generation.to_string(),
            forward_id,
            direction: direction.to_string(),
            protocol: protocol.to_string(),
            bytes: total_bytes,
            packets: total_packets,
        });
    }
    if !to_prune.is_empty() {
        must_persist_now = true;
    }
    for key in to_prune {
        counters.remove(&key);
    }
    (out, counters_changed, must_persist_now)
}

/// Delete conntrack entries for rules that were removed, paused, or had
/// their target/bind/port/protocol changed, so established flows cannot
/// keep using the old NAT translation (uncounted) after an apply.
/// Best-effort: without the `conntrack` tool this logs and continues.
async fn cleanup_conntrack(old_rules: &[NftForwardRule], new_rules: &[NftForwardRule]) {
    let new_by_id: HashMap<i64, &NftForwardRule> =
        new_rules.iter().map(|r| (r.forward_id, r)).collect();
    let mut targets: BTreeSet<(String, u16)> = BTreeSet::new();
    for old in old_rules {
        if old.paused {
            continue;
        }
        let changed = match new_by_id.get(&old.forward_id) {
            None => true,
            Some(new) => {
                new.paused
                    || new.in_port != old.in_port
                    || new.bind_ip != old.bind_ip
                    || new.target_host != old.target_host
                    || new.target_port != old.target_port
                    || new.effective_targets() != old.effective_targets()
                    || normalized_strategy(&new.strategy) != normalized_strategy(&old.strategy)
                    || normalized_protocols(&new.protocols)
                        != normalized_protocols(&old.protocols)
            }
        };
        if changed {
            for proto in normalized_protocols(&old.protocols) {
                targets.insert((proto, old.in_port));
            }
        }
    }
    for (proto, port) in targets {
        let port_s = port.to_string();
        for family in ["ipv4", "ipv6"] {
            let args: Vec<String> = vec![
                "-D".into(),
                "-f".into(),
                family.into(),
                "-p".into(),
                proto.clone(),
                "-m".into(),
                flyx_common::nft::FLYX_DNAT_MARK.into(),
                "--orig-port-dst".into(),
                port_s.clone(),
            ];
            if !crate::root_daemon::has_local_net_cap(crate::privs::MASK_NET_ADMIN) {
                if !crate::root_daemon::socket_available() {
                    warn!("root daemon unavailable and agent has no CAP_NET_ADMIN; established flows for removed/changed forwards may persist until timeout");
                    return;
                }
                match crate::root_daemon::conntrack_via_daemon(args, 5000).await {
                    Ok(out) if out.success() => {}
                    Ok(out) => {
                        let stderr = out.stderr.trim();
                        if !stderr.contains("0 flow entries") {
                            warn!(family, proto, port, %stderr, "conntrack cleanup failed");
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("conntrack 未在可信目录") || msg.contains("系统工具 conntrack") {
                            warn!("conntrack tool not found in trusted dirs; established flows for removed/changed forwards may persist until timeout");
                            return;
                        }
                        if msg.contains("超时") {
                            warn!(family, proto, port, "conntrack cleanup timed out");
                        } else {
                            warn!(family, proto, port, %msg, "conntrack cleanup failed");
                        }
                    }
                }
                continue;
            }
            let mut conntrack_cmd =
                match crate::privs::helper_tokio("conntrack", crate::privs::MASK_NET_ADMIN) {
                    Ok(c) => c,
                    Err(_) => {
                        warn!("conntrack tool not found in trusted dirs; established flows for removed/changed forwards may persist until timeout");
                        return;
                    }
                };
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                conntrack_cmd
                    .args(&args)
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .output(),
            )
            .await;
            match result {
                Ok(Ok(output)) if output.status.success() => {}
                Ok(Ok(output)) => {
                    // conntrack exits non-zero when nothing matched; only
                    // surface unexpected failures.
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if !stderr.contains("0 flow entries") {
                        warn!(family, proto, port, %stderr, "conntrack cleanup failed");
                    }
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    warn!("conntrack tool not found; established flows for removed/changed forwards may persist until timeout");
                    return;
                }
                Ok(Err(e)) => warn!(family, proto, port, %e, "conntrack cleanup failed"),
                Err(_) => warn!(family, proto, port, "conntrack cleanup timed out"),
            }
        }
    }
}

/// Resolve every rule's target host(s) to IPs and the plan egress
/// selector to a concrete SNAT address. 主备 (fifo) multi-target rules
/// are health-probed here and collapsed to the first healthy target;
/// 轮询/随机 keep the full list for kernel numgen selection.
///
/// Returns (resolved plan, warnings, new prev-target map). A rule that
/// cannot resolve is dropped from the plan (fail-closed for that rule
/// only) and always produces a warning the caller surfaces to the
/// panel — never a silent drop of a rule or the whole batch.
fn resolve_plan_hosts<'a>(
    plan: &'a NftForwardPlan,
    prev_targets: &'a HashMap<i64, Vec<PrevTarget>>,
    local_policy: bool,
) -> std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<(
                    NftForwardPlan,
                    Vec<String>,
                    HashMap<i64, Vec<PrevTarget>>,
                )>,
            > + Send
            + 'a,
    >,
> {
    Box::pin(resolve_plan_hosts_inner(plan, prev_targets, local_policy))
}

async fn resolve_plan_hosts_inner(
    plan: &NftForwardPlan,
    prev_targets: &HashMap<i64, Vec<PrevTarget>>,
    local_policy: bool,
) -> Result<(
    NftForwardPlan,
    Vec<String>,
    HashMap<i64, Vec<PrevTarget>>,
)> {
    // Bounded concurrency + total deadline (M18): a plan full of
    // unresolvable domains finishes in ~DNS_TOTAL_TIMEOUT, not
    // rules * per-host timeout.
    let deadline = tokio::time::Instant::now() + DNS_TOTAL_TIMEOUT;
    let futs: Vec<_> = plan
        .rules
        .iter()
        .cloned()
        .map(|rule| {
            let prev = prev_targets
                .get(&rule.forward_id)
                .cloned()
                .unwrap_or_default();
            async move { resolve_rule_targets(rule, prev, deadline, local_policy).await }
        })
        .collect();
    let results: Vec<(
        Option<NftForwardRule>,
        Vec<String>,
        Vec<PrevTarget>,
    )> = stream::iter(futs)
        .buffer_unordered(DNS_CONCURRENCY)
        .collect()
        .await;
    let mut out = NftForwardPlan {
        generation: plan.generation.clone(),
        node_id: plan.node_id,
        rules: Vec::with_capacity(plan.rules.len()),
        egress: plan.egress.clone(),
        tcp_listen_addr: plan.tcp_listen_addr.clone(),
        udp_listen_addr: plan.udp_listen_addr.clone(),
    };
    let mut warnings = Vec::new();
    let mut new_prev: HashMap<i64, Vec<PrevTarget>> = HashMap::new();
    for (rule, mut w, prev) in results {
        warnings.append(&mut w);
        if let Some(r) = rule {
            if !prev.is_empty() {
                new_prev.insert(r.forward_id, prev);
            }
            out.rules.push(r);
        }
    }
    // buffer_unordered completion order varies; keep rendering deterministic.
    out.rules.sort_by_key(|r| r.forward_id);

    // Bind/listen/egress locality. Hard-reject addresses that can
    // never be a local bind/SNAT source (multicast, broadcast,
    // reserved, metadata/link-local/loopback SNAT). A specific unicast
    // address that is not on any local interface is only warned
    // about, not rejected: 1:1-NAT cloud public IPs and floating IPs
    // legitimately live off-interface, and killing those forwards
    // would be worse than the misconfiguration it might indicate.
    // When local addresses cannot be enumerated at all, locality is
    // reported as unverified rather than assumed.
    let locals = local_addresses().await;
    let mut kept_rules = Vec::with_capacity(out.rules.len());
    for rule in out.rules {
        let bind = rule
            .bind_ip
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if !bind.is_empty() && bind != "0.0.0.0" && bind != "::" {
            if let Ok(ip) = bind.parse::<IpAddr>() {
                if let Err(why) = validate_bind_addr(ip) {
                    warnings.push(format!(
                        "转发 {} bind_ip {ip} 不合法（{why}），已跳过该规则",
                        rule.forward_id
                    ));
                    new_prev.remove(&rule.forward_id);
                    continue;
                }
                if let Some(w) =
                    locality_warning(ip, locals.as_ref(), &format!("转发 {} bind_ip", rule.forward_id))
                {
                    warnings.push(w);
                }
            }
        }
        kept_rules.push(rule);
    }
    out.rules = kept_rules;
    for (what, raw) in [
        ("tcp_listen_addr", out.tcp_listen_addr.clone()),
        ("udp_listen_addr", out.udp_listen_addr.clone()),
    ] {
        let v = raw.trim().trim_start_matches('[').trim_end_matches(']');
        if v.is_empty() || v == "0.0.0.0" || v == "::" {
            continue;
        }
        let ip: IpAddr = v
            .parse()
            .map_err(|_| anyhow!("{what} 不合法: {raw}（应为 IP 或通配）"))?;
        validate_bind_addr(ip).map_err(|why| anyhow!("{what} {ip} 不合法（{why}）"))?;
        if let Some(w) = locality_warning(ip, locals.as_ref(), what) {
            warnings.push(w);
        }
    }

    // Egress: an IP literal is validated as a SNAT source; an
    // interface name resolves to that interface's primary IP. Failure
    // is a hard apply error — silently falling back to masquerade
    // would make the setting a fake promise again.
    let egress = out.egress.trim().to_string();
    if !egress.is_empty() {
        let stripped = egress.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            validate_egress_addr(ip)
                .map_err(|why| anyhow!("出口 SNAT 地址 {ip} 不合法（{why}）"))?;
            if let Some(w) = locality_warning(ip, locals.as_ref(), "出口 SNAT 地址") {
                warnings.push(w);
            }
            out.egress = ip.to_string();
        } else {
            let ip = resolve_interface_ip(egress.clone()).await?;
            out.egress = ip.to_string();
        }
    }
    Ok((out, warnings, new_prev))
}

/// Addresses that can never be a bind/listen destination match:
/// multicast, broadcast, reserved 240/4, 0.0.0.0/8 source-only.
/// Wildcards (0.0.0.0/::) and loopback/private/public unicast pass.
fn validate_bind_addr(ip: IpAddr) -> std::result::Result<(), &'static str> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_multicast() {
                Err("组播地址不能作为监听/绑定地址")
            } else if v4.is_broadcast() {
                Err("广播地址不能作为监听/绑定地址")
            } else if v4.octets()[0] == 0 && !v4.is_unspecified() {
                Err("0.0.0.0/8 不是可绑定的本地地址")
            } else if v4.octets()[0] >= 240 {
                Err("保留地址不能作为监听/绑定地址")
            } else {
                Ok(())
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_multicast() {
                Err("组播地址不能作为监听/绑定地址")
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                validate_bind_addr(IpAddr::V4(v4))
            } else {
                Ok(())
            }
        }
    }
}

/// SNAT source validation: additionally rejects loopback, link-local
/// (incl. the cloud metadata address) and unspecified sources, which
/// would blackhole or spoof forwarded traffic. Private/CGNAT egress
/// stays legal (tunnel/ISP egress).
fn validate_egress_addr(ip: IpAddr) -> std::result::Result<(), &'static str> {
    validate_bind_addr(ip)?;
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                Err("未指定地址不能作为 SNAT 源")
            } else if v4.is_loopback() {
                Err("loopback 不能作为出口 SNAT 源")
            } else if v4.is_link_local() {
                Err("链路本地/元数据地址不能作为出口 SNAT 源")
            } else {
                Ok(())
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                Err("未指定地址不能作为 SNAT 源")
            } else if v6.is_loopback() {
                Err("loopback 不能作为出口 SNAT 源")
            } else if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                Err("链路本地地址不能作为出口 SNAT 源")
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                validate_egress_addr(IpAddr::V4(v4))
            } else {
                Ok(())
            }
        }
    }
}

/// Explicit warning when a specific address is not on a local
/// interface (or locality cannot be verified). Never rejects: see
/// the 1:1-NAT / floating-IP rationale at the call site.
fn locality_warning(
    ip: IpAddr,
    locals: Option<&HashSet<IpAddr>>,
    what: &str,
) -> Option<String> {
    match locals {
        Some(set) if set.contains(&ip) || ip.is_loopback() => None,
        Some(_) => Some(format!(
            "{what} {ip} 不在本机网卡地址中（如为 1:1 NAT 公网 IP 或浮动 IP 可忽略，否则该地址不会命中流量）"
        )),
        None => Some(format!(
            "{what} {ip} 的本地性无法核实（ip 命令不可用），已按配置应用"
        )),
    }
}

/// All local interface addresses via `ip -j addr`, or None when they
/// cannot be enumerated (no iproute2, restricted container).
async fn local_addresses() -> Option<HashSet<IpAddr>> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        crate::privs::helper_tokio("ip", crate::privs::MASK_NONE)
            .ok()?
            .args(["-j", "addr", "show"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_local_addrs_json(&String::from_utf8_lossy(&output.stdout))
}

fn parse_local_addrs_json(raw: &str) -> Option<HashSet<IpAddr>> {
    let doc: serde_json::Value = serde_json::from_str(raw).ok()?;
    let mut out = HashSet::new();
    for iface in doc.as_array()? {
        let Some(addrs) = iface.get("addr_info").and_then(|v| v.as_array()) else {
            continue;
        };
        for addr in addrs {
            if let Some(ip) = addr
                .get("local")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<IpAddr>().ok())
            {
                out.insert(ip);
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Primary IP of a local interface via `ip -j addr`. IPv4 preferred;
/// link-local IPv6 is skipped (not a usable SNAT source).
async fn resolve_interface_ip(name: String) -> Result<IpAddr> {
    let name = name.as_str();
    if !Path::new(&format!("/sys/class/net/{name}")).exists() {
        bail!("出口网卡 {name} 不存在，请检查节点出口网卡名/IP 设置");
    }
    for family in ["-4", "-6"] {
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            crate::privs::helper_tokio("ip", crate::privs::MASK_NONE)?
                .args(["-j", family, "addr", "show", "dev", name])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await;
        if let Ok(Ok(output)) = output {
            if output.status.success() {
                if let Some(ip) =
                    parse_ip_addr_json(&String::from_utf8_lossy(&output.stdout))
                {
                    return Ok(ip);
                }
            }
        }
    }
    bail!("出口网卡 {name} 没有可用的 IP 地址（或 ip 命令不可用），无法设置出口 SNAT")
}

/// First usable `local` address from `ip -j addr` JSON output.
fn parse_ip_addr_json(raw: &str) -> Option<IpAddr> {
    let doc: serde_json::Value = serde_json::from_str(raw).ok()?;
    for iface in doc.as_array()? {
        for addr in iface.get("addr_info")?.as_array()? {
            let Some(local) = addr.get("local").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(ip) = local.parse::<IpAddr>() else {
                continue;
            };
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            if let IpAddr::V6(v6) = ip {
                // fe80::/10 link-local cannot be a SNAT source.
                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    continue;
                }
            }
            return Some(ip);
        }
    }
    None
}

const FIFO_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1500);

/// TCP connect probe for 主备 target health. Forwarding is tcp+udp;
/// a target that refuses/times out TCP is treated as down.
async fn tcp_probe(ip: IpAddr, port: u16) -> bool {
    tokio::time::timeout(
        FIFO_PROBE_TIMEOUT,
        tokio::net::TcpStream::connect((ip, port)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false)
}

/// Pick the first healthy target (probed concurrently, order decides).
/// None healthy -> None (caller keeps the first target).
async fn pick_fifo_target(targets: Vec<(IpAddr, u16)>) -> Option<usize> {
    let n = targets.len().max(1);
    let futs: Vec<_> = targets.iter().map(|(ip, port)| tcp_probe(*ip, *port)).collect();
    let probes: Vec<bool> = stream::iter(futs)
        .buffered(n)
        .collect()
        .await;
    probes.iter().position(|ok| *ok)
}

async fn resolve_rule_targets(
    rule: NftForwardRule,
    prev: Vec<PrevTarget>,
    deadline: tokio::time::Instant,
    local_policy: bool,
) -> (Option<NftForwardRule>, Vec<String>, Vec<PrevTarget>) {
    let mut warnings = Vec::new();
    let mut r = rule;
    let bind_trimmed = r
        .bind_ip
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let want_family: Option<bool> = if bind_trimmed.is_empty()
        || bind_trimmed == "0.0.0.0"
        || bind_trimmed == "::"
    {
        None
    } else if let Ok(bip) = bind_trimmed.parse::<IpAddr>() {
        Some(bip.is_ipv6())
    } else {
        warnings.push(format!(
            "转发 {} 非法 bind_ip '{}'，已跳过",
            r.forward_id, r.bind_ip
        ));
        return (None, warnings, Vec::new());
    };

    let declared = r.effective_targets();
    let multi = declared.len() > 1;
    // Resolved (ip, port) per declared target, in declared order,
    // before any fifo collapse — the prev map must remember every
    // target's own IP, not just the fifo winner's.
    let mut resolved: Vec<(IpAddr, u16)> = Vec::new();
    let mut new_prev: Vec<PrevTarget> = Vec::new();
    for target in &declared {
        // Prev-IP fallback is keyed by this target's declared
        // (host, port) identity only: another target's IP (or the
        // same host on a different port) must never stand in for it.
        let declared_host = normalize_declared_host(&target.host);
        let prev_ip = prev
            .iter()
            .find(|p| p.declared_host == declared_host && p.declared_port == target.port)
            .map(|p| p.ip);
        match resolve_target_ip(
            r.forward_id,
            target.host.clone(),
            target.port,
            want_family,
            prev_ip,
            deadline,
            local_policy,
            r.allow_private_target,
        )
        .await
        {
            Ok((ip, mut w)) => {
                warnings.append(&mut w);
                if !new_prev.iter().any(|p: &PrevTarget| {
                    p.declared_host == declared_host && p.declared_port == target.port
                }) {
                    new_prev.push(PrevTarget {
                        declared_host,
                        declared_port: target.port,
                        ip,
                    });
                }
                if !resolved.contains(&(ip, target.port)) {
                    resolved.push((ip, target.port));
                }
            }
            Err(w) => warnings.push(w),
        }
    }
    if resolved.is_empty() {
        // Explicit, and only this rule is dropped; siblings in the
        // same plan still apply.
        if warnings.is_empty() {
            warnings.push(format!(
                "转发 {} 所有目标均解析失败，已跳过该规则",
                r.forward_id
            ));
        }
        return (None, warnings, Vec::new());
    }

    let strategy = normalized_strategy(&r.strategy);
    if multi && strategy == STRATEGY_FIFO && !r.paused {
        match pick_fifo_target(resolved.clone()).await {
            Some(idx) => {
                let chosen = resolved[idx];
                if idx > 0 {
                    warnings.push(format!(
                        "转发 {} 主备切换：目标 {}:{} 不健康，使用 {}:{}",
                        r.forward_id, resolved[0].0, resolved[0].1, chosen.0, chosen.1
                    ));
                }
                resolved = vec![chosen];
            }
            None => {
                warnings.push(format!(
                    "转发 {} 主备全部目标 TCP 探测失败，暂用第一个 {}:{}",
                    r.forward_id, resolved[0].0, resolved[0].1
                ));
                resolved.truncate(1);
            }
        }
    }

    r.target_host = resolved[0].0.to_string();
    r.target_port = resolved[0].1;
    r.targets = if resolved.len() > 1 {
        resolved
            .iter()
            .map(|(ip, port)| NftTarget {
                host: ip.to_string(),
                port: *port,
            })
            .collect()
    } else {
        Vec::new()
    };
    (Some(r), warnings, new_prev)
}

/// Resolve one target host to an allowed IP. `prev_ip` is this exact
/// target's previously applied IP, used as an explicit (warned)
/// fallback on DNS failure. Ok carries (ip, warnings); Err carries
/// the operator-facing warning for dropping this target.
#[allow(clippy::too_many_arguments)]
async fn resolve_target_ip(
    forward_id: i64,
    host: String,
    port: u16,
    want_family: Option<bool>,
    prev_ip: Option<IpAddr>,
    deadline: tokio::time::Instant,
    local_policy: bool,
    allow_private_target: bool,
) -> std::result::Result<(IpAddr, Vec<String>), String> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if !target_ip_allowed(ip, allow_private_target, local_policy) {
            return Err(format!(
                "转发 {forward_id} 目标 IP {ip} 为内网或保留地址，已拒绝（如需私网转发，请在 agent 本地开启 allow_private_targets）"
            ));
        }
        if let Some(want_v6) = want_family {
            if ip.is_ipv6() != want_v6 {
                return Err(format!(
                    "转发 {forward_id} bind_ip 与目标 IP 地址族不匹配，已跳过"
                ));
            }
        }
        return Ok((ip, Vec::new()));
    }

    // The prev IP must still pass today's family/policy checks; a
    // policy tightening invalidates the fallback instead of quietly
    // keeping a now-forbidden target alive.
    let prev_ip = prev_ip
        .filter(|ip| want_family.is_none_or(|v6| ip.is_ipv6() == v6))
        .filter(|ip| target_ip_allowed(*ip, allow_private_target, local_policy));
    let fallback = |reason: String| -> std::result::Result<(IpAddr, Vec<String>), String> {
        match prev_ip {
            Some(ip) => Ok((
                ip,
                vec![format!(
                    "转发 {forward_id} 目标域名 {trimmed} {reason}，暂用上次解析的 {ip}"
                )],
            )),
            None => Err(format!(
                "转发 {forward_id} 解析目标域名 {trimmed} {reason}，已跳过该目标"
            )),
        }
    };

    let lookup_target = format!("{trimmed}:{port}");
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let per_host = DNS_PER_HOST_TIMEOUT.min(remaining);
    let addrs: Vec<_> = match tokio::time::timeout(per_host, tokio::net::lookup_host(&lookup_target))
        .await
    {
        Ok(Ok(it)) => it.collect(),
        Ok(Err(e)) => return fallback(format!("解析失败: {e}")),
        Err(_) => return fallback("解析超时".to_string()),
    };
    let matching_ips: Vec<IpAddr> = addrs
        .into_iter()
        .map(|a| a.ip())
        .filter(|ip| want_family.is_none_or(|v6| ip.is_ipv6() == v6))
        .filter(|ip| target_ip_allowed(*ip, allow_private_target, local_policy))
        .collect();
    // Prefer the previously applied IP when still present (stable
    // target across refreshes), then IPv4, then anything.
    let chosen = prev_ip
        .filter(|p| matching_ips.contains(p))
        .or_else(|| matching_ips.iter().find(|ip| ip.is_ipv4()).copied())
        .or_else(|| matching_ips.first().copied());
    match chosen {
        Some(ip) => Ok((ip, Vec::new())),
        None => fallback("无合法可用解析结果".to_string()),
    }
}

/// Set a sysctl to `want` unless it already holds that value. Returns
/// a warning when the value could not be established (write denied and
/// current value differs) instead of silently leaving forwarding off.
fn ensure_sysctl(path: &Path, want: &str, label: &str) -> Option<String> {
    let current = std::fs::read_to_string(path)
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    if current == want {
        return None;
    }
    match crate::root_daemon::write_proc_sys(path, format!("{want}\n").as_bytes()) {
        Ok(()) => {
            let after = std::fs::read_to_string(path)
                .map(|v| v.trim().to_string())
                .unwrap_or_default();
            if after == want {
                None
            } else {
                Some(format!(
                    "{label} 写入后仍为 {after:?}（期望 {want}），转发可能不通"
                ))
            }
        }
        Err(e) => Some(format!(
            "无法开启 {label}（当前 {current:?}，期望 {want}）: {e}，转发可能不通"
        )),
    }
}

/// Enable kernel IP forwarding for DNAT transit traffic. Failures are
/// returned as warnings for the sync surface: applying nft rules while
/// `ip_forward=0` otherwise reports success for forwards that cannot
/// pass traffic.
fn ensure_ip_forwarding(enable_v6: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(w) = ensure_sysctl(
        Path::new("/proc/sys/net/ipv4/ip_forward"),
        "1",
        "IPv4 ip_forward",
    ) {
        warn!("{w}");
        warnings.push(w);
    }
    if enable_v6 {
        // Preserve SLAAC/RA connectivity when IPv6 forwarding is turned on.
        let mut ra_failures = 0usize;
        if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv6/conf") {
            for entry in entries.flatten() {
                let ra_path = entry.path().join("accept_ra");
                if let Ok(cur) = std::fs::read_to_string(&ra_path) {
                    if cur.trim() == "1"
                        && crate::root_daemon::write_proc_sys(&ra_path, b"2\n").is_err()
                    {
                        ra_failures += 1;
                    }
                }
            }
        }
        if ra_failures > 0 {
            let w = format!(
                "{ra_failures} 个网卡 accept_ra 未能设为 2，开启 IPv6 转发后 SLAAC 默认路由可能丢失"
            );
            warn!("{w}");
            warnings.push(w);
        }
        if let Some(w) = ensure_sysctl(
            Path::new("/proc/sys/net/ipv6/conf/all/forwarding"),
            "1",
            "IPv6 forwarding",
        ) {
            warn!("{w}");
            warnings.push(w);
        }
    }
    warnings
}

fn friendly_nft_error(raw: &str) -> String {
    let low = raw.to_ascii_lowercase();
    if low.contains("operation not permitted")
        || low.contains("permission denied")
        || low.contains("you must be root")
    {
        return "本机没有 nftables 权限（常见于无特权 LXC/OpenVZ 容器），无法使用内核态转发与流量统计"
            .to_string();
    }
    if low.contains("no such file") || low.contains("not found") {
        return "未安装 nftables（请安装 nftables 软件包）".to_string();
    }
    raw.to_string()
}

/// Parse the exact `elements = { ... }` port set inside `set blocked_ports { ... }`
/// from `nft list table inet flyx_quota`. Returns `None` when the set or elements
/// block cannot be parsed cleanly (so callers heal conservatively).
fn parse_quota_blocked_ports(listing: &str) -> Option<BTreeSet<u16>> {
    let mut set_body: Option<&str> = None;
    let mut offset = 0usize;
    for line in listing.split_inclusive('\n') {
        let trimmed_start = line.trim_start();
        if let Some(after_prefix) = trimmed_start.strip_prefix("set blocked_ports") {
            if after_prefix.starts_with('{')
                || after_prefix.starts_with(|c: char| c.is_ascii_whitespace())
            {
                let leading = line.len() - trimmed_start.len();
                let pos = offset + leading + "set blocked_ports".len();
                let after_name = &listing[pos..];
                let open_rel = after_name.find('{')?;
                let body_start = open_rel + 1;
                let bytes = after_name.as_bytes();
                let mut depth = 1usize;
                let mut idx = body_start;
                while idx < bytes.len() && depth > 0 {
                    match bytes[idx] {
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                    idx += 1;
                }
                if depth != 0 {
                    return None;
                }
                set_body = Some(&after_name[body_start..idx - 1]);
                break;
            }
        }
        offset += line.len();
    }
    let set_body = set_body?;
    let elem_kw = find_elements_keyword(set_body);
    let Some(after_elem) = elem_kw else {
        return Some(BTreeSet::new());
    };
    let after_eq = after_elem.trim_start().strip_prefix('=')?;
    let elem_open = after_eq.trim_start().strip_prefix('{')?;
    let elem_close = elem_open.find('}')?;
    let inner = &elem_open[..elem_close];
    let mut ports = BTreeSet::new();
    for tok in inner.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        let port = match tok.parse::<u16>() {
            Ok(p) => p,
            Err(_) => resolve_service_port(tok)?,
        };
        ports.insert(port);
    }
    Some(ports)
}

fn find_elements_keyword(body: &str) -> Option<&str> {
    let bytes = body.as_bytes();
    let kw = b"elements";
    let mut i = 0usize;
    while i + kw.len() <= bytes.len() {
        if &bytes[i..i + kw.len()] == kw {
            let before_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
            let after_idx = i + kw.len();
            let after_ok = after_idx < bytes.len()
                && (bytes[after_idx].is_ascii_whitespace() || bytes[after_idx] == b'=');
            if before_ok && after_ok {
                return Some(&body[after_idx..]);
            }
        }
        i += 1;
    }
    None
}

fn resolve_service_port(name: &str) -> Option<u16> {
    static SERV_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    if name.is_empty()
        || name.len() > 32
        || !name.bytes().any(|b| b.is_ascii_alphabetic())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let cname = std::ffi::CString::new(name).ok()?;
    let _guard = SERV_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut resolved: Option<u16> = None;
    for proto in ["tcp", "udp"] {
        let cproto = std::ffi::CString::new(proto).ok()?;
        let ent = unsafe { libc::getservbyname(cname.as_ptr(), cproto.as_ptr()) };
        if !ent.is_null() {
            let port = u16::from_be(unsafe { (*ent).s_port } as u16);
            match resolved {
                Some(prev) if prev != port => return None,
                None => resolved = Some(port),
                Some(_) => {}
            }
        }
    }
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;
    use flyx_common::protocol::NftForwardRule;
    use std::sync::Mutex as StdMutex;

    struct MockExecutor {
        calls: StdMutex<Vec<(Vec<String>, Option<String>)>>,
        quota_exists: StdMutex<bool>,
        blocked_ports: StdMutex<Vec<u16>>,
        counter_bytes: StdMutex<u64>,
        table_applied: StdMutex<bool>,
        chains_output: StdMutex<String>,
        list_table_error: StdMutex<Option<String>>,
    }

    impl MockExecutor {
        fn new() -> Self {
            Self {
                calls: StdMutex::new(Vec::new()),
                quota_exists: StdMutex::new(false),
                blocked_ports: StdMutex::new(Vec::new()),
                counter_bytes: StdMutex::new(512),
                table_applied: StdMutex::new(false),
                chains_output: StdMutex::new(String::new()),
                list_table_error: StdMutex::new(None),
            }
        }
    }

    impl NftCommandExecutor for MockExecutor {
        fn run<'a>(
            &'a self,
            stdin: Option<&'a str>,
            args: &'a [&'a str],
        ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>> {
            let args_vec: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let stdin_opt = stdin.map(|s| s.to_string());
            Box::pin(async move {
                self.calls
                    .lock()
                    .unwrap()
                    .push((args_vec.clone(), stdin_opt.clone()));
                if args_vec == ["list", "chains"] {
                    return Ok(self.chains_output.lock().unwrap().clone());
                }
                if args_vec.starts_with(&["list".into(), "table".into()]) {
                    if let Some(e) = self.list_table_error.lock().unwrap().clone() {
                        bail!("{e}");
                    }
                }
                if args_vec == ["list", "table", "inet", "flyx_quota"] {
                    if !*self.quota_exists.lock().unwrap() {
                        bail!("Error: No such file or directory");
                    }
                    let elems: Vec<String> = self
                        .blocked_ports
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|p| p.to_string())
                        .collect();
                    return Ok(format!(
                        "table inet flyx_quota {{\n set blocked_ports {{\n  type inet_service\n  elements = {{ {} }}\n }}\n chain incoming {{\n  type filter hook prerouting priority -110; policy accept;\n  fib daddr type local meta l4proto {{ tcp, udp }} th dport @blocked_ports drop\n }}\n chain transit {{\n  type filter hook forward priority -10; policy accept;\n  ct status dnat meta l4proto {{ tcp, udp }} ct original proto-dst @blocked_ports drop\n }}\n chain outgoing {{\n  type filter hook output priority -10; policy accept;\n  ct status dnat meta l4proto {{ tcp, udp }} ct original proto-dst @blocked_ports drop\n }}\n}}",
                        elems.join(", ")
                    ));
                }
                if args_vec == ["list", "table", "inet", "flyx"] {
                    if !*self.table_applied.lock().unwrap() {
                        bail!("Error: No such file or directory");
                    }
                    // Full chain set with rules, like a real listing
                    // of the rendered table (heal checks counts).
                    let mut out = String::from("table inet flyx {\n");
                    for (chain, hook) in [
                        ("prerouting", "type nat hook prerouting priority dstnat; policy accept;"),
                        ("postrouting", "type nat hook postrouting priority srcnat; policy accept;"),
                        ("forward", "type filter hook forward priority filter; policy accept;"),
                        ("input", "type filter hook input priority filter; policy accept;"),
                        ("output", "type filter hook output priority filter; policy accept;"),
                    ] {
                        out.push_str(&format!(" chain {chain} {{\n  {hook}\n"));
                        for i in 0..64 {
                            out.push_str(&format!("  counter comment \"r{i}\"\n"));
                        }
                        out.push_str(" }\n");
                    }
                    out.push('}');
                    return Ok(out);
                }
                if args_vec.starts_with(&["delete".into(), "table".into()]) {
                    if args_vec.last().map(|s| s.as_str()) == Some("flyx") {
                        *self.table_applied.lock().unwrap() = false;
                    }
                    if args_vec.last().map(|s| s.as_str()) == Some("flyx_quota") {
                        *self.quota_exists.lock().unwrap() = false;
                        self.blocked_ports.lock().unwrap().clear();
                    }
                    return Ok(String::new());
                }
                if args_vec == ["-f", "-"] {
                    if let Some(s) = &stdin_opt {
                        if s.contains("delete table inet flyx\n")
                            || s.contains("delete table inet flyx ")
                        {
                            *self.table_applied.lock().unwrap() = false;
                        } else if s.contains("table inet flyx {") {
                            *self.table_applied.lock().unwrap() = true;
                        }
                        if s.contains("set blocked_ports {") {
                            *self.quota_exists.lock().unwrap() = true;
                        } else if s.contains("delete table inet flyx_quota") {
                            *self.quota_exists.lock().unwrap() = false;
                        }
                        // Delete+recreate resets blocked_ports; the
                        // recreated set carries elements inline.
                        if s.contains("delete table inet flyx_quota") {
                            self.blocked_ports.lock().unwrap().clear();
                        }
                        for line in s.lines() {
                            if let Some(rest) = line
                                .trim()
                                .strip_prefix(
                                    "set blocked_ports { type inet_service; elements = {",
                                )
                            {
                                let inner = rest
                                    .trim()
                                    .trim_end_matches('}')
                                    .trim()
                                    .trim_end_matches(';')
                                    .trim()
                                    .trim_end_matches('}')
                                    .trim();
                                let mut bp = self.blocked_ports.lock().unwrap();
                                for tok in inner.split(',') {
                                    if let Ok(p) = tok.trim().parse::<u16>() {
                                        if !bp.contains(&p) {
                                            bp.push(p);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    return Ok(String::new());
                }
                if args_vec.starts_with(&["delete".into(), "element".into()]) {
                    let port: u16 = args_vec
                        .last()
                        .unwrap()
                        .trim_matches(|c| c == '{' || c == '}' || c == ' ')
                        .parse()
                        .unwrap();
                    self.blocked_ports.lock().unwrap().retain(|p| *p != port);
                    return Ok(String::new());
                }
                if args_vec.starts_with(&["get".into(), "element".into()]) {
                    let port: u16 = args_vec
                        .last()
                        .unwrap()
                        .trim_matches(|c| c == '{' || c == '}' || c == ' ')
                        .parse()
                        .unwrap();
                    if self.blocked_ports.lock().unwrap().contains(&port) {
                        return Ok(String::new());
                    }
                    bail!("Error: No such file or directory");
                }
                if args_vec.starts_with(&["add".into(), "element".into()]) {
                    let port: u16 = args_vec
                        .last()
                        .unwrap()
                        .trim_matches(|c| c == '{' || c == '}' || c == ' ')
                        .parse()
                        .unwrap();
                    let mut bp = self.blocked_ports.lock().unwrap();
                    if !bp.contains(&port) {
                        bp.push(port);
                    }
                }
                if args_vec == ["-j", "list", "table", "inet", "flyx"] {
                    if !*self.table_applied.lock().unwrap() {
                        bail!("Error: No such file or directory");
                    }
                    let bytes = *self.counter_bytes.lock().unwrap();
                    return Ok(format!(
                        r#"{{"nftables":[{{"rule":{{"table":"flyx","chain":"forward","comment":"flyx forward:1 to-target tcp g1","expr":[{{"counter":{{"bytes":{bytes},"packets":4}}}}]}}}}]}}"#
                    ));
                }
                Ok(String::new())
            })
        }
    }

    #[tokio::test]
    async fn apply_plan_and_collect_counters() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());

        let plan = NftForwardPlan {
            generation: "g1".into(),
            node_id: 1,
            rules: vec![
                NftForwardRule {
                    forward_id: 1,
                    in_port: 10001,
                    bind_ip: String::new(),
                    target_host: "198.51.100.2".into(),
                    target_port: 8080,
                    protocols: vec!["tcp".into(), "udp".into()],
                    paused: false,
                    allow_private_target: true,
                    allowed_sources: Vec::new(),
                    targets: Vec::new(),
                    strategy: String::new(),
                },
                NftForwardRule {
                    forward_id: 2,
                    in_port: 10002,
                    bind_ip: String::new(),
                    target_host: "198.51.100.2".into(),
                    target_port: 8081,
                    protocols: vec!["tcp".into()],
                    paused: true,
                    allow_private_target: true,
                    allowed_sources: Vec::new(),
                    targets: Vec::new(),
                    strategy: String::new(),
                },
            ],
            ..Default::default()
        };

        mgr.apply_plan(plan).await.unwrap();
        assert_eq!(*mock.blocked_ports.lock().unwrap(), vec![10002]);

        let resp = mgr.collect_counters().await;
        assert!(resp.available);
        assert_eq!(resp.samples.len(), 1);
        assert_eq!(resp.samples[0].bytes, 512);
        assert_eq!(resp.samples[0].generation, "g1");

        mgr.clear().await.unwrap();
        mgr.refresh_dns_if_changed().await;
        assert!(mgr.mu.lock().await.desired_plan.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn refresh_dns_keeps_generation_stable_in_rendered_script() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-dns-gen-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone())
            .with_allow_private_targets(true);

        let plan = NftForwardPlan {
            generation: "g1".into(),
            node_id: 1,
            rules: vec![NftForwardRule {
                forward_id: 1,
                in_port: 10010,
                bind_ip: String::new(),
                target_host: "192.168.1.10".into(),
                target_port: 8080,
                protocols: vec!["tcp".into()],
                paused: false,
                allow_private_target: true,
                allowed_sources: Vec::new(),
                targets: Vec::new(),
                strategy: String::new(),
            }],
            ..Default::default()
        };

        mgr.apply_plan(plan).await.unwrap();
        // Simulate a previous IP mismatch so refresh_dns_if_changed triggers re-apply
        mgr.mu.lock().await.last_applied_rules[0].target_host =
            "198.51.100.250".into();

        let before = mock.calls.lock().unwrap().len();
        mgr.refresh_dns_if_changed().await;
        let calls = mock.calls.lock().unwrap();
        assert!(calls.len() > before, "expected nft re-apply call");
        let last_script = calls
            .iter()
            .rev()
            .find_map(|(args, stdin)| (args == &["-f", "-"]).then_some(stdin.as_deref()).flatten())
            .expect("expected -f - nft script");
        assert!(
            last_script.contains("flyx forward:1 to-target tcp g1"),
            "rendered script must keep stable generation, got:\n{last_script}"
        );
        assert!(!last_script.contains("g1-dns"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn test_rule(id: i64, port: u16, paused: bool) -> NftForwardRule {
        NftForwardRule {
            forward_id: id,
            in_port: port,
            bind_ip: String::new(),
            target_host: "198.51.100.2".into(),
            target_port: 8080,
            protocols: vec!["tcp".into()],
            paused,
            allow_private_target: true,
            allowed_sources: Vec::new(),
            targets: Vec::new(),
            strategy: String::new(),
        }
    }

    fn test_plan(generation: &str, rules: Vec<NftForwardRule>) -> NftForwardPlan {
        NftForwardPlan {
            generation: generation.into(),
            node_id: 1,
            rules,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn apply_rejects_invalid_plan() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-invalid-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mgr = NftForwardManager::with_executor(&dir, Arc::new(MockExecutor::new()));
        let mut bad = test_rule(1, 10001, false);
        bad.protocols = vec![];
        assert!(mgr.apply_plan(test_plan("g1", vec![bad])).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn quota_block_survives_unpaused_apply_and_restart() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-quota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        mgr.set_blocked(10001, true).await.unwrap();
        assert_eq!(*mock.blocked_ports.lock().unwrap(), vec![10001]);
        // Panel re-syncs with paused=false: quota block must remain.
        mgr.apply_plan(test_plan("g2", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        assert_eq!(*mock.blocked_ports.lock().unwrap(), vec![10001]);
        // Restart: quota state is persisted independently of the plan.
        let mgr2 = NftForwardManager::with_executor(&dir, mock.clone());
        assert!(mgr2
            .mu
            .lock()
            .await
            .quota_blocked_ports
            .contains(&10001));
        mgr2.set_blocked(10001, false).await.unwrap();
        assert!(mock.blocked_ports.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn quota_block_rejects_non_forward_port() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-quota-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        // No plan yet: blocking an arbitrary port (e.g. SSH) refused.
        assert!(mgr.set_blocked(22, true).await.is_err());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        // Forward port blocks fine; other ports still refused.
        mgr.set_blocked(10001, true).await.unwrap();
        assert!(mgr.set_blocked(6365, true).await.is_err());
        // Unblock is always allowed (stale cleanup).
        mgr.set_blocked(6365, false).await.unwrap();
        mgr.set_blocked(10001, false).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn counters_settle_across_apply_and_generation_change() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-settle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        let resp = mgr.collect_counters().await;
        assert_eq!(resp.samples[0].bytes, 512);
        // New plan generation + table flush: raw counter restarts at 100,
        // reported sample must be 512 settled + 100, generation stable.
        mgr.apply_plan(test_plan("g2", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        *mock.counter_bytes.lock().unwrap() = 100;
        let resp = mgr.collect_counters().await;
        assert_eq!(resp.samples.len(), 1);
        assert_eq!(resp.samples[0].bytes, 612);
        assert_eq!(resp.samples[0].generation, "g2"); // latest plan generation; offsets keep totals monotonic
        // Rule removed: settled tail still reported once via offset sample.
        mgr.apply_plan(test_plan("g3", vec![])).await.unwrap();
        *mock.counter_bytes.lock().unwrap() = 0;
        let resp = mgr.collect_counters().await;
        assert_eq!(resp.samples.len(), 1);
        assert_eq!(resp.samples[0].bytes, 612);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn collect_persists_reported_counter_baseline_for_reboot() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-persist-collect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        *mock.counter_bytes.lock().unwrap() = 2048;
        let resp = mgr.collect_counters().await;
        assert_eq!(resp.samples[0].bytes, 2048);
        let raw = std::fs::read_to_string(dir.join("nft-forwards.json")).unwrap();
        let persisted: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let entry = persisted["counters"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        assert_eq!(entry["last_raw_bytes"].as_u64(), Some(2048));
        // A second collect with the same raw value must not rewrite.
        let mtime_before = std::fs::metadata(dir.join("nft-forwards.json"))
            .unwrap()
            .modified()
            .unwrap();
        let resp = mgr.collect_counters().await;
        assert_eq!(resp.samples[0].bytes, 2048);
        let mtime_after = std::fs::metadata(dir.join("nft-forwards.json"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime_before, mtime_after);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_capture_persists_traffic_since_last_collect() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-shutdown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        *mock.counter_bytes.lock().unwrap() = 1024;
        let resp = mgr.collect_counters().await;
        assert_eq!(resp.samples[0].bytes, 1024);
        // Traffic accrues after the last collect; shutdown persists it.
        *mock.counter_bytes.lock().unwrap() = 4096;
        mgr.persist_counters_for_shutdown().await;
        let raw = std::fs::read_to_string(dir.join("nft-forwards.json")).unwrap();
        let persisted: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let entry = persisted["counters"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        assert_eq!(entry["last_raw_bytes"].as_u64(), Some(4096));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn persist_failure_is_surfaced() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // State path as a directory makes the atomic rename fail.
        std::fs::create_dir_all(dir.join("nft-forwards.json")).unwrap();
        let mgr = NftForwardManager::with_executor(&dir, Arc::new(MockExecutor::new()));
        assert!(mgr
            .apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .is_err());
        assert!(mgr.set_blocked(10001, true).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restore_without_state_deletes_residual_tables() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        *mock.table_applied.lock().unwrap() = true;
        *mock.quota_exists.lock().unwrap() = true;
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.restore_on_startup().await;
        assert!(!*mock.table_applied.lock().unwrap());
        assert!(!*mock.quota_exists.lock().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_samples_detects_external_reset() {
        let mut counters = BTreeMap::new();
        let raw = |bytes: u64| {
            vec![NftCounterSample {
                generation: "gX".into(),
                forward_id: 1,
                direction: "to-target".into(),
                protocol: "tcp".into(),
                bytes,
                packets: bytes / 100,
            }]
        };
        let (samples, changed, _) = merge_counter_samples(&mut counters, &raw(1000), "g1");
        assert_eq!(samples[0].bytes, 1000);
        // last_raw changed -> must persist for reboot monotonicity.
        assert!(changed);
        let (_, changed, _) = merge_counter_samples(&mut counters, &raw(1000), "g1");
        assert!(!changed);
        // External flush: raw restarts, reported stays monotonic.
        let (samples, changed, must_persist) = merge_counter_samples(&mut counters, &raw(50), "g1");
        assert_eq!(samples[0].bytes, 1050);
        assert!(changed);
        assert!(must_persist);
        assert_eq!(samples[0].generation, "g1");
    }


    #[tokio::test]
    async fn private_target_needs_local_policy_and_metadata_always_rejected() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut rule = test_rule(1, 10001, false);
        rule.target_host = "192.168.1.10".into();
        rule.allow_private_target = true;

        // Panel intent alone (no local policy): rejected.
        let (resolved, warnings, _) =
            resolve_rule_targets(rule.clone(), Vec::new(), deadline, false).await;
        assert!(resolved.is_none());
        assert!(warnings.iter().any(|w| w.contains("allow_private_targets")));

        // Intent + local policy: allowed.
        let (resolved, _, _) = resolve_rule_targets(rule.clone(), Vec::new(), deadline, true).await;
        assert_eq!(resolved.unwrap().target_host, "192.168.1.10");

        // Local policy without panel intent: rejected.
        rule.allow_private_target = false;
        let (resolved, _, _) = resolve_rule_targets(rule.clone(), Vec::new(), deadline, true).await;
        assert!(resolved.is_none());

        // Metadata / loopback: rejected even with both flags.
        rule.allow_private_target = true;
        for host in ["169.254.169.254", "127.0.0.1", "fd00:ec2::254"] {
            rule.target_host = host.into();
            let (resolved, _, _) = resolve_rule_targets(rule.clone(), Vec::new(), deadline, true).await;
            assert!(resolved.is_none(), "{host} must always be rejected");
        }
    }

    #[test]
    fn parse_ip_addr_json_picks_usable_address() {
        let raw = r#"[{"ifname":"eth0","addr_info":[
            {"family":"inet","local":"203.0.113.9","prefixlen":24},
            {"family":"inet","local":"203.0.113.10","prefixlen":24}]}]"#;
        assert_eq!(
            parse_ip_addr_json(raw),
            Some("203.0.113.9".parse::<IpAddr>().unwrap())
        );
        // Link-local v6 skipped, global v6 picked.
        let raw6 = r#"[{"ifname":"eth0","addr_info":[
            {"family":"inet6","local":"fe80::1","prefixlen":64},
            {"family":"inet6","local":"2001:db8::5","prefixlen":64}]}]"#;
        assert_eq!(
            parse_ip_addr_json(raw6),
            Some("2001:db8::5".parse::<IpAddr>().unwrap())
        );
        assert_eq!(parse_ip_addr_json("[]"), None);
        assert_eq!(parse_ip_addr_json("not json"), None);
    }

    #[tokio::test]
    async fn fifo_picks_first_healthy_and_round_keeps_all() {
        // Healthy target: a real local TCP listener. Dead target:
        // a port we bind then drop (connection refused).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_port = listener.local_addr().unwrap().port();
        let dead_port = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut rule = test_rule(1, 10001, false);
        rule.allow_private_target = true;
        rule.target_host = "127.0.0.1".into();
        rule.target_port = dead_port;
        rule.targets = vec![
            NftTarget { host: "127.0.0.1".into(), port: dead_port },
            NftTarget { host: "127.0.0.1".into(), port: healthy_port },
        ];

        // Loopback is always rejected as a target, so probe the picker
        // directly and use public-IP literals for the resolve path.
        let picked = pick_fifo_target(vec![
            ("127.0.0.1".parse().unwrap(), dead_port),
            ("127.0.0.1".parse().unwrap(), healthy_port),
        ])
        .await;
        assert_eq!(picked, Some(1));
        assert_eq!(
            pick_fifo_target(vec![("127.0.0.1".parse().unwrap(), dead_port)]).await,
            None
        );

        // Round-robin resolution keeps both targets for numgen.
        rule.strategy = "round".into();
        rule.target_host = "10.255.255.1".into();
        rule.target_port = 443;
        rule.targets = vec![
            NftTarget { host: "10.255.255.1".into(), port: 1 },
            NftTarget { host: "10.255.255.2".into(), port: 1 },
        ];
        let (resolved, _, _) = resolve_rule_targets(rule.clone(), Vec::new(), deadline, true).await;
        let resolved = resolved.unwrap();
        assert_eq!(resolved.effective_targets().len(), 2);
        assert_eq!(resolved.target_host, "10.255.255.1");

        // 主备 with both targets unreachable collapses to the first.
        rule.strategy = "fifo".into();
        let (resolved, warnings, _) = resolve_rule_targets(rule, Vec::new(), deadline, true).await;
        let resolved = resolved.unwrap();
        assert_eq!(resolved.effective_targets().len(), 1);
        assert_eq!(resolved.target_host, "10.255.255.1");
        assert!(warnings.iter().any(|w| w.contains("主备全部目标")));
    }
    #[tokio::test]
    async fn prev_ip_fallback_is_keyed_by_target_identity() {
        // Two targets; only the second has a prev IP. The first
        // target's DNS failure must not borrow the second's IP, and
        // the second must fall back to its own with a warning.
        // ".invalid" never resolves (RFC 2606).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut rule = test_rule(1, 10001, false);
        rule.strategy = "round".into();
        rule.target_host = "a.example.invalid".into();
        rule.target_port = 443;
        rule.targets = vec![
            NftTarget { host: "a.example.invalid".into(), port: 443 },
            NftTarget { host: "b.example.invalid".into(), port: 8443 },
        ];
        let prev = vec![PrevTarget {
            declared_host: "b.example.invalid".into(),
            declared_port: 8443,
            ip: "198.51.100.7".parse().unwrap(),
        }];
        let (resolved, warnings, new_prev) =
            resolve_rule_targets(rule.clone(), prev, deadline, false).await;
        let resolved = resolved.expect("second target falls back to its own prev IP");
        assert_eq!(resolved.effective_targets().len(), 1);
        assert_eq!(resolved.target_host, "198.51.100.7");
        assert_eq!(resolved.target_port, 8443);
        assert!(warnings.iter().any(|w| w.contains("a.example.invalid")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("b.example.invalid") && w.contains("暂用上次解析")));
        assert_eq!(new_prev.len(), 1);
        assert_eq!(new_prev[0].declared_host, "b.example.invalid");

        // Same host, different port: prev must not cross ports either.
        rule.targets = vec![NftTarget { host: "b.example.invalid".into(), port: 443 }];
        rule.target_host = "b.example.invalid".into();
        rule.target_port = 443;
        let prev = vec![PrevTarget {
            declared_host: "b.example.invalid".into(),
            declared_port: 8443,
            ip: "198.51.100.7".parse().unwrap(),
        }];
        let (resolved, warnings, _) =
            resolve_rule_targets(rule, prev, deadline, false).await;
        assert!(resolved.is_none());
        assert!(!warnings.is_empty());
    }

    #[test]
    fn bind_and_egress_addr_validation() {
        for ok in ["0.0.0.0", "::", "127.0.0.1", "192.168.1.5", "203.0.113.9", "::1", "fe80::1"] {
            assert!(validate_bind_addr(ok.parse().unwrap()).is_ok(), "{ok}");
        }
        for bad in ["224.0.0.1", "255.255.255.255", "240.0.0.1", "0.1.2.3", "ff02::1", "::ffff:224.0.0.1"] {
            assert!(validate_bind_addr(bad.parse().unwrap()).is_err(), "{bad}");
        }
        for ok in ["203.0.113.9", "192.168.1.5", "100.64.1.2", "2001:db8::5"] {
            assert!(validate_egress_addr(ok.parse().unwrap()).is_ok(), "{ok}");
        }
        for bad in [
            "0.0.0.0", "::", "127.0.0.1", "169.254.169.254", "fe80::1",
            "224.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
        ] {
            assert!(validate_egress_addr(bad.parse().unwrap()).is_err(), "{bad}");
        }
        // Locality: known-local and loopback are quiet; off-interface
        // and unverifiable are explicit warnings, never rejections.
        let locals: HashSet<IpAddr> = ["192.168.1.5".parse().unwrap()].into_iter().collect();
        assert!(locality_warning("192.168.1.5".parse().unwrap(), Some(&locals), "bind").is_none());
        assert!(locality_warning("127.0.0.1".parse().unwrap(), Some(&locals), "bind").is_none());
        assert!(locality_warning("203.0.113.9".parse().unwrap(), Some(&locals), "bind").is_some());
        assert!(locality_warning("203.0.113.9".parse().unwrap(), None, "bind").is_some());
        let parsed = parse_local_addrs_json(
            r#"[{"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},
                {"ifname":"eth0","addr_info":[{"local":"192.168.1.5"},{"local":"2001:db8::5"}]}]"#,
        )
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert!(parse_local_addrs_json("[]").is_none());
        assert!(parse_local_addrs_json("not json").is_none());
    }

    #[tokio::test]
    async fn dropped_rule_warns_and_sibling_still_applies() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-drop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        let mut bad = test_rule(2, 10002, false);
        bad.target_host = "nope.example.invalid".into();
        // Partial failure: apply succeeds for the good rule, and the
        // dropped rule is explicit in collect's error field.
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false), bad]))
            .await
            .unwrap();
        let resp = mgr.collect_counters().await;
        assert!(resp.available);
        assert!(resp.error.contains("转发 2"), "error: {}", resp.error);
        assert_eq!(mgr.mu.lock().await.last_applied_rules.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clear_settles_counter_tail() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        *mock.counter_bytes.lock().unwrap() = 900;
        mgr.clear().await.unwrap();
        // Final tail still reported after clear (settled-only sample).
        let resp = mgr.collect_counters().await;
        assert_eq!(resp.samples.len(), 1);
        assert_eq!(resp.samples[0].bytes, 900);
        assert_eq!(resp.samples[0].generation, "g1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settle_missing_counter_uses_last_raw() {
        let mut counters = BTreeMap::new();
        counters.insert(
            counter_key(1, "to-target", "tcp"),
            CounterState {
                offset_bytes: 100,
                offset_packets: 1,
                last_raw_bytes: 50,
                last_raw_packets: 1,
                absent_polls: 0,
            },
        );
        // Capture empty (reboot/external flush): settle last_raw.
        settle_counters(&mut counters, &[]);
        let entry = &counters[&counter_key(1, "to-target", "tcp")];
        assert_eq!(entry.offset_bytes, 150);
        assert_eq!(entry.last_raw_bytes, 0);
        // Settled-only merge emits the anchored total.
        let (samples, _, _) = merge_counter_samples(&mut counters, &[], "g1");
        assert_eq!(samples[0].bytes, 150);
    }


    #[tokio::test]
    async fn forward_drop_chain_warning_reaches_collect_error() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-fw-drop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        *mock.chains_output.lock().unwrap() =
            "table ip filter {\n chain FORWARD { type filter hook forward priority filter; policy drop; }\n}\ntable inet flyx {\n chain forward { type filter hook forward priority filter; policy accept; }\n}\n"
                .into();
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.probe().await.unwrap();
        let resp = mgr.collect_counters().await;
        assert!(
            resp.error.contains("policy drop"),
            "warning must surface, got: {}",
            resp.error
        );
        // Clean chains clear the warning.
        *mock.chains_output.lock().unwrap() = String::new();
        mgr.probe().await.unwrap();
        let resp = mgr.collect_counters().await;
        assert!(!resp.error.contains("policy drop"), "{}", resp.error);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn collect_heals_externally_flushed_table() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-heal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        assert!(*mock.table_applied.lock().unwrap());
        // External flush: table gone while plan is still desired.
        *mock.table_applied.lock().unwrap() = false;
        let _ = mgr.collect_counters().await;
        assert!(
            *mock.table_applied.lock().unwrap(),
            "collect must re-apply the desired plan after external flush"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_periodic_heals_forward_and_quota_without_collect() {
        // Panel-disconnected cadence: no collect_counters call,
        // the periodic reconcile alone must restore a flushed
        // forward + quota table, and delete residual tables
        // when no plan is desired.
        let dir = std::env::temp_dir().join(format!("flyx-nft-periodic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        mgr.set_blocked(10001, true).await.unwrap();
        assert!(*mock.table_applied.lock().unwrap());
        assert!(*mock.quota_exists.lock().unwrap());
        // External flush of both tables while panel is away.
        *mock.table_applied.lock().unwrap() = false;
        *mock.quota_exists.lock().unwrap() = false;
        mgr.mu.lock().await.last_heal_attempt = None;
        mgr.reconcile_periodic().await;
        assert!(
            *mock.table_applied.lock().unwrap(),
            "periodic reconcile must re-apply the forward table"
        );
        assert!(
            *mock.quota_exists.lock().unwrap(),
            "periodic reconcile must re-apply the quota table"
        );
        assert!(mock.blocked_ports.lock().unwrap().contains(&10001));
        let _ = std::fs::remove_dir_all(&dir);

        // Residual tables with no desired plan are deleted, not
        // left enforcing.
        let dir = std::env::temp_dir().join(format!("flyx-nft-periodic-res-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        *mock.table_applied.lock().unwrap() = true;
        *mock.quota_exists.lock().unwrap() = true;
        mock.blocked_ports.lock().unwrap().push(10001);
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.reconcile_periodic().await;
        assert!(!*mock.table_applied.lock().unwrap(), "residual flyx deleted");
        assert!(!*mock.quota_exists.lock().unwrap(), "residual flyx_quota deleted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_sysctl_reports_unwritable_value() {
        let dir = std::env::temp_dir().join(format!("flyx-sysctl-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("ip_forward");
        std::fs::write(&path, "0\n").unwrap();
        assert!(ensure_sysctl(&path, "1", "test").is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), "1");
        // Already correct: no warning even though nothing to write.
        assert!(ensure_sysctl(&path, "1", "test").is_none());
        // Unwritable/missing path with wrong value: explicit warning.
        let missing = dir.join("nope").join("ip_forward");
        assert!(ensure_sysctl(&missing, "1", "test").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clear_and_unblock_permission_failure_keeps_desired_state() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        mgr.set_blocked(10001, true).await.unwrap();

        // Permission failure listing tables: clear must report and
        // keep the desired plan (not forget live rules).
        *mock.list_table_error.lock().unwrap() =
            Some("Error: Operation not permitted".into());
        assert!(mgr.clear().await.is_err(), "clear must surface permission failure");
        assert!(
            mgr.mu.lock().await.desired_plan.is_some(),
            "desired plan kept after failed clear"
        );
        // Unblock likewise: persisted blocked set stays.
        assert!(mgr.set_blocked(10001, false).await.is_err());
        assert!(mgr.mu.lock().await.quota_blocked_ports.contains(&10001));

        // Table genuinely absent: clear/unblock are clean no-ops.
        *mock.list_table_error.lock().unwrap() = None;
        *mock.table_applied.lock().unwrap() = false;
        *mock.quota_exists.lock().unwrap() = false;
        mgr.set_blocked(10001, false).await.unwrap();
        assert!(!mgr.mu.lock().await.quota_blocked_ports.contains(&10001));
        mgr.clear().await.unwrap();
        assert!(mgr.mu.lock().await.desired_plan.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_counts_and_listing_health() {
        let script = "table inet flyx_fw {\n chain input {\n  type filter hook input priority filter + 5; policy drop;\n  iifname \"lo\" accept\n  ct state established,related accept\n }\n chain forward {\n  type filter hook forward priority filter + 5; policy drop;\n  ct state established,related accept\n }\n}\n";
        let counts = chain_rule_counts(script);
        assert_eq!(counts.get("input"), Some(&2));
        assert_eq!(counts.get("forward"), Some(&1));
        assert!(listing_matches_expected_script(script, script));
        // Forward chain flushed empty beside a healthy input chain.
        let flushed = script.replace("  ct state established,related accept\n }\n}", " }\n}");
        assert!(!listing_matches_expected_script(&flushed, script));
        // FW-09: braces inside quoted comments (rule names)
        // must not corrupt depth accounting either way.
        let braced = "table inet flyx_fw {\n chain input {\n  type filter hook input priority filter + 5; policy drop;\n  tcp dport 22 accept comment \"flyx_fw: a{b\"\n  tcp dport 443 accept comment \"flyx_fw: c}d\"\n  ip saddr { 10.0.0.0/24, 192.168.0.0/24 } tcp dport 8443 accept\n }\n chain forward {\n  type filter hook forward priority filter + 5; policy drop;\n  ct state established,related accept\n }\n}\n";
        let counts = chain_rule_counts(braced);
        assert_eq!(counts.get("input"), Some(&3), "{counts:?}");
        assert_eq!(counts.get("forward"), Some(&1), "{counts:?}");
        assert!(listing_matches_expected_script_exact(braced, braced));
        assert!(nft_table_absent("Error: No such file or directory"));
        assert!(!nft_table_absent("Error: Operation not permitted"));
    }

    #[tokio::test]
    async fn collect_rechecks_forward_drop_warning() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-recheck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        let resp = mgr.collect_counters().await;
        assert!(!resp.error.contains("policy drop"), "{}", resp.error);
        // External forward-drop chain appears after apply; the
        // collect recheck (throttle expired) must surface it.
        *mock.chains_output.lock().unwrap() =
            "table ip filter {\n chain FORWARD {\n  type filter hook forward priority filter; policy drop;\n }\n}\n"
                .into();
        mgr.mu.lock().await.last_warning_recheck =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(60));
        let resp = mgr.collect_counters().await;
        assert!(resp.error.contains("policy drop"), "{}", resp.error);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_quota_blocked_ports_handles_multiline_and_rejects_bad_tokens() {
        let single = "table inet flyx_quota {\n set blocked_ports {\n  type inet_service\n  elements = { 10001, 10002 }\n }\n}";
        assert_eq!(
            parse_quota_blocked_ports(single),
            Some([10001u16, 10002u16].into_iter().collect())
        );
        let multi = "table inet flyx_quota {\n set blocked_ports {\n  type inet_service\n  elements = {\n   10001,\n   10003\n  }\n }\n}";
        assert_eq!(
            parse_quota_blocked_ports(multi),
            Some([10001u16, 10003u16].into_iter().collect())
        );
        let empty = "table inet flyx_quota {\n set blocked_ports {\n  type inet_service\n }\n}";
        assert_eq!(parse_quota_blocked_ports(empty), Some(BTreeSet::new()));
        let bad = "table inet flyx_quota {\n set blocked_ports {\n  type inet_service\n  elements = { 10001, 10002-10005 }\n }\n}";
        assert_eq!(parse_quota_blocked_ports(bad), None);
        assert_eq!(parse_quota_blocked_ports("table inet flyx_quota {}"), None);
        let prefix_collision = "table inet flyx_quota {\n set blocked_ports_extra {\n  type inet_service\n  elements = { 10001 }\n }\n}";
        assert_eq!(parse_quota_blocked_ports(prefix_collision), None);
        let service_names = "table inet flyx_quota {\n set blocked_ports {\n  type inet_service\n  elements = { http, https, 10001 }\n }\n}";
        assert_eq!(
            parse_quota_blocked_ports(service_names),
            Some([80u16, 443u16, 10001u16].into_iter().collect())
        );
    }

    #[tokio::test]
    async fn heal_cleans_extra_unexpected_element_in_flyx_quota() {
        let dir = std::env::temp_dir().join(format!("flyx-nft-heal-extra-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let mock = Arc::new(MockExecutor::new());
        let mgr = NftForwardManager::with_executor(&dir, mock.clone());
        mgr.apply_plan(test_plan("g1", vec![test_rule(1, 10001, false)]))
            .await
            .unwrap();
        mgr.set_blocked(10001, true).await.unwrap();
        // Inject an extra unexpected port directly into flyx_quota.
        mock.blocked_ports.lock().unwrap().push(19999);
        mgr.mu.lock().await.last_heal_attempt = None;
        mgr.heal_external_flush_if_needed().await;
        assert_eq!(
            *mock.blocked_ports.lock().unwrap(),
            vec![10001],
            "heal must remove unexpected extra elements from flyx_quota"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
