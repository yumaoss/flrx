use crate::config::write_file_atomic;
use anyhow::{anyhow, bail, Result};
use flyx_common::netsec::target_ip_allowed;
use flyx_common::nft::{
    normalized_protocols, parse_nft_json_counters, render_atomic_apply_with_blocked_script,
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
            let mut cmd = crate::privs::helper_tokio("nft")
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
    allow_private_targets: bool,
}

/// Cumulative counter bookkeeping per (forward, direction, protocol).
/// `offset` holds bytes settled from table incarnations that have been
/// flushed away; reported samples are offset + current raw counter, so
/// they stay monotonic across applies/DNS refreshes (M1).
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

#[derive(Default)]
struct ForwardState {
    desired_plan: Option<NftForwardPlan>,
    quota_blocked_ports: BTreeSet<u16>,
    counter_generation: String,
    counters: BTreeMap<String, CounterState>,
    last_applied_ips: HashMap<i64, Vec<String>>,
    last_applied_rules: Vec<NftForwardRule>,
    plan_version: u64,
    last_error: String,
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

    pub fn with_allow_private_targets(mut self, allow: bool) -> Self {
        self.allow_private_targets = allow;
        self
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
            allow_private_targets: false,
        }
    }

    fn persist_locked(&self, guard: &ForwardState) -> Result<()> {
        let persisted = PersistedState {
            plan: guard.desired_plan.clone(),
            quota_blocked_ports: guard.quota_blocked_ports.clone(),
            counter_generation: guard.counter_generation.clone(),
            counters: guard.counters.clone(),
        };
        let json = serde_json::to_string_pretty(&persisted)
            .map_err(|e| anyhow!("序列化 nft 转发状态失败: {e}"))?;
        write_file_atomic(&self.state_path, json.as_bytes())
            .map_err(|e| anyhow!("持久化 nft 转发状态失败: {e}"))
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
            if self
                .executor
                .run(None, &["list", "table", "inet", table])
                .await
                .is_ok()
            {
                self.executor
                    .run(None, &["delete", "table", "inet", table])
                    .await?;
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
                guard.last_error.clear();
                drop(guard);
                if let Ok(chains) = self.executor.run(None, &["list", "chains"]).await {
                    let mut in_flyx_table = false;
                    for line in chains.lines() {
                        let t = line.trim();
                        if t.starts_with("table ") {
                            in_flyx_table = t.contains(" flyx");
                        } else if !in_flyx_table
                            && t.contains("hook forward")
                            && t.contains("policy drop")
                        {
                            warn!(
                                chain = %t,
                                "detected non-flyx nftables forward hook with policy drop (e.g. Docker/UFW); forwarded traffic may be dropped unless permitted"
                            );
                        }
                    }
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
        // Semantic validation + rule cap before any work (M14/M18).
        validate_forward_plan(&plan)?;
        self.probe().await?;

        // DNS resolution runs without the apply lock, with bounded
        // concurrency and a total deadline, so set_blocked/clear are
        // never stuck behind a slow plan (M18).
        let prev_ips = self.mu.lock().await.last_applied_ips.clone();
        let (resolved, warnings) =
            resolve_plan_hosts(&plan, &prev_ips, self.allow_private_targets).await?;
        for w in &warnings {
            warn!("{w}");
        }
        let has_ipv6 = resolved.rules.iter().any(|r| {
            r.target_host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .map(|ip| ip.is_ipv6())
                .unwrap_or(false)
        });
        ensure_ip_forwarding(has_ipv6);

        let _apply_guard = self.apply_mu.lock().await;
        self.apply_resolved(plan, resolved, prune_quota).await
    }

    /// Caller must hold apply_mu. Lock order: apply -> quota -> counter -> mu.
    async fn apply_resolved(
        &self,
        plan: NftForwardPlan,
        resolved: NftForwardPlan,
        prune_quota: bool,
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
            guard.counter_generation = plan.generation.clone();
            guard.quota_blocked_ports = quota_snapshot;
            guard.last_applied_ips = resolved
                .rules
                .iter()
                .map(|r| {
                    (
                        r.forward_id,
                        r.effective_targets()
                            .iter()
                            .map(|t| format!("{}:{}", t.host, t.port))
                            .collect(),
                    )
                })
                .collect();
            guard.last_applied_rules = resolved.rules.clone();
            guard.desired_plan = Some(plan);
            guard.plan_version = guard.plan_version.saturating_add(1);
            guard.last_error.clear();
            // Persistence failure is surfaced, not swallowed (M4). The
            // nft state is already live; the panel retrying the sync (or
            // the next apply) re-persists.
            self.persist_locked(&guard)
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
        self.ensure_quota_table_locked().await?;
        self.set_blocked_locked(port, blocked).await?;
        let mut guard = self.mu.lock().await;
        if blocked {
            guard.quota_blocked_ports.insert(port);
        } else {
            guard.quota_blocked_ports.remove(&port);
        }
        guard.plan_version = guard.plan_version.saturating_add(1);
        self.persist_locked(&guard)
    }

    pub async fn clear(&self) -> Result<()> {
        let _apply_guard = self.apply_mu.lock().await;
        let _quota_guard = self.quota_mu.lock().await;
        let _counter_guard = self.counter_mu.lock().await;
        let old_rules = self.mu.lock().await.last_applied_rules.clone();
        self.delete_tables_locked().await?;
        {
            let mut guard = self.mu.lock().await;
            guard.desired_plan = None;
            guard.quota_blocked_ports.clear();
            guard.counters.clear();
            guard.counter_generation.clear();
            guard.last_applied_ips.clear();
            guard.last_applied_rules.clear();
            guard.plan_version = guard.plan_version.saturating_add(1);
        }
        drop(_counter_guard);
        drop(_quota_guard);
        cleanup_conntrack(&old_rules, &[]).await;
        match std::fs::remove_file(&self.state_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(anyhow!("删除 nft 转发状态文件失败: {e}")),
        }
    }

    pub async fn collect_counters(&self) -> NftForwardCollectResponse {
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
        let (samples, offsets_changed) =
            merge_counter_samples(&mut guard.counters, &raw_samples, &generation);
        let mut error = String::new();
        if offsets_changed {
            if let Err(err) = self.persist_locked(&guard) {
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

    /// Re-resolves domain targets every 60s and re-applies nftables if an IP changed.
    pub async fn refresh_dns_if_changed(&self) {
        let (plan, version, prev_ips) = {
            let guard = self.mu.lock().await;
            let Some(p) = guard.desired_plan.clone() else {
                return;
            };
            (p, guard.plan_version, guard.last_applied_ips.clone())
        };
        if plan.rules.is_empty() {
            return;
        }
        // Also re-probes 主备 (fifo) multi-target health, so a dead
        // primary fails over (and a recovered primary fails back)
        // within one refresh tick.
        let (resolved, warnings) =
            match resolve_plan_hosts(&plan, &prev_ips, self.allow_private_targets).await {
                Ok(v) => v,
                Err(err) => {
                    warn!(%err, "failed to resolve nft forward plan on refresh");
                    return;
                }
            };
        for w in &warnings {
            warn!("{w}");
        }

        let _apply_guard = self.apply_mu.lock().await;
        {
            let guard = self.mu.lock().await;
            if guard.plan_version != version || guard.desired_plan.is_none() {
                return;
            }
            let changed = resolved.rules.iter().any(|r| {
                let now: Vec<String> = r
                    .effective_targets()
                    .iter()
                    .map(|t| format!("{}:{}", t.host, t.port))
                    .collect();
                guard
                    .last_applied_ips
                    .get(&r.forward_id)
                    .map(|old| old != &now)
                    .unwrap_or(true)
            });
            if !changed {
                return;
            }
        }
        let has_ipv6 = resolved.rules.iter().any(|r| {
            r.target_host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .map(|ip| ip.is_ipv6())
                .unwrap_or(false)
        });
        ensure_ip_forwarding(has_ipv6);
        // Generation stays stable across DNS refreshes; counter offsets
        // settled in apply_resolved keep samples monotonic, so flipping
        // a target domain's DNS no longer creates a counting loss window.
        info!("target DNS resolved IP changed, re-applying nftables forward rules");
        if let Err(err) = self.apply_resolved(plan, resolved, true).await {
            warn!(%err, "failed to re-apply nftables rules after DNS change");
        }
    }

    async fn ensure_quota_table_locked(&self) -> Result<()> {
        if self
            .executor
            .run(None, &["list", "table", "inet", "flyx_quota"])
            .await
            .is_err()
        {
            let script = format!("add table inet flyx_quota\nflush table inet flyx_quota\n{QUOTA_TABLE_SCRIPT}");
            self.executor.run(Some(&script), &["-f", "-"]).await?;
        }
        Ok(())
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
        } else if self
            .executor
            .run(
                None,
                &["get", "element", "inet", "flyx_quota", "blocked_ports", &elem],
            )
            .await
            .is_ok()
        {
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
        Ok(())
    }
}

/// Fold captured pre-flush counters into persistent offsets.
fn settle_counters(
    counters: &mut BTreeMap<String, CounterState>,
    captured: &[NftCounterSample],
) {
    for sample in captured {
        let entry = counters
            .entry(counter_key(sample.forward_id, &sample.direction, &sample.protocol))
            .or_default();
        entry.offset_bytes = entry.offset_bytes.saturating_add(sample.bytes);
        entry.offset_packets = entry.offset_packets.saturating_add(sample.packets);
        entry.last_raw_bytes = 0;
        entry.last_raw_packets = 0;
    }
}

/// Merge raw table counters with settled offsets into monotonic samples.
/// Also emits settled-only samples for rules whose counters no longer
/// exist in the table (removed/paused), so their final tail is reported.
/// Returns (samples, whether offsets changed and should be persisted).
fn merge_counter_samples(
    counters: &mut BTreeMap<String, CounterState>,
    raw_samples: &[NftCounterSample],
    generation: &str,
) -> (Vec<NftCounterSample>, bool) {
    let mut offsets_changed = false;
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
            offsets_changed = true;
        }
        entry.last_raw_bytes = raw.bytes;
        entry.last_raw_packets = raw.packets;
        out.push(NftCounterSample {
            generation: generation.to_string(),
            forward_id: raw.forward_id,
            direction: raw.direction.clone(),
            protocol: raw.protocol.clone(),
            bytes: entry.offset_bytes.saturating_add(raw.bytes),
            packets: entry.offset_packets.saturating_add(raw.packets),
        });
    }
    for (key, entry) in counters.iter() {
        if seen.contains(key) || (entry.offset_bytes == 0 && entry.offset_packets == 0) {
            continue;
        }
        let mut parts = key.split('|');
        let (Some(fid), Some(direction), Some(protocol)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(forward_id) = fid.parse::<i64>() else {
            continue;
        };
        out.push(NftCounterSample {
            generation: generation.to_string(),
            forward_id,
            direction: direction.to_string(),
            protocol: protocol.to_string(),
            bytes: entry.offset_bytes,
            packets: entry.offset_packets,
        });
    }
    (out, offsets_changed)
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
        let mut conntrack_cmd = match crate::privs::helper_tokio("conntrack") {
            Ok(c) => c,
            Err(_) => {
                warn!("conntrack tool not found in trusted dirs; established flows for removed/changed forwards may persist until timeout");
                return;
            }
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            conntrack_cmd
                .args(["-D", "-p", &proto, "--orig-port-dst", &port_s])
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
                    warn!(proto, port, %stderr, "conntrack cleanup failed");
                }
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!("conntrack tool not found; established flows for removed/changed forwards may persist until timeout");
                return;
            }
            Ok(Err(e)) => warn!(proto, port, %e, "conntrack cleanup failed"),
            Err(_) => warn!(proto, port, "conntrack cleanup timed out"),
        }
    }
}

/// Resolve every rule's target host(s) to IPs and the plan egress
/// selector to a concrete SNAT address. 主备 (fifo) multi-target rules
/// are health-probed here and collapsed to the first healthy target;
/// 轮询/随机 keep the full list for kernel numgen selection.
fn resolve_plan_hosts<'a>(
    plan: &'a NftForwardPlan,
    prev_ips: &'a HashMap<i64, Vec<String>>,
    local_policy: bool,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<(NftForwardPlan, Vec<String>)>> + Send + 'a>,
> {
    Box::pin(resolve_plan_hosts_inner(plan, prev_ips, local_policy))
}

async fn resolve_plan_hosts_inner(
    plan: &NftForwardPlan,
    prev_ips: &HashMap<i64, Vec<String>>,
    local_policy: bool,
) -> Result<(NftForwardPlan, Vec<String>)> {
    // Bounded concurrency + total deadline (M18): a plan full of
    // unresolvable domains finishes in ~DNS_TOTAL_TIMEOUT, not
    // rules * per-host timeout.
    let deadline = tokio::time::Instant::now() + DNS_TOTAL_TIMEOUT;
    let futs: Vec<_> = plan
        .rules
        .iter()
        .cloned()
        .map(|rule| {
            let prev = prev_ips.get(&rule.forward_id).cloned().unwrap_or_default();
            async move { resolve_rule_targets(rule, prev, deadline, local_policy).await }
        })
        .collect();
    let results: Vec<(Option<NftForwardRule>, Vec<String>)> = stream::iter(futs)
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
    for (rule, mut w) in results {
        warnings.append(&mut w);
        if let Some(r) = rule {
            out.rules.push(r);
        }
    }
    // buffer_unordered completion order varies; keep rendering deterministic.
    out.rules.sort_by_key(|r| r.forward_id);

    // Egress: an IP literal is used as-is; an interface name resolves
    // to that interface's primary IP for SNAT. Failure is a hard apply
    // error — silently falling back to masquerade would make the
    // setting a fake promise again.
    let egress = out.egress.trim().to_string();
    if !egress.is_empty()
        && egress
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_err()
    {
        let ip = resolve_interface_ip(egress.clone()).await?;
        out.egress = ip.to_string();
    }
    Ok((out, warnings))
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
            crate::privs::helper_tokio("ip")?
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
    prev: Vec<String>,
    deadline: tokio::time::Instant,
    local_policy: bool,
) -> (Option<NftForwardRule>, Vec<String>) {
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
        return (None, warnings);
    };
    // Previously applied target IPs, for DNS-failure fallback.
    let prev_ips: Vec<IpAddr> = prev
        .iter()
        .filter_map(|s| {
            let host = s.rsplit_once(':').map(|(h, _)| h).unwrap_or(s);
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok()
        })
        .collect();

    let declared = r.effective_targets();
    let multi = declared.len() > 1;
    let mut resolved: Vec<(IpAddr, u16)> = Vec::new();
    for target in &declared {
        match resolve_target_ip(
            r.forward_id,
            target.host.clone(),
            target.port,
            want_family,
            prev_ips.clone(),
            deadline,
            local_policy,
            r.allow_private_target,
        )
        .await
        {
            Ok(ip) => {
                if !resolved.contains(&(ip, target.port)) {
                    resolved.push((ip, target.port));
                }
            }
            Err(w) => warnings.push(w),
        }
    }
    if resolved.is_empty() {
        return (None, warnings);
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
    (Some(r), warnings)
}

/// Resolve one target host to an allowed IP, with previous-IP fallback
/// on DNS failure. Err carries the operator-facing warning.
#[allow(clippy::too_many_arguments)]
async fn resolve_target_ip(
    forward_id: i64,
    host: String,
    port: u16,
    want_family: Option<bool>,
    prev_ips: Vec<IpAddr>,
    deadline: tokio::time::Instant,
    local_policy: bool,
    allow_private_target: bool,
) -> std::result::Result<IpAddr, String> {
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
        return Ok(ip);
    }

    let prev_ip = prev_ips
        .iter()
        .copied()
        .find(|ip| want_family.is_none_or(|v6| ip.is_ipv6() == v6))
        .filter(|ip| target_ip_allowed(*ip, allow_private_target, local_policy));

    let lookup_target = format!("{trimmed}:{port}");
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let per_host = DNS_PER_HOST_TIMEOUT.min(remaining);
    let addrs: Vec<_> = match tokio::time::timeout(per_host, tokio::net::lookup_host(&lookup_target))
        .await
    {
        Ok(Ok(it)) => it.collect(),
        Ok(Err(e)) => {
            return match prev_ip {
                Some(fallback_ip) => Ok(fallback_ip),
                None => Err(format!(
                    "转发 {forward_id} 解析目标域名 {trimmed} 失败，已跳过: {e}"
                )),
            };
        }
        Err(_) => {
            return match prev_ip {
                Some(fallback_ip) => Ok(fallback_ip),
                None => Err(format!(
                    "转发 {forward_id} 解析目标域名 {trimmed} 超时，已跳过"
                )),
            };
        }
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
    match chosen.or(prev_ip) {
        Some(ip) => Ok(ip),
        None => Err(format!(
            "转发 {forward_id} 目标域名 {trimmed} 无合法可用解析结果，已跳过"
        )),
    }
}
fn ensure_ip_forwarding(enable_v6: bool) {
    if let Err(e) = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n") {
        warn!(%e, "failed to enable ipv4 ip_forward");
    }
    if enable_v6 {
        // Preserve SLAAC/RA connectivity when IPv6 forwarding is turned on.
        if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv6/conf") {
            for entry in entries.flatten() {
                let ra_path = entry.path().join("accept_ra");
                if let Ok(cur) = std::fs::read_to_string(&ra_path) {
                    if cur.trim() == "1" {
                        let _ = std::fs::write(&ra_path, b"2\n");
                    }
                }
            }
        }
        if let Err(e) = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", b"1\n") {
            warn!(%e, "failed to enable ipv6 forwarding");
        }
    }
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
    }

    impl MockExecutor {
        fn new() -> Self {
            Self {
                calls: StdMutex::new(Vec::new()),
                quota_exists: StdMutex::new(false),
                blocked_ports: StdMutex::new(Vec::new()),
                counter_bytes: StdMutex::new(512),
                table_applied: StdMutex::new(false),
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
                if args_vec == ["list", "table", "inet", "flyx_quota"] {
                    if !*self.quota_exists.lock().unwrap() {
                        bail!("Error: No such file or directory");
                    }
                    return Ok(String::new());
                }
                if args_vec == ["list", "table", "inet", "flyx"] {
                    if !*self.table_applied.lock().unwrap() {
                        bail!("Error: No such file or directory");
                    }
                    return Ok(String::new());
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
                        if s.contains("table inet flyx {") {
                            *self.table_applied.lock().unwrap() = true;
                        }
                        if s.contains("flyx_quota") {
                            *self.quota_exists.lock().unwrap() = true;
                        }
                        if s.contains("flush set inet flyx_quota blocked_ports") {
                            self.blocked_ports.lock().unwrap().clear();
                        }
                        for line in s.lines() {
                            if let Some(rest) = line
                                .trim()
                                .strip_prefix("add element inet flyx_quota blocked_ports {")
                            {
                                let inner = rest.trim_end_matches('}').trim();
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
                targets: Vec::new(),
                strategy: String::new(),
            }],
            ..Default::default()
        };

        mgr.apply_plan(plan).await.unwrap();
        // Simulate a previous IP mismatch so refresh_dns_if_changed triggers re-apply
        mgr.mu
            .lock()
            .await
            .last_applied_ips
            .insert(1, vec!["198.51.100.250".into()]);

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
        let (samples, changed) = merge_counter_samples(&mut counters, &raw(1000), "g1");
        assert_eq!(samples[0].bytes, 1000);
        assert!(!changed);
        // External flush: raw restarts, reported stays monotonic.
        let (samples, changed) = merge_counter_samples(&mut counters, &raw(50), "g1");
        assert_eq!(samples[0].bytes, 1050);
        assert!(changed);
        assert_eq!(samples[0].generation, "g1");
    }


    #[tokio::test]
    async fn private_target_needs_local_policy_and_metadata_always_rejected() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut rule = test_rule(1, 10001, false);
        rule.target_host = "192.168.1.10".into();
        rule.allow_private_target = true;

        // Panel intent alone (no local policy): rejected.
        let (resolved, warnings) =
            resolve_rule_targets(rule.clone(), Vec::new(), deadline, false).await;
        assert!(resolved.is_none());
        assert!(warnings.iter().any(|w| w.contains("allow_private_targets")));

        // Intent + local policy: allowed.
        let (resolved, _) = resolve_rule_targets(rule.clone(), Vec::new(), deadline, true).await;
        assert_eq!(resolved.unwrap().target_host, "192.168.1.10");

        // Local policy without panel intent: rejected.
        rule.allow_private_target = false;
        let (resolved, _) = resolve_rule_targets(rule.clone(), Vec::new(), deadline, true).await;
        assert!(resolved.is_none());

        // Metadata / loopback: rejected even with both flags.
        rule.allow_private_target = true;
        for host in ["169.254.169.254", "127.0.0.1", "fd00:ec2::254"] {
            rule.target_host = host.into();
            let (resolved, _) = resolve_rule_targets(rule.clone(), Vec::new(), deadline, true).await;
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
        rule.target_host = "198.51.100.2".into();
        rule.target_port = 443;
        rule.targets = vec![
            NftTarget { host: "198.51.100.2".into(), port: 443 },
            NftTarget { host: "198.51.100.3".into(), port: 8443 },
        ];
        let (resolved, _) = resolve_rule_targets(rule.clone(), Vec::new(), deadline, true).await;
        let resolved = resolved.unwrap();
        assert_eq!(resolved.effective_targets().len(), 2);
        assert_eq!(resolved.target_host, "198.51.100.2");

        // 主备 with both targets unreachable collapses to the first.
        rule.strategy = "fifo".into();
        let (resolved, warnings) = resolve_rule_targets(rule, Vec::new(), deadline, true).await;
        let resolved = resolved.unwrap();
        assert_eq!(resolved.effective_targets().len(), 1);
        assert_eq!(resolved.target_host, "198.51.100.2");
        assert!(warnings.iter().any(|w| w.contains("主备全部目标")));
    }
}
