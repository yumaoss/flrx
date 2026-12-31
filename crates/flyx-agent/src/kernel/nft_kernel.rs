use crate::config::write_file_atomic;
use crate::nft_forward::{
    listing_matches_expected_script, nft_table_absent, NftCommandExecutor, SystemNftExecutor,
};
use anyhow::{bail, Result};
use flyx_common::crypto::sha256_hex;
use flyx_common::netsec::{ALWAYS_FORBIDDEN_CIDRS, PRIVATE_CIDRS};
use flyx_common::protocol::{KernelCounter, KernelPort};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::warn;

const KERNEL_NFT_TABLE: &str = "flyx_kernel";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CounterRule {
    inbound_id: i64,
    proto: String,
    /// Inclusive port interval. A Mieru `portRange` inbound is one
    /// interval rule (`tcp dport 10000-20000 ...`) covering the whole
    /// range, not one rule per port and never just the main port.
    from: u16,
    to: u16,
}

impl CounterRule {
    fn name(&self, dir: &str) -> String {
        format!("{dir}_{}_{}", self.inbound_id, self.proto)
    }

    fn port_expr(&self) -> String {
        port_interval_expr(self.from, self.to)
    }
}

fn port_interval_expr(from: u16, to: u16) -> String {
    if from == to {
        from.to_string()
    } else {
        format!("{from}-{to}")
    }
}

fn guard_set_name(prefix: &str, inbound_id: i64, from: u16, to: u16) -> String {
    if from == to {
        format!("{prefix}_{inbound_id}_{from}")
    } else {
        format!("{prefix}_{inbound_id}_{from}_{to}")
    }
}

/// Merge overlapping/adjacent intervals for egress loopback matchers.
fn merge_intervals(mut intervals: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    intervals.sort_unstable();
    let mut out: Vec<(u16, u16)> = Vec::with_capacity(intervals.len());
    for (from, to) in intervals {
        if let Some(last) = out.last_mut() {
            if from <= last.1.saturating_add(1) {
                last.1 = last.1.max(to);
                continue;
            }
        }
        out.push((from, to));
    }
    out
}

#[derive(Debug, Clone, Default)]
struct AllowGuard {
    v4: Vec<String>,
    v6: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct RateLimit {
    up: i32,
    down: i32,
}

/// Kernel egress SSRF guard: packets originated by a dedicated
/// per-kernel uid may not initiate connections to always-forbidden
/// destinations (metadata/loopback/link-local/CGNAT/reserved), nor
/// RFC1918/ULA unless the agent-local `allow_kernel_private_egress`
/// policy is on. Replies to inbound connections initiated by a private
/// peer (e.g. an IX/VPC relay forwarding into a local proxy inbound)
/// are permitted via `ct state established,related ct direction reply`,
/// while new outbound connections to RFC1918/ULA remain dropped at the
/// OS layer. This is the dial-time backstop for every kernel (incl.
/// snell/mieru with no routing layer) and for DNS rebinding. Loopback
/// to local inbound ports (same-node chain) and DNS (53) is excepted.
#[derive(Debug, Clone, Default)]
pub struct EgressGuard {
    pub uids: Vec<u32>,
    pub allow_private: bool,
    /// Loopback stats API ports (xray/sing-box metering). Input from
    /// non-loopback sources to these ports is dropped as defense in
    /// depth (kernels bind 127.0.0.1 only), and kernel replies from
    /// these ports to loopback are excepted from the egress drop —
    /// without the sport exception the guard would eat the agent's
    /// own stats replies (dport is the agent's ephemeral port).
    pub stats_ports: Vec<u16>,
    /// Host `/etc/resolv.conf` nameservers allowed ONLY on UDP/TCP
    /// port 53. Cloud VPCs (e.g. Alibaba Cloud 100.100.2.136/138 in
    /// CGNAT 100.64.0.0/10, AWS 169.254.169.253 / 172.31.0.2, GCP
    /// 169.254.169.254) put private/CGNAT/link-local resolvers in
    /// `/etc/resolv.conf`; blocking port 53 to them breaks ACME and
    /// domain resolution with EPERM while allowing only port 53
    /// keeps IMDS (port 80) and internal services blocked.
    pub dns_servers: Vec<IpAddr>,
}

/// Parse valid, non-loopback, non-unspecified `nameserver` IPs from
/// `/etc/resolv.conf` content.
pub fn parse_resolv_conf_nameservers(content: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(raw_ip) = parts.next() else {
            continue;
        };
        let stripped = raw_ip.split('%').next().unwrap_or(raw_ip);
        let Ok(ip) = stripped.parse::<IpAddr>() else {
            continue;
        };
        if ip.is_unspecified() || ip.is_loopback() {
            continue;
        }
        if !out.contains(&ip) {
            out.push(ip);
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

/// Read host DNS resolvers from `/etc/resolv.conf` for the egress
/// guard's port-53-only exception.
pub fn host_resolv_conf_nameservers() -> Vec<IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf_nameservers(&s))
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
struct HopRule {
    from: u16,
    to: u16,
    port: u16,
}

/// Cumulative counter bookkeeping per (inbound, proto, dir), same
/// settle-offset scheme as nft_forward: `offset` holds bytes from
/// table incarnations flushed away by sync/remove, reported samples
/// are offset + current raw, so they stay monotonic and the tail
/// since the last panel collect is billed instead of lost on every
/// kernel nft re-apply.
/// Number of consecutive telemetry polls an absent (removed/cleared)
/// settled counter continues to be reported before being pruned, so
/// its final tail is safely ingested by the panel without growing
/// `counters` unboundedly past `MAX_TELEMETRY_SAMPLES` (8192).
const SETTLED_ABSENT_GRACE_POLLS: u32 = 18;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct KernelCounterState {
    #[serde(default)]
    offset: i64,
    #[serde(default)]
    last_raw: i64,
    #[serde(default)]
    absent_polls: u32,
}

fn kernel_counter_key(inbound_id: i64, proto: &str, dir: &str) -> String {
    format!("{inbound_id}|{proto}|{dir}")
}

const KERNEL_COUNTER_PERSIST_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct NftKernelState {
    #[serde(default)]
    signature: String,
    #[serde(default)]
    epoch: String,
    #[serde(default)]
    counters: BTreeMap<String, KernelCounterState>,
    /// Last successfully applied script, retained so an externally
    /// flushed table can be restored on the telemetry cadence without
    /// waiting for the next panel kernel sync. Empty when no table
    /// should exist (or for state files written by older agents).
    #[serde(default)]
    applied_script: String,
    /// Whether the applied table carries protection (allow-list / rate
    /// limit / hop / egress guard / stats guard), as opposed to
    /// counters only. Callers must fail closed when a sync that would
    /// remove or replace such a table fails.
    #[serde(default)]
    applied_protection: bool,
    #[serde(skip)]
    last_counter_persist: Option<std::time::Instant>,
    #[serde(skip)]
    last_heal_attempt: Option<std::time::Instant>,
}

/// Fold captured pre-flush counters into offsets. Counters missing
/// from the capture (table already gone, capture failed, reboot)
/// settle their last reported raw value, so only the tail since the
/// last collect is lost, never already-reported history.
fn settle_kernel_counters(
    counters: &mut BTreeMap<String, KernelCounterState>,
    captured: &[KernelCounter],
) {
    let mut captured_keys = BTreeSet::new();
    for c in captured {
        let key = kernel_counter_key(c.inbound_id, &c.proto, &c.dir);
        captured_keys.insert(key.clone());
        let entry = counters.entry(key).or_default();
        entry.offset = entry.offset.saturating_add(c.bytes.max(0));
        entry.last_raw = 0;
    }
    for (key, entry) in counters.iter_mut() {
        if !captured_keys.contains(key) && entry.last_raw > 0 {
            entry.offset = entry.offset.saturating_add(entry.last_raw);
            entry.last_raw = 0;
        }
    }
}

/// Merge raw table counters with settled offsets into monotonic
/// samples, including settled-only samples for inbounds whose
/// counters no longer exist (removed/cleared) so their final tail
/// is reported. Returns (samples, state changed -> persist).
fn merge_kernel_counters(
    counters: &mut BTreeMap<String, KernelCounterState>,
    raw: &[KernelCounter],
) -> (Vec<KernelCounter>, bool, bool) {
    let mut changed = false;
    let mut must_persist_now = false;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for c in raw {
        if c.inbound_id <= 0 || c.bytes < 0 {
            warn!(inbound_id = c.inbound_id, bytes = c.bytes, "dropping malformed kernel counter");
            continue;
        }
        let key = kernel_counter_key(c.inbound_id, &c.proto, &c.dir);
        seen.insert(key.clone());
        let entry = counters.entry(key).or_default();
        if c.bytes < entry.last_raw {
            // Reset outside our sync path (external flush, reboot):
            // settle last seen raw so samples never go backwards.
            entry.offset = entry.offset.saturating_add(entry.last_raw);
            changed = true;
            must_persist_now = true;
        }
        if entry.last_raw != c.bytes || entry.absent_polls != 0 {
            changed = true;
        }
        entry.last_raw = c.bytes;
        entry.absent_polls = 0;
        out.push(KernelCounter {
            inbound_id: c.inbound_id,
            proto: c.proto.clone(),
            dir: c.dir.clone(),
            bytes: entry.offset.saturating_add(c.bytes),
        });
    }
    let mut to_prune: Vec<String> = Vec::new();
    for (key, entry) in counters.iter_mut() {
        if seen.contains(key) {
            continue;
        }
        entry.absent_polls = entry.absent_polls.saturating_add(1);
        changed = true;
        let total = entry.offset.saturating_add(entry.last_raw);
        if total <= 0 || entry.absent_polls > SETTLED_ABSENT_GRACE_POLLS {
            to_prune.push(key.clone());
            continue;
        }
        let mut parts = key.split('|');
        let (Some(id), Some(proto), Some(dir)) = (parts.next(), parts.next(), parts.next())
        else {
            to_prune.push(key.clone());
            continue;
        };
        let Ok(inbound_id) = id.parse::<i64>() else {
            to_prune.push(key.clone());
            continue;
        };
        out.push(KernelCounter {
            inbound_id,
            proto: proto.to_string(),
            dir: dir.to_string(),
            bytes: total,
        });
    }
    if !to_prune.is_empty() {
        must_persist_now = true;
    }
    for key in to_prune {
        counters.remove(&key);
    }
    (out, changed, must_persist_now)
}

pub struct KernelNftManager {
    executor: Arc<dyn NftCommandExecutor>,
    state_path: PathBuf,
    mu: Mutex<NftKernelState>,
    last_error: Mutex<String>,
}

impl KernelNftManager {
    pub fn new(base_dir: &Path) -> Self {
        Self::with_executor(base_dir, Arc::new(SystemNftExecutor))
    }

    pub fn with_executor(base_dir: &Path, executor: Arc<dyn NftCommandExecutor>) -> Self {
        let state_path = base_dir.join("nft-kernel.json");
        let state = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            executor,
            state_path,
            mu: Mutex::new(state),
            last_error: Mutex::new(String::new()),
        }
    }

    pub async fn sync(&self, ports: &[KernelPort]) -> Result<()> {
        self.sync_with_egress(ports, &EgressGuard::default()).await
    }

    fn persist_locked(&self, guard: &mut NftKernelState) -> Result<()> {
        let json = serde_json::to_string(guard)
            .map_err(|e| anyhow::anyhow!("序列化内核 nft 状态失败: {e}"))?;
        write_file_atomic(&self.state_path, json.as_bytes())
            .map_err(|e| anyhow::anyhow!("持久化内核 nft 状态失败: {e}"))?;
        guard.last_counter_persist = Some(std::time::Instant::now());
        Ok(())
    }

    /// Raw counters currently in the table. Missing table = empty;
    /// other failures are errors the caller surfaces (the tail since
    /// the last collect may then be lost, but never silently).
    async fn capture_raw_counters(&self) -> Result<Vec<KernelCounter>> {
        match self
            .executor
            .run(None, &["list", "counters", "table", "inet", KERNEL_NFT_TABLE])
            .await
        {
            Ok(raw) => Ok(parse_kernel_counter_listing(&raw)),
            Err(err) => {
                let msg = err.to_string();
                if nft_table_absent(&msg) {
                    Ok(Vec::new())
                } else {
                    Err(err)
                }
            }
        }
    }

    pub async fn sync_with_egress(
        &self,
        ports: &[KernelPort],
        egress: &EgressGuard,
    ) -> Result<()> {
        // Fail-closed: validate/render before touching nftables so an invalid
        // allow-list / network / hop can never silently degrade to "no guard".
        let script = match render_kernel_nft_script_with_egress(ports, egress) {
            Ok(script) => script,
            Err(err) => {
                *self.last_error.lock().await = err.to_string();
                return Err(err);
            }
        };

        if let Err(err) = self.executor.run(None, &["list", "tables"]).await {
            let msg = format!("nftables 不可用: {err}");
            *self.last_error.lock().await = msg.clone();
            bail!("{msg}");
        }
        let sig = sha256_hex(script.as_bytes());
        let mut guard = self.mu.lock().await;
        // Signature skip requires the table to exist *and* be non-empty:
        // an externally flushed table still exists but enforces nothing.
        let (table_present, table_healthy) = match self
            .executor
            .run(None, &["list", "table", "inet", KERNEL_NFT_TABLE])
            .await
        {
            Ok(out) => (true, listing_matches_expected_script(&out, &script)),
            Err(e) => {
                if nft_table_absent(&e.to_string()) {
                    (false, false)
                } else {
                    // Unknown live state (permission): never treat
                    // as healthy/absent; the apply below surfaces it.
                    (true, false)
                }
            }
        };
        let has_rules = !ports.is_empty() || !egress.uids.is_empty() || !egress.stats_ports.is_empty();

        // Signature skip only when the live table matches the
        // script chain-for-chain, or when no table should exist
        // AND none does. A residual table beside an empty desired
        // state must be deleted by the script below, not skipped
        // over because the signature already matches.
        if guard.signature == sig && ((has_rules && table_healthy) || (!has_rules && !table_present)) {
            // Backfill heal/protection state for state files written by
            // older agents that did not persist them.
            let protection = ports_require_protection(ports)
                || !egress.uids.is_empty()
                || !egress.stats_ports.is_empty();
            let script_state = if has_rules {
                script.clone()
            } else {
                String::new()
            };
            if guard.applied_script != script_state
                || guard.applied_protection != protection
            {
                guard.applied_script = script_state;
                guard.applied_protection = protection;
                if let Err(err) = self.persist_locked(&mut guard) {
                    warn!(%err, "failed to persist kernel nft heal state");
                }
            }
            *self.last_error.lock().await = String::new();
            return Ok(());
        }

        // The script deletes and recreates the table, zeroing every
        // counter: capture first, settle into offsets after a
        // successful apply, so traffic since the last panel collect
        // is billed instead of vanishing on each re-apply. Capture
        // failure does not block protection, but is explicit.
        let mut warning = String::new();
        let captured = self.capture_raw_counters().await.unwrap_or_else(|err| {
            warn!(%err, "failed to capture kernel counters before sync; unreported tail may be lost");
            warning = format!(
                "内核 nft 同步前抓取计数失败，自上次上报以来的尾部流量可能少计: {err}"
            );
            Vec::new()
        });

        if let Err(err) = self.executor.run(Some(&script), &["-f", "-"]).await {
            let msg = err.to_string();
            *self.last_error.lock().await = msg.clone();
            return Err(err);
        }

        settle_kernel_counters(&mut guard.counters, &captured);
        guard.signature = sig;
        guard.epoch = random_epoch();
        guard.applied_script = if has_rules {
            script.clone()
        } else {
            String::new()
        };
        guard.applied_protection = ports_require_protection(ports)
            || !egress.uids.is_empty()
            || !egress.stats_ports.is_empty();
        if let Err(err) = self.persist_locked(&mut guard) {
            warn!(%err, "failed to persist kernel nft counter offsets");
            if warning.is_empty() {
                warning = err.to_string();
            }
        }
        *self.last_error.lock().await = warning;
        Ok(())
    }

    pub async fn remove(&self) -> Result<()> {
        let mut guard = self.mu.lock().await;
        // Settle the tail before deleting, and keep offsets/epoch:
        // the next read_counters reports final totals instead of the
        // clear silently discarding unreported traffic.
        let mut warning = String::new();
        let captured = self.capture_raw_counters().await.unwrap_or_else(|err| {
            warn!(%err, "failed to capture kernel counters before remove; unreported tail may be lost");
            warning = format!(
                "内核 nft 清理前抓取计数失败，自上次上报以来的尾部流量可能少计: {err}"
            );
            Vec::new()
        });
        match self
            .executor
            .run(None, &["list", "table", "inet", KERNEL_NFT_TABLE])
            .await
        {
            Ok(_) => {
                if let Err(err) = self
                    .executor
                    .run(None, &["delete", "table", "inet", KERNEL_NFT_TABLE])
                    .await
                {
                    *self.last_error.lock().await = err.to_string();
                    return Err(err);
                }
            }
            // Only a genuinely absent table clears applied state.
            // A permission failure keeps applied_script/protection
            // (and reports), so the guard rules are not forgotten
            // while they may still be live.
            Err(err) if nft_table_absent(&err.to_string()) => {}
            Err(err) => {
                let msg = format!(
                    "无法确认内核 nft 表 inet {KERNEL_NFT_TABLE} 是否存在（非表不存在错误），未清理已应用状态: {err}"
                );
                *self.last_error.lock().await = msg.clone();
                bail!("{msg}");
            }
        }
        settle_kernel_counters(&mut guard.counters, &captured);
        guard.signature.clear();
        guard.applied_script.clear();
        guard.applied_protection = false;
        if let Err(err) = self.persist_locked(&mut guard) {
            warn!(%err, "failed to persist kernel nft counter offsets");
            if warning.is_empty() {
                warning = err.to_string();
            }
        }
        *self.last_error.lock().await = warning;
        Ok(())
    }

    /// Whether the currently applied table carries protection. Used by
    /// the kernel manager to fail closed when a sync that stops a
    /// kernel or removes protection cannot be applied.
    pub async fn applied_protection(&self) -> bool {
        self.mu.lock().await.applied_protection
    }

    /// Install the temporary egress-only guard for a configuration
    /// check/probe window (separate table; does not touch live rules or
    /// counters). Call clear_check_egress_guard even on failure.
    pub async fn apply_check_egress_guard(
        &self,
        uid: u32,
        allow_private: bool,
    ) -> Result<()> {
        let dns_servers = host_resolv_conf_nameservers();
        let script = render_check_egress_guard(uid, allow_private, &dns_servers)?;
        self.executor.run(Some(&script), &["-f", "-"]).await?;
        Ok(())
    }

    pub async fn clear_check_egress_guard(&self) -> Result<()> {
        let script = "table inet flyx_check_guard {}\ndelete table inet flyx_check_guard\n";
        self.executor.run(Some(script), &["-f", "-"]).await?;
        Ok(())
    }

    /// External-flush self-heal / residual delete, with `mu`
    /// already held (so a concurrent sync settle cannot
    /// interleave): restore the last applied script if the table
    /// vanished or was flushed empty (throttled; counters are
    /// settled first so totals stay monotonic), or delete a
    /// residual table when no script should be applied.
    async fn heal_locked(&self, guard: &mut NftKernelState) {
        if !guard
            .last_heal_attempt
            .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(30))
        {
            let listing = self
                .executor
                .run(None, &["list", "table", "inet", KERNEL_NFT_TABLE])
                .await;
            if guard.applied_script.contains("chain ") {
                let healthy = match &listing {
                    Ok(out) => {
                        listing_matches_expected_script(out, &guard.applied_script)
                    }
                    Err(_) => false,
                };
                if !healthy {
                    guard.last_heal_attempt = Some(std::time::Instant::now());
                    let captured = self.capture_raw_counters().await.unwrap_or_default();
                    let script = guard.applied_script.clone();
                    match self.executor.run(Some(&script), &["-f", "-"]).await {
                        Ok(_) => {
                            warn!("flyx_kernel table was missing/empty; re-applied last script (external flush self-heal)");
                            settle_kernel_counters(&mut guard.counters, &captured);
                            guard.epoch = random_epoch();
                            if let Err(err) = self.persist_locked(&mut *guard) {
                                warn!(%err, "failed to persist kernel nft state after self-heal");
                            }
                        }
                        Err(err) => {
                            warn!(%err, "failed to self-heal flyx_kernel table after external flush");
                            *self.last_error.lock().await = format!(
                                "检测到内核 nft 表缺失/为空且自动恢复失败: {err}"
                            );
                        }
                    }
                    }
            } else if let Ok(_out) = &listing {
                // Residual table with no desired applied script
                // (all kernels stopped/removed, or a clear that
                // only partially landed): delete it instead of
                // leaving guard/hop rules enforcing, and never
                // resurrect it via self-heal.
                guard.last_heal_attempt = Some(std::time::Instant::now());
                let captured = self.capture_raw_counters().await.unwrap_or_default();
                match self
                    .executor
                    .run(None, &["delete", "table", "inet", KERNEL_NFT_TABLE])
                    .await
                {
                    Ok(_) => {
                        warn!("deleted residual flyx_kernel table with no desired rules");
                        settle_kernel_counters(&mut guard.counters, &captured);
                        if let Err(err) = self.persist_locked(&mut *guard) {
                            warn!(%err, "failed to persist kernel nft state after residual delete");
                        }
                    }
                    Err(err) => {
                        warn!(%err, "failed to delete residual flyx_kernel table");
                        *self.last_error.lock().await =
                            format!("清理残留内核 nft 表失败，防护/跳跃规则可能仍在生效: {err}");
                    }
                }
            }
        }
    }

    /// Periodic reconciliation on the agent's own 60s cadence,
    /// independent of panel connectivity. Previously the heal
    /// only ran inside the panel-driven `read_counters`, so an
    /// external flush (or a residual guard table) during a panel
    /// outage stayed unenforced / enforcing until reconnect.
    pub async fn reconcile_periodic(&self) {
        let mut guard = self.mu.lock().await;
        self.heal_locked(&mut guard).await;
    }

    pub async fn read_counters(&self) -> (Vec<KernelCounter>, String, bool, String) {
        // Hold mu across capture+merge so a concurrent sync settle
        // cannot interleave and double-count or lose a tail.
        let mut guard = self.mu.lock().await;
        self.heal_locked(&mut guard).await;
        let epoch = guard.epoch.clone();
        let last_err = self.last_error.lock().await.clone();
        match self.capture_raw_counters().await {
            Ok(raw) => {
                let (counters, changed, must_persist_now) =
                    merge_kernel_counters(&mut guard.counters, &raw);
                let due_for_persist = must_persist_now
                    || guard
                        .last_counter_persist
                        .is_none_or(|t| t.elapsed() >= KERNEL_COUNTER_PERSIST_INTERVAL);
                if changed && due_for_persist {
                    if let Err(err) = self.persist_locked(&mut guard) {
                        warn!(%err, "failed to persist kernel nft counter state");
                    }
                }
                (counters, epoch, true, last_err)
            }
            Err(err) => {
                // Still report settled totals: the panel can bill the
                // known tail even while the table is unreadable.
                let (counters, _, _) = merge_kernel_counters(&mut guard.counters, &[]);
                (counters, epoch, false, err.to_string())
            }
        }
    }
}

/// Whether a port entry asks nftables for actual protection (allow-list,
/// rate limit or port hopping), as opposed to traffic counters only.
/// Callers must fail closed when syncing protection for such a port fails.
pub fn port_requires_protection(p: &KernelPort) -> bool {
    p.allow.is_some()
        || p.limit_up_mbps > 0
        || p.limit_down_mbps > 0
        || p.hop_from > 0
        || p.hop_to > 0
}

/// Whether a port entry covers `port` (main port or interval range).
pub fn kernel_port_covers(p: &KernelPort, port: u16) -> bool {
    if p.port == port {
        return true;
    }
    parse_network(p)
        .map(|v| v.iter().any(|(_, from, to)| port >= *from && port <= *to))
        .unwrap_or(false)
}

pub fn ports_require_protection(ports: &[KernelPort]) -> bool {
    ports.iter().any(port_requires_protection)
}

/// Parse `network` into `(proto, from, to)` intervals. Plain entries
/// are `tcp` / `udp` (comma-separated) covering `p.port` only. A Mieru
/// portRange entry is `tcp@10000-20000` (or `udp@...`): one interval
/// rule covers the whole range the kernel listens on, so allow-list
/// and rate-limit protection cannot be bypassed via a non-main port
/// in the range. Older agents reject the `@` form in validation,
/// which fails the kernel sync closed instead of silently protecting
/// only the main port.
fn parse_network(p: &KernelPort) -> Result<Vec<(String, u16, u16)>> {
    let mut out: Vec<(String, u16, u16)> = Vec::new();
    for raw_proto in p.network.split(',') {
        let token = raw_proto.trim().to_ascii_lowercase();
        let (proto, range) = match token.split_once('@') {
            Some((proto, range)) => (proto.to_string(), Some(range.to_string())),
            None => (token.clone(), None),
        };
        if proto != "tcp" && proto != "udp" {
            bail!(
                "入站 {} 端口 {} 的 network 非法: {:?}（只允许 tcp/udp 逗号分隔，或 tcp@起始-结束 区间）",
                p.inbound_id,
                p.port,
                p.network
            );
        }
        let (from, to) = match range {
            None => (p.port, p.port),
            Some(range) => {
                let Some((a, b)) = range.split_once('-') else {
                    bail!(
                        "入站 {} 端口 {} 的 network 区间非法: {:?}（应为 tcp@起始-结束）",
                        p.inbound_id,
                        p.port,
                        p.network
                    );
                };
                let from: u32 = a.trim().parse().map_err(|_| {
                    anyhow::anyhow!(
                        "入站 {} 端口 {} 的 network 区间非法: {:?}",
                        p.inbound_id,
                        p.port,
                        p.network
                    )
                })?;
                let to: u32 = b.trim().parse().map_err(|_| {
                    anyhow::anyhow!(
                        "入站 {} 端口 {} 的 network 区间非法: {:?}",
                        p.inbound_id,
                        p.port,
                        p.network
                    )
                })?;
                if from < 1 || to > 65535 || from > to {
                    bail!(
                        "入站 {} 端口 {} 的 network 区间非法: {}-{}（需 1 <= 起始 <= 结束 <= 65535）",
                        p.inbound_id,
                        p.port,
                        from,
                        to
                    );
                }
                if to - from > MAX_HOP_SPAN {
                    bail!(
                        "入站 {} 端口区间 {}-{} 过宽（上限 {} 个端口）",
                        p.inbound_id,
                        from,
                        to,
                        MAX_HOP_SPAN
                    );
                }
                if p.port < from as u16 || p.port > to as u16 {
                    bail!(
                        "入站 {} 端口 {} 不在 network 区间 {}-{} 内，拒绝下发",
                        p.inbound_id,
                        p.port,
                        from,
                        to
                    );
                }
                (from as u16, to as u16)
            }
        };
        let entry = (proto, from, to);
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    if out.is_empty() {
        bail!(
            "入站 {} 端口 {} 的 network 为空（只允许 tcp/udp 逗号分隔）",
            p.inbound_id,
            p.port
        );
    }
    Ok(out)
}

/// Whether a port entry covers a whole interval (Mieru portRange).
fn entry_has_interval(p: &KernelPort) -> bool {
    parse_network(p)
        .map(|v| v.iter().any(|(_, from, to)| to > from))
        .unwrap_or(false)
}

fn parse_allow(p: &KernelPort) -> Result<Option<AllowGuard>> {
    let Some(allow) = &p.allow else {
        return Ok(None);
    };
    if allow.is_empty() {
        bail!(
            "入站 {} 端口 {} 配置了白名单但为空，拒绝按无防护处理",
            p.inbound_id,
            p.port
        );
    }
    let mut guard = AllowGuard::default();
    for cidr in allow {
        let Some((ip, prefix)) = normalize_cidr(cidr) else {
            bail!(
                "入站 {} 端口 {} 的白名单条目非法: {:?}",
                p.inbound_id,
                p.port,
                cidr
            );
        };
        if prefix == 0 {
            bail!(
                "入站 {} 端口 {} 的白名单条目过宽: {:?}（拒绝 /0）",
                p.inbound_id,
                p.port,
                cidr
            );
        }
        match ip {
            IpAddr::V4(v4) => guard.v4.push(format!("{v4}/{prefix}")),
            IpAddr::V6(v6) => guard.v6.push(format!("{v6}/{prefix}")),
        }
    }
    guard.v4.sort();
    guard.v4.dedup();
    guard.v6.sort();
    guard.v6.dedup();
    Ok(Some(guard))
}

/// Strictly validate kernel ports. Any entry that asks for protection must
/// be fully renderable; invalid input is an error, never a silent skip.
pub fn validate_kernel_ports(ports: &[KernelPort]) -> Result<()> {
    for p in ports {
        parse_network(p)?;
        parse_allow(p)?;
        if p.limit_up_mbps < 0 || p.limit_down_mbps < 0 {
            bail!(
                "入站 {} 端口 {} 的限速不能为负数: up={} down={}",
                p.inbound_id,
                p.port,
                p.limit_up_mbps,
                p.limit_down_mbps
            );
        }
        if (p.hop_from == 0) != (p.hop_to == 0) || (p.hop_from > 0 && p.hop_to <= p.hop_from) {
            bail!(
                "入站 {} 端口 {} 的端口跳跃范围非法: {}-{}",
                p.inbound_id,
                p.port,
                p.hop_from,
                p.hop_to
            );
        }
        if (p.inbound_id <= 0 || p.port == 0) && port_requires_protection(p) {
            bail!(
                "带防护需求的入站标识非法: inbound_id={} port={}，拒绝按无防护处理",
                p.inbound_id,
                p.port
            );
        }
        // M13: bound the hop range. An unbounded range redirects arbitrary
        // UDP ports into this inbound, hijacking unrelated services.
        if p.hop_from > 0 {
            if p.hop_from < 1024 {
                bail!(
                    "入站 {} 端口跳跃起始端口 {} 位于系统保留段",
                    p.inbound_id,
                    p.hop_from
                );
            }
            if u32::from(p.hop_to) - u32::from(p.hop_from) > MAX_HOP_SPAN {
                bail!(
                    "入站 {} 端口跳跃范围 {}-{} 过宽（上限 {} 个端口）",
                    p.inbound_id,
                    p.hop_from,
                    p.hop_to,
                    MAX_HOP_SPAN
                );
            }
        }
        if p.hop_from > 0 && entry_has_interval(p) {
            bail!(
                "入站 {} 同时配置端口跳跃与端口区间，拒绝下发（两者语义冲突）",
                p.inbound_id
            );
        }
    }
    // M13 cross-entry checks: hop ranges must not swallow other
    // inbounds' ports/intervals or overlap each other, and a port
    // interval (Mieru portRange) must not overlap another inbound's
    // same-protocol port/interval. Duplicate entries for one inbound
    // are modeled per (inbound, interval) in rendering; limits are
    // aggregated per inbound at the stricter value, never loosened.
    let intervals: Vec<Vec<(String, u16, u16)>> = ports
        .iter()
        .map(|p| parse_network(p).unwrap_or_default())
        .collect();
    for (i, a) in ports.iter().enumerate() {
        for (j, b) in ports.iter().enumerate().skip(i + 1) {
            if a.inbound_id > 0 && a.inbound_id == b.inbound_id {
                continue;
            }
            // Hop range covering the other inbound's port/interval.
            for (hop_owner, other, other_intervals) in [
                (a, b, &intervals[j]),
                (b, a, &intervals[i]),
            ] {
                if hop_owner.hop_from > 0
                    && other_intervals.iter().any(|(_, from, to)| {
                        *from <= hop_owner.hop_to && hop_owner.hop_from <= *to
                    })
                {
                    bail!(
                        "入站 {} 的端口跳跃范围 {}-{} 覆盖入站 {} 的端口 {}",
                        hop_owner.inbound_id,
                        hop_owner.hop_from,
                        hop_owner.hop_to,
                        other.inbound_id,
                        other.port
                    );
                }
            }
            if a.hop_from > 0
                && b.hop_from > 0
                && a.hop_from <= b.hop_to
                && b.hop_from <= a.hop_to
            {
                bail!(
                    "入站 {} 与 {} 的端口跳跃范围重叠: {}-{} / {}-{}",
                    a.inbound_id,
                    b.inbound_id,
                    a.hop_from,
                    a.hop_to,
                    b.hop_from,
                    b.hop_to
                );
            }
            // Interval vs other inbound same-protocol overlap.
            for (proto_a, from_a, to_a) in &intervals[i] {
                if to_a <= from_a {
                    continue;
                }
                for (proto_b, from_b, to_b) in &intervals[j] {
                    if proto_a == proto_b && from_a <= to_b && from_b <= to_a {
                        bail!(
                            "入站 {} 的端口区间 {}-{} 与入站 {} 的 {} 端口 {}-{} 重叠",
                            a.inbound_id,
                            from_a,
                            to_a,
                            b.inbound_id,
                            proto_b,
                            from_b,
                            to_b
                        );
                    }
                }
            }
            for (proto_b, from_b, to_b) in &intervals[j] {
                if to_b <= from_b {
                    continue;
                }
                for (proto_a, from_a, to_a) in &intervals[i] {
                    if proto_a == proto_b && from_a <= to_b && from_b <= to_a {
                        bail!(
                            "入站 {} 的端口区间 {}-{} 与入站 {} 的 {} 端口 {}-{} 重叠",
                            b.inbound_id,
                            from_b,
                            to_b,
                            a.inbound_id,
                            proto_a,
                            from_a,
                            to_a
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Maximum port-hop range width (M13). Hysteria-style hopping typically
/// uses a few thousand ports; 16k is generous without covering the
/// whole ephemeral space.
const MAX_HOP_SPAN: u32 = 16_384;

pub fn render_kernel_nft_script(ports: &[KernelPort]) -> Result<String> {
    render_kernel_nft_script_with_egress(ports, &EgressGuard::default())
}

pub fn render_kernel_nft_script_with_egress(
    ports: &[KernelPort],
    egress: &EgressGuard,
) -> Result<String> {
    validate_kernel_ports(ports)?;
    // Egress guard identity must be explicit: uid 0 would guard root
    // processes (incl. the agent itself), and stats port 0 is not a
    // port — neither may be silently filtered into a weaker guard.
    if egress.uids.contains(&0) {
        bail!("内核出口守卫 uid 不能为 0（root），拒绝生成守卫规则");
    }
    if egress.stats_ports.contains(&0) {
        bail!("内核 stats 端口不能为 0，拒绝生成守卫规则");
    }

    let mut rules_set = BTreeSet::new();
    let mut guards: BTreeMap<(i64, u16, u16), AllowGuard> = BTreeMap::new();
    // Rate limits are per inbound, not per port: a Mieru multi-port
    // inbound (interval entry, or expanded entries from an older
    // panel) shares one named limit object / token bucket per
    // direction instead of multiplying the cap by the port count.
    let mut limits: BTreeMap<i64, RateLimit> = BTreeMap::new();
    let mut hops: Vec<HopRule> = Vec::new();

    for p in ports {
        // Entries without protection and without a valid identity carry no
        // rules at all; protected entries were already rejected above.
        // The skip is explicit in the log, never silent.
        if p.inbound_id <= 0 || p.port == 0 {
            warn!(
                inbound_id = p.inbound_id,
                port = p.port,
                "skipping kernel port entry with invalid identity (no counters/protection rendered)"
            );
            continue;
        }
        let entry_intervals = parse_network(p)?;
        for (proto, from, to) in &entry_intervals {
            rules_set.insert(CounterRule {
                inbound_id: p.inbound_id,
                proto: proto.clone(),
                from: *from,
                to: *to,
            });
        }
        if let Some(tmp) = parse_allow(p)? {
            let mut ranges: Vec<(u16, u16)> =
                entry_intervals.iter().map(|(_, f, t)| (*f, *t)).collect();
            ranges.sort_unstable();
            ranges.dedup();
            for (from, to) in ranges {
                let g = guards.entry((p.inbound_id, from, to)).or_default();
                g.v4.extend(tmp.v4.iter().cloned());
                g.v6.extend(tmp.v6.iter().cloned());
                g.v4.sort();
                g.v4.dedup();
                g.v6.sort();
                g.v6.dedup();
            }
        }
        if p.limit_up_mbps > 0 || p.limit_down_mbps > 0 {
            let l = limits.entry(p.inbound_id).or_default();
            // Duplicate entries for one inbound take the stricter
            // (smaller) nonzero limit, never the max.
            if p.limit_up_mbps > 0 {
                l.up = if l.up == 0 { p.limit_up_mbps } else { l.up.min(p.limit_up_mbps) };
            }
            if p.limit_down_mbps > 0 {
                l.down = if l.down == 0 { p.limit_down_mbps } else { l.down.min(p.limit_down_mbps) };
            }
        }
        if p.hop_from > 0 && p.hop_to > p.hop_from {
            hops.push(HopRule {
                from: p.hop_from,
                to: p.hop_to,
                port: p.port,
            });
        }
    }
    hops.sort_by_key(|h| h.from);

    let mut stats_ports: Vec<u16> = egress.stats_ports.clone();
    stats_ports.sort_unstable();
    stats_ports.dedup();

    let rules: Vec<CounterRule> = rules_set.into_iter().collect();
    let mut counter_decls: BTreeSet<(i64, String)> = BTreeSet::new();
    for r in &rules {
        counter_decls.insert((r.inbound_id, r.proto.clone()));
    }

    let mut b = String::new();
    b.push_str(&format!("table inet {KERNEL_NFT_TABLE} {{}}\n"));
    b.push_str(&format!("delete table inet {KERNEL_NFT_TABLE}\n"));
    if rules.is_empty() && stats_ports.is_empty() && egress.uids.is_empty() {
        return Ok(b);
    }

    b.push_str(&format!("table inet {KERNEL_NFT_TABLE} {{\n"));
    for (inbound_id, proto) in &counter_decls {
        b.push_str(&format!("\tcounter in_{inbound_id}_{proto} {{}}\n"));
        b.push_str(&format!("\tcounter out_{inbound_id}_{proto} {{}}\n"));
    }
    for (id, lim) in &limits {
        if lim.up > 0 {
            b.push_str(&format!(
                "\tlimit rl_up_{id} {{ {} }}\n",
                limit_spec(lim.up)
            ));
        }
        if lim.down > 0 {
            b.push_str(&format!(
                "\tlimit rl_down_{id} {{ {} }}\n",
                limit_spec(lim.down)
            ));
        }
    }
    for ((id, from, to), g) in &guards {
        write_set(
            &mut b,
            &guard_set_name("allow4", *id, *from, *to),
            "ipv4_addr",
            &g.v4,
        );
        write_set(
            &mut b,
            &guard_set_name("allow6", *id, *from, *to),
            "ipv6_addr",
            &g.v6,
        );
    }
    if !egress.uids.is_empty() {
        let split = |cidrs: &[&str]| -> (Vec<String>, Vec<String>) {
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for c in cidrs {
                if c.contains(':') {
                    v6.push(c.to_string());
                } else {
                    v4.push(c.to_string());
                }
            }
            (v4, v6)
        };
        let (always4, always6) = split(ALWAYS_FORBIDDEN_CIDRS);
        write_set(&mut b, "egress_always4", "ipv4_addr", &always4);
        write_set(&mut b, "egress_always6", "ipv6_addr", &always6);
        if !egress.allow_private {
            let (priv4, priv6) = split(PRIVATE_CIDRS);
            write_set(&mut b, "egress_private4", "ipv4_addr", &priv4);
            write_set(&mut b, "egress_private6", "ipv6_addr", &priv6);
        }
    }

    b.push_str("\tchain input {\n\t\ttype filter hook input priority -150; policy accept;\n");
    // Stats API ports are loopback-only by bind; drop anything else
    // reaching them in case a kernel config ever binds wider.
    for port in &stats_ports {
        b.push_str(&format!(
            "\t\tmeta nfproto ipv4 tcp dport {port} ip saddr != 127.0.0.0/8 drop\n"
        ));
        b.push_str(&format!(
            "\t\tmeta nfproto ipv6 tcp dport {port} ip6 saddr != ::1 drop\n"
        ));
    }
    for r in &rules {
        if guards.contains_key(&(r.inbound_id, r.from, r.to)) {
            b.push_str(&format!(
                "\t\tmeta nfproto ipv4 {} dport {} ip saddr != @{} drop\n",
                r.proto,
                r.port_expr(),
                guard_set_name("allow4", r.inbound_id, r.from, r.to)
            ));
            b.push_str(&format!(
                "\t\tmeta nfproto ipv6 {} dport {} ip6 saddr != @{} drop\n",
                r.proto,
                r.port_expr(),
                guard_set_name("allow6", r.inbound_id, r.from, r.to)
            ));
        }
    }
    for r in &rules {
        if limits.get(&r.inbound_id).map(|l| l.up > 0).unwrap_or(false) {
            b.push_str(&format!(
                "\t\t{} dport {} limit name \"rl_up_{}\" drop\n",
                r.proto,
                r.port_expr(),
                r.inbound_id
            ));
        }
    }
    for r in &rules {
        b.push_str(&format!(
            "\t\t{} dport {} counter name {}\n",
            r.proto,
            r.port_expr(),
            r.name("in")
        ));
    }
    b.push_str("\t}\n");

    // Output chain: outbound rate limits + download counters.
    // EgressGuard lives in its own separate chain (egress_guard) so
    // loopback `accept` exemptions never short-circuit outbound rate
    // limiting or download counters for SNI port_mux / same-node chain
    // traffic.
    b.push_str("\tchain output {\n\t\ttype filter hook output priority -150; policy accept;\n");
    for r in &rules {
        if limits
            .get(&r.inbound_id)
            .map(|l| l.down > 0)
            .unwrap_or(false)
        {
            b.push_str(&format!(
                "\t\t{} sport {} limit name \"rl_down_{}\" drop\n",
                r.proto,
                r.port_expr(),
                r.inbound_id
            ));
        }
    }
    for r in &rules {
        b.push_str(&format!(
            "\t\t{} sport {} counter name {}\n",
            r.proto,
            r.port_expr(),
            r.name("out")
        ));
    }
    b.push_str("\t}\n");

    if !egress.uids.is_empty() {
        // Loopback exceptions first: same-node chain dials local
        // inbound ports, and kernels may use a stub resolver on
        // loopback:53. Everything else forbidden/private is dropped
        // at dial time regardless of kernel routing config.
        let mut tcp_intervals: Vec<(u16, u16)> = rules
            .iter()
            .filter(|r| r.proto == "tcp")
            .map(|r| (r.from, r.to))
            .collect();
        tcp_intervals.extend(stats_ports.iter().map(|p| (*p, *p)));
        tcp_intervals.push((53, 53));
        let tcp_intervals = merge_intervals(tcp_intervals);

        let mut udp_intervals: Vec<(u16, u16)> = rules
            .iter()
            .filter(|r| r.proto == "udp")
            .map(|r| (r.from, r.to))
            .collect();
        udp_intervals.push((53, 53));
        let udp_intervals = merge_intervals(udp_intervals);

        let mut dns_v4: Vec<String> = egress
            .dns_servers
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => Some(v4.to_string()),
                _ => None,
            })
            .collect();
        dns_v4.sort();
        dns_v4.dedup();
        let mut dns_v6: Vec<String> = egress
            .dns_servers
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V6(v6) if !v6.is_unspecified() && !v6.is_loopback() => Some(v6.to_string()),
                _ => None,
            })
            .collect();
        dns_v6.sort();
        dns_v6.dedup();

        let mut uids = egress.uids.clone();
        uids.sort_unstable();
        uids.dedup();
        b.push_str("\tchain egress_guard {\n\t\ttype filter hook output priority -160; policy accept;\n");
        for uid in &uids {
            for (proto, intervals) in [("tcp", &tcp_intervals), ("udp", &udp_intervals)] {
                for (from, to) in intervals {
                    let port_expr = port_interval_expr(*from, *to);
                    b.push_str(&format!(
                        "\t\tmeta skuid {uid} ip daddr 127.0.0.0/8 {proto} dport {port_expr} accept\n"
                    ));
                    b.push_str(&format!(
                        "\t\tmeta skuid {uid} ip6 daddr ::1 {proto} dport {port_expr} accept\n"
                    ));
                    // Replies from a listening local port (inbound/stats)
                    // to a loopback client: require ct state established,related
                    // so a compromised kernel cannot bind a local port as
                    // source port to initiate new loopback connections.
                    b.push_str(&format!(
                        "\t\tmeta skuid {uid} ip daddr 127.0.0.0/8 ct state established,related {proto} sport {port_expr} accept\n"
                    ));
                    b.push_str(&format!(
                        "\t\tmeta skuid {uid} ip6 daddr ::1 ct state established,related {proto} sport {port_expr} accept\n"
                    ));
                }
            }
            if !dns_v4.is_empty() {
                let set = dns_v4.join(", ");
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip daddr {{ {set} }} udp dport 53 accept\n"
                ));
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip daddr {{ {set} }} tcp dport 53 accept\n"
                ));
            }
            if !dns_v6.is_empty() {
                let set = dns_v6.join(", ");
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip6 daddr {{ {set} }} udp dport 53 accept\n"
                ));
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip6 daddr {{ {set} }} tcp dport 53 accept\n"
                ));
            }
            b.push_str(&format!(
                "\t\tmeta skuid {uid} ip daddr @egress_always4 drop\n"
            ));
            b.push_str(&format!(
                "\t\tmeta skuid {uid} ip6 daddr @egress_always6 drop\n"
            ));
            if !egress.allow_private {
                // Allow replies to connections initiated by a private
                // peer (e.g. an upstream IX/VPC relay connecting into a
                // local proxy inbound) without opening outbound private
                // initiation/scanning from proxy clients.
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ct state established,related ct direction reply ip daddr @egress_private4 accept\n"
                ));
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ct state established,related ct direction reply ip6 daddr @egress_private6 accept\n"
                ));
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip daddr @egress_private4 drop\n"
                ));
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip6 daddr @egress_private6 drop\n"
                ));
            }
        }
        b.push_str("\t}\n");
    }

    if !hops.is_empty() {
        for hook in ["prerouting", "output"] {
            b.push_str(&format!(
                "\tchain hop_{hook} {{\n\t\ttype nat hook {hook} priority -100; policy accept;\n"
            ));
            for h in &hops {
                b.push_str(&format!(
                    "\t\tfib daddr type local udp dport {}-{} redirect to :{}\n",
                    h.from, h.to, h.port
                ));
            }
            b.push_str("\t}\n");
        }
    }
    b.push_str("}\n");
    Ok(b)
}

/// Render a temporary, self-contained egress guard table for the
/// configuration-check/probe phase. Checks run before the normal
/// kernel nft table is swapped in, so a malicious/invalid kernel config
/// (e.g. sing-box remote rule_set.url) could otherwise make the new
/// kernel uid reach metadata/loopback/private addresses during
/// `check`. This table is installed under its own name for the check
/// window and removed immediately afterwards.
pub fn render_check_egress_guard(
    uid: u32,
    allow_private: bool,
    dns_servers: &[IpAddr],
) -> Result<String> {
    if uid == 0 {
        bail!("校验期间出网守卫 uid 不能为 0");
    }
    let mut b = String::new();
    b.push_str("table inet flyx_check_guard {}\ndelete table inet flyx_check_guard\n");
    b.push_str("table inet flyx_check_guard {\n");
    let split = |cidrs: &[&str]| -> (Vec<String>, Vec<String>) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for c in cidrs {
            if c.contains(':') {
                v6.push(c.to_string());
            } else {
                v4.push(c.to_string());
            }
        }
        (v4, v6)
    };
    let (always4, always6) = split(ALWAYS_FORBIDDEN_CIDRS);
    write_set(&mut b, "check_always4", "ipv4_addr", &always4);
    write_set(&mut b, "check_always6", "ipv6_addr", &always6);
    if !allow_private {
        let (priv4, priv6) = split(PRIVATE_CIDRS);
        write_set(&mut b, "check_private4", "ipv4_addr", &priv4);
        write_set(&mut b, "check_private6", "ipv6_addr", &priv6);
    }
    let mut dns_v4: Vec<String> = dns_servers
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4.to_string()),
            _ => None,
        })
        .collect();
    let mut dns_v6: Vec<String> = dns_servers
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(v6) if !v6.is_unspecified() => Some(v6.to_string()),
            _ => None,
        })
        .collect();
    dns_v4.sort();
    dns_v4.dedup();
    dns_v6.sort();
    dns_v6.dedup();
    b.push_str("\tchain output {\n\t\ttype filter hook output priority -170; policy accept;\n");
    // Local DNS stub (127.0.0.53) on port 53 only.
    for proto in ["udp", "tcp"] {
        b.push_str(&format!(
            "\t\tmeta skuid {uid} ip daddr 127.0.0.0/8 {proto} dport 53 accept\n"
        ));
        b.push_str(&format!(
            "\t\tmeta skuid {uid} ip6 daddr ::1 {proto} dport 53 accept\n"
        ));
    }
    if !dns_v4.is_empty() {
        let set = dns_v4.join(", ");
        b.push_str(&format!(
            "\t\tmeta skuid {uid} ip daddr {{ {set} }} udp dport 53 accept\n"
        ));
        b.push_str(&format!(
            "\t\tmeta skuid {uid} ip daddr {{ {set} }} tcp dport 53 accept\n"
        ));
    }
    if !dns_v6.is_empty() {
        let set = dns_v6.join(", ");
        b.push_str(&format!(
            "\t\tmeta skuid {uid} ip6 daddr {{ {set} }} udp dport 53 accept\n"
        ));
        b.push_str(&format!(
            "\t\tmeta skuid {uid} ip6 daddr {{ {set} }} tcp dport 53 accept\n"
        ));
    }
    b.push_str(&format!(
        "\t\tmeta skuid {uid} ip daddr @check_always4 drop\n"
    ));
    b.push_str(&format!(
        "\t\tmeta skuid {uid} ip6 daddr @check_always6 drop\n"
    ));
    if !allow_private {
        b.push_str(&format!(
            "\t\tmeta skuid {uid} ip daddr @check_private4 drop\n"
        ));
        b.push_str(&format!(
            "\t\tmeta skuid {uid} ip6 daddr @check_private6 drop\n"
        ));
    }
    b.push_str("\t}\n}\n");
    Ok(b)
}

fn limit_spec(mbps: i32) -> String {
    let rate = (mbps as i64) * 125_000;
    let burst = (rate / 5).max(65_536);
    format!("rate over {rate} bytes/second burst {burst} bytes")
}

fn write_set(b: &mut String, name: &str, typ: &str, elems: &[String]) {
    b.push_str(&format!(
        "\tset {name} {{\n\t\ttype {typ}\n\t\tflags interval\n\t\tauto-merge\n"
    ));
    if !elems.is_empty() {
        b.push_str(&format!("\t\telements = {{ {} }}\n", elems.join(", ")));
    }
    b.push_str("\t}\n");
}

fn normalize_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let s = raw.trim();
    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        let ip: IpAddr = ip_str.trim().parse().ok()?;
        let prefix: u8 = prefix_str.trim().parse().ok()?;
        match ip {
            IpAddr::V4(v4) if prefix <= 32 => {
                let masked = if prefix == 0 {
                    Ipv4Addr::UNSPECIFIED
                } else {
                    Ipv4Addr::from(u32::from(v4) & (!0u32 << (32 - prefix)))
                };
                Some((IpAddr::V4(masked), prefix))
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let masked = if prefix == 0 {
                    Ipv6Addr::UNSPECIFIED
                } else {
                    Ipv6Addr::from(u128::from(v6) & (!0u128 << (128 - prefix)))
                };
                Some((IpAddr::V6(masked), prefix))
            }
            _ => None,
        }
    } else {
        let ip: IpAddr = s.parse().ok()?;
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        Some((ip, prefix))
    }
}

pub fn parse_kernel_counter_listing(raw: &str) -> Vec<KernelCounter> {
    let mut counters = Vec::new();
    let mut cur_counter = String::new();

    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        if fields[0] == "counter" && fields.len() >= 2 && fields[1] != "{" {
            cur_counter = fields[1].trim_matches('"').to_string();
        }
        if !cur_counter.is_empty() {
            for i in 0..fields.len().saturating_sub(1) {
                if fields[i] == "bytes" {
                    let val_str = fields[i + 1].trim_end_matches('}');
                    match val_str.parse::<i64>() {
                        Ok(bytes) => {
                            let parts: Vec<&str> = cur_counter.split('_').collect();
                            let parsed = if parts.len() == 3
                                && (parts[0] == "in" || parts[0] == "out")
                            {
                                parts[1].parse::<i64>().ok().map(|inbound_id| {
                                    KernelCounter {
                                        inbound_id,
                                        proto: parts[2].to_string(),
                                        dir: parts[0].to_string(),
                                        bytes,
                                    }
                                })
                            } else {
                                None
                            };
                            match parsed {
                                Some(c) => counters.push(c),
                                None => warn!(
                                    counter = %cur_counter,
                                    "dropping kernel counter with malformed name"
                                ),
                            }
                        }
                        Err(_) => warn!(
                            counter = %cur_counter,
                            value = %val_str,
                            "dropping kernel counter with unparsable bytes value"
                        ),
                    }
                    cur_counter.clear();
                    break;
                }
            }
        }
        if fields.contains(&"}") || line.trim_end().ends_with('}') {
            cur_counter.clear();
        }
    }
    counters
}

fn random_epoch() -> String {
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|v| format!("{v:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_and_parse_kernel_nft() {
        let ports = vec![KernelPort {
            inbound_id: 7,
            port: 8443,
            network: "tcp,udp".into(),
            allow: Some(vec!["1.2.3.4/32".into()]),
            hop_from: 20000,
            hop_to: 30000,
            limit_up_mbps: 100,
            limit_down_mbps: 200,
        }];
        let script = render_kernel_nft_script(&ports).unwrap();
        assert!(script.contains("counter in_7_tcp {}"));
        assert!(script.contains("counter out_7_udp {}"));
        // Per-user metering moved to the kernel stats API; the old
        // SO_MARK counters must be gone.
        assert!(!script.contains("uup_"));
        assert!(!script.contains("ct mark"));
        assert!(script.contains("limit rl_up_7"));
        assert!(script.contains("udp dport 20000-30000 redirect to :8443"));

        let listing = "table inet flyx_kernel {\n\tcounter in_7_tcp {\n\t\tpackets 3 bytes 1200\n\t}\n}\n";
        let c = parse_kernel_counter_listing(listing);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].inbound_id, 7);
        assert_eq!(c[0].bytes, 1200);
    }

    fn base_port() -> KernelPort {
        KernelPort {
            inbound_id: 9,
            port: 8443,
            network: "tcp".into(),
            allow: None,
            hop_from: 0,
            hop_to: 0,
            limit_up_mbps: 0,
            limit_down_mbps: 0,
        }
    }

    #[test]
    fn dedups_counters_and_masks_cidr() {
        let mut first = base_port();
        first.allow = Some(vec!["192.168.1.5/24".into()]);
        let mut second = base_port();
        second.port = 8444;
        let mut third = base_port();
        third.inbound_id = 10;
        third.port = 9443;
        let ports = vec![first, second, third];
        let script = render_kernel_nft_script(&ports).unwrap();
        assert_eq!(script.matches("counter in_9_tcp {}").count(), 1);
        assert!(script.contains("192.168.1.0/24"));
        assert!(!script.contains("allow4_10"));
        assert!(!script.contains("ip saddr != @allow4_10 drop"));

        let single_line = "table inet flyx_kernel {\n\tcounter in_9_tcp { packets 2 bytes 4096 }\n}\n";
        let c = parse_kernel_counter_listing(single_line);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].inbound_id, 9);
        assert_eq!(c[0].bytes, 4096);
    }

    #[test]
    fn rejects_empty_or_invalid_allow() {
        // Empty allow-list must not degrade to "no guard".
        let mut p = base_port();
        p.allow = Some(vec![]);
        assert!(render_kernel_nft_script(&[p]).is_err());

        // All entries unparsable.
        let mut p = base_port();
        p.allow = Some(vec!["not-an-ip".into(), "999.1.1.1/32".into()]);
        assert!(render_kernel_nft_script(&[p]).is_err());

        // One bad entry among valid ones rejects the whole sync.
        let mut p = base_port();
        p.allow = Some(vec!["1.2.3.4/32".into(), "bogus".into()]);
        assert!(render_kernel_nft_script(&[p]).is_err());

        // Empty allow on a sibling entry rejects even if another entry of the
        // same inbound has a valid allow-list.
        let mut good = base_port();
        good.allow = Some(vec!["1.2.3.4/32".into()]);
        let mut bad = base_port();
        bad.port = 8444;
        bad.allow = Some(vec![]);
        assert!(render_kernel_nft_script(&[good, bad]).is_err());
    }

    #[test]
    fn rejects_overly_broad_allow() {
        for cidr in ["0.0.0.0/0", "::/0", "1.2.3.4/0"] {
            let mut p = base_port();
            p.allow = Some(vec![cidr.into()]);
            assert!(
                render_kernel_nft_script(&[p]).is_err(),
                "expected {cidr} to be rejected"
            );
        }
        // Narrow prefixes still render.
        let mut p = base_port();
        p.allow = Some(vec!["0.0.0.0/1".into(), "::1/128".into()]);
        assert!(render_kernel_nft_script(&[p]).is_ok());
    }

    #[test]
    fn rejects_invalid_network() {
        for network in ["all", "", "tcp,,udp", "tcp,icmp", "tcp/udp", ","] {
            let mut p = base_port();
            p.network = network.into();
            assert!(
                render_kernel_nft_script(&[p]).is_err(),
                "expected network {network:?} to be rejected"
            );
        }
        let mut p = base_port();
        p.network = "TCP, udp".into();
        let script = render_kernel_nft_script(&[p]).unwrap();
        assert!(script.contains("counter in_9_tcp {}"));
        assert!(script.contains("counter in_9_udp {}"));
    }

    #[test]
    fn rejects_protected_entry_with_invalid_identity() {
        let mut p = base_port();
        p.inbound_id = 0;
        p.allow = Some(vec!["1.2.3.4/32".into()]);
        assert!(render_kernel_nft_script(&[p]).is_err());

        let mut p = base_port();
        p.port = 0;
        p.limit_up_mbps = 100;
        assert!(render_kernel_nft_script(&[p]).is_err());

        let mut p = base_port();
        p.inbound_id = -1;
        p.hop_from = 20000;
        p.hop_to = 30000;
        assert!(render_kernel_nft_script(&[p]).is_err());

        // Unprotected entry with invalid identity is still just skipped.
        let mut p = base_port();
        p.inbound_id = 0;
        let script = render_kernel_nft_script(&[p]).unwrap();
        assert!(!script.contains("counter in_0_tcp"));
    }

    #[test]
    fn rejects_unbounded_or_overlapping_hop() {
        let mut p = base_port();
        p.inbound_id = 1;
        p.port = 443;
        p.hop_from = 1024;
        p.hop_to = 65535;
        assert!(validate_kernel_ports(&[p.clone()]).is_err());
        p.hop_from = 80;
        p.hop_to = 2000;
        assert!(validate_kernel_ports(&[p.clone()]).is_err());
        // Hop range swallowing another inbound's port.
        p.hop_from = 20000;
        p.hop_to = 30000;
        let mut other = base_port();
        other.inbound_id = 2;
        other.port = 25000;
        assert!(validate_kernel_ports(&[p.clone(), other]).is_err());
        // Same inbound on two ports: allowlist applies per port only.
        let mut dup = base_port();
        dup.inbound_id = 1;
        dup.port = 8443;
        dup.allow = Some(vec!["203.0.113.0/24".into()]);
        let script = render_kernel_nft_script(&[p, dup]).unwrap();
        assert!(script.contains("allow4_1_8443"));
        assert!(!script.contains("allow4_1_443"));
    }

    #[test]
    fn rejects_invalid_hop_and_negative_limit() {
        for (from, to) in [(20000, 0), (0, 30000), (30000, 20000), (20000, 20000)] {
            let mut p = base_port();
            p.hop_from = from;
            p.hop_to = to;
            assert!(
                render_kernel_nft_script(&[p]).is_err(),
                "expected hop {from}-{to} to be rejected"
            );
        }
        let mut p = base_port();
        p.limit_down_mbps = -1;
        assert!(render_kernel_nft_script(&[p]).is_err());
    }

    #[test]
    fn protection_detection() {
        assert!(!port_requires_protection(&base_port()));
        assert!(!ports_require_protection(&[base_port()]));

        let mut p = base_port();
        p.allow = Some(vec![]);
        assert!(port_requires_protection(&p));

        let mut p = base_port();
        p.limit_up_mbps = 1;
        assert!(port_requires_protection(&p));

        let mut p = base_port();
        p.hop_from = 20000;
        assert!(port_requires_protection(&p));
    }

    struct FailingExecutor;
    impl NftCommandExecutor for FailingExecutor {
        fn run<'a>(
            &'a self,
            stdin: Option<&'a str>,
            _args: &'a [&'a str],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>,
        > {
            Box::pin(async { bail!("nft: simulated failure") })
        }
    }

    #[test]
    fn egress_guard_script() {
        let guard = EgressGuard {
            uids: vec![61100],
            allow_private: false,
            stats_ports: vec![29100],
            dns_servers: vec![
                "100.100.2.138".parse().unwrap(),
                "169.254.169.253".parse().unwrap(),
                "fd00::53".parse().unwrap(),
            ],
        };
        let script = render_kernel_nft_script_with_egress(&[], &guard).unwrap();
        assert!(script.contains("169.254.0.0/16"));
        assert!(script.contains("100.64.0.0/10"));
        assert!(script.contains("meta skuid 61100 ip daddr @egress_always4 drop"));
        assert!(script.contains("meta skuid 61100 ip6 daddr @egress_always6 drop"));
        assert!(script.contains("@egress_private4"));
        // Replies to inbound connections from private IX/VPC peers are accepted
        // before the private drop, while new outbound connections remain dropped.
        assert!(script.contains(
            "meta skuid 61100 ct state established,related ct direction reply ip daddr @egress_private4 accept"
        ));
        assert!(script.contains(
            "meta skuid 61100 ct state established,related ct direction reply ip6 daddr @egress_private6 accept"
        ));
        assert!(
            script.find("ct direction reply ip daddr @egress_private4 accept").unwrap()
                < script.find("meta skuid 61100 ip daddr @egress_private4 drop").unwrap()
        );
        assert!(
            script.find("ct direction reply ip6 daddr @egress_private6 accept").unwrap()
                < script.find("meta skuid 61100 ip6 daddr @egress_private6 drop").unwrap()
        );
        assert!(script.find("127.0.0.0/8").unwrap() < script.find("@egress_always4 drop").unwrap());
        // Host VPC/CGNAT/link-local DNS resolvers allowed ONLY on port 53 before the drop rules.
        assert!(script.contains("meta skuid 61100 ip daddr { 100.100.2.138, 169.254.169.253 } udp dport 53 accept"));
        assert!(script.contains("meta skuid 61100 ip daddr { 100.100.2.138, 169.254.169.253 } tcp dport 53 accept"));
        assert!(script.contains("meta skuid 61100 ip6 daddr { fd00::53 } udp dport 53 accept"));
        assert!(script.find("100.100.2.138").unwrap() < script.find("@egress_always4 drop").unwrap());
        // Stats port: non-loopback input dropped, kernel replies
        // from the stats port excepted from the egress drop.
        assert!(script.contains("chain egress_guard"));
        assert!(script.contains("tcp dport 29100 ip saddr != 127.0.0.0/8 drop"));
        assert!(script.contains("ct state established,related tcp sport 29100 accept"));
        assert!(!script.contains("udp sport 29100"));
        let open = EgressGuard { uids: vec![61100], allow_private: true, stats_ports: vec![], dns_servers: vec![] };
        let script = render_kernel_nft_script_with_egress(&[], &open).unwrap();
        assert!(!script.contains("egress_private"));
        assert!(script.contains("@egress_always4 drop"));
        let script = render_kernel_nft_script(&[]).unwrap();
        assert!(!script.contains("egress_"));
    }

    #[test]
    fn parse_resolv_conf_extracts_cloud_dns_and_skips_loopback() {
        let content = r#"
# Alibaba Cloud VPC DNS
nameserver 100.100.2.136
nameserver 100.100.2.138 # secondary
nameserver 127.0.0.53
nameserver ::1
nameserver 0.0.0.0
nameserver fe80::1%eth0
nameserver 100.100.2.136
search localdomain
"#;
        let parsed = parse_resolv_conf_nameservers(content);
        assert_eq!(
            parsed,
            vec![
                "100.100.2.136".parse::<IpAddr>().unwrap(),
                "100.100.2.138".parse::<IpAddr>().unwrap(),
                "fe80::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn sync_rejects_invalid_allow_without_calling_nft() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-nft-kernel-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mgr = KernelNftManager::with_executor(&dir, Arc::new(FailingExecutor));

        let mut p = base_port();
        p.allow = Some(vec![]);
        let err = mgr.sync(&[p]).await.unwrap_err();
        assert!(err.to_string().contains("白名单"), "unexpected error: {err}");

        // Valid input reaches the executor and surfaces its failure.
        let mut p = base_port();
        p.allow = Some(vec!["1.2.3.4/32".into()]);
        let err = mgr.sync(&[p]).await.unwrap_err();
        assert!(err.to_string().contains("nftables 不可用"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn egress_guard_identity_validated() {
        let bad_uid = EgressGuard { uids: vec![0], allow_private: false, stats_ports: vec![], dns_servers: vec![] };
        assert!(render_kernel_nft_script_with_egress(&[], &bad_uid).is_err());
        let bad_port = EgressGuard { uids: vec![61100], allow_private: false, stats_ports: vec![0], dns_servers: vec![] };
        assert!(render_kernel_nft_script_with_egress(&[], &bad_port).is_err());
    }

    #[test]
    fn merge_and_settle_kernel_counters_monotonic() {
        let raw = |bytes: i64| {
            vec![KernelCounter {
                inbound_id: 7,
                proto: "tcp".into(),
                dir: "in".into(),
                bytes,
            }]
        };
        let mut counters = BTreeMap::new();
        let (samples, changed, _) = merge_kernel_counters(&mut counters, &raw(1000));
        assert_eq!(samples[0].bytes, 1000);
        assert!(changed);
        // Re-apply flush: settle captured 1200, raw restarts at 50.
        settle_kernel_counters(&mut counters, &raw(1200));
        let (samples, _, _) = merge_kernel_counters(&mut counters, &raw(50));
        assert_eq!(samples[0].bytes, 1250);
        // Counter vanishes (remove): settled-only total still emitted.
        settle_kernel_counters(&mut counters, &raw(80));
        let (samples, _, _) = merge_kernel_counters(&mut counters, &[]);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].bytes, 1280);
        // Capture missing entirely: last_raw settles, history kept.
        let mut counters = BTreeMap::new();
        let _ = merge_kernel_counters(&mut counters, &raw(500));
        settle_kernel_counters(&mut counters, &[]);
        let (samples, _, _) = merge_kernel_counters(&mut counters, &[]);
        assert_eq!(samples[0].bytes, 500);
    }

    struct CounterExecutor {
        bytes: std::sync::Mutex<i64>,
        table: std::sync::Mutex<bool>,
        flushed: std::sync::Mutex<bool>,
        applies: std::sync::Mutex<usize>,
        script: std::sync::Mutex<String>,
        list_error: std::sync::Mutex<Option<String>>,
    }
    impl NftCommandExecutor for CounterExecutor {
        fn run<'a>(
            &'a self,
            stdin: Option<&'a str>,
            args: &'a [&'a str],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>,
        > {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let stdin = stdin.map(|s| s.to_string());
            Box::pin(async move {
                match args.iter().map(|s| s.as_str()).collect::<Vec<_>>().as_slice() {
                    ["list", "tables"] => Ok(String::new()),
                    ["list", "table", "inet", "flyx_kernel"] => {
                        if let Some(e) = self.list_error.lock().unwrap().clone() {
                            bail!("{e}")
                        } else if !*self.table.lock().unwrap() {
                            bail!("Error: No such file or directory")
                        } else if *self.flushed.lock().unwrap() {
                            Ok("table inet flyx_kernel {\n}\n".into())
                        } else {
                            Ok(self.script.lock().unwrap().clone())
                        }
                    }
                    ["list", "counters", "table", "inet", "flyx_kernel"] => {
                        if !*self.table.lock().unwrap() {
                            bail!("Error: No such file or directory");
                        }
                        let bytes = *self.bytes.lock().unwrap();
                        Ok(format!(
                            "table inet flyx_kernel {{\n\tcounter in_9_tcp {{\n\t\tpackets 1 bytes {bytes}\n\t}}\n}}\n"
                        ))
                    }
                    ["delete", "table", "inet", "flyx_kernel"] => {
                        *self.table.lock().unwrap() = false;
                        Ok(String::new())
                    }
                    ["-f", "-"] => {
                        if let Some(script) = stdin {
                            *self.script.lock().unwrap() = script;
                        }
                        *self.table.lock().unwrap() = true;
                        *self.flushed.lock().unwrap() = false;
                        *self.applies.lock().unwrap() += 1;
                        Ok(String::new())
                    }
                    other => bail!("unexpected nft args: {other:?}"),
                }
            })
        }
    }

    #[tokio::test]
    async fn sync_and_remove_settle_counter_tail() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-nft-kernel-settle-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exec = Arc::new(CounterExecutor {
            bytes: std::sync::Mutex::new(0),
            table: std::sync::Mutex::new(false),
            flushed: std::sync::Mutex::new(false),
            applies: std::sync::Mutex::new(0),
            script: std::sync::Mutex::new(String::new()),
            list_error: std::sync::Mutex::new(None),
        });
        let mgr = KernelNftManager::with_executor(&dir, exec.clone());
        mgr.sync(&[base_port()]).await.unwrap();
        *exec.bytes.lock().unwrap() = 1000;
        let (counters, _, available, _) = mgr.read_counters().await;
        assert!(available);
        assert_eq!(counters[0].bytes, 1000);

        // Config change re-applies (table recreated, raw restarts):
        // tail 1000->1200 settles, new raw 50 reports 1250.
        *exec.bytes.lock().unwrap() = 1200;
        let mut changed = base_port();
        changed.port = 8444;
        mgr.sync(&[changed]).await.unwrap();
        *exec.bytes.lock().unwrap() = 50;
        let (counters, _, _, _) = mgr.read_counters().await;
        assert_eq!(counters[0].bytes, 1250);

        // Remove settles the final tail; read still reports it.
        *exec.bytes.lock().unwrap() = 80;
        mgr.remove().await.unwrap();
        let (counters, _, available, _) = mgr.read_counters().await;
        assert!(available);
        assert_eq!(counters.len(), 1);
        assert_eq!(counters[0].bytes, 1280);

        // Restart: persisted offsets survive.
        let mgr2 = KernelNftManager::with_executor(&dir, exec.clone());
        let (counters, _, _, _) = mgr2.read_counters().await;
        assert_eq!(counters[0].bytes, 1280);
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn mieru_interval_rule_covers_whole_range_with_shared_limit() {
        let mut p = base_port();
        p.port = 15000;
        p.network = "tcp@10000-20000".into();
        p.allow = Some(vec!["203.0.113.0/24".into()]);
        p.limit_up_mbps = 100;
        p.limit_down_mbps = 200;
        let script = render_kernel_nft_script(&[p]).unwrap();
        // One interval rule per direction covers every port mita
        // listens on; guard and limit cannot be bypassed off-main-port.
        assert!(script.contains("tcp dport 10000-20000 ip saddr != @allow4_9_10000_20000 drop"), "{script}");
        assert!(script.contains("tcp dport 10000-20000 limit name \"rl_up_9\" drop"));
        assert!(script.contains("tcp sport 10000-20000 limit name \"rl_down_9\" drop"));
        assert!(script.contains("tcp dport 10000-20000 counter name in_9_tcp"));
        assert_eq!(script.matches("limit rl_up_9 {").count(), 1);

        // Expanded multi-port entries of one inbound (older panel)
        // also share a single limit object.
        let mut a = base_port();
        a.limit_up_mbps = 100;
        let mut b = base_port();
        b.port = 8444;
        b.limit_up_mbps = 100;
        let script = render_kernel_nft_script(&[a, b]).unwrap();
        assert_eq!(script.matches("limit rl_up_9 {").count(), 1, "{script}");
        assert_eq!(script.matches("limit name \"rl_up_9\"").count(), 2);
    }

    #[test]
    fn rejects_invalid_interval_entries() {
        for network in [
            "tcp@20000-10000",
            "tcp@0-10000",
            "tcp@10000-65536",
            "tcp@1000-20000",   // span > 16384
            "tcp@20000-30000",  // main port 8443 outside interval
            "tcp@10000",
            "sctp@10000-20000",
        ] {
            let mut p = base_port();
            p.network = network.into();
            assert!(
                render_kernel_nft_script(&[p]).is_err(),
                "expected network {network:?} to be rejected"
            );
        }
        // Interval + hop conflict.
        let mut p = base_port();
        p.port = 15000;
        p.network = "udp@10000-20000".into();
        p.hop_from = 30000;
        p.hop_to = 31000;
        assert!(validate_kernel_ports(&[p]).is_err());
        // Interval overlapping another inbound's same-protocol port.
        let mut p = base_port();
        p.port = 15000;
        p.network = "tcp@10000-20000".into();
        let mut other = base_port();
        other.inbound_id = 10;
        other.port = 16000;
        assert!(validate_kernel_ports(&[p.clone(), other.clone()]).is_err());
        // Different protocol on an in-range port is fine.
        other.network = "udp".into();
        assert!(validate_kernel_ports(&[p, other]).is_ok());
    }

    #[tokio::test]
    async fn signature_skip_requires_nonempty_table_and_read_heals_flush() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-nft-kernel-heal-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exec = Arc::new(CounterExecutor {
            bytes: std::sync::Mutex::new(0),
            table: std::sync::Mutex::new(false),
            flushed: std::sync::Mutex::new(false),
            applies: std::sync::Mutex::new(0),
            script: std::sync::Mutex::new(String::new()),
            list_error: std::sync::Mutex::new(None),
        });
        let mgr = KernelNftManager::with_executor(&dir, exec.clone());
        let mut p = base_port();
        p.allow = Some(vec!["203.0.113.0/24".into()]);
        mgr.sync(&[p.clone()]).await.unwrap();
        assert_eq!(*exec.applies.lock().unwrap(), 1);
        assert!(mgr.applied_protection().await);
        // Same signature + healthy table: skipped.
        mgr.sync(&[p.clone()]).await.unwrap();
        assert_eq!(*exec.applies.lock().unwrap(), 1);
        // Same signature but externally flushed empty: must re-apply.
        *exec.flushed.lock().unwrap() = true;
        mgr.sync(&[p]).await.unwrap();
        assert_eq!(*exec.applies.lock().unwrap(), 2);
        // Flush again: telemetry read_counters self-heals.
        *exec.flushed.lock().unwrap() = true;
        let _ = mgr.read_counters().await;
        assert_eq!(*exec.applies.lock().unwrap(), 3);
        assert!(!*exec.flushed.lock().unwrap());
        // Flush again: the panel-independent periodic reconcile
        // self-heals without any counter read.
        *exec.flushed.lock().unwrap() = true;
        mgr.mu.lock().await.last_heal_attempt = None;
        mgr.reconcile_periodic().await;
        assert_eq!(*exec.applies.lock().unwrap(), 4);
        assert!(!*exec.flushed.lock().unwrap());
        // Remove clears protection state.
        mgr.remove().await.unwrap();
        assert!(!mgr.applied_protection().await);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    async fn remove_permission_failure_keeps_applied_state() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-nft-kernel-perm-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exec = Arc::new(CounterExecutor {
            bytes: std::sync::Mutex::new(0),
            table: std::sync::Mutex::new(false),
            flushed: std::sync::Mutex::new(false),
            applies: std::sync::Mutex::new(0),
            script: std::sync::Mutex::new(String::new()),
            list_error: std::sync::Mutex::new(None),
        });
        let mgr = KernelNftManager::with_executor(&dir, exec.clone());
        let mut p = base_port();
        p.allow = Some(vec!["203.0.113.0/24".into()]);
        mgr.sync(&[p]).await.unwrap();
        assert!(mgr.applied_protection().await);
        *exec.list_error.lock().unwrap() = Some("Error: Operation not permitted".into());
        assert!(mgr.remove().await.is_err());
        assert!(
            mgr.applied_protection().await,
            "applied protection must survive a permission-failed remove"
        );
        *exec.list_error.lock().unwrap() = None;
        mgr.remove().await.unwrap();
        assert!(!mgr.applied_protection().await);
        // Residual table with no desired script is deleted on read,
        // not resurrected.
        *exec.table.lock().unwrap() = true;
        let _ = mgr.read_counters().await;
        assert!(!*exec.table.lock().unwrap(), "residual table deleted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
