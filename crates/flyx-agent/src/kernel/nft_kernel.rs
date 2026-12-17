use crate::config::write_file_atomic;
use crate::nft_forward::{NftCommandExecutor, SystemNftExecutor};
use anyhow::{bail, Result};
use flyx_common::crypto::sha256_hex;
use flyx_common::netsec::{ALWAYS_FORBIDDEN_CIDRS, PRIVATE_CIDRS};
use flyx_common::protocol::{user_mark, KernelCounter, KernelPort, UserCounter, USER_MARK_MAX_ID};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

const KERNEL_NFT_TABLE: &str = "flyx_kernel";
pub const USER_MARK_MAX: i64 = USER_MARK_MAX_ID;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CounterRule {
    inbound_id: i64,
    proto: String,
    port: u16,
}

impl CounterRule {
    fn name(&self, dir: &str) -> String {
        format!("{dir}_{}_{}", self.inbound_id, self.proto)
    }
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
/// per-kernel uid may not reach always-forbidden destinations
/// (metadata/loopback/link-local/CGNAT/reserved), nor RFC1918/ULA
/// unless the agent-local allow_private_targets policy is on. This
/// is the dial-time backstop for every kernel (incl. snell/mieru
/// with no routing layer) and for DNS rebinding: whatever address
/// the kernel resolved, the packet is dropped here. Loopback to
/// local inbound ports (same-node chain) and DNS (53) is excepted.
#[derive(Debug, Clone, Default)]
pub struct EgressGuard {
    pub uids: Vec<u32>,
    pub allow_private: bool,
}

#[derive(Debug, Clone)]
struct HopRule {
    from: u16,
    to: u16,
    port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct NftKernelState {
    signature: String,
    epoch: String,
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

    pub async fn sync(&self, ports: &[KernelPort], users: &[i64]) -> Result<()> {
        self.sync_with_egress(ports, users, &EgressGuard::default())
            .await
    }

    pub async fn sync_with_egress(
        &self,
        ports: &[KernelPort],
        users: &[i64],
        egress: &EgressGuard,
    ) -> Result<()> {
        // Fail-closed: validate/render before touching nftables so an invalid
        // allow-list / network / hop can never silently degrade to "no guard".
        let script = match render_kernel_nft_script_with_egress(ports, users, egress) {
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
        let table_exists = self
            .executor
            .run(None, &["list", "table", "inet", KERNEL_NFT_TABLE])
            .await
            .is_ok();
        let has_rules = !ports.is_empty() || !users.is_empty() || !egress.uids.is_empty();

        if guard.signature == sig && (!has_rules || table_exists) {
            *self.last_error.lock().await = String::new();
            return Ok(());
        }

        if let Err(err) = self.executor.run(Some(&script), &["-f", "-"]).await {
            let msg = err.to_string();
            *self.last_error.lock().await = msg.clone();
            return Err(err);
        }

        *self.last_error.lock().await = String::new();
        guard.signature = sig;
        guard.epoch = random_epoch();
        if let Ok(json) = serde_json::to_string(&*guard) {
            let _ = write_file_atomic(&self.state_path, json.as_bytes());
        }
        Ok(())
    }

    pub async fn remove(&self) -> Result<()> {
        let mut guard = self.mu.lock().await;
        if self
            .executor
            .run(None, &["list", "table", "inet", KERNEL_NFT_TABLE])
            .await
            .is_ok()
        {
            let _ = self
                .executor
                .run(None, &["delete", "table", "inet", KERNEL_NFT_TABLE])
                .await;
        }
        *guard = NftKernelState::default();
        let _ = std::fs::remove_file(&self.state_path);
        Ok(())
    }

    pub async fn read_counters(&self) -> (Vec<KernelCounter>, Vec<UserCounter>, String, bool, String) {
        let epoch = self.mu.lock().await.epoch.clone();
        let last_err = self.last_error.lock().await.clone();
        match self
            .executor
            .run(None, &["list", "counters", "table", "inet", KERNEL_NFT_TABLE])
            .await
        {
            Ok(raw) => {
                let (counters, users) = parse_kernel_counter_listing(&raw);
                (counters, users, epoch, true, String::new())
            }
            Err(err) => {
                let msg = err.to_string();
                if msg.starts_with("nft:")
                    && (msg.contains("No such file") || msg.contains("does not exist"))
                {
                    (Vec::new(), Vec::new(), epoch, true, last_err)
                } else {
                    (Vec::new(), Vec::new(), epoch, false, msg)
                }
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

pub fn ports_require_protection(ports: &[KernelPort]) -> bool {
    ports.iter().any(port_requires_protection)
}

fn parse_network(p: &KernelPort) -> Result<Vec<String>> {
    let mut protos: Vec<String> = Vec::new();
    for raw_proto in p.network.split(',') {
        let proto = raw_proto.trim().to_ascii_lowercase();
        if proto != "tcp" && proto != "udp" {
            bail!(
                "入站 {} 端口 {} 的 network 非法: {:?}（只允许 tcp/udp 逗号分隔）",
                p.inbound_id,
                p.port,
                p.network
            );
        }
        if !protos.contains(&proto) {
            protos.push(proto);
        }
    }
    if protos.is_empty() {
        bail!(
            "入站 {} 端口 {} 的 network 为空（只允许 tcp/udp 逗号分隔）",
            p.inbound_id,
            p.port
        );
    }
    Ok(protos)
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
    }
    // M13 cross-entry checks: hop ranges must not swallow other inbounds'
    // ports or overlap each other, and duplicate entries for one inbound
    // must agree on protection settings instead of silently taking the
    // union of allowlists / max of limits across ports.
    for (i, a) in ports.iter().enumerate() {
        for b in ports.iter().skip(i + 1) {
            if a.inbound_id > 0 && a.inbound_id == b.inbound_id {
                // Same inbound on multiple ports is modeled per
                // (inbound, port) in rendering; no union/max loosening.
                continue;
            }
            if a.hop_from > 0 && b.port >= a.hop_from && b.port <= a.hop_to {
                bail!(
                    "入站 {} 的端口跳跃范围 {}-{} 覆盖入站 {} 的端口 {}",
                    a.inbound_id,
                    a.hop_from,
                    a.hop_to,
                    b.inbound_id,
                    b.port
                );
            }
            if b.hop_from > 0 && a.port >= b.hop_from && a.port <= b.hop_to {
                bail!(
                    "入站 {} 的端口跳跃范围 {}-{} 覆盖入站 {} 的端口 {}",
                    b.inbound_id,
                    b.hop_from,
                    b.hop_to,
                    a.inbound_id,
                    a.port
                );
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
        }
    }
    Ok(())
}

/// Maximum port-hop range width (M13). Hysteria-style hopping typically
/// uses a few thousand ports; 16k is generous without covering the
/// whole ephemeral space.
const MAX_HOP_SPAN: u32 = 16_384;

pub fn render_kernel_nft_script(ports: &[KernelPort], users: &[i64]) -> Result<String> {
    render_kernel_nft_script_with_egress(ports, users, &EgressGuard::default())
}

pub fn render_kernel_nft_script_with_egress(
    ports: &[KernelPort],
    users: &[i64],
    egress: &EgressGuard,
) -> Result<String> {
    validate_kernel_ports(ports)?;

    let mut rules_set = BTreeSet::new();
    let mut guards: BTreeMap<(i64, u16), AllowGuard> = BTreeMap::new();
    let mut limits: BTreeMap<(i64, u16), RateLimit> = BTreeMap::new();
    let mut hops: Vec<HopRule> = Vec::new();

    for p in ports {
        // Entries without protection and without a valid identity carry no
        // rules at all; protected entries were already rejected above.
        if p.inbound_id <= 0 || p.port == 0 {
            continue;
        }
        for proto in parse_network(p)? {
            rules_set.insert(CounterRule {
                inbound_id: p.inbound_id,
                proto,
                port: p.port,
            });
        }
        if let Some(tmp) = parse_allow(p)? {
            let g = guards.entry((p.inbound_id, p.port)).or_default();
            g.v4.extend(tmp.v4);
            g.v6.extend(tmp.v6);
            g.v4.sort();
            g.v4.dedup();
            g.v6.sort();
            g.v6.dedup();
        }
        if p.limit_up_mbps > 0 || p.limit_down_mbps > 0 {
            let l = limits.entry((p.inbound_id, p.port)).or_default();
            // Duplicate entries for the same (inbound, port) take the
            // stricter (smaller) nonzero limit, never the max.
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

    let mut sorted_users: Vec<i64> = users
        .iter()
        .copied()
        .filter(|&id| id > 0 && id <= USER_MARK_MAX)
        .collect();
    sorted_users.sort_unstable();
    sorted_users.dedup();

    let rules: Vec<CounterRule> = rules_set.into_iter().collect();
    let mut counter_decls: BTreeSet<(i64, String)> = BTreeSet::new();
    for r in &rules {
        counter_decls.insert((r.inbound_id, r.proto.clone()));
    }

    let mut b = String::new();
    b.push_str(&format!("table inet {KERNEL_NFT_TABLE} {{}}\n"));
    b.push_str(&format!("delete table inet {KERNEL_NFT_TABLE}\n"));
    if rules.is_empty() && sorted_users.is_empty() && egress.uids.is_empty() {
        return Ok(b);
    }

    b.push_str(&format!("table inet {KERNEL_NFT_TABLE} {{\n"));
    for (inbound_id, proto) in &counter_decls {
        b.push_str(&format!("\tcounter in_{inbound_id}_{proto} {{}}\n"));
        b.push_str(&format!("\tcounter out_{inbound_id}_{proto} {{}}\n"));
    }
    for id in &sorted_users {
        b.push_str(&format!("\tcounter uup_{id} {{}}\n"));
        b.push_str(&format!("\tcounter udown_{id} {{}}\n"));
    }
    for ((id, port), lim) in &limits {
        if lim.up > 0 {
            b.push_str(&format!(
                "\tlimit rl_up_{id}_{port} {{ {} }}\n",
                limit_spec(lim.up)
            ));
        }
        if lim.down > 0 {
            b.push_str(&format!(
                "\tlimit rl_down_{id}_{port} {{ {} }}\n",
                limit_spec(lim.down)
            ));
        }
    }
    for ((id, port), g) in &guards {
        write_set(&mut b, &format!("allow4_{id}_{port}"), "ipv4_addr", &g.v4);
        write_set(&mut b, &format!("allow6_{id}_{port}"), "ipv6_addr", &g.v6);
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
    for r in &rules {
        if guards.contains_key(&(r.inbound_id, r.port)) {
            b.push_str(&format!(
                "\t\tmeta nfproto ipv4 {} dport {} ip saddr != @allow4_{}_{} drop\n",
                r.proto, r.port, r.inbound_id, r.port
            ));
            b.push_str(&format!(
                "\t\tmeta nfproto ipv6 {} dport {} ip6 saddr != @allow6_{}_{} drop\n",
                r.proto, r.port, r.inbound_id, r.port
            ));
        }
    }
    for r in &rules {
        if limits
            .get(&(r.inbound_id, r.port))
            .map(|l| l.up > 0)
            .unwrap_or(false)
        {
            b.push_str(&format!(
                "\t\t{} dport {} limit name \"rl_up_{}_{}\" drop\n",
                r.proto, r.port, r.inbound_id, r.port
            ));
        }
    }
    for r in &rules {
        b.push_str(&format!(
            "\t\t{} dport {} counter name {}\n",
            r.proto,
            r.port,
            r.name("in")
        ));
    }
    for id in &sorted_users {
        let mark = user_mark(*id).unwrap_or(0);
        b.push_str(&format!(
            "\t\tct mark 0x{mark:08x} counter name udown_{id}\n"
        ));
    }
    b.push_str("\t}\n");

    b.push_str("\tchain output {\n\t\ttype filter hook output priority -150; policy accept;\n");
    if !egress.uids.is_empty() {
        // Loopback exceptions first: same-node chain dials local
        // inbound ports, and kernels may use a stub resolver on
        // loopback:53. Everything else forbidden/private is dropped
        // at dial time regardless of kernel routing config.
        let mut local_ports: Vec<u16> = rules.iter().map(|r| r.port).collect();
        local_ports.push(53);
        local_ports.sort_unstable();
        local_ports.dedup();
        let port_set = local_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let mut uids = egress.uids.clone();
        uids.sort_unstable();
        uids.dedup();
        for uid in &uids {
            for proto in ["tcp", "udp"] {
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip daddr 127.0.0.0/8 {proto} dport {{ {port_set} }} accept\n"
                ));
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip6 daddr ::1 {proto} dport {{ {port_set} }} accept\n"
                ));
            }
            b.push_str(&format!(
                "\t\tmeta skuid {uid} ip daddr @egress_always4 drop\n"
            ));
            b.push_str(&format!(
                "\t\tmeta skuid {uid} ip6 daddr @egress_always6 drop\n"
            ));
            if !egress.allow_private {
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip daddr @egress_private4 drop\n"
                ));
                b.push_str(&format!(
                    "\t\tmeta skuid {uid} ip6 daddr @egress_private6 drop\n"
                ));
            }
        }
    }
    for r in &rules {
        if limits
            .get(&(r.inbound_id, r.port))
            .map(|l| l.down > 0)
            .unwrap_or(false)
        {
            b.push_str(&format!(
                "\t\t{} sport {} limit name \"rl_down_{}_{}\" drop\n",
                r.proto, r.port, r.inbound_id, r.port
            ));
        }
    }
    for r in &rules {
        b.push_str(&format!(
            "\t\t{} sport {} counter name {}\n",
            r.proto,
            r.port,
            r.name("out")
        ));
    }
    for id in &sorted_users {
        let mark = user_mark(*id).unwrap_or(0);
        b.push_str(&format!(
            "\t\tmeta mark 0x{mark:08x} ct mark set meta mark counter name uup_{id}\n"
        ));
    }
    b.push_str("\t}\n");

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

pub fn parse_kernel_counter_listing(raw: &str) -> (Vec<KernelCounter>, Vec<UserCounter>) {
    let mut counters = Vec::new();
    let mut users = Vec::new();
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
                    if let Ok(bytes) = val_str.parse::<i64>() {
                        let parts: Vec<&str> = cur_counter.split('_').collect();
                        if parts.len() == 2 && (parts[0] == "uup" || parts[0] == "udown") {
                            if let Ok(id) = parts[1].parse::<i64>() {
                                users.push(UserCounter {
                                    id,
                                    dir: parts[0][1..].to_string(),
                                    bytes,
                                });
                            }
                        } else if parts.len() == 3 && (parts[0] == "in" || parts[0] == "out") {
                            if let Ok(inbound_id) = parts[1].parse::<i64>() {
                                counters.push(KernelCounter {
                                    inbound_id,
                                    proto: parts[2].to_string(),
                                    dir: parts[0].to_string(),
                                    bytes,
                                });
                            }
                        }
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
    (counters, users)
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
        let script = render_kernel_nft_script(&ports, &[5]).unwrap();
        assert!(script.contains("counter in_7_tcp {}"));
        assert!(script.contains("counter out_7_udp {}"));
        assert!(script.contains("counter uup_5 {}"));
        assert!(script.contains("meta mark 0x46000005 ct mark set meta mark counter name uup_5"));
        assert!(script.contains("ct mark 0x46000005 counter name udown_5"));
        // Ids above the old 65535 cap meter exactly via the 24-bit layout.
        let script = render_kernel_nft_script(&ports, &[70000]).unwrap();
        assert!(script.contains("counter uup_70000 {}"));
        assert!(script.contains("meta mark 0x46011170 ct mark set meta mark counter name uup_70000"));
        assert!(script.contains("limit rl_up_7"));
        assert!(script.contains("udp dport 20000-30000 redirect to :8443"));

        let listing = "table inet flyx_kernel {\n\tcounter in_7_tcp {\n\t\tpackets 3 bytes 1200\n\t}\n\tcounter uup_5 {\n\t\tpackets 1 bytes 500\n\t}\n}\n";
        let (c, u) = parse_kernel_counter_listing(listing);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].inbound_id, 7);
        assert_eq!(c[0].bytes, 1200);
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].id, 5);
        assert_eq!(u[0].dir, "up");
        assert_eq!(u[0].bytes, 500);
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
        let script = render_kernel_nft_script(&ports, &[]).unwrap();
        assert_eq!(script.matches("counter in_9_tcp {}").count(), 1);
        assert!(script.contains("192.168.1.0/24"));
        assert!(!script.contains("allow4_10"));
        assert!(!script.contains("ip saddr != @allow4_10 drop"));

        let single_line = "table inet flyx_kernel {\n\tcounter in_9_tcp { packets 2 bytes 4096 }\n}\n";
        let (c, _) = parse_kernel_counter_listing(single_line);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].inbound_id, 9);
        assert_eq!(c[0].bytes, 4096);
    }

    #[test]
    fn rejects_empty_or_invalid_allow() {
        // Empty allow-list must not degrade to "no guard".
        let mut p = base_port();
        p.allow = Some(vec![]);
        assert!(render_kernel_nft_script(&[p], &[]).is_err());

        // All entries unparsable.
        let mut p = base_port();
        p.allow = Some(vec!["not-an-ip".into(), "999.1.1.1/32".into()]);
        assert!(render_kernel_nft_script(&[p], &[]).is_err());

        // One bad entry among valid ones rejects the whole sync.
        let mut p = base_port();
        p.allow = Some(vec!["1.2.3.4/32".into(), "bogus".into()]);
        assert!(render_kernel_nft_script(&[p], &[]).is_err());

        // Empty allow on a sibling entry rejects even if another entry of the
        // same inbound has a valid allow-list.
        let mut good = base_port();
        good.allow = Some(vec!["1.2.3.4/32".into()]);
        let mut bad = base_port();
        bad.port = 8444;
        bad.allow = Some(vec![]);
        assert!(render_kernel_nft_script(&[good, bad], &[]).is_err());
    }

    #[test]
    fn rejects_overly_broad_allow() {
        for cidr in ["0.0.0.0/0", "::/0", "1.2.3.4/0"] {
            let mut p = base_port();
            p.allow = Some(vec![cidr.into()]);
            assert!(
                render_kernel_nft_script(&[p], &[]).is_err(),
                "expected {cidr} to be rejected"
            );
        }
        // Narrow prefixes still render.
        let mut p = base_port();
        p.allow = Some(vec!["0.0.0.0/1".into(), "::1/128".into()]);
        assert!(render_kernel_nft_script(&[p], &[]).is_ok());
    }

    #[test]
    fn rejects_invalid_network() {
        for network in ["all", "", "tcp,,udp", "tcp,icmp", "tcp/udp", ","] {
            let mut p = base_port();
            p.network = network.into();
            assert!(
                render_kernel_nft_script(&[p], &[]).is_err(),
                "expected network {network:?} to be rejected"
            );
        }
        let mut p = base_port();
        p.network = "TCP, udp".into();
        let script = render_kernel_nft_script(&[p], &[]).unwrap();
        assert!(script.contains("counter in_9_tcp {}"));
        assert!(script.contains("counter in_9_udp {}"));
    }

    #[test]
    fn rejects_protected_entry_with_invalid_identity() {
        let mut p = base_port();
        p.inbound_id = 0;
        p.allow = Some(vec!["1.2.3.4/32".into()]);
        assert!(render_kernel_nft_script(&[p], &[]).is_err());

        let mut p = base_port();
        p.port = 0;
        p.limit_up_mbps = 100;
        assert!(render_kernel_nft_script(&[p], &[]).is_err());

        let mut p = base_port();
        p.inbound_id = -1;
        p.hop_from = 20000;
        p.hop_to = 30000;
        assert!(render_kernel_nft_script(&[p], &[]).is_err());

        // Unprotected entry with invalid identity is still just skipped.
        let mut p = base_port();
        p.inbound_id = 0;
        let script = render_kernel_nft_script(&[p], &[]).unwrap();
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
        let script = render_kernel_nft_script(&[p, dup], &[]).unwrap();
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
                render_kernel_nft_script(&[p], &[]).is_err(),
                "expected hop {from}-{to} to be rejected"
            );
        }
        let mut p = base_port();
        p.limit_down_mbps = -1;
        assert!(render_kernel_nft_script(&[p], &[]).is_err());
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
            _stdin: Option<&'a str>,
            _args: &'a [&'a str],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>,
        > {
            Box::pin(async { bail!("nft: simulated failure") })
        }
    }

    #[test]
    fn egress_guard_script() {
        let guard = EgressGuard { uids: vec![61100], allow_private: false };
        let script = render_kernel_nft_script_with_egress(&[], &[], &guard).unwrap();
        assert!(script.contains("169.254.0.0/16"));
        assert!(script.contains("100.64.0.0/10"));
        assert!(script.contains("meta skuid 61100 ip daddr @egress_always4 drop"));
        assert!(script.contains("meta skuid 61100 ip6 daddr @egress_always6 drop"));
        assert!(script.contains("@egress_private4"));
        assert!(script.find("127.0.0.0/8").unwrap() < script.find("@egress_always4 drop").unwrap());
        let open = EgressGuard { uids: vec![61100], allow_private: true };
        let script = render_kernel_nft_script_with_egress(&[], &[], &open).unwrap();
        assert!(!script.contains("egress_private"));
        assert!(script.contains("@egress_always4 drop"));
        let script = render_kernel_nft_script(&[], &[]).unwrap();
        assert!(!script.contains("egress_"));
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
        let err = mgr.sync(&[p], &[]).await.unwrap_err();
        assert!(err.to_string().contains("白名单"), "unexpected error: {err}");

        // Valid input reaches the executor and surfaces its failure.
        let mut p = base_port();
        p.allow = Some(vec!["1.2.3.4/32".into()]);
        let err = mgr.sync(&[p], &[]).await.unwrap_err();
        assert!(err.to_string().contains("nftables 不可用"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
