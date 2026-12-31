use crate::crypto::sha256_hex;
use crate::firewall::{dedup_non_overlapping_v4, dedup_non_overlapping_v6};
use crate::protocol::{
    normalized_strategy, NftCounterSample, NftForwardPlan, NftForwardRule, STRATEGY_FIFO,
    STRATEGY_RAND, STRATEGY_ROUND,
};
use anyhow::{anyhow, bail, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

pub const COUNTER_DIR_DNAT: &str = "dnat";
pub const COUNTER_DIR_TO_TARGET: &str = "to-target";
pub const COUNTER_DIR_FROM_TARGET: &str = "from-target";
pub const FLYX_DNAT_MARK: &str = "0x464c5958";

pub const QUOTA_TABLE_SCRIPT: &str = r#"table inet flyx_quota {
    set blocked_ports { type inet_service; }
    chain incoming {
        type filter hook prerouting priority -110; policy accept;
        fib daddr type local meta l4proto { tcp, udp } th dport @blocked_ports drop
    }
    chain transit {
        type filter hook forward priority -10; policy accept;
        ct status dnat meta l4proto { tcp, udp } ct original proto-dst @blocked_ports drop
    }
    chain outgoing {
        type filter hook output priority -10; policy accept;
        ct status dnat meta l4proto { tcp, udp } ct original proto-dst @blocked_ports drop
    }
}
"#;

/// Upper bound on rules in one NftForwardApply. The 4 MiB WS message cap
/// alone would allow ~20k rules; 4096 is far above realistic per-node
/// forward counts while keeping render/DNS work bounded.
pub const MAX_NFT_FORWARD_RULES: usize = 4096;

/// Upper bound on landing targets per forward (multi-target strategy).
pub const MAX_FORWARD_TARGETS: usize = 8;

/// Upper bound on allowed-source entries per forward rule (previous
/// hop's registered addresses). Far above realistic multi-IP nodes
/// while keeping the rendered saddr set bounded.
pub const MAX_ALLOWED_SOURCES: usize = 128;

/// Parse one allowed-source entry (IP literal or CIDR) into
/// `(network address, prefix)`. IPv4-mapped IPv6 collapses to IPv4,
/// host bits are masked off, a full-length prefix means a plain IP.
/// `/0` is rejected: it would silently allow every source, which is
/// never a node's registered address.
fn parse_allowed_source(raw: &str) -> Option<(IpAddr, Option<u32>)> {
    let v = raw.trim();
    if v.is_empty() || v.len() > 64 {
        return None;
    }
    // Accept bracketed IPv6, with or without a prefix: [::1], [2001:db8::]/32.
    let v = if let Some(rest) = v.strip_prefix('[') {
        let (inner, tail) = rest.split_once(']')?;
        if tail.is_empty() {
            inner.to_string()
        } else if let Some(prefix) = tail.strip_prefix('/') {
            format!("{inner}/{prefix}")
        } else {
            return None;
        }
    } else {
        v.to_string()
    };
    let (addr_raw, prefix_raw) = match v.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (v.as_str(), None),
    };
    let mut ip: IpAddr = addr_raw.parse().ok()?;
    let mut prefix: Option<u32> = match prefix_raw {
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p.parse().ok()?)
        }
        None => None,
    };
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            ip = IpAddr::V4(v4);
            if let Some(p) = prefix {
                // ::ffff:a.b.c.d/120 == a.b.c.d/24; anything shorter
                // spans beyond the mapped range and is not a v4 net.
                prefix = Some(p.checked_sub(96)?);
            }
        }
    }
    let max_prefix = if ip.is_ipv6() { 128 } else { 32 };
    match prefix {
        None => Some((ip, None)),
        Some(0) => None,
        Some(p) if p > max_prefix => None,
        Some(p) if p == max_prefix => Some((ip, None)),
        Some(p) => {
            let masked = match ip {
                IpAddr::V4(v4) => {
                    let mask = u32::MAX << (32 - p);
                    IpAddr::V4((u32::from(v4) & mask).into())
                }
                IpAddr::V6(v6) => {
                    let mask = u128::MAX << (128 - p);
                    IpAddr::V6((u128::from(v6) & mask).into())
                }
            };
            Some((masked, Some(p)))
        }
    }
}

/// Canonical string form of an allowed-source entry (`1.2.3.4`,
/// `10.0.0.0/24`, `2001:db8::/32`), or `None` when the entry is not
/// a valid IP/CIDR. The panel builds restriction sets with this so
/// what it sends is exactly what the agent validates and renders.
pub fn normalize_allowed_source(raw: &str) -> Option<String> {
    let (ip, prefix) = parse_allowed_source(raw)?;
    Some(match prefix {
        Some(p) => format!("{ip}/{p}"),
        None => ip.to_string(),
    })
}

/// Is `raw` a valid egress selector: an IP literal (SNAT source) or an
/// interface name the agent resolves to that interface's primary IP?
pub fn valid_egress_selector(raw: &str) -> bool {
    let v = raw.trim();
    if v.is_empty() {
        return true;
    }
    if v.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok() {
        return true;
    }
    v.len() <= 15
        && v != "."
        && v != ".."
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Parse a node listen address: Ok(None) = wildcard (accept any local
/// address), Ok(Some(ip)) = restrict to that destination address.
pub fn parse_listen_addr(raw: &str) -> Result<Option<IpAddr>> {
    match bind_key(raw) {
        Some(v) => Ok(v),
        None => bail!("监听地址不合法: {raw}（应为 IP 或 [::] / 0.0.0.0 通配）"),
    }
}

/// Normalize a protocol list. Empty/invalid input yields an empty vec —
/// never silently widen to tcp+udp (M14). Callers that accept external
/// plans must run `validate_forward_plan` first, which rejects such rules.
pub fn normalized_protocols(protocols: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for proto in protocols {
        let p = proto.trim().to_ascii_lowercase();
        if p == "tcp" || p == "udp" {
            set.insert(p);
        }
    }
    set.into_iter().collect()
}

fn bind_key(bind_ip: &str) -> Option<Option<IpAddr>> {
    // None = invalid, Some(None) = wildcard, Some(Some(ip)) = specific bind
    let b = bind_ip.trim().trim_start_matches('[').trim_end_matches(']');
    if b.is_empty() || b == "0.0.0.0" || b == "::" {
        return Some(None);
    }
    b.parse::<IpAddr>().ok().map(Some)
}

/// Semantic validation for a forward plan (M14/M1/M18). Whole-plan
/// rejection: a partially applied plan would leave panel/agent state
/// divergent, and the panel already surfaces apply errors per node.
pub fn validate_forward_plan(plan: &NftForwardPlan) -> Result<()> {
    if plan.rules.len() > MAX_NFT_FORWARD_RULES {
        bail!(
            "转发规则数量 {} 超过上限 {}",
            plan.rules.len(),
            MAX_NFT_FORWARD_RULES
        );
    }
    if !valid_egress_selector(&plan.egress) {
        bail!("出口网卡/IP 不合法: {}", plan.egress);
    }
    parse_listen_addr(&plan.tcp_listen_addr)?;
    parse_listen_addr(&plan.udp_listen_addr)?;
    let mut seen_ids = BTreeSet::new();
    // (in_port, protocol) -> binds already claimed; wildcard overlaps all.
    let mut claimed: BTreeMap<(u16, String), Vec<Option<IpAddr>>> = BTreeMap::new();
    for rule in &plan.rules {
        if rule.forward_id <= 0 {
            bail!("转发规则 forward_id 必须为正数: {}", rule.forward_id);
        }
        if !seen_ids.insert(rule.forward_id) {
            bail!("转发规则 forward_id 重复: {}", rule.forward_id);
        }
        if rule.in_port == 0 {
            bail!("转发 {} 入口端口不能为 0", rule.forward_id);
        }
        if rule.target_port == 0 {
            bail!("转发 {} 目标端口不能为 0", rule.forward_id);
        }
        if rule.target_host.trim().is_empty() {
            bail!("转发 {} 目标主机不能为空", rule.forward_id);
        }
        if rule.targets.len() > MAX_FORWARD_TARGETS {
            bail!(
                "转发 {} 落地目标数量 {} 超过上限 {}",
                rule.forward_id,
                rule.targets.len(),
                MAX_FORWARD_TARGETS
            );
        }
        for t in &rule.targets {
            if t.host.trim().is_empty() || t.port == 0 {
                bail!("转发 {} 落地目标不合法: {}:{}", rule.forward_id, t.host, t.port);
            }
        }
        let strat = rule.strategy.trim().to_ascii_lowercase();
        if !strat.is_empty() && ![STRATEGY_FIFO, STRATEGY_ROUND, STRATEGY_RAND].contains(&strat.as_str()) {
            bail!("转发 {} 策略不合法: {}", rule.forward_id, rule.strategy);
        }
        let protos = normalized_protocols(&rule.protocols);
        if protos.is_empty() {
            bail!(
                "转发 {} protocols 为空或全部非法: {:?}",
                rule.forward_id,
                rule.protocols
            );
        }
        if protos.len() != rule.protocols.len() {
            // Covers illegal entries and duplicates after normalization.
            bail!(
                "转发 {} protocols 含非法或重复项: {:?}",
                rule.forward_id,
                rule.protocols
            );
        }
        if rule.allowed_sources.len() > MAX_ALLOWED_SOURCES {
            bail!(
                "转发 {} allowed_sources 数量 {} 超过上限 {}",
                rule.forward_id,
                rule.allowed_sources.len(),
                MAX_ALLOWED_SOURCES
            );
        }
        let mut seen_sources = BTreeSet::new();
        for src in &rule.allowed_sources {
            let Some(canon) = normalize_allowed_source(src) else {
                bail!(
                    "转发 {} allowed_sources 含非法 IP/CIDR: {:?}",
                    rule.forward_id,
                    src
                );
            };
            if !seen_sources.insert(canon) {
                bail!(
                    "转发 {} allowed_sources 含重复项: {:?}",
                    rule.forward_id,
                    src
                );
            }
        }
        let bind = bind_key(&rule.bind_ip)
            .ok_or_else(|| anyhow!("转发 {} bind_ip 不合法: {}", rule.forward_id, rule.bind_ip))?;
        for proto in &protos {
            let binds = claimed.entry((rule.in_port, proto.clone())).or_default();
            for existing in binds.iter() {
                if existing.is_none() || bind.is_none() || *existing == bind {
                    bail!(
                        "转发 {} 与已有规则在端口 {}/{} 上冲突 (bind {:?} vs {:?})",
                        rule.forward_id,
                        rule.in_port,
                        proto,
                        bind,
                        existing
                    );
                }
            }
            binds.push(bind);
        }
    }
    Ok(())
}

/// Canonical allowed sources with entries subsumed by a
/// broader CIDR removed (`10.0.0.0/24` + `10.0.0.5`): nft
/// rejects overlapping intervals in one anonymous set
/// (`conflicting intervals`), which used to fail the whole
/// forward-table apply for a config validation accepted.
/// Invalid entries keep their trimmed spelling (validation
/// rejects them before rendering; the hash still changes).
fn canonical_allowed_sources(rule: &NftForwardRule) -> Vec<String> {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    let mut invalid = Vec::new();
    for raw in &rule.allowed_sources {
        match normalize_allowed_source(raw) {
            Some(canon) => {
                if canon.contains(':') {
                    v6.insert(canon);
                } else {
                    v4.insert(canon);
                }
            }
            None => invalid.push(raw.trim().to_string()),
        }
    }
    let mut out = dedup_non_overlapping_v4(v4);
    out.extend(dedup_non_overlapping_v6(v6));
    out.extend(invalid);
    out.sort();
    out.dedup();
    out
}

pub fn rule_hash(rule: &NftForwardRule) -> String {
    let protos = normalized_protocols(&rule.protocols);
    let targets = rule
        .effective_targets()
        .iter()
        .map(|t| format!("{}:{}", t.host.trim(), t.port))
        .collect::<Vec<_>>()
        .join(",");
    // Canonical + sorted + overlap-merged so entry
    // order/spelling/redundant subsumed entries cannot churn
    // the hash, but any real restriction change does.
    let sources = canonical_allowed_sources(rule);
    let raw = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        rule.forward_id,
        rule.in_port,
        rule.bind_ip.trim(),
        targets,
        normalized_strategy(&rule.strategy),
        protos.join(","),
        rule.paused,
        sources.join(",")
    );
    sha256_hex(raw.as_bytes())
}

pub fn plan_hashes(plan: &NftForwardPlan) -> HashMap<i64, String> {
    let mut out = HashMap::with_capacity(plan.rules.len());
    for r in &plan.rules {
        out.insert(r.forward_id, rule_hash(r));
    }
    out
}

fn sorted_rules(rules: &[NftForwardRule]) -> Vec<NftForwardRule> {
    let mut out = rules.to_vec();
    out.sort_by_key(|r| (r.in_port, r.forward_id));
    out
}

fn counter_comment(forward_id: i64, direction: &str, protocol: &str, generation: &str) -> String {
    let gen_clean: String = generation
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if gen_clean.is_empty() {
        format!("flyx forward:{forward_id} {direction} {protocol}")
    } else {
        format!("flyx forward:{forward_id} {direction} {protocol} {gen_clean}")
    }
}

fn parse_target_ip(host: &str) -> Option<IpAddr> {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()
}

/// Resolved (IP-literal) targets of a rule, deduped, order preserved.
/// Targets whose host is not an IP literal are dropped here; the agent
/// resolves domain targets to IPs before rendering.
fn resolved_targets(rule: &NftForwardRule) -> Vec<(IpAddr, u16)> {
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    for t in rule.effective_targets() {
        if let Some(ip) = parse_target_ip(&t.host) {
            if !out.contains(&(ip, t.port)) {
                out.push((ip, t.port));
            }
        }
    }
    out
}

fn family_of(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ip6",
    }
}

/// Destination-address match for one (rule, protocol, target family):
/// the per-forward bind_ip intersected with the node-level listen
/// address for that protocol. None = this combination cannot match
/// (cross-family or conflicting specific addresses), skip rendering it.
fn daddr_match(
    plan: &NftForwardPlan,
    rule: &NftForwardRule,
    proto: &str,
    target_v6: bool,
) -> Option<String> {
    let bind = bind_key(&rule.bind_ip)?;
    let listen_raw = if proto == "udp" {
        &plan.udp_listen_addr
    } else {
        &plan.tcp_listen_addr
    };
    let listen = bind_key(listen_raw)?;
    let specific = match (bind, listen) {
        (Some(b), Some(l)) => {
            if b != l {
                return None;
            }
            Some(b)
        }
        (Some(b), None) => Some(b),
        (None, Some(l)) => Some(l),
        (None, None) => None,
    };
    match specific {
        Some(ip) => {
            if ip.is_ipv6() != target_v6 {
                return None;
            }
            Some(format!("{} daddr {ip} ", family_of(ip)))
        }
        None => Some(if target_v6 {
            "meta nfproto ipv6 fib daddr type local ".to_string()
        } else {
            "meta nfproto ipv4 fib daddr type local ".to_string()
        }),
    }
}

/// Specific original-destination address for counter isolation, if the
/// rule/protocol is pinned to one (bind_ip or node listen address).
fn orig_daddr_match(plan: &NftForwardPlan, rule: &NftForwardRule, proto: &str) -> String {
    let listen_raw = if proto == "udp" {
        &plan.udp_listen_addr
    } else {
        &plan.tcp_listen_addr
    };
    let specific = match (bind_key(&rule.bind_ip), bind_key(listen_raw)) {
        (Some(Some(b)), _) => Some(b),
        (_, Some(Some(l))) => Some(l),
        _ => None,
    };
    match specific {
        Some(ip) => format!("ct original {} daddr {ip} ", family_of(ip)),
        None => String::new(),
    }
}

fn dnat_target_expr(strategy: &str, group: &[(IpAddr, u16)]) -> String {
    let fmt_one = |(ip, port): &(IpAddr, u16)| match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    if group.len() <= 1 || strategy == STRATEGY_FIFO {
        // 主备: the agent health-probes and collapses the resolved rule
        // to the chosen target; rendering takes the first of the group.
        return fmt_one(&group[0]);
    }
    // 轮询 / 随机: kernel numgen picks per new flow (conntrack pins the
    // choice for the flow's lifetime). Map values are addr . port
    // concatenations so targets may use different ports.
    let gen = if strategy == STRATEGY_RAND { "random" } else { "inc" };
    let entries: Vec<String> = group
        .iter()
        .enumerate()
        .map(|(i, (ip, port))| format!("{i} : {ip} . {port}"))
        .collect();
    format!(
        "numgen {gen} mod {} map {{ {} }}",
        group.len(),
        entries.join(", ")
    )
}

/// Source-address match for one (rule, target family). Packet family
/// equals target family in this design (no NAT64: `daddr_match`
/// already pins the family), so the saddr set is the allowed sources
/// of that family. `Some("")` = unrestricted; `None` = restricted
/// but no allowed source of this family, so this family's DNAT must
/// not render at all (fail-closed: the previous hop can only arrive
/// from its registered addresses, and none of them is this family).
/// Invalid entries are dropped here; `validate_forward_plan` rejects
/// them before an external plan reaches rendering.
fn saddr_match(rule: &NftForwardRule, target_v6: bool) -> Option<String> {
    if rule.allowed_sources.is_empty() {
        return Some(String::new());
    }
    let entries: BTreeSet<String> = rule
        .allowed_sources
        .iter()
        .filter_map(|s| parse_allowed_source(s))
        .filter(|(ip, _)| ip.is_ipv6() == target_v6)
        .map(|(ip, prefix)| match prefix {
            Some(p) => format!("{ip}/{p}"),
            None => ip.to_string(),
        })
        .collect();
    // Overlapping CIDRs in one anonymous set are rejected by
    // nft (`conflicting intervals`): drop subsumed entries.
    let entries = if target_v6 {
        dedup_non_overlapping_v6(entries)
    } else {
        dedup_non_overlapping_v4(entries)
    };
    if entries.is_empty() {
        return None;
    }
    let family = if target_v6 { "ip6" } else { "ip" };
    Some(format!("{family} saddr {{ {} }} ", entries.join(", ")))
}

pub fn render_forward_table(plan: &NftForwardPlan) -> String {
    let rules = sorted_rules(&plan.rules);
    // (rule, resolved targets); paused rules render no DNAT/counters
    // (M14) — their port is dropped via the quota table instead.
    let mut active_rules: Vec<(&NftForwardRule, Vec<(IpAddr, u16)>)> = Vec::new();
    for rule in &rules {
        if rule.paused {
            continue;
        }
        let targets = resolved_targets(rule);
        if !targets.is_empty() {
            active_rules.push((rule, targets));
        }
    }

    let mut out = String::new();
    out.push_str("table inet flyx {\n");

    // Prerouting DNAT chain. Multi-target rules render one DNAT rule
    // per (protocol, address family): numgen maps cannot mix families.
    out.push_str("  chain prerouting {\n");
    out.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
    for (rule, targets) in &active_rules {
        let strategy = normalized_strategy(&rule.strategy);
        for proto in normalized_protocols(&rule.protocols) {
            for target_v6 in [false, true] {
                let group: Vec<(IpAddr, u16)> = targets
                    .iter()
                    .copied()
                    .filter(|(ip, _)| ip.is_ipv6() == target_v6)
                    .collect();
                if group.is_empty() {
                    continue;
                }
                let Some(bind_match) = daddr_match(plan, rule, &proto, target_v6) else {
                    continue;
                };
                // Source restriction: skip this family's DNAT when
                // the previous hop has no registered source of the
                // family (fail-closed per family).
                let Some(saddr) = saddr_match(rule, target_v6) else {
                    continue;
                };
                let family = if target_v6 { "ip6" } else { "ip" };
                let comment = counter_comment(
                    rule.forward_id,
                    COUNTER_DIR_DNAT,
                    &proto,
                    &plan.generation,
                );
                out.push_str(&format!(
                    "    {bind_match}{saddr}{proto} dport {} counter ct mark set {FLYX_DNAT_MARK} dnat {family} to {} comment \"{comment}\"\n",
                    rule.in_port,
                    dnat_target_expr(strategy, &group)
                ));
            }
        }
    }
    out.push_str("  }\n\n");

    // Postrouting: masquerade by default; a node egress IP SNATs its
    // family to that source address (multi-IP egress selection). The
    // agent rewrites an interface-name egress to the interface's
    // primary IP before rendering, so a non-IP value here means no
    // SNAT was resolved.
    out.push_str("  chain postrouting {\n");
    out.push_str("    type nat hook postrouting priority srcnat; policy accept;\n");
    if !active_rules.is_empty() {
        let egress_ip = parse_target_ip(&plan.egress);
        match egress_ip {
            None => {
                out.push_str(&format!(
                    "    ct status dnat ct mark {FLYX_DNAT_MARK} masquerade comment \"flyx masquerade\"\n"
                ));
            }
            Some(egress) => {
                for target_v6 in [false, true] {
                    let present = active_rules
                        .iter()
                        .any(|(_, ts)| ts.iter().any(|(ip, _)| ip.is_ipv6() == target_v6));
                    if !present {
                        continue;
                    }
                    let nfproto = if target_v6 { "ipv6" } else { "ipv4" };
                    if egress.is_ipv6() == target_v6 {
                        out.push_str(&format!(
                            "    meta nfproto {nfproto} ct status dnat ct mark {FLYX_DNAT_MARK} snat {} to {egress} comment \"flyx snat\"\n",
                            family_of(egress)
                        ));
                    } else {
                        out.push_str(&format!(
                            "    meta nfproto {nfproto} ct status dnat ct mark {FLYX_DNAT_MARK} masquerade comment \"flyx masquerade\"\n"
                        ));
                    }
                }
            }
        }
    }
    out.push_str("  }\n\n");

    // Counter chains. The forward chain sees transit traffic; DNAT to a
    // local address is delivered via input and answered via output, so
    // the same counters are mirrored there (M1) and aggregated on
    // parse. Multi-target rules get one counter rule per target with
    // the same comment, so parse-side aggregation sums every target
    // into the forward's single billing sample; billing semantics are unchanged.
    // `ct mark` restricts counting to flows our DNAT created, and a
    // specific bind/listen address adds the original destination so
    // rules sharing a port cannot cross-count.
    for (chain, hook) in [
        ("forward", "type filter hook forward priority filter; policy accept;"),
        ("input", "type filter hook input priority filter; policy accept;"),
        ("output", "type filter hook output priority filter; policy accept;"),
    ] {
        out.push_str(&format!("  chain {chain} {{\n"));
        out.push_str(&format!("    {hook}\n"));
        if !active_rules.is_empty() {
            // O(1) early-return for all non-FLYX traffic (including local
            // proxy kernels) so packets do not scan every forward counter rule.
            out.push_str(&format!("    ct mark != {FLYX_DNAT_MARK} return\n"));
            if chain == "forward" {
                // Dynamic downward-only MSS clamp to outgoing route PMTU
                // (works for both IPv4/IPv6 SYN & SYN-ACK) even when host
                // firewall `flyx_fw` is disabled.
                out.push_str(
                    "    ct status dnat tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n",
                );
            }
        }
        for (rule, targets) in &active_rules {
            for proto in normalized_protocols(&rule.protocols) {
                let orig_daddr = orig_daddr_match(plan, rule, &proto);
                for (target_ip, target_port) in targets {
                    // No DNAT was rendered for this family combination
                    // (cross-family bind/listen), so no counter either.
                    if daddr_match(plan, rule, &proto, target_ip.is_ipv6()).is_none() {
                        continue;
                    }
                    let family = family_of(*target_ip);
                    if chain != "output" {
                        let to_comment = counter_comment(
                            rule.forward_id,
                            COUNTER_DIR_TO_TARGET,
                            &proto,
                            &plan.generation,
                        );
                        out.push_str(&format!(
                            "    meta l4proto {proto} ct mark {FLYX_DNAT_MARK} {orig_daddr}ct original proto-dst {} {family} daddr {target_ip} {proto} dport {target_port} counter comment \"{to_comment}\"\n",
                            rule.in_port
                        ));
                    }
                    if chain != "input" {
                        let from_comment = counter_comment(
                            rule.forward_id,
                            COUNTER_DIR_FROM_TARGET,
                            &proto,
                            &plan.generation,
                        );
                        out.push_str(&format!(
                            "    meta l4proto {proto} ct mark {FLYX_DNAT_MARK} {orig_daddr}ct original proto-dst {} {family} saddr {target_ip} {proto} sport {target_port} counter comment \"{from_comment}\"\n",
                            rule.in_port
                        ));
                    }
                }
            }
        }
        out.push_str("  }\n\n");
    }
    out.push_str("}\n");
    out
}

pub fn render_atomic_apply_script(plan: &NftForwardPlan) -> String {
    let has_active = plan.rules.iter().any(|r| !r.paused && r.in_port > 0);
    if !has_active {
        return "table inet flyx {}\ndelete table inet flyx\n".to_string();
    }
    let mut s = String::new();
    s.push_str("add table inet flyx\n");
    s.push_str("flush table inet flyx\n");
    s.push_str(&render_forward_table(plan));
    s
}

pub fn render_atomic_apply_with_quota_script(plan: &NftForwardPlan) -> String {
    render_atomic_apply_with_blocked_script(plan, &BTreeSet::new())
}

/// As above, plus independently persisted quota-blocked ports (M4): the
/// effective blocked set is paused-plan ports ∪ quota ports, so a plan
/// with `paused=false` cannot lift a quota block.
pub fn render_atomic_apply_with_blocked_script(
    plan: &NftForwardPlan,
    quota_blocked_ports: &BTreeSet<u16>,
) -> String {
    let mut s = String::new();
    let mut paused_ports: BTreeSet<u16> = plan
        .rules
        .iter()
        .filter(|r| r.paused && r.in_port > 0)
        .map(|r| r.in_port)
        .collect();
    paused_ports.extend(quota_blocked_ports.iter().copied().filter(|p| *p > 0));
    if paused_ports.is_empty() {
        s.push_str("table inet flyx_quota {}\ndelete table inet flyx_quota\n");
    } else {
        // Delete + recreate with elements inline: same-file
        // `flush set`/`add element` against a set declared earlier
        // in the file is rejected by old nft (1.0.9 resolves set
        // names against the live kernel at parse time). Recreating
        // the table also drops stale elements exactly.
        s.push_str("table inet flyx_quota {}\n");
        s.push_str("delete table inet flyx_quota\n");
        let joined: Vec<String> = paused_ports.iter().map(|p| p.to_string()).collect();
        s.push_str(&QUOTA_TABLE_SCRIPT.replacen(
            "set blocked_ports { type inet_service; }",
            &format!(
                "set blocked_ports {{ type inet_service; elements = {{ {} }}; }}",
                joined.join(", ")
            ),
            1,
        ));
    }
    s.push_str(&render_atomic_apply_script(plan));
    s
}

pub fn parse_single_target(raw: &str) -> Result<(String, u16)> {
    let val = raw.trim();
    if val.is_empty() {
        bail!("目标地址不能为空");
    }
    if val.contains(',') || val.contains('\n') {
        bail!("nftables 转发仅支持单目标地址");
    }
    if val.contains("://") {
        bail!("目标地址必须是 host:port，不能包含 URL scheme");
    }
    let (host, port_str) = if val.starts_with('[') {
        let end = val
            .find(']')
            .ok_or_else(|| anyhow!("目标地址必须是 host:port"))?;
        let h = &val[1..end];
        let rest = &val[end + 1..];
        let p = rest
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("目标地址必须是 host:port"))?;
        (h, p)
    } else {
        val.rsplit_once(':')
            .ok_or_else(|| anyhow!("目标地址必须是 host:port"))?
    };
    let host = host.trim();
    if host.is_empty() || host.len() > 255 {
        bail!("目标主机不能为空");
    }
    let valid_host = host.parse::<IpAddr>().is_ok()
        || host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    if !valid_host {
        bail!("目标主机包含非法字符");
    }
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| anyhow!("目标端口必须在 1-65535 之间"))?;
    if port == 0 {
        bail!("目标端口必须在 1-65535 之间");
    }
    Ok((host.to_string(), port))
}

/// Parse a multi-target landing address list ("host:port,host:port",
/// newline separators also accepted) as stored in forward.remote_addr.
/// Deduped, order preserved, capped at MAX_FORWARD_TARGETS.
pub fn parse_multi_target(raw: &str) -> Result<Vec<(String, u16)>> {
    let mut out: Vec<(String, u16)> = Vec::new();
    for part in raw.split([',', '\n', ';']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let target = parse_single_target(part)?;
        if !out.contains(&target) {
            out.push(target);
        }
    }
    if out.is_empty() {
        bail!("目标地址不能为空");
    }
    if out.len() > MAX_FORWARD_TARGETS {
        bail!("落地目标数量超过上限 {MAX_FORWARD_TARGETS}");
    }
    Ok(out)
}

pub fn parse_counter_comment(comment: &str) -> Option<(i64, String, String, String)> {
    let parts: Vec<&str> = comment.split(' ').filter(|s| !s.is_empty()).collect();
    if !(4..=5).contains(&parts.len()) {
        return None;
    }
    if parts[0] != "flyx" && parts[0] != "flvx" {
        return None;
    }
    let fwd_str = parts[1].strip_prefix("forward:")?;
    let forward_id: i64 = fwd_str.parse().ok()?;
    if forward_id <= 0 {
        return None;
    }
    let direction = parts[2];
    if direction != COUNTER_DIR_TO_TARGET && direction != COUNTER_DIR_FROM_TARGET {
        return None;
    }
    let protocol = parts[3];
    if protocol != "tcp" && protocol != "udp" {
        return None;
    }
    let generation = if parts.len() >= 5 {
        parts[4].to_string()
    } else {
        String::new()
    };
    Some((
        forward_id,
        direction.to_string(),
        protocol.to_string(),
        generation,
    ))
}

#[derive(Deserialize)]
struct NftJsonDoc {
    #[serde(default)]
    nftables: Vec<HashMap<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct NftJsonRule {
    #[serde(default)]
    table: String,
    #[serde(default)]
    chain: String,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    expr: Vec<HashMap<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct NftJsonCounter {
    #[serde(default)]
    bytes: u64,
    #[serde(default)]
    packets: u64,
}

pub fn parse_nft_json_counters(raw: &str) -> Result<Vec<NftCounterSample>> {
    let doc: NftJsonDoc = serde_json::from_str(raw)?;
    let mut samples = Vec::new();
    for item in doc.nftables {
        let Some(rule_val) = item.get("rule") else {
            continue;
        };
        let rule: NftJsonRule = serde_json::from_value(rule_val.clone())?;
        if (rule.table != "flyx" && rule.table != "flvx")
            || !matches!(rule.chain.as_str(), "forward" | "input" | "output")
        {
            continue;
        }
        let mut counter: Option<NftJsonCounter> = None;
        let mut comment = rule.comment;
        for expr in rule.expr {
            if let Some(c_val) = expr.get("counter") {
                counter = Some(serde_json::from_value(c_val.clone())?);
            } else if comment.trim().is_empty() {
                if let Some(cm_val) = expr.get("comment") {
                    if let Ok(s) = serde_json::from_value::<String>(cm_val.clone()) {
                        comment = s;
                    }
                }
            }
        }
        let Some(counter) = counter else {
            continue;
        };
        let Some((forward_id, direction, protocol, generation)) = parse_counter_comment(&comment)
        else {
            continue;
        };
        samples.push(NftCounterSample {
            generation,
            forward_id,
            direction,
            protocol,
            bytes: counter.bytes,
            packets: counter.packets,
        });
    }
    // The same logical counter is mirrored across forward/input/output
    // chains; aggregate so the panel sees one cumulative sample per key.
    let mut merged: BTreeMap<(i64, String, String, String), NftCounterSample> = BTreeMap::new();
    for sample in samples {
        let key = (
            sample.forward_id,
            sample.direction.clone(),
            sample.protocol.clone(),
            sample.generation.clone(),
        );
        match merged.get_mut(&key) {
            Some(existing) => {
                existing.bytes = existing.bytes.saturating_add(sample.bytes);
                existing.packets = existing.packets.saturating_add(sample.packets);
            }
            None => {
                merged.insert(key, sample);
            }
        }
    }
    Ok(merged.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_ipv4_and_ipv6_rules() {
        let plan = NftForwardPlan {
            generation: "gen1".into(),
            node_id: 7,
            rules: vec![
                NftForwardRule {
                    forward_id: 3,
                    in_port: 9443,
                    bind_ip: "1.2.3.4".into(),
                    target_host: "2001:db8::1".into(),
                    target_port: 443,
                    protocols: vec!["tcp".into()],
                    paused: false,
                    allow_private_target: true,
                    allowed_sources: Vec::new(),
                    targets: Vec::new(),
                    strategy: String::new(),
                },
                NftForwardRule {
                    forward_id: 2,
                    in_port: 8443,
                    bind_ip: "2001:db8::2".into(),
                    target_host: "2001:db8::1".into(),
                    target_port: 443,
                    protocols: vec!["tcp".into()],
                    paused: false,
                    allow_private_target: true,
                    allowed_sources: Vec::new(),
                    targets: Vec::new(),
                    strategy: String::new(),
                },
                NftForwardRule {
                    forward_id: 1,
                    in_port: 1000,
                    bind_ip: String::new(),
                    target_host: "10.0.0.2".into(),
                    target_port: 2000,
                    protocols: vec!["udp".into(), "tcp".into()],
                    paused: false,
                    allow_private_target: true,
                    allowed_sources: Vec::new(),
                    targets: Vec::new(),
                    strategy: String::new(),
                },
            ],
            ..Default::default()
        };
        let rendered = render_forward_table(&plan);
        assert!(rendered.contains("meta nfproto ipv4 fib daddr type local tcp dport 1000 counter ct mark set 0x464c5958 dnat ip to 10.0.0.2:2000"));
        assert!(rendered.contains("ip6 daddr 2001:db8::2 tcp dport 8443 counter ct mark set 0x464c5958 dnat ip6 to [2001:db8::1]:443"));
        assert!(!rendered.contains("9443"));
        assert!(rendered.contains("ct status dnat ct mark 0x464c5958 masquerade comment \"flyx masquerade\""));
        assert!(rendered.contains("meta l4proto tcp ct mark 0x464c5958 ct original proto-dst 1000 ip daddr 10.0.0.2 tcp dport 2000 counter comment \"flyx forward:1 to-target tcp gen1\""));
        assert!(rendered.contains("meta l4proto tcp ct mark 0x464c5958 ct original ip6 daddr 2001:db8::2 ct original proto-dst 8443 ip6 saddr 2001:db8::1 tcp sport 443 counter comment \"flyx forward:2 from-target tcp gen1\""));
        assert!(rendered.contains("chain input"));
        assert!(rendered.contains("chain output"));
    }

    #[test]
    fn render_atomic_quota_and_forward_script() {
        let plan = NftForwardPlan {
            generation: "g2".into(),
            node_id: 1,
            rules: vec![
                NftForwardRule {
                    forward_id: 10,
                    in_port: 10001,
                    bind_ip: String::new(),
                    target_host: "10.0.0.2".into(),
                    target_port: 443,
                    protocols: vec!["tcp".into()],
                    paused: true,
                    allow_private_target: true,
                    allowed_sources: Vec::new(),
                    targets: Vec::new(),
                    strategy: String::new(),
                },
                NftForwardRule {
                    forward_id: 11,
                    in_port: 10002,
                    bind_ip: String::new(),
                    target_host: "10.0.0.3".into(),
                    target_port: 443,
                    protocols: vec!["tcp".into()],
                    paused: false,
                    allow_private_target: true,
                    allowed_sources: Vec::new(),
                    targets: Vec::new(),
                    strategy: String::new(),
                },
            ],
            ..Default::default()
        };
        let script = render_atomic_apply_with_quota_script(&plan);
        assert!(script.contains(
            "table inet flyx_quota {}\ndelete table inet flyx_quota\ntable inet flyx_quota {"
        ), "{script}");
        // Elements inline, no same-file flush set/add element (old
        // nft rejects those for a just-declared set).
        assert!(!script.contains("flush set"), "{script}");
        assert!(!script.contains("add element"), "{script}");
        assert!(script.contains(
            "set blocked_ports { type inet_service; elements = { 10001 }; }"
        ), "{script}");
        assert!(!script.contains("blocked_ports { 10002"));
        // Paused rule renders no DNAT/counters, only the quota drop.
        assert!(!script.contains("dport 10001 counter"));
        assert!(script.contains("dport 10002 counter"));
        assert!(script.contains("flush table inet flyx"));
    }

    #[test]
    fn nft_forward_rule_private_target_defaults_closed() {
        let rule: NftForwardRule = serde_json::from_value(serde_json::json!({
            "forward_id": 1,
            "in_port": 1000,
            "target_host": "10.0.0.2",
            "target_port": 443
        }))
        .unwrap();
        assert!(!rule.allow_private_target);
    }

    #[test]
    fn parse_nft_json_samples() {
        let json = r#"{
          "nftables": [
            {"rule": {"table": "flyx", "chain": "forward", "comment": "flyx forward:12 to-target tcp g1", "expr": [{"counter": {"bytes": 1024, "packets": 8}}]}},
            {"rule": {"table": "flyx", "chain": "forward", "comment": "flyx forward:12 from-target tcp g1", "expr": [{"counter": {"bytes": 4096, "packets": 12}}]}},
            {"rule": {"table": "flyx", "chain": "input", "comment": "flyx forward:12 to-target tcp g1", "expr": [{"counter": {"bytes": 24, "packets": 1}}]}},
            {"rule": {"table": "flyx", "chain": "prerouting", "comment": "flyx forward:12 dnat tcp g1", "expr": [{"counter": {"bytes": 500, "packets": 2}}]}}
          ]
        }"#;
        let parsed = parse_nft_json_counters(json).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].forward_id, 12);
        assert_eq!(parsed[0].direction, "from-target");
        assert_eq!(parsed[0].bytes, 4096);
        assert_eq!(parsed[1].direction, "to-target");
        // forward (1024) + input mirror (24) aggregated
        assert_eq!(parsed[1].bytes, 1048);
        assert_eq!(parsed[1].packets, 9);
    }

    fn valid_rule(id: i64, port: u16) -> NftForwardRule {
        NftForwardRule {
            forward_id: id,
            in_port: port,
            bind_ip: String::new(),
            target_host: "10.0.0.2".into(),
            target_port: 443,
            protocols: vec!["tcp".into()],
            paused: false,
            allow_private_target: true,
            allowed_sources: Vec::new(),
            targets: Vec::new(),
            strategy: String::new(),
        }
    }

    #[test]
    fn validate_plan_rejects_semantic_errors() {
        let plan = |rules: Vec<NftForwardRule>| NftForwardPlan {
            generation: "g".into(),
            node_id: 1,
            rules,
            ..Default::default()
        };
        assert!(validate_forward_plan(&plan(vec![valid_rule(1, 1000)])).is_ok());
        assert!(validate_forward_plan(&plan(vec![])).is_ok());

        let mut r = valid_rule(0, 1000);
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r = valid_rule(1, 0);
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r = valid_rule(1, 1000);
        r.target_port = 0;
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r = valid_rule(1, 1000);
        r.protocols = vec![];
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r.protocols = vec!["icmp".into()];
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r.protocols = vec!["tcp".into(), "icmp".into()];
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r.protocols = vec!["tcp".into(), "TCP".into()];
        assert!(validate_forward_plan(&plan(vec![r])).is_err());

        // Duplicate id, duplicate wildcard port/proto, wildcard vs specific.
        assert!(validate_forward_plan(&plan(vec![valid_rule(1, 1000), valid_rule(1, 1001)])).is_err());
        assert!(validate_forward_plan(&plan(vec![valid_rule(1, 1000), valid_rule(2, 1000)])).is_err());
        let mut specific = valid_rule(2, 1000);
        specific.bind_ip = "1.2.3.4".into();
        assert!(validate_forward_plan(&plan(vec![valid_rule(1, 1000), specific.clone()])).is_err());
        // Same port, different specific binds / different protocols: ok.
        let mut other_bind = valid_rule(1, 1000);
        other_bind.bind_ip = "5.6.7.8".into();
        assert!(validate_forward_plan(&plan(vec![other_bind, specific])).is_ok());
        let mut udp = valid_rule(2, 1000);
        udp.protocols = vec!["udp".into()];
        assert!(validate_forward_plan(&plan(vec![valid_rule(1, 1000), udp])).is_ok());
    }

    #[test]
    fn validate_plan_enforces_rule_cap() {
        let rules: Vec<NftForwardRule> = (0..=MAX_NFT_FORWARD_RULES as i64)
            .map(|i| valid_rule(i + 1, 1000 + (i % 60000) as u16))
            .collect();
        let plan = NftForwardPlan { generation: "g".into(), node_id: 1, rules, ..Default::default() };
        assert!(validate_forward_plan(&plan).is_err());
    }

    #[test]
    fn render_multi_target_strategies() {
        use crate::protocol::NftTarget;
        let mut rule = valid_rule(1, 10001);
        rule.target_host = "10.0.0.2".into();
        rule.target_port = 443;
        rule.targets = vec![
            NftTarget { host: "10.0.0.2".into(), port: 443 },
            NftTarget { host: "10.0.0.3".into(), port: 8443 },
        ];
        rule.protocols = vec!["tcp".into()];

        rule.strategy = "round".into();
        let plan = NftForwardPlan { generation: "g".into(), node_id: 1, rules: vec![rule.clone()], ..Default::default() };
        let rendered = render_forward_table(&plan);
        assert!(rendered.contains("dnat ip to numgen inc mod 2 map { 0 : 10.0.0.2 . 443, 1 : 10.0.0.3 . 8443 }"), "{rendered}");
        // One counter rule per target, same comment -> aggregated billing.
        assert_eq!(rendered.matches("ip daddr 10.0.0.2 tcp dport 443 counter").count(), 2);
        assert_eq!(rendered.matches("ip daddr 10.0.0.3 tcp dport 8443 counter").count(), 2);

        rule.strategy = "rand".into();
        let plan = NftForwardPlan { generation: "g".into(), node_id: 1, rules: vec![rule.clone()], ..Default::default() };
        assert!(render_forward_table(&plan).contains("numgen random mod 2 map"));

        // 主备 renders the first (agent-chosen) target only.
        rule.strategy = "fifo".into();
        let plan = NftForwardPlan { generation: "g".into(), node_id: 1, rules: vec![rule], ..Default::default() };
        let rendered = render_forward_table(&plan);
        assert!(rendered.contains("dnat ip to 10.0.0.2:443"));
        assert!(!rendered.contains("numgen"));
    }

    #[test]
    fn render_listen_addr_and_egress_snat() {
        let mut rule = valid_rule(1, 10001);
        rule.protocols = vec!["tcp".into(), "udp".into()];
        let plan = NftForwardPlan {
            generation: "g".into(),
            node_id: 1,
            rules: vec![rule],
            egress: "203.0.113.9".into(),
            tcp_listen_addr: "192.0.2.10".into(),
            udp_listen_addr: "[::]".into(),
        };
        let rendered = render_forward_table(&plan);
        // TCP pinned to the listen address, UDP wildcard.
        assert!(rendered.contains("ip daddr 192.0.2.10 tcp dport 10001"), "{rendered}");
        assert!(rendered.contains("meta nfproto ipv4 fib daddr type local udp dport 10001"));
        // Egress IP SNATs instead of masquerade.
        assert!(rendered.contains("snat ip to 203.0.113.9"));
        assert!(!rendered.contains("masquerade"));
        // Fast-path early return + dynamic route-MTU MSS clamp on forward chain.
        assert_eq!(rendered.matches("ct mark != 0x464c5958 return").count(), 3, "{rendered}");
        assert!(
            rendered.contains("ct status dnat tcp flags syn / syn,rst tcp option maxseg size set rt mtu"),
            "{rendered}"
        );
    }

    #[test]
    fn validate_targets_strategy_egress_listen() {
        use crate::protocol::NftTarget;
        let plan = |rules: Vec<NftForwardRule>| NftForwardPlan {
            generation: "g".into(), node_id: 1, rules, ..Default::default()
        };
        let mut r = valid_rule(1, 1000);
        r.targets = (0..=MAX_FORWARD_TARGETS)
            .map(|i| NftTarget { host: format!("10.0.0.{i}"), port: 443 })
            .collect();
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r.targets.truncate(2);
        r.strategy = "bogus".into();
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r.strategy = "round".into();
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_ok());

        let mut p = plan(vec![r]);
        p.egress = "eth0; rm -rf".into();
        assert!(validate_forward_plan(&p).is_err());
        p.egress = "eth0".into();
        assert!(validate_forward_plan(&p).is_ok());
        p.tcp_listen_addr = "not-an-ip".into();
        assert!(validate_forward_plan(&p).is_err());
        p.tcp_listen_addr = "[::]".into();
        assert!(validate_forward_plan(&p).is_ok());
    }

    #[test]
    fn parse_multi_targets() {
        assert_eq!(
            parse_multi_target("1.2.3.4:443, example.com:8443\n1.2.3.4:443").unwrap(),
            vec![("1.2.3.4".to_string(), 443), ("example.com".to_string(), 8443)]
        );
        assert_eq!(
            parse_multi_target("[2001:db8::1]:443").unwrap(),
            vec![("2001:db8::1".to_string(), 443)]
        );
        assert!(parse_multi_target("").is_err());
        assert!(parse_multi_target("1.2.3.4:443,bad host:80").is_err());
        let many = (0..=MAX_FORWARD_TARGETS)
            .map(|i| format!("10.0.0.{i}:443"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_multi_target(&many).is_err());
    }

    #[test]
    fn render_allowed_sources_per_family() {
        let mut rule = valid_rule(1, 10000);
        rule.target_host = "10.0.0.2".into();
        rule.targets = vec![
            crate::protocol::NftTarget { host: "10.0.0.2".into(), port: 443 },
            crate::protocol::NftTarget { host: "2001:db8::2".into(), port: 443 },
        ];
        rule.allowed_sources = vec![
            "192.0.2.1".into(),
            "198.51.100.9/24".into(), // host bits masked in render
            "2001:db8:1::5".into(),
            "2001:db8:2::/48".into(),
        ];
        let plan = NftForwardPlan {
            generation: "g".into(),
            node_id: 1,
            rules: vec![rule],
            ..Default::default()
        };
        assert!(validate_forward_plan(&plan).is_ok());
        let rendered = render_forward_table(&plan);
        assert!(
            rendered.contains(
                "meta nfproto ipv4 fib daddr type local ip saddr { 192.0.2.1, 198.51.100.0/24 } tcp dport 10000 counter"
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "meta nfproto ipv6 fib daddr type local ip6 saddr { 2001:db8:1::5, 2001:db8:2::/48 } tcp dport 10000 counter"
            ),
            "{rendered}"
        );
    }

    #[test]
    fn render_allowed_sources_fail_closed_per_family() {
        // Only IPv4 sources registered: the IPv6 target family gets
        // no DNAT at all (previous hop cannot arrive over IPv6),
        // while IPv4 stays restricted and counters still render.
        let mut rule = valid_rule(1, 10000);
        rule.targets = vec![
            crate::protocol::NftTarget { host: "10.0.0.2".into(), port: 443 },
            crate::protocol::NftTarget { host: "2001:db8::2".into(), port: 443 },
        ];
        rule.allowed_sources = vec!["192.0.2.1".into()];
        let plan = NftForwardPlan {
            generation: "g".into(),
            node_id: 1,
            rules: vec![rule],
            ..Default::default()
        };
        let rendered = render_forward_table(&plan);
        assert!(rendered.contains("ip saddr { 192.0.2.1 } tcp dport 10000"), "{rendered}");
        assert!(!rendered.contains("dnat ip6"), "{rendered}");
        // Counter chains unchanged.
        assert!(rendered.contains("ip6 daddr 2001:db8::2 tcp dport 443 counter"), "{rendered}");
    }

    #[test]
    fn validate_allowed_sources_and_hash() {
        let plan = |rules: Vec<NftForwardRule>| NftForwardPlan {
            generation: "g".into(),
            node_id: 1,
            rules,
            ..Default::default()
        };
        let mut r = valid_rule(1, 1000);
        for bad in [
            "example.com",
            "1.2.3.4/33",
            "2001:db8::1/129",
            "0.0.0.0/0",
            "::/0",
            "1.2.3.4/-1",
            "1.2.3.4/24/25",
            "",
        ] {
            r.allowed_sources = vec![bad.into()];
            assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err(), "{bad}");
        }
        // Duplicate after canonicalization (mapped + masked forms).
        r.allowed_sources = vec!["192.0.2.1".into(), "::ffff:192.0.2.1".into()];
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        r.allowed_sources = vec!["10.0.0.9/24".into(), "10.0.0.0/24".into()];
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());
        // Over the entry cap.
        r.allowed_sources = (0..=MAX_ALLOWED_SOURCES)
            .map(|i| format!("10.{}.{}.1", i / 256, i % 256))
            .collect();
        assert!(validate_forward_plan(&plan(vec![r.clone()])).is_err());

        // Hash: restriction changes it, order/spelling does not.
        let base = valid_rule(1, 1000);
        let mut a = base.clone();
        a.allowed_sources = vec!["192.0.2.1".into(), "10.0.0.9/24".into()];
        let mut b = base.clone();
        b.allowed_sources = vec!["10.0.0.0/24".into(), "::ffff:192.0.2.1".into()];
        assert_ne!(rule_hash(&base), rule_hash(&a));
        assert_eq!(rule_hash(&a), rule_hash(&b));
    }

    #[test]
    fn overlapping_allowed_sources_merge_before_render() {
        // FW-05: subsumed entries pass validation and must
        // render merged, not as conflicting nft intervals.
        let mut rule = valid_rule(1, 10000);
        rule.target_host = "10.0.0.2".into();
        rule.targets = vec![
            crate::protocol::NftTarget { host: "10.0.0.2".into(), port: 443 },
            crate::protocol::NftTarget { host: "2001:db8::2".into(), port: 443 },
        ];
        rule.allowed_sources = vec![
            "10.0.0.0/24".into(),
            "10.0.0.5".into(),
            "10.0.0.128/25".into(),
            "2001:db8::/64".into(),
            "2001:db8::5".into(),
        ];
        let plan = NftForwardPlan {
            generation: "g".into(),
            node_id: 1,
            rules: vec![rule.clone()],
            ..Default::default()
        };
        assert!(validate_forward_plan(&plan).is_ok());
        let rendered = render_forward_table(&plan);
        assert!(rendered.contains("ip saddr { 10.0.0.0/24 }"), "{rendered}");
        assert!(rendered.contains("ip6 saddr { 2001:db8::/64 }"), "{rendered}");
        assert!(!rendered.contains("10.0.0.5"), "{rendered}");
        // Hash ignores the redundant subsumed entries.
        let mut bare = rule.clone();
        bare.allowed_sources = vec!["10.0.0.0/24".into(), "2001:db8::/64".into()];
        assert_eq!(rule_hash(&rule), rule_hash(&bare));
    }

    #[test]
    fn allowed_sources_serde_compat() {
        // Old panel payload (no field) defaults to unrestricted;
        // empty set is not serialized (old agents see no change).
        let rule: NftForwardRule = serde_json::from_value(serde_json::json!({
            "forward_id": 1,
            "in_port": 1000,
            "target_host": "10.0.0.2",
            "target_port": 443
        }))
        .unwrap();
        assert!(rule.allowed_sources.is_empty());
        let v = serde_json::to_value(&rule).unwrap();
        assert!(v.get("allowed_sources").is_none(), "{v}");
        let mut restricted = rule;
        restricted.allowed_sources = vec!["192.0.2.1".into()];
        let v = serde_json::to_value(&restricted).unwrap();
        assert_eq!(v["allowed_sources"], serde_json::json!(["192.0.2.1"]));
    }

    #[test]
    fn parse_targets() {
        assert_eq!(parse_single_target("1.2.3.4:443").unwrap(), ("1.2.3.4".into(), 443));
        assert_eq!(parse_single_target("[2001:db8::1]:8443").unwrap(), ("2001:db8::1".into(), 8443));
        assert!(parse_single_target("https://example.com:443").is_err());
        assert!(parse_single_target("1.2.3.4:0").is_err());
    }
}
