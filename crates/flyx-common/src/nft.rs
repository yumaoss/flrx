use crate::crypto::sha256_hex;
use crate::protocol::{NftCounterSample, NftForwardPlan, NftForwardRule};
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

pub fn rule_hash(rule: &NftForwardRule) -> String {
    let protos = normalized_protocols(&rule.protocols);
    let raw = format!(
        "{}|{}|{}|{}|{}|{}",
        rule.forward_id,
        rule.in_port,
        rule.bind_ip.trim(),
        rule.target_host.trim(),
        rule.target_port,
        protos.join(",")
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

fn rule_is_applicable(rule: &NftForwardRule) -> Option<(IpAddr, &'static str, String)> {
    let target_ip = parse_target_ip(&rule.target_host)?;
    let target_family = match target_ip {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ip6",
    };
    let b = rule
        .bind_ip
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let bind_match = if b.is_empty() || b == "0.0.0.0" || b == "::" {
        match target_ip {
            IpAddr::V4(_) => "meta nfproto ipv4 fib daddr type local ".to_string(),
            IpAddr::V6(_) => "meta nfproto ipv6 fib daddr type local ".to_string(),
        }
    } else {
        let bind_ip = b.parse::<IpAddr>().ok()?;
        match (bind_ip, target_ip) {
            (IpAddr::V4(v4), IpAddr::V4(_)) => format!("ip daddr {v4} "),
            (IpAddr::V6(v6), IpAddr::V6(_)) => format!("ip6 daddr {v6} "),
            // Skip cross-family bind_ip vs target_host to keep atomic nft script valid
            _ => return None,
        }
    };
    Some((target_ip, target_family, bind_match))
}

pub fn render_forward_table(plan: &NftForwardPlan) -> String {
    let rules = sorted_rules(&plan.rules);
    let mut active_rules = Vec::new();
    for rule in &rules {
        // Paused rules render no DNAT and no counters (M14); their port is
        // still dropped via the quota table so a local service on that
        // port is not exposed. Existing conntrack flows are cleaned up by
        // the agent on apply.
        if rule.paused {
            continue;
        }
        if let Some((target_ip, family, bind_match)) = rule_is_applicable(rule) {
            active_rules.push((rule, target_ip, family, bind_match));
        }
    }

    let mut out = String::new();
    out.push_str("table inet flyx {\n");

    // Prerouting DNAT chain
    out.push_str("  chain prerouting {\n");
    out.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
    for (rule, target_ip, family, bind_match) in &active_rules {
        let target = match target_ip {
            IpAddr::V4(v4) => format!("{v4}:{}", rule.target_port),
            IpAddr::V6(v6) => format!("[{v6}]:{}", rule.target_port),
        };
        for proto in normalized_protocols(&rule.protocols) {
            let comment = counter_comment(
                rule.forward_id,
                COUNTER_DIR_DNAT,
                &proto,
                &plan.generation,
            );
            out.push_str(&format!(
                "    {bind_match}{proto} dport {} counter ct mark set {FLYX_DNAT_MARK} dnat {family} to {target} comment \"{comment}\"\n",
                rule.in_port
            ));
        }
    }
    out.push_str("  }\n\n");

    // Postrouting masquerade chain
    out.push_str("  chain postrouting {\n");
    out.push_str("    type nat hook postrouting priority srcnat; policy accept;\n");
    if !active_rules.is_empty() {
        out.push_str(&format!(
            "    ct status dnat ct mark {FLYX_DNAT_MARK} masquerade comment \"flyx masquerade\"\n"
        ));
    }
    out.push_str("  }\n\n");

    // Counter chains. The forward chain sees transit traffic; DNAT to a
    // local address is delivered via input and answered via output, so the
    // same counters are mirrored there (M1) and aggregated on parse.
    // `ct mark` restricts counting to flows our DNAT created, and a
    // specific bind adds the original destination address so two rules
    // sharing a port on different binds cannot cross-count. Wildcard-bind
    // rules are sole owners of their port/proto (validate_forward_plan
    // rejects overlaps), so no daddr match is needed for them.
    for (chain, hook) in [
        ("forward", "type filter hook forward priority filter; policy accept;"),
        ("input", "type filter hook input priority filter; policy accept;"),
        ("output", "type filter hook output priority filter; policy accept;"),
    ] {
        out.push_str(&format!("  chain {chain} {{\n"));
        out.push_str(&format!("    {hook}\n"));
        for (rule, target_ip, family, _) in &active_rules {
            let target_host = target_ip.to_string();
            let orig_daddr = match bind_key(&rule.bind_ip) {
                Some(Some(bind)) => format!("ct original {family} daddr {bind} "),
                _ => String::new(),
            };
            for proto in normalized_protocols(&rule.protocols) {
                if chain != "output" {
                    let to_comment = counter_comment(
                        rule.forward_id,
                        COUNTER_DIR_TO_TARGET,
                        &proto,
                        &plan.generation,
                    );
                    out.push_str(&format!(
                        "    meta l4proto {proto} ct mark {FLYX_DNAT_MARK} {orig_daddr}ct original proto-dst {} {family} daddr {target_host} {proto} dport {} counter comment \"{to_comment}\"\n",
                        rule.in_port, rule.target_port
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
                        "    meta l4proto {proto} ct mark {FLYX_DNAT_MARK} {orig_daddr}ct original proto-dst {} {family} saddr {target_host} {proto} sport {} counter comment \"{from_comment}\"\n",
                        rule.in_port, rule.target_port
                    ));
                }
            }
        }
        out.push_str("  }\n\n");
    }
    out.push_str("}\n");
    out
}

pub fn render_atomic_apply_script(plan: &NftForwardPlan) -> String {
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
    s.push_str("add table inet flyx_quota\n");
    s.push_str("flush table inet flyx_quota\n");
    s.push_str(QUOTA_TABLE_SCRIPT);
    s.push_str("flush set inet flyx_quota blocked_ports\n");
    let mut paused_ports: BTreeSet<u16> = plan
        .rules
        .iter()
        .filter(|r| r.paused && r.in_port > 0)
        .map(|r| r.in_port)
        .collect();
    paused_ports.extend(quota_blocked_ports.iter().copied().filter(|p| *p > 0));
    if !paused_ports.is_empty() {
        let joined: Vec<String> = paused_ports.iter().map(|p| p.to_string()).collect();
        s.push_str(&format!(
            "add element inet flyx_quota blocked_ports {{ {} }}\n",
            joined.join(", ")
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
                },
            ],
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
                },
            ],
        };
        let script = render_atomic_apply_with_quota_script(&plan);
        let flush_idx = script.find("flush table inet flyx_quota").expect("flush quota table missing");
        let table_idx = script.find("table inet flyx_quota {").expect("quota table missing");
        assert!(flush_idx < table_idx);
        assert!(script.contains("flush set inet flyx_quota blocked_ports"));
        assert!(script.contains("add element inet flyx_quota blocked_ports { 10001 }"));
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
        }
    }

    #[test]
    fn validate_plan_rejects_semantic_errors() {
        let plan = |rules: Vec<NftForwardRule>| NftForwardPlan {
            generation: "g".into(),
            node_id: 1,
            rules,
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
        let plan = NftForwardPlan { generation: "g".into(), node_id: 1, rules };
        assert!(validate_forward_plan(&plan).is_err());
    }

    #[test]
    fn parse_targets() {
        assert_eq!(parse_single_target("1.2.3.4:443").unwrap(), ("1.2.3.4".into(), 443));
        assert_eq!(parse_single_target("[2001:db8::1]:8443").unwrap(), ("2001:db8::1".into(), 8443));
        assert!(parse_single_target("https://example.com:443").is_err());
        assert!(parse_single_target("1.2.3.4:0").is_err());
    }
}
