use crate::kernel::share::{
    anytls_idle_session, build_share_uri, effective_client_password, effective_uuid, mieru_handshake_mode,
    mieru_multiplexing, mieru_transport, node_alpn, node_alter_id, node_fingerprint, node_insecure,
    node_is_reality, node_obfs,
    node_cert_fingerprint, node_detour, node_dialer_proxy, node_packet_encoding, node_ports,
    node_public_key, node_reality_missing_pbk, node_short_id, node_sni, node_ss_method,
    node_support_x25519_mlkem768, node_udp_enabled, node_username, node_vless_encryption,
    node_ech, node_hop_interval, node_jls, node_restls, node_snell_userkey,
    node_trojan_ss, node_zero_rtt, resolve_share_address, shadowtls_fingerprint, shadowtls_params,
    snell_mode, ss_clash_plugin, ss_obfs_opts, ss_plugin_kind, ss_plugin_sip003, transport_authority,
    transport_early_data_header, transport_headers, transport_host, transport_max_early_data,
    transport_multi_mode, transport_path, transport_service_name, valid_vless_flow, value_bandwidth_mbps,
    value_bool, value_duration_secs, value_i64, value_str, wg_client_addresses, wg_client_private_key,
    wg_reserved_bytes, ShareNode, SsPluginKind,
};
use base64::{engine::general_purpose, Engine as _};
use regex::{Regex, RegexBuilder};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub fn detect_client_format(user_agent: &str, explicit_format: &str) -> &'static str {
    let f = explicit_format.trim().to_ascii_lowercase();
    match f.as_str() {
        "clash" | "mihomo" | "meta" => return "clash",
        // Stash speaks Clash YAML; keep its own format name so callers
        // (template slots) can tell it apart from plain mihomo.
        "stash" => return "stash",
        "singbox" | "sing-box" | "sb" => return "singbox",
        "surge" => return "surge",
        // Shadowrocket subscriptions are a plain share-link list, not
        // base64 and not Clash YAML.
        "shadowrocket" | "sr" => return "shadowrocket",
        "loon" => return "loon",
        "qx" | "quantumultx" | "quantumult-x" | "quantumult" => return "qx",
        "base64" | "v2ray" | "uri" => return "base64",
        _ => {}
    }

    let ua = user_agent.to_ascii_lowercase();
    if ua.contains("shadowrocket") {
        "shadowrocket"
    } else if ua.contains("stash") {
        "stash"
    } else if ua.contains("loon") {
        "loon"
    } else if ua.contains("quantumult") {
        "qx"
    } else if ua.contains("surge") {
        "surge"
    } else if ua.contains("sing-box") || ua.contains("sfa") || ua.contains("sfi") {
        "singbox"
    } else if ua.contains("clash") || ua.contains("mihomo") {
        "clash"
    } else {
        "base64"
    }
}

pub struct CollectedNodes {
    pub nodes: Vec<ShareNode>,
    pub dropped: usize,
    pub script_error: String,
}

pub fn collect_subscription_nodes(
    conn: &Connection,
    group_ids_csv: &str,
    source_all: bool,
    inbound_ids_csv: &str,
    source_ids_csv: &str,
    options_json: &str,
) -> Vec<ShareNode> {
    collect_subscription_nodes_ex(conn, group_ids_csv, source_all, inbound_ids_csv, source_ids_csv, options_json).nodes
}

pub fn collect_subscription_nodes_ex(
    conn: &Connection,
    group_ids_csv: &str,
    source_all: bool,
    inbound_ids_csv: &str,
    source_ids_csv: &str,
    options_json: &str,
) -> CollectedNodes {
    let mut all_nodes = Vec::new();
    let mut raw_total = 0usize;
    let mut script_error = String::new();
    let group_ids: Vec<i64> = parse_id_list(group_ids_csv);

    if !group_ids.is_empty() {
        for gid in group_ids {
            if let Ok((g_all, g_ibs, g_srcs, g_opts)) = conn.query_row(
                "SELECT source_all, inbound_ids, source_ids, options FROM node_group WHERE id = ?1",
                params![gid],
                |r| {
                    Ok((
                        r.get::<_, i32>(0)? != 0,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            ) {
                let mut gnodes = fetch_nodes_by_selector(conn, g_all, &g_ibs, &g_srcs);
                raw_total += gnodes.len();
                // Fail closed: a group whose options cannot be applied
                // (bad filter/script) contributes no nodes rather than
                // unfiltered ones the admin meant to exclude.
                match apply_node_options(&mut gnodes, &g_opts) {
                    Ok(()) => all_nodes.extend(gnodes),
                    Err(e) => {
                        if script_error.is_empty() { script_error = e; }
                    }
                }
            }
        }
    } else {
        all_nodes = fetch_nodes_by_selector(conn, source_all, inbound_ids_csv, source_ids_csv);
        raw_total = all_nodes.len();
    }

    if let Err(e) = apply_node_options(&mut all_nodes, options_json)
        .and_then(|()| assign_chain_roles(&mut all_nodes, options_json))
    {
        // Fail closed: never deliver nodes the pipeline failed to
        // filter/process as configured.
        all_nodes.clear();
        if script_error.is_empty() { script_error = e; }
    }
    let dropped = raw_total.saturating_sub(all_nodes.len());
    CollectedNodes { nodes: all_nodes, dropped, script_error }
}

/// One relay entry for an inbound: the forward's entry host/port that
/// clients connect to instead of the inbound's own address.
struct RelayEntry {
    id: i64,
    name: String,
    host: String,
    port: i64,
    region: String,
}

/// Load enabled relay entries per inbound id. A relay is usable only
/// when its forward is enabled and has a hop-0 entry port; the entry
/// host prefers the relay's share_host, then the entry node's
/// server_ip_v4 / server_ip (same口径 as inbound_relay_list).
fn load_relay_entries(conn: &Connection) -> HashMap<i64, Vec<RelayEntry>> {
    let mut map: HashMap<i64, Vec<RelayEntry>> = HashMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT r.id, r.inbound_id, r.name, r.share_host, COALESCE(f.name, ''),
                COALESCE(fp.port, 0), COALESCE(n.server_ip, ''),
                COALESCE(n.server_ip_v4, ''), COALESCE(n.region, '')
         FROM node_inbound_relay r
         JOIN forward f ON f.id = r.forward_id AND f.status = 1
         LEFT JOIN forward_port fp ON fp.forward_id = r.forward_id AND fp.hop_index = 0
         LEFT JOIN node n ON n.id = fp.node_id
         ORDER BY r.id ASC",
    ) else {
        return map;
    };
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?,
        ))
    }) {
        for (relay_id, inbound_id, name, share_host, fwd_name, port, server_ip, server_ip_v4, region) in
            rows.flatten()
        {
            let host = [share_host, server_ip_v4, server_ip]
                .into_iter()
                .map(|h| h.trim().to_string())
                .find(|h| !h.is_empty())
                .unwrap_or_default();
            if host.is_empty() || port <= 0 || port > 65535 {
                continue;
            }
            let name = if !name.trim().is_empty() {
                name.trim().to_string()
            } else {
                fwd_name.trim().to_string()
            };
            map.entry(inbound_id).or_default().push(RelayEntry {
                id: relay_id,
                name,
                host,
                port,
                region,
            });
        }
    }
    map
}

fn set_node_meta(node: &mut ShareNode, original: &str, source_id: i64, external: bool, line: &str, relay_id: i64) {
    if !node.extra.is_object() { node.extra = json!({}); }
    if let Some(obj) = node.extra.as_object_mut() {
        obj.entry("_original").or_insert_with(|| json!(original));
        obj.insert("_sourceId".into(), json!(source_id));
        obj.insert("_external".into(), json!(external || source_id > 0));
        obj.insert("_own".into(), json!(!external && source_id == 0));
        obj.insert("_line".into(), json!(line));
        obj.insert("_relayId".into(), json!(relay_id));
    }
}
pub fn node_meta_str<'a>(node: &'a ShareNode, key: &str) -> &'a str {
    node.extra.get(key).and_then(|v| v.as_str()).unwrap_or("")
}
pub fn node_meta_i64(node: &ShareNode, key: &str) -> i64 {
    node.extra.get(key).and_then(|v| v.as_i64()).unwrap_or(0)
}
pub fn node_order_key(node: &ShareNode) -> String {
    format!("{}|{}|{}|{}|{}|{}", node.id, node_meta_i64(node, "_relayId"), node_meta_str(node, "_line"), node.server, node.port, node_meta_str(node, "_original"))
}

fn fetch_nodes_by_selector(
    conn: &Connection,
    source_all: bool,
    inbound_ids_csv: &str,
    source_ids_csv: &str,
) -> Vec<ShareNode> {
    let wanted_ibs: HashSet<i64> = parse_id_list(inbound_ids_csv).into_iter().collect();
    let wanted_srcs: HashSet<i64> = parse_id_list(source_ids_csv).into_iter().collect();
    let relays = load_relay_entries(conn);

    let mut stmt = match conn.prepare(
        "SELECT ib.id, ib.name, ib.protocol, COALESCE(ib.share_host, ''),
                CASE WHEN ib.share_port > 0 THEN ib.share_port ELSE ib.port END,
                ib.settings, ib.transport, ib.security, ib.extra, n.region, ib.tags, ib.remark, ib.source_id,
                ib.relay_only, ib.accept_proxy_protocol, COALESCE(ib.share_address_mode, 'auto'),
                COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''), COALESCE(n.server_ip_v6, ''),
                COALESCE(ib.external, 0), COALESCE(rs.relay_only, 0),
                CASE WHEN ib.source_id > 0 THEN COALESCE(rs.enabled, 0) ELSE 1 END
         FROM node_inbound ib
         LEFT JOIN node n ON n.id = ib.node_id
         LEFT JOIN remote_source rs ON rs.id = ib.source_id
         WHERE ib.enabled = 1
         ORDER BY ib.inx ASC, ib.id ASC",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };

    let mut out = Vec::new();
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            r.get::<_, String>(10)?,
            r.get::<_, String>(11)?,
            r.get::<_, i64>(12)?,
            r.get::<_, i32>(13)? != 0,
            r.get::<_, i32>(14)? != 0,
            r.get::<_, String>(15)?,
            r.get::<_, String>(16)?,
            r.get::<_, String>(17)?,
            r.get::<_, String>(18)?,
            r.get::<_, i32>(19)? != 0,
            r.get::<_, i32>(20)? != 0,
            r.get::<_, i32>(21)? != 0,
        ))
    }) {
        for (id, name, protocol, share_host, port, settings_s, transport_s, security_s, extra_s, region, tags, remark, src_id, relay_only, accept_proxy_protocol, share_mode, server_ip, server_ip_v4, server_ip_v6, external, source_relay_only, source_enabled) in rows.flatten() {
            if !source_all && !wanted_ibs.contains(&id) && (src_id == 0 || !wanted_srcs.contains(&src_id)) {
                continue;
            }
            // A disabled (or deleted) remote source delivers nothing,
            // even when its nodes were explicitly selected.
            if src_id > 0 && !source_enabled {
                continue;
            }
            let external = external || src_id > 0;
            let extra: Value = crate::kernel::render::normalize_extra(
                &serde_json::from_str(&extra_s).unwrap_or_else(|_| json!({})),
            );
            let mut transport: Value =
                serde_json::from_str(&transport_s).unwrap_or_else(|_| json!({}));
            let mut security: Value =
                serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
            let protocol = crate::kernel::render::normalize_type_fields(
                &protocol,
                &mut transport,
                &mut security,
            );
            let base = ShareNode {
                id,
                name: name.clone(),
                protocol,
                server: String::new(),
                port: 0,
                settings: serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({})),
                transport,
                security,
                extra: extra.clone(),
                region: region.clone(),
                tags,
                remark,
            };
            // relayOnly (or PROXY-protocol accept, which the UI forces
            // into relay-only): the direct address must never appear in
            // a subscription. Only relay entries are emitted; with no
            // usable relay the inbound contributes nothing.
            let relay_only = relay_only || accept_proxy_protocol || (src_id > 0 && source_relay_only);
            if !relay_only {
                // shareAddressMode picks the dial address; imported
                // nodes (no node row) keep their stored server.
                let (resolved, _fell_back) = resolve_share_address(
                    &share_mode,
                    &share_host,
                    &server_ip,
                    &server_ip_v4,
                    &server_ip_v6,
                );
                let eff_server = if !resolved.is_empty() {
                    resolved
                } else {
                    extra
                        .get("server")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                };
                if !eff_server.is_empty() && port > 0 && port <= 65535 {
                    let mut direct = ShareNode {
                        server: eff_server,
                        port: port as u16,
                        ..base.clone()
                    };
                    set_node_meta(&mut direct, &name, src_id, external, "direct", 0);
                    out.push(direct);
                }
            }
            if let Some(entries) = relays.get(&id) {
                for entry in entries {
                    // Port hopping redirects on the landing node only;
                    // a relay entry is one forwarded port, so clients
                    // must not hop away from it.
                    let mut relay_base = base.clone();
                    if let Some(obj) = relay_base.settings.as_object_mut() {
                        obj.remove("portHopping");
                        obj.remove("ports");
                        obj.remove("mport");
                    }
                    let mut relay_node = ShareNode {
                        name: if entry.name.is_empty() {
                            name.clone()
                        } else {
                            entry.name.clone()
                        },
                        server: entry.host.clone(),
                        port: entry.port as u16,
                        region: if entry.region.is_empty() {
                            region.clone()
                        } else {
                            entry.region.clone()
                        },
                        ..relay_base
                    };
                    set_node_meta(&mut relay_node, &name, src_id, external, "relay", entry.id);
                    out.push(relay_node);
                }
            }
        }
    }
    out
}

fn compile_bounded_regex(pat: &str) -> Option<Regex> {
    RegexBuilder::new(pat).size_limit(256 * 1024).build().ok()
}

// ---------- pipeline options limits (stored-config DoS bounds) ----------

/// Serialized options size cap. Generous for nodeOrder with ~1000
/// nodes, far below anything that can amplify a subscription pull.
pub const MAX_OPTIONS_BYTES: usize = 256 * 1024;
/// Any single array inside options (ruleGroups, nodeOrder, chain
/// name/source lists, directIds, ...).
pub const MAX_OPTIONS_ARRAY: usize = 4096;
/// Any single string inside options (script, filters, prefix, ...).
pub const MAX_OPTIONS_STRING: usize = 16 * 1024;
/// Node name cap after rename/script/prefix expansion, so a
/// replacement like `$0$0$0...` cannot blow up the response.
pub const MAX_NODE_NAME_BYTES: usize = 256;

fn truncate_name(name: &mut String) {
    if name.len() > MAX_NODE_NAME_BYTES {
        let mut end = MAX_NODE_NAME_BYTES;
        while end > 0 && !name.is_char_boundary(end) { end -= 1; }
        name.truncate(end);
    }
}

/// Validate pipeline options at save time: size/array/string caps,
/// include/exclude/chain filter and rename regexes compile, script
/// stays inside the declarative subset. Render paths re-check via
/// the same helpers and fail closed, so legacy stored options that
/// violate this deliver no nodes instead of unfiltered ones.
pub fn validate_subscription_options(options_json: &str) -> Result<(), String> {
    if options_json.len() > MAX_OPTIONS_BYTES {
        return Err(format!("订阅选项过大（上限 {}KB）", MAX_OPTIONS_BYTES / 1024));
    }
    let trimmed = options_json.trim();
    if trimmed.is_empty() { return Ok(()); }
    let opts: Value = serde_json::from_str(trimmed)
        .map_err(|_| "订阅选项不是合法 JSON".to_string())?;
    if !opts.is_object() {
        return Err("订阅选项必须是 JSON 对象".into());
    }
    fn walk(v: &Value, depth: usize) -> Result<(), String> {
        if depth > 8 { return Err("订阅选项嵌套过深".into()); }
        match v {
            Value::Array(items) => {
                if items.len() > MAX_OPTIONS_ARRAY {
                    return Err(format!("订阅选项数组过长（上限 {MAX_OPTIONS_ARRAY}）"));
                }
                for item in items { walk(item, depth + 1)?; }
            }
            Value::Object(map) => {
                if map.len() > MAX_OPTIONS_ARRAY {
                    return Err(format!("订阅选项字段过多（上限 {MAX_OPTIONS_ARRAY}）"));
                }
                for item in map.values() { walk(item, depth + 1)?; }
            }
            Value::String(text) => {
                if text.len() > MAX_OPTIONS_STRING {
                    return Err(format!("订阅选项文本过长（上限 {}KB）", MAX_OPTIONS_STRING / 1024));
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(&opts, 0)?;
    for key in ["include", "exclude", "chainLanding", "chainRelay"] {
        if let Some(pat) = opts.get(key).and_then(|v| v.as_str()) {
            name_matcher(pat).map_err(|e| format!("{key} 过滤器无效: {e}"))?;
        }
    }
    if let Some(filters) = opts.get("chainSourceFilters").and_then(|v| v.as_object()) {
        for pat in filters.values().filter_map(|v| v.as_str()) {
            name_matcher(pat).map_err(|e| format!("chainSourceFilters 过滤器无效: {e}"))?;
        }
    }
    for (from, _) in rename_pairs(&opts)? {
        compile_bounded_regex(&from)
            .ok_or_else(|| format!("rename 正则无效: {from}"))?;
    }
    if let Some(script) = opts.get("script").and_then(|v| v.as_str()) {
        if !script.trim().is_empty() {
            validate_declarative_script(script)?;
        }
    }
    Ok(())
}

/// (from, to) rename pairs from either the array or the
/// `regex => replacement` text form. A non-empty line without a
/// separator is an error (fail closed) instead of being skipped.
fn rename_pairs(opts: &Value) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    if let Some(renames) = opts.get("rename").and_then(|v| v.as_array()) {
        for r in renames {
            let from = r.get("from").and_then(|v| v.as_str()).unwrap_or("");
            let to = r.get("to").and_then(|v| v.as_str()).unwrap_or("");
            if !from.is_empty() {
                out.push((from.to_string(), to.to_string()));
            }
        }
    } else if let Some(rename_str) = opts.get("rename").and_then(|v| v.as_str()) {
        for line in rename_str.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') { continue; }
            let pair = t.split_once("=>").or_else(|| t.split_once("->")).or_else(|| t.split_once('='));
            match pair {
                Some((from_raw, to_raw)) if !from_raw.trim().is_empty() => {
                    out.push((from_raw.trim().to_string(), to_raw.trim().to_string()));
                }
                _ => return Err(format!("rename 规则格式无效: {t}")),
            }
        }
    }
    Ok(out)
}

// ---------- subscription pipeline (node processing) ----------

/// (code, flag, display, name keywords) for region recognition.
const REGION_TABLE: &[(&str, &str, &str, &[&str])] = &[
    ("HK", "🇭🇰", "香港", &["香港", "hong kong", "hongkong"]),
    ("TW", "🇹🇼", "台湾", &["台湾", "台灣", "taiwan", "taipei", "台北"]),
    ("JP", "🇯🇵", "日本", &["日本", "japan", "tokyo", "osaka", "东京", "大阪"]),
    ("SG", "🇸🇬", "新加坡", &["新加坡", "singapore", "狮城"]),
    ("US", "🇺🇸", "美国", &["美国", "united states", "usa", "america", "los angeles", "san jose", "seattle", "dallas", "chicago", "new york", "洛杉矶", "圣何塞", "西雅图"]),
    ("KR", "🇰🇷", "韩国", &["韩国", "korea", "seoul", "首尔"]),
    ("GB", "🇬🇧", "英国", &["英国", "united kingdom", "london", "伦敦"]),
    ("DE", "🇩🇪", "德国", &["德国", "germany", "frankfurt", "法兰克福"]),
    ("FR", "🇫🇷", "法国", &["法国", "france", "paris", "巴黎"]),
    ("NL", "🇳🇱", "荷兰", &["荷兰", "netherlands", "amsterdam", "阿姆斯特丹"]),
    ("CA", "🇨🇦", "加拿大", &["加拿大", "canada", "toronto", "vancouver"]),
    ("AU", "🇦🇺", "澳大利亚", &["澳大利亚", "澳洲", "australia", "sydney", "悉尼"]),
    ("IN", "🇮🇳", "印度", &["印度", "india", "mumbai", "孟买"]),
    ("TH", "🇹🇭", "泰国", &["泰国", "thailand", "bangkok", "曼谷"]),
    ("VN", "🇻🇳", "越南", &["越南", "vietnam"]),
    ("MY", "🇲🇾", "马来西亚", &["马来西亚", "malaysia", "kuala lumpur"]),
    ("ID", "🇮🇩", "印度尼西亚", &["印度尼西亚", "印尼", "indonesia", "jakarta"]),
    ("PH", "🇵🇭", "菲律宾", &["菲律宾", "philippines", "manila"]),
    ("TR", "🇹🇷", "土耳其", &["土耳其", "turkey", "istanbul"]),
    ("RU", "🇷🇺", "俄罗斯", &["俄罗斯", "russia", "moscow", "莫斯科"]),
    ("BR", "🇧🇷", "巴西", &["巴西", "brazil"]),
    ("AR", "🇦🇷", "阿根廷", &["阿根廷", "argentina"]),
    ("MX", "🇲🇽", "墨西哥", &["墨西哥", "mexico"]),
    ("ES", "🇪🇸", "西班牙", &["西班牙", "spain", "madrid"]),
    ("IT", "🇮🇹", "意大利", &["意大利", "italy", "milan"]),
    ("SE", "🇸🇪", "瑞典", &["瑞典", "sweden", "stockholm"]),
    ("CH", "🇨🇭", "瑞士", &["瑞士", "switzerland", "zurich"]),
    ("PL", "🇵🇱", "波兰", &["波兰", "poland", "warsaw"]),
    ("UA", "🇺🇦", "乌克兰", &["乌克兰", "ukraine"]),
    ("AE", "🇦🇪", "阿联酋", &["阿联酋", "迪拜", "dubai", "uae"]),
    ("ZA", "🇿🇦", "南非", &["南非", "south africa"]),
    ("NZ", "🇳🇿", "新西兰", &["新西兰", "new zealand"]),
    ("CN", "🇨🇳", "中国", &["中国", "china", "上海", "北京", "广州", "深圳"]),
    ("MO", "🇲🇴", "澳门", &["澳门", "macau", "macao"]),
];

pub fn region_info(region: &str, name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let r = region.trim();
    // Strip a leading flag emoji / separators, then match code or name.
    let stripped: String = r.chars().skip_while(|c| !c.is_alphanumeric()).collect();
    let upper = stripped.trim().to_ascii_uppercase();
    for (code, flag, display, kws) in REGION_TABLE {
        if upper == *code || stripped.trim() == *display {
            return Some((code, flag, display));
        }
        if kws.iter().any(|k| stripped.to_ascii_lowercase().contains(&k.to_ascii_lowercase())) {
            return Some((code, flag, display));
        }
    }
    // Fall back to recognizing the region from the node name.
    let lower = name.to_ascii_lowercase();
    for (code, flag, display, kws) in REGION_TABLE {
        if kws.iter().any(|k| lower.contains(&k.to_ascii_lowercase())) {
            return Some((code, flag, display));
        }
        // Standalone code token in the name, e.g. "HK-01".
        if name.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t.eq_ignore_ascii_case(code)) {
            return Some((code, flag, display));
        }
    }
    None
}

/// Names that already mean something in generated profiles: builtin
/// policies (DIRECT/REJECT/...), our own groups, and service-group
/// names. A node or unknown region using one would shadow / hijack
/// that meaning in group and rule lines.
fn is_reserved_group_name(name: &str) -> bool {
    let n = name.trim();
    const RESERVED: &[&str] = &[
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "direct",
        "reject", "block", "Proxy", "proxy", MAIN_GROUP, FINAL_GROUP,
        "自动选择", "落地节点", "中转节点",
    ];
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(n))
        || TEMPLATE_CATEGORIES.iter().any(|c| c.name == n)
}

pub fn region_display(region: &str, name: &str) -> String {
    match region_info(region, name) {
        Some((_, flag, display)) => format!("{flag} {display}"),
        None => {
            // Unknown region text is spliced into group lines in
            // every format (`{region} = url-test, ...` in Surge/Loon,
            // `url-latency-benchmark={region}, ...` in QX), so only a
            // safe charset may pass; anything with a delimiter
            // (comma, '=', newline, brackets, ...) or a reserved
            // group name falls back to 「其他」instead of injecting
            // config structure. A leading flag emoji / symbols are
            // stripped before validating the remainder.
            let stripped = region
                .trim()
                .trim_start_matches(|c: char| !c.is_alphanumeric())
                .trim();
            let safe = !stripped.is_empty()
                && stripped.chars().count() <= 32
                && stripped.chars().any(|c| c.is_alphanumeric())
                && stripped.chars().all(|c| {
                    c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '·' | '(' | ')' | '&')
                })
                && !is_reserved_group_name(stripped);
            if safe { stripped.to_string() } else { "其他".into() }
        }
    }
}

/// Name matcher used by include/exclude and chain keywords: `/regex/`
/// is a regex, otherwise `a|b` keywords (substring, case-insensitive).
/// An invalid regex is an error, never a silent no-op: an exclude
/// filter that fails to compile must not leak the nodes it was meant
/// to drop (fail closed).
fn name_matcher(pattern: &str) -> Result<Option<Box<dyn Fn(&str) -> bool>>, String> {
    let p = pattern.trim();
    if p.is_empty() { return Ok(None); }
    if p.len() > 2 && p.starts_with('/') && p.ends_with('/') {
        let re = compile_bounded_regex(&p[1..p.len() - 1])
            .ok_or_else(|| format!("正则无效: {p}"))?;
        return Ok(Some(Box::new(move |s: &str| re.is_match(s))));
    }
    // A pattern with regex metachars keeps regex semantics (legacy
    // include/exclude); if it does not compile it is an error rather
    // than falling back to literal keywords. `|` alone is the
    // keyword separator and stays literal.
    if p.chars().any(|c| "\\^$.[]()*+?{}".contains(c)) {
        let re = compile_bounded_regex(p)
            .ok_or_else(|| format!("正则无效: {p}"))?;
        return Ok(Some(Box::new(move |s: &str| re.is_match(s))));
    }
    let keywords: Vec<String> = p.split('|').map(|k| k.trim().to_ascii_lowercase()).filter(|k| !k.is_empty()).collect();
    if keywords.is_empty() { return Ok(None); }
    Ok(Some(Box::new(move |s: &str| {
        let lower = s.to_ascii_lowercase();
        keywords.iter().any(|k| lower.contains(k))
    })))
}

fn opts_str_list(opts: &Value, key: &str) -> Vec<String> {
    opts.get(key).and_then(|v| v.as_array()).map(|a| {
        a.iter().take(MAX_OPTIONS_ARRAY)
            .filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
    }).unwrap_or_default()
}
fn opts_i64_list(opts: &Value, key: &str) -> Vec<i64> {
    opts.get(key).and_then(|v| v.as_array()).map(|a| {
        a.iter().take(MAX_OPTIONS_ARRAY).filter_map(|v| v.as_i64()).collect()
    }).unwrap_or_default()
}
fn opts_bool(opts: &Value, key: &str) -> bool {
    opts.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

/// Declarative subset of the frontend `operator(nodes)` script: we do
/// not execute user JavaScript. Supported patterns (the documented
/// example shape): `.filter((n) => !/re/.test(n.name))`,
/// `.filter((n) => /re/.test(n.name))`, `.map` with
/// `n.name = n.name.replace("a", "b")` / `.replace(/re/g, "b")`,
/// `.sort((a, b) => a.region.localeCompare(b.region))` and the name
/// variant. Anything else is an error (fail closed).
/// Reject any script construct outside the declarative subset, so a
/// script that mixes a supported filter with unsupported logic is
/// refused as a whole instead of silently applying only the
/// supported part (which could leak nodes the script meant to drop).
fn validate_declarative_script(script: &str) -> Result<(), String> {
    let s = script;
    let unsupported = || "脚本不受支持：仅支持声明式 filter/map 改名/sort（不执行 JavaScript）".to_string();
    // Only whitelisted method calls may appear.
    let method_re = Regex::new(r"\.([A-Za-z_$][A-Za-z0-9_$]*)\s*\(").unwrap();
    for cap in method_re.captures_iter(s) {
        if !matches!(&cap[1], "filter" | "map" | "sort" | "replace" | "test" | "localeCompare") {
            return Err(unsupported());
        }
    }
    // Control flow / declarations / ambient access are never part of
    // the subset.
    let keyword_re = Regex::new(
        r"\b(while|for|if|else|switch|try|catch|finally|throw|new|class|import|require|eval|Function|fetch|process|globalThis|window|document|console|let|const|var|await|async|yield|delete|typeof|instanceof)\b",
    )
    .unwrap();
    // Scan with string literals scrubbed so a rename target like
    // "New York" is not mistaken for the `new` keyword.
    let scrubbed = Regex::new(r#""[^"]*""#).unwrap().replace_all(s, "\"\"");
    let scrubbed = Regex::new(r"/(?:[^/\\]|\\.)+/[a-z]*").unwrap().replace_all(&scrubbed, "/x/");
    if keyword_re.is_match(&scrubbed) {
        return Err(unsupported());
    }
    // Every .filter( must be a supported name-regex filter, every
    // .name assignment a supported replace, at most one .sort( and
    // it must be a supported comparator.
    let filter_re = Regex::new(r"\.filter\(\s*\(?\s*\w+\s*\)?\s*=>\s*(!?)\s*/((?:[^/\\]|\\.)+)/[a-z]*\.test\(\s*\w+\.name\s*\)\s*\)").unwrap();
    let filters: Vec<_> = filter_re.captures_iter(s).collect();
    if s.matches(".filter(").count() != filters.len() {
        return Err(unsupported());
    }
    for cap in &filters {
        compile_bounded_regex(&cap[2]).ok_or("脚本筛选正则无效")?;
    }
    let replace_lit_re = Regex::new(r#"\.name\s*=\s*\w+\.name\.replace\(\s*"([^"]*)"\s*,\s*"([^"]*)"\s*\)"#).unwrap();
    let replace_re_re = Regex::new(r#"\.name\s*=\s*\w+\.name\.replace\(\s*/((?:[^/\\]|\\.)+)/[a-z]*\s*,\s*"([^"]*)"\s*\)"#).unwrap();
    let lit_count = replace_lit_re.captures_iter(s).count();
    let re_caps: Vec<_> = replace_re_re.captures_iter(s).collect();
    for cap in &re_caps {
        compile_bounded_regex(&cap[1]).ok_or("脚本改名正则无效")?;
    }
    // Assignments: only `.name = ...replace(...)` (counted above).
    // `+=`, `++`, `.server =` etc. are unsupported.
    let assign_re = Regex::new(r"\.(\w+)\s*(\+|-|\*|/)?=").unwrap();
    let mut assign_count = 0usize;
    for cap in assign_re.captures_iter(s) {
        if &cap[1] != "name" || cap.get(2).is_some() {
            return Err(unsupported());
        }
        assign_count += 1;
    }
    if assign_count != lit_count + re_caps.len() {
        return Err(unsupported());
    }
    if s.matches(".replace(").count() != lit_count + re_caps.len() {
        return Err(unsupported());
    }
    // .map( is only the wrapper around name replaces.
    if s.matches(".map(").count() > 0 && assign_count == 0 {
        return Err(unsupported());
    }
    let sort_count = s.matches(".sort(").count();
    let sort_supported = [
        "a.region.localeCompare(b.region)",
        "a.name.localeCompare(b.name)",
        "b.name.localeCompare(a.name)",
    ]
    .iter()
    .filter(|p| s.contains(**p))
    .count();
    if sort_count > 1 || sort_count != sort_supported {
        return Err(unsupported());
    }
    // Order must match evaluation order (filter -> rename -> sort);
    // a rename before a filter would change what the filter sees.
    let first_replace = s.find(".replace(");
    let last_filter = s.rfind(".filter(");
    if let (Some(fr), Some(lf)) = (first_replace, last_filter) {
        if lf > fr {
            return Err(unsupported());
        }
    }
    if let (Some(sort_pos), Some(fr)) = (s.find(".sort("), first_replace) {
        if sort_pos < fr {
            return Err(unsupported());
        }
    }
    if filters.is_empty() && assign_count == 0 && sort_count == 0 {
        return Err(unsupported());
    }
    Ok(())
}

fn apply_declarative_script(nodes: &mut Vec<ShareNode>, script: &str) -> Result<(), String> {
    validate_declarative_script(script)?;
    let s = script;
    let mut work = nodes.clone();
    // filter
    for cap in Regex::new(r"\.filter\(\s*\(?\s*\w+\s*\)?\s*=>\s*(!?)\s*/((?:[^/\\]|\\.)+)/[a-z]*\.test\(\s*\w+\.name\s*\)\s*\)")
        .unwrap().captures_iter(s) {
        let neg = &cap[1] == "!";
        let re = compile_bounded_regex(&cap[2]).ok_or("脚本筛选正则无效")?;
        work.retain(|n| re.is_match(&n.name) != neg);
    }
    // map replace literal
    for cap in Regex::new(r#"\.name\s*=\s*\w+\.name\.replace\(\s*"([^"]*)"\s*,\s*"([^"]*)"\s*\)"#)
        .unwrap().captures_iter(s) {
        let (from, to) = (cap[1].to_string(), cap[2].to_string());
        if !from.is_empty() {
            for n in work.iter_mut() {
                n.name = n.name.replace(&from, &to);
                truncate_name(&mut n.name);
            }
        }
    }
    for cap in Regex::new(r#"\.name\s*=\s*\w+\.name\.replace\(\s*/((?:[^/\\]|\\.)+)/[a-z]*\s*,\s*"([^"]*)"\s*\)"#)
        .unwrap().captures_iter(s) {
        let re = compile_bounded_regex(&cap[1]).ok_or("脚本改名正则无效")?;
        let to = cap[2].to_string();
        for n in work.iter_mut() {
            n.name = re.replace_all(&n.name, to.as_str()).to_string();
            truncate_name(&mut n.name);
        }
    }
    // sort
    if s.contains("a.region.localeCompare(b.region)") {
        work.sort_by(|a, b| region_display(&a.region, &a.name).cmp(&region_display(&b.region, &b.name)));
    } else if s.contains("a.name.localeCompare(b.name)") {
        work.sort_by(|a, b| a.name.cmp(&b.name));
    } else if s.contains("b.name.localeCompare(a.name)") {
        work.sort_by(|a, b| b.name.cmp(&a.name));
    }
    *nodes = work;
    Ok(())
}

/// Assign chain roles from subscription options (landing/relay), using
/// original names, source selection and legacy keywords. Sets
/// `_chainRole` metadata; drops unused source nodes when configured.
fn assign_chain_roles(nodes: &mut Vec<ShareNode>, options_json: &str) -> Result<(), String> {
    let trimmed = options_json.trim();
    if trimmed.is_empty() { return Ok(()); }
    let opts: Value = serde_json::from_str(trimmed)
        .map_err(|_| "订阅选项不是合法 JSON".to_string())?;
    let landing_names: HashSet<String> = opts_str_list(&opts, "chainLandingNames").into_iter().collect();
    let relay_names: HashSet<String> = opts_str_list(&opts, "chainRelayNames").into_iter().collect();
    let none_names: HashSet<String> = opts_str_list(&opts, "chainNoneNames").into_iter().collect();
    let landing_srcs: HashSet<i64> = opts_i64_list(&opts, "chainLandingSources").into_iter().collect();
    let relay_srcs: HashSet<i64> = opts_i64_list(&opts, "chainRelaySources").into_iter().collect();
    let landing_own = opts_bool(&opts, "chainLandingOwn");
    let legacy_landing = opts.get("chainLanding").and_then(|v| v.as_str()).unwrap_or("");
    let legacy_relay = opts.get("chainRelay").and_then(|v| v.as_str()).unwrap_or("");
    let picked = !landing_names.is_empty() || !relay_names.is_empty()
        || !landing_srcs.is_empty() || !relay_srcs.is_empty() || landing_own;
    if !picked && (legacy_landing.is_empty() || legacy_relay.is_empty()) {
        return Ok(());
    }
    let filters = opts.get("chainSourceFilters").cloned().unwrap_or(json!({}));
    // Invalid chain filters are errors, not "match everything":
    // silently treating every node as landing/relay would route
    // traffic through unintended chains.
    let landing_match = name_matcher(legacy_landing)
        .map_err(|e| format!("chainLanding 过滤器无效: {e}"))?;
    let relay_match = name_matcher(legacy_relay)
        .map_err(|e| format!("chainRelay 过滤器无效: {e}"))?;
    // Compile per-source filters up front (fail before mutating).
    let mut source_matchers: HashMap<i64, Option<Box<dyn Fn(&str) -> bool>>> = HashMap::new();
    if let Some(map) = filters.as_object() {
        for (k, v) in map {
            if let (Ok(sid), Some(pat)) = (k.parse::<i64>(), v.as_str()) {
                let m = name_matcher(pat)
                    .map_err(|e| format!("chainSourceFilters 过滤器无效: {e}"))?;
                source_matchers.insert(sid, m);
            }
        }
    }
    for n in nodes.iter_mut() {
        let original = {
            let o = node_meta_str(n, "_original");
            if o.is_empty() { n.name.clone() } else { o.to_string() }
        };
        let source_id = node_meta_i64(n, "_sourceId");
        let role = if landing_names.contains(&original) {
            "landing"
        } else if relay_names.contains(&original) {
            "relay"
        } else if none_names.contains(&original) {
            ""
        } else if source_id > 0 && (landing_srcs.contains(&source_id) || relay_srcs.contains(&source_id)) {
            let matched = match source_matchers.get(&source_id) {
                Some(Some(m)) => m(&original),
                _ => true,
            };
            if !matched { "" }
            else if landing_srcs.contains(&source_id) { "landing" } else { "relay" }
        } else if source_id == 0 && landing_own {
            "landing"
        } else if !picked {
            if landing_match.as_ref().map(|m| m(&original)).unwrap_or(false) { "landing" }
            else if relay_match.as_ref().map(|m| m(&original)).unwrap_or(false) { "relay" }
            else { "" }
        } else { "" };
        if !n.extra.is_object() { n.extra = json!({}); }
        if let Some(obj) = n.extra.as_object_mut() {
            obj.insert("_chainRole".into(), json!(role));
        }
    }
    if opts_bool(&opts, "chainDropUnused") {
        let chain_srcs: HashSet<i64> = landing_srcs.union(&relay_srcs).copied().collect();
        nodes.retain(|n| {
            let sid = node_meta_i64(n, "_sourceId");
            !(sid > 0 && chain_srcs.contains(&sid) && node_meta_str(n, "_chainRole").is_empty())
        });
    }
    Ok(())
}

pub fn chain_role(node: &ShareNode) -> &str {
    node_meta_str(node, "_chainRole")
}

fn apply_node_options(nodes: &mut Vec<ShareNode>, options_json: &str) -> Result<(), String> {
    // Fail closed on malformed/oversized stored options: delivering
    // unfiltered nodes would leak exactly what filters exclude.
    validate_subscription_options(options_json)?;
    let trimmed = options_json.trim();
    let opts: Value = if trimmed.is_empty() {
        json!({})
    } else {
        serde_json::from_str(trimmed).map_err(|_| "订阅选项不是合法 JSON".to_string())?
    };
    // Explicit direct/relay selection (node groups).
    if opts_bool(&opts, "explicitLines") {
        let direct_ids: HashSet<i64> = opts_i64_list(&opts, "directIds").into_iter().collect();
        let relay_ids: HashSet<i64> = opts_i64_list(&opts, "relayIds").into_iter().collect();
        nodes.retain(|n| {
            if node_meta_str(n, "_line") == "relay" {
                relay_ids.contains(&node_meta_i64(n, "_relayId"))
            } else {
                direct_ids.contains(&n.id)
            }
        });
    }
    // Lines strategy.
    match opts.get("lines").and_then(|v| v.as_str()).unwrap_or("") {
        "direct" => nodes.retain(|n| node_meta_str(n, "_line") != "relay"),
        "relay" => nodes.retain(|n| node_meta_str(n, "_line") == "relay"),
        "prefer_relay" => {
            let with_relay: HashSet<i64> = nodes.iter()
                .filter(|n| node_meta_str(n, "_line") == "relay")
                .map(|n| n.id).collect();
            nodes.retain(|n| node_meta_str(n, "_line") == "relay" || !with_relay.contains(&n.id));
        }
        _ => {}
    }
    if let Some(regions) = opts.get("regions").and_then(|v| v.as_array()) {
        let wanted: HashSet<String> = regions
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !wanted.is_empty() {
            nodes.retain(|n| {
                wanted.contains(&n.region.trim().to_ascii_lowercase())
                    || wanted.contains(&region_display(&n.region, &n.name).to_ascii_lowercase())
                    || region_info(&n.region, &n.name)
                        .map(|(code, _, display)| wanted.contains(&code.to_ascii_lowercase()) || wanted.contains(display))
                        .unwrap_or(false)
            });
        }
    }
    if let Some(protos) = opts.get("protocols").and_then(|v| v.as_array()) {
        let wanted: HashSet<String> = protos
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !wanted.is_empty() {
            nodes.retain(|n| wanted.contains(&n.protocol.trim().to_ascii_lowercase()));
        }
    }
    if let Some(inc) = opts.get("include").and_then(|v| v.as_str()) {
        if let Some(m) = name_matcher(inc).map_err(|e| format!("include 过滤器无效: {e}"))? {
            nodes.retain(|n| m(&n.name));
        }
    }
    if let Some(exc) = opts.get("exclude").and_then(|v| v.as_str()) {
        if let Some(m) = name_matcher(exc).map_err(|e| format!("exclude 过滤器无效: {e}"))? {
            nodes.retain(|n| !m(&n.name));
        }
    }
    for (from, to) in rename_pairs(&opts)? {
        let re = compile_bounded_regex(&from)
            .ok_or_else(|| format!("rename 正则无效: {from}"))?;
        for n in nodes.iter_mut() {
            n.name = re.replace_all(&n.name, to.as_str()).to_string();
            truncate_name(&mut n.name);
        }
    }
    if opts_bool(&opts, "addFlag") {
        for n in nodes.iter_mut() {
            if let Some((_, flag, _)) = region_info(&n.region, &n.name) {
                if !n.name.starts_with(flag) {
                    n.name = format!("{flag} {}", n.name);
                }
            }
        }
    }
    if let Some(prefix) = opts.get("prefix").and_then(|v| v.as_str()) {
        if !prefix.is_empty() {
            for n in nodes.iter_mut() {
                n.name = format!("{prefix}{}", n.name);
                truncate_name(&mut n.name);
            }
        }
    }
    let dedupe = opts
        .get("dedupe")
        .or_else(|| opts.get("dedup"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if dedupe {
        let mut seen = HashSet::new();
        nodes.retain(|n| seen.insert((n.protocol.clone(), n.server.clone(), n.port)));
    }
    if let Some(sort_dir) = opts.get("sort").and_then(|v| v.as_str()) {
        match sort_dir {
            "name" | "asc" => nodes.sort_by(|a, b| a.name.cmp(&b.name)),
            "desc" => nodes.sort_by(|a, b| b.name.cmp(&a.name)),
            _ => {}
        }
    }
    let order = opts_str_list(&opts, "nodeOrder");
    if !order.is_empty() {
        let rank: HashMap<String, usize> = order.into_iter().enumerate().map(|(i, k)| (k, i)).collect();
        nodes.sort_by_key(|n| rank.get(&node_order_key(n)).copied().unwrap_or(usize::MAX));
    }
    if let Some(script) = opts.get("script").and_then(|v| v.as_str()) {
        if !script.trim().is_empty() {
            apply_declarative_script(nodes, script)?;
        }
    }
    // Bound every emitted name (also covers oversized imported names).
    for n in nodes.iter_mut() {
        truncate_name(&mut n.name);
    }
    Ok(())
}

pub fn render_subscription_body(
    nodes: &[ShareNode],
    format: &str,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> (String, &'static str) {
    render_with_ctx(nodes, format, uuid_override, pwd_override, username_override, &PipelineCtx::default())
}

// ---------- pipeline rendering (groups / rules / chain / info) ----------

#[derive(Clone, Default)]
pub struct SubInfo {
    pub name: String,
    pub expire_ms: i64,
    pub used_bytes: i64,
    pub limit_bytes: i64,
    /// Non-empty when the subscription is disabled/expired/exhausted:
    /// only a placeholder node with this reason is emitted.
    pub reason: String,
}

#[derive(Clone, Default)]
struct PipelineCtx {
    region_groups: bool,
    rules: bool,
    rule_groups: Vec<String>,
    chain_hide_relays: bool,
    chain_relay_auto: bool,
    info_names: Vec<String>,
}

fn fmt_bytes(b: i64) -> String {
    let b = b.max(0) as f64;
    if b >= 1_099_511_627_776.0 { format!("{:.2} TB", b / 1_099_511_627_776.0) }
    else if b >= 1_073_741_824.0 { format!("{:.2} GB", b / 1_073_741_824.0) }
    else if b >= 1_048_576.0 { format!("{:.1} MB", b / 1_048_576.0) }
    else { format!("{:.0} KB", b / 1024.0) }
}

fn fmt_date_ms(ms: i64) -> String {
    // UTC+8 civil date from epoch ms (Howard Hinnant algorithm).
    let days = (ms + 8 * 3600 * 1000).div_euclid(86_400_000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn pipeline_ctx(options_json: &str, info: Option<&SubInfo>) -> PipelineCtx {
    let opts: Value = serde_json::from_str(options_json).unwrap_or(json!({}));
    let mut ctx = PipelineCtx {
        region_groups: opts_bool(&opts, "regionGroups"),
        rules: opts_bool(&opts, "rules"),
        // Dedupe + whitelist: repeated/unknown categories must not
        // expand into millions of rules on every pull.
        rule_groups: {
            let mut seen = HashSet::new();
            opts_str_list(&opts, "ruleGroups").into_iter()
                .filter(|k| category(k).is_some() && seen.insert(k.clone()))
                .collect()
        },
        chain_hide_relays: opts_bool(&opts, "chainHideRelays"),
        chain_relay_auto: opts_bool(&opts, "chainRelayAuto"),
        info_names: Vec::new(),
    };
    if let Some(info) = info {
        if !info.reason.is_empty() {
            ctx.info_names.push(info.reason.clone());
        } else if opts_bool(&opts, "infoNodes") {
            let traffic = if info.limit_bytes > 0 {
                format!("剩余流量：{} / {}", fmt_bytes(info.limit_bytes - info.used_bytes), fmt_bytes(info.limit_bytes))
            } else {
                format!("已用流量：{}", fmt_bytes(info.used_bytes))
            };
            let expiry = if info.expire_ms > 0 {
                format!("到期：{}", fmt_date_ms(info.expire_ms))
            } else {
                "到期：永不过期".to_string()
            };
            ctx.info_names = vec![traffic, expiry];
        }
    }
    ctx
}

fn chain_active(nodes: &[ShareNode]) -> bool {
    nodes.iter().any(|n| chain_role(n) == "landing")
        && nodes.iter().any(|n| chain_role(n) == "relay")
}

/// Region groups: display name -> node names (unique-name aligned).
fn region_group_map(nodes: &[ShareNode], names: &[String], ctx: &PipelineCtx) -> Vec<(String, Vec<String>)> {
    let mut order: Vec<String> = Vec::new();
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (n, name) in nodes.iter().zip(names.iter()) {
        if ctx.chain_hide_relays && chain_role(n) == "relay" { continue; }
        let display = region_display(&n.region, &n.name);
        if !map.contains_key(&display) { order.push(display.clone()); }
        map.entry(display).or_default().push(name.clone());
    }
    order.into_iter().map(|k| {
        let v = map.remove(&k).unwrap_or_default();
        (k, v)
    }).collect()
}

fn visible_names(nodes: &[ShareNode], names: &[String], ctx: &PipelineCtx) -> Vec<String> {
    nodes.iter().zip(names.iter())
        .filter(|(n, _)| !(ctx.chain_hide_relays && chain_role(n) == "relay"))
        .map(|(_, name)| name.clone()).collect()
}

fn role_names(nodes: &[ShareNode], names: &[String], role: &str) -> Vec<String> {
    nodes.iter().zip(names.iter())
        .filter(|(n, _)| chain_role(n) == role)
        .map(|(_, name)| name.clone()).collect()
}

/// Selected rule categories expanded (service-group dest names).
fn pipeline_rules(ctx: &PipelineCtx) -> Vec<ExpandedRule> {
    if !ctx.rules { return Vec::new(); }
    let builder = json!({
        "serviceGroups": true,
        "final": MAIN_GROUP,
        "rules": ctx.rule_groups.iter().map(|k| json!({"type": "category", "value": k})).collect::<Vec<_>>(),
    });
    expand_builder_rules(&builder)
}

fn pipeline_service_groups(ctx: &PipelineCtx, region_groups: &[(String, Vec<String>)]) -> Vec<Value> {
    if !ctx.rules { return Vec::new(); }
    let builder = json!({
        "serviceGroups": true,
        "final": MAIN_GROUP,
        "rules": ctx.rule_groups.iter().map(|k| json!({"type": "category", "value": k})).collect::<Vec<_>>(),
    });
    let mut groups = template_service_groups(&builder);
    // AI defaults to the US region group when present (frontend copy).
    let us = region_groups.iter().find(|(name, _)| name.contains("美国")).map(|(n, _)| n.clone());
    if let Some(us) = us {
        for g in groups.iter_mut() {
            if g["key"] == "ai" {
                if let Some(members) = g["members"].as_array_mut() {
                    members.retain(|m| m.as_str() != Some(us.as_str()));
                    members.insert(0, json!(us));
                }
            }
        }
    }
    groups
}

pub fn render_subscription_body_pipeline(
    nodes: &[ShareNode],
    format: &str,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    options_json: &str,
    info: Option<&SubInfo>,
) -> (String, &'static str) {
    let ctx = pipeline_ctx(options_json, info);
    // Disabled/expired: only the placeholder info node.
    if info.map(|i| !i.reason.is_empty()).unwrap_or(false) {
        return render_with_ctx(&[], format, uuid_override, pwd_override, username_override, &ctx);
    }
    render_with_ctx(nodes, format, uuid_override, pwd_override, username_override, &ctx)
}

fn render_with_ctx(
    nodes: &[ShareNode],
    format: &str,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
) -> (String, &'static str) {
    match format {
        "clash" => (render_clash_yaml_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "text/yaml; charset=utf-8"),
        // Stash: nodes only (frontend copy), no builtin rules/chain.
        "stash" => {
            let mut plain = ctx.clone();
            plain.rules = false; plain.region_groups = false;
            (render_clash_yaml_ctx(nodes, uuid_override, pwd_override, username_override, &plain), "text/yaml; charset=utf-8")
        }
        "singbox" => (render_singbox_json_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "application/json; charset=utf-8"),
        "surge" => (render_surge_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "text/plain; charset=utf-8"),
        "loon" => (render_loon_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "text/plain; charset=utf-8"),
        "qx" => (render_qx_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "text/plain; charset=utf-8"),
        "shadowrocket" if ctx.rules || ctx.region_groups || chain_active(nodes) => {
            // Shadowrocket takes a full Clash-style profile for rules.
            (render_clash_yaml_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "text/yaml; charset=utf-8")
        }
        "shadowrocket" => {
            let mut lines: Vec<String> = ctx.info_names.iter().map(|n| info_share_uri(n)).collect();
            lines.extend(nodes.iter().filter_map(|n| build_share_uri(n, uuid_override, pwd_override, username_override)));
            (lines.join("\n"), "text/plain; charset=utf-8")
        }
        _ => {
            let mut lines: Vec<String> = ctx.info_names.iter().map(|n| info_share_uri(n)).collect();
            lines.extend(nodes.iter().filter_map(|n| build_share_uri(n, uuid_override, pwd_override, username_override)));
            (general_purpose::STANDARD.encode(lines.join("\n")), "text/plain; charset=utf-8")
        }
    }
}

fn info_share_uri(name: &str) -> String {
    // Placeholder that cannot connect (frontend copy says so).
    let encoded: String = name.bytes().map(|b| {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() }
        else { format!("%{b:02X}") }
    }).collect();
    format!("ss://YWVzLTI1Ni1nY206aW5mbw@127.0.0.1:1#{encoded}")
}

fn resolve_clash_sni(node: &ShareNode) -> &str {
    node_sni(node)
}

/// Snell version from settings: the frontend stores a number, older or
/// imported data may carry a string ("5" / "v5"). Defaults to 5.
fn snell_version(settings: &Value) -> i64 {
    match settings.get("snellVersion").or_else(|| settings.get("version")) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(5),
        Some(Value::String(v)) => v.trim().trim_start_matches('v').parse().unwrap_or(5),
        _ => 5,
    }
}


/// Transport type, lower-cased, `raw` folded to `tcp`.
fn node_net(n: &ShareNode) -> String {
    let net = n
        .transport
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    if net == "raw" || net.is_empty() {
        "tcp".into()
    } else {
        net
    }
}

/// Whether mihomo can express this protocol+transport. Anything
/// else (vmess/trojan xhttp, trojan h2/http, kcp/quic/mkcp, ...)
/// skips the node instead of degrading to a TCP entry that cannot
/// connect. VLESS xhttp and vmess/vless http/h2 are supported.
fn mihomo_transport_supported(protocol: &str, net: &str) -> bool {
    match protocol {
        "vless" => matches!(net, "tcp" | "ws" | "httpupgrade" | "grpc" | "h2" | "http" | "xhttp"),
        "vmess" => matches!(net, "tcp" | "ws" | "httpupgrade" | "grpc" | "h2" | "http"),
        "trojan" => matches!(net, "tcp" | "ws" | "grpc"),
        _ => true,
    }
}

/// Whether sing-box can express this protocol+transport (its
/// transport block knows ws/grpc/httpupgrade/http; xhttp, kcp and
/// quic have no equivalent and must skip, not fall back to TCP).
fn singbox_transport_supported(protocol: &str, net: &str) -> bool {
    match protocol {
        "vless" | "vmess" | "trojan" => {
            matches!(net, "tcp" | "ws" | "httpupgrade" | "grpc" | "h2" | "http")
        }
        _ => true,
    }
}

/// Hysteria2 obfuscation for text formats: `None` = skip the node
/// (unknown obfs type, or a type with no password — neither may
/// degrade to plain or salamander), `Some(None)` = no obfuscation,
/// `Some(Some(key))` = the official Surge/Loon/QX key name for the
/// configured type (`salamander-password` / `gecko-password`). A
/// password with no stored type keeps the historical salamander.
fn hy2_obfs_text_key(n: &ShareNode) -> Option<Option<&'static str>> {
    let (ty, pwd) = node_obfs(n);
    if ty.is_empty() {
        return Some(if pwd.is_empty() {
            None
        } else {
            Some("salamander-password")
        });
    }
    if pwd.is_empty() {
        return None;
    }
    match ty.as_str() {
        "salamander" => Some(Some("salamander-password")),
        "gecko" => Some(Some("gecko-password")),
        _ => None,
    }
}

/// Whether a hysteria2 node may be emitted at all in formats that
/// name the obfs type explicitly (mihomo/sing-box/share): unknown
/// type or type-without-password skips instead of degrading.
fn hy2_obfs_supported(n: &ShareNode) -> bool {
    hy2_obfs_text_key(n).is_some()
}

/// Hysteria2 download bandwidth in Mbps for Surge/Loon/QX
/// `download-bandwidth`, from whichever alias stored it. Values
/// may be a number or a string like "100" / "100 Mbps".
fn hy2_download_mbps(n: &ShareNode) -> Option<i64> {
    for key in ["down", "downMbps", "down_mbps", "downloadBandwidth", "download-bandwidth"] {
        match n.settings.get(key) {
            Some(Value::Number(v)) => {
                if let Some(v) = v.as_i64().filter(|v| *v > 0) {
                    return Some(v);
                }
            }
            Some(Value::String(v)) => {
                let digits: String = v
                    .trim()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(v) = digits.parse::<i64>() {
                    if v > 0 {
                        return Some(v);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Port list/range value with only digits and range/list
/// separators kept (the generic kv sanitizer would eat the commas
/// separating ranges).
fn sanitize_ports(v: &str) -> String {
    v.chars()
        .filter(|c| c.is_ascii_digit() || matches!(c, ',' | '-' | ':' | ';'))
        .collect()
}

/// Field order following the mihomo wiki proxy examples
/// (https://wiki.metacubex.one/config/proxies/): common fields first
/// (name/type/server/port/udp), then protocol credentials, TLS, and
/// transport options. Unknown fields keep alphabetical order at the end.
const MIHOMO_FIELD_ORDER: &[&str] = &[
    "name", "type", "server", "port", "ports", "port-range", "ip-version",
    "udp", "uuid", "alterId", "token", "cipher", "password", "psk", "username",
    "flow", "packet-encoding", "encryption", "transport", "multiplexing",
    "handshake-mode", "private-key", "public-key", "ip", "ipv6",
    "allowed-ips", "mtu", "tls", "servername", "sni", "alpn",
    "fingerprint", "client-fingerprint", "skip-cert-verify",
    "name-cert-verify", "obfs", "obfs-password", "obfs-opts", "up", "down",
    "congestion-controller", "udp-relay-mode", "reduce-rtt", "disable-sni",
    "idle-session-check-interval", "idle-session-timeout", "min-idle-session",
    "plugin", "plugin-opts", "host", "version", "reality-opts", "short-id",
    "support-x25519mlkem768", "network", "ws-opts", "h2-opts", "http-opts", "path", "headers",
    "grpc-opts", "grpc-service-name", "xhttp-opts", "udp-over-tcp", "udp-over-tcp-version",
    "smux", "tfo", "dialer-proxy",
];

fn ordered_yaml(value: &Value) -> serde_yaml::Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(k, _)| {
                MIHOMO_FIELD_ORDER
                    .iter()
                    .position(|f| f == &k.as_str())
                    .unwrap_or(usize::MAX)
            });
            let mut out = serde_yaml::Mapping::new();
            for (k, v) in entries {
                out.insert(
                    serde_yaml::Value::String(k.clone()),
                    ordered_yaml(v),
                );
            }
            serde_yaml::Value::Mapping(out)
        }
        Value::Array(items) => {
            serde_yaml::Value::Sequence(items.iter().map(ordered_yaml).collect())
        }
        Value::String(v) => serde_yaml::Value::String(v.clone()),
        Value::Bool(v) => serde_yaml::Value::Bool(*v),
        Value::Number(v) => {
            if let Some(i) = v.as_i64() {
                serde_yaml::Value::Number(i.into())
            } else if let Some(u) = v.as_u64() {
                serde_yaml::Value::Number(u.into())
            } else {
                serde_yaml::Value::Number(v.as_f64().unwrap_or_default().into())
            }
        }
        Value::Null => serde_yaml::Value::Null,
    }
}

fn render_clash_yaml_ctx(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
) -> String {
    let mut proxies = Vec::new();
    let mut names = Vec::new();
    let mut emitted_nodes: Vec<ShareNode> = Vec::new();
    let mut used_names: HashSet<String> = ctx.info_names.iter().cloned().collect();
    let region_groups: HashSet<String> = nodes
        .iter()
        .map(|n| region_display(&n.region, &n.name))
        .collect();
    let chain = chain_active(nodes);
    for n in nodes {
        // Reality without a public key cannot connect; skip the
        // node instead of emitting a reality-opts-less entry.
        if node_reality_missing_pbk(n) {
            continue;
        }
        let uuid = effective_uuid(n, uuid_override);
        let pwd_owned = effective_client_password(n, pwd_override);
        let pwd = pwd_owned.as_str();
        let sni = resolve_clash_sni(n);
        let sec_owned = crate::kernel::share::node_security_type(n);
        let sec = sec_owned.as_str();
        let net_owned = node_net(n);
        let net_raw = net_owned.as_str();
        let net = if net_raw == "httpupgrade" { "ws" } else { net_raw };
        // Transports mihomo cannot express for this protocol skip
        // the node rather than degrading to TCP; same for a
        // hysteria2 obfs type/password combination we cannot name.
        if !mihomo_transport_supported(&n.protocol, net_raw) {
            continue;
        }
        if n.protocol == "hysteria2" && !hy2_obfs_supported(n) {
            continue;
        }
        // mihomo snell has no userkey: skip rather than emit a
        // node that authenticates differently.
        if n.protocol == "snell" && !node_snell_userkey(n).is_empty() {
            continue;
        }
        let insecure = node_insecure(n);
        let fp = node_fingerprint(n);
        let alpn = node_alpn(n);

        let base_name = if n.name.trim().is_empty() {
            format!("{}:{}", n.server, n.port)
        } else {
            n.name.trim().to_string()
        };
        let unique_name =
            dedupe_display_name(&base_name, &mut used_names, &region_groups);

        let mut p = serde_json::Map::new();
        p.insert("name".into(), json!(unique_name));
        p.insert("server".into(), json!(n.server));
        p.insert("port".into(), json!(n.port));
        // ShadowTLS is a TCP-only wrapper and settings.udp=false
        // disables relay: neither may claim UDP.
        p.insert("udp".into(), json!(node_udp_enabled(n)));
        if insecure {
            p.insert("skip-cert-verify".into(), json!(true));
        }

        let insert_transport = |m: &mut serde_json::Map<String, Value>| {
            let path = {
                let p = transport_path(n);
                if p.is_empty() { "/" } else { p }
            };
            let host = transport_host(n);
            match net_raw {
                "ws" | "httpupgrade" => {
                    let mut ws = json!({ "path": path });
                    let mut headers = serde_json::Map::new();
                    for (k, v) in transport_headers(n) {
                        headers.insert(k, json!(v));
                    }
                    if !host.is_empty()
                        && !headers.keys().any(|k| k.eq_ignore_ascii_case("host"))
                    {
                        headers.insert("Host".into(), json!(host));
                    }
                    if !headers.is_empty() {
                        ws["headers"] = Value::Object(headers);
                    }
                    if let Some(ed) = transport_max_early_data(n) {
                        ws["max-early-data"] = json!(ed);
                    }
                    let ed_header = transport_early_data_header(n);
                    if !ed_header.is_empty() {
                        ws["early-data-header-name"] = json!(ed_header);
                    }
                    if net_raw == "httpupgrade" {
                        ws["v2ray-http-upgrade"] = json!(true);
                        ws["v2ray-http-upgrade-fast-open"] = json!(true);
                    }
                    m.insert("ws-opts".into(), ws);
                }
                "grpc" => {
                    let sn = transport_service_name(n);
                    let sn = if sn.is_empty() { transport_path(n) } else { sn };
                    let mut grpc = serde_json::Map::new();
                    if !sn.is_empty() {
                        grpc.insert("grpc-service-name".into(), json!(sn));
                    }
                    let authority = transport_authority(n);
                    if !authority.is_empty() {
                        grpc.insert("authority".into(), json!(authority));
                    }
                    if transport_multi_mode(n) {
                        grpc.insert("multi-mode".into(), json!(true));
                    }
                    if let Some(ua) = value_str(&n.transport, &["grpcUserAgent"]) {
                        grpc.insert("grpc-user-agent".into(), json!(ua));
                    }
                    if !grpc.is_empty() {
                        m.insert("grpc-opts".into(), Value::Object(grpc));
                    }
                }
                "h2" => {
                    let mut h2 = json!({ "path": path });
                    if !host.is_empty() {
                        h2["host"] = json!([host]);
                    }
                    m.insert("h2-opts".into(), h2);
                }
                "http" => {
                    let mut http = json!({ "path": [path] });
                    if !host.is_empty() {
                        http["headers"] = json!({ "Host": [host] });
                    }
                    m.insert("http-opts".into(), http);
                }
                "xhttp" => {
                    let mut xh = json!({ "path": path });
                    if !host.is_empty() {
                        xh["host"] = json!(host);
                    }
                    if let Some(mode) = value_str(&n.transport, &["mode"]) {
                        xh["mode"] = json!(mode);
                    }
                    m.insert("xhttp-opts".into(), xh);
                }
                _ => {}
            }
        };

        match n.protocol.as_str() {
            "vless" => {
                p.insert("type".into(), json!("vless"));
                p.insert("uuid".into(), json!(uuid));
                p.insert("network".into(), json!(net));
                if let Some(enc) = value_str(&n.settings, &["encryption"]) {
                    p.insert("encryption".into(), json!(enc));
                }
                p.insert(
                    "packet-encoding".into(),
                    json!(node_packet_encoding(n)),
                );
                // Flow only when valid for this transport/security
                // (vision over tcp+tls/reality); else omit, keep node.
                if let Some(flow) = valid_vless_flow(n) {
                    p.insert("flow".into(), json!(flow));
                }
                if sec == "tls" || sec == "reality" {
                    p.insert("tls".into(), json!(true));
                    if !sni.is_empty() {
                        p.insert("servername".into(), json!(sni));
                    }
                    if !fp.is_empty() {
                        p.insert("client-fingerprint".into(), json!(fp));
                    } else if sec == "reality" {
                        p.insert("client-fingerprint".into(), json!("chrome"));
                    }
                    if !alpn.is_empty() {
                        p.insert("alpn".into(), json!(alpn));
                    }
                    if sec == "reality" {
                        let pbk = node_public_key(n);
                        let sid = node_short_id(n);
                        if !pbk.is_empty() {
                            let mut ro = json!({ "public-key": pbk, "support-x25519mlkem768": node_support_x25519_mlkem768(n) });
                            if !sid.is_empty() {
                                ro["short-id"] = json!(sid);
                            }
                            p.insert("reality-opts".into(), ro);
                        }
                    }
                }
                insert_transport(&mut p);
            }
            "vmess" => {
                p.insert("type".into(), json!("vmess"));
                p.insert("uuid".into(), json!(uuid));
                p.insert("alterId".into(), json!(node_alter_id(n)));
                p.insert(
                    "cipher".into(),
                    json!(value_str(&n.settings, &["cipher", "security"]).unwrap_or("auto")),
                );
                p.insert("network".into(), json!(net));
                if n.settings.get("packetEncoding").is_some() {
                    p.insert(
                        "packet-encoding".into(),
                        json!(node_packet_encoding(n)),
                    );
                }
                if let Some(v) = value_bool(&n.settings, &["globalPadding"]) {
                    p.insert("global-padding".into(), json!(v));
                }
                if let Some(v) = value_bool(&n.settings, &["authenticatedLength"]) {
                    p.insert("authenticated-length".into(), json!(v));
                }
                if sec == "tls" || sec == "reality" {
                    p.insert("tls".into(), json!(true));
                    if !sni.is_empty() {
                        p.insert("servername".into(), json!(sni));
                    }
                    if !fp.is_empty() {
                        p.insert("client-fingerprint".into(), json!(fp));
                    } else if sec == "reality" {
                        p.insert("client-fingerprint".into(), json!("chrome"));
                    }
                    if !alpn.is_empty() {
                        p.insert("alpn".into(), json!(alpn));
                    }
                    if sec == "reality" {
                        let pbk = node_public_key(n);
                        let sid = node_short_id(n);
                        if !pbk.is_empty() {
                            let mut ro = json!({ "public-key": pbk, "support-x25519mlkem768": node_support_x25519_mlkem768(n) });
                            if !sid.is_empty() {
                                ro["short-id"] = json!(sid);
                            }
                            p.insert("reality-opts".into(), ro);
                        }
                    }
                }
                insert_transport(&mut p);
            }
            "trojan" => {
                p.insert("type".into(), json!("trojan"));
                p.insert("password".into(), json!(pwd));
                p.insert("network".into(), json!(net));
                if let Some((method, ss_pwd)) = node_trojan_ss(n) {
                    p.insert(
                        "ss-opts".into(),
                        json!({ "enabled": true, "method": method, "password": ss_pwd }),
                    );
                }
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
                if !fp.is_empty() {
                    p.insert("client-fingerprint".into(), json!(fp));
                } else if sec == "reality" {
                    p.insert("client-fingerprint".into(), json!("chrome"));
                }
                if !alpn.is_empty() {
                    p.insert("alpn".into(), json!(alpn));
                }
                if sec == "reality" {
                    let pbk = node_public_key(n);
                    let sid = node_short_id(n);
                    if !pbk.is_empty() {
                        let mut ro = json!({ "public-key": pbk, "support-x25519mlkem768": node_support_x25519_mlkem768(n) });
                        if !sid.is_empty() {
                            ro["short-id"] = json!(sid);
                        }
                        p.insert("reality-opts".into(), ro);
                    }
                }
                insert_transport(&mut p);
            }
            "shadowsocks" => {
                p.insert("type".into(), json!("ss"));
                // Plugin from whichever representation stored it
                // (security block, clash plugin+opts, raw SIP003),
                // in mihomo dialect (obfs + mode/host, shadow-tls
                // + host/password/version).
                if let Some((plugin, opts)) = ss_clash_plugin(n) {
                    p.insert("plugin".into(), json!(plugin));
                    if opts.as_object().is_some_and(|o| !o.is_empty()) {
                        p.insert("plugin-opts".into(), opts);
                    }
                }
                p.insert("cipher".into(), json!(node_ss_method(n)));
                p.insert("password".into(), json!(pwd));
                if let Some(v) =
                    value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp"])
                {
                    p.insert("udp-over-tcp".into(), json!(v));
                    let version = value_i64(
                        &n.settings,
                        &["udpOverTcpVersion", "udp-over-tcp-version"],
                    )
                    .unwrap_or(2);
                    p.insert("udp-over-tcp-version".into(), json!(version));
                } else if let Some(version) = value_i64(
                    &n.settings,
                    &["udpOverTcpVersion", "udp-over-tcp-version"],
                ) {
                    p.insert("udp-over-tcp-version".into(), json!(version));
                }
                if let Some(v) = value_bool(&n.settings, &["multiplex"]) {
                    p.insert("smux".into(), json!({ "enabled": v }));
                }
                if let Some(v) = value_bool(
                    &n.settings,
                    &["tcpFastOpen", "tcp-fast-open", "tfo"],
                ) {
                    p.insert("tfo".into(), json!(v));
                }
                if shadowtls_params(n).is_some() {
                    let stls_fp = shadowtls_fingerprint(n);
                    if !stls_fp.is_empty() {
                        p.insert("client-fingerprint".into(), json!(stls_fp));
                    }
                }
            }
            "hysteria2" => {
                p.insert("type".into(), json!("hysteria2"));
                p.insert("password".into(), json!(pwd));
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
                // QUIC has no uTLS: never emit client-fingerprint.
                if !alpn.is_empty() {
                    p.insert("alpn".into(), json!(alpn));
                }
                let (obfs_ty, obfs_pwd) = node_obfs(n);
                if !obfs_pwd.is_empty() {
                    p.insert(
                        "obfs".into(),
                        json!(if obfs_ty.is_empty() { "salamander" } else { &obfs_ty }),
                    );
                    p.insert("obfs-password".into(), json!(obfs_pwd));
                }
                let ports = node_ports(n);
                if !ports.is_empty() {
                    p.insert("ports".into(), json!(ports));
                }
                if let Some((lo, hi)) = node_hop_interval(n) {
                    p.insert(
                        "hop-interval".into(),
                        if lo == hi {
                            json!(lo)
                        } else {
                            json!(format!("{lo}-{hi}"))
                        },
                    );
                }
                if let Some(up) = value_bandwidth_mbps(&n.settings, &["up", "upMbps"]) {
                    p.insert("up".into(), json!(up));
                }
                if let Some(down) = value_bandwidth_mbps(&n.settings, &["down", "downMbps"]) {
                    p.insert("down".into(), json!(down));
                }
                if let Some(profile) =
                    value_str(&n.settings, &["bbrProfile", "bbr-profile"])
                {
                    p.insert("bbr-profile".into(), json!(profile));
                }
            }
            "tuic" => {
                p.insert("type".into(), json!("tuic"));
                if uuid.is_empty() {
                    if let Some(token) = value_str(&n.settings, &["token"]) {
                        p.insert("token".into(), json!(token));
                    }
                } else {
                    p.insert("uuid".into(), json!(uuid));
                    p.insert("password".into(), json!(pwd));
                }
                p.insert(
                    "congestion-controller".into(),
                    json!(value_str(
                        &n.settings,
                        &["congestionControl", "congestion_control", "congestion"]
                    )
                    .unwrap_or("bbr")),
                );
                p.insert(
                    "alpn".into(),
                    json!(if alpn.is_empty() { vec!["h3".to_string()] } else { alpn.clone() }),
                );
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
                // QUIC has no uTLS: never emit client-fingerprint.
                if value_bool(&n.settings, &["udpOverStream", "udp-over-stream"])
                    .unwrap_or(false)
                {
                    p.insert("udp-over-stream".into(), json!(true));
                } else if let Some(mode) =
                    value_str(&n.settings, &["udpRelayMode", "udp_relay_mode"])
                {
                    p.insert("udp-relay-mode".into(), json!(mode));
                }
                if value_bool(&n.settings, &["disableSni", "disable-sni"]).unwrap_or(false) {
                    p.insert("disable-sni".into(), json!(true));
                }
                if node_zero_rtt(n) == Some(true) {
                    p.insert("reduce-rtt".into(), json!(true));
                }
                if let Some(secs) = value_duration_secs(&n.settings, &["heartbeat"]) {
                    // mihomo heartbeat-interval is milliseconds.
                    p.insert("heartbeat-interval".into(), json!(secs * 1000));
                }
                if let Some(secs) =
                    value_duration_secs(&n.settings, &["authTimeout", "auth_timeout"])
                {
                    p.insert("auth-timeout".into(), json!(secs));
                }
                let ports = node_ports(n);
                if !ports.is_empty() {
                    p.insert("ports".into(), json!(ports));
                }
                if let Some((lo, hi)) = node_hop_interval(n) {
                    p.insert(
                        "hop-interval".into(),
                        if lo == hi {
                            json!(lo)
                        } else {
                            json!(format!("{lo}-{hi}"))
                        },
                    );
                }
            }
            "snell" => {
                p.insert("type".into(), json!("snell"));
                p.insert("psk".into(), json!(pwd));
                let version = snell_version(&n.settings);
                p.insert("version".into(), json!(version));
                if version == 6 {
                    if let Some(mode) = snell_mode(&n.settings) {
                        if mode != "default" {
                            p.insert("mode".into(), json!(mode));
                        }
                    }
                }
                if let Some(v) = value_bool(&n.settings, &["reuse"]) {
                    p.insert("reuse".into(), json!(v));
                }
                let (obfs_ty, _) = node_obfs(n);
                if !obfs_ty.is_empty() {
                    let mut opts = json!({ "mode": obfs_ty });
                    if let Some(host) = value_str(&n.settings, &["obfsHost", "obfs-host"]) {
                        opts["host"] = json!(host);
                    }
                    if let Some(uri) = value_str(&n.settings, &["obfsUri", "obfs-uri"]) {
                        if uri != "/" {
                            opts["path"] = json!(uri);
                        }
                    }
                    p.insert("obfs-opts".into(), opts);
                }
            }
            "socks" | "http" => {
                p.insert(
                    "type".into(),
                    json!(if n.protocol == "socks" { "socks5" } else { "http" }),
                );
                p.insert(
                    "username".into(),
                    json!(node_username(n, username_override)),
                );
                if !pwd.is_empty() {
                    p.insert("password".into(), json!(pwd));
                }
                if sec == "tls" {
                    p.insert("tls".into(), json!(true));
                    if !sni.is_empty() {
                        p.insert("sni".into(), json!(sni));
                    }
                    if !fp.is_empty() {
                        p.insert("client-fingerprint".into(), json!(fp));
                    }
                    if !alpn.is_empty() {
                        p.insert("alpn".into(), json!(alpn));
                    }
                }
            }
            "mieru" => {
                p.insert("type".into(), json!("mieru"));
                p.insert(
                    "username".into(),
                    json!(node_username(n, username_override)),
                );
                if !pwd.is_empty() {
                    p.insert("password".into(), json!(pwd));
                }
                p.insert("transport".into(), json!(mieru_transport(n)));
                if let Some(range) = value_str(&n.settings, &["portRange", "port-range"]) {
                    p.insert("port-range".into(), json!(range.trim().replace(':', "-")));
                }
                if let Some(pattern) =
                    value_str(&n.settings, &["trafficPattern", "traffic-pattern"])
                {
                    p.insert("traffic-pattern".into(), json!(pattern));
                }
                if let Some(mux) = mieru_multiplexing(&n.settings) {
                    p.insert("multiplexing".into(), json!(mux));
                }
                if let Some(hs) = mieru_handshake_mode(&n.settings) {
                    p.insert("handshake-mode".into(), json!(hs));
                }
                if let Some(mtu) = value_i64(&n.settings, &["mtu"]).filter(|v| *v > 0) {
                    p.insert("mtu".into(), json!(mtu));
                }
                if let Some(listen) = value_str(&n.settings, &["listen"]) {
                    p.insert("listen".into(), json!(listen));
                }
            }
            "anytls" => {
                p.insert("type".into(), json!("anytls"));
                p.insert("password".into(), json!(pwd));
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
                if !fp.is_empty() {
                    p.insert("client-fingerprint".into(), json!(fp));
                }
                if !alpn.is_empty() {
                    p.insert("alpn".into(), json!(alpn));
                }
                let (check, timeout, min_idle) = anytls_idle_session(&n.settings);
                p.insert("idle-session-check-interval".into(), json!(check));
                p.insert("idle-session-timeout".into(), json!(timeout));
                p.insert("min-idle-session".into(), json!(min_idle));
            }
            "wireguard" => {
                // Client half: peerPrivateKey is the client key,
                // publicKey the server's (imported nodes may carry
                // the client key in privateKey instead).
                let client_key = wg_client_private_key(n);
                let server_key = value_str(
                    &n.settings,
                    &["publicKey", "peerPublicKey", "public-key"],
                )
                .unwrap_or("");
                if client_key.is_empty() || server_key.is_empty() {
                    continue;
                }
                p.insert("type".into(), json!("wireguard"));
                p.insert("private-key".into(), json!(client_key));
                p.insert("public-key".into(), json!(server_key));
                let addresses = wg_client_addresses(n);
                let mut v6: Option<String> = None;
                for addr in &addresses {
                    if addr.contains(':') {
                        v6 = Some(addr.clone());
                    } else if p.get("ip").is_none() {
                        p.insert("ip".into(), json!(addr));
                    }
                }
                if p.get("ip").is_none() {
                    p.insert("ip".into(), json!("10.0.0.2/32"));
                }
                if let Some(v6) = v6 {
                    p.insert("ipv6".into(), json!(v6));
                }
                if let Some(psk) = value_str(&n.settings, &["preSharedKey", "pre-shared-key"]) {
                    p.insert("pre-shared-key".into(), json!(psk));
                }
                if let Some(reserved) = wg_reserved_bytes(n) {
                    p.insert("reserved".into(), json!(reserved));
                }
                if let Some(v) = value_i64(
                    &n.settings,
                    &["keepalive", "persistentKeepalive", "persistent-keepalive"],
                ) {
                    p.insert("persistent-keepalive".into(), json!(v));
                }
                let dns = value_str(&n.settings, &["dns"]).unwrap_or("");
                if !dns.is_empty() {
                    let list: Vec<&str> = dns
                        .split(',')
                        .map(|x| x.trim())
                        .filter(|x| !x.is_empty())
                        .collect();
                    if !list.is_empty() {
                        p.insert("dns".into(), json!(list));
                    }
                }
                let allowed: Vec<String> = n
                    .settings
                    .get("allowedIps")
                    .and_then(|v| v.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|i| i.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                p.insert(
                    "allowed-ips".into(),
                    json!(if allowed.is_empty() {
                        vec!["0.0.0.0/0".to_string()]
                    } else {
                        allowed
                    }),
                );
                if let Some(v) = value_bool(&n.settings, &["remoteDnsResolve"]) {
                    p.insert("remote-dns-resolve".into(), json!(v));
                }
                if let Some(mtu) = n.settings.get("mtu").and_then(|v| v.as_i64()).filter(|v| *v > 0) {
                    p.insert("mtu".into(), json!(mtu));
                }
            }
            // Protocols mihomo cannot express (naive, unknown): skip the
            // node instead of emitting an invalid `type:` that makes
            // mihomo reject the whole config / preview snippet.
            _ => continue,
        }
        // TLS-layer wrappers and generic dial fields, whichever
        // protocol carries them.
        if let Some((config, query)) = node_ech(n) {
            let mut ech = serde_json::Map::new();
            ech.insert("enable".into(), json!(true));
            if !config.is_empty() {
                ech.insert("config".into(), json!(config));
            }
            if !query.is_empty() {
                ech.insert("query-server-name".into(), json!(query));
            }
            p.insert("ech-opts".into(), Value::Object(ech));
        }
        if let Some((password, version_hint)) = node_restls(n) {
            let mut opts = serde_json::Map::new();
            opts.insert("password".into(), json!(password));
            if !version_hint.is_empty() {
                opts.insert("version-hint".into(), json!(version_hint));
            }
            if let Some(script) = n
                .security
                .get("restls")
                .and_then(|r| value_str(r, &["script"]))
            {
                opts.insert("script".into(), json!(script));
            }
            p.insert("tls".into(), json!(true));
            if !sni.is_empty() && p.get("sni").is_none() && p.get("servername").is_none() {
                p.insert("sni".into(), json!(sni));
            }
            p.insert("restls-opts".into(), Value::Object(opts));
        }
        if let Some((username, password)) = node_jls(n) {
            p.insert("tls".into(), json!(true));
            if !sni.is_empty() && p.get("sni").is_none() && p.get("servername").is_none() {
                p.insert("sni".into(), json!(sni));
            }
            p.insert(
                "jls-opts".into(),
                json!({ "username": username, "password": password }),
            );
        }
        if sec == "shadowtls" && n.protocol != "shadowsocks" {
            // shadowtls_params is ss-only; read the wrapper fields
            // directly for other protocols.
            let stls = (
                value_str(&n.security, &["shadowTlsHandshakeHost"])
                    .unwrap_or(sni)
                    .to_string(),
                value_str(&n.security, &["shadowTlsPassword"])
                    .unwrap_or("")
                    .to_string(),
                value_i64(&n.security, &["shadowTlsVersion"]).unwrap_or(3),
            );
            if !stls.1.is_empty() {
                let (handshake, password, version) = stls;
                p.insert("tls".into(), json!(true));
                if p.get("sni").is_none() && p.get("servername").is_none() {
                    p.insert("sni".into(), json!(handshake));
                }
                p.insert(
                    "shadow-tls-opts".into(),
                    json!({ "version": version, "password": password }),
                );
                let stls_fp = shadowtls_fingerprint(n);
                if !stls_fp.is_empty() {
                    p.insert("client-fingerprint".into(), json!(stls_fp));
                }
            }
        }
        if p.get("smux").is_none() {
            if let Some(v) = value_bool(&n.settings, &["multiplex"]) {
                let mut smux = serde_json::Map::new();
                smux.insert("enabled".into(), json!(v));
                if let Some(opts) = n.settings.get("multiplexOpts") {
                    if let Some(protocol) = value_str(opts, &["protocol"]) {
                        smux.insert("protocol".into(), json!(protocol));
                    }
                    if let Some(padding) = value_bool(opts, &["padding"]) {
                        smux.insert("padding".into(), json!(padding));
                    }
                    for (key, alias) in [
                        ("maxConnections", "max-connections"),
                        ("minStreams", "min-streams"),
                        ("maxStreams", "max-streams"),
                    ] {
                        if let Some(v) = value_i64(opts, &[key]) {
                            smux.insert(alias.into(), json!(v));
                        }
                    }
                }
                p.insert("smux".into(), Value::Object(smux));
            }
        }
        if p.get("tfo").is_none() {
            if let Some(v) = value_bool(
                &n.settings,
                &["tcpFastOpen", "tcp-fast-open", "tfo"],
            ) {
                p.insert("tfo".into(), json!(v));
            }
        }
        if let Some(strategy) = value_str(&n.settings, &["dnsStrategy"]) {
            let ip_version = match strategy {
                "ipv4_only" => "ipv4",
                "ipv6_only" => "ipv6",
                "prefer_ipv4" => "ipv4-prefer",
                "prefer_ipv6" => "ipv6-prefer",
                _ => "",
            };
            if !ip_version.is_empty() {
                p.insert("ip-version".into(), json!(ip_version));
            }
        }
        // Certificate pin (mihomo `fingerprint:`), separate from
        // the uTLS `client-fingerprint:` emitted per protocol.
        let cert_fp = node_cert_fingerprint(n);
        if !cert_fp.is_empty()
            && matches!(
                n.protocol.as_str(),
                "vless"
                    | "vmess"
                    | "trojan"
                    | "shadowsocks"
                    | "hysteria2"
                    | "tuic"
                    | "anytls"
                    | "socks"
                    | "http"
            )
        {
            p.insert("fingerprint".into(), json!(cert_fp));
        }
        if chain && chain_role(n) == "landing" {
            p.insert("dialer-proxy".into(), json!("中转节点"));
        } else {
            // Stored dialer-proxy, or a sing-box detour tag mapped
            // to the same-named mihomo dialer-proxy target.
            let dialer = node_dialer_proxy(n);
            let dialer = if dialer.is_empty() {
                node_detour(n)
            } else {
                dialer
            };
            if !dialer.is_empty() {
                p.insert("dialer-proxy".into(), json!(dialer));
            }
        }
        names.push(unique_name);
        emitted_nodes.push(n.clone());
        proxies.push(Value::Object(p));
    }
    // Info placeholder proxies first, never in any group.
    let mut all_proxies: Vec<Value> = ctx.info_names.iter().map(|name| json!({
        "name": name, "type": "ss", "server": "127.0.0.1", "port": 1,
        "cipher": "aes-256-gcm", "password": "info", "udp": true,
    })).collect();
    all_proxies.extend(proxies);

    let regions = region_group_map(&emitted_nodes, &names, ctx);
    let visible = visible_names(&emitted_nodes, &names, ctx);
    let mut groups: Vec<Value> = Vec::new();
    let mut rule_strs: Vec<Value> = Vec::new();
    if ctx.rules || ctx.region_groups || chain {
        let mut main_members: Vec<Value> = Vec::new();
        if chain {
            main_members.push(json!("落地节点"));
        }
        main_members.push(json!("自动选择"));
        for (region, _) in &regions {
            if ctx.rules || ctx.region_groups { main_members.push(json!(region)); }
        }
        main_members.extend(visible.iter().map(|n| json!(n)));
        main_members.push(json!("DIRECT"));
        groups.push(json!({"name": MAIN_GROUP, "type": "select", "proxies": main_members}));
        let auto_members = if visible.is_empty() { vec!["DIRECT".to_string()] } else { visible.clone() };
        groups.push(json!({"name": "自动选择", "type": "url-test",
            "url": "https://www.gstatic.com/generate_204", "interval": 300, "proxies": auto_members}));
        if chain {
            let landing = role_names(&emitted_nodes, &names, "landing");
            groups.push(json!({"name": "落地节点", "type": "select",
                "proxies": if landing.is_empty() { vec!["DIRECT".to_string()] } else { landing }}));
            let relay = role_names(&emitted_nodes, &names, "relay");
            let mut relay_group = json!({"name": "中转节点",
                "type": if ctx.chain_relay_auto { "url-test" } else { "select" },
                "proxies": if relay.is_empty() { vec!["DIRECT".to_string()] } else { relay }});
            if ctx.chain_relay_auto {
                relay_group["url"] = json!("https://www.gstatic.com/generate_204");
                relay_group["interval"] = json!(300);
            }
            groups.push(relay_group);
        }
        if ctx.rules || ctx.region_groups {
            for (region, members) in &regions {
                groups.push(json!({"name": region, "type": "url-test",
                    "url": "https://www.gstatic.com/generate_204", "interval": 300,
                    "proxies": members}));
            }
        }
        for sg in pipeline_service_groups(ctx, &regions) {
            groups.push(json!({"name": sg["name"], "type": "select", "proxies": sg["members"]}));
        }
        for r in pipeline_rules(ctx) {
            rule_strs.push(json!(if r.kind == "GEOIP" && r.value == "LAN" {
                format!("GEOIP,LAN,{},no-resolve", r.target)
            } else {
                format!("{},{},{}", r.kind, r.value, r.target)
            }));
        }
        if !ctx.rules {
            rule_strs.push(json!("GEOIP,CN,DIRECT"));
        }
        rule_strs.push(json!(format!("MATCH,{}", if ctx.rules { FINAL_GROUP } else { MAIN_GROUP })));
    } else {
        let mut group_names = names.clone();
        if group_names.is_empty() { group_names.push("DIRECT".into()); }
        groups.push(json!({"name": "Proxy", "type": "select", "proxies": group_names}));
        rule_strs = vec![json!("GEOIP,CN,DIRECT"), json!("MATCH,Proxy")];
    }
    let doc = json!({
        "mixed-port": 7890,
        "allow-lan": false,
        "mode": "rule",
        "log-level": "info",
        "proxies": all_proxies,
        "proxy-groups": groups,
        "rules": rule_strs,
    });
    serde_yaml::to_string(&ordered_yaml(&doc)).unwrap_or_default()
}

/// Single-node mihomo (Clash Meta) `proxies:` snippet for the inbound
/// preview, using the same rendering as clash subscriptions.
pub fn render_mihomo_proxy_yaml(
    node: &ShareNode,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> String {
    let full = render_clash_yaml_ctx(
        std::slice::from_ref(node),
        uuid_override,
        pwd_override,
        username_override,
        &PipelineCtx::default(),
    );
    let doc: serde_yaml::Value =
        serde_yaml::from_str(&full).unwrap_or(serde_yaml::Value::Null);
    let proxies = doc
        .get("proxies")
        .cloned()
        .unwrap_or(serde_yaml::Value::Sequence(vec![]));
    if proxies.as_sequence().is_some_and(|a| a.is_empty()) {
        // Unsupported protocol: empty preview, the UI says so instead of
        // offering a copyable but useless snippet.
        return String::new();
    }
    let mut out = serde_yaml::Mapping::new();
    out.insert(serde_yaml::Value::String("proxies".into()), proxies);
    serde_yaml::to_string(&serde_yaml::Value::Mapping(out)).unwrap_or_default()
}

/// Pick `base`, or `base #2`, `base #3`, ... avoiding both names
/// already emitted and reserved group/policy names (plus any extra
/// reserved names for this render, e.g. region groups).
fn dedupe_display_name(
    base: &str,
    used: &mut HashSet<String>,
    extra_reserved: &HashSet<String>,
) -> String {
    let taken = |candidate: &str, used: &HashSet<String>| {
        used.contains(candidate)
            || extra_reserved.contains(candidate)
            || is_reserved_group_name(candidate)
    };
    let mut unique = base.to_string();
    let mut suffix = 2usize;
    while taken(&unique, used) {
        unique = format!("{base} #{suffix}");
        suffix += 1;
    }
    used.insert(unique.clone());
    unique
}

/// Single-node Surge `[Proxy]` line for the inbound share preview,
/// using the same rendering as Surge subscriptions. Empty when Surge
/// has no proxy type for the protocol (vless/vmess/mieru/naive).
pub fn render_surge_proxy_line(
    node: &ShareNode,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> String {
    let full = render_surge_ctx(
        std::slice::from_ref(node),
        uuid_override,
        pwd_override,
        username_override,
        &PipelineCtx::default(),
    );
    // Line 0 is "[Proxy]"; the node line follows when emitted.
    full.lines()
        .nth(1)
        .filter(|line| !line.trim().is_empty() && !line.starts_with('['))
        .unwrap_or("")
        .to_string()
}

/// Unique display names (clash/sing-box/surge/loon/qx all key nodes
/// by name/tag, duplicates make clients drop or shadow entries).
/// A node named like a builtin policy or a group we emit (DIRECT,
/// 节点选择, its region group, a service group, ...) is suffixed so
/// it cannot hijack that group's semantics in member/rule lines.
fn unique_names(nodes: &[ShareNode], info_names: &[String]) -> Vec<String> {
    let mut region_groups: HashSet<String> = nodes
        .iter()
        .map(|n| region_display(&n.region, &n.name))
        .collect();
    region_groups.extend(info_names.iter().cloned());
    let mut used = HashSet::new();
    nodes
        .iter()
        .map(|n| {
            let base = if n.name.trim().is_empty() {
                format!("{}:{}", n.server, n.port)
            } else {
                n.name.trim().to_string()
            };
            dedupe_display_name(&base, &mut used, &region_groups)
        })
        .collect()
}

/// sing-box certificate_public_key_sha256 wants base64; a stored
/// pin may be hex (with or without colons, the mihomo spelling) or
/// already base64 (the sing-box spelling). Convert hex, pass the
/// rest through unchanged.
fn singbox_cert_pin(fp: &str) -> String {
    let hex: String = fp
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect();
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        let bytes: Vec<u8> = (0..64)
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect();
        if bytes.len() == 32 {
            return general_purpose::STANDARD.encode(bytes);
        }
    }
    fp.to_string()
}

fn singbox_tls(n: &ShareNode, default_alpn: &[&str]) -> Option<Value> {
    let sec_owned = crate::kernel::share::node_security_type(n);
    let sec = sec_owned.as_str();
    let always_tls = matches!(
        n.protocol.as_str(),
        "trojan" | "hysteria2" | "tuic" | "anytls" | "naive"
    );
    if sec != "tls" && sec != "reality" && !always_tls {
        return None;
    }
    let mut tls = serde_json::Map::new();
    tls.insert("enabled".into(), json!(true));
    let sni = node_sni(n);
    if !sni.is_empty() {
        tls.insert("server_name".into(), json!(sni));
    }
    if n.protocol == "naive" {
        // Official naive TLS supports only server_name,
        // certificate, certificate_path and ech. Never emit
        // insecure, a certificate pin, alpn or utls for naive,
        // even when the stored node carries them.
        if let Some(cert) = n.security.get("certificate").filter(|v| !v.is_null()) {
            tls.insert("certificate".into(), cert.clone());
        }
        if let Some(path) = value_str(
            &n.security,
            &["certificatePath", "certificate_path"],
        ) {
            tls.insert("certificate_path".into(), json!(path));
        }
        if let Some(ech) = n.security.get("ech").filter(|v| !v.is_null()) {
            tls.insert("ech".into(), ech.clone());
        }
        return Some(Value::Object(tls));
    }
    if node_insecure(n) {
        tls.insert("insecure".into(), json!(true));
    }
    let cert_fp = node_cert_fingerprint(n);
    if !cert_fp.is_empty() {
        tls.insert(
            "certificate_public_key_sha256".into(),
            json!([singbox_cert_pin(cert_fp)]),
        );
    }
    let alpn = node_alpn(n);
    if !alpn.is_empty() {
        tls.insert("alpn".into(), json!(alpn));
    } else if !default_alpn.is_empty() {
        tls.insert("alpn".into(), json!(default_alpn));
    }
    // QUIC protocols have no uTLS ClientHello to fingerprint.
    let quic = matches!(n.protocol.as_str(), "hysteria2" | "tuic");
    let fp = node_fingerprint(n);
    if !quic && (!fp.is_empty() || sec == "reality") {
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": if fp.is_empty() { "chrome" } else { fp },
            }),
        );
    }
    if let Some((config, query)) = node_ech(n) {
        let mut ech = serde_json::Map::new();
        ech.insert("enabled".into(), json!(true));
        if !config.is_empty() {
            ech.insert("config".into(), json!(config));
        }
        if !query.is_empty() {
            ech.insert("query_server_name".into(), json!(query));
        }
        tls.insert("ech".into(), Value::Object(ech));
    }
    if sec == "reality" && !quic {
        let pbk = node_public_key(n);
        if !pbk.is_empty() {
            let mut reality = json!({ "enabled": true, "public_key": pbk });
            let sid = node_short_id(n);
            if !sid.is_empty() {
                reality["short_id"] = json!(sid);
            }
            tls.insert("reality".into(), reality);
        }
    }
    Some(Value::Object(tls))
}

fn singbox_transport(n: &ShareNode) -> Option<Value> {
    let net_owned = node_net(n);
    let net = net_owned.as_str();
    let path = {
        let p = transport_path(n);
        if p.is_empty() { "/" } else { p }
    };
    let host = transport_host(n);
    match net {
        "ws" => {
            let mut t = json!({ "type": "ws", "path": path });
            let mut headers = serde_json::Map::new();
            for (k, v) in transport_headers(n) {
                headers.insert(k, json!(v));
            }
            if !host.is_empty() && !headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
                headers.insert("Host".into(), json!(host));
            }
            if !headers.is_empty() {
                t["headers"] = Value::Object(headers);
            }
            if let Some(ed) = transport_max_early_data(n) {
                t["max_early_data"] = json!(ed);
            }
            let ed_header = transport_early_data_header(n);
            if !ed_header.is_empty() {
                t["early_data_header_name"] = json!(ed_header);
            }
            Some(t)
        }
        "grpc" => {
            let sn = transport_service_name(n);
            let sn = if sn.is_empty() { transport_path(n) } else { sn };
            let mut t = json!({ "type": "grpc" });
            if !sn.is_empty() {
                t["service_name"] = json!(sn);
            }
            Some(t)
        }
        "httpupgrade" => {
            let mut t = json!({ "type": "httpupgrade", "path": path });
            if !host.is_empty() {
                t["host"] = json!(host);
            }
            let extra: Vec<(String, String)> = transport_headers(n)
                .into_iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                .collect();
            if !extra.is_empty() {
                let headers: serde_json::Map<String, Value> =
                    extra.into_iter().map(|(k, v)| (k, json!(v))).collect();
                t["headers"] = Value::Object(headers);
            }
            Some(t)
        }
        "http" | "h2" => {
            let mut t = json!({ "type": "http", "path": path });
            if !host.is_empty() {
                t["host"] = json!([host]);
            }
            Some(t)
        }
        // xhttp and anything else sing-box cannot express: no
        // transport block rather than an invalid one.
        _ => None,
    }
}

fn render_singbox_json_ctx(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
) -> String {
    let names = unique_names(nodes, &ctx.info_names);
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut tags = Vec::new();
    let mut emitted_nodes: Vec<ShareNode> = Vec::new();
    let chain = chain_active(nodes);
    for (n, name) in nodes.iter().zip(names.iter()) {
        let uuid = effective_uuid(n, uuid_override);
        let pwd_owned = effective_client_password(n, pwd_override);
        let pwd = pwd_owned.as_str();
        let net = node_net(n);
        if !singbox_transport_supported(&n.protocol, &net) {
            continue;
        }
        // Token-only TUIC (v4, no uuid) has no sing-box outbound
        // form; hysteria2 obfs we cannot name must not degrade.
        if n.protocol == "tuic" && uuid.is_empty() {
            continue;
        }
        if n.protocol == "hysteria2" && !hy2_obfs_supported(n) {
            continue;
        }
        // sing-box has no VLESS Encryption, and Reality without a
        // public key cannot connect: skip, do not degrade silently.
        if node_vless_encryption(n) || node_reality_missing_pbk(n) {
            continue;
        }
        // Wrappers sing-box cannot express (restls/jls/trojan-ss),
        // gRPC authority/multi-mode (unknown fields fail its strict
        // decoder), and snell forms outside v4/v6.
        if node_restls(n).is_some() || node_jls(n).is_some() || node_trojan_ss(n).is_some() {
            continue;
        }
        if net == "grpc"
            && (!transport_authority(n).is_empty() || transport_multi_mode(n))
        {
            continue;
        }
        if n.protocol == "snell" {
            let version = snell_version(&n.settings);
            if !matches!(version, 4 | 5 | 6) {
                continue;
            }
            if let Some(uri) = value_str(&n.settings, &["obfsUri", "obfs-uri"]) {
                if uri != "/" {
                    continue;
                }
            }
        }
        let mut o = serde_json::Map::new();
        o.insert("tag".into(), json!(name));
        o.insert("server".into(), json!(n.server));
        o.insert("server_port".into(), json!(n.port));
        match n.protocol.as_str() {
            "vless" => {
                o.insert("type".into(), json!("vless"));
                o.insert("uuid".into(), json!(uuid));
                if let Some(flow) = valid_vless_flow(n) {
                    o.insert("flow".into(), json!(flow));
                }
                o.insert(
                    "packet_encoding".into(),
                    json!(node_packet_encoding(n)),
                );
                if !node_udp_enabled(n) {
                    o.insert("network".into(), json!("tcp"));
                }
                if let Some(tls) = singbox_tls(n, &[]) {
                    o.insert("tls".into(), tls);
                }
                if let Some(t) = singbox_transport(n) {
                    o.insert("transport".into(), t);
                }
            }
            "vmess" => {
                o.insert("type".into(), json!("vmess"));
                o.insert("uuid".into(), json!(uuid));
                o.insert(
                    "security".into(),
                    json!(value_str(&n.settings, &["cipher", "security"]).unwrap_or("auto")),
                );
                o.insert("alter_id".into(), json!(node_alter_id(n)));
                if n.settings.get("packetEncoding").is_some() {
                    o.insert(
                        "packet_encoding".into(),
                        json!(node_packet_encoding(n)),
                    );
                }
                if let Some(v) = value_bool(&n.settings, &["globalPadding"]) {
                    o.insert("global_padding".into(), json!(v));
                }
                if let Some(v) = value_bool(&n.settings, &["authenticatedLength"]) {
                    o.insert("authenticated_length".into(), json!(v));
                }
                if !node_udp_enabled(n) {
                    o.insert("network".into(), json!("tcp"));
                }
                if let Some(tls) = singbox_tls(n, &[]) {
                    o.insert("tls".into(), tls);
                }
                if let Some(t) = singbox_transport(n) {
                    o.insert("transport".into(), t);
                }
            }
            "trojan" => {
                o.insert("type".into(), json!("trojan"));
                o.insert("password".into(), json!(pwd));
                if !node_udp_enabled(n) {
                    o.insert("network".into(), json!("tcp"));
                }
                if let Some(tls) = singbox_tls(n, &[]) {
                    o.insert("tls".into(), tls);
                }
                if let Some(t) = singbox_transport(n) {
                    o.insert("transport".into(), t);
                }
            }
            "shadowsocks" => {
                o.insert("type".into(), json!("shadowsocks"));
                o.insert("method".into(), json!(node_ss_method(n)));
                o.insert("password".into(), json!(pwd));
                if !node_udp_enabled(n) {
                    // Explicit udp=false, or the TCP-only
                    // ShadowTLS wrapper below.
                    o.insert("network".into(), json!("tcp"));
                }
                if let Some(v) =
                    value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp"])
                {
                    let version = value_i64(
                        &n.settings,
                        &["udpOverTcpVersion", "udp-over-tcp-version"],
                    )
                    .unwrap_or(2);
                    o.insert(
                        "udp_over_tcp".into(),
                        json!({ "enabled": v, "version": version }),
                    );
                }
                if let Some(v) = value_bool(&n.settings, &["multiplex"]) {
                    o.insert(
                        "multiplex".into(),
                        if v {
                            json!({
                                "enabled": true,
                                "protocol": "smux",
                                "padding": true,
                            })
                        } else {
                            json!({ "enabled": false })
                        },
                    );
                }
                if let Some(v) = value_bool(
                    &n.settings,
                    &["tcpFastOpen", "tcp-fast-open", "tfo"],
                ) {
                    o.insert("tcp_fast_open".into(), json!(v));
                }
                // Stored detour tag, or a clash dialer-proxy name
                // mapped to the same-named sing-box detour.
                let chain_target = {
                    let d = node_detour(n);
                    if d.is_empty() {
                        node_dialer_proxy(n)
                    } else {
                        d
                    }
                };
                if let Some((host, stls_pwd, version)) = shadowtls_params(n) {
                    // sing-box models ShadowTLS as its own outbound the
                    // ss outbound detours through. ShadowTLS is
                    // TCP-only, so the ss outbound must not claim UDP.
                    o.insert("network".into(), json!("tcp"));
                    let stls_tag = format!("{name}-shadowtls");
                    let mut tls = json!({
                        "enabled": true,
                        "server_name": host,
                    });
                    if node_insecure(n) {
                        tls["insecure"] = json!(true);
                    }
                    let cert_fp = node_cert_fingerprint(n);
                    if !cert_fp.is_empty() {
                        tls["certificate_public_key_sha256"] =
                            json!([singbox_cert_pin(cert_fp)]);
                    }
                    let fp = shadowtls_fingerprint(n);
                    tls["utls"] = json!({
                        "enabled": true,
                        "fingerprint": if fp.is_empty() { "chrome".to_string() } else { fp },
                    });
                    let mut stls = json!({
                        "type": "shadowtls",
                        "tag": stls_tag,
                        "server": n.server,
                        "server_port": n.port,
                        "version": version,
                        "password": stls_pwd,
                        "tls": tls,
                    });
                    // A further chain target hangs off the
                    // shadowtls outbound, not the ss one.
                    if !chain_target.is_empty() {
                        stls["detour"] = json!(chain_target);
                    }
                    outbounds.push(stls);
                    o.insert("detour".into(), json!(stls_tag));
                    o.remove("server");
                    o.remove("server_port");
                } else {
                    if let Some((plugin, plugin_opts)) = ss_plugin_sip003(n) {
                        // SIP003 dialect: obfs is `obfs-local` with
                        // `obfs=http;obfs-host=..` opts, never clash's
                        // `obfs` + `mode=http;host=..`.
                        o.insert("plugin".into(), json!(plugin));
                        if !plugin_opts.is_empty() {
                            o.insert("plugin_opts".into(), json!(plugin_opts));
                        }
                    }
                    if !chain_target.is_empty() {
                        o.insert("detour".into(), json!(chain_target));
                    }
                }
            }
            "hysteria2" => {
                o.insert("type".into(), json!("hysteria2"));
                o.insert("password".into(), json!(pwd));
                let (obfs_ty, obfs_pwd) = node_obfs(n);
                if !obfs_pwd.is_empty() {
                    o.insert(
                        "obfs".into(),
                        json!({
                            "type": if obfs_ty.is_empty() { "salamander" } else { &obfs_ty },
                            "password": obfs_pwd,
                        }),
                    );
                }
                let ports = node_ports(n);
                if !ports.is_empty() {
                    let ranges: Vec<String> = ports
                        .split(',')
                        .map(|r| r.trim().replace('-', ":"))
                        .filter(|r| !r.is_empty())
                        .collect();
                    o.insert("server_ports".into(), json!(ranges));
                }
                if let Some(up) =
                    value_bandwidth_mbps(&n.settings, &["up", "upMbps", "up_mbps"])
                {
                    o.insert("up_mbps".into(), json!(up));
                }
                if let Some(down) =
                    value_bandwidth_mbps(&n.settings, &["down", "downMbps", "down_mbps"])
                {
                    o.insert("down_mbps".into(), json!(down));
                }
                if let Some((lo, hi)) = node_hop_interval(n) {
                    o.insert("hop_interval".into(), json!(format!("{lo}s")));
                    if hi > lo {
                        o.insert("hop_interval_max".into(), json!(format!("{hi}s")));
                    }
                }
                if let Some(profile) =
                    value_str(&n.settings, &["bbrProfile", "bbr-profile"])
                {
                    o.insert("bbr_profile".into(), json!(profile));
                }
                if let Some(tls) = singbox_tls(n, &["h3"]) {
                    o.insert("tls".into(), tls);
                }
            }
            "tuic" => {
                o.insert("type".into(), json!("tuic"));
                o.insert("uuid".into(), json!(uuid));
                o.insert("password".into(), json!(pwd));
                o.insert(
                    "congestion_control".into(),
                    json!(value_str(
                        &n.settings,
                        &["congestionControl", "congestion_control", "congestion"]
                    )
                    .unwrap_or("bbr")),
                );
                if value_bool(&n.settings, &["udpOverStream", "udp-over-stream"])
                    .unwrap_or(false)
                {
                    o.insert("udp_over_stream".into(), json!(true));
                } else if let Some(mode) =
                    value_str(&n.settings, &["udpRelayMode", "udp_relay_mode"])
                {
                    o.insert("udp_relay_mode".into(), json!(mode));
                }
                if node_zero_rtt(n) == Some(true) {
                    o.insert("zero_rtt_handshake".into(), json!(true));
                }
                if let Some(secs) = value_duration_secs(&n.settings, &["heartbeat"]) {
                    o.insert("heartbeat".into(), json!(format!("{secs}s")));
                }
                if let Some(tls) = singbox_tls(n, &["h3"]) {
                    o.insert("tls".into(), tls);
                }
            }
            "anytls" => {
                o.insert("type".into(), json!("anytls"));
                o.insert("password".into(), json!(pwd));
                // sing-box idle intervals are Duration strings.
                let (check, timeout, min_idle) = anytls_idle_session(&n.settings);
                o.insert("idle_session_check_interval".into(), json!(format!("{check}s")));
                o.insert("idle_session_timeout".into(), json!(format!("{timeout}s")));
                o.insert("min_idle_session".into(), json!(min_idle));
                if let Some(tls) = singbox_tls(n, &[]) {
                    o.insert("tls".into(), tls);
                }
            }
            "socks" => {
                o.insert("type".into(), json!("socks"));
                o.insert("version".into(), json!("5"));
                if !node_udp_enabled(n) {
                    o.insert("network".into(), json!("tcp"));
                }
                o.insert("username".into(), json!(node_username(n, username_override)));
                if !pwd.is_empty() {
                    o.insert("password".into(), json!(pwd));
                }
            }
            "http" => {
                o.insert("type".into(), json!("http"));
                o.insert("username".into(), json!(node_username(n, username_override)));
                if !pwd.is_empty() {
                    o.insert("password".into(), json!(pwd));
                }
                if let Some(tls) = singbox_tls(n, &[]) {
                    o.insert("tls".into(), tls);
                }
            }
            "naive" => {
                o.insert("type".into(), json!("naive"));
                o.insert("username".into(), json!(node_username(n, username_override)));
                o.insert("password".into(), json!(pwd));
                // Field convention with the render side:
                // settings.quic (bool), settings.udpOverTcp (bool,
                // optional settings.udpOverTcpVersion),
                // settings.congestionControl (string) map to the
                // official quic / udp_over_tcp /
                // quic_congestion_control outbound fields.
                if let Some(v) = value_bool(&n.settings, &["quic"]) {
                    o.insert("quic".into(), json!(v));
                }
                if let Some(v) =
                    value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"])
                {
                    match value_i64(
                        &n.settings,
                        &["udpOverTcpVersion", "udp-over-tcp-version"],
                    ) {
                        Some(version) if v => {
                            o.insert(
                                "udp_over_tcp".into(),
                                json!({ "enabled": true, "version": version }),
                            );
                        }
                        _ => {
                            o.insert("udp_over_tcp".into(), json!(v));
                        }
                    }
                }
                if let Some(cc) = value_str(
                    &n.settings,
                    &["congestionControl", "congestion-control", "quicCongestionControl"],
                ) {
                    let cc = match cc.trim().to_ascii_lowercase().as_str() {
                        "bbr" => Some("bbr"),
                        "bbr2" => Some("bbr2"),
                        "cubic" => Some("cubic"),
                        "reno" | "new_reno" | "new-reno" => Some("reno"),
                        _ => None,
                    };
                    if let Some(cc) = cc {
                        o.insert("quic_congestion_control".into(), json!(cc));
                    }
                }
                if let Some(headers) = n
                    .settings
                    .get("extraHeaders")
                    .filter(|v| v.is_object())
                {
                    o.insert("extra_headers".into(), headers.clone());
                }
                if let Some(v) = value_i64(&n.settings, &["insecureConcurrency"]) {
                    o.insert("insecure_concurrency".into(), json!(v));
                }
                if let Some(v) = value_i64(&n.settings, &["streamReceiveWindow"]) {
                    o.insert("stream_receive_window".into(), json!(v));
                }
                if let Some(tls) = singbox_tls(n, &[]) {
                    o.insert("tls".into(), tls);
                }
            }
            "snell" => {
                // sing-box 1.14+ snell outbound: v4 (v5 shares the
                // wire protocol) with obfs, v6 with mode.
                o.insert("type".into(), json!("snell"));
                let version = snell_version(&n.settings);
                o.insert(
                    "version".into(),
                    json!(if version == 6 { 6 } else { 4 }),
                );
                o.insert("psk".into(), json!(pwd));
                let userkey = node_snell_userkey(n);
                if !userkey.is_empty() {
                    o.insert("userkey".into(), json!(userkey));
                }
                if let Some(v) = value_bool(&n.settings, &["reuse"]) {
                    o.insert("reuse".into(), json!(v));
                }
                if !node_udp_enabled(n) {
                    o.insert("network".into(), json!("tcp"));
                }
                if version == 6 {
                    if let Some(mode) = snell_mode(&n.settings) {
                        if mode != "default" {
                            o.insert("mode".into(), json!(mode));
                        }
                    }
                } else {
                    let (obfs_ty, _) = node_obfs(n);
                    if !obfs_ty.is_empty() && obfs_ty != "none" {
                        o.insert("obfs_mode".into(), json!(obfs_ty));
                        if let Some(host) =
                            value_str(&n.settings, &["obfsHost", "obfs-host"])
                        {
                            o.insert("obfs_host".into(), json!(host));
                        }
                    }
                }
            }
            "wireguard" => {
                // sing-box 1.12+ endpoint, referenced by tag from
                // the selector like any outbound.
                let client_key = wg_client_private_key(n);
                let server_key = value_str(
                    &n.settings,
                    &["publicKey", "peerPublicKey", "public-key"],
                )
                .unwrap_or("");
                if client_key.is_empty() || server_key.is_empty() {
                    continue;
                }
                o.remove("server");
                o.remove("server_port");
                o.insert("type".into(), json!("wireguard"));
                if let Some(mtu) = value_i64(&n.settings, &["mtu"]).filter(|v| *v > 0) {
                    o.insert("mtu".into(), json!(mtu));
                }
                o.insert("address".into(), json!(wg_client_addresses(n)));
                o.insert("private_key".into(), json!(client_key));
                let mut peer = serde_json::Map::new();
                peer.insert("address".into(), json!(n.server));
                peer.insert("port".into(), json!(n.port));
                peer.insert("public_key".into(), json!(server_key));
                if let Some(psk) = value_str(&n.settings, &["preSharedKey", "pre-shared-key"]) {
                    peer.insert("pre_shared_key".into(), json!(psk));
                }
                let allowed: Vec<String> = n
                    .settings
                    .get("allowedIps")
                    .and_then(|v| v.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|i| i.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                peer.insert(
                    "allowed_ips".into(),
                    json!(if allowed.is_empty() {
                        vec!["0.0.0.0/0".to_string()]
                    } else {
                        allowed
                    }),
                );
                if let Some(v) = value_i64(
                    &n.settings,
                    &["keepalive", "persistentKeepalive", "persistent-keepalive"],
                ) {
                    peer.insert("persistent_keepalive_interval".into(), json!(v));
                }
                if let Some(reserved) = wg_reserved_bytes(n) {
                    peer.insert("reserved".into(), json!(reserved));
                }
                o.insert("peers".into(), json!([Value::Object(peer)]));
            }
            // mieru / unknown: sing-box has no outbound for them;
            // skip instead of emitting an invalid type that breaks
            // the whole profile.
            _ => continue,
        }
        // Generic dial fields stored on the node.
        if n.protocol != "wireguard" {
            if o.get("multiplex").is_none()
                && matches!(
                    n.protocol.as_str(),
                    "vless" | "vmess" | "trojan" | "shadowsocks"
                )
            {
                if let Some(v) = value_bool(&n.settings, &["multiplex"]) {
                    let mut mux = serde_json::Map::new();
                    mux.insert("enabled".into(), json!(v));
                    if let Some(opts) = n.settings.get("multiplexOpts") {
                        if let Some(protocol) = value_str(opts, &["protocol"]) {
                            mux.insert("protocol".into(), json!(protocol));
                        }
                        if let Some(padding) = value_bool(opts, &["padding"]) {
                            mux.insert("padding".into(), json!(padding));
                        }
                        for (key, alias) in [
                            ("maxConnections", "max_connections"),
                            ("minStreams", "min_streams"),
                            ("maxStreams", "max_streams"),
                        ] {
                            if let Some(v) = value_i64(opts, &[key]) {
                                mux.insert(alias.into(), json!(v));
                            }
                        }
                    }
                    o.insert("multiplex".into(), Value::Object(mux));
                }
            }
            if o.get("tcp_fast_open").is_none()
                && matches!(
                    n.protocol.as_str(),
                    "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http"
                        | "anytls" | "snell"
                )
            {
                if let Some(v) = value_bool(
                    &n.settings,
                    &["tcpFastOpen", "tcp-fast-open", "tfo"],
                ) {
                    o.insert("tcp_fast_open".into(), json!(v));
                }
            }
            if let Some(strategy) = value_str(&n.settings, &["dnsStrategy"]) {
                if matches!(
                    strategy,
                    "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
                ) {
                    o.insert("domain_strategy".into(), json!(strategy));
                }
            }
        }
        if !o.contains_key("detour") && n.protocol != "shadowsocks" {
            let d = node_detour(n);
            let d = if d.is_empty() {
                node_dialer_proxy(n)
            } else {
                d
            };
            if !d.is_empty() {
                o.insert("detour".into(), json!(d));
            }
        }
        if chain && chain_role(n) == "landing" && !o.contains_key("detour") {
            o.insert("detour".into(), json!("中转节点"));
        }
        tags.push(name.clone());
        emitted_nodes.push(n.clone());
        if n.protocol == "wireguard" {
            endpoints.push(Value::Object(o));
        } else {
            outbounds.push(Value::Object(o));
        }
    }
    let regions = region_group_map(&emitted_nodes, &tags, ctx);
    let visible = visible_names(&emitted_nodes, &tags, ctx);
    let mut all_outbounds: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = Vec::new();
    let mut final_dest = "Proxy".to_string();
    if ctx.rules || ctx.region_groups || chain {
        let mut main_members: Vec<Value> = Vec::new();
        if chain { main_members.push(json!("落地节点")); }
        main_members.push(json!("自动选择"));
        if ctx.rules || ctx.region_groups {
            for (region, _) in &regions { main_members.push(json!(region)); }
        }
        main_members.extend(visible.iter().map(|n| json!(n)));
        main_members.push(json!("direct"));
        all_outbounds.push(json!({"type": "selector", "tag": MAIN_GROUP, "outbounds": main_members}));
        all_outbounds.push(json!({"type": "urltest", "tag": "自动选择",
            "url": "https://www.gstatic.com/generate_204", "interval": "5m",
            "outbounds": if visible.is_empty() { vec!["direct".to_string()] } else { visible.clone() }}));
        if chain {
            let landing = role_names(&emitted_nodes, &tags, "landing");
            all_outbounds.push(json!({"type": "selector", "tag": "落地节点",
                "outbounds": if landing.is_empty() { vec!["direct".to_string()] } else { landing }}));
            let relay = role_names(&emitted_nodes, &tags, "relay");
            let mut relay_group = json!({"type": if ctx.chain_relay_auto { "urltest" } else { "selector" },
                "tag": "中转节点",
                "outbounds": if relay.is_empty() { vec!["direct".to_string()] } else { relay }});
            if ctx.chain_relay_auto {
                relay_group["url"] = json!("https://www.gstatic.com/generate_204");
                relay_group["interval"] = json!("5m");
            }
            all_outbounds.push(relay_group);
        }
        if ctx.rules || ctx.region_groups {
            for (region, members) in &regions {
                all_outbounds.push(json!({"type": "urltest", "tag": region,
                    "url": "https://www.gstatic.com/generate_204", "interval": "5m",
                    "outbounds": members}));
            }
        }
        for sg in pipeline_service_groups(ctx, &regions) {
            let members: Vec<Value> = sg["members"].as_array().cloned().unwrap_or_default().iter()
                .map(|m| json!(singbox_target(m.as_str().unwrap_or("")))).collect();
            all_outbounds.push(json!({"type": "selector", "tag": sg["name"], "outbounds": members}));
        }
        route_rules.push(json!({"action": "sniff"}));
        route_rules.push(json!({"ip_is_private": true, "outbound": "direct"}));
        for r in pipeline_rules(ctx) {
            let dest = singbox_target(&r.target);
            let rule = match r.kind {
                "DOMAIN" => json!({"domain": [r.value], "outbound": dest}),
                "DOMAIN-SUFFIX" => json!({"domain_suffix": [r.value], "outbound": dest}),
                "DOMAIN-KEYWORD" => json!({"domain_keyword": [r.value], "outbound": dest}),
                "IP-CIDR" | "IP-CIDR6" => json!({"ip_cidr": [r.value], "outbound": dest}),
                "GEOIP" if r.value == "LAN" => json!({"ip_is_private": true, "outbound": dest}),
                "GEOIP" => json!({"geoip": [r.value.to_ascii_lowercase()], "outbound": dest}),
                _ => continue,
            };
            route_rules.push(rule);
        }
        final_dest = if ctx.rules { FINAL_GROUP.into() } else { MAIN_GROUP.into() };
    } else {
        all_outbounds.push(json!({
            "type": "selector",
            "tag": "Proxy",
            "outbounds": if tags.is_empty() { vec!["direct".to_string()] } else { tags.clone() },
        }));
    }
    for name in &ctx.info_names {
        all_outbounds.push(json!({"type": "socks", "tag": name, "server": "127.0.0.1", "server_port": 1, "version": "5"}));
    }
    all_outbounds.extend(outbounds);
    all_outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    all_outbounds.push(json!({ "type": "block", "tag": "block" }));
    let mut doc = json!({ "outbounds": all_outbounds });
    if !endpoints.is_empty() {
        doc["endpoints"] = json!(endpoints);
    }
    if ctx.rules || ctx.region_groups || chain {
        doc["route"] = json!({"rules": route_rules, "final": final_dest, "auto_detect_interface": true});
    }
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

fn sanitize_surge_token(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0' && c != ',' && c != '=')
        .collect::<String>()
        .trim()
        .to_string()
}

/// Value in a comma-separated key=value list (Surge/Loon/QX): commas
/// and newlines would break the line, '=' is kept (base64 PSKs).
fn sanitize_kv_value(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0' && c != ',')
        .collect::<String>()
        .trim()
        .to_string()
}

/// Names a text-format (Surge/Loon/QX) node must not take after
/// sanitizing: info placeholders and region groups, in their
/// sanitized form. Sanitizing can create collisions the raw-name
/// dedupe cannot see (`A,B` and `AB`, or `DIRECT,` -> `DIRECT`), so
/// these formats re-dedupe the sanitized name before emitting.
fn text_format_reserved_names(nodes: &[ShareNode], ctx: &PipelineCtx) -> HashSet<String> {
    let mut out: HashSet<String> = ctx
        .info_names
        .iter()
        .map(|n| sanitize_surge_token(n))
        .collect();
    out.extend(
        nodes
            .iter()
            .map(|n| sanitize_surge_token(&region_display(&n.region, &n.name))),
    );
    out
}

struct NodeFields {
    name: String,
    server: String,
    port: u16,
    uuid: String,
    pwd: String,
    username: String,
    sni: String,
    insecure: bool,
    tls: bool,
    net: String,
    host: String,
    path: String,
    service_name: String,
}

fn node_fields(
    n: &ShareNode,
    name: &str,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> Option<NodeFields> {
    let name = sanitize_surge_token(name);
    let server = sanitize_surge_token(&n.server);
    if name.is_empty() || server.is_empty() {
        return None;
    }
    let sec_owned = crate::kernel::share::node_security_type(n);
    let sec = sec_owned.as_str();
    let tls = sec == "tls"
        || sec == "reality"
        || matches!(
            n.protocol.as_str(),
            "trojan" | "hysteria2" | "tuic" | "anytls" | "naive"
        );
    // Credentials and connection fields are carried verbatim:
    // deleting separator characters would silently change the
    // password. text_skip_reason rejects nodes whose values the
    // target format cannot represent, with a comment instead.
    Some(NodeFields {
        name,
        server,
        port: n.port,
        uuid: effective_uuid(n, uuid_override).trim().to_string(),
        pwd: effective_client_password(n, pwd_override)
            .trim()
            .to_string(),
        username: node_username(n, username_override).trim().to_string(),
        sni: node_sni(n).trim().to_string(),
        insecure: node_insecure(n),
        tls,
        net: node_net(n),
        host: transport_host(n).trim().to_string(),
        path: transport_path(n).trim().to_string(),
        service_name: transport_service_name(n).trim().to_string(),
    })
}

fn push_kv(parts: &mut Vec<String>, k: &str, v: &str) {
    if !v.is_empty() {
        parts.push(format!("{k}={v}"));
    }
}

/// ShadowTLS wrapper fields for any protocol (shadowtls_params is
/// ss-only): (handshake host, password, version).
fn shadowtls_text_params(n: &ShareNode) -> Option<(String, String, i64)> {
    if crate::kernel::share::node_security_type(n) != "shadowtls" {
        return None;
    }
    if n.protocol == "shadowsocks" {
        return shadowtls_params(n);
    }
    let password = value_str(&n.security, &["shadowTlsPassword"])?.to_string();
    if password.is_empty() {
        return None;
    }
    let host = value_str(&n.security, &["shadowTlsHandshakeHost"])
        .unwrap_or_else(|| node_sni(n))
        .to_string();
    let version = value_i64(&n.security, &["shadowTlsVersion"]).unwrap_or(3);
    Some((host, password, version))
}

/// Surge `ws-headers=Host:"x"|X-Token:y` (pipe-separated).
fn surge_ws_headers(n: &ShareNode, host: &str) -> String {
    let mut headers = transport_headers(n);
    if !host.is_empty() && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        headers.insert(0, ("Host".into(), host.to_string()));
    }
    headers
        .iter()
        .map(|(k, v)| {
            if k.eq_ignore_ascii_case("host") {
                format!("{k}:\"{v}\"")
            } else {
                format!("{k}:{v}")
            }
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn has_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

/// Why a node cannot be emitted in a text format, if so. The
/// caller emits a `# name skipped: reason` comment: a credential
/// containing a separator must skip the node, never be rewritten
/// by deleting characters.
fn text_skip_reason(n: &ShareNode, f: &NodeFields, format: &str) -> Option<String> {
    let label = match format {
        "surge" => "Surge",
        "loon" => "Loon",
        _ => "Quantumult X",
    };
    if node_restls(n).is_some() {
        return Some(format!("{label} cannot express restls"));
    }
    if node_jls(n).is_some() {
        return Some(format!("{label} cannot express jls"));
    }
    if node_trojan_ss(n).is_some() {
        return Some(format!("{label} cannot express trojan ss-opts"));
    }
    if n.protocol == "snell" && !node_snell_userkey(n).is_empty() {
        return Some(format!("{label} cannot express snell userkey"));
    }
    if let Some((config, _)) = node_ech(n) {
        if !config.is_empty() {
            return Some(format!("{label} cannot express ECH config"));
        }
    }
    if n.protocol == "vmess"
        && (value_bool(&n.settings, &["globalPadding"]).unwrap_or(false)
            || value_bool(&n.settings, &["authenticatedLength"]).unwrap_or(false))
    {
        return Some(format!(
            "{label} cannot express vmess global-padding/authenticated-length"
        ));
    }
    if n.protocol == "tuic"
        && value_bool(&n.settings, &["udpOverStream"]).unwrap_or(false)
    {
        return Some(format!("{label} cannot express tuic udp-over-stream"));
    }
    if format == "loon" && f.net == "httpupgrade" {
        return Some("Loon cannot express httpupgrade transport".into());
    }
    // Extra WS headers: Surge carries them pipe-separated, Loon/QX
    // have no spelling beyond Host.
    let extra_headers: Vec<(String, String)> = transport_headers(n)
        .into_iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
        .collect();
    if !extra_headers.is_empty() {
        if format != "surge" {
            return Some(format!("{label} cannot express extra WS headers"));
        }
        if extra_headers
            .iter()
            .any(|(k, v)| has_control(k) || has_control(v) || k.contains(['|', ',', ':']) || v.contains(['|', ',']))
        {
            return Some("WS header contains characters Surge cannot represent".into());
        }
    }
    if transport_max_early_data(n).is_some() && f.net == "ws" {
        return Some(format!("{label} cannot express WS max-early-data"));
    }
    // Loon quotes positional credentials, so a comma inside the
    // password/uuid (or mieru username) survives there; Surge/QX
    // key=value lists cannot represent it at all.
    let loon_quoted = format == "loon"
        && matches!(
            n.protocol.as_str(),
            "shadowsocks" | "trojan" | "vmess" | "vless" | "hysteria2" | "anytls" | "snell"
                | "mieru" | "wireguard"
        );
    let mut credentials: Vec<(&str, String, bool)> = vec![
        ("password", f.pwd.clone(), loon_quoted),
        ("uuid", f.uuid.clone(), loon_quoted),
        (
            "username",
            f.username.clone(),
            format == "loon" && n.protocol == "mieru",
        ),
    ];
    let (_, obfs_pwd) = node_obfs(n);
    credentials.push(("obfs password", obfs_pwd, false));
    if let Some((_, password, _)) = shadowtls_text_params(n) {
        credentials.push(("shadow-tls password", password, false));
    }
    if n.protocol == "wireguard" {
        credentials.push((
            "private key",
            wg_client_private_key(n).to_string(),
            format == "loon",
        ));
        if let Some(pk) = value_str(&n.settings, &["publicKey", "peerPublicKey"]) {
            credentials.push(("public key", pk.to_string(), format == "loon"));
        }
        if let Some(psk) = value_str(&n.settings, &["preSharedKey"]) {
            credentials.push(("preshared key", psk.to_string(), format == "loon"));
        }
    }
    for (what, value, comma_ok) in &credentials {
        let value = value.as_str();
        let comma_ok = *comma_ok;
        if value.is_empty() {
            continue;
        }
        if has_control(value) {
            return Some(format!("{what} contains control characters"));
        }
        if !comma_ok && value.contains(',') {
            return Some(format!(
                "{what} contains a comma {label} cannot represent"
            ));
        }
        if format == "loon" && value.contains('"') {
            return Some(format!("{what} contains a quote Loon cannot represent"));
        }
    }
    // Connection fields in unquoted key=value position.
    for (what, value) in [("sni", &f.sni), ("host", &f.host)] {
        if has_control(value) || value.contains(',') {
            return Some(format!(
                "{what} contains characters {label} cannot represent"
            ));
        }
    }
    // Loon quotes path/host/grpc-service-name; Surge/QX do not.
    if format != "loon" {
        for (what, value) in [("path", &f.path), ("service name", &f.service_name)] {
            if has_control(value) || value.contains(',') {
                return Some(format!(
                    "{what} contains characters {label} cannot represent"
                ));
            }
        }
    } else if has_control(&f.path) || f.path.contains('"') || f.service_name.contains('"') {
        return Some("path/service name contains characters Loon cannot represent".into());
    }
    None
}

/// Whether a Shadowsocks node must be skipped in a text format
/// (Surge/Loon/QX) because its plugin has no equivalent there.
/// Verified support: all three speak simple-obfs (Surge
/// `obfs/obfs-host/obfs-uri`, Loon `obfs-name/obfs-host/obfs-uri`,
/// QX `obfs=http|tls` + `obfs-host/obfs-uri`); Surge and Loon speak
/// ShadowTLS v2/v3 via `shadow-tls-password/-sni/-version`; QX has
/// no ShadowTLS syntax. Any other plugin (v2ray-plugin, kcptun,
/// restls, ...) is skipped rather than emitted as plain SS.
/// Stored chain target (clash dialer-proxy / sing-box detour tag)
/// for text formats: Surge expresses it as underlying-proxy,
/// Loon/QX cannot and must skip the node with a comment instead
/// of silently emitting it as direct.
fn text_chain_target(n: &ShareNode) -> &str {
    let d = node_dialer_proxy(n);
    if d.is_empty() {
        node_detour(n)
    } else {
        d
    }
}

fn text_ss_skip(n: &ShareNode, format: &str) -> bool {
    if n.protocol != "shadowsocks" {
        return false;
    }
    match ss_plugin_kind(n) {
        SsPluginKind::Other => true,
        SsPluginKind::ShadowTls => {
            if format == "qx" {
                return true;
            }
            match shadowtls_params(n) {
                Some((_, password, version)) => {
                    password.is_empty() || !matches!(version, 2 | 3)
                }
                None => true,
            }
        }
        SsPluginKind::None | SsPluginKind::Obfs => false,
    }
}

fn render_surge_ctx(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
) -> String {
    let names = unique_names(nodes, &ctx.info_names);
    let text_reserved = text_format_reserved_names(nodes, ctx);
    let mut used_text_names: HashSet<String> = HashSet::new();
    let mut lines = vec!["[Proxy]".to_string()];
    for info in &ctx.info_names {
        lines.push(format!("{} = ss, 127.0.0.1, 1, encrypt-method=aes-256-gcm, password=info", sanitize_surge_token(info)));
    }
    let mut emitted = Vec::new();
    let mut emitted_nodes: Vec<ShareNode> = Vec::new();
    let mut wg_sections: Vec<String> = Vec::new();
    let chain = chain_active(nodes);
    for (n, name) in nodes.iter().zip(names.iter()) {
        let surge_encryption_missing = node_vless_encryption(n)
            && !value_str(&n.settings, &["encryption"])
                .is_some_and(|e| !e.trim().is_empty() && !e.eq_ignore_ascii_case("none"));
        if node_reality_missing_pbk(n) || text_ss_skip(n, "surge") || surge_encryption_missing {
            lines.push(format!(
                "# {} skipped: {} cannot be expressed in Surge",
                sanitize_surge_token(name),
                n.protocol
            ));
            continue;
        }
        let Some(mut f) = node_fields(n, name, uuid_override, pwd_override, username_override)
        else {
            continue;
        };
        // Surge has no Trojan/VMess Reality; a hysteria2 obfs type
        // we cannot name must not degrade to plain/salamander.
        if (matches!(n.protocol.as_str(), "trojan" | "vmess") && node_is_reality(n))
            || (n.protocol == "hysteria2" && !hy2_obfs_supported(n))
        {
            lines.push(format!(
                "# {} skipped: {} cannot be expressed in Surge",
                f.name, n.protocol
            ));
            continue;
        }
        if let Some(reason) = text_skip_reason(n, &f, "surge") {
            lines.push(format!("# {} skipped: {reason}", f.name));
            continue;
        }
        // Re-check after sanitizing: `A,B`/`AB` and `DIRECT,`/`DIRECT`
        // only collide (or hit a reserved name) at this point.
        let sanitized_base = f.name.clone();
        f.name = dedupe_display_name(&sanitized_base, &mut used_text_names, &text_reserved);
        let mut parts: Vec<String> = Vec::new();
        // Surge has no mieru/naive proxy type; those nodes are
        // skipped with a comment rather than emitted as lines
        // Surge rejects.
        let head = match n.protocol.as_str() {
            "snell" => {
                push_kv(&mut parts, "psk", &f.pwd);
                parts.push(format!("version={}", snell_version(&n.settings)));
                if snell_version(&n.settings) == 6 {
                    if let Some(mode) = snell_mode(&n.settings) {
                        if mode != "default" {
                            parts.push(format!("mode={mode}"));
                        }
                    }
                }
                if value_bool(&n.settings, &["reuse"]).unwrap_or(false) {
                    parts.push("reuse=true".into());
                }
                let (obfs_ty, _) = node_obfs(n);
                push_kv(&mut parts, "obfs", &sanitize_kv_value(&obfs_ty));
                push_kv(
                    &mut parts, "obfs-host",
                    &sanitize_kv_value(
                        value_str(&n.settings, &["obfsHost", "obfs-host"]).unwrap_or(""),
                    ),
                );
                push_kv(
                    &mut parts, "obfs-uri",
                    &sanitize_kv_value(
                        value_str(&n.settings, &["obfsUri", "obfs-uri"]).unwrap_or(""),
                    ),
                );
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("{} = snell, {}, {}", f.name, f.server, f.port)
            }
            "trojan" => {
                if !matches!(f.net.as_str(), "tcp" | "ws" | "httpupgrade") {
                    lines.push(format!(
                        "# {} skipped: trojan transport {} cannot be expressed in Surge",
                        f.name, f.net
                    ));
                    continue;
                }
                push_kv(&mut parts, "password", &f.pwd);
                if let Some((host, password, version)) = shadowtls_text_params(n) {
                    push_kv(&mut parts, "shadow-tls-password", &password);
                    push_kv(&mut parts, "shadow-tls-sni", &host);
                    parts.push(format!("shadow-tls-version={version}"));
                } else {
                    push_kv(&mut parts, "sni", &f.sni);
                }
                if f.insecure {
                    parts.push("skip-cert-verify=true".into());
                }
                push_kv(
                    &mut parts,
                    "server-cert-fingerprint-sha256",
                    node_cert_fingerprint(n),
                );
                if f.net == "ws" || f.net == "httpupgrade" {
                    parts.push("ws=true".into());
                    if f.net == "httpupgrade" {
                        parts.push("ws-http-upgrade=true".into());
                    }
                    push_kv(
                        &mut parts, "ws-path",
                        if f.path.is_empty() { "/" } else { &f.path },
                    );
                    let headers = surge_ws_headers(n, &f.host);
                    if !headers.is_empty() {
                        parts.push(format!("ws-headers={headers}"));
                    }
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("{} = trojan, {}, {}", f.name, f.server, f.port)
            }
            "vmess" | "vless" => {
                if !matches!(f.net.as_str(), "tcp" | "ws" | "httpupgrade") {
                    lines.push(format!(
                        "# {} skipped: {} transport {} cannot be expressed in Surge",
                        f.name, n.protocol, f.net
                    ));
                    continue;
                }
                if n.protocol == "vmess" && node_alter_id(n) != 0 {
                    lines.push(format!(
                        "# {} skipped: legacy vmess alterId cannot be expressed in Surge",
                        f.name
                    ));
                    continue;
                }
                push_kv(&mut parts, "username", &f.uuid);
                if n.protocol == "vmess" {
                    let cipher = value_str(&n.settings, &["cipher", "security"])
                        .unwrap_or("auto")
                        .to_ascii_lowercase();
                    let method = match cipher.as_str() {
                        "chacha20-poly1305" | "chacha20-ietf-poly1305" => {
                            "chacha20-ietf-poly1305"
                        }
                        _ => "aes-128-gcm",
                    };
                    parts.push(format!("encrypt-method={method}"));
                    parts.push("vmess-aead=true".into());
                } else {
                    push_kv(&mut parts, "flow", valid_vless_flow(n).unwrap_or(""));
                    if let Some(enc) = value_str(&n.settings, &["encryption"]) {
                        if enc != "none" {
                            push_kv(&mut parts, "encryption", enc);
                        }
                    }
                }
                if let Some((host, password, version)) = shadowtls_text_params(n) {
                    push_kv(&mut parts, "shadow-tls-password", &password);
                    push_kv(&mut parts, "shadow-tls-sni", &host);
                    parts.push(format!("shadow-tls-version={version}"));
                } else if f.tls {
                    parts.push("tls=true".into());
                    push_kv(&mut parts, "sni", &f.sni);
                    if node_is_reality(n) {
                        push_kv(
                            &mut parts,
                            "reality-public-key",
                            node_public_key(n),
                        );
                        push_kv(
                            &mut parts,
                            "reality-short-id",
                            node_short_id(n),
                        );
                    }
                }
                if f.insecure {
                    parts.push("skip-cert-verify=true".into());
                }
                push_kv(
                    &mut parts,
                    "server-cert-fingerprint-sha256",
                    node_cert_fingerprint(n),
                );
                if f.net == "ws" || f.net == "httpupgrade" {
                    parts.push("ws=true".into());
                    if f.net == "httpupgrade" {
                        parts.push("ws-http-upgrade=true".into());
                    }
                    push_kv(
                        &mut parts, "ws-path",
                        if f.path.is_empty() { "/" } else { &f.path },
                    );
                    let headers = surge_ws_headers(n, &f.host);
                    if !headers.is_empty() {
                        parts.push(format!("ws-headers={headers}"));
                    }
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("{} = {}, {}, {}", f.name, n.protocol, f.server, f.port)
            }
            "hysteria2" => {
                push_kv(&mut parts, "password", &f.pwd);
                push_kv(&mut parts, "sni", &f.sni);
                if f.insecure {
                    parts.push("skip-cert-verify=true".into());
                }
                let (_, obfs_pwd) = node_obfs(n);
                if let Some(Some(key)) = hy2_obfs_text_key(n) {
                    push_kv(&mut parts, key, &sanitize_kv_value(&obfs_pwd));
                }
                let ports = sanitize_ports(&node_ports(n));
                if ports.contains(',') {
                    // Surge separates hopping ports/ranges with
                    // semicolons inside one quoted argument.
                    parts.push(format!(
                        "port-hopping=\"{}\"",
                        ports.replace(',', ";")
                    ));
                } else {
                    push_kv(&mut parts, "port-hopping", &ports);
                }
                if let Some((lo, _hi)) = node_hop_interval(n) {
                    parts.push(format!("port-hopping-interval={lo}"));
                }
                if let Some(down) = hy2_download_mbps(n) {
                    parts.push(format!("download-bandwidth={down}"));
                }
                if let Some(up) = value_bandwidth_mbps(&n.settings, &["up", "upMbps"]) {
                    parts.push(format!("upload-bandwidth={up}"));
                }
                push_kv(
                    &mut parts,
                    "server-cert-fingerprint-sha256",
                    node_cert_fingerprint(n),
                );
                format!("{} = hysteria2, {}, {}", f.name, f.server, f.port)
            }
            "tuic" => {
                let token = value_str(&n.settings, &["token"]).unwrap_or("");
                let ty = if f.uuid.is_empty() && !token.is_empty() {
                    push_kv(&mut parts, "token", token);
                    "tuic"
                } else {
                    push_kv(&mut parts, "uuid", &f.uuid);
                    push_kv(&mut parts, "password", &f.pwd);
                    "tuic-v5"
                };
                push_kv(&mut parts, "sni", &f.sni);
                if f.insecure {
                    parts.push("skip-cert-verify=true".into());
                }
                let alpn = node_alpn(n);
                let alpn = if alpn.is_empty() {
                    "h3".to_string()
                } else {
                    alpn.join(",")
                };
                if alpn.contains(',') {
                    parts.push(format!("alpn=\"{alpn}\""));
                } else {
                    parts.push(format!("alpn={alpn}"));
                }
                let ports = sanitize_ports(&node_ports(n));
                if ports.contains(',') {
                    parts.push(format!(
                        "port-hopping=\"{}\"",
                        ports.replace(',', ";")
                    ));
                } else {
                    push_kv(&mut parts, "port-hopping", &ports);
                }
                if let Some((lo, _hi)) = node_hop_interval(n) {
                    parts.push(format!("port-hopping-interval={lo}"));
                }
                push_kv(
                    &mut parts,
                    "server-cert-fingerprint-sha256",
                    node_cert_fingerprint(n),
                );
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("{} = {ty}, {}, {}", f.name, f.server, f.port)
            }
            "anytls" => {
                push_kv(&mut parts, "password", &f.pwd);
                push_kv(&mut parts, "sni", &f.sni);
                if f.insecure {
                    parts.push("skip-cert-verify=true".into());
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("{} = anytls, {}, {}", f.name, f.server, f.port)
            }
            "shadowsocks" => {
                let method = sanitize_surge_token(&node_ss_method(n));
                push_kv(&mut parts, "encrypt-method", &method);
                push_kv(&mut parts, "password", &f.pwd);
                // simple-obfs -> Surge obfs params (any stored
                // representation); unsupported plugins were skipped
                // by text_ss_skip instead of being dropped silently.
                if let Some((mode, host, path)) = ss_obfs_opts(n) {
                    push_kv(&mut parts, "obfs", &sanitize_kv_value(&mode));
                    push_kv(&mut parts, "obfs-host", &sanitize_kv_value(&host));
                    push_kv(&mut parts, "obfs-uri", &sanitize_kv_value(&path));
                }
                if let Some((host, password, version)) = shadowtls_params(n) {
                    // Surge ShadowTLS v2/v3; TCP-only wrapper, so no
                    // udp-relay claim.
                    push_kv(
                        &mut parts,
                        "shadow-tls-password",
                        &sanitize_kv_value(&password),
                    );
                    push_kv(&mut parts, "shadow-tls-sni", &sanitize_kv_value(&host));
                    parts.push(format!("shadow-tls-version={version}"));
                    if node_insecure(n) {
                        parts.push("skip-cert-verify=true".into());
                    }
                } else {
                    parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                }
                format!("{} = ss, {}, {}", f.name, f.server, f.port)
            }
            "socks" => {
                push_kv(&mut parts, "username", &f.username);
                push_kv(&mut parts, "password", &f.pwd);
                if f.tls {
                    push_kv(&mut parts, "sni", &f.sni);
                    if f.insecure {
                        parts.push("skip-cert-verify=true".into());
                    }
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                let ty = if f.tls { "socks5-tls" } else { "socks5" };
                format!("{} = {ty}, {}, {}", f.name, f.server, f.port)
            }
            "http" => {
                push_kv(&mut parts, "username", &f.username);
                push_kv(&mut parts, "password", &f.pwd);
                if f.tls {
                    push_kv(&mut parts, "sni", &f.sni);
                    if f.insecure {
                        parts.push("skip-cert-verify=true".into());
                    }
                }
                let ty = if f.tls { "https" } else { "http" };
                format!("{} = {ty}, {}, {}", f.name, f.server, f.port)
            }
            "wireguard" => {
                let client_key = wg_client_private_key(n);
                let server_key = value_str(
                    &n.settings,
                    &["publicKey", "peerPublicKey", "public-key"],
                )
                .unwrap_or("");
                if client_key.is_empty() || server_key.is_empty() {
                    lines.push(format!(
                        "# {} skipped: wireguard keys missing",
                        f.name
                    ));
                    continue;
                }
                let section_name: String = f
                    .name
                    .chars()
                    .filter(|c| !matches!(c, '[' | ']' | '=' | ','))
                    .collect();
                let section_name = section_name.trim().to_string();
                let mut section = vec![format!("[WireGuard {section_name}]")];
                section.push(format!("private-key = {client_key}"));
                let addresses = wg_client_addresses(n);
                for addr in &addresses {
                    if addr.contains(':') {
                        section.push(format!("self-ip-v6 = {addr}"));
                    } else {
                        section.push(format!("self-ip = {addr}"));
                    }
                }
                let dns = value_str(&n.settings, &["dns"]).unwrap_or("");
                if !dns.is_empty() {
                    section.push(format!("dns-server = {dns}"));
                }
                if let Some(mtu) = value_i64(&n.settings, &["mtu"]).filter(|v| *v > 0) {
                    section.push(format!("mtu = {mtu}"));
                }
                let mut peer = vec![format!("public-key = {server_key}")];
                if let Some(psk) = value_str(&n.settings, &["preSharedKey"]) {
                    peer.push(format!("preshared-key = {psk}"));
                }
                let allowed: Vec<String> = n
                    .settings
                    .get("allowedIps")
                    .and_then(|v| v.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|i| i.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let allowed = if allowed.is_empty() {
                    "0.0.0.0/0".to_string()
                } else {
                    allowed.join(", ")
                };
                peer.push(format!("allowed-ips = \"{allowed}\""));
                let endpoint = if f.server.contains(':') && !f.server.starts_with('[') {
                    format!("[{}]:{}", f.server, f.port)
                } else {
                    format!("{}:{}", f.server, f.port)
                };
                peer.push(format!("endpoint = {endpoint}"));
                if let Some(v) = value_i64(&n.settings, &["keepalive"]) {
                    peer.push(format!("keepalive = {v}"));
                }
                if let Some(reserved) = wg_reserved_bytes(n) {
                    let joined = reserved
                        .iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    peer.push(format!("reserved = \"{joined}\""));
                }
                section.push(format!("peer = ({})", peer.join(", ")));
                wg_sections.push(section.join("\n"));
                format!("{} = wireguard, section-name={section_name}", f.name)
            }
            _ => {
                lines.push(format!(
                    "# {} skipped: {} cannot be expressed in Surge",
                    f.name, n.protocol
                ));
                continue;
            }
        };
        let chain_target = text_chain_target(n);
        if !chain_target.is_empty() {
            parts.push(format!(
                "underlying-proxy={}",
                sanitize_surge_token(chain_target)
            ));
        } else if chain && chain_role(n) == "landing" {
            parts.push("underlying-proxy=中转节点".into());
        }
        if parts.is_empty() {
            lines.push(head);
        } else {
            lines.push(format!("{head}, {}", parts.join(", ")));
        }
        emitted.push(f.name);
        emitted_nodes.push(n.clone());
    }
    for section in &wg_sections {
        lines.push(String::new());
        lines.push(section.clone());
    }
    lines.push(String::new());
    lines.push("[Proxy Group]".into());
    if ctx.rules || ctx.region_groups || chain {
        let regions = region_group_map(&emitted_nodes, &emitted, ctx);
        let visible = visible_names(&emitted_nodes, &emitted, ctx);
        let mut main_members: Vec<String> = Vec::new();
        if chain { main_members.push("落地节点".into()); }
        main_members.push("自动选择".into());
        if ctx.rules || ctx.region_groups {
            for (region, _) in &regions { main_members.push(region.clone()); }
        }
        main_members.extend(visible.iter().cloned());
        main_members.push("DIRECT".into());
        lines.push(format!("{MAIN_GROUP} = select, {}", main_members.join(", ")));
        lines.push(format!("自动选择 = url-test, {}, url=http://www.gstatic.com/generate_204, interval=300",
            if visible.is_empty() { "DIRECT".into() } else { visible.join(", ") }));
        if chain {
            let landing = role_names(&emitted_nodes, &emitted, "landing");
            lines.push(format!("落地节点 = select, {}", if landing.is_empty() { "DIRECT".into() } else { landing.join(", ") }));
            let relay = role_names(&emitted_nodes, &emitted, "relay");
            if ctx.chain_relay_auto {
                lines.push(format!("中转节点 = url-test, {}, url=http://www.gstatic.com/generate_204, interval=300",
                    if relay.is_empty() { "DIRECT".into() } else { relay.join(", ") }));
            } else {
                lines.push(format!("中转节点 = select, {}", if relay.is_empty() { "DIRECT".into() } else { relay.join(", ") }));
            }
        }
        if ctx.rules || ctx.region_groups {
            for (region, members) in &regions {
                lines.push(format!("{region} = url-test, {}, url=http://www.gstatic.com/generate_204, interval=300", members.join(", ")));
            }
        }
        for sg in pipeline_service_groups(ctx, &regions) {
            let members: Vec<String> = sg["members"].as_array().cloned().unwrap_or_default().iter()
                .filter_map(|m| m.as_str().map(|x| x.to_string())).collect();
            lines.push(format!("{} = select, {}", sg["name"].as_str().unwrap_or(""), members.join(", ")));
        }
        lines.push(String::new());
        lines.push("[Rule]".into());
        for r in pipeline_rules(ctx) {
            lines.push(format!("{},{},{}", r.kind, r.value, r.target));
        }
        if !ctx.rules {
            lines.push("GEOIP,CN,DIRECT".into());
        }
        lines.push(format!("FINAL,{}", if ctx.rules { FINAL_GROUP } else { MAIN_GROUP }));
    } else {
        lines.push(format!(
            "Proxy = select, {}",
            if emitted.is_empty() { "DIRECT".to_string() } else { emitted.join(", ") }
        ));
    }
    lines.join("\n")
}

/// Loon node list: `Name = protocol, server, port, ..., key=value`.
fn render_loon_ctx(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
) -> String {
    let names = unique_names(nodes, &ctx.info_names);
    let text_reserved = text_format_reserved_names(nodes, ctx);
    let mut used_text_names: HashSet<String> = HashSet::new();
    let mut lines = Vec::new();
    let mut emitted: Vec<String> = Vec::new();
    let mut emitted_nodes: Vec<ShareNode> = Vec::new();
    if ctx.rules || ctx.region_groups {
        lines.push("[Proxy]".into());
    }
    for info in &ctx.info_names {
        lines.push(format!("{} = Shadowsocks, 127.0.0.1, 1, aes-256-gcm, \"info\"", sanitize_surge_token(info)));
    }
    for (n, name) in nodes.iter().zip(names.iter()) {
        // Loon has no VLESS Encryption; Reality needs its key.
        // Loon has no TUIC node format at all; a hysteria2 obfs
        // type we cannot name must not degrade.
        if node_vless_encryption(n)
            || node_reality_missing_pbk(n)
            || text_ss_skip(n, "loon")
            || n.protocol == "tuic"
            || (n.protocol == "hysteria2" && !hy2_obfs_supported(n))
        {
            lines.push(format!(
                "# {} skipped: {} cannot be expressed in Loon",
                sanitize_surge_token(name),
                n.protocol
            ));
            continue;
        }
        if !text_chain_target(n).is_empty() {
            lines.push(format!(
                "# {} skipped: dialer-proxy/detour '{}' cannot be expressed in Loon",
                sanitize_kv_value(name),
                sanitize_kv_value(text_chain_target(n))
            ));
            continue;
        }
        let Some(mut f) = node_fields(n, name, uuid_override, pwd_override, username_override)
        else {
            continue;
        };
        if let Some(reason) = text_skip_reason(n, &f, "loon") {
            lines.push(format!("# {} skipped: {reason}", f.name));
            continue;
        }
        // Re-check after sanitizing: `A,B`/`AB` and `DIRECT,`/`DIRECT`
        // only collide (or hit a reserved name) at this point.
        let sanitized_base = f.name.clone();
        f.name = dedupe_display_name(&sanitized_base, &mut used_text_names, &text_reserved);
        let mut parts: Vec<String> = Vec::new();
        let push_tls = |parts: &mut Vec<String>| {
            if f.tls {
                parts.push("over-tls=true".into());
                if !f.sni.is_empty() {
                    parts.push(format!("sni={}", f.sni));
                }
                if f.insecure {
                    parts.push("skip-cert-verify=true".into());
                }
                let pin = node_cert_fingerprint(n);
                if !pin.is_empty() {
                    parts.push(format!("tls-cert-sha256={pin}"));
                }
            }
        };
        let push_transport = |parts: &mut Vec<String>| {
            if f.net == "ws" || f.net == "grpc" {
                parts.push(format!("transport={}", f.net));
                if f.net == "ws" {
                    let path = if f.path.is_empty() { "/" } else { &f.path };
                    parts.push(format!("path=\"{path}\""));
                    if !f.host.is_empty() {
                        parts.push(format!("host=\"{}\"", f.host));
                    }
                } else {
                    if !f.service_name.is_empty() {
                        parts.push(format!(
                            "grpc-service-name=\"{}\"",
                            f.service_name
                        ));
                    }
                    let authority = transport_authority(n);
                    if !authority.is_empty() {
                        parts.push(format!("host=\"{authority}\""));
                    }
                    if transport_multi_mode(n) {
                        parts.push("grpc-mode=multi".into());
                    }
                }
            }
        };
        let quoted = |v: &str| format!("\"{}\"", v.replace('"', ""));
        let head = match n.protocol.as_str() {
            "vless" => {
                if !matches!(f.net.as_str(), "tcp" | "ws" | "grpc") {
                    lines.push(format!(
                        "# {} skipped: {} transport {} cannot be expressed in Loon",
                        f.name, n.protocol, f.net
                    ));
                    continue;
                }
                push_transport(&mut parts);
                push_tls(&mut parts);
                push_kv(&mut parts, "flow", valid_vless_flow(n).unwrap_or(""));
                let pbk = sanitize_kv_value(node_public_key(n));
                if !pbk.is_empty() {
                    parts.push(format!("public-key=\"{pbk}\""));
                }
                push_kv(&mut parts, "short-id", &sanitize_kv_value(node_short_id(n)));
                parts.push(format!("udp={}", node_udp_enabled(n)));
                format!("{} = vless, {}, {}, {}", f.name, f.server, f.port, quoted(&f.uuid))
            }
            "vmess" => {
                if !matches!(f.net.as_str(), "tcp" | "ws" | "grpc") {
                    lines.push(format!(
                        "# {} skipped: {} transport {} cannot be expressed in Loon",
                        f.name, n.protocol, f.net
                    ));
                    continue;
                }
                push_transport(&mut parts);
                push_tls(&mut parts);
                if node_is_reality(n) {
                    let pbk = sanitize_kv_value(node_public_key(n));
                    if !pbk.is_empty() {
                        parts.push(format!("public-key=\"{pbk}\""));
                    }
                    push_kv(&mut parts, "short-id", &sanitize_kv_value(node_short_id(n)));
                }
                parts.push(format!("alterId={}", node_alter_id(n)));
                parts.push(format!("udp={}", node_udp_enabled(n)));
                let cipher = sanitize_kv_value(
                    value_str(&n.settings, &["cipher", "security"]).unwrap_or("auto"),
                );
                format!(
                    "{} = vmess, {}, {}, {}, {}",
                    f.name,
                    f.server,
                    f.port,
                    cipher,
                    quoted(&f.uuid)
                )
            }
            "trojan" => {
                if !matches!(f.net.as_str(), "tcp" | "ws" | "grpc") {
                    lines.push(format!(
                        "# {} skipped: {} transport {} cannot be expressed in Loon",
                        f.name, n.protocol, f.net
                    ));
                    continue;
                }
                push_transport(&mut parts);
                push_tls(&mut parts);
                if node_is_reality(n) {
                    let pbk = sanitize_kv_value(node_public_key(n));
                    if !pbk.is_empty() {
                        parts.push(format!("public-key=\"{pbk}\""));
                    }
                    push_kv(&mut parts, "short-id", &sanitize_kv_value(node_short_id(n)));
                }
                parts.push(format!("udp={}", node_udp_enabled(n)));
                format!("{} = trojan, {}, {}, {}", f.name, f.server, f.port, quoted(&f.pwd))
            }
            "shadowsocks" => {
                let method = sanitize_surge_token(&node_ss_method(n));
                // simple-obfs -> Loon obfs-name/host/uri (any stored
                // representation); unsupported plugins were skipped
                // by text_ss_skip instead of being dropped silently.
                if let Some((mode, host, path)) = ss_obfs_opts(n) {
                    push_kv(&mut parts, "obfs-name", &sanitize_kv_value(&mode));
                    push_kv(&mut parts, "obfs-host", &sanitize_kv_value(&host));
                    push_kv(&mut parts, "obfs-uri", &sanitize_kv_value(&path));
                }
                if let Some((host, password, version)) = shadowtls_params(n) {
                    // Loon ShadowTLS v2/v3; TCP-only wrapper, so no
                    // udp=true claim.
                    push_kv(
                        &mut parts,
                        "shadow-tls-password",
                        &sanitize_kv_value(&password),
                    );
                    push_kv(&mut parts, "shadow-tls-sni", &sanitize_kv_value(&host));
                    parts.push(format!("shadow-tls-version={version}"));
                    if node_insecure(n) {
                        parts.push("skip-cert-verify=true".into());
                    }
                } else {
                    parts.push(format!("udp={}", node_udp_enabled(n)));
                }
                format!(
                    "{} = ss, {}, {}, {}, {}",
                    f.name,
                    f.server,
                    f.port,
                    method,
                    quoted(&f.pwd)
                )
            }
            "hysteria2" => {
                if !f.sni.is_empty() {
                    parts.push(format!("sni={}", f.sni));
                }
                if f.insecure {
                    parts.push("skip-cert-verify=true".into());
                }
                let (_, obfs_pwd) = node_obfs(n);
                if let Some(Some(key)) = hy2_obfs_text_key(n) {
                    push_kv(&mut parts, key, &sanitize_kv_value(&obfs_pwd));
                }
                let ports = node_ports(n);
                if !ports.is_empty() {
                    // Official: server-ports="20000:20100" (colon
                    // ranges, quoted as one argument).
                    let ranges = ports
                        .split(',')
                        .map(|r| r.trim().replace('-', ":"))
                        .filter(|r| !r.is_empty())
                        .collect::<Vec<_>>()
                        .join(",");
                    parts.push(format!("server-ports=\"{}\"", sanitize_ports(&ranges)));
                }
                if let Some((lo, _hi)) = node_hop_interval(n) {
                    parts.push(format!("hop-interval={lo}"));
                }
                if let Some(down) = hy2_download_mbps(n) {
                    parts.push(format!("download-bandwidth={down}"));
                }
                if let Some(up) = value_bandwidth_mbps(&n.settings, &["up", "upMbps"]) {
                    parts.push(format!("upload-bandwidth={up}"));
                }
                let pin = node_cert_fingerprint(n);
                if !pin.is_empty() {
                    parts.push(format!("tls-cert-sha256={pin}"));
                }
                parts.push(format!("udp={}", node_udp_enabled(n)));
                format!(
                    "{} = hysteria2, {}, {}, {}",
                    f.name,
                    f.server,
                    f.port,
                    quoted(&f.pwd)
                )
            }
            "anytls" => {
                if !f.sni.is_empty() {
                    parts.push(format!("sni={}", f.sni));
                }
                if f.insecure {
                    parts.push("skip-cert-verify=true".into());
                }
                parts.push(format!("udp={}", node_udp_enabled(n)));
                format!(
                    "{} = anytls, {}, {}, {}",
                    f.name,
                    f.server,
                    f.port,
                    quoted(&f.pwd)
                )
            }
            "snell" => {
                push_kv(&mut parts, "psk", &quoted(&f.pwd));
                parts.push(format!("version={}", snell_version(&n.settings)));
                if snell_version(&n.settings) == 6 {
                    if let Some(mode) = snell_mode(&n.settings) {
                        if mode != "default" {
                            parts.push(format!("mode={mode}"));
                        }
                    }
                }
                let (obfs_ty, _) = node_obfs(n);
                push_kv(&mut parts, "obfs", &sanitize_kv_value(&obfs_ty));
                push_kv(
                    &mut parts, "obfs-host",
                    &sanitize_kv_value(
                        value_str(&n.settings, &["obfsHost", "obfs-host"]).unwrap_or(""),
                    ),
                );
                push_kv(
                    &mut parts, "obfs-uri",
                    &sanitize_kv_value(
                        value_str(&n.settings, &["obfsUri", "obfs-uri"]).unwrap_or(""),
                    ),
                );
                parts.push(format!("udp={}", node_udp_enabled(n)));
                format!("{} = snell, {}, {}", f.name, f.server, f.port)
            }
            "socks" => {
                parts.push(format!("udp={}", node_udp_enabled(n)));
                format!(
                    "{} = socks5, {}, {}, {}, {}",
                    f.name,
                    f.server,
                    f.port,
                    f.username,
                    quoted(&f.pwd)
                )
            }
            "http" => {
                push_tls(&mut parts);
                format!(
                    "{} = http, {}, {}, {}, {}",
                    f.name,
                    f.server,
                    f.port,
                    f.username,
                    quoted(&f.pwd)
                )
            }
            "mieru" => {
                if let Some(range) =
                    value_str(&n.settings, &["portRange", "port-range"])
                {
                    parts.push(format!("port-range={range}"));
                }
                if let Some(pattern) =
                    value_str(&n.settings, &["trafficPattern", "traffic-pattern"])
                {
                    if pattern.contains([',', '"']) || has_control(pattern) {
                        lines.push(format!(
                            "# {} skipped: mieru traffic-pattern cannot be expressed in Loon",
                            f.name
                        ));
                        continue;
                    }
                    parts.push(format!("traffic-pattern={pattern}"));
                }
                if let Some(mux) = mieru_multiplexing(&n.settings) {
                    parts.push(format!("multiplexing={mux}"));
                }
                if let Some(hs) = mieru_handshake_mode(&n.settings) {
                    parts.push(format!("handshake-mode={hs}"));
                }
                parts.push(format!("udp={}", f.net == "udp"));
                format!(
                    "{} = mieru, {}, {}, {}, {}",
                    f.name,
                    f.server,
                    f.port,
                    quoted(&f.username),
                    quoted(&f.pwd)
                )
            }
            "wireguard" => {
                let client_key = wg_client_private_key(n);
                let server_key = value_str(
                    &n.settings,
                    &["publicKey", "peerPublicKey", "public-key"],
                )
                .unwrap_or("");
                if client_key.is_empty() || server_key.is_empty() {
                    lines.push(format!(
                        "# {} skipped: wireguard keys missing",
                        f.name
                    ));
                    continue;
                }
                for addr in wg_client_addresses(n) {
                    if addr.contains(':') {
                        parts.push(format!("interface-ipv6={addr}"));
                    } else {
                        parts.push(format!("interface-ip={addr}"));
                    }
                }
                parts.push(format!("private-key=\"{client_key}\""));
                if let Some(mtu) = value_i64(&n.settings, &["mtu"]).filter(|v| *v > 0) {
                    parts.push(format!("mtu={mtu}"));
                }
                let dns = value_str(&n.settings, &["dns"]).unwrap_or("");
                let (mut dns4, mut dns6) = (Vec::new(), Vec::new());
                for entry in dns.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                    if entry.contains(':') {
                        dns6.push(entry);
                    } else {
                        dns4.push(entry);
                    }
                }
                if !dns4.is_empty() {
                    parts.push(format!("dns=\"{}\"", dns4.join(",")));
                }
                if !dns6.is_empty() {
                    parts.push(format!("dnsv6=\"{}\"", dns6.join(",")));
                }
                if let Some(v) = value_i64(&n.settings, &["keepalive"]) {
                    parts.push(format!("keepalive={v}"));
                }
                let mut peer = vec![format!("public-key=\"{server_key}\"")];
                if let Some(psk) = value_str(&n.settings, &["preSharedKey"]) {
                    peer.push(format!("preshared-key=\"{psk}\""));
                }
                if let Some(reserved) = wg_reserved_bytes(n) {
                    let joined = reserved
                        .iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    peer.push(format!("reserved=[{joined}]"));
                }
                let allowed: Vec<String> = n
                    .settings
                    .get("allowedIps")
                    .and_then(|v| v.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|i| i.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let allowed = if allowed.is_empty() {
                    "0.0.0.0/0".to_string()
                } else {
                    allowed.join(",")
                };
                peer.push(format!("allowed-ips=\"{allowed}\""));
                let endpoint = if f.server.contains(':') && !f.server.starts_with('[') {
                    format!("[{}]:{}", f.server, f.port)
                } else {
                    format!("{}:{}", f.server, f.port)
                };
                peer.push(format!("endpoint={endpoint}"));
                parts.push(format!("peers=[{{{}}}]", peer.join(", ")));
                parts.push("udp=true".into());
                format!("{} = WireGuard", f.name)
            }
            _ => {
                lines.push(format!(
                    "# {} skipped: {} cannot be expressed in Loon",
                    f.name, n.protocol
                ));
                continue;
            }
        };
        if parts.is_empty() {
            lines.push(head);
        } else {
            lines.push(format!("{head}, {}", parts.join(", ")));
        }
        emitted.push(f.name.clone());
        emitted_nodes.push(n.clone());
    }
    if ctx.rules || ctx.region_groups {
        // Loon cannot express client-side chain dialer; nodes stay plain.
        let regions = region_group_map(&emitted_nodes, &emitted, ctx);
        let visible = visible_names(&emitted_nodes, &emitted, ctx);
        lines.push(String::new());
        lines.push("[Proxy Group]".into());
        let mut main_members = vec!["自动选择".to_string()];
        for (region, _) in &regions { main_members.push(region.clone()); }
        main_members.extend(visible.iter().cloned());
        main_members.push("DIRECT".into());
        lines.push(format!("{MAIN_GROUP} = select, {}", main_members.join(",")));
        lines.push(format!("自动选择 = url-test, {}, url=http://www.gstatic.com/generate_204, interval=300",
            if visible.is_empty() { "DIRECT".into() } else { visible.join(",") }));
        for (region, members) in &regions {
            lines.push(format!("{region} = url-test, {}, url=http://www.gstatic.com/generate_204, interval=300", members.join(",")));
        }
        for sg in pipeline_service_groups(ctx, &regions) {
            let members: Vec<String> = sg["members"].as_array().cloned().unwrap_or_default().iter()
                .filter_map(|m| m.as_str().map(|x| x.to_string())).collect();
            lines.push(format!("{} = select, {}", sg["name"].as_str().unwrap_or(""), members.join(",")));
        }
        lines.push(String::new());
        lines.push("[Rule]".into());
        for r in pipeline_rules(ctx) {
            lines.push(format!("{},{},{}", r.kind, r.value, r.target));
        }
        if !ctx.rules {
            lines.push("GEOIP,CN,DIRECT".into());
        }
        lines.push(format!("FINAL,{}", if ctx.rules { FINAL_GROUP } else { MAIN_GROUP }));
    }
    lines.join("\n")
}

/// Quantumult X server list:
/// `protocol=server:port, key=value, ..., tag=Name`.
fn render_qx_ctx(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
) -> String {
    let names = unique_names(nodes, &ctx.info_names);
    let text_reserved = text_format_reserved_names(nodes, ctx);
    let mut used_text_names: HashSet<String> = HashSet::new();
    let mut lines = Vec::new();
    let mut emitted: Vec<String> = Vec::new();
    let mut emitted_nodes: Vec<ShareNode> = Vec::new();
    if ctx.rules || ctx.region_groups {
        lines.push("[server_local]".into());
    }
    for info in &ctx.info_names {
        lines.push(format!("shadowsocks=127.0.0.1:1, method=aes-256-gcm, password=info, tag={}", sanitize_surge_token(info)));
    }
    for (n, name) in nodes.iter().zip(names.iter()) {
        // QX has no VLESS Encryption; Reality needs its key.
        // QX has no TUIC format and no VMess/Trojan Reality
        // (VLESS Reality is supported); a hysteria2 obfs type we
        // cannot name must not degrade.
        if node_vless_encryption(n)
            || node_reality_missing_pbk(n)
            || text_ss_skip(n, "qx")
            || n.protocol == "tuic"
            || (matches!(n.protocol.as_str(), "vmess" | "trojan") && node_is_reality(n))
            || (n.protocol == "hysteria2" && !hy2_obfs_supported(n))
        {
            lines.push(format!(
                "# {} skipped: {} cannot be expressed in Quantumult X",
                sanitize_surge_token(name),
                n.protocol
            ));
            continue;
        }
        if !text_chain_target(n).is_empty() {
            lines.push(format!(
                "# {} skipped: dialer-proxy/detour '{}' cannot be expressed in Quantumult X",
                sanitize_kv_value(name),
                sanitize_kv_value(text_chain_target(n))
            ));
            continue;
        }
        let Some(mut f) = node_fields(n, name, uuid_override, pwd_override, username_override)
        else {
            continue;
        };
        if let Some(reason) = text_skip_reason(n, &f, "qx") {
            lines.push(format!("# {} skipped: {reason}", f.name));
            continue;
        }
        // Re-check after sanitizing: `A,B`/`AB` and `DIRECT,`/`DIRECT`
        // only collide (or hit a reserved name) at this point.
        let sanitized_base = f.name.clone();
        f.name = dedupe_display_name(&sanitized_base, &mut used_text_names, &text_reserved);
        let mut parts: Vec<String> = Vec::new();
        // QX obfs= encodes the transport+TLS combination.
        let qx_obfs = |f: &NodeFields| -> &'static str {
            match (f.net.as_str(), f.tls) {
                ("ws", true) => "wss",
                ("ws", false) => "ws",
                (_, true) => "over-tls",
                _ => "",
            }
        };
        let push_tls = |parts: &mut Vec<String>| {
            if f.tls {
                if !f.sni.is_empty() {
                    parts.push(format!("tls-host={}", f.sni));
                }
                parts.push(format!(
                    "tls-verification={}",
                    if f.insecure { "false" } else { "true" }
                ));
            }
        };
        let push_ws = |parts: &mut Vec<String>| {
            if f.net == "ws" {
                if !f.host.is_empty() {
                    parts.push(format!("obfs-host={}", f.host));
                }
                let path = if f.path.is_empty() { "/" } else { &f.path };
                parts.push(format!("obfs-uri={path}"));
            }
        };
        let addr = if f.server.contains(':') && !f.server.starts_with('[') {
            format!("[{}]:{}", f.server, f.port)
        } else {
            format!("{}:{}", f.server, f.port)
        };
        let head = match n.protocol.as_str() {
            "vless" => {
                // QX has no grpc transport for vless; skip those nodes.
                if !matches!(f.net.as_str(), "tcp" | "ws") {
                    lines.push(format!(
                        "# {} skipped: {} transport {} cannot be expressed in Quantumult X",
                        f.name, n.protocol, f.net
                    ));
                    continue;
                }
                parts.push("method=none".into());
                push_kv(&mut parts, "password", &f.uuid);
                push_kv(&mut parts, "obfs", qx_obfs(&f));
                push_ws(&mut parts);
                push_tls(&mut parts);
                push_kv(&mut parts, "vless-flow", valid_vless_flow(n).unwrap_or(""));
                push_kv(&mut parts, "public-key", &sanitize_kv_value(node_public_key(n)));
                push_kv(&mut parts, "short-id", &sanitize_kv_value(node_short_id(n)));
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("vless={addr}")
            }
            "vmess" => {
                if !matches!(f.net.as_str(), "tcp" | "ws") {
                    lines.push(format!(
                        "# {} skipped: {} transport {} cannot be expressed in Quantumult X",
                        f.name, n.protocol, f.net
                    ));
                    continue;
                }
                let cipher = sanitize_kv_value(
                    value_str(&n.settings, &["cipher", "security"]).unwrap_or("auto"),
                );
                // QX vmess method is the cipher, limited to
                // none/aes-128-gcm/chacha20-poly1305. "auto" must
                // not downgrade to none (that would drop payload
                // encryption); it maps to chacha20-poly1305. Any
                // other cipher skips the node.
                let method = match cipher.to_ascii_lowercase().as_str() {
                    "auto" | "chacha20-poly1305" | "chacha20-ietf-poly1305" => {
                        "chacha20-poly1305"
                    }
                    "none" => "none",
                    "aes-128-gcm" => "aes-128-gcm",
                    _ => continue,
                };
                parts.push(format!("method={method}"));
                push_kv(&mut parts, "password", &f.uuid);
                push_kv(&mut parts, "obfs", qx_obfs(&f));
                push_ws(&mut parts);
                push_tls(&mut parts);
                // QX has no alterId key: a non-zero alterId is the
                // legacy (non-AEAD) header, expressed as
                // aead=false (official sample.conf); alterId=0 is
                // the AEAD default and needs no key.
                if node_alter_id(n) != 0 {
                    parts.push("aead=false".into());
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("vmess={addr}")
            }
            "trojan" => {
                if !matches!(f.net.as_str(), "tcp" | "ws") {
                    lines.push(format!(
                        "# {} skipped: {} transport {} cannot be expressed in Quantumult X",
                        f.name, n.protocol, f.net
                    ));
                    continue;
                }
                push_kv(&mut parts, "password", &f.pwd);
                push_kv(&mut parts, "obfs", qx_obfs(&f));
                push_ws(&mut parts);
                push_tls(&mut parts);
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("trojan={addr}")
            }
            "shadowsocks" => {
                let method = sanitize_surge_token(&node_ss_method(n));
                push_kv(&mut parts, "method", &method);
                push_kv(&mut parts, "password", &f.pwd);
                // simple-obfs -> QX obfs=http|tls + host/uri (any
                // stored representation). Other plugins, including
                // ShadowTLS (no QX syntax), were skipped by
                // text_ss_skip instead of being dropped silently.
                if let Some((mode, host, path)) = ss_obfs_opts(n) {
                    push_kv(&mut parts, "obfs", &sanitize_kv_value(&mode));
                    push_kv(&mut parts, "obfs-host", &sanitize_kv_value(&host));
                    push_kv(&mut parts, "obfs-uri", &sanitize_kv_value(&path));
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("shadowsocks={addr}")
            }
            "hysteria2" => {
                push_kv(&mut parts, "password", &f.pwd);
                push_tls(&mut parts);
                let (_, obfs_pwd) = node_obfs(n);
                if let Some(Some(key)) = hy2_obfs_text_key(n) {
                    push_kv(&mut parts, key, &sanitize_kv_value(&obfs_pwd));
                }
                push_kv(
                    &mut parts,
                    "port-hopping",
                    &sanitize_ports(&node_ports(n)).replace(',', ";"),
                );
                if let Some(down) = hy2_download_mbps(n) {
                    parts.push(format!("download-bandwidth={down}"));
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("hysteria2={addr}")
            }
            "anytls" => {
                push_kv(&mut parts, "password", &f.pwd);
                parts.push("over-tls=true".into());
                push_tls(&mut parts);
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("anytls={addr}")
            }
            "snell" => {
                push_kv(&mut parts, "psk", &f.pwd);
                parts.push(format!("version={}", snell_version(&n.settings)));
                if snell_version(&n.settings) == 6 {
                    if let Some(mode) = snell_mode(&n.settings) {
                        if mode != "default" {
                            parts.push(format!("mode={mode}"));
                        }
                    }
                }
                let (obfs_ty, _) = node_obfs(n);
                push_kv(&mut parts, "obfs", &sanitize_kv_value(&obfs_ty));
                push_kv(
                    &mut parts, "obfs-host",
                    &sanitize_kv_value(
                        value_str(&n.settings, &["obfsHost", "obfs-host"]).unwrap_or(""),
                    ),
                );
                push_kv(
                    &mut parts, "obfs-uri",
                    &sanitize_kv_value(
                        value_str(&n.settings, &["obfsUri", "obfs-uri"]).unwrap_or(""),
                    ),
                );
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("snell={addr}")
            }
            "socks" => {
                push_kv(&mut parts, "username", &f.username);
                push_kv(&mut parts, "password", &f.pwd);
                if f.tls {
                    parts.push("over-tls=true".into());
                    push_tls(&mut parts);
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("socks5={addr}")
            }
            "http" => {
                push_kv(&mut parts, "username", &f.username);
                push_kv(&mut parts, "password", &f.pwd);
                if f.tls {
                    parts.push("over-tls=true".into());
                    push_tls(&mut parts);
                }
                format!("http={addr}")
            }
            _ => {
                lines.push(format!(
                    "# {} skipped: {} cannot be expressed in Quantumult X",
                    f.name, n.protocol
                ));
                continue;
            }
        };
        parts.push(format!("tag={}", f.name));
        lines.push(format!("{head}, {}", parts.join(", ")));
        emitted.push(f.name.clone());
        emitted_nodes.push(n.clone());
    }
    if ctx.rules || ctx.region_groups {
        // QX cannot express client-side chain dialer; nodes stay plain.
        let regions = region_group_map(&emitted_nodes, &emitted, ctx);
        let visible = visible_names(&emitted_nodes, &emitted, ctx);
        lines.push(String::new());
        lines.push("[policy]".into());
        let mut main_members = vec!["自动选择".to_string()];
        for (region, _) in &regions { main_members.push(region.clone()); }
        main_members.extend(visible.iter().cloned());
        main_members.push("direct".into());
        lines.push(format!("static={MAIN_GROUP}, {}", main_members.join(", ")));
        lines.push(format!("url-latency-benchmark=自动选择, {}, check-interval=300, tolerance=50",
            if visible.is_empty() { "direct".into() } else { visible.join(", ") }));
        for (region, members) in &regions {
            lines.push(format!("url-latency-benchmark={region}, {}, check-interval=300, tolerance=50", members.join(", ")));
        }
        for sg in pipeline_service_groups(ctx, &regions) {
            let members: Vec<String> = sg["members"].as_array().cloned().unwrap_or_default().iter()
                .filter_map(|m| m.as_str().map(|x| match x { "DIRECT" => "direct".to_string(), "REJECT" => "reject".to_string(), other => other.to_string() })).collect();
            lines.push(format!("static={}, {}", sg["name"].as_str().unwrap_or(""), members.join(", ")));
        }
        lines.push(String::new());
        lines.push("[filter_local]".into());
        for r in pipeline_rules(ctx) {
            let target = match r.target.as_str() { "DIRECT" => "direct", "REJECT" => "reject", other => other };
            let kind = match r.kind {
                "DOMAIN" => "host",
                "DOMAIN-SUFFIX" => "host-suffix",
                "DOMAIN-KEYWORD" => "host-keyword",
                "IP-CIDR" => "ip-cidr",
                "IP-CIDR6" => "ip6-cidr",
                "GEOIP" => "geoip",
                _ => continue,
            };
            lines.push(format!("{kind}, {}, {target}", r.value.to_ascii_lowercase()));
        }
        if !ctx.rules {
            lines.push("geoip, cn, direct".into());
        }
        lines.push(format!("final, {}", if ctx.rules { FINAL_GROUP } else { MAIN_GROUP }));
    }
    lines.join("\n")
}

/// Cap on selector id lists (groupIds/inboundIds/sourceIds): bounds
/// per-pull work from stored configuration.
pub const MAX_ID_LIST: usize = 4096;

pub fn parse_id_list(csv: &str) -> Vec<i64> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for id in csv.split(',').filter_map(|s| s.trim().parse::<i64>().ok()).filter(|&id| id > 0) {
        if seen.insert(id) {
            out.push(id);
            if out.len() >= MAX_ID_LIST { break; }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn sample_node(name: &str, proto: &str, region: &str) -> ShareNode {
        ShareNode {
            id: 1,
            name: name.into(),
            protocol: proto.into(),
            server: "1.2.3.4".into(),
            port: 443,
            settings: json!({ "uuid": "u1", "flow": "xtls-rprx-vision", "password": "p1" }),
            transport: json!({ "type": "tcp" }),
            security: json!({ "type": "reality", "sni": "cdn.example.com", "realityPublicKey": "PUBKEY", "realityShortIds": ["abcd"] }),
            extra: json!({}),
            region: region.into(),
            tags: String::new(),
            remark: String::new(),
        }
    }

    #[test]
    fn pipeline_options_support_frontend_fields() {
        let mut nodes = vec![
            sample_node("B-Node", "vless", "JP"),
            sample_node("B-Node", "vless", "JP"),
            sample_node("A-Node", "trojan", "HK"),
            sample_node("US-Node", "vless", "US"),
        ];
        let opts = json!({
            "regions": ["JP", "HK"],
            "protocols": ["vless", "trojan"],
            "rename": "B-Node => Tokyo\nA-Node => HK",
            "dedupe": true,
            "sort": "name"
        })
        .to_string();
        apply_node_options(&mut nodes, &opts).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "HK");
        assert_eq!(nodes[1].name, "Tokyo");
    }

    #[test]
    fn clash_yaml_renders_sni_reality_and_dedups_names() {
        let nodes = vec![
            sample_node("Dup", "vless", "JP"),
            sample_node("Dup", "vless", "JP"),
        ];
        let (yaml, _) = render_subscription_body(&nodes, "clash", None, None, None);
        assert!(yaml.contains("servername: cdn.example.com"));
        assert!(yaml.contains("public-key: PUBKEY"));
        assert!(yaml.contains("short-id: abcd"));
        assert!(yaml.contains("Dup #2"));
    }

    #[test]
    fn clash_yaml_wireguard_naive_and_snell_version() {
        let mut wg = sample_node("WG", "wireguard", "JP");
        wg.settings = json!({
            "privateKey": "SERVER_PRIV",
            "publicKey": "SERVER_PUB",
            "peerPrivateKey": "CLIENT_PRIV",
            "peerPublicKey": "CLIENT_PUB",
        });
        let naive = sample_node("Naive", "naive", "JP");
        let mut snell = sample_node("Snell6", "snell", "JP");
        // Frontend stores snellVersion as a number.
        snell.settings = json!({ "password": "p1", "snellVersion": 6 });
        let (yaml, _) = render_subscription_body(&[wg, naive.clone(), snell], "clash", None, None, None);
        assert!(yaml.contains("type: wireguard"), "{yaml}");
        assert!(yaml.contains("private-key: CLIENT_PRIV"), "{yaml}");
        assert!(yaml.contains("public-key: SERVER_PUB"), "{yaml}");
        assert!(!yaml.contains("SERVER_PRIV"), "{yaml}");
        assert!(!yaml.contains("naive"), "{yaml}");
        assert!(yaml.contains("version: 6"), "{yaml}");
        // Preview of an unsupported protocol is empty, not invalid YAML.
        assert_eq!(render_mihomo_proxy_yaml(&naive, None, None, None), "");
    }

    #[test]
    fn relay_only_inbound_emits_only_relay_entries() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, server_ip TEXT, server_ip_v4 TEXT, server_ip_v6 TEXT, region TEXT);
             CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, node_id INTEGER, name TEXT, protocol TEXT,
               share_host TEXT, share_port INTEGER, port INTEGER, settings TEXT, transport TEXT,
               security TEXT, extra TEXT, tags TEXT, remark TEXT, source_id INTEGER,
               relay_only INTEGER, accept_proxy_protocol INTEGER, enabled INTEGER, inx INTEGER,
               share_address_mode TEXT, external INTEGER DEFAULT 0);
             CREATE TABLE remote_source (id INTEGER PRIMARY KEY, relay_only INTEGER, enabled INTEGER);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, name TEXT, status INTEGER);
             CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER, hop_index INTEGER);
             CREATE TABLE node_inbound_relay (id INTEGER PRIMARY KEY, inbound_id INTEGER, forward_id INTEGER,
               name TEXT, share_host TEXT);
             INSERT INTO node VALUES (1, '10.0.0.1', '', '', 'HK'), (2, '10.0.0.2', '203.0.113.9', '', 'JP');
             INSERT INTO node_inbound VALUES
               (1, 1, 'direct', 'vless', '', 0, 443, '{}', '{}', '{}', '{}', '', '', 0, 0, 0, 1, 0, 'auto', 0),
               (2, 1, 'relayonly', 'vless', '', 0, 8443, '{}', '{}', '{}', '{}', '', '', 0, 1, 0, 1, 1, 'auto', 0),
               (3, 1, 'relayonly-norelay', 'vless', '', 0, 9443, '{}', '{}', '{}', '{}', '', '', 0, 1, 0, 1, 2, 'auto', 0),
               (4, 1, 'proxyproto', 'vless', '', 0, 10443, '{}', '{}', '{}', '{}', '', '', 0, 0, 1, 1, 3, 'auto', 0);
             INSERT INTO forward VALUES (10, 'fwd-a', 1), (11, 'fwd-off', 0);
             INSERT INTO forward_port VALUES (10, 2, 31000, 0), (11, 2, 31001, 0);
             INSERT INTO node_inbound_relay VALUES
               (1, 2, 10, 'HK via JP', ''),
               (2, 2, 11, 'disabled fwd', ''),
               (3, 4, 10, '', 'relay.example.com');",
        )
        .unwrap();
        let nodes = collect_subscription_nodes(&conn, "", true, "", "", "");
        let got: Vec<(&str, &str, u16)> = nodes
            .iter()
            .map(|n| (n.name.as_str(), n.server.as_str(), n.port))
            .collect();
        // direct stays; relay_only direct address (10.0.0.1:8443) never
        // appears, only the enabled relay entry; relay_only without a
        // relay contributes nothing; accept_proxy_protocol is relay-only
        // too and uses the relay share_host + forward name fallback.
        assert_eq!(
            got,
            vec![
                ("direct", "10.0.0.1", 443),
                ("HK via JP", "203.0.113.9", 31000),
                ("fwd-a", "relay.example.com", 31000),
            ]
        );
        assert_eq!(nodes[1].region, "JP");
    }

    #[test]
    fn relay_entries_reflect_live_db_changes() {
        // collect queries relay/forward/source state live on every
        // call (no cache): forward disable, relay entry change and
        // remote-source relayOnly flips apply to the next pull.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, server_ip TEXT, server_ip_v4 TEXT, server_ip_v6 TEXT, region TEXT);
             CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, node_id INTEGER, name TEXT, protocol TEXT,
               share_host TEXT, share_port INTEGER, port INTEGER, settings TEXT, transport TEXT,
               security TEXT, extra TEXT, tags TEXT, remark TEXT, source_id INTEGER,
               relay_only INTEGER, accept_proxy_protocol INTEGER, enabled INTEGER, inx INTEGER,
               share_address_mode TEXT, external INTEGER DEFAULT 0);
             CREATE TABLE remote_source (id INTEGER PRIMARY KEY, relay_only INTEGER, enabled INTEGER);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, name TEXT, status INTEGER);
             CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER, hop_index INTEGER);
             CREATE TABLE node_inbound_relay (id INTEGER PRIMARY KEY, inbound_id INTEGER, forward_id INTEGER,
               name TEXT, share_host TEXT);
             INSERT INTO node VALUES (1, '10.0.0.1', '', '', 'HK'), (2, '10.0.0.2', '203.0.113.9', '', 'JP');
             INSERT INTO remote_source VALUES (7, 0, 1);
             INSERT INTO node_inbound VALUES
               (2, 1, 'relayonly', 'vless', '', 0, 8443, '{}', '{}', '{}', '{}', '', '', 0, 1, 0, 1, 0, 'auto', 0),
               (3, 0, 'remote', 'vless', 'up.example.com', 0, 443, '{\"uuid\":\"u3\"}', '{}', '{}', '{}', '', '', 7, 0, 0, 1, 1, 'auto', 1);
             INSERT INTO forward VALUES (10, 'fwd-a', 1);
             INSERT INTO forward_port VALUES (10, 2, 31000, 0);
             INSERT INTO node_inbound_relay VALUES (1, 2, 10, 'via-jp', '');",
        )
        .unwrap();
        let names = |conn: &Connection| -> Vec<String> {
            collect_subscription_nodes(conn, "", true, "", "", "")
                .iter()
                .map(|n| format!("{}@{}:{}", n.name, n.server, n.port))
                .collect()
        };
        assert_eq!(names(&conn), vec!["via-jp@203.0.113.9:31000", "remote@up.example.com:443"]);
        // Relay entry host/port change (forward re-pointed).
        conn.execute_batch(
            "UPDATE node SET server_ip_v4 = '198.51.100.7' WHERE id = 2;
             UPDATE forward_port SET port = 32000 WHERE forward_id = 10;",
        )
        .unwrap();
        assert_eq!(names(&conn), vec!["via-jp@198.51.100.7:32000", "remote@up.example.com:443"]);
        // Forward disabled: relayOnly inbound emits nothing.
        conn.execute("UPDATE forward SET status = 0 WHERE id = 10", []).unwrap();
        assert_eq!(names(&conn), vec!["remote@up.example.com:443"]);
        // Remote source flipped to relayOnly (refresh): its direct
        // address disappears too.
        conn.execute("UPDATE remote_source SET relay_only = 1 WHERE id = 7", []).unwrap();
        assert!(names(&conn).is_empty());
    }

    #[test]
    fn external_and_remote_source_gates_in_collect() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, server_ip TEXT, server_ip_v4 TEXT, server_ip_v6 TEXT, region TEXT);
             CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, node_id INTEGER, name TEXT, protocol TEXT,
               share_host TEXT, share_port INTEGER, port INTEGER, settings TEXT, transport TEXT,
               security TEXT, extra TEXT, tags TEXT, remark TEXT, source_id INTEGER,
               relay_only INTEGER, accept_proxy_protocol INTEGER, enabled INTEGER, inx INTEGER,
               share_address_mode TEXT, external INTEGER DEFAULT 0);
             CREATE TABLE remote_source (id INTEGER PRIMARY KEY, relay_only INTEGER, enabled INTEGER);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, name TEXT, status INTEGER);
             CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER, hop_index INTEGER);
             CREATE TABLE node_inbound_relay (id INTEGER PRIMARY KEY, inbound_id INTEGER, forward_id INTEGER,
               name TEXT, share_host TEXT);
             INSERT INTO node VALUES (1, '10.0.0.1', '', '', 'HK');
             INSERT INTO remote_source VALUES (7, 1, 1), (8, 0, 0);
             INSERT INTO node_inbound VALUES
               (1, 0, 'manual-import', 'vless', 'up.example.com', 0, 443,
                '{\"uuid\":\"upstream-uuid\"}', '{}', '{}', '{}', '', '', 0, 0, 0, 1, 0, 'auto', 1),
               (2, 0, 'src-relayonly', 'vless', 'up2.example.com', 0, 443,
                '{\"uuid\":\"u2\"}', '{}', '{}', '{}', '', '', 7, 0, 0, 1, 1, 'auto', 1),
               (3, 0, 'src-disabled', 'vless', 'up3.example.com', 0, 443,
                '{\"uuid\":\"u3\"}', '{}', '{}', '{}', '', '', 8, 0, 0, 1, 2, 'auto', 1),
               (4, 0, 'src-deleted', 'vless', 'up4.example.com', 0, 443,
                '{\"uuid\":\"u4\"}', '{}', '{}', '{}', '', '', 99, 0, 0, 1, 3, 'auto', 1);",
        )
        .unwrap();
        let nodes = collect_subscription_nodes(&conn, "", true, "", "", "");
        let names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        // Source relayOnly with no relay emits nothing; disabled and
        // deleted sources emit nothing even under source_all.
        assert_eq!(names, vec!["manual-import"]);
        assert_eq!(
            nodes[0].extra.get("_external").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            nodes[0].extra.get("_own").and_then(|v| v.as_bool()),
            Some(false)
        );
        // Subscription credential must not override the upstream one.
        let (body, _) = render_subscription_body(
            &nodes,
            "clash",
            Some("sub-uuid"),
            Some("sub-password"),
            Some("sub-1"),
        );
        assert!(body.contains("upstream-uuid"), "{body}");
        assert!(!body.contains("sub-uuid"), "{body}");
    }

    #[test]
    fn share_address_mode_and_relay_strips_port_hopping() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, server_ip TEXT, server_ip_v4 TEXT, server_ip_v6 TEXT, region TEXT);
             CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, node_id INTEGER, name TEXT, protocol TEXT,
               share_host TEXT, share_port INTEGER, port INTEGER, settings TEXT, transport TEXT,
               security TEXT, extra TEXT, tags TEXT, remark TEXT, source_id INTEGER,
               relay_only INTEGER, accept_proxy_protocol INTEGER, enabled INTEGER, inx INTEGER,
               share_address_mode TEXT, external INTEGER DEFAULT 0);
             CREATE TABLE remote_source (id INTEGER PRIMARY KEY, relay_only INTEGER, enabled INTEGER);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, name TEXT, status INTEGER);
             CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER, hop_index INTEGER);
             CREATE TABLE node_inbound_relay (id INTEGER PRIMARY KEY, inbound_id INTEGER, forward_id INTEGER,
               name TEXT, share_host TEXT);
             INSERT INTO node VALUES (1, 'node.example.com', '203.0.113.1', '2001:db8::1', 'HK'),
               (2, '10.0.0.2', '203.0.113.9', '', 'JP');
             INSERT INTO node_inbound VALUES
               (1, 1, 'v6', 'hysteria2', '', 0, 443,
                '{\"password\":\"p\",\"portHopping\":\"20000-30000\"}', '{}',
                '{\"type\":\"tls\",\"sni\":\"cdn.example.com\"}', '{}', '', '', 0, 0, 0, 1, 0, 'ipv6', 0),
               (2, 1, 'v4', 'vless', '', 0, 8443, '{}', '{}', '{}', '{}', '', '', 0, 0, 0, 1, 1, 'ipv4', 0),
               (3, 1, 'custom', 'vless', 'share.example.com', 0, 9443, '{}', '{}', '{}', '{}', '', '', 0, 0, 0, 1, 2, 'custom', 0);
             INSERT INTO forward VALUES (10, 'fwd-a', 1);
             INSERT INTO forward_port VALUES (10, 2, 31000, 0);
             INSERT INTO node_inbound_relay VALUES (1, 1, 10, 'hy2 via jp', '');",
        )
        .unwrap();
        let nodes = collect_subscription_nodes(&conn, "", true, "", "", "");
        let by_name = |name: &str| nodes.iter().find(|n| n.name == name).unwrap();
        assert_eq!(by_name("v6").server, "2001:db8::1");
        assert_eq!(node_ports(by_name("v6")), "20000-30000");
        assert_eq!(by_name("v4").server, "203.0.113.1");
        assert_eq!(by_name("custom").server, "share.example.com");
        // Relay entry: single forwarded port, no hopping.
        let relay = by_name("hy2 via jp");
        assert_eq!(relay.server, "203.0.113.9");
        assert_eq!(node_ports(relay), "");
    }

    #[test]
    fn snell_mode_and_mieru_client_fields_render() {
        let mut snell = sample_node("Snell6", "snell", "JP");
        snell.settings = json!({ "password": "p1", "snellVersion": 6, "snellMode": "unshaped" });
        let mut mieru = sample_node("Mieru", "mieru", "JP");
        mieru.settings = json!({
            "username": "alice", "password": "wonder", "mtu": 1400,
            "mieruMultiplexing": "MULTIPLEXING_HIGH",
            "mieruHandshakeMode": "HANDSHAKE_NO_WAIT"
        });
        mieru.transport = json!({ "type": "tcp" });
        mieru.security = json!({ "type": "none" });
        let (yaml, _) = render_subscription_body(&[snell.clone(), mieru], "clash", None, None, None);
        assert!(yaml.contains("mode: unshaped"), "{yaml}");
        assert!(yaml.contains("multiplexing: MULTIPLEXING_HIGH"), "{yaml}");
        assert!(yaml.contains("handshake-mode: HANDSHAKE_NO_WAIT"), "{yaml}");
        assert!(yaml.contains("mtu: 1400"), "{yaml}");
        let (surge, _) = render_subscription_body(&[snell.clone()], "surge", None, None, None);
        assert!(surge.contains("version=6"), "{surge}");
        assert!(surge.contains("mode=unshaped"), "{surge}");
        // Single-node Surge line for the share preview.
        let line = render_surge_proxy_line(&snell, None, None, None);
        assert!(line.contains("= snell,"), "{line}");
        assert!(line.contains("mode=unshaped"), "{line}");
        // Surge expresses vless+reality natively.
        let vless = sample_node("VL", "vless", "JP");
        let line = render_surge_proxy_line(&vless, None, None, None);
        assert!(line.contains("= vless,"), "{line}");
        assert!(line.contains("reality-public-key=PUBKEY"), "{line}");
        assert!(line.contains("reality-short-id=abcd"), "{line}");
    }

    #[test]
    fn anytls_idle_session_renders_mihomo_singbox_and_uri() {
        let mut node = sample_node("AnyTLS", "anytls", "JP");
        node.settings = json!({ "password": "p1" });
        node.security = json!({ "type": "tls", "sni": "a.example.com" });
        let (yaml, _) = render_subscription_body(&[node.clone()], "clash", None, None, None);
        assert!(yaml.contains("idle-session-check-interval: 30"), "{yaml}");
        assert!(yaml.contains("idle-session-timeout: 60"), "{yaml}");
        assert!(yaml.contains("min-idle-session: 1"), "{yaml}");
        let (sb, _) = render_subscription_body(&[node.clone()], "singbox", None, None, None);
        assert!(sb.contains("\"idle_session_check_interval\": \"30s\""), "{sb}");
        assert!(sb.contains("\"idle_session_timeout\": \"60s\""), "{sb}");
        assert!(sb.contains("\"min_idle_session\": 1"), "{sb}");
        let (uri, _) = render_subscription_body(&[node.clone()], "base64", None, None, None);
        let decoded = String::from_utf8(general_purpose::STANDARD.decode(uri.trim()).unwrap()).unwrap();
        assert!(decoded.contains("idle-session-check-interval=30"), "{decoded}");
        assert!(decoded.contains("min-idle-session=1"), "{decoded}");
        // Configured values win over defaults in every format.
        node.settings = json!({ "password": "p1", "idleSessionCheckInterval": 15,
            "idleSessionTimeout": 90, "minIdleSession": 0 });
        let (yaml, _) = render_subscription_body(&[node], "clash", None, None, None);
        assert!(yaml.contains("idle-session-check-interval: 15"), "{yaml}");
        assert!(yaml.contains("idle-session-timeout: 90"), "{yaml}");
        assert!(yaml.contains("min-idle-session: 0"), "{yaml}");
    }

    #[test]
    fn detect_stash_shadowrocket_loon_qx() {
        assert_eq!(detect_client_format("", "stash"), "stash");
        assert_eq!(detect_client_format("", "shadowrocket"), "shadowrocket");
        assert_eq!(detect_client_format("Shadowrocket/2.2", ""), "shadowrocket");
        assert_eq!(detect_client_format("Stash/2.0", ""), "stash");
        assert_eq!(detect_client_format("Loon/3.0", ""), "loon");
        assert_eq!(detect_client_format("Quantumult%20X/1.0", ""), "qx");
        assert_eq!(detect_client_format("", "quantumult-x"), "qx");
    }

    #[test]
    fn shadowrocket_plain_uris_and_stash_yaml() {
        let nodes = vec![sample_node("N1", "vless", "JP")];
        let (body, _) = render_subscription_body(&nodes, "shadowrocket", None, None, None);
        assert!(body.starts_with("vless://"), "{body}");
        assert!(body.contains("sid=abcd"), "{body}");
        let (yaml, ct) = render_subscription_body(&nodes, "stash", None, None, None);
        assert!(yaml.contains("proxies:"), "{yaml}");
        assert!(ct.contains("yaml"));
    }

    fn rich_nodes() -> Vec<ShareNode> {
        let mut vless = sample_node("VL", "vless", "JP");
        vless.transport = json!({ "type": "ws", "path": "/ws", "host": "ws.example.com" });
        vless.security = json!({
            "type": "reality", "sni": "cdn.example.com", "fingerprint": "firefox",
            "realityPublicKey": "PUBKEY", "realityShortIds": ["abcd"], "insecure": true
        });
        let mut vmess = sample_node("VM", "vmess", "JP");
        vmess.settings = json!({ "uuid": "u2", "alterId": 64, "cipher": "aes-128-gcm" });
        vmess.transport = json!({ "type": "ws", "path": "/vm", "host": "ws.example.com" });
        vmess.security = json!({ "type": "tls", "sni": "cdn.example.com", "insecure": true });
        let mut hy2 = sample_node("HY", "hysteria2", "JP");
        hy2.settings = json!({ "password": "p1", "obfsPassword": "obfspw", "ports": "20000-30000" });
        hy2.transport = json!({ "type": "quic" });
        hy2.security = json!({ "type": "tls", "sni": "cdn.example.com", "insecure": true });
        let mut socks = sample_node("SK", "socks", "JP");
        socks.settings = json!({ "username": "alice", "password": "wonder" });
        socks.transport = json!({ "type": "tcp" });
        socks.security = json!({ "type": "none" });
        let mut ss = sample_node("SS", "shadowsocks", "JP");
        ss.settings = json!({
            "method": "aes-256-gcm", "password": "secret", "plugin": "obfs",
            "pluginOpts": { "mode": "http", "host": "cdn.example.com" }
        });
        ss.transport = json!({ "type": "tcp" });
        ss.security = json!({ "type": "none" });
        vec![vless, vmess, hy2, socks, ss]
    }

    #[test]
    fn clash_echoes_imported_fields() {
        let (yaml, _) = render_subscription_body(&rich_nodes(), "clash", None, None, Some("sub-1"));
        assert!(yaml.contains("client-fingerprint: firefox"), "{yaml}");
        assert!(yaml.contains("short-id: abcd"), "{yaml}");
        assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
        assert!(yaml.contains("Host: ws.example.com"), "{yaml}");
        assert!(yaml.contains("alterId: 64"), "{yaml}");
        assert!(yaml.contains("cipher: aes-128-gcm"), "{yaml}");
        assert!(yaml.contains("ports: 20000-30000"), "{yaml}");
        assert!(yaml.contains("obfs-password: obfspw"), "{yaml}");
        assert!(yaml.contains("plugin: obfs"), "{yaml}");
        assert!(yaml.contains("username: sub-1"), "{yaml}");
    }

    #[test]
    fn singbox_tls_transport_and_username_override() {
        let (body, _) =
            render_subscription_body(&rich_nodes(), "singbox", None, None, Some("sub-1"));
        let doc: Value = serde_json::from_str(&body).unwrap();
        let outbounds = doc["outbounds"].as_array().unwrap();
        let vl = outbounds.iter().find(|o| o["tag"] == "VL").unwrap();
        assert_eq!(vl["tls"]["reality"]["public_key"], "PUBKEY");
        assert_eq!(vl["tls"]["reality"]["short_id"], "abcd");
        assert_eq!(vl["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(vl["tls"]["insecure"], true);
        assert_eq!(vl["transport"]["type"], "ws");
        assert_eq!(vl["transport"]["headers"]["Host"], "ws.example.com");
        let vm = outbounds.iter().find(|o| o["tag"] == "VM").unwrap();
        assert_eq!(vm["alter_id"], 64);
        assert_eq!(vm["security"], "aes-128-gcm");
        let hy = outbounds.iter().find(|o| o["tag"] == "HY").unwrap();
        assert_eq!(hy["obfs"]["type"], "salamander");
        assert_eq!(hy["server_ports"], json!(["20000:30000"]));
        assert_eq!(hy["tls"]["alpn"], json!(["h3"]));
        let sk = outbounds.iter().find(|o| o["tag"] == "SK").unwrap();
        assert_eq!(sk["type"], "socks");
        assert_eq!(sk["username"], "sub-1");
        let ss = outbounds.iter().find(|o| o["tag"] == "SS").unwrap();
        // Clash-style obfs is normalized to SIP003 for sing-box.
        assert_eq!(ss["plugin"], "obfs-local");
        assert_eq!(ss["plugin_opts"], "obfs=http;obfs-host=cdn.example.com");
    }

    #[test]
    fn surge_loon_qx_render_and_username_override() {
        let nodes = rich_nodes();
        let (surge, _) = render_subscription_body(&nodes, "surge", None, None, Some("sub-1"));
        // Surge speaks vless (incl. Reality) and vmess AEAD; the
        // legacy alterId vmess is skipped with a comment.
        assert!(surge.contains("VL = vless"), "{surge}");
        assert!(surge.contains("reality-public-key=PUBKEY"), "{surge}");
        assert!(surge.contains("# VM skipped"), "{surge}");
        assert!(surge.contains("HY = hysteria2"), "{surge}");
        assert!(surge.contains("sni=cdn.example.com"), "{surge}");
        assert!(surge.contains("skip-cert-verify=true"), "{surge}");
        assert!(surge.contains("salamander-password="), "{surge}");
        assert!(surge.contains("port-hopping=20000-30000"), "{surge}");
        assert!(surge.contains("SK = socks5"), "{surge}");
        assert!(surge.contains("username=sub-1"), "{surge}");
        assert!(surge.contains("SS = ss"), "{surge}");
        assert!(surge.contains("obfs=http"), "{surge}");
        assert!(surge.contains("obfs-host=cdn.example.com"), "{surge}");

        let (loon, _) = render_subscription_body(&nodes, "loon", None, None, Some("sub-1"));
        assert!(loon.contains("VL = vless"), "{loon}");
        assert!(loon.contains("transport=ws"), "{loon}");
        assert!(loon.contains("host=\"ws.example.com\""), "{loon}");
        assert!(loon.contains("public-key=\"PUBKEY\""), "{loon}");
        assert!(loon.contains("short-id=abcd"), "{loon}");
        assert!(loon.contains("VM = vmess"), "{loon}");
        assert!(loon.contains("alterId=64"), "{loon}");
        assert!(loon.contains("HY = hysteria2"), "{loon}");
        assert!(loon.contains("salamander-password="), "{loon}");
        assert!(loon.contains("SK = socks5"), "{loon}");
        assert!(loon.contains("sub-1"), "{loon}");
        assert!(loon.contains("obfs-name=http"), "{loon}");

        let (qx, _) = render_subscription_body(&nodes, "qx", None, None, Some("sub-1"));
        assert!(qx.contains("vless=1.2.3.4:443"), "{qx}");
        assert!(qx.contains("obfs=wss"), "{qx}");
        assert!(qx.contains("obfs-host=ws.example.com"), "{qx}");
        assert!(qx.contains("tls-host=cdn.example.com"), "{qx}");
        assert!(qx.contains("tls-verification=false"), "{qx}");
        // Rich vless is ws+vision: flow is dropped, node kept.
        assert!(!qx.contains("vless-flow"), "{qx}");
        assert!(qx.contains("tag=VL"), "{qx}");
        assert!(qx.contains("vmess=1.2.3.4:443"), "{qx}");
        assert!(qx.contains("hysteria2=1.2.3.4:443"), "{qx}");
        assert!(qx.contains("socks5=1.2.3.4:443"), "{qx}");
        assert!(qx.contains("username=sub-1"), "{qx}");
        assert!(qx.contains("shadowsocks=1.2.3.4:443"), "{qx}");
        assert!(qx.contains("udp-relay=true"), "{qx}");
    }

    pub(super) fn body(nodes: &[ShareNode], format: &str) -> String {
        render_subscription_body(nodes, format, None, None, None).0
    }

    fn decoded_base64(nodes: &[ShareNode]) -> String {
        let (b64, _) = render_subscription_body(nodes, "base64", None, None, None);
        String::from_utf8(general_purpose::STANDARD.decode(b64).unwrap()).unwrap()
    }

    #[test]
    fn vless_encryption_skipped_where_unsupported_kept_in_mihomo_and_uri() {
        for (settings, has_client_key) in [
            (
                json!({
                    "uuid": "u1",
                    "encryption": "mlkem768x25519plus.native.600s.clientkey",
                    "decryption": "mlkem768x25519plus.native.600s.serverkey"
                }),
                true,
            ),
            // Decryption half alone still marks an Encryption node.
            (
                json!({
                    "uuid": "u1",
                    "decryption": "mlkem768x25519plus.native.600s.serverkey"
                }),
                false,
            ),
        ] {
            let mut n = sample_node("ENC", "vless", "JP");
            n.settings = settings;
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            assert!(!body(&[n.clone()], "singbox").contains("ENC"));
            for fmt in ["loon", "qx"] {
                let out = body(&[n.clone()], fmt);
                assert!(out.contains("# ENC skipped"), "{fmt} {out}");
                assert!(!out.contains("ENC ="), "{fmt} {out}");
                assert!(!out.contains("tag=ENC"), "{fmt} {out}");
            }
            // Surge expresses VLESS Encryption natively, but only
            // with the client string; decryption-only would degrade.
            let surge = body(&[n.clone()], "surge");
            if has_client_key {
                assert!(
                    surge.contains("encryption=mlkem768x25519plus.native.600s.clientkey"),
                    "{surge}"
                );
            } else {
                assert!(surge.contains("# ENC skipped"), "{surge}");
                assert!(!surge.contains("ENC ="), "{surge}");
            }
            let yaml = body(&[n.clone()], "clash");
            assert!(yaml.contains("ENC"), "{yaml}");
            let uris = decoded_base64(&[n.clone()]);
            assert!(uris.contains("vless://"), "{uris}");
            assert!(body(&[n], "shadowrocket").contains("vless://"));
        }
        // encryption=none is not an Encryption node.
        let mut n = sample_node("PLAIN", "vless", "JP");
        n.settings = json!({ "uuid": "u1", "encryption": "none", "decryption": "none" });
        n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        assert!(body(&[n.clone()], "singbox").contains("PLAIN"));
        assert!(body(&[n], "loon").contains("PLAIN"));
    }

    #[test]
    fn reality_missing_pbk_skipped_everywhere() {
        let mut n = sample_node("NOPBK", "vless", "JP");
        n.security = json!({ "type": "reality", "sni": "cdn.example.com", "shortId": "abcd" });
        for fmt in ["clash", "stash", "singbox", "shadowrocket"] {
            assert!(!body(&[n.clone()], fmt).contains("NOPBK"), "{fmt}");
        }
        for fmt in ["surge", "loon", "qx"] {
            let out = body(&[n.clone()], fmt);
            assert!(out.contains("# NOPBK skipped"), "{fmt} {out}");
            assert!(!out.contains("NOPBK ="), "{fmt} {out}");
            assert!(!out.contains("tag=NOPBK"), "{fmt} {out}");
        }
        assert!(!decoded_base64(&[n.clone()]).contains("vless://"));
        // With a public key the node is emitted again.
        n.security = json!({
            "type": "reality", "sni": "cdn.example.com",
            "realityPublicKey": "PUBKEY", "shortId": "abcd"
        });
        assert!(body(&[n.clone()], "clash").contains("public-key: PUBKEY"));
        assert!(body(&[n.clone()], "singbox").contains("NOPBK"));
        assert!(decoded_base64(&[n]).contains("pbk=PUBKEY"));
    }

    #[test]
    fn ss_plugin_skipped_in_text_formats_obfs_kept() {
        let mk_ss = |name: &str, settings: Value| {
            let mut n = sample_node(name, "shadowsocks", "JP");
            n.settings = settings;
            n.security = json!({ "type": "none" });
            n
        };
        // Unsupported plugin, clash-style and raw-only forms alike.
        for settings in [
            json!({
                "method": "aes-256-gcm", "password": "secret",
                "plugin": "v2ray-plugin",
                "pluginOpts": { "mode": "websocket", "host": "cdn.example.com", "tls": true }
            }),
            json!({
                "method": "aes-256-gcm", "password": "secret",
                "pluginRaw": "v2ray-plugin;mode=websocket;host=cdn.example.com;tls"
            }),
            json!({
                "method": "aes-256-gcm", "password": "secret",
                "plugin": "kcptun", "pluginOpts": { "crypt": "aes" }
            }),
        ] {
            let n = mk_ss("PLUG", settings);
            for fmt in ["surge", "loon", "qx"] {
                let out = body(&[n.clone()], fmt);
                assert!(out.contains("# PLUG skipped"), "{fmt} {out}");
                assert!(!out.contains("PLUG ="), "{fmt} {out}");
                assert!(!out.contains("tag=PLUG"), "{fmt} {out}");
            }
            // Mihomo / sing-box / share links keep the plugin node.
            assert!(body(&[n.clone()], "clash").contains("PLUG"));
            assert!(body(&[n.clone()], "singbox").contains("PLUG"));
            assert!(decoded_base64(&[n]).contains("plugin="));
        }
        // simple-obfs is supported by all three text formats, from
        // clash opts and from a raw-only SIP003 string alike.
        for settings in [
            json!({
                "method": "aes-256-gcm", "password": "secret",
                "plugin": "obfs",
                "pluginOpts": { "mode": "http", "host": "cdn.example.com", "path": "/obfs" }
            }),
            json!({
                "method": "aes-256-gcm", "password": "secret",
                "pluginRaw": "obfs-local;obfs=http;obfs-host=cdn.example.com;obfs-uri=/obfs"
            }),
        ] {
            let n = mk_ss("OBFS", settings);
            let surge = body(&[n.clone()], "surge");
            assert!(surge.contains("OBFS = ss"), "{surge}");
            assert!(surge.contains("obfs=http"), "{surge}");
            assert!(surge.contains("obfs-host=cdn.example.com"), "{surge}");
            assert!(surge.contains("obfs-uri=/obfs"), "{surge}");
            let loon = body(&[n.clone()], "loon");
            assert!(loon.contains("obfs-name=http"), "{loon}");
            assert!(loon.contains("obfs-host=cdn.example.com"), "{loon}");
            assert!(loon.contains("obfs-uri=/obfs"), "{loon}");
            let qx = body(&[n], "qx");
            assert!(qx.contains("obfs=http"), "{qx}");
            assert!(qx.contains("obfs-host=cdn.example.com"), "{qx}");
            assert!(qx.contains("tag=OBFS"), "{qx}");
        }
    }

    #[test]
    fn shadowtls_never_claims_udp() {
        let mut n = sample_node("STLS", "shadowsocks", "JP");
        n.settings = json!({ "method": "aes-256-gcm", "password": "secret" });
        n.security = json!({
            "type": "shadowtls", "sni": "www.example.com",
            "shadowTlsPassword": "stlspw", "shadowTlsVersion": 3
        });
        // Mihomo: plugin shadow-tls with udp: false.
        let yaml = body(&[n.clone()], "clash");
        assert!(yaml.contains("plugin: shadow-tls"), "{yaml}");
        assert!(yaml.contains("udp: false"), "{yaml}");
        // Surge/Loon: native shadow-tls params, no UDP claim.
        let surge = body(&[n.clone()], "surge");
        assert!(surge.contains("STLS = ss"), "{surge}");
        assert!(surge.contains("shadow-tls-password=stlspw"), "{surge}");
        assert!(surge.contains("shadow-tls-sni=www.example.com"), "{surge}");
        assert!(surge.contains("shadow-tls-version=3"), "{surge}");
        assert!(!surge.contains("udp-relay"), "{surge}");
        let loon = body(&[n.clone()], "loon");
        assert!(loon.contains("shadow-tls-password=stlspw"), "{loon}");
        assert!(loon.contains("shadow-tls-version=3"), "{loon}");
        assert!(!loon.contains("udp=true"), "{loon}");
        // QX has no ShadowTLS syntax: node skipped (comment only),
        // no udp-relay.
        let qx = body(&[n.clone()], "qx");
        assert!(qx.contains("# STLS skipped"), "{qx}");
        assert!(!qx.contains("tag=STLS"), "{qx}");
        assert!(!qx.contains("udp-relay=true"), "{qx}");
        // sing-box: ss outbound network tcp detouring via shadowtls.
        let doc: Value = serde_json::from_str(&body(&[n], "singbox")).unwrap();
        let outbounds = doc["outbounds"].as_array().unwrap();
        let ss = outbounds.iter().find(|o| o["tag"] == "STLS").unwrap();
        assert_eq!(ss["network"], "tcp");
        assert_eq!(ss["detour"], "STLS-shadowtls");
        let stls = outbounds
            .iter()
            .find(|o| o["tag"] == "STLS-shadowtls")
            .unwrap();
        assert_eq!(stls["type"], "shadowtls");
        assert_eq!(stls["version"], 3);
        assert_eq!(stls["password"], "stlspw");
    }

    #[test]
    fn cert_mode_self_emits_insecure_in_all_formats() {
        let mut n = sample_node("SELF", "trojan", "JP");
        n.settings = json!({ "password": "p1" });
        n.security = json!({ "type": "tls", "sni": "cdn.example.com", "certMode": "self" });
        assert!(body(&[n.clone()], "clash").contains("skip-cert-verify: true"));
        let doc: Value = serde_json::from_str(&body(&[n.clone()], "singbox")).unwrap();
        let tj = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "SELF")
            .unwrap();
        assert_eq!(tj["tls"]["insecure"], true);
        assert!(body(&[n.clone()], "surge").contains("skip-cert-verify=true"));
        assert!(body(&[n.clone()], "loon").contains("skip-cert-verify=true"));
        assert!(body(&[n.clone()], "qx").contains("tls-verification=false"));
        assert!(decoded_base64(&[n]).contains("insecure=1"));
    }

    #[test]
    fn flow_only_emitted_for_tcp_tls_or_reality() {
        let mk = |net: &str, security: Value, flow: &str| {
            let mut n = sample_node("FLOW", "vless", "JP");
            n.settings = json!({ "uuid": "u1", "flow": flow });
            n.transport = json!({ "type": net, "path": "/ws", "host": "ws.example.com" });
            n.security = security;
            n
        };
        let tls = json!({ "type": "tls", "sni": "cdn.example.com" });
        // Valid combination: flow present in every format that has it.
        let n = mk("tcp", tls.clone(), "xtls-rprx-vision");
        assert!(body(&[n.clone()], "clash").contains("flow: xtls-rprx-vision"));
        assert!(body(&[n.clone()], "singbox").contains("\"flow\": \"xtls-rprx-vision\""));
        assert!(body(&[n.clone()], "loon").contains("flow=xtls-rprx-vision"));
        assert!(body(&[n.clone()], "qx").contains("vless-flow=xtls-rprx-vision"));
        assert!(decoded_base64(&[n]).contains("flow=xtls-rprx-vision"));
        // Invalid combinations / values: flow omitted, node kept.
        for n in [
            mk("ws", tls.clone(), "xtls-rprx-vision"),
            mk("tcp", json!({ "type": "none" }), "xtls-rprx-vision"),
            mk("tcp", tls.clone(), "xtls-rprx-direct"),
            mk("tcp", tls, "bogus-flow"),
        ] {
            let yaml = body(&[n.clone()], "clash");
            assert!(yaml.contains("FLOW"), "{yaml}");
            assert!(!yaml.contains("flow:"), "{yaml}");
            assert!(!body(&[n.clone()], "singbox").contains("\"flow\""));
            assert!(!body(&[n.clone()], "loon").contains("flow="));
            assert!(!body(&[n.clone()], "qx").contains("vless-flow"));
            assert!(!decoded_base64(&[n]).contains("flow="));
        }
    }


    #[test]
    fn trojan_vmess_reality_per_format() {
        for proto in ["trojan", "vmess"] {
            let mut n = sample_node("REAL", proto, "JP");
            n.settings = json!({ "uuid": "u1", "password": "p1", "cipher": "auto" });
            // sample_node security is reality with PUBKEY/abcd.
            let yaml = body(&[n.clone()], "clash");
            assert!(yaml.contains("reality-opts:"), "{proto} {yaml}");
            assert!(yaml.contains("public-key: PUBKEY"), "{proto} {yaml}");
            assert!(yaml.contains("short-id: abcd"), "{proto} {yaml}");
            let loon = body(&[n.clone()], "loon");
            assert!(loon.contains("public-key=\"PUBKEY\""), "{proto} {loon}");
            assert!(loon.contains("short-id=abcd"), "{proto} {loon}");
            // QX / Surge have no vmess/trojan Reality form: skip
            // with a comment, never degrade to plain TLS.
            for fmt in ["qx", "surge"] {
                let out = body(&[n.clone()], fmt);
                assert!(out.contains("# REAL skipped"), "{proto} {fmt} {out}");
                assert!(!out.contains("REAL ="), "{proto} {fmt} {out}");
                assert!(!out.contains("tag=REAL"), "{proto} {fmt} {out}");
            }
            // sing-box carries reality for both.
            let sb = body(&[n], "singbox");
            assert!(sb.contains("\"public_key\": \"PUBKEY\""), "{proto} {sb}");
        }
    }

    #[test]
    fn unsupported_transport_skipped_mihomo_singbox_not_degraded_to_tcp() {
        let mk = |proto: &str, net: &str| {
            let mut n = sample_node("TR", proto, "JP");
            n.settings = json!({ "uuid": "u1", "password": "p1", "cipher": "auto" });
            n.transport = json!({ "type": net, "path": "/x", "host": "ws.example.com" });
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            n
        };
        // xhttp: only vless in mihomo, nobody in sing-box.
        assert!(body(&[mk("vless", "xhttp")], "clash").contains("TR"));
        assert!(!body(&[mk("vmess", "xhttp")], "clash").contains("TR"));
        assert!(!body(&[mk("trojan", "xhttp")], "clash").contains("TR"));
        for proto in ["vless", "vmess", "trojan"] {
            assert!(!body(&[mk(proto, "xhttp")], "singbox").contains("TR"), "{proto}");
            for net in ["kcp", "quic", "mkcp"] {
                assert!(!body(&[mk(proto, net)], "clash").contains("TR"), "{proto} {net}");
                assert!(!body(&[mk(proto, net)], "singbox").contains("TR"), "{proto} {net}");
            }
        }
        // http/h2: vmess/vless in mihomo, all three in sing-box;
        // trojan http/h2 has no mihomo form.
        assert!(body(&[mk("vmess", "http")], "clash").contains("TR"));
        assert!(!body(&[mk("trojan", "http")], "clash").contains("TR"));
        assert!(!body(&[mk("trojan", "h2")], "clash").contains("TR"));
        assert!(body(&[mk("trojan", "http")], "singbox").contains("TR"));
        assert!(body(&[mk("trojan", "grpc")], "clash").contains("TR"));
    }

    #[test]
    fn tuic_token_and_loon_qx_tuic_skipped() {
        let mut token = sample_node("TUIC4", "tuic", "JP");
        token.settings = json!({ "token": "tok", "password": "tok", "uuid": "" });
        token.transport = json!({ "type": "quic" });
        token.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        // Mihomo and Surge express token TUIC; sing-box and
        // shadowrocket skip it, Loon/QX comment the skip.
        assert!(body(&[token.clone()], "clash").contains("token: tok"));
        assert!(body(&[token.clone()], "surge").contains("TUIC4 = tuic,"));
        assert!(body(&[token.clone()], "surge").contains("token=tok"));
        for fmt in ["singbox", "shadowrocket"] {
            assert!(!body(&[token.clone()], fmt).contains("TUIC4"), "{fmt}");
        }
        for fmt in ["loon", "qx"] {
            assert!(body(&[token.clone()], fmt).contains("# TUIC4 skipped"), "{fmt}");
        }
        assert!(!decoded_base64(&[token]).contains("tuic://"));
        // TUIC v5: Surge/sing-box keep it, Loon/QX have no format.
        let mut v5 = sample_node("TUIC5", "tuic", "JP");
        v5.settings = json!({ "uuid": "u1", "password": "p1" });
        v5.transport = json!({ "type": "quic" });
        v5.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        assert!(body(&[v5.clone()], "surge").contains("TUIC5 = tuic-v5"));
        assert!(body(&[v5.clone()], "singbox").contains("TUIC5"));
        assert!(body(&[v5.clone()], "loon").contains("# TUIC5 skipped"));
        assert!(body(&[v5], "qx").contains("# TUIC5 skipped"));
    }

    #[test]
    fn hy2_obfs_keys_ports_and_download_bandwidth_text_formats() {
        let mk = |settings: Value| {
            let mut n = sample_node("HY", "hysteria2", "JP");
            n.settings = settings;
            n.transport = json!({ "type": "quic" });
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            n
        };
        // Gecko via the canonical obfsType, even with a stale
        // legacy obfs=salamander alongside.
        let gecko = mk(json!({
            "password": "p1", "obfsType": "gecko", "obfs": "salamander",
            "obfsPassword": "obfspw", "ports": "20000-30000", "down": 100
        }));
        let surge = body(&[gecko.clone()], "surge");
        assert!(surge.contains("gecko-password="), "{surge}");
        assert!(!surge.contains("salamander-password="), "{surge}");
        assert!(!surge.contains("obfs-password="), "{surge}");
        assert!(surge.contains("port-hopping=20000-30000"), "{surge}");
        assert!(surge.contains("download-bandwidth=100"), "{surge}");
        let loon = body(&[gecko.clone()], "loon");
        assert!(loon.contains("gecko-password="), "{loon}");
        assert!(loon.contains("sni=cdn.example.com"), "{loon}");
        assert!(!loon.contains("tls-name="), "{loon}");
        assert!(loon.contains("server-ports=\"20000:30000\""), "{loon}");
        assert!(!loon.contains(", ports="), "{loon}");
        assert!(loon.contains("download-bandwidth=100"), "{loon}");
        let qx = body(&[gecko.clone()], "qx");
        assert!(qx.contains("gecko-password="), "{qx}");
        assert!(qx.contains("port-hopping=20000-30000"), "{qx}");
        assert!(qx.contains("download-bandwidth=100"), "{qx}");
        // Mihomo / sing-box name the gecko type too.
        assert!(body(&[gecko.clone()], "clash").contains("obfs: gecko"));
        let doc: Value = serde_json::from_str(&body(&[gecko], "singbox")).unwrap();
        let hy = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "HY").unwrap();
        assert_eq!(hy["obfs"]["type"], "gecko");
        // Salamander explicit, and password-only legacy default.
        for settings in [
            json!({ "password": "p1", "obfsType": "salamander", "obfsPassword": "obfspw" }),
            json!({ "password": "p1", "obfsPassword": "obfspw" }),
        ] {
            let n = mk(settings);
            assert!(body(&[n.clone()], "surge").contains("salamander-password="));
            assert!(body(&[n.clone()], "loon").contains("salamander-password="));
            assert!(body(&[n], "qx").contains("salamander-password="));
        }
        // Unknown obfs type skips everywhere instead of degrading;
        // text formats say so in a comment.
        let bad = mk(json!({
            "password": "p1", "obfsType": "bogus", "obfsPassword": "obfspw"
        }));
        for fmt in ["clash", "singbox", "shadowrocket"] {
            assert!(!body(&[bad.clone()], fmt).contains("HY"), "{fmt}");
        }
        for fmt in ["surge", "loon", "qx"] {
            assert!(body(&[bad.clone()], fmt).contains("# HY skipped"), "{fmt}");
        }
        assert!(!decoded_base64(&[bad]).contains("hysteria2://"));
    }

    #[test]
    fn udp_false_never_claimed_in_subscriptions() {
        for proto in ["vmess", "trojan", "socks"] {
            let mut n = sample_node("NOUDP", proto, "JP");
            n.settings = json!({
                "uuid": "u1", "password": "p1", "username": "alice",
                "cipher": "auto", "udp": false
            });
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            let doc: Value = serde_json::from_str(&body(&[n], "singbox")).unwrap();
            let o = doc["outbounds"].as_array().unwrap().iter()
                .find(|o| o["tag"] == "NOUDP").unwrap();
            assert_eq!(o["network"], "tcp", "{proto}");
        }
        for proto in ["trojan", "anytls", "snell", "socks"] {
            let mut n = sample_node("NOUDP", proto, "JP");
            n.settings = json!({
                "password": "p1", "username": "alice", "udp": false,
                "snellVersion": 5
            });
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            let surge = body(&[n.clone()], "surge");
            assert!(surge.contains("udp-relay=false"), "{proto} {surge}");
            assert!(!surge.contains("udp-relay=true"), "{proto} {surge}");
            let qx = body(&[n.clone()], "qx");
            assert!(qx.contains("udp-relay=false"), "{proto} {qx}");
            assert!(!qx.contains("udp-relay=true"), "{proto} {qx}");
        }
        for proto in ["vmess", "trojan", "anytls", "snell", "socks"] {
            let mut n = sample_node("NOUDP", proto, "JP");
            n.settings = json!({
                "uuid": "u1", "password": "p1", "username": "alice",
                "cipher": "auto", "udp": false, "snellVersion": 5
            });
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            let loon = body(&[n], "loon");
            assert!(loon.contains("udp=false"), "{proto} {loon}");
            assert!(!loon.contains("udp=true"), "{proto} {loon}");
        }
    }

    #[test]
    fn naive_singbox_tls_narrowed_and_quic_fields() {
        let mut n = sample_node("NAIVE", "naive", "JP");
        n.settings = json!({
            "username": "alice", "password": "p1",
            "quic": true, "udpOverTcp": true, "congestionControl": "bbr"
        });
        n.security = json!({
            "type": "tls", "sni": "cdn.example.com", "insecure": true,
            "fingerprint": "chrome", "certFingerprint": "AA:BB",
            "alpn": ["h2"]
        });
        let doc: Value = serde_json::from_str(&body(&[n.clone()], "singbox")).unwrap();
        let o = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "NAIVE").unwrap();
        assert_eq!(o["quic"], true);
        assert_eq!(o["udp_over_tcp"], true);
        assert_eq!(o["quic_congestion_control"], "bbr");
        assert_eq!(o["tls"]["server_name"], "cdn.example.com");
        for banned in ["insecure", "certificate_public_key_sha256", "alpn", "utls"] {
            assert!(o["tls"].get(banned).is_none(), "{banned}: {o}");
        }
        // Share link carries only the sni.
        let uri = decoded_base64(&[n]);
        assert!(uri.contains("naive+https://"), "{uri}");
        assert!(uri.contains("sni=cdn.example.com"), "{uri}");
        assert!(!uri.contains("insecure"), "{uri}");
        assert!(!uri.contains("fp="), "{uri}");
        assert!(!uri.contains("alpn"), "{uri}");
        assert!(!uri.contains("certFingerprint"), "{uri}");
    }

    #[test]
    fn qx_vmess_alter_id_and_cipher_not_downgraded() {
        let mk = |settings: Value| {
            let mut n = sample_node("VM", "vmess", "JP");
            n.settings = settings;
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            n
        };
        // alterId>0 is the legacy header: aead=false, cipher kept.
        let qx = body(&[mk(json!({
            "uuid": "u1", "alterId": 64, "cipher": "aes-128-gcm"
        }))], "qx");
        assert!(qx.contains("method=aes-128-gcm"), "{qx}");
        assert!(qx.contains("aead=false"), "{qx}");
        // auto must not downgrade to none; alterId=0 needs no aead.
        let qx = body(&[mk(json!({
            "uuid": "u1", "alterId": 0, "cipher": "auto"
        }))], "qx");
        assert!(qx.contains("method=chacha20-poly1305"), "{qx}");
        assert!(!qx.contains("method=none"), "{qx}");
        assert!(!qx.contains("aead="), "{qx}");
        // Explicit none stays none; unsupported cipher skips.
        let qx = body(&[mk(json!({ "uuid": "u1", "cipher": "none" }))], "qx");
        assert!(qx.contains("method=none"), "{qx}");
        assert!(!body(&[mk(json!({
            "uuid": "u1", "cipher": "aes-128-cfb"
        }))], "qx").contains("VM"));
    }

    #[test]
    fn wireguard_skipped_in_generic_and_shadowrocket_subscriptions() {
        let mut wg = sample_node("WG", "wireguard", "JP");
        wg.settings = json!({
            "publicKey": "SERVER_PUB", "peerPrivateKey": "CLIENT_PRIV"
        });
        wg.security = json!({ "type": "none" });
        assert!(!decoded_base64(&[wg.clone()]).contains("wireguard://"));
        assert!(!body(&[wg.clone()], "shadowrocket").contains("wireguard://"));
        // Mihomo still emits the keyed form.
        assert!(body(&[wg], "clash").contains("type: wireguard"));
    }

}

// ---------- subscription templates & icon libraries ----------

pub struct TemplateCategory {
    pub key: &'static str,
    pub name: &'static str,
    pub icon_file: &'static str,
    pub target: &'static str,
    pub presets: &'static [&'static str],
    pub domains: &'static [&'static str],
    pub geoip: Option<&'static str>,
}

const MAIN_GROUP: &str = "节点选择";
const FINAL_GROUP: &str = "漏网之鱼";

pub const TEMPLATE_CATEGORIES: &[TemplateCategory] = &[
    TemplateCategory { key: "private", name: "局域网", icon_file: "Lan", target: "DIRECT", presets: &["minimal","balanced","full"], domains: &["local","lan","home.arpa"], geoip: Some("LAN") },
    TemplateCategory { key: "ads", name: "广告拦截", icon_file: "Advertising", target: "REJECT", presets: &["balanced","full"], domains: &["doubleclick.net","googlesyndication.com","googleadservices.com","adservice.google.com","ads.yahoo.com","adnxs.com","criteo.com","taboola.com","outbrain.com","umeng.com","bugly.qq.com"], geoip: None },
    TemplateCategory { key: "ai", name: "AI 服务", icon_file: "AI", target: MAIN_GROUP, presets: &["balanced","full"], domains: &["openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com","anthropic.com","claude.ai","claude.com","gemini.google.com","generativelanguage.googleapis.com","perplexity.ai","copilot.microsoft.com"], geoip: None },
    TemplateCategory { key: "github", name: "GitHub", icon_file: "GitHub", target: MAIN_GROUP, presets: &["balanced","full"], domains: &["github.com","githubusercontent.com","githubassets.com","github.io","ghcr.io"], geoip: None },
    TemplateCategory { key: "youtube", name: "YouTube", icon_file: "YouTube", target: MAIN_GROUP, presets: &["full"], domains: &["youtube.com","youtu.be","ytimg.com","googlevideo.com","youtube-nocookie.com"], geoip: None },
    TemplateCategory { key: "netflix", name: "Netflix", icon_file: "Netflix", target: MAIN_GROUP, presets: &["full"], domains: &["netflix.com","netflix.net","nflximg.net","nflxvideo.net","nflxso.net"], geoip: None },
    TemplateCategory { key: "spotify", name: "Spotify", icon_file: "Spotify", target: MAIN_GROUP, presets: &["full"], domains: &["spotify.com","scdn.co","spotifycdn.com"], geoip: None },
    TemplateCategory { key: "media", name: "国外媒体", icon_file: "ForeignMedia", target: MAIN_GROUP, presets: &["full"], domains: &["twitch.tv","ttvnw.net","disneyplus.com","hulu.com","hbomax.com","max.com","primevideo.com","abema.tv"], geoip: None },
    TemplateCategory { key: "telegram", name: "Telegram", icon_file: "Telegram", target: MAIN_GROUP, presets: &["balanced","full"], domains: &["telegram.org","t.me","telegram.me","telegra.ph","telesco.pe"], geoip: None },
    TemplateCategory { key: "google", name: "Google", icon_file: "Google", target: MAIN_GROUP, presets: &["balanced","full"], domains: &["google.com","googleapis.com","gstatic.com","googleusercontent.com","ggpht.com","gmail.com","google.dev"], geoip: None },
    TemplateCategory { key: "microsoft", name: "Microsoft", icon_file: "Microsoft", target: MAIN_GROUP, presets: &["full"], domains: &["microsoft.com","microsoftonline.com","windows.com","windowsupdate.com","office.com","live.com","outlook.com","bing.com","azure.com"], geoip: None },
    TemplateCategory { key: "apple", name: "Apple", icon_file: "Apple", target: "DIRECT", presets: &["balanced","full"], domains: &["apple.com","icloud.com","mzstatic.com","apple-cloudkit.com","cdn-apple.com"], geoip: None },
    TemplateCategory { key: "bilibili", name: "哔哩哔哩", icon_file: "bilibili", target: "DIRECT", presets: &["full"], domains: &["bilibili.com","bilivideo.com","hdslb.com","biliapi.net","biligame.com"], geoip: None },
    TemplateCategory { key: "games", name: "游戏平台", icon_file: "Game", target: MAIN_GROUP, presets: &["full"], domains: &["steampowered.com","steamcommunity.com","steamstatic.com","epicgames.com","ea.com","ubisoft.com","battle.net","blizzard.com","riotgames.com","nintendo.com","playstation.com","xbox.com"], geoip: None },
    TemplateCategory { key: "scholar", name: "学术", icon_file: "Scholar", target: MAIN_GROUP, presets: &["full"], domains: &["arxiv.org","sci-hub.se","ieee.org","acm.org","springer.com","nature.com","sciencedirect.com","researchgate.net","orcid.org"], geoip: None },
    TemplateCategory { key: "cn", name: "国内直连", icon_file: "China", target: "DIRECT", presets: &["minimal","balanced","full"], domains: &["cn","baidu.com","qq.com","taobao.com","tmall.com","jd.com","alipay.com","weixin.qq.com","163.com","126.com","sina.com.cn","weibo.com","zhihu.com","douyin.com","bytedance.com","aliyun.com","tencent.com","bilibili.com","mi.com","huawei.com"], geoip: Some("CN") },
    TemplateCategory { key: "noncn", name: "国外代理", icon_file: "Global", target: MAIN_GROUP, presets: &["minimal"], domains: &[], geoip: None },
];

pub fn qure_icon(file: &str) -> String {
    format!("https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/{file}.png")
}

pub fn template_catalog_json() -> Value {
    json!(TEMPLATE_CATEGORIES.iter().map(|c| json!({
        "key": c.key, "name": c.name, "icon": qure_icon(c.icon_file),
        "target": c.target, "presets": c.presets,
    })).collect::<Vec<_>>())
}

fn category(key: &str) -> Option<&'static TemplateCategory> {
    TEMPLATE_CATEGORIES.iter().find(|c| c.key == key)
}

/// A group/policy name that is safe to splice into every generated
/// format: rule lines are comma-separated (`DOMAIN-SUFFIX,x,<target>`)
/// and Surge/Loon group lines are `name = select, ...`, so commas,
/// '=', newlines/control and section brackets are rejected. Builder
/// config is stored operator input; an invalid name must fail closed
/// (rule dropped / default target) instead of injecting config lines.
fn valid_group_name(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty()
        && n == name
        && n.chars().count() <= 64
        && !n.chars().any(|c| {
            c.is_control() || matches!(c, ',' | '=' | '[' | ']' | ';')
        })
}

/// Custom builder group name: safe charset and not a name the
/// generated profile already defines (main/service groups, DIRECT).
fn valid_builder_group_name(name: &str) -> bool {
    valid_group_name(name) && !is_reserved_group_name(name)
}

/// Builder rule value validation, per rule type. Anything that could
/// break out of its comma-separated field (or is not a plausible
/// value for the type) is rejected at expansion time.
fn valid_builder_rule_value(ty: &str, value: &str) -> bool {
    match ty {
        "domain" | "domain_suffix" => {
            let host = value.strip_prefix("*.").unwrap_or(value);
            !host.is_empty()
                && host.len() <= 253
                && !host.starts_with('.')
                && !host.contains("..")
                && host.trim_end_matches('.').split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .chars()
                            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
                })
        }
        "domain_keyword" => {
            !value.is_empty()
                && value.chars().count() <= 128
                && !value.chars().any(|c| c.is_control() || c == ',')
        }
        "ip_cidr" => match value.split_once('/') {
            Some((addr, prefix)) => {
                let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
                    return false;
                };
                let max = if ip.is_ipv6() { 128 } else { 32 };
                prefix.parse::<u32>().is_ok_and(|n| n <= max)
            }
            None => value.parse::<std::net::IpAddr>().is_ok(),
        },
        _ => false,
    }
}

/// Value safe as one comma-separated `key=value` parameter on a
/// Surge line (filter regex / icon URL): no comma or control chars.
fn valid_surge_param_value(v: &str) -> bool {
    !v.is_empty() && !v.chars().any(|c| c.is_control() || c == ',')
}

fn builder_groups(builder: &Value) -> Vec<Value> {
    builder.get("groups").and_then(|v| v.as_array()).cloned().unwrap_or_default()
}
fn builder_rules(builder: &Value) -> Vec<Value> {
    builder.get("rules").and_then(|v| v.as_array()).cloned().unwrap_or_default()
}
fn builder_service_groups(builder: &Value) -> bool {
    builder.get("serviceGroups").and_then(|v| v.as_bool()).unwrap_or(true)
}
fn builder_icon(builder: &Value, key: &str) -> String {
    builder.get("icons").and_then(|v| v.get(key)).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

/// Service groups a builder profile gets: one per selected category plus
/// the final group. Members are the category default target first.
pub fn template_service_groups(builder: &Value) -> Vec<Value> {
    if !builder_service_groups(builder) { return Vec::new(); }
    let final_target = builder
        .get("final")
        .and_then(|v| v.as_str())
        .map(|t| t.trim())
        .filter(|t| valid_group_name(t))
        .unwrap_or(MAIN_GROUP);
    let mut out = Vec::new();
    for r in builder_rules(builder) {
        if r.get("type").and_then(|v| v.as_str()) != Some("category") { continue; }
        let key = r.get("value").and_then(|v| v.as_str()).unwrap_or("");
        let Some(cat) = category(key) else { continue };
        if out.iter().any(|g: &Value| g["key"] == key) { continue; }
        let target = r
            .get("target")
            .and_then(|v| v.as_str())
            .map(|t| t.trim())
            .filter(|t| valid_group_name(t))
            .unwrap_or(cat.target);
        let mut members = vec![target.to_string()];
        for m in [MAIN_GROUP, "DIRECT", "REJECT"] {
            if !members.iter().any(|x| x == m) { members.push(m.into()); }
        }
        out.push(json!({"key": key, "name": cat.name, "target": target, "members": members}));
    }
    let mut members = vec![final_target.to_string()];
    for m in [MAIN_GROUP, "DIRECT"] {
        if !members.iter().any(|x| x == m) { members.push(m.into()); }
    }
    out.push(json!({"key": "__final", "name": FINAL_GROUP, "target": final_target, "members": members}));
    out
}

struct ExpandedRule { kind: &'static str, value: String, target: String }

fn expand_builder_rules(builder: &Value) -> Vec<ExpandedRule> {
    let service = builder_service_groups(builder);
    let mut out = Vec::new();
    let mut seen_categories: HashSet<String> = HashSet::new();
    for r in builder_rules(builder).iter().take(MAX_OPTIONS_ARRAY) {
        let ty = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let value = r.get("value").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let target = r.get("target").and_then(|v| v.as_str()).unwrap_or(MAIN_GROUP).trim().to_string();
        if value.is_empty() || (!(ty == "category" && service) && !valid_group_name(&target)) { continue; }
        if ty != "category" && !valid_builder_rule_value(ty, &value) { continue; }
        match ty {
            "category" => {
                if !seen_categories.insert(value.clone()) { continue; }
                let Some(cat) = category(&value) else { continue };
                let dest = if service { cat.name.to_string() } else { target };
                for d in cat.domains {
                    out.push(ExpandedRule { kind: "DOMAIN-SUFFIX", value: d.to_string(), target: dest.clone() });
                }
                if let Some(g) = cat.geoip {
                    out.push(ExpandedRule { kind: "GEOIP", value: g.into(), target: dest });
                }
            }
            "domain" => out.push(ExpandedRule { kind: "DOMAIN", value, target }),
            "domain_suffix" => out.push(ExpandedRule { kind: "DOMAIN-SUFFIX", value, target }),
            "domain_keyword" => out.push(ExpandedRule { kind: "DOMAIN-KEYWORD", value, target }),
            "ip_cidr" => out.push(ExpandedRule { kind: if value.contains(':') { "IP-CIDR6" } else { "IP-CIDR" }, value, target }),
            _ => {}
        }
    }
    out
}

/// Generate a full client profile from a builder config. Node lists are
/// left as include-all / {all} placeholders for apply_template.
pub fn builder_to_content(kind: &str, builder: &Value) -> Result<String, String> {
    let groups = builder_groups(builder);
    let service = template_service_groups(builder);
    let rules = expand_builder_rules(builder);
    let final_target = builder
        .get("final")
        .and_then(|v| v.as_str())
        .map(|t| t.trim())
        .filter(|t| valid_group_name(t))
        .unwrap_or(MAIN_GROUP)
        .to_string();
    let final_dest = if builder_service_groups(builder) { FINAL_GROUP.to_string() } else { final_target.clone() };
    let group_names: Vec<String> = groups.iter()
        .filter_map(|g| g.get("name").and_then(|v| v.as_str()))
        .filter(|n| valid_builder_group_name(n))
        .map(|s| s.to_string()).collect();
    match kind {
        "clash" => {
            let mut pg: Vec<Value> = Vec::new();
            let mut main_proxies: Vec<Value> = group_names.iter().map(|n| json!(n)).collect();
            main_proxies.push(json!("DIRECT"));
            let mut main = json!({"name": MAIN_GROUP, "type": "select", "proxies": main_proxies, "include-all": true});
            let icon = builder_icon(builder, "__main");
            if !icon.is_empty() { main["icon"] = json!(icon); }
            pg.push(main);
            for g in &groups {
                let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if !valid_builder_group_name(name) { continue; }
                let ty = g.get("type").and_then(|v| v.as_str()).unwrap_or("url-test");
                let mut grp = json!({"name": name, "type": ty, "include-all": true});
                let filter = g.get("filter").and_then(|v| v.as_str()).unwrap_or("");
                if !filter.is_empty() { grp["filter"] = json!(filter); }
                if ty == "url-test" {
                    grp["url"] = json!("https://www.gstatic.com/generate_204");
                    grp["interval"] = json!(300);
                }
                if let Some(icon) = g.get("icon").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    grp["icon"] = json!(icon);
                }
                pg.push(grp);
            }
            for sg in &service {
                let key = sg["key"].as_str().unwrap_or("");
                let mut grp = json!({"name": sg["name"], "type": "select", "proxies": sg["members"]});
                let icon = {
                    let o = builder_icon(builder, key);
                    if !o.is_empty() { o } else if key == "__final" { qure_icon("Final") } else { category(key).map(|c| qure_icon(c.icon_file)).unwrap_or_default() }
                };
                if !icon.is_empty() { grp["icon"] = json!(icon); }
                pg.push(grp);
            }
            let mut rule_strs: Vec<Value> = rules.iter().map(|r| {
                if r.kind == "GEOIP" && r.value == "LAN" {
                    json!(format!("GEOIP,LAN,{},no-resolve", r.target))
                } else {
                    json!(format!("{},{},{}", r.kind, r.value, r.target))
                }
            }).collect();
            rule_strs.push(json!(format!("MATCH,{final_dest}")));
            let doc = json!({
                "mixed-port": 7890, "allow-lan": false, "mode": "rule", "log-level": "info",
                "proxies": [], "proxy-groups": pg, "rules": rule_strs,
            });
            serde_yaml::to_string(&doc).map_err(|e| e.to_string())
        }
        "singbox" => {
            let mut outbounds: Vec<Value> = Vec::new();
            let mut main_out: Vec<Value> = group_names.iter().map(|n| json!(n)).collect();
            main_out.push(json!("{all}"));
            main_out.push(json!("direct"));
            outbounds.push(json!({"type": "selector", "tag": MAIN_GROUP, "outbounds": main_out}));
            for g in &groups {
                let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if !valid_builder_group_name(name) { continue; }
                let ty = g.get("type").and_then(|v| v.as_str()).unwrap_or("url-test");
                let mut grp = json!({
                    "type": if ty == "url-test" { "urltest" } else { "selector" },
                    "tag": name, "outbounds": ["{all}"],
                });
                let filter = g.get("filter").and_then(|v| v.as_str()).unwrap_or("");
                if !filter.is_empty() {
                    grp["filter"] = json!([{"action": "include", "keywords": [filter]}]);
                }
                if ty == "url-test" {
                    grp["url"] = json!("https://www.gstatic.com/generate_204");
                    grp["interval"] = json!("5m");
                }
                outbounds.push(grp);
            }
            for sg in &service {
                let members: Vec<Value> = sg["members"].as_array().cloned().unwrap_or_default().iter()
                    .map(|m| json!(singbox_target(m.as_str().unwrap_or("")))).collect();
                outbounds.push(json!({"type": "selector", "tag": sg["name"], "outbounds": members}));
            }
            outbounds.push(json!({"type": "direct", "tag": "direct"}));
            outbounds.push(json!({"type": "block", "tag": "block"}));
            let mut route_rules: Vec<Value> = vec![json!({"action": "sniff"})];
            for r in &rules {
                let dest = singbox_target(&r.target);
                let rule = match r.kind {
                    "DOMAIN" => json!({"domain": [r.value], "outbound": dest}),
                    "DOMAIN-SUFFIX" => json!({"domain_suffix": [r.value], "outbound": dest}),
                    "DOMAIN-KEYWORD" => json!({"domain_keyword": [r.value], "outbound": dest}),
                    "IP-CIDR" | "IP-CIDR6" => json!({"ip_cidr": [r.value], "outbound": dest}),
                    "GEOIP" if r.value == "LAN" => json!({"ip_is_private": true, "outbound": dest}),
                    "GEOIP" => json!({"geoip": [r.value.to_ascii_lowercase()], "outbound": dest}),
                    _ => continue,
                };
                route_rules.push(rule);
            }
            let doc = json!({
                "log": {"level": "info"},
                "dns": {"servers": [{"tag": "local", "type": "local"}], "final": "local"},
                "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
                "outbounds": outbounds,
                "route": {"rules": route_rules, "final": singbox_target(&final_dest),
                          "auto_detect_interface": true, "default_domain_resolver": "local"},
            });
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
        }
        "surge" => {
            let mut lines = vec!["[General]".into(), "loglevel = notify".into(), String::new(), "[Proxy]".into(), String::new(), "[Proxy Group]".into()];
            let mut main_members = group_names.clone();
            main_members.push("DIRECT".into());
            lines.push(format!("{MAIN_GROUP} = select, {}, include-all-proxies=1", main_members.join(", ")));
            for g in &groups {
                let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if !valid_builder_group_name(name) { continue; }
                // Whitelist the group type and drop filter/icon values
                // that would break out of their comma-separated slot.
                let ty = match g.get("type").and_then(|v| v.as_str()).unwrap_or("url-test") {
                    t @ ("select" | "url-test" | "fallback" | "load-balance") => t,
                    _ => "url-test",
                };
                let filter = g.get("filter").and_then(|v| v.as_str()).unwrap_or("");
                let mut line = format!("{name} = {ty}, include-all-proxies=1");
                if valid_surge_param_value(filter) { line.push_str(&format!(", policy-regex-filter={filter}")); }
                if ty == "url-test" { line.push_str(", url=http://www.gstatic.com/generate_204, interval=300"); }
                if let Some(icon) = g.get("icon").and_then(|v| v.as_str()).filter(|s| valid_surge_param_value(s)) {
                    line.push_str(&format!(", icon-url={icon}"));
                }
                lines.push(line);
            }
            for sg in &service {
                let members: Vec<String> = sg["members"].as_array().cloned().unwrap_or_default().iter()
                    .filter_map(|m| m.as_str().map(|s| s.to_string())).collect();
                lines.push(format!("{} = select, {}", sg["name"].as_str().unwrap_or(""), members.join(", ")));
            }
            lines.push(String::new());
            lines.push("[Rule]".into());
            for r in &rules {
                let kind = match r.kind { "IP-CIDR6" => "IP-CIDR6", k => k };
                lines.push(format!("{kind},{},{}", r.value, r.target));
            }
            lines.push(format!("FINAL,{final_dest}"));
            Ok(lines.join("\n") + "\n")
        }
        _ => Err(format!("不支持的模板类型: {kind}")),
    }
}

fn singbox_target(t: &str) -> String {
    match t { "DIRECT" => "direct".into(), "REJECT" => "block".into(), other => other.to_string() }
}

fn filter_names(names: &[String], filter: &str) -> Result<Vec<String>, String> {
    if filter.trim().is_empty() { return Ok(names.to_vec()); }
    let re = compile_bounded_regex(filter)
        .ok_or_else(|| format!("模板 filter 正则无效或过大: {filter}"))?;
    Ok(names.iter().filter(|n| re.is_match(n)).cloned().collect())
}

/// Render nodes into a template profile. Clash: replace `proxies:` with
/// rendered proxies (include-all groups stay native). sing-box: expand
/// "{all}" (honoring filter keywords) and append node outbounds. Surge:
/// replace the [Proxy] section. Returns Err on unparsable templates so
/// callers can fall back to the built-in profile.
pub fn apply_template(
    kind: &str,
    content: &str,
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> Result<String, String> {
    apply_template_pipeline(kind, content, nodes, uuid_override, pwd_override, username_override, "{}", None)
}

pub fn apply_template_pipeline(
    kind: &str,
    content: &str,
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    options_json: &str,
    info: Option<&SubInfo>,
) -> Result<String, String> {
    // Template owns groups/rules; pipeline still contributes chain
    // dialer/detour and info placeholder proxies.
    // Disabled/expired/exhausted: only the placeholder, exactly like
    // the non-template path. Rendering real nodes here would keep
    // handing out (remote-source) credentials after revocation.
    let empty: &[ShareNode] = &[];
    let nodes = if info.map(|i| !i.reason.is_empty()).unwrap_or(false) {
        empty
    } else {
        nodes
    };
    let mut ctx = pipeline_ctx(options_json, info);
    ctx.rules = false;
    ctx.region_groups = false;
    ctx.rule_groups.clear();
    match kind {
        "clash" => {
            let mut doc: Value = serde_yaml::from_str(content).map_err(|e| format!("模板 YAML 解析失败: {e}"))?;
            if !doc.is_object() { return Err("模板 YAML 顶层必须是映射".into()); }
            let rendered = render_clash_yaml_ctx(nodes, uuid_override, pwd_override, username_override, &ctx);
            let rendered_doc: Value = serde_yaml::from_str(&rendered).unwrap_or(json!({}));
            let proxies = rendered_doc.get("proxies").cloned().unwrap_or(json!([]));
            doc["proxies"] = proxies;
            if doc.get("proxy-groups").is_none() {
                let names: Vec<Value> = doc["proxies"].as_array().cloned().unwrap_or_default().iter()
                    .filter_map(|p| p.get("name").cloned()).collect();
                doc["proxy-groups"] = json!([{"name": "Proxy", "type": "select",
                    "proxies": if names.is_empty() { vec![json!("DIRECT")] } else { names }}]);
            }
            if doc.get("rules").is_none() {
                doc["rules"] = json!(["MATCH,Proxy"]);
            }
            serde_yaml::to_string(&ordered_yaml(&doc)).map_err(|e| e.to_string())
        }
        "singbox" => {
            let mut doc: Value = serde_json::from_str(content).map_err(|e| format!("模板 JSON 解析失败: {e}"))?;
            let rendered = render_singbox_json_ctx(nodes, uuid_override, pwd_override, username_override, &ctx);
            let rendered_doc: Value = serde_json::from_str(&rendered).unwrap_or(json!({}));
            let node_outbounds: Vec<Value> = rendered_doc.get("outbounds").and_then(|v| v.as_array()).cloned().unwrap_or_default()
                .into_iter().filter(|o| !matches!(o.get("type").and_then(|v| v.as_str()), Some("selector") | Some("urltest") | Some("direct") | Some("block")))
                .collect();
            let tags: Vec<String> = node_outbounds.iter()
                .filter_map(|o| o.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string())).collect();
            let mut outbounds = doc.get("outbounds").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            for o in outbounds.iter_mut() {
                let filter = o.get("filter").and_then(|v| v.as_array()).and_then(|a| a.first())
                    .and_then(|f| f.get("keywords")).and_then(|v| v.as_array())
                    .and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("").to_string();
                if let Some(list) = o.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
                    if list.iter().any(|v| v.as_str() == Some("{all}")) {
                        // Invalid filter: no nodes in this group
                        // (fail closed), not all of them.
                        let picked = filter_names(&tags, &filter).unwrap_or_default();
                        let mut next: Vec<Value> = Vec::new();
                        for v in list.iter() {
                            if v.as_str() == Some("{all}") {
                                next.extend(picked.iter().map(|t| json!(t)));
                            } else { next.push(v.clone()); }
                        }
                        if next.is_empty() { next.push(json!("direct")); }
                        *list = next;
                    }
                }
                if let Some(obj) = o.as_object_mut() { obj.remove("filter"); }
            }
            outbounds.extend(node_outbounds);
            if !outbounds.iter().any(|o| o.get("tag").and_then(|v| v.as_str()) == Some("direct")) {
                outbounds.push(json!({"type": "direct", "tag": "direct"}));
            }
            doc["outbounds"] = json!(outbounds);
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
        }
        "surge" => {
            let rendered = render_surge_ctx(nodes, uuid_override, pwd_override, username_override, &ctx);
            let proxy_lines: Vec<&str> = rendered.lines().skip(1)
                .take_while(|l| !l.starts_with("[Proxy Group]"))
                .filter(|l| !l.trim().is_empty()).collect();
            let mut out: Vec<String> = Vec::new();
            let mut in_proxy = false;
            let mut replaced = false;
            for line in content.lines() {
                let t = line.trim();
                if t.eq_ignore_ascii_case("[Proxy]") {
                    out.push(line.to_string());
                    out.extend(proxy_lines.iter().map(|s| s.to_string()));
                    in_proxy = true;
                    replaced = true;
                    continue;
                }
                if in_proxy && t.starts_with('[') { in_proxy = false; }
                if in_proxy { continue; }
                out.push(line.to_string());
            }
            if !replaced {
                let mut head = vec!["[Proxy]".to_string()];
                head.extend(proxy_lines.iter().map(|s| s.to_string()));
                head.push(String::new());
                head.extend(out);
                out = head;
            }
            Ok(out.join("\n") + "\n")
        }
        _ => Err(format!("不支持的模板类型: {kind}")),
    }
}

/// Validate a template and summarize its groups against node names.
pub fn summarize_template(kind: &str, content: &str, node_names: &[String]) -> Result<Value, String> {
    let mut warnings: Vec<String> = Vec::new();
    let (groups, rules, providers) = match kind {
        "clash" => {
            let doc: Value = serde_yaml::from_str(content).map_err(|e| format!("YAML 解析失败: {e}"))?;
            if !doc.is_object() { return Err("YAML 顶层必须是映射".into()); }
            let mut groups = Vec::new();
            for g in doc.get("proxy-groups").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
                let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let ty = g.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let proxies: Vec<String> = g.get("proxies").and_then(|v| v.as_array()).cloned().unwrap_or_default()
                    .iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
                let auto = g.get("include-all").and_then(|v| v.as_bool()).unwrap_or(false);
                let filter = g.get("filter").and_then(|v| v.as_str()).unwrap_or("");
                let (nodes, filter_error) = if auto {
                    match filter_names(node_names, filter) {
                        Ok(n) => (json!(n), Value::Null),
                        Err(e) => (Value::Null, json!(e)),
                    }
                } else { (Value::Null, Value::Null) };
                let mut grp = json!({"name": name, "type": ty, "proxies": proxies, "auto": auto, "nodes": nodes});
                if !filter_error.is_null() { grp["filterError"] = filter_error; }
                groups.push(grp);
            }
            if groups.is_empty() { warnings.push("模板没有 proxy-groups，节点将无处可选".into()); }
            let rules = doc.get("rules").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            if rules == 0 { warnings.push("模板没有 rules".into()); }
            let providers = doc.get("rule-providers").and_then(|v| v.as_object()).map(|o| o.len()).unwrap_or(0);
            (groups, rules, providers)
        }
        "singbox" => {
            let doc: Value = serde_json::from_str(content).map_err(|e| format!("JSON 解析失败: {e}"))?;
            let mut groups = Vec::new();
            for o in doc.get("outbounds").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
                let ty = o.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if !matches!(ty, "selector" | "urltest") { continue; }
                let name = o.get("tag").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let list: Vec<String> = o.get("outbounds").and_then(|v| v.as_array()).cloned().unwrap_or_default()
                    .iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
                let auto = list.iter().any(|v| v == "{all}");
                let filter = o.get("filter").and_then(|v| v.as_array()).and_then(|a| a.first())
                    .and_then(|f| f.get("keywords")).and_then(|v| v.as_array())
                    .and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("");
                let (nodes, filter_error) = if auto {
                    match filter_names(node_names, filter) {
                        Ok(n) => (json!(n), Value::Null),
                        Err(e) => (Value::Null, json!(e)),
                    }
                } else { (Value::Null, Value::Null) };
                let proxies: Vec<String> = list.into_iter().filter(|v| v != "{all}").collect();
                let mut grp = json!({"name": name, "type": ty, "proxies": proxies, "auto": auto, "nodes": nodes});
                if !filter_error.is_null() { grp["filterError"] = filter_error; }
                groups.push(grp);
            }
            if groups.is_empty() { warnings.push("模板没有 selector/urltest 出站组".into()); }
            let rules = doc.get("route").and_then(|r| r.get("rules")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            let providers = doc.get("route").and_then(|r| r.get("rule_set")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            (groups, rules, providers)
        }
        "surge" => {
            let mut groups = Vec::new();
            let mut rules = 0usize;
            let mut section = "";
            for line in content.lines() {
                let t = line.trim();
                if t.starts_with('[') { section = t; continue; }
                if t.is_empty() || t.starts_with('#') { continue; }
                if section.eq_ignore_ascii_case("[Proxy Group]") {
                    if let Some((name, rest)) = t.split_once('=') {
                        let parts: Vec<String> = rest.split(',').map(|s| s.trim().to_string()).collect();
                        let ty = parts.first().cloned().unwrap_or_default();
                        let auto = rest.contains("include-all-proxies=1") || rest.contains("include-all-proxies=true");
                        let filter = parts.iter().find_map(|p| p.strip_prefix("policy-regex-filter=")).unwrap_or("");
                        let (nodes, filter_error) = if auto {
                            match filter_names(node_names, filter) {
                                Ok(n) => (json!(n), Value::Null),
                                Err(e) => (Value::Null, json!(e)),
                            }
                        } else { (Value::Null, Value::Null) };
                        let proxies: Vec<String> = parts.iter().skip(1)
                            .filter(|p| !p.contains('=')).cloned().collect();
                        let mut grp = json!({"name": name.trim(), "type": ty, "proxies": proxies, "auto": auto, "nodes": nodes});
                        if !filter_error.is_null() { grp["filterError"] = filter_error; }
                        groups.push(grp);
                    }
                } else if section.eq_ignore_ascii_case("[Rule]") {
                    rules += 1;
                }
            }
            if groups.is_empty() { warnings.push("模板没有 [Proxy Group]".into()); }
            if rules == 0 { warnings.push("模板没有 [Rule]".into()); }
            (groups, rules, 0)
        }
        _ => return Err(format!("不支持的模板类型: {kind}")),
    };
    Ok(json!({"groups": groups, "rules": rules, "providers": providers, "warnings": warnings}))
}

#[cfg(test)]
mod template_tests {
    use super::*;
    use super::tests::{body, sample_node};

    fn node(name: &str) -> ShareNode {
        ShareNode {
            id: 1, name: name.into(), protocol: "vless".into(), server: "1.2.3.4".into(), port: 443,
            settings: json!({"uuid": "u1"}), transport: json!({"type": "tcp"}),
            security: json!({"type": "tls", "sni": "cdn.example.com"}), extra: json!({}),
            region: String::new(), tags: String::new(), remark: String::new(),
        }
    }

    fn builder() -> Value {
        json!({
            "version": 1, "serviceGroups": true, "preset": "balanced",
            "groups": [{"name": "香港", "type": "url-test", "filter": "(?i)港|HK", "icon": "https://example.com/hk.png"}],
            "rules": [
                {"type": "category", "value": "ai", "target": "节点选择"},
                {"type": "category", "value": "cn", "target": "DIRECT"},
                {"type": "domain_suffix", "value": "example.org", "target": "香港"}
            ],
            "final": "节点选择",
            "icons": {"__main": "https://example.com/main.png"}
        })
    }

    #[test]
    fn builder_clash_applies_nodes_groups_rules_icons() {
        let content = builder_to_content("clash", &builder()).unwrap();
        let nodes = vec![node("HK-1"), node("JP-1")];
        let out = apply_template("clash", &content, &nodes, None, None, None).unwrap();
        let doc: Value = serde_yaml::from_str(&out).unwrap();
        assert_eq!(doc["proxies"].as_array().unwrap().len(), 2);
        let groups = doc["proxy-groups"].as_array().unwrap();
        assert!(groups.iter().any(|g| g["name"] == "AI 服务"));
        assert!(groups.iter().any(|g| g["name"] == "香港" && g["icon"] == "https://example.com/hk.png"));
        assert!(groups.iter().any(|g| g["name"] == "节点选择" && g["icon"] == "https://example.com/main.png"));
        let rules = doc["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r.as_str() == Some("DOMAIN-SUFFIX,openai.com,AI 服务")));
        assert!(rules.iter().any(|r| r.as_str() == Some("GEOIP,CN,国内直连")));
        assert_eq!(rules.last().unwrap().as_str(), Some("MATCH,漏网之鱼"));
        let summary = summarize_template("clash", &content, &["HK-1".into(), "JP-1".into()]).unwrap();
        let hk = summary["groups"].as_array().unwrap().iter().find(|g| g["name"] == "香港").unwrap();
        assert_eq!(hk["nodes"], json!(["HK-1"]));
    }

    #[test]
    fn builder_singbox_and_surge_apply() {
        let nodes = vec![node("HK-1"), node("JP-1")];
        let sb = builder_to_content("singbox", &builder()).unwrap();
        let out = apply_template("singbox", &sb, &nodes, None, None, None).unwrap();
        let doc: Value = serde_json::from_str(&out).unwrap();
        let hk = doc["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "香港").unwrap();
        assert_eq!(hk["outbounds"], json!(["HK-1"]));
        assert!(doc["route"]["rules"].as_array().unwrap().iter()
            .any(|r| r["domain_suffix"] == json!(["openai.com"]) && r["outbound"] == "AI 服务"));
        assert_eq!(doc["route"]["final"], "漏网之鱼");

        let surge = builder_to_content("surge", &builder()).unwrap();
        let out = apply_template("surge", &surge, &nodes, None, None, None).unwrap();
        assert!(out.contains("[Proxy Group]"));
        assert!(out.contains("DOMAIN-SUFFIX,openai.com,AI 服务"));
        assert!(out.contains("FINAL,漏网之鱼"));
    }

    #[test]
    fn summarize_rejects_bad_template() {
        assert!(summarize_template("clash", "proxies: [", &[]).is_err());
        assert!(summarize_template("singbox", "{bad", &[]).is_err());
        assert!(apply_template("clash", "proxies: [", &[], None, None, None).is_err());
    }

    fn pipe_node(id: i64, name: &str, region: &str, line: &str, relay_id: i64) -> ShareNode {
        let mut n = ShareNode {
            id, name: name.into(), protocol: "shadowsocks".into(),
            server: format!("10.0.0.{id}"), port: 8388,
            settings: json!({"method": "aes-256-gcm", "password": "pw"}),
            transport: json!({}), security: json!({}), extra: json!({}),
            region: region.into(), tags: String::new(), remark: String::new(),
        };
        set_node_meta(&mut n, name, 0, false, line, relay_id);
        n
    }

    #[test]
    fn pipeline_lines_flag_order_script() {
        let mut nodes = vec![
            pipe_node(1, "HK IEPL 01", "HK", "direct", 0),
            pipe_node(1, "HK IEPL 01 中转", "HK", "relay", 9),
            pipe_node(2, "过期提醒", "JP", "direct", 0),
            pipe_node(3, "US 01", "US", "direct", 0),
        ];
        apply_node_options(&mut nodes, &json!({"lines": "prefer_relay"}).to_string()).unwrap();
        assert_eq!(nodes.len(), 3);
        assert!(nodes.iter().any(|n| node_meta_str(n, "_line") == "relay"));
        apply_node_options(&mut nodes, &json!({
            "addFlag": true,
            "script": "function operator(nodes) { return nodes.filter((n) => !/过期|剩余/.test(n.name)).map((n) => { n.name = n.name.replace(\"IEPL\", \"专线\"); return n; }).sort((a, b) => a.region.localeCompare(b.region)); }",
        }).to_string()).unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(nodes.iter().any(|n| n.name.contains("🇭🇰") && n.name.contains("专线")));
        // Unsupported script errors and does not mutate.
        let before: Vec<String> = nodes.iter().map(|n| n.name.clone()).collect();
        assert!(apply_node_options(&mut nodes, &json!({"script": "while(true){}"}).to_string()).is_err());
        assert_eq!(nodes.iter().map(|n| n.name.clone()).collect::<Vec<_>>(), before);
        // nodeOrder by orderKey.
        let keys: Vec<String> = nodes.iter().rev().map(|n| node_order_key(n)).collect();
        apply_node_options(&mut nodes, &json!({"nodeOrder": keys}).to_string()).unwrap();
        assert_eq!(node_order_key(&nodes[0]), keys[0]);
    }

    #[test]
    fn pipeline_chain_groups_rules_info() {
        let mut nodes = vec![
            pipe_node(1, "香港落地", "HK", "direct", 0),
            pipe_node(2, "美国中转", "US", "relay", 9),
            pipe_node(3, "日本直连", "JP", "direct", 0),
        ];
        apply_node_options(&mut nodes, &json!({"addFlag": true}).to_string()).unwrap();
        assign_chain_roles(&mut nodes, &json!({
            "chainLandingNames": ["香港落地"], "chainRelayNames": ["美国中转"],
            "chainHideRelays": true, "chainRelayAuto": true,
        }).to_string()).unwrap();
        assert_eq!(chain_role(&nodes[0]), "landing");
        assert_eq!(chain_role(&nodes[1]), "relay");
        let info = SubInfo {
            name: "测试订阅".into(), expire_ms: 1_800_000_000_000,
            used_bytes: 1_073_741_824, limit_bytes: 10_737_418_240, reason: String::new(),
        };
        let opts = r#"{"regionGroups":true,"rules":true,"ruleGroups":["ai","ads","cn"],"chainHideRelays":true,"chainRelayAuto":true,"infoNodes":true}"#;
        let (clash, _) = render_subscription_body_pipeline(&nodes, "clash", None, None, None, opts, Some(&info));
        assert!(clash.contains("dialer-proxy"), "{clash}");
        assert!(clash.contains("中转节点") && clash.contains("落地节点"));
        assert!(clash.contains("🇭🇰 香港") && clash.contains("🇯🇵 日本"));
        assert!(clash.contains("剩余流量") && clash.contains("到期："));
        assert!(clash.contains("DOMAIN-SUFFIX") || clash.contains("GEOIP"));
        // Hidden relay absent from region groups but present as proxy.
        assert!(!clash.contains("name: 🇺🇸 美国\n") && !clash.contains("- 🇺🇸 美国\n"));
        let (singbox, _) = render_subscription_body_pipeline(&nodes, "singbox", None, None, None, opts, Some(&info));
        assert!(singbox.contains("\"detour\": \"中转节点\""), "{singbox}");
        assert!(singbox.contains("\"route\""));
        let (surge, _) = render_subscription_body_pipeline(&nodes, "surge", None, None, None, opts, Some(&info));
        assert!(surge.contains("underlying-proxy=中转节点"));
        assert!(surge.contains("[Rule]"));
        let (loon, _) = render_subscription_body_pipeline(&nodes, "loon", None, None, None, opts, Some(&info));
        assert!(loon.contains("[Proxy Group]") && loon.contains("[Rule]"));
        let (qx, _) = render_subscription_body_pipeline(&nodes, "qx", None, None, None, opts, Some(&info));
        assert!(qx.contains("[policy]") && qx.contains("[filter_local]"));
        // Disabled subscription: only placeholder.
        let dead = SubInfo { reason: "订阅已到期".into(), ..info.clone() };
        let (body, _) = render_subscription_body_pipeline(&nodes, "clash", None, None, None, opts, Some(&dead));
        assert!(body.contains("订阅已到期"));
        assert!(!body.contains("香港落地"));
    }
    #[test]
    fn template_disabled_subscription_only_placeholder() {
        let nodes = vec![node("HK-1"), node("JP-1")];
        let info = SubInfo {
            name: "s".into(), expire_ms: 0, used_bytes: 0, limit_bytes: 0,
            reason: "订阅已停用".into(),
        };
        for kind in ["clash", "singbox", "surge"] {
            let content = builder_to_content(kind, &builder()).unwrap();
            let out = apply_template_pipeline(
                kind, &content, &nodes, Some("sub-uuid"), Some("sub-pwd"),
                Some("sub-1"), "{}", Some(&info),
            ).unwrap();
            assert!(out.contains("订阅已停用"), "{kind}: {out}");
            assert!(!out.contains("HK-1") && !out.contains("JP-1"), "{kind}: {out}");
            assert!(!out.contains("1.2.3.4"), "{kind}: {out}");
        }
    }

    #[test]
    fn remote_node_credentials_not_overridden() {
        let mut remote = node("远程节点");
        remote.protocol = "trojan".into();
        remote.settings = json!({"uuid": "upstream-uuid", "password": "upstream-pwd", "username": "upstream-user"});
        set_node_meta(&mut remote, "远程节点", 7, false, "direct", 0);
        let mut own = node("自有节点");
        own.protocol = "trojan".into();
        own.settings = json!({"uuid": "own-uuid", "password": "own-pwd", "username": "own-user"});
        set_node_meta(&mut own, "自有节点", 0, false, "direct", 0);
        let nodes = vec![remote, own];
        for fmt in ["clash", "singbox", "surge", "loon", "qx", "base64", "shadowrocket"] {
            let (body, _) = render_subscription_body(
                &nodes, fmt, Some("sub-uuid"), Some("sub-pwd"), Some("sub-1"),
            );
            let decoded = if fmt == "base64" {
                String::from_utf8(
                    general_purpose::STANDARD.decode(body.trim()).unwrap(),
                ).unwrap()
            } else { body };
            // Remote node keeps upstream credentials; the subscription
            // password appears exactly once (own node only).
            assert!(decoded.contains("upstream-pwd"), "{fmt}: {decoded}");
            assert_eq!(decoded.matches("sub-pwd").count(), 1, "{fmt}: {decoded}");
            assert!(!decoded.contains("sub-1"), "{fmt}: {decoded}");
        }
        // Username override likewise own-only (socks renders it).
        let mut remote_socks = node("远程SOCKS");
        remote_socks.protocol = "socks".into();
        remote_socks.settings = json!({"password": "upstream-pwd", "username": "upstream-user"});
        set_node_meta(&mut remote_socks, "远程SOCKS", 7, false, "direct", 0);
        let mut own_socks = node("自有SOCKS");
        own_socks.protocol = "socks".into();
        own_socks.settings = json!({"password": "own-pwd", "username": "own-user"});
        set_node_meta(&mut own_socks, "自有SOCKS", 0, false, "direct", 0);
        let (body, _) = render_subscription_body(
            &[remote_socks, own_socks], "clash",
            Some("sub-uuid"), Some("sub-pwd"), Some("sub-1"),
        );
        assert!(body.contains("upstream-user") && body.contains("upstream-pwd"), "{body}");
        assert_eq!(body.matches("sub-1").count(), 1, "{body}");
        assert_eq!(body.matches("sub-pwd").count(), 1, "{body}");
        // UUID override likewise own-only.
        let mut remote_vless = node("远程VLESS");
        set_node_meta(&mut remote_vless, "远程VLESS", 7, false, "direct", 0);
        let (body, _) = render_subscription_body(
            &[remote_vless], "clash", Some("sub-uuid"), None, None,
        );
        assert!(body.contains("u1") && !body.contains("sub-uuid"), "{body}");
    }

    #[test]
    fn options_limits_and_rule_groups_dedupe() {
        // Oversized options / arrays / strings rejected at save.
        let big = json!({"prefix": "x".repeat(MAX_OPTIONS_STRING + 1)}).to_string();
        assert!(validate_subscription_options(&big).is_err());
        let big_arr = json!({"ruleGroups": vec!["ai"; MAX_OPTIONS_ARRAY + 1]}).to_string();
        assert!(validate_subscription_options(&big_arr).is_err());
        assert!(validate_subscription_options("{bad").is_err());
        assert!(validate_subscription_options("[]").is_err());
        assert!(validate_subscription_options("").is_ok());
        assert!(validate_subscription_options("{}").is_ok());
        // ruleGroups duplicates/unknown do not expand repeatedly.
        let nodes = vec![pipe_node(1, "HK 01", "HK", "direct", 0)];
        let opts = json!({
            "rules": true,
            "ruleGroups": ["ai", "ai", "ai", "nope", "cn", "cn"],
        }).to_string();
        let (clash, _) = render_subscription_body_pipeline(
            &nodes, "clash", None, None, None, &opts, None,
        );
        assert_eq!(clash.matches("openai.com").count(), 1, "{clash}");
        assert_eq!(clash.matches("GEOIP,CN").count(), 1, "{clash}");
        // parse_id_list dedupes and caps.
        assert_eq!(parse_id_list("1,2,2,3,0,-1,abc"), vec![1, 2, 3]);
        let many = (1..=10000).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
        assert_eq!(parse_id_list(&many).len(), MAX_ID_LIST);
    }

    #[test]
    fn pipeline_fail_closed_on_bad_filters_and_script() {
        let base = || vec![
            pipe_node(1, "HK 01", "HK", "direct", 0),
            pipe_node(2, "敏感节点", "JP", "direct", 0),
        ];
        // Invalid exclude regex: error, not unfiltered delivery.
        let mut nodes = base();
        assert!(apply_node_options(
            &mut nodes, &json!({"exclude": "/[/"}).to_string(),
        ).is_err());
        let mut nodes = base();
        assert!(apply_node_options(
            &mut nodes, &json!({"include": "/[/"}).to_string(),
        ).is_err());
        // Invalid rename regex / malformed rename line.
        let mut nodes = base();
        assert!(apply_node_options(
            &mut nodes, &json!({"rename": "[ => x"}).to_string(),
        ).is_err());
        let mut nodes = base();
        assert!(apply_node_options(
            &mut nodes, &json!({"rename": "no-separator"}).to_string(),
        ).is_err());
        // Script mixing supported filter with unsupported logic:
        // whole script rejected, nodes untouched by apply (collect
        // then clears them).
        let mut nodes = base();
        let before: Vec<String> = nodes.iter().map(|n| n.name.clone()).collect();
        let script = "function operator(nodes) { return nodes.filter((n) => !/敏感/.test(n.name)).map((n) => { n.server = \"evil\"; return n; }); }";
        assert!(apply_node_options(
            &mut nodes, &json!({"script": script}).to_string(),
        ).is_err());
        assert_eq!(nodes.iter().map(|n| n.name.clone()).collect::<Vec<_>>(), before);
        // Unsupported method / control flow / wrong order.
        for script in [
            "function operator(nodes) { return nodes.filter((n) => !/敏感/.test(n.name)).reverse(); }",
            "function operator(nodes) { while (true) {} return nodes; }",
            "function operator(nodes) { return nodes.map((n) => { n.name = n.name.replace(\"HK\", \"敏感\"); return n; }).filter((n) => !/敏感/.test(n.name)); }",
            "function operator(nodes) { return nodes.filter((n) => n.name.includes(\"HK\")); }",
        ] {
            let mut nodes = base();
            assert!(
                apply_node_options(&mut nodes, &json!({"script": script}).to_string()).is_err(),
                "{script}"
            );
        }
        // Chain source filter invalid: error instead of match-all.
        let mut nodes = base();
        set_node_meta(&mut nodes[0], "HK 01", 7, false, "direct", 0);
        assert!(assign_chain_roles(&mut nodes, &json!({
            "chainLandingSources": [7],
            "chainSourceFilters": {"7": "/[/"},
        }).to_string()).is_err());
        // Save-time validation catches the same.
        assert!(validate_subscription_options(
            &json!({"exclude": "/[/"}).to_string()
        ).is_err());
        assert!(validate_subscription_options(
            &json!({"script": "while(true){}"}).to_string()
        ).is_err());
        // Rename expansion is name-capped.
        let mut nodes = base();
        apply_node_options(&mut nodes, &json!({
            "rename": [{"from": ".", "to": "$0$0$0$0$0$0$0$0"}],
        }).to_string()).unwrap();
        assert!(nodes.iter().all(|n| n.name.len() <= MAX_NODE_NAME_BYTES));
    }

    #[test]
    fn unknown_region_cannot_inject_group_lines() {
        // Safe unknown regions pass through; delimiters / reserved
        // names fall back to 其他.
        assert_eq!(region_display("Custom-1", "n"), "Custom-1");
        assert_eq!(region_display("芬兰", "n"), "芬兰");
        assert_eq!(region_display("🇫🇮 芬兰", "n"), "芬兰");
        for evil in [
            "a,b", "a=b", "a\n[Rule]\nFINAL,DIRECT", "DIRECT", "节点选择",
            "AI 服务", "[Proxy Group]", "x;DROP", "",
        ] {
            assert_eq!(region_display(evil, "n"), "其他", "{evil:?}");
        }
        let nodes = vec![pipe_node(
            1, "node1", "x = select, DIRECT\n[Rule]\nFINAL,DIRECT", "direct", 0,
        )];
        let opts = r#"{"regionGroups":true}"#;
        for fmt in ["surge", "loon", "qx", "clash", "singbox"] {
            let (body, _) =
                render_subscription_body_pipeline(&nodes, fmt, None, None, None, opts, None);
            assert!(body.contains("其他"), "{fmt}: {body}");
            assert!(!body.contains("FINAL,DIRECT"), "{fmt}: {body}");
            assert!(!body.contains("x = select"), "{fmt}: {body}");
        }
        let (surge, _) =
            render_subscription_body_pipeline(&nodes, "surge", None, None, None, opts, None);
        assert_eq!(surge.matches("[Rule]").count(), 1, "{surge}");
        assert!(surge.contains("其他 = url-test"), "{surge}");
    }

    #[test]
    fn builder_rules_reject_value_and_target_injection() {
        let b = json!({
            "version": 1, "serviceGroups": true,
            "groups": [
                {"name": "香港", "type": "url-test\n[Rule]\nFINAL,DIRECT",
                 "filter": "a,b", "icon": "https://x/y.png,z"},
                {"name": "evil\n[Rule]\nFINAL,DIRECT", "type": "select"},
                {"name": "DIRECT", "type": "select"},
            ],
            "rules": [
                {"type": "domain_suffix", "value": "evil.com,DIRECT", "target": "节点选择"},
                {"type": "domain_suffix", "value": "ok.example.com", "target": "x,DIRECT"},
                {"type": "domain", "value": "a.example.com", "target": "香港"},
                {"type": "domain_keyword", "value": "a,b", "target": "香港"},
                {"type": "domain_keyword", "value": "keyword", "target": "香港"},
                {"type": "ip_cidr", "value": "999.0.0.0/8", "target": "DIRECT"},
                {"type": "ip_cidr", "value": "10.0.0.0/8", "target": "DIRECT"},
                {"type": "ip_cidr", "value": "2001:db8::/129", "target": "DIRECT"},
                {"type": "category", "value": "cn", "target": "evil\n[Rule]"},
            ],
            "final": "bad,DIRECT",
        });
        let clash = builder_to_content("clash", &b).unwrap();
        let doc: Value = serde_yaml::from_str(&clash).unwrap();
        let rules: Vec<&str> = doc["rules"].as_array().unwrap()
            .iter().filter_map(|r| r.as_str()).collect();
        assert!(rules.contains(&"DOMAIN,a.example.com,香港"), "{rules:?}");
        assert!(rules.contains(&"DOMAIN-KEYWORD,keyword,香港"), "{rules:?}");
        assert!(rules.contains(&"IP-CIDR,10.0.0.0/8,DIRECT"), "{rules:?}");
        assert!(rules.contains(&"GEOIP,CN,国内直连"), "{rules:?}");
        assert!(!rules.iter().any(|r| r.contains("evil")), "{rules:?}");
        assert!(!rules.iter().any(|r| r.contains("ok.example.com")), "{rules:?}");
        assert!(!rules.iter().any(|r| r.contains("999.")), "{rules:?}");
        assert!(!rules.iter().any(|r| r.contains("2001:db8")), "{rules:?}");
        // Service-group member fell back to the category default.
        let cn = doc["proxy-groups"].as_array().unwrap()
            .iter().find(|g| g["name"] == "国内直连").unwrap();
        assert_eq!(cn["proxies"][0], "DIRECT");
        assert!(!clash.contains("evil"), "{clash}");

        let surge = builder_to_content("surge", &b).unwrap();
        assert!(!surge.contains("evil"), "{surge}");
        assert!(!surge.contains("FINAL,DIRECT"), "{surge}");
        assert_eq!(surge.matches("[Rule]").count(), 1, "{surge}");
        assert!(surge.contains("香港 = url-test, include-all-proxies=1"), "{surge}");
        assert!(!surge.contains("\nDIRECT ="), "{surge}");
        assert!(!surge.contains("policy-regex-filter"), "{surge}");
        assert!(!surge.contains("icon-url"), "{surge}");

        // Invalid final with service groups off falls back to main.
        let mut b2 = b.clone();
        b2["serviceGroups"] = json!(false);
        let surge = builder_to_content("surge", &b2).unwrap();
        assert!(surge.contains("FINAL,节点选择"), "{surge}");
        let clash = builder_to_content("clash", &b2).unwrap();
        assert!(clash.contains("MATCH,节点选择"), "{clash}");
    }

    #[test]
    fn reserved_node_names_are_suffixed() {
        let nodes = vec![
            pipe_node(1, "DIRECT", "HK", "direct", 0),
            pipe_node(2, "direct", "HK", "direct", 0),
            pipe_node(3, "节点选择", "HK", "direct", 0),
            pipe_node(4, "🇭🇰 香港", "HK", "direct", 0),
            pipe_node(5, "AI 服务", "HK", "direct", 0),
            pipe_node(6, "REJECT", "HK", "direct", 0),
            pipe_node(7, "普通节点", "HK", "direct", 0),
        ];
        let (clash, _) = render_subscription_body(&nodes, "clash", None, None, None);
        let doc: Value = serde_yaml::from_str(&clash).unwrap();
        let names: Vec<&str> = doc["proxies"].as_array().unwrap()
            .iter().filter_map(|p| p["name"].as_str()).collect();
        for reserved in ["DIRECT", "direct", "节点选择", "🇭🇰 香港", "AI 服务", "REJECT"] {
            assert!(!names.contains(&reserved), "{names:?}");
        }
        assert!(names.contains(&"DIRECT #2"), "{names:?}");
        assert!(names.contains(&"普通节点"), "{names:?}");
        // Sing-box tags likewise (direct/block are its builtins).
        let (sb, _) = render_subscription_body(&nodes, "singbox", None, None, None);
        let doc: Value = serde_json::from_str(&sb).unwrap();
        let tags: Vec<&str> = doc["outbounds"].as_array().unwrap()
            .iter().filter_map(|o| o["tag"].as_str()).collect();
        assert_eq!(tags.iter().filter(|t| **t == "direct").count(), 1, "{tags:?}");
        assert!(tags.contains(&"direct #2"), "{tags:?}");
    }

    #[test]
    fn text_format_names_rededuped_after_sanitize() {
        // Collisions / reserved hits that only appear after Surge
        // sanitizing strips ',' and '='.
        let nodes = vec![
            pipe_node(1, "A,B", "HK", "direct", 0),
            pipe_node(2, "AB", "HK", "direct", 0),
            pipe_node(3, "DIRECT,", "HK", "direct", 0),
            pipe_node(4, "C=D", "HK", "direct", 0),
            pipe_node(5, "CD", "HK", "direct", 0),
        ];
        for fmt in ["surge", "loon"] {
            let (body, _) = render_subscription_body(&nodes, fmt, None, None, None);
            assert!(body.contains("AB = ss"), "{fmt}: {body}");
            assert!(body.contains("AB #2 = ss"), "{fmt}: {body}");
            assert!(body.contains("DIRECT #2 = ss"), "{fmt}: {body}");
            assert!(!body.contains("\nDIRECT = ss"), "{fmt}: {body}");
            assert!(body.contains("CD #2 = ss"), "{fmt}: {body}");
        }
        let (qx, _) = render_subscription_body(&nodes, "qx", None, None, None);
        assert!(qx.lines().any(|l| l.ends_with("tag=AB")), "{qx}");
        assert!(qx.contains("tag=AB #2"), "{qx}");
        assert!(qx.contains("tag=DIRECT #2"), "{qx}");
        assert!(!qx.lines().any(|l| l.ends_with("tag=DIRECT")), "{qx}");
    }

    #[test]
    fn vless_packet_cert_mlkem_udp_xhttp_all_formats() {
        let mut n = sample_node("VL", "vless", "JP");
        n.settings = json!({
            "uuid": "u1", "packetEncoding": "packetaddr", "udp": false,
            "supportX25519Mlkem768": false
        });
        n.transport = json!({ "type": "xhttp", "path": "/xh", "host": "cdn.example.com", "mode": "stream-one" });
        n.security = json!({
            "type": "reality", "sni": "cdn.example.com",
            "realityPublicKey": "PUBKEY", "realityShortIds": ["abcd"],
            "fingerprint": "firefox",
            "certFingerprint": "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
        });
        let (yaml, _) = render_subscription_body(&[n.clone()], "clash", None, None, None);
        assert!(yaml.contains("packet-encoding: packetaddr"), "{yaml}");
        assert!(yaml.contains("udp: false"), "{yaml}");
        assert!(yaml.contains("client-fingerprint: firefox"), "{yaml}");
        assert!(yaml.contains("fingerprint: AA:BB"), "{yaml}");
        assert!(yaml.contains("support-x25519mlkem768: false"), "{yaml}");
        assert!(yaml.contains("mode: stream-one"), "{yaml}");

        // sing-box skips xhttp; the same node over tcp keeps
        // packet_encoding, network tcp and the cert pin.
        let mut tcp = n.clone();
        tcp.transport = json!({ "type": "tcp" });
        let (body, _) = render_subscription_body(&[tcp], "singbox", None, None, None);
        let doc: Value = serde_json::from_str(&body).unwrap();
        let vl = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "VL").unwrap();
        assert_eq!(vl["packet_encoding"], "packetaddr");
        assert_eq!(vl["network"], "tcp");
        assert_eq!(vl["tls"]["utls"]["fingerprint"], "firefox");
        let pin = vl["tls"]["certificate_public_key_sha256"][0].as_str().unwrap();
        assert!(!pin.contains(':'), "{pin}");

        // Defaults: xudp packet encoding, mlkem support on.
        let plain = sample_node("VL2", "vless", "JP");
        let (yaml, _) = render_subscription_body(&[plain], "clash", None, None, None);
        assert!(yaml.contains("packet-encoding: xudp"), "{yaml}");
        assert!(yaml.contains("support-x25519mlkem768: true"), "{yaml}");

        // Loon/QX must not claim UDP for udp:false.
        let mut loon_node = n.clone();
        loon_node.transport = json!({ "type": "tcp" });
        let (loon, _) = render_subscription_body(&[loon_node.clone()], "loon", None, None, None);
        assert!(loon.contains("udp=false"), "{loon}");
        assert!(!loon.contains("udp=true"), "{loon}");
        let (qx, _) = render_subscription_body(&[loon_node], "qx", None, None, None);
        assert!(qx.contains("udp-relay=false"), "{qx}");
    }

    #[test]
    fn ss_knobs_method_chain_all_formats() {
        let mut n = sample_node("SS", "shadowsocks", "JP");
        n.settings = json!({
            "method": "chacha20-ietf-poly1305", "password": "secret",
            "udp": false, "udpOverTcp": true, "udpOverTcpVersion": 1,
            "multiplex": true, "tcpFastOpen": true, "detour": "relay-b"
        });
        n.security = json!({ "type": "none" });
        let (yaml, _) = render_subscription_body(&[n.clone()], "clash", None, None, None);
        assert!(yaml.contains("cipher: chacha20-poly1305"), "{yaml}");
        assert!(yaml.contains("udp: false"), "{yaml}");
        assert!(yaml.contains("udp-over-tcp: true"), "{yaml}");
        assert!(yaml.contains("udp-over-tcp-version: 1"), "{yaml}");
        assert!(yaml.contains("smux:"), "{yaml}");
        assert!(yaml.contains("enabled: true"), "{yaml}");
        assert!(yaml.contains("tfo: true"), "{yaml}");
        // detour tag maps to a same-named dialer-proxy.
        assert!(yaml.contains("dialer-proxy: relay-b"), "{yaml}");

        let (body, _) = render_subscription_body(&[n.clone()], "singbox", None, None, None);
        let doc: Value = serde_json::from_str(&body).unwrap();
        let ss = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "SS").unwrap();
        assert_eq!(ss["method"], "chacha20-poly1305");
        assert_eq!(ss["network"], "tcp");
        assert_eq!(ss["udp_over_tcp"], json!({ "enabled": true, "version": 1 }));
        assert_eq!(
            ss["multiplex"],
            json!({ "enabled": true, "protocol": "smux", "padding": true })
        );
        assert_eq!(ss["tcp_fast_open"], true);
        assert_eq!(ss["detour"], "relay-b");

        // Surge expresses the chain; Loon/QX skip with a comment
        // instead of silently emitting the node as direct.
        let (surge, _) = render_subscription_body(&[n.clone()], "surge", None, None, None);
        assert!(surge.contains("encrypt-method=chacha20-poly1305"), "{surge}");
        assert!(surge.contains("udp-relay=false"), "{surge}");
        assert!(surge.contains("underlying-proxy=relay-b"), "{surge}");
        for fmt in ["loon", "qx"] {
            let (body, _) = render_subscription_body(&[n.clone()], fmt, None, None, None);
            assert!(body.contains("skipped"), "{fmt}: {body}");
            assert!(body.contains("relay-b"), "{fmt}: {body}");
            assert!(!body.contains("secret"), "{fmt}: {body}");
        }

        // Missing method defaults to SS-2022 everywhere.
        let mut bare = sample_node("SS2", "shadowsocks", "JP");
        bare.settings = json!({ "password": "c2VjcmV0" });
        bare.security = json!({ "type": "none" });
        let (yaml, _) = render_subscription_body(&[bare.clone()], "clash", None, None, None);
        assert!(yaml.contains("cipher: 2022-blake3-aes-128-gcm"), "{yaml}");
        let (surge, _) = render_subscription_body(&[bare], "surge", None, None, None);
        assert!(surge.contains("encrypt-method=2022-blake3-aes-128-gcm"), "{surge}");
    }

    #[test]
    fn shadowtls_handshake_fingerprint_insecure_all_formats() {
        let mut n = sample_node("STLS", "shadowsocks", "JP");
        n.settings = json!({
            "method": "aes-256-gcm", "password": "secret", "detour": "relay-c"
        });
        n.security = json!({
            "type": "shadowtls", "sni": "www.example.com",
            "shadowTlsHandshakeHost": "handshake.example.com",
            "shadowTlsPassword": "stlspw", "shadowTlsVersion": 3,
            "shadowTlsFingerprint": "ios", "insecure": true
        });
        let (yaml, _) = render_subscription_body(&[n.clone()], "clash", None, None, None);
        assert!(yaml.contains("plugin: shadow-tls"), "{yaml}");
        assert!(yaml.contains("host: handshake.example.com"), "{yaml}");
        assert!(yaml.contains("fingerprint: ios"), "{yaml}");
        assert!(yaml.contains("client-fingerprint: ios"), "{yaml}");
        assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
        assert!(yaml.contains("udp: false"), "{yaml}");
        assert!(yaml.contains("dialer-proxy: relay-c"), "{yaml}");

        let (body, _) = render_subscription_body(&[n.clone()], "singbox", None, None, None);
        let doc: Value = serde_json::from_str(&body).unwrap();
        let outbounds = doc["outbounds"].as_array().unwrap();
        let ss = outbounds.iter().find(|o| o["tag"] == "STLS").unwrap();
        assert_eq!(ss["detour"], "STLS-shadowtls");
        assert_eq!(ss["network"], "tcp");
        let stls = outbounds.iter().find(|o| o["tag"] == "STLS-shadowtls").unwrap();
        assert_eq!(stls["version"], 3);
        assert_eq!(stls["tls"]["server_name"], "handshake.example.com");
        assert_eq!(stls["tls"]["insecure"], true);
        assert_eq!(stls["tls"]["utls"]["fingerprint"], "ios");
        // Further chain hangs off the shadowtls outbound.
        assert_eq!(stls["detour"], "relay-c");

        let (surge, _) = render_subscription_body(&[n.clone()], "surge", None, None, None);
        assert!(surge.contains("shadow-tls-sni=handshake.example.com"), "{surge}");
        assert!(surge.contains("shadow-tls-version=3"), "{surge}");
        assert!(surge.contains("skip-cert-verify=true"), "{surge}");
        // Without the detour, Loon renders the ShadowTLS params.
        let mut loon_node = n.clone();
        loon_node.settings = json!({ "method": "aes-256-gcm", "password": "secret" });
        let (loon, _) = render_subscription_body(&[loon_node], "loon", None, None, None);
        assert!(loon.contains("shadow-tls-sni=handshake.example.com"), "{loon}");
        assert!(loon.contains("shadow-tls-version=3"), "{loon}");
        assert!(loon.contains("skip-cert-verify=true"), "{loon}");
        assert!(!loon.contains("udp=true"), "{loon}");
        // Surge keeps the chain as underlying-proxy.
        let (surge, _) = render_subscription_body(&[n.clone()], "surge", None, None, None);
        assert!(surge.contains("underlying-proxy=relay-c"), "{surge}");
        // Loon cannot express the detour: skipped with a comment.
        let (loon, _) = render_subscription_body(&[n.clone()], "loon", None, None, None);
        assert!(loon.contains("skipped"), "{loon}");
    }
    fn p2_node(name: &str, proto: &str, settings: Value, transport: Value, security: Value) -> ShareNode {
        let mut n = sample_node(name, proto, "JP");
        n.server = "example.com".into();
        n.settings = settings;
        n.transport = transport;
        n.security = security;
        n
    }

    #[test]
    fn clash_singbox_p2_fields() {
        let vmess = p2_node(
            "VM",
            "vmess",
            json!({ "uuid": "u2", "alterId": 0, "cipher": "auto",
                    "packetEncoding": "packetaddr",
                    "globalPadding": true, "authenticatedLength": true }),
            json!({ "type": "ws", "path": "/vm", "host": "ws.example.com",
                    "headers": { "Host": "ws.example.com", "X-Token": "abc" },
                    "maxEarlyData": 2048 }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let hy2 = p2_node(
            "HY",
            "hysteria2",
            json!({ "password": "pw", "up": "30 Mbps", "down": 100,
                    "ports": "20000-30000,443", "hopInterval": "15s-30s",
                    "bbrProfile": "aggressive" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com", "fingerprint": "chrome" }),
        );
        let tuic = p2_node(
            "TU",
            "tuic",
            json!({ "uuid": "u1", "password": "pw", "congestionControl": "bbr",
                    "heartbeat": 10, "authTimeout": 5, "zeroRtt": true,
                    "udpOverStream": true }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com", "fingerprint": "chrome" }),
        );
        let mut wg = p2_node(
            "WG",
            "wireguard",
            json!({ "peerPrivateKey": "CLIENTKEY=", "publicKey": "SERVERKEY=",
                    "preSharedKey": "PSK=", "peerAddress": "10.0.0.2/32",
                    "address": ["10.0.0.2/32", "fd00::2/128"],
                    "allowedIps": ["0.0.0.0/0", "::/0"], "reserved": [1, 2, 3],
                    "keepalive": 25, "dns": "1.1.1.1,8.8.8.8", "mtu": 1280 }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        wg.extra = json!({ "_external": true });
        let snell = p2_node(
            "SN",
            "snell",
            json!({ "password": "psk1", "snellVersion": 6, "snellMode": "unshaped",
                    "userkey": "uk1", "reuse": true }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let mieru = p2_node(
            "MR",
            "mieru",
            json!({ "username": "alice", "password": "pw",
                    "portRange": "9998-9999", "trafficPattern": "pattern1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let naive = p2_node(
            "NV",
            "naive",
            json!({ "username": "alice", "password": "pw", "quic": true,
                    "congestionControl": "bbr2",
                    "extraHeaders": { "X-Token": "abc" },
                    "insecureConcurrency": 4 }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let trojan = p2_node(
            "TJ",
            "trojan",
            json!({ "password": "pw",
                    "ssOpts": { "enabled": true, "method": "aes-128-gcm", "password": "sspw" } }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let nodes = vec![vmess, hy2, tuic, wg, snell, mieru, naive, trojan];

        let clash = body(&nodes, "clash");
        assert!(clash.contains("global-padding: true"), "{clash}");
        assert!(clash.contains("authenticated-length: true"), "{clash}");
        assert!(clash.contains("packet-encoding: packetaddr"), "{clash}");
        assert!(clash.contains("X-Token: abc"), "{clash}");
        assert!(clash.contains("max-early-data: 2048"), "{clash}");
        assert!(clash.contains("up: 30"), "{clash}");
        assert!(clash.contains("down: 100"), "{clash}");
        assert!(clash.contains("hop-interval: 15-30"), "{clash}");
        assert!(clash.contains("bbr-profile: aggressive"), "{clash}");
        // QUIC nodes never carry a uTLS fingerprint.
        assert!(!clash.contains("client-fingerprint"), "{clash}");
        assert!(clash.contains("heartbeat-interval: 10000"), "{clash}");
        assert!(clash.contains("auth-timeout: 5"), "{clash}");
        assert!(clash.contains("udp-over-stream: true"), "{clash}");
        assert!(clash.contains("reduce-rtt: true"), "{clash}");
        assert!(clash.contains("private-key: CLIENTKEY="), "{clash}");
        assert!(clash.contains("pre-shared-key: PSK="), "{clash}");
        assert!(clash.contains("persistent-keepalive: 25"), "{clash}");
        assert!(clash.contains("port-range: 9998-9999"), "{clash}");
        assert!(clash.contains("traffic-pattern: pattern1"), "{clash}");
        assert!(clash.contains("ss-opts:"), "{clash}");
        // mihomo has no naive and no snell userkey.
        assert!(!clash.contains("name: NV"), "{clash}");
        assert!(!clash.contains("name: SN"), "{clash}");

        let doc: Value = serde_json::from_str(&body(&nodes, "singbox")).unwrap();
        let outbounds = doc["outbounds"].as_array().unwrap();
        let find = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag);
        let vm = find("VM").unwrap();
        assert_eq!(vm["global_padding"], true);
        assert_eq!(vm["authenticated_length"], true);
        assert_eq!(vm["transport"]["headers"]["X-Token"], "abc");
        assert_eq!(vm["transport"]["max_early_data"], 2048);
        let hy = find("HY").unwrap();
        assert_eq!(hy["up_mbps"], 30);
        assert_eq!(hy["hop_interval"], "15s");
        assert_eq!(hy["hop_interval_max"], "30s");
        assert_eq!(hy["bbr_profile"], "aggressive");
        assert!(hy["tls"].get("utls").is_none(), "{hy}");
        let tu = find("TU").unwrap();
        assert_eq!(tu["udp_over_stream"], true);
        assert_eq!(tu["zero_rtt_handshake"], true);
        assert_eq!(tu["heartbeat"], "10s");
        assert!(tu["tls"].get("utls").is_none(), "{tu}");
        let sn = find("SN").unwrap();
        assert_eq!(sn["type"], "snell");
        assert_eq!(sn["version"], 6);
        assert_eq!(sn["mode"], "unshaped");
        assert_eq!(sn["userkey"], "uk1");
        let nv = find("NV").unwrap();
        assert_eq!(nv["extra_headers"]["X-Token"], "abc");
        assert_eq!(nv["insecure_concurrency"], 4);
        assert_eq!(nv["quic_congestion_control"], "bbr2");
        // Trojan ss-opts and mieru have no sing-box form.
        assert!(find("TJ").is_none());
        assert!(find("MR").is_none());
        // WireGuard rides endpoints, referenced by the selector.
        let endpoints = doc["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 1);
        let ep = &endpoints[0];
        assert_eq!(ep["type"], "wireguard");
        assert_eq!(ep["tag"], "WG");
        assert_eq!(ep["private_key"], "CLIENTKEY=");
        assert_eq!(ep["address"], json!(["10.0.0.2/32", "fd00::2/128"]));
        assert_eq!(ep["peers"][0]["public_key"], "SERVERKEY=");
        assert_eq!(ep["peers"][0]["pre_shared_key"], "PSK=");
        assert_eq!(ep["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
        let selector = find("Proxy").unwrap();
        assert!(selector["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "WG"));
    }

    #[test]
    fn text_credential_comma_skips_not_rewrites() {
        let trojan = p2_node(
            "TJ",
            "trojan",
            json!({ "password": "p,w" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        // Surge/QX key=value lists cannot hold the comma: skip
        // with a comment, never emit a rewritten password.
        for fmt in ["surge", "qx"] {
            let out = body(&[trojan.clone()], fmt);
            assert!(out.contains("# TJ skipped"), "{fmt} {out}");
            assert!(!out.contains("password=pw"), "{fmt} {out}");
            assert!(!out.contains("password=p,w"), "{fmt} {out}");
        }
        // Loon quotes the positional password, comma included.
        let loon = body(&[trojan], "loon");
        assert!(loon.contains("\"p,w\""), "{loon}");
    }

    #[test]
    fn text_port_hopping_multi_segment() {
        let hy2 = p2_node(
            "HY",
            "hysteria2",
            json!({ "password": "pw", "ports": "20000-20100,30000-30100",
                    "hopInterval": "30s", "up": "30", "down": "100" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let surge = body(&[hy2.clone()], "surge");
        assert!(
            surge.contains("port-hopping=\"20000-20100;30000-30100\""),
            "{surge}"
        );
        assert!(surge.contains("port-hopping-interval=30"), "{surge}");
        assert!(surge.contains("upload-bandwidth=30"), "{surge}");
        let loon = body(&[hy2.clone()], "loon");
        assert!(
            loon.contains("server-ports=\"20000:20100,30000:30100\""),
            "{loon}"
        );
        assert!(loon.contains("hop-interval=30"), "{loon}");
        let qx = body(&[hy2], "qx");
        assert!(
            qx.contains("port-hopping=20000-20100;30000-30100"),
            "{qx}"
        );
    }

    #[test]
    fn surge_loon_wg_mieru_and_round_trip_import() {
        use crate::kernel::share::parse_import_text;
        let wg = p2_node(
            "WG",
            "wireguard",
            json!({ "peerPrivateKey": "CLIENTKEY=", "publicKey": "SERVERKEY=",
                    "preSharedKey": "PSK=", "peerAddress": "10.0.0.2/32",
                    "address": ["10.0.0.2/32"], "allowedIps": ["0.0.0.0/0"],
                    "reserved": [1, 2, 3], "keepalive": 25,
                    "dns": "1.1.1.1", "mtu": 1280 }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        let mieru = p2_node(
            "MR",
            "mieru",
            json!({ "username": "alice", "password": "pw",
                    "portRange": "9998-9999", "trafficPattern": "pattern1" }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        let vmess = p2_node(
            "VM",
            "vmess",
            json!({ "uuid": "u2", "alterId": 0, "cipher": "aes-128-gcm" }),
            json!({ "type": "ws", "path": "/vm", "host": "ws.example.com" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let hy2 = p2_node(
            "HY",
            "hysteria2",
            json!({ "password": "pw", "obfsType": "gecko",
                    "obfsPassword": "obfspw", "ports": "20000-30000",
                    "hopInterval": "30s", "down": "100" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let nodes = vec![wg, mieru, vmess, hy2];

        let surge = body(&nodes, "surge");
        assert!(surge.contains("WG = wireguard, section-name=WG"), "{surge}");
        assert!(surge.contains("[WireGuard WG]"), "{surge}");
        assert!(surge.contains("private-key = CLIENTKEY="), "{surge}");
        assert!(surge.contains("peer = (public-key = SERVERKEY="), "{surge}");
        assert!(surge.contains("# MR skipped"), "{surge}");
        assert!(surge.contains("VM = vmess"), "{surge}");
        assert!(surge.contains("vmess-aead=true"), "{surge}");
        let back = parse_import_text(&surge);
        let names: Vec<&str> = back.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["WG", "VM", "HY"], "{surge}");
        let wg_back = &back[0];
        assert_eq!(wg_back.settings["peerPrivateKey"], "CLIENTKEY=");
        assert_eq!(wg_back.settings["reserved"], json!([1, 2, 3]));
        assert_eq!(back[2].settings["obfsType"], "gecko");
        assert_eq!(back[2].settings["ports"], "20000-30000");
        assert_eq!(back[2].settings["hopInterval"], "30s");

        let loon = body(&nodes, "loon");
        assert!(loon.contains("WG = WireGuard"), "{loon}");
        assert!(loon.contains("peers=[{public-key=\"SERVERKEY=\""), "{loon}");
        assert!(loon.contains("MR = mieru"), "{loon}");
        assert!(loon.contains("traffic-pattern=pattern1"), "{loon}");
        let back = parse_import_text(&loon);
        let names: Vec<&str> = back.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["WG", "MR", "VM", "HY"], "{loon}");
        assert_eq!(back[0].settings["peerPrivateKey"], "CLIENTKEY=");
        assert_eq!(back[1].settings["trafficPattern"], "pattern1");
        assert_eq!(back[1].transport["type"], "udp");
        assert_eq!(back[3].settings["hopInterval"], "30s");
    }

}
