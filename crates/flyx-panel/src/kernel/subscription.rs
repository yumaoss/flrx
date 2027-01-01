use crate::kernel::share::{
    anytls_idle_explicit, anytls_idle_session_opt, build_share_uri, effective_client_password,
    effective_uuid, hy2_obfs_usable, mieru_handshake_mode, mieru_multiplexing, mieru_traffic_pattern_string,
    mieru_transport, naive_extra_headers, naive_extra_headers_invalid, node_alpn, node_alter_id, node_chain_target, node_fingerprint,
    node_fingerprint_raw, node_gecko_packet_sizes, node_insecure, node_is_reality, node_multiplex_brutal, node_multiplex_enabled, node_multiplex_invalid, node_multiplex_opts, node_obfs,
    canonical_cert_pin_hex, node_cert_fingerprint_invalid, node_cert_fingerprint_owned,
    node_cert_public_key_fingerprints_owned, node_chain_target_invalid, node_has_cert_pin,
    node_spider_x_non_default,
    node_detour, node_dialer_proxy, node_fingerprint_invalid, node_flow_udp443, node_sni_invalid,
    node_vmess_cipher, normalize_protocol, shadowtls_params_conflict,
    node_packet_encoding, node_packet_encoding_invalid, node_ports,
    node_public_key, node_reality_missing_pbk, node_short_id, node_sni, node_ss_method,
    node_support_x25519_mlkem768, node_support_x25519_mlkem768_invalid, node_udp_enabled,
    node_username, node_vless_encryption, TCP_FAST_OPEN_KEYS,
    node_vless_encryption_missing_client,
    node_ech, node_hop_interval, node_jls, node_restls, node_snell_userkey,
    node_tuic_udp_over_stream, normalize_fingerprint,
    TUIC_AUTH_TIMEOUT_KEYS, TUIC_CONGESTION_KEYS, TUIC_HEARTBEAT_KEYS, TUIC_UDP_RELAY_KEYS, wg_remote_dns_resolve,
    empty_credential_reason, node_trojan_ss, node_zero_rtt, resolve_share_address, security_layer_skip_reason,
    shadowtls_fingerprint, shadowtls_params, ss_orphan_multiplex_opts,
    shadowtls_utls_fingerprint,
    shadowtls_version_invalid, shadowtls_wrapper_params, snell_mode, ss_clash_plugin,
    ss_obfs_opts, ss_plugin_kind,
    ss_plugin_sip003, transport_authority, transport_grpc_opts_invalid,
    transport_early_data_header, transport_headers, transport_host, transport_max_early_data,
    transport_multi_mode, transport_path, transport_service_name, valid_vless_flow, value_bandwidth_mbps,
    value_bool, value_duration_secs, value_i64, value_str, wg_allowed_ips,
    wg_allowed_ips_invalid, wg_client_addresses,
    wg_client_private_key, wg_dns_invalid, wg_dns_list, wg_reserved_bytes, ShareNode, SsPluginKind,
};
use base64::{engine::general_purpose, Engine as _};
use regex::{Regex, RegexBuilder};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

/// Whether an explicitly requested format string is one we
/// know. Unknown explicit values must 400 instead of silently
/// falling back to UA/base64 (the client then parses the wrong
/// dialect and reports a broken subscription).
pub fn explicit_format_known(explicit_format: &str) -> bool {
    matches!(
        explicit_format.trim().to_ascii_lowercase().as_str(),
        "" | "clash" | "mihomo" | "meta" | "stash" | "singbox" | "sing-box"
            | "sb" | "surge" | "shadowrocket" | "sr" | "loon" | "qx"
            | "quantumultx" | "quantumult-x" | "quantumult" | "base64"
            | "v2ray" | "uri"
    )
}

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
/// Stable identity for manual ordering: inbound id + relay id +
/// line only. Server/port/original-name changes must not lose the
/// saved position (legacy 6-field keys still match by their
/// id|relay|line prefix in apply_node_options).
pub fn node_order_key(node: &ShareNode) -> String {
    format!("{}|{}|{}", node.id, node_meta_i64(node, "_relayId"), node_meta_str(node, "_line"))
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
                    for obj in [
                        relay_base.settings.as_object_mut(),
                        relay_base.transport.as_object_mut(),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        for key in [
                            "portHopping", "ports", "mport", "portRange",
                            "port-range", "port_range", "hopInterval",
                            "hop_interval", "hop-interval", "hopPorts",
                            "hop-ports",
                        ] {
                            obj.remove(key);
                        }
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

/// Append at most `cap` bytes total (char-boundary safe).
fn push_capped(out: &mut String, text: &str, cap: usize) {
    if out.len() >= cap { return; }
    let room = cap - out.len();
    if text.len() <= room {
        out.push_str(text);
    } else {
        let mut end = room;
        while end > 0 && !text.is_char_boundary(end) { end -= 1; }
        out.push_str(&text[..end]);
    }
}

/// Expand a JS/regex-style replacement (`$0`..`$99`, `${name}`,
/// `$$`) for one match, writing at most `cap` bytes into `out`.
/// The old `Regex::replace_all` materialised the full expansion
/// first (a `$0$0$0...` replacement on a long name allocated
/// gigabytes) and only then truncated to the name cap.
fn expand_replacement_capped(
    caps: &regex::Captures<'_>,
    replacement: &str,
    out: &mut String,
    cap: usize,
) {
    let bytes = replacement.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < cap {
        if bytes[i] != b'$' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'$' { i += 1; }
            push_capped(out, &replacement[start..i], cap);
            continue;
        }
        // '$' escape / group reference.
        if i + 1 >= bytes.len() {
            push_capped(out, "$", cap);
            break;
        }
        let next = bytes[i + 1];
        if next == b'$' {
            push_capped(out, "$", cap);
            i += 2;
        } else if next == b'{' {
            match replacement[i + 2..].find('}') {
                Some(rel) => {
                    let name = &replacement[i + 2..i + 2 + rel];
                    let group = name
                        .parse::<usize>()
                        .ok()
                        .and_then(|idx| caps.get(idx))
                        .or_else(|| caps.name(name));
                    if let Some(m) = group {
                        push_capped(out, m.as_str(), cap);
                    }
                    i += 2 + rel + 1;
                }
                None => {
                    push_capped(out, "$", cap);
                    i += 1;
                }
            }
        } else if next.is_ascii_digit() {
            // Prefer the two-digit group when it exists (regex crate
            // semantics), else the one-digit group.
            let mut idx = (next - b'0') as usize;
            let mut consumed = 2usize;
            if i + 2 < bytes.len() && bytes[i + 2].is_ascii_digit() {
                let two = idx * 10 + (bytes[i + 2] - b'0') as usize;
                if caps.get(two).is_some() {
                    idx = two;
                    consumed = 3;
                }
            }
            if let Some(m) = caps.get(idx) {
                push_capped(out, m.as_str(), cap);
            }
            i += consumed;
        } else {
            // Unknown escape: keep the '$' literally.
            push_capped(out, "$", cap);
            i += 1;
        }
    }
}

/// Bounded regex replace: output never exceeds `cap` bytes, so a
/// hostile rename/script replacement cannot amplify memory.
/// `all=false` replaces only the first match (JS replace without
/// the `g` flag).
fn bounded_regex_replace(
    re: &Regex,
    text: &str,
    replacement: &str,
    all: bool,
    cap: usize,
) -> String {
    let mut out = String::with_capacity(text.len().min(cap));
    let mut last = 0usize;
    for caps in re.captures_iter(text) {
        let m = caps.get(0).expect("group 0");
        push_capped(&mut out, &text[last..m.start()], cap);
        expand_replacement_capped(&caps, replacement, &mut out, cap);
        last = m.end();
        if out.len() >= cap || !all {
            break;
        }
    }
    if out.len() < cap {
        push_capped(&mut out, &text[last..], cap);
    }
    out
}

/// Bounded literal replace (first occurrence only, JS string
/// replace semantics), output capped.
fn bounded_literal_replace(text: &str, from: &str, to: &str, cap: usize) -> String {
    if from.is_empty() {
        let mut out = String::new();
        push_capped(&mut out, text, cap);
        return out;
    }
    match text.find(from) {
        Some(pos) => {
            let mut out = String::with_capacity(text.len().min(cap));
            push_capped(&mut out, &text[..pos], cap);
            push_capped(&mut out, to, cap);
            if out.len() < cap {
                push_capped(&mut out, &text[pos + from.len()..], cap);
            }
            out
        }
        None => {
            let mut out = String::new();
            push_capped(&mut out, text, cap);
            out
        }
    }
}

/// Compile a pattern with optional JS-style flags (`i` supported;
/// `g` is a replace-count concern handled by callers). Unknown
/// flags are an error, never silently swallowed.
fn compile_flagged_regex(pat: &str, flags: &str) -> Result<Regex, String> {
    let mut builder = RegexBuilder::new(pat);
    builder.size_limit(256 * 1024);
    for flag in flags.chars() {
        match flag {
            'i' => { builder.case_insensitive(true); }
            'g' => {}
            other => return Err(format!("正则 flag 不支持: {other}")),
        }
    }
    builder.build().map_err(|_| format!("正则无效: {pat}"))
}

/// Split a `/pattern/flags` literal (the form the rename UI
/// writes) into pattern + flags. Returns None when the text is
/// not slash-delimited. The closing slash is the last `/` whose
/// suffix is all flag letters, so patterns may contain `/`.
fn split_slash_regex(text: &str) -> Option<(String, String)> {
    let t = text.trim();
    if !t.starts_with('/') || t.len() < 2 {
        return None;
    }
    // Find last '/' such that the remainder is only [a-z]*.
    let bytes = t.as_bytes();
    for i in (1..bytes.len()).rev() {
        if bytes[i] == b'/' && bytes[i + 1..].iter().all(|b| b.is_ascii_lowercase()) {
            if i == 1 {
                return None; // empty pattern "//"
            }
            return Some((
                t[1..i].to_string(),
                t[i + 1..].to_string(),
            ));
        }
    }
    None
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
    validate_options_schema(&opts)?;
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
    for (from, _, flags) in rename_pairs(&opts)? {
        compile_flagged_regex(&from, &flags)
            .map_err(|e| format!("rename {e}"))?;
    }
    if let Some(script) = opts.get("script").and_then(|v| v.as_str()) {
        if !script.trim().is_empty() {
            validate_declarative_script(script)?;
        }
    }
    Ok(())
}

/// Parse and validate stored subscription/node-group options once for
/// non-render consumers (e.g. telemetry attribution). Malformed options
/// fail closed.
pub(crate) fn parse_validated_options(options_json: &str) -> Result<serde_json::Value, String> {
    validate_subscription_options(options_json)?;
    let trimmed = options_json.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    let opts: Value = serde_json::from_str(trimmed)
        .map_err(|_| "订阅选项不是合法 JSON".to_string())?;
    if !opts.is_object() {
        return Err("订阅选项必须是 JSON 对象".into());
    }
    Ok(opts)
}

/// Apply the metadata-only subscription option filters (regions,
/// protocols, include/exclude name filters) to one inbound's share
/// metadata. Used by telemetry attribution to mirror the render path's
/// node filtering without building/re-rendering every ShareNode.
pub(crate) fn options_allow_node_meta(
    opts: &Value,
    region: &str,
    name: &str,
    protocol: &str,
) -> bool {
    if let Some(regions) = opts.get("regions").and_then(|v| v.as_array()) {
        let wanted: HashSet<String> = regions
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !wanted.is_empty() {
            let matched = wanted.contains(&region.trim().to_ascii_lowercase())
                || wanted.contains(&region_display(region, name).to_ascii_lowercase())
                || region_info(region, name)
                    .map(|(code, _, display)| {
                        wanted.contains(&code.to_ascii_lowercase())
                            || wanted.contains(&display.to_ascii_lowercase())
                    })
                    .unwrap_or(false);
            if !matched {
                return false;
            }
        }
    }
    if let Some(protos) = opts.get("protocols").and_then(|v| v.as_array()) {
        let wanted: HashSet<String> = protos
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !wanted.is_empty() && !wanted.contains(&protocol.trim().to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(inc) = opts.get("include").and_then(|v| v.as_str()) {
        match name_matcher(inc) {
            Ok(Some(m)) if !m(name) => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    if let Some(exc) = opts.get("exclude").and_then(|v| v.as_str()) {
        match name_matcher(exc) {
            Ok(Some(m)) if m(name) => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    true
}

/// Type-check known option keys so a malformed stored/imported
/// options object fails at save time with a clear message instead
/// of silently behaving as "unset" at render (or crashing the
/// frontend editor, which assumes these shapes). Unknown keys are
/// tolerated for forward compatibility. Legacy shapes that the
/// pipeline already understands (rename as text, numeric-string
/// ids) stay valid.
fn validate_options_schema(opts: &Value) -> Result<(), String> {
    const BOOL_KEYS: &[&str] = &[
        "addFlag", "chainDropUnused", "chainHideRelays", "chainLandingOwn",
        "chainRelayAuto", "dedup", "dedupe", "explicitLines", "infoNodes",
        "regionGroups", "rules",
    ];
    const STRING_KEYS: &[&str] = &[
        "chainLanding", "chainRelay", "exclude", "include", "lines",
        "prefix", "script", "sort",
    ];
    const STRING_LIST_KEYS: &[&str] = &[
        "chainLandingNames", "chainNoneNames", "chainRelayNames",
        "nodeOrder", "protocols", "regions", "ruleGroups",
    ];
    const ID_LIST_KEYS: &[&str] = &[
        "chainLandingSources", "chainRelaySources", "directIds", "relayIds",
    ];
    let obj = opts.as_object().expect("checked object");
    for (key, value) in obj {
        let bad = |want: &str| format!("订阅选项 {key} 类型无效（应为{want}）");
        if BOOL_KEYS.contains(&key.as_str()) {
            if !value.is_boolean() && !value.is_null() {
                return Err(bad("布尔值"));
            }
        } else if STRING_KEYS.contains(&key.as_str()) {
            if !value.is_string() && !value.is_null() {
                return Err(bad("字符串"));
            }
        } else if STRING_LIST_KEYS.contains(&key.as_str()) {
            let ok = value.is_null()
                || value.as_array().is_some_and(|a| {
                    a.iter().all(|v| v.is_string() || v.is_number())
                });
            if !ok {
                return Err(bad("字符串数组"));
            }
        } else if ID_LIST_KEYS.contains(&key.as_str()) {
            let ok = value.is_null()
                || value.as_array().is_some_and(|a| {
                    a.iter().all(|v| {
                        v.is_i64()
                            || v.as_str().is_some_and(|t| t.trim().parse::<i64>().is_ok())
                    })
                });
            if !ok {
                return Err(bad("数字数组"));
            }
        } else if key == "rename" {
            let ok = value.is_null()
                || value.is_string()
                || value.as_array().is_some_and(|a| {
                    a.iter().all(|r| {
                        r.is_object()
                            && r.get("from").is_none_or(|v| v.is_string())
                            && r.get("to").is_none_or(|v| v.is_string())
                    })
                });
            if !ok {
                return Err(bad("规则数组或文本"));
            }
        } else if key == "chainSourceFilters" {
            let ok = value.is_null()
                || value.as_object().is_some_and(|m| {
                    m.values().all(|v| v.is_string())
                });
            if !ok {
                return Err(bad("对象（源 id → 过滤器）"));
            }
        } else if key == "clientVersions" {
            let ok = value.is_null()
                || value.as_object().is_some_and(|m| {
                    m.iter().all(|(k, v)| {
                        matches!(
                            k.as_str(),
                            "mihomo" | "singbox" | "stash" | "surge" | "loon" | "qx"
                        ) && v.as_str().is_some_and(|t| parse_client_version(t).is_some())
                    })
                });
            if !ok {
                return Err(
                    "订阅选项 clientVersions 类型无效（应为 {mihomo/singbox/stash/surge/loon/qx: 版本号}）"
                        .into(),
                );
            }
        }
    }
    // lines/sort enums: unknown values used to silently mean
    // "no strategy"; reject at save so typos surface.
    if let Some(lines) = opts.get("lines").and_then(|v| v.as_str()) {
        if !matches!(lines, "" | "direct" | "relay" | "prefer_relay") {
            return Err(format!("订阅选项 lines 取值无效: {lines}"));
        }
    }
    if let Some(sort) = opts.get("sort").and_then(|v| v.as_str()) {
        if !matches!(sort, "" | "name" | "asc" | "desc") {
            return Err(format!("订阅选项 sort 取值无效: {sort}"));
        }
    }
    Ok(())
}

/// Parse a dotted client version ("1.19.36", "v1.12", "3.2.5")
/// into comparable numeric parts. None when malformed.
pub fn parse_client_version(raw: &str) -> Option<Vec<u64>> {
    let t = raw.trim().trim_start_matches(['v', 'V']);
    if t.is_empty() || t.len() > 32 {
        return None;
    }
    let core = t.split(['-', '+', ' ']).next()?;
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut out = Vec::new();
    for part in parts {
        if part.is_empty() || part.len() > 6 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out.push(part.parse::<u64>().ok()?);
    }
    Some(out)
}

/// True when `declared` >= `required` (missing parts count as 0).
pub fn client_version_at_least(declared: &str, required: &str) -> bool {
    let (Some(d), Some(r)) = (parse_client_version(declared), parse_client_version(required))
    else {
        return false;
    };
    for i in 0..d.len().max(r.len()) {
        let dv = d.get(i).copied().unwrap_or(0);
        let rv = r.get(i).copied().unwrap_or(0);
        if dv != rv {
            return dv > rv;
        }
    }
    true
}

/// Declared minimum client version for a format from options
/// `clientVersions`, if the admin pinned one.
pub fn declared_client_version(options_json: &str, format: &str) -> Option<String> {
    let opts: Value = serde_json::from_str(options_json).ok()?;
    let key = match format {
        "clash" => "mihomo",
        "singbox" => "singbox",
        "stash" => "stash",
        "surge" => "surge",
        "loon" => "loon",
        "qx" => "qx",
        _ => return None,
    };
    opts.get("clientVersions")?
        .get(key)?
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| parse_client_version(s).is_some())
}

/// Minimum client version a rendered node set needs for a format,
/// from the features actually emitted (naive in mihomo, sing-box
/// http_client/domain_resolver, Stash dialer-proxy, ...).
/// Returned for preview/response headers so old clients are
/// identifiable instead of silently rejecting the whole profile.
pub fn required_min_client_version(nodes: &[ShareNode], format: &str) -> Option<&'static str> {
    match format {
        "clash" => {
            if nodes.iter().any(|n| n.protocol == "naive") {
                Some("1.19.36")
            } else {
                None
            }
        }
        "singbox" => Some("1.14.0"),
        "stash" => {
            if nodes.iter().any(|n| {
                chain_role(n) == "landing" || !node_chain_target(n).is_empty()
            }) {
                Some("3.2.5")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// (pattern, replacement, flags) rename triples from either the
/// array form or the `regex => replacement` text form. The UI
/// writes `/regex/ => replacement` (rename-rules.tsx): the slash
/// delimiters and trailing flags are stripped here so the rule
/// actually matches (previously the literal `/.../` text was
/// compiled as the pattern and never matched). A non-empty line
/// without a separator is an error (fail closed).
fn rename_pairs(opts: &Value) -> Result<Vec<(String, String, String)>, String> {
    fn normalize(from: &str) -> (String, String) {
        match split_slash_regex(from) {
            Some((pat, flags)) => (pat, flags),
            None => (from.trim().to_string(), String::new()),
        }
    }
    let mut out = Vec::new();
    if let Some(renames) = opts.get("rename").and_then(|v| v.as_array()) {
        for r in renames {
            let from = r.get("from").and_then(|v| v.as_str()).unwrap_or("");
            let to = r.get("to").and_then(|v| v.as_str()).unwrap_or("");
            if !from.trim().is_empty() {
                let (pat, flags) = normalize(from);
                out.push((pat, to.to_string(), flags));
            }
        }
    } else if let Some(rename_str) = opts.get("rename").and_then(|v| v.as_str()) {
        for line in rename_str.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') { continue; }
            // A slash-delimited pattern may itself contain "=>";
            // when the line starts with '/', the separator is the
            // first "=>" after the closing slash+flags.
            let pair = if t.starts_with('/') {
                split_slash_regex_prefix(t).and_then(|(pat, flags, rest)| {
                    rest.trim_start()
                        .strip_prefix("=>")
                        .or_else(|| rest.trim_start().strip_prefix("->"))
                        .map(|to| (pat, flags, to.trim().to_string()))
                })
            } else {
                None
            };
            match pair {
                Some((pat, flags, to)) => out.push((pat, to, flags)),
                None => {
                    let pair = t.split_once("=>").or_else(|| t.split_once("->")).or_else(|| t.split_once('='));
                    match pair {
                        Some((from_raw, to_raw)) if !from_raw.trim().is_empty() => {
                            let (pat, flags) = normalize(from_raw);
                            out.push((pat, to_raw.trim().to_string(), flags));
                        }
                        _ => return Err(format!("rename 规则格式无效: {t}")),
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Parse a leading `/pattern/flags` at the start of `text`,
/// returning (pattern, flags, remainder). Used for rename lines
/// where the replacement follows the literal.
fn split_slash_regex_prefix(text: &str) -> Option<(String, String, &str)> {
    let t = text.trim_start();
    if !t.starts_with('/') {
        return None;
    }
    let bytes = t.as_bytes();
    // Scan for an unescaped closing slash.
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'/' => {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_lowercase() {
                    j += 1;
                }
                if i == 1 {
                    return None;
                }
                return Some((
                    t[1..i].to_string(),
                    t[i + 1..j].to_string(),
                    &t[j..],
                ));
            }
            _ => i += 1,
        }
    }
    None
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

/// Keyword match with word boundaries for ASCII keywords, so
/// "usa" does not match inside another word and "india" does not
/// fire on "indiana"-style substrings. Non-ASCII (Chinese)
/// keywords keep substring semantics.
fn region_keyword_match(haystack_lower: &str, keyword: &str) -> bool {
    let kw = keyword.to_ascii_lowercase();
    if !kw.is_ascii() {
        return haystack_lower.contains(&kw);
    }
    let hay = haystack_lower.as_bytes();
    let needle = kw.as_bytes();
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let boundary = |b: u8| !b.is_ascii_alphanumeric();
    (0..=hay.len() - needle.len()).any(|i| {
        &hay[i..i + needle.len()] == needle
            && (i == 0 || boundary(hay[i - 1]))
            && (i + needle.len() == hay.len() || boundary(hay[i + needle.len()]))
    })
}

pub fn region_info(region: &str, name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let r = region.trim();
    // Strip a leading flag emoji / separators, then match code or name.
    let stripped: String = r.chars().skip_while(|c| !c.is_alphanumeric()).collect();
    let upper = stripped.trim().to_ascii_uppercase();
    let stripped_lower = stripped.to_ascii_lowercase();
    for (code, flag, display, kws) in REGION_TABLE {
        if upper == *code || stripped.trim() == *display {
            return Some((code, flag, display));
        }
        // Code-prefix forms in the region field itself, e.g.
        // "HK-01" / "HK 01" (previously only the name was checked).
        if stripped
            .split(|c: char| !c.is_ascii_alphanumeric())
            .next()
            .is_some_and(|t| t.eq_ignore_ascii_case(code))
            && stripped.trim().len() > code.len()
        {
            return Some((code, flag, display));
        }
        if kws.iter().any(|k| region_keyword_match(&stripped_lower, k)) {
            return Some((code, flag, display));
        }
    }
    // Fall back to recognizing the region from the node name.
    let lower = name.to_ascii_lowercase();
    for (code, flag, display, kws) in REGION_TABLE {
        if kws.iter().any(|k| region_keyword_match(&lower, k)) {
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
    if let Some((pat, flags)) = split_slash_regex(p) {
        let re = compile_flagged_regex(&pat, &flags)?;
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
            .filter_map(|v| {
                v.as_str().map(|s| s.to_string())
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
            })
            .collect()
    }).unwrap_or_default()
}
fn opts_i64_list(opts: &Value, key: &str) -> Vec<i64> {
    opts.get(key).and_then(|v| v.as_array()).map(|a| {
        a.iter().take(MAX_OPTIONS_ARRAY)
            .filter_map(|v| {
                v.as_i64().or_else(|| {
                    v.as_str().and_then(|t| t.trim().parse::<i64>().ok())
                })
            })
            .collect()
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
    let unsupported = || "脚本不受支持：仅支持声明式 filter/map 改名/sort（不执行 JavaScript）；为避免漏筛节点，该订阅/节点组将不下发任何节点（fail-closed），请改用筛选/改名规则或受支持的脚本形态".to_string();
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
    let filter_re = Regex::new(r"\.filter\(\s*\(?\s*\w+\s*\)?\s*=>\s*(!?)\s*/((?:[^/\\]|\\.)+)/([a-z]*)\.test\(\s*\w+\.name\s*\)\s*\)").unwrap();
    let filters: Vec<_> = filter_re.captures_iter(s).collect();
    if s.matches(".filter(").count() != filters.len() {
        return Err(unsupported());
    }
    for cap in &filters {
        compile_flagged_regex(&cap[2], &cap[3])
            .map_err(|_| "脚本筛选正则无效".to_string())?;
    }
    let replace_lit_re = Regex::new(r#"\.name\s*=\s*\w+\.name\.replace\(\s*"([^"]*)"\s*,\s*"([^"]*)"\s*\)"#).unwrap();
    let replace_re_re = Regex::new(r#"\.name\s*=\s*\w+\.name\.replace\(\s*/((?:[^/\\]|\\.)+)/([a-z]*)\s*,\s*"([^"]*)"\s*\)"#).unwrap();
    let lit_count = replace_lit_re.captures_iter(s).count();
    let re_caps: Vec<_> = replace_re_re.captures_iter(s).collect();
    for cap in &re_caps {
        compile_flagged_regex(&cap[1], &cap[2])
            .map_err(|_| "脚本改名正则无效".to_string())?;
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
    // filter (flags honoured: i = case-insensitive)
    for cap in Regex::new(r"\.filter\(\s*\(?\s*\w+\s*\)?\s*=>\s*(!?)\s*/((?:[^/\\]|\\.)+)/([a-z]*)\.test\(\s*\w+\.name\s*\)\s*\)")
        .unwrap().captures_iter(s) {
        let neg = &cap[1] == "!";
        let re = compile_flagged_regex(&cap[2], &cap[3])
            .map_err(|_| "脚本筛选正则无效".to_string())?;
        work.retain(|n| re.is_match(&n.name) != neg);
    }
    // map replace literal: JS string replace replaces the FIRST
    // occurrence only; expansion is bounded to the name cap.
    for cap in Regex::new(r#"\.name\s*=\s*\w+\.name\.replace\(\s*"([^"]*)"\s*,\s*"([^"]*)"\s*\)"#)
        .unwrap().captures_iter(s) {
        let (from, to) = (cap[1].to_string(), cap[2].to_string());
        if !from.is_empty() {
            for n in work.iter_mut() {
                n.name = bounded_literal_replace(&n.name, &from, &to, MAX_NODE_NAME_BYTES);
            }
        }
    }
    // map replace regex: `g` = all matches, without it first only;
    // `i` = case-insensitive. Bounded expansion (no GB copy).
    for cap in Regex::new(r#"\.name\s*=\s*\w+\.name\.replace\(\s*/((?:[^/\\]|\\.)+)/([a-z]*)\s*,\s*"([^"]*)"\s*\)"#)
        .unwrap().captures_iter(s) {
        let re = compile_flagged_regex(&cap[1], &cap[2])
            .map_err(|_| "脚本改名正则无效".to_string())?;
        let all = cap[2].contains('g');
        let to = cap[3].to_string();
        for n in work.iter_mut() {
            n.name = bounded_regex_replace(&re, &n.name, &to, all, MAX_NODE_NAME_BYTES);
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
    // Explicit direct/relay selection (node groups). Remote
    // subscription-source nodes are selected as a whole source
    // (sourceIds at fetch time), never by directIds: a fetched
    // source node's direct line is kept, otherwise 指定节点 mode
    // silently dropped every source node. Relay clones still
    // need their relay id picked.
    if opts_bool(&opts, "explicitLines") {
        let direct_ids: HashSet<i64> = opts_i64_list(&opts, "directIds").into_iter().collect();
        let relay_ids: HashSet<i64> = opts_i64_list(&opts, "relayIds").into_iter().collect();
        nodes.retain(|n| {
            if node_meta_str(n, "_line") == "relay" {
                relay_ids.contains(&node_meta_i64(n, "_relayId"))
            } else {
                direct_ids.contains(&n.id) || node_meta_i64(n, "_sourceId") > 0
            }
        });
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
    // Lines strategy runs AFTER region/protocol/include/exclude
    // filtering: prefer_relay used to drop the direct line first,
    // so when the relay line was then filtered out the node
    // vanished entirely instead of falling back to direct.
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
    for (from, to, flags) in rename_pairs(&opts)? {
        let re = compile_flagged_regex(&from, &flags)
            .map_err(|e| format!("rename {e}"))?;
        for n in nodes.iter_mut() {
            n.name = bounded_regex_replace(&re, &n.name, &to, true, MAX_NODE_NAME_BYTES);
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
        // Stable keys are id|relay|line; legacy keys appended
        // server|port|original, so also index by that prefix.
        let mut rank: HashMap<String, usize> = HashMap::new();
        for (i, k) in order.into_iter().enumerate() {
            rank.entry(k.clone()).or_insert(i);
            let prefix: Vec<&str> = k.split('|').take(3).collect();
            if prefix.len() == 3 {
                rank.entry(prefix.join("|")).or_insert(i);
            }
        }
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
    /// Group names defined by an enclosing template profile:
    /// dialer-proxy / detour / underlying-proxy may reference
    /// them even though this render does not emit the group.
    extra_targets: HashSet<String>,
    /// Names a rendered node must not take because an enclosing
    /// template already defines them (its groups, and for Surge
    /// its [WireGuard ...] sections): a node sharing the name
    /// would shadow the group in member/rule lines, so it is
    /// suffixed instead.
    reserved_names: HashSet<String>,
    /// Template group names that are unsafe as a chain relay
    /// conduit (they can select DIRECT/direct/PASS/COMPATIBLE, a
    /// provider/include-all expansion, or a non-relay node): a
    /// landing dialing one would dial direct or through an
    /// ordinary node, so it skips instead.
    unsafe_dialer_targets: HashSet<String>,
    /// Admin-declared client versions (options.clientVersions),
    /// keyed by format name. Features needing a newer client skip
    /// with a reason instead of breaking the whole profile on an
    /// old core (unknown proxy type rejects everything).
    declared_versions: HashMap<String, String>,
}

impl PipelineCtx {
    fn declared_version(&self, format: &str) -> Option<&str> {
        self.declared_versions.get(format).map(|v| v.as_str())
    }
    /// Some(reason) when a declared version is below `required`.
    fn version_gate(&self, format: &str, required: &str, feature: &str) -> Option<String> {
        let declared = self.declared_version(format)?;
        if client_version_at_least(declared, required) {
            None
        } else {
            Some(format!(
                "{feature} requires {format} >= {required} (declared {declared})"
            ))
        }
    }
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
        extra_targets: HashSet::new(),
        reserved_names: HashSet::new(),
        unsafe_dialer_targets: HashSet::new(),
        declared_versions: ["clash", "singbox", "stash", "surge", "loon", "qx"]
            .into_iter()
            .filter_map(|fmt| {
                declared_client_version(options_json, fmt).map(|v| (fmt.to_string(), v))
            })
            .collect(),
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

/// WireGuard pre-shared key from whichever alias stored it
/// (canonical camelCase, clash/sing-box spellings, import forms).
/// Every format reads through here so an alias-only node does not
/// silently lose its PSK in some formats but not others.
fn wg_psk(n: &ShareNode) -> Option<&str> {
    value_str(
        &n.settings,
        &[
            "preSharedKey",
            "presharedKey",
            "peerPreSharedKey",
            "pre-shared-key",
            "preshared-key",
            "peer-pre-shared-key",
            "pre_shared_key",
            "presharedkey",
            "psk",
        ],
    )
}

/// WireGuard persistent-keepalive seconds from whichever alias
/// stored it. Negative values are not a valid interval and are
/// dropped rather than emitted into a client config.
fn wg_keepalive(n: &ShareNode) -> Option<i64> {
    value_i64(
        &n.settings,
        &[
            "keepalive",
            "keepAlive",
            "persistentKeepalive",
            "persistentKeepaliveInterval",
            "persistent-keepalive",
            "persistent_keepalive_interval",
            "persistent_keepalive",
        ],
    )
    .filter(|v| *v >= 0)
}

/// WireGuard MTU from whichever alias stored it (string values
/// included, via value_i64).
fn wg_mtu(n: &ShareNode) -> Option<i64> {
    value_i64(&n.settings, &["mtu", "MTU"]).filter(|v| *v > 0)
}

/// One CIDR entry (`addr/prefix`, prefix in range for the family).
fn valid_cidr(s: &str) -> bool {
    match s.trim().split_once('/') {
        Some((addr, prefix)) => {
            let Ok(ip) = addr.trim().parse::<std::net::IpAddr>() else {
                return false;
            };
            let max = if ip.is_ipv6() { 128 } else { 32 };
            prefix.trim().parse::<u32>().is_ok_and(|p| p <= max)
        }
        None => false,
    }
}

/// Why a WireGuard node cannot be emitted at all: a tunnel
/// address, allowed-ips entry or DNS server that is not a plain
/// IP/CIDR. These values are spliced into Surge/Loon section and
/// peer lines, so anything else (newlines above all) is config
/// injection, and even in YAML/JSON it makes the client reject
/// the profile. The offending value is never echoed back.
fn wg_invalid_reason(n: &ShareNode) -> Option<&'static str> {
    // Raw peerAddress: wg_client_addresses filters invalid parts
    // and falls back to a default, which would silently renumber
    // the client instead of skipping the broken node.
    for key in ["peerAddress", "peer-address", "peer_address"] {
        let raw: Vec<String> = match n.settings.get(key) {
            Some(Value::String(v)) => vec![v.clone()],
            Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            _ => vec![],
        };
        for v in raw {
            for part in v.split(',') {
                let part = part.trim();
                if !part.is_empty() && !valid_cidr(part) && part.parse::<std::net::IpAddr>().is_err() {
                    return Some("wireguard tunnel address invalid");
                }
            }
        }
    }
    if wg_client_addresses(n).iter().any(|a| !valid_cidr(a)) {
        return Some("wireguard tunnel address invalid");
    }
    if wg_allowed_ips_invalid(n)
        || wg_allowed_ips(n)
            .iter()
            .any(|a| !valid_cidr(a) && a.trim().parse::<std::net::IpAddr>().is_err())
    {
        return Some("wireguard allowed-ips invalid");
    }
    if wg_dns_invalid(n)
        || wg_dns_list(n)
            .iter()
            .any(|d| d.trim().parse::<std::net::IpAddr>().is_err())
    {
        return Some("wireguard dns invalid");
    }
    None
}

/// ShadowTLS version no client here speaks (only v2/v3 exist in
/// mihomo / sing-box / Surge / Loon / share links): the node must
/// skip with a comment instead of emitting the bogus version or
/// degrading to plain. Garbage (`"x"`, `true`, `2.5`) and
/// conflicting aliases count too: the params reader defaults
/// those to v3, so checking only the parsed version let them
/// render as a v3 node the server does not speak. Returns the
/// display form for the skip comment.
fn shadowtls_invalid_version(n: &ShareNode) -> Option<String> {
    if !shadowtls_version_invalid(n) {
        return None;
    }
    match shadowtls_wrapper_params(n) {
        Some((_, _, version)) if !matches!(version, 2 | 3) => {
            Some(version.to_string())
        }
        _ => Some("invalid".to_string()),
    }
}

fn chain_active(nodes: &[ShareNode]) -> bool {
    nodes.iter().any(|n| chain_role(n) == "landing")
        && nodes.iter().any(|n| chain_role(n) == "relay")
}

/// Why a chain landing must skip in a dialer-capable format, if
/// so. A landing must never dial direct: when the relay role is
/// absent (never configured, or every relay was filtered out of
/// the node set) the landing skips with a comment in every
/// format instead of emitting as an ordinary direct node. A
/// stored dialer/detour that overrides the chain relay group
/// with DIRECT (or PASS/COMPATIBLE/...) or an ordinary
/// non-relay node/group likewise skips; only a relay node, the
/// 中转节点 group, or a template group proven to resolve solely
/// to relay nodes may carry a landing. Relay nodes filtered by
/// a format's own skip rules are caught by each renderer's
/// dialer emit-set closure (the 中转节点 group then has no
/// emitted relay and the landing is removed, never redirected).
fn landing_skip_reason(
    nodes: &[ShareNode],
    n: &ShareNode,
    ctx: &PipelineCtx,
) -> Option<String> {
    if chain_role(n) != "landing" {
        return None;
    }
    if !nodes.iter().any(|m| chain_role(m) == "relay") {
        return Some(
            "chain landing has no relay node; not dialed direct".to_string(),
        );
    }
    // Relay names that unambiguously name a relay node (a relay
    // sharing its display name with another node cannot be
    // proven to be the dialer target).
    let mut name_counts: HashMap<&str, usize> = HashMap::new();
    for m in nodes {
        *name_counts.entry(m.name.trim()).or_default() += 1;
    }
    let relay_names: HashSet<&str> = nodes
        .iter()
        .filter(|m| chain_role(m) == "relay")
        .map(|m| m.name.trim())
        .filter(|name| name_counts.get(name).copied().unwrap_or(0) == 1)
        .collect();
    let mut targets: Vec<&str> = Vec::new();
    for t in [node_dialer_proxy(n), node_detour(n)] {
        if !t.is_empty() && !targets.contains(&t) {
            targets.push(t);
        }
    }
    if targets.is_empty() {
        if ctx.unsafe_dialer_targets.contains("中转节点") {
            return Some(
                "chain relay group can select DIRECT or a non-relay node; landing not dialed direct"
                    .to_string(),
            );
        }
        return None;
    }
    for target in targets {
        if matches!(
            target,
            "DIRECT" | "direct" | "PASS" | "COMPATIBLE" | "REJECT"
                | "REJECT-DROP" | "block"
        ) {
            return Some(format!(
                "chain landing stored dialer '{target}' overrides the relay group; not dialed direct"
            ));
        }
        if ctx.unsafe_dialer_targets.contains(target) {
            return Some(format!(
                "chain landing dialer group '{target}' can select DIRECT or a non-relay node; not dialed direct"
            ));
        }
        if target == "中转节点" || relay_names.contains(target) {
            continue;
        }
        // A template group not proven unsafe resolves solely to
        // relay nodes (see template_unsafe_dialer_targets).
        if ctx.extra_targets.contains(target) {
            continue;
        }
        return Some(format!(
            "chain landing stored dialer '{target}' is not a relay node; not dialed through an ordinary node"
        ));
    }
    None
}

/// One template group as a potential chain relay conduit.
struct TemplateGroupInfo {
    members: Vec<String>,
    /// Provider (`use:` / policy-path) or include-all expansion:
    /// membership is not enumerable here, so it can always
    /// select something that is not a relay node.
    opaque: bool,
}

/// Template group names that must not carry a chain landing:
/// the group (transitively) can select DIRECT/direct/PASS/
/// COMPATIBLE/REJECT/block, expands through a provider or
/// include-all, is empty/cyclic, or contains any member that is
/// not unambiguously a relay node. Stripping DIRECT and
/// re-checking emptiness would still leave a select group the
/// user can switch to DIRECT, so the landing skips instead.
fn template_unsafe_dialer_targets(
    groups: &HashMap<String, TemplateGroupInfo>,
    nodes: &[ShareNode],
) -> HashSet<String> {
    let mut name_counts: HashMap<&str, usize> = HashMap::new();
    for m in nodes {
        *name_counts.entry(m.name.trim()).or_default() += 1;
    }
    let relay_names: HashSet<&str> = nodes
        .iter()
        .filter(|m| chain_role(m) == "relay")
        .map(|m| m.name.trim())
        .filter(|name| name_counts.get(name).copied().unwrap_or(0) == 1)
        .collect();
    fn group_unsafe(
        groups: &HashMap<String, TemplateGroupInfo>,
        relay_names: &HashSet<&str>,
        name: &str,
        seen: &mut HashSet<String>,
    ) -> bool {
        if !seen.insert(name.to_string()) {
            return true;
        }
        let Some(info) = groups.get(name) else {
            return true;
        };
        if info.opaque || info.members.is_empty() {
            return true;
        }
        info.members.iter().any(|member| {
            let member = member.trim();
            if matches!(
                member,
                "DIRECT" | "direct" | "PASS" | "COMPATIBLE" | "REJECT"
                    | "REJECT-DROP" | "block" | "{all}"
            ) {
                return true;
            }
            if groups.contains_key(member) {
                return group_unsafe(groups, relay_names, member, seen);
            }
            !relay_names.contains(member)
        })
    }
    groups
        .keys()
        .filter(|name| {
            group_unsafe(groups, &relay_names, name, &mut HashSet::new())
        })
        .cloned()
        .collect()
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


/// Names that reach themselves through the dialer graph
/// (proxy -> dialer/detour/underlying target, group -> member).
/// A proxy dialing a group that (transitively) contains itself
/// is a cycle just like A->B->A: the group can select the proxy
/// itself and the client loops or rejects the profile. Only
/// `candidates` (proxies, not groups) are reported.
fn names_in_dialer_cycle(
    edges: &HashMap<String, Vec<String>>,
    candidates: &[String],
) -> HashSet<String> {
    let mut in_cycle: HashSet<String> = HashSet::new();
    for start in candidates {
        let mut stack: Vec<String> =
            edges.get(start).cloned().unwrap_or_default();
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(cur) = stack.pop() {
            if &cur == start {
                in_cycle.insert(start.clone());
                break;
            }
            if seen.insert(cur.clone()) {
                if let Some(next) = edges.get(&cur) {
                    stack.extend(next.iter().cloned());
                }
            }
        }
    }
    in_cycle
}

/// Group names a dialer-proxy/detour/underlying-proxy target
/// may name in this document: exactly the groups the renderer
/// emits (plus template groups and the direct/block policy).
/// 落地节点/中转节点 exist only when chain rendering is on
/// AND an emitted node carries the role — whitelisting them
/// on role presence alone (rules/region on, chain off: a
/// relay-only or landing-only set) let a stored dialer point
/// at a group the document never defines, and the client
/// rejected the whole profile.
fn dialer_group_whitelist(
    ctx: &PipelineCtx,
    nodes: &[ShareNode],
    names: &[String],
    chain: bool,
    direct: &[&str],
) -> HashSet<String> {
    let mut whitelist: HashSet<String> =
        direct.iter().map(|d| d.to_string()).collect();
    whitelist.extend(ctx.extra_targets.iter().cloned());
    if ctx.rules || ctx.region_groups || chain {
        whitelist.insert(MAIN_GROUP.to_string());
        whitelist.insert("自动选择".to_string());
        if ctx.rules || ctx.region_groups {
            for (region, _) in region_group_map(nodes, names, ctx) {
                whitelist.insert(region);
            }
        }
        if ctx.rules {
            let regions = region_group_map(nodes, names, ctx);
            for sg in pipeline_service_groups(ctx, &regions) {
                if let Some(name) = sg["name"].as_str() {
                    whitelist.insert(name.to_string());
                }
            }
        }
        if chain && nodes.iter().any(|n| chain_role(n) == "landing") {
            whitelist.insert("落地节点".to_string());
        }
        if chain && nodes.iter().any(|n| chain_role(n) == "relay") {
            whitelist.insert("中转节点".to_string());
        }
    } else {
        whitelist.insert("Proxy".to_string());
    }
    whitelist
}

/// Group -> members for the groups the pipeline renderers emit
/// themselves, mirroring the final document, for dialer-cycle
/// detection. Template-defined groups are handled at template
/// merge time, where their membership is known.
fn pipeline_group_members(
    nodes: &[ShareNode],
    names: &[String],
    ctx: &PipelineCtx,
    chain: bool,
) -> HashMap<String, Vec<String>> {
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    if ctx.rules || ctx.region_groups || chain {
        let regions = region_group_map(nodes, names, ctx);
        let visible = visible_names(nodes, names, ctx);
        let mut main_members: Vec<String> = Vec::new();
        if chain && nodes.iter().any(|n| chain_role(n) == "landing") {
            main_members.push("落地节点".into());
        }
        main_members.push("自动选择".into());
        if ctx.rules || ctx.region_groups {
            for (region, _) in &regions {
                main_members.push(region.clone());
            }
        }
        main_members.extend(visible.iter().cloned());
        main_members.push("DIRECT".into());
        groups.insert(MAIN_GROUP.to_string(), main_members);
        groups.insert(
            "自动选择".into(),
            if visible.is_empty() {
                vec!["DIRECT".into()]
            } else {
                visible
            },
        );
        if chain {
            let landing = role_names(nodes, names, "landing");
            if !landing.is_empty() {
                groups.insert("落地节点".into(), landing);
            }
            let relay = role_names(nodes, names, "relay");
            if !relay.is_empty() {
                groups.insert("中转节点".into(), relay);
            }
        }
        if ctx.rules || ctx.region_groups {
            for (region, members) in &regions {
                groups.insert(region.clone(), members.clone());
            }
        }
        if ctx.rules {
            for sg in pipeline_service_groups(ctx, &regions) {
                if let Some(name) = sg["name"].as_str() {
                    let members: Vec<String> = sg["members"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|m| m.as_str().map(|x| x.to_string()))
                        .collect();
                    groups.insert(name.to_string(), members);
                }
            }
        }
    } else {
        groups.insert(
            "Proxy".into(),
            if names.is_empty() {
                vec!["DIRECT".into()]
            } else {
                names.to_vec()
            },
        );
    }
    groups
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

/// Per-format preview report derived from the actual rendered
/// bodies, so preview can never disagree with delivery: for
/// each format, the emitted (deduped) node names and the
/// skipped nodes with the renderer's own skip reason where it
/// writes one (JSON formats skip silently; those get a generic
/// reason naming the format).
pub fn preview_format_report(nodes: &[ShareNode], options_json: &str) -> Value {
    let ctx = pipeline_ctx(options_json, None);
    let mut out = serde_json::Map::new();
    for format in ["clash", "stash", "singbox", "surge", "loon", "qx", "base64", "shadowrocket"] {
        let (body, _) = render_with_ctx(nodes, format, None, None, None, &ctx);
        let mut emitted: Vec<String> = Vec::new();
        let mut reasons: HashMap<String, String> = HashMap::new();
        let text = if format == "base64" {
            general_purpose::STANDARD
                .decode(body.trim())
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default()
        } else {
            body.clone()
        };
        for line in text.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix('#') {
                if let Some((name, reason)) = rest.trim().split_once(" skipped:") {
                    reasons.insert(name.trim().to_string(), reason.trim().to_string());
                }
            }
        }
        match format {
            // Shadowrocket with rules/region/chain renders a
            // Clash-style profile; parse it like clash.
            "clash" | "stash" | "shadowrocket"
                if format != "shadowrocket"
                    || ctx.rules
                    || ctx.region_groups
                    || chain_active(nodes) =>
            {
                if let Ok(doc) = serde_yaml::from_str::<Value>(&body) {
                    if let Some(proxies) = doc.get("proxies").and_then(|v| v.as_array()) {
                        for proxy in proxies {
                            if let Some(name) = proxy.get("name").and_then(|v| v.as_str()) {
                                if !ctx.info_names.iter().any(|i| i == name) {
                                    emitted.push(name.to_string());
                                }
                            }
                        }
                    }
                }
            }
            "singbox" => {
                if let Ok(doc) = serde_json::from_str::<Value>(&body) {
                    for key in ["outbounds", "endpoints"] {
                        if let Some(items) = doc.get(key).and_then(|v| v.as_array()) {
                            for item in items {
                                let ty = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                if matches!(ty, "selector" | "urltest" | "direct" | "block") {
                                    continue;
                                }
                                if let Some(tag) = item.get("tag").and_then(|v| v.as_str()) {
                                    if !ctx.info_names.iter().any(|i| i == tag)
                                        && !tag.ends_with("-shadowtls")
                                    {
                                        emitted.push(tag.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "surge" | "loon" => {
                let mut in_proxy = format == "loon";
                for line in text.lines() {
                    let t = line.trim();
                    if t.starts_with('[') {
                        in_proxy = t.eq_ignore_ascii_case("[Proxy]");
                        continue;
                    }
                    if in_proxy && !t.is_empty() && !t.starts_with('#') {
                        if let Some((name, _)) = t.split_once('=') {
                            let name = name.trim().to_string();
                            if !ctx.info_names.iter().any(|i| i == &name) {
                                emitted.push(name);
                            }
                        }
                    }
                }
            }
            "qx" => {
                for line in text.lines() {
                    if let Some(pos) = line.rfind("tag=") {
                        let name = line[pos + 4..].trim().trim_end_matches(',').to_string();
                        if !ctx.info_names.iter().any(|i| i == &name) {
                            emitted.push(name);
                        }
                    }
                }
            }
            _ => {
                for line in text.lines() {
                    let t = line.trim();
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    if let Some((_, frag)) = t.rsplit_once('#') {
                        let name = urlencoding::decode(frag)
                            .map(|c| c.into_owned())
                            .unwrap_or_else(|_| frag.to_string());
                        if !ctx.info_names.iter().any(|i| i == &name) {
                            emitted.push(name);
                        }
                    }
                }
            }
        }
        // Skipped = collected nodes whose (deduped) name is not
        // emitted; match by base name so dedupe suffixes count.
        let mut skipped: Vec<Value> = Vec::new();
        for n in nodes {
            let base = n.name.trim();
            let is_emitted = emitted.iter().any(|e| {
                e == base
                    || e.strip_prefix(base)
                        .is_some_and(|rest| rest.starts_with(" #"))
            });
            if !is_emitted {
                let reason = reasons
                    .get(base)
                    .cloned()
                    .unwrap_or_else(|| format!("cannot be expressed in {format}"));
                skipped.push(json!({"name": base, "reason": reason}));
            }
        }
        out.insert(
            format.to_string(),
            json!({"emitted": emitted, "skipped": skipped}),
        );
    }
    Value::Object(out)
}

/// Conflicting stored spellings no format can carry both of:
/// SNI vs serverNames, cert-pin aliases, ShadowTLS
/// password/host representations. `label` names the format.
fn common_conflict_reason(n: &ShareNode, label: &str) -> Option<String> {
    // One security-layer gate for every format: unknown
    // security.type, tls/reality/ECH on an arm that does not
    // emit that field, malformed restls/jls/trojan-ss wrappers.
    let format = match label {
        "mihomo" => "mihomo",
        "Stash" => "stash",
        "sing-box" => "sing-box",
        "Surge" => "surge",
        "Loon" => "loon",
        "Quantumult X" => "qx",
        _ => "share",
    };
    if let Some(reason) = security_layer_skip_reason(n, format) {
        return Some(reason);
    }
    if ss_orphan_multiplex_opts(n) {
        return Some(format!(
            "shadowsocks multiplexOpts without multiplex cannot be expressed in {label}"
        ));
    }
    if node_multiplex_invalid(n) {
        return Some(format!(
            "multiplex options invalid or conflicting cannot be expressed in {label}"
        ));
    }
    if node_sni_invalid(n) {
        return Some(format!(
            "SNI/serverNames invalid or conflicting cannot be expressed in {label}"
        ));
    }
    if node_cert_fingerprint_invalid(n) {
        return Some(format!(
            "certificate pin invalid or conflicting cannot be expressed in {label}"
        ));
    }
    // Pin kinds are not interchangeable: the whole-certificate
    // SHA-256 and the SPKI SHA-256 hash different bytes, and
    // re-encoding one into the other's field pins nothing real.
    // A node carrying only the kind this format cannot spell
    // skips with the reason instead. (Both kinds present: each
    // format emits its own; Loon spells both, sing-box naive
    // trusts a stored certificate PEM instead of a pin.)
    {
        let whole = node_cert_fingerprint_owned(n);
        let spki = node_cert_public_key_fingerprints_owned(n);
        match format {
            "sing-box" => {
                if n.protocol == "naive" {
                    let has_cert = n
                        .security
                        .get("certificate")
                        .is_some_and(|v| !v.is_null())
                        || n.security
                            .get("certificatePath")
                            .and_then(|v| v.as_str())
                            .is_some_and(|v| !v.trim().is_empty())
                        || n.security
                            .get("selfCertPem")
                            .and_then(|v| v.as_str())
                            .is_some_and(|v| v.contains("BEGIN CERTIFICATE"));
                    if (!whole.is_empty() || !spki.is_empty()) && !has_cert {
                        return Some(
                            "certificate pin cannot be expressed in sing-box naive (no pin field; needs a trusted certificate)"
                                .to_string(),
                        );
                    }
                } else if !whole.is_empty() && spki.is_empty() {
                    return Some(
                        "whole-certificate SHA-256 pin cannot be expressed in sing-box (certificate_public_key_sha256 needs the SPKI pin)"
                            .to_string(),
                    );
                }
            }
            // Loon and QX spell both pin kinds
            // (tls-cert-sha256 / tls-pubkey-sha256).
            "loon" | "qx" => {}
            _ => {
                if whole.is_empty() && !spki.is_empty() {
                    return Some(format!(
                        "certificate public-key (SPKI) pin cannot be expressed in {label} (needs the whole-certificate SHA-256 pin)"
                    ));
                }
            }
        }
    }
    // Reality spiderX: only Xray-shaped outputs (share URI,
    // chain outbound) carry a non-default spx; mihomo/sing-box/
    // text formats have no such field, so a stored non-default
    // value skips with the reason instead of silently crawling
    // "/" instead.
    if node_is_reality(n) && node_spider_x_non_default(n) && format != "share" {
        return Some(format!(
            "reality spiderX (spx) cannot be expressed in {label}"
        ));
    }
    if node_fingerprint_invalid(n) {
        return Some(format!(
            "fingerprint invalid or conflicting cannot be expressed in {label}"
        ));
    }
    if n.protocol == "naive" && naive_extra_headers_invalid(n) {
        return Some(format!(
            "naive extraHeaders invalid or conflicting cannot be expressed in {label}"
        ));
    }
    if shadowtls_params_conflict(n) {
        return Some(format!(
            "shadow-tls password/host spellings conflict cannot be expressed in {label}"
        ));
    }
    None
}

fn render_with_ctx(
    nodes: &[ShareNode],
    format: &str,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
) -> (String, &'static str) {
    // Stored protocol case/alias variants (`VLESS`, `hy2`,
    // `ss`) render as their canonical protocol in every format
    // instead of falling into unknown-protocol skips.
    let normalized: Vec<ShareNode>;
    let nodes: &[ShareNode] =
        if nodes.iter().any(|n| normalize_protocol(&n.protocol) != n.protocol) {
            normalized = nodes
                .iter()
                .map(|n| {
                    let mut n = n.clone();
                    n.protocol = normalize_protocol(&n.protocol);
                    n
                })
                .collect();
            &normalized
        } else {
            nodes
        };
    match format {
        "clash" => (render_clash_yaml_ctx(nodes, uuid_override, pwd_override, username_override, ctx, false), "text/yaml; charset=utf-8"),
        // Stash: nodes only (frontend copy), no builtin rules/chain.
        // Its YAML dialect differs from mihomo (cert-pin key,
        // naive support, no smux/dialer-proxy), so the renderer
        // gets the format distinction explicitly.
        "stash" => {
            let mut plain = ctx.clone();
            plain.rules = false; plain.region_groups = false;
            (render_clash_yaml_ctx(nodes, uuid_override, pwd_override, username_override, &plain, true), "text/yaml; charset=utf-8")
        }
        "singbox" => (render_singbox_json_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "application/json; charset=utf-8"),
        "surge" => (render_surge_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "text/plain; charset=utf-8"),
        "loon" => (render_loon_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "text/plain; charset=utf-8"),
        "qx" => (render_qx_ctx(nodes, uuid_override, pwd_override, username_override, ctx), "text/plain; charset=utf-8"),
        "shadowrocket" if ctx.rules || ctx.region_groups || chain_active(nodes) => {
            // Shadowrocket takes a full Clash-style profile for rules.
            (render_clash_yaml_ctx(nodes, uuid_override, pwd_override, username_override, ctx, false), "text/yaml; charset=utf-8")
        }
        "shadowrocket" => {
            let lines = uri_subscription_lines(nodes, uuid_override, pwd_override, username_override, ctx);
            (lines.join("\n"), "text/plain; charset=utf-8")
        }
        _ => {
            let lines = uri_subscription_lines(nodes, uuid_override, pwd_override, username_override, ctx);
            (general_purpose::STANDARD.encode(lines.join("\n")), "text/plain; charset=utf-8")
        }
    }
}

/// Skip comment for a decryption-only VLESS Encryption node, in
/// the same `# NAME skipped: ...` shape the text formats use.
/// Control characters (newlines above all) in the name become
/// spaces so the comment stays one line and cannot inject extra
/// YAML / URI-list lines.
/// `# NAME skipped: reason` comment for formats with a comment
/// syntax (clash YAML, text formats, URI lists). The name is
/// control-character scrubbed so it cannot inject extra lines.
fn skipped_comment(name: &str, reason: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean_reason: String = reason
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("# {} skipped: {}", clean.trim(), clean_reason.trim())
}

fn vless_encryption_missing_client_comment(node: &ShareNode) -> String {
    let raw = if node.name.trim().is_empty() {
        format!("{}:{}", node.server, node.port)
    } else {
        node.name.clone()
    };
    let name: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!(
        "# {} skipped: vless encryption client string missing (decryption-only node)",
        name.trim()
    )
}

/// URI-list subscription lines (base64 / plain Shadowrocket):
/// info placeholders, then one share URI per node. A
/// decryption-only VLESS Encryption node has no usable URI, so it
/// is skipped with a `#` comment line (ignored by clients) rather
/// than degrading to plain VLESS or vanishing silently.
fn uri_subscription_lines(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
) -> Vec<String> {
    // Dedupe display names (duplicate names make clients merge /
    // drop nodes and dialerProxy references ambiguous) and sync
    // stored dialer/detour references to the deduped name of the
    // first node carrying the referenced original name.
    let deduped_names = unique_names(nodes, &ctx.info_names, &ctx.reserved_names);
    let mut first_name_for: HashMap<String, String> = HashMap::new();
    for (n, deduped) in nodes.iter().zip(deduped_names.iter()) {
        first_name_for
            .entry(n.name.trim().to_string())
            .or_insert_with(|| deduped.clone());
    }
    let owned_nodes: Vec<ShareNode> = nodes
        .iter()
        .zip(deduped_names.iter())
        .map(|(n, deduped)| {
            let mut node = n.clone();
            node.name = deduped.clone();
            if let Some(settings) = node.settings.as_object_mut() {
                for key in ["dialerProxy", "dialer-proxy", "dialer_proxy", "detour"] {
                    if let Some(target) = settings
                        .get(key)
                        .and_then(|v| v.as_str())
                        .map(|v| v.trim().to_string())
                    {
                        if let Some(mapped) = first_name_for.get(&target) {
                            settings.insert(key.into(), json!(mapped));
                        }
                    }
                }
            }
            node
        })
        .collect();
    let nodes: &[ShareNode] = &owned_nodes;
    let mut lines: Vec<String> = ctx.info_names.iter().map(|n| info_share_uri(n)).collect();
    // First pass: which nodes have a usable URI at all. A chain
    // landing has no URI form (it would dial direct), and a
    // dialer-proxy/detour target must be in the emitted set;
    // both skip with a comment, cascading to dependents.
    let mut emitted: Vec<bool> = nodes
        .iter()
        .map(|n| {
            !node_vless_encryption_missing_client(n)
                && shadowtls_invalid_version(n).is_none()
                // A landing has no URI form whether or not a
                // relay role exists: with no relay it must skip
                // here, never emit as a direct link.
                && chain_role(n) != "landing"
                && build_share_uri(n, uuid_override, pwd_override, username_override)
                    .is_some()
        })
        .collect();
    // Dialer/detour closure: a target outside the emitted set
    // and any cycle (self-loop, A->B->A, A->B->C->B — previously
    // only self/missing were caught, so a mutual pair was handed
    // out and clients rejected/looped the whole list) skip the
    // node, cascading to dependents. A share URI carries both
    // dialerProxy and detour, so both are edges here.
    let mut dialer_skip_reason: HashMap<usize, String> = HashMap::new();
    loop {
        let names: HashSet<&str> = nodes
            .iter()
            .zip(emitted.iter())
            .filter(|(_, e)| **e)
            .map(|(n, _)| n.name.trim())
            .collect();
        let edges: Vec<Vec<usize>> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                if !emitted[i] {
                    return Vec::new();
                }
                let mut targets: Vec<&str> = Vec::new();
                for t in [node_dialer_proxy(n), node_detour(n)] {
                    if !t.is_empty()
                        && !matches!(t, "DIRECT" | "direct")
                        && !targets.contains(&t)
                    {
                        targets.push(t);
                    }
                }
                nodes
                    .iter()
                    .enumerate()
                    .filter(|(j, m)| emitted[*j] && targets.contains(&m.name.trim()))
                    .map(|(j, _)| j)
                    .collect()
            })
            .collect();
        let mut changed = false;
        for (i, n) in nodes.iter().enumerate() {
            if !emitted[i] {
                continue;
            }
            let mut targets: Vec<&str> = Vec::new();
            for t in [node_dialer_proxy(n), node_detour(n)] {
                if !t.is_empty()
                    && !matches!(t, "DIRECT" | "direct")
                    && !targets.contains(&t)
                {
                    targets.push(t);
                }
            }
            if let Some(missing) =
                targets.iter().find(|t| !names.contains(**t))
            {
                emitted[i] = false;
                dialer_skip_reason.insert(
                    i,
                    format!(
                        "dialer-proxy/detour '{missing}' is not in the emitted set"
                    ),
                );
                changed = true;
                continue;
            }
            // In a cycle iff i reaches itself through >=1 edge.
            let mut stack: Vec<usize> = edges[i].clone();
            let mut seen: HashSet<usize> = HashSet::new();
            let mut in_cycle = false;
            while let Some(cur) = stack.pop() {
                if cur == i {
                    in_cycle = true;
                    break;
                }
                if seen.insert(cur) {
                    stack.extend(edges[cur].iter().copied());
                }
            }
            if in_cycle {
                emitted[i] = false;
                dialer_skip_reason
                    .insert(i, "dialer-proxy/detour cycle".to_string());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for (idx, (n, is_emitted)) in nodes.iter().zip(emitted.iter()).enumerate() {
        if node_vless_encryption_missing_client(n) {
            lines.push(vless_encryption_missing_client_comment(n));
        } else if chain_role(n) == "landing" {
            let reason = landing_skip_reason(nodes, n, ctx).unwrap_or_else(|| {
                "chain landing cannot be expressed in a URI list".to_string()
            });
            lines.push(skipped_comment(&n.name, &reason));
        } else if *is_emitted {
            if let Some(uri) =
                build_share_uri(n, uuid_override, pwd_override, username_override)
            {
                lines.push(uri);
            }
        } else if let Some(reason) = dialer_skip_reason.get(&idx) {
            lines.push(skipped_comment(&n.name, reason));
        } else {
            // No usable share URI (reality without a public key,
            // unusable hysteria2 obfs, empty shadow-tls password,
            // unencodable mieru pattern, wireguard, ...): name
            // the skip like every other format instead of
            // vanishing silently from the URI list.
            let reason = if let Some(r) =
                empty_credential_reason(n, uuid_override, pwd_override)
            {
                r
            } else if let Some(r) = common_conflict_reason(n, "a share URI") {
                r
            } else if node_has_cert_pin(n)
                && matches!(n.protocol.as_str(), "shadowsocks" | "snell" | "mieru")
            {
                "certificate pin cannot be expressed in a share URI".to_string()
            } else if node_packet_encoding_invalid(n) {
                "packetEncoding invalid cannot be expressed in a share URI"
                    .to_string()
            } else if node_is_reality(n) && node_support_x25519_mlkem768_invalid(n) {
                "supportX25519Mlkem768 invalid cannot be expressed in a share URI"
                    .to_string()
            } else if node_chain_target_invalid(n) {
                "dialer-proxy/detour invalid cannot be expressed in a share URI"
                    .to_string()
            } else if node_net(n) == "grpc" && transport_grpc_opts_invalid(n) {
                "grpc authority/multi-mode invalid cannot be expressed in a share URI"
                    .to_string()
            } else if node_reality_missing_pbk(n) {
                "reality public key missing".to_string()
            } else if normalize_fingerprint(node_fingerprint(n), "share").is_none()
                || (shadowtls_wrapper_params(n).is_some()
                    && shadowtls_utls_fingerprint(n, "share").is_none())
            {
                // Name the value that actually failed: the
                // ShadowTLS fingerprint when the wrapper carries
                // one (explicit `none` is valid and never lands
                // here), else the generic fingerprint.
                let fp = if shadowtls_wrapper_params(n).is_some()
                    && shadowtls_utls_fingerprint(n, "share").is_none()
                {
                    shadowtls_fingerprint(n)
                } else {
                    node_fingerprint(n).to_string()
                };
                format!("fingerprint {} cannot be expressed in a share URI", fp.trim())
            } else if n.protocol == "hysteria2" && !hy2_obfs_supported(n) {
                "hysteria2 obfs form cannot be expressed in a share URI".to_string()
            } else if let Some(version) = shadowtls_invalid_version(n) {
                format!("shadow-tls version {version} cannot be expressed in a share URI")
            } else if matches!(shadowtls_wrapper_params(n), Some((_, ref pw, _)) if pw.is_empty())
            {
                "shadow-tls password empty".to_string()
            } else if n.protocol == "mieru"
                && matches!(mieru_traffic_pattern_string(&n.settings), Some(None))
            {
                "mieru traffic-pattern cannot be encoded".to_string()
            } else {
                format!("{} cannot be expressed in a URI list", n.protocol)
            };
            lines.push(skipped_comment(&n.name, &reason));
        }
    }
    lines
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
        "hysteria2" | "tuic" => matches!(net, "quic" | "udp" | "tcp"),
        "mieru" => matches!(net, "tcp" | "udp"),
        "wireguard" => matches!(net, "udp" | "tcp"),
        // ss/socks/http/anytls/snell and anything else: a ws/grpc
        // (or other) transport would be silently dropped by
        // their mihomo forms, so the node skips instead.
        _ => net == "tcp",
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
        "hysteria2" | "tuic" => matches!(net, "quic" | "udp" | "tcp"),
        "mieru" => matches!(net, "tcp" | "udp"),
        "wireguard" => matches!(net, "udp" | "tcp"),
        // ss/socks/http/anytls/snell/naive: sing-box has no
        // transport block for them, so ws/grpc/... would be
        // silently dropped to a direct TCP outbound. Skip.
        _ => net == "tcp",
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
    hy2_obfs_text_key(n).is_some() && hy2_obfs_usable(n)
}

/// Hysteria2 download bandwidth in Mbps for Surge/Loon/QX
/// `download-bandwidth`, from whichever alias stored it. Values
/// may be a number or a string like "100" / "100 Mbps".
fn hy2_download_mbps(n: &ShareNode) -> Option<i64> {
    for key in ["down", "downMbps", "down_mbps", "down-mbps", "downloadBandwidth", "download-bandwidth", "download_bandwidth"] {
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
    "fingerprint", "server-cert-fingerprint", "client-fingerprint",
    "skip-cert-verify",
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

/// Why a node cannot be expressed in Stash, per the Stash
/// proxy-types documentation, beyond the dialer/smux gates in
/// the renderer. The clash renderer shares the mihomo dialect,
/// so every mihomo-only key it would write (shadow-tls-opts,
/// restls/jls-opts, trojan ss-opts, anytls idle-session-*,
/// hy2 bbr-profile/gecko sizes, tuic udp-relay-mode/...,
/// mieru mtu/listen, tfo, ip-version, httpupgrade ws-opts)
/// either makes Stash reject the profile or is silently
/// ignored, dropping the wrapper/knob. Such nodes skip with a
/// comment instead. Dialect differences that DO have a Stash
/// spelling (hy2 auth/up-speed/down-speed, WG
/// preshared-key/keepalive, naive quic/congestion/extra-headers,
/// tuic ports/hop-interval, reality support-x25519mlkem768)
/// are emitted in the arms below, not skipped here.
fn stash_skip_reason(n: &ShareNode, net_raw: &str) -> Option<String> {
    let cannot = |what: &str| {
        Some(format!("{what} cannot be expressed in Stash"))
    };
    // Stash VLESS packet-encoding knows xudp/packetaddr only;
    // `none` is a VMess spelling there.
    if n.protocol == "vless" && node_packet_encoding(n) == "none" {
        return cannot("packetEncoding none");
    }
    if net_raw == "httpupgrade" {
        return cannot("httpupgrade transport");
    }
    if node_restls(n).is_some() {
        return cannot("restls");
    }
    if node_jls(n).is_some() {
        return cannot("jls");
    }
    if node_trojan_ss(n).is_some() {
        return cannot("trojan ss-opts");
    }
    // ShadowTLS is documented in Stash only as the ss plugin;
    // shadow-tls-opts / snell obfs shadow-tls would be ignored
    // and the node would dial without the wrapper.
    if shadowtls_wrapper_params(n).is_some() && n.protocol != "shadowsocks" {
        return cannot(&format!("shadow-tls on {}", n.protocol));
    }
    if node_ech(n).is_some()
        && !matches!(
            n.protocol.as_str(),
            "vless" | "vmess" | "trojan" | "anytls" | "naive" | "hysteria2"
                | "tuic"
        )
    {
        return cannot("ECH");
    }
    if value_bool(&n.settings, TCP_FAST_OPEN_KEYS)
        .unwrap_or(false)
        || value_str(&n.settings, &["dnsStrategy", "dns_strategy", "dns-strategy"])
            .is_some()
    {
        return cannot("tfo/ip-version");
    }
    if net_raw == "grpc"
        && value_str(&n.transport, &["grpcUserAgent", "grpc-user-agent"]).is_some()
    {
        return cannot("grpc user-agent");
    }
    match n.protocol.as_str() {
        "shadowsocks" => {
            // Stash cipher list has no 2022 chacha variants.
            if !matches!(
                node_ss_method(n).as_str(),
                "aes-128-gcm"
                    | "aes-192-gcm"
                    | "aes-256-gcm"
                    | "aes-128-cfb"
                    | "aes-192-cfb"
                    | "aes-256-cfb"
                    | "aes-128-ctr"
                    | "aes-192-ctr"
                    | "aes-256-ctr"
                    | "rc4-md5"
                    | "chacha20"
                    | "chacha20-ietf"
                    | "xchacha20"
                    | "chacha20-ietf-poly1305"
                    | "chacha20-poly1305"
                    | "xchacha20-ietf-poly1305"
                    | "xchacha20-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
            ) {
                return cannot("shadowsocks cipher");
            }
            match ss_plugin_kind(n) {
                SsPluginKind::Other => {
                    let name = ss_clash_plugin(n)
                        .map(|(name, _)| name.to_ascii_lowercase())
                        .unwrap_or_default();
                    if name != "v2ray-plugin" {
                        return cannot("shadowsocks plugin");
                    }
                }
                SsPluginKind::Obfs => {
                    if let Some((_, _, path)) = ss_obfs_opts(n) {
                        if !path.is_empty() && path != "/" {
                            return cannot("obfs path");
                        }
                    }
                }
                SsPluginKind::ShadowTls => {
                    // No fingerprint spelling in the Stash
                    // shadow-tls plugin-opts: anything but the
                    // chrome default (explicit none included)
                    // would be silently replaced by it.
                    let fp = shadowtls_fingerprint(n);
                    let fp = fp.trim();
                    if !fp.is_empty() && !fp.eq_ignore_ascii_case("chrome") {
                        return cannot("shadow-tls fingerprint");
                    }
                }
                SsPluginKind::None => {}
            }
        }
        "vmess" => {
            let cipher = value_str(&n.settings, &["cipher", "security"])
                .unwrap_or("auto")
                .trim()
                .to_ascii_lowercase();
            if !matches!(
                cipher.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305"
                    | "chacha20-ietf-poly1305" | "none"
            ) {
                return cannot("vmess cipher");
            }
            if value_bool(
                &n.settings,
                &["globalPadding", "global-padding", "global_padding"],
            )
            .unwrap_or(false)
                || value_bool(
                    &n.settings,
                    &[
                        "authenticatedLength",
                        "authenticated-length",
                        "authenticated_length",
                    ],
                )
                .unwrap_or(false)
            {
                return cannot("vmess global-padding/authenticated-length");
            }
        }
        "anytls" => {
            if let Some(idle) = anytls_idle_explicit(&n.settings) {
                if idle != (30, 30, 0) {
                    return cannot("anytls idle-session settings");
                }
            }
        }
        "hysteria2" => {
            if value_str(&n.settings, &["bbrProfile", "bbr-profile", "bbr_profile"])
                .is_some()
                || value_bool(
                    &n.settings,
                    &[
                        "ignoreClientBandwidth",
                        "ignore-client-bandwidth",
                        "ignore_client_bandwidth",
                    ],
                )
                .unwrap_or(false)
                || matches!(node_gecko_packet_sizes(n), Some((Some(_), _)) | Some((_, Some(_))))
            {
                return cannot("hysteria2 bbr/ignore-bandwidth/gecko packet sizes");
            }
        }
        "tuic" => {
            if node_tuic_udp_over_stream(n)
                || value_str(&n.settings, TUIC_UDP_RELAY_KEYS).is_some()
                || value_bool(&n.settings, &["disableSni", "disable-sni", "disable_sni"])
                    .unwrap_or(false)
                || node_zero_rtt(n) == Some(true)
                || value_duration_secs(&n.settings, TUIC_HEARTBEAT_KEYS).is_some()
                || value_duration_secs(
                    &n.settings,
                    TUIC_AUTH_TIMEOUT_KEYS,
                )
                .is_some()
                || value_str(&n.settings, &["bbrProfile", "bbr-profile", "bbr_profile"])
                    .is_some()
                || matches!(node_hop_interval(n), Some((lo, hi)) if hi > lo)
            {
                return cannot("tuic udp-relay/disable-sni/reduce-rtt/heartbeat options");
            }
        }
        "mieru" => {
            if value_i64(&n.settings, &["mtu"]).is_some()
                || value_str(&n.settings, &["listen"]).is_some()
            {
                return cannot("mieru mtu/listen");
            }
        }
        "snell" => {
            if !matches!(snell_version(&n.settings), 1..=6) {
                return cannot("snell version");
            }
        }
        "wireguard" => {
            // No allowed-ips spelling in Stash WG: a split
            // tunnel would silently widen to full tunnel.
            let mut allowed = wg_allowed_ips(n);
            allowed.sort();
            if allowed != ["0.0.0.0/0".to_string(), "::/0".to_string()] {
                return cannot("wireguard allowed-ips (split tunnel)");
            }
            if wg_remote_dns_resolve(n).unwrap_or(false) {
                return cannot("wireguard remote-dns-resolve");
            }
        }
        _ => {}
    }
    None
}

/// Stored restls script (`security.restls.script` and aliases).
fn restls_script(n: &ShareNode) -> Option<String> {
    ["restls", "restlsOpts", "restls-opts", "restls_opts"]
        .iter()
        .find_map(|k| n.security.get(k))
        .and_then(|r| value_str(r, &["script", "restlsScript", "restls-script"]))
        .map(|v| v.to_string())
        .filter(|v| !v.is_empty())
}

fn render_clash_yaml_ctx(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
    ctx: &PipelineCtx,
    stash: bool,
) -> String {
    // Stash speaks a Clash-like YAML with its own field set
    // (stash.wiki proxy-types): cert pin is
    // `server-cert-fingerprint`, naive exists, smux is not
    // documented there. dialer-proxy IS documented (Stash
    // iOS/tvOS 3.2.5+, macOS 4.1+), so chain landings emit
    // with dialer-proxy like mihomo.
    let label = if stash { "Stash" } else { "mihomo" };
    let mut proxies = Vec::new();
    let mut names = Vec::new();
    let mut emitted_nodes: Vec<ShareNode> = Vec::new();
    let mut used_names: HashSet<String> = ctx.info_names.iter().cloned().collect();
    let mut region_groups: HashSet<String> = nodes
        .iter()
        .map(|n| region_display(&n.region, &n.name))
        .collect();
    // Template group names are reserved too: a node taking one
    // would shadow that group in the template's member lines.
    region_groups.extend(ctx.reserved_names.iter().cloned());
    let chain = chain_active(nodes);
    let mut skipped_comments: Vec<String> = Vec::new();
    for n in nodes {
        // Chain landing with no relay role, or a stored dialer
        // overriding the relay group with DIRECT/an ordinary
        // node: skip with a comment, never dial direct.
        if let Some(reason) = landing_skip_reason(nodes, n, ctx) {
            skipped_comments.push(skipped_comment(&n.name, &reason));
            continue;
        }
        // Declared-old Stash cannot express dialer-proxy: a
        // landing/dialer node would dial direct there.
        if stash
            && (chain_role(n) == "landing" || !node_chain_target(n).is_empty())
        {
            if let Some(reason) =
                ctx.version_gate("stash", "3.2.5", "dialer-proxy")
            {
                skipped_comments.push(skipped_comment(&n.name, &reason));
                continue;
            }
        }
        // Declared-old mihomo rejects the whole profile on an
        // unknown naive type; skip naive nodes there.
        if !stash && n.protocol == "naive" {
            if let Some(reason) =
                ctx.version_gate("clash", "1.19.36", "naive")
            {
                skipped_comments.push(skipped_comment(&n.name, &reason));
                continue;
            }
        }
        if let Some(reason) =
            empty_credential_reason(n, uuid_override, pwd_override)
        {
            skipped_comments.push(skipped_comment(&n.name, &reason));
            continue;
        }
        // Decryption-only VLESS Encryption: mihomo needs the
        // client string, so skip with a YAML comment at the top
        // instead of degrading to plain VLESS.
        if node_vless_encryption_missing_client(n) {
            skipped_comments.push(vless_encryption_missing_client_comment(n));
            continue;
        }
        // Reality without a public key cannot connect; skip the
        // node instead of emitting a reality-opts-less entry.
        if node_reality_missing_pbk(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                "reality public key missing",
            ));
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
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!(
                    "{} transport {net_raw} cannot be expressed in {label}",
                    n.protocol
                ),
            ));
            continue;
        }
        if n.protocol == "hysteria2" && !hy2_obfs_supported(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("hysteria2 obfs form cannot be expressed in {label}"),
            ));
            continue;
        }
        // ShadowTLS (any protocol) with an empty password would
        // emit as plain; skip instead. A version other than 2/3
        // has no mihomo/Stash spelling either.
        if let Some(version) = shadowtls_invalid_version(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("{label} cannot express shadow-tls version {version}"),
            ));
            continue;
        }
        if let Some((_, password, _)) = shadowtls_wrapper_params(n) {
            if password.is_empty() {
                skipped_comments.push(skipped_comment(
                    &n.name,
                    "shadow-tls password empty",
                ));
                continue;
            }
        }
        // Stored values no clash-family client can honour as
        // written: illegal packetEncoding (emitted verbatim it
        // rejects the whole profile; non-string it folded to
        // xudp), garbage/conflicting mlkem support, gRPC
        // authority/multi-mode, or dialer target.
        if node_packet_encoding_invalid(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("packetEncoding invalid cannot be expressed in {label}"),
            ));
            continue;
        }
        if sec == "reality" && node_support_x25519_mlkem768_invalid(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!(
                    "supportX25519Mlkem768 invalid cannot be expressed in {label}"
                ),
            ));
            continue;
        }
        if let Some(reason) = common_conflict_reason(n, label) {
            skipped_comments.push(skipped_comment(&n.name, &reason));
            continue;
        }
        // mihomo/Stash flow knows plain Vision only: udp443
        // must not be rewritten to it (different UDP handling).
        if node_flow_udp443(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("flow xtls-rprx-vision-udp443 cannot be expressed in {label}"),
            ));
            continue;
        }
        // Cert pin has no key on snell/mieru/wireguard (and
        // naive outside Stash): skip instead of un-pinning.
        if node_has_cert_pin(n)
            && (matches!(n.protocol.as_str(), "snell" | "mieru" | "wireguard")
                || (n.protocol == "naive" && !stash))
        {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("certificate pin cannot be expressed in {label}"),
            ));
            continue;
        }
        if node_chain_target_invalid(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("dialer-proxy/detour invalid cannot be expressed in {label}"),
            ));
            continue;
        }
        if net_raw == "grpc" && transport_grpc_opts_invalid(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("grpc authority/multi-mode invalid cannot be expressed in {label}"),
            ));
            continue;
        }
        // mihomo grpc-opts has no authority / multi-mode keys:
        // a node that needs them skips instead of silently
        // losing them (or writing keys mihomo does not know).
        if net_raw == "grpc"
            && matches!(n.protocol.as_str(), "vless" | "vmess" | "trojan")
            && (!transport_authority(n).is_empty() || transport_multi_mode(n))
        {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("grpc authority/multi-mode cannot be expressed in {label}"),
            ));
            continue;
        }
        // mihomo snell userkey exists on v6 only.
        if n.protocol == "snell"
            && !node_snell_userkey(n).is_empty()
            && snell_version(&n.settings) != 6
        {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("snell userkey requires version 6 in {label}"),
            ));
            continue;
        }
        // mihomo snell obfs-opts has no path, and http/tls obfs
        // is unavailable on v6.
        if n.protocol == "snell" {
            let (obfs_ty, _) = node_obfs(n);
            let obfs_uri = value_str(&n.settings, &["obfsUri", "obfs-uri"])
                .unwrap_or("");
            if (!obfs_uri.is_empty() && obfs_uri != "/")
                || (snell_version(&n.settings) == 6
                    && matches!(obfs_ty.as_str(), "http" | "tls"))
            {
                skipped_comments.push(skipped_comment(
                    &n.name,
                    &format!("snell obfs form cannot be expressed in {label}"),
                ));
                continue;
            }
        }
        // mihomo tuic has no ports / hop-interval (single port);
        // port hopping would be silently dropped.
        if !stash
            && n.protocol == "tuic"
            && (!node_ports(n).is_empty() || node_hop_interval(n).is_some())
        {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("tuic port hopping cannot be expressed in {label}"),
            ));
            continue;
        }
        if n.protocol == "mieru"
            && matches!(mieru_traffic_pattern_string(&n.settings), Some(None))
        {
            skipped_comments.push(skipped_comment(
                &n.name,
                "mieru traffic-pattern cannot be encoded",
            ));
            continue;
        }
        // TLS wrappers / ECH on protocols whose mihomo form has
        // no such keys would be silently dropped (the node then
        // dials without the wrapper). socks5/http have no
        // restls/jls/shadow-tls-opts or ech-opts keys; ss carries
        // wrappers only as plugin: restls/jls/shadow-tls (handled
        // in its arm), never as generic *-opts.
        if (node_ech(n).is_some()
            && matches!(
                n.protocol.as_str(),
                "shadowsocks" | "snell" | "mieru" | "wireguard" | "socks"
                    | "http"
            ))
            || ((node_restls(n).is_some() || node_jls(n).is_some())
                && matches!(
                    n.protocol.as_str(),
                    "hysteria2" | "tuic" | "mieru" | "wireguard" | "socks"
                        | "http"
                ))
            || (shadowtls_wrapper_params(n).is_some()
                && matches!(
                    n.protocol.as_str(),
                    "hysteria2" | "tuic" | "mieru" | "wireguard" | "socks"
                        | "http"
                ))
        {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!(
                    "{} TLS wrapper cannot be expressed in {label}",
                    n.protocol
                ),
            ));
            continue;
        }
        // ss restls/jls occupy the plugin slot: an ss node that
        // also carries another plugin cannot express both.
        if n.protocol == "shadowsocks"
            && (node_restls(n).is_some() || node_jls(n).is_some())
            && ss_plugin_kind(n) != SsPluginKind::None
        {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("shadowsocks plugin + TLS wrapper cannot be expressed in {label}"),
            ));
            continue;
        }
        // mihomo socks5 has tls/skip-cert-verify/fingerprint only:
        // no sni/alpn/client-fingerprint keys (writing them was
        // silently ignored, dialing with the server name as SNI).
        // http has tls/sni/skip-cert-verify/headers only: no
        // alpn/client-fingerprint/fingerprint. Skip when the node
        // actually needs the inexpressible field.
        if !stash && sec == "tls" && matches!(n.protocol.as_str(), "socks" | "http") {
            let fp_needed = !normalize_fingerprint(node_fingerprint(n), "mihomo")
                .unwrap_or_default()
                .is_empty();
            let sni_needed = n.protocol == "socks"
                && !sni.is_empty()
                && !sni.eq_ignore_ascii_case(&n.server);
            if fp_needed || sni_needed || !node_alpn(n).is_empty() {
                skipped_comments.push(skipped_comment(
                    &n.name,
                    &format!(
                        "{} TLS sni/alpn/client-fingerprint cannot be expressed in {label}",
                        n.protocol
                    ),
                ));
                continue;
            }
        }
        if !stash && n.protocol == "http" && node_has_cert_pin(n) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("certificate pin cannot be expressed in {label}"),
            ));
            continue;
        }
        // mihomo naive has no client-fingerprint/alpn/skip-cert-
        // verify keys (certificate verification cannot be
        // disabled there); a node needing them skips instead of
        // silently dialing verified / without the fingerprint.
        if !stash && n.protocol == "naive" {
            let fp_needed = !normalize_fingerprint(node_fingerprint(n), "mihomo")
                .unwrap_or_default()
                .is_empty();
            if fp_needed || !node_alpn(n).is_empty() || node_insecure(n) {
                skipped_comments.push(skipped_comment(
                    &n.name,
                    &format!(
                        "naive client-fingerprint/alpn/skip-cert-verify cannot be expressed in {label}"
                    ),
                ));
                continue;
            }
        }
        // Transport headers: mihomo http-opts/xhttp-opts carry
        // headers and ws-opts does too, but h2-opts has only
        // host/path and grpc-opts only grpc-user-agent. A node
        // whose extra headers would be silently dropped skips.
        {
            let headers = transport_headers(n);
            let inexpressible = match net_raw {
                "h2" => headers
                    .iter()
                    .any(|(k, _)| !k.eq_ignore_ascii_case("host")),
                "grpc" => headers
                    .iter()
                    .any(|(k, _)| !k.eq_ignore_ascii_case("user-agent")),
                _ => false,
            };
            if inexpressible {
                skipped_comments.push(skipped_comment(
                    &n.name,
                    &format!(
                        "{net_raw} transport headers cannot be expressed in {label}"
                    ),
                ));
                continue;
            }
        }
        // WireGuard clash form has one ip + one ipv6 slot:
        // multiple v4 or multiple v6 tunnel addresses cannot be
        // expressed and must not silently drop the extras.
        if n.protocol == "wireguard" {
            if let Some(reason) = wg_invalid_reason(n) {
                skipped_comments.push(skipped_comment(&n.name, reason));
                continue;
            }
            let addresses = wg_client_addresses(n);
            let v4 = addresses.iter().filter(|a| !a.contains(':')).count();
            let v6 = addresses.iter().filter(|a| a.contains(':')).count();
            if v4 > 1 || v6 > 1 {
                skipped_comments.push(skipped_comment(
                    &n.name,
                    &format!(
                        "wireguard multiple tunnel addresses cannot be expressed in {label}"
                    ),
                ));
                continue;
            }
        }
        // Fingerprint this format does not know (unsafe,
        // netscape, ...): skip instead of emitting a
        // client-fingerprint the client rejects. QUIC
        // fingerprints are stale residue and stay ignored.
        {
            let quic = matches!(n.protocol.as_str(), "hysteria2" | "tuic");
            let fp_raw: Option<String> = if shadowtls_wrapper_params(n).is_some() {
                Some(shadowtls_fingerprint(n))
            } else if !quic
                && (matches!(sec, "tls" | "reality")
                    || matches!(n.protocol.as_str(), "trojan" | "anytls" | "naive"))
            {
                Some(node_fingerprint(n).to_string())
            } else {
                None
            };
            if let Some(fp_raw) = fp_raw {
                // ShadowTLS goes through the tri-state helper:
                // unset -> chrome, explicit `none` -> no
                // fingerprint keys, unknown -> skip here.
                let fmt = if stash { "stash" } else { "mihomo" };
                let fp_invalid = if shadowtls_wrapper_params(n).is_some() {
                    shadowtls_utls_fingerprint(n, fmt).is_none()
                } else {
                    normalize_fingerprint(&fp_raw, fmt).is_none()
                };
                if fp_invalid {
                    skipped_comments.push(skipped_comment(
                        &n.name,
                        &format!(
                            "fingerprint {} cannot be expressed in {label}",
                            fp_raw.trim()
                        ),
                    ));
                    continue;
                }
            }
        }
        if stash {
            // No smux in the Stash proxy docs: stripping it
            // would degrade a multiplex node to plain, so a
            // multiplex=true node skips (multiplex=false just
            // omits the key below).
            if node_multiplex_enabled(n).unwrap_or(false)
                && matches!(
                    n.protocol.as_str(),
                    "vless" | "vmess" | "trojan" | "shadowsocks" | "socks"
                        | "http" | "anytls" | "naive"
                )
            {
                skipped_comments.push(skipped_comment(
                    &n.name,
                    "multiplex (smux) cannot be expressed in Stash",
                ));
                continue;
            }
            // Naive quic/congestion/udp-over-tcp/extra-headers
            // are documented Stash spellings and emit in the arm
            // below; only the sing-box concurrency/window knobs
            // have no Stash form.
            if n.protocol == "naive"
                && (value_i64(&n.settings, &["insecureConcurrency", "insecure_concurrency", "insecure-concurrency"]).is_some()
                    || value_i64(&n.settings, &["streamReceiveWindow", "stream_receive_window", "stream-receive-window"]).is_some())
            {
                skipped_comments.push(skipped_comment(
                    &n.name,
                    "naive concurrency/window options cannot be expressed in Stash",
                ));
                continue;
            }
            if let Some(reason) = stash_skip_reason(n, net_raw) {
                skipped_comments.push(skipped_comment(&n.name, &reason));
                continue;
            }
        }
        if !matches!(
            n.protocol.as_str(),
            "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "tuic"
                | "snell" | "socks" | "http" | "mieru" | "anytls" | "wireguard"
                | "naive"
        ) {
            skipped_comments.push(skipped_comment(
                &n.name,
                &format!("{} cannot be expressed in {label}", n.protocol),
            ));
            continue;
        }
        let insecure = node_insecure(n);
        // random -> randomized for mihomo/Stash; invalid values
        // were skipped above when relevant.
        let fp = normalize_fingerprint(node_fingerprint(n), "mihomo")
            .unwrap_or_default();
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
        // Only emit skip-cert-verify on proxies that actually use TLS
        // (never on Reality or plaintext SS/WireGuard/Snell/Mieru/SOCKS/HTTP).
        let uses_tls = sec == "tls"
            || (sec != "reality"
                && matches!(
                    n.protocol.as_str(),
                    "trojan" | "hysteria2" | "tuic" | "anytls" | "naive"
                ));
        if insecure && uses_tls {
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
                        let ed_header = transport_early_data_header(n);
                        ws["early-data-header-name"] = json!(if ed_header.is_empty() {
                            "Sec-WebSocket-Protocol"
                        } else {
                            ed_header
                        });
                    } else {
                        let ed_header = transport_early_data_header(n);
                        if !ed_header.is_empty() {
                            ws["early-data-header-name"] = json!(ed_header);
                        }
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
                    // No authority / multi-mode keys exist in
                    // mihomo grpc-opts; nodes needing them were
                    // skipped above, never written or dropped.
                    let ua = value_str(
                        &n.transport,
                        &["grpcUserAgent", "grpc-user-agent", "user-agent"],
                    )
                    .map(|v| v.to_string())
                    .or_else(|| {
                        transport_headers(n)
                            .into_iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                            .map(|(_, v)| v)
                    });
                    if let Some(ua) = ua {
                        grpc.insert("grpc-user-agent".into(), json!(ua));
                    }
                    if !grpc.is_empty() {
                        m.insert("grpc-opts".into(), Value::Object(grpc));
                    }
                }
                "h2" => {
                    let mut h2 = json!({ "path": path });
                    let host: String = if host.is_empty() {
                        transport_headers(n)
                            .into_iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                            .map(|(_, v)| v)
                            .unwrap_or_default()
                    } else {
                        host.to_string()
                    };
                    if !host.is_empty() {
                        h2["host"] = json!([host]);
                    }
                    m.insert("h2-opts".into(), h2);
                }
                "http" => {
                    let mut http = json!({ "path": [path] });
                    // http-opts.headers is map[string][]string:
                    // emit every stored header, not just Host.
                    let mut headers = serde_json::Map::new();
                    for (k, v) in transport_headers(n) {
                        headers.insert(k, json!([v]));
                    }
                    if !host.is_empty()
                        && !headers.keys().any(|k| k.eq_ignore_ascii_case("host"))
                    {
                        headers.insert("Host".into(), json!([host]));
                    }
                    if !headers.is_empty() {
                        http["headers"] = Value::Object(headers);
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
                    let headers: Vec<(String, String)> = transport_headers(n)
                        .into_iter()
                        .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                        .collect();
                    if !headers.is_empty() {
                        let mut map = serde_json::Map::new();
                        for (k, v) in headers {
                            map.insert(k, json!(v));
                        }
                        xh["headers"] = Value::Object(map);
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
                            let mut ro = json!({ "public-key": pbk });
                                ro["support-x25519mlkem768"] =
                                    json!(node_support_x25519_mlkem768(n));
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
                let cipher_owned = node_vmess_cipher(n);
                let cipher = cipher_owned.as_str();
                // Stash spells the VMess chacha cipher without
                // the -ietf- infix.
                let cipher = if stash
                    && cipher.trim().eq_ignore_ascii_case("chacha20-ietf-poly1305")
                {
                    "chacha20-poly1305"
                } else {
                    cipher
                };
                p.insert("cipher".into(), json!(cipher));
                p.insert("network".into(), json!(net));
                if ["packetEncoding", "packet-encoding", "packet_encoding"]
                    .iter()
                    .any(|k| n.settings.get(k).is_some())
                {
                    p.insert(
                        "packet-encoding".into(),
                        json!(node_packet_encoding(n)),
                    );
                }
                if value_bool(
                    &n.settings,
                    &["globalPadding", "global-padding", "global_padding"],
                ) == Some(true)
                {
                    p.insert("global-padding".into(), json!(true));
                }
                if value_bool(
                    &n.settings,
                    &[
                        "authenticatedLength",
                        "authenticated-length",
                        "authenticated_length",
                    ],
                ) == Some(true)
                {
                    p.insert("authenticated-length".into(), json!(true));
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
                            let mut ro = json!({ "public-key": pbk });
                                ro["support-x25519mlkem768"] =
                                    json!(node_support_x25519_mlkem768(n));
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
                        let mut ro = json!({ "public-key": pbk });
                                ro["support-x25519mlkem768"] =
                                    json!(node_support_x25519_mlkem768(n));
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
                if let Some((plugin, mut opts)) = ss_clash_plugin(n) {
                    if stash {
                        // Stash shadow-tls plugin-opts has no
                        // fingerprint key (non-chrome values
                        // were skipped above).
                        if let Some(map) = opts.as_object_mut() {
                            map.remove("fingerprint");
                        }
                    }
                    p.insert("plugin".into(), json!(plugin));
                    if opts.as_object().is_some_and(|o| !o.is_empty()) {
                        p.insert("plugin-opts".into(), opts);
                    }
                }
                // Stash spells the AEAD chacha ciphers with
                // the -ietf- infix the canonical form drops.
                let method = node_ss_method(n);
                let method = if stash {
                    match method.as_str() {
                        "chacha20-poly1305" => "chacha20-ietf-poly1305".to_string(),
                        "xchacha20-poly1305" => "xchacha20-ietf-poly1305".to_string(),
                        _ => method,
                    }
                } else {
                    method
                };
                p.insert("cipher".into(), json!(method));
                p.insert("password".into(), json!(pwd));
                if value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"])
                    == Some(true)
                {
                    p.insert("udp-over-tcp".into(), json!(true));
                    let version = value_i64(
                        &n.settings,
                        &["udpOverTcpVersion", "udp-over-tcp-version", "udp_over_tcp_version"],
                    )
                    .unwrap_or(2);
                    p.insert("udp-over-tcp-version".into(), json!(version));
                } else if value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"])
                    .is_none()
                {
                    if let Some(version) = value_i64(
                        &n.settings,
                        &["udpOverTcpVersion", "udp-over-tcp-version", "udp_over_tcp_version"],
                    ) {
                        p.insert("udp-over-tcp-version".into(), json!(version));
                    }
                }
                // smux (with multiplexOpts) is inserted by the
                // generic block below so protocol/padding/
                // max-connections survive for ss too.
                if value_bool(&n.settings, TCP_FAST_OPEN_KEYS) == Some(true) {
                    p.insert("tfo".into(), json!(true));
                }
                if shadowtls_params(n).is_some() && !stash {
                    // Unset -> chrome; explicit `none` -> no
                    // client-fingerprint (and ss_clash_plugin
                    // omits plugin-opts fingerprint likewise);
                    // unknown values were skipped above.
                    if let Some(Some(stls_fp)) =
                        shadowtls_utls_fingerprint(n, "mihomo")
                    {
                        p.insert("client-fingerprint".into(), json!(stls_fp));
                    }
                }
            }
            "hysteria2" => {
                p.insert("type".into(), json!("hysteria2"));
                // Stash spells the credential `auth`, mihomo
                // `password`: writing password into Stash left
                // the node unauthenticated.
                p.insert(
                    if stash { "auth".into() } else { "password".into() },
                    json!(pwd),
                );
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
                if let Some(up) =
                    value_bandwidth_mbps(&n.settings, &["up", "upMbps", "up_mbps", "up-mbps", "uploadBandwidth", "upload-bandwidth", "upload_bandwidth"])
                {
                    if stash {
                        p.insert("up-speed".into(), json!(up));
                    } else {
                        p.insert("up".into(), json!(format!("{up} Mbps")));
                    }
                }
                if let Some(down) = value_bandwidth_mbps(
                    &n.settings,
                    &["down", "downMbps", "down_mbps", "down-mbps", "downloadBandwidth", "download-bandwidth", "download_bandwidth"],
                ) {
                    if stash {
                        p.insert("down-speed".into(), json!(down));
                    } else {
                        p.insert("down".into(), json!(format!("{down} Mbps")));
                    }
                }
                if let Some(profile) = value_str(
                    &n.settings,
                    &["bbrProfile", "bbr-profile", "bbr_profile"],
                ) {
                    p.insert("bbr-profile".into(), json!(profile));
                }
                if value_bool(
                    &n.settings,
                    &[
                        "ignoreClientBandwidth",
                        "ignore-client-bandwidth",
                        "ignore_client_bandwidth",
                    ],
                ) == Some(true)
                {
                    p.insert("ignore-client-bandwidth".into(), json!(true));
                }
                if let Some((min, max)) = node_gecko_packet_sizes(n) {
                    if let Some(min) = min {
                        p.insert("obfs-min-packet-size".into(), json!(min));
                    }
                    if let Some(max) = max {
                        p.insert("obfs-max-packet-size".into(), json!(max));
                    }
                }
            }
            "tuic" => {
                p.insert("type".into(), json!("tuic"));
                if stash {
                    // Stash TUIC is versioned (4 = token,
                    // 5 = uuid+password) and supports QUIC
                    // port hopping; mihomo has neither key.
                    // (A hop-interval range was skipped above:
                    // Stash takes a single value.)
                    p.insert(
                        "version".into(),
                        json!(if uuid.is_empty() { 4 } else { 5 }),
                    );
                    let ports = node_ports(n);
                    if !ports.is_empty() {
                        p.insert("ports".into(), json!(ports));
                    }
                    if let Some((lo, _hi)) = node_hop_interval(n) {
                        p.insert("hop-interval".into(), json!(lo));
                    }
                }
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
                        TUIC_CONGESTION_KEYS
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
                if node_tuic_udp_over_stream(n) {
                    p.insert("udp-over-stream".into(), json!(true));
                } else if let Some(mode) =
                    value_str(&n.settings, TUIC_UDP_RELAY_KEYS)
                {
                    p.insert("udp-relay-mode".into(), json!(mode));
                }
                if value_bool(&n.settings, &["disableSni", "disable-sni", "disable_sni"]).unwrap_or(false) {
                    p.insert("disable-sni".into(), json!(true));
                }
                if node_zero_rtt(n) == Some(true) {
                    p.insert("reduce-rtt".into(), json!(true));
                }
                if let Some(secs) = value_duration_secs(&n.settings, TUIC_HEARTBEAT_KEYS) {
                    // mihomo heartbeat-interval is milliseconds.
                    p.insert("heartbeat-interval".into(), json!(secs * 1000));
                }
                // mihomo tuic has request-timeout (ms), not
                // auth-timeout, and no ports/hop-interval keys
                // (port-hopping nodes were skipped above).
                if let Some(secs) =
                    value_duration_secs(&n.settings, TUIC_AUTH_TIMEOUT_KEYS)
                {
                    p.insert("request-timeout".into(), json!(secs * 1000));
                }
                if let Some(profile) = value_str(
                    &n.settings,
                    &["bbrProfile", "bbr-profile", "bbr_profile"],
                ) {
                    p.insert("bbr-profile".into(), json!(profile));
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
                if version >= 4 {
                    if let Some(v) = value_bool(&n.settings, &["reuse"]) {
                        p.insert("reuse".into(), json!(v));
                    }
                }
                if version == 6 && !node_snell_userkey(n).is_empty() {
                    p.insert("userkey".into(), json!(node_snell_userkey(n)));
                }
                let (obfs_ty, _) = node_obfs(n);
                if !obfs_ty.is_empty() && obfs_ty != "none" {
                    // mihomo snell obfs-opts: mode/host only
                    // (a non-root obfs-uri node was skipped).
                    let mut opts = json!({ "mode": obfs_ty });
                    if let Some(host) = value_str(&n.settings, &["obfsHost", "obfs-host"]) {
                        opts["host"] = json!(host);
                    }
                    p.insert("obfs-opts".into(), opts);
                }
            }
            "socks" | "http" => {
                // mihomo socks5: tls/skip-cert-verify/fingerprint
                // (no sni/alpn/client-fingerprint); http:
                // tls/sni/skip-cert-verify/headers (no alpn/
                // client-fingerprint/fingerprint). Nodes needing
                // the missing fields were skipped above; writing
                // the undocumented keys was silently ignored.
                // Stash keeps its documented forms.
                p.insert(
                    "type".into(),
                    json!(if n.protocol == "socks" { "socks5" } else { "http" }),
                );
                let username = node_username(n, username_override);
                if !username.is_empty() {
                    p.insert("username".into(), json!(username));
                }
                if !pwd.is_empty() {
                    p.insert("password".into(), json!(pwd));
                }
                if sec == "tls" {
                    p.insert("tls".into(), json!(true));
                    if (stash || n.protocol == "http") && !sni.is_empty() {
                        p.insert("sni".into(), json!(sni));
                    }
                    if stash && !fp.is_empty() {
                        p.insert("client-fingerprint".into(), json!(fp));
                    }
                    if stash && !alpn.is_empty() {
                        p.insert("alpn".into(), json!(alpn));
                    }
                }
            }
            "mieru" => {
                p.insert("type".into(), json!("mieru"));
                let username = node_username(n, username_override);
                if !username.is_empty() {
                    p.insert("username".into(), json!(username));
                }
                if !pwd.is_empty() {
                    p.insert("password".into(), json!(pwd));
                }
                p.insert("transport".into(), json!(mieru_transport(n)));
                if let Some(range) = value_str(&n.settings, &["portRange", "port-range", "port_range"]) {
                    // Mihomo forbids setting both `port` and `port-range`
                    // simultaneously on a mieru proxy.
                    p.remove("port");
                    p.insert("port-range".into(), json!(range.trim().replace(':', "-")));
                }
                if let Some(pattern) =
                    mieru_traffic_pattern_string(&n.settings).flatten()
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
                if !stash {
                    let (check, timeout, min_idle) =
                        anytls_idle_session_opt(&n.settings);
                    if let Some(v) = check {
                        p.insert("idle-session-check-interval".into(), json!(v));
                    }
                    if let Some(v) = timeout {
                        p.insert("idle-session-timeout".into(), json!(v));
                    }
                    if let Some(v) = min_idle {
                        p.insert("min-idle-session".into(), json!(v));
                    }
                }
            }
            "naive" => {
                // Stash documents naive with quic/congestion/
                // udp-over-tcp/extra-headers (object); mihomo
                // (>= 1.19.36, version-gated above) spells
                // protocol: https|quic and extra-headers as a
                // "Name: value\r\n" string, with no
                // client-fingerprint/alpn/skip-cert-verify keys
                // (such nodes were skipped above).
                p.insert("type".into(), json!("naive"));
                let username = node_username(n, username_override);
                if !username.is_empty() {
                    p.insert("username".into(), json!(username));
                }
                if !pwd.is_empty() {
                    p.insert("password".into(), json!(pwd));
                }
                let quic = value_bool(&n.settings, &["quic"]).unwrap_or(false)
                    || value_str(&n.settings, &["protocol"])
                        .is_some_and(|v| v.eq_ignore_ascii_case("quic"));
                if stash {
                    if quic {
                        p.insert("quic".into(), json!(true));
                    }
                } else if quic {
                    p.insert("protocol".into(), json!("quic"));
                }
                if let Some(cc) = value_str(&n.settings, TUIC_CONGESTION_KEYS) {
                    if stash || quic {
                        p.insert("congestion-controller".into(), json!(cc));
                    }
                }
                if value_bool(
                    &n.settings,
                    &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"],
                )
                .unwrap_or(false)
                {
                    p.insert("udp-over-tcp".into(), json!(true));
                    let version = value_i64(
                        &n.settings,
                        &[
                            "udpOverTcpVersion",
                            "udp-over-tcp-version",
                            "udp_over_tcp_version",
                        ],
                    )
                    .unwrap_or(if stash { 2 } else { 1 });
                    p.insert("udp-over-tcp-version".into(), json!(version));
                }
                if let Some(headers) = naive_extra_headers(n) {
                    if stash {
                        p.insert("extra-headers".into(), headers.clone());
                    } else if let Some(map) = headers.as_object() {
                        let text = map
                            .iter()
                            .filter_map(|(k, v)| {
                                v.as_str().map(|v| format!("{k}: {v}\r\n"))
                            })
                            .collect::<String>();
                        if !text.is_empty() {
                            p.insert("extra-headers".into(), json!(text));
                        }
                    }
                }
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
                if stash && !fp.is_empty() {
                    p.insert("client-fingerprint".into(), json!(fp));
                }
                if stash && !alpn.is_empty() {
                    p.insert("alpn".into(), json!(alpn));
                }
                if !stash {
                    if let Some(ca) = value_str(&n.settings, &["ca"])
                        .or_else(|| value_str(&n.security, &["ca"]))
                    {
                        if !ca.trim().is_empty() {
                            p.insert("ca".into(), json!(ca));
                        }
                    }
                }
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
                    skipped_comments.push(skipped_comment(
                        &n.name,
                        "wireguard keys missing",
                    ));
                    continue;
                }
                p.insert("type".into(), json!("wireguard"));
                p.insert("private-key".into(), json!(client_key));
                p.insert("public-key".into(), json!(server_key));
                let addresses = wg_client_addresses(n);
                let mut v6: Option<String> = None;
                for addr in &addresses {
                    // Mihomo WireGuard expects bare IP addresses without CIDR suffix.
                    let bare = addr.split('/').next().unwrap_or(addr).trim().to_string();
                    if bare.is_empty() {
                        continue;
                    }
                    if bare.contains(':') {
                        v6 = Some(bare);
                    } else if p.get("ip").is_none() {
                        p.insert("ip".into(), json!(bare));
                    }
                }
                if p.get("ip").is_none() {
                    p.insert("ip".into(), json!("10.0.0.2"));
                }
                if let Some(v6) = v6 {
                    p.insert("ipv6".into(), json!(v6));
                }
                if let Some(psk) = wg_psk(n) {
                    // Stash: preshared-key; mihomo: pre-shared-key.
                    // The mihomo spelling in Stash silently
                    // dropped the PSK and broke the handshake.
                    p.insert(
                        if stash {
                            "preshared-key".into()
                        } else {
                            "pre-shared-key".into()
                        },
                        json!(psk),
                    );
                }
                if let Some(reserved) = wg_reserved_bytes(n) {
                    p.insert("reserved".into(), json!(reserved));
                }
                if let Some(v) = wg_keepalive(n) {
                    p.insert(
                        if stash {
                            "keepalive".into()
                        } else {
                            "persistent-keepalive".into()
                        },
                        json!(v),
                    );
                }
                let dns = wg_dns_list(n);
                if !dns.is_empty() {
                    p.insert("dns".into(), json!(dns));
                }
                if !stash {
                    // Stash has no allowed-ips key; split
                    // tunnels were skipped above and the full
                    // tunnel is its default.
                    p.insert("allowed-ips".into(), json!(wg_allowed_ips(n)));
                    if let Some(v) = wg_remote_dns_resolve(n) {
                        p.insert("remote-dns-resolve".into(), json!(v));
                    }
                }
                if let Some(mtu) = wg_mtu(n) {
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
            if n.protocol == "snell" {
                // mihomo snell spells wrappers inside obfs-opts.
                let mut opts = serde_json::Map::new();
                opts.insert("mode".into(), json!("restls"));
                if !sni.is_empty() {
                    opts.insert("host".into(), json!(sni));
                }
                opts.insert("password".into(), json!(password));
                if !version_hint.is_empty() {
                    opts.insert("version-hint".into(), json!(version_hint));
                }
                if let Some(script) = restls_script(n) {
                    opts.insert("restls-script".into(), json!(script));
                }
                p.insert("obfs-opts".into(), Value::Object(opts));
            } else if n.protocol == "shadowsocks" {
                // mihomo ss carries restls only as a plugin;
                // restls-opts on ss is undocumented and was
                // silently ignored (plain ss dial).
                let mut opts = serde_json::Map::new();
                if !sni.is_empty() {
                    opts.insert("host".into(), json!(sni));
                }
                opts.insert("password".into(), json!(password));
                if !version_hint.is_empty() {
                    opts.insert("version-hint".into(), json!(version_hint));
                }
                if let Some(script) = restls_script(n) {
                    opts.insert("restls-script".into(), json!(script));
                }
                p.insert("plugin".into(), json!("restls"));
                p.insert("plugin-opts".into(), Value::Object(opts));
                if !fp.is_empty() {
                    p.insert("client-fingerprint".into(), json!(fp));
                }
            } else {
                let mut opts = serde_json::Map::new();
                opts.insert("host".into(), json!(sni));
                opts.insert("password".into(), json!(password));
                if !version_hint.is_empty() {
                    opts.insert("version-hint".into(), json!(version_hint));
                }
                if let Some(script) = restls_script(n) {
                    opts.insert("restls-script".into(), json!(script));
                }
                p.insert("tls".into(), json!(true));
                if !sni.is_empty() && p.get("sni").is_none() && p.get("servername").is_none() {
                    p.insert("sni".into(), json!(sni));
                }
                p.insert("restls-opts".into(), Value::Object(opts));
            }
        }
        if let Some((username, password)) = node_jls(n) {
            if n.protocol == "snell" {
                let mut opts = serde_json::Map::new();
                opts.insert("mode".into(), json!("jls"));
                if !sni.is_empty() {
                    opts.insert("host".into(), json!(sni));
                }
                opts.insert("username".into(), json!(username));
                opts.insert("password".into(), json!(password));
                let alpn = node_alpn(n);
                if !alpn.is_empty() {
                    opts.insert("alpn".into(), json!(alpn));
                }
                p.insert("obfs-opts".into(), Value::Object(opts));
            } else if n.protocol == "shadowsocks" {
                // mihomo ss carries jls only as a plugin.
                let mut opts = serde_json::Map::new();
                if !sni.is_empty() {
                    opts.insert("host".into(), json!(sni));
                }
                opts.insert("username".into(), json!(username));
                opts.insert("password".into(), json!(password));
                let alpn = node_alpn(n);
                if !alpn.is_empty() {
                    opts.insert("alpn".into(), json!(alpn));
                }
                p.insert("plugin".into(), json!("jls"));
                p.insert("plugin-opts".into(), Value::Object(opts));
                if !fp.is_empty() {
                    p.insert("client-fingerprint".into(), json!(fp));
                }
            } else {
                p.insert("tls".into(), json!(true));
                if !sni.is_empty() && p.get("sni").is_none() && p.get("servername").is_none() {
                    p.insert("sni".into(), json!(sni));
                }
                let mut opts = serde_json::Map::new();
                opts.insert("host".into(), json!(sni));
                opts.insert("username".into(), json!(username));
                opts.insert("password".into(), json!(password));
                let alpn = node_alpn(n);
                if !alpn.is_empty() {
                    opts.insert("alpn".into(), json!(alpn));
                }
                p.insert("jls-opts".into(), Value::Object(opts));
            }
        }
        if sec == "shadowtls" && n.protocol != "shadowsocks" {
            // Password emptiness was already skipped above.
            if let Some((handshake, password, version)) =
                shadowtls_wrapper_params(n)
            {
                if n.protocol == "snell" {
                    let mut opts = serde_json::Map::new();
                    opts.insert("mode".into(), json!("shadow-tls"));
                    opts.insert("host".into(), json!(handshake));
                    opts.insert("password".into(), json!(password));
                    opts.insert("version".into(), json!(version));
                    let alpn = node_alpn(n);
                    if !alpn.is_empty() {
                        opts.insert("alpn".into(), json!(alpn));
                    }
                    p.insert("obfs-opts".into(), Value::Object(opts));
                } else {
                    p.insert("tls".into(), json!(true));
                    if p.get("sni").is_none() && p.get("servername").is_none() {
                        p.insert("sni".into(), json!(handshake));
                    }
                    p.insert(
                        "shadow-tls-opts".into(),
                        json!({ "version": version, "password": password }),
                    );
                }
                // Unset -> chrome; explicit `none` -> no
                // client-fingerprint; unknown values were
                // skipped above.
                if let Some(Some(stls_fp)) =
                    shadowtls_utls_fingerprint(n, "mihomo")
                {
                    p.insert("client-fingerprint".into(), json!(stls_fp));
                }
            }
        }
        // smux / tfo exist only on TCP protocols in mihomo;
        // writing them on tuic/snell/hysteria2/wireguard/mieru
        // would be keys those forms do not have.
        let tcp_protocol = matches!(
            n.protocol.as_str(),
            "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http"
                | "anytls"
        );
        if tcp_protocol && !stash && p.get("smux").is_none() {
            if node_multiplex_enabled(n) == Some(true) {
                let mut smux = serde_json::Map::new();
                smux.insert("enabled".into(), json!(true));
                // Defaults mirror the inbound side (sing-box
                // multiplex {enabled, padding: true}, smux
                // protocol): a bare multiplex=true must dial
                // with the same encapsulation it serves.
                let (proto, padding, max_conn, min_streams, max_streams) =
                    node_multiplex_opts(n);
                smux.insert(
                    "protocol".into(),
                    json!(proto.as_deref().unwrap_or("smux")),
                );
                smux.insert("padding".into(), json!(padding.unwrap_or(true)));
                if let Some(v) = max_conn {
                    smux.insert("max-connections".into(), json!(v));
                }
                if let Some(v) = min_streams {
                    smux.insert("min-streams".into(), json!(v));
                }
                if let Some(v) = max_streams {
                    smux.insert("max-streams".into(), json!(v));
                }
                let (brutal_on, brutal_up, brutal_down) =
                    node_multiplex_brutal(n);
                if brutal_on.is_some() || brutal_up.is_some() || brutal_down.is_some() {
                    let mut brutal = serde_json::Map::new();
                    if let Some(on) = brutal_on {
                        brutal.insert("enabled".into(), json!(on));
                    }
                    if let Some(up) = brutal_up {
                        brutal.insert("up".into(), json!(up));
                    }
                    if let Some(down) = brutal_down {
                        brutal.insert("down".into(), json!(down));
                    }
                    smux.insert("brutal-opts".into(), Value::Object(brutal));
                }
                p.insert("smux".into(), Value::Object(smux));
            }
        }
        if tcp_protocol && !stash && p.get("tfo").is_none() {
            if value_bool(&n.settings, TCP_FAST_OPEN_KEYS) == Some(true) {
                p.insert("tfo".into(), json!(true));
            }
        }
        if let Some(strategy) = value_str(&n.settings, &["dnsStrategy", "dns_strategy", "dns-strategy"])
            .filter(|_| !stash)
        {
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
        // Certificate pin, separate from the uTLS
        // `client-fingerprint:` emitted per protocol: mihomo
        // spells it `fingerprint:`, Stash
        // `server-cert-fingerprint:`.
        let cert_fp = node_cert_fingerprint_owned(n);
        if !cert_fp.is_empty()
            && (matches!(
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
            ) || (stash && n.protocol == "naive"))
        {
            p.insert(
                if stash {
                    "server-cert-fingerprint".into()
                } else {
                    "fingerprint".into()
                },
                // mihomo/Stash expect the hex pin; a base64
                // (sing-box spelling) stock pin converts to
                // colon hex, a hex pin stays verbatim.
                json!(match canonical_cert_pin_hex(&cert_fp) {
                    Some(hex) if !cert_fp.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '-' | ' ')) => hex
                        .as_bytes()
                        .chunks(2)
                        .map(|c| std::str::from_utf8(c).unwrap_or("").to_ascii_uppercase())
                        .collect::<Vec<_>>()
                        .join(":"),
                    _ => cert_fp.clone(),
                }),
            );
        }
        {
            // dialer-proxy is documented for both mihomo and
            // Stash (iOS/tvOS 3.2.5+ / macOS 4.1+, version-gated
            // above when a version is declared).
            // Stored dialer-proxy (or a sing-box detour tag
            // mapped to the same-named target) wins over the
            // chain relay group, matching sing-box/Surge;
            // previously a landing's stored target was silently
            // replaced by 中转节点 here.
            let dialer = node_dialer_proxy(n);
            let dialer = if dialer.is_empty() {
                node_detour(n)
            } else {
                dialer
            };
            if !dialer.is_empty() {
                p.insert("dialer-proxy".into(), json!(dialer));
            } else if chain && chain_role(n) == "landing" {
                p.insert("dialer-proxy".into(), json!("中转节点"));
            }
        }
        names.push(unique_name);
        emitted_nodes.push(n.clone());
        proxies.push(Value::Object(p));
    }
    // Dialer-proxy targets must be in the emitted set (or a
    // group this document emits, or DIRECT): a missing target
    // makes mihomo reject the whole config, and a relay group
    // with no emitted relay must not fall back to DIRECT for
    // landings. Remove such nodes (cascading to dependents and
    // dialer cycles) with a comment instead.
    loop {
        let name_set: HashSet<String> = names.iter().cloned().collect();
        let whitelist = dialer_group_whitelist(
            ctx,
            &emitted_nodes,
            &names,
            chain,
            &["DIRECT"],
        );
        // Dialer cycles among emitted proxies, including
        // through emitted groups (dialer-proxy: Proxy where
        // Proxy contains the node itself).
        let mut edge: HashMap<String, Vec<String>> =
            pipeline_group_members(&emitted_nodes, &names, ctx, chain);
        for (proxy, name) in proxies.iter().zip(names.iter()) {
            if let Some(target) =
                proxy.get("dialer-proxy").and_then(|v| v.as_str())
            {
                edge.insert(name.clone(), vec![target.to_string()]);
            }
        }
        let in_cycle = names_in_dialer_cycle(&edge, &names);
        let mut invalid: Vec<(usize, String)> = Vec::new();
        for (i, proxy) in proxies.iter().enumerate() {
            let Some(target) = proxy.get("dialer-proxy").and_then(|v| v.as_str())
            else {
                continue;
            };
            if in_cycle.contains(&names[i]) {
                invalid.push((i, "dialer-proxy cycle".to_string()));
            } else if !name_set.contains(target) && !whitelist.contains(target) {
                invalid.push((
                    i,
                    format!(
                        "dialer-proxy target '{target}' is not in the emitted set"
                    ),
                ));
            }
        }
        if invalid.is_empty() {
            break;
        }
        for (i, reason) in invalid.into_iter().rev() {
            skipped_comments.push(skipped_comment(&names[i], &reason));
            proxies.remove(i);
            names.remove(i);
            emitted_nodes.remove(i);
        }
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
        if chain && emitted_nodes.iter().any(|n| chain_role(n) == "landing") {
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
            // No DIRECT fallback: an empty landing/relay group
            // would silently route chain traffic direct. The
            // group is omitted (landings dialing an empty relay
            // group were already skipped above).
            let landing = role_names(&emitted_nodes, &names, "landing");
            if !landing.is_empty() {
                groups.push(json!({"name": "落地节点", "type": "select",
                    "proxies": landing}));
            }
            let relay = role_names(&emitted_nodes, &names, "relay");
            if !relay.is_empty() {
                let mut relay_group = json!({"name": "中转节点",
                    "type": if ctx.chain_relay_auto { "url-test" } else { "select" },
                    "proxies": relay});
                if ctx.chain_relay_auto {
                    relay_group["url"] = json!("https://www.gstatic.com/generate_204");
                    relay_group["interval"] = json!(300);
                }
                groups.push(relay_group);
            }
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
    let yaml = indent_yaml_sequences(
        &serde_yaml::to_string(&ordered_yaml(&doc)).unwrap_or_default(),
    );
    if skipped_comments.is_empty() {
        yaml
    } else {
        // YAML comments above the document; parsers (including
        // render_mihomo_proxy_yaml) ignore them.
        format!("{}\n{yaml}", skipped_comments.join("\n"))
    }
}

/// Re-indent `serde_yaml::to_string` output so block sequences under
/// mapping keys are indented by 2 spaces (standard OpenClash / Clash /
/// Mihomo style: `proxies:\n  - name: ...`) instead of libyaml's
/// 0-space sequence indent (`proxies:\n- name: ...`).
fn indent_yaml_sequences(yaml: &str) -> String {
    let mut out = String::with_capacity(yaml.len() + 64);
    let mut seq_indents: Vec<usize> = Vec::new();
    let mut pending_key_indent: Option<usize> = None;
    for raw_line in yaml.split_inclusive('\n') {
        let (line, nl) = match raw_line.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (raw_line, ""),
        };
        let raw_indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = &line[raw_indent..];
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(raw_line);
            continue;
        }
        let is_seq_item = trimmed.starts_with("- ") || trimmed == "-";
        while let Some(&top) = seq_indents.last() {
            if raw_indent < top || (raw_indent == top && !is_seq_item) {
                seq_indents.pop();
            } else {
                break;
            }
        }
        if is_seq_item && pending_key_indent == Some(raw_indent) {
            seq_indents.push(raw_indent);
        }
        let extra = seq_indents.len() * 2;
        for _ in 0..extra {
            out.push(' ');
        }
        out.push_str(line);
        out.push_str(nl);
        pending_key_indent =
            if !is_seq_item && trimmed.ends_with(':') && !trimmed.contains(": ") {
                Some(raw_indent)
            } else {
                None
            };
    }
    out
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
        false,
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
    indent_yaml_sequences(
        &serde_yaml::to_string(&serde_yaml::Value::Mapping(out)).unwrap_or_default(),
    )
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
/// A WireGuard preview also carries its `[WireGuard ...]` section:
/// the proxy line alone references a section-name that exists
/// nowhere in the copied snippet.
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
    let line = full
        .lines()
        .nth(1)
        .filter(|line| !line.trim().is_empty() && !line.starts_with('['))
        .unwrap_or("")
        .to_string();
    if line.is_empty() || !line.contains("section-name=") {
        return line;
    }
    let mut section: Vec<&str> = Vec::new();
    let mut in_section = false;
    for l in full.lines() {
        let t = l.trim();
        if t.starts_with("[WireGuard ") {
            in_section = true;
        } else if in_section && (t.is_empty() || t.starts_with('[')) {
            break;
        }
        if in_section {
            section.push(l);
        }
    }
    if section.is_empty() {
        line
    } else {
        format!("{line}\n\n{}", section.join("\n"))
    }
}

/// Unique display names (clash/sing-box/surge/loon/qx all key nodes
/// by name/tag, duplicates make clients drop or shadow entries).
/// A node named like a builtin policy or a group we emit (DIRECT,
/// 节点选择, its region group, a service group, ...) is suffixed so
/// it cannot hijack that group's semantics in member/rule lines.
fn unique_names(
    nodes: &[ShareNode],
    info_names: &[String],
    reserved_names: &HashSet<String>,
) -> Vec<String> {
    let mut region_groups: HashSet<String> = nodes
        .iter()
        .map(|n| region_display(&n.region, &n.name))
        .collect();
    region_groups.extend(info_names.iter().cloned());
    // Template group names: a node taking one would shadow the
    // group in the template's member/rule lines.
    region_groups.extend(reserved_names.iter().cloned());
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

/// sing-box certificate_public_key_sha256 wants base64 of the
/// SPKI hash; a stored SPKI pin may be hex (with or without
/// colons) or already base64 (the sing-box spelling). Convert
/// hex, pass the rest through unchanged. Only ever call this
/// with an SPKI pin — the whole-certificate hash re-encoded
/// here was the P1 mix-up this split fixes.
fn singbox_spki_pin(fp: &str) -> String {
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
        } else if let Some(pem) = n
            .security
            .get("selfCertPem")
            .and_then(|v| v.as_str())
            .filter(|v| v.contains("BEGIN CERTIFICATE"))
        {
            // Self-signed naive target: naive TLS has no pin
            // field, so trust rides the certificate itself
            // (line array, the sing-box spelling).
            let lines: Vec<&str> = pem.lines().filter(|l| !l.trim().is_empty()).collect();
            tls.insert("certificate".into(), json!(lines));
        }
        if let Some(path) = value_str(
            &n.security,
            &["certificatePath", "certificate_path"],
        ) {
            tls.insert("certificate_path".into(), json!(path));
        }
        // ECH through node_ech so the echOpts/ech-opts aliases
        // (and query-only form) survive, normalised to the
        // sing-box spelling instead of cloning the raw block.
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
        return Some(Value::Object(tls));
    }
    if node_insecure(n) {
        tls.insert("insecure".into(), json!(true));
    }
    if n.protocol == "tuic"
        && value_bool(&n.settings, &["disableSni", "disable-sni", "disable_sni"])
            .unwrap_or(false)
    {
        tls.insert("disable_sni".into(), json!(true));
    }
    // SPKI pin only: a whole-certificate pin has no sing-box
    // field and the node was skipped in the render loop
    // (common_conflict_reason) instead of being re-encoded
    // into this field.
    let spki_pins = node_cert_public_key_fingerprints_owned(n);
    if !spki_pins.is_empty() {
        tls.insert(
            "certificate_public_key_sha256".into(),
            json!(spki_pins
                .iter()
                .map(|pin| singbox_spki_pin(pin))
                .collect::<Vec<_>>()),
        );
    }
    let alpn = node_alpn(n);
    if !alpn.is_empty() {
        tls.insert("alpn".into(), json!(alpn));
    } else if !default_alpn.is_empty() {
        tls.insert("alpn".into(), json!(default_alpn));
    }
    // QUIC protocols have no uTLS ClientHello to fingerprint.
    // random -> randomized; invalid values skip the node in
    // the render loop before this is called.
    let quic = matches!(n.protocol.as_str(), "hysteria2" | "tuic");
    let fp = normalize_fingerprint(node_fingerprint(n), "singbox")
        .unwrap_or_default();
    if !quic && (!fp.is_empty() || sec == "reality") {
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": if fp.is_empty() { "chrome".to_string() } else { fp },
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
                let ed_header = transport_early_data_header(n);
                t["early_data_header_name"] = json!(if ed_header.is_empty() {
                    "Sec-WebSocket-Protocol"
                } else {
                    ed_header
                });
            } else {
                let ed_header = transport_early_data_header(n);
                if !ed_header.is_empty() {
                    t["early_data_header_name"] = json!(ed_header);
                }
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
            let mut headers = serde_json::Map::new();
            for (k, v) in transport_headers(n) {
                if k.eq_ignore_ascii_case("host") {
                    if host.is_empty() {
                        t["host"] = json!([v]);
                    }
                } else {
                    headers.insert(k, json!(v));
                }
            }
            if !host.is_empty() {
                t["host"] = json!([host]);
            }
            if !headers.is_empty() {
                t["headers"] = Value::Object(headers);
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
    let names = unique_names(nodes, &ctx.info_names, &ctx.reserved_names);
    // ShadowTLS helper tags (`<name>-shadowtls`) join the same
    // tag namespace as node tags: a node literally named
    // `X-shadowtls` next to a shadowtls ss node `X` would
    // otherwise emit two outbounds with one tag and sing-box
    // rejects the profile. Allocate helper tags against every
    // node/info/reserved name up front.
    let helper_tags: HashMap<String, String> = {
        let mut used: HashSet<String> = names.iter().cloned().collect();
        used.extend(ctx.info_names.iter().cloned());
        used.extend(ctx.reserved_names.iter().cloned());
        used.insert("direct".to_string());
        used.insert("block".to_string());
        let mut map = HashMap::new();
        for (n, name) in nodes.iter().zip(names.iter()) {
            if shadowtls_params(n).is_some() {
                let base = format!("{name}-shadowtls");
                let mut tag = base.clone();
                let mut suffix = 2usize;
                while used.contains(&tag) {
                    tag = format!("{base} #{suffix}");
                    suffix += 1;
                }
                used.insert(tag.clone());
                map.insert(name.clone(), tag);
            }
        }
        map
    };
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut tags = Vec::new();
    let mut emitted_nodes: Vec<ShareNode> = Vec::new();
    let chain = chain_active(nodes);
    for (n, name) in nodes.iter().zip(names.iter()) {
        // Landing with no relay / stored dialer overriding the
        // relay group, and empty-credential nodes, skip (JSON
        // has no comment syntax) instead of dialing direct.
        if landing_skip_reason(nodes, n, ctx).is_some()
            || empty_credential_reason(n, uuid_override, pwd_override).is_some()
        {
            continue;
        }
        // Declared-old sing-box (<1.14) has no snell outbound;
        // an unknown type rejects the whole profile there.
        if n.protocol == "snell"
            && ctx.version_gate("singbox", "1.14.0", "snell").is_some()
        {
            continue;
        }
        let uuid = effective_uuid(n, uuid_override);
        let pwd_owned = effective_client_password(n, pwd_override);
        let pwd = pwd_owned.as_str();
        let net = node_net(n);
        if !singbox_transport_supported(&n.protocol, &net) {
            continue;
        }
        // sing-box shadowsocks/socks/snell/wireguard/mieru
        // outbounds have no `tls` field: a tls/reality security
        // layer (or ECH) on them cannot be expressed. Emitting
        // the plain outbound would silently downgrade (and
        // writing a `tls` key into socks breaks strict decoding
        // of the whole profile), so skip. http/naive/vless/
        // vmess/trojan/anytls/hysteria2/tuic do carry tls.
        // (JSON has no comment syntax, so the skip is silent
        // here like every other sing-box skip.)
        {
            let sec = crate::kernel::share::node_security_type(n);
            if matches!(sec.as_str(), "tls" | "reality")
                && matches!(
                    n.protocol.as_str(),
                    "shadowsocks" | "socks" | "snell" | "wireguard" | "mieru"
                )
            {
                continue;
            }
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
        // Fingerprint sing-box does not know (unsafe, netscape,
        // ...): skip instead of emitting an invalid utls block
        // or silently falling back to chrome. JSON has no
        // comment syntax, so the skip is silent here.
        {
            let sec = crate::kernel::share::node_security_type(n);
            let quic = matches!(n.protocol.as_str(), "hysteria2" | "tuic");
            let fp_invalid = if shadowtls_wrapper_params(n).is_some() {
                // Tri-state: unset -> chrome, `none` -> no utls
                // block, unknown -> skip.
                shadowtls_utls_fingerprint(n, "singbox").is_none()
            } else if !quic
                && n.protocol != "naive"
                && (matches!(sec.as_str(), "tls" | "reality")
                    || matches!(n.protocol.as_str(), "trojan" | "anytls"))
            {
                normalize_fingerprint(node_fingerprint(n), "singbox").is_none()
            } else {
                false
            };
            if fp_invalid {
                continue;
            }
        }
        // Wrappers sing-box cannot express (restls/jls/trojan-ss),
        // gRPC authority/multi-mode (unknown fields fail its strict
        // decoder), and snell forms outside v4/v6.
        if node_restls(n).is_some() || node_jls(n).is_some() || node_trojan_ss(n).is_some() {
            continue;
        }
        if net == "grpc"
            && (!transport_authority(n).is_empty()
                || transport_multi_mode(n)
                || transport_grpc_opts_invalid(n))
        {
            continue;
        }
        // Illegal packetEncoding would be emitted verbatim and
        // fail sing-box's strict decoder for the whole profile;
        // a non-string dialer would fold to direct; Reality with
        // support-x25519mlkem768=false (or garbage) has no
        // sing-box spelling and must not silently flip on.
        if node_packet_encoding_invalid(n) || node_chain_target_invalid(n) {
            continue;
        }
        if node_is_reality(n)
            && (!node_support_x25519_mlkem768(n)
                || node_support_x25519_mlkem768_invalid(n))
        {
            continue;
        }
        // sing-box `multiplex` exists only on the vless/vmess/
        // trojan/shadowsocks outbounds (their option structs
        // carry it); anytls (own session multiplexing), socks,
        // http and naive have no such field, and writing it
        // would fail strict decoding while omitting it would
        // silently change the dial shape a mihomo smux node
        // expects. Skip instead. (JSON has no comment syntax,
        // so the skip is silent here like every sing-box skip.)
        if node_multiplex_enabled(n) == Some(true)
            && matches!(n.protocol.as_str(), "anytls" | "socks" | "http" | "naive")
        {
            continue;
        }
        if common_conflict_reason(n, "sing-box").is_some() {
            continue;
        }
        // sing-box flow knows plain Vision only.
        if node_flow_udp443(n) {
            continue;
        }
        // Cert pin needs a TLS block to ride; without one (ss
        // plain, snell, mieru, wireguard, socks, sec=none) it
        // would be silently dropped. Naive keeps its narrowed
        // TLS form. ss+ShadowTLS emits the pin in its detour
        // TLS block, so it is expressible.
        if node_has_cert_pin(n)
            && n.protocol != "naive"
            && singbox_tls(n, &[]).is_none()
            && shadowtls_wrapper_params(n).is_none()
        {
            continue;
        }
        // ShadowTLS: sing-box models it only as the ss detour
        // half. A non-ss wrapper would be silently stripped to
        // a direct outbound, an empty ss password cannot
        // connect, and a version other than 2/3 has no sing-box
        // spelling; all skip. (JSON has no comment syntax, so
        // the skip is silent here rather than invalid JSON.)
        if let Some((_, password, version)) = shadowtls_wrapper_params(n) {
            if n.protocol != "shadowsocks"
                || password.is_empty()
                || !matches!(version, 2 | 3)
                || shadowtls_version_invalid(n)
            {
                continue;
            }
        }
        // WireGuard: the sing-box endpoint has no dns /
        // remote-dns-resolve spelling, so a node carrying either
        // would silently lose it; invalid address/allowed/dns
        // values likewise skip instead of breaking the profile.
        if n.protocol == "wireguard"
            && (wg_invalid_reason(n).is_some()
                || !wg_dns_list(n).is_empty()
                || wg_remote_dns_resolve(n).unwrap_or(false))
        {
            continue;
        }
        // ECH on protocols with no sing-box TLS block here.
        if node_ech(n).is_some()
            && matches!(
                n.protocol.as_str(),
                "shadowsocks" | "socks" | "snell" | "mieru" | "wireguard"
            )
        {
            continue;
        }
        // TUIC port hopping has no sing-box outbound spelling.
        if n.protocol == "tuic"
            && (!node_ports(n).is_empty() || node_hop_interval(n).is_some())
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
                let pe = node_packet_encoding(n);
                if pe != "none" {
                    o.insert("packet_encoding".into(), json!(pe));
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
            "vmess" => {
                o.insert("type".into(), json!("vmess"));
                o.insert("uuid".into(), json!(uuid));
                o.insert(
                    "security".into(),
                    json!(node_vmess_cipher(n)),
                );
                o.insert("alter_id".into(), json!(node_alter_id(n)));
                if ["packetEncoding", "packet-encoding", "packet_encoding"]
                    .iter()
                    .any(|k| n.settings.get(k).is_some())
                {
                    let pe = node_packet_encoding(n);
                    if pe != "none" {
                        o.insert("packet_encoding".into(), json!(pe));
                    }
                }
                if value_bool(
                    &n.settings,
                    &["globalPadding", "global-padding", "global_padding"],
                ) == Some(true)
                {
                    o.insert("global_padding".into(), json!(true));
                }
                if value_bool(
                    &n.settings,
                    &[
                        "authenticatedLength",
                        "authenticated-length",
                        "authenticated_length",
                    ],
                ) == Some(true)
                {
                    o.insert("authenticated_length".into(), json!(true));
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
                // sing-box requires IETF-prefixed AEAD ChaCha20 cipher names
                // (`chacha20-ietf-poly1305` / `xchacha20-ietf-poly1305`),
                // whereas `node_ss_method` keeps `chacha20-poly1305` for
                // Clash/Mihomo compatibility.
                let ss_method = match node_ss_method(n).as_str() {
                    "chacha20-poly1305" => "chacha20-ietf-poly1305".to_string(),
                    "xchacha20-poly1305" => "xchacha20-ietf-poly1305".to_string(),
                    other => other.to_string(),
                };
                o.insert("method".into(), json!(ss_method));
                o.insert("password".into(), json!(pwd));
                if !node_udp_enabled(n) {
                    // Explicit udp=false, or the TCP-only
                    // ShadowTLS wrapper below.
                    o.insert("network".into(), json!("tcp"));
                }
                if value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"])
                    == Some(true)
                {
                    let version = value_i64(
                        &n.settings,
                        &["udpOverTcpVersion", "udp-over-tcp-version", "udp_over_tcp_version"],
                    )
                    .unwrap_or(2);
                    o.insert(
                        "udp_over_tcp".into(),
                        json!({ "enabled": true, "version": version }),
                    );
                }
                // multiplex (with multiplexOpts protocol/
                // padding/max_connections) is inserted by the
                // generic block below.
                if value_bool(&n.settings, TCP_FAST_OPEN_KEYS) == Some(true) {
                    o.insert("tcp_fast_open".into(), json!(true));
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
                    let stls_tag = helper_tags
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| format!("{name}-shadowtls"));
                    let mut tls = json!({
                        "enabled": true,
                        "server_name": host,
                    });
                    if node_insecure(n) {
                        tls["insecure"] = json!(true);
                    }
                    let spki_pins = node_cert_public_key_fingerprints_owned(n);
                    if !spki_pins.is_empty() {
                        tls["certificate_public_key_sha256"] = json!(spki_pins
                            .iter()
                            .map(|pin| singbox_spki_pin(pin))
                            .collect::<Vec<_>>());
                    }
                    // Unset -> chrome utls; explicit `none` ->
                    // no utls block at all; unknown values were
                    // skipped above.
                    if let Some(Some(fp)) =
                        shadowtls_utls_fingerprint(n, "singbox")
                    {
                        tls["utls"] = json!({
                            "enabled": true,
                            "fingerprint": fp,
                        });
                    }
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
                    // shadowtls outbound, not the ss one. A chain
                    // landing likewise dials the relay group from
                    // the shadowtls half: the ss outbound's detour
                    // slot is already taken by the wrapper, so
                    // leaving the helper detour-less would dial
                    // the landing direct, bypassing the relay.
                    if !chain_target.is_empty() {
                        stls["detour"] = json!(chain_target);
                    } else if chain && chain_role(n) == "landing" {
                        stls["detour"] = json!("中转节点");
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
                    let mut obfs = json!({
                        "type": if obfs_ty.is_empty() { "salamander" } else { &obfs_ty },
                        "password": obfs_pwd,
                    });
                    if let Some((min, max)) = node_gecko_packet_sizes(n) {
                        if let Some(min) = min {
                            obfs["min_packet_size"] = json!(min);
                        }
                        if let Some(max) = max {
                            obfs["max_packet_size"] = json!(max);
                        }
                    }
                    o.insert("obfs".into(), obfs);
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
                    value_bandwidth_mbps(&n.settings, &["up", "upMbps", "up_mbps", "up-mbps", "uploadBandwidth", "upload-bandwidth", "upload_bandwidth"])
                {
                    o.insert("up_mbps".into(), json!(up));
                }
                if let Some(down) =
                    value_bandwidth_mbps(&n.settings, &["down", "downMbps", "down_mbps", "down-mbps", "downloadBandwidth", "download-bandwidth", "download_bandwidth"])
                {
                    o.insert("down_mbps".into(), json!(down));
                }
                if let Some((lo, hi)) = node_hop_interval(n) {
                    o.insert("hop_interval".into(), json!(format!("{lo}s")));
                    if hi > lo {
                        o.insert("hop_interval_max".into(), json!(format!("{hi}s")));
                    }
                }
                if let Some(profile) = value_str(
                    &n.settings,
                    &["bbrProfile", "bbr-profile", "bbr_profile"],
                ) {
                    o.insert("bbr_profile".into(), json!(profile));
                }
                // `ignore_client_bandwidth` is inbound-only in sing-box;
                // emitting it on Hysteria2 outbound fails strict JSON decode.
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
                        TUIC_CONGESTION_KEYS
                    )
                    .unwrap_or("bbr")),
                );
                if node_tuic_udp_over_stream(n) {
                    o.insert("udp_over_stream".into(), json!(true));
                } else if let Some(mode) =
                    value_str(&n.settings, TUIC_UDP_RELAY_KEYS)
                {
                    o.insert("udp_relay_mode".into(), json!(mode));
                }
                if node_zero_rtt(n) == Some(true) {
                    o.insert("zero_rtt_handshake".into(), json!(true));
                }
                if let Some(secs) = value_duration_secs(&n.settings, TUIC_HEARTBEAT_KEYS) {
                    o.insert("heartbeat".into(), json!(format!("{secs}s")));
                }
                if let Some(tls) = singbox_tls(n, &["h3"]) {
                    o.insert("tls".into(), tls);
                }
            }
            "anytls" => {
                o.insert("type".into(), json!("anytls"));
                o.insert("password".into(), json!(pwd));
                // sing-box idle intervals are Duration strings; omit when
                // unset so sing-box uses its official defaults (30s/30s/0).
                let (check, timeout, min_idle) = anytls_idle_session_opt(&n.settings);
                if let Some(v) = check {
                    o.insert("idle_session_check_interval".into(), json!(format!("{v}s")));
                }
                if let Some(v) = timeout {
                    o.insert("idle_session_timeout".into(), json!(format!("{v}s")));
                }
                if let Some(v) = min_idle {
                    o.insert("min_idle_session".into(), json!(v));
                }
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
                let username = node_username(n, username_override);
                if !username.is_empty() {
                    o.insert("username".into(), json!(username));
                }
                if !pwd.is_empty() {
                    o.insert("password".into(), json!(pwd));
                }
                // socks+tls was skipped above: the sing-box
                // socks outbound has no tls field.
            }
            "http" => {
                o.insert("type".into(), json!("http"));
                let username = node_username(n, username_override);
                if !username.is_empty() {
                    o.insert("username".into(), json!(username));
                }
                if !pwd.is_empty() {
                    o.insert("password".into(), json!(pwd));
                }
                if let Some(tls) = singbox_tls(n, &[]) {
                    o.insert("tls".into(), tls);
                }
            }
            "naive" => {
                o.insert("type".into(), json!("naive"));
                let username = node_username(n, username_override);
                if !username.is_empty() {
                    o.insert("username".into(), json!(username));
                }
                o.insert("password".into(), json!(pwd));
                // Field convention with the render side:
                // settings.quic (bool), settings.udpOverTcp (bool,
                // optional settings.udpOverTcpVersion),
                // settings.congestionControl (string) map to the
                // official quic / udp_over_tcp /
                // quic_congestion_control outbound fields.
                if value_bool(&n.settings, &["quic"]) == Some(true) {
                    o.insert("quic".into(), json!(true));
                }
                if value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"])
                    == Some(true)
                {
                    match value_i64(
                        &n.settings,
                        &["udpOverTcpVersion", "udp-over-tcp-version", "udp_over_tcp_version"],
                    ) {
                        Some(version) => {
                            o.insert(
                                "udp_over_tcp".into(),
                                json!({ "enabled": true, "version": version }),
                            );
                        }
                        None => {
                            o.insert("udp_over_tcp".into(), json!(true));
                        }
                    }
                }
                if let Some(cc) = value_str(&n.settings, TUIC_CONGESTION_KEYS) {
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
                if let Some(headers) = naive_extra_headers(n) {
                    o.insert("extra_headers".into(), headers.clone());
                }
                if let Some(v) = value_i64(&n.settings, &["insecureConcurrency", "insecure_concurrency", "insecure-concurrency"]) {
                    o.insert("insecure_concurrency".into(), json!(v));
                }
                if let Some(v) = value_i64(&n.settings, &["streamReceiveWindow", "stream_receive_window", "stream-receive-window"]) {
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
                if let Some(mtu) = wg_mtu(n) {
                    o.insert("mtu".into(), json!(mtu));
                }
                o.insert("address".into(), json!(wg_client_addresses(n)));
                o.insert("private_key".into(), json!(client_key));
                let mut peer = serde_json::Map::new();
                peer.insert("address".into(), json!(n.server));
                peer.insert("port".into(), json!(n.port));
                peer.insert("public_key".into(), json!(server_key));
                if let Some(psk) = wg_psk(n) {
                    peer.insert("pre_shared_key".into(), json!(psk));
                }
                peer.insert("allowed_ips".into(), json!(wg_allowed_ips(n)));
                if let Some(v) = wg_keepalive(n) {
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
                if node_multiplex_enabled(n) == Some(true) {
                    let mut mux = serde_json::Map::new();
                    mux.insert("enabled".into(), json!(true));
                    // Paired with the inbound side: multiplex
                    // serves {enabled, padding: true} over
                    // smux, so the client dials the same.
                    let (proto, padding, max_conn, min_streams, max_streams) =
                        node_multiplex_opts(n);
                    mux.insert(
                        "protocol".into(),
                        json!(proto.as_deref().unwrap_or("smux")),
                    );
                    mux.insert("padding".into(), json!(padding.unwrap_or(true)));
                    if let Some(v) = max_conn {
                        mux.insert("max_connections".into(), json!(v));
                    }
                    if let Some(v) = min_streams {
                        mux.insert("min_streams".into(), json!(v));
                    }
                    if let Some(v) = max_streams {
                        mux.insert("max_streams".into(), json!(v));
                    }
                    let (brutal_on, brutal_up, brutal_down) =
                        node_multiplex_brutal(n);
                    if brutal_on.is_some()
                        || brutal_up.is_some()
                        || brutal_down.is_some()
                    {
                        let mut brutal = serde_json::Map::new();
                        if let Some(on) = brutal_on {
                            brutal.insert("enabled".into(), json!(on));
                        }
                        if let Some(up) = brutal_up {
                            brutal.insert("up_mbps".into(), json!(up));
                        }
                        if let Some(down) = brutal_down {
                            brutal.insert("down_mbps".into(), json!(down));
                        }
                        mux.insert("brutal".into(), Value::Object(brutal));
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
                if value_bool(&n.settings, TCP_FAST_OPEN_KEYS) == Some(true) {
                    o.insert("tcp_fast_open".into(), json!(true));
                }
            }
            // domain_strategy was removed from sing-box; the
            // dial-field form is domain_resolver {server,
            // strategy} against the local DNS server this
            // document always emits. With a detour, dial fields
            // are ignored wholesale (official dial docs), so do
            // not pretend the strategy takes effect there.
            let has_detour = !node_detour(n).is_empty()
                || !node_dialer_proxy(n).is_empty()
                || (chain && chain_role(n) == "landing")
                || o.contains_key("detour");
            if !has_detour {
                if let Some(strategy) = value_str(
                    &n.settings,
                    &["dnsStrategy", "dns_strategy", "dns-strategy", "domainStrategy", "domain_strategy"],
                ) {
                    if matches!(
                        strategy,
                        "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
                    ) {
                        o.insert(
                            "domain_resolver".into(),
                            json!({ "server": "local", "strategy": strategy }),
                        );
                    }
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
    // Detour targets must be in the emitted set (or a group
    // this document emits, or direct/block): a missing target
    // makes sing-box reject the whole config, and an empty
    // relay group must not fall back to direct for landings.
    // Remove such nodes (with their shadow-tls helper),
    // cascading to dependents and detour cycles. JSON has no
    // comment syntax, so the skip carries no comment here.
    loop {
        let mut whitelist = dialer_group_whitelist(
            ctx,
            &emitted_nodes,
            &tags,
            chain,
            &["direct", "block"],
        );
        for ob in outbounds.iter().chain(endpoints.iter()) {
            if let Some(tag) = ob["tag"].as_str() {
                whitelist.insert(tag.to_string());
            }
        }
        let detour_of = |tag: &str| -> Option<String> {
            outbounds
                .iter()
                .chain(endpoints.iter())
                .find(|ob| ob["tag"].as_str() == Some(tag))
                .and_then(|ob| ob["detour"].as_str().map(|s| s.to_string()))
        };
        let mut edge: HashMap<String, Vec<String>> =
            pipeline_group_members(&emitted_nodes, &tags, ctx, chain);
        for tag in &tags {
            for candidate in std::iter::once(tag.clone())
                .chain(helper_tags.get(tag).cloned())
            {
                if let Some(target) = detour_of(&candidate) {
                    edge.insert(tag.clone(), vec![target]);
                }
            }
        }
        let in_cycle = names_in_dialer_cycle(&edge, &tags);
        let mut invalid: Vec<usize> = Vec::new();
        for (i, tag) in tags.iter().enumerate() {
            if in_cycle.contains(tag) {
                invalid.push(i);
                continue;
            }
            for candidate in std::iter::once(tag.clone())
                .chain(helper_tags.get(tag).cloned())
            {
                if let Some(target) = detour_of(&candidate) {
                    if !whitelist.contains(&target) {
                        invalid.push(i);
                        break;
                    }
                }
            }
        }
        if invalid.is_empty() {
            break;
        }
        for i in invalid.into_iter().rev() {
            let tag = tags.remove(i);
            emitted_nodes.remove(i);
            let helper = helper_tags
                .get(&tag)
                .cloned()
                .unwrap_or_else(|| format!("{tag}-shadowtls"));
            outbounds.retain(|ob| {
                ob["tag"].as_str() != Some(tag.as_str())
                    && ob["tag"].as_str() != Some(helper.as_str())
            });
            endpoints.retain(|ob| ob["tag"].as_str() != Some(tag.as_str()));
        }
    }
    let regions = region_group_map(&emitted_nodes, &tags, ctx);
    let visible = visible_names(&emitted_nodes, &tags, ctx);
    let mut all_outbounds: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = Vec::new();
    let mut geoip_rule_sets: Vec<Value> = Vec::new();
    let mut final_dest = "Proxy".to_string();
    if ctx.rules || ctx.region_groups || chain {
        let mut main_members: Vec<Value> = Vec::new();
        if chain && emitted_nodes.iter().any(|n| chain_role(n) == "landing") {
            main_members.push(json!("落地节点"));
        }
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
            if !landing.is_empty() {
                all_outbounds.push(json!({"type": "selector", "tag": "落地节点",
                    "outbounds": landing}));
            }
            let relay = role_names(&emitted_nodes, &tags, "relay");
            if !relay.is_empty() {
                let mut relay_group = json!({"type": if ctx.chain_relay_auto { "urltest" } else { "selector" },
                    "tag": "中转节点",
                    "outbounds": relay});
                if ctx.chain_relay_auto {
                    relay_group["url"] = json!("https://www.gstatic.com/generate_204");
                    relay_group["interval"] = json!("5m");
                }
                all_outbounds.push(relay_group);
            }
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
        // Private/LAN direct comes from the selected private
        // category (expanded first); hardcoding it here made
        // region-only profiles direct LAN traffic the operator
        // never asked for and duplicated the selected rule.
        let mut geoip_codes: Vec<String> = Vec::new();
        if !ctx.rules && ctx.region_groups {
            // Region-only parity with clash (GEOIP,CN,DIRECT).
            geoip_codes.push("cn".to_string());
            route_rules.push(json!({"rule_set": ["geoip-cn"], "outbound": "direct"}));
        }
        for r in pipeline_rules(ctx) {
            let dest = singbox_target(&r.target);
            let is_reject = dest == "block";
            let mut rule = match r.kind {
                "DOMAIN" => json!({"domain": [r.value]}),
                "DOMAIN-SUFFIX" => json!({"domain_suffix": [r.value]}),
                "DOMAIN-KEYWORD" => json!({"domain_keyword": [r.value]}),
                "IP-CIDR" | "IP-CIDR6" => json!({"ip_cidr": [r.value]}),
                "GEOIP" if r.value == "LAN" => json!({"ip_is_private": true}),
                "GEOIP" => {
                    let code = r.value.to_ascii_lowercase();
                    if !geoip_codes.contains(&code) {
                        geoip_codes.push(code.clone());
                    }
                    json!({"rule_set": [format!("geoip-{code}")]})
                }
                _ => continue,
            };
            if is_reject {
                rule["action"] = json!("reject");
            } else {
                rule["outbound"] = json!(dest);
            }
            route_rules.push(rule);
        }
        final_dest = if ctx.rules { FINAL_GROUP.into() } else { MAIN_GROUP.into() };
        if !geoip_codes.is_empty() {
            // Attach remote sing-geoip binary rule-sets for sing-box 1.12+
            // (legacy `geoip` route rule field was removed in 1.12.0).
            let rs: Vec<Value> = geoip_codes
                .iter()
                .map(|code| {
                    json!({
                        "tag": format!("geoip-{code}"),
                        "type": "remote",
                        "format": "binary",
                        "url": format!("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{code}.srs"),
                        "http_client": "rule-set-download",
                    })
                })
                .collect();
            geoip_rule_sets = rs;
        }
    } else {
        let mut selector_outbounds = if tags.is_empty() {
            let mut v = ctx.info_names.clone();
            v.push("direct".to_string());
            v
        } else {
            tags.clone()
        };
        selector_outbounds.dedup();
        all_outbounds.push(json!({
            "type": "selector",
            "tag": "Proxy",
            "outbounds": selector_outbounds,
        }));
    }
    for name in &ctx.info_names {
        all_outbounds.push(json!({"type": "socks", "tag": name, "server": "127.0.0.1", "server_port": 1, "version": "5"}));
    }
    all_outbounds.extend(outbounds);
    all_outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    let mut doc = json!({ "outbounds": all_outbounds });
    if !endpoints.is_empty() {
        doc["endpoints"] = json!(endpoints);
    }
    // Always emit the minimal DNS + route.default_domain_resolver:
    // pure-node documents previously had no DNS at all, so a
    // per-outbound domain_resolver (and hostname server
    // resolution on 1.14+) dangled.
    doc["dns"] = json!({"servers": [{"tag": "local", "type": "local"}], "final": "local"});
    if ctx.rules || ctx.region_groups || chain {
        let mut route = json!({
            "rules": route_rules,
            "final": final_dest,
            "auto_detect_interface": true,
            "default_domain_resolver": "local",
        });
        if !geoip_rule_sets.is_empty() {
            // download_detour is removed in sing-box 1.16; the
            // 1.14+ form is http_clients + default_http_client.
            doc["http_clients"] = json!([{
                "tag": "rule-set-download",
                "detour": MAIN_GROUP,
            }]);
            route["default_http_client"] = json!("rule-set-download");
            route["rule_set"] = json!(geoip_rule_sets);
        }
        doc["route"] = route;
    } else {
        doc["route"] = json!({
            "final": "Proxy",
            "auto_detect_interface": true,
            "default_domain_resolver": "local",
        });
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
    out.extend(ctx.reserved_names.iter().map(|n| sanitize_surge_token(n)));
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
    if !v.is_empty() && !has_control(v) {
        parts.push(format!("{k}={v}"));
    }
}

/// ShadowTLS wrapper fields for any protocol (shadowtls_params is
/// ss-only): (handshake host, password, version).
fn shadowtls_text_params(n: &ShareNode) -> Option<(String, String, i64)> {
    // Empty-password wrappers are skipped by text_skip_reason
    // before any arm runs; never degrade to plain here.
    let (host, password, version) = shadowtls_wrapper_params(n)?;
    if password.is_empty() {
        return None;
    }
    Some((host, password, version))
}

/// Loon certificate pin parts: `tls-cert-sha256` for the
/// whole-certificate pin, `tls-pubkey-sha256` for an SPKI-only
/// pin (the two hashes are different values; Loon spells both,
/// so neither kind has to be re-encoded into the other).
fn loon_pin_parts(n: &ShareNode) -> Vec<String> {
    // Loon spells both kinds; tls-pubkey-sha256 takes priority
    // when both are present. Emit both so neither stored pin is
    // silently dropped (one SPKI pin: Loon takes a single value).
    let mut parts = Vec::new();
    let whole = node_cert_fingerprint_owned(n);
    if !whole.is_empty() {
        if let Some(hex) = canonical_cert_pin_hex(&whole) {
            parts.push(format!("tls-cert-sha256={hex}"));
        }
    }
    if let Some(pin) = node_cert_public_key_fingerprints_owned(n).into_iter().next() {
        if let Some(hex) = canonical_cert_pin_hex(&pin) {
            parts.push(format!("tls-pubkey-sha256={hex}"));
        }
    }
    parts
}

/// QX pin parts: tls-pubkey-sha256 wins over tls-cert-sha256
/// when both are set (official sample.conf: the cert pin is
/// ignored then), so emit only the effective one. Hex form.
fn qx_pin_parts(n: &ShareNode) -> Vec<String> {
    if let Some(pin) = node_cert_public_key_fingerprints_owned(n).into_iter().next() {
        if let Some(hex) = canonical_cert_pin_hex(&pin) {
            return vec![format!("tls-pubkey-sha256={hex}")];
        }
    }
    let whole = node_cert_fingerprint_owned(n);
    if !whole.is_empty() {
        if let Some(hex) = canonical_cert_pin_hex(&whole) {
            return vec![format!("tls-cert-sha256={hex}")];
        }
    }
    Vec::new()
}

/// SS cipher whitelist + spelling for text formats. Outside the
/// list the client would reject the line (or the whole profile),
/// so the node skips with a reason instead.
fn text_ss_method(n: &ShareNode, format: &str) -> Option<String> {
    let method = node_ss_method(n);
    let aead = matches!(
        method.as_str(),
        "aes-128-gcm" | "aes-192-gcm" | "aes-256-gcm"
            | "chacha20-poly1305" | "xchacha20-poly1305"
            | "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
    );
    let ok = aead || (format == "qx" && method == "chacha20");
    if !ok {
        return None;
    }
    Some(match (format, method.as_str()) {
        ("surge", "chacha20-poly1305") => "chacha20-ietf-poly1305".into(),
        ("surge", "xchacha20-poly1305") => "xchacha20-ietf-poly1305".into(),
        _ => method,
    })
}

/// Extra key=value fields so stored values are not silently
/// dropped: anytls idle session, hy2 bbr/ignore-bandwidth/
/// gecko packet sizes, ss udp-over-tcp. Only the Surge
/// spellings are confirmed; Loon/QX have no confirmed key for
/// any of these, so those formats skip such nodes in
/// text_skip_reason instead of receiving invented keys.
fn text_extra_fields(n: &ShareNode, parts: &mut Vec<String>, format: &str) {
    if format != "surge" {
        return;
    }
    if n.protocol == "anytls" {
        let (check, timeout, min_idle) = anytls_idle_session_opt(&n.settings);
        if let Some(v) = check {
            parts.push(format!("idle-session-check-interval={v}"));
        }
        if let Some(v) = timeout {
            parts.push(format!("idle-session-timeout={v}"));
        }
        if let Some(v) = min_idle {
            parts.push(format!("min-idle-session={v}"));
        }
    }
    if n.protocol == "hysteria2" {
        if let Some(profile) = value_str(
            &n.settings,
            &["bbrProfile", "bbr-profile", "bbr_profile"],
        ) {
            push_kv(parts, "bbr-profile", &sanitize_kv_value(profile));
        }
        if value_bool(
            &n.settings,
            &[
                "ignoreClientBandwidth",
                "ignore-client-bandwidth",
                "ignore_client_bandwidth",
            ],
        )
        .unwrap_or(false)
        {
            parts.push("ignore-client-bandwidth=true".into());
        }
        if let Some((min, max)) = node_gecko_packet_sizes(n) {
            if let Some(min) = min {
                parts.push(format!("gecko-min-packet-size={min}"));
            }
            if let Some(max) = max {
                parts.push(format!("gecko-max-packet-size={max}"));
            }
        }
    }
    if n.protocol == "shadowsocks"
        && value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"]).unwrap_or(false)
    {
        parts.push("udp-over-tcp=true".into());
    }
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
    // ECH: Surge spells `ech-config=` when a config is stored
    // (protocol/REALITY limits are named by
    // security_layer_skip_reason via common_conflict_reason
    // below); a query-only ECH (empty config) is still ECH and
    // no text format can spell it, and Loon/QX have no ECH key.
    if let Some((config, _query)) = node_ech(n) {
        if !(format == "surge" && !config.is_empty()) {
            return Some(format!("{label} cannot express ECH"));
        }
    }
    // Empty credential cannot connect (socks/http no-auth is
    // legitimate; token-only TUIC survives only where a token
    // form exists: Surge yes, Loon/QX no).
    match n.protocol.as_str() {
        "vless" | "vmess" if f.uuid.trim().is_empty() => {
            return Some(format!("{} uuid empty", n.protocol));
        }
        "tuic"
            if f.uuid.trim().is_empty()
                && (format != "surge"
                    || value_str(&n.settings, &["token"]).unwrap_or("").trim().is_empty()) =>
        {
            return Some("tuic uuid empty".to_string());
        }
        "trojan" | "shadowsocks" | "anytls" | "hysteria2" | "snell"
        | "mieru" | "naive"
            if f.pwd.trim().is_empty() =>
        {
            return Some(format!("{} password empty", n.protocol));
        }
        _ => {}
    }
    if n.protocol == "vmess"
        && (value_bool(
            &n.settings,
            &["globalPadding", "global-padding", "global_padding"],
        )
        .unwrap_or(false)
            || value_bool(
                &n.settings,
                &[
                    "authenticatedLength",
                    "authenticated-length",
                    "authenticated_length",
                ],
            )
            .unwrap_or(false))
    {
        return Some(format!(
            "{label} cannot express vmess global-padding/authenticated-length"
        ));
    }
    if n.protocol == "tuic" && node_tuic_udp_over_stream(n) {
        return Some(format!("{label} cannot express tuic udp-over-stream"));
    }
    // ShadowTLS wrapper: empty password, QX (no syntax), Loon
    // non-ss, and Surge protocols without shadow-tls-* keys all
    // skip instead of emitting plain.
    if let Some((_, password, version)) = shadowtls_wrapper_params(n) {
        if password.is_empty() {
            return Some("shadow-tls password empty".into());
        }
        if !matches!(version, 2 | 3) || shadowtls_version_invalid(n) {
            let version = shadowtls_invalid_version(n)
                .unwrap_or_else(|| version.to_string());
            return Some(format!("{label} cannot express shadow-tls version {version}"));
        }
        let expressible = match format {
            "surge" => matches!(
                n.protocol.as_str(),
                "trojan" | "vmess" | "vless" | "shadowsocks"
            ),
            "loon" => n.protocol == "shadowsocks",
            _ => false,
        };
        if !expressible {
            return Some(format!(
                "{label} cannot express shadow-tls on {}",
                n.protocol
            ));
        }
        let stls_fp = shadowtls_fingerprint(n);
        if format == "surge" {
            // Tri-state: unset -> client-fingerprint=
            // chromium-155, explicit `none` -> client-
            // fingerprint=none, unmappable -> skip.
            if shadowtls_utls_fingerprint(n, "surge").is_none() {
                return Some(format!(
                    "Surge cannot express shadow-tls fingerprint {}",
                    stls_fp.trim()
                ));
            }
        } else if !stls_fp.trim().is_empty() && stls_fp.trim() != "chrome" {
            // Loon (QX never reaches here) has no fingerprint
            // key and no uTLS-off spelling: anything but the
            // chrome default — explicit `none` included —
            // skips instead of silently applying Loon's own
            // profile.
            return Some(format!(
                "{label} cannot express shadow-tls fingerprint {}",
                stls_fp.trim()
            ));
        }
    }
    // SS cipher whitelist (Surge/Loon/QX).
    if n.protocol == "shadowsocks" && text_ss_method(n, format).is_none() {
        return Some(format!(
            "{label} cannot express shadowsocks cipher {}",
            node_ss_method(n)
        ));
    }
    // QX has no snell type at all (official sample.conf).
    if format == "qx" && n.protocol == "snell" {
        return Some("Quantumult X cannot express snell".into());
    }
    // Loon Snell: OpenSnell v4/v5 only, obfs none/http.
    if format == "loon" && n.protocol == "snell" {
        let version = snell_version(&n.settings);
        let (obfs_ty, _) = node_obfs(n);
        if !matches!(version, 4 | 5)
            || !matches!(obfs_ty.as_str(), "" | "none" | "http")
        {
            return Some(format!(
                "Loon cannot express snell version {version} obfs {}",
                if obfs_ty.is_empty() { "none" } else { &obfs_ty }
            ));
        }
    }
    // Mieru in Loon/QX: TCP carrier only (net=udp is a different
    // carrier, not "udp relay on"), no port-range, and the
    // traffic-pattern/multiplexing/handshake-mode values have no
    // documented Loon/QX key: non-default values skip instead of
    // being written as invented keys or dropped.
    if matches!(format, "loon" | "qx") && n.protocol == "mieru" {
        if f.net == "udp" {
            return Some(format!("{label} cannot express mieru UDP transport"));
        }
        if value_str(&n.settings, &["portRange", "port-range", "port_range"])
            .is_some_and(|v| !v.trim().is_empty())
        {
            return Some(format!("{label} cannot express mieru port-range"));
        }
        if mieru_traffic_pattern_string(&n.settings)
            .is_some_and(|p| p.is_some())
            || mieru_multiplexing(&n.settings).is_some()
            || mieru_handshake_mode(&n.settings).is_some()
        {
            return Some(format!(
                "{label} cannot express mieru traffic-pattern/multiplexing/handshake-mode"
            ));
        }
    }
    // Transport/protocol combinations the text forms cannot
    // carry (ws/grpc on ss/socks/http/anytls/snell, ...).
    // Surge VLESS additionally carries grpc/xhttp.
    let transport_ok = match n.protocol.as_str() {
        "vless" if format == "surge" => {
            matches!(
                f.net.as_str(),
                "tcp" | "ws" | "grpc" | "httpupgrade" | "xhttp"
            )
        }
        "vless" | "vmess" | "trojan" => {
            matches!(f.net.as_str(), "tcp" | "ws" | "grpc" | "httpupgrade")
        }
        "hysteria2" | "tuic" => matches!(f.net.as_str(), "quic" | "udp" | "tcp"),
        "mieru" => matches!(f.net.as_str(), "tcp" | "udp"),
        "wireguard" => matches!(f.net.as_str(), "udp" | "tcp"),
        _ => f.net == "tcp",
    };
    if !transport_ok {
        return Some(format!(
            "{label} cannot express {} transport {}",
            n.protocol, f.net
        ));
    }
    // packetEncoding: xudp is the text default; packetaddr/none
    // would be silently changed, so skip. Illegal values
    // (non-string folded to xudp before, unknown strings,
    // conflicting aliases) skip too.
    if node_packet_encoding_invalid(n) {
        return Some(format!(
            "{label} cannot express packetEncoding invalid"
        ));
    }
    if matches!(n.protocol.as_str(), "vless" | "vmess")
        && node_packet_encoding(n) != "xudp"
    {
        return Some(format!(
            "{label} cannot express packetEncoding {}",
            node_packet_encoding(n)
        ));
    }
    if node_chain_target_invalid(n) {
        return Some(format!(
            "{label} cannot express dialer-proxy/detour invalid"
        ));
    }
    if f.net == "grpc" && transport_grpc_opts_invalid(n) {
        return Some(format!(
            "{label} cannot express grpc authority/multi-mode invalid"
        ));
    }
    // uTLS fingerprint: Surge carries client-fingerprint
    // (chromium-155/apple-26/none only); Loon/QX only survive
    // the chrome default. QUIC fingerprints are stale residue
    // and stay ignored.
    if !matches!(n.protocol.as_str(), "hysteria2" | "tuic" | "wireguard" | "mieru" | "snell") {
        let fp = node_fingerprint(n);
        if format == "surge" {
            // client-fingerprint knows chromium-155/apple-26/
            // none only: firefox/android/360/qq/unsafe/random/
            // netscape skip, never emit a profile Surge does
            // not have.
            if f.tls && normalize_fingerprint(fp, "surge").is_none() {
                return Some(format!(
                    "Surge cannot express fingerprint {}",
                    fp.trim()
                ));
            }
        } else if !fp.trim().is_empty() && fp.trim() != "chrome" {
            return Some(format!(
                "{label} cannot express fingerprint {}",
                fp.trim()
            ));
        }
    }
    // ALPN: Surge arms emit alpn=; Loon/QX only survive defaults.
    if format != "surge" {
        let alpn = node_alpn(n);
        let default_alpn = alpn.is_empty()
            || alpn == ["h3"]
            || alpn == ["h2", "http/1.1"];
        if !default_alpn {
            return Some(format!("{label} cannot express alpn {}", alpn.join(",")));
        }
    }
    if node_is_reality(n) && node_support_x25519_mlkem768_invalid(n) {
        return Some(format!(
            "{label} cannot express supportX25519Mlkem768 invalid"
        ));
    }
    if node_is_reality(n) && !node_support_x25519_mlkem768(n) {
        return Some(format!(
            "{label} cannot express supportX25519Mlkem768=false"
        ));
    }
    if let Some(reason) = common_conflict_reason(n, label) {
        return Some(reason);
    }
    // Surge/Loon carry flow=xtls-rprx-vision-udp443; QX support
    // is unconfirmed, so it skips instead of downgrading.
    if format == "qx" && node_flow_udp443(n) {
        return Some(format!(
            "{label} cannot express flow xtls-rprx-vision-udp443"
        ));
    }
    if node_has_cert_pin(n) {
        let pin_ok = match format {
            "surge" => !matches!(n.protocol.as_str(), "snell" | "mieru" | "wireguard"),
            "loon" => {
                f.tls
                    && matches!(
                        n.protocol.as_str(),
                        "vless" | "vmess" | "trojan" | "hysteria2" | "anytls"
                    )
            }
            // QX: tls-verification + tls-cert-sha256 /
            // tls-pubkey-sha256 on its TLS forms.
            _ => {
                f.tls
                    && matches!(
                        n.protocol.as_str(),
                        "vless" | "vmess" | "trojan" | "hysteria2" | "anytls"
                            | "shadowsocks" | "socks" | "http"
                    )
            }
        };
        if !pin_ok {
            return Some(format!("{label} cannot express certificate pin"));
        }
    }
    // Multiplex (smux) has no Surge/Loon/QX spelling for any
    // protocol, not just ss: emitting the node plain would
    // silently change the dial shape.
    if node_multiplex_enabled(n).unwrap_or(false)
        && matches!(
            n.protocol.as_str(),
            "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http"
                | "anytls" | "naive"
        )
    {
        return Some(format!(
            "{label} cannot express {} multiplex",
            n.protocol
        ));
    }
    if n.protocol == "shadowsocks"
        && value_i64(&n.settings, &["udpOverTcpVersion", "udp-over-tcp-version", "udp_over_tcp_version"])
            .unwrap_or(1)
            > 1
    {
        return Some(format!("{label} cannot express udp-over-tcp version 2"));
    }
    if n.protocol == "wireguard" && wg_remote_dns_resolve(n).unwrap_or(false) {
        return Some(format!("{label} cannot express wireguard remote-dns-resolve"));
    }
    // Invalid tunnel address / allowed-ips / dns values are
    // spliced into section and peer lines: skip, never inject.
    if n.protocol == "wireguard" {
        if let Some(reason) = wg_invalid_reason(n) {
            return Some(reason.to_string());
        }
    }
    // Surge/Loon WireGuard has one self-ip/interface-ip and one
    // v6 slot: multiple addresses of one family would repeat
    // the key, so skip instead.
    if n.protocol == "wireguard" && format != "qx" {
        let addresses = wg_client_addresses(n);
        let v4 = addresses.iter().filter(|a| !a.contains(':')).count();
        let v6 = addresses.iter().filter(|a| a.contains(':')).count();
        if v4 > 1 || v6 > 1 {
            return Some(format!(
                "{label} cannot express wireguard multiple tunnel addresses"
            ));
        }
    }
    // VMess cipher whitelists: QX method knows
    // auto/aes-128-gcm/chacha20-poly1305/none; Loon's positional
    // cipher knows auto/aes-128-gcm/chacha20-poly1305. zero and
    // anything else skips with a comment, never downgrades.
    if n.protocol == "vmess" && format != "surge" {
        let cipher = value_str(&n.settings, &["cipher", "security"])
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        let ok = match format {
            "qx" => matches!(
                cipher.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305"
                    | "chacha20-ietf-poly1305" | "none"
            ),
            _ => matches!(
                cipher.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305"
                    | "chacha20-ietf-poly1305"
            ),
        };
        if !ok {
            return Some(format!(
                "{label} cannot express vmess cipher {cipher}"
            ));
        }
    }
    // Unconfirmed Loon/QX keys (see text_extra_fields): a node
    // carrying those values skips there instead of receiving
    // an invented key or silently losing the value. Surge
    // keeps its confirmed spellings.
    if format != "surge" {
        if n.protocol == "anytls" {
            if let Some((check, timeout, min_idle)) =
                anytls_idle_explicit(&n.settings)
            {
                if (check, timeout, min_idle) != (30, 30, 0) {
                    return Some(format!(
                        "{label} cannot express anytls idle-session settings"
                    ));
                }
            }
        }
        if n.protocol == "hysteria2" {
            if value_str(
                &n.settings,
                &["bbrProfile", "bbr-profile", "bbr_profile"],
            )
            .is_some()
            {
                return Some(format!("{label} cannot express hysteria2 bbr-profile"));
            }
            if value_bool(
                &n.settings,
                &[
                    "ignoreClientBandwidth",
                    "ignore-client-bandwidth",
                    "ignore_client_bandwidth",
                ],
            )
            .unwrap_or(false)
            {
                return Some(format!(
                    "{label} cannot express hysteria2 ignore-client-bandwidth"
                ));
            }
            if let Some((min, max)) = node_gecko_packet_sizes(n) {
                if min.is_some() || max.is_some() {
                    return Some(format!(
                        "{label} cannot express hysteria2 gecko packet sizes"
                    ));
                }
            }
        }
        if n.protocol == "shadowsocks"
            && value_bool(&n.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"])
                .unwrap_or(false)
        {
            return Some(format!("{label} cannot express shadowsocks udp-over-tcp"));
        }
    }
    // Loon socks has no TLS form; never degrade to plain socks5.
    if format == "loon" && n.protocol == "socks" && f.tls {
        return Some("Loon cannot express socks over TLS".into());
    }
    // Text port-hopping interval is a single value.
    if matches!(n.protocol.as_str(), "hysteria2" | "tuic") {
        if let Some((lo, hi)) = node_hop_interval(n) {
            if hi > lo {
                return Some(format!(
                    "{label} cannot express port-hopping interval range {lo}-{hi}"
                ));
            }
        }
    }
    if n.protocol == "mieru"
        && matches!(mieru_traffic_pattern_string(&n.settings), Some(None))
    {
        return Some(format!("{label} cannot express mieru traffic-pattern"));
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
        if let Some(pk) =
            value_str(&n.settings, &["publicKey", "peerPublicKey", "public-key"])
        {
            credentials.push(("public key", pk.to_string(), format == "loon"));
        }
        if let Some(psk) = wg_psk(n) {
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
    if format == "surge" && (f.host.contains('"') || f.host.contains('|')) {
        return Some("host contains characters Surge ws-headers cannot represent".into());
    }
    // Reject control characters or INI/KV delimiters in extra fields
    // emitted directly into Surge/Loon line-oriented profiles.
    for a in node_alpn(n) {
        if has_control(&a) || a.contains(',') {
            return Some(format!("alpn contains characters {label} cannot represent"));
        }
    }
    for (what, val) in [
        ("encryption", value_str(&n.settings, &["encryption"]).unwrap_or("")),
        ("token", value_str(&n.settings, &["token"]).unwrap_or("")),
        ("public-key", node_public_key(n)),
        ("short-id", node_short_id(n)),
        ("authority", transport_authority(n)),
    ] {
        if has_control(val) || val.contains(',') || (format == "loon" && val.contains('"')) {
            return Some(format!(
                "{what} contains characters {label} cannot represent"
            ));
        }
    }
    if let Some((st_host, st_pwd, _)) = shadowtls_text_params(n) {
        if has_control(&st_host) || st_host.contains(',') || has_control(&st_pwd) || st_pwd.contains(',') {
            return Some(format!(
                "shadow-tls parameters contain characters {label} cannot represent"
            ));
        }
    }
    if let Some(range) = value_str(&n.settings, &["portRange", "port-range", "port_range"]) {
        if has_control(range) || range.contains(',') {
            return Some(format!(
                "port-range contains characters {label} cannot represent"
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
    } else if has_control(&f.path)
        || has_control(&f.service_name)
        || f.path.contains('"')
        || f.service_name.contains('"')
    {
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
                    password.is_empty()
                        || !matches!(version, 2 | 3)
                        || shadowtls_version_invalid(n)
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
    let names = unique_names(nodes, &ctx.info_names, &ctx.reserved_names);
    let text_reserved = text_format_reserved_names(nodes, ctx);
    let mut used_text_names: HashSet<String> = HashSet::new();
    let mut lines = vec!["[Proxy]".to_string()];
    for info in &ctx.info_names {
        lines.push(format!("{} = ss, 127.0.0.1, 1, encrypt-method=aes-256-gcm, password=info", sanitize_surge_token(info)));
    }
    let mut emitted = Vec::new();
    let mut emitted_nodes: Vec<ShareNode> = Vec::new();
    let mut wg_sections: Vec<String> = Vec::new();
    let mut used_wg_sections: HashSet<String> = HashSet::new();
    // (line index, wireguard section index, underlying target)
    // per emitted node, for the dialer emit-set filter below.
    let mut emitted_meta: Vec<(usize, Option<usize>, String)> = Vec::new();
    let chain = chain_active(nodes);
    for (n, name) in nodes.iter().zip(names.iter()) {
        if let Some(reason) = landing_skip_reason(nodes, n, ctx) {
            lines.push(format!(
                "# {} skipped: {reason}",
                sanitize_surge_token(name)
            ));
            continue;
        }
        if let Some(version) = shadowtls_invalid_version(n) {
            lines.push(format!(
                "# {} skipped: Surge cannot express shadow-tls version {version}",
                sanitize_surge_token(name)
            ));
            continue;
        }
        if node_reality_missing_pbk(n)
            || text_ss_skip(n, "surge")
            || node_vless_encryption_missing_client(n)
        {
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
                    &node_cert_fingerprint_owned(n),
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
                // Surge VLESS (iOS 6.0+/Mac 6.12+) carries
                // grpc/xhttp; VMess does not.
                let net_ok = if n.protocol == "vless" {
                    matches!(
                        f.net.as_str(),
                        "tcp" | "ws" | "httpupgrade" | "grpc" | "xhttp"
                    )
                } else {
                    matches!(f.net.as_str(), "tcp" | "ws" | "httpupgrade")
                };
                if !net_ok {
                    lines.push(format!(
                        "# {} skipped: {} transport {} cannot be expressed in Surge",
                        f.name, n.protocol, f.net
                    ));
                    continue;
                }
                // grpc authority / extra xhttp headers have no
                // confirmed Surge key spelling: skip instead of
                // guessing a key or dropping the value.
                if (f.net == "grpc" && !transport_authority(n).is_empty())
                    || (f.net == "xhttp"
                        && transport_headers(n)
                            .iter()
                            .any(|(k, _)| !k.eq_ignore_ascii_case("host")))
                {
                    lines.push(format!(
                        "# {} skipped: {} transport {} headers/authority cannot be expressed in Surge",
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
                    // Surge encrypt-method only knows aes-128-gcm
                    // and chacha20-ietf-poly1305. `auto` dials aes
                    // (the server auto-identifies the body cipher);
                    // none/zero/unknown must skip, never silently
                    // become an encrypted node.
                    let method = match cipher.as_str() {
                        "auto" | "aes-128-gcm" => "aes-128-gcm",
                        "chacha20-poly1305" | "chacha20-ietf-poly1305" => {
                            "chacha20-ietf-poly1305"
                        }
                        _ => {
                            lines.push(format!(
                                "# {} skipped: vmess cipher {} cannot be expressed in Surge",
                                f.name, cipher
                            ));
                            continue;
                        }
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
                    &node_cert_fingerprint_owned(n),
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
                } else if f.net == "grpc" {
                    parts.push("grpc=true".into());
                    push_kv(&mut parts, "grpc-service-name", &f.service_name);
                    parts.push(format!(
                        "grpc-mode={}",
                        if transport_multi_mode(n) { "multi" } else { "gun" }
                    ));
                } else if f.net == "xhttp" {
                    parts.push("xhttp=true".into());
                    push_kv(
                        &mut parts, "xhttp-path",
                        if f.path.is_empty() { "/" } else { &f.path },
                    );
                    push_kv(&mut parts, "xhttp-host", &f.host);
                    if let Some(mode) = value_str(&n.transport, &["mode"]) {
                        if matches!(
                            mode,
                            "auto" | "packet-up" | "stream-up" | "stream-one"
                        ) {
                            push_kv(&mut parts, "xhttp-mode", mode);
                        }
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
                if let Some(up) = value_bandwidth_mbps(&n.settings, &["up", "upMbps", "up_mbps", "up-mbps", "uploadBandwidth", "upload-bandwidth", "upload_bandwidth"]) {
                    parts.push(format!("upload-bandwidth={up}"));
                }
                push_kv(
                    &mut parts,
                    "server-cert-fingerprint-sha256",
                    &node_cert_fingerprint_owned(n),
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
                    &node_cert_fingerprint_owned(n),
                );
                if let Some(v) = value_str(
                    &n.settings,
                    TUIC_CONGESTION_KEYS,
                ) {
                    push_kv(&mut parts, "congestion-control", &sanitize_kv_value(v));
                }
                if let Some(v) = value_str(
                    &n.settings,
                    TUIC_UDP_RELAY_KEYS,
                ) {
                    push_kv(&mut parts, "udp-relay-mode", &sanitize_kv_value(v));
                }
                if value_bool(&n.settings, &["disableSni", "disable-sni", "disable_sni"])
                    .unwrap_or(false)
                {
                    parts.push("disable-sni=true".into());
                }
                if node_zero_rtt(n).unwrap_or(false) {
                    parts.push("reduce-rtt=true".into());
                }
                if let Some(v) = value_duration_secs(
                    &n.settings,
                    TUIC_HEARTBEAT_KEYS,
                ) {
                    parts.push(format!("heartbeat={v}"));
                }
                if let Some(v) = value_duration_secs(
                    &n.settings,
                    TUIC_AUTH_TIMEOUT_KEYS,
                ) {
                    parts.push(format!("auth-timeout={v}"));
                }
                if let Some(profile) = value_str(
                    &n.settings,
                    &["bbrProfile", "bbr-profile", "bbr_profile"],
                ) {
                    push_kv(&mut parts, "bbr-profile", &sanitize_kv_value(profile));
                }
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
                let method = text_ss_method(n, "surge")
                    .unwrap_or_else(|| node_ss_method(n));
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
                // Section names key the [WireGuard ...] block:
                // stripping brackets can collide two nodes
                // (`A[B]` / `AB`) or empty the name (`[]`), and
                // a duplicate/empty section makes Surge merge
                // or reject the peers. Dedupe with a suffix and
                // fall back to a non-empty base.
                let stripped: String = f
                    .name
                    .chars()
                    .filter(|c| {
                        !matches!(c, '[' | ']' | '=' | ',') && !c.is_control()
                    })
                    .collect();
                let base = stripped.trim();
                let base = if base.is_empty() { "wireguard" } else { base };
                let mut section_name = base.to_string();
                let mut suffix = 2usize;
                while used_wg_sections.contains(&section_name) {
                    section_name = format!("{base} #{suffix}");
                    suffix += 1;
                }
                used_wg_sections.insert(section_name.clone());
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
                let dns = wg_dns_list(n);
                if !dns.is_empty() {
                    section.push(format!("dns-server = {}", dns.join(", ")));
                }
                if let Some(mtu) = wg_mtu(n) {
                    section.push(format!("mtu = {mtu}"));
                }
                let mut peer = vec![format!("public-key = {server_key}")];
                if let Some(psk) = wg_psk(n) {
                    peer.push(format!("preshared-key = {psk}"));
                }
                let allowed = wg_allowed_ips(n).join(", ");
                peer.push(format!("allowed-ips = \"{allowed}\""));
                let endpoint = if f.server.contains(':') && !f.server.starts_with('[') {
                    format!("[{}]:{}", f.server, f.port)
                } else {
                    format!("{}:{}", f.server, f.port)
                };
                peer.push(format!("endpoint = {endpoint}"));
                if let Some(v) = wg_keepalive(n) {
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
        // Fields every Surge arm would otherwise drop:
        // client-fingerprint, ALPN, ECH, cert pin (anytls/
        // socks/http/ss arms), anytls idle, hy2 bbr/gecko,
        // ss udp-over-tcp. QUIC arms (hysteria2/tuic) take
        // alpn/ech-config but no client-fingerprint (Surge
        // builds their ClientHello itself and ignores it).
        if !matches!(n.protocol.as_str(), "wireguard" | "snell" | "mieru") {
            let quic = matches!(n.protocol.as_str(), "hysteria2" | "tuic");
            if !quic {
                let fp = if shadowtls_wrapper_params(n).is_some() {
                    // Tri-state: unset -> chromium-155, explicit
                    // `none` -> "none" (Surge's default is auto,
                    // so omitting it would re-enable a
                    // fingerprint), unmappable -> "" (already
                    // skipped in text_skip_reason).
                    match shadowtls_utls_fingerprint(n, "surge") {
                        Some(Some(fp)) => fp,
                        Some(None) => "none".to_string(),
                        None => String::new(),
                    }
                } else {
                    normalize_fingerprint(node_fingerprint_raw(n), "surge")
                        .unwrap_or_default()
                };
                if !fp.is_empty()
                    && (f.tls
                        || node_is_reality(n)
                        || shadowtls_wrapper_params(n).is_some())
                    && !parts.iter().any(|x| x.starts_with("client-fingerprint="))
                {
                    push_kv(
                        &mut parts,
                        "client-fingerprint",
                        &sanitize_kv_value(&fp),
                    );
                }
            }
            // ALPN: stored list, or the h3 default spelled out
            // for hysteria2 like the tuic arm does (the generic
            // block used to exclude hysteria2 and drop it).
            let alpn = node_alpn(n);
            let alpn = if alpn.is_empty() && n.protocol == "hysteria2" {
                vec!["h3".to_string()]
            } else {
                alpn
            };
            if !alpn.is_empty() && !parts.iter().any(|x| x.starts_with("alpn=")) {
                let joined = alpn.join(",");
                if joined.contains(',') {
                    parts.push(format!("alpn=\"{joined}\""));
                } else {
                    parts.push(format!("alpn={joined}"));
                }
            }
            if let Some((config, _query)) = node_ech(n) {
                if !config.is_empty() && !node_is_reality(n) {
                    push_kv(&mut parts, "ech-config", &sanitize_kv_value(&config));
                }
            }
            if !node_cert_fingerprint_owned(n).is_empty()
                && !parts
                    .iter()
                    .any(|x| x.starts_with("server-cert-fingerprint-sha256="))
            {
                push_kv(
                    &mut parts,
                    "server-cert-fingerprint-sha256",
                    &node_cert_fingerprint_owned(n),
                );
            }
        }
        text_extra_fields(n, &mut parts, "surge");
        let chain_target = text_chain_target(n);
        if !chain_target.is_empty() {
            parts.push(format!(
                "underlying-proxy={}",
                sanitize_surge_token(chain_target)
            ));
        } else if chain && chain_role(n) == "landing" {
            parts.push("underlying-proxy=中转节点".into());
        }
        let line_idx = lines.len();
        if parts.is_empty() {
            lines.push(head);
        } else {
            lines.push(format!("{head}, {}", parts.join(", ")));
        }
        let target = if !chain_target.is_empty() {
            chain_target.to_string()
        } else if chain && chain_role(n) == "landing" {
            "中转节点".to_string()
        } else {
            String::new()
        };
        emitted_meta.push((
            line_idx,
            if n.protocol == "wireguard" {
                Some(wg_sections.len() - 1)
            } else {
                None
            },
            target,
        ));
        emitted.push(f.name);
        emitted_nodes.push(n.clone());
    }
    // Underlying-proxy targets must be in the emitted set (or
    // a group this document emits, or DIRECT); an empty relay
    // group must not fall back to DIRECT for landings. Skip
    // such nodes with a comment, cascading to dependents.
    let mut removed_wg_sections: HashSet<usize> = HashSet::new();
    loop {
        let name_set: HashSet<String> = emitted.iter().cloned().collect();
        let whitelist = dialer_group_whitelist(
            ctx,
            &emitted_nodes,
            &emitted,
            chain,
            &["DIRECT"],
        );
        let mut edge: HashMap<String, Vec<String>> =
            pipeline_group_members(&emitted_nodes, &emitted, ctx, chain);
        for (name, (_, _, target)) in emitted.iter().zip(emitted_meta.iter()) {
            if !target.is_empty() {
                edge.insert(name.clone(), vec![target.clone()]);
            }
        }
        let in_cycle = names_in_dialer_cycle(&edge, &emitted);
        let mut invalid: Vec<(usize, String)> = Vec::new();
        for (i, (_, _, target)) in emitted_meta.iter().enumerate() {
            if target.is_empty() {
                continue;
            }
            if in_cycle.contains(&emitted[i]) {
                invalid.push((i, "underlying-proxy cycle".to_string()));
            } else if !name_set.contains(target) && !whitelist.contains(target) {
                invalid.push((
                    i,
                    format!(
                        "underlying-proxy target '{target}' is not in the emitted set"
                    ),
                ));
            }
        }
        if invalid.is_empty() {
            break;
        }
        for (i, reason) in invalid.into_iter().rev() {
            let (line_idx, wg_idx, _) = emitted_meta.remove(i);
            lines[line_idx] = skipped_comment(&emitted[i], &reason);
            if let Some(wg_idx) = wg_idx {
                removed_wg_sections.insert(wg_idx);
            }
            emitted.remove(i);
            emitted_nodes.remove(i);
        }
    }
    for (idx, section) in wg_sections.iter().enumerate() {
        if removed_wg_sections.contains(&idx) {
            continue;
        }
        lines.push(String::new());
        lines.push(section.clone());
    }
    lines.push(String::new());
    lines.push("[Proxy Group]".into());
    if ctx.rules || ctx.region_groups || chain {
        let regions = region_group_map(&emitted_nodes, &emitted, ctx);
        let visible = visible_names(&emitted_nodes, &emitted, ctx);
        let mut main_members: Vec<String> = Vec::new();
        if chain && emitted_nodes.iter().any(|n| chain_role(n) == "landing") {
            main_members.push("落地节点".into());
        }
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
            // No DIRECT fallback for empty landing/relay groups.
            let landing = role_names(&emitted_nodes, &emitted, "landing");
            if !landing.is_empty() {
                lines.push(format!("落地节点 = select, {}", landing.join(", ")));
            }
            let relay = role_names(&emitted_nodes, &emitted, "relay");
            if !relay.is_empty() {
                if ctx.chain_relay_auto {
                    lines.push(format!("中转节点 = url-test, {}, url=http://www.gstatic.com/generate_204, interval=300",
                        relay.join(", ")));
                } else {
                    lines.push(format!("中转节点 = select, {}", relay.join(", ")));
                }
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
    let names = unique_names(nodes, &ctx.info_names, &ctx.reserved_names);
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
        if let Some(version) = shadowtls_invalid_version(n) {
            lines.push(format!(
                "# {} skipped: Loon cannot express shadow-tls version {version}",
                sanitize_surge_token(name)
            ));
            continue;
        }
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
        if chain_role(n) == "landing" {
            lines.push(format!(
                "# {} skipped: chain landing cannot be expressed in Loon",
                sanitize_kv_value(name)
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
                parts.extend(loon_pin_parts(n));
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
                if node_is_reality(n) {
                    let pbk = sanitize_kv_value(node_public_key(n));
                    if !pbk.is_empty() {
                        parts.push(format!("public-key=\"{pbk}\""));
                    }
                    push_kv(&mut parts, "short-id", &sanitize_kv_value(node_short_id(n)));
                }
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
                // Whitelist mapping (invalid ciphers were
                // skipped in text_skip_reason): the ietf
                // spelling collapses to chacha20-poly1305.
                let cipher = match value_str(&n.settings, &["cipher", "security"])
                    .unwrap_or("auto")
                    .trim()
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "aes-128-gcm" => "aes-128-gcm",
                    "chacha20-poly1305" | "chacha20-ietf-poly1305" => {
                        "chacha20-poly1305"
                    }
                    _ => "auto",
                };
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
                let method = text_ss_method(n, "loon")
                    .unwrap_or_else(|| node_ss_method(n));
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
                // Loon hy2 has download-bandwidth only; an
                // upload-bandwidth key is undocumented there.
                parts.extend(loon_pin_parts(n));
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
                parts.extend(loon_pin_parts(n));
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
                // Username/password are optional positionals:
                // omit both when unauthenticated instead of
                // emitting empty fields / invented credentials.
                if f.username.is_empty() && f.pwd.is_empty() {
                    format!("{} = socks5, {}, {}", f.name, f.server, f.port)
                } else {
                    format!(
                        "{} = socks5, {}, {}, {}, {}",
                        f.name,
                        f.server,
                        f.port,
                        f.username,
                        quoted(&f.pwd)
                    )
                }
            }
            "http" => {
                // TLS http is the https type in Loon (sni /
                // skip-cert-verify / pin keys, no over-tls).
                if f.tls {
                    if !f.sni.is_empty() {
                        parts.push(format!("sni={}", f.sni));
                    }
                    if f.insecure {
                        parts.push("skip-cert-verify=true".into());
                    }
                    parts.extend(loon_pin_parts(n));
                }
                let ty = if f.tls { "https" } else { "http" };
                if f.username.is_empty() && f.pwd.is_empty() {
                    format!("{} = {ty}, {}, {}", f.name, f.server, f.port)
                } else {
                    format!(
                        "{} = {ty}, {}, {}, {}, {}",
                        f.name,
                        f.server,
                        f.port,
                        f.username,
                        quoted(&f.pwd)
                    )
                }
            }
            "mieru" => {
                // udp= is UDP relay over the TCP carrier (the
                // node's udp setting), not the carrier itself;
                // net=udp / port-range / pattern / multiplexing /
                // handshake-mode nodes were skipped in
                // text_skip_reason (no documented Loon keys).
                parts.push(format!("udp={}", node_udp_enabled(n)));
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
                if let Some(mtu) = wg_mtu(n) {
                    parts.push(format!("mtu={mtu}"));
                }
                let (mut dns4, mut dns6) = (Vec::new(), Vec::new());
                for entry in wg_dns_list(n) {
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
                if let Some(v) = wg_keepalive(n) {
                    parts.push(format!("keepalive={v}"));
                }
                let mut peer = vec![format!("public-key=\"{server_key}\"")];
                if let Some(psk) = wg_psk(n) {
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
                let allowed = wg_allowed_ips(n).join(",");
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
        text_extra_fields(n, &mut parts, "loon");
        if parts.is_empty() {
            lines.push(head);
        } else {
            lines.push(format!("{head}, {}", parts.join(", ")));
        }
        emitted.push(f.name.clone());
        emitted_nodes.push(n.clone());
    }
    if ctx.rules || ctx.region_groups {
        // Chain landings were skipped above, never plain.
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

/// Reality public key in QX `reality-base64-pubkey` form:
/// stored keys are base64url (share-link spelling); QX wants
/// standard base64 of the same 32 bytes.
fn qx_reality_pubkey(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    for engine in [
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(raw) {
            if bytes.len() == 32 {
                return Some(general_purpose::STANDARD.encode(bytes));
            }
        }
    }
    None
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
    let names = unique_names(nodes, &ctx.info_names, &ctx.reserved_names);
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
        // QX has no TUIC format; VMess/VLESS/Trojan Reality is
        // supported (reality-base64-pubkey/reality-hex-shortid).
        // A hysteria2 obfs type we cannot name must not degrade.
        if let Some(version) = shadowtls_invalid_version(n) {
            lines.push(format!(
                "# {} skipped: Quantumult X cannot express shadow-tls version {version}",
                sanitize_surge_token(name)
            ));
            continue;
        }
        if node_vless_encryption(n)
            || node_reality_missing_pbk(n)
            || text_ss_skip(n, "qx")
            || n.protocol == "tuic"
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
        if chain_role(n) == "landing" {
            lines.push(format!(
                "# {} skipped: chain landing cannot be expressed in Quantumult X",
                sanitize_kv_value(name)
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
        // QX TLS/Reality forms (official sample.conf):
        // - vmess/vless/ss over TLS: obfs=over-tls, obfs-host=SNI
        // - wss: obfs=wss, obfs-host is BOTH the TLS handshake
        //   name and the Host header (host != SNI cannot be
        //   expressed and skips in the arms below)
        // - trojan/anytls/socks/http TCP TLS: over-tls=true,
        //   tls-host=SNI; trojan wss: only obfs=wss/host/uri
        // - Reality replaces standard TLS when
        //   reality-base64-pubkey is present (+ reality-hex-shortid)
        // - pin: tls-verification=true + tls-cert-sha256 /
        //   tls-pubkey-sha256 (pubkey wins when both set)
        let reality = node_is_reality(n);
        let pin_parts = qx_pin_parts(n);
        let has_pin = !pin_parts.is_empty();
        let push_verification = |parts: &mut Vec<String>, always: bool| {
            if reality {
                return;
            }
            if has_pin {
                parts.push("tls-verification=true".into());
                parts.extend(pin_parts.iter().cloned());
            } else if f.insecure {
                parts.push("tls-verification=false".into());
            } else if always {
                parts.push("tls-verification=true".into());
            }
        };
        let push_reality = |parts: &mut Vec<String>| {
            if reality {
                if let Some(pbk) = qx_reality_pubkey(node_public_key(n)) {
                    parts.push(format!("reality-base64-pubkey={pbk}"));
                }
                let sid = node_short_id(n).trim();
                if !sid.is_empty() {
                    parts.push(format!("reality-hex-shortid={sid}"));
                }
            }
        };
        let wss_host_conflict = f.net == "ws"
            && f.tls
            && !f.host.is_empty()
            && !f.sni.is_empty()
            && !f.host.eq_ignore_ascii_case(&f.sni);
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
                if wss_host_conflict {
                    lines.push(format!(
                        "# {} skipped: Quantumult X wss obfs-host cannot differ from SNI",
                        f.name
                    ));
                    continue;
                }
                parts.push("method=none".into());
                push_kv(&mut parts, "password", &f.uuid);
                if f.net == "ws" {
                    parts.push(
                        if f.tls { "obfs=wss".into() } else { "obfs=ws".into() },
                    );
                    let host = if !f.host.is_empty() { &f.host } else { &f.sni };
                    push_kv(&mut parts, "obfs-host", host);
                    push_kv(
                        &mut parts, "obfs-uri",
                        if f.path.is_empty() { "/" } else { &f.path },
                    );
                    if f.tls {
                        push_verification(&mut parts, false);
                    }
                } else if f.tls {
                    parts.push("obfs=over-tls".into());
                    push_kv(&mut parts, "obfs-host", &f.sni);
                    push_verification(&mut parts, true);
                }
                push_reality(&mut parts);
                push_kv(&mut parts, "vless-flow", valid_vless_flow(n).unwrap_or(""));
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
                    _ => {
                        lines.push(format!(
                            "# {} skipped: Quantumult X cannot express vmess cipher {}",
                            f.name,
                            cipher.to_ascii_lowercase()
                        ));
                        continue;
                    }
                };
                // QX has no alterId key (official sample.conf
                // only has aead=false for the legacy header,
                // whose conventional alterId is 64). Emitting a
                // made-up alterId= key is fake retention QX may
                // reject; a non-64 legacy value cannot be
                // expressed, so skip instead of downgrading.
                if node_alter_id(n) != 0 && node_alter_id(n) != 64 {
                    lines.push(format!(
                        "# {} skipped: Quantumult X cannot express vmess alterId {} (only aead=false legacy)",
                        f.name,
                        node_alter_id(n)
                    ));
                    continue;
                }
                if wss_host_conflict {
                    lines.push(format!(
                        "# {} skipped: Quantumult X wss obfs-host cannot differ from SNI",
                        f.name
                    ));
                    continue;
                }
                parts.push(format!("method={method}"));
                push_kv(&mut parts, "password", &f.uuid);
                if f.net == "ws" {
                    parts.push(
                        if f.tls { "obfs=wss".into() } else { "obfs=ws".into() },
                    );
                    let host = if !f.host.is_empty() { &f.host } else { &f.sni };
                    push_kv(&mut parts, "obfs-host", host);
                    push_kv(
                        &mut parts, "obfs-uri",
                        if f.path.is_empty() { "/" } else { &f.path },
                    );
                    if f.tls {
                        push_verification(&mut parts, false);
                    }
                } else if f.tls {
                    parts.push("obfs=over-tls".into());
                    push_kv(&mut parts, "obfs-host", &f.sni);
                    push_verification(&mut parts, true);
                }
                push_reality(&mut parts);
                // alterId=64 is the legacy (non-AEAD) header,
                // expressed as aead=false; alterId=0 is the AEAD
                // default and needs no key. Other values were
                // skipped above.
                if node_alter_id(n) == 64 {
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
                if wss_host_conflict {
                    lines.push(format!(
                        "# {} skipped: Quantumult X wss obfs-host cannot differ from SNI",
                        f.name
                    ));
                    continue;
                }
                push_kv(&mut parts, "password", &f.pwd);
                if f.net == "ws" {
                    // Trojan WSS: only obfs=wss + host/uri (no
                    // over-tls/tls-host); verification only when
                    // insecure or pinned.
                    parts.push("obfs=wss".into());
                    let host = if !f.host.is_empty() { &f.host } else { &f.sni };
                    push_kv(&mut parts, "obfs-host", host);
                    push_kv(
                        &mut parts, "obfs-uri",
                        if f.path.is_empty() { "/" } else { &f.path },
                    );
                    push_verification(&mut parts, false);
                } else {
                    parts.push("over-tls=true".into());
                    push_kv(&mut parts, "tls-host", &f.sni);
                    push_verification(&mut parts, true);
                }
                push_reality(&mut parts);
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("trojan={addr}")
            }
            "shadowsocks" => {
                let method = text_ss_method(n, "qx")
                    .unwrap_or_else(|| node_ss_method(n));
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
                } else if f.tls {
                    parts.push("obfs=over-tls".into());
                    push_kv(&mut parts, "obfs-host", &f.sni);
                    push_verification(&mut parts, true);
                    push_reality(&mut parts);
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("shadowsocks={addr}")
            }
            "hysteria2" => {
                push_kv(&mut parts, "password", &f.pwd);
                push_kv(&mut parts, "tls-host", &f.sni);
                push_verification(&mut parts, true);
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
                // QX hy2 has download-bandwidth only.
                if let Some((lo, _hi)) = node_hop_interval(n) {
                    parts.push(format!("port-hopping-interval={lo}"));
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("hysteria2={addr}")
            }
            "anytls" => {
                push_kv(&mut parts, "password", &f.pwd);
                parts.push("over-tls=true".into());
                push_kv(&mut parts, "tls-host", &f.sni);
                push_verification(&mut parts, true);
                push_reality(&mut parts);
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("anytls={addr}")
            }
            "mieru" => {
                // QX mieru (official sample.conf): username/
                // password, over-tls for the TLS form, UDP relay
                // needs udp-relay + udp-over-tcp together.
                push_kv(&mut parts, "username", &f.username);
                push_kv(&mut parts, "password", &f.pwd);
                if f.tls {
                    parts.push("over-tls=true".into());
                    push_kv(&mut parts, "tls-host", &f.sni);
                    push_verification(&mut parts, true);
                    push_reality(&mut parts);
                }
                if node_udp_enabled(n) {
                    parts.push("udp-relay=true".into());
                    parts.push("udp-over-tcp=true".into());
                } else {
                    parts.push("udp-relay=false".into());
                }
                format!("mieru={addr}")
            }
            "socks" => {
                push_kv(&mut parts, "username", &f.username);
                push_kv(&mut parts, "password", &f.pwd);
                if f.tls {
                    parts.push("over-tls=true".into());
                    push_kv(&mut parts, "tls-host", &f.sni);
                    push_verification(&mut parts, true);
                    push_reality(&mut parts);
                }
                parts.push(format!("udp-relay={}", node_udp_enabled(n)));
                format!("socks5={addr}")
            }
            "http" => {
                push_kv(&mut parts, "username", &f.username);
                push_kv(&mut parts, "password", &f.pwd);
                if f.tls {
                    parts.push("over-tls=true".into());
                    push_kv(&mut parts, "tls-host", &f.sni);
                    push_verification(&mut parts, true);
                    push_reality(&mut parts);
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
        text_extra_fields(n, &mut parts, "qx");
        parts.push(format!("tag={}", f.name));
        lines.push(format!("{head}, {}", parts.join(", ")));
        emitted.push(f.name.clone());
        emitted_nodes.push(n.clone());
    }
    if ctx.rules || ctx.region_groups {
        // Chain landings were skipped above, never plain.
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
        wg.security = json!({ "type": "none" });
        let mut naive = sample_node("Naive", "naive", "JP");
        naive.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let mut snell = sample_node("Snell6", "snell", "JP");
        // Frontend stores snellVersion as a number.
        snell.settings = json!({ "password": "p1", "snellVersion": 6 });
        snell.security = json!({ "type": "none" });
        let (yaml, _) = render_subscription_body(&[wg, naive.clone(), snell], "clash", None, None, None);
        assert!(yaml.contains("type: wireguard"), "{yaml}");
        assert!(yaml.contains("private-key: CLIENT_PRIV"), "{yaml}");
        assert!(yaml.contains("public-key: SERVER_PUB"), "{yaml}");
        assert!(!yaml.contains("SERVER_PRIV"), "{yaml}");
        // mihomo >= 1.19.36 supports naive; emitted natively.
        assert!(yaml.contains("type: naive"), "{yaml}");
        assert!(yaml.contains("version: 6"), "{yaml}");
        assert!(render_mihomo_proxy_yaml(&naive, None, None, None).contains("type: naive"));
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
        snell.security = json!({ "type": "none" });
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
        // Unset: omitted everywhere so Mihomo / sing-box use official defaults (30/30/0).
        let (yaml, _) = render_subscription_body(&[node.clone()], "clash", None, None, None);
        assert!(!yaml.contains("idle-session-check-interval"), "{yaml}");
        assert!(!yaml.contains("idle-session-timeout"), "{yaml}");
        assert!(!yaml.contains("min-idle-session"), "{yaml}");
        let (sb, _) = render_subscription_body(&[node.clone()], "singbox", None, None, None);
        assert!(!sb.contains("idle_session_check_interval"), "{sb}");
        assert!(!sb.contains("idle_session_timeout"), "{sb}");
        assert!(!sb.contains("min_idle_session"), "{sb}");
        let (uri, _) = render_subscription_body(&[node.clone()], "base64", None, None, None);
        let decoded = String::from_utf8(general_purpose::STANDARD.decode(uri.trim()).unwrap()).unwrap();
        assert!(!decoded.contains("idle-session-check-interval"), "{decoded}");
        assert!(!decoded.contains("idle-session-timeout"), "{decoded}");
        assert!(!decoded.contains("min-idle-session"), "{decoded}");
        // Explicitly configured values pass through in every format.
        node.settings = json!({ "password": "p1", "idleSessionCheckInterval": 15,
            "idleSessionTimeout": 90, "minIdleSession": 0 });
        let (yaml, _) = render_subscription_body(&[node.clone()], "clash", None, None, None);
        assert!(yaml.contains("idle-session-check-interval: 15"), "{yaml}");
        assert!(yaml.contains("idle-session-timeout: 90"), "{yaml}");
        assert!(yaml.contains("min-idle-session: 0"), "{yaml}");
        let (sb, _) = render_subscription_body(&[node.clone()], "singbox", None, None, None);
        assert!(sb.contains("\"idle_session_check_interval\": \"15s\""), "{sb}");
        assert!(sb.contains("\"idle_session_timeout\": \"90s\""), "{sb}");
        assert!(sb.contains("\"min_idle_session\": 0"), "{sb}");
        let (uri, _) = render_subscription_body(&[node], "base64", None, None, None);
        let decoded = String::from_utf8(general_purpose::STANDARD.decode(uri.trim()).unwrap()).unwrap();
        assert!(decoded.contains("idle-session-check-interval=15"), "{decoded}");
        assert!(decoded.contains("idle-session-timeout=90"), "{decoded}");
        assert!(decoded.contains("min-idle-session=0"), "{decoded}");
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
        // The rich VL carries a firefox fingerprint, which has
        // no Surge client-fingerprint equivalent: skipped with a
        // comment. The chrome form renders vless + Reality.
        assert!(surge.contains("# VL skipped: Surge cannot express fingerprint firefox"), "{surge}");
        let mut chrome_nodes = nodes.clone();
        chrome_nodes[0].security["fingerprint"] = json!("chrome");
        let (surge_chrome, _) =
            render_subscription_body(&chrome_nodes, "surge", None, None, Some("sub-1"));
        assert!(surge_chrome.contains("VL = vless"), "{surge_chrome}");
        assert!(surge_chrome.contains("reality-public-key=PUBKEY"), "{surge_chrome}");
        assert!(surge_chrome.contains("client-fingerprint=chromium-155"), "{surge_chrome}");
        // Surge speaks vmess AEAD; the legacy alterId vmess is
        // skipped with a comment.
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

        // Loon/QX cannot express a non-chrome uTLS fingerprint:
        // the rich VL (firefox) skips there with a comment, so
        // the rendering assertions use the chrome-default form.
        let mut text_nodes = nodes.clone();
        text_nodes[0].security["fingerprint"] = json!("chrome");
        let (loon_rich, _) = render_subscription_body(&nodes, "loon", None, None, Some("sub-1"));
        assert!(loon_rich.contains("# VL skipped: Loon cannot express fingerprint firefox"), "{loon_rich}");
        let (loon, _) = render_subscription_body(&text_nodes, "loon", None, None, Some("sub-1"));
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

        let (qx_rich, _) = render_subscription_body(&nodes, "qx", None, None, Some("sub-1"));
        assert!(qx_rich.contains("# VL skipped"), "{qx_rich}");
        let (qx, _) = render_subscription_body(&text_nodes, "qx", None, None, Some("sub-1"));
        // QX wss obfs-host is both TLS name and Host header:
        // host != SNI cannot be expressed, both nodes skip.
        assert!(qx.contains("# VL skipped: Quantumult X wss obfs-host cannot differ from SNI"), "{qx}");
        assert!(qx.contains("# VM skipped: Quantumult X wss obfs-host cannot differ from SNI"), "{qx}");
        assert!(qx.contains("hysteria2=1.2.3.4:443"), "{qx}");
        assert!(qx.contains("socks5=1.2.3.4:443"), "{qx}");
        assert!(qx.contains("username=sub-1"), "{qx}");
        assert!(qx.contains("shadowsocks=1.2.3.4:443"), "{qx}");
        assert!(qx.contains("udp-relay=true"), "{qx}");
    }

    pub(super) fn body(nodes: &[ShareNode], format: &str) -> String {
        render_subscription_body(nodes, format, None, None, None).0
    }

    pub(super) fn decoded_base64(nodes: &[ShareNode]) -> String {
        let (b64, _) = render_subscription_body(nodes, "base64", None, None, None);
        String::from_utf8(general_purpose::STANDARD.decode(b64).unwrap()).unwrap()
    }

    #[test]
    fn vless_encryption_decryption_only_skipped_everywhere_kept_with_client_string() {
        for (settings, has_client_key) in [
            (
                json!({
                    "uuid": "u1",
                    "encryption": "mlkem768x25519plus.native.600s.clientkey",
                    "decryption": "mlkem768x25519plus.native.600s.serverkey"
                }),
                true,
            ),
            // Client string alone is enough to emit the node.
            (
                json!({
                    "uuid": "u1",
                    "encryption": "mlkem768x25519plus.native.600s.clientkey"
                }),
                true,
            ),
            // Decryption half alone: no client can connect, so
            // every format skips it instead of degrading to plain
            // VLESS.
            (
                json!({
                    "uuid": "u1",
                    "decryption": "mlkem768x25519plus.native.600s.serverkey"
                }),
                false,
            ),
            // encryption=none does not supply the client string.
            (
                json!({
                    "uuid": "u1",
                    "encryption": "none",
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
            // Mihomo YAML (clash / stash / Shadowrocket profile)
            // and the URI formats keep the node only with the
            // client string; decryption-only is skipped with a
            // comment, never degraded to plain VLESS.
            for fmt in ["clash", "stash"] {
                let yaml = body(&[n.clone()], fmt);
                if has_client_key {
                    assert!(yaml.contains("type: vless"), "{fmt} {yaml}");
                    assert!(
                        yaml.contains("encryption: mlkem768x25519plus.native.600s.clientkey"),
                        "{fmt} {yaml}"
                    );
                } else {
                    assert!(
                        yaml.starts_with("# ENC skipped: vless encryption client string missing"),
                        "{fmt} {yaml}"
                    );
                    assert!(!yaml.contains("type: vless"), "{fmt} {yaml}");
                    // The comment must not break YAML parsing, and
                    // the node must not be in proxies.
                    let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
                    assert_eq!(
                        doc["proxies"].as_sequence().map(|a| a.len()),
                        Some(0),
                        "{fmt} {yaml}"
                    );
                }
            }
            let (sr_yaml, _) = render_subscription_body_pipeline(
                &[n.clone()], "shadowrocket", None, None, None, r#"{"rules":true}"#, None,
            );
            if has_client_key {
                assert!(
                    sr_yaml.contains("encryption: mlkem768x25519plus.native.600s.clientkey"),
                    "{sr_yaml}"
                );
            } else {
                assert!(
                    sr_yaml.starts_with("# ENC skipped: vless encryption client string missing"),
                    "{sr_yaml}"
                );
                assert!(!sr_yaml.contains("type: vless"), "{sr_yaml}");
            }
            // Single-node mihomo preview: empty when skipped (the
            // top comment parses away, proxies is empty).
            let preview = render_mihomo_proxy_yaml(&n, None, None, None);
            if has_client_key {
                assert!(
                    preview.contains("encryption: mlkem768x25519plus.native.600s.clientkey"),
                    "{preview}"
                );
            } else {
                assert_eq!(preview, "");
            }
            let uris = decoded_base64(&[n.clone()]);
            let sr = body(&[n.clone()], "shadowrocket");
            if has_client_key {
                assert!(uris.contains("vless://"), "{uris}");
                assert!(
                    uris.contains("encryption=mlkem768x25519plus.native.600s.clientkey"),
                    "{uris}"
                );
                assert!(sr.contains("vless://"), "{sr}");
                assert!(
                    sr.contains("encryption=mlkem768x25519plus.native.600s.clientkey"),
                    "{sr}"
                );
            } else {
                for out in [&uris, &sr] {
                    assert!(
                        out.contains("# ENC skipped: vless encryption client string missing"),
                        "{out}"
                    );
                    assert!(!out.contains("vless://"), "{out}");
                }
            }
            assert_eq!(build_share_uri(&n, None, None, None).is_some(), has_client_key);
        }
        // A newline in the name must not break out of the skip
        // comment into the YAML document or the URI list.
        let mut n = sample_node("ENC\ninjected: true", "vless", "JP");
        n.settings = json!({
            "uuid": "u1",
            "decryption": "mlkem768x25519plus.native.600s.serverkey"
        });
        n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let yaml = body(&[n.clone()], "clash");
        assert!(
            yaml.starts_with("# ENC injected: true skipped:"),
            "{yaml}"
        );
        assert!(!yaml.lines().any(|l| l.starts_with("injected:")), "{yaml}");
        let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert!(doc.get("injected").is_none(), "{yaml}");
        let uris = decoded_base64(&[n]);
        assert_eq!(uris.lines().count(), 1, "{uris}");
        assert!(!uris.contains("vless://"), "{uris}");
        // encryption=none + decryption=none is not an Encryption
        // node; it is emitted as plain VLESS everywhere.
        let mut n = sample_node("PLAIN", "vless", "JP");
        n.settings = json!({ "uuid": "u1", "encryption": "none", "decryption": "none" });
        n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        assert!(body(&[n.clone()], "singbox").contains("PLAIN"));
        assert!(body(&[n.clone()], "loon").contains("PLAIN"));
        assert!(body(&[n.clone()], "clash").contains("type: vless"));
        assert!(decoded_base64(&[n]).contains("vless://"));
    }

    #[test]
    fn reality_missing_pbk_skipped_everywhere() {
        let mut n = sample_node("NOPBK", "vless", "JP");
        n.security = json!({ "type": "reality", "sni": "cdn.example.com", "shortId": "abcd" });
        // Mihomo YAML and the URI list name the skip in a
        // comment; sing-box JSON simply omits the outbound.
        for fmt in ["clash", "stash"] {
            let out = body(&[n.clone()], fmt);
            assert!(out.contains("# NOPBK skipped"), "{fmt} {out}");
            assert!(!out.contains("name: NOPBK"), "{fmt} {out}");
            assert!(!out.contains("type: vless"), "{fmt} {out}");
        }
        assert!(!body(&[n.clone()], "singbox").contains("NOPBK"));
        let sr = body(&[n.clone()], "shadowrocket");
        assert!(sr.contains("# NOPBK skipped"), "{sr}");
        assert!(!sr.contains("vless://"), "{sr}");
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
    fn singbox_no_tls_field_protocols_skipped_http_tls_kept() {
        // socks/ss/snell + tls (and ss/socks/http + ws/grpc) must
        // skip in sing-box, never emit plain or an invalid tls
        // key; http+tls has a real tls field and stays.
        let mut socks_tls = sample_node("SKTLS", "socks", "JP");
        socks_tls.settings = json!({ "username": "u", "password": "p1" });
        socks_tls.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let mut ss_tls = sample_node("SSTLS", "shadowsocks", "JP");
        ss_tls.settings = json!({ "method": "aes-256-gcm", "password": "p1" });
        ss_tls.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let mut snell_tls = sample_node("SNTLS", "snell", "JP");
        snell_tls.settings = json!({ "password": "p1", "snellVersion": 4 });
        snell_tls.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let mut http_tls = sample_node("HTTPTLS", "http", "JP");
        http_tls.settings = json!({ "username": "u", "password": "p1" });
        http_tls.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let mut nodes = vec![socks_tls, ss_tls, snell_tls, http_tls];
        for (name, proto, net) in [
            ("SSWS", "shadowsocks", "ws"),
            ("SKGRPC", "socks", "grpc"),
            ("HTTPWS", "http", "ws"),
        ] {
            let mut n = sample_node(name, proto, "JP");
            n.settings = json!({ "method": "aes-256-gcm", "username": "u", "password": "p1" });
            n.security = json!({ "type": "none" });
            n.transport = json!({ "type": net, "path": "/ws", "serviceName": "svc" });
            nodes.push(n);
        }
        let doc: Value = serde_json::from_str(&body(&nodes, "singbox")).unwrap();
        let outbounds = doc["outbounds"].as_array().unwrap();
        let tags: Vec<&str> = outbounds
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        for skipped in ["SKTLS", "SSTLS", "SNTLS", "SSWS", "SKGRPC", "HTTPWS"] {
            assert!(!tags.contains(&skipped), "{skipped} in {tags:?}");
        }
        let http = outbounds.iter().find(|o| o["tag"] == "HTTPTLS").unwrap();
        assert_eq!(http["type"], "http");
        assert_eq!(http["tls"]["enabled"], true);
        assert_eq!(http["tls"]["server_name"], "cdn.example.com");
        // No emitted socks/ss outbound carries a tls key at all.
        assert!(outbounds.iter().all(|o| {
            !matches!(o["type"].as_str(), Some("socks" | "shadowsocks"))
                || o.get("tls").is_none()
        }));
    }

    #[test]
    fn hy2_bandwidth_alias_spellings_all_formats() {
        let mut n = sample_node("HY", "hysteria2", "JP");
        n.settings = json!({
            "password": "p1", "upload_bandwidth": 30,
            "downloadBandwidth": 100, "bbr_profile": "aggressive",
            "ignore-client-bandwidth": true,
        });
        n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        n.transport = json!({ "type": "quic" });
        let yaml = body(&[n.clone()], "clash");
        assert!(yaml.contains("up: 30"), "{yaml}");
        assert!(yaml.contains("down: 100"), "{yaml}");
        let doc: Value = serde_json::from_str(&body(&[n.clone()], "singbox")).unwrap();
        let hy = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "HY").unwrap();
        assert_eq!(hy["up_mbps"], 30);
        assert_eq!(hy["down_mbps"], 100);
        assert_eq!(hy["bbr_profile"], "aggressive");
        assert!(hy.get("ignore_client_bandwidth").is_none());
        let surge = body(&[n], "surge");
        assert!(surge.contains("upload-bandwidth=30"), "{surge}");
        assert!(surge.contains("download-bandwidth=100"), "{surge}");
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
        // Skipped mihomo nodes are named in a skip comment, so
        // absence is asserted on the proxy entry, not the name.
        assert!(body(&[mk("vless", "xhttp")], "clash").contains("name: TR"));
        for proto in ["vmess", "trojan"] {
            let out = body(&[mk(proto, "xhttp")], "clash");
            assert!(out.contains("# TR skipped"), "{proto} {out}");
            assert!(!out.contains("name: TR"), "{proto} {out}");
        }
        for proto in ["vless", "vmess", "trojan"] {
            assert!(!body(&[mk(proto, "xhttp")], "singbox").contains("\"TR\""), "{proto}");
            for net in ["kcp", "quic", "mkcp"] {
                let out = body(&[mk(proto, net)], "clash");
                assert!(out.contains("# TR skipped"), "{proto} {net} {out}");
                assert!(!out.contains("name: TR"), "{proto} {net} {out}");
                assert!(!body(&[mk(proto, net)], "singbox").contains("\"TR\""), "{proto} {net}");
            }
        }
        // http/h2: vmess/vless in mihomo, all three in sing-box;
        // trojan http/h2 has no mihomo form.
        assert!(body(&[mk("vmess", "http")], "clash").contains("name: TR"));
        for net in ["http", "h2"] {
            let out = body(&[mk("trojan", net)], "clash");
            assert!(out.contains("# TR skipped"), "{net} {out}");
            assert!(!out.contains("name: TR"), "{net} {out}");
        }
        assert!(body(&[mk("trojan", "http")], "singbox").contains("\"TR\""));
        assert!(body(&[mk("trojan", "grpc")], "clash").contains("name: TR"));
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
        assert!(!body(&[token.clone()], "singbox").contains("TUIC4"));
        // Shadowrocket URI list names the skip in a comment.
        let sr = body(&[token.clone()], "shadowrocket");
        assert!(sr.contains("# TUIC4 skipped"), "{sr}");
        assert!(!sr.contains("tuic://"), "{sr}");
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
        let clash = body(&[bad.clone()], "clash");
        assert!(clash.contains("# HY skipped"), "{clash}");
        assert!(!clash.contains("name: HY"), "{clash}");
        assert!(!body(&[bad.clone()], "singbox").contains("\"HY\""));
        let sr = body(&[bad.clone()], "shadowrocket");
        assert!(sr.contains("# HY skipped"), "{sr}");
        assert!(!sr.contains("hysteria2://"), "{sr}");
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
            // sing-box socks has no tls field (socks+tls skips,
            // asserted in singbox_no_tls_field_protocols_skipped);
            // the udp=false claim is checked on plain socks.
            n.security = if proto == "socks" {
                json!({ "type": "none" })
            } else {
                json!({ "type": "tls", "sni": "cdn.example.com" })
            };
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
            n.security = if proto == "snell" {
                json!({ "type": "none" })
            } else {
                json!({ "type": "tls", "sni": "cdn.example.com" })
            };
            let surge = body(&[n.clone()], "surge");
            assert!(surge.contains("udp-relay=false"), "{proto} {surge}");
            assert!(!surge.contains("udp-relay=true"), "{proto} {surge}");
            let qx = body(&[n.clone()], "qx");
            if proto == "snell" {
                // QX has no snell format at all.
                assert!(qx.contains("# NOUDP skipped"), "{qx}");
            } else {
                assert!(qx.contains("udp-relay=false"), "{proto} {qx}");
                assert!(!qx.contains("udp-relay=true"), "{proto} {qx}");
            }
        }
        for proto in ["vmess", "trojan", "anytls", "snell", "socks"] {
            let mut n = sample_node("NOUDP", proto, "JP");
            n.settings = json!({
                "uuid": "u1", "password": "p1", "username": "alice",
                "cipher": "auto", "udp": false, "snellVersion": 5
            });
            // Loon has no socks-over-TLS form (asserted below);
            // the udp=false claim is checked on plain socks.
            // Snell has no TLS layer at all.
            n.security = if matches!(proto, "socks" | "snell") {
                json!({ "type": "none" })
            } else {
                json!({ "type": "tls", "sni": "cdn.example.com" })
            };
            let loon = body(&[n], "loon");
            assert!(loon.contains("udp=false"), "{proto} {loon}");
            assert!(!loon.contains("udp=true"), "{proto} {loon}");
        }
        // Socks over TLS skips in Loon instead of degrading to
        // plain socks5 (which would also misclaim the UDP flag).
        let mut n = sample_node("NOUDP", "socks", "JP");
        n.settings = json!({ "username": "alice", "password": "p1", "udp": false });
        n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let loon = body(&[n], "loon");
        assert!(loon.contains("# NOUDP skipped: socks tls cannot be expressed in Loon"), "{loon}");
        assert!(!loon.contains("udp=true"), "{loon}");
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
            "fingerprint": "chrome",
            "alpn": ["h2"]
        });
        // A pin-only naive node has no sing-box spelling (naive
        // TLS trusts a certificate, not a pin): skipped, not
        // emitted un-pinned.
        let mut pinned = n.clone();
        pinned.security["certFingerprint"] = json!("AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA");
        assert!(!body(&[pinned], "singbox").contains("\"NAIVE\""));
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
        // alterId=64 is the legacy header: aead=false, cipher
        // kept, and no made-up alterId= key QX does not define.
        let qx = body(&[mk(json!({
            "uuid": "u1", "alterId": 64, "cipher": "aes-128-gcm"
        }))], "qx");
        assert!(qx.contains("method=aes-128-gcm"), "{qx}");
        assert!(qx.contains("aead=false"), "{qx}");
        assert!(!qx.contains("alterId="), "{qx}");
        // A non-64 legacy value cannot be expressed: skip with
        // a comment instead of silently losing the value.
        let qx = body(&[mk(json!({
            "uuid": "u1", "alterId": 32, "cipher": "aes-128-gcm"
        }))], "qx");
        assert!(qx.contains("# VM skipped: Quantumult X cannot express vmess alterId 32"), "{qx}");
        assert!(!qx.contains("vmess="), "{qx}");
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
        let qx = body(&[mk(json!({
            "uuid": "u1", "cipher": "aes-128-cfb"
        }))], "qx");
        assert!(qx.contains("# VM skipped: Quantumult X cannot express vmess cipher aes-128-cfb"), "{qx}");
        assert!(!qx.contains("vmess="), "{qx}");
    }

    #[test]
    fn surge_vmess_cipher_and_tuic_disable_sni_not_downgraded() {
        let mk = |cipher: &str| {
            let mut n = sample_node("VM", "vmess", "JP");
            n.settings = json!({ "uuid": "u1", "alterId": 0, "cipher": cipher });
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            n
        };
        assert!(body(&[mk("auto")], "surge").contains("encrypt-method=aes-128-gcm"));
        assert!(body(&[mk("chacha20-poly1305")], "surge")
            .contains("encrypt-method=chacha20-ietf-poly1305"));
        for cipher in ["none", "zero", "aes-128-cfb"] {
            let surge = body(&[mk(cipher)], "surge");
            assert!(surge.contains("skipped"), "{cipher}: {surge}");
            assert!(!surge.contains("encrypt-method="), "{cipher}: {surge}");
        }
        // TUIC disableSni reaches sing-box tls.disable_sni.
        let mut tuic = sample_node("TU", "tuic", "JP");
        tuic.settings = json!({
            "uuid": "11111111-1111-1111-1111-111111111111",
            "password": "p1", "disableSni": true
        });
        tuic.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let sb: Value = serde_json::from_str(&body(&[tuic], "singbox")).unwrap();
        let out = sb["outbounds"].as_array().unwrap().iter()
            .find(|o| o["type"] == "tuic").unwrap();
        assert_eq!(out["tls"]["disable_sni"], true);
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


    #[test]
    fn qx_loon_vmess_cipher_whitelist_skip_comment() {
        let mk = |cipher: &str| {
            let mut n = sample_node("VM", "vmess", "JP");
            n.settings = json!({ "uuid": "u1", "alterId": 0, "cipher": cipher });
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            n
        };
        for cipher in ["zero", "aes-128-cfb", "bogus"] {
            let qx = body(&[mk(cipher)], "qx");
            assert!(
                qx.contains(&format!(
                    "# VM skipped: Quantumult X cannot express vmess cipher {cipher}"
                )),
                "{cipher}: {qx}"
            );
            assert!(!qx.contains("vmess="), "{cipher}: {qx}");
        }
        for cipher in ["none", "zero", "aes-128-cfb", "bogus"] {
            let loon = body(&[mk(cipher)], "loon");
            assert!(
                loon.contains(&format!(
                    "# VM skipped: Loon cannot express vmess cipher {cipher}"
                )),
                "{cipher}: {loon}"
            );
            assert!(!loon.contains("= vmess,"), "{cipher}: {loon}");
        }
        // Whitelist mapping, ietf spelling collapses.
        assert!(body(&[mk("auto")], "loon").contains("vmess, 1.2.3.4, 443, auto,"));
        assert!(body(&[mk("aes-128-gcm")], "loon")
            .contains("vmess, 1.2.3.4, 443, aes-128-gcm,"));
        assert!(body(&[mk("chacha20-ietf-poly1305")], "loon")
            .contains("vmess, 1.2.3.4, 443, chacha20-poly1305,"));
    }

    #[test]
    fn vless_encryption_parts_missing_client_skipped_all_formats() {
        let mut n = sample_node("VL", "vless", "JP");
        n.settings = json!({
            "uuid": "u1", "encryptionMode": "native",
            "encryptionRtt": "0rtt", "encryptionPublicKeys": "KEY"
        });
        n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        for fmt in ["clash", "stash", "surge", "loon", "qx", "shadowrocket"] {
            let out = body(&[n.clone()], fmt);
            assert!(out.contains("# VL skipped"), "{fmt}: {out}");
            assert!(!out.contains("mlkem768x25519plus"), "{fmt}: {out}");
        }
        let sb = body(&[n.clone()], "singbox");
        assert!(!sb.contains("\"VL\""), "{sb}");
        assert!(decoded_base64(&[n.clone()]).contains("# VL skipped"));
        // With a valid client string the node is normal.
        n.settings["encryption"] =
            json!("mlkem768x25519plus.native.600s.clientkey");
        assert!(body(&[n.clone()], "clash")
            .contains("encryption: mlkem768x25519plus.native.600s.clientkey"));
        assert!(body(&[n.clone()], "surge")
            .contains("encryption=mlkem768x25519plus.native.600s.clientkey"));
        // Loon/QX/sing-box still skip (no VLESS Encryption there).
        assert!(body(&[n.clone()], "loon").contains("# VL skipped"));
        assert!(!body(&[n], "singbox").contains("\"VL\""));
    }

    #[test]
    fn wg_multi_address_and_aliases_per_format() {
        let mk = |settings: Value| {
            let mut n = sample_node("WG", "wireguard", "JP");
            n.settings = settings;
            n.transport = json!({ "type": "udp" });
            n.security = json!({ "type": "none" });
            n
        };
        // Dual-stack peerAddress splits into ip + ipv6.
        let dual = mk(json!({
            "peerPrivateKey": "CLIENT_PRIV", "publicKey": "SERVER_PUB",
            "peerAddress": "10.0.0.2/32,fd00::2/128",
            "dnsServers": ["1.1.1.1"], "remote_dns_resolve": true
        }));
        let clash = body(&[dual.clone()], "clash");
        assert!(clash.contains("proxies:\n  - name: WG\n"), "{clash}");
        assert!(clash.contains("    ip: 10.0.0.2\n"), "{clash}");
        assert!(clash.contains("    ipv6: fd00::2\n"), "{clash}");
        assert!(clash.contains("    allowed-ips:\n      - 0.0.0.0/0\n"), "{clash}");
        assert!(clash.contains("remote-dns-resolve: true"), "{clash}");
        assert!(clash.contains("1.1.1.1"), "{clash}");
        // remote-dns-resolve alias reaches the text skip too.
        assert!(body(&[dual.clone()], "surge")
            .contains("cannot express wireguard remote-dns-resolve"));
        // Multiple v4: clash/surge/loon skip with comment, no
        // duplicate keys; sing-box address list keeps both.
        let multi = mk(json!({
            "peerPrivateKey": "CLIENT_PRIV", "publicKey": "SERVER_PUB",
            "peerAddress": "10.0.0.2/32,10.0.0.3/32"
        }));
        for fmt in ["clash", "stash", "surge", "loon"] {
            let out = body(&[multi.clone()], fmt);
            assert!(out.contains("# WG skipped"), "{fmt}: {out}");
            assert!(
                out.contains("multiple tunnel addresses"),
                "{fmt}: {out}"
            );
        }
        let sb: Value =
            serde_json::from_str(&body(&[multi], "singbox")).unwrap();
        assert_eq!(
            sb["endpoints"][0]["address"],
            json!(["10.0.0.2/32", "10.0.0.3/32"])
        );
        // dnsServers alias reaches surge/loon dns fields.
        let dns = mk(json!({
            "peerPrivateKey": "CLIENT_PRIV", "publicKey": "SERVER_PUB",
            "peerAddress": "10.0.0.2/32", "dnsServers": "1.1.1.1,8.8.8.8"
        }));
        assert!(body(&[dns.clone()], "surge").contains("dns-server = 1.1.1.1, 8.8.8.8"));
        assert!(body(&[dns], "loon").contains("dns=\"1.1.1.1,8.8.8.8\""));
    }

    #[test]
    fn tuic_udp_over_stream_spellings_all_formats() {
        for key in ["udpOverStream", "udp-over-stream", "udp_over_stream"] {
            let mut n = sample_node("TU", "tuic", "JP");
            n.settings = json!({ "uuid": "u1", "password": "p1" });
            n.settings[key] = json!(true);
            n.transport = json!({ "type": "quic" });
            n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            assert!(
                body(&[n.clone()], "clash").contains("udp-over-stream: true"),
                "{key}"
            );
            let sb: Value =
                serde_json::from_str(&body(&[n.clone()], "singbox")).unwrap();
            assert_eq!(sb["outbounds"][1]["udp_over_stream"], true, "{key}");
            // Text formats cannot express it: skip comment.
            let surge = body(&[n], "surge");
            assert!(
                surge.contains("cannot express tuic udp-over-stream"),
                "{key}: {surge}"
            );
        }
    }

    #[test]
    fn fingerprint_per_format_normalize_or_skip() {
        let mk = |fp: &str| {
            let mut n = sample_node("VL", "vless", "JP");
            n.settings = json!({ "uuid": "u1" });
            n.security = json!({
                "type": "tls", "sni": "cdn.example.com", "fingerprint": fp
            });
            n
        };
        // random -> randomized in mihomo/sing-box only.
        assert!(body(&[mk("random")], "clash")
            .contains("client-fingerprint: randomized"));
        let sb: Value =
            serde_json::from_str(&body(&[mk("random")], "singbox")).unwrap();
        assert_eq!(
            sb["outbounds"][1]["tls"]["utls"]["fingerprint"],
            "randomized"
        );
        assert!(body(&[mk("random")], "surge").contains("# VL skipped"));
        // 360/qq: mihomo/sing-box keep, Surge skips.
        assert!(body(&[mk("360")], "clash").contains("client-fingerprint: '360'")
            || body(&[mk("360")], "clash").contains("client-fingerprint: 360"));
        assert!(body(&[mk("qq")], "surge").contains("# VL skipped"));
        // unsafe/netscape: clash/surge skip, sing-box drops node.
        for fp in ["unsafe", "netscape"] {
            assert!(body(&[mk(fp)], "clash").contains("# VL skipped"), "{fp}");
            assert!(body(&[mk(fp)], "surge").contains("# VL skipped"), "{fp}");
            assert!(!body(&[mk(fp)], "singbox").contains("\"VL\""), "{fp}");
        }
        assert!(decoded_base64(&[mk("netscape")]).contains("# VL skipped"));
        assert!(decoded_base64(&[mk("unsafe")]).contains("fp=unsafe"));
        // none normalizes to empty: Loon emits (chrome default),
        // clash writes no client-fingerprint.
        assert!(body(&[mk("none")], "loon").contains("= vless,"));
        assert!(!body(&[mk("none")], "clash").contains("client-fingerprint"));
        // Surge default is client-fingerprint=auto, so explicit
        // none must be spelled out, never omitted.
        assert!(body(&[mk("none")], "surge").contains("client-fingerprint=none"));
        assert!(!body(&[mk("none")], "surge").contains("tls-profile"));
    }

    #[test]
    fn stash_dialect_naive_cert_smux_chain_support() {
        // Cert pin key + naive emitted in Stash, skipped in mihomo.
        let mut naive = sample_node("NV", "naive", "JP");
        naive.settings = json!({ "username": "alice", "password": "p1" });
        naive.security = json!({
            "type": "tls", "sni": "cdn.example.com",
            "fingerprint": "firefox", "certFingerprint": "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA"
        });
        let stash = body(&[naive.clone()], "stash");
        assert!(stash.contains("type: naive"), "{stash}");
        assert!(stash.contains("server-cert-fingerprint: AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA"), "{stash}");
        assert!(stash.contains("client-fingerprint: firefox"), "{stash}");
        assert!(!stash.contains("\n    fingerprint:"), "{stash}");
        assert!(body(&[naive], "clash").contains("# NV skipped")); // fp+pin cannot ride mihomo naive
        // Reality support key is documented in Stash
        // reality-opts too: emitted in both dialects.
        let vl = sample_node("VL", "vless", "JP");
        assert!(body(&[vl.clone()], "clash")
            .contains("support-x25519mlkem768: true"));
        assert!(body(&[vl], "stash")
            .contains("support-x25519mlkem768: true"));
        // SS multiplex skips in Stash; multiplex=false emits plain.
        let mut ss = sample_node("SS", "shadowsocks", "JP");
        ss.settings = json!({
            "method": "aes-256-gcm", "password": "p1", "multiplex": true,
            "multiplexOpts": { "protocol": "yamux",
                "brutal": { "enabled": true, "upMbps": 100 } }
        });
        ss.security = json!({ "type": "none" });
        let stash = body(&[ss.clone()], "stash");
        assert!(stash.contains("# SS skipped"), "{stash}");
        assert!(stash.contains("smux"), "{stash}");
        assert!(!stash.contains("type: ss"), "{stash}");
        ss.settings["multiplex"] = json!(false);
        let stash = body(&[ss.clone()], "stash");
        assert!(stash.contains("type: ss"), "{stash}");
        assert!(!stash.contains("smux"), "{stash}");
        // Stored dialer-proxy skips in Stash, emits in mihomo
        // when the target is present.
        let mut relay = sample_node("RELAY", "trojan", "JP");
        relay.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let mut dialer = sample_node("DIAL", "trojan", "JP");
        dialer.settings = json!({ "password": "p1", "dialerProxy": "RELAY" });
        dialer.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let stash = body(&[relay.clone(), dialer.clone()], "stash");
        assert!(stash.contains("dialer-proxy: RELAY"), "{stash}");
        assert!(stash.contains("RELAY"), "{stash}");
        assert!(body(&[relay.clone(), dialer.clone()], "clash")
            .contains("dialer-proxy: RELAY"));
        // Chain landing dials via dialer-proxy in Stash too.
        let mut landing = sample_node("LAND", "trojan", "JP");
        landing.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        landing.extra = json!({ "_chainRole": "landing" });
        relay.extra = json!({ "_chainRole": "relay" });
        let stash = body(&[relay, landing], "stash");
        assert!(stash.contains("dialer-proxy: 中转节点"), "{stash}");
    }

    #[test]
    fn ss_multiplex_orphan_opts_and_brutal_subscription() {
        let mk = |multiplex: Value| {
            let mut n = sample_node("SS", "shadowsocks", "JP");
            n.settings = json!({
                "method": "aes-256-gcm", "password": "p1",
                "multiplexOpts": { "protocol": "yamux", "padding": false,
                    "maxConnections": 4,
                    "brutal": { "enabled": true, "upMbps": 100, "downMbps": 200 } }
            });
            if !multiplex.is_null() {
                n.settings["multiplex"] = multiplex;
            }
            n.security = json!({ "type": "none" });
            n
        };
        // Orphan opts (unset/false) are not handed out, and false default-off
        // flags (multiplex/udpOverTcp/tfo) are omitted completely.
        for multiplex in [json!(null), json!(false)] {
            let mut n = mk(multiplex.clone());
            n.settings["udpOverTcp"] = json!(false);
            n.settings["tcpFastOpen"] = json!(false);
            let clash = body(&[n.clone()], "clash");
            assert!(!clash.contains("smux:"), "{clash}");
            assert!(!clash.contains("udp-over-tcp"), "{clash}");
            assert!(!clash.contains("tfo:"), "{clash}");
            assert!(!clash.contains("yamux"), "{clash}");
            assert!(!clash.contains("brutal"), "{clash}");
            let sb = body(&[n], "singbox");
            assert!(!sb.contains("\"multiplex\""), "{sb}");
            assert!(!sb.contains("\"udp_over_tcp\""), "{sb}");
            assert!(!sb.contains("\"tcp_fast_open\""), "{sb}");
            assert!(!sb.contains("yamux"), "{sb}");
            assert!(!sb.contains("brutal"), "{sb}");
        }
        // multiplex=true carries opts + brutal in both dialects.
        let clash = body(&[mk(json!(true))], "clash");
        assert!(clash.contains("brutal-opts:"), "{clash}");
        assert!(clash.contains("up: 100"), "{clash}");
        assert!(clash.contains("down: 200"), "{clash}");
        let sb: Value =
            serde_json::from_str(&body(&[mk(json!(true))], "singbox")).unwrap();
        let ss = sb["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "SS").unwrap();
        assert_eq!(ss["multiplex"]["brutal"]["up_mbps"], 100);
        assert_eq!(ss["multiplex"]["brutal"]["down_mbps"], 200);
    }

    #[test]
    fn text_extra_fields_loon_qx_skip_surge_keeps() {
        // anytls idle (non-default)
        let mut anytls = sample_node("AT", "anytls", "JP");
        anytls.settings = json!({
            "password": "p1", "idleSessionCheckInterval": 10,
            "idleSessionTimeout": 20, "minIdleSession": 2
        });
        anytls.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        assert!(body(&[anytls.clone()], "surge")
            .contains("idle-session-check-interval=10"));
        for fmt in ["loon", "qx"] {
            let out = body(&[anytls.clone()], fmt);
            assert!(out.contains("# AT skipped"), "{fmt}: {out}");
            assert!(!out.contains("idle-session-check-interval"), "{fmt}: {out}");
        }
        // hy2 bbr / ignore-bandwidth / gecko sizes
        for settings in [
            json!({ "password": "p1", "bbrProfile": "conservative" }),
            json!({ "password": "p1", "ignoreClientBandwidth": true }),
            json!({ "password": "p1", "obfsType": "gecko",
                    "obfsPassword": "pw", "obfsMinPacketSize": 600 }),
        ] {
            let mut hy = sample_node("HY", "hysteria2", "JP");
            hy.settings = settings;
            hy.transport = json!({ "type": "quic" });
            hy.security = json!({ "type": "tls", "sni": "cdn.example.com" });
            for fmt in ["loon", "qx"] {
                let out = body(&[hy.clone()], fmt);
                assert!(out.contains("# HY skipped"), "{fmt}: {out}");
            }
        }
        let mut hy = sample_node("HY", "hysteria2", "JP");
        hy.settings = json!({ "password": "p1", "bbrProfile": "conservative" });
        hy.transport = json!({ "type": "quic" });
        hy.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        assert!(body(&[hy], "surge").contains("bbr-profile=conservative"));
        // ss udp-over-tcp
        let mut ss = sample_node("SS", "shadowsocks", "JP");
        ss.settings = json!({
            "method": "aes-256-gcm", "password": "p1", "udpOverTcp": true
        });
        ss.security = json!({ "type": "none" });
        assert!(body(&[ss.clone()], "surge").contains("udp-over-tcp=true"));
        for fmt in ["loon", "qx"] {
            let out = body(&[ss.clone()], fmt);
            assert!(out.contains("# SS skipped"), "{fmt}: {out}");
            assert!(!out.contains("udp-over-tcp="), "{fmt}: {out}");
        }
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
                if cat.key == "noncn" {
                    // 国外代理 is the catch-all: it becomes the
                    // profile FINAL/MATCH destination instead of
                    // an orphan service group no rule points at.
                    out.push(ExpandedRule { kind: "FINAL", value: String::new(), target: dest });
                    continue;
                }
                let mut expanded: Vec<ExpandedRule> = cat.domains.iter()
                    .map(|d| ExpandedRule { kind: "DOMAIN-SUFFIX", value: d.to_string(), target: dest.clone() })
                    .collect();
                if let Some(g) = cat.geoip {
                    expanded.push(ExpandedRule { kind: "GEOIP", value: g.into(), target: dest });
                }
                if cat.key == "private" {
                    // LAN/private must win over every other
                    // category (a CN geoip or domain rule must
                    // not capture local traffic first).
                    let mut front = expanded;
                    front.append(&mut out);
                    out = front;
                } else {
                    out.extend(expanded);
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


/// Builder precheck, run before generating any profile: custom
/// group names must be safe, unique and not collide with a name
/// the generated profile already defines; group filters must be
/// valid regexes (and, for Surge, fit one comma-separated
/// parameter); every rule/final target must name a group that
/// will exist. Previously each of these silently produced a
/// profile with a dropped group and dangling references.
/// Returns the validated custom group names in builder order.
/// (Group name = node name cannot be checked here, the builder
/// has no nodes: apply_template reserves template group names so
/// such a node is suffixed, and summarize_template warns.)
fn validate_builder(kind: &str, builder: &Value) -> Result<Vec<String>, String> {
    let service_names: HashSet<String> = template_service_groups(builder)
        .iter()
        .filter_map(|g| g["name"].as_str().map(|s| s.to_string()))
        .collect();
    let mut group_names: Vec<String> = Vec::new();
    for g in builder_groups(builder) {
        let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
        // 自动选择 is not defined by a builder profile (only by
        // the pipeline renderer), so a custom group may take it;
        // a category name is only taken when that service group
        // is actually generated.
        let category_taken = TEMPLATE_CATEGORIES.iter().any(|c| c.name == name)
            && service_names.contains(name);
        let reserved = name != "自动选择"
            && (service_names.contains(name)
                || (is_reserved_group_name(name)
                    && !TEMPLATE_CATEGORIES.iter().any(|c| c.name == name))
                || category_taken);
        if !valid_group_name(name) || reserved {
            return Err(format!("模板组名无效或与内置组冲突: {name}"));
        }
        if group_names.iter().any(|n| n == name) {
            return Err(format!("模板组名重复: {name}"));
        }
        // The group type is spliced into clash YAML / Surge
        // lines; only the known types may pass.
        if let Some(ty) = g.get("type").and_then(|v| v.as_str()) {
            if !matches!(ty, "select" | "url-test" | "fallback" | "load-balance") {
                return Err(format!("模板组 {name} 的类型无效: {ty}"));
            }
        }
        if let Some(filter) = g.get("filter").filter(|v| !v.is_null()) {
            let Some(filter) = filter.as_str() else {
                return Err(format!("模板组 {name} 的 filter 必须是字符串"));
            };
            if !filter.is_empty() {
                if compile_bounded_regex(filter).is_none() {
                    return Err(format!("模板组 {name} 的 filter 正则无效: {filter}"));
                }
                if kind == "surge" && !valid_surge_param_value(filter) {
                    return Err(format!(
                        "模板组 {name} 的 filter 含 Surge 无法表示的字符: {filter}"
                    ));
                }
            }
        }
        group_names.push(name.to_string());
    }
    // Targets that may appear as a group member (service-group
    // members and the final group's member): main, custom
    // groups, DIRECT/REJECT. A service group naming itself or a
    // sibling would create a member cycle.
    let member_targets: HashSet<&str> = [MAIN_GROUP, "DIRECT", "REJECT"]
        .into_iter()
        .chain(group_names.iter().map(|s| s.as_str()))
        .collect();
    let check_target = |target: &str, allow_service: bool| -> Result<(), String> {
        let t = target.trim();
        if t.is_empty() {
            return Ok(());
        }
        if valid_group_name(t)
            && (member_targets.contains(t)
                || (allow_service && service_names.contains(t)))
        {
            Ok(())
        } else {
            Err(format!("模板规则目标不存在: {t}"))
        }
    };
    if let Some(final_target) = builder.get("final").and_then(|v| v.as_str()) {
        check_target(final_target, false)?;
    }
    for r in builder_rules(builder) {
        // Custom rules were silently dropped when invalid;
        // surface them at save/check time instead.
        let ty = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let value = r.get("value").and_then(|v| v.as_str()).unwrap_or("").trim();
        match ty {
            "category" => {
                if category(value).is_none() {
                    return Err(format!("模板规则类别不存在: {value}"));
                }
            }
            "domain" | "domain_suffix" | "domain_keyword" | "ip_cidr" => {
                if !valid_builder_rule_value(ty, value) {
                    return Err(format!("模板规则值无效: {ty} {value}"));
                }
            }
            _ => return Err(format!("模板规则类型无效: {ty}")),
        }
        let Some(target) = r.get("target").and_then(|v| v.as_str()) else {
            continue;
        };
        // A category target becomes a service-group member; any
        // other rule target is a rule destination and may also
        // name a service group.
        let is_category =
            r.get("type").and_then(|v| v.as_str()) == Some("category");
        check_target(target, !is_category)?;
    }
    Ok(group_names)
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
    let final_dest = rules.iter().find(|r| r.kind == "FINAL")
        .map(|r| r.target.clone())
        .unwrap_or_else(|| if builder_service_groups(builder) { FINAL_GROUP.to_string() } else { final_target.clone() });
    let group_names = validate_builder(kind, builder)?;
    match kind {
        "clash" | "stash" => {
            let mut pg: Vec<Value> = Vec::new();
            let mut main_proxies: Vec<Value> = group_names.iter().map(|n| json!(n)).collect();
            main_proxies.push(json!("DIRECT"));
            let mut main = json!({"name": MAIN_GROUP, "type": "select", "proxies": main_proxies, "include-all": true});
            let icon = builder_icon(builder, "__main");
            if !icon.is_empty() { main["icon"] = json!(icon); }
            pg.push(main);
            for g in &groups {
                let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if !group_names.iter().any(|n| n == name) { continue; }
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
            let mut rule_strs: Vec<Value> = rules.iter().filter(|r| r.kind != "FINAL").map(|r| {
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
            serde_yaml::to_string(&doc)
                .map(|y| indent_yaml_sequences(&y))
                .map_err(|e| e.to_string())
        }
        "singbox" => {
            let mut outbounds: Vec<Value> = Vec::new();
            let mut main_out: Vec<Value> = group_names.iter().map(|n| json!(n)).collect();
            main_out.push(json!("{all}"));
            main_out.push(json!("direct"));
            outbounds.push(json!({"type": "selector", "tag": MAIN_GROUP, "outbounds": main_out}));
            for g in &groups {
                let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if !group_names.iter().any(|n| n == name) { continue; }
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
            let mut route_rules: Vec<Value> = vec![json!({"action": "sniff"})];
            let mut geoip_codes: Vec<String> = Vec::new();
            for r in &rules {
                let dest = singbox_target(&r.target);
                let is_reject = dest == "block";
                let mut rule = match r.kind {
                    "DOMAIN" => json!({"domain": [r.value]}),
                    "DOMAIN-SUFFIX" => json!({"domain_suffix": [r.value]}),
                    "DOMAIN-KEYWORD" => json!({"domain_keyword": [r.value]}),
                    "IP-CIDR" | "IP-CIDR6" => json!({"ip_cidr": [r.value]}),
                    "GEOIP" if r.value == "LAN" => json!({"ip_is_private": true}),
                    "GEOIP" => {
                        let code = r.value.to_ascii_lowercase();
                        if !geoip_codes.contains(&code) {
                            geoip_codes.push(code.clone());
                        }
                        json!({"rule_set": [format!("geoip-{code}")]})
                    }
                    _ => continue,
                };
                if is_reject {
                    rule["action"] = json!("reject");
                } else {
                    rule["outbound"] = json!(dest);
                }
                route_rules.push(rule);
            }
            let mut route_obj = json!({
                "rules": route_rules,
                "final": singbox_target(&final_dest),
                "auto_detect_interface": true,
                "default_domain_resolver": "local",
            });
            let mut doc = json!({
                "log": {"level": "info"},
                "dns": {"servers": [{"tag": "local", "type": "local"}], "final": "local"},
                "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
                "outbounds": outbounds,
                "route": route_obj,
            });
            if !geoip_codes.is_empty() {
                // download_detour is removed in sing-box 1.16;
                // the 1.14+ form is http_clients + http_client.
                doc["http_clients"] = json!([{
                    "tag": "rule-set-download",
                    "detour": MAIN_GROUP,
                }]);
                doc["route"]["default_http_client"] = json!("rule-set-download");
                doc["route"]["rule_set"] = json!(geoip_codes
                    .iter()
                    .map(|code| json!({
                        "tag": format!("geoip-{code}"),
                        "type": "remote",
                        "format": "binary",
                        "url": format!("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{code}.srs"),
                        "http_client": "rule-set-download",
                    }))
                    .collect::<Vec<_>>());
            }
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
        }
        "surge" => {
            let mut lines = vec!["[General]".into(), "loglevel = notify".into(), String::new(), "[Proxy]".into(), String::new(), "[Proxy Group]".into()];
            let mut main_members = group_names.clone();
            main_members.push("DIRECT".into());
            lines.push(format!("{MAIN_GROUP} = select, {}, include-all-proxies=1", main_members.join(", ")));
            for g in &groups {
                let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if !group_names.iter().any(|n| n == name) { continue; }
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
            for r in rules.iter().filter(|r| r.kind != "FINAL") {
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


/// Main group a pruned group's references redirect to: the
/// builder main group when the profile defines it, else a
/// `Proxy` group, else the format's direct policy.
fn prune_redirect_target(remaining: &HashSet<String>, direct: &str) -> String {
    if remaining.contains(MAIN_GROUP) {
        MAIN_GROUP.to_string()
    } else if remaining.contains("Proxy") {
        "Proxy".to_string()
    } else {
        direct.to_string()
    }
}


/// Empty template groups for one format, split into pruned
/// custom groups and empty-but-exempt main groups. A landing
/// whose dialer/detour/underlying target is either kind must
/// skip: redirecting it to the main group or DIRECT (the old
/// prune behaviour) silently dials the landing direct (or in a
/// loop through itself) when the relay nodes were skipped and
/// the relay group came up empty.
fn clash_empty_groups(doc: &Value) -> (HashSet<String>, HashSet<String>) {
    let proxy_names: HashSet<String> = doc["proxies"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|p| p.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let proxy_list: Vec<String> = proxy_names.iter().cloned().collect();
    let groups = doc
        .get("proxy-groups")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let group_names: HashSet<String> = groups
        .iter()
        .filter_map(|g| g.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let members_of = |g: &Value| -> Vec<String> {
        g.get("proxies")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect()
    };
    let include_matches = |g: &Value| -> bool {
        if g.get("include-all").and_then(|v| v.as_bool()) != Some(true) {
            return false;
        }
        let filter = g.get("filter").and_then(|v| v.as_str()).unwrap_or("");
        filter_names(&proxy_list, filter)
            .map(|picked| !picked.is_empty())
            .unwrap_or(false)
    };
    let uses_provider = |g: &Value| {
        g.get("use")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty())
    };
    let mut pruned: HashSet<String> = HashSet::new();
    loop {
        let mut defined: HashSet<String> = proxy_names.clone();
        defined.extend(group_names.iter().filter(|n| !pruned.contains(*n)).cloned());
        defined.extend(
            ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]
                .iter()
                .map(|s| s.to_string()),
        );
        let mut newly: Vec<String> = Vec::new();
        for g in &groups {
            let Some(name) = g.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            if pruned.contains(name) || name == MAIN_GROUP || name == "Proxy" {
                continue;
            }
            if uses_provider(g) {
                continue;
            }
            let effective = members_of(g)
                .iter()
                .any(|m| m != name && defined.contains(m));
            if !effective && !include_matches(g) {
                newly.push(name.to_string());
            }
        }
        if newly.is_empty() {
            break;
        }
        pruned.extend(newly);
    }
    let mut defined: HashSet<String> = proxy_names.clone();
    defined.extend(group_names.iter().filter(|n| !pruned.contains(*n)).cloned());
    defined.extend(
        ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]
            .iter()
            .map(|s| s.to_string()),
    );
    let mut empty_exempt: HashSet<String> = HashSet::new();
    for g in &groups {
        let Some(name) = g.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if name != MAIN_GROUP && name != "Proxy" {
            continue;
        }
        if uses_provider(g) {
            continue;
        }
        let effective = members_of(g)
            .iter()
            .any(|m| m != name && defined.contains(m));
        if !effective && !include_matches(g) {
            empty_exempt.insert(name.to_string());
        }
    }
    (pruned, empty_exempt)
}

/// Remove clash proxies whose dialer-proxy target is an empty
/// (pruned or empty-main) group or undefined, or that sit on a
/// dialer cycle (proxy->proxy, or proxy->group->...->proxy,
/// including through include-all groups), cascading to
/// dependents. Returns skip comments. An explicit
/// dialer-proxy: DIRECT is the template author's choice and
/// stays; only empty-group fallback must never become DIRECT.
fn drop_clash_dialer_to_empty(doc: &mut Value) -> Vec<String> {
    let mut comments: Vec<String> = Vec::new();
    loop {
        let (pruned, empty_exempt) = clash_empty_groups(doc);
        let proxy_names: HashSet<String> = doc["proxies"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|p| p.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect();
        let group_names: HashSet<String> = doc
            .get("proxy-groups")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|g| g.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect();
        // Dialer graph over the merged document: proxy ->
        // dialer-proxy, group -> members (include-all groups
        // expand through their filter).
        let proxy_list: Vec<String> = proxy_names.iter().cloned().collect();
        let mut edges: HashMap<String, Vec<String>> = HashMap::new();
        if let Some(groups) = doc.get("proxy-groups").and_then(|v| v.as_array()) {
            for g in groups {
                let Some(name) = g.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let mut members: Vec<String> = g
                    .get("proxies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|v| v.as_str().map(|x| x.to_string()))
                    .collect();
                if g.get("include-all").and_then(|v| v.as_bool()) == Some(true) {
                    let filter =
                        g.get("filter").and_then(|v| v.as_str()).unwrap_or("");
                    if let Ok(picked) = filter_names(&proxy_list, filter) {
                        members.extend(picked);
                    }
                }
                edges.insert(name.to_string(), members);
            }
        }
        if let Some(proxies) = doc["proxies"].as_array() {
            for proxy in proxies {
                if let (Some(name), Some(target)) = (
                    proxy.get("name").and_then(|v| v.as_str()),
                    proxy.get("dialer-proxy").and_then(|v| v.as_str()),
                ) {
                    edges.insert(name.to_string(), vec![target.to_string()]);
                }
            }
        }
        let in_cycle = names_in_dialer_cycle(&edges, &proxy_list);
        let mut remove: Vec<(usize, String, String)> = Vec::new();
        if let Some(proxies) = doc["proxies"].as_array() {
            for (i, proxy) in proxies.iter().enumerate() {
                let Some(target) = proxy.get("dialer-proxy").and_then(|v| v.as_str()) else {
                    continue;
                };
                if matches!(
                    target,
                    "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
                ) {
                    continue;
                }
                let name = proxy
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if in_cycle.contains(&name) {
                    remove.push((i, name, "dialer-proxy cycle".to_string()));
                    continue;
                }
                let bad = pruned.contains(target)
                    || empty_exempt.contains(target)
                    || (!proxy_names.contains(target) && !group_names.contains(target));
                if bad {
                    remove.push((
                        i,
                        name,
                        format!(
                            "dialer-proxy group '{target}' is empty or missing; landing not dialed direct"
                        ),
                    ));
                }
            }
        }
        if remove.is_empty() {
            break;
        }
        if let Some(proxies) = doc["proxies"].as_array_mut() {
            for (i, name, reason) in remove.into_iter().rev() {
                proxies.remove(i);
                comments.push(skipped_comment(&name, &reason));
            }
        } else {
            break;
        }
    }
    comments.reverse();
    comments
}

/// sing-box counterpart of drop_clash_dialer_to_empty over
/// outbounds + endpoints (JSON has no comment syntax, so the
/// node simply skips).
fn drop_singbox_detour_to_empty(
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
) {
    loop {
        let is_group = |o: &Value| {
            matches!(
                o.get("type").and_then(|v| v.as_str()),
                Some("selector") | Some("urltest")
            )
        };
        let tag_of =
            |o: &Value| o.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string());
        let members_of = |o: &Value| -> Vec<String> {
            o.get("outbounds")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        };
        let mut pruned: HashSet<String> = HashSet::new();
        loop {
            let mut defined: HashSet<String> = outbounds
                .iter()
                .filter_map(tag_of)
                .filter(|t| !pruned.contains(t))
                .collect();
            defined.extend(endpoints.iter().filter_map(tag_of));
            defined.insert("direct".into());
            defined.insert("block".into());
            let mut newly: Vec<String> = Vec::new();
            for o in outbounds.iter().filter(|o| is_group(o)) {
                let Some(name) = tag_of(o) else { continue };
                if pruned.contains(&name) || name == MAIN_GROUP || name == "Proxy" {
                    continue;
                }
                let effective = members_of(o)
                    .iter()
                    .any(|m| m != &name && defined.contains(m));
                if !effective {
                    newly.push(name);
                }
            }
            if newly.is_empty() {
                break;
            }
            pruned.extend(newly);
        }
        let mut defined: HashSet<String> = outbounds
            .iter()
            .filter_map(tag_of)
            .filter(|t| !pruned.contains(t))
            .collect();
        defined.extend(endpoints.iter().filter_map(tag_of));
        defined.insert("direct".into());
        defined.insert("block".into());
        let mut empty_exempt: HashSet<String> = HashSet::new();
        for o in outbounds.iter().filter(|o| is_group(o)) {
            let Some(name) = tag_of(o) else { continue };
            if name != MAIN_GROUP && name != "Proxy" {
                continue;
            }
            let effective = members_of(o)
                .iter()
                .any(|m| m != &name && defined.contains(m));
            if !effective {
                empty_exempt.insert(name);
            }
        }
        let all_tags: HashSet<String> = outbounds
            .iter()
            .filter_map(tag_of)
            .chain(endpoints.iter().filter_map(tag_of))
            .collect();
        let bad_target = |target: &str| -> bool {
            !matches!(target, "direct" | "block")
                && (pruned.contains(target)
                    || empty_exempt.contains(target)
                    || !all_tags.contains(target))
        };
        // Detour graph over the merged document: outbound ->
        // detour, selector/urltest -> members. A detour cycle
        // (including through a selector containing the node)
        // makes sing-box reject the whole profile.
        let mut edges: HashMap<String, Vec<String>> = HashMap::new();
        for o in outbounds.iter().chain(endpoints.iter()) {
            let Some(tag) = tag_of(o) else { continue };
            if is_group(o) {
                edges.insert(tag, members_of(o));
            } else if let Some(target) =
                o.get("detour").and_then(|v| v.as_str())
            {
                edges.insert(tag, vec![target.to_string()]);
            }
        }
        let candidates: Vec<String> = outbounds
            .iter()
            .filter(|o| !is_group(o))
            .filter_map(tag_of)
            .chain(endpoints.iter().filter_map(tag_of))
            .collect();
        let in_cycle = names_in_dialer_cycle(&edges, &candidates);
        let before = outbounds.len() + endpoints.len();
        outbounds.retain(|o| {
            !o.get("detour")
                .and_then(|v| v.as_str())
                .is_some_and(|t| bad_target(t))
                && !tag_of(o).is_some_and(|t| in_cycle.contains(&t))
        });
        endpoints.retain(|e| {
            !e.get("detour")
                .and_then(|v| v.as_str())
                .is_some_and(|t| bad_target(t))
                && !tag_of(e).is_some_and(|t| in_cycle.contains(&t))
        });
        if outbounds.len() + endpoints.len() == before {
            break;
        }
    }
}

/// Surge counterpart over assembled profile lines: a proxy
/// whose underlying-proxy group is empty/missing becomes a
/// skip comment instead of being redirected to the main group
/// or DIRECT.
fn drop_surge_underlying_to_empty(lines: &mut Vec<String>) {
    loop {
        let mut section = String::new();
        let mut proxy_names: Vec<String> = Vec::new();
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        for line in lines.iter() {
            let t = line.trim();
            if t.starts_with('[') && t.ends_with(']') {
                section = t.to_string();
                continue;
            }
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if section.eq_ignore_ascii_case("[Proxy]") {
                if let Some((name, _)) = t.split_once('=') {
                    let name = name.trim();
                    if !name.is_empty() {
                        proxy_names.push(name.to_string());
                    }
                }
            } else if section.eq_ignore_ascii_case("[Proxy Group]") {
                if let Some((name, parts)) = surge_group_parts(t) {
                    groups.push((name, parts));
                }
            }
        }
        if groups.is_empty() && proxy_names.is_empty() {
            return;
        }
        let group_names: HashSet<String> =
            groups.iter().map(|(n, _)| n.clone()).collect();
        let include_matches = |parts: &[String]| -> bool {
            let include_all = parts.iter().skip(1).any(|p| {
                p == "include-all-proxies=1" || p == "include-all-proxies=true"
            });
            if !include_all {
                return false;
            }
            let filter = parts
                .iter()
                .find_map(|p| p.strip_prefix("policy-regex-filter="))
                .unwrap_or("");
            filter_names(&proxy_names, filter)
                .map(|picked| !picked.is_empty())
                .unwrap_or(false)
        };
        let mut pruned: HashSet<String> = HashSet::new();
        loop {
            let mut defined: HashSet<String> = proxy_names.iter().cloned().collect();
            defined.extend(group_names.iter().filter(|n| !pruned.contains(*n)).cloned());
            defined.extend(
                ["DIRECT", "REJECT", "REJECT-DROP", "PASS"]
                    .iter()
                    .map(|s| s.to_string()),
            );
            let mut newly: Vec<String> = Vec::new();
            for (name, parts) in &groups {
                if pruned.contains(name) || name == MAIN_GROUP || name == "Proxy" {
                    continue;
                }
                let effective = surge_group_members(parts)
                    .iter()
                    .any(|m| m != name && defined.contains(m));
                if !effective && !include_matches(parts) {
                    newly.push(name.clone());
                }
            }
            if newly.is_empty() {
                break;
            }
            pruned.extend(newly);
        }
        let mut defined: HashSet<String> = proxy_names.iter().cloned().collect();
        defined.extend(group_names.iter().filter(|n| !pruned.contains(*n)).cloned());
        defined.extend(
            ["DIRECT", "REJECT", "REJECT-DROP", "PASS"]
                .iter()
                .map(|s| s.to_string()),
        );
        let mut empty_exempt: HashSet<String> = HashSet::new();
        for (name, parts) in &groups {
            if name != MAIN_GROUP && name != "Proxy" {
                continue;
            }
            let effective = surge_group_members(parts)
                .iter()
                .any(|m| m != name && defined.contains(m));
            if !effective && !include_matches(parts) {
                empty_exempt.insert(name.clone());
            }
        }
        let proxy_set: HashSet<String> = proxy_names.iter().cloned().collect();
        // Underlying-proxy graph over the assembled profile:
        // proxy -> underlying target, group -> members
        // (include-all-proxies expands through its filter).
        let mut edges: HashMap<String, Vec<String>> = HashMap::new();
        for (name, parts) in &groups {
            let mut members = surge_group_members(parts);
            if parts.iter().skip(1).any(|p| {
                p == "include-all-proxies=1" || p == "include-all-proxies=true"
            }) {
                let filter = parts
                    .iter()
                    .find_map(|p| p.strip_prefix("policy-regex-filter="))
                    .unwrap_or("");
                if let Ok(picked) = filter_names(&proxy_names, filter) {
                    members.extend(picked);
                }
            }
            edges.insert(name.clone(), members);
        }
        {
            let mut section = String::new();
            for line in lines.iter() {
                let t = line.trim();
                if t.starts_with('[') && t.ends_with(']') {
                    section = t.to_string();
                    continue;
                }
                if !section.eq_ignore_ascii_case("[Proxy]")
                    || t.is_empty()
                    || t.starts_with('#')
                {
                    continue;
                }
                if let Some(pos) = t.find("underlying-proxy=") {
                    let rest = &t[pos + "underlying-proxy=".len()..];
                    let target =
                        rest.split(',').next().unwrap_or("").trim().to_string();
                    let name = t
                        .split_once('=')
                        .map(|(n, _)| n.trim().to_string())
                        .unwrap_or_default();
                    if !name.is_empty() && !target.is_empty() {
                        edges.insert(name, vec![target]);
                    }
                }
            }
        }
        let in_cycle = names_in_dialer_cycle(&edges, &proxy_names);
        let mut changed = false;
        let mut section = String::new();
        for line in lines.iter_mut() {
            let t = line.trim().to_string();
            if t.starts_with('[') && t.ends_with(']') {
                section = t.clone();
                continue;
            }
            if !section.eq_ignore_ascii_case("[Proxy]")
                || t.is_empty()
                || t.starts_with('#')
            {
                continue;
            }
            let Some(pos) = t.find("underlying-proxy=") else {
                continue;
            };
            let rest = &t[pos + "underlying-proxy=".len()..];
            let target = rest.split(',').next().unwrap_or("").trim().to_string();
            if target.is_empty()
                || matches!(target.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS")
            {
                continue;
            }
            let name = t
                .split_once('=')
                .map(|(n, _)| n.trim().to_string())
                .unwrap_or_default();
            if in_cycle.contains(&name) {
                *line = skipped_comment(&name, "underlying-proxy cycle");
                changed = true;
                continue;
            }
            let bad = pruned.contains(&target)
                || empty_exempt.contains(&target)
                || (!proxy_set.contains(&target) && !group_names.contains(&target));
            if bad {
                *line = skipped_comment(
                    &name,
                    &format!(
                        "underlying-proxy group '{target}' is empty or missing; landing not dialed direct"
                    ),
                );
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

/// Prune empty custom groups from a clash template document: a
/// group whose include-all filter matches no emitted proxy (or
/// whose explicit members are all undefined / themselves pruned)
/// makes mihomo reject the profile. References to a pruned group
/// (group members, rule targets) redirect to the main group
/// instead of dangling; dangling members of surviving groups are
/// dropped. The main group itself is never pruned. A proxy
/// dialing a pruned/empty group is removed with a skip comment
/// instead of being redirected (that would dial it direct).
fn prune_clash_empty_groups(doc: &mut Value) -> Vec<String> {
    let comments = drop_clash_dialer_to_empty(doc);
    let proxy_names: HashSet<String> = doc["proxies"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|p| p.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let proxy_list: Vec<String> = proxy_names.iter().cloned().collect();
    let Some(groups) = doc.get("proxy-groups").and_then(|v| v.as_array()).cloned() else {
        return comments;
    };
    let group_names: HashSet<String> = groups
        .iter()
        .filter_map(|g| g.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let members_of = |g: &Value| -> Vec<String> {
        g.get("proxies")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect()
    };
    let include_matches = |g: &Value| -> bool {
        if g.get("include-all").and_then(|v| v.as_bool()) != Some(true) {
            return false;
        }
        let filter = g.get("filter").and_then(|v| v.as_str()).unwrap_or("");
        // An invalid filter matches nothing (fail closed).
        filter_names(&proxy_list, filter)
            .map(|picked| !picked.is_empty())
            .unwrap_or(false)
    };
    let mut pruned: HashSet<String> = HashSet::new();
    loop {
        let mut defined: HashSet<String> = proxy_names.clone();
        defined.extend(group_names.iter().filter(|n| !pruned.contains(*n)).cloned());
        defined.extend(
            ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]
                .iter()
                .map(|s| s.to_string()),
        );
        let mut newly: Vec<String> = Vec::new();
        for g in &groups {
            let Some(name) = g.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            if pruned.contains(name) || name == MAIN_GROUP || name == "Proxy" {
                continue;
            }
            let uses_provider = g
                .get("use")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty());
            if uses_provider {
                continue;
            }
            let effective = members_of(g)
                .iter()
                .any(|m| m != name && defined.contains(m));
            if !effective && !include_matches(g) {
                newly.push(name.to_string());
            }
        }
        if newly.is_empty() {
            break;
        }
        pruned.extend(newly);
    }
    let remaining: HashSet<String> =
        group_names.iter().filter(|n| !pruned.contains(*n)).cloned().collect();
    let redirect = prune_redirect_target(&remaining, "DIRECT");
    let mut defined: HashSet<String> = proxy_names.clone();
    defined.extend(remaining.iter().cloned());
    defined.extend(
        ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]
            .iter()
            .map(|s| s.to_string()),
    );
    if let Some(groups) = doc["proxy-groups"].as_array_mut() {
        groups.retain(|g| {
            g.get("name")
                .and_then(|v| v.as_str())
                .map_or(true, |n| !pruned.contains(n))
        });
        for g in groups.iter_mut() {
            let own = g.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let uses_provider = g
                .get("use")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty());
            if let Some(members) = g.get_mut("proxies").and_then(|v| v.as_array_mut()) {
                let mut next: Vec<Value> = Vec::new();
                for m in members.iter() {
                    let Some(m) = m.as_str() else {
                        next.push(m.clone());
                        continue;
                    };
                    let m = if pruned.contains(m) { redirect.as_str() } else { m };
                    if m == own {
                        continue;
                    }
                    if !uses_provider && !defined.contains(m) {
                        continue;
                    }
                    if !next.iter().any(|v| v.as_str() == Some(m)) {
                        next.push(json!(m));
                    }
                }
                *members = next;
            }
            // A surviving main group with no effective member at
            // all still needs one policy to be a valid group.
            if (own == MAIN_GROUP || own == "Proxy")
                && members_of(g).is_empty()
                && !include_matches(g)
            {
                g["proxies"] = json!(["DIRECT"]);
            }
        }
    }
    if let Some(rules) = doc.get_mut("rules").and_then(|v| v.as_array_mut()) {
        for rule in rules.iter_mut() {
            let Some(text) = rule.as_str().map(|s| s.to_string()) else {
                continue;
            };
            let mut parts: Vec<&str> = text.split(',').collect();
            let idx = if parts.first() == Some(&"MATCH") { 1 } else { 2 };
            if parts.len() > idx && pruned.contains(parts[idx].trim()) {
                parts[idx] = &redirect;
                *rule = json!(parts.join(","));
            }
        }
    }
    comments
}

/// sing-box counterpart of prune_clash_empty_groups: selector /
/// urltest groups left with no member after {all} expansion (or
/// referencing only pruned/undefined tags) are removed and
/// references (members, detour, route rules/final) redirect to
/// the main group.
fn prune_singbox_empty_groups(
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
    doc: &mut Value,
) {
    // Landings detouring through an empty/missing group skip;
    // they are never redirected to the main group or direct.
    drop_singbox_detour_to_empty(outbounds, endpoints);
    let is_group = |o: &Value| {
        matches!(
            o.get("type").and_then(|v| v.as_str()),
            Some("selector") | Some("urltest")
        )
    };
    let tag_of = |o: &Value| o.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string());
    let members_of = |o: &Value| -> Vec<String> {
        o.get("outbounds")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect()
    };
    let group_names: HashSet<String> =
        outbounds.iter().filter(|o| is_group(o)).filter_map(tag_of).collect();
    let mut pruned: HashSet<String> = HashSet::new();
    loop {
        let mut defined: HashSet<String> = outbounds
            .iter()
            .filter_map(tag_of)
            .filter(|t| !pruned.contains(t))
            .collect();
        defined.extend(endpoints.iter().filter_map(tag_of));
        defined.insert("direct".into());
        defined.insert("block".into());
        let mut newly: Vec<String> = Vec::new();
        for o in outbounds.iter().filter(|o| is_group(o)) {
            let Some(name) = tag_of(o) else { continue };
            if pruned.contains(&name) || name == MAIN_GROUP || name == "Proxy" {
                continue;
            }
            let effective = members_of(o)
                .iter()
                .any(|m| m != &name && defined.contains(m));
            if !effective {
                newly.push(name);
            }
        }
        if newly.is_empty() {
            break;
        }
        pruned.extend(newly);
    }
    let remaining: HashSet<String> =
        group_names.iter().filter(|n| !pruned.contains(*n)).cloned().collect();
    let redirect = prune_redirect_target(&remaining, "direct");
    let mut defined: HashSet<String> = outbounds
        .iter()
        .filter_map(tag_of)
        .filter(|t| !pruned.contains(t))
        .collect();
    defined.extend(endpoints.iter().filter_map(tag_of));
    defined.insert("direct".into());
    defined.insert("block".into());
    outbounds.retain(|o| tag_of(o).map_or(true, |t| !pruned.contains(&t)));
    for o in outbounds.iter_mut() {
        let own = tag_of(o).unwrap_or_default();
        if is_group(o) {
            if let Some(members) = o.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
                let mut next: Vec<Value> = Vec::new();
                for m in members.iter() {
                    let Some(m) = m.as_str() else {
                        next.push(m.clone());
                        continue;
                    };
                    let m = if pruned.contains(m) { redirect.as_str() } else { m };
                    if m == own || !defined.contains(m) {
                        continue;
                    }
                    if !next.iter().any(|v| v.as_str() == Some(m)) {
                        next.push(json!(m));
                    }
                }
                *members = next;
            }
            if (own == MAIN_GROUP || own == "Proxy") && members_of(o).is_empty() {
                o["outbounds"] = json!(["direct"]);
            }
        }
    }
    fn rewrite_route_rules(rules: &mut [Value], pruned: &HashSet<String>, redirect: &str) {
        for rule in rules.iter_mut() {
            let target = rule
                .get("outbound")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let Some(target) = target {
                if pruned.contains(&target) {
                    rule["outbound"] = json!(redirect);
                }
            }
            if let Some(sub) = rule.get_mut("rules").and_then(|v| v.as_array_mut()) {
                rewrite_route_rules(sub, pruned, redirect);
            }
        }
    }
    if let Some(route) = doc.get_mut("route") {
        if let Some(rules) = route.get_mut("rules").and_then(|v| v.as_array_mut()) {
            rewrite_route_rules(rules, &pruned, &redirect);
        }
        let final_target = route
            .get("final")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if let Some(final_target) = final_target {
            if pruned.contains(&final_target) {
                route["final"] = json!(redirect);
            }
        }
    }
}

/// One Surge `[Proxy Group]` line parsed as (name, parts after
/// `=` split on commas, type first). Filter regexes containing a
/// comma cannot be represented in this form (builder precheck
/// rejects them for Surge), matching the existing summarize parse.
fn surge_group_parts(line: &str) -> Option<(String, Vec<String>)> {
    let (name, rest) = line.trim().split_once('=')?;
    let name = name.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let parts: Vec<String> = rest.split(',').map(|s| s.trim().to_string()).collect();
    if parts.first().map_or(true, |t| t.is_empty()) {
        return None;
    }
    Some((name, parts))
}

fn surge_group_members(parts: &[String]) -> Vec<String> {
    parts
        .iter()
        .skip(1)
        .filter(|p| !p.is_empty() && !p.contains('='))
        .cloned()
        .collect()
}

/// Surge counterpart of prune_clash_empty_groups over assembled
/// profile lines: empty include-all/filter groups (and groups
/// whose members are all undefined/pruned) are removed, and
/// references (group members, rule targets, underlying-proxy)
/// redirect to the main group.
fn prune_surge_empty_groups(lines: &mut Vec<String>) {
    drop_surge_underlying_to_empty(lines);
    let mut section = String::new();
    let mut proxy_names: Vec<String> = Vec::new();
    let mut groups: Vec<(usize, String, Vec<String>)> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            section = t.to_string();
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if section.eq_ignore_ascii_case("[Proxy]") {
            if let Some((name, _)) = t.split_once('=') {
                let name = name.trim();
                if !name.is_empty() {
                    proxy_names.push(name.to_string());
                }
            }
        } else if section.eq_ignore_ascii_case("[Proxy Group]") {
            if let Some((name, parts)) = surge_group_parts(t) {
                groups.push((i, name, parts));
            }
        }
    }
    if groups.is_empty() {
        return;
    }
    let group_names: HashSet<String> = groups.iter().map(|(_, n, _)| n.clone()).collect();
    let include_matches = |parts: &[String]| -> bool {
        let include_all = parts.iter().skip(1).any(|p| {
            p == "include-all-proxies=1" || p == "include-all-proxies=true"
        });
        if !include_all {
            return false;
        }
        let filter = parts
            .iter()
            .find_map(|p| p.strip_prefix("policy-regex-filter="))
            .unwrap_or("");
        filter_names(&proxy_names, filter)
            .map(|picked| !picked.is_empty())
            .unwrap_or(false)
    };
    let mut pruned: HashSet<String> = HashSet::new();
    loop {
        let mut defined: HashSet<String> = proxy_names.iter().cloned().collect();
        defined.extend(group_names.iter().filter(|n| !pruned.contains(*n)).cloned());
        defined.extend(
            ["DIRECT", "REJECT", "REJECT-DROP", "PASS"]
                .iter()
                .map(|s| s.to_string()),
        );
        let mut newly: Vec<String> = Vec::new();
        for (_, name, parts) in &groups {
            if pruned.contains(name) || name == MAIN_GROUP || name == "Proxy" {
                continue;
            }
            let effective = surge_group_members(parts)
                .iter()
                .any(|m| m != name && defined.contains(m));
            if !effective && !include_matches(parts) {
                newly.push(name.clone());
            }
        }
        if newly.is_empty() {
            break;
        }
        pruned.extend(newly);
    }
    let remaining: HashSet<String> =
        group_names.iter().filter(|n| !pruned.contains(*n)).cloned().collect();
    let redirect = prune_redirect_target(&remaining, "DIRECT");
    let mut defined: HashSet<String> = proxy_names.iter().cloned().collect();
    defined.extend(remaining.iter().cloned());
    defined.extend(
        ["DIRECT", "REJECT", "REJECT-DROP", "PASS"]
            .iter()
            .map(|s| s.to_string()),
    );
    let pruned_lines: HashSet<usize> = groups
        .iter()
        .filter(|(_, n, _)| pruned.contains(n))
        .map(|(i, _, _)| *i)
        .collect();
    let mut out: Vec<String> = Vec::new();
    let mut section = String::new();
    for (i, line) in lines.iter().enumerate() {
        if pruned_lines.contains(&i) {
            continue;
        }
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            section = t.to_string();
            out.push(line.clone());
            continue;
        }
        if section.eq_ignore_ascii_case("[Proxy Group]")
            && !t.is_empty()
            && !t.starts_with('#')
        {
            if let Some((name, parts)) = surge_group_parts(t) {
                let mut next: Vec<String> = vec![parts[0].clone()];
                let mut seen_members: HashSet<String> = HashSet::new();
                for part in parts.iter().skip(1) {
                    if part.is_empty() {
                        continue;
                    }
                    if part.contains('=') {
                        next.push(part.clone());
                        continue;
                    }
                    let member =
                        if pruned.contains(part) { redirect.as_str() } else { part.as_str() };
                    if member == name || !defined.contains(member) {
                        continue;
                    }
                    if seen_members.insert(member.to_string()) {
                        next.push(member.to_string());
                    }
                }
                if (name == MAIN_GROUP || name == "Proxy")
                    && surge_group_members(&next).is_empty()
                    && !include_matches(&parts)
                {
                    next.push("DIRECT".into());
                }
                out.push(format!("{name} = {}", next.join(", ")));
                continue;
            }
        }
        if section.eq_ignore_ascii_case("[Rule]")
            && !t.is_empty()
            && !t.starts_with('#')
            && !pruned.is_empty()
        {
            let mut parts: Vec<&str> = t.split(',').collect();
            let idx = if parts.first().map(|p| p.trim()) == Some("FINAL") {
                1
            } else {
                2
            };
            if parts.len() > idx && pruned.contains(parts[idx].trim()) {
                parts[idx] = &redirect;
                out.push(parts.join(","));
                continue;
            }
        }
        out.push(line.clone());
    }
    *lines = out;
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
        "clash" | "stash" => {
            let stash = kind == "stash";
            let mut doc: Value = serde_yaml::from_str(content).map_err(|e| format!("模板 YAML 解析失败: {e}"))?;
            if !doc.is_object() { return Err("模板 YAML 顶层必须是映射".into()); }
            // Template group names are valid dialer-proxy
            // targets even though this render does not emit
            // those groups.
            let mut ctx = ctx.clone();
            if let Some(groups) = doc.get("proxy-groups").and_then(|v| v.as_array()) {
                let mut infos: HashMap<String, TemplateGroupInfo> = HashMap::new();
                for g in groups {
                    if let Some(name) = g.get("name").and_then(|v| v.as_str()) {
                        ctx.extra_targets.insert(name.to_string());
                        ctx.reserved_names.insert(name.to_string());
                        infos.insert(
                            name.to_string(),
                            TemplateGroupInfo {
                                members: g
                                    .get("proxies")
                                    .and_then(|v| v.as_array())
                                    .cloned()
                                    .unwrap_or_default()
                                    .iter()
                                    .filter_map(|m| {
                                        m.as_str().map(|x| x.to_string())
                                    })
                                    .collect(),
                                // Provider (`use:`) or include-all
                                // membership cannot be proven to
                                // be relay-only.
                                opaque: g
                                    .get("use")
                                    .and_then(|v| v.as_array())
                                    .is_some_and(|a| !a.is_empty())
                                    || g.get("include-all")
                                        .and_then(|v| v.as_bool())
                                        == Some(true),
                            },
                        );
                    }
                }
                ctx.unsafe_dialer_targets =
                    template_unsafe_dialer_targets(&infos, nodes);
            }
            let rendered = render_clash_yaml_ctx(nodes, uuid_override, pwd_override, username_override, &ctx, stash);
            // Skip comments ride above the rendered document;
            // parsing the YAML would lose them, so keep them
            // and re-attach above the template output.
            let skip_comments: Vec<&str> = rendered
                .lines()
                .take_while(|l| l.starts_with('#'))
                .collect();
            let rendered_doc: Value = serde_yaml::from_str(&rendered).unwrap_or(json!({}));
            let proxies = rendered_doc.get("proxies").cloned().unwrap_or(json!([]));
            doc["proxies"] = proxies;
            if doc.get("proxy-groups").is_none() {
                let names: Vec<Value> = doc["proxies"].as_array().cloned().unwrap_or_default().iter()
                    .filter_map(|p| p.get("name").cloned()).collect();
                doc["proxy-groups"] = json!([{"name": "Proxy", "type": "select",
                    "proxies": if names.is_empty() { vec![json!("DIRECT")] } else { names }}]);
            }
            // Dialer-proxy reference closure: a rendered proxy
            // dialing a group only the rendered document defines
            // (chain 中转节点/落地节点) needs that group injected
            // into the template, or the profile dangles.
            {
                let proxy_names: HashSet<String> = doc["proxies"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|p| {
                        p.get("name").and_then(|v| v.as_str()).map(|s| s.to_string())
                    })
                    .collect();
                let mut group_names: HashSet<String> = doc["proxy-groups"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|g| {
                        g.get("name").and_then(|v| v.as_str()).map(|s| s.to_string())
                    })
                    .collect();
                let rendered_groups: Vec<Value> = rendered_doc
                    .get("proxy-groups")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                // Fixpoint: an injected group's members may
                // themselves reference another rendered group.
                loop {
                    let mut wanted: HashSet<String> = HashSet::new();
                    if let Some(proxies) = doc["proxies"].as_array() {
                        for proxy in proxies {
                            if let Some(t) =
                                proxy.get("dialer-proxy").and_then(|v| v.as_str())
                            {
                                wanted.insert(t.to_string());
                            }
                        }
                    }
                    if let Some(groups) = doc["proxy-groups"].as_array() {
                        for g in groups {
                            if let Some(members) =
                                g.get("proxies").and_then(|v| v.as_array())
                            {
                                for m in members.iter().filter_map(|v| v.as_str()) {
                                    wanted.insert(m.to_string());
                                }
                            }
                        }
                    }
                    let mut injected = false;
                    for g in &rendered_groups {
                        let Some(name) =
                            g.get("name").and_then(|v| v.as_str())
                        else {
                            continue;
                        };
                        if wanted.contains(name)
                            && !group_names.contains(name)
                            && !proxy_names.contains(name)
                        {
                            if let Some(groups) =
                                doc["proxy-groups"].as_array_mut()
                            {
                                groups.push(g.clone());
                            }
                            group_names.insert(name.to_string());
                            injected = true;
                        }
                    }
                    if !injected {
                        break;
                    }
                }
            }
            if doc.get("rules").is_none() {
                let group_names: HashSet<String> = doc["proxy-groups"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|g| {
                        g.get("name").and_then(|v| v.as_str()).map(|s| s.to_string())
                    })
                    .collect();
                let target = prune_redirect_target(&group_names, "DIRECT");
                doc["rules"] = json!([format!("MATCH,{target}")]);
            }
            // include-all expands natively in mihomo over EVERY
            // proxy, including info placeholders and hidden
            // chain relays. Expand it explicitly here over the
            // visible node names only (honoring filter /
            // exclude-filter), so placeholders and relays never
            // become selectable members.
            {
                let hidden: HashSet<String> = ctx.info_names.iter().cloned()
                    .chain(nodes.iter()
                        .filter(|n| ctx.chain_hide_relays && chain_role(n) == "relay")
                        .map(|n| n.name.clone()))
                    .collect();
                let visible: Vec<String> = doc["proxies"].as_array().cloned().unwrap_or_default()
                    .iter()
                    .filter_map(|p| p.get("name").and_then(|v| v.as_str()).map(|x| x.to_string()))
                    .filter(|name| !hidden.contains(name))
                    .collect();
                if let Some(groups) = doc.get_mut("proxy-groups").and_then(|v| v.as_array_mut()) {
                    for g in groups.iter_mut() {
                        if g.get("include-all").and_then(|v| v.as_bool()) != Some(true) {
                            continue;
                        }
                        let filter = g.get("filter").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let exclude = g.get("exclude-filter").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let mut picked = filter_names(&visible, &filter).unwrap_or_default();
                        if !exclude.is_empty() {
                            if let Ok(re) = compile_bounded_regex(&exclude).ok_or(()) {
                                picked.retain(|name| !re.is_match(name));
                            }
                        }
                        if let Some(obj) = g.as_object_mut() {
                            let mut members: Vec<Value> = obj.get("proxies")
                                .and_then(|v| v.as_array()).cloned().unwrap_or_default();
                            for name in picked {
                                if !members.iter().any(|m| m.as_str() == Some(name.as_str())) {
                                    members.push(json!(name));
                                }
                            }
                            obj.insert("proxies".into(), json!(members));
                            obj.remove("include-all");
                            obj.remove("filter");
                            obj.remove("exclude-filter");
                        }
                    }
                }
            }
            // Empty custom groups (filter matches nothing) are
            // pruned, references redirecting to the main group.
            let prune_comments = prune_clash_empty_groups(&mut doc);
            let yaml = indent_yaml_sequences(
                &serde_yaml::to_string(&ordered_yaml(&doc)).map_err(|e| e.to_string())?,
            );
            let mut all_comments: Vec<String> =
                skip_comments.iter().map(|s| s.to_string()).collect();
            all_comments.extend(prune_comments);
            if all_comments.is_empty() {
                Ok(yaml)
            } else {
                Ok(format!("{}\n{yaml}", all_comments.join("\n")))
            }
        }
        "singbox" => {
            let mut doc: Value = serde_json::from_str(content).map_err(|e| format!("模板 JSON 解析失败: {e}"))?;
            if !doc.is_object() { return Err("模板 JSON 顶层必须是对象".into()); }
            // Template outbound tags are valid detour targets.
            let mut ctx = ctx.clone();
            if let Some(outbounds) = doc.get("outbounds").and_then(|v| v.as_array()) {
                let mut infos: HashMap<String, TemplateGroupInfo> = HashMap::new();
                for o in outbounds {
                    if let Some(tag) = o.get("tag").and_then(|v| v.as_str()) {
                        ctx.extra_targets.insert(tag.to_string());
                        ctx.reserved_names.insert(tag.to_string());
                        if matches!(
                            o.get("type").and_then(|v| v.as_str()),
                            Some("selector") | Some("urltest")
                        ) {
                            let members: Vec<String> = o
                                .get("outbounds")
                                .and_then(|v| v.as_array())
                                .cloned()
                                .unwrap_or_default()
                                .iter()
                                .filter_map(|m| {
                                    m.as_str().map(|x| x.to_string())
                                })
                                .collect();
                            infos.insert(
                                tag.to_string(),
                                TemplateGroupInfo {
                                    // {all} expansion / filter
                                    // membership is not relay-only.
                                    opaque: members
                                        .iter()
                                        .any(|m| m == "{all}")
                                        || o.get("filter").is_some(),
                                    members,
                                },
                            );
                        }
                    }
                }
                ctx.unsafe_dialer_targets =
                    template_unsafe_dialer_targets(&infos, nodes);
            }
            let rendered = render_singbox_json_ctx(nodes, uuid_override, pwd_override, username_override, &ctx);
            let rendered_doc: Value = serde_json::from_str(&rendered).unwrap_or(json!({}));
            let rendered_outbounds: Vec<Value> = rendered_doc.get("outbounds").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let node_outbounds: Vec<Value> = rendered_outbounds.iter().cloned()
                .filter(|o| !matches!(o.get("type").and_then(|v| v.as_str()), Some("selector") | Some("urltest") | Some("direct") | Some("block")))
                .collect();
            // WireGuard nodes render as endpoints, not
            // outbounds: merge them too, and {all} includes
            // their tags like any other node.
            let node_endpoints: Vec<Value> = rendered_doc
                .get("endpoints")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            // {all} must not include info placeholders or
            // hidden chain relays.
            let hidden_tags: HashSet<String> = ctx.info_names.iter().cloned()
                .chain(nodes.iter()
                    .filter(|n| ctx.chain_hide_relays && chain_role(n) == "relay")
                    .map(|n| n.name.clone()))
                .collect();
            let mut tags: Vec<String> = node_outbounds.iter()
                .filter_map(|o| o.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .filter(|tag| !hidden_tags.contains(tag))
                .collect();
            for e in &node_endpoints {
                if let Some(tag) = e.get("tag").and_then(|v| v.as_str()) {
                    if !hidden_tags.contains(tag) && !tags.iter().any(|t| t == tag) {
                        tags.push(tag.to_string());
                    }
                }
            }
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
                        // An empty expansion stays empty here:
                        // prune_singbox_empty_groups removes the
                        // group and redirects references to the
                        // main group instead of silently routing
                        // its traffic direct.
                        *list = next;
                    }
                }
                if let Some(obj) = o.as_object_mut() { obj.remove("filter"); }
            }
            outbounds.extend(node_outbounds);
            // Detour reference closure: inject rendered
            // selector/urltest groups (chain 中转节点/落地节点)
            // that a node detour or group member references but
            // the template does not define.
            loop {
                let defined: HashSet<String> = outbounds
                    .iter()
                    .filter_map(|o| o.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .chain(tags.iter().cloned())
                    .collect();
                let mut wanted: HashSet<String> = HashSet::new();
                for o in outbounds.iter().chain(node_endpoints.iter()) {
                    if let Some(t) = o.get("detour").and_then(|v| v.as_str()) {
                        wanted.insert(t.to_string());
                    }
                    if let Some(members) = o.get("outbounds").and_then(|v| v.as_array()) {
                        for m in members.iter().filter_map(|v| v.as_str()) {
                            wanted.insert(m.to_string());
                        }
                    }
                }
                let mut injected = false;
                for o in &rendered_outbounds {
                    if !matches!(
                        o.get("type").and_then(|v| v.as_str()),
                        Some("selector") | Some("urltest")
                    ) {
                        continue;
                    }
                    let Some(tag) = o.get("tag").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if wanted.contains(tag) && !defined.contains(tag) {
                        outbounds.push(o.clone());
                        injected = true;
                    }
                }
                if !injected {
                    break;
                }
            }
            if !outbounds.iter().any(|o| o.get("tag").and_then(|v| v.as_str()) == Some("direct")) {
                outbounds.push(json!({"type": "direct", "tag": "direct"}));
            }
            // Merge endpoints; a rendered node endpoint wins
            // over a template endpoint with the same tag.
            let rendered_tags: HashSet<String> = node_endpoints
                .iter()
                .filter_map(|e| e.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect();
            let mut endpoints: Vec<Value> = doc
                .get("endpoints")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|e| {
                    e.get("tag")
                        .and_then(|v| v.as_str())
                        .map_or(true, |t| !rendered_tags.contains(t))
                })
                .collect();
            endpoints.extend(node_endpoints);
            // Empty custom groups are pruned, references
            // redirecting to the main group.
            prune_singbox_empty_groups(&mut outbounds, &mut endpoints, &mut doc);
            doc["outbounds"] = json!(outbounds);
            if !endpoints.is_empty() {
                doc["endpoints"] = json!(endpoints);
            }
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
        }
        "surge" => {
            // Template group names are valid underlying-proxy
            // targets and reserved node names, exactly like the
            // clash/sing-box template groups; template
            // [WireGuard ...] section names are reserved too so a
            // rendered section cannot collide with one.
            let mut ctx = ctx.clone();
            {
                let mut infos: HashMap<String, TemplateGroupInfo> = HashMap::new();
                let mut section = "";
                for line in content.lines() {
                    let t = line.trim();
                    if t.starts_with('[') && t.ends_with(']') {
                        section = if t.eq_ignore_ascii_case("[Proxy Group]") {
                            "group"
                        } else if t
                            .to_ascii_lowercase()
                            .starts_with("[wireguard ")
                        {
                            let name = t["[WireGuard ".len()..t.len() - 1].trim();
                            if !name.is_empty() {
                                ctx.reserved_names.insert(name.to_string());
                            }
                            "other"
                        } else {
                            "other"
                        };
                        continue;
                    }
                    if section == "group" && !t.is_empty() && !t.starts_with('#') {
                        if let Some((name, parts)) = surge_group_parts(t) {
                            ctx.extra_targets.insert(name.clone());
                            ctx.reserved_names.insert(name.clone());
                            infos.insert(
                                name,
                                TemplateGroupInfo {
                                    members: surge_group_members(&parts),
                                    // include-all-proxies or a
                                    // policy-path provider cannot be
                                    // proven relay-only.
                                    opaque: parts.iter().skip(1).any(|part| {
                                        part == "include-all-proxies=1"
                                            || part == "include-all-proxies=true"
                                            || part.starts_with("policy-path=")
                                    }),
                                },
                            );
                        }
                    }
                }
                ctx.unsafe_dialer_targets =
                    template_unsafe_dialer_targets(&infos, nodes);
            }
            let rendered = render_surge_ctx(nodes, uuid_override, pwd_override, username_override, &ctx);
            let proxy_lines: Vec<&str> = rendered.lines().skip(1)
                .take_while(|l| !l.starts_with("[Proxy Group]"))
                .filter(|l| !l.trim().is_empty()).collect();
            // Group lines the render itself defines (chain
            // 中转节点/落地节点, 自动选择, main): only the [Proxy]
            // section is spliced into the template, so a
            // reference to one of these needs the group injected
            // below or it dangles.
            let mut rendered_groups: Vec<(String, String)> = Vec::new();
            {
                let mut in_groups = false;
                for line in rendered.lines() {
                    let t = line.trim();
                    if t.eq_ignore_ascii_case("[Proxy Group]") {
                        in_groups = true;
                        continue;
                    }
                    if in_groups && t.starts_with('[') {
                        break;
                    }
                    if in_groups && !t.is_empty() && !t.starts_with('#') {
                        if let Some((name, _)) = surge_group_parts(t) {
                            rendered_groups.push((name, line.to_string()));
                        }
                    }
                }
            }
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
            // Reference closure: inject rendered groups that a
            // proxy underlying-proxy, a template group member or
            // a rule target names but the template does not
            // define (chain landings dial 中转节点). Fixpoint: an
            // injected group's members may name another rendered
            // group.
            loop {
                let mut section = String::new();
                let mut defined: HashSet<String> =
                    ["DIRECT".to_string(), "REJECT".to_string()]
                        .into_iter()
                        .collect();
                let mut wanted: HashSet<String> = HashSet::new();
                for line in &out {
                    let t = line.trim();
                    if t.starts_with('[') && t.ends_with(']') {
                        section = t.to_string();
                        continue;
                    }
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    if section.eq_ignore_ascii_case("[Proxy]") {
                        if let Some((name, _)) = t.split_once('=') {
                            defined.insert(name.trim().to_string());
                        }
                        if let Some(pos) = t.find("underlying-proxy=") {
                            let rest = &t[pos + "underlying-proxy=".len()..];
                            let target = rest.split(',').next().unwrap_or("").trim();
                            if !target.is_empty() {
                                wanted.insert(target.to_string());
                            }
                        }
                    } else if section.eq_ignore_ascii_case("[Proxy Group]") {
                        if let Some((name, parts)) = surge_group_parts(t) {
                            defined.insert(name);
                            wanted.extend(surge_group_members(&parts));
                        }
                    } else if section.eq_ignore_ascii_case("[Rule]") {
                        let parts: Vec<&str> = t.split(',').collect();
                        let idx =
                            if parts.first().map(|p| p.trim()) == Some("FINAL") {
                                1
                            } else {
                                2
                            };
                        if let Some(target) = parts.get(idx) {
                            wanted.insert(target.trim().to_string());
                        }
                    }
                }
                let inject: Vec<String> = rendered_groups
                    .iter()
                    .filter(|(name, _)| {
                        wanted.contains(name) && !defined.contains(name)
                    })
                    .map(|(_, line)| line.clone())
                    .collect();
                if inject.is_empty() {
                    break;
                }
                // Insert at the end of [Proxy Group], creating
                // the section before [Rule] (or at the end) when
                // the template has none.
                let mut insert_at: Option<usize> = None;
                let mut in_groups = false;
                for (i, line) in out.iter().enumerate() {
                    let t = line.trim();
                    if t.eq_ignore_ascii_case("[Proxy Group]") {
                        in_groups = true;
                        insert_at = Some(i + 1);
                        continue;
                    }
                    if in_groups && t.starts_with('[') {
                        break;
                    }
                    if in_groups && !t.is_empty() {
                        insert_at = Some(i + 1);
                    }
                }
                match insert_at {
                    Some(at) => {
                        for (j, line) in inject.into_iter().enumerate() {
                            out.insert(at + j, line);
                        }
                    }
                    None => {
                        let rule_at = out.iter().position(|l| {
                            l.trim().eq_ignore_ascii_case("[Rule]")
                        });
                        let mut block = vec![String::new(), "[Proxy Group]".to_string()];
                        block.extend(inject);
                        block.push(String::new());
                        match rule_at {
                            Some(at) => {
                                for (j, line) in block.into_iter().enumerate() {
                                    out.insert(at + j, line);
                                }
                            }
                            None => out.extend(block),
                        }
                    }
                }
            }
            // include-all-proxies expands over every [Proxy]
            // line including info placeholders and hidden
            // relays; expand explicitly over visible names.
            {
                let hidden: HashSet<String> = ctx.info_names.iter().cloned()
                    .chain(nodes.iter()
                        .filter(|n| ctx.chain_hide_relays && chain_role(n) == "relay")
                        .map(|n| n.name.clone()))
                    .collect();
                let visible: Vec<String> = proxy_lines.iter()
                    .filter_map(|l| l.split_once('=').map(|(name, _)| name.trim().to_string()))
                    .filter(|name| !hidden.contains(name))
                    .collect();
                let mut section = String::new();
                for line in out.iter_mut() {
                    let t = line.trim().to_string();
                    if t.starts_with('[') && t.ends_with(']') {
                        section = t;
                        continue;
                    }
                    if !section.eq_ignore_ascii_case("[Proxy Group]")
                        || !(t.contains("include-all-proxies=1") || t.contains("include-all-proxies=true"))
                    {
                        continue;
                    }
                    if let Some((name, parts)) = surge_group_parts(&t) {
                        let filter = parts.iter()
                            .find_map(|part| part.strip_prefix("policy-regex-filter="))
                            .unwrap_or("")
                            .to_string();
                        let picked = filter_names(&visible, &filter).unwrap_or_default();
                        let mut next: Vec<String> = Vec::new();
                        for part in &parts {
                            if part == "include-all-proxies=1" || part == "include-all-proxies=true" {
                                next.extend(picked.iter().cloned());
                            } else if part.starts_with("policy-regex-filter=") {
                                continue;
                            } else {
                                next.push(part.clone());
                            }
                        }
                        *line = format!("{name} = {}", next.join(", "));
                    }
                }
            }
            // Empty custom groups are pruned, references
            // redirecting to the main group.
            prune_surge_empty_groups(&mut out);
            Ok(out.join("\n") + "\n")
        }
        _ => Err(format!("不支持的模板类型: {kind}")),
    }
}

/// Validate a template and summarize its groups against node names.
pub fn summarize_template(kind: &str, content: &str, node_names: &[String]) -> Result<Value, String> {
    let mut warnings: Vec<String> = Vec::new();
    let (groups, rules, providers) = match kind {
        "clash" | "stash" => {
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
            if !doc.is_object() { return Err("JSON 顶层必须是对象".into()); }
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
    // Precheck warnings the apply path can only paper over:
    // duplicate group names (clients reject the profile) and a
    // group named exactly like a node (apply reserves the group
    // name and suffixes the node, which the operator should see
    // before saving).
    {
        let mut seen: HashSet<String> = HashSet::new();
        for g in &groups {
            let Some(name) = g["name"].as_str().filter(|n| !n.is_empty()) else {
                continue;
            };
            if !seen.insert(name.to_string()) {
                return Err(format!("模板组名重复: {name}"));
            }
            if node_names.iter().any(|n| n.trim() == name) {
                warnings.push(format!("模板组名与节点名相同: {name}"));
            }
        }
    }
    // Dangling member references: a group member that is
    // neither another group, a known node, nor a built-in
    // policy will make clients reject the profile. Warning
    // (not error) because the template may define its own
    // proxies/outbounds the summary does not enumerate.
    {
        let group_names: HashSet<&str> = groups
            .iter()
            .filter_map(|g| g["name"].as_str())
            .collect();
        let builtins = ["DIRECT", "REJECT", "direct", "block", "{all}"];
        for g in &groups {
            let gname = g["name"].as_str().unwrap_or("");
            if let Some(members) = g["proxies"].as_array() {
                for m in members.iter().filter_map(|v| v.as_str()) {
                    if !group_names.contains(m)
                        && !builtins.contains(&m)
                        && !node_names.iter().any(|n| n.trim() == m)
                    {
                        warnings.push(format!(
                            "组 {gname} 引用了不存在的成员: {m}（若为模板自带节点可忽略）"
                        ));
                    }
                }
            }
        }
    }
    Ok(json!({"groups": groups, "rules": rules, "providers": providers, "warnings": warnings}))
}

#[cfg(test)]
mod template_tests {
    use super::*;
    use super::tests::{body, decoded_base64, sample_node};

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
        remote_socks.security = json!({"type": "none"});
        set_node_meta(&mut remote_socks, "远程SOCKS", 7, false, "direct", 0);
        let mut own_socks = node("自有SOCKS");
        own_socks.protocol = "socks".into();
        own_socks.settings = json!({"password": "own-pwd", "username": "own-user"});
        own_socks.security = json!({"type": "none"});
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
        // Poisoned group names/types, dangling targets and a
        // Surge-unrepresentable filter are precheck errors now,
        // not silently dropped groups with dangling references.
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
                {"type": "category", "value": "cn", "target": "evil\n[Rule]"},
            ],
            "final": "bad,DIRECT",
        });
        for kind in ["clash", "singbox", "surge"] {
            assert!(builder_to_content(kind, &b).is_err(), "{kind}");
        }
        // Poisoned rule values are rejected at validation
        // instead of being silently dropped at expansion.
        let clean = json!({
            "version": 1, "serviceGroups": true,
            "groups": [
                {"name": "香港", "type": "url-test", "filter": "a,b",
                 "icon": "https://x/y.png,z"},
            ],
            "rules": [
                {"type": "domain_suffix", "value": "evil.com,DIRECT", "target": "节点选择"},
                {"type": "domain", "value": "a.example.com", "target": "香港"},
                {"type": "domain_keyword", "value": "a,b", "target": "香港"},
                {"type": "domain_keyword", "value": "keyword", "target": "香港"},
                {"type": "ip_cidr", "value": "999.0.0.0/8", "target": "DIRECT"},
                {"type": "ip_cidr", "value": "10.0.0.0/8", "target": "DIRECT"},
                {"type": "ip_cidr", "value": "2001:db8::/129", "target": "DIRECT"},
                {"type": "category", "value": "cn", "target": "DIRECT"},
            ],
            "final": "节点选择",
        });
        assert!(builder_to_content("clash", &clean).is_err());
        let mut clean = clean.clone();
        clean["rules"] = json!([
            {"type": "domain", "value": "a.example.com", "target": "香港"},
            {"type": "domain_keyword", "value": "keyword", "target": "香港"},
            {"type": "ip_cidr", "value": "10.0.0.0/8", "target": "DIRECT"},
            {"type": "category", "value": "cn", "target": "DIRECT"},
        ]);
        let clash = builder_to_content("clash", &clean).unwrap();
        let doc: Value = serde_yaml::from_str(&clash).unwrap();
        let rules: Vec<&str> = doc["rules"].as_array().unwrap()
            .iter().filter_map(|r| r.as_str()).collect();
        assert!(rules.contains(&"DOMAIN,a.example.com,香港"), "{rules:?}");
        assert!(rules.contains(&"DOMAIN-KEYWORD,keyword,香港"), "{rules:?}");
        assert!(rules.contains(&"IP-CIDR,10.0.0.0/8,DIRECT"), "{rules:?}");
        assert!(rules.contains(&"GEOIP,CN,国内直连"), "{rules:?}");
        assert!(!rules.iter().any(|r| r.contains("evil")), "{rules:?}");
        assert!(!rules.iter().any(|r| r.contains("999.")), "{rules:?}");
        assert!(!rules.iter().any(|r| r.contains("2001:db8")), "{rules:?}");
        let cn = doc["proxy-groups"].as_array().unwrap()
            .iter().find(|g| g["name"] == "国内直连").unwrap();
        assert_eq!(cn["proxies"][0], "DIRECT");
        // The comma filter is a valid regex for clash but cannot
        // fit a Surge policy-regex-filter parameter: precheck Err.
        assert!(builder_to_content("surge", &clean).is_err());
        let mut surge_clean = clean.clone();
        surge_clean["groups"][0]["filter"] = json!("HK|港");
        let surge = builder_to_content("surge", &surge_clean).unwrap();
        assert_eq!(surge.matches("[Rule]").count(), 1, "{surge}");
        assert!(surge.contains("香港 = url-test, include-all-proxies=1"), "{surge}");
        assert!(surge.contains("policy-regex-filter=HK|港"), "{surge}");
        assert!(!surge.contains("icon-url"), "{surge}");
        // Final target naming the custom group is honoured with
        // service groups off.
        let mut b2 = surge_clean.clone();
        b2["serviceGroups"] = json!(false);
        b2["final"] = json!("香港");
        let surge = builder_to_content("surge", &b2).unwrap();
        assert!(surge.contains("FINAL,香港"), "{surge}");
        let clash = builder_to_content("clash", &b2).unwrap();
        assert!(clash.contains("MATCH,香港"), "{clash}");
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
            "certFingerprint": "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99",
            "certPublicKeyFingerprint": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        });
        let (yaml, _) = render_subscription_body(&[n.clone()], "clash", None, None, None);
        assert!(yaml.contains("packet-encoding: packetaddr"), "{yaml}");
        assert!(yaml.contains("udp: false"), "{yaml}");
        assert!(yaml.contains("client-fingerprint: firefox"), "{yaml}");
        assert!(yaml.contains("fingerprint: AA:BB:CC"), "{yaml}");
        assert!(yaml.contains("support-x25519mlkem768: false"), "{yaml}");
        assert!(yaml.contains("mode: stream-one"), "{yaml}");

        // sing-box skips xhttp; the same node over tcp keeps
        // packet_encoding, network tcp and the cert pin.
        let mut tcp = n.clone();
        tcp.transport = json!({ "type": "tcp" });
        // sing-box has no support-x25519mlkem768 spelling, so
        // support=false skips there (asserted in the mlkem
        // test); this leg checks the remaining fields.
        tcp.settings["supportX25519Mlkem768"] = json!(true);
        let (body, _) = render_subscription_body(&[tcp], "singbox", None, None, None);
        let doc: Value = serde_json::from_str(&body).unwrap();
        let vl = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "VL").unwrap();
        assert_eq!(vl["packet_encoding"], "packetaddr");
        assert_eq!(vl["network"], "tcp");
        assert_eq!(vl["tls"]["utls"]["fingerprint"], "firefox");
        // sing-box pins the SPKI (base64 of 00112233...), never
        // the whole-certificate certFingerprint re-encoded.
        let pin = vl["tls"]["certificate_public_key_sha256"][0].as_str().unwrap();
        assert_eq!(pin, "ABEiM0RVZneImaq7zN3u/wARIjNEVWZ3iJmqu8zd7v8=");

        // Defaults: xudp packet encoding, mlkem support on.
        let plain = sample_node("VL2", "vless", "JP");
        let (yaml, _) = render_subscription_body(&[plain], "clash", None, None, None);
        assert!(yaml.contains("packet-encoding: xudp"), "{yaml}");
        assert!(yaml.contains("support-x25519mlkem768: true"), "{yaml}");

        // The rich node itself skips in Loon/QX (packetaddr,
        // firefox fingerprint, mlkem-off, cert pin are not
        // expressible there) instead of degrading silently.
        let mut rich_text = n.clone();
        rich_text.transport = json!({ "type": "tcp" });
        for fmt in ["loon", "qx"] {
            let (out, _) =
                render_subscription_body(&[rich_text.clone()], fmt, None, None, None);
            assert!(out.contains("# VL skipped"), "{fmt} {out}");
            assert!(!out.contains("udp=true"), "{fmt} {out}");
            assert!(!out.contains("udp-relay=true"), "{fmt} {out}");
        }
        // Loon/QX must not claim UDP for udp:false (checked on
        // the expressible form of the same node).
        let mut loon_node = n.clone();
        loon_node.transport = json!({ "type": "tcp" });
        loon_node.settings = json!({ "uuid": "u1", "udp": false });
        loon_node.security = json!({
            "type": "reality", "sni": "cdn.example.com",
            "realityPublicKey": "PUBKEY", "realityShortIds": ["abcd"]
        });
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
        // The detour target must be in the emitted set (a
        // missing dialer-proxy target skips the node), so the
        // relay rides along in every format.
        let relay = plain_node("relay-b", "trojan");
        let with_relay = vec![n.clone(), relay];
        let (yaml, _) = render_subscription_body(&with_relay, "clash", None, None, None);
        assert!(yaml.contains("cipher: chacha20-poly1305"), "{yaml}");
        assert!(yaml.contains("udp: false"), "{yaml}");
        assert!(yaml.contains("udp-over-tcp: true"), "{yaml}");
        assert!(yaml.contains("udp-over-tcp-version: 1"), "{yaml}");
        assert!(yaml.contains("smux:"), "{yaml}");
        assert!(yaml.contains("enabled: true"), "{yaml}");
        assert!(yaml.contains("tfo: true"), "{yaml}");
        // detour tag maps to a same-named dialer-proxy.
        assert!(yaml.contains("dialer-proxy: relay-b"), "{yaml}");

        let (body, _) = render_subscription_body(&with_relay, "singbox", None, None, None);
        let doc: Value = serde_json::from_str(&body).unwrap();
        let ss = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "SS").unwrap();
        assert_eq!(ss["method"], "chacha20-ietf-poly1305");
        assert_eq!(ss["network"], "tcp");
        assert_eq!(ss["udp_over_tcp"], json!({ "enabled": true, "version": 1 }));
        assert_eq!(
            ss["multiplex"],
            json!({ "enabled": true, "protocol": "smux", "padding": true })
        );
        assert_eq!(ss["tcp_fast_open"], true);
        assert_eq!(ss["detour"], "relay-b");

        // Surge cannot express shadowsocks multiplex: the rich
        // node skips there; without multiplex Surge expresses
        // the chain. Loon/QX skip either way, with a comment
        // instead of silently emitting the node as direct.
        let (surge_mux, _) = render_subscription_body(&with_relay, "surge", None, None, None);
        assert!(
            surge_mux.contains("# SS skipped: Surge cannot express shadowsocks multiplex"),
            "{surge_mux}"
        );
        let mut surge_node = n.clone();
        surge_node.settings.as_object_mut().unwrap().remove("multiplex");
        let surge_relay = plain_node("relay-b", "trojan");
        let (surge, _) =
            render_subscription_body(&[surge_node, surge_relay], "surge", None, None, None);
        assert!(surge.contains("encrypt-method=chacha20-ietf-poly1305"), "{surge}");
        assert!(surge.contains("udp-relay=false"), "{surge}");
        assert!(surge.contains("underlying-proxy=relay-b"), "{surge}");
        for fmt in ["loon", "qx"] {
            let (body, _) = render_subscription_body(&with_relay, fmt, None, None, None);
            assert!(body.contains("# SS skipped"), "{fmt}: {body}");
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
        // The detour target must be in the emitted set (a
        // missing dialer-proxy target skips the node).
        let relay = plain_node("relay-c", "trojan");
        let with_relay = vec![n.clone(), relay];
        let (yaml, _) = render_subscription_body(&with_relay, "clash", None, None, None);
        assert!(yaml.contains("plugin: shadow-tls"), "{yaml}");
        assert!(yaml.contains("host: handshake.example.com"), "{yaml}");
        assert!(yaml.contains("fingerprint: ios"), "{yaml}");
        assert!(yaml.contains("client-fingerprint: ios"), "{yaml}");
        assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
        assert!(yaml.contains("udp: false"), "{yaml}");
        assert!(yaml.contains("dialer-proxy: relay-c"), "{yaml}");

        let (body, _) = render_subscription_body(&with_relay, "singbox", None, None, None);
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

        let (surge, _) = render_subscription_body(&with_relay, "surge", None, None, None);
        assert!(surge.contains("shadow-tls-sni=handshake.example.com"), "{surge}");
        assert!(surge.contains("shadow-tls-version=3"), "{surge}");
        assert!(surge.contains("skip-cert-verify=true"), "{surge}");
        // Without the detour, Loon renders the ShadowTLS params
        // in the chrome-fingerprint form; the ios fingerprint
        // form skips with a comment instead of degrading.
        let mut loon_node = n.clone();
        loon_node.settings = json!({ "method": "aes-256-gcm", "password": "secret" });
        let (loon_ios, _) =
            render_subscription_body(&[loon_node.clone()], "loon", None, None, None);
        assert!(
            loon_ios.contains("# STLS skipped: Loon cannot express shadow-tls fingerprint ios"),
            "{loon_ios}"
        );
        loon_node.security["shadowTlsFingerprint"] = json!("chrome");
        let (loon, _) = render_subscription_body(&[loon_node], "loon", None, None, None);
        assert!(loon.contains("shadow-tls-sni=handshake.example.com"), "{loon}");
        assert!(loon.contains("shadow-tls-version=3"), "{loon}");
        assert!(loon.contains("skip-cert-verify=true"), "{loon}");
        assert!(!loon.contains("udp=true"), "{loon}");
        // Surge keeps the chain as underlying-proxy.
        let (surge, _) = render_subscription_body(&with_relay, "surge", None, None, None);
        assert!(surge.contains("underlying-proxy=relay-c"), "{surge}");
        // Loon cannot express the detour: skipped with a comment.
        let (loon, _) = render_subscription_body(&with_relay, "loon", None, None, None);
        assert!(loon.contains("# STLS skipped"), "{loon}");
    }

    #[test]
    fn shadowtls_fingerprint_none_off_empty_chrome_invalid_skip() {
        // Explicit `none` = uTLS off (chained-rendering
        // semantics): no fingerprint/utls anywhere (Surge spells
        // client-fingerprint=none, its default being auto),
        // never re-defaulted to chrome. Unset = chrome spelled
        // out. Unknown = skipped, not degraded.
        let mk = |fp: Option<&str>| {
            let mut n = sample_node("STLS", "shadowsocks", "JP");
            n.settings = json!({ "method": "aes-256-gcm", "password": "secret" });
            n.security = json!({
                "type": "shadowtls", "sni": "www.example.com",
                "shadowTlsHandshakeHost": "handshake.example.com",
                "shadowTlsPassword": "stlspw", "shadowTlsVersion": 3
            });
            if let Some(fp) = fp {
                n.security["shadowTlsFingerprint"] = json!(fp);
            }
            n
        };
        // none: mihomo plugin-opts + client-fingerprint omitted.
        let yaml = body(&[mk(Some("none"))], "clash");
        assert!(yaml.contains("plugin: shadow-tls"), "{yaml}");
        assert!(!yaml.contains("fingerprint"), "{yaml}");
        // none: sing-box shadowtls tls has no utls block.
        let doc: Value =
            serde_json::from_str(&body(&[mk(Some("none"))], "singbox")).unwrap();
        let stls = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "STLS-shadowtls")
            .unwrap();
        assert!(stls["tls"].get("utls").is_none(), "{stls}");
        // none: Surge emits the wrapper with
        // client-fingerprint=none; Loon has no uTLS-off spelling
        // and skips with a comment.
        let surge = body(&[mk(Some("none"))], "surge");
        assert!(surge.contains("shadow-tls-version=3"), "{surge}");
        assert!(surge.contains("client-fingerprint=none"), "{surge}");
        assert!(!surge.contains("tls-profile"), "{surge}");
        let loon = body(&[mk(Some("none"))], "loon");
        assert!(
            loon.contains("# STLS skipped: Loon cannot express shadow-tls fingerprint none"),
            "{loon}"
        );
        // none: share URI plugin string has no fingerprint option.
        let decoded = decoded_base64(&[mk(Some("none"))]);
        assert!(decoded.contains("plugin=shadow-tls"), "{decoded}");
        assert!(!decoded.contains("fingerprint"), "{decoded}");
        // Unset: chrome spelled out in mihomo/sing-box/Surge/share.
        let yaml = body(&[mk(None)], "clash");
        assert!(yaml.contains("fingerprint: chrome"), "{yaml}");
        assert!(yaml.contains("client-fingerprint: chrome"), "{yaml}");
        let doc: Value = serde_json::from_str(&body(&[mk(None)], "singbox")).unwrap();
        let stls = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "STLS-shadowtls")
            .unwrap();
        assert_eq!(stls["tls"]["utls"]["fingerprint"], "chrome");
        assert!(body(&[mk(None)], "surge").contains("client-fingerprint=chromium-155"));
        assert!(decoded_base64(&[mk(None)]).contains("fingerprint%3Dchrome"));
        // Unknown: skipped in every format, never chrome.
        for fmt in ["clash", "surge", "loon"] {
            let out = body(&[mk(Some("netscape"))], fmt);
            assert!(out.contains("# STLS skipped"), "{fmt}: {out}");
            assert!(!out.contains("fingerprint: chrome"), "{fmt}: {out}");
        }
        assert!(!body(&[mk(Some("netscape"))], "singbox").contains("STLS-shadowtls"));
        assert!(decoded_base64(&[mk(Some("netscape"))]).contains("# STLS skipped"));
        // Non-ss wrapper in mihomo (shadow-tls-opts form): same
        // tri-state on client-fingerprint.
        let mut trojan = mk(Some("none"));
        trojan.protocol = "trojan".into();
        trojan.settings = json!({ "password": "secret" });
        let yaml = body(&[trojan.clone()], "clash");
        assert!(yaml.contains("shadow-tls-opts"), "{yaml}");
        assert!(!yaml.contains("client-fingerprint"), "{yaml}");
        trojan.security.as_object_mut().unwrap().remove("shadowTlsFingerprint");
        let yaml = body(&[trojan], "clash");
        assert!(yaml.contains("client-fingerprint: chrome"), "{yaml}");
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
        // Mihomo TUIC spells auth timeout request-timeout (ms);
        // auth-timeout is not a mihomo key.
        assert!(clash.contains("request-timeout: 5000"), "{clash}");
        assert!(!clash.contains("auth-timeout"), "{clash}");
        assert!(clash.contains("udp-over-stream: true"), "{clash}");
        assert!(clash.contains("reduce-rtt: true"), "{clash}");
        assert!(clash.contains("private-key: CLIENTKEY="), "{clash}");
        assert!(clash.contains("pre-shared-key: PSK="), "{clash}");
        assert!(clash.contains("persistent-keepalive: 25"), "{clash}");
        assert!(clash.contains("port-range: 9998-9999"), "{clash}");
        assert!(clash.contains("traffic-pattern: pattern1"), "{clash}");
        assert!(clash.contains("ss-opts:"), "{clash}");
        // mihomo >= 1.19.36 naive emitted; snell
        // userkey/reuse/mode are expressible and emitted.
        assert!(clash.contains("name: NV"), "{clash}");
        assert!(clash.contains("type: naive"), "{clash}");
        assert!(clash.contains("name: SN"), "{clash}");
        assert!(clash.contains("userkey: uk1"), "{clash}");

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
        // This WireGuard node carries dns, which the sing-box
        // endpoint cannot express: it skips instead of silently
        // losing the DNS servers.
        assert!(doc.get("endpoints").is_none(), "{doc}");
        assert!(find("WG").is_none());
        let selector = find("Proxy").unwrap();
        assert!(!selector["outbounds"]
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
            json!({ "username": "alice", "password": "pw" }),
            json!({ "type": "tcp" }),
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
        assert!(loon.contains("\"alice\""), "{loon}");
        let back = parse_import_text(&loon);
        let names: Vec<&str> = back.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["WG", "MR", "VM", "HY"], "{loon}");
        assert_eq!(back[0].settings["peerPrivateKey"], "CLIENTKEY=");
        assert_eq!(back[1].settings["username"], "alice");
        assert_eq!(back[1].transport["type"], "udp");
        assert_eq!(back[3].settings["hopInterval"], "30s");
    }

    fn plain_node(name: &str, proto: &str) -> ShareNode {
        let mut n = sample_node(name, proto, "JP");
        n.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        n
    }

    #[test]
    fn singbox_shadowtls_and_ws_transport_skip_not_direct() {
        let mut trojan = plain_node("TJ", "trojan");
        trojan.security = json!({
            "type": "shadowtls", "sni": "cdn.example.com",
            "shadowTlsPassword": "sp", "shadowTlsVersion": 3,
            "shadowTlsHandshakeHost": "cdn.example.com"
        });
        let mut ss = plain_node("SS", "shadowsocks");
        ss.settings = json!({ "method": "aes-256-gcm", "password": "p1" });
        ss.security = json!({ "type": "none" });
        ss.transport = json!({ "type": "ws", "path": "/ws" });
        let mut socks = plain_node("SK", "socks");
        socks.transport = json!({ "type": "grpc", "serviceName": "svc" });
        let good = plain_node("OK", "trojan");
        let (out, _) = render_subscription_body(
            &[trojan, ss, socks, good],
            "singbox",
            None,
            None,
            None,
        );
        assert!(!out.contains("\"TJ\""), "{out}");
        assert!(!out.contains("\"SS\""), "{out}");
        assert!(!out.contains("\"SK\""), "{out}");
        assert!(out.contains("\"OK\""), "{out}");
    }

    #[test]
    fn mihomo_shadowtls_empty_password_and_grpc_authority_skip() {
        let mut trojan = plain_node("TJ", "trojan");
        trojan.security = json!({
            "type": "shadowtls", "sni": "cdn.example.com",
            "shadowTlsPassword": "", "shadowTlsVersion": 3
        });
        let mut vl = plain_node("VL", "vless");
        vl.transport = json!({
            "type": "grpc", "serviceName": "svc", "authority": "auth.example.com"
        });
        let (yaml, _) =
            render_subscription_body(&[trojan, vl], "clash", None, None, None);
        assert!(yaml.contains("# TJ skipped: shadow-tls password empty"), "{yaml}");
        assert!(yaml.contains("# VL skipped: grpc authority"), "{yaml}");
        assert!(!yaml.contains("authority:"), "{yaml}");
        // "multi-mode" may appear in the skip comment, never as
        // an emitted grpc-opts key.
        assert!(!yaml.contains("multi-mode:"), "{yaml}");
        assert!(!yaml.contains("name: TJ"), "{yaml}");
        assert!(!yaml.contains("name: VL"), "{yaml}");
    }

    #[test]
    fn mihomo_alias_gecko_smux_mieru_wg_fields() {
        let mut hy = plain_node("HY", "hysteria2");
        hy.settings = json!({
            "password": "p1", "obfs": "gecko", "obfsPassword": "op",
            "obfsMinPacketSize": 600, "obfsMaxPacketSize": 1100,
            "up_mbps": 20, "bbr_profile": "aggressive",
            "ignore-client-bandwidth": true
        });
        let mut ss = plain_node("SS", "shadowsocks");
        ss.security = json!({ "type": "none" });
        ss.settings = json!({
            "method": "aes-256-gcm", "password": "p1", "multiplex": true,
            "multiplexOpts": { "protocol": "yamux", "padding": false, "maxConnections": 4 }
        });
        let mut mr = plain_node("MR", "mieru");
        mr.security = json!({ "type": "none" });
        mr.settings = json!({
            "username": "u", "password": "p1",
            "trafficPattern": { "seed": 42 }
        });
        let mut wg = plain_node("WG", "wireguard");
        wg.security = json!({ "type": "none" });
        // Client key rides peerPrivateKey (privateKey on a
        // native inbound is the server key and must not emit).
        wg.settings = json!({
            "privateKey": "SERVERPRIV=", "peerPrivateKey": "CLIENTKEY=",
            "publicKey": "SERVERKEY=",
            "address": ["10.0.0.2/32"], "dns": ["1.1.1.1", "2606:4700:4700::1111"]
        });
        let (yaml, _) = render_subscription_body(
            &[hy, ss, mr, wg],
            "clash",
            None,
            None,
            None,
        );
        assert!(yaml.contains("obfs-min-packet-size: 600"), "{yaml}");
        assert!(yaml.contains("obfs-max-packet-size: 1100"), "{yaml}");
        assert!(yaml.contains("up: 20"), "{yaml}");
        assert!(yaml.contains("bbr-profile: aggressive"), "{yaml}");
        assert!(yaml.contains("ignore-client-bandwidth: true"), "{yaml}");
        assert!(yaml.contains("protocol: yamux"), "{yaml}");
        assert!(yaml.contains("max-connections: 4"), "{yaml}");
        assert!(yaml.contains("traffic-pattern:"), "{yaml}");
        assert!(yaml.contains("0.0.0.0/0"), "{yaml}");
        assert!(yaml.contains("::/0"), "{yaml}");
        assert!(yaml.contains("2606:4700:4700::1111"), "{yaml}");
        assert!(yaml.contains("private-key: CLIENTKEY="), "{yaml}");
        assert!(!yaml.contains("SERVERPRIV"), "{yaml}");
    }

    #[test]
    fn mihomo_tuic_snell_no_invented_keys() {
        let mut tuic = plain_node("TU", "tuic");
        tuic.settings = json!({
            "uuid": "u1", "password": "p1", "authTimeout": 5,
            "bbrProfile": "aggressive"
        });
        let mut snell = plain_node("SN", "snell");
        snell.security = json!({ "type": "none" });
        snell.settings = json!({
            "password": "p1", "version": 6, "userkey": "uk",
            "obfs": "http", "obfsHost": "cdn.example.com"
        });
        let (yaml, _) =
            render_subscription_body(&[tuic, snell], "clash", None, None, None);
        assert!(!yaml.contains("auth-timeout"), "{yaml}");
        assert!(yaml.contains("request-timeout: 5000"), "{yaml}");
        assert!(!yaml.contains("ports:"), "{yaml}");
        assert!(!yaml.contains("hop-interval"), "{yaml}");
        // snell v6 + http obfs skips; userkey alone would emit.
        assert!(yaml.contains("# SN skipped"), "{yaml}");
        assert!(!yaml.contains("path:"), "{yaml}");
    }

    #[test]
    fn dialer_missing_target_skips_only_that_node() {
        let mut a = plain_node("A", "trojan");
        a.settings["dialerProxy"] = json!("Missing");
        let mut b = plain_node("B", "trojan");
        b.settings["dialerProxy"] = json!("A");
        let good = plain_node("OK", "trojan");
        for fmt in ["clash", "singbox", "surge", "shadowrocket"] {
            let (out, _) = render_subscription_body(
                &[a.clone(), b.clone(), good.clone()],
                fmt,
                None,
                None,
                None,
            );
            assert!(out.contains("OK"), "{fmt} {out}");
            assert!(!out.contains("dialer-proxy: Missing"), "{fmt} {out}");
            assert!(!out.contains("\"detour\": \"Missing\""), "{fmt} {out}");
            assert!(!out.contains("underlying-proxy=Missing"), "{fmt} {out}");
        }
        let (yaml, _) = render_subscription_body(
            &[a, b, good],
            "clash",
            None,
            None,
            None,
        );
        assert!(yaml.contains("# A skipped"), "{yaml}");
        assert!(yaml.contains("# B skipped"), "{yaml}");
    }

    #[test]
    fn relay_skipped_landing_not_direct() {
        let mut relay = plain_node("Relay", "trojan");
        relay.extra = json!({ "_chainRole": "relay" });
        relay.settings["dialerProxy"] = json!("Missing");
        let mut landing = plain_node("Landing", "trojan");
        landing.extra = json!({ "_chainRole": "landing" });
        for fmt in ["clash", "singbox", "surge", "loon", "qx"] {
            let (out, _) = render_subscription_body(
                &[relay.clone(), landing.clone()],
                fmt,
                None,
                None,
                None,
            );
            assert!(
                !out.contains("中转节点 = select, DIRECT")
                    && !out.contains("落地节点 = select, DIRECT"),
                "{fmt} {out}"
            );
            if fmt == "clash" || fmt == "surge" {
                assert!(out.contains("skipped"), "{fmt} {out}");
            }
        }
    }

    #[test]
    fn alias_snake_spellings_render_in_subscriptions() {
        // Stored snake_case forms (sing-box dialect) render in
        // mihomo/sing-box subscriptions, not just camelCase.
        let mut ss = plain_node("SS", "shadowsocks");
        ss.security = json!({ "type": "none" });
        ss.settings = json!({
            "method": "aes-256-gcm", "password": "p1",
            "udp_over_tcp": true, "udp_over_tcp_version": 1
        });
        let yaml = body(&[ss.clone()], "clash");
        assert!(yaml.contains("udp-over-tcp: true"), "{yaml}");
        assert!(yaml.contains("udp-over-tcp-version: 1"), "{yaml}");
        let doc: Value = serde_json::from_str(&body(&[ss], "singbox")).unwrap();
        let ob = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "SS").unwrap();
        assert_eq!(ob["udp_over_tcp"]["enabled"], true);
        assert_eq!(ob["udp_over_tcp"]["version"], 1);
        // Naive snake concurrency/window.
        let mut nv = plain_node("NV", "naive");
        nv.settings = json!({
            "username": "alice", "password": "p1",
            "insecure_concurrency": 4, "stream_receive_window": 12345
        });
        let doc: Value = serde_json::from_str(&body(&[nv], "singbox")).unwrap();
        let ob = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "NV").unwrap();
        assert_eq!(ob["insecure_concurrency"], 4);
        assert_eq!(ob["stream_receive_window"], 12345);
    }

    #[test]
    fn singbox_shadowtls_landing_detours_via_relay_not_direct() {
        // SS+ShadowTLS landing: the ss outbound's detour slot is
        // the shadowtls wrapper, so the relay detour must hang
        // off the wrapper outbound — otherwise the landing dials
        // direct and the chain is silently bypassed.
        let mut relay = plain_node("Relay", "trojan");
        relay.extra = json!({ "_chainRole": "relay" });
        let mut landing = plain_node("Landing", "shadowsocks");
        landing.settings = json!({ "method": "aes-256-gcm", "password": "secret" });
        landing.security = json!({
            "type": "shadowtls", "sni": "www.example.com",
            "shadowTlsPassword": "stlspw", "shadowTlsVersion": 3
        });
        landing.extra = json!({ "_chainRole": "landing" });
        let doc: Value =
            serde_json::from_str(&body(&[relay.clone(), landing.clone()], "singbox")).unwrap();
        let outbounds = doc["outbounds"].as_array().unwrap();
        let ss = outbounds.iter().find(|o| o["tag"] == "Landing").unwrap();
        assert_eq!(ss["detour"], "Landing-shadowtls", "{doc}");
        let stls = outbounds
            .iter()
            .find(|o| o["tag"] == "Landing-shadowtls")
            .unwrap();
        assert_eq!(stls["detour"], "中转节点", "{doc}");
        // Relay unusable: the landing (and its wrapper) skip
        // instead of dialing direct.
        relay.settings["dialerProxy"] = json!("Missing");
        let doc: Value =
            serde_json::from_str(&body(&[relay, landing], "singbox")).unwrap();
        let tags: Vec<&str> = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        assert!(!tags.contains(&"Landing"), "{doc}");
        assert!(!tags.contains(&"Landing-shadowtls"), "{doc}");
    }

    #[test]
    fn text_format_field_loss_skips_or_emits() {
        // packetEncoding none cannot be expressed in text.
        let mut vl = plain_node("VL", "vless");
        vl.settings["packetEncoding"] = json!("none");
        for fmt in ["surge", "loon", "qx"] {
            let (out, _) =
                render_subscription_body(&[vl.clone()], fmt, None, None, None);
            assert!(out.contains("# VL skipped"), "{fmt} {out}");
        }
        // Firefox fingerprint has no Surge client-fingerprint
        // equivalent (only chromium-155/apple-26/auto/none):
        // Surge skips with a comment like Loon/QX instead of
        // emitting the invented tls-profile key.
        let mut tj = plain_node("TJ", "trojan");
        tj.security["fingerprint"] = json!("firefox");
        let (surge, _) = render_subscription_body(&[tj.clone()], "surge", None, None, None);
        assert!(surge.contains("# TJ skipped"), "{surge}");
        assert!(!surge.contains("tls-profile"), "{surge}");
        for fmt in ["loon", "qx"] {
            let (out, _) =
                render_subscription_body(&[tj.clone()], fmt, None, None, None);
            assert!(out.contains("# TJ skipped"), "{fmt} {out}");
        }
        // QX legacy alterId=64 is aead=false, with no invented
        // alterId= key; other legacy values skip.
        let mut vm = plain_node("VM", "vmess");
        vm.settings = json!({ "uuid": "u1", "alterId": 64, "cipher": "auto" });
        let (qx, _) = render_subscription_body(&[vm], "qx", None, None, None);
        assert!(qx.contains("aead=false"), "{qx}");
        assert!(!qx.contains("alterId="), "{qx}");
        // Loon socks+tls skips, never plain.
        let mut sk = plain_node("SK", "socks");
        sk.settings = json!({ "username": "u", "password": "p1" });
        let (loon, _) = render_subscription_body(&[sk], "loon", None, None, None);
        assert!(loon.contains("# SK skipped"), "{loon}");
        assert!(!loon.contains("socks5,"), "{loon}");
    }

    #[test]
    fn template_clash_stash_skip_comments_and_dialer_closure() {
        // Chain landing dials the rendered 中转节点 group: the
        // template must gain that group, and skip comments for
        // unexpressible nodes survive the YAML round-trip.
        let mut relay = node("RELAY");
        relay.extra = json!({ "_chainRole": "relay" });
        let mut landing = node("LAND");
        landing.extra = json!({ "_chainRole": "landing" });
        let mut naive = node("NV");
        naive.protocol = "naive".into();
        naive.settings = json!({ "username": "alice", "password": "p1" });
        let content = "proxies: []\nproxy-groups:\n  - name: Proxy\n    type: select\n    include-all: true\nrules:\n  - MATCH,Proxy\n";
        let out = apply_template(
            "clash",
            content,
            &[relay.clone(), landing.clone(), naive.clone()],
            None,
            None,
            None,
        )
        .unwrap();
        assert!(out.contains("type: naive"), "{out}");
        assert!(out.contains("dialer-proxy: 中转节点"), "{out}");
        assert!(out.contains("name: 中转节点"), "{out}");
        // Stash template: naive emits and the landing dials
        // the relay group via dialer-proxy (3.2.5+).
        let out = apply_template(
            "stash",
            content,
            &[relay, landing, naive],
            None,
            None,
            None,
        )
        .unwrap();
        assert!(out.contains("dialer-proxy: 中转节点"), "{out}");
        assert!(out.contains("type: naive"), "{out}");
        // A dialer-proxy naming a template group that does not
        // contain the node is kept, not skipped as missing.
        let mut dialer = node("DIAL");
        dialer.settings = json!({ "uuid": "u1", "dialerProxy": "RelayGroup" });
        let relay_content = "proxies: []\nproxy-groups:\n  - name: Proxy\n    type: select\n    include-all: true\n  - name: RelayGroup\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,Proxy\n";
        let out = apply_template(
            "clash", relay_content, &[dialer.clone()], None, None, None,
        )
        .unwrap();
        assert!(out.contains("dialer-proxy: RelayGroup"), "{out}");
        assert!(!out.contains("# DIAL skipped"), "{out}");
        // Dialing the include-all Proxy group is a cycle (the
        // group contains DIAL itself) and skips.
        dialer.settings = json!({ "uuid": "u1", "dialerProxy": "Proxy" });
        let out =
            apply_template("clash", content, &[dialer], None, None, None)
                .unwrap();
        assert!(out.contains("# DIAL skipped: dialer-proxy cycle"), "{out}");
    }

    #[test]
    fn template_singbox_merges_endpoints_and_all_includes_wg() {
        let mut wg = node("WG");
        wg.protocol = "wireguard".into();
        wg.settings = json!({
            "peerPrivateKey": "CLIENT_PRIV", "publicKey": "SERVER_PUB",
            "peerAddress": "10.0.0.2/32"
        });
        wg.transport = json!({ "type": "udp" });
        wg.security = json!({ "type": "none" });
        let content = r#"{"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["{all}","direct"]},{"type":"direct","tag":"direct"}],"endpoints":[{"type":"wireguard","tag":"WG","private_key":"OLD","address":["10.9.0.2/32"],"peers":[]}]}"#;
        let out = apply_template(
            "singbox",
            content,
            &[node("VL"), wg],
            None,
            None,
            None,
        )
        .unwrap();
        let doc: Value = serde_json::from_str(&out).unwrap();
        let proxy = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "Proxy").unwrap();
        let members: Vec<&str> = proxy["outbounds"].as_array().unwrap()
            .iter().filter_map(|v| v.as_str()).collect();
        assert!(members.contains(&"VL"), "{members:?}");
        assert!(members.contains(&"WG"), "{members:?}");
        let endpoints = doc["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 1, "{doc}");
        assert_eq!(endpoints[0]["tag"], "WG");
        assert_eq!(endpoints[0]["private_key"], "CLIENT_PRIV");
    }

    #[test]
    fn surge_template_groups_reserved_and_chain_closure() {
        // Template group names reserve node names and are valid
        // underlying-proxy targets; the chain relay group the
        // render defines is injected into the template instead
        // of dangling.
        let mut dialer = node("MyGroup");
        dialer.settings = json!({"uuid": "u1", "dialerProxy": "MyGroup"});
        let mut landing = node("Landing");
        landing.extra = json!({"_chainRole": "landing"});
        let mut relay = node("Relay");
        relay.extra = json!({"_chainRole": "relay"});
        let content = "[Proxy]\nold = ss, 127.0.0.1, 1, encrypt-method=aes-256-gcm, password=x\n\n[Proxy Group]\nMyGroup = select, DIRECT\n节点选择 = select, MyGroup, DIRECT\n\n[Rule]\nFINAL,节点选择\n";
        let out = apply_template(
            "surge",
            content,
            &[dialer, landing, relay],
            None,
            None,
            None,
        )
        .unwrap();
        // Node named like the template group is suffixed, and
        // its underlying-proxy may name that group.
        assert!(out.contains("MyGroup #2 = vless"), "{out}");
        assert!(out.contains("underlying-proxy=MyGroup"), "{out}");
        assert!(!out.contains("# MyGroup #2 skipped"), "{out}");
        // Chain landing dials the injected relay group.
        assert!(out.contains("underlying-proxy=中转节点"), "{out}");
        assert!(out.contains("中转节点 = select, Relay"), "{out}");
        assert_eq!(out.matches("MyGroup = select").count(), 1, "{out}");
    }

    #[test]
    fn builder_precheck_targets_duplicates_filter() {
        let base = builder();
        // Duplicate custom group name.
        let mut b = base.clone();
        b["groups"] = json!([
            {"name": "香港", "type": "url-test", "filter": "HK"},
            {"name": "香港", "type": "select", "filter": "JP"},
        ]);
        for kind in ["clash", "singbox", "surge"] {
            assert!(builder_to_content(kind, &b).is_err(), "{kind}");
        }
        // Rule / category / final targets must exist.
        for case in 0..4 {
            let mut b = base.clone();
            match case {
                0 => b["rules"][2]["target"] = json!("不存在的组"),
                1 => b["rules"][0]["target"] = json!("不存在的组"),
                2 => b["final"] = json!("不存在的组"),
                _ => b["final"] = json!("漏网之鱼"),
            }
            assert!(builder_to_content("clash", &b).is_err(), "{b}");
        }
        // Invalid filter regex.
        let mut b = base.clone();
        b["groups"][0]["filter"] = json!("([");
        for kind in ["clash", "singbox", "surge"] {
            assert!(builder_to_content(kind, &b).is_err(), "{kind}");
        }
        // The frontend default custom group name is allowed: a
        // builder profile does not define 自动选择 itself.
        let mut b = base.clone();
        b["groups"] = json!([{"name": "自动选择", "type": "url-test", "filter": ""}]);
        b["rules"][2]["target"] = json!("自动选择");
        let surge = builder_to_content("surge", &b).unwrap();
        assert!(surge.contains("自动选择 = url-test"), "{surge}");
        // Group name = node name and duplicate groups surface as
        // summarize warnings (apply suffixes the node instead).
        let content = builder_to_content("clash", &base).unwrap();
        let summary =
            summarize_template("clash", &content, &["香港".into(), "HK-1".into()])
                .unwrap();
        let warnings = summary["warnings"].as_array().unwrap();
        assert!(
            warnings.iter().any(|w| w.as_str() == Some("模板组名与节点名相同: 香港")),
            "{summary}"
        );
        let dup = "proxies: []\nproxy-groups:\n  - {name: A, type: select, proxies: [DIRECT]}\n  - {name: A, type: select, proxies: [DIRECT]}\nrules: [MATCH,A]\n";
        assert!(summarize_template("clash", dup, &[]).is_err());
        // And in apply, the node takes the suffix, not the group.
        let out = apply_template("clash", &content, &[node("香港")], None, None, None)
            .unwrap();
        assert!(out.contains("香港 #2"), "{out}");
    }

    #[test]
    fn empty_custom_group_pruned_references_redirect_main() {
        let b = json!({
            "version": 1, "serviceGroups": true,
            "groups": [
                {"name": "香港", "type": "url-test", "filter": "HK"},
                {"name": "南极", "type": "url-test", "filter": "AntarcticaZZZ"},
            ],
            "rules": [
                {"type": "category", "value": "ai", "target": "南极"},
                {"type": "domain_suffix", "value": "example.org", "target": "南极"},
            ],
            "final": "节点选择",
        });
        let nodes = vec![node("HK-1"), node("JP-1")];

        let content = builder_to_content("clash", &b).unwrap();
        let out = apply_template("clash", &content, &nodes, None, None, None).unwrap();
        let doc: Value = serde_yaml::from_str(&out).unwrap();
        let groups = doc["proxy-groups"].as_array().unwrap();
        assert!(!groups.iter().any(|g| g["name"] == "南极"), "{out}");
        let main = groups.iter().find(|g| g["name"] == "节点选择").unwrap();
        assert!(
            !main["proxies"].as_array().unwrap().iter().any(|m| m == "南极"),
            "{out}"
        );
        let ai = groups.iter().find(|g| g["name"] == "AI 服务").unwrap();
        assert!(
            ai["proxies"].as_array().unwrap().iter().any(|m| m == "节点选择")
                && !ai["proxies"].as_array().unwrap().iter().any(|m| m == "南极"),
            "{out}"
        );
        assert!(
            doc["rules"].as_array().unwrap().iter()
                .any(|r| r.as_str() == Some("DOMAIN-SUFFIX,example.org,节点选择")),
            "{out}"
        );

        let content = builder_to_content("singbox", &b).unwrap();
        let out = apply_template("singbox", &content, &nodes, None, None, None).unwrap();
        let doc: Value = serde_json::from_str(&out).unwrap();
        let outbounds = doc["outbounds"].as_array().unwrap();
        assert!(!outbounds.iter().any(|o| o["tag"] == "南极"), "{out}");
        assert!(
            doc["route"]["rules"].as_array().unwrap().iter().any(|r| {
                r["domain_suffix"] == json!(["example.org"])
                    && r["outbound"] == "节点选择"
            }),
            "{out}"
        );
        let ai = outbounds.iter().find(|o| o["tag"] == "AI 服务").unwrap();
        assert!(
            !ai["outbounds"].as_array().unwrap().iter().any(|m| m == "南极"),
            "{out}"
        );

        let content = builder_to_content("surge", &b).unwrap();
        let out = apply_template("surge", &content, &nodes, None, None, None).unwrap();
        assert!(!out.contains("南极 ="), "{out}");
        assert!(!out.contains(",南极"), "{out}");
        assert!(out.contains("DOMAIN-SUFFIX,example.org,节点选择"), "{out}");
        assert!(out.contains("香港 = url-test"), "{out}");
    }

    #[test]
    fn wg_section_dedupe_preview_aliases_and_invalid_skip() {
        let mk = |name: &str, settings: Value| {
            let mut n = sample_node(name, "wireguard", "JP");
            n.settings = settings;
            n.transport = json!({"type": "udp"});
            n.security = json!({"type": "none"});
            n
        };
        // Alias-only PSK/keepalive/mtu reach every format.
        let settings = json!({
            "peerPrivateKey": "CLIENTKEY=", "publicKey": "SERVERKEY=",
            "presharedKey": "PSK=", "peerAddress": "10.0.0.2/32",
            "persistentKeepaliveInterval": 25, "mtu": "1280",
        });
        let nodes = vec![
            mk("A[B]", settings.clone()),
            mk("AB", settings.clone()),
            mk("[]", settings.clone()),
        ];
        let surge = body(&nodes, "surge");
        // Section names deduped and non-empty after stripping.
        assert!(surge.contains("[WireGuard AB]"), "{surge}");
        assert!(surge.contains("[WireGuard AB #2]"), "{surge}");
        assert!(surge.contains("[WireGuard wireguard]"), "{surge}");
        assert!(surge.contains("section-name=AB #2"), "{surge}");
        assert!(surge.contains("preshared-key = PSK="), "{surge}");
        assert!(surge.contains("keepalive = 25"), "{surge}");
        assert!(surge.contains("mtu = 1280"), "{surge}");
        let clash = body(&nodes[..1], "clash");
        assert!(clash.contains("pre-shared-key: PSK="), "{clash}");
        assert!(clash.contains("persistent-keepalive: 25"), "{clash}");
        assert!(clash.contains("mtu: 1280"), "{clash}");
        let loon = body(&nodes[..1], "loon");
        assert!(loon.contains("preshared-key=\"PSK=\""), "{loon}");
        assert!(loon.contains("keepalive=25"), "{loon}");
        assert!(loon.contains("mtu=1280"), "{loon}");
        let doc: Value = serde_json::from_str(&body(&nodes[..1], "singbox")).unwrap();
        let ep = &doc["endpoints"][0];
        assert_eq!(ep["peers"][0]["pre_shared_key"], "PSK=");
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
        assert_eq!(ep["mtu"], 1280);
        // Preview carries the section, not just the proxy line.
        let preview = render_surge_proxy_line(&mk("WG", settings.clone()), None, None, None);
        assert!(preview.contains("WG = wireguard, section-name=WG"), "{preview}");
        assert!(preview.contains("[WireGuard WG]"), "{preview}");
        assert!(preview.contains("private-key = CLIENTKEY="), "{preview}");
        // sing-box cannot express dns / remote-dns-resolve: skip.
        let mut dns_settings = settings.clone();
        dns_settings["dns"] = json!(["1.1.1.1"]);
        let dns_node = mk("WG", dns_settings);
        let doc: Value = serde_json::from_str(&body(&[dns_node.clone()], "singbox")).unwrap();
        assert!(doc.get("endpoints").is_none(), "{doc}");
        assert!(body(&[dns_node], "clash").contains("type: wireguard"));
        let mut remote_settings = settings.clone();
        remote_settings["remoteDnsResolve"] = json!(true);
        let remote_node = mk("WG", remote_settings);
        let doc: Value =
            serde_json::from_str(&body(&[remote_node.clone()], "singbox")).unwrap();
        assert!(doc.get("endpoints").is_none(), "{doc}");
        assert!(body(&[remote_node], "surge")
            .contains("cannot express wireguard remote-dns-resolve"));
        // Invalid address / allowed-ips / dns skip everywhere,
        // never splicing the value into a profile.
        for patch in [
            json!({"peerAddress": "10.0.0.2/32\n[Rule]\nFINAL,DIRECT"}),
            json!({"allowedIps": ["0.0.0.0/0\n[Rule]\nFINAL,DIRECT"]}),
            json!({"dns": ["1.1.1.1\n[Rule]\nFINAL,DIRECT"]}),
            json!({"peerAddress": "999.0.0.2/32"}),
            json!({"dns": ["not-an-ip"]}),
        ] {
            let mut bad_settings = settings.clone();
            for (k, v) in patch.as_object().unwrap() {
                bad_settings[k] = v.clone();
            }
            let bad = mk("WG", bad_settings);
            for fmt in ["clash", "surge", "loon"] {
                let out = body(&[bad.clone()], fmt);
                assert!(out.contains("# WG skipped: wireguard"), "{fmt}: {out}");
                assert!(!out.contains("FINAL,DIRECT"), "{fmt}: {out}");
            }
            let doc: Value = serde_json::from_str(&body(&[bad], "singbox")).unwrap();
            assert!(doc.get("endpoints").is_none(), "{doc}");
        }
    }

    #[test]
    fn shadowtls_invalid_version_skips_all_gates() {
        let mut ss = sample_node("SS", "shadowsocks", "JP");
        ss.settings = json!({"method": "aes-256-gcm", "password": "p1"});
        ss.transport = json!({"type": "tcp"});
        ss.security = json!({
            "type": "shadowtls", "sni": "www.example.com",
            "shadowTlsPassword": "sp", "shadowTlsVersion": 1,
            "shadowTlsHandshakeHost": "www.example.com",
        });
        let clash = body(&[ss.clone()], "clash");
        assert!(
            clash.contains("# SS skipped: mihomo cannot express shadow-tls version 1"),
            "{clash}"
        );
        assert!(!clash.contains("plugin: shadow-tls"), "{clash}");
        for fmt in ["surge", "loon"] {
            let out = body(&[ss.clone()], fmt);
            assert!(out.contains("cannot express shadow-tls version 1"), "{fmt}: {out}");
        }
        let doc: Value = serde_json::from_str(&body(&[ss.clone()], "singbox")).unwrap();
        assert!(
            !doc["outbounds"].as_array().unwrap().iter()
                .any(|o| o["tag"] == "SS"),
            "{doc}"
        );
        // URI list: skipped with a comment, never a plain ss URI.
        let decoded = String::from_utf8(
            general_purpose::STANDARD
                .decode(body(&[ss], "base64").trim())
                .unwrap(),
        )
        .unwrap();
        assert!(
            decoded.contains("# SS skipped: shadow-tls version 1"),
            "{decoded}"
        );
        assert!(!decoded.contains("ss://"), "{decoded}");
        // Non-ss wrapper, version 4: same gates.
        let mut trojan = sample_node("TJ", "trojan", "JP");
        trojan.settings = json!({"password": "p1"});
        trojan.transport = json!({"type": "tcp"});
        trojan.security = json!({
            "type": "shadowtls", "sni": "www.example.com",
            "shadowTlsPassword": "sp", "shadowTlsVersion": 4,
            "shadowTlsHandshakeHost": "www.example.com",
        });
        let clash = body(&[trojan.clone()], "clash");
        assert!(
            clash.contains("# TJ skipped: mihomo cannot express shadow-tls version 4"),
            "{clash}"
        );
        assert!(!clash.contains("shadow-tls-opts"), "{clash}");
        let doc: Value = serde_json::from_str(&body(&[trojan], "singbox")).unwrap();
        assert!(
            !doc["outbounds"].as_array().unwrap().iter()
                .any(|o| o["tag"] == "TJ"),
            "{doc}"
        );
    }

    #[test]
    fn p2_template_empty_relay_group_landing_skips_not_direct() {
        // Relay node is skipped by the renderer, so the template
        // relay group is empty: the landing must skip with a
        // comment, never be redirected to the main group/DIRECT.
        let mut landing = plain_node("LAND", "trojan");
        landing.settings = json!({ "password": "p1", "dialerProxy": "中转节点" });
        let mut landing2 = plain_node("LAND2", "trojan");
        landing2.settings = json!({ "password": "p1", "dialerProxy": "LAND" });
        let mut relay = plain_node("RELAY", "naive");
        relay.settings = json!({ "username": "alice", "password": "p1" });
        relay.security["fingerprint"] = json!("chrome");
        let content = "proxies: []\nproxy-groups:\n  - {name: 节点选择, type: select, proxies: [LAND, LAND2, 中转节点, DIRECT]}\n  - {name: 中转节点, type: select, proxies: [RELAY]}\nrules: [MATCH,节点选择]\n";
        let out = apply_template(
            "clash",
            content,
            &[landing.clone(), landing2.clone(), relay.clone()],
            None,
            None,
            None,
        )
        .unwrap();
        assert!(out.contains("# LAND skipped"), "{out}");
        assert!(out.contains("# LAND2 skipped"), "{out}");
        assert!(!out.contains("dialer-proxy:"), "{out}");
        assert!(!out.contains("name: LAND"), "{out}");
        assert!(!out.contains("name: 中转节点"), "{out}");

        // Empty main (Proxy) group as dialer target: same skip.
        let mut landing3 = plain_node("LAND", "trojan");
        landing3.settings = json!({ "password": "p1", "dialerProxy": "Proxy" });
        let content = "proxies: []\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [RELAY]}\nrules: [MATCH,Proxy]\n";
        let out = apply_template(
            "clash",
            content,
            &[landing3, relay.clone()],
            None,
            None,
            None,
        )
        .unwrap();
        assert!(out.contains("# LAND skipped"), "{out}");
        assert!(!out.contains("dialer-proxy:"), "{out}");

        // sing-box detour through an empty selector group.
        let mut sb_landing = plain_node("LAND", "trojan");
        sb_landing.settings = json!({ "password": "p1", "detour": "中转节点" });
        let mut sb_relay = plain_node("RELAY", "mieru");
        sb_relay.settings = json!({ "username": "alice", "password": "p1" });
        let content = r#"{"outbounds":[{"type":"selector","tag":"节点选择","outbounds":["LAND","中转节点","direct"]},{"type":"selector","tag":"中转节点","outbounds":["RELAY"]},{"type":"direct","tag":"direct"}],"route":{"final":"节点选择"}}"#;
        let out = apply_template(
            "singbox",
            content,
            &[sb_landing, sb_relay.clone()],
            None,
            None,
            None,
        )
        .unwrap();
        let doc: Value = serde_json::from_str(&out).unwrap();
        assert!(
            !doc["outbounds"].as_array().unwrap().iter()
                .any(|o| o["tag"] == "LAND" || o["tag"] == "中转节点"),
            "{out}"
        );
        assert!(!out.contains("\"detour\""), "{out}");

        // Surge underlying-proxy through an empty group.
        let content = "[Proxy]\nold = ss, 127.0.0.1, 1, encrypt-method=aes-256-gcm, password=x\n\n[Proxy Group]\n节点选择 = select, LAND, 中转节点, DIRECT\n中转节点 = select, RELAY\n\n[Rule]\nFINAL,节点选择\n";
        let out = apply_template(
            "surge",
            content,
            &[landing, sb_relay],
            None,
            None,
            None,
        )
        .unwrap();
        assert!(out.contains("# LAND skipped"), "{out}");
        assert!(!out.contains("underlying-proxy="), "{out}");
        assert!(!out.contains("LAND = trojan"), "{out}");
        assert!(!out.contains("中转节点 = select"), "{out}");
    }

    #[test]
    fn p2_grpc_path_tuic_aliases_multiplex_object() {
        // gRPC service name stored in path only reaches every
        // format, text included.
        let mut vl = plain_node("VL", "vless");
        vl.transport = json!({ "type": "grpc", "path": "svc-path" });
        assert!(body(&[vl.clone()], "clash").contains("grpc-service-name: svc-path"));
        let doc: Value = serde_json::from_str(&body(&[vl.clone()], "singbox")).unwrap();
        let ob = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "VL").unwrap();
        assert_eq!(ob["transport"]["service_name"], "svc-path");
        let loon = body(&[vl], "loon");
        assert!(loon.contains("grpc-service-name=\"svc-path\""), "{loon}");

        // TUIC alias spellings (congestion-controller /
        // udp-relay-mode / heartbeat-interval / zero-rtt) are
        // read on emit, not silently replaced by defaults.
        let mut tu = plain_node("TU", "tuic");
        tu.settings = json!({ "uuid": "u1", "password": "p1",
            "congestion-controller": "cubic", "udp-relay-mode": "quic",
            "heartbeat-interval": 10, "zero-rtt": true });
        let clash = body(&[tu.clone()], "clash");
        assert!(clash.contains("congestion-controller: cubic"), "{clash}");
        assert!(clash.contains("udp-relay-mode: quic"), "{clash}");
        assert!(clash.contains("heartbeat-interval: 10000"), "{clash}");
        assert!(clash.contains("reduce-rtt: true"), "{clash}");
        let doc: Value = serde_json::from_str(&body(&[tu], "singbox")).unwrap();
        let ob = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "TU").unwrap();
        assert_eq!(ob["congestion_control"], "cubic");
        assert_eq!(ob["udp_relay_mode"], "quic");
        assert_eq!(ob["heartbeat"], "10s");
        assert_eq!(ob["zero_rtt_handshake"], true);

        // Multiplex object form dials smux in subscriptions and
        // skips text formats; garbage/conflicting forms skip
        // everywhere instead of degrading to plain.
        let mut ss = plain_node("SS", "shadowsocks");
        ss.security = json!({ "type": "none" });
        ss.settings = json!({ "method": "aes-256-gcm", "password": "p1",
            "multiplex": { "enabled": true, "protocol": "yamux", "padding": false,
                           "maxConnections": 4,
                           "brutal": { "enabled": true, "upMbps": 100, "downMbps": 200 } } });
        let clash = body(&[ss.clone()], "clash");
        assert!(clash.contains("smux:"), "{clash}");
        assert!(clash.contains("protocol: yamux"), "{clash}");
        let doc: Value = serde_json::from_str(&body(&[ss.clone()], "singbox")).unwrap();
        let ob = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "SS").unwrap();
        assert_eq!(ob["multiplex"]["protocol"], "yamux");
        assert_eq!(ob["multiplex"]["brutal"]["up_mbps"], 100);
        assert!(body(&[ss.clone()], "surge").contains("# SS skipped"));
        for bad in [
            json!({ "method": "aes-256-gcm", "password": "p1",
                    "multiplex": { "enabled": "maybe" } }),
            json!({ "method": "aes-256-gcm", "password": "p1",
                    "multiplex": true, "smux": { "enabled": false } }),
            json!({ "method": "aes-256-gcm", "password": "p1",
                    "multiplex": { "enabled": true, "protocol": "bogus" } }),
        ] {
            ss.settings = bad;
            assert!(body(&[ss.clone()], "clash").contains("# SS skipped"));
            let doc: Value = serde_json::from_str(&body(&[ss.clone()], "singbox")).unwrap();
            assert!(doc["outbounds"].as_array().unwrap().iter()
                .all(|o| o["tag"] != "SS"));
        }
    }

    #[test]
    fn p2_text_multiplex_naive_alias_and_bad_encryption() {
        // Multiplex vmess skips in text formats, not just ss.
        let mut vm = plain_node("VM", "vmess");
        vm.settings = json!({ "uuid": "u1", "cipher": "auto",
                              "multiplex": true,
                              "multiplexOpts": { "protocol": "yamux" } });
        for fmt in ["surge", "loon", "qx"] {
            let out = body(&[vm.clone()], fmt);
            assert!(out.contains("# VM skipped"), "{fmt} {out}");
            assert!(out.contains("multiplex"), "{fmt} {out}");
        }
        // Naive extra headers under an alias spelling: sing-box
        // and Stash (extra-headers) both emit them.
        let mut nv = plain_node("NV", "naive");
        nv.settings = json!({ "username": "alice", "password": "p1",
                              "extra_headers": { "X-Test": "1" } });
        let doc: Value = serde_json::from_str(&body(&[nv.clone()], "singbox")).unwrap();
        let naive = doc["outbounds"].as_array().unwrap().iter()
            .find(|o| o["tag"] == "NV").unwrap();
        assert_eq!(naive["extra_headers"]["X-Test"], "1");
        let stash = body(&[nv], "stash");
        assert!(stash.contains("type: naive"), "{stash}");
        assert!(stash.contains("extra-headers:"), "{stash}");
        assert!(stash.contains("X-Test: '1'") || stash.contains("X-Test: 1"), "{stash}");
        // A truncated mlkem client string skips everywhere with
        // a comment where the format has one; encryption=auto
        // is never handed out.
        for enc in ["auto", "mlkem768x25519plus.native.0rtt"] {
            let mut vl = plain_node("VL", "vless");
            vl.settings = json!({ "uuid": "u1", "encryption": enc,
                "decryption": "mlkem768x25519plus.native.600s.serverkey" });
            for fmt in ["clash", "stash", "surge", "loon", "qx", "shadowrocket"] {
                let out = body(&[vl.clone()], fmt);
                assert!(out.contains("# VL skipped"), "{enc} {fmt} {out}");
                assert!(
                    !out.contains(&format!("encryption={enc}"))
                        && !out.contains(&format!("encryption: {enc}")),
                    "{enc} {fmt} {out}"
                );
            }
            let doc: Value =
                serde_json::from_str(&body(&[vl.clone()], "singbox")).unwrap();
            assert!(
                !doc["outbounds"].as_array().unwrap().iter()
                    .any(|o| o["tag"] == "VL"),
                "{enc} {doc}"
            );
            let decoded = String::from_utf8(
                general_purpose::STANDARD
                    .decode(body(&[vl], "base64"))
                    .unwrap(),
            )
            .unwrap();
            assert!(decoded.contains("# VL skipped"), "{enc} {decoded}");
            assert!(!decoded.contains("vless://"), "{enc} {decoded}");
        }
    }

    #[test]
    fn p2_dialer_cycle_uri_group_and_template() {
        let mk = |name: &str, target: Option<&str>| {
            let mut n = plain_node(name, "trojan");
            n.settings = json!({ "password": "p1" });
            if let Some(t) = target {
                n.settings["dialerProxy"] = json!(t);
            }
            n
        };
        // Mutual pair + dependent skip in the URI list; the
        // plain node still emits. (Previously A<->B was handed
        // out: only self-loop/missing targets were caught.)
        let nodes = vec![
            mk("A", Some("B")),
            mk("B", Some("A")),
            mk("C", Some("A")),
            mk("D", None),
        ];
        let decoded = decoded_base64(&nodes);
        assert!(decoded.contains("# A skipped: dialer-proxy/detour cycle"), "{decoded}");
        assert!(decoded.contains("# B skipped: dialer-proxy/detour cycle"), "{decoded}");
        assert!(decoded.contains("# C skipped:"), "{decoded}");
        assert!(decoded.contains("trojan://"), "{decoded}");
        assert!(!decoded.contains("dialerProxy="), "{decoded}");
        // Dialing a group that contains the node itself is a
        // cycle in clash / sing-box / Surge.
        let nodes = vec![mk("A", Some("Proxy")), mk("D", None)];
        let clash = body(&nodes, "clash");
        assert!(clash.contains("# A skipped: dialer-proxy cycle"), "{clash}");
        assert!(!clash.contains("dialer-proxy: Proxy"), "{clash}");
        assert!(clash.contains("name: D"), "{clash}");
        let surge = body(&nodes, "surge");
        assert!(surge.contains("# A skipped: underlying-proxy cycle"), "{surge}");
        assert!(!surge.contains("underlying-proxy=Proxy"), "{surge}");
        let doc: Value =
            serde_json::from_str(&body(&nodes, "singbox")).unwrap();
        let tags: Vec<&str> = doc["outbounds"].as_array().unwrap().iter()
            .filter_map(|o| o["tag"].as_str()).collect();
        assert!(!tags.contains(&"A"), "{doc}");
        assert!(tags.contains(&"D"), "{doc}");
        // Template merge: node dialing a template group that
        // contains itself, in all three template formats.
        let landing = mk("LAND", Some("RelayGroup"));
        let content = "proxies: []\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [LAND, RelayGroup, DIRECT]}\n  - {name: RelayGroup, type: select, proxies: [LAND]}\nrules: [MATCH,Proxy]\n";
        let out = apply_template(
            "clash", content, &[landing.clone()], None, None, None,
        )
        .unwrap();
        assert!(out.contains("# LAND skipped: dialer-proxy cycle"), "{out}");
        assert!(!out.contains("dialer-proxy:"), "{out}");
        let mut sb_landing = mk("LAND", None);
        sb_landing.settings["detour"] = json!("RelayGroup");
        let content = r#"{"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["LAND","RelayGroup","direct"]},{"type":"selector","tag":"RelayGroup","outbounds":["LAND"]},{"type":"direct","tag":"direct"}],"route":{"final":"Proxy"}}"#;
        let out = apply_template(
            "singbox", content, &[sb_landing], None, None, None,
        )
        .unwrap();
        let doc: Value = serde_json::from_str(&out).unwrap();
        assert!(
            !doc["outbounds"].as_array().unwrap().iter()
                .any(|o| o["tag"] == "LAND"),
            "{out}"
        );
        let content = "[Proxy]\nold = ss, 127.0.0.1, 1, encrypt-method=aes-256-gcm, password=info\n\n[Proxy Group]\nProxy = select, LAND, RelayGroup, DIRECT\nRelayGroup = select, LAND\n\n[Rule]\nFINAL,Proxy\n";
        let out = apply_template(
            "surge", content, &[landing], None, None, None,
        )
        .unwrap();
        assert!(out.contains("# LAND skipped: underlying-proxy cycle"), "{out}");
        assert!(!out.contains("underlying-proxy="), "{out}");
        // Non-string / conflicting dialer aliases skip, never
        // fold to direct.
        for settings in [
            json!({ "password": "p1", "dialerProxy": true }),
            json!({ "password": "p1", "dialerProxy": "D", "dialer-proxy": "E" }),
        ] {
            let mut bad = mk("BAD", None);
            bad.settings = settings;
            let clash = body(&[bad.clone(), mk("D", None)], "clash");
            assert!(clash.contains("# BAD skipped: dialer-proxy/detour invalid"), "{clash}");
            assert!(!clash.contains("name: BAD"), "{clash}");
            let decoded = decoded_base64(&[bad, mk("D", None)]);
            assert!(decoded.contains("# BAD skipped:"), "{decoded}");
        }
        // dialer_proxy snake alias is read (and trimmed).
        let mut snake = mk("SNAKE", None);
        snake.settings["dialer_proxy"] = json!(" D ");
        let clash = body(&[snake, mk("D", None)], "clash");
        assert!(clash.contains("dialer-proxy: D"), "{clash}");
    }

    #[test]
    fn p2_packet_encoding_illegal_skips_all_formats() {
        for settings in [
            json!({ "uuid": "u1", "packetEncoding": "bogus" }),
            json!({ "uuid": "u1", "packetEncoding": true }),
            json!({ "uuid": "u1", "packetEncoding": 123 }),
            json!({ "uuid": "u1", "packetEncoding": "xudp",
                    "packet-encoding": "packetaddr" }),
        ] {
            let mut vl = plain_node("VL", "vless");
            vl.settings = settings;
            for fmt in ["clash", "stash", "surge", "loon", "qx", "shadowrocket"] {
                let out = body(&[vl.clone()], fmt);
                assert!(out.contains("# VL skipped"), "{fmt}: {out}");
                assert!(!out.contains("bogus"), "{fmt}: {out}");
            }
            let doc: Value =
                serde_json::from_str(&body(&[vl.clone()], "singbox")).unwrap();
            assert!(
                !doc["outbounds"].as_array().unwrap().iter()
                    .any(|o| o["tag"] == "VL"),
                "{doc}"
            );
            let decoded = decoded_base64(&[vl]);
            assert!(decoded.contains("# VL skipped"), "{decoded}");
            assert!(!decoded.contains("vless://"), "{decoded}");
        }
        // VMess non-string packet_encoding likewise.
        let mut vm = plain_node("VM", "vmess");
        vm.settings = json!({ "uuid": "u1", "cipher": "auto",
                              "packet_encoding": 123 });
        assert!(body(&[vm.clone()], "clash").contains("# VM skipped"));
        assert!(!body(&[vm], "singbox").contains("\"VM\""));
    }

    #[test]
    fn p2_grpc_authority_aliases_and_garbage() {
        for key in ["authority", "grpcAuthority", "grpc-authority", "grpc_authority"] {
            let mut vl = plain_node("VL", "vless");
            vl.settings = json!({ "uuid": "u1" });
            vl.transport = json!({ "type": "grpc", "serviceName": "svc" });
            vl.transport[key] = json!("auth.example.com");
            // clash/sing-box have no authority key: skip, never
            // emit without it. Loon/share carry it.
            let clash = body(&[vl.clone()], "clash");
            assert!(clash.contains("# VL skipped: grpc authority"), "{key}: {clash}");
            assert!(!body(&[vl.clone()], "singbox").contains("\"VL\""), "{key}");
            let loon = body(&[vl.clone()], "loon");
            assert!(loon.contains("host=\"auth.example.com\""), "{key}: {loon}");
            let decoded = decoded_base64(&[vl]);
            assert!(
                decoded.contains("authority=auth.example.com"),
                "{key}: {decoded}"
            );
        }
        // Garbage authority / multi-mode skip everywhere.
        for transport in [
            json!({ "type": "grpc", "serviceName": "svc", "grpcAuthority": 123 }),
            json!({ "type": "grpc", "serviceName": "svc", "multiMode": "maybe" }),
            json!({ "type": "grpc", "serviceName": "svc",
                    "authority": "a.example.com",
                    "grpcAuthority": "b.example.com" }),
        ] {
            let mut vl = plain_node("VL", "vless");
            vl.settings = json!({ "uuid": "u1" });
            vl.transport = transport;
            for fmt in ["clash", "stash", "loon"] {
                let out = body(&[vl.clone()], fmt);
                assert!(out.contains("# VL skipped"), "{fmt}: {out}");
                assert!(out.contains("invalid"), "{fmt}: {out}");
            }
            assert!(!body(&[vl.clone()], "singbox").contains("\"VL\""));
            let decoded = decoded_base64(&[vl]);
            assert!(decoded.contains("# VL skipped"), "{decoded}");
            assert!(!decoded.contains("vless://"), "{decoded}");
        }
    }

    #[test]
    fn p2_shadowtls_garbage_version_skips_all_gates() {
        for security in [
            json!({ "type": "shadowtls", "sni": "www.example.com",
                    "shadowTlsPassword": "sp", "shadowTlsVersion": "x" }),
            json!({ "type": "shadowtls", "sni": "www.example.com",
                    "shadowTlsPassword": "sp", "shadowTlsVersion": true }),
            json!({ "type": "shadowtls", "sni": "www.example.com",
                    "shadowTlsPassword": "sp", "shadowTlsVersion": 2.5 }),
            json!({ "type": "shadowtls", "sni": "www.example.com",
                    "shadowTlsPassword": "sp", "shadowTlsVersion": 3,
                    "version": 1 }),
        ] {
            let mut ss = plain_node("SS", "shadowsocks");
            ss.settings = json!({ "method": "aes-256-gcm", "password": "p1" });
            ss.security = security;
            for fmt in ["clash", "stash", "surge", "loon", "qx"] {
                let out = body(&[ss.clone()], fmt);
                assert!(out.contains("# SS skipped"), "{fmt}: {out}");
                assert!(
                    out.contains("shadow-tls version invalid"),
                    "{fmt}: {out}"
                );
                assert!(!out.contains("plugin: shadow-tls"), "{fmt}: {out}");
            }
            let doc: Value =
                serde_json::from_str(&body(&[ss.clone()], "singbox")).unwrap();
            assert!(
                !doc["outbounds"].as_array().unwrap().iter()
                    .any(|o| o["tag"] == "SS"),
                "{doc}"
            );
            let decoded = decoded_base64(&[ss]);
            assert!(decoded.contains("# SS skipped"), "{decoded}");
            assert!(!decoded.contains("ss://"), "{decoded}");
        }
        // Non-ss wrapper garbage version: same gates.
        let mut tj = plain_node("TJ", "trojan");
        tj.settings = json!({ "password": "p1" });
        tj.security = json!({ "type": "shadowtls", "sni": "www.example.com",
            "shadowTlsPassword": "sp", "shadow_tls_version": "x" });
        assert!(body(&[tj.clone()], "clash")
            .contains("shadow-tls version invalid"));
        assert!(!body(&[tj], "singbox").contains("\"TJ\""));
    }

    #[test]
    fn p2_wg_allowed_ips_alias_normalize_and_garbage() {
        let mk = |settings: Value| {
            let mut n = plain_node("WG", "wireguard");
            n.settings = settings;
            n.transport = json!({ "type": "udp" });
            n.security = json!({ "type": "none" });
            n
        };
        let base = json!({
            "peerPrivateKey": "CLIENTKEY=", "publicKey": "SERVERKEY=",
            "peerAddress": "10.0.0.2/32"
        });
        // allowedIPs (Xray spelling) is a split tunnel, not the
        // full-tunnel default.
        let mut settings = base.clone();
        settings["allowedIPs"] = json!(["10.0.0.0/8", "fd00::/8"]);
        let wg = mk(settings);
        let clash = body(&[wg.clone()], "clash");
        assert!(clash.contains("10.0.0.0/8"), "{clash}");
        assert!(!clash.contains("0.0.0.0/0"), "{clash}");
        let doc: Value =
            serde_json::from_str(&body(&[wg.clone()], "singbox")).unwrap();
        assert_eq!(
            doc["endpoints"][0]["peers"][0]["allowed_ips"],
            json!(["10.0.0.0/8", "fd00::/8"])
        );
        assert!(body(&[wg.clone()], "surge")
            .contains("allowed-ips = \"10.0.0.0/8, fd00::/8\""));
        assert!(body(&[wg], "loon")
            .contains("allowed-ips=\"10.0.0.0/8,fd00::/8\""));
        // Bare IPs gain host prefixes instead of breaking
        // prefix parsers.
        let mut settings = base.clone();
        settings["allowedIps"] = json!(["10.0.0.1", "fd00::1"]);
        let clash = body(&[mk(settings)], "clash");
        assert!(clash.contains("10.0.0.1/32"), "{clash}");
        assert!(clash.contains("fd00::1/128"), "{clash}");
        // Present-but-empty/garbage/conflicting never widens to
        // the full tunnel or drops entries silently.
        for patch in [
            json!({ "allowedIps": [] }),
            json!({ "allowedIps": [""] }),
            json!({ "allowedIps": [123] }),
            json!({ "allowedIps": ["10.0.0.0/8", 123] }),
            json!({ "allowedIps": {} }),
            json!({ "allowedIps": ["10.0.0.0/8"],
                    "allowed-ips": ["192.168.0.0/16"] }),
        ] {
            let mut settings = base.clone();
            for (k, v) in patch.as_object().unwrap() {
                settings[k] = v.clone();
            }
            let wg = mk(settings);
            for fmt in ["clash", "stash", "surge", "loon"] {
                let out = body(&[wg.clone()], fmt);
                assert!(
                    out.contains("# WG skipped: wireguard allowed-ips invalid"),
                    "{fmt}: {out}"
                );
                assert!(!out.contains("0.0.0.0/0"), "{fmt}: {out}");
            }
            let doc: Value =
                serde_json::from_str(&body(&[wg], "singbox")).unwrap();
            assert!(doc.get("endpoints").is_none(), "{doc}");
        }
    }

    #[test]
    fn p2_stash_capability_table_dialect_and_skips() {
        // Hysteria2 Stash dialect: auth / up-speed / down-speed.
        let mut hy = plain_node("HY", "hysteria2");
        hy.settings = json!({ "password": "p1", "up": 20, "down": 50 });
        hy.transport = json!({ "type": "quic" });
        let stash = body(&[hy.clone()], "stash");
        assert!(stash.contains("auth: p1"), "{stash}");
        assert!(stash.contains("up-speed: 20"), "{stash}");
        assert!(stash.contains("down-speed: 50"), "{stash}");
        assert!(!stash.contains("password:"), "{stash}");
        let clash = body(&[hy], "clash");
        assert!(clash.contains("password: p1"), "{clash}");
        assert!(clash.contains("up: 20"), "{clash}");
        // WireGuard Stash dialect + split-tunnel skip.
        let mut wg = plain_node("WG", "wireguard");
        wg.settings = json!({
            "peerPrivateKey": "CLIENTKEY=", "publicKey": "SERVERKEY=",
            "peerAddress": "10.0.0.2/32", "preSharedKey": "PSK=",
            "keepalive": 25
        });
        wg.transport = json!({ "type": "udp" });
        wg.security = json!({ "type": "none" });
        let stash = body(&[wg.clone()], "stash");
        assert!(stash.contains("preshared-key: PSK="), "{stash}");
        assert!(stash.contains("keepalive: 25"), "{stash}");
        assert!(!stash.contains("allowed-ips"), "{stash}");
        assert!(!stash.contains("pre-shared-key"), "{stash}");
        assert!(!stash.contains("persistent-keepalive"), "{stash}");
        wg.settings["allowedIps"] = json!(["10.0.0.0/8"]);
        let stash = body(&[wg.clone()], "stash");
        assert!(stash.contains("# WG skipped"), "{stash}");
        assert!(stash.contains("allowed-ips"), "{stash}");
        assert!(body(&[wg], "clash").contains("allowed-ips:"));
        // ShadowTLS wrapper on trojan: mihomo shadow-tls-opts,
        // Stash has no such key and must not dial plain.
        let mut tj = plain_node("TJ", "trojan");
        tj.settings = json!({ "password": "p1" });
        tj.security = json!({ "type": "shadowtls", "sni": "www.example.com",
            "shadowTlsPassword": "sp", "shadowTlsVersion": 3 });
        assert!(body(&[tj.clone()], "clash").contains("shadow-tls-opts:"));
        let stash = body(&[tj], "stash");
        assert!(stash.contains("# TJ skipped"), "{stash}");
        assert!(!stash.contains("type: trojan"), "{stash}");
        // AnyTLS idle-session: mihomo keys, Stash skip when
        // non-default and no keys when default.
        let mut at = plain_node("AT", "anytls");
        at.settings = json!({ "password": "p1",
            "idleSessionCheckInterval": 10, "idleSessionTimeout": 20,
            "minIdleSession": 2 });
        assert!(body(&[at.clone()], "clash")
            .contains("idle-session-check-interval: 10"));
        let stash = body(&[at.clone()], "stash");
        assert!(stash.contains("# AT skipped"), "{stash}");
        at.settings = json!({ "password": "p1" });
        let stash = body(&[at], "stash");
        assert!(stash.contains("type: anytls"), "{stash}");
        assert!(!stash.contains("idle-session"), "{stash}");
        // TUIC port hopping + version: Stash only.
        let mut tu = plain_node("TU", "tuic");
        tu.settings = json!({ "uuid": "u1", "password": "p1",
            "ports": "20000-21000", "hopInterval": 30 });
        tu.transport = json!({ "type": "quic" });
        let stash = body(&[tu.clone()], "stash");
        assert!(stash.contains("version: 5"), "{stash}");
        assert!(stash.contains("ports: 20000-21000"), "{stash}");
        assert!(stash.contains("hop-interval: 30"), "{stash}");
        assert!(body(&[tu], "clash").contains("# TU skipped"));
        // SS 2022 chacha cipher is not in the Stash list.
        let mut ss = plain_node("SS", "shadowsocks");
        ss.settings = json!({
            "method": "2022-blake3-chacha20-poly1305", "password": "p1"
        });
        ss.security = json!({ "type": "none" });
        assert!(body(&[ss.clone()], "clash").contains("type: ss"));
        let stash = body(&[ss], "stash");
        assert!(stash.contains("# SS skipped"), "{stash}");
        assert!(!stash.contains("type: ss"), "{stash}");
        // Naive documented knobs emit in Stash.
        let mut nv = plain_node("NV", "naive");
        nv.settings = json!({ "username": "alice", "password": "p1",
            "quic": true, "congestionControl": "bbr",
            "udpOverTcp": true,
            "extraHeaders": { "X-Test": "1" } });
        let stash = body(&[nv], "stash");
        assert!(stash.contains("type: naive"), "{stash}");
        assert!(stash.contains("quic: true"), "{stash}");
        assert!(stash.contains("congestion-controller: bbr"), "{stash}");
        assert!(stash.contains("udp-over-tcp: true"), "{stash}");
        assert!(stash.contains("extra-headers:"), "{stash}");
        // SS chacha: Stash wants the -ietf- spelling.
        let mut ss = plain_node("SSCHACHA", "shadowsocks");
        ss.settings = json!({ "method": "chacha20-ietf-poly1305", "password": "p1" });
        ss.security = json!({ "type": "none" });
        let out = body(&[ss], "stash");
        assert!(out.contains("cipher: chacha20-ietf-poly1305"), "{out}");
        // VLESS packetEncoding none has no Stash spelling;
        // VMess none does.
        let mut vl = plain_node("VL", "vless");
        vl.settings = json!({ "uuid": "u1", "packetEncoding": "none" });
        assert!(body(&[vl.clone()], "clash")
            .contains("packet-encoding: none"));
        let stash = body(&[vl], "stash");
        assert!(stash.contains("# VL skipped"), "{stash}");
        let mut vm = plain_node("VM", "vmess");
        vm.settings = json!({ "uuid": "u1", "cipher": "auto",
                              "packetEncoding": "none" });
        assert!(body(&[vm], "stash").contains("packet-encoding: none"));
    }

    #[test]
    fn p2_mlkem_alias_garbage_and_string_shape() {
        // Snake-case support alias false is honoured everywhere
        // (previously read as the default-on).
        let mut vl = sample_node("VL", "vless", "JP");
        vl.settings = json!({ "uuid": "u1",
                              "support_x25519_mlkem768": false });
        assert!(body(&[vl.clone()], "clash")
            .contains("support-x25519mlkem768: false"));
        assert!(body(&[vl.clone()], "stash")
            .contains("support-x25519mlkem768: false"));
        assert!(body(&[vl.clone()], "surge")
            .contains("cannot express supportX25519Mlkem768=false"));
        assert!(!body(&[vl.clone()], "singbox").contains("\"VL\""));
        assert!(decoded_base64(&[vl])
            .contains("supportX25519Mlkem768=0"));
        // Garbage / conflicting support values skip.
        for settings in [
            json!({ "uuid": "u1", "supportX25519Mlkem768": "maybe" }),
            json!({ "uuid": "u1", "supportX25519Mlkem768": true,
                    "support-x25519mlkem768": false }),
        ] {
            let mut vl = sample_node("VL", "vless", "JP");
            vl.settings = settings;
            for fmt in ["clash", "stash", "surge", "loon", "qx"] {
                let out = body(&[vl.clone()], fmt);
                assert!(out.contains("# VL skipped"), "{fmt}: {out}");
            }
            assert!(!body(&[vl.clone()], "singbox").contains("\"VL\""));
            let decoded = decoded_base64(&[vl]);
            assert!(decoded.contains("# VL skipped"), "{decoded}");
            assert!(!decoded.contains("vless://"), "{decoded}");
        }
        // Padded / punctuated mlkem strings are not client
        // strings; a 1rtt string is.
        for enc in [
            " mlkem768x25519plus.native.0rtt.clientkey ",
            "mlkem768x25519plus.native.0rtt.key!!",
        ] {
            let mut vl = plain_node("VL", "vless");
            vl.settings = json!({ "uuid": "u1", "encryption": enc });
            vl.security = json!({ "type": "none" });
            for fmt in ["clash", "stash", "surge"] {
                let out = body(&[vl.clone()], fmt);
                assert!(out.contains("# VL skipped"), "{enc} {fmt}: {out}");
                assert!(!out.contains("encryption:"), "{enc} {fmt}: {out}");
                assert!(!out.contains("encryption="), "{enc} {fmt}: {out}");
            }
            let decoded = decoded_base64(&[vl]);
            assert!(decoded.contains("# VL skipped"), "{enc}: {decoded}");
        }
        let mut vl = plain_node("VL", "vless");
        vl.settings = json!({ "uuid": "u1",
            "encryption": "mlkem768x25519plus.native.1rtt.clientkey" });
        vl.security = json!({ "type": "none" });
        assert!(body(&[vl], "clash").contains(
            "encryption: mlkem768x25519plus.native.1rtt.clientkey"
        ));
    }



    fn stock_node(protocol: &str, settings: Value, transport: Value, security: Value) -> ShareNode {
        ShareNode {
            id: 1, name: "N".into(), protocol: protocol.into(),
            server: "example.com".into(), port: 443,
            settings, transport, security, extra: json!({}),
            region: String::new(), tags: String::new(), remark: String::new(),
        }
    }

    #[test]
    fn residual_udp443_format_matrix() {
        let n = stock_node(
            "vless",
            json!({"uuid": "u1", "flow": "xtls-rprx-vision-udp443"}),
            json!({"type": "tcp"}),
            json!({"type": "tls", "sni": "cdn.example.com"}),
        );
        for fmt in ["clash", "stash", "qx"] {
            let (body, _) = render_subscription_body(&[n.clone()], fmt, None, None, None);
            assert!(body.contains("skipped"), "{fmt}: {body}");
            assert!(!body.contains("flow: xtls-rprx-vision\n"), "{fmt}: {body}");
        }
        let (body, _) = render_subscription_body(&[n.clone()], "singbox", None, None, None);
        assert!(!body.contains("udp443"), "{body}");
        for fmt in ["surge", "loon"] {
            let (body, _) = render_subscription_body(&[n.clone()], fmt, None, None, None);
            assert!(body.contains("flow=xtls-rprx-vision-udp443"), "{fmt}: {body}");
        }
        let (body, _) = render_subscription_body(&[n], "shadowrocket", None, None, None);
        assert!(body.contains("flow=xtls-rprx-vision-udp443"), "{body}");
    }

    #[test]
    fn residual_mlkem_trojan_vmess_formats() {
        for proto in ["trojan", "vmess"] {
            let settings = if proto == "trojan" {
                json!({"password": "pw", "supportX25519Mlkem768": false})
            } else {
                json!({"uuid": "u1", "cipher": "auto", "supportX25519Mlkem768": false})
            };
            let n = stock_node(
                proto,
                settings,
                json!({"type": "tcp"}),
                json!({"type": "reality", "sni": "cdn.example.com",
                       "publicKey": "pbk1", "shortId": "ab"}),
            );
            for fmt in ["clash", "stash"] {
                let (body, _) = render_subscription_body(&[n.clone()], fmt, None, None, None);
                assert!(
                    body.contains("support-x25519mlkem768: false"),
                    "{proto} {fmt}: {body}"
                );
            }
            for fmt in ["surge", "loon", "qx"] {
                let (body, _) = render_subscription_body(&[n.clone()], fmt, None, None, None);
                assert!(body.contains("skipped"), "{proto} {fmt}: {body}");
            }
            let (body, _) = render_subscription_body(&[n.clone()], "singbox", None, None, None);
            assert!(!body.contains("\"tag\": \"N\""), "{proto} singbox: {body}");
            let (body, _) = render_subscription_body(&[n], "shadowrocket", None, None, None);
            // Trojan carries the query param; vmess carries the
            // JSON field inside its base64 body.
            let back = crate::kernel::share::parse_share_link(body.trim())
                .unwrap_or_else(|| panic!("{proto} reimport: {body}"));
            assert_eq!(
                back.settings["supportX25519Mlkem768"], false,
                "{proto}: {body}"
            );
        }
    }

    #[test]
    fn residual_conflicts_and_pin_skip_all_formats() {
        // SNI conflict skips everywhere with a comment (sing-box
        // silently, JSON has no comments).
        let bad = stock_node(
            "vless",
            json!({"uuid": "u1"}),
            json!({"type": "tcp"}),
            json!({"type": "reality", "sni": "x.example.com",
                   "serverNames": ["a.example.com"], "publicKey": "pbk1"}),
        );
        for fmt in ["clash", "stash", "surge", "loon", "qx", "shadowrocket"] {
            let (body, _) = render_subscription_body(&[bad.clone()], fmt, None, None, None);
            assert!(body.contains("skipped"), "{fmt}: {body}");
        }
        let (body, _) = render_subscription_body(&[bad], "singbox", None, None, None);
        assert!(!body.contains("\"tag\": \"N\""), "{body}");
        // serverNames stock node: first entry is the SNI.
        let ok = stock_node(
            "vless",
            json!({"uuid": "u1"}),
            json!({"type": "tcp"}),
            json!({"type": "reality", "serverNames": ["a.example.com", "b.example.com"],
                   "publicKey": "pbk1"}),
        );
        let (body, _) = render_subscription_body(&[ok], "clash", None, None, None);
        assert!(body.contains("a.example.com"), "{body}");
        // Cert pin on snell: clash/surge/loon skip, not drop.
        let snell = stock_node(
            "snell",
            json!({"password": "pw", "version": 4}),
            json!({"type": "tcp"}),
            json!({"type": "tls", "certFingerprint": "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA"}),
        );
        for fmt in ["clash", "surge", "loon", "qx"] {
            let (body, _) = render_subscription_body(&[snell.clone()], fmt, None, None, None);
            assert!(body.contains("skipped"), "{fmt}: {body}");
        }
    }

    #[test]
    fn residual_stock_protocol_subscription_matrix() {
        // Each stock protocol renders in clash (or skips with a
        // comment) and never vanishes silently.
        let cases = vec![
            stock_node("VLESS", json!({"uuid":"u1"}), json!({"type":"tcp"}),
                json!({"type":"tls","sni":"cdn.example.com"})),
            stock_node("vmess", json!({"uuid":"u1","cipher":"AES-128-GCM"}),
                json!({"type":"tcp"}), json!({"type":"tls","sni":"cdn.example.com"})),
            stock_node("trojan", json!({"password":"pw"}), json!({"type":"tcp"}),
                json!({"type":"tls","sni":"cdn.example.com"})),
            stock_node("ss", json!({"method":"aes-256-gcm","password":"pw"}),
                json!({"type":"tcp"}), json!({"type":"none"})),
            stock_node("hy2", json!({"password":"pw","obfsType":"gecko",
                "geckoPassword":"gp"}), json!({"type":"quic"}),
                json!({"type":"tls","sni":"cdn.example.com"})),
            stock_node("tuic", json!({"uuid":"u1","password":"pw"}),
                json!({"type":"quic"}), json!({"type":"tls","sni":"cdn.example.com"})),
            stock_node("anytls", json!({"password":"pw"}), json!({"type":"tcp"}),
                json!({"type":"tls","sni":"cdn.example.com"})),
            stock_node("snell", json!({"password":"pw","version":"4"}),
                json!({"type":"tcp"}), json!({"type":"none"})),
            stock_node("socks5", json!({"username":"u","password":"pw"}),
                json!({"type":"tcp"}), json!({"type":"none"})),
        ];
        for n in cases {
            let (body, _) = render_subscription_body(&[n.clone()], "clash", None, None, None);
            assert!(
                body.contains("example.com") || body.contains("skipped"),
                "{}: {body}",
                n.protocol
            );
        }
        // VMess cipher case canonicalizes in clash + sing-box.
        let vmess = stock_node(
            "vmess",
            json!({"uuid":"u1","cipher":"AES-128-GCM"}),
            json!({"type":"tcp"}),
            json!({"type":"tls","sni":"cdn.example.com"}),
        );
        let (body, _) = render_subscription_body(&[vmess.clone()], "clash", None, None, None);
        assert!(body.contains("cipher: aes-128-gcm"), "{body}");
        let (body, _) = render_subscription_body(&[vmess], "singbox", None, None, None);
        assert!(body.contains("\"security\": \"aes-128-gcm\""), "{body}");
        // Gecko stock alias renders type+password in clash.
        let hy2 = stock_node(
            "hysteria2",
            json!({"password":"pw","obfsType":"gecko","geckoPassword":"gp"}),
            json!({"type":"quic"}),
            json!({"type":"tls","sni":"cdn.example.com"}),
        );
        let (body, _) = render_subscription_body(&[hy2], "clash", None, None, None);
        assert!(body.contains("obfs: gecko"), "{body}");
        assert!(body.contains("gp"), "{body}");
    }

    fn chain_node(name: &str, role: &str) -> ShareNode {
        let mut n = sample_node(name, "vless", "JP");
        n.extra = json!({ "_chainRole": role, "_original": name });
        n
    }

    #[test]
    fn landing_without_relay_skips_all_formats_never_direct() {
        let nodes = vec![chain_node("LAND", "landing"), chain_node("ORD", "")];
        for fmt in ["clash", "stash", "surge", "loon", "qx", "shadowrocket"] {
            let out = body(&nodes, fmt);
            assert!(out.contains("LAND skipped"), "{fmt}: {out}");
            assert!(!out.contains("name: LAND"), "{fmt}: {out}");
            assert!(!out.contains("LAND ="), "{fmt}: {out}");
            assert!(out.contains("ORD"), "{fmt}: {out}");
        }
        let sb = body(&nodes, "singbox");
        assert!(!sb.contains("\"LAND\""), "{sb}");
        assert!(sb.contains("\"ORD\""), "{sb}");
        let uri = decoded_base64(&nodes);
        assert!(uri.contains("# LAND skipped"), "{uri}");
        assert!(!uri.contains("#LAND"), "{uri}");
        assert!(uri.contains("#ORD"), "{uri}");
    }

    #[test]
    fn landing_stored_dialer_direct_or_ordinary_skips() {
        for target in ["DIRECT", "direct", "PASS", "COMPATIBLE", "ORD"] {
            let mut land = chain_node("LAND", "landing");
            land.settings["dialerProxy"] = json!(target);
            let nodes = vec![land, chain_node("RELAY", "relay"), chain_node("ORD", "")];
            let clash = body(&nodes, "clash");
            assert!(clash.contains("# LAND skipped"), "{target}: {clash}");
            assert!(!clash.contains("name: LAND"), "{target}: {clash}");
            let sb = body(&nodes, "singbox");
            assert!(!sb.contains("\"LAND\""), "{target}: {sb}");
            let surge = body(&nodes, "surge");
            assert!(surge.contains("# LAND skipped"), "{target}: {surge}");
        }
        // Stored dialer naming the relay node itself is honoured.
        let mut land = chain_node("LAND", "landing");
        land.settings["dialerProxy"] = json!("RELAY");
        let nodes = vec![land, chain_node("RELAY", "relay")];
        let clash = body(&nodes, "clash");
        assert!(clash.contains("dialer-proxy: RELAY"), "{clash}");
    }

    #[test]
    fn template_relay_group_unsafe_skips_landing() {
        let nodes = vec![
            chain_node("LAND", "landing"),
            chain_node("RELAY", "relay"),
            chain_node("ORD", ""),
        ];
        for group in [
            "- {name: 中转节点, type: select, proxies: [DIRECT]}",
            "- {name: 中转节点, type: select, proxies: [RELAY, DIRECT]}",
            "- {name: 中转节点, type: select, proxies: [direct]}",
            "- {name: 中转节点, type: select, proxies: [PASS]}",
            "- {name: 中转节点, type: select, proxies: [COMPATIBLE]}",
            "- {name: 中转节点, type: select, proxies: [ORD]}",
            "- {name: 中转节点, type: select, use: [provider1]}",
            "- {name: 中转节点, type: select, include-all: true}",
        ] {
            let content = format!(
                "proxies: []\nproxy-groups:\n  - {{name: 节点选择, type: select, proxies: [LAND, 中转节点, DIRECT]}}\n  {group}\nrules: [MATCH,节点选择]\n"
            );
            let out = apply_template_pipeline(
                "clash", &content, &nodes, None, None, None, "{}", None,
            )
            .unwrap();
            assert!(out.contains("# LAND skipped"), "{group}: {out}");
            assert!(!out.contains("name: LAND"), "{group}: {out}");
        }
        // Safe template relay group: landing dials it.
        let content = "proxies: []\nproxy-groups:\n  - {name: 节点选择, type: select, proxies: [LAND, 中转节点, DIRECT]}\n  - {name: 中转节点, type: select, proxies: [RELAY]}\nrules: [MATCH,节点选择]\n";
        let out = apply_template_pipeline(
            "clash", content, &nodes, None, None, None, "{}", None,
        )
        .unwrap();
        assert!(out.contains("name: LAND"), "{out}");
        assert!(out.contains("dialer-proxy: 中转节点"), "{out}");
        // sing-box / Surge counterparts.
        let sb_content = r#"{"outbounds":[{"type":"selector","tag":"节点选择","outbounds":["LAND","中转节点","direct"]},{"type":"selector","tag":"中转节点","outbounds":["direct"]},{"type":"direct","tag":"direct"}],"route":{"final":"节点选择"}}"#;
        let out = apply_template_pipeline(
            "singbox", sb_content, &nodes, None, None, None, "{}", None,
        )
        .unwrap();
        assert!(!out.contains("\"LAND\""), "{out}");
        let surge_content = "[Proxy]\nold = ss, 127.0.0.1, 1, encrypt-method=aes-256-gcm, password=<redacted>\n\n[Proxy Group]\n节点选择 = select, LAND, 中转节点, DIRECT\n中转节点 = select, DIRECT\n\n[Rule]\nFINAL,节点选择\n";
        let out = apply_template_pipeline(
            "surge", surge_content, &nodes, None, None, None, "{}", None,
        )
        .unwrap();
        assert!(out.contains("# LAND skipped"), "{out}");
        assert!(!out.contains("LAND = vless"), "{out}");
    }

    #[test]
    fn security_layer_gate_skips_misplaced_tls_reality_unknown() {
        let cases: Vec<(&str, Value, Value)> = vec![
            // (protocol, settings, security)
            ("vless", json!({"uuid": "u1"}), json!({"type": "bogus"})),
            ("vless", json!({"uuid": "u1"}), json!({"type": 42})),
            ("hysteria2", json!({"password": "p1"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("tuic", json!({"uuid": "u1", "password": "p1"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("anytls", json!({"password": "p1"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("shadowsocks", json!({"method": "aes-256-gcm", "password": "p1"}),
             json!({"type": "tls", "sni": "cdn.example.com"})),
            ("snell", json!({"password": "p1", "snellVersion": 5}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("mieru", json!({"username": "a", "password": "p1"}),
             json!({"type": "tls", "sni": "cdn.example.com"})),
            ("socks", json!({"username": "a", "password": "p1"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("http", json!({"username": "a", "password": "p1"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("wireguard",
             json!({"peerPrivateKey": "CK", "publicKey": "SK"}),
             json!({"type": "tls", "sni": "cdn.example.com"})),
        ];
        for (proto, settings, security) in cases {
            let mut n = sample_node("SEC", proto, "JP");
            n.settings = settings;
            n.security = security;
            if matches!(proto, "hysteria2" | "tuic") {
                n.transport = json!({ "type": "quic" });
            }
            let clash = body(&[n.clone()], "clash");
            assert!(clash.contains("# SEC skipped"), "{proto}: {clash}");
            assert!(!clash.contains("name: SEC"), "{proto}: {clash}");
            let sb = body(&[n.clone()], "singbox");
            assert!(!sb.contains("\"SEC\""), "{proto}: {sb}");
            for fmt in ["surge", "loon", "qx"] {
                let out = body(&[n.clone()], fmt);
                assert!(out.contains("# SEC skipped"), "{proto} {fmt}: {out}");
            }
            let uri = decoded_base64(&[n]);
            assert!(uri.contains("# SEC skipped"), "{proto}: {uri}");
        }
    }

    #[test]
    fn ech_query_only_and_wrapper_forms_gate() {
        // Query-only ECH: emitted where ech is spelled, skipped
        // where it is not (never stripped).
        let mut n = sample_node("ECH", "vless", "JP");
        n.settings = json!({ "uuid": "u1" });
        n.security = json!({
            "type": "tls", "sni": "cdn.example.com",
            "ech": { "enabled": true, "query_server_name": "ech.example.com" }
        });
        let clash = body(&[n.clone()], "clash");
        assert!(clash.contains("query-server-name: ech.example.com"), "{clash}");
        let sb = body(&[n.clone()], "singbox");
        assert!(sb.contains("ech.example.com"), "{sb}");
        for fmt in ["surge", "loon", "qx"] {
            let out = body(&[n.clone()], fmt);
            assert!(out.contains("# ECH skipped"), "{fmt}: {out}");
        }
        assert!(decoded_base64(&[n.clone()]).contains("# ECH skipped"));
        // ECH on ss: no ech arm anywhere.
        let mut ss = sample_node("SSECH", "shadowsocks", "JP");
        ss.settings = json!({ "method": "aes-256-gcm", "password": "p1" });
        ss.security = json!({
            "type": "none",
            "ech": { "enabled": true, "config": "ECHCONFIG" }
        });
        assert!(body(&[ss.clone()], "clash").contains("# SSECH skipped"));
        assert!(!body(&[ss], "singbox").contains("\"SSECH\""));
        // restls empty password / malformed jls skip; disabled
        // restls is a clean plain node.
        let mut r = sample_node("RL", "vless", "JP");
        r.settings = json!({ "uuid": "u1" });
        r.security = json!({
            "type": "tls", "sni": "cdn.example.com",
            "restls": { "password": "" }
        });
        assert!(body(&[r.clone()], "clash").contains("# RL skipped"));
        r.security["restls"] = json!({ "enabled": false, "password": "rpw" });
        let clash = body(&[r.clone()], "clash");
        assert!(clash.contains("name: RL"), "{clash}");
        assert!(!clash.contains("restls-opts"), "{clash}");
        r.security = json!({
            "type": "tls", "sni": "cdn.example.com", "jls": "garbage"
        });
        assert!(body(&[r], "clash").contains("# RL skipped"));
        // trojan ss_opts alias emits in mihomo, skips in Surge.
        let mut tj = sample_node("TJ", "trojan", "JP");
        tj.settings = json!({
            "password": "p1",
            "ss_opts": { "enabled": true, "method": "aes-128-gcm", "password": "sspw" }
        });
        tj.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        assert!(body(&[tj.clone()], "clash").contains("ss-opts:"));
        assert!(body(&[tj], "surge").contains("# TJ skipped"));
        // naive echOpts alias reaches the sing-box tls block.
        let mut nv = sample_node("NV", "naive", "JP");
        nv.settings = json!({ "username": "a", "password": "p1" });
        nv.security = json!({
            "type": "tls", "sni": "cdn.example.com",
            "echOpts": { "enabled": true, "config": "ECHCONFIG" }
        });
        let sb = body(&[nv], "singbox");
        assert!(sb.contains("ECHCONFIG"), "{sb}");
    }

    #[test]
    fn empty_credential_and_unknown_protocol_skip() {
        let cases: Vec<(&str, Value, Value)> = vec![
            ("vless", json!({"uuid": ""}), json!({"type": "tls", "sni": "cdn.example.com"})),
            ("vmess", json!({"uuid": "", "cipher": "auto"}), json!({"type": "tls", "sni": "cdn.example.com"})),
            ("tuic", json!({"uuid": "", "password": "p1"}), json!({"type": "tls", "sni": "cdn.example.com"})),
            ("trojan", json!({"password": ""}), json!({"type": "tls", "sni": "cdn.example.com"})),
            ("shadowsocks", json!({"method": "aes-256-gcm", "password": ""}), json!({"type": "none"})),
            ("hysteria2", json!({"password": ""}), json!({"type": "tls", "sni": "cdn.example.com"})),
            ("anytls", json!({"password": ""}), json!({"type": "tls", "sni": "cdn.example.com"})),
            ("snell", json!({"password": "", "snellVersion": 5}), json!({"type": "none"})),
            ("mieru", json!({"username": "a", "password": ""}), json!({"type": "none"})),
            ("bogusproto", json!({"password": "p1"}), json!({"type": "none"})),
        ];
        for (proto, settings, security) in cases {
            let mut n = sample_node("EMPTY", proto, "JP");
            n.settings = settings;
            n.security = security;
            if matches!(proto, "hysteria2" | "tuic") {
                n.transport = json!({ "type": "quic" });
            }
            let clash = body(&[n.clone()], "clash");
            assert!(clash.contains("# EMPTY skipped"), "{proto}: {clash}");
            assert!(!clash.contains("name: EMPTY"), "{proto}: {clash}");
            assert!(!body(&[n.clone()], "singbox").contains("\"EMPTY\""), "{proto}");
            assert!(decoded_base64(&[n]).contains("# EMPTY skipped"), "{proto}");
        }
        // socks/http without authentication are legitimate.
        for proto in ["socks", "http"] {
            let mut n = sample_node("NOAUTH", proto, "JP");
            n.settings = json!({ "username": "", "password": "" });
            n.security = json!({ "type": "none" });
            let clash = body(&[n], "clash");
            assert!(clash.contains("name: NOAUTH"), "{proto}: {clash}");
        }
        // External ss orphan multiplexOpts skips; native stays.
        let mut ss = sample_node("ORPHAN", "shadowsocks", "JP");
        ss.settings = json!({
            "method": "aes-256-gcm", "password": "p1",
            "multiplexOpts": { "protocol": "yamux" }
        });
        ss.security = json!({ "type": "none" });
        assert!(body(&[ss.clone()], "clash").contains("name: ORPHAN"));
        ss.extra = json!({ "_external": true });
        let clash = body(&[ss], "clash");
        assert!(clash.contains("# ORPHAN skipped"), "{clash}");
    }

    #[test]
    fn p2_dialer_whitelist_groups_must_be_emitted() {
        // Relay-only set + rules on: chain rendering is off, so
        // no 中转节点 group is emitted; a stored dialer naming
        // it must skip, not point at a missing group.
        let mut relay = plain_node("Relay", "trojan");
        relay.extra = json!({ "_chainRole": "relay" });
        let mut a = plain_node("A", "trojan");
        a.settings["dialerProxy"] = json!("中转节点");
        let opts = r#"{"rules":true,"ruleGroups":["ai"]}"#;
        for fmt in ["clash", "singbox", "surge"] {
            let (out, _) = render_subscription_body_pipeline(
                &[relay.clone(), a.clone()], fmt, None, None, None, opts, None,
            );
            assert!(!out.contains("dialer-proxy: 中转节点"), "{fmt}: {out}");
            assert!(!out.contains("\"detour\": \"中转节点\""), "{fmt}: {out}");
            assert!(!out.contains("underlying-proxy=中转节点"), "{fmt}: {out}");
            if fmt != "singbox" {
                assert!(out.contains("# A skipped"), "{fmt}: {out}");
            }
        }
        // Landing+relay: chain on, group emitted, dialer kept.
        let mut landing = plain_node("Landing", "trojan");
        landing.extra = json!({ "_chainRole": "landing" });
        let (out, _) = render_subscription_body_pipeline(
            &[relay, landing], "clash", None, None, None, opts, None,
        );
        assert!(out.contains("dialer-proxy: 中转节点"), "{out}");
        assert!(out.contains("name: 中转节点"), "{out}");
    }

    #[test]
    fn p2_fingerprint_wg_dns_extra_headers_skip_in_subscriptions() {
        // Fingerprint conflict skips with comment; canonical
        // none over stale fp emits without fingerprint.
        let mut vl = plain_node("VL", "vless");
        vl.security = json!({ "type": "tls", "sni": "a.example.com",
            "fingerprint": "chrome", "fp": "firefox" });
        assert!(body(&[vl.clone()], "clash").contains("# VL skipped"));
        vl.security = json!({ "type": "tls", "sni": "a.example.com",
            "fingerprint": "none", "fp": "chrome" });
        let clash = body(&[vl], "clash");
        assert!(clash.contains("name: VL"), "{clash}");
        assert!(!clash.contains("client-fingerprint"), "{clash}");
        // WG dns garbage/conflict skips in clash + text formats.
        let mut wg = plain_node("WG", "wireguard");
        wg.settings = json!({ "peerPrivateKey": "CLIENTKEY=", "publicKey": "SERVERKEY=",
            "peerAddress": "10.0.0.2/32", "dns": ["1.1.1.1"], "dnsServers": ["8.8.8.8"] });
        wg.security = json!({ "type": "none" });
        for fmt in ["clash", "surge", "loon"] {
            let out = body(&[wg.clone()], fmt);
            assert!(out.contains("# WG skipped: wireguard dns invalid"), "{fmt}: {out}");
        }
        // Naive extraHeaders conflict skips in stash/sing-box.
        let mut nv = plain_node("NV", "naive");
        nv.settings = json!({ "username": "u", "password": "p1",
            "extraHeaders": { "X-Test": "1" }, "extra_headers": { "X-Test": "2" } });
        assert!(body(&[nv.clone()], "stash").contains("# NV skipped"));
        assert!(!body(&[nv], "singbox").contains("\"NV\""));
    }

    #[test]
    fn singbox_shadowsocks_uses_ietf_chacha20_name() {
        let mut ss1 = plain_node("SS-ChaCha", "shadowsocks");
        ss1.settings = json!({ "method": "chacha20-poly1305", "password": "pw1" });
        ss1.security = json!({ "type": "none" });
        let mut ss2 = plain_node("SS-XChaCha", "shadowsocks");
        ss2.settings = json!({ "method": "xchacha20-poly1305", "password": "pw2" });
        ss2.security = json!({ "type": "none" });

        let sb = body(&[ss1.clone(), ss2.clone()], "singbox");
        let parsed: Value = serde_json::from_str(&sb).unwrap();
        let outs = parsed["outbounds"].as_array().unwrap();
        let find_method = |tag: &str| {
            outs.iter()
                .find(|o| o["tag"] == tag)
                .and_then(|o| o["method"].as_str())
                .unwrap()
                .to_string()
        };
        assert_eq!(find_method("SS-ChaCha"), "chacha20-ietf-poly1305");
        assert_eq!(find_method("SS-XChaCha"), "xchacha20-ietf-poly1305");
    }
    #[test]
    fn cert_pin_kinds_per_format() {
        let whole = "aa".repeat(32);
        let spki = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let mk = |security: Value| {
            let mut n = plain_node("TJ", "trojan");
            n.security = security;
            n
        };
        let base = json!({ "type": "tls", "sni": "cdn.example.com" });
        // Whole-certificate only: mihomo/Surge carry it, sing-box
        // skips instead of re-encoding it as an SPKI pin.
        let mut sec = base.clone();
        sec["certFingerprint"] = json!(whole);
        let n = mk(sec);
        assert!(body(&[n.clone()], "clash").contains(&format!("fingerprint: {whole}")));
        assert!(body(&[n.clone()], "surge")
            .contains(&format!("server-cert-fingerprint-sha256={whole}")));
        assert!(!body(&[n], "singbox").contains("\"TJ\""));
        // SPKI only: sing-box/Loon carry it, whole-cert formats
        // skip with a comment.
        let mut sec = base.clone();
        sec["certPublicKeyFingerprint"] = json!(spki);
        let n = mk(sec);
        let doc: Value = serde_json::from_str(&body(&[n.clone()], "singbox")).unwrap();
        let tj = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "TJ").unwrap();
        assert_eq!(
            tj["tls"]["certificate_public_key_sha256"][0],
            "ABEiM0RVZneImaq7zN3u/wARIjNEVWZ3iJmqu8zd7v8="
        );
        assert!(body(&[n.clone()], "loon").contains("tls-pubkey-sha256="));
        for fmt in ["clash", "surge"] {
            let out = body(&[n.clone()], fmt);
            assert!(out.contains("# TJ skipped"), "{fmt}: {out}");
        }
        // QX spells the SPKI pin (tls-pubkey-sha256).
        assert!(body(&[n.clone()], "qx").contains("tls-pubkey-sha256="));
        assert!(decoded_base64(&[n]).contains("# TJ skipped"));
        // Stock self-signed node (PEM, no pin fields): both pins
        // derive from the certificate.
        let generated =
            crate::kernel::self_cert::generate_self_signed_tls_cert("cdn.example.com");
        let mut sec = base.clone();
        sec["certMode"] = json!("self");
        sec["selfCertPem"] = json!(generated.cert_pem);
        let n = mk(sec);
        let doc: Value = serde_json::from_str(&body(&[n.clone()], "singbox")).unwrap();
        let tj = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "TJ").unwrap();
        let pin = tj["tls"]["certificate_public_key_sha256"][0].as_str().unwrap();
        assert_eq!(
            canonical_cert_pin_hex(pin).as_deref(),
            Some(generated.spki_sha256_hex.as_str())
        );
        assert!(body(&[n], "clash")
            .contains(&format!("fingerprint: {}", generated.sha256_hex)));
    }

    #[test]
    fn surge_ech_hy2_alpn_and_fingerprint_mapping() {
        let mut tj = plain_node("TJ", "trojan");
        tj.security["fingerprint"] = json!("chrome");
        tj.security["ech"] = json!({ "enabled": true, "config": "QUJD" });
        let surge = body(&[tj.clone()], "surge");
        assert!(surge.contains("client-fingerprint=chromium-155"), "{surge}");
        assert!(surge.contains("ech-config=QUJD"), "{surge}");
        // Query-only ECH still skips in Surge (no DNS discovery),
        // and ECH skips in Loon/QX even with a config.
        tj.security["ech"] = json!({ "enabled": true, "queryServerName": "ech.example.com" });
        assert!(body(&[tj.clone()], "surge").contains("# TJ skipped"));
        tj.security["ech"] = json!({ "enabled": true, "config": "QUJD" });
        for fmt in ["loon", "qx"] {
            assert!(body(&[tj.clone()], fmt).contains("# TJ skipped"), "{fmt}");
        }
        // Hy2 carries alpn (stored, else the h3 default) and no
        // client-fingerprint (QUIC ignores it).
        let mut hy = plain_node("HY", "hysteria2");
        hy.settings = json!({ "password": "pw" });
        hy.transport = json!({ "type": "quic" });
        let surge = body(&[hy.clone()], "surge");
        assert!(surge.contains("alpn=h3"), "{surge}");
        assert!(!surge.contains("client-fingerprint"), "{surge}");
        hy.security["alpn"] = json!(["h3", "h2"]);
        assert!(body(&[hy], "surge").contains("h3,h2"));
    }

    #[test]
    fn singbox_multiplex_unsupported_protocols_skip() {
        for proto in ["anytls", "socks", "http"] {
            let mut n = plain_node("MX", proto);
            n.settings = json!({
                "username": "u", "password": "pw",
                "multiplex": true,
                "multiplexOpts": { "protocol": "yamux" }
            });
            let out = body(&[n], "singbox");
            assert!(!out.contains("\"MX\""), "{proto}: {out}");
        }
        let mut vl = plain_node("MX", "vless");
        vl.settings = json!({
            "uuid": "u1", "multiplex": true,
            "multiplexOpts": { "protocol": "yamux" }
        });
        let doc: Value = serde_json::from_str(&body(&[vl], "singbox")).unwrap();
        let out = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "MX").unwrap();
        assert_eq!(out["multiplex"]["enabled"], true, "{out}");
    }

    #[test]
    fn singbox_shadowtls_helper_tag_deduped() {
        let mut ss = plain_node("X", "shadowsocks");
        ss.settings = json!({ "method": "aes-256-gcm", "password": "pw" });
        ss.security = json!({
            "type": "shadowtls", "sni": "www.example.com",
            "shadowTlsHandshakeHost": "handshake.example.com",
            "shadowTlsPassword": "stlspw", "shadowTlsVersion": 3
        });
        let other = plain_node("X-shadowtls", "trojan");
        let doc: Value =
            serde_json::from_str(&body(&[ss, other], "singbox")).unwrap();
        let tags: Vec<&str> = doc["outbounds"].as_array().unwrap()
            .iter().filter_map(|o| o["tag"].as_str()).collect();
        let mut unique = tags.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(tags.len(), unique.len(), "{tags:?}");
        let ss_out = doc["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "X").unwrap();
        let detour = ss_out["detour"].as_str().unwrap();
        assert!(tags.contains(&detour), "{tags:?}");
        assert_ne!(detour, "X-shadowtls");
    }

    #[test]
    fn reality_spx_non_default_skips_text_and_yaml_formats() {
        let mut vl = sample_node("VL", "vless", "JP");
        vl.security["spiderX"] = json!("/spx-path");
        for fmt in ["clash", "singbox", "surge", "loon", "qx"] {
            let out = body(&[vl.clone()], fmt);
            if fmt == "singbox" {
                assert!(!out.contains("\"VL\""), "{fmt}: {out}");
            } else {
                assert!(out.contains("# VL skipped"), "{fmt}: {out}");
            }
        }
        // Share links carry spx; the default does not skip.
        assert!(decoded_base64(&[vl.clone()]).contains("spx="));
        vl.security["spiderX"] = json!("/");
        assert!(body(&[vl], "clash").contains("name: VL"));
    }

    #[test]
    fn grpc_kebab_user_agent_and_wg_missing_keys_comment() {
        let mut vl = plain_node("VL", "vless");
        vl.transport = json!({
            "type": "grpc", "serviceName": "svc",
            "grpc-user-agent": "grpc-go/1.0"
        });
        let yaml = body(&[vl], "clash");
        assert!(yaml.contains("grpc-user-agent: grpc-go/1.0"), "{yaml}");
        let mut wg = plain_node("WG", "wireguard");
        wg.settings = json!({});
        wg.security = json!({ "type": "none" });
        wg.transport = json!({ "type": "udp" });
        let yaml = body(&[wg], "clash");
        assert!(
            yaml.contains("# WG skipped: wireguard keys missing"),
            "{yaml}"
        );
    }

    // ---- 2026-12-30 subscription audit regression batch ----

    #[test]
    fn audit_singbox_domain_resolver_and_pure_dns() {
        let mut vl = plain_node("VL", "vless");
        vl.settings["dnsStrategy"] = json!("prefer_ipv6");
        let out = body(&[vl], "singbox");
        assert!(out.contains("\"domain_resolver\""), "{out}");
        assert!(out.contains("\"strategy\": \"prefer_ipv6\""), "{out}");
        assert!(!out.contains("domain_strategy"), "{out}");
        // Pure-node mode carries minimal DNS + default resolver.
        assert!(out.contains("\"default_domain_resolver\": \"local\""), "{out}");
        assert!(out.contains("\"tag\": \"local\""), "{out}");
        // detour present: resolver not emitted (would be ignored).
        let mut vl2 = plain_node("VL2", "vless");
        vl2.settings["dnsStrategy"] = json!("prefer_ipv6");
        vl2.settings["detour"] = json!("VL");
        let out2 = body(&[vl2], "singbox");
        assert!(!out2.contains("\"strategy\": \"prefer_ipv6\""), "{out2}");
    }

    #[test]
    fn audit_singbox_http_client_rule_set() {
        let vl = plain_node("VL", "vless");
        let opts = json!({"rules": true, "ruleGroups": ["cn"]}).to_string();
        let (out, _) = render_subscription_body_pipeline(&[vl], "singbox", None, None, None, &opts, None);
        assert!(!out.contains("download_detour"), "{out}");
        assert!(out.contains("http_clients"), "{out}");
        assert!(out.contains("rule-set-download"), "{out}");
    }

    #[test]
    fn audit_mihomo_ss_restls_plugin_and_socks_skip() {
        let mut ss = plain_node("SS", "shadowsocks");
        ss.settings = json!({"method": "aes-256-gcm", "password": "p1"});
        ss.security = json!({
            "type": "none", "sni": "cdn.example.com",
            "restls": {"password": "rp", "script": "250?100<1,350~100"}
        });
        let yaml = body(&[ss], "clash");
        assert!(yaml.contains("plugin: restls"), "{yaml}");
        assert!(yaml.contains("restls-script:"), "{yaml}");
        assert!(!yaml.contains("restls-opts"), "{yaml}");
        let mut socks = plain_node("SK", "socks");
        socks.security = json!({"type": "tls", "sni": "other.example.com"});
        let yaml = body(&[socks], "clash");
        assert!(yaml.contains("# SK skipped"), "{yaml}");
    }

    #[test]
    fn audit_mihomo_naive_arm_and_version_gate() {
        let mut naive = plain_node("NV", "naive");
        naive.settings = json!({"username": "u", "password": "p", "protocol": "quic"});
        naive.security = json!({"type": "tls", "sni": "cdn.example.com"});
        let yaml = body(&[naive.clone()], "clash");
        assert!(yaml.contains("type: naive"), "{yaml}");
        assert!(yaml.contains("protocol: quic"), "{yaml}");
        let opts = json!({"clientVersions": {"mihomo": "1.19.0"}}).to_string();
        let (yaml, _) = render_subscription_body_pipeline(&[naive], "clash", None, None, None, &opts, None);
        assert!(yaml.contains("# NV skipped"), "{yaml}");
        assert!(yaml.contains("1.19.36"), "{yaml}");
    }

    #[test]
    fn audit_qx_reality_and_trojan_forms() {
        let mut vl = sample_node("VL", "vless", "JP");
        vl.security["realityPublicKey"] = json!("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        vl.transport = json!({"type": "tcp"});
        let qx = body(&[vl], "qx");
        assert!(qx.contains("obfs=over-tls"), "{qx}");
        assert!(qx.contains("obfs-host=cdn.example.com"), "{qx}");
        assert!(qx.contains("reality-base64-pubkey=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="), "{qx}");
        assert!(qx.contains("reality-hex-shortid=abcd"), "{qx}");
        let mut tj = plain_node("TJ", "trojan");
        let qx = body(&[tj.clone()], "qx");
        assert!(qx.contains("over-tls=true"), "{qx}");
        assert!(qx.contains("tls-host=cdn.example.com"), "{qx}");
        tj.transport = json!({"type": "ws", "path": "/ws", "host": "cdn.example.com"});
        let qx = body(&[tj], "qx");
        assert!(qx.contains("obfs=wss"), "{qx}");
        assert!(!qx.contains("over-tls=true"), "{qx}");
    }

    #[test]
    fn audit_qx_snell_skip_mieru_emit_and_pin_keys() {
        let mut snell = plain_node("SN", "snell");
        snell.settings = json!({"password": "p", "snellVersion": 4});
        snell.security = json!({"type": "none"});
        let qx = body(&[snell], "qx");
        assert!(qx.contains("# SN skipped"), "{qx}");
        let mut mieru = plain_node("MI", "mieru");
        mieru.settings = json!({"username": "u", "password": "p"});
        mieru.security = json!({"type": "none"});
        let qx = body(&[mieru], "qx");
        assert!(qx.contains("mieru="), "{qx}");
        assert!(qx.contains("udp-relay=true"), "{qx}");
    }

    #[test]
    fn audit_loon_snell_gate_https_and_ss_whitelist() {
        let mut snell = plain_node("SN", "snell");
        snell.settings = json!({"password": "p", "snellVersion": 3});
        snell.security = json!({"type": "none"});
        let loon = body(&[snell], "loon");
        assert!(loon.contains("# SN skipped"), "{loon}");
        let mut http = plain_node("HT", "http");
        http.settings = json!({"username": "u", "password": "p"});
        let loon = body(&[http], "loon");
        assert!(loon.contains("https,"), "{loon}");
        let mut ss = plain_node("SS", "shadowsocks");
        ss.settings = json!({"method": "rc4-md5", "password": "p"});
        ss.security = json!({"type": "none"});
        for fmt in ["surge", "loon", "qx"] {
            let out = body(&[ss.clone()], fmt);
            assert!(out.contains("# SS skipped"), "{fmt}: {out}");
        }
        ss.settings["method"] = json!("chacha20-ietf-poly1305");
        let surge = body(&[ss], "surge");
        assert!(surge.contains("encrypt-method=chacha20-ietf-poly1305"), "{surge}");
    }

    #[test]
    fn audit_surge_vless_grpc_xhttp() {
        let mut vl = plain_node("VL", "vless");
        vl.transport = json!({"type": "grpc", "serviceName": "svc"});
        let surge = body(&[vl.clone()], "surge");
        assert!(surge.contains("grpc=true"), "{surge}");
        vl.transport = json!({"type": "xhttp", "path": "/x", "host": "h.example.com", "mode": "stream-one"});
        let surge = body(&[vl], "surge");
        assert!(surge.contains("xhttp=true"), "{surge}");
        assert!(surge.contains("xhttp-mode=stream-one"), "{surge}");
    }

    #[test]
    fn audit_rename_regex_slash_form_and_flags() {
        let mut nodes = vec![sample_node("HK-01", "vless", "HK")];
        let opts = json!({"rename": "/^HK-(\\d+)$/i => HongKong $1"}).to_string();
        apply_node_options(&mut nodes, &opts).unwrap();
        assert_eq!(nodes[0].name, "HongKong 01");
        // Bounded expansion: pathological $0 repeat stays capped.
        let mut nodes = vec![sample_node(&"A".repeat(200), "vless", "HK")];
        let opts = json!({"rename": format!("/A+/ => {}", "$0".repeat(500))}).to_string();
        apply_node_options(&mut nodes, &opts).unwrap();
        assert!(nodes[0].name.len() <= MAX_NODE_NAME_BYTES);
    }

    #[test]
    fn audit_region_word_boundary_and_code_prefix() {
        assert!(region_info("", "Turkey-01").is_none()
            || region_info("", "Turkey-01").unwrap().0 != "HK");
        let (code, _, _) = region_info("HK-01", "").unwrap();
        assert_eq!(code, "HK");
    }

    #[test]
    fn audit_options_schema_and_legacy_migration() {
        assert!(validate_subscription_options(
            &json!({"regions": "HK"}).to_string()
        ).is_err());
        assert!(validate_subscription_options(
            &json!({"lines": "bogus"}).to_string()
        ).is_err());
        assert!(validate_subscription_options(
            &json!({"chainLandingSources": ["3"]}).to_string()
        ).is_ok());
        assert!(validate_subscription_options(
            &json!({"clientVersions": {"mihomo": "1.19.36"}}).to_string()
        ).is_ok());
        assert!(validate_subscription_options(
            &json!({"clientVersions": {"mihomo": 3}}).to_string()
        ).is_err());
    }

    #[test]
    fn audit_singbox_template_non_object_no_panic() {
        let vl = plain_node("VL", "vless");
        let (out, _) = render_subscription_body(
            &[vl], "singbox", Some("[1,2,3]"), None, None,
        );
        assert!(!out.is_empty());
        assert!(summarize_template("singbox", "[1,2,3]", &[]).is_err());
        assert!(summarize_template("clash", "proxies: []\nproxy-groups:\n  - {name: A, type: select}\n  - {name: A, type: select}\n", &[]).is_err());
    }

    #[test]
    fn audit_builder_noncn_final_and_rule_validation() {
        let cfg = json!({
            "preset": "custom",
            "groups": [{"name": "G", "type": "select"}],
            "rules": [
                {"type": "category", "value": "noncn", "target": "G"},
                {"type": "category", "value": "cn", "target": "DIRECT"}
            ]
        });
        let clash = builder_to_content("clash", &cfg).unwrap();
        assert!(clash.contains("MATCH,国外代理"), "{clash}");
        let mut cfg2 = cfg.clone();
        cfg2["serviceGroups"] = json!(false);
        let clash = builder_to_content("clash", &cfg2).unwrap();
        assert!(clash.contains("MATCH,G"), "{clash}");
        let bad = json!({
            "preset": "custom",
            "groups": [{"name": "G", "type": "select"}],
            "rules": [{"type": "category", "value": "nope", "target": "G"}]
        });
        assert!(builder_to_content("clash", &bad).is_err());
    }

    #[test]
    fn audit_uri_dedupe_names() {
        let a = plain_node("Dup", "trojan");
        let b = plain_node("Dup", "trojan");
        let text = decoded_base64(&[a, b]);
        assert!(text.contains("#Dup\n") || text.contains("#Dup\r"), "{text}");
        assert!(text.contains("Dup%20%232") || text.contains("Dup #2"), "{text}");
    }

    #[test]
    fn audit_preview_format_report_matches_render() {
        let mut snell = plain_node("SN", "snell");
        snell.settings = json!({"password": "p", "snellVersion": 4});
        snell.security = json!({"type": "none"});
        let report = preview_format_report(&[snell], "{}");
        let qx = report["qx"].clone();
        assert_eq!(qx["emitted"].as_array().unwrap().len(), 0);
        assert_eq!(qx["skipped"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn audit_stash_dialer_proxy_chain() {
        let mut landing = plain_node("LAND", "trojan");
        landing.extra = json!({"_chainRole": "landing"});
        let mut relay = plain_node("RELAY", "trojan");
        relay.extra = json!({"_chainRole": "relay"});
        let yaml = body(&[landing, relay], "stash");
        assert!(yaml.contains("dialer-proxy: 中转节点"), "{yaml}");
    }

    #[test]
    fn audit_transport_headers_mihomo_and_singbox() {
        let mut vl = plain_node("VL", "vless");
        vl.transport = json!({
            "type": "http", "path": "/h", "host": "h.example.com",
            "headers": {"X-Custom": "v1", "Host": "h.example.com"}
        });
        let yaml = body(&[vl.clone()], "clash");
        assert!(yaml.contains("X-Custom"), "{yaml}");
        let out = body(&[vl], "singbox");
        assert!(out.contains("X-Custom"), "{out}");
    }

    #[test]
    fn audit_garbage_pin_skipped() {
        let mut tj = plain_node("TJ", "trojan");
        tj.security["certFingerprint"] = json!("not-a-pin");
        let yaml = body(&[tj], "clash");
        assert!(yaml.contains("# TJ skipped"), "{yaml}");
    }

}
