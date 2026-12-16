use crate::kernel::share::{build_share_uri, effective_client_password, ShareNode};
use base64::{engine::general_purpose, Engine as _};
use regex::{Regex, RegexBuilder};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub fn detect_client_format(user_agent: &str, explicit_format: &str) -> &'static str {
    let f = explicit_format.trim().to_ascii_lowercase();
    match f.as_str() {
        "clash" | "mihomo" | "stash" | "meta" => return "clash",
        "singbox" | "sing-box" | "sb" => return "singbox",
        "surge" => return "surge",
        "shadowrocket" | "sr" => return "base64",
        "loon" => return "loon",
        "qx" | "quantumultx" => return "qx",
        "base64" | "v2ray" | "uri" => return "base64",
        _ => {}
    }

    let ua = user_agent.to_ascii_lowercase();
    if ua.contains("clash") || ua.contains("mihomo") || ua.contains("stash") {
        "clash"
    } else if ua.contains("sing-box") || ua.contains("sfa") || ua.contains("sfi") {
        "singbox"
    } else if ua.contains("surge") {
        "surge"
    } else if ua.contains("loon") {
        "loon"
    } else if ua.contains("quantumult") {
        "qx"
    } else {
        "base64"
    }
}

pub fn collect_subscription_nodes(
    conn: &Connection,
    group_ids_csv: &str,
    source_all: bool,
    inbound_ids_csv: &str,
    source_ids_csv: &str,
    options_json: &str,
) -> Vec<ShareNode> {
    let mut all_nodes = Vec::new();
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
                apply_node_options(&mut gnodes, &g_opts);
                all_nodes.extend(gnodes);
            }
        }
    } else {
        all_nodes = fetch_nodes_by_selector(conn, source_all, inbound_ids_csv, source_ids_csv);
    }

    apply_node_options(&mut all_nodes, options_json);
    all_nodes
}

/// One relay entry for an inbound: the forward's entry host/port that
/// clients connect to instead of the inbound's own address.
struct RelayEntry {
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
        "SELECT r.inbound_id, r.name, r.share_host, COALESCE(f.name, ''),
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
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
        ))
    }) {
        for (inbound_id, name, share_host, fwd_name, port, server_ip, server_ip_v4, region) in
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
                name,
                host,
                port,
                region,
            });
        }
    }
    map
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
        "SELECT ib.id, ib.name, ib.protocol, COALESCE(NULLIF(ib.share_host, ''), n.server_ip, ''),
                CASE WHEN ib.share_port > 0 THEN ib.share_port ELSE ib.port END,
                ib.settings, ib.transport, ib.security, ib.extra, n.region, ib.tags, ib.remark, ib.source_id,
                ib.relay_only, ib.accept_proxy_protocol
         FROM node_inbound ib
         LEFT JOIN node n ON n.id = ib.node_id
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
        ))
    }) {
        for (id, name, protocol, server, port, settings_s, transport_s, security_s, extra_s, region, tags, remark, src_id, relay_only, accept_proxy_protocol) in rows.flatten() {
            if !source_all && !wanted_ibs.contains(&id) && (src_id == 0 || !wanted_srcs.contains(&src_id)) {
                continue;
            }
            let extra: Value = serde_json::from_str(&extra_s).unwrap_or_else(|_| json!({}));
            let base = ShareNode {
                id,
                name: name.clone(),
                protocol,
                server: String::new(),
                port: 0,
                settings: serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({})),
                transport: serde_json::from_str(&transport_s).unwrap_or_else(|_| json!({})),
                security: serde_json::from_str(&security_s).unwrap_or_else(|_| json!({})),
                extra: extra.clone(),
                region: region.clone(),
                tags,
                remark,
            };
            // relayOnly (or PROXY-protocol accept, which the UI forces
            // into relay-only): the direct address must never appear in
            // a subscription. Only relay entries are emitted; with no
            // usable relay the inbound contributes nothing.
            let relay_only = relay_only || accept_proxy_protocol;
            if !relay_only {
                let eff_server = if !server.is_empty() {
                    server
                } else {
                    extra
                        .get("server")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                };
                if !eff_server.is_empty() && port > 0 && port <= 65535 {
                    out.push(ShareNode {
                        server: eff_server,
                        port: port as u16,
                        ..base.clone()
                    });
                }
            }
            if let Some(entries) = relays.get(&id) {
                for entry in entries {
                    out.push(ShareNode {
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
                        ..base.clone()
                    });
                }
            }
        }
    }
    out
}

fn compile_bounded_regex(pat: &str) -> Option<Regex> {
    RegexBuilder::new(pat).size_limit(256 * 1024).build().ok()
}

fn apply_node_options(nodes: &mut Vec<ShareNode>, options_json: &str) {
    let Ok(opts) = serde_json::from_str::<Value>(options_json) else {
        return;
    };
    if let Some(regions) = opts.get("regions").and_then(|v| v.as_array()) {
        let wanted: HashSet<String> = regions
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !wanted.is_empty() {
            nodes.retain(|n| wanted.contains(&n.region.trim().to_ascii_lowercase()));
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
        if !inc.trim().is_empty() {
            if let Some(re) = compile_bounded_regex(inc) {
                nodes.retain(|n| re.is_match(&n.name));
            }
        }
    }
    if let Some(exc) = opts.get("exclude").and_then(|v| v.as_str()) {
        if !exc.trim().is_empty() {
            if let Some(re) = compile_bounded_regex(exc) {
                nodes.retain(|n| !re.is_match(&n.name));
            }
        }
    }
    if let Some(prefix) = opts.get("prefix").and_then(|v| v.as_str()) {
        if !prefix.is_empty() {
            for n in nodes.iter_mut() {
                n.name = format!("{prefix}{}", n.name);
            }
        }
    }
    if let Some(renames) = opts.get("rename").and_then(|v| v.as_array()) {
        for r in renames {
            let from = r.get("from").and_then(|v| v.as_str()).unwrap_or("");
            let to = r.get("to").and_then(|v| v.as_str()).unwrap_or("");
            if !from.is_empty() {
                if let Some(re) = compile_bounded_regex(from) {
                    for n in nodes.iter_mut() {
                        n.name = re.replace_all(&n.name, to).to_string();
                    }
                }
            }
        }
    } else if let Some(rename_str) = opts.get("rename").and_then(|v| v.as_str()) {
        for line in rename_str.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let pair = t
                .split_once("=>")
                .or_else(|| t.split_once("->"))
                .or_else(|| t.split_once('='));
            if let Some((from_raw, to_raw)) = pair {
                let from = from_raw.trim();
                let to = to_raw.trim();
                if !from.is_empty() {
                    if let Some(re) = compile_bounded_regex(from) {
                        for n in nodes.iter_mut() {
                            n.name = re.replace_all(&n.name, to).to_string();
                        }
                    }
                }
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
}

pub fn render_subscription_body(
    nodes: &[ShareNode],
    format: &str,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> (String, &'static str) {
    match format {
        "clash" => (render_clash_yaml(nodes, uuid_override, pwd_override, username_override), "text/yaml; charset=utf-8"),
        "singbox" => (render_singbox_json(nodes, uuid_override, pwd_override), "application/json; charset=utf-8"),
        "surge" => (render_surge(nodes, uuid_override, pwd_override), "text/plain; charset=utf-8"),
        _ => {
            let lines: Vec<String> = nodes
                .iter()
                .map(|n| build_share_uri(n, uuid_override, pwd_override, username_override))
                .collect();
            let encoded = general_purpose::STANDARD.encode(lines.join("\n"));
            (encoded, "text/plain; charset=utf-8")
        }
    }
}

fn resolve_clash_sni(sec: &Value) -> &str {
    sec.get("sni")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            sec.get("serverName")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            sec.get("serverNames")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
}

/// Snell version from settings: the frontend stores a number, older or
/// imported data may carry a string ("5" / "v5"). Defaults to 5.
fn snell_version(settings: &Value) -> i64 {
    match settings.get("snellVersion") {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(5),
        Some(Value::String(v)) => v.trim().trim_start_matches('v').parse().unwrap_or(5),
        _ => 5,
    }
}


/// Field order following the mihomo wiki proxy examples
/// (https://wiki.metacubex.one/config/proxies/): common fields first
/// (name/type/server/port/udp), then protocol credentials, TLS, and
/// transport options. Unknown fields keep alphabetical order at the end.
const MIHOMO_FIELD_ORDER: &[&str] = &[
    "name", "type", "server", "port", "ports", "port-range", "ip-version",
    "udp", "uuid", "token", "cipher", "password", "psk", "username",
    "flow", "packet-encoding", "encryption", "transport", "multiplexing",
    "handshake-mode", "private-key", "public-key", "ip", "ipv6",
    "allowed-ips", "mtu", "tls", "servername", "sni", "alpn",
    "fingerprint", "client-fingerprint", "skip-cert-verify",
    "name-cert-verify", "obfs", "obfs-password", "up", "down",
    "congestion-controller", "udp-relay-mode", "reduce-rtt", "disable-sni",
    "plugin", "plugin-opts", "host", "version", "reality-opts", "short-id",
    "support-x25519mlkem768", "network", "ws-opts", "path", "headers",
    "grpc-opts", "grpc-service-name", "xhttp-opts", "smux",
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

fn render_clash_yaml(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> String {
    let mut proxies = Vec::new();
    let mut names = Vec::new();
    let mut used_names = HashSet::new();
    for n in nodes {
        let uuid = uuid_override
            .filter(|s| !s.is_empty())
            .or_else(|| n.settings.get("uuid").and_then(|v| v.as_str()))
            .unwrap_or("");
        let pwd_owned = effective_client_password(n, pwd_override);
        let pwd = pwd_owned.as_str();
        let sni = resolve_clash_sni(&n.security);
        let sec = n
            .security
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        let net = n
            .transport
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp");
        let insecure = n
            .security
            .get("insecure")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let fp = n
            .security
            .get("fingerprint")
            .or_else(|| n.security.get("fp"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let base_name = if n.name.trim().is_empty() {
            format!("{}:{}", n.server, n.port)
        } else {
            n.name.clone()
        };
        let mut unique_name = base_name.clone();
        let mut suffix = 2usize;
        while !used_names.insert(unique_name.clone()) {
            unique_name = format!("{base_name} #{suffix}");
            suffix += 1;
        }

        let mut p = serde_json::Map::new();
        p.insert("name".into(), json!(unique_name));
        p.insert("server".into(), json!(n.server));
        p.insert("port".into(), json!(n.port));
        p.insert("udp".into(), json!(true));
        if insecure {
            p.insert("skip-cert-verify".into(), json!(true));
        }

        let insert_transport = |m: &mut serde_json::Map<String, Value>| {
            if net == "ws" {
                let path = n
                    .transport
                    .get("path")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/");
                let mut ws = json!({ "path": path });
                if let Some(host) = n
                    .transport
                    .get("host")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    ws["headers"] = json!({ "Host": host });
                }
                m.insert("ws-opts".into(), ws);
            } else if net == "grpc" {
                if let Some(sn) = n
                    .transport
                    .get("serviceName")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    m.insert("grpc-opts".into(), json!({ "grpc-service-name": sn }));
                }
            }
        };

        match n.protocol.as_str() {
            "vless" => {
                p.insert("type".into(), json!("vless"));
                p.insert("uuid".into(), json!(uuid));
                p.insert("network".into(), json!(net));
                if let Some(enc) = n
                    .settings
                    .get("encryption")
                    .and_then(|v| v.as_str())
                    .filter(|v| v.starts_with("mlkem768x25519plus."))
                {
                    p.insert("encryption".into(), json!(enc));
                }
                if let Some(flow) = n
                    .settings
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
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
                    if sec == "reality" {
                        let pbk = n
                            .security
                            .get("realityPublicKey")
                            .or_else(|| n.security.get("publicKey"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let sid = n
                            .security
                            .get("realityShortIds")
                            .or_else(|| n.security.get("shortIds"))
                            .and_then(|v| v.as_array())
                            .and_then(|a| a.first())
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if !pbk.is_empty() {
                            let mut ro = json!({ "public-key": pbk, "support-x25519mlkem768": true });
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
                p.insert("alterId".into(), json!(0));
                p.insert("cipher".into(), json!("auto"));
                p.insert("network".into(), json!(net));
                if sec == "tls" {
                    p.insert("tls".into(), json!(true));
                    if !sni.is_empty() {
                        p.insert("servername".into(), json!(sni));
                    }
                }
                insert_transport(&mut p);
            }
            "trojan" => {
                p.insert("type".into(), json!("trojan"));
                p.insert("password".into(), json!(pwd));
                p.insert("network".into(), json!(net));
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
                if !fp.is_empty() {
                    p.insert("client-fingerprint".into(), json!(fp));
                }
                insert_transport(&mut p);
            }
            "shadowsocks" => {
                p.insert("type".into(), json!("ss"));
                if sec == "shadowtls" {
                    p.insert("plugin".into(), json!("shadow-tls"));
                    p.insert(
                        "plugin-opts".into(),
                        json!({
                            "host": if sni.is_empty() { "www.microsoft.com" } else { sni },
                            "password": n.security.get("shadowTlsPassword").and_then(|v| v.as_str()).unwrap_or(""),
                            "version": 3,
                        }),
                    );
                }
                p.insert(
                    "cipher".into(),
                    json!(n.settings.get("method").and_then(|v| v.as_str()).unwrap_or("aes-256-gcm")),
                );
                p.insert("password".into(), json!(pwd));
            }
            "hysteria2" => {
                p.insert("type".into(), json!("hysteria2"));
                p.insert("password".into(), json!(pwd));
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
                if let Some(obfs_pwd) = n
                    .settings
                    .get("obfsPassword")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    p.insert("obfs".into(), json!("salamander"));
                    p.insert("obfs-password".into(), json!(obfs_pwd));
                }
            }
            "tuic" => {
                p.insert("type".into(), json!("tuic"));
                p.insert("uuid".into(), json!(uuid));
                p.insert("password".into(), json!(pwd));
                p.insert("congestion-controller".into(), json!("bbr"));
                p.insert("alpn".into(), json!(["h3"]));
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
            }
            "snell" => {
                p.insert("type".into(), json!("snell"));
                p.insert("psk".into(), json!(pwd));
                p.insert("version".into(), json!(snell_version(&n.settings)));
            }
            "socks" | "http" => {
                p.insert(
                    "type".into(),
                    json!(if n.protocol == "socks" { "socks5" } else { "http" }),
                );
                p.insert(
                    "username".into(),
                    json!(username_override.filter(|u| !u.is_empty()).unwrap_or("admin")),
                );
                if !pwd.is_empty() {
                    p.insert("password".into(), json!(pwd));
                }
                if sec == "tls" {
                    p.insert("tls".into(), json!(true));
                    if !sni.is_empty() {
                        p.insert("sni".into(), json!(sni));
                    }
                }
            }
            "mieru" => {
                p.insert("type".into(), json!("mieru"));
                p.insert(
                    "username".into(),
                    json!(username_override.filter(|u| !u.is_empty()).unwrap_or("admin")),
                );
                if !pwd.is_empty() {
                    p.insert("password".into(), json!(pwd));
                }
                p.insert("transport".into(), json!(net.to_ascii_uppercase()));
            }
            "anytls" => {
                p.insert("type".into(), json!("anytls"));
                p.insert("password".into(), json!(pwd));
                if !sni.is_empty() {
                    p.insert("sni".into(), json!(sni));
                }
            }
            "wireguard" => {
                // Client half of the inbound's single peer: peerPrivateKey
                // is the client key, publicKey the server's.
                let client_key = n
                    .settings
                    .get("peerPrivateKey")
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty());
                let server_key = n
                    .settings
                    .get("publicKey")
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty());
                let (Some(client_key), Some(server_key)) = (client_key, server_key) else {
                    continue;
                };
                p.insert("type".into(), json!("wireguard"));
                p.insert("private-key".into(), json!(client_key));
                p.insert("public-key".into(), json!(server_key));
                let ip = n
                    .settings
                    .get("peerAddress")
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty())
                    .unwrap_or("10.0.0.2/32");
                p.insert("ip".into(), json!(ip));
                p.insert("allowed-ips".into(), json!(["0.0.0.0/0"]));
                if let Some(mtu) = n.settings.get("mtu").and_then(|v| v.as_i64()).filter(|v| *v > 0) {
                    p.insert("mtu".into(), json!(mtu));
                }
            }
            // Protocols mihomo cannot express (naive, unknown): skip the
            // node instead of emitting an invalid `type:` that makes
            // mihomo reject the whole config / preview snippet.
            _ => continue,
        }
        names.push(unique_name);
        proxies.push(Value::Object(p));
    }

    let mut group_names = names.clone();
    if group_names.is_empty() {
        group_names.push("DIRECT".into());
    }
    let doc = json!({
        "mixed-port": 7890,
        "allow-lan": false,
        "mode": "rule",
        "log-level": "info",
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "Proxy",
                "type": "select",
                "proxies": group_names
            }
        ],
        "rules": [
            "GEOIP,CN,DIRECT",
            "MATCH,Proxy"
        ]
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
    let full = render_clash_yaml(
        std::slice::from_ref(node),
        uuid_override,
        pwd_override,
        username_override,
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

fn render_singbox_json(
    nodes: &[ShareNode],
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
) -> String {
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();
    for n in nodes {
        let uuid = uuid_override
            .filter(|s| !s.is_empty())
            .or_else(|| n.settings.get("uuid").and_then(|v| v.as_str()))
            .unwrap_or("");
        let pwd_owned = effective_client_password(n, pwd_override);
        let pwd = pwd_owned.as_str();
        let mut o = serde_json::Map::new();
        o.insert("tag".into(), json!(n.name));
        o.insert("type".into(), json!(n.protocol));
        o.insert("server".into(), json!(n.server));
        o.insert("server_port".into(), json!(n.port));
        match n.protocol.as_str() {
            "vless" => {
                o.insert("uuid".into(), json!(uuid));
                if let Some(flow) = n
                    .settings
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    o.insert("flow".into(), json!(flow));
                }
            }
            "vmess" => {
                o.insert("uuid".into(), json!(uuid));
            }
            "trojan" | "hysteria2" | "anytls" => {
                o.insert("password".into(), json!(pwd));
            }
            "shadowsocks" => {
                let method = n
                    .settings
                    .get("method")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("aes-256-gcm");
                o.insert("method".into(), json!(method));
                o.insert("password".into(), json!(pwd));
            }
            "tuic" => {
                o.insert("uuid".into(), json!(uuid));
                o.insert("password".into(), json!(pwd));
                o.insert("congestion_control".into(), json!("bbr"));
            }
            _ => {}
        }
        tags.push(n.name.clone());
        outbounds.push(Value::Object(o));
    }
    let mut all_outbounds = vec![json!({
        "type": "selector",
        "tag": "Proxy",
        "outbounds": if tags.is_empty() { vec!["direct".to_string()] } else { tags },
    })];
    all_outbounds.extend(outbounds);
    all_outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    serde_json::to_string_pretty(&json!({
        "outbounds": all_outbounds
    }))
    .unwrap_or_default()
}

fn sanitize_surge_token(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0' && c != ',' && c != '=')
        .collect::<String>()
        .trim()
        .to_string()
}

fn render_surge(
    nodes: &[ShareNode],
    _uuid_override: Option<&str>,
    pwd_override: Option<&str>,
) -> String {
    let mut lines = vec!["[Proxy]".to_string()];
    let mut names = Vec::new();
    for n in nodes {
        let name = sanitize_surge_token(&n.name);
        let server = sanitize_surge_token(&n.server);
        if name.is_empty() || server.is_empty() {
            continue;
        }
        let raw_pwd = effective_client_password(n, pwd_override);
        // Keep '=' so base64 Shadowsocks-2022 PSKs survive Surge rendering.
        let pwd: String = raw_pwd
            .chars()
            .filter(|&c| c != '\r' && c != '\n' && c != '\0' && c != ',')
            .collect::<String>()
            .trim()
            .to_string();
        match n.protocol.as_str() {
            "snell" => {
                lines.push(format!(
                    "{name} = snell, {server}, {}, psk={pwd}, version={}",
                    n.port,
                    snell_version(&n.settings)
                ));
                names.push(name);
            }
            "trojan" => {
                lines.push(format!("{name} = trojan, {server}, {}, password={pwd}", n.port));
                names.push(name);
            }
            "hysteria2" => {
                lines.push(format!("{name} = hysteria2, {server}, {}, password={pwd}", n.port));
                names.push(name);
            }
            "shadowsocks" => {
                let method = sanitize_surge_token(
                    n.settings
                        .get("method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("aes-256-gcm"),
                );
                lines.push(format!(
                    "{name} = ss, {server}, {}, encrypt-method={method}, password={pwd}",
                    n.port
                ));
                names.push(name);
            }
            _ => {}
        }
    }
    lines.push(String::new());
    lines.push("[Proxy Group]".into());
    lines.push(format!(
        "Proxy = select, {}",
        if names.is_empty() { "DIRECT".to_string() } else { names.join(", ") }
    ));
    lines.join("\n")
}

pub fn parse_id_list(csv: &str) -> Vec<i64> {
    csv.split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .filter(|&id| id > 0)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(name: &str, proto: &str, region: &str) -> ShareNode {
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
        apply_node_options(&mut nodes, &opts);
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
            "CREATE TABLE node (id INTEGER PRIMARY KEY, server_ip TEXT, server_ip_v4 TEXT, region TEXT);
             CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, node_id INTEGER, name TEXT, protocol TEXT,
               share_host TEXT, share_port INTEGER, port INTEGER, settings TEXT, transport TEXT,
               security TEXT, extra TEXT, tags TEXT, remark TEXT, source_id INTEGER,
               relay_only INTEGER, accept_proxy_protocol INTEGER, enabled INTEGER, inx INTEGER);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, name TEXT, status INTEGER);
             CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER, hop_index INTEGER);
             CREATE TABLE node_inbound_relay (id INTEGER PRIMARY KEY, inbound_id INTEGER, forward_id INTEGER,
               name TEXT, share_host TEXT);
             INSERT INTO node VALUES (1, '10.0.0.1', '', 'HK'), (2, '10.0.0.2', '203.0.113.9', 'JP');
             INSERT INTO node_inbound VALUES
               (1, 1, 'direct', 'vless', '', 0, 443, '{}', '{}', '{}', '{}', '', '', 0, 0, 0, 1, 0),
               (2, 1, 'relayonly', 'vless', '', 0, 8443, '{}', '{}', '{}', '{}', '', '', 0, 1, 0, 1, 1),
               (3, 1, 'relayonly-norelay', 'vless', '', 0, 9443, '{}', '{}', '{}', '{}', '', '', 0, 1, 0, 1, 2),
               (4, 1, 'proxyproto', 'vless', '', 0, 10443, '{}', '{}', '{}', '{}', '', '', 0, 0, 1, 1, 3);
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
}
