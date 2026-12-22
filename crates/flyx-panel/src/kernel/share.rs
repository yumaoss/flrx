use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareNode {
    pub id: i64,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub settings: Value,
    pub transport: Value,
    pub security: Value,
    pub extra: Value,
    pub region: String,
    pub tags: String,
    pub remark: String,
}

/// Derive a per-client Shadowsocks-2022 user PSK from a subscription (or
/// admin/global client) password. The server side renders the same value
/// into the inbound's client list, so each subscription gets an
/// independently revocable credential without extra storage.
pub fn derive_ss2022_user_psk(inbound_id: i64, client_password: &str, key_len: usize) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(
        format!("flyx-ss2022-user-v1:{inbound_id}:{client_password}").as_bytes(),
    );
    general_purpose::STANDARD.encode(&digest[..key_len.min(digest.len())])
}

/// True for nodes imported from a remote subscription source
/// (`_sourceId > 0`, set by collect). Per-subscription credential
/// overrides must never be applied to them: the client would present
/// this subscription's uuid/password/username to the upstream
/// operator (leaking a credential that is valid on our own nodes)
/// and authentication there would fail anyway. Nodes without the
/// metadata (admin preview, tests) are own nodes.
pub(crate) fn node_is_remote(node: &ShareNode) -> bool {
    // `_external` covers manual imports and keepNodes survivors whose
    // source_id was zeroed; `_sourceId > 0` covers remote-source rows.
    node.extra.get("_external").and_then(|v| v.as_bool()).unwrap_or(false)
        || node.extra.get("_sourceId").and_then(|v| v.as_i64()).unwrap_or(0) > 0
}

/// UUID a client should present: per-subscription override for own
/// nodes only, otherwise the node's own stored uuid.
pub(crate) fn effective_uuid<'a>(node: &'a ShareNode, uuid_override: Option<&'a str>) -> &'a str {
    if !node_is_remote(node) {
        if let Some(u) = uuid_override.filter(|s| !s.is_empty()) {
            return u;
        }
    }
    node.settings.get("uuid").and_then(|v| v.as_str()).unwrap_or("")
}

/// Password a client should present for this node.
///
/// Multi-user protocols use the per-subscription password. Single-credential
/// protocols (Snell, WireGuard, legacy Shadowsocks methods) cannot carry
/// per-subscription credentials on one port, so they keep the inbound
/// password; revocation for those is handled by rotating the inbound
/// password when a subscription is deactivated (see render::reconcile).
/// Shadowsocks-2022 uses the `serverPSK:userPSK` multi-user form.
pub fn effective_client_password(node: &ShareNode, pwd_override: Option<&str>) -> String {
    let inbound_pwd = node
        .settings
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let client_pwd = if node_is_remote(node) {
        None
    } else {
        pwd_override.filter(|s| !s.is_empty())
    };
    match node.protocol.as_str() {
        "snell" | "wireguard" => inbound_pwd.to_string(),
        "shadowsocks" => {
            let method = node_ss_method(node);
            if !ss_subscription_users_enabled(&node.settings, &method) {
                // Switch off: one shared inbound password for everyone;
                // revocation rotates it (see render::reconcile).
                return inbound_pwd.to_string();
            }
            match (crate::kernel::ss2022_key_len(&method), client_pwd) {
                (Some(key_len), Some(cp)) => format!(
                    "{inbound_pwd}:{}",
                    derive_ss2022_user_psk(node.id, cp, key_len)
                ),
                // Legacy AEAD methods on Xray carry per-user passwords
                // in the inbound client list, so the subscription
                // password itself is the client credential.
                (None, Some(cp)) => cp.to_string(),
                _ => inbound_pwd.to_string(),
            }
        }
        _ => client_pwd.unwrap_or(inbound_pwd).to_string(),
    }
}


/// Whether this Shadowsocks inbound renders per-subscription users.
///
/// The `ssSubscriptionUsers` switch is explicit when present. When it
/// is absent (inbounds created before the switch existed, imported
/// nodes) the historical behaviour is kept: SS-2022 multi-user on,
/// legacy methods shared-password. The frontend now always sends the
/// boolean for Xray Shadowsocks, and defaults the form from the same
/// rule, so editing a legacy inbound does not silently flip it.
pub fn ss_subscription_users_enabled(settings: &Value, method: &str) -> bool {
    match settings.get("ssSubscriptionUsers") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(v)) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        _ => crate::kernel::ss2022_key_len(&normalize_ss_method(method)).is_some(),
    }
}

/// Parse a Hysteria2 port-hopping range ("20000-30000" / "20000:30000").
/// Bounds mirror the agent's nft validation: start >= 1024 (never the
/// reserved range), end <= 65535, span <= 16384 ports.
pub fn parse_port_hopping(raw: &str) -> Result<Option<(u16, u16)>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let mut parts = raw.split(['-', ':']);
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!(
            "端口跳跃格式应为 起始-结束（例如 20000-30000），当前: {raw}"
        ));
    };
    let parse = |v: &str| -> Result<u32, String> {
        v.trim()
            .parse::<u32>()
            .map_err(|_| format!("端口跳跃格式应为 起始-结束（例如 20000-30000），当前: {raw}"))
    };
    let (from, to) = (parse(a)?, parse(b)?);
    if from < 1024 || to > 65535 || from >= to {
        return Err(format!(
            "端口跳跃范围非法: {raw}（需 1024 <= 起始 < 结束 <= 65535）"
        ));
    }
    if to - from > 16_384 {
        return Err(format!(
            "端口跳跃范围 {raw} 过宽（上限 16384 个端口）"
        ));
    }
    Ok(Some((from as u16, to as u16)))
}

/// Resolve the address clients should dial for an inbound, honouring
/// `shareAddressMode`:
/// - `custom`: the admin-entered share host;
/// - `ipv4` / `ipv6`: the node's address of that family (falling back
///   to `server_ip` when it already is that family);
/// - `auto` (default): share host, then the node's main address.
/// Returns `(address, fell_back)`: when the requested family/custom
/// host is missing the auto address is used and `fell_back` is true
/// so callers can label it instead of silently serving another
/// address than the admin selected.
pub fn resolve_share_address(
    mode: &str,
    share_host: &str,
    server_ip: &str,
    server_ip_v4: &str,
    server_ip_v6: &str,
) -> (String, bool) {
    let clean = |v: &str| v.trim().trim_matches(['[', ']']).to_string();
    let (share_host, server_ip, v4, v6) = (
        clean(share_host),
        clean(server_ip),
        clean(server_ip_v4),
        clean(server_ip_v6),
    );
    let auto = [share_host.clone(), server_ip.clone(), v4.clone(), v6.clone()]
        .into_iter()
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    let is_v4 = |v: &str| v.parse::<std::net::Ipv4Addr>().is_ok();
    let is_v6 = |v: &str| v.parse::<std::net::Ipv6Addr>().is_ok();
    match mode.trim().to_ascii_lowercase().as_str() {
        "custom" => {
            if share_host.is_empty() {
                (auto, true)
            } else {
                (share_host, false)
            }
        }
        "ipv4" => {
            if !v4.is_empty() {
                (v4, false)
            } else if is_v4(&server_ip) {
                (server_ip, false)
            } else {
                (auto, true)
            }
        }
        "ipv6" => {
            if !v6.is_empty() {
                (v6, false)
            } else if is_v6(&server_ip) {
                (server_ip, false)
            } else {
                (auto, true)
            }
        }
        _ => (auto, false),
    }
}

/// Port-hopping range configured on a native inbound's settings
/// (`portHopping`), validated. Imported nodes use `ports`/`mport`
/// client fields instead and are not re-validated here.
pub fn settings_port_hopping(settings: &Value) -> Result<Option<(u16, u16)>, String> {
    match settings.get("portHopping") {
        Some(Value::String(v)) => parse_port_hopping(v),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err("端口跳跃必须是起始-结束字符串".into()),
    }
}

/// Snell v6 traffic-shaping mode from settings, when set and valid.
/// Only meaningful with snellVersion 6; callers gate on the version.
pub fn snell_mode(settings: &Value) -> Option<&'static str> {
    match settings
        .get("snellMode")
        .or_else(|| settings.get("mode"))
        .and_then(|v| v.as_str())
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("default") => Some("default"),
        Some("unshaped") => Some("unshaped"),
        Some("unsafe-raw") => Some("unsafe-raw"),
        _ => None,
    }
}

/// Mieru client multiplexing level (client-side only; mita has no
/// such server setting), validated against the known enum.
pub fn mieru_multiplexing(settings: &Value) -> Option<&'static str> {
    match settings
        .get("mieruMultiplexing")
        .or_else(|| settings.get("multiplexing"))
        .and_then(|v| v.as_str())
        .map(|v| v.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("MULTIPLEXING_OFF") => Some("MULTIPLEXING_OFF"),
        Some("MULTIPLEXING_LOW") => Some("MULTIPLEXING_LOW"),
        Some("MULTIPLEXING_MIDDLE") => Some("MULTIPLEXING_MIDDLE"),
        Some("MULTIPLEXING_HIGH") => Some("MULTIPLEXING_HIGH"),
        _ => None,
    }
}

/// Mieru client handshake mode (client-side only), validated.
pub fn mieru_handshake_mode(settings: &Value) -> Option<&'static str> {
    match settings
        .get("mieruHandshakeMode")
        .or_else(|| settings.get("handshakeMode"))
        .or_else(|| settings.get("handshake-mode"))
        .and_then(|v| v.as_str())
        .map(|v| v.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("HANDSHAKE_STANDARD") => Some("HANDSHAKE_STANDARD"),
        Some("HANDSHAKE_NO_WAIT") => Some("HANDSHAKE_NO_WAIT"),
        _ => None,
    }
}

/// AnyTLS client idle-session knobs: (check interval s, timeout s,
/// min idle sessions). Defaults keep one warm session (avoids a fresh
/// TLS handshake after short pauses) while still reaping extras:
/// check every 30s, close sessions idle over 60s, keep at least 1.
/// Imported aliases (mihomo kebab-case, sing-box snake_case, URI
/// params) are honoured; out-of-range imported values fall back to
/// the default instead of breaking the whole subscription (native
/// inbounds are range-checked at save/render in render.rs).
pub fn anytls_idle_session(settings: &Value) -> (i64, i64, i64) {
    fn pick(settings: &Value, keys: &[&str], default: i64, range: std::ops::RangeInclusive<i64>) -> i64 {
        for k in keys {
            let v = match settings.get(k) {
                Some(Value::Number(n)) => n.as_i64(),
                // sing-box writes durations as strings ("30s", "1m").
                Some(Value::String(t)) => {
                    let t = t.trim();
                    if let Some(m) = t.strip_suffix('m') {
                        m.trim().parse::<i64>().ok().map(|m| m * 60)
                    } else {
                        t.strip_suffix('s').unwrap_or(t).trim().parse::<i64>().ok()
                    }
                }
                _ => None,
            };
            if let Some(v) = v {
                return if range.contains(&v) { v } else { default };
            }
        }
        default
    }
    (
        pick(settings, &["idleSessionCheckInterval", "idle-session-check-interval", "idle_session_check_interval"], 30, 5..=3600),
        pick(settings, &["idleSessionTimeout", "idle-session-timeout", "idle_session_timeout"], 60, 5..=86400),
        pick(settings, &["minIdleSession", "min-idle-session", "min_idle_session"], 1, 0..=16),
    )
}

// ---------- shared field accessors ----------
//
// Imported nodes keep client-side fields (fingerprint, short-id,
// insecure, obfs/plugin, port hopping, alterId, ws host, ...) in the
// same settings/transport/security JSON the panel stores for native
// inbounds, under the canonical keys used below. Renderers in
// subscription.rs read through these accessors so every alias an
// importer may have produced is honoured in one place.

pub(crate) fn value_str<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .filter_map(|k| v.get(k).and_then(|x| x.as_str()))
        .find(|s| !s.is_empty())
}

pub(crate) fn value_bool(v: &Value, keys: &[&str]) -> Option<bool> {
    for k in keys {
        match v.get(k) {
            Some(Value::Bool(b)) => return Some(*b),
            Some(Value::Number(n)) => return Some(n.as_i64().unwrap_or(0) != 0),
            Some(Value::String(s)) => {
                return Some(matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ))
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn value_i64(v: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        match v.get(k) {
            Some(Value::Number(n)) => {
                if let Some(i) = n.as_i64() {
                    return Some(i);
                }
            }
            Some(Value::String(s)) => {
                if let Ok(i) = s.trim().trim_start_matches('v').parse::<i64>() {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// String list from an array value or a comma-separated string.
pub(crate) fn value_str_list(v: &Value, keys: &[&str]) -> Vec<String> {
    for k in keys {
        match v.get(k) {
            Some(Value::Array(items)) => {
                let out: Vec<String> = items
                    .iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !out.is_empty() {
                    return out;
                }
            }
            Some(Value::String(s)) if !s.trim().is_empty() => {
                return s
                    .split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect();
            }
            _ => {}
        }
    }
    Vec::new()
}

pub(crate) fn node_sni(node: &ShareNode) -> &str {
    value_str(&node.security, &["sni", "serverName", "servername", "tlsHost"])
        .or_else(|| {
            node.security
                .get("serverNames")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
}

pub(crate) fn node_fingerprint(node: &ShareNode) -> &str {
    value_str(
        &node.security,
        &["fingerprint", "fp", "clientFingerprint", "client-fingerprint"],
    )
    .unwrap_or("")
}

/// Certificate pin (security.certFingerprint), distinct from the
/// uTLS client fingerprint in security.fingerprint. Clash spells the
/// pin `fingerprint:` and the uTLS value `client-fingerprint:`.
pub(crate) fn node_cert_fingerprint(node: &ShareNode) -> &str {
    value_str(
        &node.security,
        &[
            "certFingerprint",
            "cert-fingerprint",
            "certificateFingerprint",
            "pinSHA256",
            "pcs",
        ],
    )
    .unwrap_or("")
}

/// Canonical VLESS packet encoding: "xudp" (default), "packetaddr"
/// or "none" (explicitly disabled, also stored as an empty string).
/// Unknown values are lower-cased and passed through rather than
/// silently rewritten.
pub(crate) fn normalize_packet_encoding(raw: Option<&str>) -> String {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None => "xudp".into(),
        Some("") | Some("none") | Some("off") | Some("false") => "none".into(),
        Some("xudp") => "xudp".into(),
        Some("packetaddr") | Some("packet-addr") | Some("packet_addr") => {
            "packetaddr".into()
        }
        Some(other) => other.to_string(),
    }
}

pub(crate) fn node_packet_encoding(node: &ShareNode) -> String {
    for key in ["packetEncoding", "packet-encoding", "packet_encoding"] {
        if let Some(v) = node.settings.get(key) {
            return normalize_packet_encoding(v.as_str());
        }
    }
    "xudp".into()
}

/// Reality X25519MLKEM768 support (settings.supportX25519Mlkem768,
/// default true; mihomo reality-opts.support-x25519mlkem768).
pub(crate) fn node_support_x25519_mlkem768(node: &ShareNode) -> bool {
    value_bool(
        &node.settings,
        &[
            "supportX25519Mlkem768",
            "support-x25519mlkem768",
            "supportX25519MLKEM768",
        ],
    )
    .unwrap_or(true)
}

/// Whether UDP relay may be claimed for this node: settings.udp
/// defaults to true, an explicit false disables it, and a
/// ShadowTLS wrapper is TCP-only regardless.
pub(crate) fn node_udp_enabled(node: &ShareNode) -> bool {
    value_bool(&node.settings, &["udp"]).unwrap_or(true)
        && shadowtls_params(node).is_none()
}

/// Clash dialer-proxy target name stored on the node, if any.
pub(crate) fn node_dialer_proxy(node: &ShareNode) -> &str {
    value_str(&node.settings, &["dialerProxy", "dialer-proxy"]).unwrap_or("")
}

/// sing-box detour target tag stored on the node, if any. A detour
/// naming a shadowtls outbound is modelled as the security block
/// instead and is not stored here.
pub(crate) fn node_detour(node: &ShareNode) -> &str {
    value_str(&node.settings, &["detour"]).unwrap_or("")
}

/// Parse a bandwidth hint to Mbps: a bare number, or a string like
/// "30", "30 Mbps", "30mbps", "1 Gbps", "500 Kbps" (mihomo writes
/// `up: "30 Mbps"`, sing-box/Surge want a plain Mbps integer).
pub(crate) fn parse_bandwidth_mbps(raw: &Value) -> Option<i64> {
    let mbps = match raw {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => {
            let s = s.trim().to_ascii_lowercase();
            let (num, mult) = if let Some(v) = s.strip_suffix("gbps") {
                (v, 1000.0)
            } else if let Some(v) = s.strip_suffix("mbps") {
                (v, 1.0)
            } else if let Some(v) = s.strip_suffix("kbps") {
                (v, 0.001)
            } else if let Some(v) = s.strip_suffix("bps") {
                (v, 0.000_001)
            } else {
                (s.as_str(), 1.0)
            };
            num.trim().parse::<f64>().ok()? * mult
        }
        _ => return None,
    };
    let rounded = mbps.round() as i64;
    (rounded > 0).then_some(rounded)
}

/// Bandwidth hint (Mbps) from whichever alias stored it.
pub(crate) fn value_bandwidth_mbps(v: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter()
        .filter_map(|k| v.get(k))
        .find_map(parse_bandwidth_mbps)
}

/// Parse a duration to whole seconds: a number (seconds), or a
/// string "30", "30s", "1m", "500ms" (sing-box durations, mihomo
/// hop-interval seconds, Surge port-hopping-interval seconds).
pub(crate) fn parse_duration_secs(raw: &Value) -> Option<i64> {
    let secs = match raw {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => {
            let s = s.trim().to_ascii_lowercase();
            if let Some(v) = s.strip_suffix("ms") {
                v.trim().parse::<f64>().ok()? / 1000.0
            } else if let Some(v) = s.strip_suffix('s') {
                v.trim().parse::<f64>().ok()?
            } else if let Some(v) = s.strip_suffix('m') {
                v.trim().parse::<f64>().ok()? * 60.0
            } else if let Some(v) = s.strip_suffix('h') {
                v.trim().parse::<f64>().ok()? * 3600.0
            } else {
                s.parse::<f64>().ok()?
            }
        }
        _ => return None,
    };
    let rounded = secs.round() as i64;
    (rounded > 0).then_some(rounded)
}

/// Duration (seconds) from whichever alias stored it.
pub(crate) fn value_duration_secs(v: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter()
        .filter_map(|k| v.get(k))
        .find_map(parse_duration_secs)
}

/// Hysteria2 hop interval as `(min, max)` seconds from the stored
/// `hopInterval` string ("30s", "15s-30s", "15-30", 30) or aliases.
/// A single value yields `min == max`.
pub(crate) fn node_hop_interval(node: &ShareNode) -> Option<(i64, i64)> {
    for key in ["hopInterval", "hop_interval", "hop-interval"] {
        let Some(raw) = node.settings.get(key) else { continue };
        if let Some(secs) = parse_duration_secs(raw) {
            return Some((secs, secs));
        }
        if let Some(s) = raw.as_str() {
            // Range form: the '-' separates two durations; a plain
            // negative number is not a range.
            let s = s.trim();
            if let Some((a, b)) = s.split_once('-') {
                let lo = parse_duration_secs(&json!(a.trim()));
                let hi = parse_duration_secs(&json!(b.trim()));
                if let (Some(lo), Some(hi)) = (lo, hi) {
                    return Some((lo.min(hi), lo.max(hi)));
                }
            }
        }
    }
    None
}

/// Canonical stored `hopInterval` string for a (min, max) pair.
pub(crate) fn hop_interval_string(min: i64, max: i64) -> String {
    if min == max {
        format!("{min}s")
    } else {
        format!("{min}s-{max}s")
    }
}

/// TUIC 0-RTT: canonical `zeroRtt`, honouring the historical
/// `zeroRttHandshake` / `reduceRtt` spellings on read.
pub(crate) fn node_zero_rtt(node: &ShareNode) -> Option<bool> {
    value_bool(
        &node.settings,
        &[
            "zeroRtt",
            "zero_rtt",
            "zeroRttHandshake",
            "zero_rtt_handshake",
            "reduceRtt",
            "reduce-rtt",
        ],
    )
}

/// Extra transport headers (`transport.headers`, name -> value).
/// List values (sing-box http headers) join with ", ".
pub(crate) fn transport_headers(node: &ShareNode) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(map) = node.transport.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in map {
            let value = match v {
                Value::String(s) => s.clone(),
                Value::Array(items) => items
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => continue,
            };
            if !k.trim().is_empty() && !value.is_empty() {
                out.push((k.clone(), value));
            }
        }
    }
    out.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    out
}

/// WS early-data cap (`transport.maxEarlyData`, bytes).
pub(crate) fn transport_max_early_data(node: &ShareNode) -> Option<i64> {
    value_i64(
        &node.transport,
        &["maxEarlyData", "max-early-data", "max_early_data"],
    )
    .filter(|v| *v > 0)
}

/// WS early-data header name (`transport.earlyDataHeaderName`).
pub(crate) fn transport_early_data_header(node: &ShareNode) -> &str {
    value_str(
        &node.transport,
        &[
            "earlyDataHeaderName",
            "early-data-header-name",
            "early_data_header_name",
        ],
    )
    .unwrap_or("")
}

/// gRPC `:authority` (`transport.authority`).
pub(crate) fn transport_authority(node: &ShareNode) -> &str {
    value_str(&node.transport, &["authority"]).unwrap_or("")
}

/// gRPC multi-mode (`transport.multiMode`, Xray `multiMode`).
pub(crate) fn transport_multi_mode(node: &ShareNode) -> bool {
    value_bool(&node.transport, &["multiMode", "multi-mode", "multi_mode"])
        .unwrap_or(false)
}

/// ECH options from `security.ech` (sing-box form
/// `{enabled, config, query_server_name}`) or the clash
/// `security.echOpts` alias. Returns `(config, query_server_name)`
/// when ECH is enabled; config may be empty (DNS discovery).
pub(crate) fn node_ech(node: &ShareNode) -> Option<(String, String)> {
    let ech = node
        .security
        .get("ech")
        .or_else(|| node.security.get("echOpts"))
        .or_else(|| node.security.get("ech-opts"))?;
    let enabled = value_bool(ech, &["enabled", "enable"]).unwrap_or(true);
    if !enabled {
        return None;
    }
    let config = value_str_list(ech, &["config"])
        .into_iter()
        .next()
        .or_else(|| value_str(ech, &["config"]).map(|s| s.to_string()))
        .unwrap_or_default();
    let query = value_str(
        ech,
        &["query_server_name", "queryServerName", "query-server-name"],
    )
    .unwrap_or("")
    .to_string();
    Some((config, query))
}

/// Restls wrapper (`security.restls`): (password, version hint).
pub(crate) fn node_restls(node: &ShareNode) -> Option<(String, String)> {
    let r = node.security.get("restls")?;
    let password = value_str(r, &["password"])?.to_string();
    let hint = value_str(r, &["versionHint", "version-hint", "version_hint"])
        .unwrap_or("")
        .to_string();
    Some((password, hint))
}

/// JLS wrapper (`security.jls`): (username, password).
pub(crate) fn node_jls(node: &ShareNode) -> Option<(String, String)> {
    let j = node.security.get("jls")?;
    Some((
        value_str(j, &["username", "user"]).unwrap_or("").to_string(),
        value_str(j, &["password"])?.to_string(),
    ))
}

/// Trojan-go SS layer (`settings.ssOpts`): (method, password) when
/// enabled. Formats without an equivalent must skip the node.
pub(crate) fn node_trojan_ss(node: &ShareNode) -> Option<(String, String)> {
    if node.protocol != "trojan" {
        return None;
    }
    let ss = node
        .settings
        .get("ssOpts")
        .or_else(|| node.settings.get("ss-opts"))?;
    if !value_bool(ss, &["enabled", "enable"]).unwrap_or(true) {
        return None;
    }
    Some((
        value_str(ss, &["method", "cipher"]).unwrap_or("aes-128-gcm").to_string(),
        value_str(ss, &["password"]).unwrap_or("").to_string(),
    ))
}

/// Snell multi-user userkey (`settings.userkey`, sing-box spelling;
/// `userKey` honoured on read).
pub(crate) fn node_snell_userkey(node: &ShareNode) -> &str {
    value_str(&node.settings, &["userkey", "userKey", "user_key"]).unwrap_or("")
}

/// WireGuard client private key: `peerPrivateKey` (the client half
/// of a native inbound, and where importers store a client key),
/// falling back to `privateKey` only for external/imported nodes
/// (on a native inbound `privateKey` is the server key).
pub(crate) fn wg_client_private_key(node: &ShareNode) -> &str {
    if let Some(k) = value_str(&node.settings, &["peerPrivateKey"]) {
        return k;
    }
    if node_is_remote(node) {
        if let Some(k) = value_str(&node.settings, &["privateKey"]) {
            return k;
        }
    }
    ""
}

/// WireGuard client tunnel addresses: `peerAddress` (single, the
/// historical client-address field) first, then the `address`
/// list an importer stored. A native inbound's `address` is the
/// server side, so it is only used for external nodes or when it
/// differs from the server defaults and no peerAddress is set.
pub(crate) fn wg_client_addresses(node: &ShareNode) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |out: &mut Vec<String>, raw: &str| {
        let raw = raw.trim();
        if raw.is_empty() {
            return;
        }
        let with_prefix = if raw.contains('/') {
            raw.to_string()
        } else if raw.contains(':') {
            format!("{raw}/128")
        } else {
            format!("{raw}/32")
        };
        if !out.contains(&with_prefix) {
            out.push(with_prefix);
        }
    };
    if let Some(peer) = value_str(&node.settings, &["peerAddress"]) {
        // peerAddress is the client tunnel address in every
        // subscription renderer; a bare hostname here is the
        // render-side endpoint override, not an address.
        if peer.parse::<std::net::IpAddr>().is_ok() || peer.contains('/') {
            push(&mut out, peer);
        }
    }
    if node_is_remote(node) || out.is_empty() {
        for addr in value_str_list(&node.settings, &["address", "localAddress", "addresses"]) {
            // Skip the native server-side defaults when they are
            // all we have on a native inbound.
            if !node_is_remote(node)
                && matches!(addr.as_str(), "10.0.0.1/32" | "fd00::1/128")
            {
                continue;
            }
            push(&mut out, &addr);
        }
    }
    if out.is_empty() {
        out.push("10.0.0.2/32".into());
    }
    out
}

/// WireGuard reserved bytes (3) from array / "a,b,c" / base64.
pub(crate) fn wg_reserved_bytes(node: &ShareNode) -> Option<Vec<i64>> {
    match node.settings.get("reserved") {
        Some(Value::Array(items)) => {
            let out: Vec<i64> = items.iter().filter_map(|v| v.as_i64()).collect();
            (out.len() == 3 && out.iter().all(|v| (0..=255).contains(v))).then_some(out)
        }
        Some(Value::String(s)) => parse_reserved_str(s),
        _ => None,
    }
}

pub(crate) fn parse_reserved_str(s: &str) -> Option<Vec<i64>> {
    let s = s.trim().trim_matches(['[', ']']);
    if s.is_empty() {
        return None;
    }
    if s.contains(',') {
        let out: Option<Vec<i64>> = s
            .split(',')
            .map(|p| p.trim().parse::<i64>().ok())
            .collect();
        return out.filter(|v| v.len() == 3 && v.iter().all(|x| (0..=255).contains(x)));
    }
    let decoded = general_purpose::STANDARD
        .decode(s)
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(s))
        .ok()?;
    (decoded.len() == 3).then(|| decoded.iter().map(|b| *b as i64).collect())
}

/// Default Shadowsocks method when none is stored, unified across
/// import and every subscription format.
pub(crate) const SS_DEFAULT_METHOD: &str = "2022-blake3-aes-128-gcm";

/// Canonical Shadowsocks method: case/underscore/alias spellings
/// collapse to the name every client accepts; unknown methods pass
/// through lower-cased; empty means the default.
pub(crate) fn normalize_ss_method(raw: &str) -> String {
    let key = raw
        .trim()
        .to_ascii_lowercase()
        .replace('_', "-")
        .replace(' ', "");
    match key.as_str() {
        "" => SS_DEFAULT_METHOD.into(),
        "aes128gcm" | "aes-128-gcm" => "aes-128-gcm".into(),
        "aes192gcm" | "aes-192-gcm" => "aes-192-gcm".into(),
        "aes256gcm" | "aes-256-gcm" => "aes-256-gcm".into(),
        "chacha20-poly1305" | "chacha20-ietf-poly1305" | "chacha20poly1305"
        | "chacha20-ietf" => "chacha20-poly1305".into(),
        "xchacha20-poly1305" | "xchacha20-ietf-poly1305" | "xchacha20poly1305" => {
            "xchacha20-poly1305".into()
        }
        "2022-blake3-aes128gcm" | "2022-blake3-aes-128-gcm" => {
            "2022-blake3-aes-128-gcm".into()
        }
        "2022-blake3-aes256gcm" | "2022-blake3-aes-256-gcm" => {
            "2022-blake3-aes-256-gcm".into()
        }
        "2022-blake3-chacha20-poly1305" | "2022-blake3-chacha20poly1305"
        | "2022-blake3-chacha20-ietf-poly1305" => {
            "2022-blake3-chacha20-poly1305".into()
        }
        "2022-blake3-chacha8-poly1305" | "2022-blake3-chacha8poly1305" => {
            "2022-blake3-chacha8-poly1305".into()
        }
        other => other.to_string(),
    }
}

pub(crate) fn node_ss_method(node: &ShareNode) -> String {
    normalize_ss_method(
        node.settings
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    )
}

pub(crate) fn node_insecure(node: &ShareNode) -> bool {
    // A self-signed certificate (certMode=self) can never verify
    // against a public CA, so every client format must be told to
    // skip verification even when no explicit insecure flag was stored.
    let self_signed = value_str(&node.security, &["certMode", "cert-mode"])
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("self"));
    self_signed
        || value_bool(
            &node.security,
            &[
                "insecure",
                "allowInsecure",
                "allow-insecure",
                "skipCertVerify",
                "skip-cert-verify",
            ],
        )
        .unwrap_or(false)
}

/// Whether a VLESS `flow` value may be handed to clients: only the
/// universally supported `xtls-rprx-vision`, and only over raw TCP
/// (`tcp`/`raw`/unset) with TLS or Reality. Anything else (unknown
/// flow strings, vision over ws/grpc/xhttp, vision without TLS) is
/// dropped by subscription/share renderers instead of emitting a
/// combination clients reject or silently mishandle. An empty flow
/// is not "valid to emit" and returns false.
pub fn vless_flow_valid(flow: &str, transport: &str, security: &str) -> bool {
    flow.trim().eq_ignore_ascii_case("xtls-rprx-vision")
        && matches!(
            transport.trim().to_ascii_lowercase().as_str(),
            "" | "tcp" | "raw"
        )
        && matches!(
            security.trim().to_ascii_lowercase().as_str(),
            "tls" | "reality"
        )
}

/// Canonical flow to emit for this node, when it passes
/// [`vless_flow_valid`]; `None` means omit the field entirely.
pub(crate) fn valid_vless_flow(node: &ShareNode) -> Option<&'static str> {
    let flow = value_str(&node.settings, &["flow"]).unwrap_or("");
    let net = node
        .transport
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let sec = node
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    vless_flow_valid(flow, net, sec).then_some("xtls-rprx-vision")
}

/// VLESS Encryption (ML-KEM) node: either half of the key pair is
/// stored as a non-`none` string. Clients without VLESS Encryption
/// support (sing-box, Loon, Quantumult X) must skip such nodes
/// rather than connect without the encryption layer; mihomo and
/// share links carry the `encryption` half and keep the node.
pub(crate) fn node_vless_encryption(node: &ShareNode) -> bool {
    node.protocol == "vless"
        && ["encryption", "decryption"].iter().any(|key| {
            node.settings
                .get(key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        })
}

/// Reality node without a public key: no client can complete the
/// Reality handshake, so every format skips the node instead of
/// emitting a Reality entry with the key silently missing.
pub(crate) fn node_reality_missing_pbk(node: &ShareNode) -> bool {
    node.security
        .get("type")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("reality"))
        && node_public_key(node).trim().is_empty()
}

// ---------- Shadowsocks plugin modelling ----------
//
// A plugin can be stored three ways: clash-style `plugin` +
// `pluginOpts` map, a raw SIP003 string in `pluginRaw`, or (for
// ShadowTLS) as a `security.type = "shadowtls"` block. Renderers
// classify through these helpers so a plugin is never silently
// dropped just because it arrived in a representation a given
// renderer did not look at.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SsPluginKind {
    None,
    Obfs,
    ShadowTls,
    Other,
}

fn ss_plugin_name_kind(name: &str) -> SsPluginKind {
    match name.trim().to_ascii_lowercase().as_str() {
        "" => SsPluginKind::None,
        "obfs" | "obfs-local" | "simple-obfs" => SsPluginKind::Obfs,
        "shadow-tls" | "shadowtls" => SsPluginKind::ShadowTls,
        _ => SsPluginKind::Other,
    }
}

/// SIP003-escape a plugin option key/value (`\`, `;` and `=` are
/// backslash-escaped, per SIP003).
pub(crate) fn sip003_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | ';' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Split a SIP003 plugin string into (name, [(key, value?)])
/// honouring backslash escapes: an escaped `\;`/`\=`/`\\` inside a
/// value is data, not a separator. Bare keys yield `None` values.
fn sip003_parse(raw: &str) -> (String, Vec<(String, Option<String>)>) {
    // Segments of (char, was_escaped) so escaped separators survive
    // the split and can be told apart from structural ones.
    let mut segments: Vec<Vec<(char, bool)>> = vec![Vec::new()];
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => segments.last_mut().unwrap().push((next, true)),
                None => segments.last_mut().unwrap().push(('\\', true)),
            },
            ';' => segments.push(Vec::new()),
            _ => segments.last_mut().unwrap().push((c, false)),
        }
    }
    let render = |part: &[(char, bool)]| -> String { part.iter().map(|(c, _)| c).collect() };
    let mut iter = segments.into_iter();
    let name = iter.next().map(|s| render(&s)).unwrap_or_default();
    let mut opts = Vec::new();
    for segment in iter {
        if segment.iter().all(|(c, _)| c.is_whitespace()) {
            continue;
        }
        match segment.iter().position(|(c, esc)| *c == '=' && !esc) {
            Some(idx) => {
                let key = render(&segment[..idx]).trim().to_string();
                let value = render(&segment[idx + 1..]);
                if !key.is_empty() {
                    opts.push((key, Some(value)));
                }
            }
            None => {
                let key = render(&segment).trim().to_string();
                if !key.is_empty() {
                    opts.push((key, None));
                }
            }
        }
    }
    (name.trim().to_string(), opts)
}

/// Raw SIP003 string stored on the node, whether it lives in
/// `pluginRaw` or (defensively) inside the `plugin` field itself.
fn ss_plugin_raw(node: &ShareNode) -> Option<&str> {
    if let Some(raw) = value_str(&node.settings, &["pluginRaw"]) {
        return Some(raw);
    }
    value_str(&node.settings, &["plugin"]).filter(|p| p.contains(';'))
}

pub(crate) fn ss_plugin_kind(node: &ShareNode) -> SsPluginKind {
    if node.protocol != "shadowsocks" {
        return SsPluginKind::None;
    }
    let mut kind = SsPluginKind::None;
    let plugin_name = value_str(&node.settings, &["plugin"])
        .map(|p| p.split(';').next().unwrap_or("").to_string());
    let raw_name = ss_plugin_raw(node).map(|raw| sip003_parse(raw).0);
    for name in [plugin_name, raw_name].into_iter().flatten() {
        match ss_plugin_name_kind(&name) {
            // An unsupported plugin anywhere in the stored forms
            // wins: the node needs it to connect at all.
            SsPluginKind::Other => return SsPluginKind::Other,
            SsPluginKind::ShadowTls => kind = SsPluginKind::ShadowTls,
            SsPluginKind::Obfs => {
                if kind == SsPluginKind::None {
                    kind = SsPluginKind::Obfs;
                }
            }
            SsPluginKind::None => {}
        }
    }
    if node
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("shadowtls"))
    {
        kind = SsPluginKind::ShadowTls;
    }
    kind
}

fn ss_plugin_opts_map(node: &ShareNode) -> Option<&Value> {
    node.settings
        .get("pluginOpts")
        .or_else(|| node.settings.get("plugin-opts"))
        .filter(|v| v.is_object())
}

/// (mode, host, path) for a simple-obfs plugin, from whichever
/// representation stored it (clash `mode/host/path` opts or SIP003
/// `obfs/obfs-host/obfs-uri`). Mode defaults to `http`.
pub(crate) fn ss_obfs_opts(node: &ShareNode) -> Option<(String, String, String)> {
    let plugin_is_obfs = value_str(&node.settings, &["plugin"]).is_some_and(|p| {
        ss_plugin_name_kind(p.split(';').next().unwrap_or("")) == SsPluginKind::Obfs
    });
    let raw = ss_plugin_raw(node);
    let raw_opts = raw
        .filter(|r| ss_plugin_name_kind(&sip003_parse(r).0) == SsPluginKind::Obfs)
        .map(|r| sip003_parse(r).1);
    if !plugin_is_obfs && raw_opts.is_none() {
        return None;
    }
    let opts = ss_plugin_opts_map(node);
    let pick = |map_keys: &[&str], raw_keys: &[&str]| -> String {
        if let Some(opts) = opts {
            if let Some(v) = value_str(opts, map_keys) {
                return v.to_string();
            }
        }
        if let Some(raw_opts) = &raw_opts {
            for key in raw_keys {
                if let Some((_, Some(v))) = raw_opts.iter().find(|(k, _)| k == key) {
                    if !v.is_empty() {
                        return v.clone();
                    }
                }
            }
        }
        String::new()
    };
    let mode = pick(&["mode", "obfs"], &["obfs", "mode"]);
    Some((
        if mode.is_empty() { "http".into() } else { mode },
        pick(&["host", "obfs-host"], &["obfs-host", "host"]),
        pick(&["path", "obfs-uri"], &["obfs-uri", "path"]),
    ))
}

/// (host/SNI, password, version) for a ShadowTLS-wrapped SS node,
/// from the security block or a shadow-tls plugin representation.
/// Version defaults to 3 (the native inbound form).
pub(crate) fn shadowtls_params(node: &ShareNode) -> Option<(String, String, i64)> {
    if node.protocol != "shadowsocks" {
        return None;
    }
    let sec_is_shadowtls = node
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("shadowtls"));
    if sec_is_shadowtls {
        // The handshake host is its own field; sni is the fallback
        // for nodes stored before it existed.
        let host = value_str(
            &node.security,
            &["shadowTlsHandshakeHost", "shadow-tls-handshake-host"],
        )
        .unwrap_or_else(|| node_sni(node));
        return Some((
            if host.is_empty() {
                "www.microsoft.com".into()
            } else {
                host.to_string()
            },
            value_str(&node.security, &["shadowTlsPassword", "password"])
                .unwrap_or("")
                .to_string(),
            value_i64(
                &node.security,
                &["shadowTlsVersion", "shadow-tls-version", "version"],
            )
            .unwrap_or(3),
        ));
    }
    if ss_plugin_kind(node) != SsPluginKind::ShadowTls {
        return None;
    }
    let opts = ss_plugin_opts_map(node);
    let raw_opts = ss_plugin_raw(node)
        .filter(|r| ss_plugin_name_kind(&sip003_parse(r).0) == SsPluginKind::ShadowTls)
        .map(|r| sip003_parse(r).1);
    let pick = |key: &str| -> String {
        if let Some(opts) = opts {
            if let Some(v) = value_str(opts, &[key]) {
                return v.to_string();
            }
        }
        if let Some(raw_opts) = &raw_opts {
            if let Some((_, Some(v))) = raw_opts.iter().find(|(k, _)| k == key) {
                return v.clone();
            }
        }
        String::new()
    };
    let host = {
        let h = pick("host");
        if h.is_empty() { pick("handshake-host") } else { h }
    };
    let version = opts
        .and_then(|o| value_i64(o, &["version"]))
        .or_else(|| pick("version").trim().parse::<i64>().ok())
        .unwrap_or(3);
    Some((
        if host.is_empty() {
            "www.microsoft.com".into()
        } else {
            host
        },
        pick("password"),
        version,
    ))
}

/// uTLS fingerprint for the ShadowTLS handshake
/// (security.shadowTlsFingerprint), falling back to the generic
/// client fingerprint. Empty when neither is stored.
pub(crate) fn shadowtls_fingerprint(node: &ShareNode) -> String {
    if let Some(fp) = value_str(
        &node.security,
        &["shadowTlsFingerprint", "shadow-tls-fingerprint"],
    ) {
        return fp.to_string();
    }
    if let Some(opts) = ss_plugin_opts_map(node) {
        if let Some(fp) = value_str(
            opts,
            &["fingerprint", "client-fingerprint", "fp"],
        ) {
            return fp.to_string();
        }
    }
    if let Some(raw_opts) = ss_plugin_raw(node)
        .filter(|r| ss_plugin_name_kind(&sip003_parse(r).0) == SsPluginKind::ShadowTls)
        .map(|r| sip003_parse(r).1)
    {
        for key in ["fingerprint", "client-fingerprint", "fp"] {
            if let Some((_, Some(v))) = raw_opts.iter().find(|(k, _)| k == key) {
                if !v.is_empty() {
                    return v.clone();
                }
            }
        }
    }
    node_fingerprint(node).to_string()
}

/// Clash/mihomo-style (plugin, plugin-opts) for an SS node, whatever
/// representation stored the plugin. Obfs is spelled `obfs` with
/// `mode/host[/path]` opts here (mihomo's dialect), shadow-tls keeps
/// `host/password/version`.
pub(crate) fn ss_clash_plugin(node: &ShareNode) -> Option<(String, Value)> {
    match ss_plugin_kind(node) {
        SsPluginKind::None => None,
        SsPluginKind::ShadowTls => {
            let (host, password, version) = shadowtls_params(node)?;
            let mut opts =
                json!({ "host": host, "password": password, "version": version });
            let fp = shadowtls_fingerprint(node);
            if !fp.is_empty() {
                opts["fingerprint"] = json!(fp);
            }
            if node_insecure(node) {
                opts["skip-cert-verify"] = json!(true);
            }
            Some(("shadow-tls".into(), opts))
        }
        SsPluginKind::Obfs => {
            let (mode, host, path) = ss_obfs_opts(node)?;
            let mut opts = json!({ "mode": mode });
            if !host.is_empty() {
                opts["host"] = json!(host);
            }
            if !path.is_empty() {
                opts["path"] = json!(path);
            }
            Some(("obfs".into(), opts))
        }
        SsPluginKind::Other => {
            let name = ss_plugin_raw(node)
                .map(|raw| sip003_parse(raw).0)
                .or_else(|| {
                    value_str(&node.settings, &["plugin"])
                        .map(|p| p.split(';').next().unwrap_or("").trim().to_string())
                })
                .filter(|n| !n.is_empty())?;
            let opts = if let Some(map) = ss_plugin_opts_map(node) {
                map.clone()
            } else if let Some(raw) = ss_plugin_raw(node) {
                let mut map = serde_json::Map::new();
                for (k, v) in sip003_parse(raw).1 {
                    map.insert(k, v.map(|v| json!(v)).unwrap_or_else(|| json!(true)));
                }
                Value::Object(map)
            } else {
                json!({})
            };
            Some((name, opts))
        }
    }
}

pub(crate) fn node_alpn(node: &ShareNode) -> Vec<String> {
    let mut out = value_str_list(&node.security, &["alpn"]);
    if out.is_empty() {
        out = value_str_list(&node.settings, &["alpn"]);
    }
    out
}

pub(crate) fn node_public_key(node: &ShareNode) -> &str {
    value_str(
        &node.security,
        &["realityPublicKey", "publicKey", "public-key", "pbk"],
    )
    .unwrap_or("")
}

pub(crate) fn node_short_id(node: &ShareNode) -> &str {
    value_str(&node.security, &["shortId", "short-id", "sid"])
        .or_else(|| {
            ["realityShortIds", "shortIds"]
                .iter()
                .filter_map(|k| node.security.get(k).and_then(|v| v.as_array()))
                .filter_map(|a| a.first().and_then(|v| v.as_str()))
                .find(|s| !s.is_empty())
        })
        .unwrap_or("")
}

pub(crate) fn node_alter_id(node: &ShareNode) -> i64 {
    value_i64(&node.settings, &["alterId", "aid"]).unwrap_or(0)
}

/// Username for socks/http/mieru/naive: the per-subscription override
/// wins (native inbounds authenticate the client label), then the
/// username an imported node carried, then the native admin label.
pub(crate) fn node_username(node: &ShareNode, username_override: Option<&str>) -> String {
    if !node_is_remote(node) {
        if let Some(u) = username_override.filter(|u| !u.is_empty()) {
            return u.to_string();
        }
    }
    value_str(&node.settings, &["username", "user"])
        .unwrap_or("admin")
        .to_string()
}

/// Port-hopping range ("20000-30000" / "20000,30000-31000"), from
/// whichever alias the importer stored.
pub(crate) fn node_ports(node: &ShareNode) -> String {
    if let Some(s) = value_str(
        &node.settings,
        &["ports", "mport", "portRange", "port-range", "portHopping"],
    ) {
        // Canonical form is comma-separated hyphen ranges
        // ("20000-21000,22000-23000"); Surge writes semicolons and
        // sing-box/Loon write colon ranges.
        return s
            .trim()
            .replace(';', ",")
            .replace(':', "-")
            .split(',')
            .map(|r| r.trim())
            .filter(|r| !r.is_empty())
            .collect::<Vec<_>>()
            .join(",");
    }
    match node.settings.get("ports") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(","),
        _ => String::new(),
    }
}

/// Security type, lower-cased (`tls` / `reality` / `none` / ...).
pub(crate) fn node_security_type(node: &ShareNode) -> String {
    node.security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase()
}

pub(crate) fn node_is_reality(node: &ShareNode) -> bool {
    node_security_type(node) == "reality"
}

/// Mieru carrier transport (`TCP` / `UDP`) from whichever field
/// stored it: transport.type (native + clash import), or the
/// settings aliases a mierus link / manual entry may carry.
pub(crate) fn mieru_transport(node: &ShareNode) -> &'static str {
    let raw = value_str(&node.transport, &["type"])
        .or_else(|| value_str(&node.settings, &["transport", "mieruTransport", "protocol"]))
        .unwrap_or("tcp");
    if raw.trim().eq_ignore_ascii_case("udp") {
        "UDP"
    } else {
        "TCP"
    }
}

/// (obfs type, obfs password) for hysteria2 / snell style obfuscation.
/// The canonical hysteria2 type lives in `settings.obfsType`
/// (`salamander` | `gecko` | `none`); it wins over the legacy
/// `obfs` string/object an importer may have stored, so a gecko
/// node is never re-emitted as salamander. An explicit `none`
/// disables obfuscation even if a legacy `obfs` value lingers.
pub(crate) fn node_obfs(node: &ShareNode) -> (String, String) {
    let ty = match value_str(&node.settings, &["obfsType", "obfs-type", "obfs_type"]) {
        Some(t) => {
            let t = t.trim().to_ascii_lowercase();
            if t == "none" { String::new() } else { t }
        }
        None => value_str(&node.settings, &["obfs"])
            .or_else(|| {
                node.settings
                    .get("obfs")
                    .and_then(|o| o.get("type"))
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
    };
    let pwd = value_str(&node.settings, &["obfsPassword", "obfs-password"])
        .or_else(|| {
            node.settings
                .get("obfs")
                .and_then(|o| o.get("password"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("")
        .to_string();
    (ty, pwd)
}

pub(crate) fn transport_host(node: &ShareNode) -> &str {
    value_str(&node.transport, &["host", "wsHost", "ws-host"])
        .or_else(|| {
            node.transport
                .get("headers")
                .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
}

pub(crate) fn transport_path(node: &ShareNode) -> &str {
    value_str(&node.transport, &["path"]).unwrap_or("")
}

pub(crate) fn transport_service_name(node: &ShareNode) -> &str {
    value_str(
        &node.transport,
        &["serviceName", "service-name", "grpcServiceName"],
    )
    .unwrap_or("")
}

fn push_param(params: &mut Vec<String>, key: &str, value: &str) {
    if !value.is_empty() {
        params.push(format!("{key}={}", urlencoding::encode(value)));
    }
}

/// sni / fp / insecure / alpn (+ reality pbk/sid) query params shared
/// by the TLS-bearing share links. A stored fingerprint is echoed
/// as-is; reality without one keeps the historical chrome default.
fn push_tls_params(params: &mut Vec<String>, node: &ShareNode, sec_type: &str) {
    push_param(params, "sni", node_sni(node));
    // QUIC protocols (hysteria2/tuic) have no uTLS ClientHello to
    // fingerprint: never hand out fp for them, even when a stale
    // fingerprint is stored.
    let quic = matches!(node.protocol.as_str(), "hysteria2" | "tuic");
    let fp = node_fingerprint(node);
    if !quic && !fp.is_empty() {
        push_param(params, "fp", fp);
    } else if !quic && sec_type == "reality" {
        params.push("fp=chrome".into());
    }
    if sec_type == "reality" && !quic {
        push_param(params, "pbk", node_public_key(node));
        push_param(params, "sid", node_short_id(node));
    }
    if node_insecure(node) {
        params.push("insecure=1".into());
    }
    // Certificate pin, distinct from the uTLS fp above. The share
    // link spelling is pinSHA256 (hysteria2/trojan/vless URI spec).
    push_param(params, "pinSHA256", node_cert_fingerprint(node));
    if let Some((config, _query)) = node_ech(node) {
        if !config.is_empty() {
            push_param(params, "ech", &config);
        }
    }
    let alpn = node_alpn(node);
    if !alpn.is_empty() {
        push_param(params, "alpn", &alpn.join(","));
    }
}

fn push_transport_params(params: &mut Vec<String>, node: &ShareNode, net_type: &str) {
    match net_type {
        "ws" | "httpupgrade" | "xhttp" | "h2" | "http" => {
            push_param(params, "host", transport_host(node));
            let path = transport_path(node);
            push_param(params, "path", if path.is_empty() { "/" } else { path });
            if net_type == "xhttp" {
                push_param(
                    params,
                    "mode",
                    value_str(&node.transport, &["mode"]).unwrap_or(""),
                );
            }
            // Extra headers beyond Host ride as a JSON object; the
            // importer reads the same spelling back.
            let extra: Vec<(String, String)> = transport_headers(node)
                .into_iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                .collect();
            if !extra.is_empty() {
                let obj: serde_json::Map<String, Value> = extra
                    .into_iter()
                    .map(|(k, v)| (k, json!(v)))
                    .collect();
                push_param(params, "headers", &Value::Object(obj).to_string());
            }
            if let Some(ed) = transport_max_early_data(node) {
                params.push(format!("maxEarlyData={ed}"));
            }
            push_param(
                params,
                "earlyDataHeaderName",
                transport_early_data_header(node),
            );
        }
        "grpc" => {
            let sn = transport_service_name(node);
            let sn = if sn.is_empty() { transport_path(node) } else { sn };
            push_param(params, "serviceName", sn);
            push_param(params, "authority", transport_authority(node));
            if transport_multi_mode(node) {
                params.push("multiMode=1".into());
            }
        }
        _ => {}
    }
}

/// Share URI for a node, or `None` when no usable link exists
/// (currently: a Reality node whose public key is missing — a link
/// without `pbk` cannot connect, so callers skip the node instead
/// of handing out a broken link).
pub fn build_share_uri(
    node: &ShareNode,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> Option<String> {
    if node_reality_missing_pbk(node) {
        return None;
    }
    // No share URI can carry these nodes, so generic/base64 and
    // Shadowrocket subscriptions skip them instead of handing out a
    // broken link: WireGuard has no keyless URI form (the generic
    // `wireguard://host:port` fallback carried no keys at all), and
    // a token-only TUIC (v4, no uuid) has no tuic:// form clients
    // accept as v5. Mihomo still emits both (token / wireguard).
    if node.protocol == "wireguard" {
        return None;
    }
    if node.protocol == "tuic" && effective_uuid(node, uuid_override).is_empty() {
        return None;
    }
    // Hysteria2 obfuscation we cannot name (unknown type, or a type
    // with no password) must not degrade to plain/salamander.
    if node.protocol == "hysteria2" {
        let (obfs_ty, obfs_pwd) = node_obfs(node);
        if !obfs_ty.is_empty() && (obfs_pwd.is_empty() || !matches!(obfs_ty.as_str(), "salamander" | "gecko")) {
            return None;
        }
    }
    // TLS wrappers / layers no share URI can carry: skip instead
    // of handing out a link that connects without them. (SS +
    // ShadowTLS is the exception: it rides the SIP003 plugin.)
    if node_restls(node).is_some()
        || node_jls(node).is_some()
        || node_trojan_ss(node).is_some()
        || (node_security_type(node) == "shadowtls" && node.protocol != "shadowsocks")
    {
        return None;
    }
    let name_enc = urlencoding::encode(&node.name);
    let uuid = effective_uuid(node, uuid_override);
    let password_owned = effective_client_password(node, pwd_override);
    let password = password_owned.as_str();
    let host = format_host(&node.server);
    let port = node.port;
    let sec_owned = node_security_type(node);
    let sec_type = sec_owned.as_str();
    let net_owned = node
        .transport
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    let net_type = net_owned.as_str();
    let sni = node_sni(node);

    Some(match node.protocol.as_str() {
        "vless" => {
            let mut params = vec![
                format!("type={}", urlencoding::encode(net_type)),
                format!("security={}", urlencoding::encode(sec_type)),
            ];
            if let Some(enc) = value_str(&node.settings, &["encryption"]) {
                params.push(format!("encryption={}", urlencoding::encode(enc)));
            }
            // Flow only in the combination clients accept (vision
            // over tcp+tls/reality); otherwise omit it, keep the node.
            if let Some(flow) = valid_vless_flow(node) {
                push_param(&mut params, "flow", flow);
            }
            push_param(&mut params, "packetEncoding", &node_packet_encoding(node));
            if value_bool(&node.settings, &["udp"]) == Some(false) {
                params.push("udp=0".into());
            }
            if !node_support_x25519_mlkem768(node) {
                params.push("supportX25519Mlkem768=0".into());
            } else if value_bool(
                &node.settings,
                &["supportX25519Mlkem768", "support-x25519mlkem768"],
            ) == Some(true)
            {
                params.push("supportX25519Mlkem768=1".into());
            }
            push_tls_params(&mut params, node, sec_type);
            push_transport_params(&mut params, node, net_type);
            format!(
                "vless://{}@{host}:{port}?{}#{name_enc}",
                urlencoding::encode(uuid),
                params.join("&")
            )
        }
        "vmess" => {
            let path = if net_type == "grpc" {
                let sn = transport_service_name(node);
                if sn.is_empty() { transport_path(node) } else { sn }
            } else {
                let p = transport_path(node);
                if p.is_empty() { "/" } else { p }
            };
            let mut obj = json!({
                "v": "2",
                "ps": node.name,
                // JSON value, not URI authority: keep the bare host
                // (no IPv6 brackets), control chars stripped.
                "add": strip_crlf(&node.server)
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| strip_crlf(&node.server)),
                "port": port.to_string(),
                "id": uuid,
                "aid": node_alter_id(node).to_string(),
                "scy": value_str(&node.settings, &["cipher", "security"]).unwrap_or("auto"),
                "net": net_type,
                "type": value_str(&node.transport, &["headerType"]).unwrap_or("none"),
                "host": transport_host(node),
                "path": path,
                // Reality rides the TLS layer in the vmess JSON:
                // tls="tls" plus pbk/sid (and security="reality"
                // for parsers that key off it) instead of the
                // historical tls="" that dropped Reality entirely.
                "tls": if sec_type == "tls" || sec_type == "reality" { "tls" } else { "" },
                "sni": sni,
            });
            if sec_type == "reality" {
                obj["security"] = json!("reality");
                obj["pbk"] = json!(node_public_key(node));
                let sid = node_short_id(node);
                if !sid.is_empty() {
                    obj["sid"] = json!(sid);
                }
            }
            if let Some(udp) = value_bool(&node.settings, &["udp"]) {
                obj["udp"] = json!(udp);
            }
            obj["packetEncoding"] = json!(node_packet_encoding(node));
            if let Some(v) = value_bool(
                &node.settings,
                &["globalPadding", "global-padding", "global_padding"],
            ) {
                obj["globalPadding"] = json!(v);
            }
            if let Some(v) = value_bool(
                &node.settings,
                &[
                    "authenticatedLength",
                    "authenticated-length",
                    "authenticated_length",
                ],
            ) {
                obj["authenticatedLength"] = json!(v);
            }
            let pin = node_cert_fingerprint(node);
            if !pin.is_empty() {
                obj["pinSHA256"] = json!(pin);
            }
            if let Some((config, _)) = node_ech(node) {
                if !config.is_empty() {
                    obj["ech"] = json!(config);
                }
            }
            let extra_headers: Vec<(String, String)> = transport_headers(node)
                .into_iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                .collect();
            if !extra_headers.is_empty() {
                obj["headers"] = Value::Object(
                    extra_headers
                        .into_iter()
                        .map(|(k, v)| (k, json!(v)))
                        .collect(),
                );
            }
            if let Some(ed) = transport_max_early_data(node) {
                obj["maxEarlyData"] = json!(ed);
            }
            let edh = transport_early_data_header(node);
            if !edh.is_empty() {
                obj["earlyDataHeaderName"] = json!(edh);
            }
            let authority = transport_authority(node);
            if !authority.is_empty() {
                obj["authority"] = json!(authority);
            }
            if transport_multi_mode(node) {
                obj["multiMode"] = json!(true);
            }
            let fp = node_fingerprint(node);
            if !fp.is_empty() {
                obj["fp"] = json!(fp);
            } else if sec_type == "reality" {
                obj["fp"] = json!("chrome");
            }
            if node_insecure(node) {
                obj["allowInsecure"] = json!(true);
            }
            let alpn = node_alpn(node);
            if !alpn.is_empty() {
                obj["alpn"] = json!(alpn.join(","));
            }
            let b64 = general_purpose::STANDARD.encode(obj.to_string());
            format!("vmess://{b64}")
        }
        "trojan" => {
            let mut params = vec![
                format!("type={}", urlencoding::encode(net_type)),
                format!("security={}", urlencoding::encode(sec_type)),
            ];
            push_tls_params(&mut params, node, sec_type);
            push_transport_params(&mut params, node, net_type);
            if value_bool(&node.settings, &["udp"]) == Some(false) {
                params.push("udp=0".into());
            }
            format!(
                "trojan://{}@{host}:{port}?{}#{name_enc}",
                urlencoding::encode(password),
                params.join("&")
            )
        }
        "shadowsocks" => {
            let method = node_ss_method(node);
            // SIP022: SS-2022 userinfo is the plaintext
            // `method:password` percent-encoded (the colon becomes
            // %3A, as do `+`/`/`/`=` in the base64 PSK, and the
            // serverPSK:userPSK separator colon in multi-user form).
            // Legacy methods keep SIP002 base64url userinfo.
            let userinfo = if crate::kernel::ss2022_key_len(&method).is_some() {
                urlencoding::encode(&format!("{method}:{password}")).into_owned()
            } else {
                general_purpose::URL_SAFE_NO_PAD.encode(format!("{method}:{password}"))
            };
            let mut params = Vec::new();
            if let Some(plugin) = ss_plugin_string(node) {
                push_param(&mut params, "plugin", &plugin);
            }
            // Client-side SS knobs ride the link under their
            // canonical settings names; only stored values are
            // emitted so a plain node stays a plain SIP002 link.
            for (param, keys) in [
                ("udp", &["udp"][..]),
                ("udpOverTcp", &["udpOverTcp", "udp-over-tcp"][..]),
                ("multiplex", &["multiplex"][..]),
                ("tcpFastOpen", &["tcpFastOpen", "tcp-fast-open", "tfo"][..]),
            ] {
                if let Some(v) = value_bool(&node.settings, keys) {
                    params.push(format!("{param}={}", if v { 1 } else { 0 }));
                }
            }
            if let Some(v) = value_i64(
                &node.settings,
                &["udpOverTcpVersion", "udp-over-tcp-version"],
            ) {
                params.push(format!("udpOverTcpVersion={v}"));
            }
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
            // SIP002: a plugin parameter is preceded by `/?`, not `?`.
            let q = if params.is_empty() {
                String::new()
            } else {
                format!("/?{}", params.join("&"))
            };
            format!("ss://{userinfo}@{host}:{port}{q}#{name_enc}")
        }
        "hysteria2" => {
            let mut params = Vec::new();
            push_tls_params(&mut params, node, "tls");
            let (obfs_ty, obfs_pwd) = node_obfs(node);
            if !obfs_pwd.is_empty() {
                push_param(
                    &mut params,
                    "obfs",
                    if obfs_ty.is_empty() { "salamander" } else { &obfs_ty },
                );
                push_param(&mut params, "obfs-password", &obfs_pwd);
            }
            push_param(&mut params, "mport", &node_ports(node));
            if let Some((lo, hi)) = node_hop_interval(node) {
                push_param(&mut params, "hop-interval", &hop_interval_string(lo, hi));
            }
            if let Some(up) = value_bandwidth_mbps(&node.settings, &["up", "upMbps", "up_mbps"]) {
                params.push(format!("up={up}"));
            }
            if let Some(down) =
                value_bandwidth_mbps(&node.settings, &["down", "downMbps", "down_mbps"])
            {
                params.push(format!("down={down}"));
            }
            push_param(
                &mut params,
                "bbr-profile",
                value_str(&node.settings, &["bbrProfile", "bbr-profile", "bbr_profile"])
                    .unwrap_or(""),
            );
            if value_bool(
                &node.settings,
                &["ignoreClientBandwidth", "ignore-client-bandwidth"],
            ) == Some(true)
            {
                params.push("ignore-client-bandwidth=1".into());
            }
            let q = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "hysteria2://{}@{host}:{port}{q}#{name_enc}",
                urlencoding::encode(password)
            )
        }
        "tuic" => {
            let congestion = value_str(
                &node.settings,
                &["congestionControl", "congestion_control", "congestion"],
            )
            .unwrap_or("bbr");
            let mut params = vec![format!(
                "congestion_control={}",
                urlencoding::encode(congestion)
            )];
            push_tls_params(&mut params, node, "tls");
            if value_bool(&node.settings, &["udpOverStream", "udp_over_stream"])
                .unwrap_or(false)
            {
                params.push("udp_over_stream=1".into());
            } else {
                push_param(
                    &mut params,
                    "udp_relay_mode",
                    value_str(&node.settings, &["udpRelayMode", "udp_relay_mode"])
                        .unwrap_or(""),
                );
            }
            if value_bool(&node.settings, &["disableSni", "disable-sni"]).unwrap_or(false) {
                params.push("disable_sni=1".into());
            }
            if node_zero_rtt(node) == Some(true) {
                params.push("reduce_rtt=1".into());
            }
            if let Some(secs) = value_duration_secs(&node.settings, &["heartbeat"]) {
                params.push(format!("heartbeat={secs}s"));
            }
            if let Some(secs) =
                value_duration_secs(&node.settings, &["authTimeout", "auth_timeout"])
            {
                params.push(format!("auth-timeout={secs}s"));
            }
            push_param(&mut params, "mport", &node_ports(node));
            if let Some((lo, hi)) = node_hop_interval(node) {
                push_param(&mut params, "hop-interval", &hop_interval_string(lo, hi));
            }
            format!(
                "tuic://{}:{}@{host}:{port}?{}#{name_enc}",
                urlencoding::encode(uuid),
                urlencoding::encode(password),
                params.join("&")
            )
        }
        "anytls" => {
            let mut params = Vec::new();
            push_tls_params(&mut params, node, "tls");
            let (check, timeout, min_idle) = anytls_idle_session(&node.settings);
            params.push(format!("idle-session-check-interval={check}"));
            params.push(format!("idle-session-timeout={timeout}"));
            params.push(format!("min-idle-session={min_idle}"));
            if value_bool(&node.settings, &["udp"]) == Some(false) {
                params.push("udp=0".into());
            }
            let q = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "anytls://{}@{host}:{port}{q}#{name_enc}",
                urlencoding::encode(password)
            )
        }
        "snell" => {
            let ver = value_i64(&node.settings, &["snellVersion", "version"]).unwrap_or(5);
            let mut params = vec![format!("version={ver}")];
            if ver == 6 {
                if let Some(mode) = snell_mode(&node.settings) {
                    if mode != "default" {
                        push_param(&mut params, "mode", mode);
                    }
                }
            }
            let (obfs_ty, _) = node_obfs(node);
            push_param(&mut params, "obfs", &obfs_ty);
            push_param(
                &mut params,
                "obfs-host",
                value_str(&node.settings, &["obfsHost", "obfs-host"])
                    .unwrap_or_else(|| transport_host(node)),
            );
            push_param(
                &mut params,
                "obfs-uri",
                value_str(&node.settings, &["obfsUri", "obfs-uri"]).unwrap_or(""),
            );
            if value_bool(&node.settings, &["reuse"]) == Some(true) {
                params.push("reuse=1".into());
            }
            push_param(&mut params, "userkey", node_snell_userkey(node));
            if value_bool(&node.settings, &["udp"]) == Some(false) {
                params.push("udp=0".into());
            }
            format!(
                "snell://{}@{host}:{port}?{}#{name_enc}",
                urlencoding::encode(password),
                params.join("&")
            )
        }
        "mieru" => {
            // Official simple sharing link (mieru export config
            // simple): mierus://user:pass@server?profile=..&port=..
            // &protocol=TCP|UDP[&multiplexing=..][&handshake-mode=..]
            // [&mtu=..][&traffic-pattern=..]. The port lives in the
            // query (a range rides port=9998-9999), not the
            // authority; the old mieru://user:pass@host:port form is
            // still accepted on import.
            let user = node_username(node, username_override);
            let profile = if node.name.trim().is_empty() {
                "default".to_string()
            } else {
                node.name.trim().to_string()
            };
            let port_value = value_str(&node.settings, &["portRange", "port-range"])
                .map(|v| v.trim().replace(':', "-"))
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| port.to_string());
            let mut params = vec![
                format!("profile={}", urlencoding::encode(&profile)),
                format!("port={}", urlencoding::encode(&port_value)),
                format!("protocol={}", mieru_transport(node)),
            ];
            if let Some(mux) = mieru_multiplexing(&node.settings) {
                push_param(&mut params, "multiplexing", mux);
            }
            if let Some(hs) = mieru_handshake_mode(&node.settings) {
                push_param(&mut params, "handshake-mode", hs);
            }
            if let Some(mtu) = value_i64(&node.settings, &["mtu"]).filter(|v| *v > 0) {
                push_param(&mut params, "mtu", &mtu.to_string());
            }
            push_param(
                &mut params,
                "traffic-pattern",
                value_str(&node.settings, &["trafficPattern", "traffic-pattern"]).unwrap_or(""),
            );
            push_param(
                &mut params,
                "dns-strategy",
                value_str(&node.settings, &["dnsStrategy", "dns-strategy"]).unwrap_or(""),
            );
            push_param(
                &mut params,
                "listen",
                value_str(&node.settings, &["listen"]).unwrap_or(""),
            );
            format!(
                "mierus://{}:{}@{host}?{}#{name_enc}",
                urlencoding::encode(&user),
                urlencoding::encode(password),
                params.join("&")
            )
        }
        "socks" | "http" | "naive" => {
            // Kernel accounts are per-client labels (admin/global/sub-N),
            // not the inbound settings username; an imported node with
            // no override keeps the username it was imported with.
            let user = node_username(node, username_override);
            let scheme = match node.protocol.as_str() {
                "socks" => "socks5",
                "http" if sec_type == "tls" => "https",
                "naive" => "naive+https",
                other => other,
            };
            let mut params = Vec::new();
            if node.protocol == "naive" {
                // sing-box naive TLS supports only server_name /
                // certificate / ech: never hand out insecure, a
                // certificate pin, alpn or a uTLS fingerprint.
                push_param(&mut params, "sni", sni);
                if let Some((config, _)) = node_ech(node) {
                    if !config.is_empty() {
                        push_param(&mut params, "ech", &config);
                    }
                }
                if let Some(v) = value_bool(&node.settings, &["quic"]) {
                    params.push(format!("quic={}", if v { 1 } else { 0 }));
                }
                push_param(
                    &mut params,
                    "congestionControl",
                    value_str(
                        &node.settings,
                        &["congestionControl", "quic_congestion_control"],
                    )
                    .unwrap_or(""),
                );
                if let Some(v) = value_bool(
                    &node.settings,
                    &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"],
                ) {
                    params.push(format!("udpOverTcp={}", if v { 1 } else { 0 }));
                }
                if let Some(v) = value_i64(&node.settings, &["insecureConcurrency"]) {
                    params.push(format!("insecureConcurrency={v}"));
                }
            } else if sec_type == "tls" {
                push_tls_params(&mut params, node, "tls");
            }
            if value_bool(&node.settings, &["udp"]) == Some(false) {
                params.push("udp=0".into());
            }
            let q = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "{scheme}://{}:{}@{host}:{port}{q}#{name_enc}",
                urlencoding::encode(&user),
                urlencoding::encode(password)
            )
        }
        _ => format!("{}://{host}:{port}#{name_enc}", urlencoding::encode(&node.protocol)),
    })
}

/// SIP003 plugin string for an ss share link / sing-box plugin_opts,
/// built from whichever representation stored the plugin:
/// - ShadowTLS (security block or plugin form) is synthesized as
///   `shadow-tls;host=..;password=..;version=..`;
/// - simple-obfs is normalized to SIP003 dialect
///   `obfs-local;obfs=<mode>;obfs-host=<host>[;obfs-uri=<path>]`
///   (clash-style `plugin: obfs` + `mode/host` opts must not leak
///   into a URI or sing-box, which speak SIP003);
/// - other plugins keep a stored raw SIP003 string verbatim, else
///   are rebuilt from plugin + pluginOpts.
/// Constructed option keys/values are SIP003-escaped.
fn ss_plugin_string(node: &ShareNode) -> Option<String> {
    match ss_plugin_kind(node) {
        SsPluginKind::None => None,
        SsPluginKind::ShadowTls => {
            let (host, password, version) = shadowtls_params(node)?;
            let mut out = format!(
                "shadow-tls;host={};password={};version={version}",
                sip003_escape(&host),
                sip003_escape(&password)
            );
            let fp = shadowtls_fingerprint(node);
            if !fp.is_empty() {
                out.push_str(&format!(";fingerprint={}", sip003_escape(&fp)));
            }
            if node_insecure(node) {
                out.push_str(";insecure=1");
            }
            Some(out)
        }
        SsPluginKind::Obfs => {
            let (mode, host, path) = ss_obfs_opts(node)?;
            let mut parts = vec![
                "obfs-local".to_string(),
                format!("obfs={}", sip003_escape(&mode)),
            ];
            if !host.is_empty() {
                parts.push(format!("obfs-host={}", sip003_escape(&host)));
            }
            if !path.is_empty() {
                parts.push(format!("obfs-uri={}", sip003_escape(&path)));
            }
            // Preserve unknown options a raw string carried.
            if let Some(raw) = ss_plugin_raw(node) {
                for (k, v) in sip003_parse(raw).1 {
                    if matches!(
                        k.as_str(),
                        "obfs" | "obfs-host" | "obfs-uri" | "mode" | "host" | "path"
                    ) {
                        continue;
                    }
                    parts.push(match v {
                        Some(v) => format!("{}={}", sip003_escape(&k), sip003_escape(&v)),
                        None => sip003_escape(&k),
                    });
                }
            }
            Some(parts.join(";"))
        }
        SsPluginKind::Other => {
            if let Some(raw) = ss_plugin_raw(node) {
                return Some(raw.to_string());
            }
            let plugin = value_str(&node.settings, &["plugin"])?;
            let mut parts = vec![plugin.trim().to_string()];
            if let Some(opts) = ss_plugin_opts_map(node).and_then(|v| v.as_object()) {
                for (k, v) in opts {
                    match v {
                        Value::Bool(true) => parts.push(sip003_escape(k)),
                        Value::Bool(false) | Value::Null => {}
                        Value::String(s) if !s.is_empty() => {
                            parts.push(format!("{}={}", sip003_escape(k), sip003_escape(s)))
                        }
                        Value::String(_) => {}
                        other => parts.push(format!(
                            "{}={}",
                            sip003_escape(k),
                            sip003_escape(&other.to_string())
                        )),
                    }
                }
            }
            Some(parts.join(";"))
        }
    }
}

/// (plugin name, SIP003 plugin_opts) pair for sing-box, which takes
/// the two as separate fields (`plugin: "obfs-local"`,
/// `plugin_opts: "obfs=http;obfs-host=.."`).
pub(crate) fn ss_plugin_sip003(node: &ShareNode) -> Option<(String, String)> {
    let raw = ss_plugin_string(node)?;
    Some(match raw.split_once(';') {
        Some((name, opts)) => (name.to_string(), opts.to_string()),
        None => (raw, String::new()),
    })
}

/// Split on top-level commas, honouring double quotes and
/// []/() /{} nesting (Loon `peers=[{...}]`, Surge `peer=(...)`,
/// quoted `port-hopping="20000-30000;443"`).
fn split_top_level(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_quotes = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            '\\' if in_quotes => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '[' | '(' | '{' if !in_quotes => {
                depth += 1;
                cur.push(c);
            }
            ']' | ')' | '}' if !in_quotes => {
                depth -= 1;
                cur.push(c);
            }
            ',' if !in_quotes && depth == 0 => {
                out.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        s.to_string()
    }
}

type TextKv = Vec<(String, String)>;

fn kv_get<'a>(kv: &'a TextKv, keys: &[&str]) -> Option<&'a str> {
    kv.iter()
        .find(|(k, v)| keys.contains(&k.as_str()) && !v.is_empty())
        .map(|(_, v)| v.as_str())
}

fn kv_bool(kv: &TextKv, keys: &[&str]) -> Option<bool> {
    kv_get(kv, keys).map(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn kv_i64(kv: &TextKv, keys: &[&str]) -> Option<i64> {
    kv_get(kv, keys).and_then(|v| v.trim().parse::<i64>().ok())
}

/// "20000-30000;443" (Surge) / "20000:20100,30000:30100" (Loon)
/// -> canonical "20000-30000,443" / "20000-20100,30000-30100".
fn normalize_ports_str(raw: &str) -> String {
    raw.split([';', ','])
        .map(|seg| seg.trim().replace(':', "-"))
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

fn split_endpoint(raw: &str) -> Option<(String, u16)> {
    let raw = raw.trim();
    let (host, port) = raw.rsplit_once(':')?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let port = port.trim().parse::<u16>().ok()?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

fn text_node(
    name: &str,
    protocol: &str,
    server: String,
    port: u16,
    settings: serde_json::Map<String, Value>,
    transport: serde_json::Map<String, Value>,
    security: serde_json::Map<String, Value>,
) -> ShareNode {
    ShareNode {
        id: 0,
        name: name.to_string(),
        protocol: protocol.into(),
        server,
        port,
        settings: Value::Object(settings),
        transport: Value::Object(transport),
        security: Value::Object(security),
        extra: json!({}),
        region: String::new(),
        tags: String::new(),
        remark: String::new(),
    }
}

/// Transport block from Surge/Loon kv: ws (+headers), grpc
/// (authority rides host= in Loon), http-upgrade, http header
/// obfuscation. Err(reason) = unsupported transport, skip node.
fn text_transport(kv: &TextKv) -> Result<serde_json::Map<String, Value>, String> {
    let mut transport = serde_json::Map::new();
    let declared = kv_get(kv, &["transport"])
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let ws = declared == "ws" || kv_bool(kv, &["ws"]).unwrap_or(false);
    if declared == "xhttp" || declared == "splithttp" || declared == "kcp" {
        return Err(format!("transport={declared} is not supported"));
    }
    if declared == "grpc" {
        transport.insert("type".into(), json!("grpc"));
        insert_str(
            &mut transport,
            "serviceName",
            kv_get(kv, &["grpc-service-name", "service-name", "path"]),
        );
        // Loon spells the gRPC authority as host=.
        insert_str(
            &mut transport,
            "authority",
            kv_get(kv, &["authority", "host"]),
        );
        if kv_get(kv, &["grpc-mode"]) == Some("multi")
            || kv_bool(kv, &["multi-mode", "multiMode"]).unwrap_or(false)
        {
            transport.insert("multiMode".into(), json!(true));
        }
        return Ok(transport);
    }
    if ws || kv_bool(kv, &["ws-http-upgrade"]).unwrap_or(false) {
        let upgrade = kv_bool(kv, &["ws-http-upgrade"]).unwrap_or(false)
            || declared == "httpupgrade";
        transport.insert(
            "type".into(),
            json!(if upgrade { "httpupgrade" } else { "ws" }),
        );
        insert_str(
            &mut transport,
            "path",
            kv_get(kv, &["ws-path", "path"]),
        );
        insert_str(&mut transport, "host", kv_get(kv, &["host"]));
        // Surge ws-headers=Host:"x"|X-Token:y (pipe-separated).
        if let Some(raw) = kv_get(kv, &["ws-headers"]) {
            let mut headers = serde_json::Map::new();
            for pair in raw.split('|') {
                if let Some((k, v)) = pair.split_once(':') {
                    let (k, v) = (k.trim(), unquote(v.trim()));
                    if !k.is_empty() && !v.is_empty() {
                        if k.eq_ignore_ascii_case("host") {
                            transport
                                .entry("host".to_string())
                                .or_insert_with(|| json!(v));
                        }
                        headers.insert(k.into(), json!(v));
                    }
                }
            }
            if !headers.is_empty() {
                transport.insert("headers".into(), Value::Object(headers));
            }
        }
        if let Some(ed) = kv_i64(kv, &["max-early-data", "maxEarlyData"]).filter(|v| *v > 0) {
            transport.insert("maxEarlyData".into(), json!(ed));
        }
        insert_str(
            &mut transport,
            "earlyDataHeaderName",
            kv_get(kv, &["early-data-header-name"]),
        );
        return Ok(transport);
    }
    if declared == "http" {
        // HTTP header obfuscation over TCP.
        transport.insert("type".into(), json!("tcp"));
        transport.insert("headerType".into(), json!("http"));
        insert_str(&mut transport, "host", kv_get(kv, &["host"]));
        insert_str(&mut transport, "path", kv_get(kv, &["path"]));
        return Ok(transport);
    }
    transport.insert("type".into(), json!("tcp"));
    Ok(transport)
}

/// Security block from Surge/Loon kv: reality keys, tls/over-tls,
/// sni. Shadow-TLS and pins are layered on by apply_text_common.
fn text_security(
    kv: &TextKv,
    protocol: &str,
    default_sec: &str,
) -> serde_json::Map<String, Value> {
    let mut security = serde_json::Map::new();
    let pbk = kv_get(
        kv,
        &["reality-public-key", "public-key", "publicKey", "pbk"],
    );
    let quic = matches!(protocol, "hysteria2" | "tuic");
    let sec = if pbk.is_some() && !quic {
        "reality"
    } else if kv_bool(kv, &["tls", "over-tls"]).unwrap_or(false)
        || (default_sec == "none" && kv_get(kv, &["sni"]).is_some())
    {
        "tls"
    } else {
        default_sec
    };
    security.insert("type".into(), json!(sec));
    insert_str(&mut security, "sni", kv_get(kv, &["sni"]));
    if sec == "reality" {
        insert_str(&mut security, "publicKey", pbk);
        if let Some(sid) = kv_get(kv, &["reality-short-id", "short-id", "shortId", "sid"]) {
            security.insert("shortId".into(), json!(sid));
            security.insert("realityShortIds".into(), json!([sid]));
        }
    }
    security
}

/// Client-local parameters that do not change how the node
/// connects; dropped without a warning.
const TEXT_IGNORE_KEYS: &[&str] = &[
    "interface",
    "test-url",
    "test-timeout",
    "block-quic",
    "hybrid",
    "allow-other-interface",
    "no-error-alert",
    "udp-policy-not-supported-behaviour",
    "ecn",
    "ipv6",
    "server-dns",
    "always-raw-tcp",
    "raw-tcp",
    "dns-fallback-system",
    "pre-udp",
    "udp-fallback",
    "fallback",
    "tls-fallback",
];

/// Layer the shared Surge/Loon parameters (sni, pin, shadow-tls,
/// udp, tfo, chain, ip-mode, ech, tls-profile) onto a node and
/// warn about anything unrecognized instead of dropping it
/// silently. `handled` lists the keys the protocol arm consumed.
#[allow(clippy::too_many_arguments)]
fn apply_text_common(
    name: &str,
    protocol: &str,
    kv: &TextKv,
    handled: &[&str],
    settings: &mut serde_json::Map<String, Value>,
    security: &mut serde_json::Map<String, Value>,
    warnings: &mut Vec<String>,
) {
    const COMMON: &[&str] = &[
        "sni",
        "skip-cert-verify",
        "alpn",
        "server-cert-fingerprint-sha256",
        "tls-cert-sha256",
        "tls-pubkey-sha256",
        "shadow-tls-password",
        "shadow-tls-sni",
        "shadow-tls-version",
        "udp",
        "udp-relay",
        "fast-open",
        "tfo",
        "underlying-proxy",
        "chain",
        "ip-mode",
        "ip-version",
        "ech",
        "ech-config",
        "tls-profile",
        "tls",
        "over-tls",
        "transport",
        "ws",
        "ws-path",
        "ws-headers",
        "ws-http-upgrade",
        "path",
        "host",
        "grpc-service-name",
        "grpc-mode",
        "authority",
        "max-early-data",
        "early-data-header-name",
        "reality-public-key",
        "public-key",
        "reality-short-id",
        "short-id",
    ];
    if let Some(sni) = kv_get(kv, &["sni"]) {
        security.insert("sni".into(), json!(sni));
    }
    if let Some(v) = kv_bool(kv, &["skip-cert-verify"]) {
        security.insert("insecure".into(), json!(v));
    }
    if let Some(alpn) = kv_get(kv, &["alpn"]) {
        let list: Vec<&str> = alpn
            .split(',')
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
            .collect();
        if !list.is_empty() {
            security.insert("alpn".into(), json!(list));
        }
    }
    // Certificate pin: tls-pubkey-sha256 wins over the cert pin.
    if let Some(pin) = kv_get(
        kv,
        &[
            "tls-pubkey-sha256",
            "server-cert-fingerprint-sha256",
            "tls-cert-sha256",
        ],
    ) {
        security.insert("certFingerprint".into(), json!(pin));
    }
    if let Some(ech) = kv_get(kv, &["ech", "ech-config"]) {
        security.insert("ech".into(), json!({ "enabled": true, "config": ech }));
    }
    if let Some(profile) = kv_get(kv, &["tls-profile"]) {
        if !matches!(protocol, "hysteria2" | "tuic" | "naive") {
            let fp = profile
                .split(['-', '_'])
                .next()
                .unwrap_or(profile)
                .to_ascii_lowercase();
            security.insert("fingerprint".into(), json!(fp));
        }
    }
    if let Some(password) = kv_get(kv, &["shadow-tls-password"]) {
        let handshake = kv_get(kv, &["shadow-tls-sni", "sni"]).unwrap_or("");
        security.insert("type".into(), json!("shadowtls"));
        if !handshake.is_empty() {
            security.insert("sni".into(), json!(handshake));
            security.insert("shadowTlsHandshakeHost".into(), json!(handshake));
        }
        security.insert("shadowTlsPassword".into(), json!(password));
        if let Some(version) = kv_i64(kv, &["shadow-tls-version"]) {
            security.insert("shadowTlsVersion".into(), json!(version));
        }
    }
    if let Some(v) = kv_bool(kv, &["udp", "udp-relay"]) {
        settings.entry("udp".to_string()).or_insert_with(|| json!(v));
    }
    if let Some(v) = kv_bool(kv, &["fast-open", "tfo"]) {
        settings.insert("tcpFastOpen".into(), json!(v));
    }
    insert_str(
        settings,
        "dialerProxy",
        kv_get(kv, &["underlying-proxy", "chain"]),
    );
    if let Some(mode) = kv_get(kv, &["ip-mode", "ip-version"]) {
        let strategy = match mode.trim().to_ascii_lowercase().as_str() {
            "v4-only" | "ipv4-only" | "ipv4" => "ipv4_only",
            "v6-only" | "ipv6-only" | "ipv6" => "ipv6_only",
            "prefer-v4" | "ipv4-prefer" => "prefer_ipv4",
            "prefer-v6" | "ipv6-prefer" => "prefer_ipv6",
            _ => "",
        };
        if !strategy.is_empty() {
            settings.insert("dnsStrategy".into(), json!(strategy));
        }
    }
    for (k, _) in kv {
        if !handled.contains(&k.as_str())
            && !COMMON.contains(&k.as_str())
            && !TEXT_IGNORE_KEYS.contains(&k.as_str())
        {
            warnings.push(format!(
                "{name}: unknown parameter {k} ignored on import"
            ));
        }
    }
}

fn wg_text_settings(
    client_key: &str,
    addresses: &[String],
    dns: &str,
    mtu: Option<i64>,
    peer: &TextKv,
) -> Option<(String, u16, serde_json::Map<String, Value>)> {
    let (host, port) = split_endpoint(kv_get(peer, &["endpoint"])?)?;
    let mut settings = serde_json::Map::new();
    if !client_key.is_empty() {
        settings.insert("peerPrivateKey".into(), json!(client_key));
        settings.insert("privateKey".into(), json!(client_key));
    }
    if let Some(pk) = kv_get(peer, &["public-key", "publicKey"]) {
        settings.insert("publicKey".into(), json!(pk));
        settings.insert("peerPublicKey".into(), json!(pk));
    }
    insert_str(
        &mut settings,
        "preSharedKey",
        kv_get(peer, &["preshared-key", "pre-shared-key", "presharedkey"]),
    );
    if !addresses.is_empty() {
        settings.insert("address".into(), json!(addresses));
        settings.insert("peerAddress".into(), json!(addresses[0]));
    }
    insert_str(&mut settings, "dns", Some(dns).filter(|s| !s.is_empty()));
    if let Some(allowed) = kv_get(peer, &["allowed-ips", "allowedips"]) {
        let list: Vec<&str> = allowed
            .split(',')
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
            .collect();
        if !list.is_empty() {
            settings.insert("allowedIps".into(), json!(list));
        }
    }
    if let Some(reserved) = kv_get(peer, &["reserved"]) {
        let cleaned = reserved.trim().trim_start_matches('[').trim_end_matches(']');
        if let Some(bytes) = parse_reserved_str(cleaned) {
            settings.insert("reserved".into(), json!(bytes));
        }
    }
    if let Some(v) = kv_i64(peer, &["keepalive", "persistent-keepalive"]) {
        settings.insert("keepalive".into(), json!(v));
    }
    if let Some(v) = mtu {
        settings.insert("mtu".into(), json!(v));
    }
    settings.insert("udp".into(), json!(true));
    Some((host, port, settings))
}

fn parse_kv_tokens(tokens: &[String]) -> (Vec<String>, TextKv) {
    let mut positional = Vec::new();
    let mut kv: TextKv = Vec::new();
    for tok in tokens {
        // Surge section peers spell pairs `public-key = X` with
        // spaces around the '='; Loon does not. Accept both.
        let key_ok = tok
            .split_once('=')
            .map(|(k, _)| {
                let k = k.trim();
                !k.is_empty()
                    && k.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            })
            .unwrap_or(false);
        if key_ok {
            let (k, v) = tok.split_once('=').unwrap();
            kv.push((k.trim().to_ascii_lowercase(), unquote(v)));
        } else {
            positional.push(unquote(tok));
        }
    }
    (positional, kv)
}

/// One Surge/Loon node line: `Name = protocol, host, port, ...`.
/// Unsupported protocols/transports produce a warning and no node;
/// nothing is dropped silently.
fn parse_text_node_line(
    line: &str,
    wg_sections: &std::collections::HashMap<String, Vec<(String, String)>>,
    warnings: &mut Vec<String>,
) -> Vec<ShareNode> {
    let Some((name_raw, rest)) = line.split_once('=') else {
        warnings.push(format!("line skipped (unrecognized): {line}"));
        return Vec::new();
    };
    let name = name_raw.trim();
    // Quantumult X spells lines `protocol=host:port, k=v`: not
    // imported here, say so instead of misparsing.
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "shadowsocks" | "trojan" | "vmess" | "vless" | "hysteria2" | "snell" | "http"
            | "socks5" | "anytls"
    ) && rest.trim().split(',').next().is_some_and(|t| t.contains(':'))
    {
        warnings.push(format!(
            "{name} line skipped: Quantumult X format is not imported"
        ));
        return Vec::new();
    }
    let tokens = split_top_level(rest);
    if tokens.is_empty() {
        warnings.push(format!("{name}: empty node line skipped"));
        return Vec::new();
    }
    let proto = tokens[0].trim().to_ascii_lowercase();
    let (positional, kv) = parse_kv_tokens(&tokens[1..]);
    let host_port = |positional: &[String]| -> Option<(String, u16)> {
        let host = positional.first()?.clone();
        let port = positional.get(1)?.trim().parse::<u16>().ok()?;
        if host.is_empty() {
            return None;
        }
        Some((host, port))
    };
    let mut finish = |protocol: &str,
                      server: String,
                      port: u16,
                      mut settings: serde_json::Map<String, Value>,
                      transport: serde_json::Map<String, Value>,
                      mut security: serde_json::Map<String, Value>,
                      handled: &[&str],
                      warnings: &mut Vec<String>|
     -> Vec<ShareNode> {
        apply_text_common(
            name,
            protocol,
            &kv,
            handled,
            &mut settings,
            &mut security,
            warnings,
        );
        vec![text_node(name, protocol, server, port, settings, transport, security)]
    };

    match proto.as_str() {
        "ss" | "shadowsocks" => {
            let Some((host, port)) = host_port(&positional) else {
                warnings.push(format!("{name}: ss line without host/port skipped"));
                return Vec::new();
            };
            let mut settings = serde_json::Map::new();
            let method = kv_get(&kv, &["encrypt-method", "method"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(2).cloned())
                .unwrap_or_else(|| SS_DEFAULT_METHOD.into());
            let password = kv_get(&kv, &["password"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(3).cloned())
                .unwrap_or_default();
            settings.insert("method".into(), json!(normalize_ss_method(&method)));
            settings.insert("password".into(), json!(password));
            if let Some(obfs) = kv_get(&kv, &["obfs", "obfs-name"]) {
                let mode = obfs.trim().to_ascii_lowercase();
                if matches!(mode.as_str(), "http" | "tls") {
                    let mut opts = serde_json::Map::new();
                    opts.insert("mode".into(), json!(mode));
                    insert_str(&mut opts, "host", kv_get(&kv, &["obfs-host"]));
                    insert_str(&mut opts, "path", kv_get(&kv, &["obfs-uri"]));
                    settings.insert("plugin".into(), json!("obfs"));
                    settings.insert("pluginOpts".into(), Value::Object(opts));
                } else {
                    warnings.push(format!(
                        "{name}: ss obfs={obfs} not supported, node skipped"
                    ));
                    return Vec::new();
                }
            }
            if let Some(v) = kv_bool(&kv, &["udp-over-tcp"]) {
                settings.insert("udpOverTcp".into(), json!(v));
            }
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("tcp"));
            let mut security = serde_json::Map::new();
            security.insert("type".into(), json!("none"));
            finish(
                "shadowsocks",
                host,
                port,
                settings,
                transport,
                security,
                &[
                    "encrypt-method",
                    "method",
                    "password",
                    "obfs",
                    "obfs-name",
                    "obfs-host",
                    "obfs-uri",
                    "udp-over-tcp",
                ],
                warnings,
            )
        }
        "trojan" | "anytls" => {
            let Some((host, port)) = host_port(&positional) else {
                warnings.push(format!("{name}: {proto} line without host/port skipped"));
                return Vec::new();
            };
            let mut settings = serde_json::Map::new();
            let password = kv_get(&kv, &["password"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(2).cloned())
                .unwrap_or_default();
            settings.insert("password".into(), json!(password));
            if proto == "anytls" {
                for (key, aliases) in [
                    ("idleSessionCheckInterval", &["idle-session-check-interval"][..]),
                    ("idleSessionTimeout", &["idle-session-timeout"][..]),
                    ("minIdleSession", &["min-idle-session"][..]),
                ] {
                    if let Some(v) = kv_i64(&kv, aliases) {
                        settings.insert(key.into(), json!(v));
                    }
                }
            }
            let transport = match text_transport(&kv) {
                Ok(t) => t,
                Err(reason) => {
                    warnings.push(format!("{name}: {reason}, node skipped"));
                    return Vec::new();
                }
            };
            let security = text_security(&kv, &proto, "tls");
            finish(
                &proto,
                host,
                port,
                settings,
                transport,
                security,
                &[
                    "password",
                    "idle-session-check-interval",
                    "idle-session-timeout",
                    "min-idle-session",
                ],
                warnings,
            )
        }
        "vmess" | "vless" => {
            let Some((host, port)) = host_port(&positional) else {
                warnings.push(format!("{name}: {proto} line without host/port skipped"));
                return Vec::new();
            };
            let mut settings = serde_json::Map::new();
            let uuid = kv_get(&kv, &["username", "uuid"])
                .map(|s| s.to_string())
                .or_else(|| {
                    if proto == "vmess" {
                        positional.get(3).cloned()
                    } else {
                        positional.get(2).cloned()
                    }
                })
                .unwrap_or_default();
            settings.insert("uuid".into(), json!(uuid));
            if proto == "vmess" {
                let cipher = kv_get(&kv, &["encrypt-method", "cipher"])
                    .map(|s| s.to_string())
                    .or_else(|| positional.get(2).cloned());
                insert_str(&mut settings, "cipher", cipher.as_deref());
                if let Some(aid) = kv_i64(&kv, &["alterid", "alter-id", "alterId"]) {
                    settings.insert("alterId".into(), json!(aid));
                } else if kv_bool(&kv, &["vmess-aead"]) == Some(true) {
                    settings.insert("alterId".into(), json!(0));
                }
                if let Some(v) = kv_bool(&kv, &["global-padding", "globalPadding"]) {
                    settings.insert("globalPadding".into(), json!(v));
                }
                if let Some(v) =
                    kv_bool(&kv, &["authenticated-length", "authenticatedLength"])
                {
                    settings.insert("authenticatedLength".into(), json!(v));
                }
            } else {
                insert_str(&mut settings, "flow", kv_get(&kv, &["flow"]));
                if let Some(enc) = kv_get(&kv, &["encryption"]) {
                    if enc != "none" {
                        settings.insert("encryption".into(), json!(enc));
                    }
                }
                if let Some(mode) = kv_get(&kv, &["encryption-mode"]) {
                    if mode != "none" {
                        settings.insert("encryptionMode".into(), json!(mode));
                        insert_str(
                            &mut settings,
                            "encryptionRtt",
                            kv_get(&kv, &["encryption-rtt"]),
                        );
                        insert_str(
                            &mut settings,
                            "encryptionPublicKeys",
                            kv_get(&kv, &["encryption-public-keys"]),
                        );
                        warnings.push(format!(
                            "{name}: vless encryption-mode={mode} preserved but may not be emitted by every subscription format"
                        ));
                    }
                }
            }
            if let Some(pe) = kv_get(&kv, &["packet-encoding", "packetEncoding"]) {
                settings.insert(
                    "packetEncoding".into(),
                    json!(normalize_packet_encoding(Some(pe))),
                );
            }
            let transport = match text_transport(&kv) {
                Ok(t) => t,
                Err(reason) => {
                    warnings.push(format!("{name}: {reason}, node skipped"));
                    return Vec::new();
                }
            };
            let security = text_security(&kv, &proto, "none");
            finish(
                &proto,
                host,
                port,
                settings,
                transport,
                security,
                &[
                    "username",
                    "uuid",
                    "encrypt-method",
                    "cipher",
                    "alterid",
                    "alter-id",
                    "vmess-aead",
                    "global-padding",
                    "authenticated-length",
                    "flow",
                    "encryption",
                    "encryption-mode",
                    "encryption-rtt",
                    "encryption-public-keys",
                    "packet-encoding",
                ],
                warnings,
            )
        }
        "hysteria2" | "hy2" => {
            let Some((host, port)) = host_port(&positional) else {
                warnings.push(format!("{name}: hysteria2 line without host/port skipped"));
                return Vec::new();
            };
            let mut settings = serde_json::Map::new();
            let password = kv_get(&kv, &["password"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(2).cloned())
                .unwrap_or_default();
            settings.insert("password".into(), json!(password));
            let (obfs_type, obfs_password) =
                if let Some(p) = kv_get(&kv, &["salamander-password"]) {
                    (Some("salamander"), Some(p.to_string()))
                } else if let Some(p) = kv_get(&kv, &["gecko-password"]) {
                    (Some("gecko"), Some(p.to_string()))
                } else if let Some(p) = kv_get(&kv, &["gecko-password-base64"]) {
                    let decoded = general_purpose::STANDARD
                        .decode(p)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok());
                    match decoded {
                        Some(p) => (Some("gecko"), Some(p)),
                        None => {
                            warnings.push(format!(
                                "{name}: gecko-password-base64 is not valid UTF-8, node skipped"
                            ));
                            return Vec::new();
                        }
                    }
                } else {
                    (None, None)
                };
            if let (Some(t), Some(p)) = (obfs_type, obfs_password) {
                settings.insert("obfs".into(), json!(t));
                settings.insert("obfsType".into(), json!(t));
                settings.insert("obfsPassword".into(), json!(p));
            }
            if let Some(ports) = kv_get(&kv, &["port-hopping", "server-ports", "ports"]) {
                settings.insert("ports".into(), json!(normalize_ports_str(ports)));
            }
            if let Some(raw) = kv_get(&kv, &["port-hopping-interval", "hop-interval"]) {
                if let Some(secs) = parse_duration_secs(&json!(raw)) {
                    settings.insert("hopInterval".into(), json!(format!("{secs}s")));
                }
            }
            for (key, aliases) in [
                ("down", &["download-bandwidth", "down"][..]),
                ("up", &["upload-bandwidth", "up"][..]),
            ] {
                if let Some(raw) = kv_get(&kv, aliases) {
                    if let Some(mbps) = parse_bandwidth_mbps(&json!(raw)) {
                        settings.insert(key.into(), json!(mbps.to_string()));
                    }
                }
            }
            insert_str(
                &mut settings,
                "bbrProfile",
                kv_get(&kv, &["bbr-profile"]),
            );
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("quic"));
            let security = text_security(&kv, "hysteria2", "tls");
            finish(
                "hysteria2",
                host,
                port,
                settings,
                transport,
                security,
                &[
                    "password",
                    "salamander-password",
                    "gecko-password",
                    "gecko-password-base64",
                    "port-hopping",
                    "server-ports",
                    "ports",
                    "port-hopping-interval",
                    "hop-interval",
                    "download-bandwidth",
                    "upload-bandwidth",
                    "up",
                    "down",
                    "bbr-profile",
                ],
                warnings,
            )
        }
        "tuic" | "tuic-v5" => {
            let Some((host, port)) = host_port(&positional) else {
                warnings.push(format!("{name}: tuic line without host/port skipped"));
                return Vec::new();
            };
            let mut settings = serde_json::Map::new();
            if let Some(token) = kv_get(&kv, &["token"]) {
                settings.insert("token".into(), json!(token));
                settings.insert("password".into(), json!(token));
                settings.insert("uuid".into(), json!(""));
            } else {
                insert_str(&mut settings, "uuid", kv_get(&kv, &["uuid", "username"]));
                insert_str(&mut settings, "password", kv_get(&kv, &["password"]));
            }
            insert_str(
                &mut settings,
                "congestionControl",
                kv_get(&kv, &["congestion-control", "congestion-controller"]),
            );
            if let Some(ports) = kv_get(&kv, &["port-hopping", "server-ports"]) {
                settings.insert("ports".into(), json!(normalize_ports_str(ports)));
            }
            if let Some(raw) = kv_get(&kv, &["port-hopping-interval", "hop-interval"]) {
                if let Some(secs) = parse_duration_secs(&json!(raw)) {
                    settings.insert("hopInterval".into(), json!(format!("{secs}s")));
                }
            }
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("quic"));
            let security = text_security(&kv, "tuic", "tls");
            finish(
                "tuic",
                host,
                port,
                settings,
                transport,
                security,
                &[
                    "token",
                    "uuid",
                    "username",
                    "password",
                    "congestion-control",
                    "congestion-controller",
                    "port-hopping",
                    "server-ports",
                    "port-hopping-interval",
                    "hop-interval",
                ],
                warnings,
            )
        }
        "snell" => {
            let Some((host, port)) = host_port(&positional) else {
                warnings.push(format!("{name}: snell line without host/port skipped"));
                return Vec::new();
            };
            let mut settings = serde_json::Map::new();
            let psk = kv_get(&kv, &["psk", "password"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(2).cloned())
                .unwrap_or_default();
            settings.insert("password".into(), json!(psk));
            if let Some(v) = kv_i64(&kv, &["version"]) {
                settings.insert("snellVersion".into(), json!(v));
            }
            insert_str(&mut settings, "snellMode", kv_get(&kv, &["mode"]));
            if let Some(v) = kv_bool(&kv, &["reuse"]) {
                settings.insert("reuse".into(), json!(v));
            }
            insert_str(&mut settings, "obfs", kv_get(&kv, &["obfs"]));
            insert_str(&mut settings, "obfsHost", kv_get(&kv, &["obfs-host"]));
            insert_str(&mut settings, "obfsUri", kv_get(&kv, &["obfs-uri"]));
            insert_str(&mut settings, "userkey", kv_get(&kv, &["userkey"]));
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("tcp"));
            let mut security = serde_json::Map::new();
            security.insert("type".into(), json!("none"));
            finish(
                "snell",
                host,
                port,
                settings,
                transport,
                security,
                &[
                    "psk",
                    "password",
                    "version",
                    "mode",
                    "reuse",
                    "obfs",
                    "obfs-host",
                    "obfs-uri",
                    "userkey",
                ],
                warnings,
            )
        }
        "mieru" => {
            let host = positional.first().cloned().unwrap_or_default();
            let port_token = positional.get(1).cloned().unwrap_or_default();
            let port_range = kv_get(&kv, &["port-range"])
                .map(|s| s.to_string())
                .or_else(|| {
                    if port_token.contains('-') {
                        Some(port_token.clone())
                    } else {
                        None
                    }
                });
            let port = port_token
                .split('-')
                .next()
                .and_then(|p| p.trim().parse::<u16>().ok())
                .or_else(|| {
                    port_range
                        .as_deref()
                        .and_then(|r| r.split('-').next())
                        .and_then(|p| p.trim().parse::<u16>().ok())
                });
            let (Some(port), false) = (port, host.is_empty()) else {
                warnings.push(format!("{name}: mieru line without host/port skipped"));
                return Vec::new();
            };
            let mut settings = serde_json::Map::new();
            let username = kv_get(&kv, &["username"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(2).cloned())
                .unwrap_or_default();
            let password = kv_get(&kv, &["password"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(3).cloned())
                .unwrap_or_default();
            settings.insert("username".into(), json!(username));
            settings.insert("password".into(), json!(password));
            if let Some(range) = port_range {
                settings.insert("portRange".into(), json!(range));
            }
            insert_str(
                &mut settings,
                "trafficPattern",
                kv_get(&kv, &["traffic-pattern"]),
            );
            insert_str(
                &mut settings,
                "mieruMultiplexing",
                kv_get(&kv, &["multiplexing"]),
            );
            insert_str(
                &mut settings,
                "mieruHandshakeMode",
                kv_get(&kv, &["handshake-mode"]),
            );
            let mut transport = serde_json::Map::new();
            let carrier = if kv_bool(&kv, &["udp"]).unwrap_or(false) {
                "udp"
            } else {
                "tcp"
            };
            transport.insert("type".into(), json!(carrier));
            let mut security = serde_json::Map::new();
            security.insert("type".into(), json!("none"));
            finish(
                "mieru",
                host,
                port,
                settings,
                transport,
                security,
                &[
                    "username",
                    "password",
                    "port-range",
                    "traffic-pattern",
                    "multiplexing",
                    "handshake-mode",
                ],
                warnings,
            )
        }
        "socks5" | "socks" | "http" | "https" => {
            let Some((host, port)) = host_port(&positional) else {
                warnings.push(format!("{name}: {proto} line without host/port skipped"));
                return Vec::new();
            };
            let protocol = if proto.starts_with("socks") {
                "socks"
            } else {
                "http"
            };
            let mut settings = serde_json::Map::new();
            let username = kv_get(&kv, &["username"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(2).cloned())
                .unwrap_or_default();
            let password = kv_get(&kv, &["password"])
                .map(|s| s.to_string())
                .or_else(|| positional.get(3).cloned())
                .unwrap_or_default();
            insert_str(&mut settings, "username", Some(username.as_str()));
            settings.insert("password".into(), json!(password));
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("tcp"));
            let default_sec = if proto == "https" { "tls" } else { "none" };
            let security = text_security(&kv, protocol, default_sec);
            finish(
                protocol,
                host,
                port,
                settings,
                transport,
                security,
                &["username", "password"],
                warnings,
            )
        }
        "wireguard" => {
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("udp"));
            let mut security = serde_json::Map::new();
            security.insert("type".into(), json!("none"));
            if let Some(section_name) = kv_get(&kv, &["section-name"]) {
                // Surge: credentials live in [WireGuard <name>].
                let Some(section) = wg_sections.get(section_name) else {
                    warnings.push(format!(
                        "{name}: WireGuard section {section_name} not found, node skipped"
                    ));
                    return Vec::new();
                };
                let section_kv: TextKv = section
                    .iter()
                    .filter(|(k, _)| k != "peer")
                    .map(|(k, v)| (k.clone(), unquote(v)))
                    .collect();
                let client_key = kv_get(&section_kv, &["private-key"])
                    .unwrap_or("")
                    .to_string();
                let mut addresses: Vec<String> = Vec::new();
                if let Some(ip) = kv_get(&section_kv, &["self-ip"]) {
                    addresses.push(ip.to_string());
                }
                if let Some(ip) = kv_get(&section_kv, &["self-ip-v6"]) {
                    addresses.push(ip.to_string());
                }
                let dns = kv_get(&section_kv, &["dns-server"]).unwrap_or("").to_string();
                let mtu = kv_i64(&section_kv, &["mtu"]);
                let mut nodes = Vec::new();
                for (k, v) in section {
                    if k != "peer" {
                        continue;
                    }
                    let inner = v.trim().trim_start_matches('(').trim_end_matches(')');
                    let (_, peer_kv) = parse_kv_tokens(&split_top_level(inner));
                    match wg_text_settings(&client_key, &addresses, &dns, mtu, &peer_kv) {
                        Some((host, port, settings)) => nodes.push(text_node(
                            name,
                            "wireguard",
                            host,
                            port,
                            settings,
                            transport.clone(),
                            security.clone(),
                        )),
                        None => warnings.push(format!(
                            "{name}: WireGuard peer without endpoint skipped"
                        )),
                    }
                }
                if nodes.is_empty() {
                    warnings.push(format!(
                        "{name}: WireGuard section {section_name} has no usable peer"
                    ));
                }
                return nodes;
            }
            // Loon: one line, peers=[{...}, ...].
            let client_key = kv_get(&kv, &["private-key"]).unwrap_or("").to_string();
            let mut addresses: Vec<String> = Vec::new();
            if let Some(ip) = kv_get(&kv, &["interface-ip"]) {
                addresses.push(ip.to_string());
            }
            if let Some(ip) = kv_get(&kv, &["interface-ipv6"]) {
                addresses.push(ip.to_string());
            }
            let dns = [kv_get(&kv, &["dns"]), kv_get(&kv, &["dnsv6"])]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(",");
            let mtu = kv_i64(&kv, &["mtu"]);
            let Some(peers_raw) = kv_get(&kv, &["peers"]) else {
                warnings.push(format!(
                    "{name}: wireguard line without section-name or peers skipped"
                ));
                return Vec::new();
            };
            let inner = peers_raw.trim().trim_start_matches('[').trim_end_matches(']');
            let mut nodes = Vec::new();
            for group in split_top_level(inner) {
                let group = group.trim().trim_start_matches('{').trim_end_matches('}');
                if group.is_empty() {
                    continue;
                }
                let (_, mut peer_kv) = parse_kv_tokens(&split_top_level(group));
                if kv_get(&peer_kv, &["keepalive"]).is_none() {
                    if let Some(ka) = kv_get(&kv, &["keepalive"]) {
                        peer_kv.push(("keepalive".into(), ka.to_string()));
                    }
                }
                match wg_text_settings(&client_key, &addresses, &dns, mtu, &peer_kv) {
                    Some((host, port, settings)) => nodes.push(text_node(
                        name,
                        "wireguard",
                        host,
                        port,
                        settings,
                        transport.clone(),
                        security.clone(),
                    )),
                    None => warnings.push(format!(
                        "{name}: WireGuard peer without endpoint skipped"
                    )),
                }
            }
            nodes
        }
        other => {
            warnings.push(format!(
                "{name}: protocol {other} is not supported on import, node skipped"
            ));
            Vec::new()
        }
    }
}

pub fn parse_import_text(raw: &str) -> Vec<ShareNode> {
    parse_import_text_report(raw).0
}

/// Import with an explicit account of what was skipped or degraded:
/// unsupported protocols/transports and unknown parameters are
/// reported in the warnings instead of vanishing silently.
pub fn parse_import_text_report(raw: &str) -> (Vec<ShareNode>, Vec<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut warnings: Vec<String> = Vec::new();

    // 1. Try sing-box JSON (outbounds + WireGuard endpoints)
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let outbounds = val.get("outbounds").and_then(|v| v.as_array());
            let endpoints = val.get("endpoints").and_then(|v| v.as_array());
            if outbounds.is_some() || endpoints.is_some() {
                let empty: Vec<Value> = Vec::new();
                let outbounds = outbounds.unwrap_or(&empty);
                let by_tag: std::collections::HashMap<String, Value> = outbounds
                    .iter()
                    .filter_map(|o| {
                        o.get("tag")
                            .and_then(|v| v.as_str())
                            .map(|t| (t.to_string(), o.clone()))
                    })
                    .collect();
                let mut nodes: Vec<ShareNode> = Vec::new();
                for o in outbounds {
                    let ty = value_str(o, &["type"]).unwrap_or("");
                    if matches!(
                        ty,
                        "selector" | "urltest" | "direct" | "block" | "dns" | "tor" | "ssh"
                    ) {
                        continue;
                    }
                    match parse_singbox_outbound_with_detours(o, &by_tag) {
                        Some(node) => nodes.push(node),
                        None => warnings.push(format!(
                            "{}: sing-box {ty} outbound skipped (unsupported or incomplete)",
                            value_str(o, &["tag"]).unwrap_or(ty)
                        )),
                    }
                }
                for e in endpoints.unwrap_or(&empty) {
                    let ty = value_str(e, &["type"]).unwrap_or("");
                    let parsed = parse_singbox_endpoint(e);
                    if parsed.is_empty() {
                        warnings.push(format!(
                            "{}: sing-box {ty} endpoint skipped (unsupported or incomplete)",
                            value_str(e, &["tag"]).unwrap_or(ty)
                        ));
                    }
                    nodes.extend(parsed);
                }
                return (nodes, warnings);
            }
        }
    }

    // 2. Try Clash YAML
    if trimmed.contains("proxies:") {
        if let Ok(yaml) = serde_yaml::from_str::<Value>(trimmed) {
            if let Some(proxies) = yaml.get("proxies").and_then(|v| v.as_array()) {
                let mut nodes = Vec::new();
                for p in proxies {
                    match parse_clash_proxy(p) {
                        Some(node) => nodes.push(node),
                        None => warnings.push(format!(
                            "{}: clash {} proxy skipped (unsupported or incomplete)",
                            value_str(p, &["name"]).unwrap_or("?"),
                            value_str(p, &["type"]).unwrap_or("?")
                        )),
                    }
                }
                return (nodes, warnings);
            }
        }
    }

    // 3. Text: share links and/or Surge/Loon node lines, possibly
    // base64-wrapped. A text line contains " = ", which base64
    // never does, so the two cannot be confused.
    let looks_like_text_lines = trimmed.contains(" = ") || trimmed.starts_with('[');
    let decoded = if !trimmed.contains("://") && !looks_like_text_lines {
        general_purpose::STANDARD
            .decode(trimmed)
            .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|s| s.contains("://") || s.contains(" = "))
            .unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };

    // First pass: collect [WireGuard name] sections (they may sit
    // after [Proxy]) and the proxy lines in order.
    let mut wg_sections: std::collections::HashMap<String, Vec<(String, String)>> =
        std::collections::HashMap::new();
    let mut lines: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut seen_section = false;
    for raw_line in decoded.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if line.starts_with('[') && line.contains(']') {
            section = line[1..line.find(']').unwrap()].trim().to_string();
            seen_section = true;
            continue;
        }
        let lower = section.to_ascii_lowercase();
        if lower.starts_with("wireguard ") {
            let name = section["wireguard ".len()..].trim().to_string();
            if let Some((k, v)) = line.split_once('=') {
                wg_sections
                    .entry(name)
                    .or_default()
                    .push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
            continue;
        }
        if seen_section && lower != "proxy" {
            continue;
        }
        lines.push(line.to_string());
    }

    let mut nodes = Vec::new();
    for line in &lines {
        if line.contains("://") {
            let parsed = parse_share_links(line);
            if parsed.is_empty() {
                warnings.push(format!("share link skipped (unsupported): {line}"));
            }
            nodes.extend(parsed);
        } else if line.contains('=') {
            nodes.extend(parse_text_node_line(line, &wg_sections, &mut warnings));
        } else {
            warnings.push(format!("line skipped (unrecognized): {line}"));
        }
    }
    (nodes, warnings)
}

fn qget<'a>(q: &'a std::collections::HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .filter_map(|k| q.get(*k).map(|v| v.as_str()))
        .find(|v| !v.is_empty())
}

fn qbool(q: &std::collections::HashMap<String, String>, keys: &[&str]) -> Option<bool> {
    qget(q, keys).map(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn insert_str(map: &mut serde_json::Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value.filter(|v| !v.is_empty()) {
        map.insert(key.into(), json!(v));
    }
}

/// Parse a SIP003 plugin string ("obfs-local;obfs=http;obfs-host=x",
/// "v2ray-plugin;mode=websocket;host=x;tls") into the clash-style
/// plugin name + plugin-opts map. SIP003 backslash escapes in values
/// are honoured, so a value containing `;`, `=` or `\` round-trips.
/// Returns None for shadow-tls, which is modelled as a security
/// block instead.
fn parse_plugin_string(raw: &str) -> Option<(String, serde_json::Map<String, Value>)> {
    let (name, segments) = sip003_parse(raw);
    let name = name.to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    let mut opts = serde_json::Map::new();
    for (k, v) in segments {
        opts.insert(k, v.map(|v| json!(v)).unwrap_or_else(|| json!(true)));
    }
    match ss_plugin_name_kind(&name) {
        SsPluginKind::ShadowTls => None,
        SsPluginKind::Obfs => {
            // clash/mihomo spell it plugin: obfs, plugin-opts: {mode, host}
            let mut out = serde_json::Map::new();
            if let Some(mode) = opts.get("obfs").or_else(|| opts.get("mode")).cloned() {
                out.insert("mode".into(), mode);
            }
            if let Some(host) = opts.get("obfs-host").or_else(|| opts.get("host")).cloned() {
                out.insert("host".into(), host);
            }
            if let Some(uri) = opts.get("obfs-uri").or_else(|| opts.get("path")).cloned() {
                out.insert("path".into(), uri);
            }
            Some(("obfs".into(), out))
        }
        _ => Some((name, opts)),
    }
}

fn is_shadow_tls_plugin(raw: &str) -> bool {
    ss_plugin_name_kind(&sip003_parse(raw).0) == SsPluginKind::ShadowTls
}

/// Fill transport/security maps from share-link query params shared by
/// vless/vmess/trojan (and, for the TLS half, the other protocols).
fn fill_transport_security(
    q: &std::collections::HashMap<String, String>,
    default_net: &str,
    default_sec: &str,
    transport: &mut serde_json::Map<String, Value>,
    security: &mut serde_json::Map<String, Value>,
) {
    fill_transport_security_for("", q, default_net, default_sec, transport, security)
}

fn fill_transport_security_for(
    protocol: &str,
    q: &std::collections::HashMap<String, String>,
    default_net: &str,
    default_sec: &str,
    transport: &mut serde_json::Map<String, Value>,
    security: &mut serde_json::Map<String, Value>,
) {
    let quic = matches!(protocol, "hysteria2" | "tuic");
    let net = qget(q, &["type", "net", "network", "transport"]).unwrap_or(default_net);
    transport.insert("type".into(), json!(net));
    insert_str(
        transport,
        "host",
        qget(q, &["host", "wsHost", "ws-host", "obfs-host"]),
    );
    // Xray early data rides the WS path query (?ed=2048): lift it
    // into maxEarlyData so the stored path stays clean.
    let mut path_owned: Option<String> = None;
    if let Some(path) = qget(q, &["path", "obfs-uri"]) {
        if let Some((base, query)) = path.split_once('?') {
            let mut rest: Vec<&str> = Vec::new();
            for pair in query.split('&') {
                if let Some(ed) = pair.strip_prefix("ed=") {
                    if let Ok(ed) = ed.parse::<i64>() {
                        if ed > 0 {
                            transport.insert("maxEarlyData".into(), json!(ed));
                        }
                    }
                } else if !pair.is_empty() {
                    rest.push(pair);
                }
            }
            path_owned = Some(if rest.is_empty() {
                base.to_string()
            } else {
                format!("{base}?{}", rest.join("&"))
            });
        }
    }
    insert_str(
        transport,
        "path",
        path_owned.as_deref().or_else(|| qget(q, &["path", "obfs-uri"])),
    );
    let service = qget(q, &["serviceName", "service-name", "grpc-service-name"])
        .or_else(|| {
            if net == "grpc" {
                qget(q, &["path"])
            } else {
                None
            }
        });
    insert_str(transport, "serviceName", service);
    insert_str(transport, "headerType", qget(q, &["headerType"]));
    if net == "xhttp" {
        insert_str(transport, "mode", qget(q, &["mode"]));
    }
    // Extra WS/HTTP headers: JSON object (our share spelling) or
    // pipe-separated Name:Value pairs (Surge ws-headers spelling).
    if let Some(raw) = qget(q, &["headers", "ws-headers", "wsHeaders"]) {
        let mut headers = serde_json::Map::new();
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw) {
            for (k, v) in obj {
                if let Some(v) = v.as_str() {
                    if !v.is_empty() {
                        headers.insert(k, json!(v));
                    }
                }
            }
        } else {
            for pair in raw.split('|') {
                if let Some((k, v)) = pair.split_once(':') {
                    let (k, v) = (k.trim(), v.trim().trim_matches('"'));
                    if !k.is_empty() && !v.is_empty() {
                        headers.insert(k.into(), json!(v));
                    }
                }
            }
        }
        if !headers.is_empty() {
            if transport.get("host").is_none() {
                if let Some(host) = headers
                    .get("Host")
                    .or_else(|| headers.get("host"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                {
                    transport.insert("host".into(), json!(host));
                }
            }
            transport.insert("headers".into(), Value::Object(headers));
        }
    }
    if let Some(ed) = qget(
        q,
        &["maxEarlyData", "max-early-data", "max_early_data", "ed"],
    )
    .and_then(|v| v.trim().parse::<i64>().ok())
    .filter(|v| *v > 0)
    {
        transport.insert("maxEarlyData".into(), json!(ed));
    }
    insert_str(
        transport,
        "earlyDataHeaderName",
        qget(
            q,
            &[
                "earlyDataHeaderName",
                "early-data-header-name",
                "early_data_header_name",
            ],
        ),
    );
    insert_str(transport, "authority", qget(q, &["authority"]));
    if let Some(v) = qbool(q, &["multiMode", "multi-mode", "multi_mode"]) {
        transport.insert("multiMode".into(), json!(v));
    } else if qget(q, &["grpc-mode", "grpcMode"]) == Some("multi") {
        transport.insert("multiMode".into(), json!(true));
    }

    let mut sec = qget(q, &["security"]).unwrap_or(default_sec).to_string();
    if quic {
        // Reality/uTLS do not exist on QUIC; the caller rejects a
        // reality-flavoured hy2/tuic link outright, and a stray fp
        // is dropped below instead of stored.
        sec = "tls".into();
    }
    if sec == "none" && qget(q, &["pbk", "public-key", "publicKey"]).is_some() {
        sec = "reality".into();
    }
    if sec == "none"
        && (qbool(q, &["tls"]).unwrap_or(false)
            || qget(q, &["tls"]).is_some_and(|v| v == "tls"))
    {
        sec = "tls".into();
    }
    security.insert("type".into(), json!(sec));
    insert_str(
        security,
        "sni",
        qget(q, &["sni", "servername", "serverName", "peer", "tls-host", "tls-name"]),
    );
    if !quic {
        insert_str(
            security,
            "fingerprint",
            qget(q, &["fp", "client-fingerprint", "clientFingerprint"]),
        );
    }
    // A bare `fingerprint` query param is ambiguous across clients;
    // only the explicit pin spellings land in certFingerprint, and
    // only when no uTLS fp was given does it act as the uTLS value
    // (historical links from this panel used fp= for uTLS).
    insert_str(
        security,
        "certFingerprint",
        qget(
            q,
            &[
                "certFingerprint",
                "cert-fingerprint",
                "certificateFingerprint",
                "pinSHA256",
                "pcs",
            ],
        ),
    );
    if !quic
        && security.get("fingerprint").is_none()
        && security.get("certFingerprint").is_none()
    {
        insert_str(security, "fingerprint", qget(q, &["fingerprint"]));
    }
    if !quic {
        insert_str(
            security,
            "publicKey",
            qget(q, &["pbk", "public-key", "publicKey"]),
        );
        if let Some(sid) = qget(q, &["sid", "short-id", "shortId"]) {
            security.insert("shortId".into(), json!(sid));
            security.insert("realityShortIds".into(), json!([sid]));
        }
    }
    if let Some(ech) = qget(q, &["ech", "ech-config", "echConfig"]) {
        security.insert(
            "ech".into(),
            json!({ "enabled": true, "config": ech }),
        );
    }
    let insecure = qbool(
        q,
        &[
            "insecure",
            "allowInsecure",
            "allow-insecure",
            "skip-cert-verify",
            "skipCertVerify",
        ],
    )
    .or_else(|| qbool(q, &["tls-verification"]).map(|v| !v));
    if let Some(v) = insecure {
        security.insert("insecure".into(), json!(v));
    }
    if let Some(alpn) = qget(q, &["alpn"]) {
        let list: Vec<&str> = alpn.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
        if !list.is_empty() {
            security.insert("alpn".into(), json!(list));
        }
    }
}

pub fn parse_share_link(link: &str) -> Option<ShareNode> {
    if let Some(rest) = link.strip_prefix("vmess://") {
        let rest = rest.split('#').next().unwrap_or(rest).trim();
        // URL-style vmess (vmess://uuid@host:port?...) falls through to
        // the generic parser below; only base64 JSON is handled here.
        if !rest.contains('@') {
            let decoded = general_purpose::STANDARD
                .decode(rest)
                .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(rest))
                .ok()?;
            let obj: Value = serde_json::from_slice(&decoded).ok()?;
            let server = obj.get("add")?.as_str()?.to_string();
            let port = obj
                .get("port")
                .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))? as u16;
            let name = obj
                .get("ps")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&server)
                .to_string();
            let net = obj.get("net").and_then(|v| v.as_str()).unwrap_or("tcp");
            let tls = obj.get("tls").and_then(|v| v.as_str()).unwrap_or("");
            let mut settings = serde_json::Map::new();
            settings.insert(
                "uuid".into(),
                json!(obj.get("id").and_then(|v| v.as_str()).unwrap_or("")),
            );
            if let Some(aid) = value_i64(&obj, &["aid", "alterId"]) {
                settings.insert("alterId".into(), json!(aid));
            }
            insert_str(&mut settings, "cipher", value_str(&obj, &["scy", "cipher"]));
            if let Some(v) = value_bool(&obj, &["udp"]) {
                settings.insert("udp".into(), json!(v));
            }
            if let Some(v) = value_str(
                &obj,
                &["packetEncoding", "packet-encoding", "packet_encoding"],
            ) {
                settings.insert(
                    "packetEncoding".into(),
                    json!(normalize_packet_encoding(Some(v))),
                );
            }
            if let Some(v) = value_bool(
                &obj,
                &["globalPadding", "global-padding", "global_padding"],
            ) {
                settings.insert("globalPadding".into(), json!(v));
            }
            if let Some(v) = value_bool(
                &obj,
                &[
                    "authenticatedLength",
                    "authenticated-length",
                    "authenticated_length",
                ],
            ) {
                settings.insert("authenticatedLength".into(), json!(v));
            }
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!(net));
            insert_str(&mut transport, "host", value_str(&obj, &["host", "wsHost"]));
            insert_str(&mut transport, "path", value_str(&obj, &["path"]));
            if net == "grpc" {
                insert_str(
                    &mut transport,
                    "serviceName",
                    value_str(&obj, &["serviceName", "path"]),
                );
            }
            insert_str(&mut transport, "headerType", value_str(&obj, &["type"]));
            if let Some(headers) = obj.get("headers").filter(|v| v.is_object()) {
                transport.insert("headers".into(), headers.clone());
            }
            if let Some(ed) = value_i64(
                &obj,
                &["maxEarlyData", "max-early-data", "max_early_data"],
            )
            .filter(|v| *v > 0)
            {
                transport.insert("maxEarlyData".into(), json!(ed));
            }
            insert_str(
                &mut transport,
                "earlyDataHeaderName",
                value_str(
                    &obj,
                    &[
                        "earlyDataHeaderName",
                        "early-data-header-name",
                        "early_data_header_name",
                    ],
                ),
            );
            insert_str(&mut transport, "authority", value_str(&obj, &["authority"]));
            if let Some(v) = value_bool(&obj, &["multiMode", "multi-mode", "multi_mode"]) {
                transport.insert("multiMode".into(), json!(v));
            }
            let mut security = serde_json::Map::new();
            // Reality vmess JSON: tls="tls" (or "reality") plus
            // pbk/sid, optionally security="reality". A pbk alone
            // also marks Reality.
            let pbk = value_str(&obj, &["pbk", "publicKey", "public-key"]);
            let sec = if tls == "reality"
                || value_str(&obj, &["security"]) == Some("reality")
                || pbk.is_some()
            {
                "reality"
            } else if tls == "tls" || value_bool(&obj, &["tls"]).unwrap_or(false) {
                "tls"
            } else {
                "none"
            };
            security.insert("type".into(), json!(sec));
            insert_str(&mut security, "sni", value_str(&obj, &["sni", "serverName"]));
            // fp is the uTLS fingerprint; a bare `fingerprint`
            // field is the certificate pin (clash spelling).
            insert_str(&mut security, "fingerprint", value_str(&obj, &["fp"]));
            insert_str(&mut security, "publicKey", pbk);
            if let Some(sid) = value_str(&obj, &["sid", "shortId", "short-id"]) {
                security.insert("shortId".into(), json!(sid));
                security.insert("realityShortIds".into(), json!([sid]));
            }
            insert_str(
                &mut security,
                "certFingerprint",
                value_str(
                    &obj,
                    &["certFingerprint", "pinSHA256", "pcs", "fingerprint"],
                ),
            );
            if let Some(ech) = value_str(&obj, &["ech", "ech-config", "echConfig"]) {
                security.insert(
                    "ech".into(),
                    json!({ "enabled": true, "config": ech }),
                );
            }
            if let Some(v) = value_bool(&obj, &["allowInsecure", "insecure", "skip-cert-verify"]) {
                security.insert("insecure".into(), json!(v));
            }
            let alpn = value_str_list(&obj, &["alpn"]);
            if !alpn.is_empty() {
                security.insert("alpn".into(), json!(alpn));
            }
            return Some(ShareNode {
                id: 0,
                name,
                protocol: "vmess".into(),
                server,
                port,
                settings: Value::Object(settings),
                transport: Value::Object(transport),
                security: Value::Object(security),
                extra: json!({}),
                region: String::new(),
                tags: String::new(),
                remark: String::new(),
            });
        }
    }

    let normalized = if let Some(rest) = link.strip_prefix("hy2://") {
        format!("hysteria2://{rest}")
    } else if let Some(rest) = link.strip_prefix("shadowsocks://") {
        format!("ss://{rest}")
    } else {
        link.to_string()
    };
    let url = Url::parse(&normalized).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let server = url.host_str()?.to_string();
    // mierus carries the port in the query (port=6666, ranges as
    // port=9998-9999); the authority normally has none.
    let mieru_first_port = if matches!(scheme.as_str(), "mieru" | "mierus") {
        url.query_pairs()
            .find(|(k, _)| k == "port")
            .and_then(|(_, v)| {
                v.split(['-', ':']).next().and_then(|a| a.trim().parse::<u16>().ok())
            })
    } else {
        None
    };
    let port = url.port().or(mieru_first_port).unwrap_or(match scheme.as_str() {
        "http" => 80,
        "socks" | "socks5" => 1080,
        _ => 443,
    });
    let profile_name = if matches!(scheme.as_str(), "mieru" | "mierus") {
        url.query_pairs()
            .find(|(k, _)| k == "profile")
            .map(|(_, v)| v.to_string())
            .filter(|v| !v.is_empty())
    } else {
        None
    };
    let name = url
        .fragment()
        .map(|f| urlencoding::decode(f).map(|s| s.into_owned()).unwrap_or_else(|_| f.to_string()))
        .filter(|s| !s.is_empty())
        .or(profile_name)
        .unwrap_or_else(|| format!("{server}:{port}"));

    let mut qmap = std::collections::HashMap::new();
    for (k, v) in url.query_pairs() {
        qmap.insert(k.to_string(), v.to_string());
    }
    let user = urlencoding::decode(url.username())
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| url.username().to_string());
    let pass = url
        .password()
        .map(|p| {
            urlencoding::decode(p)
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| p.to_string())
        })
        .unwrap_or_default();

    // Official mieru://<base64-protobuf> has no userinfo and cannot
    // be modelled here; the simple mierus:// and legacy
    // mieru://user:pass@host:port forms both carry a username.
    if matches!(scheme.as_str(), "mieru" | "mierus") && user.is_empty() {
        return None;
    }

    let node = |protocol: &str,
                settings: serde_json::Map<String, Value>,
                transport: serde_json::Map<String, Value>,
                security: serde_json::Map<String, Value>| ShareNode {
        id: 0,
        name: name.clone(),
        protocol: protocol.into(),
        server: server.clone(),
        port,
        settings: Value::Object(settings),
        transport: Value::Object(transport),
        security: Value::Object(security),
        extra: json!({}),
        region: String::new(),
        tags: String::new(),
        remark: String::new(),
    };

    match scheme.as_str() {
        "vless" | "vmess" | "trojan" | "hysteria2" | "anytls" => {
            let mut settings = serde_json::Map::new();
            match scheme.as_str() {
                "vless" => {
                    settings.insert("uuid".into(), json!(user));
                    insert_str(&mut settings, "flow", qget(&qmap, &["flow"]));
                    insert_str(&mut settings, "encryption", qget(&qmap, &["encryption"]));
                    if let Some(v) = qget(
                        &qmap,
                        &["packetEncoding", "packet-encoding", "packet_encoding"],
                    ) {
                        settings.insert(
                            "packetEncoding".into(),
                            json!(normalize_packet_encoding(Some(v))),
                        );
                    }
                    if let Some(v) = qbool(&qmap, &["udp"]) {
                        settings.insert("udp".into(), json!(v));
                    }
                    if let Some(v) = qbool(
                        &qmap,
                        &[
                            "supportX25519Mlkem768",
                            "support-x25519mlkem768",
                            "supportX25519MLKEM768",
                        ],
                    ) {
                        settings.insert("supportX25519Mlkem768".into(), json!(v));
                    }
                }
                "vmess" => {
                    settings.insert("uuid".into(), json!(user));
                    if let Some(aid) = qget(&qmap, &["alterId", "aid"])
                        .and_then(|v| v.parse::<i64>().ok())
                    {
                        settings.insert("alterId".into(), json!(aid));
                    }
                    insert_str(
                        &mut settings,
                        "cipher",
                        qget(&qmap, &["scy", "cipher", "encryption"]),
                    );
                    if let Some(v) = qget(
                        &qmap,
                        &["packetEncoding", "packet-encoding", "packet_encoding"],
                    ) {
                        settings.insert(
                            "packetEncoding".into(),
                            json!(normalize_packet_encoding(Some(v))),
                        );
                    }
                    if let Some(v) = qbool(
                        &qmap,
                        &["globalPadding", "global-padding", "global_padding"],
                    ) {
                        settings.insert("globalPadding".into(), json!(v));
                    }
                    if let Some(v) = qbool(
                        &qmap,
                        &[
                            "authenticatedLength",
                            "authenticated-length",
                            "authenticated_length",
                        ],
                    ) {
                        settings.insert("authenticatedLength".into(), json!(v));
                    }
                }
                _ => {
                    // trojan/hysteria2/anytls passwords may contain
                    // a colon (hy2 userpass auth is name:password):
                    // an unencoded colon lands in the URL password
                    // half and belongs to the credential.
                    let password = if pass.is_empty() {
                        user.clone()
                    } else {
                        format!("{user}:{pass}")
                    };
                    settings.insert("password".into(), json!(password));
                }
            }
            if scheme == "anytls" {
                for (key, aliases) in [
                    ("idleSessionCheckInterval", &["idle-session-check-interval", "idle_session_check_interval", "idleSessionCheckInterval"][..]),
                    ("idleSessionTimeout", &["idle-session-timeout", "idle_session_timeout", "idleSessionTimeout"][..]),
                    ("minIdleSession", &["min-idle-session", "min_idle_session", "minIdleSession"][..]),
                ] {
                    if let Some(v) = qget(&qmap, aliases).and_then(|v| v.trim().trim_end_matches('s').parse::<i64>().ok()) {
                        settings.insert(key.into(), json!(v));
                    }
                }
            }
            if let Some(v) = qbool(&qmap, &["udp"]) {
                settings.insert("udp".into(), json!(v));
            }
            if scheme == "hysteria2" {
                // Reality does not exist on QUIC: reject the link
                // instead of importing a node that cannot connect.
                if qget(&qmap, &["security"]) == Some("reality")
                    || qget(&qmap, &["pbk", "public-key", "publicKey"]).is_some()
                {
                    return None;
                }
                insert_str(&mut settings, "obfs", qget(&qmap, &["obfs"]));
                insert_str(&mut settings, "obfsType", qget(&qmap, &["obfs"]));
                insert_str(
                    &mut settings,
                    "obfsPassword",
                    qget(&qmap, &["obfs-password", "obfsPassword"]),
                );
                insert_str(
                    &mut settings,
                    "ports",
                    qget(&qmap, &["mport", "ports", "port-hopping", "portHopping"]),
                );
                for (key, aliases) in [
                    ("up", &["up", "upmbps", "upload-bandwidth"][..]),
                    (
                        "down",
                        &["down", "downmbps", "download-bandwidth", "downloadBandwidth"][..],
                    ),
                ] {
                    if let Some(raw) = qget(&qmap, aliases) {
                        // Store the canonical Mbps string ("30 Mbps"
                        // and 30 both become "30").
                        match parse_bandwidth_mbps(&json!(raw)) {
                            Some(mbps) => {
                                settings.insert(key.into(), json!(mbps.to_string()));
                            }
                            None => insert_str(&mut settings, key, Some(raw)),
                        }
                    }
                }
                if let Some(raw) = qget(
                    &qmap,
                    &["hop-interval", "hopInterval", "hop_interval", "port-hopping-interval"],
                ) {
                    if let Some(secs) = parse_duration_secs(&json!(raw)) {
                        settings.insert("hopInterval".into(), json!(format!("{secs}s")));
                    } else {
                        insert_str(&mut settings, "hopInterval", Some(raw));
                    }
                }
                insert_str(
                    &mut settings,
                    "bbrProfile",
                    qget(&qmap, &["bbr-profile", "bbrProfile", "bbr_profile"]),
                );
                if let Some(v) = qbool(
                    &qmap,
                    &["ignore-client-bandwidth", "ignoreClientBandwidth"],
                ) {
                    settings.insert("ignoreClientBandwidth".into(), json!(v));
                }
            }
            if let Some(v) = qbool(&qmap, &["multiplex", "smux"]) {
                settings.insert("multiplex".into(), json!(v));
            }
            let (default_net, default_sec) = match scheme.as_str() {
                "hysteria2" => ("quic", "tls"),
                "vless" | "vmess" => ("tcp", "none"),
                _ => ("tcp", "tls"),
            };
            let mut transport = serde_json::Map::new();
            let mut security = serde_json::Map::new();
            fill_transport_security_for(
                &scheme,
                &qmap,
                default_net,
                default_sec,
                &mut transport,
                &mut security,
            );
            Some(node(&scheme, settings, transport, security))
        }
        "ss" => {
            let raw_user = url.username();
            let (method, password) = if url.password().is_some() {
                (user.clone(), pass.clone())
            } else if let Some((m, p)) = user.split_once(':') {
                // SIP022 SS-2022 userinfo: percent-encoded plaintext
                // `method%3Apassword`, so the decoded username holds
                // the colon (further colons belong to a multi-user
                // serverPSK:userPSK password). Base64 userinfo can
                // never contain a colon, so this cannot misfire.
                (m.to_string(), p.to_string())
            } else if let Ok(bytes) = general_purpose::URL_SAFE_NO_PAD
                .decode(raw_user)
                .or_else(|_| general_purpose::STANDARD.decode(raw_user))
            {
                let dec = String::from_utf8_lossy(&bytes).to_string();
                dec.split_once(':')
                    .map(|(m, p)| (m.to_string(), p.to_string()))
                    .unwrap_or((SS_DEFAULT_METHOD.into(), dec))
            } else {
                (user.clone(), String::new())
            };
            let mut settings = serde_json::Map::new();
            settings.insert("method".into(), json!(normalize_ss_method(&method)));
            settings.insert("password".into(), json!(password));
            for (key, aliases) in [
                ("udp", &["udp"][..]),
                (
                    "udpOverTcp",
                    &["udpOverTcp", "udp-over-tcp", "udp_over_tcp", "uot"][..],
                ),
                ("multiplex", &["multiplex", "smux"][..]),
                (
                    "tcpFastOpen",
                    &["tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo"][..],
                ),
            ] {
                if let Some(v) = qbool(&qmap, aliases) {
                    settings.insert(key.into(), json!(v));
                }
            }
            if let Some(v) = qget(
                &qmap,
                &[
                    "udpOverTcpVersion",
                    "udp-over-tcp-version",
                    "udp_over_tcp_version",
                    "uotVersion",
                ],
            )
            .and_then(|v| v.trim().parse::<i64>().ok())
            {
                settings.insert("udpOverTcpVersion".into(), json!(v));
            }
            insert_str(
                &mut settings,
                "dialerProxy",
                qget(&qmap, &["dialerProxy", "dialer-proxy"]),
            );
            insert_str(&mut settings, "detour", qget(&qmap, &["detour"]));
            let mut security = serde_json::Map::new();
            security.insert("type".into(), json!("none"));
            if let Some(plugin_raw) = qget(&qmap, &["plugin"]) {
                if is_shadow_tls_plugin(plugin_raw) {
                    // SIP003-aware: escaped \; \= \\ in the password
                    // or host are data, not separators.
                    let mut opts = serde_json::Map::new();
                    for (k, v) in sip003_parse(plugin_raw).1 {
                        if let Some(v) = v {
                            opts.insert(k, json!(v));
                        }
                    }
                    security.insert("type".into(), json!("shadowtls"));
                    insert_str(
                        &mut security,
                        "sni",
                        opts.get("host").and_then(|v| v.as_str()),
                    );
                    insert_str(
                        &mut security,
                        "shadowTlsHandshakeHost",
                        opts.get("host")
                            .or_else(|| opts.get("handshake-host"))
                            .and_then(|v| v.as_str()),
                    );
                    insert_str(
                        &mut security,
                        "shadowTlsFingerprint",
                        opts.get("fingerprint")
                            .or_else(|| opts.get("client-fingerprint"))
                            .or_else(|| opts.get("fp"))
                            .and_then(|v| v.as_str()),
                    );
                    let stls_insecure = opts
                        .get("insecure")
                        .or_else(|| opts.get("skip-cert-verify"))
                        .and_then(|v| v.as_str())
                        .map(|v| {
                            matches!(
                                v.trim().to_ascii_lowercase().as_str(),
                                "1" | "true" | "yes" | "on"
                            )
                        })
                        .or_else(|| qbool(&qmap, &["insecure", "allowInsecure"]));
                    if let Some(v) = stls_insecure {
                        security.insert("insecure".into(), json!(v));
                    }
                    insert_str(
                        &mut security,
                        "shadowTlsPassword",
                        opts.get("password").and_then(|v| v.as_str()),
                    );
                    if let Some(version) = opts
                        .get("version")
                        .and_then(|v| v.as_str())
                        .and_then(|v| v.trim().parse::<i64>().ok())
                    {
                        security.insert("shadowTlsVersion".into(), json!(version));
                    }
                } else if let Some((plugin, opts)) = parse_plugin_string(plugin_raw) {
                    settings.insert("plugin".into(), json!(plugin));
                    settings.insert("pluginOpts".into(), Value::Object(opts));
                    settings.insert("pluginRaw".into(), json!(plugin_raw));
                }
            } else if let Some(obfs) = qget(&qmap, &["obfs"]) {
                // ss://...?obfs=http&obfs-host=x style simple-obfs links.
                settings.insert("plugin".into(), json!("obfs"));
                let mut opts = serde_json::Map::new();
                opts.insert("mode".into(), json!(obfs));
                insert_str(&mut opts, "host", qget(&qmap, &["obfs-host", "host"]));
                insert_str(&mut opts, "path", qget(&qmap, &["obfs-uri", "path"]));
                settings.insert("pluginOpts".into(), Value::Object(opts));
            }
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("tcp"));
            Some(node("shadowsocks", settings, transport, security))
        }
        "tuic" => {
            if qget(&qmap, &["security"]) == Some("reality")
                || qget(&qmap, &["pbk", "public-key", "publicKey"]).is_some()
            {
                return None;
            }
            let mut settings = serde_json::Map::new();
            if pass.is_empty() && !user.is_empty() {
                // Token-style tuic link.
                settings.insert("token".into(), json!(user));
                settings.insert("password".into(), json!(user));
                settings.insert("uuid".into(), json!(""));
            } else {
                settings.insert("uuid".into(), json!(user));
                settings.insert("password".into(), json!(pass));
            }
            insert_str(
                &mut settings,
                "congestionControl",
                qget(&qmap, &["congestion_control", "congestionControl", "congestion"]),
            );
            insert_str(
                &mut settings,
                "udpRelayMode",
                qget(&qmap, &["udp_relay_mode", "udpRelayMode"]),
            );
            if let Some(v) = qbool(&qmap, &["disable_sni", "disable-sni", "disableSni"]) {
                settings.insert("disableSni".into(), json!(v));
            }
            if let Some(v) = qbool(
                &qmap,
                &[
                    "reduce_rtt",
                    "reduce-rtt",
                    "zero_rtt",
                    "zeroRtt",
                    "zero_rtt_handshake",
                ],
            ) {
                settings.insert("zeroRtt".into(), json!(v));
                settings.insert("reduceRtt".into(), json!(v));
            }
            if let Some(v) = qbool(
                &qmap,
                &["udp_over_stream", "udp-over-stream", "udpOverStream"],
            ) {
                settings.insert("udpOverStream".into(), json!(v));
            }
            for (key, aliases) in [
                ("heartbeat", &["heartbeat", "heartbeat-interval"][..]),
                (
                    "authTimeout",
                    &["auth-timeout", "auth_timeout", "authTimeout"][..],
                ),
            ] {
                if let Some(raw) = qget(&qmap, aliases) {
                    if let Some(secs) = parse_duration_secs(&json!(raw)) {
                        settings.insert(key.into(), json!(secs));
                    }
                }
            }
            insert_str(
                &mut settings,
                "ports",
                qget(&qmap, &["mport", "ports", "port-hopping"]),
            );
            if let Some(raw) = qget(&qmap, &["hop-interval", "hopInterval"]) {
                if let Some(secs) = parse_duration_secs(&json!(raw)) {
                    settings.insert("hopInterval".into(), json!(format!("{secs}s")));
                }
            }
            let mut transport = serde_json::Map::new();
            let mut security = serde_json::Map::new();
            fill_transport_security_for(
                "tuic",
                &qmap,
                "quic",
                "tls",
                &mut transport,
                &mut security,
            );
            Some(node("tuic", settings, transport, security))
        }
        "snell" => {
            let psk = if !user.is_empty() {
                if pass.is_empty() {
                    user.clone()
                } else {
                    format!("{user}:{pass}")
                }
            } else {
                qget(&qmap, &["psk", "password"]).unwrap_or("").to_string()
            };
            let mut settings = serde_json::Map::new();
            settings.insert("password".into(), json!(psk));
            if let Some(v) = qget(&qmap, &["version", "snellVersion"])
                .and_then(|v| v.trim_start_matches('v').parse::<i64>().ok())
            {
                settings.insert("snellVersion".into(), json!(v));
            }
            insert_str(&mut settings, "obfs", qget(&qmap, &["obfs"]));
            insert_str(
                &mut settings,
                "obfsHost",
                qget(&qmap, &["obfs-host", "obfsHost", "host"]),
            );
            insert_str(&mut settings, "snellMode", qget(&qmap, &["mode", "snellMode"]));
            insert_str(
                &mut settings,
                "obfsUri",
                qget(&qmap, &["obfs-uri", "obfsUri"]),
            );
            if let Some(v) = qbool(&qmap, &["reuse"]) {
                settings.insert("reuse".into(), json!(v));
            }
            insert_str(
                &mut settings,
                "userkey",
                qget(&qmap, &["userkey", "userKey", "user-key"]),
            );
            if let Some(v) = qbool(&qmap, &["udp"]) {
                settings.insert("udp".into(), json!(v));
            }
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("tcp"));
            let mut security = serde_json::Map::new();
            security.insert("type".into(), json!("none"));
            Some(node("snell", settings, transport, security))
        }
        "socks" | "socks5" | "http" | "https" | "naive" | "naive+https" | "mieru" | "mierus" => {
            let protocol = match scheme.as_str() {
                "socks" | "socks5" => "socks",
                "http" | "https" => "http",
                "naive" | "naive+https" => "naive",
                "mieru" | "mierus" => "mieru",
                other => other,
            };
            let (mut username, mut password) = (user.clone(), pass.clone());
            if password.is_empty() && username.len() >= 8 {
                // socks://base64(user:pass)@host form.
                if let Ok(bytes) = general_purpose::URL_SAFE_NO_PAD
                    .decode(&username)
                    .or_else(|_| general_purpose::STANDARD.decode(&username))
                {
                    if let Ok(dec) = String::from_utf8(bytes) {
                        if let Some((u, p)) = dec.split_once(':') {
                            username = u.to_string();
                            password = p.to_string();
                        }
                    }
                }
            }
            let mut settings = serde_json::Map::new();
            insert_str(
                &mut settings,
                "username",
                qget(&qmap, &["username", "user"]).or(Some(username.as_str())),
            );
            settings.insert("password".into(), json!(password));
            if protocol == "mieru" {
                insert_str(
                    &mut settings,
                    "mieruMultiplexing",
                    qget(&qmap, &["multiplexing", "mieruMultiplexing"]),
                );
                insert_str(
                    &mut settings,
                    "mieruHandshakeMode",
                    qget(&qmap, &["handshake-mode", "handshakeMode", "mieruHandshakeMode"]),
                );
                if let Some(mtu) = qget(&qmap, &["mtu"]).and_then(|v| v.parse::<i64>().ok()) {
                    settings.insert("mtu".into(), json!(mtu));
                }
                insert_str(
                    &mut settings,
                    "trafficPattern",
                    qget(&qmap, &["traffic-pattern", "trafficPattern"]),
                );
                insert_str(
                    &mut settings,
                    "dnsStrategy",
                    qget(&qmap, &["dns-strategy", "dnsStrategy"]),
                );
                insert_str(&mut settings, "listen", qget(&qmap, &["listen"]));
                // A port range rides port=9998-9999; the node port
                // is the range start, the range itself is kept.
                if let Some(range) = qget(&qmap, &["port"]).filter(|v| v.contains('-')) {
                    settings.insert("portRange".into(), json!(range));
                }
            }
            if protocol == "naive" {
                if let Some(v) = qbool(&qmap, &["quic"]) {
                    settings.insert("quic".into(), json!(v));
                }
                if let Some(v) = qbool(&qmap, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"]) {
                    settings.insert("udpOverTcp".into(), json!(v));
                }
                insert_str(
                    &mut settings,
                    "congestionControl",
                    qget(&qmap, &["congestionControl", "congestion-control", "quic_congestion_control"]),
                );
                if let Some(raw) = qget(&qmap, &["extraHeaders", "extra-headers"]) {
                    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw) {
                        settings.insert("extraHeaders".into(), Value::Object(obj));
                    }
                }
                if let Some(v) = qget(&qmap, &["insecureConcurrency", "insecure-concurrency"])
                    .and_then(|v| v.parse::<i64>().ok())
                {
                    settings.insert("insecureConcurrency".into(), json!(v));
                }
            }
            if let Some(v) = qbool(&qmap, &["udp"]) {
                settings.insert("udp".into(), json!(v));
            }
            let default_sec = if matches!(scheme.as_str(), "https" | "naive" | "naive+https") {
                "tls"
            } else {
                "none"
            };
            let mut transport = serde_json::Map::new();
            let mut security = serde_json::Map::new();
            fill_transport_security(&qmap, "tcp", default_sec, &mut transport, &mut security);
            if protocol == "mieru" {
                // protocol=TCP|UDP is the carrier; transport= is the
                // legacy spelling. UDP must survive the import.
                let carrier = qget(&qmap, &["protocol", "transport"])
                    .map(|v| v.trim().to_ascii_lowercase())
                    .filter(|v| matches!(v.as_str(), "tcp" | "udp"))
                    .unwrap_or_else(|| "tcp".into());
                transport.insert("type".into(), json!(carrier));
            }
            Some(node(protocol, settings, transport, security))
        }
        "wireguard" | "wg" => {
            // Manual-node spelling:
            // wireguard://<clientPrivateKey>@host:port?publickey=
            // &presharedkey=&address=&mtu=&reserved=&dns=
            // &allowedips=&keepalive=
            let mut settings = serde_json::Map::new();
            let client_key = if pass.is_empty() {
                user.clone()
            } else {
                format!("{user}:{pass}")
            };
            if !client_key.is_empty() {
                settings.insert("peerPrivateKey".into(), json!(client_key));
                settings.insert("privateKey".into(), json!(client_key));
            }
            if let Some(pk) = qget(
                &qmap,
                &["publickey", "publicKey", "public-key", "peerPublicKey"],
            ) {
                settings.insert("publicKey".into(), json!(pk));
                settings.insert("peerPublicKey".into(), json!(pk));
            }
            insert_str(
                &mut settings,
                "preSharedKey",
                qget(
                    &qmap,
                    &["presharedkey", "preSharedKey", "pre-shared-key", "psk"],
                ),
            );
            if let Some(addr) = qget(&qmap, &["address", "ip", "peerAddress", "self-ip"]) {
                let list: Vec<&str> = addr
                    .split(',')
                    .map(|x| x.trim())
                    .filter(|x| !x.is_empty())
                    .collect();
                if !list.is_empty() {
                    settings.insert("address".into(), json!(list));
                    settings.insert("peerAddress".into(), json!(list[0]));
                }
            }
            insert_str(&mut settings, "dns", qget(&qmap, &["dns", "dns-server"]));
            if let Some(allowed) = qget(&qmap, &["allowedips", "allowedIps", "allowed-ips"]) {
                let list: Vec<&str> = allowed
                    .split(',')
                    .map(|x| x.trim())
                    .filter(|x| !x.is_empty())
                    .collect();
                if !list.is_empty() {
                    settings.insert("allowedIps".into(), json!(list));
                }
            }
            if let Some(reserved) = qget(&qmap, &["reserved"]) {
                if let Some(bytes) = parse_reserved_str(reserved) {
                    settings.insert("reserved".into(), json!(bytes));
                }
            }
            for (key, aliases) in [
                ("mtu", &["mtu"][..]),
                (
                    "keepalive",
                    &["keepalive", "persistentKeepalive", "persistent-keepalive"][..],
                ),
            ] {
                if let Some(v) = qget(&qmap, aliases).and_then(|v| v.parse::<i64>().ok()) {
                    settings.insert(key.into(), json!(v));
                }
            }
            if let Some(v) = qbool(&qmap, &["udp"]) {
                settings.insert("udp".into(), json!(v));
            }
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("udp"));
            let mut security = serde_json::Map::new();
            security.insert("type".into(), json!("none"));
            Some(node("wireguard", settings, transport, security))
        }
        _ => None,
    }
}

/// All nodes a share link carries. Only mierus links can carry
/// more than one: repeated `port=`/`protocol=` pairs pair up
/// positionally (port=6666&port=6489&protocol=TCP&protocol=UDP is
/// two endpoints), and each becomes its own node instead of the
/// last value silently winning. A port range keeps the range in
/// settings.portRange with the node port at its start.
pub fn parse_share_links(link: &str) -> Vec<ShareNode> {
    let Some(base) = parse_share_link(link) else {
        return Vec::new();
    };
    if base.protocol != "mieru" {
        return vec![base];
    }
    let Ok(url) = Url::parse(link.trim()) else {
        return vec![base];
    };
    let ports: Vec<String> = url
        .query_pairs()
        .filter(|(k, _)| k == "port")
        .map(|(_, v)| v.to_string())
        .collect();
    let protocols: Vec<String> = url
        .query_pairs()
        .filter(|(k, _)| k == "protocol")
        .map(|(_, v)| v.to_string())
        .collect();
    if ports.len() <= 1 && protocols.len() <= 1 {
        return vec![base];
    }
    let count = ports.len().max(protocols.len());
    let mut out = Vec::new();
    for i in 0..count {
        let mut node = base.clone();
        let port_value = ports.get(i).or_else(|| ports.last());
        let carrier = protocols
            .get(i)
            .or_else(|| protocols.last())
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "tcp" | "udp"))
            .unwrap_or_else(|| "tcp".into());
        if let Some(port_value) = port_value {
            if let Some(start) = port_value
                .split(['-', ':'])
                .next()
                .and_then(|a| a.trim().parse::<u16>().ok())
            {
                node.port = start;
            }
            if let Some(obj) = node.settings.as_object_mut() {
                if port_value.contains('-') {
                    obj.insert("portRange".into(), json!(port_value));
                } else {
                    obj.remove("portRange");
                }
            }
        }
        if let Some(obj) = node.transport.as_object_mut() {
            obj.insert("type".into(), json!(carrier));
        }
        // Disambiguate the expanded endpoints like mihomo's
        // converter (profile:port/protocol).
        let label = port_value.cloned().unwrap_or_else(|| node.port.to_string());
        node.name = format!("{}:{}/{}", base.name, label, carrier.to_ascii_uppercase());
        out.push(node);
    }
    out
}

fn parse_clash_proxy(p: &Value) -> Option<ShareNode> {
    let typ = p.get("type")?.as_str()?.to_ascii_lowercase();
    let server = p.get("server")?.as_str()?.to_string();
    // mieru may carry only port-range (mihomo allows omitting
    // port); hysteria2/tuic only ports. The node port is the
    // range start, the range itself is kept in settings.
    let port = match value_i64(p, &["port"]) {
        Some(port) => port as u16,
        None => value_str(p, &["port-range", "portRange", "ports", "mport"])
            .and_then(|r| {
                r.split(['-', ':', ','])
                    .next()
                    .and_then(|a| a.trim().parse::<u16>().ok())
            })?,
    };
    // Reality does not exist on QUIC transports.
    if matches!(typ.as_str(), "hysteria2" | "hy2" | "tuic") && p.get("reality-opts").is_some() {
        return None;
    }
    let name = p
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{server}:{port}"));
    let protocol = match typ.as_str() {
        "ss" => "shadowsocks",
        "hy2" => "hysteria2",
        "socks5" | "socks" => "socks",
        "https" => "http",
        other => other,
    }
    .to_string();

    let mut settings = serde_json::Map::new();
    insert_str(&mut settings, "uuid", value_str(p, &["uuid"]));
    insert_str(
        &mut settings,
        "password",
        value_str(p, &["password", "psk", "token"]),
    );
    insert_str(&mut settings, "token", value_str(p, &["token"]));
    if protocol == "shadowsocks" {
        settings.insert(
            "method".into(),
            json!(normalize_ss_method(
                value_str(p, &["cipher", "method"]).unwrap_or("")
            )),
        );
    } else {
        insert_str(&mut settings, "method", value_str(p, &["cipher", "method"]));
    }
    insert_str(&mut settings, "cipher", value_str(p, &["cipher"]));
    insert_str(&mut settings, "username", value_str(p, &["username", "user"]));
    insert_str(&mut settings, "flow", value_str(p, &["flow"]));
    insert_str(&mut settings, "encryption", value_str(p, &["encryption"]));
    if let Some(aid) = value_i64(p, &["alterId", "alter-id", "aid"]) {
        settings.insert("alterId".into(), json!(aid));
    }
    insert_str(&mut settings, "obfs", value_str(p, &["obfs"]));
    if protocol == "hysteria2" {
        insert_str(&mut settings, "obfsType", value_str(p, &["obfs"]));
    }
    insert_str(
        &mut settings,
        "obfsPassword",
        value_str(p, &["obfs-password", "obfsPassword"]),
    );
    insert_str(
        &mut settings,
        "ports",
        value_str(p, &["ports", "mport", "port-range", "portRange"]),
    );
    insert_str(
        &mut settings,
        "congestionControl",
        value_str(p, &["congestion-controller", "congestionControl"]),
    );
    insert_str(
        &mut settings,
        "udpRelayMode",
        value_str(p, &["udp-relay-mode", "udpRelayMode"]),
    );
    if let Some(v) = value_bool(p, &["disable-sni", "disableSni"]) {
        settings.insert("disableSni".into(), json!(v));
    }
    if let Some(v) = value_bool(p, &["reduce-rtt", "reduceRtt", "zeroRtt"]) {
        settings.insert("zeroRtt".into(), json!(v));
        settings.insert("reduceRtt".into(), json!(v));
    }
    // Bandwidth: integer Mbps or a "30 Mbps" string; stored as the
    // canonical Mbps string.
    for key in ["up", "down"] {
        if let Some(raw) = p.get(key) {
            if let Some(mbps) = parse_bandwidth_mbps(raw) {
                settings.insert(key.into(), json!(mbps.to_string()));
            } else if let Some(s) = raw.as_str().filter(|s| !s.is_empty()) {
                settings.insert(key.into(), json!(s));
            }
        }
    }
    if settings.get("ports").is_none() {
        if let Some(v) = value_i64(p, &["ports"]) {
            settings.insert("ports".into(), json!(v.to_string()));
        }
    }
    if matches!(protocol.as_str(), "hysteria2" | "tuic") {
        if let Some(raw) = p.get("hop-interval").or_else(|| p.get("hopInterval")) {
            // Seconds, a "15-30" range, or a duration string.
            let stored = match raw.as_str() {
                Some(s) if s.contains('-') && !s.ends_with('s') => {
                    let mut it = s.split('-');
                    match (
                        it.next().and_then(|a| a.trim().parse::<i64>().ok()),
                        it.next().and_then(|a| a.trim().parse::<i64>().ok()),
                    ) {
                        (Some(lo), Some(hi)) => Some(hop_interval_string(lo, hi)),
                        _ => None,
                    }
                }
                _ => parse_duration_secs(raw).map(|secs| format!("{secs}s")),
            };
            if let Some(stored) = stored {
                settings.insert("hopInterval".into(), json!(stored));
            }
        }
    }
    if protocol == "hysteria2" {
        insert_str(
            &mut settings,
            "bbrProfile",
            value_str(p, &["bbr-profile", "bbrProfile"]),
        );
        if let Some(v) = value_bool(p, &["ignore-client-bandwidth", "ignoreClientBandwidth"]) {
            settings.insert("ignoreClientBandwidth".into(), json!(v));
        }
    }
    if protocol == "tuic" {
        // mihomo heartbeat-interval is milliseconds.
        if let Some(ms) = value_i64(p, &["heartbeat-interval"]) {
            settings.insert("heartbeat".into(), json!((ms / 1000).max(1)));
        } else if let Some(raw) = p.get("heartbeat") {
            if let Some(secs) = parse_duration_secs(raw) {
                settings.insert("heartbeat".into(), json!(secs));
            }
        }
        if let Some(raw) = p.get("auth-timeout").or_else(|| p.get("authTimeout")) {
            if let Some(secs) = parse_duration_secs(raw) {
                settings.insert("authTimeout".into(), json!(secs));
            }
        }
        if let Some(v) = value_bool(p, &["udp-over-stream", "udpOverStream"]) {
            settings.insert("udpOverStream".into(), json!(v));
        }
    }
    if protocol == "vmess" {
        if let Some(v) = value_str(p, &["packet-encoding", "packetEncoding"]) {
            settings.insert(
                "packetEncoding".into(),
                json!(normalize_packet_encoding(Some(v))),
            );
        }
        if let Some(v) = value_bool(p, &["global-padding", "globalPadding"]) {
            settings.insert("globalPadding".into(), json!(v));
        }
        if let Some(v) = value_bool(p, &["authenticated-length", "authenticatedLength"]) {
            settings.insert("authenticatedLength".into(), json!(v));
        }
    }
    if protocol == "trojan" {
        if let Some(opts) = p.get("ss-opts") {
            let mut ss = serde_json::Map::new();
            ss.insert(
                "enabled".into(),
                json!(value_bool(opts, &["enabled"]).unwrap_or(true)),
            );
            insert_str(&mut ss, "method", value_str(opts, &["method"]));
            insert_str(&mut ss, "password", value_str(opts, &["password"]));
            settings.insert("ssOpts".into(), Value::Object(ss));
        }
    }
    if protocol == "wireguard" {
        // Clash private-key is the CLIENT key, public-key the
        // server peer's; ip/ipv6 are the client tunnel addresses.
        insert_str(&mut settings, "peerPrivateKey", value_str(p, &["private-key", "privateKey"]));
        insert_str(&mut settings, "privateKey", value_str(p, &["private-key", "privateKey"]));
        insert_str(&mut settings, "publicKey", value_str(p, &["public-key", "publicKey"]));
        insert_str(&mut settings, "peerPublicKey", value_str(p, &["public-key", "publicKey"]));
        insert_str(&mut settings, "peerAddress", value_str(p, &["ip", "peerAddress"]));
        let mut addresses: Vec<String> = Vec::new();
        if let Some(ip) = value_str(p, &["ip"]) {
            addresses.push(ip.to_string());
        }
        if let Some(ip) = value_str(p, &["ipv6"]) {
            addresses.push(ip.to_string());
        }
        for addr in value_str_list(p, &["address"]) {
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
        if !addresses.is_empty() {
            if settings.get("peerAddress").is_none() {
                settings.insert("peerAddress".into(), json!(addresses[0]));
            }
            settings.insert("address".into(), json!(addresses));
        }
        insert_str(
            &mut settings,
            "preSharedKey",
            value_str(p, &["pre-shared-key", "preSharedKey", "preshared-key"]),
        );
        if let Some(reserved) = p.get("reserved") {
            let bytes = match reserved {
                Value::Array(items) => {
                    let v: Vec<i64> = items.iter().filter_map(|i| i.as_i64()).collect();
                    if v.len() == 3 {
                        Some(v)
                    } else {
                        None
                    }
                }
                Value::String(s) => parse_reserved_str(s),
                _ => None,
            };
            if let Some(bytes) = bytes {
                settings.insert("reserved".into(), json!(bytes));
            }
        }
        if let Some(v) = value_i64(
            p,
            &["persistent-keepalive", "keepalive", "persistentKeepalive"],
        ) {
            settings.insert("keepalive".into(), json!(v));
        }
        let dns_list = value_str_list(p, &["dns"]);
        if !dns_list.is_empty() {
            settings.insert("dns".into(), json!(dns_list.join(",")));
        }
        let allowed = value_str_list(p, &["allowed-ips", "allowedIps"]);
        if !allowed.is_empty() {
            settings.insert("allowedIps".into(), json!(allowed));
        }
        if let Some(v) = value_bool(p, &["remote-dns-resolve", "remoteDnsResolve"]) {
            settings.insert("remoteDnsResolve".into(), json!(v));
        }
        if let Some(mtu) = value_i64(p, &["mtu"]) {
            settings.insert("mtu".into(), json!(mtu));
        }
    }
    if protocol == "snell" {
        if let Some(v) = value_i64(p, &["version", "snellVersion"]) {
            settings.insert("snellVersion".into(), json!(v));
        }
        insert_str(&mut settings, "snellMode", value_str(p, &["mode", "snellMode"]));
        if let Some(v) = value_bool(p, &["reuse"]) {
            settings.insert("reuse".into(), json!(v));
        }
        insert_str(
            &mut settings,
            "userkey",
            value_str(p, &["userkey", "userKey", "user-key"]),
        );
        if let Some(opts) = p.get("obfs-opts") {
            insert_str(&mut settings, "obfs", value_str(opts, &["mode", "obfs"]));
            insert_str(&mut settings, "obfsHost", value_str(opts, &["host"]));
            insert_str(
                &mut settings,
                "obfsUri",
                value_str(opts, &["path", "uri", "obfs-uri"]),
            );
        }
    }
    if protocol == "mieru" {
        insert_str(
            &mut settings,
            "mieruMultiplexing",
            value_str(p, &["multiplexing", "mieruMultiplexing"]),
        );
        insert_str(
            &mut settings,
            "mieruHandshakeMode",
            value_str(p, &["handshake-mode", "handshakeMode", "mieruHandshakeMode"]),
        );
        if let Some(mtu) = value_i64(p, &["mtu"]) {
            settings.insert("mtu".into(), json!(mtu));
        }
        insert_str(
            &mut settings,
            "portRange",
            value_str(p, &["port-range", "portRange"]),
        );
        insert_str(
            &mut settings,
            "trafficPattern",
            value_str(p, &["traffic-pattern", "trafficPattern"]),
        );
        insert_str(
            &mut settings,
            "dnsStrategy",
            value_str(p, &["dns-strategy", "dnsStrategy"]),
        );
        insert_str(&mut settings, "listen", value_str(p, &["listen"]));
    }
    if protocol == "naive" {
        if let Some(v) = value_bool(p, &["quic"]) {
            settings.insert("quic".into(), json!(v));
        }
        if let Some(v) = value_bool(p, &["udp-over-tcp", "udpOverTcp", "udp_over_tcp"]) {
            settings.insert("udpOverTcp".into(), json!(v));
        }
        insert_str(
            &mut settings,
            "congestionControl",
            value_str(p, &["quic-congestion-control", "congestionControl", "congestion-control"]),
        );
    }
    if protocol == "anytls" {
        for (key, aliases) in [
            ("idleSessionCheckInterval", &["idle-session-check-interval", "idle_session_check_interval", "idleSessionCheckInterval"][..]),
            ("idleSessionTimeout", &["idle-session-timeout", "idle_session_timeout", "idleSessionTimeout"][..]),
            ("minIdleSession", &["min-idle-session", "min_idle_session", "minIdleSession"][..]),
        ] {
            if let Some(v) = value_i64(p, aliases) {
                settings.insert(key.into(), json!(v));
            }
        }
    }
    if let Some(v) = value_bool(p, &["udp"]) {
        settings.insert("udp".into(), json!(v));
    }
    if protocol == "vless" {
        if let Some(v) = value_str(
            p,
            &["packet-encoding", "packetEncoding", "packet_encoding"],
        ) {
            settings.insert(
                "packetEncoding".into(),
                json!(normalize_packet_encoding(Some(v))),
            );
        }
        if let Some(v) = value_bool(
            p,
            &["support-x25519mlkem768", "supportX25519Mlkem768"],
        ) {
            settings.insert("supportX25519Mlkem768".into(), json!(v));
        }
    }
    if protocol == "shadowsocks" {
        if let Some(v) = value_bool(p, &["udp-over-tcp", "udpOverTcp"]) {
            settings.insert("udpOverTcp".into(), json!(v));
        }
        if let Some(v) = value_i64(p, &["udp-over-tcp-version", "udpOverTcpVersion"]) {
            settings.insert("udpOverTcpVersion".into(), json!(v));
        }
    }
    // smux is a map in mihomo ({enabled: true, ...}); a bare bool /
    // multiplex alias is accepted defensively. Applies to every
    // TCP protocol, not just ss.
    if let Some(smux) = p.get("smux") {
        if let Some(v) = value_bool(smux, &["enabled"]).or_else(|| smux.as_bool()) {
            settings.insert("multiplex".into(), json!(v));
        }
        let mut opts = serde_json::Map::new();
        insert_str(&mut opts, "protocol", value_str(smux, &["protocol"]));
        if let Some(v) = value_bool(smux, &["padding"]) {
            opts.insert("padding".into(), json!(v));
        }
        for (key, alias) in [
            ("maxConnections", "max-connections"),
            ("minStreams", "min-streams"),
            ("maxStreams", "max-streams"),
        ] {
            if let Some(v) = value_i64(smux, &[alias, key]) {
                opts.insert(key.into(), json!(v));
            }
        }
        if !opts.is_empty() {
            settings.insert("multiplexOpts".into(), Value::Object(opts));
        }
    } else if let Some(v) = value_bool(p, &["multiplex"]) {
        settings.insert("multiplex".into(), json!(v));
    }
    if let Some(v) = value_bool(p, &["tfo", "tcpFastOpen", "tcp-fast-open"]) {
        settings.insert("tcpFastOpen".into(), json!(v));
    }
    if settings.get("dnsStrategy").is_none() {
        if let Some(mode) = value_str(p, &["ip-version"]) {
            let strategy = match mode.trim().to_ascii_lowercase().as_str() {
                "ipv4" => "ipv4_only",
                "ipv6" => "ipv6_only",
                "ipv4-prefer" => "prefer_ipv4",
                "ipv6-prefer" => "prefer_ipv6",
                _ => "",
            };
            if !strategy.is_empty() {
                settings.insert("dnsStrategy".into(), json!(strategy));
            }
        }
    }
    insert_str(
        &mut settings,
        "dialerProxy",
        value_str(p, &["dialer-proxy", "dialerProxy"]),
    );

    let mut security = serde_json::Map::new();
    let reality = p.get("reality-opts");
    let sec_type = if reality.is_some() {
        "reality"
    } else if value_bool(p, &["tls"]).unwrap_or(false)
        || typ == "https"
        || matches!(protocol.as_str(), "trojan" | "hysteria2" | "tuic" | "anytls" | "naive")
    {
        "tls"
    } else {
        "none"
    };
    security.insert("type".into(), json!(sec_type));
    insert_str(
        &mut security,
        "sni",
        value_str(p, &["servername", "sni", "serverName"]),
    );
    // mihomo: client-fingerprint is the uTLS value, fingerprint is
    // the certificate pin. They must not collapse into one field.
    // QUIC protocols have no uTLS: drop it instead of storing a
    // value no client can honour.
    if !matches!(protocol.as_str(), "hysteria2" | "tuic" | "naive") {
        insert_str(
            &mut security,
            "fingerprint",
            value_str(p, &["client-fingerprint", "fp"]),
        );
    }
    insert_str(
        &mut security,
        "certFingerprint",
        value_str(p, &["fingerprint", "certFingerprint", "cert-fingerprint"]),
    );
    if let Some(v) = value_bool(p, &["skip-cert-verify", "insecure"]) {
        security.insert("insecure".into(), json!(v));
    }
    let alpn = value_str_list(p, &["alpn"]);
    if !alpn.is_empty() {
        security.insert("alpn".into(), json!(alpn));
    }
    if let Some(ro) = reality {
        if let Some(v) = value_bool(
            ro,
            &["support-x25519mlkem768", "supportX25519Mlkem768"],
        ) {
            settings.insert("supportX25519Mlkem768".into(), json!(v));
        }
        insert_str(&mut security, "publicKey", value_str(ro, &["public-key", "publicKey"]));
        if let Some(sid) = value_str(ro, &["short-id", "shortId"]) {
            security.insert("shortId".into(), json!(sid));
            security.insert("realityShortIds".into(), json!([sid]));
        }
    }

    // TLS-layer wrappers mihomo spells as *-opts: keep them all
    // instead of silently importing a node that cannot connect.
    if let Some(opts) = p.get("ech-opts") {
        let mut ech = serde_json::Map::new();
        ech.insert(
            "enabled".into(),
            json!(value_bool(opts, &["enable", "enabled"]).unwrap_or(true)),
        );
        insert_str(&mut ech, "config", value_str(opts, &["config"]));
        insert_str(
            &mut ech,
            "query_server_name",
            value_str(opts, &["query-server-name", "query_server_name"]),
        );
        security.insert("ech".into(), Value::Object(ech));
    }
    if let Some(opts) = p.get("shadow-tls-opts") {
        security.insert("type".into(), json!("shadowtls"));
        insert_str(
            &mut security,
            "shadowTlsPassword",
            value_str(opts, &["password"]),
        );
        if let Some(version) = value_i64(opts, &["version"]) {
            security.insert("shadowTlsVersion".into(), json!(version));
        }
        let handshake = value_str(p, &["servername", "sni", "serverName"])
            .map(|s| s.to_string())
            .or_else(|| {
                security
                    .get("sni")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });
        insert_str(
            &mut security,
            "shadowTlsHandshakeHost",
            handshake.as_deref(),
        );
        if let Some(fp) = value_str(opts, &["fingerprint", "client-fingerprint", "fp"]) {
            security.insert("shadowTlsFingerprint".into(), json!(fp));
        }
    }
    if let Some(opts) = p.get("restls-opts") {
        let mut restls = serde_json::Map::new();
        insert_str(&mut restls, "password", value_str(opts, &["password"]));
        insert_str(
            &mut restls,
            "versionHint",
            value_str(opts, &["version-hint", "versionHint"]),
        );
        insert_str(&mut restls, "script", value_str(opts, &["script"]));
        security.insert("restls".into(), Value::Object(restls));
    }
    if let Some(opts) = p.get("jls-opts") {
        let mut jls = serde_json::Map::new();
        insert_str(&mut jls, "username", value_str(opts, &["username", "user"]));
        insert_str(&mut jls, "password", value_str(opts, &["password"]));
        security.insert("jls".into(), Value::Object(jls));
    }

    // ss plugin: shadow-tls becomes a security block, the rest is
    // kept verbatim for clash/share round-trips.
    if let Some(plugin) = value_str(p, &["plugin"]) {
        let opts = p.get("plugin-opts").cloned().unwrap_or_else(|| json!({}));
        if matches!(plugin, "shadow-tls" | "shadowtls") {
            security.insert("type".into(), json!("shadowtls"));
            insert_str(&mut security, "sni", value_str(&opts, &["host"]));
            insert_str(
                &mut security,
                "shadowTlsHandshakeHost",
                value_str(&opts, &["host", "handshake-host"]),
            );
            insert_str(
                &mut security,
                "shadowTlsPassword",
                value_str(&opts, &["password"]),
            );
            if let Some(version) = value_i64(&opts, &["version"]) {
                security.insert("shadowTlsVersion".into(), json!(version));
            }
            // Handshake uTLS fingerprint: plugin-opts first, then a
            // top-level client-fingerprint (already in
            // security.fingerprint) applies to the handshake too.
            let stls_fp = value_str(
                &opts,
                &["fingerprint", "client-fingerprint", "fp"],
            )
            .map(|v| v.to_string())
            .or_else(|| {
                security
                    .get("fingerprint")
                    .and_then(|v| v.as_str())
                    .map(|v| v.to_string())
            });
            insert_str(
                &mut security,
                "shadowTlsFingerprint",
                stls_fp.as_deref(),
            );
            if let Some(v) = value_bool(&opts, &["skip-cert-verify", "insecure"]) {
                security.insert("insecure".into(), json!(v));
            }
        } else if matches!(plugin, "restls") {
            let mut restls = serde_json::Map::new();
            insert_str(&mut restls, "password", value_str(&opts, &["password"]));
            insert_str(
                &mut restls,
                "versionHint",
                value_str(&opts, &["version-hint", "versionHint"]),
            );
            insert_str(&mut restls, "script", value_str(&opts, &["script"]));
            security.insert("restls".into(), Value::Object(restls));
            insert_str(&mut security, "sni", value_str(&opts, &["host"]));
        } else if matches!(plugin, "jls") {
            let mut jls = serde_json::Map::new();
            insert_str(&mut jls, "username", value_str(&opts, &["username", "user"]));
            insert_str(&mut jls, "password", value_str(&opts, &["password"]));
            security.insert("jls".into(), Value::Object(jls));
            insert_str(&mut security, "sni", value_str(&opts, &["host"]));
        } else {
            settings.insert("plugin".into(), json!(plugin));
            settings.insert("pluginOpts".into(), opts);
        }
    }

    let net = value_str(p, &["network", "transport"])
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| {
            if matches!(protocol.as_str(), "hysteria2" | "tuic") {
                "quic".into()
            } else {
                "tcp".into()
            }
        });
    let mut transport = serde_json::Map::new();
    transport.insert("type".into(), json!(net));
    let ws_opts = p.get("ws-opts");
    let grpc_opts = p.get("grpc-opts");
    let h2_opts = p.get("h2-opts");
    let http_opts = p.get("http-opts");
    let xhttp_opts = p.get("xhttp-opts");
    let host = ws_opts
        .and_then(|o| o.get("headers"))
        .and_then(|h| value_str(h, &["Host", "host"]))
        .or_else(|| value_str(p, &["host", "wsHost"]));
    // h2/http host may be a list; take its first entry.
    let host_owned = match net.as_str() {
        "h2" => h2_opts.and_then(|o| value_str_list(o, &["host"]).into_iter().next()),
        "http" => http_opts.and_then(|o| {
            value_str_list(o, &["host"]).into_iter().next().or_else(|| {
                o.get("headers")
                    .and_then(|h| value_str_list(h, &["Host", "host"]).into_iter().next())
            })
        }),
        "xhttp" => xhttp_opts.and_then(|o| value_str(o, &["host"]).map(|s| s.to_string())),
        _ => None,
    };
    insert_str(
        &mut transport,
        "host",
        host_owned.as_deref().or(host).filter(|s| !s.is_empty()),
    );
    let path = ws_opts
        .and_then(|o| value_str(o, &["path"]))
        .or_else(|| h2_opts.and_then(|o| value_str(o, &["path"])))
        .or_else(|| xhttp_opts.and_then(|o| value_str(o, &["path"])))
        .or_else(|| value_str(p, &["path"]));
    let path_owned = if net == "http" {
        http_opts.and_then(|o| value_str_list(o, &["path"]).into_iter().next())
    } else {
        None
    };
    insert_str(
        &mut transport,
        "path",
        path_owned.as_deref().or(path).filter(|s| !s.is_empty()),
    );
    insert_str(
        &mut transport,
        "serviceName",
        grpc_opts
            .and_then(|o| value_str(o, &["grpc-service-name", "serviceName"]))
            .or_else(|| value_str(p, &["serviceName", "grpc-service-name"])),
    );
    if net == "ws" {
        if let Some(opts) = ws_opts {
            if value_bool(opts, &["v2ray-http-upgrade"]).unwrap_or(false) {
                transport.insert("type".into(), json!("httpupgrade"));
            }
            if let Some(headers) = opts.get("headers").and_then(|h| h.as_object()) {
                let mut out = serde_json::Map::new();
                for (k, v) in headers {
                    match v {
                        Value::String(s) if !s.is_empty() => {
                            out.insert(k.clone(), json!(s));
                        }
                        Value::Array(items) => {
                            let joined = items
                                .iter()
                                .filter_map(|i| i.as_str())
                                .collect::<Vec<_>>()
                                .join(", ");
                            if !joined.is_empty() {
                                out.insert(k.clone(), json!(joined));
                            }
                        }
                        _ => {}
                    }
                }
                if !out.is_empty() {
                    transport.insert("headers".into(), Value::Object(out));
                }
            }
            if let Some(ed) =
                value_i64(opts, &["max-early-data", "maxEarlyData"]).filter(|v| *v > 0)
            {
                transport.insert("maxEarlyData".into(), json!(ed));
            }
            insert_str(
                &mut transport,
                "earlyDataHeaderName",
                value_str(opts, &["early-data-header-name", "earlyDataHeaderName"]),
            );
        }
    }
    if net == "grpc" {
        if let Some(opts) = grpc_opts {
            insert_str(
                &mut transport,
                "authority",
                value_str(opts, &["authority", "grpc-authority"]),
            );
            if let Some(v) = value_bool(opts, &["multi-mode", "multiMode"]) {
                transport.insert("multiMode".into(), json!(v));
            }
            insert_str(
                &mut transport,
                "grpcUserAgent",
                value_str(opts, &["grpc-user-agent", "user-agent"]),
            );
        }
    }
    if net == "xhttp" {
        insert_str(
            &mut transport,
            "mode",
            xhttp_opts.and_then(|o| value_str(o, &["mode"])),
        );
    }

    Some(ShareNode {
        id: 0,
        name,
        protocol,
        server,
        port,
        settings: Value::Object(settings),
        transport: Value::Object(transport),
        security: Value::Object(security),
        extra: json!({}),
        region: String::new(),
        tags: String::new(),
        remark: String::new(),
    })
}

#[allow(dead_code)]
fn parse_singbox_outbound(p: &Value) -> Option<ShareNode> {
    parse_singbox_outbound_with_detours(p, &std::collections::HashMap::new())
}

fn parse_singbox_outbound_with_detours(
    p: &Value,
    by_tag: &std::collections::HashMap<String, Value>,
) -> Option<ShareNode> {
    let typ = p.get("type")?.as_str()?.to_ascii_lowercase();
    if matches!(
        typ.as_str(),
        "direct" | "block" | "dns" | "selector" | "urltest" | "shadowtls"
    ) {
        return None;
    }
    // Reality does not exist on QUIC transports.
    if matches!(typ.as_str(), "hysteria2" | "hy2" | "tuic")
        && p.get("tls")
            .and_then(|t| t.get("reality"))
            .and_then(|r| value_bool(r, &["enabled"]))
            .unwrap_or(false)
    {
        return None;
    }
    // An ss outbound detouring through a shadowtls outbound: the
    // reachable server/port/SNI live on the shadowtls half.
    let detour = p
        .get("detour")
        .and_then(|v| v.as_str())
        .and_then(|tag| by_tag.get(tag))
        .filter(|d| d.get("type").and_then(|v| v.as_str()) == Some("shadowtls"));
    let server = detour
        .and_then(|d| d.get("server").and_then(|v| v.as_str()))
        .or_else(|| p.get("server").and_then(|v| v.as_str()))?
        .to_string();
    let port = detour
        .and_then(|d| value_i64(d, &["server_port"]))
        .or_else(|| value_i64(p, &["server_port"]))? as u16;
    let name = p
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&server)
        .to_string();
    let protocol = match typ.as_str() {
        "hy2" => "hysteria2",
        other => other,
    }
    .to_string();

    if protocol == "wireguard" {
        // Legacy outbound form (pre-endpoint sing-box): private_key
        // is the client key, peer_public_key the server's,
        // local_address the client tunnel addresses.
        let mut settings = serde_json::Map::new();
        insert_str(&mut settings, "peerPrivateKey", value_str(p, &["private_key"]));
        insert_str(&mut settings, "privateKey", value_str(p, &["private_key"]));
        insert_str(&mut settings, "publicKey", value_str(p, &["peer_public_key"]));
        insert_str(
            &mut settings,
            "peerPublicKey",
            value_str(p, &["peer_public_key"]),
        );
        insert_str(
            &mut settings,
            "preSharedKey",
            value_str(p, &["pre_shared_key"]),
        );
        let addresses = value_str_list(p, &["local_address", "address"]);
        if !addresses.is_empty() {
            settings.insert("peerAddress".into(), json!(addresses[0]));
            settings.insert("address".into(), json!(addresses));
        }
        if let Some(mtu) = value_i64(p, &["mtu"]) {
            settings.insert("mtu".into(), json!(mtu));
        }
        if let Some(reserved) = p.get("reserved").and_then(|v| v.as_array()) {
            let bytes: Vec<i64> = reserved.iter().filter_map(|i| i.as_i64()).collect();
            if bytes.len() == 3 {
                settings.insert("reserved".into(), json!(bytes));
            }
        }
        if let Some(v) = value_i64(p, &["persistent_keepalive_interval"]) {
            settings.insert("keepalive".into(), json!(v));
        }
        settings.insert("udp".into(), json!(true));
        let mut transport = serde_json::Map::new();
        transport.insert("type".into(), json!("udp"));
        let mut security = serde_json::Map::new();
        security.insert("type".into(), json!("none"));
        return Some(text_node(
            &name,
            "wireguard",
            server,
            port,
            settings,
            transport,
            security,
        ));
    }

    let mut settings = serde_json::Map::new();
    insert_str(&mut settings, "uuid", value_str(p, &["uuid"]));
    insert_str(&mut settings, "password", value_str(p, &["password", "psk"]));
    if protocol == "shadowsocks" {
        settings.insert(
            "method".into(),
            json!(normalize_ss_method(value_str(p, &["method"]).unwrap_or(""))),
        );
    } else {
        insert_str(&mut settings, "method", value_str(p, &["method"]));
    }
    insert_str(&mut settings, "cipher", value_str(p, &["security", "cipher"]));
    insert_str(&mut settings, "username", value_str(p, &["username", "user"]));
    insert_str(&mut settings, "flow", value_str(p, &["flow"]));
    if let Some(aid) = value_i64(p, &["alter_id", "alterId"]) {
        settings.insert("alterId".into(), json!(aid));
    }
    if let Some(obfs) = p.get("obfs") {
        insert_str(&mut settings, "obfs", value_str(obfs, &["type"]));
        if protocol == "hysteria2" {
            insert_str(&mut settings, "obfsType", value_str(obfs, &["type"]));
        }
        insert_str(&mut settings, "obfsPassword", value_str(obfs, &["password"]));
    }
    if protocol == "naive" {
        if let Some(v) = value_bool(p, &["quic"]) {
            settings.insert("quic".into(), json!(v));
        }
        match p.get("udp_over_tcp") {
            Some(Value::Object(uot)) => {
                settings.insert(
                    "udpOverTcp".into(),
                    json!(value_bool(&Value::Object(uot.clone()), &["enabled"]).unwrap_or(true)),
                );
                if let Some(v) = value_i64(&Value::Object(uot.clone()), &["version"]) {
                    settings.insert("udpOverTcpVersion".into(), json!(v));
                }
            }
            Some(_) => {
                if let Some(v) = value_bool(p, &["udp_over_tcp"]) {
                    settings.insert("udpOverTcp".into(), json!(v));
                }
            }
            None => {}
        }
        insert_str(
            &mut settings,
            "congestionControl",
            value_str(p, &["quic_congestion_control", "congestionControl"]),
        );
        if let Some(headers) = p.get("extra_headers").filter(|v| v.is_object()) {
            settings.insert("extraHeaders".into(), headers.clone());
        }
        if let Some(v) = value_i64(p, &["insecure_concurrency"]) {
            settings.insert("insecureConcurrency".into(), json!(v));
        }
        if let Some(v) = value_i64(p, &["stream_receive_window"]) {
            settings.insert("streamReceiveWindow".into(), json!(v));
        }
    }
    if protocol == "snell" {
        if let Some(v) = value_i64(p, &["version"]) {
            settings.insert("snellVersion".into(), json!(v));
        }
        insert_str(&mut settings, "snellMode", value_str(p, &["mode"]));
        insert_str(&mut settings, "obfs", value_str(p, &["obfs_mode"]));
        insert_str(&mut settings, "obfsHost", value_str(p, &["obfs_host"]));
        if let Some(v) = value_bool(p, &["reuse"]) {
            settings.insert("reuse".into(), json!(v));
        }
        insert_str(
            &mut settings,
            "userkey",
            value_str(p, &["userkey", "user_key"]),
        );
    }
    if protocol == "hysteria2" {
        insert_str(&mut settings, "bbrProfile", value_str(p, &["bbr_profile"]));
        if let Some(v) = value_bool(p, &["ignore_client_bandwidth"]) {
            settings.insert("ignoreClientBandwidth".into(), json!(v));
        }
        let lo = p.get("hop_interval").and_then(parse_duration_secs);
        let hi = p.get("hop_interval_max").and_then(parse_duration_secs);
        if let Some(lo) = lo {
            settings.insert(
                "hopInterval".into(),
                json!(hop_interval_string(lo, hi.unwrap_or(lo))),
            );
        }
    }
    if protocol == "tuic" {
        if let Some(v) = value_bool(p, &["udp_over_stream"]) {
            settings.insert("udpOverStream".into(), json!(v));
        }
        if let Some(raw) = p.get("heartbeat") {
            if let Some(secs) = parse_duration_secs(raw) {
                settings.insert("heartbeat".into(), json!(secs));
            }
        }
        if let Some(raw) = p.get("auth_timeout") {
            if let Some(secs) = parse_duration_secs(raw) {
                settings.insert("authTimeout".into(), json!(secs));
            }
        }
        if let Some(raw) = p.get("hop_interval") {
            if let Some(secs) = parse_duration_secs(raw) {
                settings.insert("hopInterval".into(), json!(format!("{secs}s")));
            }
        }
    }
    let server_ports = value_str_list(p, &["server_ports", "serverPorts"]);
    if !server_ports.is_empty() {
        // sing-box ranges use "20000:30000"; the canonical form is "-".
        settings.insert(
            "ports".into(),
            json!(server_ports
                .iter()
                .map(|r| r.replace(':', "-"))
                .collect::<Vec<_>>()
                .join(",")),
        );
    }
    if let Some(v) = value_i64(p, &["up_mbps"]) {
        settings.insert("up".into(), json!(v.to_string()));
    }
    if let Some(v) = value_i64(p, &["down_mbps"]) {
        settings.insert("down".into(), json!(v.to_string()));
    }
    insert_str(
        &mut settings,
        "congestionControl",
        value_str(p, &["congestion_control", "congestionControl"]),
    );
    insert_str(
        &mut settings,
        "udpRelayMode",
        value_str(p, &["udp_relay_mode", "udpRelayMode"]),
    );
    if let Some(v) = value_bool(p, &["zero_rtt_handshake", "zero_rtt"]) {
        settings.insert("zeroRtt".into(), json!(v));
        settings.insert("reduceRtt".into(), json!(v));
    }
    if protocol == "anytls" {
        // sing-box durations are strings ("30s"); normalise to seconds.
        let probe = json!({
            "idleSessionCheckInterval": p.get("idle_session_check_interval").cloned().unwrap_or(Value::Null),
            "idleSessionTimeout": p.get("idle_session_timeout").cloned().unwrap_or(Value::Null),
            "minIdleSession": p.get("min_idle_session").cloned().unwrap_or(Value::Null),
        });
        let (check, timeout, min_idle) = anytls_idle_session(&probe);
        if p.get("idle_session_check_interval").is_some() {
            settings.insert("idleSessionCheckInterval".into(), json!(check));
        }
        if p.get("idle_session_timeout").is_some() {
            settings.insert("idleSessionTimeout".into(), json!(timeout));
        }
        if p.get("min_idle_session").is_some() {
            settings.insert("minIdleSession".into(), json!(min_idle));
        }
    }
    if let Some(plugin) = value_str(p, &["plugin"]) {
        if let Some((name, opts)) = parse_plugin_string(&format!(
            "{plugin};{}",
            value_str(p, &["plugin_opts", "pluginOpts"]).unwrap_or("")
        )) {
            settings.insert("plugin".into(), json!(name));
            settings.insert("pluginOpts".into(), Value::Object(opts));
        }
        let raw = match value_str(p, &["plugin_opts", "pluginOpts"]) {
            Some(opts) => format!("{plugin};{opts}"),
            None => plugin.to_string(),
        };
        insert_str(&mut settings, "pluginRaw", Some(&raw));
    }

    if matches!(protocol.as_str(), "vless" | "vmess") {
        if let Some(v) = value_str(
            p,
            &["packet_encoding", "packetEncoding", "packet-encoding"],
        ) {
            settings.insert(
                "packetEncoding".into(),
                json!(normalize_packet_encoding(Some(v))),
            );
        }
    }
    if protocol == "vmess" {
        if let Some(v) = value_bool(p, &["global_padding"]) {
            settings.insert("globalPadding".into(), json!(v));
        }
        if let Some(v) = value_bool(p, &["authenticated_length"]) {
            settings.insert("authenticatedLength".into(), json!(v));
        }
    }
    // network: "tcp" disables UDP relay; "udp" is UDP-only, kept as
    // udp=true (the schema has no tcp-disable field).
    match value_str(p, &["network"]) {
        Some("tcp") if !matches!(protocol.as_str(), "hysteria2" | "tuic" | "wireguard") => {
            settings.insert("udp".into(), json!(false));
        }
        Some("udp") if !matches!(protocol.as_str(), "hysteria2" | "tuic" | "wireguard") => {
            settings.insert("udp".into(), json!(true));
        }
        _ => {}
    }
    // Multiplex / fast-open / domain strategy are generic dial
    // fields in sing-box, not ss-only.
    if let Some(mux) = p.get("multiplex") {
        if let Some(v) = value_bool(mux, &["enabled"]) {
            settings.insert("multiplex".into(), json!(v));
        }
        let mut opts = serde_json::Map::new();
        insert_str(&mut opts, "protocol", value_str(mux, &["protocol"]));
        if let Some(v) = value_bool(mux, &["padding"]) {
            opts.insert("padding".into(), json!(v));
        }
        for (key, alias) in [
            ("maxConnections", "max_connections"),
            ("minStreams", "min_streams"),
            ("maxStreams", "max_streams"),
        ] {
            if let Some(v) = value_i64(mux, &[alias, key]) {
                opts.insert(key.into(), json!(v));
            }
        }
        if !opts.is_empty() {
            settings.insert("multiplexOpts".into(), Value::Object(opts));
        }
    }
    if let Some(v) = value_bool(p, &["tcp_fast_open", "tcpFastOpen"]) {
        settings.insert("tcpFastOpen".into(), json!(v));
    }
    insert_str(
        &mut settings,
        "dnsStrategy",
        value_str(p, &["domain_strategy"]),
    );
    if protocol == "shadowsocks" {
        // udp_over_tcp is a map ({enabled, version}) in sing-box; a
        // bare bool is accepted defensively.
        match p.get("udp_over_tcp") {
            Some(Value::Object(uot)) => {
                if let Some(v) = value_bool(&Value::Object(uot.clone()), &["enabled"]) {
                    settings.insert("udpOverTcp".into(), json!(v));
                }
                if let Some(v) = value_i64(&Value::Object(uot.clone()), &["version"]) {
                    settings.insert("udpOverTcpVersion".into(), json!(v));
                }
            }
            Some(_) => {
                if let Some(v) = value_bool(p, &["udp_over_tcp", "udpOverTcp"]) {
                    settings.insert("udpOverTcp".into(), json!(v));
                }
            }
            None => {}
        }
        if let Some(mux) = p.get("multiplex") {
            if let Some(v) = value_bool(mux, &["enabled"]) {
                settings.insert("multiplex".into(), json!(v));
            }
        }
        if let Some(v) = value_bool(p, &["tcp_fast_open", "tcpFastOpen"]) {
            settings.insert("tcpFastOpen".into(), json!(v));
        }
    }
    // A detour that is not the shadowtls half is a plain outbound
    // chain: keep the target tag instead of dropping it (which
    // would silently turn the node direct). The shadowtls detour
    // itself is modelled as the security block; a further detour
    // on the shadowtls outbound chains through that tag.
    if detour.is_none() {
        insert_str(&mut settings, "detour", value_str(p, &["detour"]));
    } else if let Some(d) = detour {
        insert_str(&mut settings, "detour", value_str(d, &["detour"]));
    }

    let tls = detour.and_then(|d| d.get("tls")).or_else(|| p.get("tls"));
    let mut security = serde_json::Map::new();
    let reality = tls.and_then(|t| t.get("reality"));
    let tls_enabled = tls
        .and_then(|t| value_bool(t, &["enabled"]))
        .unwrap_or(tls.is_some());
    let sec_type = if detour.is_some() {
        "shadowtls"
    } else if reality
        .and_then(|r| value_bool(r, &["enabled"]))
        .unwrap_or(reality.is_some())
    {
        "reality"
    } else if tls_enabled
        && (tls.is_some()
            || matches!(
                protocol.as_str(),
                "trojan" | "hysteria2" | "tuic" | "anytls" | "naive"
            ))
    {
        "tls"
    } else {
        "none"
    };
    security.insert("type".into(), json!(sec_type));
    if let Some(t) = tls {
        insert_str(&mut security, "sni", value_str(t, &["server_name", "sni"]));
        if let Some(v) = value_bool(t, &["insecure"]) {
            security.insert("insecure".into(), json!(v));
        }
        let alpn = value_str_list(t, &["alpn"]);
        if !alpn.is_empty() {
            security.insert("alpn".into(), json!(alpn));
        }
        let cert_pin = value_str_list(t, &["certificate_public_key_sha256"])
            .into_iter()
            .next()
            .or_else(|| {
                value_str(t, &["certificate_public_key_sha256"]).map(|v| v.to_string())
            });
        insert_str(&mut security, "certFingerprint", cert_pin.as_deref());
        if let Some(utls) = t.get("utls") {
            if !matches!(protocol.as_str(), "hysteria2" | "tuic" | "naive") {
                insert_str(
                    &mut security,
                    "fingerprint",
                    value_str(utls, &["fingerprint", "fp"]),
                );
            }
        }
        if let Some(ech) = t.get("ech") {
            let mut out = serde_json::Map::new();
            out.insert(
                "enabled".into(),
                json!(value_bool(ech, &["enabled"]).unwrap_or(true)),
            );
            insert_str(&mut out, "config", value_str(ech, &["config"]));
            insert_str(
                &mut out,
                "query_server_name",
                value_str(ech, &["query_server_name"]),
            );
            security.insert("ech".into(), Value::Object(out));
        }
        if let Some(r) = reality {
            insert_str(&mut security, "publicKey", value_str(r, &["public_key", "publicKey"]));
            if let Some(sid) = value_str(r, &["short_id", "shortId"]) {
                security.insert("shortId".into(), json!(sid));
                security.insert("realityShortIds".into(), json!([sid]));
            }
        }
    }
    if let Some(d) = detour {
        insert_str(
            &mut security,
            "shadowTlsPassword",
            value_str(d, &["password"]),
        );
        if let Some(version) = value_i64(d, &["version"]) {
            security.insert("shadowTlsVersion".into(), json!(version));
        }
        // Handshake host / uTLS fingerprint live on the shadowtls
        // outbound's tls block (already read into sni/fingerprint
        // above); mirror them into the shadowtls-specific fields.
        let handshake = security
            .get("sni")
            .and_then(|v| v.as_str())
            .map(|v| v.to_string());
        insert_str(
            &mut security,
            "shadowTlsHandshakeHost",
            handshake.as_deref(),
        );
        let stls_fp = security
            .get("fingerprint")
            .and_then(|v| v.as_str())
            .map(|v| v.to_string());
        insert_str(
            &mut security,
            "shadowTlsFingerprint",
            stls_fp.as_deref(),
        );
    }

    let tr = p.get("transport");
    let mut transport = serde_json::Map::new();
    let net = tr
        .and_then(|t| value_str(t, &["type"]))
        .unwrap_or(if matches!(protocol.as_str(), "hysteria2" | "tuic") {
            "quic"
        } else {
            "tcp"
        });
    transport.insert("type".into(), json!(net));
    if let Some(t) = tr {
        insert_str(&mut transport, "path", value_str(t, &["path"]));
        let host = value_str(t, &["host"])
            .or_else(|| {
                t.get("headers")
                    .and_then(|h| value_str(h, &["Host", "host"]))
            })
            .map(|s| s.to_string())
            .or_else(|| value_str_list(t, &["host"]).into_iter().next());
        insert_str(&mut transport, "host", host.as_deref());
        insert_str(
            &mut transport,
            "serviceName",
            value_str(t, &["service_name", "serviceName"]),
        );
        if let Some(headers) = t.get("headers").and_then(|h| h.as_object()) {
            let mut out = serde_json::Map::new();
            for (k, v) in headers {
                match v {
                    Value::String(s) if !s.is_empty() => {
                        out.insert(k.clone(), json!(s));
                    }
                    Value::Array(items) => {
                        let joined = items
                            .iter()
                            .filter_map(|i| i.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        if !joined.is_empty() {
                            out.insert(k.clone(), json!(joined));
                        }
                    }
                    _ => {}
                }
            }
            if !out.is_empty() {
                transport.insert("headers".into(), Value::Object(out));
            }
        }
        if let Some(ed) = value_i64(t, &["max_early_data", "maxEarlyData"]).filter(|v| *v > 0) {
            transport.insert("maxEarlyData".into(), json!(ed));
        }
        insert_str(
            &mut transport,
            "earlyDataHeaderName",
            value_str(t, &["early_data_header_name", "earlyDataHeaderName"]),
        );
        // Not sing-box fields, but other cores spell them here;
        // keep them rather than dropping.
        insert_str(&mut transport, "authority", value_str(t, &["authority"]));
        if let Some(v) = value_bool(t, &["multi_mode", "multiMode"]) {
            transport.insert("multiMode".into(), json!(v));
        }
    }

    Some(ShareNode {
        id: 0,
        name,
        protocol,
        server,
        port,
        settings: Value::Object(settings),
        transport: Value::Object(transport),
        security: Value::Object(security),
        extra: json!({}),
        region: String::new(),
        tags: String::new(),
        remark: String::new(),
    })
}

/// sing-box WireGuard endpoint (1.12+): one node per peer, since
/// the panel model is one server per node. private_key is the
/// client key, address the client tunnel addresses.
fn parse_singbox_endpoint(e: &Value) -> Vec<ShareNode> {
    if value_str(e, &["type"]) != Some("wireguard") {
        return Vec::new();
    }
    let name = value_str(e, &["tag"]).unwrap_or("wireguard").to_string();
    let client_key = value_str(e, &["private_key"]).unwrap_or("").to_string();
    let addresses = value_str_list(e, &["address"]);
    let mtu = value_i64(e, &["mtu"]);
    let mut nodes = Vec::new();
    let peers = e
        .get("peers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    for (idx, peer) in peers.iter().enumerate() {
        let Some(server) = value_str(peer, &["address"]).map(|s| s.to_string()) else {
            continue;
        };
        let Some(port) = value_i64(peer, &["port"]) else {
            continue;
        };
        let mut settings = serde_json::Map::new();
        if !client_key.is_empty() {
            settings.insert("peerPrivateKey".into(), json!(client_key));
            settings.insert("privateKey".into(), json!(client_key));
        }
        insert_str(&mut settings, "publicKey", value_str(peer, &["public_key"]));
        insert_str(
            &mut settings,
            "peerPublicKey",
            value_str(peer, &["public_key"]),
        );
        insert_str(
            &mut settings,
            "preSharedKey",
            value_str(peer, &["pre_shared_key"]),
        );
        if !addresses.is_empty() {
            settings.insert("peerAddress".into(), json!(addresses[0]));
            settings.insert("address".into(), json!(addresses));
        }
        let allowed = value_str_list(peer, &["allowed_ips"]);
        if !allowed.is_empty() {
            settings.insert("allowedIps".into(), json!(allowed));
        }
        if let Some(reserved) = peer.get("reserved").and_then(|v| v.as_array()) {
            let bytes: Vec<i64> = reserved.iter().filter_map(|i| i.as_i64()).collect();
            if bytes.len() == 3 {
                settings.insert("reserved".into(), json!(bytes));
            }
        }
        if let Some(v) = value_i64(peer, &["persistent_keepalive_interval"]) {
            settings.insert("keepalive".into(), json!(v));
        }
        if let Some(mtu) = mtu {
            settings.insert("mtu".into(), json!(mtu));
        }
        settings.insert("udp".into(), json!(true));
        let mut transport = serde_json::Map::new();
        transport.insert("type".into(), json!("udp"));
        let mut security = serde_json::Map::new();
        security.insert("type".into(), json!("none"));
        let node_name = if peers.len() > 1 {
            format!("{name} {}", idx + 1)
        } else {
            name.clone()
        };
        nodes.push(text_node(
            &node_name,
            "wireguard",
            server,
            port as u16,
            settings,
            transport,
            security,
        ));
    }
    nodes
}

fn strip_crlf(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect::<String>()
        .trim()
        .to_string()
}

/// Host for the authority part of a share URI. The stored server is
/// operator/importer-controlled, so it must never be spliced in raw:
/// an `@`, `/`, `?`, `#`, space or stray `:` would let it rewrite the
/// authority (point the link at a different host) or break the line.
/// - IP literals: IPv6 bracketed (zone id percent-encoded), IPv4 plain.
/// - Plain ASCII hostnames pass through unchanged.
/// - IDN names are punycoded via the URL parser's IDNA handling.
/// - Anything else is percent-encoded byte-wise, so delimiters lose
///   their syntactic meaning instead of injecting structure.
fn format_host(host: &str) -> String {
    let clean = strip_crlf(host);
    let t = clean
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(clean.as_str())
        .trim();
    if t.is_empty() {
        return String::new();
    }
    // IPv6, optionally with a zone id (`fe80::1%eth0` -> `%25eth0`).
    let (addr_part, zone) = match t.split_once('%') {
        Some((a, z)) if a.contains(':') => (a, Some(z)),
        _ => (t, None),
    };
    if let Ok(ip) = addr_part.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V6(v6) => match zone {
                Some(z) if !z.is_empty() => {
                    format!("[{v6}%25{}]", urlencoding::encode(z))
                }
                _ => format!("[{v6}]"),
            },
            std::net::IpAddr::V4(v4) => v4.to_string(),
        };
    }
    let is_hostname = !t.starts_with('.')
        && !t.contains("..")
        && t.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    if is_hostname {
        return t.to_string();
    }
    // IDN: only hand the URL parser a bare name (no delimiters it
    // could reinterpret); it returns the punycode form.
    if !t.chars().any(|c| c.is_ascii() && !c.is_ascii_alphanumeric() && !"-._".contains(c))
        && t.chars().any(|c| !c.is_ascii())
    {
        if let Ok(url) = Url::parse(&format!("http://{t}/")) {
            if let Some(h) = url.host_str() {
                if !h.is_empty() {
                    return h.to_string();
                }
            }
        }
    }
    // Fallback: percent-encode everything outside the reg-name-safe
    // set. In particular `@ / ? # : [ ]` and whitespace/control are
    // encoded, never structural.
    let mut out = String::with_capacity(t.len());
    for b in t.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ss_plain_and_ss2022_without_corrupting_cipher() {
        let items = parse_import_text(
            "ss://2022-blake3-aes-128-gcm:BASE64KEY123456==@1.2.3.4:8388#ss2022\nss://aes-256-gcm:my-secret@1.2.3.4:8389#plain",
        );
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].settings["method"], "2022-blake3-aes-128-gcm");
        assert_eq!(items[0].settings["password"], "BASE64KEY123456==");
        assert_eq!(items[1].settings["method"], "aes-256-gcm");
        assert_eq!(items[1].settings["password"], "my-secret");
    }
    #[test]
    fn vless_reality_fields_round_trip() {
        let link = "vless://uuid-1@example.com:443?type=ws&security=reality&encryption=none&flow=xtls-rprx-vision&sni=cdn.example.com&fp=firefox&pbk=PUBKEY&sid=abcd&host=ws.example.com&path=%2Fws&alpn=h2%2Chttp%2F1.1#node";
        let items = parse_import_text(link);
        assert_eq!(items.len(), 1);
        let n = &items[0];
        assert_eq!(n.settings["flow"], "xtls-rprx-vision");
        assert_eq!(n.settings["encryption"], "none");
        assert_eq!(n.transport["host"], "ws.example.com");
        assert_eq!(n.transport["path"], "/ws");
        assert_eq!(n.security["fingerprint"], "firefox");
        assert_eq!(n.security["shortId"], "abcd");
        assert_eq!(n.security["publicKey"], "PUBKEY");
        assert_eq!(n.security["alpn"], json!(["h2", "http/1.1"]));
        let uri = build_share_uri(n, None, None, None).unwrap();
        // Stored fingerprint is echoed, not overwritten with chrome.
        assert!(uri.contains("fp=firefox"), "{uri}");
        assert!(uri.contains("sid=abcd"), "{uri}");
        assert!(uri.contains("pbk=PUBKEY"), "{uri}");
        assert!(uri.contains("host=ws.example.com"), "{uri}");
        assert!(uri.contains("encryption=none"), "{uri}");
    }

    #[test]
    fn vmess_aid_host_scy_fp_insecure_round_trip() {
        let obj = json!({
            "v": "2", "ps": "vm", "add": "example.com", "port": "443",
            "id": "uuid-2", "aid": "64", "scy": "aes-128-gcm", "net": "ws",
            "type": "none", "host": "ws.example.com", "path": "/vm",
            "tls": "tls", "sni": "cdn.example.com", "fp": "safari",
            "allowInsecure": true
        });
        let link = format!(
            "vmess://{}",
            general_purpose::STANDARD.encode(obj.to_string())
        );
        let items = parse_import_text(&link);
        assert_eq!(items.len(), 1);
        let n = &items[0];
        assert_eq!(n.settings["alterId"], 64);
        assert_eq!(n.settings["cipher"], "aes-128-gcm");
        assert_eq!(n.transport["host"], "ws.example.com");
        assert_eq!(n.security["fingerprint"], "safari");
        assert_eq!(n.security["insecure"], true);
        let uri = build_share_uri(n, None, None, None).unwrap();
        let decoded = general_purpose::STANDARD
            .decode(uri.strip_prefix("vmess://").unwrap())
            .unwrap();
        let back: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(back["aid"], "64");
        assert_eq!(back["scy"], "aes-128-gcm");
        assert_eq!(back["host"], "ws.example.com");
        assert_eq!(back["fp"], "safari");
        assert_eq!(back["allowInsecure"], true);
    }

    #[test]
    fn ss_plugin_obfs_and_socks_http_schemes() {
        let items = parse_import_text(
            "ss://aes-256-gcm:secret@example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#ss-obfs\n\
             socks5://alice:wonder@example.com:1080#s5\n\
             socks://bob:builder@example.com:1081#socks\n\
             https://carol:pw@example.com:8443?sni=cdn.example.com&insecure=1#https-proxy\n\
             http://dave:pw@example.com:8080#http-proxy",
        );
        assert_eq!(items.len(), 5);
        assert_eq!(items[0].settings["plugin"], "obfs");
        assert_eq!(items[0].settings["pluginOpts"]["mode"], "http");
        assert_eq!(items[0].settings["pluginOpts"]["host"], "cdn.example.com");
        let uri = build_share_uri(&items[0], None, None, None).unwrap();
        assert!(uri.contains("plugin=obfs-local"), "{uri}");
        assert_eq!(items[1].protocol, "socks");
        assert_eq!(items[1].settings["username"], "alice");
        assert_eq!(items[2].protocol, "socks");
        assert_eq!(items[2].settings["username"], "bob");
        assert_eq!(items[3].protocol, "http");
        assert_eq!(items[3].security["type"], "tls");
        assert_eq!(items[3].security["insecure"], true);
        let uri = build_share_uri(&items[3], None, None, None).unwrap();
        assert!(uri.starts_with("https://carol:pw@"), "{uri}");
        assert!(uri.contains("insecure=1"), "{uri}");
        // Username override wins over the imported username.
        let uri = build_share_uri(&items[1], None, None, Some("sub-1")).unwrap();
        assert!(uri.starts_with("socks5://sub-1:"), "{uri}");
        let uri = build_share_uri(&items[1], None, None, None).unwrap();
        assert!(uri.starts_with("socks5://alice:"), "{uri}");
    }

    #[test]
    fn hy2_obfs_mport_tuic_and_trojan_ws_fields() {
        let items = parse_import_text(
            "hysteria2://pw@example.com:443?sni=cdn.example.com&insecure=1&obfs=salamander&obfs-password=obfspw&mport=20000-30000#hy2\n\
             tuic://uuid-3:pw@example.com:443?sni=cdn.example.com&congestion_control=cubic&udp_relay_mode=native&alpn=h3&fp=chrome#tuic\n\
             trojan://pw@example.com:443?type=ws&security=tls&sni=cdn.example.com&host=ws.example.com&path=%2Ftj&fp=ios&allowInsecure=1#tj",
        );
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].settings["obfsPassword"], "obfspw");
        assert_eq!(items[0].settings["ports"], "20000-30000");
        let uri = build_share_uri(&items[0], None, None, None).unwrap();
        assert!(uri.contains("obfs=salamander"), "{uri}");
        assert!(uri.contains("obfs-password=obfspw"), "{uri}");
        assert!(uri.contains("mport=20000-30000"), "{uri}");
        assert!(uri.contains("insecure=1"), "{uri}");
        assert_eq!(items[1].settings["congestionControl"], "cubic");
        assert_eq!(items[1].settings["udpRelayMode"], "native");
        let uri = build_share_uri(&items[1], None, None, None).unwrap();
        assert!(uri.contains("congestion_control=cubic"), "{uri}");
        // QUIC has no uTLS: the imported fp=chrome is dropped and
        // never handed back out.
        assert!(!uri.contains("fp="), "{uri}");
        assert!(items[1].security.get("fingerprint").is_none());
        assert_eq!(items[2].transport["host"], "ws.example.com");
        assert_eq!(items[2].security["insecure"], true);
        let uri = build_share_uri(&items[2], None, None, None).unwrap();
        assert!(uri.contains("host=ws.example.com"), "{uri}");
        assert!(uri.contains("fp=ios"), "{uri}");
    }

    #[test]
    fn clash_and_singbox_import_keep_fields() {
        let clash = r#"
proxies:
  - name: clash-vless
    type: vless
    server: example.com
    port: 443
    uuid: uuid-4
    flow: xtls-rprx-vision
    network: ws
    tls: true
    servername: cdn.example.com
    client-fingerprint: firefox
    skip-cert-verify: true
    alpn: [h2]
    reality-opts:
      public-key: PUBKEY
      short-id: abcd
    ws-opts:
      path: /ws
      headers:
        Host: ws.example.com
  - name: clash-hy2
    type: hysteria2
    server: example.com
    port: 8443
    password: pw
    sni: cdn.example.com
    obfs: salamander
    obfs-password: obfspw
    ports: 20000-30000
  - name: clash-ss
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: http
      host: cdn.example.com
  - name: clash-socks
    type: socks5
    server: example.com
    port: 1080
    username: alice
    password: wonder
"#;
        let items = parse_import_text(clash);
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].security["type"], "reality");
        assert_eq!(items[0].security["fingerprint"], "firefox");
        assert_eq!(items[0].security["insecure"], true);
        assert_eq!(items[0].security["shortId"], "abcd");
        assert_eq!(items[0].transport["host"], "ws.example.com");
        assert_eq!(items[1].settings["ports"], "20000-30000");
        assert_eq!(items[1].settings["obfsPassword"], "obfspw");
        assert_eq!(items[2].settings["plugin"], "obfs");
        assert_eq!(items[2].settings["pluginOpts"]["host"], "cdn.example.com");
        assert_eq!(items[3].protocol, "socks");
        assert_eq!(items[3].settings["username"], "alice");

        let singbox = json!({
            "outbounds": [
                {
                    "type": "vless", "tag": "sb-vless", "server": "example.com",
                    "server_port": 443, "uuid": "uuid-5", "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true, "server_name": "cdn.example.com",
                        "insecure": true, "alpn": ["h2"],
                        "utls": {"enabled": true, "fingerprint": "safari"},
                        "reality": {"enabled": true, "public_key": "PUBKEY", "short_id": "abcd"}
                    },
                    "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "ws.example.com"}}
                },
                {
                    "type": "hysteria2", "tag": "sb-hy2", "server": "example.com",
                    "server_port": 8443, "password": "pw",
                    "obfs": {"type": "salamander", "password": "obfspw"},
                    "server_ports": ["20000:30000"],
                    "tls": {"enabled": true, "server_name": "cdn.example.com", "insecure": true}
                },
                {
                    "type": "socks", "tag": "sb-socks", "server": "example.com",
                    "server_port": 1080, "username": "alice", "password": "wonder"
                },
                {"type": "direct", "tag": "direct"}
            ]
        })
        .to_string();
        let items = parse_import_text(&singbox);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].security["type"], "reality");
        assert_eq!(items[0].security["fingerprint"], "safari");
        assert_eq!(items[0].security["shortId"], "abcd");
        assert_eq!(items[0].transport["host"], "ws.example.com");
        assert_eq!(items[1].settings["ports"], "20000-30000");
        assert_eq!(items[1].settings["obfsPassword"], "obfspw");
        assert_eq!(items[2].settings["username"], "alice");
    }

    #[test]
    fn share_uri_host_encoding() {
        // IPv6 bracketed, with or without stored brackets; zone encoded.
        assert_eq!(format_host("::1"), "[::1]");
        assert_eq!(format_host("[2001:db8::1]"), "[2001:db8::1]");
        assert_eq!(format_host("fe80::1%eth0"), "[fe80::1%25eth0]");
        assert_eq!(format_host("1.2.3.4"), "1.2.3.4");
        assert_eq!(format_host("cdn.example.com"), "cdn.example.com");
        // IDN punycoded.
        assert_eq!(format_host("münchen.de"), "xn--mnchen-3ya.de");
        // Authority delimiters lose their meaning.
        assert_eq!(format_host("evil.com@attacker.com"), "evil.com%40attacker.com");
        assert_eq!(format_host("a b.com"), "a%20b.com");
        assert_eq!(format_host("a/b?c#d"), "a%2Fb%3Fc%23d");
        assert_eq!(format_host("example.com:evil"), "example.com%3Aevil");
        assert_eq!(format_host("x\r\ny.com"), "xy.com");
        // Every protocol URI goes through format_host: a hostile
        // server cannot move the authority in any of them.
        for proto in [
            "vless", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls",
            "snell", "socks", "http", "mieru", "naive", "unknownproto",
        ] {
            let n = ShareNode {
                id: 1,
                name: "n".into(),
                protocol: proto.into(),
                server: "evil.com@attacker.com".into(),
                port: 443,
                settings: json!({"uuid": "u", "password": "p", "username": "user"}),
                transport: json!({"type": "tcp"}),
                security: json!({"type": "tls"}),
                extra: json!({}),
                region: String::new(),
                tags: String::new(),
                remark: String::new(),
            };
            let uri = build_share_uri(&n, None, None, None).unwrap();
            assert!(
                uri.contains("@evil.com%40attacker.com:443")
                    || uri.contains("://evil.com%40attacker.com:443")
                    // mierus carries the port in the query.
                    || uri.contains("@evil.com%40attacker.com?profile="),
                "{proto}: {uri}"
            );
            assert!(!uri.contains("@attacker.com"), "{proto}: {uri}");
        }
        // IPv6 server in a real URI.
        let mut n = parse_import_text("trojan://pw@[2001:db8::2]:443#v6")
            .into_iter()
            .next()
            .unwrap();
        assert!(build_share_uri(&n, None, None, None).unwrap().contains("@[2001:db8::2]:443"));
        n.server = "::1".into();
        assert!(build_share_uri(&n, None, None, None).unwrap().contains("@[::1]:443"));
    }

    #[test]
    fn port_hopping_parse_and_node_ports() {
        assert_eq!(parse_port_hopping("").unwrap(), None);
        assert_eq!(parse_port_hopping("20000-30000").unwrap(), Some((20000, 30000)));
        assert_eq!(parse_port_hopping("20000:30000").unwrap(), Some((20000, 30000)));
        assert!(parse_port_hopping("80-30000").is_err());
        assert!(parse_port_hopping("30000-20000").is_err());
        assert!(parse_port_hopping("20000-60000").is_err()); // span cap
        assert!(parse_port_hopping("abc").is_err());
        assert!(parse_port_hopping("20000-30000-40000").is_err());
        // Native inbound settings feed share links / mihomo ports.
        let mut n = parse_import_text("hysteria2://pw@1.2.3.4:443?sni=cdn.example.com#hy")
            .into_iter()
            .next()
            .unwrap();
        n.settings["portHopping"] = json!("20000:30000");
        assert_eq!(node_ports(&n), "20000-30000");
        let uri = build_share_uri(&n, None, Some("subpw"), None).unwrap();
        assert!(uri.contains("mport=20000-30000"), "{uri}");
    }

    #[test]
    fn share_address_mode_resolution() {
        let (addr, fb) = resolve_share_address("ipv6", "", "node.example.com", "203.0.113.1", "2001:db8::1");
        assert_eq!((addr.as_str(), fb), ("2001:db8::1", false));
        let (addr, fb) = resolve_share_address("ipv4", "", "node.example.com", "203.0.113.1", "2001:db8::1");
        assert_eq!((addr.as_str(), fb), ("203.0.113.1", false));
        // Missing family falls back and says so.
        let (addr, fb) = resolve_share_address("ipv6", "", "203.0.113.1", "203.0.113.1", "");
        assert_eq!((addr.as_str(), fb), ("203.0.113.1", true));
        // server_ip already of the requested family counts.
        let (addr, fb) = resolve_share_address("ipv6", "", "2001:db8::9", "", "");
        assert_eq!((addr.as_str(), fb), ("2001:db8::9", false));
        let (addr, fb) = resolve_share_address("custom", "share.example.com", "1.2.3.4", "", "");
        assert_eq!((addr.as_str(), fb), ("share.example.com", false));
        let (addr, fb) = resolve_share_address("custom", "", "1.2.3.4", "", "");
        assert_eq!((addr.as_str(), fb), ("1.2.3.4", true));
        let (addr, fb) = resolve_share_address("auto", "", "node.example.com", "203.0.113.1", "");
        assert_eq!((addr.as_str(), fb), ("node.example.com", false));
    }

    #[test]
    fn ss_subscription_users_switch_controls_password() {
        let mk = |settings: Value| ShareNode {
            id: 7,
            name: "ss".into(),
            protocol: "shadowsocks".into(),
            server: "1.2.3.4".into(),
            port: 443,
            settings,
            transport: json!({ "type": "tcp" }),
            security: json!({ "type": "none" }),
            extra: json!({}),
            region: String::new(),
            tags: String::new(),
            remark: String::new(),
        };
        // Legacy method, switch on: subscription password is the credential.
        let n = mk(json!({ "method": "aes-256-gcm", "password": "shared", "ssSubscriptionUsers": true }));
        assert_eq!(effective_client_password(&n, Some("subpw")), "subpw");
        // Switch off: shared password for everyone.
        let n = mk(json!({ "method": "aes-256-gcm", "password": "shared", "ssSubscriptionUsers": false }));
        assert_eq!(effective_client_password(&n, Some("subpw")), "shared");
        // Absent flag keeps historical behaviour: legacy shared...
        let n = mk(json!({ "method": "aes-256-gcm", "password": "shared" }));
        assert_eq!(effective_client_password(&n, Some("subpw")), "shared");
        // ...2022 multi-user server:user form...
        let server_psk = crate::kernel::generate_ss2022_password("2022-blake3-aes-128-gcm");
        let n = mk(json!({ "method": "2022-blake3-aes-128-gcm", "password": server_psk }));
        let eff = effective_client_password(&n, Some("subpw"));
        assert!(eff.starts_with(&format!("{server_psk}:")), "{eff}");
        // ...unless explicitly switched off.
        let n = mk(json!({
            "method": "2022-blake3-aes-128-gcm", "password": server_psk,
            "ssSubscriptionUsers": false
        }));
        assert_eq!(effective_client_password(&n, Some("subpw")), server_psk);
    }

    fn mk_node(protocol: &str, settings: Value, transport: Value, security: Value) -> ShareNode {
        ShareNode {
            id: 3,
            name: "N".into(),
            protocol: protocol.into(),
            server: "example.com".into(),
            port: 443,
            settings,
            transport,
            security,
            extra: json!({}),
            region: String::new(),
            tags: String::new(),
            remark: String::new(),
        }
    }

    #[test]
    fn ss2022_sip022_share_uri_strict_round_trip() {
        // Single PSK with base64 specials (+/=): plaintext
        // percent-encoded userinfo, colon as %3A, no base64 wrap.
        let n = mk_node(
            "shadowsocks",
            json!({
                "method": "2022-blake3-aes-128-gcm",
                "password": "ab+cd/ef==",
                "ssSubscriptionUsers": false
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(
            uri.starts_with("ss://2022-blake3-aes-128-gcm%3Aab%2Bcd%2Fef%3D%3D@example.com:443#"),
            "{uri}"
        );
        let back = parse_import_text(&uri);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].settings["method"], "2022-blake3-aes-128-gcm");
        assert_eq!(back[0].settings["password"], "ab+cd/ef==");

        // Multi-user serverPSK:userPSK: both colons percent-encoded,
        // parser restores the full password.
        let n = mk_node(
            "shadowsocks",
            json!({
                "method": "2022-blake3-aes-256-gcm",
                "password": "srv+psk/=:usr+psk/=",
                "ssSubscriptionUsers": false
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(
            uri.starts_with(
                "ss://2022-blake3-aes-256-gcm%3Asrv%2Bpsk%2F%3D%3Ausr%2Bpsk%2F%3D@example.com:443#"
            ),
            "{uri}"
        );
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["method"], "2022-blake3-aes-256-gcm");
        assert_eq!(back[0].settings["password"], "srv+psk/=:usr+psk/=");

        // Derived per-subscription user PSK also round-trips.
        let server_psk = crate::kernel::generate_ss2022_password("2022-blake3-aes-128-gcm");
        let n = mk_node(
            "shadowsocks",
            json!({ "method": "2022-blake3-aes-128-gcm", "password": server_psk }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, Some("subpw"), None).unwrap();
        let back = parse_import_text(&uri);
        assert_eq!(
            back[0].settings["password"],
            json!(effective_client_password(&n, Some("subpw")))
        );

        // Plugin parameter is preceded by `/?plugin=` (SIP002).
        let n = mk_node(
            "shadowsocks",
            json!({
                "method": "2022-blake3-chacha20-poly1305",
                "password": "ab+cd/ef==",
                "ssSubscriptionUsers": false,
                "plugin": "obfs",
                "pluginOpts": { "mode": "http", "host": "cdn.example.com" }
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("@example.com:443/?plugin=obfs-local"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["method"], "2022-blake3-chacha20-poly1305");
        assert_eq!(back[0].settings["password"], "ab+cd/ef==");
        assert_eq!(back[0].settings["plugin"], "obfs");
        assert_eq!(back[0].settings["pluginOpts"]["mode"], "http");
        assert_eq!(back[0].settings["pluginOpts"]["host"], "cdn.example.com");

        // Legacy method keeps base64url userinfo (SIP002), even with
        // a colon/specials in the password, and round-trips.
        let n = mk_node(
            "shadowsocks",
            json!({ "method": "aes-256-gcm", "password": "p:a+s/s=" }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        let expected_userinfo =
            general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:p:a+s/s=");
        assert!(
            uri.starts_with(&format!("ss://{expected_userinfo}@example.com:443#")),
            "{uri}"
        );
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["method"], "aes-256-gcm");
        assert_eq!(back[0].settings["password"], "p:a+s/s=");
    }

    #[test]
    fn ss_plugin_sip003_escaping_and_clash_obfs_conversion() {
        // Clash-style obfs opts convert to SIP003 in the URI, with
        // SIP003 escaping of ; = \ inside values, and parse back.
        let n = mk_node(
            "shadowsocks",
            json!({
                "method": "aes-256-gcm",
                "password": "secret",
                "plugin": "obfs",
                "pluginOpts": { "mode": "tls", "host": "cdn;example=host\\x", "path": "/a;b=c" }
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("/?plugin=obfs-local%3Bobfs%3Dtls"), "{uri}");
        assert!(!uri.contains("mode%3D"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["plugin"], "obfs");
        assert_eq!(back[0].settings["pluginOpts"]["mode"], "tls");
        assert_eq!(back[0].settings["pluginOpts"]["host"], "cdn;example=host\\x");
        assert_eq!(back[0].settings["pluginOpts"]["path"], "/a;b=c");

        // Other plugin rebuilt from opts: values escaped, bool flag
        // stays a bare key, everything parses back exactly.
        let n = mk_node(
            "shadowsocks",
            json!({
                "method": "aes-256-gcm",
                "password": "secret",
                "plugin": "v2ray-plugin",
                "pluginOpts": {
                    "mode": "websocket",
                    "host": "cdn;example.com",
                    "path": "/ws?a=b;c=d\\e",
                    "tls": true
                }
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("/?plugin=v2ray-plugin"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["plugin"], "v2ray-plugin");
        assert_eq!(back[0].settings["pluginOpts"]["mode"], "websocket");
        assert_eq!(back[0].settings["pluginOpts"]["host"], "cdn;example.com");
        assert_eq!(back[0].settings["pluginOpts"]["path"], "/ws?a=b;c=d\\e");
        assert_eq!(back[0].settings["pluginOpts"]["tls"], true);

        // ShadowTLS synthesized plugin string escapes the password
        // and the importer restores it (plus version).
        let n = mk_node(
            "shadowsocks",
            json!({ "method": "aes-256-gcm", "password": "secret" }),
            json!({ "type": "tcp" }),
            json!({
                "type": "shadowtls",
                "sni": "www.example.com",
                "shadowTlsPassword": "st;ls=pw\\x",
                "shadowTlsVersion": 3
            }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("/?plugin=shadow-tls"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].security["type"], "shadowtls");
        assert_eq!(back[0].security["sni"], "www.example.com");
        assert_eq!(back[0].security["shadowTlsPassword"], "st;ls=pw\\x");
        assert_eq!(back[0].security["shadowTlsVersion"], 3);
    }

    #[test]
    fn vless_flow_gating_and_reality_pbk_and_cert_mode_self() {
        assert!(vless_flow_valid("xtls-rprx-vision", "tcp", "tls"));
        assert!(vless_flow_valid("xtls-rprx-vision", "tcp", "reality"));
        assert!(vless_flow_valid("xtls-rprx-vision", "", "tls"));
        assert!(!vless_flow_valid("xtls-rprx-vision", "ws", "tls"));
        assert!(!vless_flow_valid("xtls-rprx-vision", "grpc", "reality"));
        assert!(!vless_flow_valid("xtls-rprx-vision", "tcp", "none"));
        assert!(!vless_flow_valid("xtls-rprx-direct", "tcp", "tls"));
        assert!(!vless_flow_valid("", "tcp", "tls"));

        let mk_vless = |net: &str, security: Value| {
            mk_node(
                "vless",
                json!({ "uuid": "u1", "flow": "xtls-rprx-vision" }),
                json!({ "type": net, "path": "/ws", "host": "ws.example.com" }),
                security,
            )
        };
        // tcp+tls keeps flow; ws drops flow but keeps the node.
        let uri = build_share_uri(
            &mk_vless("tcp", json!({ "type": "tls", "sni": "cdn.example.com" })),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(uri.contains("flow=xtls-rprx-vision"), "{uri}");
        let uri = build_share_uri(
            &mk_vless("ws", json!({ "type": "tls", "sni": "cdn.example.com" })),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(!uri.contains("flow="), "{uri}");
        // tcp without TLS drops flow.
        let uri = build_share_uri(&mk_vless("tcp", json!({ "type": "none" })), None, None, None)
            .unwrap();
        assert!(!uri.contains("flow="), "{uri}");

        // Reality without pbk: no link at all. With pbk: link + flow.
        let n = mk_vless(
            "tcp",
            json!({ "type": "reality", "sni": "cdn.example.com", "shortId": "abcd" }),
        );
        assert_eq!(build_share_uri(&n, None, None, None), None);
        let n = mk_vless(
            "tcp",
            json!({
                "type": "reality", "sni": "cdn.example.com",
                "realityPublicKey": "PUBKEY", "shortId": "abcd"
            }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("pbk=PUBKEY"), "{uri}");
        assert!(uri.contains("flow=xtls-rprx-vision"), "{uri}");

        // certMode=self implies insecure in share links; acme/file do not.
        for (mode, expect) in [("self", true), ("SELF", true), ("acme", false), ("file", false)] {
            let n = mk_node(
                "trojan",
                json!({ "password": "p1" }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "cdn.example.com", "certMode": mode }),
            );
            assert_eq!(node_insecure(&n), expect, "certMode={mode}");
            let uri = build_share_uri(&n, None, None, None).unwrap();
            assert_eq!(uri.contains("insecure=1"), expect, "certMode={mode}: {uri}");
        }
    }

    #[test]
    fn vless_packet_xhttp_cert_mlkem_udp_uri_round_trip() {
        let link = "vless://uuid-1@example.com:443?type=xhttp&security=tls&sni=cdn.example.com&fp=firefox&certFingerprint=AA%3ABB&packetEncoding=packetaddr&mode=stream-one&host=cdn.example.com&path=%2Fxh&udp=0&supportX25519Mlkem768=0#vl";
        let items = parse_import_text(link);
        assert_eq!(items.len(), 1);
        let n = &items[0];
        assert_eq!(n.settings["packetEncoding"], "packetaddr");
        assert_eq!(n.settings["udp"], false);
        assert_eq!(n.settings["supportX25519Mlkem768"], false);
        assert_eq!(n.transport["mode"], "stream-one");
        assert_eq!(n.security["fingerprint"], "firefox");
        assert_eq!(n.security["certFingerprint"], "AA:BB");
        let uri = build_share_uri(n, None, None, None).unwrap();
        assert!(uri.contains("packetEncoding=packetaddr"), "{uri}");
        assert!(uri.contains("mode=stream-one"), "{uri}");
        assert!(uri.contains("pinSHA256=AA%3ABB"), "{uri}");
        assert!(uri.contains("fp=firefox"), "{uri}");
        assert!(uri.contains("udp=0"), "{uri}");
        assert!(uri.contains("supportX25519Mlkem768=0"), "{uri}");
        // Default packet encoding is xudp and is stated on the link.
        let plain = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        assert_eq!(node_packet_encoding(&plain), "xudp");
        let uri = build_share_uri(&plain, None, None, None).unwrap();
        assert!(uri.contains("packetEncoding=xudp"), "{uri}");
        // Explicit none / empty disables, and survives the link.
        let off = mk_node(
            "vless",
            json!({ "uuid": "u1", "packetEncoding": "" }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        assert_eq!(node_packet_encoding(&off), "none");
        let uri = build_share_uri(&off, None, None, None).unwrap();
        assert!(uri.contains("packetEncoding=none"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["packetEncoding"], "none");
    }

    #[test]
    fn vless_clash_singbox_import_keep_packet_cert_mlkem_mode() {
        let clash = r#"
proxies:
  - name: vl
    type: vless
    server: example.com
    port: 443
    uuid: uuid-1
    network: xhttp
    tls: true
    servername: cdn.example.com
    packet-encoding: packetaddr
    udp: false
    fingerprint: AA:BB
    client-fingerprint: firefox
    reality-opts:
      public-key: PUBKEY
      short-id: abcd
      support-x25519mlkem768: false
    xhttp-opts:
      path: /xh
      host: cdn.example.com
      mode: stream-one
"#;
        let items = parse_import_text(clash);
        assert_eq!(items.len(), 1);
        let n = &items[0];
        assert_eq!(n.settings["packetEncoding"], "packetaddr");
        assert_eq!(n.settings["udp"], false);
        assert_eq!(n.settings["supportX25519Mlkem768"], false);
        assert_eq!(n.transport["mode"], "stream-one");
        // Cert pin and uTLS fingerprint stay separate.
        assert_eq!(n.security["certFingerprint"], "AA:BB");
        assert_eq!(n.security["fingerprint"], "firefox");

        let singbox = json!({
            "outbounds": [{
                "type": "vless", "tag": "vl", "server": "example.com",
                "server_port": 443, "uuid": "uuid-1",
                "packet_encoding": "packetaddr", "network": "tcp",
                "tls": {
                    "enabled": true, "server_name": "cdn.example.com",
                    "certificate_public_key_sha256": ["cGlu"],
                    "utls": {"enabled": true, "fingerprint": "safari"}
                }
            }]
        })
        .to_string();
        let items = parse_import_text(&singbox);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].settings["packetEncoding"], "packetaddr");
        assert_eq!(items[0].settings["udp"], false);
        assert_eq!(items[0].security["certFingerprint"], "cGlu");
        assert_eq!(items[0].security["fingerprint"], "safari");
    }

    #[test]
    fn ss_alias_default_knobs_dialer_detour_round_trip() {
        assert_eq!(normalize_ss_method(""), "2022-blake3-aes-128-gcm");
        assert_eq!(normalize_ss_method("AES_256_GCM"), "aes-256-gcm");
        assert_eq!(
            normalize_ss_method("chacha20-ietf-poly1305"),
            "chacha20-poly1305"
        );
        assert_eq!(
            normalize_ss_method("2022-blake3-chacha20poly1305"),
            "2022-blake3-chacha20-poly1305"
        );
        let link = "ss://chacha20-ietf-poly1305:secret@example.com:8388?udp=0&udpOverTcp=1&udpOverTcpVersion=1&multiplex=1&tcpFastOpen=1&dialerProxy=relay-a&detour=relay-b#ss";
        let items = parse_import_text(link);
        assert_eq!(items.len(), 1);
        let n = &items[0];
        assert_eq!(n.settings["method"], "chacha20-poly1305");
        assert_eq!(n.settings["udp"], false);
        assert_eq!(n.settings["udpOverTcp"], true);
        assert_eq!(n.settings["udpOverTcpVersion"], 1);
        assert_eq!(n.settings["multiplex"], true);
        assert_eq!(n.settings["tcpFastOpen"], true);
        assert_eq!(n.settings["dialerProxy"], "relay-a");
        assert_eq!(n.settings["detour"], "relay-b");
        let uri = build_share_uri(n, None, None, None).unwrap();
        for frag in [
            "udp=0",
            "udpOverTcp=1",
            "udpOverTcpVersion=1",
            "multiplex=1",
            "tcpFastOpen=1",
            "dialerProxy=relay-a",
            "detour=relay-b",
        ] {
            assert!(uri.contains(frag), "{frag} in {uri}");
        }
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["method"], "chacha20-poly1305");
        assert_eq!(back[0].settings["detour"], "relay-b");

        // Missing method defaults to SS-2022 in both importers and
        // on the share link.
        let clash = "proxies:\n  - name: ss\n    type: ss\n    server: example.com\n    port: 8388\n    password: secret\n";
        let items = parse_import_text(clash);
        assert_eq!(items[0].settings["method"], "2022-blake3-aes-128-gcm");
        let bare = mk_node(
            "shadowsocks",
            json!({ "password": "c2VjcmV0" }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        assert_eq!(node_ss_method(&bare), "2022-blake3-aes-128-gcm");
        let uri = build_share_uri(&bare, None, None, None).unwrap();
        assert!(uri.contains("2022-blake3-aes-128-gcm%3A"), "{uri}");
    }

    #[test]
    fn ss_clash_singbox_import_keep_knobs_and_chain() {
        let clash = r#"
proxies:
  - name: ss
    type: ss
    server: example.com
    port: 8388
    cipher: AES-128-GCM
    password: secret
    udp: false
    udp-over-tcp: true
    udp-over-tcp-version: 1
    smux:
      enabled: true
    tfo: true
    dialer-proxy: relay-a
"#;
        let items = parse_import_text(clash);
        assert_eq!(items.len(), 1);
        let n = &items[0];
        assert_eq!(n.settings["method"], "aes-128-gcm");
        assert_eq!(n.settings["udp"], false);
        assert_eq!(n.settings["udpOverTcp"], true);
        assert_eq!(n.settings["udpOverTcpVersion"], 1);
        assert_eq!(n.settings["multiplex"], true);
        assert_eq!(n.settings["tcpFastOpen"], true);
        assert_eq!(n.settings["dialerProxy"], "relay-a");

        let singbox = json!({
            "outbounds": [
                {
                    "type": "shadowsocks", "tag": "ss", "server": "example.com",
                    "server_port": 8388, "method": "xchacha20-ietf-poly1305",
                    "password": "secret", "network": "tcp",
                    "udp_over_tcp": {"enabled": true, "version": 1},
                    "multiplex": {"enabled": true, "protocol": "smux", "padding": true},
                    "tcp_fast_open": true,
                    "detour": "relay-b"
                },
                {
                    "type": "shadowsocks", "tag": "ss-stls",
                    "method": "aes-256-gcm", "password": "secret",
                    "detour": "stls"
                },
                {
                    "type": "shadowtls", "tag": "stls", "server": "example.com",
                    "server_port": 443, "version": 3, "password": "stlspw",
                    "detour": "relay-c",
                    "tls": {
                        "enabled": true, "server_name": "www.example.com",
                        "insecure": true,
                        "utls": {"enabled": true, "fingerprint": "ios"}
                    }
                }
            ]
        })
        .to_string();
        let items = parse_import_text(&singbox);
        assert_eq!(items.len(), 2);
        let n = &items[0];
        assert_eq!(n.settings["method"], "xchacha20-poly1305");
        assert_eq!(n.settings["udp"], false);
        assert_eq!(n.settings["udpOverTcp"], true);
        assert_eq!(n.settings["udpOverTcpVersion"], 1);
        assert_eq!(n.settings["multiplex"], true);
        assert_eq!(n.settings["tcpFastOpen"], true);
        // Non-ShadowTLS detour is kept, not dropped to direct.
        assert_eq!(n.settings["detour"], "relay-b");
        let stls = &items[1];
        assert_eq!(stls.security["type"], "shadowtls");
        assert_eq!(stls.security["shadowTlsVersion"], 3);
        assert_eq!(stls.security["shadowTlsHandshakeHost"], "www.example.com");
        assert_eq!(stls.security["shadowTlsFingerprint"], "ios");
        assert_eq!(stls.security["insecure"], true);
        // Chain beyond the shadowtls outbound is kept as detour.
        assert_eq!(stls.settings["detour"], "relay-c");
    }

    #[test]
    fn shadowtls_uri_clash_import_and_share_round_trip() {
        let n = mk_node(
            "shadowsocks",
            json!({ "method": "aes-256-gcm", "password": "secret" }),
            json!({ "type": "tcp" }),
            json!({
                "type": "shadowtls", "sni": "www.example.com",
                "shadowTlsHandshakeHost": "handshake.example.com",
                "shadowTlsPassword": "stlspw", "shadowTlsVersion": 3,
                "shadowTlsFingerprint": "ios", "insecure": true
            }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("shadow-tls"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].security["shadowTlsHandshakeHost"], "handshake.example.com");
        assert_eq!(back[0].security["shadowTlsFingerprint"], "ios");
        assert_eq!(back[0].security["shadowTlsVersion"], 3);
        assert_eq!(back[0].security["insecure"], true);

        let clash = r#"
proxies:
  - name: ss
    type: ss
    server: example.com
    port: 443
    cipher: aes-256-gcm
    password: secret
    client-fingerprint: firefox
    skip-cert-verify: true
    plugin: shadow-tls
    plugin-opts:
      host: www.example.com
      password: stlspw
      version: 2
      fingerprint: ios
"#;
        let items = parse_import_text(clash);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].security["type"], "shadowtls");
        assert_eq!(items[0].security["shadowTlsVersion"], 2);
        assert_eq!(items[0].security["shadowTlsHandshakeHost"], "www.example.com");
        assert_eq!(items[0].security["shadowTlsFingerprint"], "ios");
        assert_eq!(items[0].security["insecure"], true);
    }

    #[test]
    fn vmess_reality_share_link_carries_pbk_sid_tls() {
        let n = mk_node(
            "vmess",
            json!({ "uuid": "u1", "alterId": 0, "cipher": "auto" }),
            json!({ "type": "tcp" }),
            json!({
                "type": "reality", "sni": "cdn.example.com",
                "realityPublicKey": "PUBKEY", "realityShortIds": ["abcd"]
            }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        let decoded = general_purpose::STANDARD
            .decode(uri.strip_prefix("vmess://").unwrap())
            .unwrap();
        let obj: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(obj["tls"], "tls");
        assert_eq!(obj["security"], "reality");
        assert_eq!(obj["pbk"], "PUBKEY");
        assert_eq!(obj["sid"], "abcd");
        assert_eq!(obj["fp"], "chrome");
        // And it imports back as Reality, not plain TLS/none.
        let back = parse_import_text(&uri);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].security["type"], "reality");
        assert_eq!(back[0].security["publicKey"], "PUBKEY");
        assert_eq!(back[0].security["shortId"], "abcd");
        // tls="reality" spelling from other generators also parses.
        let obj2 = json!({
            "v": "2", "ps": "vm", "add": "example.com", "port": "443",
            "id": "u1", "aid": "0", "scy": "auto", "net": "tcp",
            "type": "none", "host": "", "path": "/", "tls": "reality",
            "sni": "cdn.example.com", "pbk": "PUBKEY", "sid": "abcd"
        });
        let link = format!(
            "vmess://{}",
            general_purpose::STANDARD.encode(obj2.to_string())
        );
        let back = parse_import_text(&link);
        assert_eq!(back[0].security["type"], "reality");
        assert_eq!(back[0].security["publicKey"], "PUBKEY");
    }

    #[test]
    fn wireguard_and_token_tuic_have_no_share_uri() {
        let wg = mk_node(
            "wireguard",
            json!({ "publicKey": "SERVER_PUB", "peerPrivateKey": "CLIENT_PRIV" }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        assert!(build_share_uri(&wg, None, None, None).is_none());
        let tuic4 = mk_node(
            "tuic",
            json!({ "token": "tok", "password": "tok", "uuid": "" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert!(build_share_uri(&tuic4, None, None, None).is_none());
        let tuic5 = mk_node(
            "tuic",
            json!({ "uuid": "u1", "password": "p1" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert!(build_share_uri(&tuic5, None, None, None)
            .unwrap()
            .starts_with("tuic://u1:"));
    }

    #[test]
    fn hy2_gecko_share_link_and_import_round_trip() {
        let n = mk_node(
            "hysteria2",
            json!({
                "password": "p1", "obfsType": "gecko",
                "obfs": "salamander", "obfsPassword": "obfspw"
            }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("obfs=gecko"), "{uri}");
        assert!(!uri.contains("obfs=salamander"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["obfsType"], "gecko");
        assert_eq!(node_obfs(&back[0]).0, "gecko");
        // Unknown obfs type: no share link rather than a wrong one.
        let bad = mk_node(
            "hysteria2",
            json!({
                "password": "p1", "obfsType": "bogus",
                "obfsPassword": "obfspw"
            }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert!(build_share_uri(&bad, None, None, None).is_none());
    }

    #[test]
    fn mierus_generation_udp_and_multi_pair_import() {
        let mut n = mk_node(
            "mieru",
            json!({
                "username": "alice", "password": "wonder", "mtu": 1400,
                "mieruMultiplexing": "MULTIPLEXING_HIGH",
                "mieruHandshakeMode": "HANDSHAKE_NO_WAIT"
            }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        n.port = 6666;
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.starts_with("mierus://alice:wonder@example.com?"), "{uri}");
        assert!(uri.contains("port=6666"), "{uri}");
        assert!(uri.contains("protocol=UDP"), "{uri}");
        assert!(uri.contains("multiplexing=MULTIPLEXING_HIGH"), "{uri}");
        assert!(uri.contains("handshake-mode=HANDSHAKE_NO_WAIT"), "{uri}");
        assert!(uri.contains("mtu=1400"), "{uri}");
        // UDP carrier survives the import.
        let back = parse_import_text(&uri);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].protocol, "mieru");
        assert_eq!(back[0].port, 6666);
        assert_eq!(back[0].transport["type"], "udp");
        assert_eq!(mieru_transport(&back[0]), "UDP");
        // Repeated port/protocol pairs expand positionally,
        // including a port range.
        let multi = "mierus://user:pass@1.2.3.4?profile=default&port=6666&port=9998-9999&port=6489&protocol=TCP&protocol=TCP&protocol=UDP&multiplexing=MULTIPLEXING_HIGH";
        let items = parse_import_text(multi);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].port, 6666);
        assert_eq!(items[0].transport["type"], "tcp");
        assert_eq!(items[1].port, 9998);
        assert_eq!(items[1].settings["portRange"], "9998-9999");
        assert_eq!(items[2].port, 6489);
        assert_eq!(items[2].transport["type"], "udp");
        assert!(items[2].name.contains("6489/UDP"), "{}", items[2].name);
        // Legacy mieru://user:pass@host:port still imports, and a
        // protocol=UDP legacy link keeps its carrier.
        let legacy = parse_import_text(
            "mieru://alice:wonder@example.com:6666?protocol=UDP#old",
        );
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].port, 6666);
        assert_eq!(legacy[0].transport["type"], "udp");
        // Official base64-protobuf mieru:// cannot be modelled.
        assert!(parse_import_text("mieru://CpsBCgdkZWZhdWx0").is_empty());
    }

    #[test]
    fn udp_false_and_naive_sni_only_share_links() {
        for proto in ["trojan", "anytls"] {
            let n = mk_node(
                proto,
                json!({ "password": "p1", "udp": false }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "cdn.example.com" }),
            );
            let uri = build_share_uri(&n, None, None, None).unwrap();
            assert!(uri.contains("udp=0"), "{proto} {uri}");
            let back = parse_import_text(&uri);
            assert_eq!(back[0].settings["udp"], false, "{proto}");
        }
        let naive = mk_node(
            "naive",
            json!({ "username": "alice", "password": "p1" }),
            json!({ "type": "tcp" }),
            json!({
                "type": "tls", "sni": "cdn.example.com", "insecure": true,
                "fingerprint": "chrome", "certFingerprint": "AA:BB",
                "alpn": ["h2"]
            }),
        );
        let uri = build_share_uri(&naive, None, None, None).unwrap();
        assert!(uri.contains("sni=cdn.example.com"), "{uri}");
        assert!(!uri.contains("insecure"), "{uri}");
        assert!(!uri.contains("fp="), "{uri}");
        assert!(!uri.contains("alpn"), "{uri}");
        assert!(!uri.contains("certFingerprint"), "{uri}");
    }

    #[test]
    fn surge_line_import_official_forms() {
        let text = r#"[Proxy]
SS1 = ss, example.com, 8388, encrypt-method=aes-256-gcm, password=secret, obfs=http, obfs-host=cdn.example.com, udp-relay=true
TJ = trojan, example.com, 443, password=pw, sni=cdn.example.com, ws=true, ws-path=/tj, ws-headers=Host:"ws.example.com"|X-Token:abc
HY = hysteria2, example.com, 443, password=pw, sni=cdn.example.com, gecko-password=obfspw, port-hopping="20000-30000;443", port-hopping-interval=30, download-bandwidth=100, upload-bandwidth=30
TU5 = tuic-v5, example.com, 443, uuid=u1, password=pw, sni=cdn.example.com, alpn=h3
TU4 = tuic, example.com, 443, token=tok, sni=cdn.example.com
SN = snell, example.com, 443, psk=psk1, version=4, reuse=true, obfs=http, obfs-host=cdn.example.com, obfs-uri=/sn
VM = vmess, example.com, 443, username=u2, encrypt-method=aes-128-gcm, vmess-aead=true, tls=true, sni=cdn.example.com, ws=true, ws-path=/vm, ws-headers=Host:ws.example.com
VL = vless, example.com, 443, username=u3, flow=xtls-rprx-vision, tls=true, sni=cdn.example.com, reality-public-key=PUBKEY, reality-short-id=abcd
WG = wireguard, section-name=wg1
BAD = ssh, example.com, 22, username=root
UNK = trojan, example.com, 443, password=pw, sni=cdn.example.com, frobnicate=1

[WireGuard wg1]
private-key = CLIENTKEY=
self-ip = 10.0.0.2/32
dns-server = 1.1.1.1, 8.8.8.8
mtu = 1280
peer = (public-key = SERVERKEY=, preshared-key = PSK=, allowed-ips = "0.0.0.0/0, ::/0", endpoint = example.com:51820, keepalive = 25, reserved = "1,2,3")

[Proxy Group]
Proxy = select, SS1, DIRECT
"#;
        let (nodes, warnings) = parse_import_text_report(text);
        let by_name = |name: &str| nodes.iter().find(|n| n.name == name).unwrap();
        assert_eq!(nodes.len(), 10, "{warnings:?}");
        assert_eq!(by_name("SS1").protocol, "shadowsocks");
        assert_eq!(by_name("SS1").settings["plugin"], "obfs");
        assert_eq!(by_name("TJ").transport["headers"]["X-Token"], "abc");
        assert_eq!(by_name("TJ").transport["host"], "ws.example.com");
        let hy = by_name("HY");
        assert_eq!(hy.settings["obfsType"], "gecko");
        assert_eq!(hy.settings["ports"], "20000-30000,443");
        assert_eq!(hy.settings["hopInterval"], "30s");
        assert_eq!(hy.settings["down"], "100");
        assert_eq!(hy.settings["up"], "30");
        assert_eq!(by_name("TU5").settings["uuid"], "u1");
        assert_eq!(by_name("TU4").settings["token"], "tok");
        assert_eq!(by_name("SN").settings["reuse"], true);
        assert_eq!(by_name("SN").settings["obfsUri"], "/sn");
        assert_eq!(by_name("VM").settings["alterId"], 0);
        assert_eq!(by_name("VL").security["type"], "reality");
        assert_eq!(by_name("VL").security["publicKey"], "PUBKEY");
        let wg = by_name("WG");
        assert_eq!(wg.protocol, "wireguard");
        assert_eq!(wg.server, "example.com");
        assert_eq!(wg.port, 51820);
        assert_eq!(wg.settings["peerPrivateKey"], "CLIENTKEY=");
        assert_eq!(wg.settings["publicKey"], "SERVERKEY=");
        assert_eq!(wg.settings["preSharedKey"], "PSK=");
        assert_eq!(wg.settings["peerAddress"], "10.0.0.2/32");
        assert_eq!(wg.settings["dns"], "1.1.1.1, 8.8.8.8");
        assert_eq!(wg.settings["mtu"], 1280);
        assert_eq!(wg.settings["keepalive"], 25);
        assert_eq!(wg.settings["reserved"], json!([1, 2, 3]));
        assert_eq!(wg.settings["allowedIps"], json!(["0.0.0.0/0", "::/0"]));
        assert!(warnings.iter().any(|w| w.contains("BAD") && w.contains("ssh")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("frobnicate")), "{warnings:?}");
    }

    #[test]
    fn loon_line_import_official_forms() {
        let text = r#"[Proxy]
SS1 = Shadowsocks,example.com,8388,aes-256-gcm,"p,w",obfs-name=http,obfs-host=cdn.example.com,udp=true
VM = VMess,example.com,443,aes-128-gcm,"u2",transport=grpc,grpc-service-name="svc",host=authority.example.com,grpc-mode=multi,over-tls=true,sni=cdn.example.com,alterId=0
HY = Hysteria2,example.com,443,"pw",sni=cdn.example.com,salamander-password=obfspw,server-ports="20000:20100,30000:30100",hop-interval=30,download-bandwidth=100
MR = mieru,example.com,9999,"alice","pw",udp=true,traffic-pattern=pattern1
SN = Snell,example.com,443,"psk1",version=5,obfs=http,obfs-host=cdn.example.com,udp=true
WG = WireGuard,interface-ip=10.0.0.2,interface-ipv6=fd00::2,private-key="CLIENTKEY=",mtu=1280,dns=1.1.1.1,keepalive=25,peers=[{public-key="SERVERKEY=",preshared-key="PSK=",reserved=[1,2,3],allowed-ips="0.0.0.0/0,::/0",endpoint=example.com:51820}],udp=true
"#;
        let (nodes, warnings) = parse_import_text_report(text);
        assert_eq!(nodes.len(), 6, "{warnings:?}");
        let by_name = |name: &str| nodes.iter().find(|n| n.name == name).unwrap();
        // Quoted Loon password keeps its comma.
        assert_eq!(by_name("SS1").settings["password"], "p,w");
        let vm = by_name("VM");
        assert_eq!(vm.transport["type"], "grpc");
        assert_eq!(vm.transport["serviceName"], "svc");
        assert_eq!(vm.transport["authority"], "authority.example.com");
        assert_eq!(vm.transport["multiMode"], true);
        let hy = by_name("HY");
        assert_eq!(hy.settings["ports"], "20000-20100,30000-30100");
        assert_eq!(hy.settings["hopInterval"], "30s");
        assert_eq!(hy.settings["down"], "100");
        let mr = by_name("MR");
        assert_eq!(mr.settings["username"], "alice");
        assert_eq!(mr.settings["trafficPattern"], "pattern1");
        assert_eq!(mr.transport["type"], "udp");
        assert_eq!(by_name("SN").settings["snellVersion"], 5);
        let wg = by_name("WG");
        assert_eq!(wg.port, 51820);
        assert_eq!(wg.settings["peerPrivateKey"], "CLIENTKEY=");
        assert_eq!(wg.settings["address"], json!(["10.0.0.2", "fd00::2"]));
        assert_eq!(wg.settings["reserved"], json!([1, 2, 3]));
        assert_eq!(wg.settings["keepalive"], 25);
    }

    #[test]
    fn clash_import_p2_fields() {
        let yaml = r#"
proxies:
  - name: VM
    type: vmess
    server: example.com
    port: 443
    uuid: u2
    alterId: 0
    cipher: auto
    packet-encoding: packetaddr
    global-padding: true
    authenticated-length: true
    network: ws
    tls: true
    servername: cdn.example.com
    ws-opts:
      path: /vm
      headers: { Host: ws.example.com, X-Token: abc }
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
  - name: VL
    type: vless
    server: example.com
    port: 443
    uuid: u3
    network: grpc
    tls: true
    servername: cdn.example.com
    grpc-opts: { grpc-service-name: svc, authority: auth.example.com, multi-mode: true }
  - name: HY
    type: hysteria2
    server: example.com
    port: 443
    password: pw
    up: "30 Mbps"
    down: "100 Mbps"
    ports: 20000-30000
    hop-interval: "15-30"
    bbr-profile: aggressive
    client-fingerprint: chrome
  - name: TU
    type: tuic
    server: example.com
    port: 443
    uuid: u1
    password: pw
    congestion-controller: bbr
    heartbeat-interval: 10000
    auth-timeout: 5
    udp-over-stream: true
    reduce-rtt: true
  - name: WG
    type: wireguard
    server: example.com
    port: 51820
    private-key: CLIENTKEY=
    public-key: SERVERKEY=
    pre-shared-key: PSK=
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
    allowed-ips: ["0.0.0.0/0", "::/0"]
    reserved: [1, 2, 3]
    persistent-keepalive: 25
    dns: [1.1.1.1, 8.8.8.8]
    mtu: 1280
  - name: MR
    type: mieru
    server: example.com
    port-range: 9998-9999
    transport: TCP
    username: alice
    password: pw
    traffic-pattern: pattern1
  - name: TJ
    type: trojan
    server: example.com
    port: 443
    password: pw
    sni: cdn.example.com
    ss-opts: { enabled: true, method: aes-128-gcm, password: sspw }
    ech-opts: { enable: true, config: ECHCONFIG, query-server-name: ech.example.com }
  - name: ST
    type: trojan
    server: example.com
    port: 443
    password: pw
    tls: true
    sni: cdn.example.com
    shadow-tls-opts: { version: 3, password: stpw }
  - name: RL
    type: vless
    server: example.com
    port: 443
    uuid: u4
    tls: true
    sni: cdn.example.com
    restls-opts: { password: rpw, version-hint: tls13 }
  - name: JL
    type: vless
    server: example.com
    port: 443
    uuid: u5
    tls: true
    sni: cdn.example.com
    jls-opts: { username: ju, password: jpw }
  - name: BADHY
    type: hysteria2
    server: example.com
    port: 443
    password: pw
    reality-opts: { public-key: PUBKEY, short-id: abcd }
"#;
        let (nodes, warnings) = parse_import_text_report(yaml);
        let by_name = |name: &str| nodes.iter().find(|n| n.name == name).unwrap();
        assert!(nodes.iter().all(|n| n.name != "BADHY"), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("BADHY")), "{warnings:?}");
        let vm = by_name("VM");
        assert_eq!(vm.settings["packetEncoding"], "packetaddr");
        assert_eq!(vm.settings["globalPadding"], true);
        assert_eq!(vm.settings["authenticatedLength"], true);
        assert_eq!(vm.transport["headers"]["X-Token"], "abc");
        assert_eq!(vm.transport["maxEarlyData"], 2048);
        assert_eq!(vm.transport["earlyDataHeaderName"], "Sec-WebSocket-Protocol");
        let vl = by_name("VL");
        assert_eq!(vl.transport["authority"], "auth.example.com");
        assert_eq!(vl.transport["multiMode"], true);
        let hy = by_name("HY");
        assert_eq!(hy.settings["up"], "30");
        assert_eq!(hy.settings["down"], "100");
        assert_eq!(hy.settings["hopInterval"], "15s-30s");
        assert_eq!(hy.settings["bbrProfile"], "aggressive");
        assert!(hy.security.get("fingerprint").is_none());
        let tu = by_name("TU");
        assert_eq!(tu.settings["heartbeat"], 10);
        assert_eq!(tu.settings["authTimeout"], 5);
        assert_eq!(tu.settings["udpOverStream"], true);
        assert_eq!(tu.settings["zeroRtt"], true);
        let wg = by_name("WG");
        assert_eq!(wg.settings["peerPrivateKey"], "CLIENTKEY=");
        assert_eq!(wg.settings["preSharedKey"], "PSK=");
        assert_eq!(wg.settings["address"], json!(["10.0.0.2/32", "fd00::2/128"]));
        assert_eq!(wg.settings["dns"], "1.1.1.1,8.8.8.8");
        assert_eq!(wg.settings["keepalive"], 25);
        assert_eq!(wg.settings["reserved"], json!([1, 2, 3]));
        let mr = by_name("MR");
        assert_eq!(mr.port, 9998);
        assert_eq!(mr.settings["portRange"], "9998-9999");
        assert_eq!(mr.settings["trafficPattern"], "pattern1");
        let tj = by_name("TJ");
        assert_eq!(tj.settings["ssOpts"]["password"], "sspw");
        assert_eq!(tj.security["ech"]["config"], "ECHCONFIG");
        assert_eq!(by_name("ST").security["type"], "shadowtls");
        assert_eq!(by_name("ST").security["shadowTlsPassword"], "stpw");
        assert_eq!(by_name("RL").security["restls"]["password"], "rpw");
        assert_eq!(by_name("JL").security["jls"]["username"], "ju");
    }

    #[test]
    fn singbox_import_p2_fields() {
        let doc = r#"{
          "outbounds": [
            { "type": "vmess", "tag": "VM", "server": "example.com", "server_port": 443,
              "uuid": "u2", "security": "auto", "alter_id": 0,
              "global_padding": true, "authenticated_length": true,
              "packet_encoding": "packetaddr",
              "multiplex": { "enabled": true, "protocol": "smux", "padding": true, "max_connections": 4 },
              "domain_strategy": "prefer_ipv4", "tcp_fast_open": true,
              "transport": { "type": "ws", "path": "/vm",
                "headers": { "Host": "ws.example.com", "X-Token": "abc" },
                "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" },
              "tls": { "enabled": true, "server_name": "cdn.example.com" } },
            { "type": "snell", "tag": "SN", "server": "example.com", "server_port": 443,
              "version": 6, "psk": "psk1", "userkey": "uk1", "reuse": true, "mode": "unshaped" },
            { "type": "naive", "tag": "NV", "server": "example.com", "server_port": 443,
              "username": "alice", "password": "pw", "quic": true,
              "quic_congestion_control": "bbr2",
              "extra_headers": { "X-Token": "abc" }, "insecure_concurrency": 4,
              "tls": { "enabled": true, "server_name": "cdn.example.com" } },
            { "type": "tuic", "tag": "TU", "server": "example.com", "server_port": 443,
              "uuid": "u1", "password": "pw", "congestion_control": "bbr",
              "udp_over_stream": true, "zero_rtt_handshake": true, "heartbeat": "10s",
              "tls": { "enabled": true, "server_name": "cdn.example.com",
                       "utls": { "enabled": true, "fingerprint": "chrome" } } },
            { "type": "hysteria2", "tag": "HY", "server": "example.com", "server_port": 443,
              "password": "pw", "up_mbps": 30, "down_mbps": 100,
              "server_ports": ["20000:30000"], "hop_interval": "15s", "hop_interval_max": "30s",
              "bbr_profile": "aggressive",
              "tls": { "enabled": true, "server_name": "cdn.example.com" } }
          ],
          "endpoints": [
            { "type": "wireguard", "tag": "WG", "mtu": 1280,
              "address": ["10.0.0.2/32", "fd00::2/128"], "private_key": "CLIENTKEY=",
              "peers": [{ "address": "example.com", "port": 51820,
                          "public_key": "SERVERKEY=", "pre_shared_key": "PSK=",
                          "allowed_ips": ["0.0.0.0/0", "::/0"],
                          "persistent_keepalive_interval": 25, "reserved": [1, 2, 3] }] }
          ]
        }"#;
        let (nodes, warnings) = parse_import_text_report(doc);
        assert_eq!(nodes.len(), 6, "{warnings:?}");
        let by_name = |name: &str| nodes.iter().find(|n| n.name == name).unwrap();
        let vm = by_name("VM");
        assert_eq!(vm.settings["globalPadding"], true);
        assert_eq!(vm.settings["authenticatedLength"], true);
        assert_eq!(vm.settings["packetEncoding"], "packetaddr");
        assert_eq!(vm.settings["multiplex"], true);
        assert_eq!(vm.settings["multiplexOpts"]["maxConnections"], 4);
        assert_eq!(vm.settings["dnsStrategy"], "prefer_ipv4");
        assert_eq!(vm.settings["tcpFastOpen"], true);
        assert_eq!(vm.transport["headers"]["X-Token"], "abc");
        assert_eq!(vm.transport["maxEarlyData"], 2048);
        let sn = by_name("SN");
        assert_eq!(sn.settings["password"], "psk1");
        assert_eq!(sn.settings["snellVersion"], 6);
        assert_eq!(sn.settings["snellMode"], "unshaped");
        assert_eq!(sn.settings["userkey"], "uk1");
        assert_eq!(sn.settings["reuse"], true);
        let nv = by_name("NV");
        assert_eq!(nv.settings["extraHeaders"]["X-Token"], "abc");
        assert_eq!(nv.settings["insecureConcurrency"], 4);
        let tu = by_name("TU");
        assert_eq!(tu.settings["udpOverStream"], true);
        assert_eq!(tu.settings["zeroRtt"], true);
        assert_eq!(tu.settings["heartbeat"], 10);
        assert!(tu.security.get("fingerprint").is_none());
        let hy = by_name("HY");
        assert_eq!(hy.settings["up"], "30");
        assert_eq!(hy.settings["hopInterval"], "15s-30s");
        assert_eq!(hy.settings["bbrProfile"], "aggressive");
        let wg = by_name("WG");
        assert_eq!(wg.protocol, "wireguard");
        assert_eq!(wg.port, 51820);
        assert_eq!(wg.settings["peerPrivateKey"], "CLIENTKEY=");
        assert_eq!(wg.settings["address"], json!(["10.0.0.2/32", "fd00::2/128"]));
        assert_eq!(wg.settings["reserved"], json!([1, 2, 3]));
        assert_eq!(wg.settings["keepalive"], 25);
    }

    #[test]
    fn uri_import_p2_fields_and_wireguard_manual_link() {
        // Trojan password with a colon survives.
        let nodes = parse_import_text("trojan://pa:ss@example.com:443?sni=cdn.example.com#TJ");
        assert_eq!(nodes[0].settings["password"], "pa:ss");
        // HY2 bandwidth/hop/bbr, fp dropped, reality rejected.
        let nodes = parse_import_text(
            "hysteria2://pw@example.com:443?sni=cdn.example.com&up=30%20Mbps&down=100&hop-interval=30s&bbr-profile=aggressive&fp=chrome#HY",
        );
        assert_eq!(nodes[0].settings["up"], "30");
        assert_eq!(nodes[0].settings["down"], "100");
        assert_eq!(nodes[0].settings["hopInterval"], "30s");
        assert_eq!(nodes[0].settings["bbrProfile"], "aggressive");
        assert!(nodes[0].security.get("fingerprint").is_none());
        assert!(parse_import_text(
            "hysteria2://pw@example.com:443?security=reality&pbk=PUBKEY#HY"
        )
        .is_empty());
        assert!(parse_import_text("tuic://u1:pw@example.com:443?security=reality&pbk=PUBKEY#TU").is_empty());
        // TUIC full fields round-trip through the share URI.
        let nodes = parse_import_text(
            "tuic://u1:pw@example.com:443?sni=cdn.example.com&congestion_control=bbr&udp_over_stream=1&reduce_rtt=1&heartbeat=10s&auth-timeout=5s#TU",
        );
        assert_eq!(nodes[0].settings["udpOverStream"], true);
        assert_eq!(nodes[0].settings["zeroRtt"], true);
        assert_eq!(nodes[0].settings["heartbeat"], 10);
        assert_eq!(nodes[0].settings["authTimeout"], 5);
        let uri = build_share_uri(&nodes[0], None, None, None).unwrap();
        assert!(uri.contains("udp_over_stream=1"), "{uri}");
        assert!(uri.contains("heartbeat=10s"), "{uri}");
        assert!(!uri.contains("fp="), "{uri}");
        // Snell reuse/userkey/obfs-uri.
        let nodes = parse_import_text(
            "snell://psk1@example.com:443?version=4&obfs=http&obfs-host=cdn.example.com&obfs-uri=/sn&reuse=1&userkey=uk1#SN",
        );
        assert_eq!(nodes[0].settings["reuse"], true);
        assert_eq!(nodes[0].settings["userkey"], "uk1");
        assert_eq!(nodes[0].settings["obfsUri"], "/sn");
        // Manual-node WireGuard link.
        let nodes = parse_import_text(
            "wireguard://CLIENTKEY%3D@example.com:51820?publickey=SERVERKEY%3D&presharedkey=PSK%3D&address=10.0.0.2%2F32&mtu=1280&reserved=1,2,3&dns=1.1.1.1&allowedips=0.0.0.0%2F0&keepalive=25#WG",
        );
        assert_eq!(nodes.len(), 1);
        let wg = &nodes[0];
        assert_eq!(wg.protocol, "wireguard");
        assert_eq!(wg.settings["peerPrivateKey"], "CLIENTKEY=");
        assert_eq!(wg.settings["publicKey"], "SERVERKEY=");
        assert_eq!(wg.settings["preSharedKey"], "PSK=");
        assert_eq!(wg.settings["peerAddress"], "10.0.0.2/32");
        assert_eq!(wg.settings["reserved"], json!([1, 2, 3]));
        assert_eq!(wg.settings["keepalive"], 25);
        assert_eq!(wg.settings["dns"], "1.1.1.1");
    }

    #[test]
    fn vmess_base64_share_keeps_padding_and_pin() {
        let n = mk_node(
            "vmess",
            json!({
                "uuid": "u2", "alterId": 0, "cipher": "auto", "udp": true,
                "packetEncoding": "packetaddr",
                "globalPadding": true, "authenticatedLength": true
            }),
            json!({
                "type": "ws", "path": "/vm", "host": "ws.example.com",
                "headers": { "Host": "ws.example.com", "X-Token": "abc" },
                "maxEarlyData": 2048
            }),
            json!({
                "type": "tls", "sni": "cdn.example.com",
                "fingerprint": "firefox", "certFingerprint": "AA:BB"
            }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        let back = parse_import_text(&uri);
        assert_eq!(back.len(), 1, "{uri}");
        let b = &back[0];
        assert_eq!(b.settings["globalPadding"], true);
        assert_eq!(b.settings["authenticatedLength"], true);
        assert_eq!(b.settings["packetEncoding"], "packetaddr");
        assert_eq!(b.settings["udp"], true);
        assert_eq!(b.transport["headers"]["X-Token"], "abc");
        assert_eq!(b.transport["maxEarlyData"], 2048);
        assert_eq!(b.security["fingerprint"], "firefox");
        assert_eq!(b.security["certFingerprint"], "AA:BB");
    }

}
