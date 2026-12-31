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
    value_bool(settings, &["ssSubscriptionUsers", "ss-subscription-users", "ss_subscription_users"]).unwrap_or_else(|| {
        crate::kernel::ss2022_key_len(&normalize_ss_method(method)).is_some()
    })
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
    match ["portHopping", "port-hopping", "port_hopping"]
        .iter()
        .find_map(|k| settings.get(*k))
    {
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
        .or_else(|| settings.get("snell-mode"))
        .or_else(|| settings.get("snell_mode"))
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
        .or_else(|| settings.get("mieru-multiplexing"))
        .or_else(|| settings.get("mieru_multiplexing"))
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
        .or_else(|| settings.get("mieru-handshake-mode"))
        .or_else(|| settings.get("mieru_handshake_mode"))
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

/// AnyTLS client idle-session knobs (explicitly configured fields only):
/// `(check_interval_secs, timeout_secs, min_idle_session)`.
/// Returns `None` for any field left unset so renderers omit it and let
/// Mihomo / sing-box use their official defaults (`30s / 30s / 0`), matching
/// 233boy/sing-box and official Mihomo docs without forcing zombie idle
/// sessions (`min-idle-session: 1`) across multi-hop NAT relays.
/// Imported aliases (mihomo kebab-case, sing-box snake_case, URI params)
/// are honoured; out-of-range imported values are ignored rather than
/// breaking the subscription (native inbounds are range-checked at save/render).
pub fn anytls_idle_session_opt(settings: &Value) -> (Option<i64>, Option<i64>, Option<i64>) {
    fn pick(settings: &Value, keys: &[&str], range: std::ops::RangeInclusive<i64>) -> Option<i64> {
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
                return if range.contains(&v) { Some(v) } else { None };
            }
        }
        None
    }
    (
        pick(settings, &["idleSessionCheckInterval", "idle-session-check-interval", "idle_session_check_interval"], 5..=3600),
        pick(settings, &["idleSessionTimeout", "idle-session-timeout", "idle_session_timeout"], 5..=86400),
        pick(settings, &["minIdleSession", "min-idle-session", "min_idle_session"], 0..=16),
    )
}

/// AnyTLS client idle-session knobs with official Mihomo / sing-box defaults
/// `(30s, 30s, 0)` filled in for unset fields.
pub fn anytls_idle_session(settings: &Value) -> (i64, i64, i64) {
    let (check, timeout, min_idle) = anytls_idle_session_opt(settings);
    (check.unwrap_or(30), timeout.unwrap_or(30), min_idle.unwrap_or(0))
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
            // Only 0/1 are booleans in numeric form; any other
            // number (2, 1.5) is garbage, not a truthy value.
            Some(Value::Number(n)) => match n.as_i64() {
                Some(0) => return Some(false),
                Some(1) => return Some(true),
                _ => {}
            },
            // An unparsable string ("maybe", "") is absent, not
            // false: it must not shadow a real alias behind it or
            // flip a default-on switch off.
            Some(Value::String(s)) => {
                match s.trim().to_ascii_lowercase().as_str() {
                    "1" | "1.0" | "true" | "t" | "yes" | "y" | "on" => return Some(true),
                    "0" | "0.0" | "false" | "f" | "no" | "n" | "off" => return Some(false),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn parse_i64_str(raw: &str) -> Option<i64> {
    let t = raw.trim();
    let t = t.strip_prefix(['v', 'V']).unwrap_or(t).trim();
    if let Ok(i) = t.parse::<i64>() {
        return Some(i);
    }
    // Integral float spellings ("3.0" from a YAML/JSON round-trip)
    // are the integer they name; a fractional value is not.
    let f = t.parse::<f64>().ok()?;
    if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
        Some(f as i64)
    } else {
        None
    }
}

pub(crate) fn value_i64(v: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        match v.get(k) {
            Some(Value::Number(n)) => {
                if let Some(i) = n.as_i64() {
                    return Some(i);
                }
                if let Some(f) = n.as_f64() {
                    if f.is_finite() && f.fract() == 0.0 {
                        return Some(f as i64);
                    }
                }
            }
            Some(Value::String(s)) => {
                if let Some(i) = parse_i64_str(s) {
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

pub(crate) const SNI_SCALAR_KEYS: &[&str] =
    &["sni", "serverName", "servername", "server-name", "tlsHost", "tls-host"];
pub(crate) const SERVER_NAMES_KEYS: &[&str] =
    &["serverNames", "server-names", "server_names"];

pub(crate) fn node_sni(node: &ShareNode) -> &str {
    if let Some(s) = value_str(&node.security, SNI_SCALAR_KEYS) {
        return s.trim();
    }
    // serverNames: first non-empty entry (value_str_list already
    // drops blanks / non-strings and splits the string form).
    // Leak-free: the list is recomputed, so borrow from the
    // stored array when possible and fall back to "" otherwise;
    // the string form is handled by node_sni_owned callers via
    // the conflict check + importers storing `sni` alongside.
    for key in SERVER_NAMES_KEYS {
        match node.security.get(key) {
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(v) = item.as_str().map(str::trim).filter(|v| !v.is_empty()) {
                        return v;
                    }
                }
            }
            Some(Value::String(v)) => {
                let first = v.split(',').next().unwrap_or("").trim();
                if !first.is_empty() {
                    // Return a slice of the stored string.
                    let start = v.find(first).unwrap_or(0);
                    return &v[start..start + first.len()];
                }
            }
            _ => {}
        }
    }
    ""
}

/// SNI aliases that disagree: scalar spellings naming different
/// hosts, a scalar outside the stored `serverNames` list, or a
/// non-string scalar / serverNames entry. Picking the first
/// silently would dial with an SNI the other spelling contradicts
/// (Reality rejects an SNI outside serverNames outright), so
/// renderers skip such a node instead.
pub(crate) fn node_sni_invalid(node: &ShareNode) -> bool {
    let mut scalar: Option<String> = None;
    for key in SNI_SCALAR_KEYS {
        match node.security.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) => {
                let v = v.trim();
                if v.is_empty() {
                    continue;
                }
                match &scalar {
                    Some(prev) if !prev.eq_ignore_ascii_case(v) => return true,
                    _ => scalar = Some(v.to_string()),
                }
            }
            Some(_) => return true,
        }
    }
    let mut names: Vec<String> = Vec::new();
    for key in SERVER_NAMES_KEYS {
        match node.security.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    match item.as_str().map(str::trim) {
                        Some(v) if !v.is_empty() => names.push(v.to_string()),
                        Some(_) => {}
                        None => return true,
                    }
                }
            }
            Some(Value::String(v)) => {
                names.extend(
                    v.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_string),
                );
            }
            Some(_) => return true,
        }
    }
    if let Some(sni) = &scalar {
        if !names.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(sni)) {
            return true;
        }
    }
    false
}

/// Stored generic fingerprint verbatim (trimmed), keeping an
/// explicit `none`: blank / whitespace-only values count as
/// missing in every format (and must not shadow a real alias
/// behind them), so "no fingerprint stored" has one meaning
/// everywhere, while `none` wins over any stale alias behind
/// it. Callers that must tell "unset" (chrome default) apart
/// from "uTLS off" (`none`) use this; the rest use
/// `node_fingerprint`.
pub(crate) fn node_fingerprint_raw(node: &ShareNode) -> &str {
    for key in FINGERPRINT_KEYS {
        if let Some(v) = node.security.get(key).and_then(|v| v.as_str()) {
            let v = v.trim();
            if !v.is_empty() {
                return v;
            }
        }
    }
    ""
}

pub(crate) const FINGERPRINT_KEYS: &[&str] =
    &["fingerprint", "fp", "clientFingerprint", "client-fingerprint"];
pub(crate) const SHADOWTLS_FINGERPRINT_KEYS: &[&str] = &[
    "shadowTlsFingerprint",
    "shadow-tls-fingerprint",
    "shadow_tls_fingerprint",
];

/// Fingerprint aliases that disagree (case-insensitively) or
/// carry a non-string: taking the first spelling silently would
/// dial with a uTLS profile another spelling contradicts (or
/// drop a garbage value to the chrome default). The generic
/// group and the ShadowTLS-specific group are separate fields
/// (the specific one intentionally overrides the generic for
/// the handshake), so each group is checked on its own; the ss
/// plugin-opts fingerprint belongs to the ShadowTLS group.
pub(crate) fn node_fingerprint_invalid(node: &ShareNode) -> bool {
    // Aliases must agree, with one exception: an explicit
    // canonical `none` (uTLS off, the form's switch) wins over
    // a stale alias behind it (`fingerprint: none` + `fp:
    // chrome` keeps uTLS off). Two different real fingerprints
    // (`fingerprint: chrome` + `fp: firefox`) or a non-string
    // are invalid — first-wins would dial with a profile
    // another spelling contradicts. Mirrors render.rs
    // `fingerprint_priority`.
    fn group_invalid<'a>(values: Vec<Option<&'a Value>>) -> bool {
        if matches!(values.first(), Some(Some(Value::String(v))) if v.trim().eq_ignore_ascii_case("none")) {
            return false;
        }
        let mut seen: Option<String> = None;
        for v in values {
            match v {
                None | Some(Value::Null) => {}
                Some(Value::String(raw)) => {
                    let raw = raw.trim().to_ascii_lowercase();
                    if raw.is_empty() {
                        continue;
                    }
                    match &seen {
                        Some(prev) if *prev != raw => return true,
                        _ => seen = Some(raw),
                    }
                }
                Some(_) => return true,
            }
        }
        false
    }
    if group_invalid(
        FINGERPRINT_KEYS
            .iter()
            .map(|k| node.security.get(k))
            .collect(),
    ) {
        return true;
    }
    if group_invalid(
        SHADOWTLS_FINGERPRINT_KEYS
            .iter()
            .map(|k| node.security.get(k))
            .collect(),
    ) {
        return true;
    }
    if shadowtls_wrapper_params(node).is_some() {
        if let Some(opts) = ss_plugin_opts_map(node) {
            let mut values: Vec<Option<&Value>> = SHADOWTLS_FINGERPRINT_KEYS
                .iter()
                .map(|k| node.security.get(k))
                .collect();
            values.extend(
                ["fingerprint", "client-fingerprint", "fp"]
                    .iter()
                    .map(|k| opts.get(k)),
            );
            if group_invalid(values) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn node_fingerprint(node: &ShareNode) -> &str {
    // Explicit `none` reads as "no fingerprint" here; the
    // tri-state distinction lives in `node_fingerprint_raw` /
    // `shadowtls_utls_fingerprint`.
    let fp = node_fingerprint_raw(node);
    if fp.eq_ignore_ascii_case("none") {
        ""
    } else {
        fp
    }
}

/// uTLS fingerprint normalized for one output format, or `None`
/// when that format has no such fingerprint (the caller skips
/// the node with a comment instead of emitting a value the
/// client rejects or silently reinterprets). Empty/`none`
/// normalize to `Some("")` (no fingerprint; reality callers
/// substitute their chrome default). ShadowTLS callers must
/// not use this directly: for them empty (chrome default) and
/// explicit `none` (uTLS off, matching the chained-outbound
/// rendering) differ — see `shadowtls_utls_fingerprint`.
///
/// Whitelists follow each kernel's known spellings: mihomo /
/// Stash `client-fingerprint` and sing-box `utls.fingerprint`
/// share chrome/firefox/safari/ios/android/edge/360/qq/
/// randomized, with the xray spelling `random` mapped to
/// `randomized` (that mapping is only known for those two);
/// share-link `fp` (xray) also accepts
/// 360/qq/random/randomized/unsafe. `netscape` and anything
/// else is unknown everywhere.
///
/// Surge has no `tls-profile` parameter: its TLS client
/// fingerprint is `client-fingerprint` (manual.nssurge.com
/// policies/tls.html) with values `auto` / `apple-26` /
/// `chromium-155` / `none` only. The stored uTLS names map
/// chrome/edge (Chromium) -> `chromium-155` and safari/ios
/// (Apple stack) -> `apple-26`; explicit `none` stays `none`
/// (Surge's default is `auto`, so omitting it would turn the
/// fingerprint back on). firefox/android/360/qq/random/
/// unsafe have no Surge equivalent and return `None` so the
/// caller skips the node with a reason instead of emitting a
/// profile Surge does not have.
pub(crate) fn normalize_fingerprint(raw: &str, format: &str) -> Option<String> {
    let fp = raw.trim().to_ascii_lowercase();
    if format == "surge" {
        return match fp.as_str() {
            "" => Some(String::new()),
            "none" => Some("none".to_string()),
            "chrome" | "edge" | "chromium-155" => Some("chromium-155".to_string()),
            "safari" | "ios" | "apple-26" => Some("apple-26".to_string()),
            "auto" => Some("auto".to_string()),
            _ => None,
        };
    }
    if fp.is_empty() || fp == "none" {
        return Some(String::new());
    }
    let browser = matches!(
        fp.as_str(),
        "chrome" | "firefox" | "safari" | "ios" | "android" | "edge"
    );
    match format {
        "mihomo" | "stash" | "singbox" => {
            if browser || matches!(fp.as_str(), "360" | "qq" | "randomized") {
                Some(fp)
            } else if fp == "random" {
                Some("randomized".into())
            } else {
                None
            }
        }
        "share" => {
            if browser
                || matches!(fp.as_str(), "360" | "qq" | "random" | "randomized" | "unsafe")
            {
                Some(fp)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// TUIC UDP-over-stream from whichever spelling stored it
/// (`udpOverStream` / `udp-over-stream` / `udp_over_stream`):
/// one helper so mihomo, sing-box, share links and the text
/// formats cannot disagree about the same node.
pub(crate) fn node_tuic_udp_over_stream(node: &ShareNode) -> bool {
    value_bool(
        &node.settings,
        &["udpOverStream", "udp-over-stream", "udp_over_stream"],
    )
    .unwrap_or(false)
}

/// WireGuard remote-DNS-resolve from whichever alias stored it.
pub(crate) fn wg_remote_dns_resolve(node: &ShareNode) -> Option<bool> {
    value_bool(
        &node.settings,
        &["remoteDnsResolve", "remote-dns-resolve", "remote_dns_resolve"],
    )
}

/// Whole-certificate SHA-256 pin (`security.certFingerprint`),
/// distinct from the uTLS client fingerprint in
/// security.fingerprint and from the SPKI pin below: this hash
/// covers the DER certificate (mihomo `fingerprint:`, Surge
/// `server-cert-fingerprint-sha256`, Loon/QX `tls-cert-sha256`,
/// share-link `pinSHA256`/`pcs`, Xray `pinnedPeerCertSha256`).
pub(crate) const CERT_FINGERPRINT_KEYS: &[&str] = &[
    "certFingerprint",
    "cert-fingerprint",
    "cert_fingerprint",
    "certificateFingerprint",
    "certificate-fingerprint",
    "server-cert-fingerprint",
    "serverCertFingerprint",
    "tls-cert-sha256",
    "pinSHA256",
    "pin-sha256",
    "pcs",
    // sing-box 1.15 whole-certificate spelling, stored verbatim
    // by an importer that met it.
    "certificate_sha256",
];

/// SubjectPublicKeyInfo SHA-256 pin
/// (`security.certPublicKeyFingerprint`): the hash of the
/// certificate's public-key info, a different value from the
/// whole-certificate hash above. sing-box spells it
/// `certificate_public_key_sha256` (base64), Loon
/// `tls-pubkey-sha256`. A format that needs one kind must never
/// be handed the other with only the encoding changed.
pub(crate) const CERT_PUBLIC_KEY_FINGERPRINT_KEYS: &[&str] = &[
    "certPublicKeyFingerprint",
    "cert-public-key-fingerprint",
    "cert_public_key_fingerprint",
    "certificatePublicKeyFingerprint",
    "certificate-public-key-sha256",
    "tls-pubkey-sha256",
    "certificate_public_key_sha256",
];

/// Canonical hex form of a certificate pin stored as hex (with
/// optional separators) or base64/base64url of the 32 pin bytes
/// (sing-box spelling). `None` when neither shape parses; the
/// raw value is then compared/emitted verbatim by callers.
pub(crate) fn canonical_cert_pin_hex(raw: &str) -> Option<String> {
    let stripped: String = raw.chars().filter(|c| !matches!(c, ':' | '-' | ' ')).collect();
    if stripped.len() == 64 && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(stripped.to_ascii_lowercase());
    }
    let v = raw.trim();
    for engine in [general_purpose::STANDARD, general_purpose::URL_SAFE, general_purpose::URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(v) {
            if bytes.len() == 32 {
                return Some(bytes.iter().map(|b| format!("{b:02x}")).collect());
            }
        }
    }
    None
}

/// Stored whole-certificate pin under any alias ("" when none).
/// The SPKI spellings are deliberately not read here.
pub(crate) fn node_cert_fingerprint(node: &ShareNode) -> &str {
    for key in CERT_FINGERPRINT_KEYS {
        if let Some(v) = node.security.get(key).and_then(|v| v.as_str()) {
            let v = v.trim();
            if !v.is_empty() {
                return v;
            }
        }
    }
    ""
}

/// Stored SPKI pins under any alias: a string, or a list
/// (sing-box allows several). Deduplicated canonically, stored
/// spelling kept.
pub(crate) fn node_cert_public_key_fingerprints(node: &ShareNode) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |v: &str| {
        let v = v.trim();
        if v.is_empty() {
            return;
        }
        let canon = canonical_cert_pin_hex(v).unwrap_or_else(|| v.to_ascii_lowercase());
        if !out
            .iter()
            .any(|prev| canonical_cert_pin_hex(prev).unwrap_or_else(|| prev.to_ascii_lowercase()) == canon)
        {
            out.push(v.to_string());
        }
    };
    for key in CERT_PUBLIC_KEY_FINGERPRINT_KEYS {
        match node.security.get(key) {
            Some(Value::String(v)) => push(v),
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(v) = item.as_str() {
                        push(v);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Whole-certificate pin, deriving it from a stored self-signed
/// certificate PEM when no pin field is stored (stock rows whose
/// pin was cleared, or a preview node built from the raw
/// security block). "" when neither exists.
pub(crate) fn node_cert_fingerprint_owned(node: &ShareNode) -> String {
    let stored = node_cert_fingerprint(node);
    if !stored.is_empty() {
        return stored.to_string();
    }
    node.security
        .get("selfCertPem")
        .and_then(|v| v.as_str())
        .and_then(crate::kernel::self_cert::cert_pem_sha256_hex)
        .unwrap_or_default()
}

/// SPKI pins, deriving the pin from a stored self-signed
/// certificate PEM when no SPKI field is stored: stock
/// self-signed inbounds predate `certPublicKeyFingerprint`, and
/// their whole-certificate pin cannot be re-encoded into an
/// SPKI pin, but the PEM they already carry determines it.
pub(crate) fn node_cert_public_key_fingerprints_owned(node: &ShareNode) -> Vec<String> {
    let stored = node_cert_public_key_fingerprints(node);
    if !stored.is_empty() {
        return stored;
    }
    node.security
        .get("selfCertPem")
        .and_then(|v| v.as_str())
        .and_then(crate::kernel::self_cert::cert_pem_spki_sha256_hex)
        .into_iter()
        .collect()
}

/// Any certificate pin at all (either kind, stored or derived
/// from a self-signed PEM).
pub(crate) fn node_has_cert_pin(node: &ShareNode) -> bool {
    !node_cert_fingerprint_owned(node).is_empty()
        || !node_cert_public_key_fingerprints_owned(node).is_empty()
}

/// Certificate-pin aliases that disagree within one kind, or a
/// non-string pin: emitting the first would pin a different
/// certificate than another spelling demands, so renderers skip
/// instead of silently taking one. The two kinds are checked
/// separately — a whole-certificate pin and an SPKI pin naming
/// (necessarily) different hashes coexist legitimately, and
/// several distinct SPKI pins are a valid sing-box list.
pub(crate) fn node_cert_fingerprint_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<String> = None;
    for key in CERT_FINGERPRINT_KEYS {
        match node.security.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) => {
                let v = v.trim();
                if v.is_empty() {
                    continue;
                }
                // Garbage pin shape (neither hex64 nor base64 of
                // 32 bytes): emitting it verbatim pins nothing
                // the client can verify, so the node skips.
                let Some(canon) = canonical_cert_pin_hex(v) else {
                    return true;
                };
                match &seen {
                    Some(prev) if *prev != canon => return true,
                    _ => seen = Some(canon),
                }
            }
            Some(_) => return true,
        }
    }
    for key in CERT_PUBLIC_KEY_FINGERPRINT_KEYS {
        match node.security.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) => {
                let v = v.trim();
                if !v.is_empty() && canonical_cert_pin_hex(v).is_none() {
                    return true;
                }
            }
            Some(Value::Array(items)) => {
                if items.iter().any(|item| {
                    item.as_str().is_none_or(|v| {
                        !v.trim().is_empty() && canonical_cert_pin_hex(v.trim()).is_none()
                    })
                }) {
                    return true;
                }
            }
            Some(_) => return true,
        }
    }
    false
}

/// Stored Reality spiderX (`spx`), "" when unset. "/" is the
/// Xray default every client assumes; anything else is a real
/// crawling path only Xray-shaped outputs can carry.
pub(crate) fn node_spider_x(node: &ShareNode) -> &str {
    value_str(
        &node.security,
        &["spiderX", "spider-x", "spider_x", "spx"],
    )
    .unwrap_or("")
}

pub(crate) fn node_spider_x_non_default(node: &ShareNode) -> bool {
    let spx = node_spider_x(node).trim();
    !spx.is_empty() && spx != "/"
}

/// Imported port in range: 1..=65535. A bare `as u16` cast
/// wrapped 70000 to 4464 and -1 to 65535, silently dialing a
/// different port than the source named.
pub(crate) fn valid_import_port(port: i64) -> Option<u16> {
    (1..=65535).contains(&port).then_some(port as u16)
}

pub(crate) fn parse_import_port(raw: &str) -> Option<u16> {
    raw.trim().parse::<i64>().ok().and_then(valid_import_port)
}

/// Transport name normalized on import/output: Xray's `raw`
/// is plain TCP, and storing/emitting `raw` made text and
/// mihomo arms treat the node as an unknown transport.
pub(crate) fn normalize_net_name(raw: &str) -> String {
    let net = raw.trim().to_ascii_lowercase();
    if net.is_empty() || net == "raw" {
        "tcp".to_string()
    } else {
        net
    }
}

pub(crate) const TCP_FAST_OPEN_KEYS: &[&str] =
    &["tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo"];
pub(crate) const PACKET_ENCODING_KEYS: &[&str] =
    &["packetEncoding", "packet-encoding", "packet_encoding"];
pub(crate) const SUPPORT_X25519_MLKEM768_KEYS: &[&str] = &[
    "supportX25519Mlkem768",
    "support-x25519mlkem768",
    "supportX25519MLKEM768",
    "support_x25519_mlkem768",
];
pub(crate) const DIALER_PROXY_KEYS: &[&str] =
    &["dialerProxy", "dialer-proxy", "dialer_proxy"];
pub(crate) const WG_ALLOWED_IPS_KEYS: &[&str] = &[
    "allowedIps",
    "allowedIPs",
    "allowed-ips",
    "allowed_ips",
    "allowedips",
];
pub(crate) const GRPC_AUTHORITY_KEYS: &[&str] = &[
    "authority",
    "grpcAuthority",
    "grpc-authority",
    "grpc_authority",
];
pub(crate) const GRPC_MULTI_MODE_KEYS: &[&str] =
    &["multiMode", "multi-mode", "multi_mode", "multimode"];

/// Canonical VLESS packet encoding: "xudp" (default), "packetaddr"
/// or "none" (explicitly disabled). An empty string is the form's
/// untouched default and means xudp, matching the chained-outbound
/// rendering; only an explicit none/off/false disables it.
/// Unknown values pass through here only so
/// `node_packet_encoding_invalid` can name them; renderers must
/// skip such a node instead of emitting the bogus value (mihomo /
/// sing-box reject the whole profile for it).
pub(crate) fn normalize_packet_encoding(raw: Option<&str>) -> String {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => "xudp".into(),
        Some("none") | Some("off") | Some("false") => "none".into(),
        Some("xudp") => "xudp".into(),
        Some("packetaddr") | Some("packet-addr") | Some("packet_addr") | Some("packet") => {
            "packetaddr".into()
        }
        Some(other) => other.to_string(),
    }
}

pub(crate) fn node_packet_encoding(node: &ShareNode) -> String {
    // An empty alias is the untouched default and must not
    // shadow a real value stored under a later alias.
    for key in PACKET_ENCODING_KEYS {
        if let Some(v) = node
            .settings
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|v| !v.trim().is_empty())
        {
            return normalize_packet_encoding(Some(v));
        }
    }
    "xudp".into()
}

/// A stored packetEncoding no client accepts: a non-string
/// (`true`, `123`, `{...}` — previously folded to the xudp
/// default), an unknown string (`bogus` — previously emitted
/// verbatim into clash/sing-box/share output), or aliases that
/// disagree (`packetEncoding: xudp` + `packet-encoding:
/// packetaddr` — previously the second was silently dropped).
/// An empty string is the untouched form default and never
/// conflicts. Only VLESS/VMess carry the field.
pub(crate) fn node_packet_encoding_invalid(node: &ShareNode) -> bool {
    if !matches!(node.protocol.as_str(), "vless" | "vmess") {
        return false;
    }
    let mut seen: Option<String> = None;
    for key in PACKET_ENCODING_KEYS {
        match node.settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) if v.trim().is_empty() => {}
            Some(Value::String(v)) => {
                let canon = normalize_packet_encoding(Some(v));
                if !matches!(canon.as_str(), "xudp" | "packetaddr" | "none") {
                    return true;
                }
                match &seen {
                    Some(prev) if *prev != canon => return true,
                    _ => seen = Some(canon),
                }
            }
            Some(_) => return true,
        }
    }
    false
}

/// Reality X25519MLKEM768 support (settings.supportX25519Mlkem768,
/// default true; mihomo reality-opts.support-x25519mlkem768).
pub(crate) fn node_support_x25519_mlkem768(node: &ShareNode) -> bool {
    value_bool(&node.settings, SUPPORT_X25519_MLKEM768_KEYS).unwrap_or(true)
}

/// A stored support-x25519mlkem768 value that is present but
/// unparsable (`"maybe"`, `2`, `{...}` — previously folded to
/// the default-on) or aliases that disagree. Renderers skip
/// such a Reality node instead of silently flipping the hybrid
/// key exchange on. (The snake_case alias itself was missing
/// from the accessor: `support_x25519_mlkem768: false` used to
/// render as true everywhere.)
pub(crate) fn node_support_x25519_mlkem768_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<bool> = None;
    for key in SUPPORT_X25519_MLKEM768_KEYS {
        match node.settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) if v.trim().is_empty() => {}
            Some(v) => {
                let probe = json!({ "v": v.clone() });
                match value_bool(&probe, &["v"]) {
                    Some(b) => match seen {
                        Some(prev) if prev != b => return true,
                        _ => seen = Some(b),
                    },
                    None => return true,
                }
            }
        }
    }
    false
}

/// Whether UDP relay may be claimed for this node: settings.udp
/// defaults to true, an explicit false disables it, and a
/// ShadowTLS wrapper is TCP-only regardless.
pub(crate) fn node_udp_enabled(node: &ShareNode) -> bool {
    value_bool(&node.settings, &["udp"]).unwrap_or(true)
        && shadowtls_params(node).is_none()
}

/// Clash dialer-proxy target name stored on the node, if any
/// (trimmed: `" RELAY "` must name the same target the emit-set
/// checks look up, not a distinct unresolvable name).
pub(crate) fn node_dialer_proxy(node: &ShareNode) -> &str {
    value_str(&node.settings, DIALER_PROXY_KEYS)
        .unwrap_or("")
        .trim()
}

/// sing-box detour target tag stored on the node, if any. A detour
/// naming a shadowtls outbound is modelled as the security block
/// instead and is not stored here.
pub(crate) fn node_detour(node: &ShareNode) -> &str {
    value_str(&node.settings, &["detour"]).unwrap_or("").trim()
}

/// A stored chain target that cannot be honoured as written: a
/// non-string dialer/detour (`dialerProxy: true` — previously
/// folded to direct) or dialer aliases that name different
/// targets. `dialerProxy` vs `detour` naming different targets
/// is NOT a conflict: they are the clash and sing-box spellings
/// and each format reads its own.
pub(crate) fn node_chain_target_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<&str> = None;
    for key in DIALER_PROXY_KEYS {
        match node.settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) => {
                let v = v.trim();
                if v.is_empty() {
                    continue;
                }
                match seen {
                    Some(prev) if prev != v => return true,
                    _ => seen = Some(v),
                }
            }
            Some(_) => return true,
        }
    }
    matches!(node.settings.get("detour"), Some(v) if !v.is_null() && !v.is_string())
}

/// Stored chain target (clash dialer-proxy name, else sing-box
/// detour tag), trimmed; empty when the node dials direct.
pub(crate) fn node_chain_target(node: &ShareNode) -> &str {
    let d = node_dialer_proxy(node).trim();
    if d.is_empty() {
        node_detour(node).trim()
    } else {
        d
    }
}

/// Gecko obfs packet sizes `(min, max)` from whichever alias
/// stored them (canonical `obfsMinPacketSize` /
/// `obfsMaxPacketSize`, mihomo `obfs-min-packet-size`, sing-box
/// object `min_packet_size`, ...). Only stored values are
/// returned; the protocol defaults (512 / 1200) stay implicit.
/// `None` overall when a stored size is unusable (<= 0, > 2048,
/// or effective min > effective max): emitting it would make
/// clients reject the whole profile, so callers skip the node.
pub(crate) fn node_gecko_packet_sizes(
    node: &ShareNode,
) -> Option<(Option<i64>, Option<i64>)> {
    let obfs_obj = node.settings.get("obfs").filter(|v| v.is_object());
    // A size that is present but unparsable (`"abc"`, `3000.5`,
    // `true`, an object) is invalid, not absent, and aliases
    // that disagree (`obfsMinPacketSize: 512` +
    // `gecko-min-packet-size: 600`, settings vs the sing-box
    // obfs object) are invalid too: taking the first parseable
    // alias silently would emit packet sizes another spelling
    // contradicts.
    let pick = |keys: &[&str], obj_keys: &[&str]| -> Option<Option<i64>> {
        let mut seen: Option<i64> = None;
        let mut invalid = false;
        let mut scan = |obj: &Value, ks: &[&str], seen: &mut Option<i64>, invalid: &mut bool| {
            for k in ks {
                match obj.get(k) {
                    None | Some(Value::Null) => {}
                    Some(Value::String(s)) if s.trim().is_empty() => {}
                    Some(v) => {
                        let probe = json!({ "v": v.clone() });
                        match value_i64(&probe, &["v"]) {
                            Some(i) => match seen {
                                Some(prev) if *prev != i => *invalid = true,
                                _ => *seen = Some(i),
                            },
                            None => *invalid = true,
                        }
                    }
                }
            }
        };
        scan(&node.settings, keys, &mut seen, &mut invalid);
        if let Some(o) = obfs_obj {
            scan(o, obj_keys, &mut seen, &mut invalid);
        }
        if invalid {
            None
        } else {
            Some(seen)
        }
    };
    let min = pick(
        &[
            "obfsMinPacketSize",
            "geckoMinPacketSize",
            "minPacketSize",
            "obfs-min-packet-size",
            "gecko-min-packet-size",
            "min-packet-size",
            "obfs_min_packet_size",
            "gecko_min_packet_size",
            "min_packet_size",
        ],
        &[
            "min_packet_size",
            "minPacketSize",
            "min-packet-size",
            "obfsMinPacketSize",
            "geckoMinPacketSize",
            "obfs-min-packet-size",
            "gecko-min-packet-size",
            "obfs_min_packet_size",
            "gecko_min_packet_size",
        ],
    );
    let max = pick(
        &[
            "obfsMaxPacketSize",
            "geckoMaxPacketSize",
            "maxPacketSize",
            "obfs-max-packet-size",
            "gecko-max-packet-size",
            "max-packet-size",
            "obfs_max_packet_size",
            "gecko_max_packet_size",
            "max_packet_size",
        ],
        &[
            "max_packet_size",
            "maxPacketSize",
            "max-packet-size",
            "obfsMaxPacketSize",
            "geckoMaxPacketSize",
            "obfs-max-packet-size",
            "gecko-max-packet-size",
            "obfs_max_packet_size",
            "gecko_max_packet_size",
        ],
    );
    let (min, max) = (min?, max?);
    if min.is_none() && max.is_none() {
        return Some((None, None));
    }
    let eff_min = min.unwrap_or(512);
    let eff_max = max.unwrap_or(1200);
    if eff_min <= 0 || eff_max <= 0 || eff_min > 2048 || eff_max > 2048 || eff_min > eff_max {
        return None;
    }
    Some((min, max))
}

/// Whether a hysteria2 node's obfs form can be handed to clients:
/// a named type needs its password, and gecko packet sizes must
/// be in range. (Unknown types are rejected by callers too.)
/// Obfs type aliases that disagree (`obfsType: gecko` +
/// `obfs_type: salamander`, canonical vs legacy `obfs`
/// string/object type), or a non-string type: first-wins would
/// emit one obfuscation while another spelling demands the
/// other. An explicit canonical `none` wins over legacy
/// spellings (render.rs semantics) and is not a conflict.
pub(crate) fn node_obfs_type_conflict(node: &ShareNode) -> bool {
    let mut canonical: Option<String> = None;
    for key in ["obfsType", "obfs-type", "obfs_type"] {
        match node.settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) => {
                let v = v.trim().to_ascii_lowercase();
                if v.is_empty() {
                    continue;
                }
                match &canonical {
                    Some(prev) if *prev != v => return true,
                    _ => canonical = Some(v),
                }
            }
            Some(_) => return true,
        }
    }
    // Canonical obfsType wins over a stale legacy obfs
    // string/object type (the share/render口径: switching the
    // form to gecko must not be undone by a lingering
    // obfs=salamander). Only canonical-alias disagreement
    // (above) and legacy-internal disagreement (below, when
    // no canonical type is stored) are conflicts.
    if canonical.is_some() {
        return false;
    }
    let mut legacy: Option<String> = None;
    match node.settings.get("obfs") {
        None | Some(Value::Null) => {}
        Some(Value::String(v)) => {
            let v = v.trim().to_ascii_lowercase();
            if !v.is_empty() {
                legacy = Some(v);
            }
        }
        Some(Value::Object(o)) => {
            for key in ["type", "obfsType", "obfs-type", "obfs_type"] {
                match o.get(key) {
                    None | Some(Value::Null) => {}
                    Some(Value::String(v)) => {
                        let v = v.trim().to_ascii_lowercase();
                        if v.is_empty() {
                            continue;
                        }
                        match &legacy {
                            Some(prev) if *prev != v => return true,
                            _ => legacy = Some(v),
                        }
                    }
                    Some(_) => return true,
                }
            }
        }
        Some(_) => return true,
    }
    let _ = legacy;
    false
}

pub(crate) fn hy2_obfs_usable(node: &ShareNode) -> bool {
    if node_obfs_password_conflict(node) || node_obfs_type_conflict(node) {
        return false;
    }
    // Explicit `none` with a lingering password: render runs
    // plain, so handing the password out would resurrect
    // salamander on the client (share default) and break the
    // handshake. Skip instead of guessing which wins.
    if value_str(&node.settings, &["obfsType", "obfs-type", "obfs_type"])
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("none"))
        && !node_obfs(node).1.is_empty()
    {
        return false;
    }
    let (ty, pwd) = node_obfs(node);
    if ty.is_empty() {
        return node_gecko_packet_sizes(node)
            .is_some_and(|(min, max)| min.is_none() && max.is_none());
    }
    if pwd.is_empty() || !matches!(ty.as_str(), "salamander" | "gecko") {
        return false;
    }
    if ty == "gecko" {
        node_gecko_packet_sizes(node).is_some()
    } else {
        // Packet sizes are gecko-only; carrying them on a
        // salamander node would silently change its shape.
        node_gecko_packet_sizes(node)
            .is_some_and(|(min, max)| min.is_none() && max.is_none())
    }
}

/// Multiplex switch under every stored form, mirroring render:
/// `multiplex` / `smux`, each bool/string/number or an object
/// (`{enabled, protocol, padding, brutal, ...}` — the sing-box /
/// mihomo shape). An object with options but no `enabled` is on;
/// an empty object is unset. Render honoured the object form
/// while subscription/share read only a bool, so an object-form
/// node served smux but was handed out plain.
pub(crate) fn node_multiplex_enabled(node: &ShareNode) -> Option<bool> {
    let mut found: Option<bool> = None;
    for key in ["multiplex", "smux"] {
        let value = match node.settings.get(key) {
            None | Some(Value::Null) => None,
            Some(Value::Object(obj)) => {
                if obj.is_empty() {
                    None
                } else {
                    Some(value_bool(&Value::Object(obj.clone()), &["enabled"]).unwrap_or(true))
                }
            }
            Some(_) => value_bool(&node.settings, &[key]),
        };
        if let Some(v) = value {
            match found {
                None => found = Some(v),
                Some(prev) if prev != v => return None,
                _ => {}
            }
        }
    }
    found
}

/// Stored multiplex form no renderer can honour as written:
/// aliases disagreeing, a garbage switch, unknown option keys,
/// an unknown protocol, or out-of-range stream/bandwidth
/// numbers. Emitting the node plain (or with folded defaults)
/// would silently change its shape, so callers skip it.
pub(crate) fn node_multiplex_invalid(node: &ShareNode) -> bool {
    let mut seen_enabled: Option<bool> = None;
    for key in ["multiplex", "smux"] {
        match node.settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Object(obj)) => {
                if obj.is_empty() {
                    continue;
                }
                let v = match obj.get("enabled") {
                    None | Some(Value::Null) => true,
                    Some(_) => match value_bool(&Value::Object(obj.clone()), &["enabled"]) {
                        Some(v) => v,
                        None => return true,
                    },
                };
                match seen_enabled {
                    Some(prev) if prev != v => return true,
                    _ => seen_enabled = Some(v),
                }
            }
            Some(_) => match value_bool(&node.settings, &[key]) {
                Some(v) => match seen_enabled {
                    Some(prev) if prev != v => return true,
                    _ => seen_enabled = Some(v),
                },
                None => return true,
            },
        }
    }
    // Option objects: multiplexOpts spellings plus the
    // multiplex/smux object forms themselves.
    let mut seen_opts: Option<String> = None;
    for key in ["multiplexOpts", "multiplex-opts", "multiplex_opts", "multiplex", "smux"] {
        let Some(raw) = node.settings.get(key) else { continue };
        if raw.is_null() {
            continue;
        }
        let Some(obj) = raw.as_object() else {
            if key.starts_with("multiplexOpts") || key.contains("opts") {
                return true;
            }
            continue;
        };
        if obj.is_empty() {
            continue;
        }
        const KNOWN: &[&str] = &[
            "enabled", "protocol", "padding", "maxConnections", "max-connections",
            "max_connections", "minStreams", "min-streams", "min_streams",
            "maxStreams", "max-streams", "max_streams", "brutal", "brutal-opts",
            "brutal_opts",
        ];
        if obj.keys().any(|k| !KNOWN.contains(&k.as_str())) {
            return true;
        }
        if let Some(proto) = obj.get("protocol") {
            match proto.as_str().map(|v| v.trim().to_ascii_lowercase()) {
                Some(v) if matches!(v.as_str(), "smux" | "yamux" | "h2mux") => {}
                _ => return true,
            }
        }
        if obj.get("padding").is_some_and(|v| !v.is_null())
            && value_bool(raw, &["padding"]).is_none()
        {
            return true;
        }
        for keys in [
            &["maxConnections", "max-connections", "max_connections"][..],
            &["minStreams", "min-streams", "min_streams"][..],
            &["maxStreams", "max-streams", "max_streams"][..],
        ] {
            if keys.iter().any(|k| obj.get(*k).is_some_and(|v| !v.is_null())) {
                match value_i64(raw, keys) {
                    Some(v) if (1..=65535).contains(&v) => {}
                    _ => return true,
                }
            }
        }
        for bkey in ["brutal", "brutal-opts", "brutal_opts"] {
            let Some(brutal) = obj.get(bkey) else { continue };
            if brutal.is_null() {
                continue;
            }
            let Some(bobj) = brutal.as_object() else { return true };
            if bobj.is_empty() {
                continue;
            }
            const BKNOWN: &[&str] = &[
                "enabled", "upMbps", "up_mbps", "up-mbps", "up",
                "downMbps", "down_mbps", "down-mbps", "down",
            ];
            if bobj.keys().any(|k| !BKNOWN.contains(&k.as_str())) {
                return true;
            }
            if bobj.get("enabled").is_some_and(|v| !v.is_null())
                && value_bool(brutal, &["enabled"]).is_none()
            {
                return true;
            }
            for keys in [
                &["upMbps", "up_mbps", "up-mbps", "up"][..],
                &["downMbps", "down_mbps", "down-mbps", "down"][..],
            ] {
                if keys.iter().any(|k| bobj.get(*k).is_some_and(|v| !v.is_null())) {
                    match value_i64(brutal, keys) {
                        Some(v) if (1..=100000).contains(&v) => {}
                        _ => return true,
                    }
                }
            }
        }
        // Two non-empty option spellings that differ conflict
        // (render errors); identical copies are one shape.
        let canon = {
            let (proto, padding, max_conn, min_streams, max_streams) =
                multiplex_opts_from(raw);
            let (bon, bup, bdown) = multiplex_brutal_from(raw);
            format!("{proto:?}|{padding:?}|{max_conn:?}|{min_streams:?}|{max_streams:?}|{bon:?}|{bup:?}|{bdown:?}")
        };
        if canon != "None|None|None|None|None|None|None|None" {
            match &seen_opts {
                Some(prev) if *prev != canon => return true,
                _ => seen_opts = Some(canon),
            }
        }
    }
    false
}

fn multiplex_opts_from(
    opts: &Value,
) -> (Option<String>, Option<bool>, Option<i64>, Option<i64>, Option<i64>) {
    (
        value_str(opts, &["protocol"]).map(|v| v.trim().to_ascii_lowercase()),
        value_bool(opts, &["padding"]),
        value_i64(opts, &["maxConnections", "max-connections", "max_connections"]),
        value_i64(opts, &["minStreams", "min-streams", "min_streams"]),
        value_i64(opts, &["maxStreams", "max-streams", "max_streams"]),
    )
}

fn multiplex_brutal_from(opts: &Value) -> (Option<bool>, Option<i64>, Option<i64>) {
    let Some(brutal) = opts
        .get("brutal")
        .or_else(|| opts.get("brutal-opts"))
        .or_else(|| opts.get("brutal_opts"))
    else {
        return (None, None, None);
    };
    (
        value_bool(brutal, &["enabled"]),
        value_i64(brutal, &["upMbps", "up_mbps", "up-mbps", "up"]),
        value_i64(brutal, &["downMbps", "down_mbps", "down-mbps", "down"]),
    )
}

/// Option objects in priority order: multiplexOpts spellings,
/// then the multiplex/smux object forms.
fn multiplex_option_objects(node: &ShareNode) -> Vec<&Value> {
    ["multiplexOpts", "multiplex-opts", "multiplex_opts", "multiplex", "smux"]
        .iter()
        .filter_map(|k| node.settings.get(k))
        .filter(|v| v.as_object().is_some_and(|o| !o.is_empty()))
        .collect()
}

/// Multiplex (smux) options, whichever spelling stored them
/// (multiplexOpts or the multiplex/smux object form):
/// (protocol, padding, max-connections, min-streams, max-streams).
pub(crate) fn node_multiplex_opts(
    node: &ShareNode,
) -> (Option<String>, Option<bool>, Option<i64>, Option<i64>, Option<i64>) {
    for opts in multiplex_option_objects(node) {
        let parsed = multiplex_opts_from(opts);
        if parsed != (None, None, None, None, None) {
            return parsed;
        }
    }
    (None, None, None, None, None)
}

/// Multiplex brutal options: (enabled, up_mbps, down_mbps).
pub(crate) fn node_multiplex_brutal(
    node: &ShareNode,
) -> (Option<bool>, Option<i64>, Option<i64>) {
    for opts in multiplex_option_objects(node) {
        let parsed = multiplex_brutal_from(opts);
        if parsed != (None, None, None) {
            return parsed;
        }
    }
    (None, None, None)
}

/// Naive extra headers from whichever alias stored them
/// (`extraHeaders` / clash `extra-headers` / sing-box
/// `extra_headers`); only a non-empty object counts.
pub(crate) const NAIVE_EXTRA_HEADERS_KEYS: &[&str] =
    &["extraHeaders", "extra-headers", "extra_headers"];

/// Naive extra headers that must not be handed out as stored:
/// aliases naming different header maps, a non-object form
/// (`"X-Test: 1"`, `[...]`, `123`), a non-string value, an
/// invalid/duplicate (case-insensitive) header name, or a
/// value with CR/LF/NUL / over the render cap. Mirrors
/// render.rs `naive_extra_headers` + `validate_header_map`, so
/// subscription/share skip exactly what save/render reject
/// instead of first-alias-wins or splicing garbage into the
/// client profile. Empty spellings (`{}`, `""`, `[]`, null)
/// shadow nothing.
pub(crate) fn naive_extra_headers_invalid(node: &ShareNode) -> bool {
    let mut found: Option<Vec<(String, String)>> = None;
    for key in NAIVE_EXTRA_HEADERS_KEYS {
        let Some(value) = node.settings.get(key) else {
            continue;
        };
        if value.is_null()
            || value.as_str().is_some_and(|t| t.trim().is_empty())
            || value.as_array().is_some_and(|a| a.is_empty())
        {
            continue;
        }
        let Some(map) = value.as_object() else {
            return true;
        };
        if map.is_empty() {
            continue;
        }
        if map.len() > 32 {
            return true;
        }
        let mut entries: Vec<(String, String)> = Vec::new();
        for (k, v) in map {
            let name = k.trim();
            let token = !name.is_empty()
                && name.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+'
                                | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                        )
                });
            if !token {
                return true;
            }
            let Some(val) = v.as_str() else {
                return true;
            };
            if val.contains(['\r', '\n', '\0']) || val.len() > 4096 {
                return true;
            }
            if entries
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name))
            {
                return true;
            }
            entries.push((name.to_string(), val.to_string()));
        }
        entries.sort_by(|a, b| {
            a.0.to_ascii_lowercase()
                .cmp(&b.0.to_ascii_lowercase())
                .then_with(|| a.1.cmp(&b.1))
        });
        match &found {
            None => found = Some(entries),
            Some(prev) if *prev != entries => return true,
            _ => {}
        }
    }
    false
}

pub(crate) fn naive_extra_headers(node: &ShareNode) -> Option<&Value> {
    NAIVE_EXTRA_HEADERS_KEYS
        .iter()
        .filter_map(|k| node.settings.get(k))
        .find(|v| v.as_object().is_some_and(|o| !o.is_empty()))
}

/// WireGuard allowed-ips from whichever alias stored them
/// (including Xray's `allowedIPs`, previously missing here, so
/// a split tunnel stored under that spelling silently widened
/// to the full tunnel in every subscription); defaults to the
/// dual-stack full tunnel only when no alias is stored at all.
/// Bare IPs gain their host prefix and stray spaces are
/// normalised (`10.0.0.1`, `10.0.0.0 / 8`): mihomo/sing-box
/// parse allowed-ips as prefixes and reject the bare/spaced
/// forms wholesale. Unparseable entries pass through trimmed so
/// `wg_allowed_ips_invalid` / the renderers can skip the node.
pub(crate) fn wg_allowed_ips(node: &ShareNode) -> Vec<String> {
    let allowed = value_str_list(&node.settings, WG_ALLOWED_IPS_KEYS);
    if allowed.is_empty() {
        vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
    } else {
        allowed
            .iter()
            .flat_map(|a| a.split(','))
            .map(|a| a.trim())
            .filter(|a| !a.is_empty())
            .map(|a| wg_cidr(a).unwrap_or_else(|| a.to_string()))
            .collect()
    }
}

/// A stored allowed-ips value that must not silently become
/// the full-tunnel default or lose entries: present but empty
/// (`[]`, `[""]`, `" , "`), a non-list/non-string (`123`,
/// `{...}`), non-string entries mixed into the list
/// (`["10.0.0.0/8", 123]`), or aliases that disagree. Absent
/// entirely is the documented full-tunnel default and is fine.
pub(crate) fn wg_allowed_ips_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<Vec<String>> = None;
    for key in WG_ALLOWED_IPS_KEYS {
        match node.settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                let mut list: Vec<String> = Vec::new();
                for item in items {
                    match item.as_str() {
                        Some(v) if !v.trim().is_empty() => {
                            for part in v.split(',') {
                                let part = part.trim();
                                if !part.is_empty() {
                                    list.push(
                                        wg_cidr(part)
                                            .unwrap_or_else(|| part.to_string()),
                                    );
                                }
                            }
                        }
                        _ => return true,
                    }
                }
                if list.is_empty() {
                    return true;
                }
                list.sort();
                list.dedup();
                match &seen {
                    Some(prev) if *prev != list => return true,
                    _ => seen = Some(list),
                }
            }
            Some(Value::String(v)) => {
                let mut list: Vec<String> = v
                    .split(',')
                    .map(|x| x.trim())
                    .filter(|x| !x.is_empty())
                    .map(|x| wg_cidr(x).unwrap_or_else(|| x.to_string()))
                    .collect();
                if list.is_empty() {
                    return true;
                }
                list.sort();
                list.dedup();
                match &seen {
                    Some(prev) if *prev != list => return true,
                    _ => seen = Some(list),
                }
            }
            Some(_) => return true,
        }
    }
    false
}

/// WireGuard DNS servers: the stored form may be a list
/// (clash/sing-box) or a comma-separated string; both survive.
pub(crate) const WG_DNS_KEYS: &[&str] = &[
    "dns",
    "dnsServers",
    "dns-servers",
    "dns_servers",
    "dns-server",
    "dnsServer",
];

/// A stored WG DNS value that must not silently lose entries or
/// fall back to no DNS: present but empty (`[]`, `[""]`, `" , "`),
/// a non-list/non-string (`123`, `{...}`), non-string entries,
/// aliases that disagree, more than the render cap (8), or a
/// non-IP entry. Absent entirely is fine (no DNS override).
/// Mirrors render.rs `wg_aliased_list` validation.
pub(crate) fn wg_dns_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<Vec<String>> = None;
    for key in WG_DNS_KEYS {
        let list: Vec<String> = match node.settings.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::Array(items)) => {
                let mut out = Vec::new();
                for item in items {
                    match item.as_str() {
                        Some(v) if !v.trim().is_empty() => {
                            out.extend(
                                v.split(',')
                                    .map(|x| x.trim().to_string())
                                    .filter(|x| !x.is_empty()),
                            );
                        }
                        _ => return true,
                    }
                }
                out
            }
            Some(Value::String(v)) => v
                .split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect(),
            Some(_) => return true,
        };
        if list.is_empty() || list.len() > 8 {
            return true;
        }
        if list
            .iter()
            .any(|d| d.parse::<std::net::IpAddr>().is_err())
        {
            return true;
        }
        let mut sorted = list.clone();
        sorted.sort();
        sorted.dedup();
        match &seen {
            Some(prev) if *prev != sorted => return true,
            _ => seen = Some(sorted),
        }
    }
    false
}

pub(crate) fn wg_dns_list(node: &ShareNode) -> Vec<String> {
    // Array entries may themselves be comma lists (the form
    // wg_dns_invalid and render's wg_aliased_list accept):
    // value_str_list kept "1.1.1.1,8.8.8.8" as one entry, which
    // then failed the subscription IP check and skipped the
    // whole node. Split, trim and dedupe like the validators.
    let mut out: Vec<String> = Vec::new();
    for entry in value_str_list(&node.settings, WG_DNS_KEYS) {
        for part in entry.split(',') {
            let part = part.trim();
            if !part.is_empty() && !out.iter().any(|v| v == part) {
                out.push(part.to_string());
            }
        }
    }
    out
}

/// AnyTLS idle-session knobs only when explicitly stored (the
/// defaults are implicit and need no spelling in formats that
/// cannot express them).
pub(crate) fn anytls_idle_explicit(settings: &Value) -> Option<(i64, i64, i64)> {
    const KEYS: &[&str] = &[
        "idleSessionCheckInterval",
        "idle-session-check-interval",
        "idle_session_check_interval",
        "idleSessionTimeout",
        "idle-session-timeout",
        "idle_session_timeout",
        "minIdleSession",
        "min-idle-session",
        "min_idle_session",
    ];
    if KEYS.iter().any(|k| settings.get(k).is_some_and(|v| !v.is_null())) {
        Some(anytls_idle_session(settings))
    } else {
        None
    }
}

/// Mieru traffic pattern in the base64 protobuf string form
/// share links / mihomo / Loon carry. The stored form may be
/// that string or the official object form; the object is
/// encoded here (field numbers mirror the appctl
/// TrafficPattern message) instead of being dropped.
/// `None` = no pattern stored; `Some(None)` = a pattern is
/// stored but cannot be encoded (unknown/invalid fields), so
/// callers skip the node rather than emit it pattern-less.
pub(crate) fn mieru_traffic_pattern_string(
    settings: &Value,
) -> Option<Option<String>> {
    // Every non-empty spelling must describe the same pattern:
    // first-wins emitted one alias while render/precheck
    // rejected the row for the conflicting other spelling.
    // A conflict (or an unencodable spelling) is `Some(None)`
    // so callers skip the node instead of emitting it with
    // whichever pattern happened to be read first.
    let mut found: Option<String> = None;
    for key in ["trafficPattern", "traffic-pattern", "traffic_pattern"] {
        let encoded = match settings.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let t = t.trim();
                if t.is_empty() {
                    continue;
                }
                t.to_string()
            }
            Some(Value::Object(obj)) => {
                if obj.is_empty() {
                    continue;
                }
                match encode_traffic_pattern_object(obj) {
                    Some(s) => s,
                    None => return Some(None),
                }
            }
            Some(_) => return Some(None),
        };
        match &found {
            None => found = Some(encoded),
            Some(prev) if *prev != encoded => return Some(None),
            _ => {}
        }
    }
    found.map(Some)
}


/// Normalize snake/kebab aliases inside a Mieru trafficPattern
/// object to the canonical camelCase mita spellings, so a pattern
/// stored by another layer is not rejected/dropped for its
/// spelling. Unknown keys pass through (callers reject them).
fn normalize_traffic_pattern_aliases(
    obj: &serde_json::Map<String, Value>,
) -> Option<serde_json::Map<String, Value>> {
    fn canon(key: &str) -> &str {
        match key {
            "unlock_all" | "unlock-all" => "unlockAll",
            "tcp_fragment" | "tcp-fragment" => "tcpFragment",
            "low_entropy" | "low-entropy" => "lowEntropy",
            "max_sleep_ms" | "max-sleep-ms" => "maxSleepMs",
            "min_len" | "min-len" => "minLen",
            "max_len" | "max-len" => "maxLen",
            "max_fragments" | "max-fragments" => "maxFragments",
            "apply_to_all_udp_packet" | "apply-to-all-udp-packet" => {
                "applyToAllUDPPacket"
            }
            "custom_hex_strings" | "custom-hex-strings" => "customHexStrings",
            "max_middle_padding_len" | "max-middle-padding-len" => {
                "maxMiddlePaddingLen"
            }
            "max_end_padding_len" | "max-end-padding-len" => "maxEndPaddingLen",
            "mask_rotation" | "mask-rotation" => "maskRotation",
            other => other,
        }
    }
    // Conflicting spellings of one field are unencodable
    // (`None` -> caller skips the node), never last-wins by
    // map iteration order. A null spelling is unset.
    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        let v = match v {
            Value::Object(sub) => {
                Value::Object(normalize_traffic_pattern_aliases(sub)?)
            }
            other => other.clone(),
        };
        let key = canon(k);
        match out.get(key) {
            None => {
                out.insert(key.to_string(), v);
            }
            Some(prev) if *prev != v => return None,
            _ => {}
        }
    }
    Some(out)
}

fn encode_traffic_pattern_object(
    obj: &serde_json::Map<String, Value>,
) -> Option<String> {
    let normalized = normalize_traffic_pattern_aliases(obj)?;
    let obj = &normalized;
    fn varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }
    fn tag(out: &mut Vec<u8>, field: u64, wire: u64) {
        varint(out, (field << 3) | wire);
    }
    fn int_field(
        out: &mut Vec<u8>,
        obj: &serde_json::Map<String, Value>,
        key: &str,
        field: u64,
    ) -> Option<()> {
        match obj.get(key) {
            None | Some(Value::Null) => Some(()),
            Some(v) => {
                let n = v.as_i64()?;
                tag(out, field, 0);
                // int32: sign-extend negatives like protobuf does.
                varint(out, n as i32 as i64 as u64);
                Some(())
            }
        }
    }
    fn bool_field(
        out: &mut Vec<u8>,
        obj: &serde_json::Map<String, Value>,
        key: &str,
        field: u64,
    ) -> Option<()> {
        match obj.get(key) {
            None | Some(Value::Null) => Some(()),
            Some(Value::Bool(b)) => {
                tag(out, field, 0);
                varint(out, u64::from(*b));
                Some(())
            }
            Some(_) => None,
        }
    }
    fn enum_field(
        out: &mut Vec<u8>,
        obj: &serde_json::Map<String, Value>,
        key: &str,
        field: u64,
        table: &[(&str, u64)],
    ) -> Option<()> {
        match obj.get(key) {
            None | Some(Value::Null) => Some(()),
            Some(Value::String(t)) => {
                let v = table.iter().find(|(name, _)| *name == t.trim())?.1;
                tag(out, field, 0);
                varint(out, v);
                Some(())
            }
            Some(_) => None,
        }
    }
    fn sub<'a>(
        obj: &'a serde_json::Map<String, Value>,
        key: &str,
        allowed: &[&str],
    ) -> Option<Option<&'a serde_json::Map<String, Value>>> {
        match obj.get(key) {
            None | Some(Value::Null) => Some(None),
            Some(Value::Object(m)) => {
                if m.keys().any(|k| !allowed.contains(&k.as_str())) {
                    None
                } else {
                    Some(Some(m))
                }
            }
            Some(_) => None,
        }
    }
    fn message(out: &mut Vec<u8>, field: u64, body: &[u8]) {
        tag(out, field, 2);
        varint(out, body.len() as u64);
        out.extend_from_slice(body);
    }

    if obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "seed" | "unlockAll" | "tcpFragment" | "nonce" | "padding" | "lowEntropy"
        )
    }) {
        return None;
    }
    let mut out = Vec::new();
    int_field(&mut out, obj, "seed", 1)?;
    bool_field(&mut out, obj, "unlockAll", 2)?;
    if let Some(m) = sub(
        obj,
        "tcpFragment",
        &["enable", "maxSleepMs", "target", "minLen", "maxLen", "maxFragments"],
    )? {
        let mut body = Vec::new();
        bool_field(&mut body, m, "enable", 1)?;
        int_field(&mut body, m, "maxSleepMs", 2)?;
        enum_field(
            &mut body,
            m,
            "target",
            3,
            &[
                ("TCP_FRAGMENT_TARGET_SESSION", 0),
                ("TCP_FRAGMENT_TARGET_FIRST_WRITE", 1),
            ],
        )?;
        int_field(&mut body, m, "minLen", 4)?;
        int_field(&mut body, m, "maxLen", 5)?;
        int_field(&mut body, m, "maxFragments", 6)?;
        message(&mut out, 3, &body);
    }
    if let Some(m) = sub(
        obj,
        "nonce",
        &["type", "applyToAllUDPPacket", "minLen", "maxLen", "customHexStrings"],
    )? {
        let mut body = Vec::new();
        enum_field(
            &mut body,
            m,
            "type",
            1,
            &[
                ("NONCE_TYPE_RANDOM", 0),
                ("NONCE_TYPE_PRINTABLE", 1),
                ("NONCE_TYPE_PRINTABLE_SUBSET", 2),
                ("NONCE_TYPE_FIXED", 3),
            ],
        )?;
        bool_field(&mut body, m, "applyToAllUDPPacket", 2)?;
        int_field(&mut body, m, "minLen", 3)?;
        int_field(&mut body, m, "maxLen", 4)?;
        match m.get("customHexStrings") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    let t = item.as_str()?;
                    tag(&mut body, 5, 2);
                    varint(&mut body, t.len() as u64);
                    body.extend_from_slice(t.as_bytes());
                }
            }
            Some(_) => return None,
        }
        message(&mut out, 4, &body);
    }
    if let Some(m) = sub(obj, "padding", &["maxMiddlePaddingLen", "maxEndPaddingLen"])? {
        let mut body = Vec::new();
        int_field(&mut body, m, "maxMiddlePaddingLen", 1)?;
        int_field(&mut body, m, "maxEndPaddingLen", 2)?;
        message(&mut out, 5, &body);
    }
    if let Some(m) = sub(obj, "lowEntropy", &["mode", "maskRotation"])? {
        let mut body = Vec::new();
        enum_field(
            &mut body,
            m,
            "mode",
            1,
            &[
                ("LOW_ENTROPY_MODE_OFF", 0),
                ("LOW_ENTROPY_MODE_32", 1),
                ("LOW_ENTROPY_MODE_40", 2),
                ("LOW_ENTROPY_MODE_48", 3),
                ("LOW_ENTROPY_MODE_56", 4),
            ],
        )?;
        match m.get("maskRotation") {
            None | Some(Value::Null) => {}
            Some(Value::String(t)) => {
                let t = t.trim();
                let v = if t == "LOW_ENTROPY_MASK_NO_ROTATION" {
                    0
                } else if let Some(n) = t
                    .strip_prefix("LOW_ENTROPY_MASK_ROTATE_RIGHT_")
                    .and_then(|n| n.parse::<u64>().ok())
                    .filter(|n| (1..=15).contains(n))
                {
                    n
                } else if let Some(n) = t
                    .strip_prefix("LOW_ENTROPY_MASK_ROTATE_LEFT_")
                    .and_then(|n| n.parse::<u64>().ok())
                    .filter(|n| (1..=15).contains(n))
                {
                    16 * n
                } else {
                    return None;
                };
                tag(&mut body, 2, 0);
                varint(&mut body, v);
            }
            Some(_) => return None,
        }
        message(&mut out, 6, &body);
    }
    Some(general_purpose::STANDARD.encode(out))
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

/// Congestion-control spellings, the one table every layer
/// reads (render `CONGESTION_KEYS` aliases this, subscription
/// TUIC/Naive arms read it directly): canonical
/// `congestionControl`, sing-box `congestion_control` (TUIC) /
/// `quic_congestion_control` (Naive), mihomo
/// `congestion-controller`, Surge `congestion-control`, and
/// the camelCase `quicCongestionControl` /
/// `congestionController` forms importers store. A narrower
/// per-layer table silently dropped a TUIC node stored under
/// `quicCongestionControl` in subscriptions while render
/// honoured it.
pub(crate) const TUIC_CONGESTION_KEYS: &[&str] = &[
    "congestionControl", "congestion_control", "congestion-control",
    "congestion", "congestion-controller", "congestion_controller",
    "congestionController", "quicCongestionControl",
    "quic_congestion_control", "quic-congestion-control",
];
pub(crate) const TUIC_UDP_RELAY_KEYS: &[&str] =
    &["udpRelayMode", "udp_relay_mode", "udp-relay-mode"];
pub(crate) const TUIC_HEARTBEAT_KEYS: &[&str] =
    &["heartbeat", "heartbeat-interval", "heartbeat_interval", "heartbeatInterval"];
pub(crate) const TUIC_AUTH_TIMEOUT_KEYS: &[&str] =
    &["authTimeout", "auth_timeout", "auth-timeout"];

pub(crate) fn node_zero_rtt(node: &ShareNode) -> Option<bool> {
    value_bool(
        &node.settings,
        &[
            "zeroRtt",
            "zero_rtt",
            "zero-rtt",
            "zeroRttHandshake",
            "zero_rtt_handshake",
            "zero-rtt-handshake",
            "reduceRtt",
            "reduce-rtt",
            "reduce_rtt",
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

/// gRPC `:authority` (`transport.authority`, also stored as
/// `grpcAuthority` by the form / Xray dialect — previously
/// unread here, so the authority was silently dropped from
/// every subscription and share link, and the clash/sing-box
/// skip gates never saw it).
pub(crate) fn transport_authority(node: &ShareNode) -> &str {
    value_str(&node.transport, GRPC_AUTHORITY_KEYS)
        .unwrap_or("")
        .trim()
}

/// gRPC multi-mode (`transport.multiMode`, Xray `multiMode`).
pub(crate) fn transport_multi_mode(node: &ShareNode) -> bool {
    value_bool(&node.transport, GRPC_MULTI_MODE_KEYS).unwrap_or(false)
}

/// Stored gRPC authority/multi-mode that cannot be honoured as
/// written: a non-string authority, authority aliases that
/// disagree, or a multi-mode value that is present but
/// unparsable (`"maybe"`, `2`) / aliases that disagree.
/// Previously all of these folded to "no authority, single
/// mode" and the node dialed with different gRPC parameters
/// than stored.
pub(crate) fn transport_grpc_opts_invalid(node: &ShareNode) -> bool {
    let mut seen_authority: Option<&str> = None;
    for key in GRPC_AUTHORITY_KEYS {
        match node.transport.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) => {
                let v = v.trim();
                if v.is_empty() {
                    continue;
                }
                match seen_authority {
                    Some(prev) if prev != v => return true,
                    _ => seen_authority = Some(v),
                }
            }
            Some(_) => return true,
        }
    }
    let mut seen_mode: Option<bool> = None;
    for key in GRPC_MULTI_MODE_KEYS {
        match node.transport.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) if v.trim().is_empty() => {}
            Some(v) => {
                let probe = json!({ "v": v.clone() });
                match value_bool(&probe, &["v"]) {
                    Some(b) => match seen_mode {
                        Some(prev) if prev != b => return true,
                        _ => seen_mode = Some(b),
                    },
                    None => return true,
                }
            }
        }
    }
    false
}

/// ECH alias keys in `security`, canonical first.
pub(crate) const ECH_KEYS: &[&str] = &["ech", "echOpts", "ech-opts", "ech_opts"];

/// One ECH alias object normalised to (enabled, config, query);
/// `None` when the stored form is malformed (not an object, an
/// unparsable `enabled`, a non-string config/query) instead of
/// folding to a default the node does not carry.
fn ech_alias_form(v: &Value) -> Option<(bool, String, String)> {
    if !v.is_object() {
        return None;
    }
    // Same enabled/enable contract as the other wrappers
    // (`wrapper_enabled`): conflicting spellings are malformed,
    // never first-wins.
    let enabled = wrapper_enabled(v).ok()?.unwrap_or(true);
    let config = match v.get("config") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(c)) => c.trim().to_string(),
        Some(Value::Array(items)) => {
            let mut parts: Vec<&str> = Vec::new();
            for item in items {
                parts.push(item.as_str()?.trim());
            }
            parts.retain(|c| !c.is_empty());
            if parts.len() > 1 {
                // Several distinct configs cannot collapse to one.
                return None;
            }
            parts.first().copied().unwrap_or("").to_string()
        }
        Some(_) => return None,
    };
    let query = match ["query_server_name", "queryServerName", "query-server-name"]
        .iter()
        .find_map(|k| v.get(k).filter(|x| !x.is_null()))
    {
        None => String::new(),
        Some(Value::String(q)) => q.trim().to_string(),
        Some(_) => return None,
    };
    Some((enabled, config, query))
}

/// ECH options from `security.ech` (sing-box form
/// `{enabled, config, query_server_name}`) or the clash
/// `security.echOpts` alias. Returns `(config, query_server_name)`
/// when ECH is enabled; config may be empty (DNS discovery via
/// the query name alone — a query-only ECH is still ECH and must
/// never be stripped by an arm that only checks the config).
/// Malformed or conflicting-alias forms return `None` here and
/// are named by `node_ech_invalid`, so callers skip the node.
pub(crate) fn node_ech(node: &ShareNode) -> Option<(String, String)> {
    let mut seen: Option<(bool, String, String)> = None;
    for key in ECH_KEYS {
        let Some(v) = node.security.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let form = ech_alias_form(v)?;
        match &seen {
            Some(prev) if *prev != form => return None,
            _ => seen = Some(form),
        }
    }
    let (enabled, config, query) = seen?;
    if !enabled {
        return None;
    }
    Some((config, query))
}

/// A stored ECH form no format can honour as written: malformed
/// (string/bool/number instead of the object, garbage `enabled`,
/// non-string config/query, several configs) or aliases that
/// disagree. `enabled: false` is a clean disable, not invalid.
pub(crate) fn node_ech_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<(bool, String, String)> = None;
    for key in ECH_KEYS {
        let Some(v) = node.security.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let Some(form) = ech_alias_form(v) else {
            return true;
        };
        match &seen {
            Some(prev) if *prev != form => return true,
            _ => seen = Some(form),
        }
    }
    false
}

/// Wrapper alias keys for restls / jls in `security`.
pub(crate) const RESTLS_KEYS: &[&str] =
    &["restls", "restlsOpts", "restls-opts", "restls_opts"];
pub(crate) const JLS_KEYS: &[&str] = &["jls", "jlsOpts", "jls-opts", "jls_opts"];

/// Enabled state of a wrapper object: `Some(true/false)` when a
/// parsable enabled/enable is stored, `None` when absent, and
/// `Err(())` when present but unparsable (garbage must not fold
/// to either on or off) or when the two spellings conflict
/// (`enabled: true` + `enable: false`): first-wins here while
/// the chain renderer treated any `false` as a clean disable
/// made subscriptions honour a wrapper the chain hop silently
/// stripped, so a conflict is malformed on both layers and
/// callers skip/reject instead of picking a side.
fn wrapper_enabled(v: &Value) -> Result<Option<bool>, ()> {
    let enabled = value_bool(v, &["enabled"]);
    let enable = value_bool(v, &["enable"]);
    match (enabled, enable) {
        (Some(a), Some(b)) if a != b => Err(()),
        (Some(a), _) => Ok(Some(a)),
        (_, Some(b)) => Ok(Some(b)),
        _ if v.get("enabled").is_none() && v.get("enable").is_none() => {
            Ok(None)
        }
        _ => Err(()),
    }
}

/// Import-side counterpart: when an imported wrapper object
/// carries conflicting enabled/enable spellings, keep both in
/// the stored object so the invalid checks above name it
/// instead of the importer silently picking the first.
fn preserve_wrapper_enabled_conflict(
    opts: &Value,
    map: &mut serde_json::Map<String, Value>,
) {
    if let (Some(a), Some(b)) = (
        value_bool(opts, &["enabled"]),
        value_bool(opts, &["enable"]),
    ) {
        if a != b {
            map.insert("enabled".into(), json!(a));
            map.insert("enable".into(), json!(b));
        }
    }
}

/// Restls wrapper (`security.restls`): (password, version hint).
/// `enabled: false` is a clean disable and returns `None`; an
/// empty/missing password or malformed form also returns `None`
/// here and is named by `node_restls_invalid` so callers skip
/// instead of dialing without the wrapper.
pub(crate) fn node_restls(node: &ShareNode) -> Option<(String, String)> {
    let r = RESTLS_KEYS
        .iter()
        .find_map(|k| node.security.get(k).filter(|v| !v.is_null()))?;
    if wrapper_enabled(r).ok()? == Some(false) {
        return None;
    }
    let password = value_str(r, &["password"])?.trim().to_string();
    if password.is_empty() {
        return None;
    }
    let hint = value_str(r, &["versionHint", "version-hint", "version_hint"])
        .unwrap_or("")
        .to_string();
    Some((password, hint))
}

/// A stored restls form that must skip rather than strip:
/// malformed (non-object, garbage `enabled`, non-string
/// version-hint/script), or enabled with an empty/missing/
/// non-string password. Disabled (`enabled: false`) is fine.
pub(crate) fn node_restls_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<&Value> = None;
    for key in RESTLS_KEYS {
        let Some(v) = node.security.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        match seen {
            Some(prev) if prev != v => return true,
            _ => seen = Some(v),
        }
    }
    let Some(r) = seen else { return false };
    if !r.is_object() {
        return true;
    }
    match wrapper_enabled(r) {
        Err(()) => return true,
        Ok(Some(false)) => return false,
        _ => {}
    }
    if value_str(r, &["password"]).is_none_or(|p| p.trim().is_empty()) {
        return true;
    }
    ["versionHint", "version-hint", "version_hint", "script"]
        .iter()
        .any(|k| matches!(r.get(k), Some(v) if !v.is_null() && !v.is_string()))
}

/// JLS wrapper (`security.jls`): (username, password), with the
/// same enabled/malformed contract as `node_restls`.
pub(crate) fn node_jls(node: &ShareNode) -> Option<(String, String)> {
    let j = JLS_KEYS
        .iter()
        .find_map(|k| node.security.get(k).filter(|v| !v.is_null()))?;
    if wrapper_enabled(j).ok()? == Some(false) {
        return None;
    }
    let password = value_str(j, &["password"])?.trim().to_string();
    if password.is_empty() {
        return None;
    }
    Some((
        value_str(j, &["username", "user"]).unwrap_or("").to_string(),
        password,
    ))
}

/// A stored jls form that must skip rather than strip (see
/// `node_restls_invalid`).
pub(crate) fn node_jls_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<&Value> = None;
    for key in JLS_KEYS {
        let Some(v) = node.security.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        match seen {
            Some(prev) if prev != v => return true,
            _ => seen = Some(v),
        }
    }
    let Some(j) = seen else { return false };
    if !j.is_object() {
        return true;
    }
    match wrapper_enabled(j) {
        Err(()) => return true,
        Ok(Some(false)) => return false,
        _ => {}
    }
    if value_str(j, &["password"]).is_none_or(|p| p.trim().is_empty()) {
        return true;
    }
    ["username", "user"]
        .iter()
        .any(|k| matches!(j.get(k), Some(v) if !v.is_null() && !v.is_string()))
}

/// Trojan-go SS layer alias keys in `settings`.
pub(crate) const TROJAN_SS_KEYS: &[&str] = &["ssOpts", "ss-opts", "ss_opts"];

fn trojan_ss_raw(node: &ShareNode) -> Option<&Value> {
    TROJAN_SS_KEYS
        .iter()
        .find_map(|k| node.settings.get(k).filter(|v| !v.is_null()))
}

/// Trojan-go SS layer (`settings.ssOpts`, aliases `ss-opts` /
/// `ss_opts`): (method, password) when enabled. Formats without
/// an equivalent must skip the node. An empty password or
/// malformed form returns `None` here and is named by
/// `node_trojan_ss_invalid`.
pub(crate) fn node_trojan_ss(node: &ShareNode) -> Option<(String, String)> {
    if node.protocol != "trojan" {
        return None;
    }
    let ss = trojan_ss_raw(node)?;
    if wrapper_enabled(ss).ok()? == Some(false) {
        return None;
    }
    let password = value_str(ss, &["password"])?.trim().to_string();
    if password.is_empty() {
        return None;
    }
    Some((
        value_str(ss, &["method", "cipher"]).unwrap_or("aes-128-gcm").to_string(),
        password,
    ))
}

/// A stored trojan ss-opts form that must skip rather than
/// strip: malformed, enabled with an empty/missing password, a
/// non-string method, conflicting aliases, or the layer stored
/// on a non-trojan protocol (no format emits it there).
pub(crate) fn node_trojan_ss_invalid(node: &ShareNode) -> bool {
    let mut seen: Option<&Value> = None;
    for key in TROJAN_SS_KEYS {
        let Some(v) = node.settings.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        match seen {
            Some(prev) if prev != v => return true,
            _ => seen = Some(v),
        }
    }
    let Some(ss) = seen else { return false };
    if !ss.is_object() {
        return true;
    }
    match wrapper_enabled(ss) {
        Err(()) => return true,
        Ok(Some(false)) => return false,
        _ => {}
    }
    if node.protocol != "trojan" {
        return true;
    }
    if value_str(ss, &["password"]).is_none_or(|p| p.trim().is_empty()) {
        return true;
    }
    ["method", "cipher"]
        .iter()
        .any(|k| matches!(ss.get(k), Some(v) if !v.is_null() && !v.is_string()))
}

/// Why the stored security layer (unknown `security.type`, a
/// tls/reality layer on a protocol/format arm that does not emit
/// that field, ECH on an arm with no ech spelling, or a
/// malformed restls/jls/trojan-ss wrapper) cannot be expressed
/// in `format`, if so. One gate for every renderer and the
/// share URI so a layer is never silently stripped to plain:
/// the caller skips the node (with a comment where the format
/// has one). `format` is one of mihomo / stash / sing-box /
/// surge / loon / qx / share.
pub(crate) fn security_layer_skip_reason(
    node: &ShareNode,
    format: &str,
) -> Option<String> {
    let label = match format {
        "mihomo" => "mihomo",
        "stash" => "Stash",
        "sing-box" => "sing-box",
        "surge" => "Surge",
        "loon" => "Loon",
        "qx" => "Quantumult X",
        _ => "a share URI",
    };
    // Malformed wrappers first: they are invalid in every format,
    // including the ones that would otherwise emit them.
    if node_restls_invalid(node) {
        return Some(format!(
            "restls form invalid or password empty cannot be expressed in {label}"
        ));
    }
    if node_jls_invalid(node) {
        return Some(format!(
            "jls form invalid or password empty cannot be expressed in {label}"
        ));
    }
    if node_trojan_ss_invalid(node) {
        return Some(format!(
            "trojan ss-opts form invalid or password empty cannot be expressed in {label}"
        ));
    }
    if node_ech_invalid(node) {
        return Some(format!(
            "ECH form invalid or conflicting cannot be expressed in {label}"
        ));
    }
    // Unknown security.type (including a non-string type, which
    // the plain reader folds to "none"): no arm emits it.
    let sec = match node.security.get("type") {
        None | Some(Value::Null) => "none".to_string(),
        Some(Value::String(t)) => {
            let t = t.trim().to_ascii_lowercase();
            if t.is_empty() { "none".to_string() } else { t }
        }
        Some(_) => {
            return Some(format!(
                "security type invalid cannot be expressed in {label}"
            ));
        }
    };
    if !matches!(sec.as_str(), "none" | "tls" | "reality" | "shadowtls") {
        return Some(format!(
            "security type {} cannot be expressed in {label}",
            sec.chars().take(32).collect::<String>()
        ));
    }
    let proto = node.protocol.as_str();
    if sec == "reality" {
        // Reality rides only the vless/vmess/trojan TLS layer.
        // QUIC (hy2/tuic), anytls/naive (own TLS), socks/http
        // (plain TLS only) and ss/snell/mieru/wireguard have no
        // reality field in any format; Surge/QX additionally
        // have no vmess/trojan reality spelling.
        let ok = match proto {
            "vless" => true,
            "vmess" | "trojan" => !matches!(format, "surge" | "qx"),
            _ => false,
        };
        if !ok {
            return Some(format!(
                "{proto} reality cannot be expressed in {label}"
            ));
        }
    }
    if sec == "tls" {
        // ss/snell/mieru/wireguard have no tls field anywhere
        // (snell obfs-tls is a settings mode, not this layer);
        // Loon socks has no TLS form.
        let ok = !matches!(proto, "shadowsocks" | "snell" | "mieru" | "wireguard")
            && !(format == "loon" && proto == "socks");
        if !ok {
            return Some(format!(
                "{proto} tls cannot be expressed in {label}"
            ));
        }
    }
    // ECH: `node_ech().is_some()` is the gate — a query-only ECH
    // (empty config, query name set) is still ECH. Arms with no
    // ech spelling skip; the share URI carries only the config,
    // so a query name (with or without a config) cannot ride it.
    if let Some((config, query)) = node_ech(node) {
        let tls_layer = matches!(sec.as_str(), "tls" | "reality");
        let ok = match format {
            "mihomo" => match proto {
                "vless" | "vmess" => tls_layer,
                "trojan" | "hysteria2" | "tuic" | "anytls" => true,
                "socks" | "http" => sec == "tls",
                _ => false,
            },
            "stash" => match proto {
                "vless" | "vmess" => tls_layer,
                "trojan" | "hysteria2" | "tuic" | "anytls" | "naive" => true,
                _ => false,
            },
            "sing-box" => match proto {
                "vless" | "vmess" => tls_layer,
                "trojan" | "hysteria2" | "tuic" | "anytls" | "naive" => true,
                "http" => sec == "tls",
                _ => false,
            },
            "share" => {
                if config.is_empty() || !query.is_empty() {
                    false
                } else {
                    match proto {
                        "vless" | "vmess" => tls_layer,
                        "trojan" | "hysteria2" | "tuic" | "anytls" | "naive" => {
                            true
                        }
                        "socks" | "http" => sec == "tls",
                        _ => false,
                    }
                }
            }
            // Surge carries `ech-config=<ECHConfigList>` on
            // every TLS/QUIC proxy (not REALITY, which Surge
            // forbids combining it with); it never does DNS
            // discovery, so a query-only ECH (no config) still
            // skips there. Loon/QX have no ECH spelling.
            "surge" => {
                if config.is_empty() || sec == "reality" {
                    false
                } else {
                    match proto {
                        "vless" | "vmess" => sec == "tls",
                        "trojan" | "hysteria2" | "tuic" | "anytls" => true,
                        "socks" | "http" => sec == "tls",
                        _ => false,
                    }
                }
            }
            _ => false,
        };
        if !ok {
            return Some(format!("{proto} ECH cannot be expressed in {label}"));
        }
    }
    None
}

/// Why the node's effective credential is empty, if so: a
/// vless/vmess/tuic node with no uuid or a trojan/ss/anytls/
/// hy2/snell/mieru/naive node with no password cannot connect
/// and must skip instead of emitting a credential-less entry.
/// socks/http without authentication are legitimate and pass.
/// SS-2022 additionally needs the inbound PSK half of its
/// `serverPSK:userPSK` form.
pub(crate) fn empty_credential_reason(
    node: &ShareNode,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
) -> Option<String> {
    match node.protocol.as_str() {
        "vless" | "vmess" => {
            if effective_uuid(node, uuid_override).trim().is_empty() {
                return Some(format!("{} uuid empty", node.protocol));
            }
        }
        "tuic" => {
            // Token-only TUIC (v4) is a real credential in the
            // clash-family forms; formats with no token spelling
            // (sing-box, share URI, text) skip it in their own
            // gates. Neither uuid nor token cannot connect.
            if effective_uuid(node, uuid_override).trim().is_empty()
                && value_str(&node.settings, &["token"])
                    .is_none_or(|t| t.trim().is_empty())
            {
                return Some("tuic uuid empty".to_string());
            }
        }
        "trojan" | "shadowsocks" | "anytls" | "hysteria2" | "snell" | "mieru"
        | "naive" => {
            if effective_client_password(node, pwd_override)
                .trim()
                .is_empty()
            {
                return Some(format!("{} password empty", node.protocol));
            }
            if node.protocol == "shadowsocks"
                && crate::kernel::ss2022_key_len(&node_ss_method(node)).is_some()
                && node
                    .settings
                    .get("password")
                    .and_then(|v| v.as_str())
                    .is_none_or(|p| p.trim().is_empty())
            {
                return Some("shadowsocks password empty".to_string());
            }
        }
        "socks" | "http" => {
            // Remote node with a password but no username: the
            // password alone cannot authenticate, and inventing
            // "admin" (the old fill) dialed with wrong creds.
            if node_is_remote(node)
                && value_str(&node.settings, &["username", "user"])
                    .is_none_or(|u| u.trim().is_empty())
                && value_str(&node.settings, &["password"])
                    .is_some_and(|p| !p.trim().is_empty())
            {
                return Some(format!("{} username empty", node.protocol));
            }
        }
        _ => {}
    }
    // naive/mieru always authenticate with username+password; a
    // remote node missing the username cannot connect (native
    // nodes fall back to the admin/override label).
    if matches!(node.protocol.as_str(), "naive" | "mieru")
        && node_is_remote(node)
        && value_str(&node.settings, &["username", "user"])
            .is_none_or(|u| u.trim().is_empty())
    {
        return Some(format!("{} username empty", node.protocol));
    }
    None
}

/// Orphan multiplexOpts on an external shadowsocks node: opts
/// stored without `multiplex: true` describe a smux shape the
/// upstream dials with, but no renderer hands orphan opts out,
/// so emitting the node plain would silently change its shape.
/// External ss nodes skip (with a comment / import warning);
/// a native inbound's orphan opts are the operator's own
/// residue and stay ignored, as before.
pub(crate) fn ss_orphan_multiplex_opts(node: &ShareNode) -> bool {
    if node.protocol != "shadowsocks" || !node_is_remote(node) {
        return false;
    }
    if node_multiplex_enabled(node) == Some(true) {
        return false;
    }
    ["multiplexOpts", "multiplex-opts", "multiplex_opts"]
        .iter()
        .any(|k| {
            node.settings
                .get(k)
                .is_some_and(|v| v.as_object().is_some_and(|o| !o.is_empty()))
        })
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

/// One WireGuard tunnel address as a validated CIDR: a bare IP
/// gains its host prefix (/32 or /128); a CIDR must parse as an
/// IP plus an in-range prefix length. Hostnames, out-of-range
/// prefixes ("10.0.0.2/33") and garbage are `None`, never handed
/// to a client as an address it will reject wholesale.
pub(crate) fn wg_cidr(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    match raw.split_once('/') {
        Some((ip, prefix)) => {
            let ip: std::net::IpAddr = ip.trim().parse().ok()?;
            let prefix: u32 = prefix.trim().parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            (prefix <= max).then(|| format!("{ip}/{prefix}"))
        }
        None => {
            let ip: std::net::IpAddr = raw.parse().ok()?;
            Some(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
        }
    }
}

/// WireGuard client tunnel addresses: `peerAddress` (the client
/// tunnel address) first; the `address`/`localAddress` list an
/// importer stored only for external/remote nodes, where it is
/// the client side. On a native inbound `address` is the SERVER
/// tunnel address and must never be handed out as the client's
/// (a custom server address like 172.16.0.1/24 is not a client
/// address just because it is not the default).
pub(crate) fn wg_client_addresses(node: &ShareNode) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        // A comma-separated dual-stack value
        // ("10.0.0.2/32,fd00::2/128") is two addresses, not one.
        for part in raw.split(',') {
            if let Some(cidr) = wg_cidr(part) {
                if !out.contains(&cidr) {
                    out.push(cidr);
                }
            }
        }
    };
    // peerAddress may also be stored as a list by an importer.
    for peer in value_str_list(
        &node.settings,
        &["peerAddress", "peer-address", "peer_address"],
    ) {
        push(&peer);
    }
    if node_is_remote(node) {
        for addr in value_str_list(&node.settings, &["address", "localAddress", "addresses"]) {
            push(&addr);
        }
    }
    if out.is_empty() {
        out.push("10.0.0.2/32".into());
    }
    out
}

/// WireGuard pre-shared key from whichever alias stored it, so
/// every format reads the same key instead of each renderer
/// knowing a different subset of spellings.
#[allow(dead_code)] // for subscription renderers to adopt
pub(crate) fn wg_preshared_key(node: &ShareNode) -> &str {
    value_str(
        &node.settings,
        &[
            "preSharedKey",
            "presharedKey",
            "peerPreSharedKey",
            "pre-shared-key",
            "preshared-key",
            "peer-pre-shared-key",
            "presharedkey",
            "pre_shared_key",
            "psk",
        ],
    )
    .unwrap_or("")
}

/// WireGuard persistent keepalive (seconds) from whichever alias
/// stored it. Non-positive values are absent, not a keepalive.
#[allow(dead_code)] // for subscription renderers to adopt
pub(crate) fn wg_keepalive(node: &ShareNode) -> Option<i64> {
    value_i64(
        &node.settings,
        &[
            "keepalive",
            "persistentKeepalive",
            "persistent-keepalive",
            "persistentKeepaliveInterval",
            "persistent_keepalive_interval",
            "persistent-keepalive-interval",
        ],
    )
    .filter(|v| *v > 0)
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

/// Whether a VLESS `flow` value may be handed to clients: only
/// `xtls-rprx-vision` and its client-side `-udp443` variant (same
/// wire flow, UDP/443 not intercepted), and only over raw TCP
/// (`tcp`/`raw`/unset) with TLS or Reality. Anything else (unknown
/// flow strings, vision over ws/grpc/xhttp, vision without TLS) is
/// dropped by subscription/share renderers instead of emitting a
/// combination clients reject or silently mishandle. An empty flow
/// is not "valid to emit" and returns false. Formats whose flow
/// grammar knows only plain Vision (mihomo/Stash, sing-box, QX)
/// skip a `-udp443` node with a comment rather than rewriting it
/// to plain Vision, which would silently re-enable UDP/443
/// interception the stored value opted out of.
pub fn vless_flow_valid(flow: &str, transport: &str, security: &str) -> bool {
    matches!(
        flow.trim().to_ascii_lowercase().as_str(),
        "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
    )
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
    if !vless_flow_valid(flow, net, sec) {
        return None;
    }
    Some(
        if flow.trim().eq_ignore_ascii_case("xtls-rprx-vision-udp443") {
            "xtls-rprx-vision-udp443"
        } else {
            "xtls-rprx-vision"
        },
    )
}

/// Stored flow is the `-udp443` Vision variant in a combination
/// where Vision itself is valid: share links, Surge and Loon
/// carry it verbatim; mihomo/Stash, sing-box and QX skip.
pub(crate) fn node_flow_udp443(node: &ShareNode) -> bool {
    valid_vless_flow(node) == Some("xtls-rprx-vision-udp443")
}

/// Canonical protocol name for a stored/imported spelling
/// (`VLESS`, `hy2`, `ss`, `socks5`, ...). Renderers match on the
/// canonical form only, so a case/alias variant stock row must
/// not fall into the unknown-protocol skip (or the generic
/// `proto://host:port` share fallback that carries no credential).
pub(crate) fn normalize_protocol(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ss" | "shadowsocks" => "shadowsocks".into(),
        "hy2" | "hysteria2" | "hysteria" => "hysteria2".into(),
        "socks5" | "socks" => "socks".into(),
        "https" | "http" => "http".into(),
        "naive+https" | "naive" => "naive".into(),
        "mierus" | "mieru" => "mieru".into(),
        "wg" | "wireguard" => "wireguard".into(),
        other => other.to_string(),
    }
}

/// VMess cipher, canonical lower-case (`AES-128-GCM` stored by an
/// importer is the same cipher; emitting it verbatim makes
/// strict clients reject the profile).
pub(crate) fn node_vmess_cipher(node: &ShareNode) -> String {
    value_str(&node.settings, &["cipher", "security"])
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase()
}

/// One half of a VLESS Encryption pair is stored as a usable
/// (non-empty, non-`none`) string.
fn vless_encryption_setting(node: &ShareNode, key: &str) -> bool {
    node.settings
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
}

/// A half/parts key is present in a non-string form that still
/// means "encryption is on" (`encryption: true`, `123`, `{...}`
/// from a Clash/YAML import). `false`/`0`/null/empty mean off.
/// A non-string value is never a client string, so an external
/// node carrying one is missing-client, not plain VLESS.
fn vless_encryption_setting_non_string(node: &ShareNode, key: &str) -> bool {
    match node.settings.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        _ => false,
    }
}

/// Structural shape of an `xray vlessenc` string:
/// `mlkem768x25519plus.<mode>.<rtt>.<key>[.<key>...]` with mode
/// native/xorpub/random and an rtt token (`0rtt`, `600s`, ...).
/// A bare prefix, a missing mode/rtt/key segment, whitespace or
/// an unknown mode is not a string any client can use, however
/// plausible the prefix looks.
pub(crate) fn valid_mlkem_string(s: &str) -> bool {
    // No trimming: renderers emit the stored string verbatim, so
    // a padded paste (`" mlkem... "`) would reach clients with
    // the spaces and be rejected; it is invalid, not cleaned up.
    if s != s.trim()
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return false;
    }
    if !matches!(parts[1], "native" | "xorpub" | "random") {
        return false;
    }
    let rtt = parts[2];
    let rtt_ok = ["rtt", "ms", "s", "m", "h"].iter().any(|suffix| {
        rtt.strip_suffix(suffix).is_some_and(|n| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())
        })
    });
    // Key / padding segments are base64url (or a padding range
    // like `100-1000`): anything else (`key!!`, `a/b`, `x,y`)
    // is a paste error clients reject wholesale, not a key.
    rtt_ok
        && parts[3..].iter().all(|k| {
            !k.is_empty()
                && k.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '=')
                })
        })
}

/// A stored half is a real `xray vlessenc` string. Anything else
/// (`auto` from a VMess-cipher mix-up, a truncated paste) is not
/// a client string clients can use.
fn vless_encryption_setting_valid(node: &ShareNode, key: &str) -> bool {
    node.settings
        .get(key)
        .and_then(|v| v.as_str())
        .is_some_and(valid_mlkem_string)
}

/// VLESS Encryption (ML-KEM) node: either half of the key pair is
/// stored as a non-`none` string. Clients without VLESS Encryption
/// support (sing-box, Loon, Quantumult X) must skip such nodes
/// rather than connect without the encryption layer; mihomo, Surge
/// and share links carry the `encryption` (client) half and keep
/// the node only when that half is present.
/// Surge/Loon spell VLESS Encryption as separate
/// encryption-mode / encryption-rtt / encryption-public-keys
/// parameters (stored `encryptionMode` / `encryptionRtt` /
/// `encryptionPublicKeys`). Those parts alone are not a client
/// string: without a valid `encryption` string no format can
/// connect, and the parts must never be spliced into a
/// fabricated `mlkem768x25519plus...` string.
fn vless_encryption_parts(node: &ShareNode) -> bool {
    [
        "encryptionMode",
        "encryption-mode",
        "encryption_mode",
        "encryptionRtt",
        "encryption-rtt",
        "encryption_rtt",
        "encryptionPublicKeys",
        "encryption-public-keys",
        "encryption_public_keys",
    ]
    .iter()
    .any(|key| {
        vless_encryption_setting(node, key)
            || vless_encryption_setting_non_string(node, key)
    })
}

/// The bare `vlessEncryption` toggle in a truthy stored form
/// (bool, non-zero number, `"true"`/`"yes"`/`"on"`/`"1"`, or a
/// non-empty array/object from import). `false`/`0`/`"false"`/
/// `"none"`/blank mean off. A bare flag with no client string
/// is Encryption-on with nothing to hand out: every format
/// must skip the node instead of emitting plain VLESS.
fn vless_encryption_bare_flag(node: &ShareNode) -> bool {
    match node.settings.get("vlessEncryption") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::String(s)) => {
            let s = s.trim().to_ascii_lowercase();
            !s.is_empty()
                && !matches!(s.as_str(), "false" | "0" | "no" | "off" | "none")
        }
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        _ => false,
    }
}

pub(crate) fn node_vless_encryption(node: &ShareNode) -> bool {
    node.protocol == "vless"
        && (vless_encryption_setting(node, "encryption")
            || vless_encryption_setting_non_string(node, "encryption")
            || vless_encryption_setting(node, "decryption")
            || vless_encryption_setting_non_string(node, "decryption")
            || vless_encryption_parts(node)
            || vless_encryption_bare_flag(node))
}

/// Decryption-only VLESS Encryption node: the server half is set
/// but the client (`encryption`) string clients need is missing,
/// empty or `none`. No client format can connect to such a node,
/// so every renderer skips it instead of degrading it to plain
/// VLESS. (`encryption=none` + `decryption=none` is not an
/// Encryption node at all; an `encryption`-only node is fine.)
pub(crate) fn node_vless_encryption_missing_client(node: &ShareNode) -> bool {
    if node.protocol != "vless" {
        return false;
    }
    // An invalid client string (`encryption=auto`, with or
    // without a decryption half) must never be handed out: it
    // either breaks the client or silently degrades the node.
    // A non-string client half (`encryption: true` in YAML) is
    // the same: encryption is on, no usable client string.
    if (vless_encryption_setting(node, "encryption")
        || vless_encryption_setting_non_string(node, "encryption"))
        && !vless_encryption_setting_valid(node, "encryption")
    {
        return true;
    }
    (vless_encryption_setting(node, "decryption")
        || vless_encryption_setting_non_string(node, "decryption")
        || vless_encryption_parts(node)
        || vless_encryption_bare_flag(node))
        && !vless_encryption_setting_valid(node, "encryption")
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

pub(crate) const SHADOWTLS_PASSWORD_KEYS: &[&str] = &[
    "shadowTlsPassword",
    "shadow-tls-password",
    "shadow_tls_password",
    "shadowTlsPass",
    "shadow-tls-pass",
    "password",
];
pub(crate) const SHADOWTLS_HOST_KEYS: &[&str] = &[
    "shadowTlsHandshakeHost",
    "shadow-tls-handshake-host",
    "shadow_tls_handshake_host",
    "shadowTlsSni",
    "shadow-tls-sni",
    "handshakeHost",
    "handshake-host",
];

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
            SHADOWTLS_HOST_KEYS,
        )
        .unwrap_or_else(|| node_sni(node));
        return Some((
            if host.is_empty() {
                "www.microsoft.com".into()
            } else {
                host.to_string()
            },
            value_str(&node.security, SHADOWTLS_PASSWORD_KEYS)
                .unwrap_or("")
                .to_string(),
            value_i64(
                &node.security,
                &["shadowTlsVersion", "shadow-tls-version", "shadow_tls_version", "version"],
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
    let password = {
        let pw = pick("password");
        if pw.is_empty() { pick("shadow-tls-password") } else { pw }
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
        password,
        version,
    ))
}

/// ShadowTLS wrapper fields for any protocol: (handshake host,
/// password, version). `shadowtls_params` is ss-only (plugin
/// forms); other protocols carry the wrapper in the security
/// block. `None` when the node has no ShadowTLS wrapper; the
/// password may be empty, which callers must treat as
/// unusable (skip), never as plain.
pub(crate) fn shadowtls_wrapper_params(
    node: &ShareNode,
) -> Option<(String, String, i64)> {
    if node.protocol == "shadowsocks" {
        // Covers the security-block and plugin representations.
        return shadowtls_params(node);
    }
    if node_security_type(node) != "shadowtls" {
        return None;
    }
    let host = value_str(
        &node.security,
        SHADOWTLS_HOST_KEYS,
    )
    .unwrap_or_else(|| node_sni(node));
    Some((
        if host.is_empty() {
            "www.microsoft.com".into()
        } else {
            host.to_string()
        },
        // Credential: exact, never trimmed (a padded password
        // is a different password).
        value_str(&node.security, SHADOWTLS_PASSWORD_KEYS)
            .unwrap_or("")
            .to_string(),
        value_i64(
            &node.security,
            &["shadowTlsVersion", "shadow-tls-version", "shadow_tls_version", "version"],
        )
        .unwrap_or(3),
    ))
}

/// ShadowTLS password / handshake-host spellings that disagree
/// across representations (security block aliases, plugin-opts,
/// raw SIP003 string): taking the first silently would dial
/// with a credential/host another spelling contradicts. The
/// generic `sni` is NOT compared: it may legitimately differ
/// from the handshake host on non-ss wrappers.
pub(crate) fn shadowtls_params_conflict(node: &ShareNode) -> bool {
    if shadowtls_wrapper_params(node).is_none() {
        return false;
    }
    let mut passwords: Vec<String> = Vec::new();
    let mut hosts: Vec<String> = Vec::new();
    let push = |list: &mut Vec<String>, v: &str, exact: bool| {
        let v = if exact { v.to_string() } else { v.trim().to_ascii_lowercase() };
        if !v.is_empty() && !list.contains(&v) {
            list.push(v);
        }
    };
    for key in SHADOWTLS_PASSWORD_KEYS {
        if let Some(v) = node.security.get(key).and_then(|v| v.as_str()) {
            push(&mut passwords, v, true);
        } else if matches!(node.security.get(key), Some(v) if !v.is_null() && !v.is_string()) {
            return true;
        }
    }
    for key in SHADOWTLS_HOST_KEYS {
        if let Some(v) = node.security.get(key).and_then(|v| v.as_str()) {
            push(&mut hosts, v, false);
        }
    }
    if ss_plugin_kind(node) == SsPluginKind::ShadowTls {
        if let Some(opts) = ss_plugin_opts_map(node) {
            for key in ["password", "shadow-tls-password", "shadowTlsPassword"] {
                if let Some(v) = opts.get(key).and_then(|v| v.as_str()) {
                    push(&mut passwords, v, true);
                }
            }
            for key in ["host", "handshake-host", "shadowTlsHandshakeHost"] {
                if let Some(v) = opts.get(key).and_then(|v| v.as_str()) {
                    push(&mut hosts, v, false);
                }
            }
        }
        if let Some(raw) = ss_plugin_raw(node) {
            for (k, v) in sip003_parse(raw).1 {
                if let Some(v) = v {
                    match k.as_str() {
                        "password" | "shadow-tls-password" => {
                            push(&mut passwords, &v, true)
                        }
                        "host" | "handshake-host" => push(&mut hosts, &v, false),
                        _ => {}
                    }
                }
            }
        }
    }
    passwords.len() > 1 || hosts.len() > 1
}

/// ShadowTLS version as stored, when a version key is present
/// at all: `Some(Ok(v))` parsed, `Some(Err(()))` present but
/// unparsable (`version: "x"`, `version: true`), `None` absent
/// (the v3 default). Covers the security block and the ss
/// plugin representations, so an illegal version cannot hide
/// behind a representation the params reader defaults to 3.
pub(crate) fn shadowtls_version_raw(node: &ShareNode) -> Option<Result<i64, ()>> {
    let parse = |v: &Value| -> Option<Result<i64, ()>> {
        match v {
            Value::Null => None,
            // An empty string is the untouched form default.
            Value::String(v) if v.trim().is_empty() => None,
            Value::Number(_) | Value::String(_) => {
                Some(value_i64(&json!({ "v": v.clone() }), &["v"]).ok_or(()))
            }
            _ => Some(Err(())),
        }
    };
    if shadowtls_wrapper_params(node).is_none() {
        return None;
    }
    // Collect every representation: aliases that disagree
    // (`shadowTlsVersion: 3` + `version: 1`, security block vs
    // plugin opts) are invalid, not first-wins — the losing
    // spelling would otherwise be silently dropped.
    let mut seen: Option<Result<i64, ()>> = None;
    let mut push = |r: Result<i64, ()>| -> bool {
        match &seen {
            Some(prev) if *prev != r => false,
            _ => {
                seen = Some(r);
                true
            }
        }
    };
    for key in [
        "shadowTlsVersion",
        "shadow-tls-version",
        "shadow_tls_version",
        "version",
    ] {
        if let Some(v) = node.security.get(key) {
            if let Some(r) = parse(v) {
                if !push(r) {
                    return Some(Err(()));
                }
            }
        }
    }
    if ss_plugin_kind(node) == SsPluginKind::ShadowTls {
        if let Some(opts) = ss_plugin_opts_map(node) {
            if let Some(v) = opts.get("version") {
                if let Some(r) = parse(v) {
                    if !push(r) {
                        return Some(Err(()));
                    }
                }
            }
        }
        if let Some(raw) = ss_plugin_raw(node) {
            for (k, v) in sip003_parse(raw).1 {
                if k == "version" {
                    let raw_v = v.as_deref().unwrap_or("").trim();
                    if raw_v.is_empty() {
                        continue;
                    }
                    let r = raw_v
                        .trim_start_matches('v')
                        .parse::<i64>()
                        .map_err(|_| ());
                    if !push(r) {
                        return Some(Err(()));
                    }
                }
            }
        }
    }
    seen
}

/// A ShadowTLS wrapper whose stored version is not 2 or 3
/// (v1 has no password authentication and the panel always
/// sets a password; 0/4/garbage are not versions). Such a node
/// must be skipped with a warning, never silently re-versioned
/// to v3 or handed out at the stored value. Absent = v3, fine.
pub(crate) fn shadowtls_version_invalid(node: &ShareNode) -> bool {
    match shadowtls_version_raw(node) {
        Some(Ok(v)) => !(2..=3).contains(&v),
        Some(Err(())) => true,
        None => false,
    }
}


/// Store an imported ShadowTLS version: parsed when numeric,
/// verbatim when present but unparsable, so the post-import
/// invalid-version warning sees it instead of the node silently
/// defaulting to v3.
fn insert_shadowtls_version(
    security: &mut serde_json::Map<String, Value>,
    raw: Option<&Value>,
) {
    if let Some(raw) = raw.filter(|v| !v.is_null()) {
        let probe = json!({ "v": raw.clone() });
        match value_i64(&probe, &["v"]) {
            Some(v) => {
                security.insert("shadowTlsVersion".into(), json!(v));
            }
            None => {
                security.insert("shadowTlsVersion".into(), raw.clone());
            }
        }
    }
}

/// uTLS fingerprint for the ShadowTLS handshake
/// (security.shadowTlsFingerprint), falling back to the generic
/// client fingerprint. Empty when neither is stored; an
/// explicit `none` is preserved as `"none"` (uTLS off, the
/// chained-outbound semantics), never folded into empty —
/// empty means the chrome default, so folding the two would
/// silently re-enable uTLS the admin turned off. Emission
/// goes through `shadowtls_utls_fingerprint`.
pub(crate) fn shadowtls_fingerprint(node: &ShareNode) -> String {
    let clean = |fp: &str| -> Option<String> {
        let fp = fp.trim();
        if fp.eq_ignore_ascii_case("none") {
            Some("none".to_string())
        } else if fp.is_empty() {
            None
        } else {
            Some(fp.to_string())
        }
    };
    if let Some(fp) = value_str(
        &node.security,
        &["shadowTlsFingerprint", "shadow-tls-fingerprint", "shadow_tls_fingerprint"],
    ) {
        if let Some(fp) = clean(fp) {
            return fp;
        }
    }
    if let Some(opts) = ss_plugin_opts_map(node) {
        if let Some(fp) = value_str(
            opts,
            &["fingerprint", "client-fingerprint", "fp"],
        ) {
            if let Some(fp) = clean(fp) {
                return fp;
            }
        }
    }
    if let Some(raw_opts) = ss_plugin_raw(node)
        .filter(|r| ss_plugin_name_kind(&sip003_parse(r).0) == SsPluginKind::ShadowTls)
        .map(|r| sip003_parse(r).1)
    {
        for key in ["fingerprint", "client-fingerprint", "fp"] {
            if let Some((_, Some(v))) = raw_opts.iter().find(|(k, _)| k == key) {
                if !v.trim().is_empty() {
                    return if v.trim().eq_ignore_ascii_case("none") {
                        "none".to_string()
                    } else {
                        v.trim().to_string()
                    };
                }
            }
        }
    }
    // Generic fallback keeps `none` too (the chained rendering
    // reads security.fingerprint the same way when no
    // shadowTlsFingerprint is stored).
    let generic = node_fingerprint_raw(node);
    if generic.eq_ignore_ascii_case("none") {
        "none".to_string()
    } else {
        generic.to_string()
    }
}

/// ShadowTLS uTLS fingerprint resolved for one output format,
/// tri-state so empty and explicit `none` cannot be conflated:
///
/// - `Some(Some(fp))`: emit `fp` (unset resolves to the chrome
///   default every format spells out for ShadowTLS);
/// - `Some(None)`: explicit `none` — emit no fingerprint /
///   `utls` at all (uTLS off; Surge spells this
///   `client-fingerprint=none` because its default is `auto`);
/// - `None`: a value this format does not know — the caller
///   skips the node with a comment instead of degrading it to
///   the chrome default.
pub(crate) fn shadowtls_utls_fingerprint(
    node: &ShareNode,
    format: &str,
) -> Option<Option<String>> {
    let raw = shadowtls_fingerprint(node);
    if raw.trim().eq_ignore_ascii_case("none") {
        return Some(None);
    }
    match normalize_fingerprint(&raw, format) {
        // Unset resolves to the chrome default, in the target
        // format's own spelling (Surge: chromium-155).
        Some(fp) if fp.is_empty() => Some(Some(
            if format == "surge" { "chromium-155" } else { "chrome" }.to_string(),
        )),
        Some(fp) => Some(Some(fp)),
        None => None,
    }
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
            // Unset means the chrome default (spelled out in
            // plugin-opts); explicit `none` omits the key (uTLS
            // off). An unknown value is skipped at node level
            // by the mihomo renderer before this runs; keep it
            // verbatim rather than silently substituting chrome
            // if reached standalone.
            match shadowtls_utls_fingerprint(node, "mihomo") {
                Some(Some(fp)) => {
                    opts["fingerprint"] = json!(fp);
                }
                Some(None) => {}
                None => {
                    opts["fingerprint"] =
                        json!(shadowtls_fingerprint(node).trim().to_string());
                }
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
    value_str(
        &node.security,
        &["realityShortId", "shortId", "short-id", "sid"],
    )
    .or_else(|| {
        ["realityShortIds", "shortIds"].iter().find_map(|k| {
            match node.security.get(*k) {
                Some(Value::Array(a)) => a
                    .first()
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                Some(Value::String(s)) => s
                    .split([',', '\n', ' '])
                    .map(str::trim)
                    .find(|part| !part.is_empty()),
                _ => None,
            }
        })
    })
    .unwrap_or("")
}

pub(crate) fn node_alter_id(node: &ShareNode) -> i64 {
    value_i64(&node.settings, &["alterId", "aid", "alter_id", "alter-id"]).unwrap_or(0)
}

/// Username for socks/http/mieru/naive: the per-subscription override
/// wins (native inbounds authenticate the client label), then the
/// username an imported node carried, then the native admin label.
/// A REMOTE node with no stored username stays empty: filling in
/// "admin" invented credentials the upstream never issued (an
/// unauthenticated socks/http node then failed auth, and a
/// naive/mieru node dialed with a fabricated account). Callers
/// omit the username key when this is empty; naive/mieru remote
/// nodes without one skip via empty_credential_reason.
pub(crate) fn node_username(node: &ShareNode, username_override: Option<&str>) -> String {
    if !node_is_remote(node) {
        if let Some(u) = username_override.filter(|u| !u.is_empty()) {
            return u.to_string();
        }
    }
    if let Some(u) = value_str(&node.settings, &["username", "user"]) {
        if !u.trim().is_empty() {
            return u.to_string();
        }
    }
    if node_is_remote(node) {
        String::new()
    } else {
        "admin".to_string()
    }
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
    let pwd = value_str(
        &node.settings,
        &[
            "obfsPassword",
            "obfs-password",
            "obfs_password",
            "geckoPassword",
            "gecko-password",
            "gecko_password",
            "salamanderPassword",
            "salamander-password",
            "salamander_password",
        ],
    )
    .or_else(|| {
        node.settings.get("obfs").and_then(|o| {
            value_str(
                o,
                &[
                    "password",
                    "obfsPassword",
                    "obfs-password",
                    "obfs_password",
                    "geckoPassword",
                    "gecko-password",
                    "gecko_password",
                    "salamanderPassword",
                    "salamander-password",
                    "salamander_password",
                ],
            )
        })
    })
    .unwrap_or("")
    .to_string();
    // A type-specific password key names its type when no type
    // was stored (`geckoPassword` alone is a gecko node, not a
    // salamander one and not plain).
    let ty = if ty.is_empty()
        && !pwd.is_empty()
        && value_str(&node.settings, &["obfsType", "obfs-type", "obfs_type"]).is_none()
    {
        if value_str(
            &node.settings,
            &["geckoPassword", "gecko-password", "gecko_password"],
        )
        .is_some()
        {
            "gecko".to_string()
        } else if value_str(
            &node.settings,
            &[
                "salamanderPassword",
                "salamander-password",
                "salamander_password",
            ],
        )
        .is_some()
        {
            "salamander".to_string()
        } else {
            ty
        }
    } else {
        ty
    };
    (ty, pwd)
}

/// Obfs password aliases naming different passwords, or both
/// type-specific passwords present (`geckoPassword` +
/// `salamanderPassword`), or a type-specific password for the
/// other type (`obfsType: salamander` + `geckoPassword`):
/// taking one silently would authenticate with a credential /
/// obfuscation the other spelling contradicts.
pub(crate) fn node_obfs_password_conflict(node: &ShareNode) -> bool {
    // Exact comparison: a padded password is a different
    // credential, not the same one trimmed.
    let mut seen: Option<String> = None;
    let mut check = |v: Option<&str>| -> bool {
        match v.filter(|v| !v.is_empty()) {
            Some(v) => match &seen {
                Some(prev) if prev != v => false,
                _ => {
                    seen = Some(v.to_string());
                    true
                }
            },
            None => true,
        }
    };
    for key in [
        "obfsPassword",
        "obfs-password",
        "obfs_password",
        "geckoPassword",
        "gecko-password",
        "gecko_password",
        "salamanderPassword",
        "salamander-password",
        "salamander_password",
    ] {
        if !check(node.settings.get(key).and_then(|v| v.as_str())) {
            return true;
        }
        if matches!(node.settings.get(key), Some(v) if !v.is_null() && !v.is_string()) {
            return true;
        }
    }
    if let Some(o) = node.settings.get("obfs").filter(|v| v.is_object()) {
        for key in [
            "password",
            "obfsPassword",
            "obfs-password",
            "obfs_password",
            "geckoPassword",
            "gecko-password",
            "gecko_password",
            "salamanderPassword",
            "salamander-password",
            "salamander_password",
        ] {
            if !check(o.get(key).and_then(|v| v.as_str())) {
                return true;
            }
            if matches!(o.get(key), Some(v) if !v.is_null() && !v.is_string()) {
                return true;
            }
        }
    }
    let gecko_pwd = value_str(
        &node.settings,
        &["geckoPassword", "gecko-password", "gecko_password"],
    )
    .is_some();
    let salamander_pwd = value_str(
        &node.settings,
        &[
            "salamanderPassword",
            "salamander-password",
            "salamander_password",
        ],
    )
    .is_some();
    if gecko_pwd && salamander_pwd {
        return true;
    }
    let (ty, _) = node_obfs(node);
    (gecko_pwd && ty == "salamander") || (salamander_pwd && ty == "gecko")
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
    // gRPC rows imported from share links / vmess forms often
    // carry the service name in `path` only (the URI spelling);
    // subscription/share already fell back to it, text formats
    // and render did not, so the same node dialed a different
    // (empty) service depending on the format.
    value_str(
        &node.transport,
        &["serviceName", "service-name", "grpcServiceName", "grpc-service-name", "service_name"],
    )
    .or_else(|| {
        let ty = value_str(&node.transport, &["type"]).unwrap_or("");
        if ty.eq_ignore_ascii_case("grpc") {
            value_str(&node.transport, &["path", "ws-path", "ws_path"])
        } else {
            None
        }
    })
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
    // Invalid fingerprints never reach here (build_share_uri
    // skips the node); normalize case/spelling for the link.
    let fp = normalize_fingerprint(fp, "share").unwrap_or_default();
    if !quic && !fp.is_empty() {
        push_param(params, "fp", &fp);
    } else if !quic && sec_type == "reality" {
        params.push("fp=chrome".into());
    }
    if sec_type == "reality" && !quic {
        push_param(params, "pbk", node_public_key(node));
        push_param(params, "sid", node_short_id(node));
        push_param(params, "spx", node_spider_x(node));
    }
    if node_insecure(node) {
        params.push("insecure=1".into());
    }
    // Whole-certificate pin, distinct from the uTLS fp above.
    // The share link spelling is pinSHA256 (hysteria2/trojan/
    // vless URI spec); an SPKI-only pin has no share-link
    // spelling and the node was skipped before this runs.
    push_param(params, "pinSHA256", &node_cert_fingerprint_owned(node));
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

/// Multiplex (smux) share-link parameters for any TCP protocol,
/// not just ss: the bool plus, when multiplex is actually on,
/// the multiplexOpts shape (protocol/padding/streams/brutal).
/// Orphan opts on a multiplex=false/unset node are not handed
/// out; they would imply a smux shape the node does not dial.
fn push_multiplex_params(params: &mut Vec<String>, node: &ShareNode) {
    if node_multiplex_enabled(node) != Some(true) {
        return;
    }
    params.push("multiplex=1".into());
    let (proto, padding, max_conn, min_streams, max_streams) =
        node_multiplex_opts(node);
    push_param(params, "multiplexProtocol", proto.as_deref().unwrap_or(""));
    if let Some(v) = padding {
        params.push(format!("multiplexPadding={}", if v { 1 } else { 0 }));
    }
    if let Some(v) = max_conn {
        params.push(format!("multiplexMaxConnections={v}"));
    }
    if let Some(v) = min_streams {
        params.push(format!("multiplexMinStreams={v}"));
    }
    if let Some(v) = max_streams {
        params.push(format!("multiplexMaxStreams={v}"));
    }
    let (brutal_on, brutal_up, brutal_down) = node_multiplex_brutal(node);
    if let Some(v) = brutal_on {
        params.push(format!("multiplexBrutal={}", if v { 1 } else { 0 }));
    }
    if let Some(v) = brutal_up {
        params.push(format!("multiplexBrutalUp={v}"));
    }
    if let Some(v) = brutal_down {
        params.push(format!("multiplexBrutalDown={v}"));
    }
}

/// Explicit Reality mlkem-support as a share-link query param,
/// for every Reality protocol (vless/vmess/trojan): an explicit
/// false must ride the link or a re-import flips it back to the
/// default-on. Unset stays unset; non-Reality residue is not
/// handed out as if it meant something.
fn push_support_param(params: &mut Vec<String>, node: &ShareNode, _sec_type: &str) {
    // Explicit stored value rides the link even on a non-Reality
    // node (round-trip fidelity for residue); unset stays unset.
    if let Some(v) = value_bool(&node.settings, SUPPORT_X25519_MLKEM768_KEYS) {
        params.push(format!("supportX25519Mlkem768={}", if v { 1 } else { 0 }));
    }
}

/// Share URI for a node, or `None` when no usable link exists
/// (a Reality node whose public key is missing — a link without
/// `pbk` cannot connect — or a decryption-only VLESS Encryption
/// node, whose link would silently degrade to plain VLESS;
/// callers skip the node instead of handing out a broken link).
pub fn build_share_uri(
    node: &ShareNode,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> Option<String> {
    // Stored protocol case/alias variants (`VLESS`, `hy2`, `ss`)
    // render as their canonical protocol, never the generic
    // credential-less fallback.
    let normalized;
    let node = if normalize_protocol(&node.protocol) != node.protocol {
        normalized = {
            let mut n = node.clone();
            n.protocol = normalize_protocol(&node.protocol);
            n
        };
        &normalized
    } else {
        node
    };
    // Unknown protocol: no share URI form exists. Never hand out
    // a generic credential-less `proto://host:port` link.
    if !matches!(
        node.protocol.as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "hysteria2"
            | "tuic"
            | "anytls"
            | "snell"
            | "mieru"
            | "socks"
            | "http"
            | "naive"
            | "wireguard"
    ) {
        return None;
    }
    // Unknown security.type, a tls/reality/ECH layer this link
    // form does not emit (hy2/tuic/anytls reality, ss/snell/
    // mieru tls/reality, socks/http reality, query-only ECH,
    // ...), or a malformed restls/jls/trojan-ss wrapper: skip
    // instead of handing out a link stripped to plain.
    if security_layer_skip_reason(node, "share").is_some() {
        return None;
    }
    // Empty credential (uuid/password) cannot connect; socks/
    // http without authentication stay legitimate.
    if empty_credential_reason(node, uuid_override, pwd_override).is_some() {
        return None;
    }
    if ss_orphan_multiplex_opts(node) || node_multiplex_invalid(node) {
        return None;
    }
    if node_reality_missing_pbk(node) || node_vless_encryption_missing_client(node) {
        return None;
    }
    // Conflicting SNI / cert-pin / ShadowTLS spellings: no link
    // can carry both values, and taking one silently would dial
    // with parameters another spelling contradicts.
    if node_sni_invalid(node)
        || node_cert_fingerprint_invalid(node)
        || node_fingerprint_invalid(node)
        || shadowtls_params_conflict(node)
    {
        return None;
    }
    if node.protocol == "naive" && naive_extra_headers_invalid(node) {
        return None;
    }
    // A certificate pin on a protocol whose share link has no
    // pin parameter (ss/snell/mieru) would be silently dropped,
    // un-pinning the node; skip instead. (Naive keeps its
    // documented narrowed TLS form.) An SPKI-only pin likewise
    // has no share-link spelling: pinSHA256 is the
    // whole-certificate hash, and re-encoding the SPKI hash
    // into it would pin a certificate that does not exist.
    if node_has_cert_pin(node)
        && matches!(node.protocol.as_str(), "shadowsocks" | "snell" | "mieru")
    {
        return None;
    }
    if node_cert_fingerprint_owned(node).is_empty()
        && !node_cert_public_key_fingerprints_owned(node).is_empty()
    {
        return None;
    }
    // Stored values no share link can carry as written (illegal
    // packetEncoding, garbage/conflicting mlkem-support or gRPC
    // authority/multi-mode, non-string/conflicting dialer):
    // skip the node instead of handing out a link that dials
    // with different parameters than stored.
    if node_packet_encoding_invalid(node)
        || (node_is_reality(node) && node_support_x25519_mlkem768_invalid(node))
        || node_chain_target_invalid(node)
        || (node
            .transport
            .get("type")
            .and_then(|v| v.as_str())
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("grpc"))
            && transport_grpc_opts_invalid(node))
    {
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
    // Hysteria2 obfuscation we cannot name (unknown type, a type
    // with no password, gecko sizes out of range) must not
    // degrade to plain/salamander.
    if node.protocol == "hysteria2" && !hy2_obfs_usable(node) {
        return None;
    }
    // ShadowTLS with an empty password (any protocol, ss
    // included) cannot connect; never hand out a plain link.
    if let Some((_, password, _)) = shadowtls_wrapper_params(node) {
        if password.is_empty() || shadowtls_version_invalid(node) {
            return None;
        }
    }
    // A fingerprint no share-link client knows (netscape, ...)
    // must not ride the link or be silently dropped to the
    // chrome default: skip the node. QUIC fingerprints are
    // stale residue and stay ignored.
    {
        let quic = matches!(node.protocol.as_str(), "hysteria2" | "tuic");
        let sec = node_security_type(node);
        let fp_relevant = !quic
            && (matches!(sec.as_str(), "tls" | "reality" | "shadowtls")
                || matches!(node.protocol.as_str(), "trojan" | "anytls"));
        if fp_relevant
            && normalize_fingerprint(node_fingerprint(node), "share").is_none()
        {
            return None;
        }
        // ShadowTLS tri-state: unset -> chrome in the plugin
        // string, explicit `none` -> no fingerprint option,
        // unknown value -> skip the node here.
        if shadowtls_wrapper_params(node).is_some()
            && shadowtls_utls_fingerprint(node, "share").is_none()
        {
            return None;
        }
    }
    // A mieru traffic pattern we cannot encode must not be
    // dropped silently from the link.
    if node.protocol == "mieru"
        && matches!(mieru_traffic_pattern_string(&node.settings), Some(None))
    {
        return None;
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
    let net_owned = normalize_net_name(
        node.transport
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp"),
    );
    let net_type = net_owned.as_str();
    let sni = node_sni(node);
    // Transports no share URI for this protocol can carry
    // (ss/socks/http/anytls over ws/grpc, QUIC protocols over
    // ws, ...) skip instead of handing out a direct TCP link.
    // SS plugin forms (obfs/shadow-tls/v2ray-plugin) ride the
    // plugin parameter and keep their own transport spelling.
    let transport_ok = match node.protocol.as_str() {
        "vless" | "vmess" | "trojan" => matches!(
            net_type,
            "tcp" | "raw" | "" | "ws" | "httpupgrade" | "grpc" | "h2" | "http" | "xhttp"
        ),
        "hysteria2" | "tuic" => matches!(net_type, "quic" | "udp" | "tcp" | "raw" | ""),
        "mieru" => matches!(net_type, "tcp" | "udp" | "raw" | ""),
        "shadowsocks" => {
            matches!(net_type, "tcp" | "raw" | "")
                || ss_plugin_kind(node) == SsPluginKind::Other
        }
        _ => matches!(net_type, "tcp" | "raw" | ""),
    };
    if !transport_ok {
        return None;
    }

    let uri = match node.protocol.as_str() {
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
            push_support_param(&mut params, node, sec_type);
            push_tls_params(&mut params, node, sec_type);
            push_transport_params(&mut params, node, net_type);
            push_multiplex_params(&mut params, node);
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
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
                "scy": node_vmess_cipher(node),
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
                if let Some(v) =
                    value_bool(&node.settings, SUPPORT_X25519_MLKEM768_KEYS)
                {
                    obj["supportX25519Mlkem768"] = json!(v);
                }
                let sid = node_short_id(node);
                if !sid.is_empty() {
                    obj["sid"] = json!(sid);
                }
                // spiderX rides the vmess JSON like pbk/sid;
                // dropping a non-default spx here silently
                // changed the Reality crawling path.
                let spx = node_spider_x(node);
                if !spx.is_empty() {
                    obj["spx"] = json!(spx);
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
            let pin = node_cert_fingerprint_owned(node);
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
            if net_type == "xhttp" {
                if let Some(mode) = value_str(&node.transport, &["mode"]) {
                    if !mode.trim().is_empty() {
                        obj["mode"] = json!(mode);
                    }
                }
            }
            if transport_multi_mode(node) {
                obj["multiMode"] = json!(true);
            }
            let fp = normalize_fingerprint(node_fingerprint(node), "share")
                .unwrap_or_default();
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
            if node_multiplex_enabled(node) == Some(true) {
                obj["multiplex"] = json!(true);
                if let Some(opts) = multiplex_option_objects(node).first() {
                    obj["multiplexOpts"] = (*opts).clone();
                }
            }
            if !node_dialer_proxy(node).is_empty() {
                obj["dialerProxy"] = json!(node_dialer_proxy(node));
            }
            if !node_detour(node).is_empty() {
                obj["detour"] = json!(node_detour(node));
            }
            let b64 = general_purpose::STANDARD.encode(obj.to_string());
            format!("vmess://{b64}")
        }
        "trojan" => {
            let mut params = vec![
                format!("type={}", urlencoding::encode(net_type)),
                format!("security={}", urlencoding::encode(sec_type)),
            ];
            push_support_param(&mut params, node, sec_type);
            push_tls_params(&mut params, node, sec_type);
            push_transport_params(&mut params, node, net_type);
            push_multiplex_params(&mut params, node);
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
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
            // SIP022: SS-2022 userinfo is `method:<percent_encoded_password>`
            // keeping the RFC 3986 user:password delimiter colon literal
            // while percent-encoding `+`/`/`/`=` and multi-user `:` inside
            // the password. Legacy methods keep SIP002 base64url userinfo.
            let userinfo = if crate::kernel::ss2022_key_len(&method).is_some() {
                format!(
                    "{}:{}",
                    urlencoding::encode(&method),
                    urlencoding::encode(password)
                )
            } else {
                general_purpose::URL_SAFE_NO_PAD.encode(format!("{method}:{password}"))
            };
            let mut params = Vec::new();
            if let Some(plugin) = ss_plugin_string(node) {
                push_param(&mut params, "plugin", &plugin);
            }
            // Client-side SS knobs ride the link only when diverging from
            // official defaults (udp=false, udpOverTcp=true, tcpFastOpen=true)
            // so a plain node stays a clean SIP002/SIP022 link.
            if value_bool(&node.settings, &["udp"]) == Some(false) {
                params.push("udp=0".into());
            }
            if value_bool(&node.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"])
                == Some(true)
            {
                params.push("udpOverTcp=1".into());
            }
            if value_bool(&node.settings, TCP_FAST_OPEN_KEYS) == Some(true) {
                params.push("tcpFastOpen=1".into());
            }
            if let Some(v) = value_i64(
                &node.settings,
                &["udpOverTcpVersion", "udp-over-tcp-version", "udp_over_tcp_version"],
            ) {
                params.push(format!("udpOverTcpVersion={v}"));
            }
            push_multiplex_params(&mut params, node);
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
            if let Some(up) = value_bandwidth_mbps(&node.settings, &["up", "upMbps", "up_mbps", "up-mbps", "uploadBandwidth", "upload-bandwidth", "upload_bandwidth"]) {
                params.push(format!("up={up}"));
            }
            if let Some(down) =
                value_bandwidth_mbps(&node.settings, &["down", "downMbps", "down_mbps", "down-mbps", "downloadBandwidth", "download-bandwidth", "download_bandwidth"])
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
                &[
                    "ignoreClientBandwidth",
                    "ignore-client-bandwidth",
                    "ignore_client_bandwidth",
                ],
            ) == Some(true)
            {
                params.push("ignore-client-bandwidth=1".into());
            }
            if let Some((min, max)) = node_gecko_packet_sizes(node) {
                if let Some(min) = min {
                    params.push(format!("obfs-min-packet-size={min}"));
                }
                if let Some(max) = max {
                    params.push(format!("obfs-max-packet-size={max}"));
                }
            }
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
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
            let congestion = value_str(&node.settings, TUIC_CONGESTION_KEYS)
            .unwrap_or("bbr");
            let mut params = vec![format!(
                "congestion_control={}",
                urlencoding::encode(congestion)
            )];
            push_tls_params(&mut params, node, "tls");
            if node_tuic_udp_over_stream(node) {
                params.push("udp_over_stream=1".into());
            } else {
                push_param(
                    &mut params,
                    "udp_relay_mode",
                    value_str(&node.settings, TUIC_UDP_RELAY_KEYS)
                        .unwrap_or(""),
                );
            }
            if value_bool(&node.settings, &["disableSni", "disable-sni", "disable_sni"]).unwrap_or(false) {
                params.push("disable_sni=1".into());
            }
            if node_zero_rtt(node) == Some(true) {
                params.push("reduce_rtt=1".into());
            }
            if let Some(secs) = value_duration_secs(&node.settings, TUIC_HEARTBEAT_KEYS) {
                params.push(format!("heartbeat={secs}s"));
            }
            if let Some(secs) =
                value_duration_secs(&node.settings, TUIC_AUTH_TIMEOUT_KEYS)
            {
                params.push(format!("auth-timeout={secs}s"));
            }
            push_param(&mut params, "mport", &node_ports(node));
            if let Some((lo, hi)) = node_hop_interval(node) {
                push_param(&mut params, "hop-interval", &hop_interval_string(lo, hi));
            }
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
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
            let (check, timeout, min_idle) = anytls_idle_session_opt(&node.settings);
            if let Some(v) = check {
                params.push(format!("idle-session-check-interval={v}"));
            }
            if let Some(v) = timeout {
                params.push(format!("idle-session-timeout={v}"));
            }
            if let Some(v) = min_idle {
                params.push(format!("min-idle-session={v}"));
            }
            if value_bool(&node.settings, &["udp"]) == Some(false) {
                params.push("udp=0".into());
            }
            push_multiplex_params(&mut params, node);
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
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
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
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
            let port_value = value_str(&node.settings, &["portRange", "port-range", "port_range"])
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
                mieru_traffic_pattern_string(&node.settings)
                    .flatten()
                    .as_deref()
                    .unwrap_or(""),
            );
            push_param(
                &mut params,
                "dns-strategy",
                value_str(
                    &node.settings,
                    &[
                        "dnsStrategy",
                        "dns_strategy",
                        "dns-strategy",
                        "dualStack",
                        "dual_stack",
                        "dual-stack",
                    ],
                )
                .unwrap_or(""),
            );
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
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
                        &["congestionControl", "quic_congestion_control", "congestion-control", "congestion_control", "quic-congestion-control"],
                    )
                    .unwrap_or(""),
                );
                if let Some(v) = value_bool(
                    &node.settings,
                    &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"],
                ) {
                    params.push(format!("udpOverTcp={}", if v { 1 } else { 0 }));
                }
                if let Some(v) = value_i64(&node.settings, &["insecureConcurrency", "insecure_concurrency", "insecure-concurrency"]) {
                    params.push(format!("insecureConcurrency={v}"));
                }
                if let Some(v) = value_i64(&node.settings, &["streamReceiveWindow", "stream_receive_window", "stream-receive-window"]) {
                    params.push(format!("streamReceiveWindow={v}"));
                }
                if let Some(headers) = naive_extra_headers(node) {
                    push_param(&mut params, "extraHeaders", &headers.to_string());
                }
            } else if sec_type == "tls" {
                push_tls_params(&mut params, node, "tls");
            }
            if value_bool(&node.settings, &["udp"]) == Some(false) {
                params.push("udp=0".into());
            }
            push_multiplex_params(&mut params, node);
            push_param(&mut params, "dialerProxy", node_dialer_proxy(node));
            push_param(&mut params, "detour", node_detour(node));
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
        // No generic credential-less fallback: an unlisted
        // protocol has no share URI form.
        _ => return None,
    };
    Some(uri)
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
            // Unset -> chrome; explicit `none` -> no
            // fingerprint option (uTLS off); unknown values
            // are skipped by build_share_uri before this runs
            // and stay verbatim rather than degrading to chrome
            // if reached standalone.
            match shadowtls_utls_fingerprint(node, "share") {
                Some(Some(fp)) => {
                    out.push_str(&format!(";fingerprint={}", sip003_escape(&fp)));
                }
                Some(None) => {}
                None => {
                    out.push_str(&format!(
                        ";fingerprint={}",
                        sip003_escape(shadowtls_fingerprint(node).trim())
                    ));
                }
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
    // Keys are lower-cased when parsed, so lookup is
    // case-insensitive: a camelCase key in the line
    // (packetEncoding=, globalPadding=, alterId=, multiMode=,
    // maxEarlyData=, udpOverStream=, ...) matches the camelCase
    // spelling in the lookup list, and vice versa.
    kv.iter()
        .find(|(k, v)| {
            keys.iter().any(|key| key.eq_ignore_ascii_case(k)) && !v.is_empty()
        })
        .map(|(_, v)| v.as_str())
}

fn kv_bool(kv: &TextKv, keys: &[&str]) -> Option<bool> {
    // Garbage ("maybe") is absent, not false, and does not
    // shadow a parsable alias behind it.
    for key in keys {
        for (k, v) in kv {
            if k.eq_ignore_ascii_case(key) {
                match v.trim().to_ascii_lowercase().as_str() {
                    "1" | "1.0" | "true" | "t" | "yes" | "y" | "on" => return Some(true),
                    "0" | "0.0" | "false" | "f" | "no" | "n" | "off" => return Some(false),
                    _ => {}
                }
            }
        }
    }
    None
}

fn kv_i64(kv: &TextKv, keys: &[&str]) -> Option<i64> {
    kv_get(kv, keys).and_then(parse_i64_str)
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
    let port = parse_import_port(port)?;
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
            || kv_bool(kv, &["multi-mode", "multiMode", "multimode"]).unwrap_or(false)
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
            kv_get(kv, &["early-data-header-name", "earlyDataHeaderName"]),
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
    insert_str(
        &mut security,
        "sni",
        kv_get(kv, &["sni", "server-name", "serverName", "servername"]),
    );
    if let Some(names) = kv_get(kv, &["server-names", "serverNames", "server_names"]) {
        let list: Vec<&str> = names
            .split(['|', ';'])
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
            .collect();
        if !list.is_empty() {
            if security.get("sni").is_none() {
                security.insert("sni".into(), json!(list[0]));
            }
            security.insert("serverNames".into(), json!(list));
        }
    }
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
/// udp, tfo, chain, ip-mode, ech, client-fingerprint) onto a node and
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
        "server-name",
        "serverName",
        "servername",
        "server-names",
        "serverNames",
        "server_names",
        "support-x25519mlkem768",
        "supportX25519Mlkem768",
        "support_x25519_mlkem768",
        "cert-fingerprint",
        "certFingerprint",
        "pinSHA256",
        "skip-cert-verify",
        "alpn",
        "server-cert-fingerprint-sha256",
        "tls-cert-sha256",
        "tls-pubkey-sha256",
        "shadow-tls-password",
        "shadow-tls-pass",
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
        "client-fingerprint",
        "certPublicKeyFingerprint",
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
        "multi-mode",
        "authority",
        "max-early-data",
        "early-data-header-name",
        "reality-public-key",
        "public-key",
        "reality-short-id",
        "short-id",
    ];
    if let Some(sni) = kv_get(kv, &["sni", "server-name", "serverName", "servername"]) {
        // A scalar SNI outside a stored serverNames list is kept
        // as-is: node_sni_invalid then skips the node in
        // subscriptions and the post-import warning names it,
        // instead of one spelling silently winning here.
        security.insert("sni".into(), json!(sni));
    }
    if let Some(v) = kv_bool(
        kv,
        &[
            "support-x25519mlkem768",
            "supportX25519Mlkem768",
            "support_x25519_mlkem768",
        ],
    ) {
        settings.insert("supportX25519Mlkem768".into(), json!(v));
    } else if kv_get(
        kv,
        &[
            "support-x25519mlkem768",
            "supportX25519Mlkem768",
            "support_x25519_mlkem768",
        ],
    )
    .is_some()
    {
        // Present but unparsable: keep verbatim so the invalid
        // check skips/warns instead of defaulting on.
        let raw = kv_get(
            kv,
            &[
                "support-x25519mlkem768",
                "supportX25519Mlkem768",
                "support_x25519_mlkem768",
            ],
        )
        .unwrap();
        settings.insert("supportX25519Mlkem768".into(), json!(raw));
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
    // Certificate pins, by kind: whole-certificate spellings
    // (server-cert-fingerprint-sha256 / tls-cert-sha256 / ...)
    // land in certFingerprint, SPKI spellings
    // (tls-pubkey-sha256) in certPublicKeyFingerprint — the two
    // hashes differ and must not collapse into one field.
    // Agreeing aliases collapse to the canonical key;
    // disagreeing whole-cert values are both kept so the
    // conflict check skips/warns instead of one silently winning.
    {
        let pins: Vec<&str> = [
            "server-cert-fingerprint-sha256",
            "tls-cert-sha256",
            "cert-fingerprint",
            "certFingerprint",
            "pinSHA256",
        ]
        .iter()
        .filter_map(|k| kv_get(kv, &[k]))
        .collect();
        if let Some(pin) = pins.first() {
            security.insert("certFingerprint".into(), json!(pin));
            if let Some(other) = pins.iter().find(|p| !p.eq_ignore_ascii_case(pin)) {
                security.insert("pinSHA256".into(), json!(other));
            }
        }
        insert_str(
            security,
            "certPublicKeyFingerprint",
            kv_get(kv, &["tls-pubkey-sha256", "certPublicKeyFingerprint"]),
        );
    }
    if let Some(ech) = kv_get(kv, &["ech", "ech-config"]) {
        security.insert("ech".into(), json!({ "enabled": true, "config": ech }));
    }
    // Surge `client-fingerprint` (chromium-155/apple-26/auto/
    // none) and the legacy invented `tls-profile` spelling both
    // map back to the stored uTLS name. Whole-value whitelist,
    // never truncated: `chrome-120` is not `chrome`, and an
    // unknown profile (netscape, ...) is warned about instead
    // of being stored as a fingerprint no client knows.
    {
        let mut mapped: Vec<String> = Vec::new();
        for (key, raw) in [
            ("client-fingerprint", kv_get(kv, &["client-fingerprint"])),
            ("tls-profile", kv_get(kv, &["tls-profile", "tlsProfile"])),
        ] {
            let Some(raw) = raw else { continue };
            if matches!(protocol, "hysteria2" | "tuic" | "naive") {
                warnings.push(format!("{name}: {key} ignored on import"));
                continue;
            }
            let fp = match raw.trim().to_ascii_lowercase().as_str() {
                "chromium-155" => Some("chrome".to_string()),
                // Surge `auto` currently means apple-26.
                "apple-26" | "auto" => Some("safari".to_string()),
                "none" => Some("none".to_string()),
                // The legacy tls-profile spelling carried uTLS
                // names; client-fingerprint itself only knows
                // the four Surge values above.
                other if key == "tls-profile"
                    && normalize_fingerprint(other, "share").is_some() =>
                {
                    Some(other.to_string())
                }
                _ => None,
            };
            match fp {
                Some(fp) => mapped.push(fp),
                None => warnings.push(format!(
                    "{name}: unknown {key} {} ignored on import",
                    warning_token(raw)
                )),
            }
        }
        if let Some(fp) = mapped.first() {
            security.insert("fingerprint".into(), json!(fp));
            if let Some(other) = mapped.iter().find(|v| *v != fp) {
                // Conflicting spellings kept as two aliases so
                // the fingerprint conflict check skips/warns.
                security.insert("fp".into(), json!(other));
            }
        }
    }
    if let Some(password) = kv_get(kv, &["shadow-tls-password", "shadow-tls-pass"]) {
        let handshake = kv_get(kv, &["shadow-tls-sni", "sni"]).unwrap_or("");
        security.insert("type".into(), json!("shadowtls"));
        if !handshake.is_empty() {
            security.insert("sni".into(), json!(handshake));
            security.insert("shadowTlsHandshakeHost".into(), json!(handshake));
        }
        security.insert("shadowTlsPassword".into(), json!(password));
        insert_shadowtls_version(
            security,
            kv_get(kv, &["shadow-tls-version"]).map(|v| json!(v)).as_ref(),
        );
    }
    if let Some(v) = kv_bool(kv, &["udp", "udp-relay"]) {
        settings.entry("udp".to_string()).or_insert_with(|| json!(v));
    }
    if let Some(v) = kv_bool(kv, &["fast-open", "tfo", "tcpFastOpen", "tcp-fast-open", "tcp_fast_open"]) {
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
        } else if !mode.trim().is_empty() {
            warnings.push(format!("{name}: ip-mode ignored on import"));
        }
    }
    // Handled/common comparison ignores case and -/_ spelling
    // differences, matching kv_get: packetEncoding consumed via
    // the packet-encoding entry is not an unknown parameter.
    let norm_key = |k: &str| -> String {
        k.chars()
            .filter(|c| !matches!(c, '-' | '_'))
            .flat_map(|c| c.to_lowercase())
            .collect()
    };
    for (k, _) in kv {
        let nk = norm_key(k);
        if !handled.iter().any(|h| norm_key(h) == nk)
            && !COMMON.iter().any(|h| norm_key(h) == nk)
            && !TEXT_IGNORE_KEYS.iter().any(|h| norm_key(h) == nk)
        {
            warnings.push(format!(
                "{name}: unknown parameter {} ignored on import",
                warning_token(k)
            ));
        }
    }
}

fn wg_text_settings(
    name: &str,
    client_key: &str,
    addresses: &[String],
    dns: &str,
    mtu: Option<i64>,
    peer: &TextKv,
    warnings: &mut Vec<String>,
) -> Option<(String, u16, serde_json::Map<String, Value>)> {
    // Peer keys nobody consumes must warn, not vanish (the
    // interface-level handled check never sees inside peer=()).
    const PEER_HANDLED: &[&str] = &[
        "endpoint",
        "public-key",
        "publickey",
        "public_key",
        "preshared-key",
        "pre-shared-key",
        "peer-pre-shared-key",
        "presharedkey",
        "preshared_key",
        "pre_shared_key",
        "psk",
        "allowed-ips",
        "allowedips",
        "allowed_ips",
        "dns",
        "dns-server",
        "dnsserver",
        "dns-servers",
        "dnsservers",
        "dns_servers",
        "reserved",
        "keepalive",
        "persistent-keepalive",
        "persistent_keepalive",
    ];
    for (k, _) in peer {
        if !PEER_HANDLED.iter().any(|h| h.eq_ignore_ascii_case(k)) {
            warnings.push(format!(
                "{name}: unknown WireGuard peer parameter {} ignored on import",
                warning_token(k)
            ));
        }
    }
    let (host, port) = split_endpoint(kv_get(peer, &["endpoint"])?)?;
    let mut settings = serde_json::Map::new();
    if !client_key.is_empty() {
        settings.insert("peerPrivateKey".into(), json!(client_key));
        settings.insert("privateKey".into(), json!(client_key));
    }
    if let Some(pk) = kv_get(peer, &["public-key", "publicKey", "public_key"]) {
        settings.insert("publicKey".into(), json!(pk));
        settings.insert("peerPublicKey".into(), json!(pk));
    }
    insert_str(
        &mut settings,
        "preSharedKey",
        kv_get(peer, &["preshared-key", "pre-shared-key", "peer-pre-shared-key", "presharedkey", "preSharedKey", "presharedKey", "peerPreSharedKey", "pre_shared_key", "psk"]),
    );
    if !addresses.is_empty() {
        settings.insert("address".into(), json!(addresses));
        settings.insert("peerAddress".into(), json!(addresses[0]));
    }
    // Interface DNS wins; a peer-level dns alias fills the gap
    // instead of being dropped.
    let peer_dns = kv_get(
        peer,
        &[
            "dns", "dns-server", "dnsServer", "dns-servers", "dnsServers",
            "dns_servers",
        ],
    )
    .unwrap_or("");
    let effective_dns = if dns.is_empty() { peer_dns } else { dns };
    insert_str(
        &mut settings,
        "dns",
        Some(effective_dns).filter(|s| !s.is_empty()),
    );
    if let Some(allowed) = kv_get(peer, &["allowed-ips", "allowedips", "allowed_ips"]) {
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
    if let Some(v) = kv_i64(
        peer,
        &["keepalive", "persistent-keepalive", "persistent_keepalive"],
    ) {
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


/// Quantumult X `[server_local]` line:
/// `protocol=host:port, key=value, ..., tag=Name`. Translated
/// into the Surge/Loon text form and handed to
/// `parse_text_node_line`, so protocol arms, common keys and
/// unknown-key warnings stay single-sourced. QX spellings
/// mapped here: method/password (uuid), obfs=ws/wss/over-tls,
/// obfs-host/obfs-uri (ws), tls-host, tls-verification,
/// vless-flow; everything else passes through under its own
/// name (public-key, short-id, over-tls, udp-relay, aead...).
fn parse_qx_node_line(
    line: &str,
    wg_sections: &std::collections::HashMap<String, Vec<(String, String)>>,
    warnings: &mut Vec<String>,
) -> Vec<ShareNode> {
    let tokens = split_top_level(line);
    let Some((proto_raw, endpoint)) = tokens.first().and_then(|t| t.split_once('=')) else {
        warnings.push("line skipped (unrecognized Quantumult X line)".to_string());
        return Vec::new();
    };
    let proto_owned = proto_raw.trim().to_ascii_lowercase();
    let proto = match proto_owned.as_str() {
        "ss" => "shadowsocks",
        other => other,
    };
    let Some((host, port)) = split_endpoint(endpoint.trim()) else {
        warnings.push(format!(
            "{} line skipped: invalid server endpoint in Quantumult X line",
            warning_token(proto)
        ));
        return Vec::new();
    };
    let mut tag: Option<String> = None;
    let mut obfs_mode: Option<String> = None;
    let mut obfs_host: Option<String> = None;
    let mut obfs_uri: Option<String> = None;
    let mut parts: Vec<String> = Vec::new();
    for token in tokens.iter().skip(1) {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "tag" => tag = Some(value.to_string()),
            "method" => {
                if proto != "vless" {
                    parts.push(format!("encrypt-method={value}"));
                }
            }
            "password" if matches!(proto, "vless" | "vmess") => {
                parts.push(format!("username={value}"));
            }
            "obfs" => obfs_mode = Some(value.to_ascii_lowercase()),
            "obfs-host" => obfs_host = Some(value.to_string()),
            "obfs-uri" => obfs_uri = Some(value.to_string()),
            "tls-host" | "tls-name" => parts.push(format!("sni={value}")),
            "tls-verification" => {
                let skip = matches!(value, "false" | "0" | "no");
                parts.push(format!("skip-cert-verify={skip}"));
            }
            "vless-flow" => parts.push(format!("flow={value}")),
            _ => parts.push(format!("{key}={value}")),
        }
    }
    match obfs_mode.as_deref() {
        Some("ws") | Some("wss") => {
            parts.push("ws=true".to_string());
            if obfs_mode.as_deref() == Some("wss") {
                parts.push("tls=true".to_string());
            }
            if let Some(host) = obfs_host.take() {
                parts.push(format!("host={host}"));
            }
            if let Some(uri) = obfs_uri.take() {
                parts.push(format!("ws-path={uri}"));
            }
        }
        Some("over-tls") => parts.push("over-tls=true".to_string()),
        Some(mode) => {
            // ss simple-obfs modes (http/tls) keep their
            // spelling; the ss arm validates them.
            parts.push(format!("obfs={mode}"));
            if let Some(host) = obfs_host.take() {
                parts.push(format!("obfs-host={host}"));
            }
            if let Some(uri) = obfs_uri.take() {
                parts.push(format!("obfs-uri={uri}"));
            }
        }
        None => {
            if let Some(host) = obfs_host.take() {
                parts.push(format!("obfs-host={host}"));
            }
            if let Some(uri) = obfs_uri.take() {
                parts.push(format!("obfs-uri={uri}"));
            }
        }
    }
    let name = tag
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| format!("{proto}-{}", endpoint.trim()))
        .replace('=', " ");
    let translated = if parts.is_empty() {
        format!("{name} = {proto}, {host}, {port}")
    } else {
        format!("{name} = {proto}, {host}, {port}, {}", parts.join(", "))
    };
    parse_text_node_line(&translated, wg_sections, warnings)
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
        warnings.push("line skipped (unrecognized)".to_string());
        return Vec::new();
    };
    let name = name_raw.trim();
    // Quantumult X spells lines `protocol=host:port, k=v`.
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "shadowsocks" | "trojan" | "vmess" | "vless" | "hysteria2" | "snell" | "http"
            | "socks5" | "anytls" | "ss"
    ) && rest.trim().split(',').next().is_some_and(|t| t.contains(':'))
    {
        return parse_qx_node_line(line, wg_sections, warnings);
    }
    let tokens = split_top_level(rest);
    if tokens.is_empty() {
        warnings.push(format!("{name}: empty node line skipped"));
        return Vec::new();
    }
    let proto = tokens[0].trim().to_ascii_lowercase();
    let (positional, kv) = parse_kv_tokens(&tokens[1..]);
    // A repeated key with a different value (`sni=a, sni=b`,
    // `password=x, password=y`) has no honest winner: skip the
    // node with a warning instead of first-wins silently
    // changing its SNI/credential. Identical repeats are fine.
    {
        let mut seen: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        for (k, v) in &kv {
            if let Some(prev) = seen.get(k.as_str()) {
                if *prev != v.as_str() && !prev.is_empty() && !v.is_empty() {
                    warnings.push(format!(
                        "{name}: duplicate parameter {} with conflicting values, node skipped",
                        warning_token(k)
                    ));
                    return Vec::new();
                }
            } else {
                seen.insert(k.as_str(), v.as_str());
            }
        }
    }
    let host_port = |positional: &[String]| -> Option<(String, u16)> {
        let host = positional.first()?.clone();
        let port = parse_import_port(positional.get(1)?)?;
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
                        "{name}: ss obfs={} not supported, node skipped",
                        warning_token(obfs)
                    ));
                    return Vec::new();
                }
            }
            if let Some(v) = kv_bool(&kv, &["udp-over-tcp", "udpOverTcp", "udp_over_tcp"]) {
                settings.insert("udpOverTcp".into(), json!(v));
            }
            if let Some(v) = kv_i64(
                &kv,
                &[
                    "udp-over-tcp-version",
                    "udpOverTcpVersion",
                    "udp_over_tcp_version",
                ],
            ) {
                settings.insert("udpOverTcpVersion".into(), json!(v));
            }
            if let Some(v) = kv_bool(&kv, &["multiplex", "smux"]) {
                settings.insert("multiplex".into(), json!(v));
            }
            // multiplexOpts flat spellings (camel/kebab/snake),
            // same shape the share-link query carries.
            {
                let mut opts = serde_json::Map::new();
                insert_str(&mut opts, "protocol", kv_get(&kv, &["multiplexProtocol", "multiplex-protocol", "multiplex_protocol"]));
                if let Some(v) = kv_bool(&kv, &["multiplexPadding", "multiplex-padding", "multiplex_padding"]) {
                    opts.insert("padding".into(), json!(v));
                }
                for (key, aliases) in [
                    ("maxConnections", &["multiplexMaxConnections", "multiplex-max-connections", "multiplex_max_connections"][..]),
                    ("minStreams", &["multiplexMinStreams", "multiplex-min-streams", "multiplex_min_streams"][..]),
                    ("maxStreams", &["multiplexMaxStreams", "multiplex-max-streams", "multiplex_max_streams"][..]),
                ] {
                    if let Some(v) = kv_i64(&kv, aliases) {
                        opts.insert(key.into(), json!(v));
                    }
                }
                let mut brutal = serde_json::Map::new();
                if let Some(v) = kv_bool(&kv, &["multiplexBrutal", "multiplex-brutal", "multiplex_brutal"]) {
                    brutal.insert("enabled".into(), json!(v));
                }
                for (key, aliases) in [
                    ("upMbps", &["multiplexBrutalUp", "multiplex-brutal-up", "multiplex_brutal_up"][..]),
                    ("downMbps", &["multiplexBrutalDown", "multiplex-brutal-down", "multiplex_brutal_down"][..]),
                ] {
                    if let Some(v) = kv_i64(&kv, aliases) {
                        brutal.insert(key.into(), json!(v));
                    }
                }
                if !brutal.is_empty() {
                    opts.insert("brutal".into(), Value::Object(brutal));
                }
                if !opts.is_empty() {
                    settings.insert("multiplexOpts".into(), Value::Object(opts));
                }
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
                    "udp-over-tcp-version",
                    "multiplex",
                    "smux",
                    "multiplexProtocol", "multiplex-protocol", "multiplex_protocol",
                    "multiplexPadding", "multiplex-padding", "multiplex_padding",
                    "multiplexMaxConnections", "multiplex-max-connections",
                    "multiplex_max_connections", "multiplexMinStreams",
                    "multiplex-min-streams", "multiplex_min_streams",
                    "multiplexMaxStreams", "multiplex-max-streams",
                    "multiplex_max_streams", "multiplexBrutal",
                    "multiplex-brutal", "multiplex_brutal", "multiplexBrutalUp",
                    "multiplex-brutal-up", "multiplex_brutal_up",
                    "multiplexBrutalDown", "multiplex-brutal-down",
                    "multiplex_brutal_down",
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
                    ("idleSessionCheckInterval", &["idle-session-check-interval", "idleSessionCheckInterval", "idle_session_check_interval"][..]),
                    ("idleSessionTimeout", &["idle-session-timeout", "idleSessionTimeout", "idle_session_timeout"][..]),
                    ("minIdleSession", &["min-idle-session", "minIdleSession", "min_idle_session"][..]),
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
                if let Some(aid) = kv_i64(&kv, &["alterid", "alter-id", "alterId", "alter_id"]) {
                    settings.insert("alterId".into(), json!(aid));
                } else if kv_bool(&kv, &["vmess-aead", "aead"]) == Some(true) {
                    settings.insert("alterId".into(), json!(0));
                } else if kv_bool(&kv, &["vmess-aead", "aead"]) == Some(false) {
                    // QX/Surge legacy header flag: the numeric
                    // alterId is not carried, 64 is the legacy
                    // convention aead=false stands for. Without
                    // this the import defaulted to AEAD (0) and
                    // the node silently changed auth mode.
                    settings.insert("alterId".into(), json!(64));
                }
                if let Some(v) = kv_bool(&kv, &["global-padding", "globalPadding", "global_padding"]) {
                    settings.insert("globalPadding".into(), json!(v));
                }
                if let Some(v) =
                    kv_bool(&kv, &["authenticated-length", "authenticatedLength", "authenticated_length"])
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
                // Surge/Loon encryption parts, with or without
                // each other: preserved as parts, never spliced
                // into a fabricated client string. Without a
                // valid `encryption` string the node is
                // missing-client and every subscription skips it.
                let enc_mode = kv_get(&kv, &["encryption-mode", "encryptionMode", "encryption_mode"]);
                let enc_rtt = kv_get(&kv, &["encryption-rtt", "encryptionRtt", "encryption_rtt"]);
                let enc_keys =
                    kv_get(&kv, &["encryption-public-keys", "encryptionPublicKeys", "encryption_public_keys"]);
                if enc_mode.is_some_and(|m| m != "none")
                    || enc_rtt.is_some()
                    || enc_keys.is_some()
                {
                    if let Some(mode) = enc_mode.filter(|m| *m != "none") {
                        settings.insert("encryptionMode".into(), json!(mode));
                    }
                    insert_str(&mut settings, "encryptionRtt", enc_rtt);
                    insert_str(&mut settings, "encryptionPublicKeys", enc_keys);
                    // With no valid client string the post-import
                    // missing-client warning already covers this
                    // node; a second degraded warning for the same
                    // fact would double-count it.
                    if kv_get(&kv, &["encryption"])
                        .is_some_and(valid_mlkem_string)
                    {
                        warnings.push(format!(
                            "{name}: vless encryption-mode parts preserved but may not be emitted by every subscription format"
                        ));
                    }
                }
            }
            if let Some(pe) = kv_get(
                &kv,
                &["packet-encoding", "packetEncoding", "packet_encoding"],
            ) {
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
                    "aead",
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
            // Both type-specific passwords, or an `obfs=` type
            // contradicting the password key, cannot both win.
            let salamander_pw = kv_get(&kv, &["salamander-password"]);
            let gecko_pw = kv_get(&kv, &["gecko-password", "gecko-password-base64"]);
            let declared_obfs = kv_get(&kv, &["obfs", "obfs-type"])
                .map(|v| v.trim().to_ascii_lowercase());
            if (salamander_pw.is_some() && gecko_pw.is_some())
                || (declared_obfs.as_deref() == Some("gecko") && salamander_pw.is_some())
                || (declared_obfs.as_deref() == Some("salamander") && gecko_pw.is_some())
            {
                warnings.push(format!(
                    "{name}: conflicting hysteria2 obfs passwords, node skipped"
                ));
                return Vec::new();
            }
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
                } else if let Some(ty) = declared_obfs.as_deref() {
                    // `obfs=gecko, obfs-password=...` spelling.
                    match (ty, kv_get(&kv, &["obfs-password", "obfsPassword"])) {
                        ("gecko" | "salamander", Some(p)) => {
                            (Some(if ty == "gecko" { "gecko" } else { "salamander" }), Some(p.to_string()))
                        }
                        ("gecko" | "salamander", None) => {
                            warnings.push(format!(
                                "{name}: hysteria2 obfs={ty} without password, node skipped"
                            ));
                            return Vec::new();
                        }
                        ("none" | "", _) => (None, None),
                        (other, _) => {
                            warnings.push(format!(
                                "{name}: hysteria2 obfs={} not supported, node skipped",
                                warning_token(other)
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
                ("down", &["download-bandwidth", "downloadBandwidth", "download_bandwidth", "down", "down_mbps", "downMbps", "down-mbps"][..]),
                ("up", &["upload-bandwidth", "uploadBandwidth", "upload_bandwidth", "up", "up_mbps", "upMbps", "up-mbps"][..]),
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
                kv_get(&kv, &["bbr-profile", "bbrProfile", "bbr_profile"]),
            );
            if let Some(v) = kv_bool(&kv, &["ignore-client-bandwidth", "ignoreClientBandwidth", "ignore_client_bandwidth"]) {
                settings.insert("ignoreClientBandwidth".into(), json!(v));
            }
            for (key, aliases) in [
                (
                    "obfsMinPacketSize",
                    &["gecko-min-packet-size", "obfs-min-packet-size", "obfsMinPacketSize", "geckoMinPacketSize", "minPacketSize", "obfs_min_packet_size", "gecko_min_packet_size", "min_packet_size", "min-packet-size"][..],
                ),
                (
                    "obfsMaxPacketSize",
                    &["gecko-max-packet-size", "obfs-max-packet-size", "obfsMaxPacketSize", "geckoMaxPacketSize", "maxPacketSize", "obfs_max_packet_size", "gecko_max_packet_size", "max_packet_size", "max-packet-size"][..],
                ),
            ] {
                if let Some(v) = kv_i64(&kv, aliases) {
                    settings.insert(key.into(), json!(v));
                } else if let Some(raw) = kv_get(&kv, aliases) {
                    // Present but unparsable: keep it verbatim so
                    // the obfs-usable check skips/warns instead of
                    // silently using default packet sizes.
                    settings.insert(key.into(), json!(raw));
                }
            }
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
                    "obfs",
                    "obfs-type",
                    "obfs-password",
                    "port-hopping",
                    "server-ports",
                    "ports",
                    "port-hopping-interval",
                    "hop-interval",
                    "download-bandwidth",
                    "downloadBandwidth",
                    "download_bandwidth",
                    "upload-bandwidth",
                    "uploadBandwidth",
                    "upload_bandwidth",
                    "up",
                    "down",
                    "up_mbps",
                    "down_mbps",
                    "upMbps",
                    "downMbps",
                    "up-mbps",
                    "down-mbps",
                    "bbr-profile",
                    "ignore-client-bandwidth",
                    "gecko-min-packet-size",
                    "gecko-max-packet-size",
                    "obfs-min-packet-size",
                    "obfs-max-packet-size",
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
                kv_get(&kv, &["congestion-control", "congestion-controller", "congestionControl", "congestion_control"]),
            );
            insert_str(
                &mut settings,
                "udpRelayMode",
                kv_get(&kv, &["udp-relay-mode", "udpRelayMode", "udp_relay_mode"]),
            );
            if let Some(v) = kv_bool(&kv, &["disable-sni", "disableSni", "disable_sni"]) {
                settings.insert("disableSni".into(), json!(v));
            }
            if let Some(v) = kv_bool(&kv, &["reduce-rtt", "zero-rtt", "zero_rtt", "reduceRtt"]) {
                settings.insert("zeroRtt".into(), json!(v));
                settings.insert("reduceRtt".into(), json!(v));
            }
            if let Some(v) = kv_bool(&kv, &["udp-over-stream", "udpOverStream", "udp_over_stream"]) {
                settings.insert("udpOverStream".into(), json!(v));
            }
            for (key, aliases) in [
                ("heartbeat", &["heartbeat", "heartbeat-interval", "heartbeat_interval"][..]),
                ("authTimeout", &["auth-timeout", "auth_timeout", "authTimeout"][..]),
            ] {
                if let Some(raw) = kv_get(&kv, aliases) {
                    if let Some(secs) = parse_duration_secs(&json!(raw)) {
                        settings.insert(key.into(), json!(secs));
                    }
                }
            }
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
                    "udp-relay-mode",
                    "disable-sni",
                    "reduce-rtt",
                    "zero-rtt",
                    "udp-over-stream",
                    "heartbeat",
                    "heartbeat-interval",
                    "auth-timeout",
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
            insert_str(&mut settings, "obfsHost", kv_get(&kv, &["obfs-host", "obfs_host", "obfsHost"]));
            insert_str(&mut settings, "obfsUri", kv_get(&kv, &["obfs-uri", "obfs_uri", "obfsUri"]));
            insert_str(&mut settings, "userkey", kv_get(&kv, &["userkey", "user-key", "user_key", "userKey"]));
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
            let port_range = kv_get(&kv, &["port-range", "port_range", "portRange"])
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
                .and_then(parse_import_port)
                .or_else(|| {
                    port_range
                        .as_deref()
                        .and_then(|r| r.split('-').next())
                        .and_then(parse_import_port)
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
                kv_get(&kv, &["traffic-pattern", "trafficPattern", "traffic_pattern"]),
            );
            insert_str(
                &mut settings,
                "mieruMultiplexing",
                kv_get(&kv, &["multiplexing"]),
            );
            insert_str(
                &mut settings,
                "mieruHandshakeMode",
                kv_get(&kv, &["handshake-mode", "handshake_mode", "handshakeMode"]),
            );
            if let Some(mtu) = kv_i64(&kv, &["mtu"]) {
                settings.insert("mtu".into(), json!(mtu));
            }
            insert_str(
                &mut settings,
                "dnsStrategy",
                kv_get(&kv, &["dns-strategy", "dns_strategy", "dnsStrategy"]),
            );
            insert_str(&mut settings, "listen", kv_get(&kv, &["listen"]));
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
                    "port_range",
                    "portRange",
                    "traffic-pattern",
                    "multiplexing",
                    "handshake-mode",
                    "handshake_mode",
                    "mtu",
                    "dns-strategy",
                    "listen",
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
                let dns = kv_get(
                    &section_kv,
                    &[
                        "dns-server", "dnsServer", "dnsServers", "dns-servers",
                        "dns_servers", "dns",
                    ],
                )
                .unwrap_or("")
                .to_string();
                for (k, _) in &section_kv {
                    if !matches!(
                        k.to_ascii_lowercase().as_str(),
                        "private-key" | "self-ip" | "self-ip-v6" | "dns-server"
                            | "dnsserver" | "dnsservers" | "dns-servers"
                            | "dns_servers" | "dns" | "mtu"
                    ) {
                        warnings.push(format!(
                            "{name}: unknown WireGuard section parameter {} ignored on import",
                            warning_token(k)
                        ));
                    }
                }
                let mtu = kv_i64(&section_kv, &["mtu"]);
                let mut nodes = Vec::new();
                let mut peer_skipped = 0usize;
                for (k, v) in section {
                    if k != "peer" {
                        continue;
                    }
                    let inner = v.trim().trim_start_matches('(').trim_end_matches(')');
                    let (_, peer_kv) = parse_kv_tokens(&split_top_level(inner));
                    match wg_text_settings(name, &client_key, &addresses, &dns, mtu, &peer_kv, warnings) {
                        Some((host, port, mut settings)) => {
                            insert_str(
                                &mut settings,
                                "dialerProxy",
                                kv_get(&kv, &["underlying-proxy", "chain"]),
                            );
                            nodes.push(text_node(
                                name,
                                "wireguard",
                                host,
                                port,
                                settings,
                                transport.clone(),
                                security.clone(),
                            ))
                        }
                        None => {
                            peer_skipped += 1;
                            warnings.push(format!(
                                "{name}: WireGuard peer without endpoint skipped"
                            ));
                        }
                    }
                }
                // The per-peer warnings already count every lost
                // peer; the section summary is only for a section
                // with no peers at all, else it double-counts.
                if nodes.is_empty() && peer_skipped == 0 {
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
            let dns = [
                kv_get(
                    &kv,
                    &[
                        "dns", "dnsServers", "dns-servers", "dns-server",
                        "dnsServer", "dns_servers",
                    ],
                ),
                kv_get(&kv, &["dnsv6"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(",");
            // Top-level Loon WG keys nobody consumes warn too.
            for (k, _) in &kv {
                if !matches!(
                    k.to_ascii_lowercase().as_str(),
                    "private-key" | "interface-ip" | "interface-ipv6" | "dns"
                        | "dnsservers" | "dns-servers" | "dns-server"
                        | "dnsserver" | "dns_servers" | "dnsv6" | "mtu" | "peers"
                        | "keepalive" | "udp" | "underlying-proxy" | "chain"
                ) && !TEXT_IGNORE_KEYS
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(k))
                {
                    warnings.push(format!(
                        "{name}: unknown parameter {} ignored on import",
                        warning_token(k)
                    ));
                }
            }
            let mtu = kv_i64(&kv, &["mtu"]);
            let Some(peers_raw) = kv_get(&kv, &["peers"]) else {
                warnings.push(format!(
                    "{name}: wireguard line without section-name or peers skipped"
                ));
                return Vec::new();
            };
            let inner = peers_raw.trim().trim_start_matches('[').trim_end_matches(']');
            let mut nodes = Vec::new();
            let mut peer_skipped = 0usize;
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
                match wg_text_settings(name, &client_key, &addresses, &dns, mtu, &peer_kv, warnings) {
                    Some((host, port, mut settings)) => {
                        insert_str(
                            &mut settings,
                            "dialerProxy",
                            kv_get(&kv, &["underlying-proxy", "chain"]),
                        );
                        nodes.push(text_node(
                            name,
                            "wireguard",
                            host,
                            port,
                            settings,
                            transport.clone(),
                            security.clone(),
                        ))
                    }
                    None => {
                        peer_skipped += 1;
                        warnings.push(format!(
                            "{name}: WireGuard peer without endpoint skipped"
                        ));
                    }
                }
            }
            if nodes.is_empty() && peer_skipped == 0 {
                warnings.push(format!(
                    "{name}: wireguard line without section-name or peers skipped"
                ));
            }
            nodes
        }
        other => {
            // Only a node-shaped line (protocol word + host/port)
            // earns the unsupported-protocol warning naming both.
            // Anything else is an unrecognized line: echoing its
            // tokens would leak whatever followed the first '='
            // (e.g. `password=...` in a stray text line) into
            // persisted import warnings.
            let proto_word = !other.is_empty()
                && other.len() <= 32
                && other
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '_' | '-'));
            if proto_word && host_port(&positional).is_some() {
                warnings.push(format!(
                    "{name}: protocol {other} is not supported on import, node skipped"
                ));
            } else {
                warnings.push("line skipped (unrecognized)".to_string());
            }
            Vec::new()
        }
    }
}

/// Warn about keys an importer did not consume, by name only
/// (never the value: values may be credentials). These are
/// degraded warnings: the node is imported, the key is not.
fn warn_unknown_keys(
    warnings: &mut Vec<String>,
    name: &str,
    source: &str,
    keys: impl Iterator<Item = String>,
    known: &[&str],
) {
    for k in keys {
        if !known.contains(&k.as_str()) {
            warnings.push(format!(
                "{name}: unknown {source} key {} ignored on import",
                warning_token(&k)
            ));
        }
    }
}

fn object_keys(v: &Value) -> Vec<String> {
    v.as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

/// Sanitize an upstream-controlled value echoed into an import
/// warning (unknown key name, obfs mode, tls-profile, proxy
/// type): only a short word-shaped token survives. Anything
/// else — a credential pasted into a key name, a token in a
/// type field, an over-long blob — becomes a placeholder, so
/// warnings can never carry secret material into responses or
/// persisted summaries. Node *names* are labels the operator
/// already sees and are not routed through here.
fn warning_token(value: &str) -> String {
    let v = value.trim();
    if !v.is_empty()
        && v.chars().count() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+'))
    {
        v.to_string()
    } else {
        "[已脱敏]".to_string()
    }
}

/// Redacted label for a skipped import line: scheme / protocol
/// word only, never the line itself (it may carry credentials).
fn redacted_line_label(line: &str) -> String {
    if let Some((scheme, _)) = line.split_once("://") {
        let scheme: String = scheme
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            .take(32)
            .collect();
        if !scheme.is_empty() {
            return format!("{scheme} link");
        }
    }
    "line".to_string()
}

/// A warning is degraded (node imported, something ignored or
/// preserved-but-unemittable) vs a skip (no node). The two are
/// counted separately by callers, so they are tagged apart.
fn warning_is_degraded(w: &str) -> bool {
    // Suffix-anchored on the importer's reason shapes, never a
    // substring: a node *named* "ignored on import" whose line
    // was skipped must stay a skip.
    let w = w.trim_end();
    w.ends_with("ignored on import")
        || w.ends_with("node imported but will be skipped in subscriptions")
        || w.ends_with("preserved but may not be emitted by every subscription format")
}

/// Warn about keys an importer recognizes (so they are not
/// "unknown") but does not consume: known-but-swallowed keys
/// get the same degraded warning instead of vanishing. Only
/// meaningful values warn; null/empty/false is no loss.
fn warn_swallowed_keys(
    warnings: &mut Vec<String>,
    name: &str,
    source: &str,
    obj: &Value,
    keys: &[&str],
) {
    for k in keys {
        let meaningful = match obj.get(k) {
            Some(Value::Null) | None => false,
            Some(Value::Bool(b)) => *b,
            Some(Value::String(v)) => !v.trim().is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(o)) => !o.is_empty(),
            Some(Value::Number(_)) => true,
        };
        if meaningful {
            warnings.push(format!(
                "{name}: {source} key {} ignored on import",
                warning_token(k)
            ));
        }
    }
}

pub fn parse_import_text(raw: &str) -> Vec<ShareNode> {
    parse_import_text_report(raw).0
}

/// Import with an explicit account of what was skipped or degraded:
/// unsupported protocols/transports and unknown parameters are
/// reported in the warnings instead of vanishing silently.
/// Warnings are tagged `[skipped]` (no node) or `[degraded]`
/// (node imported, a field ignored) so the two are never counted
/// as one; identical warnings collapse into one entry carrying a
/// `×N` count suffix so totals stay truthful.
pub fn parse_import_text_report(raw: &str) -> (Vec<ShareNode>, Vec<String>) {
    let (nodes, skipped, degraded) = parse_import_text_report_split(raw);
    let mut warnings = skipped;
    warnings.extend(degraded);
    (nodes, warnings)
}

/// Like [`parse_import_text_report`], with skip warnings and
/// degraded warnings as disjoint lists (a warning is in exactly
/// one of them, never both).
pub fn parse_import_text_report_split(
    raw: &str,
) -> (Vec<ShareNode>, Vec<String>, Vec<String>) {
    let (mut nodes, mut raw_warnings) = parse_import_text_inner(raw);
    // Hard caps: a hostile/huge source must not turn parsing
    // into unbounded memory/CPU. Excess is reported, not silent.
    const MAX_IMPORT_NODES: usize = 10_000;
    if nodes.len() > MAX_IMPORT_NODES {
        raw_warnings.push(format!(
            "import truncated: {} nodes over the {MAX_IMPORT_NODES} cap skipped",
            nodes.len() - MAX_IMPORT_NODES
        ));
        nodes.truncate(MAX_IMPORT_NODES);
    }
    // Nodes that import fine but no subscription can emit get a
    // degraded warning up front instead of vanishing later.
    for n in &nodes {
        if node_vless_encryption_missing_client(n) {
            raw_warnings.push(format!(
                "{}: vless encryption client string missing or invalid; node imported but will be skipped in subscriptions",
                n.name
            ));
        }
        if n.protocol == "hysteria2" && !hy2_obfs_usable(n) {
            raw_warnings.push(format!(
                "{}: hysteria2 obfs form unusable; node imported but will be skipped in subscriptions",
                n.name
            ));
        }
        if let Some((_, password, _)) = shadowtls_wrapper_params(n) {
            if password.is_empty() {
                raw_warnings.push(format!(
                    "{}: shadow-tls password empty; node imported but will be skipped in subscriptions",
                    n.name
                ));
            }
            if shadowtls_version_invalid(n) {
                raw_warnings.push(format!(
                    "{}: shadow-tls version invalid (only 2/3 supported); node imported but will be skipped in subscriptions",
                    n.name
                ));
            }
        }
        // Orphan multiplexOpts on an imported (external) ss
        // node: subscriptions skip it rather than dial plain,
        // so name that at import time.
        if n.protocol == "shadowsocks"
            && node_multiplex_enabled(n) != Some(true)
            && ["multiplexOpts", "multiplex-opts", "multiplex_opts"]
                .iter()
                .any(|k| {
                    n.settings
                        .get(k)
                        .is_some_and(|v| {
                            v.as_object().is_some_and(|o| !o.is_empty())
                        })
                })
        {
            raw_warnings.push(format!(
                "{}: shadowsocks multiplexOpts without multiplex; node imported but will be skipped in subscriptions",
                n.name
            ));
        }
        if n.protocol == "mieru"
            && matches!(mieru_traffic_pattern_string(&n.settings), Some(None))
        {
            raw_warnings.push(format!(
                "{}: mieru traffic-pattern cannot be encoded; node imported but will be skipped in subscriptions",
                n.name
            ));
        }
        // Stored forms no subscription can emit as written:
        // name them at import time, not only as a later skip.
        for (bad, what) in [
            (node_packet_encoding_invalid(n), "packetEncoding invalid or conflicting"),
            (
                node_is_reality(n) && node_support_x25519_mlkem768_invalid(n),
                "support-x25519mlkem768 invalid or conflicting",
            ),
            (node_cert_fingerprint_invalid(n), "certificate pin invalid or conflicting"),
            (node_sni_invalid(n), "SNI/serverNames invalid or conflicting"),
            (
                shadowtls_params_conflict(n),
                "shadow-tls password/host spellings conflict",
            ),
            (node_reality_missing_pbk(n), "reality public key missing"),
        ] {
            if bad {
                raw_warnings.push(format!(
                    "{}: {what}; node imported but will be skipped in subscriptions",
                    n.name
                ));
            }
        }
    }
    let mut skipped: Vec<(String, usize)> = Vec::new();
    let mut degraded: Vec<(String, usize)> = Vec::new();
    // HashMap index: linear find per warning is O(n^2) on a
    // source with tens of thousands of distinct warnings.
    let mut skipped_index: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut degraded_index: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for w in raw_warnings {
        let degraded_w = warning_is_degraded(&w);
        let (list, index, tag) = if degraded_w {
            (&mut degraded, &mut degraded_index, "[degraded] ")
        } else {
            (&mut skipped, &mut skipped_index, "[skipped] ")
        };
        let tagged = format!("{tag}{w}");
        match index.get(&tagged) {
            Some(&i) => list[i].1 += 1,
            None => {
                index.insert(tagged.clone(), list.len());
                list.push((tagged, 1));
            }
        }
    }
    // Nothing was imported at all: a "degraded" note (node
    // imported, field ignored) cannot be true of any node, so
    // it is a skip. Without this, a wholly-failed import/refresh
    // reported degraded-but-imported nodes that do not exist.
    if nodes.is_empty() && !degraded.is_empty() {
        for (tagged, n) in degraded.drain(..) {
            let retagged = tagged.replacen("[degraded] ", "[skipped] ", 1);
            if let Some(entry) = skipped.iter_mut().find(|(t, _)| *t == retagged) {
                entry.1 += n;
            } else {
                skipped.push((retagged, n));
            }
        }
    }
    let finish = |list: Vec<(String, usize)>| -> Vec<String> {
        list.into_iter()
            .map(|(t, n)| if n > 1 { format!("{t} ×{n}") } else { t })
            .collect()
    };
    (nodes, finish(skipped), finish(degraded))
}

fn parse_import_text_inner(raw: &str) -> (Vec<ShareNode>, Vec<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut warnings: Vec<String> = Vec::new();
    const MAX_IMPORT_LINES: usize = 20_000;
    const MAX_IMPORT_ITEMS: usize = 20_000;
    const MAX_RAW_WARNINGS: usize = 4_000;
    fn cap_warnings(warnings: &mut Vec<String>) {
        if warnings.len() > MAX_RAW_WARNINGS {
            warnings.truncate(MAX_RAW_WARNINGS);
            warnings.push("import warnings truncated (limit reached)".to_string());
        }
    }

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
                for (idx, o) in outbounds.iter().enumerate() {
                    if idx >= MAX_IMPORT_ITEMS {
                        warnings.push(format!(
                            "import truncated: sing-box outbounds over the {MAX_IMPORT_ITEMS} cap skipped"
                        ));
                        break;
                    }
                    let ty = value_str(o, &["type"]).unwrap_or("");
                    if matches!(
                        ty,
                        "selector" | "urltest" | "direct" | "block" | "dns" | "tor" | "ssh"
                    ) {
                        continue;
                    }
                    match parse_singbox_outbound_report(o, &by_tag, &mut warnings) {
                        Some(node) => nodes.push(node),
                        None => warnings.push(format!(
                            "{}: sing-box {} outbound skipped (unsupported or incomplete)",
                            value_str(o, &["tag"]).unwrap_or(ty),
                            warning_token(ty)
                        )),
                    }
                    cap_warnings(&mut warnings);
                }
                for (idx, e) in endpoints.unwrap_or(&empty).iter().enumerate() {
                    if idx >= MAX_IMPORT_ITEMS {
                        warnings.push(format!(
                            "import truncated: sing-box endpoints over the {MAX_IMPORT_ITEMS} cap skipped"
                        ));
                        break;
                    }
                    let ty = value_str(e, &["type"]).unwrap_or("");
                    let before = warnings.len();
                    let parsed = parse_singbox_endpoint_report(e, &mut warnings);
                    // Per-peer warnings already count the lost
                    // peers; the endpoint summary only covers an
                    // endpoint with no peer warnings (no peers /
                    // unsupported type), else it double-counts.
                    let peer_warned = warnings[before..]
                        .iter()
                        .any(|w| w.ends_with("WireGuard peer without endpoint skipped"));
                    if parsed.is_empty() && !peer_warned {
                        warnings.push(format!(
                            "{}: sing-box {} endpoint skipped (unsupported or incomplete)",
                            value_str(e, &["tag"]).unwrap_or(ty),
                            warning_token(ty)
                        ));
                    }
                    nodes.extend(parsed);
                    cap_warnings(&mut warnings);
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
                for (idx, p) in proxies.iter().enumerate() {
                    if idx >= MAX_IMPORT_ITEMS {
                        warnings.push(format!(
                            "import truncated: clash proxies over the {MAX_IMPORT_ITEMS} cap skipped"
                        ));
                        break;
                    }
                    match parse_clash_proxy_report(p, &mut warnings) {
                        Some(node) => nodes.push(node),
                        None => warnings.push(format!(
                            "{}: clash {} proxy skipped (unsupported or incomplete)",
                            value_str(p, &["name"]).unwrap_or("?"),
                            warning_token(value_str(p, &["type"]).unwrap_or("?"))
                        )),
                    }
                    cap_warnings(&mut warnings);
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
        let compact: String = trimmed.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        general_purpose::STANDARD
            .decode(&compact)
            .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&compact))
            .or_else(|_| general_purpose::URL_SAFE.decode(&compact))
            .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&compact))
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
    let mut skipped_lines = 0usize;
    for raw_line in decoded.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if lines.len() >= MAX_IMPORT_LINES {
            skipped_lines += 1;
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
        // [Proxy] (Surge/Loon) and [server_local] (Quantumult X)
        // carry node lines; other sections do not.
        if seen_section && lower != "proxy" && lower != "server_local" {
            continue;
        }
        lines.push(line.to_string());
    }
    if skipped_lines > 0 {
        warnings.push(format!(
            "import truncated: {skipped_lines} lines over the {MAX_IMPORT_LINES} cap skipped"
        ));
    }

    let mut nodes = Vec::new();
    for line in &lines {
        if line.contains("://") {
            let before = warnings.len();
            let parsed = parse_share_links_report(line, &mut warnings);
            // A specific skip warning (duplicate parameter, ...)
            // already counts this node; the generic line would
            // double-count it.
            if parsed.is_empty() && warnings.len() == before {
                warnings.push(format!(
                    "share link skipped (unsupported): {}",
                    redacted_line_label(line)
                ));
            }
            nodes.extend(parsed);
        } else if line.contains('=') {
            nodes.extend(parse_text_node_line(line, &wg_sections, &mut warnings));
        } else {
            warnings.push("line skipped (unrecognized)".to_string());
        }
        cap_warnings(&mut warnings);
    }
    (nodes, warnings)
}

fn qget<'a>(q: &'a std::collections::HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .filter_map(|k| q.get(*k).map(|v| v.as_str()))
        .find(|v| !v.is_empty())
}

fn qbool(q: &std::collections::HashMap<String, String>, keys: &[&str]) -> Option<bool> {
    for key in keys {
        if let Some(v) = q.get(*key) {
            match v.trim().to_ascii_lowercase().as_str() {
                "1" | "1.0" | "true" | "t" | "yes" | "y" | "on" => return Some(true),
                "0" | "0.0" | "false" | "f" | "no" | "n" | "off" => return Some(false),
                _ => {}
            }
        }
    }
    None
}

/// MultiplexOpts from share-link query parameters
/// (multiplexProtocol/Padding/MaxConnections/MinStreams/
/// MaxStreams/Brutal*), for every protocol that carries them.
fn multiplex_opts_from_query(
    qmap: &std::collections::HashMap<String, String>,
) -> Option<Value> {
    let mut opts = serde_json::Map::new();
    insert_str(&mut opts, "protocol", qget(qmap, &["multiplexProtocol", "multiplex-protocol", "multiplex_protocol"]));
    if let Some(v) = qbool(qmap, &["multiplexPadding", "multiplex-padding", "multiplex_padding"]) {
        opts.insert("padding".into(), json!(v));
    }
    for (key, params) in [
        ("maxConnections", &["multiplexMaxConnections", "multiplex-max-connections", "multiplex_max_connections"][..]),
        ("minStreams", &["multiplexMinStreams", "multiplex-min-streams", "multiplex_min_streams"][..]),
        ("maxStreams", &["multiplexMaxStreams", "multiplex-max-streams", "multiplex_max_streams"][..]),
    ] {
        if let Some(v) = qget(qmap, params).and_then(parse_i64_str) {
            opts.insert(key.into(), json!(v));
        }
    }
    let mut brutal = serde_json::Map::new();
    if let Some(v) = qbool(qmap, &["multiplexBrutal", "multiplex-brutal", "multiplex_brutal"]) {
        brutal.insert("enabled".into(), json!(v));
    }
    for (key, params) in [
        ("upMbps", &["multiplexBrutalUp", "multiplex-brutal-up", "multiplex_brutal_up"][..]),
        ("downMbps", &["multiplexBrutalDown", "multiplex-brutal-down", "multiplex_brutal_down"][..]),
    ] {
        if let Some(v) = qget(qmap, params).and_then(parse_i64_str) {
            brutal.insert(key.into(), json!(v));
        }
    }
    if !brutal.is_empty() {
        opts.insert("brutal".into(), Value::Object(brutal));
    }
    if opts.is_empty() {
        None
    } else {
        Some(Value::Object(opts))
    }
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
    let net_owned = normalize_net_name(
        qget(q, &["type", "net", "network", "transport"]).unwrap_or(default_net),
    );
    let net = net_owned.as_str();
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
    .and_then(parse_i64_str)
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

    let mut sec = qget(q, &["security"])
        .unwrap_or(default_sec)
        .trim()
        .to_ascii_lowercase();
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
    if let (Some(a), Some(b)) = (
        qget(q, &["sni"]),
        qget(q, &["servername", "serverName", "peer", "tls-host", "tls-name"]),
    ) {
        if !a.trim().eq_ignore_ascii_case(b.trim()) {
            security.insert("serverName".into(), json!(b));
        }
    }
    if let Some(names) = qget(q, &["serverNames", "server-names", "server_names"]) {
        let list: Vec<&str> = names
            .split(',')
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
            .collect();
        if !list.is_empty() {
            if security.get("sni").is_none() {
                security.insert("sni".into(), json!(list[0]));
            }
            security.insert("serverNames".into(), json!(list));
        }
    }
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
    {
        let pins: Vec<&str> = [
            "certFingerprint",
            "cert-fingerprint",
            "cert_fingerprint",
            "certificateFingerprint",
            "server-cert-fingerprint",
            "pinSHA256",
            "pcs",
        ]
        .iter()
        .filter_map(|k| qget(q, &[k]))
        .collect();
        if let Some(pin) = pins.first() {
            security.insert("certFingerprint".into(), json!(pin));
            if let Some(other) = pins.iter().find(|p| !p.eq_ignore_ascii_case(pin)) {
                security.insert("pinSHA256".into(), json!(other));
            }
        }
        // SPKI pin spellings are a different hash from
        // pinSHA256 above and store separately.
        insert_str(
            security,
            "certPublicKeyFingerprint",
            qget(
                q,
                &[
                    "certPublicKeyFingerprint",
                    "cert-public-key-fingerprint",
                    "tls-pubkey-sha256",
                ],
            ),
        );
    }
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
        insert_str(
            security,
            "spiderX",
            qget(q, &["spx", "spiderX", "spider-x", "spider_x"]),
        );
    }
    {
        let ech_config = qget(
            q,
            &["ech", "ech-config", "echConfig", "ech-opts", "echOpts", "ech_opts"],
        );
        let ech_query = qget(
            q,
            &[
                "ech-query",
                "echQuery",
                "ech_query",
                "queryServerName",
                "query-server-name",
                "query_server_name",
            ],
        );
        if ech_config.is_some() || ech_query.is_some() {
            let mut ech = serde_json::Map::new();
            ech.insert("enabled".into(), json!(true));
            insert_str(&mut ech, "config", ech_config);
            insert_str(&mut ech, "query_server_name", ech_query);
            security.insert("ech".into(), Value::Object(ech));
        }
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
    parse_share_link_report(link, &mut Vec::new())
}

fn parse_share_link_report(
    link: &str,
    warnings: &mut Vec<String>,
) -> Option<ShareNode> {
    let vmess_rest = if link
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"vmess://"))
    {
        link.get(8..)
    } else {
        None
    };
    if let Some(rest) = vmess_rest {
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
            let port = value_i64(&obj, &["port"])
                .filter(|v| (1..=65535).contains(v))? as u16;
            let name = obj
                .get("ps")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&server)
                .to_string();
            let net_owned = normalize_net_name(
                obj.get("net").and_then(|v| v.as_str()).unwrap_or("tcp"),
            );
            let net = net_owned.as_str();
            let tls_owned = obj
                .get("tls")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let tls = tls_owned.as_str();
            let mut settings = serde_json::Map::new();
            settings.insert(
                "uuid".into(),
                json!(obj.get("id").and_then(|v| v.as_str()).unwrap_or("")),
            );
            if let Some(aid) = value_i64(&obj, &["aid", "alterId", "alter_id", "alter-id"]) {
                settings.insert("alterId".into(), json!(aid));
            }
            if let Some(c) = value_str(&obj, &["scy", "cipher"]) {
                settings.insert(
                    "cipher".into(),
                    json!(c.trim().to_ascii_lowercase()),
                );
            }
            if let Some(v) = value_bool(&obj, SUPPORT_X25519_MLKEM768_KEYS) {
                settings.insert("supportX25519Mlkem768".into(), json!(v));
            } else if let Some(raw) = SUPPORT_X25519_MLKEM768_KEYS
                .iter()
                .find_map(|k| obj.get(*k))
                .filter(|v| !v.is_null())
            {
                settings.insert("supportX25519Mlkem768".into(), raw.clone());
            }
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
            if net == "xhttp" {
                insert_str(&mut transport, "mode", value_str(&obj, &["mode"]));
            }
            if let Some(v) = value_bool(&obj, &["multiMode", "multi-mode", "multi_mode"]) {
                transport.insert("multiMode".into(), json!(v));
            }
            let mut security = serde_json::Map::new();
            // Reality vmess JSON: tls="tls" (or "reality") plus
            // pbk/sid, optionally security="reality". A pbk alone
            // also marks Reality.
            let pbk = value_str(&obj, &["pbk", "publicKey", "public-key"]);
            let sec = if tls == "reality"
                || value_str(&obj, &["security"])
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("reality"))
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
            if let (Some(a), Some(b)) = (
                value_str(&obj, &["sni"]),
                value_str(&obj, &["serverName"]),
            ) {
                if !a.trim().eq_ignore_ascii_case(b.trim()) {
                    security.insert("serverName".into(), json!(b));
                }
            }
            {
                let names = value_str_list(
                    &obj,
                    &["serverNames", "server-names", "server_names"],
                );
                if !names.is_empty() {
                    if security.get("sni").is_none() {
                        security.insert("sni".into(), json!(names[0]));
                    }
                    security.insert("serverNames".into(), json!(names));
                }
            }
            // fp is the uTLS fingerprint; a bare `fingerprint`
            // field is the certificate pin (clash spelling).
            insert_str(&mut security, "fingerprint", value_str(&obj, &["fp"]));
            insert_str(&mut security, "publicKey", pbk);
            if let Some(sid) = value_str(&obj, &["sid", "shortId", "short-id"]) {
                security.insert("shortId".into(), json!(sid));
                security.insert("realityShortIds".into(), json!([sid]));
            }
            {
                let pins: Vec<&str> = [
                    "certFingerprint",
                    "cert-fingerprint",
                    "pinSHA256",
                    "pcs",
                    "fingerprint",
                ]
                .iter()
                .filter_map(|k| value_str(&obj, &[k]))
                .collect();
                if let Some(pin) = pins.first() {
                    security.insert("certFingerprint".into(), json!(pin));
                    if let Some(other) =
                        pins.iter().find(|p| !p.eq_ignore_ascii_case(pin))
                    {
                        security.insert("pinSHA256".into(), json!(other));
                    }
                }
                insert_str(
                    &mut security,
                    "certPublicKeyFingerprint",
                    value_str(
                        &obj,
                        &["certPublicKeyFingerprint", "tls-pubkey-sha256"],
                    ),
                );
                insert_str(
                    &mut security,
                    "spiderX",
                    value_str(&obj, &["spx", "spiderX", "spider-x", "spider_x"]),
                );
            }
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
            if let Some(v) = value_bool(&obj, &["multiplex", "smux"]) {
                settings.insert("multiplex".into(), json!(v));
            }
            if let Some(opts) = obj
                .get("multiplexOpts")
                .or_else(|| obj.get("multiplex-opts"))
                .or_else(|| obj.get("multiplex_opts"))
                .filter(|o| o.is_object())
            {
                settings.insert("multiplexOpts".into(), opts.clone());
            }
            insert_str(&mut settings, "dialerProxy", value_str(&obj, &["dialerProxy", "dialer-proxy"]));
            insert_str(&mut settings, "detour", value_str(&obj, &["detour"]));
            warn_unknown_keys(
                warnings,
                &name,
                "vmess link",
                object_keys(&obj).into_iter(),
                &[
                    "v", "ps", "add", "port", "id", "aid", "alterId", "scy", "cipher",
                    "net", "type", "host", "wsHost", "path", "tls", "sni", "serverName",
                    "security", "pbk", "publicKey", "public-key", "sid", "shortId",
                    "short-id", "udp", "packetEncoding", "packet-encoding",
                    "packet_encoding", "globalPadding", "global-padding",
                    "global_padding", "authenticatedLength", "authenticated-length",
                    "authenticated_length", "headers", "maxEarlyData", "max-early-data",
                    "max_early_data", "earlyDataHeaderName", "early-data-header-name",
                    "early_data_header_name", "authority", "multiMode", "multi-mode",
                    "multi_mode", "fp", "certFingerprint", "pinSHA256", "pcs",
                    "fingerprint", "ech", "ech-config", "echConfig", "allowInsecure",
                    "insecure", "skip-cert-verify", "alpn", "serviceName",
                    "dialerProxy", "dialer-proxy", "detour", "multiplex", "smux",
                    "multiplexOpts", "multiplex-opts", "multiplex_opts",
                    "supportX25519Mlkem768", "support-x25519mlkem768",
                    "support_x25519_mlkem768", "serverNames", "server-names",
                    "server_names", "cert-fingerprint", "spx", "spiderX",
                    "spider-x", "spider_x", "certPublicKeyFingerprint",
                    "tls-pubkey-sha256",
                ],
            );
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

    let normalized = {
        let (scheme_raw, rest) = link.split_once("://").unwrap_or(("", link));
        match scheme_raw.trim().to_ascii_lowercase().as_str() {
            "hy2" | "hysteria2" => format!("hysteria2://{rest}"),
            "shadowsocks" | "ss" => format!("ss://{rest}"),
            "socks5" => format!("socks://{rest}"),
            "naive+https" => format!("naive://{rest}"),
            other if !other.is_empty() => format!("{other}://{rest}"),
            _ => link.to_string(),
        }
    };
    let url = Url::parse(&normalized).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let server = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    // mierus carries the port in the query (port=6666, ranges as
    // port=9998-9999); the authority normally has none.
    let mieru_first_port = if matches!(scheme.as_str(), "mieru" | "mierus") {
        url.query_pairs()
            .find(|(k, _)| {
                matches!(k.as_ref(), "port" | "port_range" | "portRange" | "port-range")
            })
            .and_then(|(_, v)| {
                v.split(['-', ':']).next().and_then(parse_import_port)
            })
    } else {
        None
    };
    if url.port() == Some(0) {
        return None;
    }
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

    let mut qmap: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for (k, v) in url.query_pairs() {
        // A repeated parameter with a different value has no
        // honest winner (sni=a&sni=b, password=x&password=y):
        // skip with a warning naming only the key. Mieru
        // port=/protocol= repeats are the multi-endpoint form.
        if let Some(prev) = qmap.get(k.as_ref()) {
            let mieru_multi = matches!(scheme.as_str(), "mieru" | "mierus")
                && matches!(k.as_ref(), "port" | "protocol");
            if !mieru_multi && prev != v.as_ref() && !prev.is_empty() && !v.is_empty() {
                warnings.push(format!(
                    "{name}: duplicate parameter {} with conflicting values, node skipped",
                    warning_token(&k)
                ));
                return None;
            }
        }
        qmap.insert(k.to_string(), v.to_string());
    }
    // Unknown-key degraded warnings are held back until the node
    // actually parses: a skipped node must count once (skipped),
    // not once degraded and once skipped.
    let mut unknown_warnings: Vec<String> = Vec::new();
    {
        // Unknown query keys are named in a degraded warning
        // instead of vanishing; values are never echoed.
        const GENERIC: &[&str] = &[
            "type", "net", "network", "transport", "host", "wsHost", "ws-host",
            "obfs-host", "path", "obfs-uri", "serviceName", "service-name",
            "grpc-service-name", "headerType", "mode", "headers", "ws-headers",
            "wsHeaders", "maxEarlyData", "max-early-data", "max_early_data", "ed",
            "earlyDataHeaderName", "early-data-header-name",
            "early_data_header_name", "authority", "multiMode", "multi-mode",
            "multi_mode", "grpc-mode", "grpcMode", "security", "sni", "servername",
            "serverName", "serverNames", "server-names", "server_names",
            "peer", "tls-host", "tls-name", "fp",
            "client-fingerprint", "clientFingerprint", "certFingerprint",
            "cert-fingerprint", "cert_fingerprint", "certificateFingerprint",
            "server-cert-fingerprint", "pinSHA256", "pcs",
            "certPublicKeyFingerprint", "cert-public-key-fingerprint",
            "tls-pubkey-sha256",
            "fingerprint", "pbk", "public-key", "publicKey", "sid", "short-id",
            "shortId", "spx", "spiderX", "spider-x", "spider_x", "ech", "ech-config", "echConfig", "ech-opts", "echOpts",
            "ech_opts", "ech-query", "echQuery", "ech_query", "queryServerName",
            "query-server-name", "query_server_name", "insecure",
            "allowInsecure", "allow-insecure", "skip-cert-verify",
            "skipCertVerify", "tls-verification", "alpn", "tls", "udp",
            "dialerProxy", "dialer-proxy", "detour", "multiplex", "smux",
            "multiplexProtocol", "multiplex-protocol", "multiplex_protocol",
            "multiplexPadding", "multiplex-padding", "multiplex_padding",
            "multiplexMaxConnections", "multiplex-max-connections",
            "multiplex_max_connections", "multiplexMinStreams",
            "multiplex-min-streams", "multiplex_min_streams",
            "multiplexMaxStreams", "multiplex-max-streams",
            "multiplex_max_streams", "multiplexBrutal", "multiplex-brutal",
            "multiplex_brutal", "multiplexBrutalUp", "multiplex-brutal-up",
            "supportX25519Mlkem768", "support-x25519mlkem768",
            "support_x25519_mlkem768", "supportX25519MLKEM768",
            "multiplex_brutal_up", "multiplexBrutalDown",
            "multiplex-brutal-down", "multiplex_brutal_down",
        ];
        let extra: &[&str] = match scheme.as_str() {
            "vless" => &[
                "flow", "encryption", "decryption", "encryption-mode",
                "encryptionMode", "encryption_mode", "encryption-rtt",
                "encryptionRtt", "encryption_rtt", "encryption-public-keys",
                "encryptionPublicKeys", "encryption_public_keys",
                "packetEncoding", "packet-encoding",
                "packet_encoding", "supportX25519Mlkem768",
                "support-x25519mlkem768", "supportX25519MLKEM768",
            ],
            "vmess" => &[
                "alterId", "aid", "scy", "cipher", "encryption", "packetEncoding",
                "packet-encoding", "packet_encoding", "globalPadding",
                "global-padding", "global_padding", "authenticatedLength",
                "authenticated-length", "authenticated_length",
            ],
            "hysteria2" => &[
                "obfs", "obfs-password", "obfsPassword", "obfs_password",
                "gecko-password", "geckoPassword", "salamander-password",
                "salamanderPassword", "mport", "ports",
                "port-hopping", "portHopping", "up", "upmbps", "upMbps",
                "up_mbps", "up-mbps", "upload-bandwidth", "uploadBandwidth",
                "upload_bandwidth", "down", "downmbps", "downMbps",
                "down_mbps", "down-mbps", "download-bandwidth",
                "downloadBandwidth", "download_bandwidth",
                "hop-interval", "hopInterval", "hop_interval",
                "port-hopping-interval", "bbr-profile", "bbrProfile", "bbr_profile",
                "ignore-client-bandwidth", "ignoreClientBandwidth",
                "ignore_client_bandwidth", "obfs-min-packet-size",
                "obfs-max-packet-size", "gecko-min-packet-size",
                "gecko-max-packet-size", "minPacketSize", "maxPacketSize",
                "obfsMinPacketSize", "obfsMaxPacketSize", "geckoMinPacketSize",
                "geckoMaxPacketSize", "obfs_min_packet_size",
                "obfs_max_packet_size", "gecko_min_packet_size",
                "gecko_max_packet_size", "min_packet_size", "max_packet_size",
                "min-packet-size", "max-packet-size",
            ],
            "anytls" => &[
                "idle-session-check-interval", "idle_session_check_interval",
                "idleSessionCheckInterval", "idle-session-timeout",
                "idle_session_timeout", "idleSessionTimeout", "min-idle-session",
                "min_idle_session", "minIdleSession",
            ],
            "ss" => &[
                "plugin", "obfs", "udpOverTcp", "udp-over-tcp", "udp_over_tcp",
                "uot", "tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo",
                "udpOverTcpVersion", "udp-over-tcp-version",
                "udp_over_tcp_version", "uotVersion", "multiplexProtocol",
                "multiplexPadding", "multiplexMaxConnections",
                "multiplexMinStreams", "multiplexMaxStreams",
            ],
            "tuic" => &[
                "congestion_control", "congestionControl", "congestion",
                "udp_relay_mode", "udpRelayMode", "disable_sni", "disable-sni",
                "disableSni", "reduce_rtt", "reduce-rtt", "zero_rtt", "zeroRtt",
                "zero_rtt_handshake", "udp_over_stream", "udp-over-stream",
                "udpOverStream", "heartbeat", "heartbeat-interval", "auth-timeout",
                "auth_timeout", "authTimeout", "mport", "ports", "port-hopping",
                "hop-interval", "hopInterval",
            ],
            "snell" => &[
                "psk", "password", "version", "snellVersion", "obfs", "obfsHost",
                "mode", "snellMode", "obfsUri", "reuse", "userkey", "userKey",
                "user-key",
            ],
            "naive" | "naive+https" => &[
                "username", "user", "quic", "udpOverTcp", "udp-over-tcp",
                "udp_over_tcp", "congestionControl", "congestion-control",
                "quic_congestion_control", "extraHeaders", "extra-headers",
                "extra_headers", "insecureConcurrency", "insecure-concurrency",
                "insecure_concurrency", "streamReceiveWindow",
                "stream-receive-window", "stream_receive_window",
            ],
            "mieru" | "mierus" => &[
                "profile", "port", "port_range", "portRange", "port-range",
                "protocol", "multiplexing",
                "mieruMultiplexing", "handshake-mode", "handshakeMode",
                "mieruHandshakeMode", "mtu", "traffic-pattern", "trafficPattern",
                "traffic_pattern",
                "dns-strategy", "dnsStrategy", "listen", "username", "user",
            ],
            "wireguard" | "wg" => &[
                "publickey", "peerPublicKey", "presharedkey", "preSharedKey",
                "presharedKey", "peerPreSharedKey", "pre-shared-key",
                "preshared-key", "peer-pre-shared-key", "pre_shared_key", "psk", "address", "ip", "peerAddress", "self-ip",
                "dns", "dns-server", "dnsServer", "dnsServers", "dns-servers",
                "dns_servers", "allowedips", "allowedIps", "allowedIPs",
                "allowed-ips", "allowed_ips",
                "reserved", "mtu", "keepalive", "persistentKeepalive",
                "persistent-keepalive",
            ],
            _ => &["username", "user"],
        };
        let known: Vec<&str> = GENERIC.iter().chain(extra.iter()).copied().collect();
        warn_unknown_keys(
            &mut unknown_warnings,
            &name,
            "share link",
            qmap.keys().cloned(),
            &known,
        );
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

    let mut parsed = match scheme.as_str() {
        "vless" | "vmess" | "trojan" | "hysteria2" | "anytls" => {
            let mut settings = serde_json::Map::new();
            match scheme.as_str() {
                "vless" => {
                    settings.insert("uuid".into(), json!(user));
                    insert_str(&mut settings, "flow", qget(&qmap, &["flow"]));
                    insert_str(&mut settings, "encryption", qget(&qmap, &["encryption"]));
                    // Encryption parts (any alias) preserved as
                    // parts, never spliced into a client string;
                    // without `encryption` the node is
                    // missing-client and subscriptions skip it.
                    for (key, aliases) in [
                        ("decryption", &["decryption"][..]),
                        ("encryptionMode", &["encryption-mode", "encryptionMode", "encryption_mode"][..]),
                        ("encryptionRtt", &["encryption-rtt", "encryptionRtt", "encryption_rtt"][..]),
                        ("encryptionPublicKeys", &["encryption-public-keys", "encryptionPublicKeys", "encryption_public_keys"][..]),
                    ] {
                        insert_str(&mut settings, key, qget(&qmap, aliases));
                    }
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
                    if let Some(aid) = qget(&qmap, &["alterId", "aid", "alter_id", "alter-id"])
                        .and_then(parse_i64_str)
                    {
                        settings.insert("alterId".into(), json!(aid));
                    }
                    if let Some(c) = qget(&qmap, &["scy", "cipher", "encryption"]) {
                        settings.insert(
                            "cipher".into(),
                            json!(c.trim().to_ascii_lowercase()),
                        );
                    }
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
            if matches!(scheme.as_str(), "vless" | "vmess" | "trojan") {
                const SUPPORT_PARAMS: &[&str] = &[
                    "supportX25519Mlkem768",
                    "support-x25519mlkem768",
                    "support_x25519_mlkem768",
                    "supportX25519MLKEM768",
                ];
                if let Some(v) = qbool(&qmap, SUPPORT_PARAMS) {
                    settings.insert("supportX25519Mlkem768".into(), json!(v));
                } else if let Some(raw) = qget(&qmap, SUPPORT_PARAMS) {
                    // Unparsable stays verbatim: the invalid check
                    // skips/warns instead of defaulting on.
                    settings.insert("supportX25519Mlkem768".into(), json!(raw));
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
                if qget(&qmap, &["security"])
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("reality"))
                    || qget(&qmap, &["pbk", "public-key", "publicKey"]).is_some()
                {
                    return None;
                }
                // Type-specific password spellings imply their
                // type; both present (or contradicting obfs=) is
                // kept as a conflict for the unusable check
                // instead of one silently winning.
                let gecko_pw = qget(&qmap, &["gecko-password", "geckoPassword"]);
                let salamander_pw =
                    qget(&qmap, &["salamander-password", "salamanderPassword"]);
                if let Some(pw) = gecko_pw {
                    settings.insert("geckoPassword".into(), json!(pw));
                }
                if let Some(pw) = salamander_pw {
                    settings.insert("salamanderPassword".into(), json!(pw));
                }
                let declared_obfs = qget(&qmap, &["obfs"])
                    .map(|v| v.trim().to_ascii_lowercase());
                let obfs_type = declared_obfs.clone().or_else(|| {
                    if gecko_pw.is_some() && salamander_pw.is_none() {
                        Some("gecko".into())
                    } else if salamander_pw.is_some() && gecko_pw.is_none() {
                        Some("salamander".into())
                    } else {
                        None
                    }
                });
                insert_str(&mut settings, "obfs", obfs_type.as_deref());
                insert_str(&mut settings, "obfsType", obfs_type.as_deref());
                insert_str(
                    &mut settings,
                    "obfsPassword",
                    qget(&qmap, &["obfs-password", "obfsPassword", "obfs_password"]),
                );
                insert_str(
                    &mut settings,
                    "ports",
                    qget(&qmap, &["mport", "ports", "port-hopping", "portHopping"]),
                );
                for (key, aliases) in [
                    ("up", &["up", "upmbps", "upMbps", "up_mbps", "up-mbps", "upload-bandwidth", "uploadBandwidth", "upload_bandwidth"][..]),
                    (
                        "down",
                        &["down", "downmbps", "downMbps", "down_mbps", "down-mbps", "download-bandwidth", "downloadBandwidth", "download_bandwidth"][..],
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
                    &[
                        "ignore-client-bandwidth",
                        "ignoreClientBandwidth",
                        "ignore_client_bandwidth",
                    ],
                ) {
                    settings.insert("ignoreClientBandwidth".into(), json!(v));
                }
                for (key, aliases) in [
                    (
                        "obfsMinPacketSize",
                        &[
                            "obfs-min-packet-size", "gecko-min-packet-size",
                            "minPacketSize", "obfsMinPacketSize",
                            "geckoMinPacketSize", "obfs_min_packet_size",
                            "gecko_min_packet_size", "min_packet_size",
                            "min-packet-size",
                        ][..],
                    ),
                    (
                        "obfsMaxPacketSize",
                        &[
                            "obfs-max-packet-size", "gecko-max-packet-size",
                            "maxPacketSize", "obfsMaxPacketSize",
                            "geckoMaxPacketSize", "obfs_max_packet_size",
                            "gecko_max_packet_size", "max_packet_size",
                            "max-packet-size",
                        ][..],
                    ),
                ] {
                    if let Some(raw) = qget(&qmap, aliases) {
                        // Unparsable sizes stay verbatim so the
                        // obfs-usable check skips/warns.
                        match raw.trim().parse::<i64>() {
                            Ok(v) => {
                                settings.insert(key.into(), json!(v));
                            }
                            Err(_) => {
                                settings.insert(key.into(), json!(raw));
                            }
                        }
                    }
                }
            }
            if let Some(v) = qbool(&qmap, &["multiplex", "smux"]) {
                settings.insert("multiplex".into(), json!(v));
            }
            if let Some(opts) = multiplex_opts_from_query(&qmap) {
                settings.insert("multiplexOpts".into(), opts);
            }
            insert_str(
                &mut settings,
                "dialerProxy",
                qget(&qmap, &["dialerProxy", "dialer-proxy"]),
            );
            insert_str(&mut settings, "detour", qget(&qmap, &["detour"]));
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
            .and_then(parse_i64_str)
            {
                settings.insert("udpOverTcpVersion".into(), json!(v));
            }
            insert_str(
                &mut settings,
                "dialerProxy",
                qget(&qmap, &["dialerProxy", "dialer-proxy"]),
            );
            insert_str(&mut settings, "detour", qget(&qmap, &["detour"]));
            if let Some(opts) = multiplex_opts_from_query(&qmap) {
                settings.insert("multiplexOpts".into(), opts);
            }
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
                    insert_shadowtls_version(&mut security, opts.get("version"));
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
            insert_str(
                &mut settings,
                "dialerProxy",
                qget(&qmap, &["dialerProxy", "dialer-proxy"]),
            );
            insert_str(&mut settings, "detour", qget(&qmap, &["detour"]));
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
            insert_str(
                &mut settings,
                "dialerProxy",
                qget(&qmap, &["dialerProxy", "dialer-proxy"]),
            );
            insert_str(&mut settings, "detour", qget(&qmap, &["detour"]));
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
                if let Some(mtu) = qget(&qmap, &["mtu"]).and_then(parse_i64_str) {
                    settings.insert("mtu".into(), json!(mtu));
                }
                insert_str(
                    &mut settings,
                    "trafficPattern",
                    qget(&qmap, &["traffic-pattern", "trafficPattern", "traffic_pattern"]),
                );
                insert_str(
                    &mut settings,
                    "dnsStrategy",
                    qget(&qmap, &["dns-strategy", "dnsStrategy"]),
                );
                insert_str(&mut settings, "listen", qget(&qmap, &["listen"]));
                // A port range rides port=9998-9999 (or the
                // port_range/portRange/port-range aliases, all
                // normalised to settings.portRange); the node
                // port is the range start, the range is kept.
                if let Some(range) = qget(
                    &qmap,
                    &["port_range", "portRange", "port-range"],
                )
                .filter(|v| !v.trim().is_empty())
                {
                    settings.insert(
                        "portRange".into(),
                        json!(range.trim().replace(':', "-")),
                    );
                } else if let Some(range) =
                    qget(&qmap, &["port"]).filter(|v| v.contains('-'))
                {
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
                if let Some(raw) = qget(&qmap, &["extraHeaders", "extra-headers", "extra_headers"]) {
                    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw) {
                        settings.insert("extraHeaders".into(), Value::Object(obj));
                    }
                }
                if let Some(v) = qget(&qmap, &["insecureConcurrency", "insecure-concurrency", "insecure_concurrency"])
                    .and_then(parse_i64_str)
                {
                    settings.insert("insecureConcurrency".into(), json!(v));
                }
                if let Some(v) = qget(
                    &qmap,
                    &["streamReceiveWindow", "stream-receive-window", "stream_receive_window"],
                )
                .and_then(parse_i64_str)
                {
                    settings.insert("streamReceiveWindow".into(), json!(v));
                }
            }
            if let Some(v) = qbool(&qmap, &["udp"]) {
                settings.insert("udp".into(), json!(v));
            }
            if protocol != "mieru" {
                if let Some(v) = qbool(&qmap, &["multiplex", "smux"]) {
                    settings.insert("multiplex".into(), json!(v));
                }
                if let Some(opts) = multiplex_opts_from_query(&qmap) {
                    settings.insert("multiplexOpts".into(), opts);
                }
            }
            insert_str(
                &mut settings,
                "dialerProxy",
                qget(&qmap, &["dialerProxy", "dialer-proxy"]),
            );
            insert_str(&mut settings, "detour", qget(&qmap, &["detour"]));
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
                    &["presharedkey", "preSharedKey", "presharedKey", "peerPreSharedKey", "pre-shared-key", "preshared-key", "peer-pre-shared-key", "pre_shared_key", "psk"],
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
            insert_str(
                &mut settings,
                "dns",
                qget(
                    &qmap,
                    &[
                        "dns", "dns-server", "dnsServer", "dnsServers",
                        "dns-servers", "dns_servers",
                    ],
                ),
            );
            if let Some(allowed) = qget(
                &qmap,
                &[
                    "allowedips", "allowedIps", "allowedIPs", "allowed-ips",
                    "allowed_ips",
                ],
            ) {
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
                if let Some(v) = qget(&qmap, aliases).and_then(parse_i64_str) {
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
    };
    if parsed.is_some() {
        warnings.extend(unknown_warnings);
    }
    if let Some(node) = parsed.as_mut() {
        // Chain target rides every scheme, not just ss.
        if let Some(obj) = node.settings.as_object_mut() {
            if obj.get("dialerProxy").is_none() {
                if let Some(v) = qget(&qmap, &["dialerProxy", "dialer-proxy"]) {
                    obj.insert("dialerProxy".into(), json!(v));
                }
            }
            if obj.get("detour").is_none() {
                if let Some(v) = qget(&qmap, &["detour"]) {
                    obj.insert("detour".into(), json!(v));
                }
            }
        }
    }
    parsed
}

/// All nodes a share link carries. Only mierus links can carry
/// more than one: repeated `port=`/`protocol=` pairs pair up
/// positionally (port=6666&port=6489&protocol=TCP&protocol=UDP is
/// two endpoints), and each becomes its own node instead of the
/// last value silently winning. A port range keeps the range in
/// settings.portRange with the node port at its start.
pub fn parse_share_links(link: &str) -> Vec<ShareNode> {
    parse_share_links_report(link, &mut Vec::new())
}

fn parse_share_links_report(
    link: &str,
    warnings: &mut Vec<String>,
) -> Vec<ShareNode> {
    let Some(base) = parse_share_link_report(link, warnings) else {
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
                .and_then(parse_import_port)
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
    parse_clash_proxy_report(p, &mut Vec::new())
}

fn parse_clash_proxy_report(
    p: &Value,
    warnings_out: &mut Vec<String>,
) -> Option<ShareNode> {
    // Held back until the node parses: a skipped entry counts
    // once (skipped), not degraded + skipped.
    let mut local_warnings: Vec<String> = Vec::new();
    let warnings = &mut local_warnings;
    let typ = p.get("type")?.as_str()?.trim().to_ascii_lowercase();
    let server = p.get("server")?.as_str()?.to_string();
    // mieru may carry only port-range (mihomo allows omitting
    // port); hysteria2/tuic only ports. The node port is the
    // range start, the range itself is kept in settings.
    let port = match value_i64(p, &["port"]) {
        Some(port) => valid_import_port(port)?,
        None => value_str(p, &["port-range", "portRange", "port_range", "ports", "mport"])
            .and_then(|r| r.split(['-', ':', ',']).next().and_then(parse_import_port))?,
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
    warn_unknown_keys(
        warnings,
        &name,
        "clash",
        object_keys(p).into_iter(),
        &[
            "name", "type", "server", "port", "ports", "port-range", "portRange",
            "mport", "udp", "uuid", "alterId", "alter-id", "alter_id", "aid", "token", "cipher",
            "method", "password", "psk", "username", "user", "flow",
            "packet-encoding", "packetEncoding", "packet_encoding", "encryption",
            "decryption", "encryptionMode", "encryption-mode", "encryption_mode",
            "encryptionRtt", "encryption-rtt", "encryption_rtt",
            "encryptionPublicKeys", "encryption-public-keys",
            "encryption_public_keys",
            "transport", "network", "multiplexing", "mieruMultiplexing",
            "handshake-mode", "handshakeMode", "mieruHandshakeMode", "private-key",
            "privateKey", "public-key", "publicKey", "peerPublicKey", "peerAddress",
            "ip", "ipv6", "address", "allowed-ips", "allowedIps", "allowedIPs",
            "allowed_ips", "mtu", "tls",
            "servername", "sni", "serverName", "serverNames", "server-names",
            "server_names", "alpn", "fingerprint",
            "client-fingerprint", "fp", "certFingerprint", "cert-fingerprint",
            "server-cert-fingerprint", "pinSHA256", "pcs",
            "certPublicKeyFingerprint", "certificate-public-key-sha256",
            "tls-pubkey-sha256",
            "gecko-password", "geckoPassword", "salamander-password",
            "salamanderPassword", "shadow-tls-password", "shadow-tls-pass",
            "shadow-tls-host", "support_x25519_mlkem768",
            "skip-cert-verify", "insecure", "obfs", "obfs-password", "obfsPassword", "obfs_password",
            "obfs-opts", "obfs-min-packet-size", "obfs-max-packet-size",
            "gecko-min-packet-size", "gecko-max-packet-size", "up", "down",
            "up_mbps", "down_mbps", "upMbps", "downMbps", "up-mbps", "down-mbps",
            "upload-bandwidth", "download-bandwidth", "uploadBandwidth",
            "downloadBandwidth", "upload_bandwidth", "download_bandwidth",
            "obfsMinPacketSize", "obfsMaxPacketSize", "geckoMinPacketSize",
            "geckoMaxPacketSize", "minPacketSize", "maxPacketSize",
            "obfs_min_packet_size", "obfs_max_packet_size",
            "gecko_min_packet_size", "gecko_max_packet_size",
            "min_packet_size", "max_packet_size", "min-packet-size",
            "max-packet-size", "congestion-controller", "congestionControl",
            "congestion-control", "udp-relay-mode", "udpRelayMode", "reduce-rtt",
            "reduceRtt", "zeroRtt", "disable-sni", "disableSni", "disable_sni",
            "heartbeat-interval", "heartbeat", "auth-timeout", "authTimeout",
            "request-timeout", "udp-over-stream", "udpOverStream", "udp_over_stream",
            "idle-session-check-interval", "idle_session_check_interval",
            "idleSessionCheckInterval", "idle-session-timeout",
            "idle_session_timeout", "idleSessionTimeout", "min-idle-session",
            "min_idle_session", "minIdleSession", "plugin", "plugin-opts", "host",
            "wsHost", "version", "snellVersion", "mode", "snellMode", "reuse",
            "userkey", "userKey", "user-key", "reality-opts", "short-id",
            "support-x25519mlkem768", "supportX25519Mlkem768", "ws-opts",
            "h2-opts", "http-opts", "path", "headers", "grpc-opts",
            "grpc-service-name", "serviceName", "xhttp-opts", "udp-over-tcp",
            "udpOverTcp", "udp_over_tcp", "udp-over-tcp-version",
            "udp_over_tcp_version",
            "udpOverTcpVersion", "smux", "multiplex", "tfo", "tcpFastOpen",
            "tcp-fast-open", "tcp_fast_open", "fast-open", "dialer-proxy", "dialerProxy",
            "ip-version", "ech-opts", "echOpts", "ech_opts", "ech", "shadow-tls-opts",
            "restls-opts", "restlsOpts", "restls_opts", "jls-opts", "jlsOpts",
            "jls_opts", "ss-opts", "ss_opts", "ssOpts", "port_range", "global-padding", "globalPadding", "global_padding",
            "authenticated-length", "authenticatedLength", "authenticated_length",
            "bbr-profile", "bbrProfile", "bbr_profile", "ignore-client-bandwidth",
            "ignoreClientBandwidth", "ignore_client_bandwidth", "hop-interval",
            "hopInterval", "pre-shared-key", "preSharedKey", "preshared-key",
            "reserved", "persistent-keepalive", "keepalive", "persistentKeepalive",
            "dns", "dnsServers", "dns-servers", "dns_servers", "dns-server", "dnsServer",
            "remote-dns-resolve", "remoteDnsResolve", "remote_dns_resolve",
            "traffic-pattern",
            "trafficPattern", "traffic_pattern", "dns-strategy", "dnsStrategy",
            "listen", "quic", "protocol", "ca",
            "quic-congestion-control", "extra-headers", "extraHeaders",
            "extra_headers", "insecure-concurrency", "insecureConcurrency",
            "insecure_concurrency", "stream-receive-window",
            "streamReceiveWindow", "stream_receive_window", "interface-name",
            "routing-mark", "multiplexOpts", "multiplex-opts",
            "multiplex_opts",
        ],
    );
    warn_swallowed_keys(
        warnings,
        &name,
        "clash",
        p,
        &["interface-name", "routing-mark"],
    );
    if let Some(opts) = p.get("ws-opts") {
        warn_swallowed_keys(
            warnings,
            &name,
            "clash ws-opts",
            opts,
            &["v2ray-http-upgrade-fast-open"],
        );
    }
    if let Some(opts) = p.get("http-opts") {
        warn_swallowed_keys(warnings, &name, "clash http-opts", opts, &["method"]);
    }
    for (opts_key, known) in [
        (
            "ws-opts",
            &[
                "path", "headers", "max-early-data", "maxEarlyData",
                "early-data-header-name", "earlyDataHeaderName",
                "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open",
            ][..],
        ),
        (
            "grpc-opts",
            &[
                "grpc-service-name", "serviceName", "authority", "grpc-authority",
                "multi-mode", "multiMode", "grpc-user-agent", "user-agent",
            ][..],
        ),
        ("h2-opts", &["path", "host"][..]),
        ("http-opts", &["path", "host", "headers", "method"][..]),
        ("xhttp-opts", &["path", "host", "mode", "headers"][..]),
        (
            "reality-opts",
            &[
                "public-key", "publicKey", "short-id", "shortId",
                "support-x25519mlkem768", "supportX25519Mlkem768",
                "support_x25519_mlkem768",
            ][..],
        ),
        (
            "ech-opts",
            &["enable", "enabled", "config", "query-server-name", "query_server_name"][..],
        ),
        (
            "shadow-tls-opts",
            &[
                "password", "shadow-tls-password", "shadow-tls-pass", "version",
                "host", "handshake-host", "sni", "fingerprint",
                "client-fingerprint", "fp",
            ][..],
        ),
        (
            "restls-opts",
            &["password", "version-hint", "versionHint", "script", "restls-script", "host"][..],
        ),
        ("jls-opts", &["username", "user", "password", "host", "alpn"][..]),
        ("ss-opts", &["enabled", "enable", "method", "password"][..]),
        (
            "smux",
            &[
                "enabled", "protocol", "padding", "max-connections",
                "min-streams", "max-streams", "maxConnections", "minStreams",
                "maxStreams", "max_connections", "min_streams", "max_streams",
                "brutal-opts", "brutal", "brutal_opts",
            ][..],
        ),
    ] {
        if let Some(opts) = p.get(opts_key) {
            warn_unknown_keys(
                warnings,
                &name,
                &format!("clash {opts_key}"),
                object_keys(opts).into_iter(),
                known,
            );
        }
    }

    // smux brutal sub-keys and an obfs-opts block on a protocol
    // that does not consume it (only snell does) must warn, not
    // vanish behind the top-level known-key list.
    if let Some(smux) = p.get("smux") {
        for brutal_key in ["brutal-opts", "brutal", "brutal_opts"] {
            if let Some(brutal) = smux.get(brutal_key) {
                warn_unknown_keys(
                    warnings,
                    &name,
                    "clash smux brutal-opts",
                    object_keys(brutal).into_iter(),
                    &["enabled", "up", "down", "up_mbps", "down_mbps", "upMbps", "downMbps", "up-mbps", "down-mbps"],
                );
            }
        }
    }
    if protocol != "snell" {
        warn_swallowed_keys(warnings, &name, "clash", p, &["obfs-opts"]);
    }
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
    if let Some(c) = value_str(p, &["cipher"]) {
        // VMess cipher names are lower-case in every client;
        // ss methods keep their canonical form via method above.
        let c = if protocol == "vmess" {
            c.trim().to_ascii_lowercase()
        } else {
            c.to_string()
        };
        settings.insert("cipher".into(), json!(c));
    }
    insert_str(&mut settings, "username", value_str(p, &["username", "user"]));
    insert_str(&mut settings, "flow", value_str(p, &["flow"]));
    insert_str(&mut settings, "encryption", value_str(p, &["encryption"]));
    // A non-string encryption/decryption/parts value (YAML
    // `encryption: true`) is kept verbatim so the missing-client
    // check can see encryption is on; dropping it here would
    // silently import the node as plain VLESS.
    for key in [
        "encryption",
        "decryption",
        "encryptionMode",
        "encryptionRtt",
        "encryptionPublicKeys",
    ] {
        if settings.get(key).is_none() {
            if let Some(v) = p.get(key).filter(|v| !v.is_null()) {
                settings.insert(key.into(), v.clone());
            }
        }
    }
    for (alias, key) in [
        ("encryption-mode", "encryptionMode"),
        ("encryption_mode", "encryptionMode"),
        ("encryption-rtt", "encryptionRtt"),
        ("encryption_rtt", "encryptionRtt"),
        ("encryption-public-keys", "encryptionPublicKeys"),
        ("encryption_public_keys", "encryptionPublicKeys"),
    ] {
        if settings.get(key).is_none() {
            if let Some(v) = p.get(alias).filter(|v| !v.is_null()) {
                settings.insert(key.into(), v.clone());
            }
        }
    }
    if let Some(aid) = value_i64(p, &["alterId", "alter-id", "alter_id", "aid"]) {
        settings.insert("alterId".into(), json!(aid));
    }
    insert_str(&mut settings, "obfs", value_str(p, &["obfs"]));
    if protocol == "hysteria2" {
        insert_str(&mut settings, "obfsType", value_str(p, &["obfs"]));
        // Type-specific password spellings imply their type;
        // both present stays a conflict (node_obfs_password_conflict).
        if let Some(pw) = value_str(p, &["gecko-password", "geckoPassword"]) {
            settings.insert("geckoPassword".into(), json!(pw));
            if settings.get("obfsType").is_none() {
                settings.insert("obfs".into(), json!("gecko"));
                settings.insert("obfsType".into(), json!("gecko"));
            }
        }
        if let Some(pw) = value_str(p, &["salamander-password", "salamanderPassword"]) {
            settings.insert("salamanderPassword".into(), json!(pw));
            if settings.get("obfsType").is_none() {
                settings.insert("obfs".into(), json!("salamander"));
                settings.insert("obfsType".into(), json!("salamander"));
            }
        }
    }
    insert_str(
        &mut settings,
        "obfsPassword",
        value_str(p, &["obfs-password", "obfsPassword", "obfs_password"]),
    );
    insert_str(
        &mut settings,
        "ports",
        value_str(p, &["ports", "mport", "port-range", "portRange"]),
    );
    insert_str(
        &mut settings,
        "congestionControl",
        value_str(p, TUIC_CONGESTION_KEYS),
    );
    insert_str(
        &mut settings,
        "udpRelayMode",
        value_str(p, TUIC_UDP_RELAY_KEYS),
    );
    if let Some(v) = value_bool(p, &["disable-sni", "disableSni", "disable_sni"]) {
        settings.insert("disableSni".into(), json!(v));
    }
    if let Some(v) = value_bool(p, &["reduce-rtt", "reduceRtt", "reduce_rtt", "zeroRtt", "zero_rtt", "zero-rtt", "zeroRttHandshake", "zero_rtt_handshake", "zero-rtt-handshake"]) {
        settings.insert("zeroRtt".into(), json!(v));
        settings.insert("reduceRtt".into(), json!(v));
    }
    // Bandwidth: integer Mbps or a "30 Mbps" string; stored as the
    // canonical Mbps string.
    for (key, aliases) in [
        ("up", &["up", "up_mbps", "upMbps", "up-mbps", "upload-bandwidth", "uploadBandwidth", "upload_bandwidth"][..]),
        ("down", &["down", "down_mbps", "downMbps", "down-mbps", "download-bandwidth", "downloadBandwidth", "download_bandwidth"][..]),
    ] {
        if let Some(raw) = aliases.iter().find_map(|a| p.get(a)) {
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
            value_str(p, &["bbr-profile", "bbrProfile", "bbr_profile"]),
        );
        if let Some(v) = value_bool(
            p,
            &[
                "ignore-client-bandwidth",
                "ignoreClientBandwidth",
                "ignore_client_bandwidth",
            ],
        ) {
            settings.insert("ignoreClientBandwidth".into(), json!(v));
        }
        for (key, aliases) in [
            (
                "obfsMinPacketSize",
                &["obfs-min-packet-size", "gecko-min-packet-size", "obfsMinPacketSize", "geckoMinPacketSize", "minPacketSize", "obfs_min_packet_size", "gecko_min_packet_size", "min_packet_size", "min-packet-size"][..],
            ),
            (
                "obfsMaxPacketSize",
                &["obfs-max-packet-size", "gecko-max-packet-size", "obfsMaxPacketSize", "geckoMaxPacketSize", "maxPacketSize", "obfs_max_packet_size", "gecko_max_packet_size", "max_packet_size", "max-packet-size"][..],
            ),
        ] {
            if let Some(v) = value_i64(p, aliases) {
                settings.insert(key.into(), json!(v));
            } else if let Some(raw) =
                aliases.iter().find_map(|a| p.get(a)).filter(|v| !v.is_null())
            {
                settings.insert(key.into(), raw.clone());
            }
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
        if let Some(v) = value_bool(p, &["udp-over-stream", "udpOverStream", "udp_over_stream"]) {
            settings.insert("udpOverStream".into(), json!(v));
        }
        // mihomo request-timeout is milliseconds.
        if settings.get("authTimeout").is_none() {
            if let Some(ms) = value_i64(p, &["request-timeout"]) {
                settings.insert("authTimeout".into(), json!((ms / 1000).max(1)));
            }
        }
        insert_str(
            &mut settings,
            "bbrProfile",
            value_str(p, &["bbr-profile", "bbrProfile", "bbr_profile"]),
        );
    }
    if protocol == "vmess" {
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
            &["global-padding", "globalPadding", "global_padding"],
        ) {
            settings.insert("globalPadding".into(), json!(v));
        }
        if let Some(v) = value_bool(
            p,
            &[
                "authenticated-length",
                "authenticatedLength",
                "authenticated_length",
            ],
        ) {
            settings.insert("authenticatedLength".into(), json!(v));
        }
    }
    if protocol == "trojan" {
        if let Some(opts) = ["ss-opts", "ss_opts", "ssOpts"]
            .iter()
            .find_map(|k| p.get(k).filter(|v| !v.is_null()))
        {
            let mut ss = serde_json::Map::new();
            ss.insert(
                "enabled".into(),
                json!(value_bool(opts, &["enabled", "enable"]).unwrap_or(true)),
            );
            insert_str(
                &mut ss,
                "method",
                value_str(opts, &["method", "cipher"]),
            );
            insert_str(&mut ss, "password", value_str(opts, &["password"]));
            preserve_wrapper_enabled_conflict(opts, &mut ss);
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
        // A comma-separated dual-stack peerAddress splits into
        // its v4/v6 halves instead of one unusable address.
        if let Some(peer) = value_str(p, &["peerAddress"]) {
            for addr in peer.split(',').map(|a| a.trim()).filter(|a| !a.is_empty()) {
                if !addresses.iter().any(|a| a == addr) {
                    addresses.push(addr.to_string());
                }
            }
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
            value_str(p, &["pre-shared-key", "preSharedKey", "preshared-key", "presharedKey", "peerPreSharedKey", "peer-pre-shared-key", "presharedkey", "pre_shared_key", "psk"]),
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
        let dns_list = value_str_list(
            p,
            &[
                "dns", "dnsServers", "dns-servers", "dns_servers", "dns-server",
                "dnsServer",
            ],
        );
        if !dns_list.is_empty() {
            settings.insert("dns".into(), json!(dns_list.join(",")));
        }
        let allowed = value_str_list(
            p,
            &["allowed-ips", "allowedIps", "allowedIPs", "allowed_ips"],
        );
        if !allowed.is_empty() {
            settings.insert("allowedIps".into(), json!(allowed));
        }
        if let Some(v) = value_bool(
            p,
            &["remote-dns-resolve", "remoteDnsResolve", "remote_dns_resolve"],
        ) {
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
            let mode = value_str(opts, &["mode", "obfs"]).unwrap_or("");
            if matches!(mode, "shadow-tls" | "shadowtls" | "restls" | "jls") {
                // Wrapper forms live in the security block; the
                // raw opts ride along until it is built below.
                settings.insert(
                    "_snellObfsOpts".into(),
                    json!({ "mode": mode, "opts": opts.clone() }),
                );
            } else {
                insert_str(&mut settings, "obfs", value_str(opts, &["mode", "obfs"]));
                insert_str(&mut settings, "obfsHost", value_str(opts, &["host"]));
                insert_str(
                    &mut settings,
                    "obfsUri",
                    value_str(opts, &["path", "uri", "obfs-uri"]),
                );
            }
            warn_unknown_keys(
                warnings,
                &name,
                "clash obfs-opts",
                object_keys(opts).into_iter(),
                &[
                    "mode", "obfs", "host", "path", "uri", "obfs-uri", "password",
                    "version", "alpn", "username", "user", "version-hint",
                    "versionHint", "script", "fingerprint", "client-fingerprint",
                    "fp",
                ],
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
            value_str(p, &["port-range", "portRange", "port_range"]),
        );
        match p.get("traffic-pattern").or_else(|| p.get("trafficPattern")).or_else(|| p.get("traffic_pattern")) {
            Some(Value::Object(obj)) => {
                settings.insert("trafficPattern".into(), Value::Object(obj.clone()));
            }
            _ => insert_str(
                &mut settings,
                "trafficPattern",
                value_str(p, &["traffic-pattern", "trafficPattern", "traffic_pattern"]),
            ),
        }
        insert_str(
            &mut settings,
            "dnsStrategy",
            value_str(p, &["dns-strategy", "dnsStrategy"]),
        );
        insert_str(&mut settings, "listen", value_str(p, &["listen"]));
    }
    if protocol == "naive" {
        // mihomo naive: protocol: https|quic (quic: true is the
        // older/Stash spelling).
        if let Some(v) = value_bool(p, &["quic"]) {
            settings.insert("quic".into(), json!(v));
        }
        if let Some(proto) = value_str(p, &["protocol"]) {
            settings.insert(
                "quic".into(),
                json!(proto.trim().eq_ignore_ascii_case("quic")),
            );
            settings.insert("protocol".into(), json!(proto.trim().to_ascii_lowercase()));
        }
        if let Some(v) = value_bool(p, &["udp-over-tcp", "udpOverTcp", "udp_over_tcp"]) {
            settings.insert("udpOverTcp".into(), json!(v));
        }
        if let Some(v) = value_i64(
            p,
            &["udp-over-tcp-version", "udpOverTcpVersion", "udp_over_tcp_version"],
        ) {
            settings.insert("udpOverTcpVersion".into(), json!(v));
        }
        insert_str(&mut settings, "ca", value_str(p, &["ca"]));
        insert_str(
            &mut settings,
            "congestionControl",
            value_str(p, &["quic-congestion-control", "congestionControl", "congestion-control"]),
        );
        if let Some(headers) = p
            .get("extra-headers")
            .or_else(|| p.get("extraHeaders"))
            .or_else(|| p.get("extra_headers"))
            .filter(|v| v.is_object())
        {
            settings.insert("extraHeaders".into(), headers.clone());
        } else if let Some(text) = value_str(
            p,
            &["extra-headers", "extraHeaders", "extra_headers"],
        ) {
            // mihomo naive extra-headers is a "Name: value\r\n"
            // string; parse it into the stored object form.
            let mut map = serde_json::Map::new();
            for line in text.split("\r\n").flat_map(|l| l.split('\n')) {
                if let Some((k, v)) = line.split_once(':') {
                    let (k, v) = (k.trim(), v.trim());
                    if !k.is_empty() && !v.is_empty() {
                        map.insert(k.to_string(), json!(v));
                    }
                }
            }
            if !map.is_empty() {
                settings.insert("extraHeaders".into(), Value::Object(map));
            }
        }
        if let Some(v) = value_i64(p, &["insecure-concurrency", "insecureConcurrency", "insecure_concurrency"]) {
            settings.insert("insecureConcurrency".into(), json!(v));
        }
        if let Some(v) = value_i64(p, &["stream-receive-window", "streamReceiveWindow", "stream_receive_window"]) {
            settings.insert("streamReceiveWindow".into(), json!(v));
        }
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
    if matches!(protocol.as_str(), "vless" | "vmess") {
        if let Some(v) = value_str(
            p,
            &["packet-encoding", "packetEncoding", "packet_encoding"],
        ) {
            settings.insert(
                "packetEncoding".into(),
                json!(normalize_packet_encoding(Some(v))),
            );
        } else if let Some(raw) = ["packet-encoding", "packetEncoding", "packet_encoding"]
            .iter()
            .find_map(|k| p.get(*k))
            .filter(|v| !v.is_null())
        {
            settings.insert("packetEncoding".into(), raw.clone());
        }
    }
    // Top-level mlkem support applies to every Reality protocol
    // (vless/vmess/trojan), not just vless; garbage is kept
    // verbatim so the invalid check skips/warns.
    if let Some(v) = value_bool(p, SUPPORT_X25519_MLKEM768_KEYS) {
        settings.insert("supportX25519Mlkem768".into(), json!(v));
    } else if let Some(raw) = SUPPORT_X25519_MLKEM768_KEYS
        .iter()
        .find_map(|k| p.get(*k))
        .filter(|v| !v.is_null())
    {
        settings.insert("supportX25519Mlkem768".into(), raw.clone());
    }
    if protocol == "shadowsocks" {
        if let Some(v) = value_bool(p, &["udp-over-tcp", "udpOverTcp", "udp_over_tcp"]) {
            settings.insert("udpOverTcp".into(), json!(v));
        }
        if let Some(v) = value_i64(
            p,
            &[
                "udp-over-tcp-version",
                "udpOverTcpVersion",
                "udp_over_tcp_version",
            ],
        ) {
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
        for (key, aliases) in [
            ("maxConnections", &["max-connections", "max_connections"][..]),
            ("minStreams", &["min-streams", "min_streams"][..]),
            ("maxStreams", &["max-streams", "max_streams"][..]),
        ] {
            if let Some(v) = value_i64(smux, &[aliases[0], aliases[1], key]) {
                opts.insert(key.into(), json!(v));
            }
        }
        if let Some(brutal) = smux.get("brutal-opts").or_else(|| smux.get("brutal")).or_else(|| smux.get("brutal_opts")) {
            let mut b = serde_json::Map::new();
            if let Some(v) = value_bool(brutal, &["enabled"]) {
                b.insert("enabled".into(), json!(v));
            }
            for (key, aliases) in [
                ("upMbps", &["up", "up_mbps", "upMbps", "up-mbps"][..]),
                ("downMbps", &["down", "down_mbps", "downMbps", "down-mbps"][..]),
            ] {
                if let Some(v) = value_i64(brutal, aliases) {
                    b.insert(key.into(), json!(v));
                }
            }
            if !b.is_empty() {
                opts.insert("brutal".into(), Value::Object(b));
            }
        }
        // smux and a stored multiplexOpts block can coexist:
        // merge them (stored fills gaps) instead of silently
        // dropping the stored block; disagreeing values warn.
        if let Some(stored) = p
            .get("multiplexOpts")
            .or_else(|| p.get("multiplex-opts"))
            .or_else(|| p.get("multiplex_opts"))
            .and_then(|o| o.as_object())
        {
            for (k, v) in stored {
                match opts.get(k) {
                    None => {
                        opts.insert(k.clone(), v.clone());
                    }
                    Some(existing) if existing != v => {
                        warnings.push(format!(
                            "{name}: clash smux and multiplexOpts disagree on {} ignored on import",
                            warning_token(k)
                        ));
                    }
                    _ => {}
                }
            }
        }
        if let (Some(smux_on), Some(mux_on)) = (
            settings.get("multiplex").and_then(|v| v.as_bool()),
            value_bool(p, &["multiplex"]),
        ) {
            if smux_on != mux_on {
                warnings.push(format!(
                    "{name}: clash smux enabled and multiplex disagree ignored on import"
                ));
            }
        }
        if !opts.is_empty() {
            settings.insert("multiplexOpts".into(), Value::Object(opts));
        }
    } else {
        if let Some(v) = value_bool(p, &["multiplex"]) {
            settings.insert("multiplex".into(), json!(v));
        }
        // Stored multiplexOpts shape (any alias) imported via
        // Clash YAML: keep verbatim; readers normalize aliases.
        if let Some(opts) = p
            .get("multiplexOpts")
            .or_else(|| p.get("multiplex-opts"))
            .or_else(|| p.get("multiplex_opts"))
            .filter(|o| o.is_object())
        {
            settings.insert("multiplexOpts".into(), opts.clone());
        }
    }
    if let Some(v) = value_bool(p, &["tfo", "tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "fast-open"]) {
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
    if let (Some(a), Some(b)) = (
        value_str(p, &["sni"]),
        value_str(p, &["servername", "serverName"]),
    ) {
        if !a.trim().eq_ignore_ascii_case(b.trim()) {
            security.insert("serverName".into(), json!(b));
        }
    }
    {
        let names = value_str_list(p, &["serverNames", "server-names", "server_names"]);
        if !names.is_empty() {
            if security.get("sni").is_none() {
                security.insert("sni".into(), json!(names[0]));
            }
            security.insert("serverNames".into(), json!(names));
        }
    }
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
    {
        let pins: Vec<&str> = [
            "fingerprint",
            "certFingerprint",
            "cert-fingerprint",
            "server-cert-fingerprint",
            "pinSHA256",
            "pcs",
        ]
        .iter()
        .filter_map(|k| value_str(p, &[k]))
        .collect();
        if let Some(pin) = pins.first() {
            security.insert("certFingerprint".into(), json!(pin));
            if let Some(other) = pins.iter().find(|x| !x.eq_ignore_ascii_case(pin)) {
                security.insert("pinSHA256".into(), json!(other));
            }
        }
        insert_str(
            &mut security,
            "certPublicKeyFingerprint",
            value_str(
                p,
                &[
                    "certPublicKeyFingerprint",
                    "certificate-public-key-sha256",
                    "tls-pubkey-sha256",
                ],
            ),
        );
    }
    if let Some(v) = value_bool(p, &["skip-cert-verify", "insecure"]) {
        security.insert("insecure".into(), json!(v));
    }
    let alpn = value_str_list(p, &["alpn"]);
    if !alpn.is_empty() {
        security.insert("alpn".into(), json!(alpn));
    }
    if let Some(ro) = reality {
        if let Some(v) = value_bool(ro, SUPPORT_X25519_MLKEM768_KEYS) {
            // reality-opts vs top-level disagreement is kept as
            // two spellings so the invalid check skips/warns
            // instead of reality-opts silently winning.
            match settings.get("supportX25519Mlkem768") {
                Some(existing) if existing.as_bool() != Some(v) => {
                    settings.insert("support-x25519mlkem768".into(), json!(v));
                }
                _ => {
                    settings.insert("supportX25519Mlkem768".into(), json!(v));
                }
            }
        } else if let Some(raw) = SUPPORT_X25519_MLKEM768_KEYS
            .iter()
            .find_map(|k| ro.get(*k))
            .filter(|v| !v.is_null())
        {
            if settings.get("supportX25519Mlkem768").is_none() {
                settings.insert("supportX25519Mlkem768".into(), raw.clone());
            } else {
                settings.insert("support-x25519mlkem768".into(), raw.clone());
            }
        }
        insert_str(&mut security, "publicKey", value_str(ro, &["public-key", "publicKey"]));
        if let Some(sid) = value_str(ro, &["short-id", "shortId"]) {
            security.insert("shortId".into(), json!(sid));
            security.insert("realityShortIds".into(), json!([sid]));
        }
    }

    // TLS-layer wrappers mihomo spells as *-opts: keep them all
    // instead of silently importing a node that cannot connect.
    if let Some(opts) = ["ech-opts", "echOpts", "ech_opts", "ech"]
        .iter()
        .find_map(|k| p.get(k).filter(|v| !v.is_null()))
    {
        let mut ech = serde_json::Map::new();
        ech.insert(
            "enabled".into(),
            json!(value_bool(opts, &["enable", "enabled"]).unwrap_or(true)),
        );
        insert_str(&mut ech, "config", value_str(opts, &["config"]));
        insert_str(
            &mut ech,
            "query_server_name",
            value_str(
                opts,
                &["query-server-name", "query_server_name", "queryServerName"],
            ),
        );
        preserve_wrapper_enabled_conflict(opts, &mut ech);
        security.insert("ech".into(), Value::Object(ech));
    }
    if let Some(opts) = p.get("shadow-tls-opts") {
        security.insert("type".into(), json!("shadowtls"));
        insert_str(
            &mut security,
            "shadowTlsPassword",
            value_str(
                opts,
                &["password", "shadow-tls-password", "shadow-tls-pass"],
            )
            .or_else(|| value_str(p, &["shadow-tls-password", "shadow-tls-pass"])),
        );
        // A disagreeing top-level spelling is kept for the
        // conflict check instead of being silently dropped.
        if let (Some(a), Some(b)) = (
            value_str(opts, &["password", "shadow-tls-password", "shadow-tls-pass"]),
            value_str(p, &["shadow-tls-password", "shadow-tls-pass"]),
        ) {
            if a != b {
                security.insert("shadow-tls-password".into(), json!(b));
            }
        }
        insert_shadowtls_version(&mut security, opts.get("version"));
        let handshake = value_str(opts, &["host", "handshake-host", "sni"])
            .map(|s| s.to_string())
            .or_else(|| value_str(p, &["shadow-tls-host"]).map(|s| s.to_string()))
            .or_else(|| {
                value_str(p, &["servername", "sni", "serverName"]).map(|s| s.to_string())
            })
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
    if let Some(opts) = ["restls-opts", "restlsOpts", "restls_opts"]
        .iter()
        .find_map(|k| p.get(k).filter(|v| !v.is_null()))
    {
        let mut restls = serde_json::Map::new();
        if let Some(v) = value_bool(opts, &["enabled", "enable"]) {
            restls.insert("enabled".into(), json!(v));
        }
        insert_str(&mut restls, "password", value_str(opts, &["password"]));
        insert_str(
            &mut restls,
            "versionHint",
            value_str(opts, &["version-hint", "versionHint", "version_hint"]),
        );
        insert_str(&mut restls, "script", value_str(opts, &["script", "restls-script", "restlsScript"]));
        preserve_wrapper_enabled_conflict(opts, &mut restls);
        security.insert("restls".into(), Value::Object(restls));
    }
    if let Some(opts) = ["jls-opts", "jlsOpts", "jls_opts"]
        .iter()
        .find_map(|k| p.get(k).filter(|v| !v.is_null()))
    {
        let mut jls = serde_json::Map::new();
        if let Some(v) = value_bool(opts, &["enabled", "enable"]) {
            jls.insert("enabled".into(), json!(v));
        }
        insert_str(&mut jls, "username", value_str(opts, &["username", "user"]));
        insert_str(&mut jls, "password", value_str(opts, &["password"]));
        preserve_wrapper_enabled_conflict(opts, &mut jls);
        security.insert("jls".into(), Value::Object(jls));
        let alpn = value_str_list(opts, &["alpn"]);
        if !alpn.is_empty() && security.get("alpn").is_none() {
            security.insert("alpn".into(), json!(alpn));
        }
    }

    if let Some(marker) = settings.remove("_snellObfsOpts") {
        let mode = value_str(&marker, &["mode"]).unwrap_or("");
        let opts = marker.get("opts").cloned().unwrap_or_else(|| json!({}));
        match mode {
            "shadow-tls" | "shadowtls" => {
                security.insert("type".into(), json!("shadowtls"));
                insert_str(&mut security, "sni", value_str(&opts, &["host"]));
                insert_str(
                    &mut security,
                    "shadowTlsHandshakeHost",
                    value_str(&opts, &["host"]),
                );
                insert_str(
                    &mut security,
                    "shadowTlsPassword",
                    value_str(&opts, &["password"]),
                );
                insert_shadowtls_version(&mut security, opts.get("version"));
                insert_str(
                    &mut security,
                    "shadowTlsFingerprint",
                    value_str(&opts, &["fingerprint", "client-fingerprint", "fp"]),
                );
                let alpn = value_str_list(&opts, &["alpn"]);
                if !alpn.is_empty() {
                    security.insert("alpn".into(), json!(alpn));
                }
            }
            "restls" => {
                let mut restls = serde_json::Map::new();
                insert_str(&mut restls, "password", value_str(&opts, &["password"]));
                insert_str(
                    &mut restls,
                    "versionHint",
                    value_str(&opts, &["version-hint", "versionHint"]),
                );
                insert_str(&mut restls, "script", value_str(&opts, &["script", "restls-script", "restlsScript"]));
                security.insert("restls".into(), Value::Object(restls));
                insert_str(&mut security, "sni", value_str(&opts, &["host"]));
            }
            _ => {
                let mut jls = serde_json::Map::new();
                insert_str(&mut jls, "username", value_str(&opts, &["username", "user"]));
                insert_str(&mut jls, "password", value_str(&opts, &["password"]));
                security.insert("jls".into(), Value::Object(jls));
                insert_str(&mut security, "sni", value_str(&opts, &["host"]));
                let alpn = value_str_list(&opts, &["alpn"]);
                if !alpn.is_empty() && security.get("alpn").is_none() {
                    security.insert("alpn".into(), json!(alpn));
                }
            }
        }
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
            insert_shadowtls_version(&mut security, opts.get("version"));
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
            insert_str(&mut restls, "script", value_str(&opts, &["script", "restls-script", "restlsScript"]));
            security.insert("restls".into(), Value::Object(restls));
            insert_str(&mut security, "sni", value_str(&opts, &["host"]));
        } else if matches!(plugin, "jls") {
            let mut jls = serde_json::Map::new();
            insert_str(&mut jls, "username", value_str(&opts, &["username", "user"]));
            insert_str(&mut jls, "password", value_str(&opts, &["password"]));
            security.insert("jls".into(), Value::Object(jls));
            insert_str(&mut security, "sni", value_str(&opts, &["host"]));
            let alpn = value_str_list(&opts, &["alpn"]);
            if !alpn.is_empty() && security.get("alpn").is_none() {
                security.insert("alpn".into(), json!(alpn));
            }
        } else {
            settings.insert("plugin".into(), json!(plugin));
            settings.insert("pluginOpts".into(), opts);
        }
    }

    let net = value_str(p, &["network", "transport"])
        .map(normalize_net_name)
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
    // http-opts/xhttp-opts headers (map of string or list) were
    // known keys but never imported: the node lost them silently.
    {
        let opts = match net.as_str() {
            "http" => http_opts,
            "xhttp" => xhttp_opts,
            _ => None,
        };
        if let Some(headers) = opts
            .and_then(|o| o.get("headers"))
            .and_then(|h| h.as_object())
        {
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
    }

    warnings_out.extend(local_warnings);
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
    parse_singbox_outbound_report(p, by_tag, &mut Vec::new())
}

fn parse_singbox_outbound_report(
    p: &Value,
    by_tag: &std::collections::HashMap<String, Value>,
    warnings_out: &mut Vec<String>,
) -> Option<ShareNode> {
    let mut local_warnings: Vec<String> = Vec::new();
    let warnings = &mut local_warnings;
    let typ = p.get("type")?.as_str()?.trim().to_ascii_lowercase();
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
    let port = valid_import_port(
        detour
            .and_then(|d| value_i64(d, &["server_port"]))
            .or_else(|| value_i64(p, &["server_port"]))?,
    )?;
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
    warn_unknown_keys(
        warnings,
        &name,
        "sing-box",
        object_keys(p).into_iter(),
        &[
            "type", "tag", "server", "server_port", "uuid", "password", "psk",
            "method", "security", "cipher", "username", "user", "flow", "alter_id",
            "alterId", "obfs", "quic", "udp_over_tcp", "quic_congestion_control",
            "congestionControl", "extra_headers", "extraHeaders",
            "extra-headers", "insecure_concurrency", "insecureConcurrency",
            "insecure-concurrency", "stream_receive_window",
            "streamReceiveWindow", "stream-receive-window", "version",
            "mode", "obfs_mode", "obfs_host", "reuse", "userkey", "user_key",
            "bbr_profile", "bbrProfile", "bbr-profile",
            "ignore_client_bandwidth", "ignoreClientBandwidth",
            "ignore-client-bandwidth", "hop_interval", "hop_interval_max",
            "encryption", "decryption", "encryptionMode", "encryption-mode",
            "encryption_mode", "encryptionRtt", "encryption-rtt",
            "encryption_rtt", "encryptionPublicKeys",
            "encryption-public-keys", "encryption_public_keys",
            "multiplexOpts", "multiplex-opts", "multiplex_opts", "up",
            "down", "upMbps", "downMbps", "up-mbps", "down-mbps",
            "upload-bandwidth", "download-bandwidth", "uploadBandwidth",
            "downloadBandwidth", "upload_bandwidth", "download_bandwidth",
            "udp_over_stream", "udp-over-stream", "udpOverStream", "heartbeat",
            "auth_timeout", "server_ports",
            "serverPorts", "up_mbps", "down_mbps", "congestion_control",
            "udp_relay_mode", "zero_rtt_handshake", "zero_rtt",
            "idle_session_check_interval", "idle_session_timeout",
            "min_idle_session", "plugin", "plugin_opts", "pluginOpts",
            "packet_encoding", "packetEncoding", "packet-encoding",
            "global_padding", "globalPadding", "global-padding",
            "authenticated_length", "authenticatedLength", "authenticated-length",
            "network", "multiplex", "tcp_fast_open", "tcpFastOpen",
            "domain_strategy", "domain_resolver", "detour", "tls", "transport", "private_key",
            "peer_public_key", "pre_shared_key", "local_address", "address",
            "mtu", "reserved", "persistent_keepalive_interval", "bind_interface",
            "routing_mark", "netns", "dns", "dns_server", "dnsServer",
            "allowed_ips", "allowedIPs", "allowed-ips", "port_range",
            "portRange", "port-range",
        ],
    );
    warn_swallowed_keys(
        warnings,
        &name,
        "sing-box",
        p,
        &["bind_interface", "routing_mark", "netns"],
    );
    for (opts_key, known) in [
        (
            "tls",
            &[
                "enabled", "server_name", "server_names", "sni", "disable_sni",
                "insecure", "alpn",
                "certificate_public_key_sha256", "utls", "ech", "reality",
                "certificate", "certificate_path",
            ][..],
        ),
        (
            "transport",
            &[
                "type", "path", "host", "headers", "service_name", "serviceName",
                "max_early_data", "maxEarlyData", "early_data_header_name",
                "earlyDataHeaderName", "authority", "multi_mode", "multiMode",
            ][..],
        ),
        (
            "obfs",
            &[
                "type", "password", "gecko-password", "geckoPassword",
                "salamander-password", "salamanderPassword",
                "min_packet_size", "max_packet_size",
                "minPacketSize", "maxPacketSize", "min-packet-size",
                "max-packet-size",
            ][..],
        ),
        (
            "multiplex",
            &[
                "enabled", "protocol", "padding", "max_connections",
                "min_streams", "max_streams", "maxConnections", "minStreams",
                "maxStreams", "max-connections", "min-streams",
                "max-streams", "brutal", "brutal-opts", "brutal_opts",
            ][..],
        ),
    ] {
        if let Some(opts) = p.get(opts_key) {
            warn_unknown_keys(
                warnings,
                &name,
                &format!("sing-box {opts_key}"),
                object_keys(opts).into_iter(),
                known,
            );
        }
    }
    if let Some(tls) = p.get("tls") {
        for (opts_key, known) in [
            ("utls", &["enabled", "fingerprint", "fp"][..]),
            ("ech", &["enabled", "config", "query_server_name"][..]),
            (
                "reality",
                &[
                    "enabled", "public_key", "publicKey", "short_id", "shortId",
                    "support-x25519mlkem768", "supportX25519Mlkem768",
                    "support_x25519_mlkem768",
                ][..],
            ),
        ] {
            if let Some(opts) = tls.get(opts_key) {
                warn_unknown_keys(
                    warnings,
                    &name,
                    &format!("sing-box tls.{opts_key}"),
                    object_keys(opts).into_iter(),
                    known,
                );
            }
        }
    }

    if let Some(mux) = p.get("multiplex") {
        for brutal_key in ["brutal", "brutal-opts", "brutal_opts"] {
            if let Some(brutal) = mux.get(brutal_key) {
                warn_unknown_keys(
                    warnings,
                    &name,
                    "sing-box multiplex brutal",
                    object_keys(brutal).into_iter(),
                    &["enabled", "up_mbps", "down_mbps", "up", "down", "upMbps", "downMbps", "up-mbps", "down-mbps"],
                );
            }
        }
    }
    if let Some(uot) = p.get("udp_over_tcp").filter(|v| v.is_object()) {
        warn_unknown_keys(
            warnings,
            &name,
            "sing-box udp_over_tcp",
            object_keys(uot).into_iter(),
            &["enabled", "version"],
        );
    }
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
        // Old-style legacy fields: dns / allowed_ips ride the
        // outbound directly instead of an endpoint peer.
        let dns_list = value_str_list(
            p,
            &[
                "dns", "dns_server", "dnsServer", "dnsServers", "dns-servers",
                "dns_servers", "dns-server",
            ],
        );
        if !dns_list.is_empty() {
            settings.insert("dns".into(), json!(dns_list.join(",")));
        }
        let allowed = value_str_list(
            p,
            &["allowed_ips", "allowedIPs", "allowedIps", "allowed-ips"],
        );
        if !allowed.is_empty() {
            settings.insert("allowedIps".into(), json!(allowed));
        }
        insert_str(&mut settings, "detour", value_str(p, &["detour"]));
        settings.insert("udp".into(), json!(true));
        let mut transport = serde_json::Map::new();
        transport.insert("type".into(), json!("udp"));
        let mut security = serde_json::Map::new();
        security.insert("type".into(), json!("none"));
        // Degraded warnings collected above (unknown/swallowed
        // keys) must not be lost on this early return.
        warnings_out.extend(local_warnings);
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
    if let Some(c) = value_str(p, &["security", "cipher"]) {
        settings.insert("cipher".into(), json!(c.trim().to_ascii_lowercase()));
    }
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
        if let Some(pw) = value_str(obfs, &["gecko-password", "geckoPassword"]) {
            settings.insert("geckoPassword".into(), json!(pw));
        }
        if let Some(pw) =
            value_str(obfs, &["salamander-password", "salamanderPassword"])
        {
            settings.insert("salamanderPassword".into(), json!(pw));
        }
        if protocol == "hysteria2" {
            for (key, aliases) in [
                ("obfsMinPacketSize", &["min_packet_size", "minPacketSize", "min-packet-size"][..]),
                ("obfsMaxPacketSize", &["max_packet_size", "maxPacketSize", "max-packet-size"][..]),
            ] {
                if let Some(v) = value_i64(obfs, aliases) {
                    settings.insert(key.into(), json!(v));
                } else if let Some(raw) =
                    aliases.iter().find_map(|a| obfs.get(a)).filter(|v| !v.is_null())
                {
                    settings.insert(key.into(), raw.clone());
                }
            }
        }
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
        if let Some(headers) = p
            .get("extra_headers")
            .or_else(|| p.get("extraHeaders"))
            .or_else(|| p.get("extra-headers"))
            .filter(|v| v.is_object())
        {
            settings.insert("extraHeaders".into(), headers.clone());
        }
        if let Some(v) = value_i64(p, &["insecure_concurrency", "insecureConcurrency", "insecure-concurrency"]) {
            settings.insert("insecureConcurrency".into(), json!(v));
        }
        if let Some(v) = value_i64(p, &["stream_receive_window", "streamReceiveWindow", "stream-receive-window"]) {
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
        insert_str(&mut settings, "bbrProfile", value_str(p, &["bbr_profile", "bbrProfile", "bbr-profile"]));
        if let Some(v) = value_bool(
            p,
            &["ignore_client_bandwidth", "ignoreClientBandwidth", "ignore-client-bandwidth"],
        ) {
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
        if let Some(v) = value_bool(
            p,
            &["udp_over_stream", "udp-over-stream", "udpOverStream"],
        ) {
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
    if let Some(v) = value_bandwidth_mbps(
        p,
        &["up_mbps", "up", "upMbps", "up-mbps", "upload-bandwidth", "uploadBandwidth", "upload_bandwidth"],
    ) {
        settings.insert("up".into(), json!(v.to_string()));
    }
    if let Some(v) = value_bandwidth_mbps(
        p,
        &["down_mbps", "down", "downMbps", "down-mbps", "download-bandwidth", "downloadBandwidth", "download_bandwidth"],
    ) {
        settings.insert("down".into(), json!(v.to_string()));
    }
    insert_str(
        &mut settings,
        "congestionControl",
        value_str(p, TUIC_CONGESTION_KEYS),
    );
    insert_str(
        &mut settings,
        "udpRelayMode",
        value_str(p, TUIC_UDP_RELAY_KEYS),
    );
    if let Some(v) = value_bool(p, &["zero_rtt_handshake", "zero_rtt", "zero-rtt", "zeroRtt", "zeroRttHandshake", "zero-rtt-handshake", "reduce_rtt", "reduce-rtt", "reduceRtt"]) {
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
        if let Some(v) = value_bool(
            p,
            &["global_padding", "globalPadding", "global-padding"],
        ) {
            settings.insert("globalPadding".into(), json!(v));
        }
        if let Some(v) = value_bool(
            p,
            &[
                "authenticated_length",
                "authenticatedLength",
                "authenticated-length",
            ],
        ) {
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
        for (key, aliases) in [
            ("maxConnections", &["max_connections", "max-connections"][..]),
            ("minStreams", &["min_streams", "min-streams"][..]),
            ("maxStreams", &["max_streams", "max-streams"][..]),
        ] {
            if let Some(v) = value_i64(mux, &[aliases[0], aliases[1], key]) {
                opts.insert(key.into(), json!(v));
            }
        }
        if let Some(brutal) = mux.get("brutal").or_else(|| mux.get("brutal-opts")).or_else(|| mux.get("brutal_opts")) {
            let mut b = serde_json::Map::new();
            if let Some(v) = value_bool(brutal, &["enabled"]) {
                b.insert("enabled".into(), json!(v));
            }
            for (key, aliases) in [
                ("upMbps", &["up_mbps", "up", "upMbps", "up-mbps"][..]),
                ("downMbps", &["down_mbps", "down", "downMbps", "down-mbps"][..]),
            ] {
                if let Some(v) = value_i64(brutal, aliases) {
                    b.insert(key.into(), json!(v));
                }
            }
            if !b.is_empty() {
                opts.insert("brutal".into(), Value::Object(b));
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
    // domain_resolver {server, strategy, ...} (or a bare server
    // tag string) replaces domain_strategy: keep the strategy;
    // a non-default resolver server / extra fields cannot be
    // modelled and warn instead of vanishing.
    match p.get("domain_resolver") {
        Some(Value::Object(resolver)) => {
            if settings.get("dnsStrategy").is_none() {
                insert_str(
                    &mut settings,
                    "dnsStrategy",
                    value_str(&Value::Object(resolver.clone()), &["strategy"]),
                );
            }
            let server = value_str(&Value::Object(resolver.clone()), &["server"])
                .unwrap_or("")
                .trim()
                .to_string();
            let extra = resolver
                .keys()
                .any(|k| !matches!(k.as_str(), "server" | "strategy"));
            if (!server.is_empty() && server != "local") || extra {
                warnings.push(format!(
                    "{name}: sing-box key domain_resolver ignored on import"
                ));
            }
        }
        Some(Value::String(server)) if !server.trim().is_empty() && server.trim() != "local" => {
            warnings.push(format!(
                "{name}: sing-box key domain_resolver ignored on import"
            ));
        }
        _ => {}
    }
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
    // VLESS Encryption strings/parts (any alias) kept verbatim:
    // dropping them would import the node as plain VLESS.
    // Parts without a client string stay missing-client.
    if protocol == "vless" {
        for (key, aliases) in [
            ("encryption", &["encryption"][..]),
            ("decryption", &["decryption"][..]),
            ("encryptionMode", &["encryptionMode", "encryption-mode", "encryption_mode"][..]),
            ("encryptionRtt", &["encryptionRtt", "encryption-rtt", "encryption_rtt"][..]),
            ("encryptionPublicKeys", &["encryptionPublicKeys", "encryption-public-keys", "encryption_public_keys"][..]),
        ] {
            if let Some(v) = aliases
                .iter()
                .find_map(|a| p.get(a))
                .filter(|v| !v.is_null())
            {
                settings.insert(key.into(), v.clone());
            }
        }
    }
    if protocol == "mieru" {
        insert_str(
            &mut settings,
            "portRange",
            value_str(p, &["port_range", "portRange", "port-range"]),
        );
    }
    if settings.get("multiplexOpts").is_none() {
        if let Some(opts) = p
            .get("multiplexOpts")
            .or_else(|| p.get("multiplex-opts"))
            .or_else(|| p.get("multiplex_opts"))
            .filter(|o| o.is_object())
        {
            settings.insert("multiplexOpts".into(), opts.clone());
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
        if let (Some(a), Some(b)) =
            (value_str(t, &["sni"]), value_str(t, &["server_name"]))
        {
            if !a.trim().eq_ignore_ascii_case(b.trim()) {
                security.insert("serverName".into(), json!(b));
            }
        }
        {
            let names = value_str_list(t, &["server_names", "serverNames"]);
            if !names.is_empty() {
                if security.get("sni").is_none() {
                    security.insert("sni".into(), json!(names[0]));
                }
                security.insert("serverNames".into(), json!(names));
            }
        }
        if protocol == "tuic" {
            if let Some(v) = value_bool(t, &["disable_sni", "disable-sni", "disableSni"]) {
                settings.insert("disableSni".into(), json!(v));
            }
        }
        if let Some(v) = value_bool(t, &["insecure"]) {
            security.insert("insecure".into(), json!(v));
        }
        let alpn = value_str_list(t, &["alpn"]);
        if !alpn.is_empty() {
            security.insert("alpn".into(), json!(alpn));
        }
        // certificate_public_key_sha256 is the SPKI pin, not
        // the whole-certificate certFingerprint: store it under
        // its own field (a list stays a list — several SPKI
        // pins are legitimate). certificate_sha256, where a
        // newer sing-box spells the whole-certificate pin, is
        // the certFingerprint kind.
        let spki_pins = value_str_list(t, &["certificate_public_key_sha256"]);
        if spki_pins.len() > 1 {
            security.insert(
                "certPublicKeyFingerprint".into(),
                json!(spki_pins),
            );
        } else {
            let spki_pin = spki_pins.into_iter().next().or_else(|| {
                value_str(t, &["certificate_public_key_sha256"]).map(|v| v.to_string())
            });
            insert_str(
                &mut security,
                "certPublicKeyFingerprint",
                spki_pin.as_deref(),
            );
        }
        let whole_pins = value_str_list(t, &["certificate_sha256"]);
        if whole_pins.len() > 1 {
            security.insert("certificate_sha256".into(), json!(whole_pins));
        } else {
            let whole_pin = whole_pins.into_iter().next().or_else(|| {
                value_str(t, &["certificate_sha256"]).map(|v| v.to_string())
            });
            insert_str(&mut security, "certFingerprint", whole_pin.as_deref());
        }
        // A pinned CA certificate / path is carried verbatim
        // (the sing-box renderer re-emits it); dropping it here
        // would silently un-pin the node.
        if let Some(cert) = t.get("certificate").filter(|v| !v.is_null()) {
            security.insert("certificate".into(), cert.clone());
        }
        insert_str(
            &mut security,
            "certificatePath",
            value_str(t, &["certificate_path", "certificatePath"]),
        );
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
            if let Some(v) = value_bool(r, SUPPORT_X25519_MLKEM768_KEYS) {
                settings.insert("supportX25519Mlkem768".into(), json!(v));
            } else if let Some(raw) = SUPPORT_X25519_MLKEM768_KEYS
                .iter()
                .find_map(|k| r.get(*k))
                .filter(|v| !v.is_null())
            {
                settings.insert("supportX25519Mlkem768".into(), raw.clone());
            }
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
            value_str(d, &["password", "shadow-tls-password", "shadow-tls-pass"]),
        );
        insert_shadowtls_version(&mut security, d.get("version"));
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
    let net = normalize_net_name(tr.and_then(|t| value_str(t, &["type"])).unwrap_or(
        if matches!(protocol.as_str(), "hysteria2" | "tuic") {
            "quic"
        } else {
            "tcp"
        },
    ));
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

    warnings_out.extend(local_warnings);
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
    parse_singbox_endpoint_report(e, &mut Vec::new())
}

fn parse_singbox_endpoint_report(
    e: &Value,
    warnings: &mut Vec<String>,
) -> Vec<ShareNode> {
    if value_str(e, &["type"]) != Some("wireguard") {
        return Vec::new();
    }
    let name = value_str(e, &["tag"]).unwrap_or("wireguard").to_string();
    warn_unknown_keys(
        warnings,
        &name,
        "sing-box endpoint",
        object_keys(e).into_iter(),
        &[
            "type", "tag", "private_key", "address", "mtu", "peers", "detour",
            "bind_interface", "routing_mark", "netns", "dns", "dns_server",
            "dnsServer",
        ],
    );
    warn_swallowed_keys(
        warnings,
        &name,
        "sing-box endpoint",
        e,
        &["bind_interface", "routing_mark", "netns"],
    );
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
        let (Some(server), Some(port)) = (
            value_str(peer, &["address"]).map(|s| s.to_string()),
            value_i64(peer, &["port"]).filter(|p| (1..=65535).contains(p)),
        ) else {
            warnings.push(format!(
                "{name}: WireGuard peer without endpoint skipped"
            ));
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
        insert_str(&mut settings, "detour", value_str(e, &["detour"]));
        let dns_list = value_str_list(
            e,
            &["dns", "dns_server", "dnsServer", "dnsServers", "dns-servers"],
        );
        if !dns_list.is_empty() {
            settings.insert("dns".into(), json!(dns_list.join(",")));
        }
        warn_unknown_keys(
            warnings,
            &name,
            "sing-box endpoint peer",
            object_keys(peer).into_iter(),
            &[
                "address", "port", "public_key", "pre_shared_key", "allowed_ips",
                "reserved", "persistent_keepalive_interval",
            ],
        );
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
        // Unknown protocols have no generic URI arm at all.
        let unknown = ShareNode {
            id: 1, name: "n".into(), protocol: "unknownproto".into(),
            server: "evil.com@attacker.com".into(), port: 443,
            settings: json!({"password": "p"}),
            transport: json!({"type": "tcp"}),
            security: json!({"type": "none"}),
            extra: json!({}), region: String::new(),
            tags: String::new(), remark: String::new(),
        };
        assert!(build_share_uri(&unknown, None, None, None).is_none());
        for proto in [
            "vless", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls",
            "snell", "socks", "http", "mieru", "naive",
        ] {
            let n = ShareNode {
                id: 1,
                name: "n".into(),
                protocol: proto.into(),
                server: "evil.com@attacker.com".into(),
                port: 443,
                settings: json!({"uuid": "u", "password": "p", "username": "user"}),
                transport: json!({"type": "tcp"}),
                security: if matches!(proto, "shadowsocks" | "snell" | "mieru") {
                    json!({"type": "none"})
                } else {
                    json!({"type": "tls"})
                },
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
            uri.starts_with("ss://2022-blake3-aes-128-gcm:ab%2Bcd%2Fef%3D%3D@example.com:443#"),
            "{uri}"
        );
        let back = parse_import_text(&uri);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].settings["method"], "2022-blake3-aes-128-gcm");
        assert_eq!(back[0].settings["password"], "ab+cd/ef==");

        // Multi-user serverPSK:userPSK: method:password separator stays
        // literal `:`, inner PSK colon percent-encoded as `%3A`.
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
                "ss://2022-blake3-aes-256-gcm:srv%2Bpsk%2F%3D%3Ausr%2Bpsk%2F%3D@example.com:443#"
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
        let link = "vless://uuid-1@example.com:443?type=xhttp&security=tls&sni=cdn.example.com&fp=firefox&certFingerprint=AA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA&packetEncoding=packetaddr&mode=stream-one&host=cdn.example.com&path=%2Fxh&udp=0&supportX25519Mlkem768=0#vl";
        let items = parse_import_text(link);
        assert_eq!(items.len(), 1);
        let n = &items[0];
        assert_eq!(n.settings["packetEncoding"], "packetaddr");
        assert_eq!(n.settings["udp"], false);
        assert_eq!(n.settings["supportX25519Mlkem768"], false);
        assert_eq!(n.transport["mode"], "stream-one");
        assert_eq!(n.security["fingerprint"], "firefox");
        assert_eq!(n.security["certFingerprint"], "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA");
        let uri = build_share_uri(n, None, None, None).unwrap();
        assert!(uri.contains("packetEncoding=packetaddr"), "{uri}");
        assert!(uri.contains("mode=stream-one"), "{uri}");
        assert!(uri.contains("pinSHA256=AA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA%3AAA"), "{uri}");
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
        // Empty string is the default (xudp), like the chain
        // path; only an explicit none disables.
        let empty = mk_node(
            "vless",
            json!({ "uuid": "u1", "packetEncoding": "" }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        assert_eq!(node_packet_encoding(&empty), "xudp");
        let uri = build_share_uri(&empty, None, None, None).unwrap();
        assert!(uri.contains("packetEncoding=xudp"), "{uri}");
        let off = mk_node(
            "vless",
            json!({ "uuid": "u1", "packetEncoding": "none" }),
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
    fingerprint: AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA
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
        assert_eq!(n.security["certFingerprint"], "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA");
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
        // SPKI pin stores under its own field, never as the
        // whole-certificate certFingerprint.
        assert_eq!(items[0].security["certPublicKeyFingerprint"], "cGlu");
        assert!(items[0].security.get("certFingerprint").is_none());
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
        assert!(uri.contains("2022-blake3-aes-128-gcm:"), "{uri}");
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
        // Unknown protocol: no generic credential-less link.
        for proto in ["bogusproto", "", "openvpn"] {
            let n = mk_node(
                proto,
                json!({ "password": "p1" }),
                json!({ "type": "tcp" }),
                json!({ "type": "none" }),
            );
            assert!(build_share_uri(&n, None, None, None).is_none(), "{proto}");
        }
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
                "fingerprint": "chrome", "certFingerprint": "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA",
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
        // QX aead=false / Surge vmess-aead=false is the legacy
        // header (alterId 64), never an AEAD default.
        for line in [
            "VM2 = vmess, example.com, 443, username=u2, encrypt-method=aes-128-gcm, aead=false",
            "VM2 = vmess, example.com, 443, username=u2, encrypt-method=aes-128-gcm, vmess-aead=false",
        ] {
            let (nodes, warnings) = parse_import_text_report(line);
            assert_eq!(nodes.len(), 1, "{warnings:?}");
            assert_eq!(nodes[0].settings["alterId"], 64, "{line}");
            assert!(!warnings.iter().any(|w| w.contains("aead")), "{warnings:?}");
        }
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
                "fingerprint": "firefox", "certFingerprint": "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA"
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
        assert_eq!(b.security["certFingerprint"], "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA");
    }

    #[test]
    fn invalid_encryption_string_never_shared() {
        for settings in [
            json!({ "uuid": "u1", "encryption": "auto", "decryption": "mlkem768x25519plus.native.0rtt.k" }),
            json!({ "uuid": "u1", "encryption": "auto" }),
            json!({ "uuid": "u1", "decryption": "mlkem768x25519plus.native.0rtt.k" }),
        ] {
            let n = mk_node(
                "vless",
                settings,
                json!({ "type": "tcp" }),
                json!({ "type": "none" }),
            );
            assert!(node_vless_encryption_missing_client(&n));
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
    }

    #[test]
    fn support_x25519_mlkem768_defaults_true() {
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "reality", "realityPublicKey": "PK" }),
        );
        assert!(node_support_x25519_mlkem768(&n));
        let off = mk_node(
            "vless",
            json!({ "uuid": "u1", "supportX25519Mlkem768": false }),
            json!({ "type": "tcp" }),
            json!({ "type": "reality", "realityPublicKey": "PK" }),
        );
        assert!(!node_support_x25519_mlkem768(&off));
    }

    #[test]
    fn gecko_packet_sizes_share_and_import_round_trip() {
        let n = mk_node(
            "hysteria2",
            json!({
                "password": "p1", "obfs": "gecko", "obfsPassword": "op",
                "obfsMinPacketSize": 600, "obfsMaxPacketSize": 1100
            }),
            json!({ "type": "udp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("obfs-min-packet-size=600"), "{uri}");
        assert!(uri.contains("obfs-max-packet-size=1100"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["obfsMinPacketSize"], 600);
        assert_eq!(back[0].settings["obfsMaxPacketSize"], 1100);
        // Clash / sing-box spellings import too.
        let clash = "proxies:\n  - name: hy\n    type: hysteria2\n    server: example.com\n    port: 443\n    password: p1\n    obfs: gecko\n    obfs-password: op\n    obfs-min-packet-size: 600\n    obfs-max-packet-size: 1100\n    up_mbps: 20\n    bbr_profile: aggressive\n    ignore-client-bandwidth: true\n";
        let (nodes, _) = parse_import_text_report(clash);
        assert_eq!(nodes[0].settings["obfsMinPacketSize"], 600);
        assert_eq!(nodes[0].settings["obfsMaxPacketSize"], 1100);
        // Bandwidth canonicalizes to the Mbps string in `up`
        // (the same form every other clash/sing-box import uses).
        assert_eq!(nodes[0].settings["up"], "20");
        assert_eq!(nodes[0].settings["bbrProfile"], "aggressive");
        assert_eq!(nodes[0].settings["ignoreClientBandwidth"], true);
        let sb = r#"{"outbounds":[{"type":"hysteria2","tag":"hy","server":"example.com","server_port":443,"password":"p1","obfs":{"type":"gecko","password":"op","min_packet_size":600,"max_packet_size":1100}}]}"#;
        let (nodes, _) = parse_import_text_report(sb);
        assert_eq!(nodes[0].settings["obfsMinPacketSize"], 600);
        assert_eq!(nodes[0].settings["obfsMaxPacketSize"], 1100);
    }

    #[test]
    fn alias_spellings_import_uri_clash_singbox_text() {
        // URI: hy2 snake bandwidth/gecko, naive snake headers,
        // mieru traffic_pattern, vless encryption parts snake,
        // ss multiplex kebab query keys.
        let (nodes, warnings) = parse_import_text_report(
            "hysteria2://p1@example.com:443?sni=cdn.example.com&up_mbps=30&download_bandwidth=100&obfs=gecko&obfs-password=op&obfs_min_packet_size=600&max-packet-size=1100&bbr_profile=aggressive&ignore_client_bandwidth=1#HY",
        );
        assert_eq!(nodes[0].settings["up"], "30", "{warnings:?}");
        assert_eq!(nodes[0].settings["down"], "100");
        assert_eq!(nodes[0].settings["obfsMinPacketSize"], 600);
        assert_eq!(nodes[0].settings["obfsMaxPacketSize"], 1100);
        assert_eq!(nodes[0].settings["bbrProfile"], "aggressive");
        assert_eq!(nodes[0].settings["ignoreClientBandwidth"], true);

        let nodes = parse_import_text(
            "naive+https://u:p1@example.com:443?sni=cdn.example.com&extra_headers=%7B%22X-Test%22%3A%221%22%7D&insecure_concurrency=3&stream_receive_window=65536#NV",
        );
        assert_eq!(nodes[0].settings["extraHeaders"]["X-Test"], "1");
        assert_eq!(nodes[0].settings["insecureConcurrency"], 3);
        assert_eq!(nodes[0].settings["streamReceiveWindow"], 65536);
        // Share round-trip keeps the headers.
        let uri = build_share_uri(&nodes[0], None, None, None).unwrap();
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["extraHeaders"]["X-Test"], "1");

        let nodes = parse_import_text(
            "mierus://u:p1@example.com:9999?traffic_pattern=pattern1#MR",
        );
        assert_eq!(nodes[0].settings["trafficPattern"], "pattern1");

        let nodes = parse_import_text(
            "vless://u1@example.com:443?security=tls&sni=cdn.example.com&encryption_mode=native&encryption_rtt=0rtt&encryption_public_keys=KEY#VL",
        );
        assert_eq!(nodes[0].settings["encryptionMode"], "native");
        assert!(node_vless_encryption_missing_client(&nodes[0]));
        assert!(build_share_uri(&nodes[0], None, None, None).is_none());

        let nodes = parse_import_text(
            "ss://YWVzLTI1Ni1nY206cDE@example.com:443/?multiplex=1&multiplex-protocol=yamux&multiplex-max-connections=4&multiplex-brutal-up=10#SS",
        );
        assert_eq!(nodes[0].settings["multiplexOpts"]["protocol"], "yamux");
        assert_eq!(nodes[0].settings["multiplexOpts"]["maxConnections"], 4);
        assert_eq!(
            nodes[0].settings["multiplexOpts"]["brutal"]["upMbps"], 10
        );

        // Clash: snake/kebab hy2 + naive extra_headers + mieru
        // traffic_pattern object + top-level multiplex_opts.
        let clash = "proxies:\n  - name: hy\n    type: hysteria2\n    server: example.com\n    port: 443\n    password: p1\n    obfs: gecko\n    obfs-password: op\n    obfs_min_packet_size: 600\n    maxPacketSize: 1100\n    up-mbps: 20\n    download_bandwidth: 90\n    bbr_profile: aggressive\n    ignore_client_bandwidth: true\n  - name: nv\n    type: naive\n    server: example.com\n    port: 443\n    username: u\n    password: p1\n    extra_headers: { X-Test: '1' }\n  - name: mr\n    type: mieru\n    server: example.com\n    port: 9999\n    username: u\n    password: p1\n    traffic_pattern: { seed: 42, unlock_all: true }\n  - name: ss\n    type: ss\n    server: example.com\n    port: 443\n    cipher: aes-256-gcm\n    password: p1\n    multiplex: true\n    multiplex_opts: { protocol: yamux, brutal_opts: { enabled: true, up-mbps: 10 } }\n";
        let (nodes, warnings) = parse_import_text_report(clash);
        assert_eq!(nodes.len(), 4, "{warnings:?}");
        assert_eq!(nodes[0].settings["obfsMinPacketSize"], 600);
        assert_eq!(nodes[0].settings["obfsMaxPacketSize"], 1100);
        assert_eq!(nodes[0].settings["up"], "20");
        assert_eq!(nodes[0].settings["down"], "90");
        assert_eq!(nodes[1].settings["extraHeaders"]["X-Test"], "1");
        assert_eq!(nodes[2].settings["trafficPattern"]["seed"], 42);
        assert_eq!(nodes[3].settings["multiplexOpts"]["protocol"], "yamux");
        // Object pattern with snake inner keys still encodes.
        assert!(mieru_traffic_pattern_string(&nodes[2].settings)
            .flatten()
            .is_some());

        // sing-box JSON: camel/kebab aliases + encryption parts
        // preserved (missing-client, not plain).
        let sb = r#"{"outbounds":[
          {"type":"hysteria2","tag":"hy","server":"example.com","server_port":443,"password":"p1","upMbps":30,"download-bandwidth":100,"bbrProfile":"aggressive","ignore-client-bandwidth":true,"obfs":{"type":"gecko","password":"op","minPacketSize":600,"max-packet-size":1100},"tls":{"enabled":true,"server_name":"cdn.example.com"}},
          {"type":"naive","tag":"nv","server":"example.com","server_port":443,"username":"u","password":"p1","extraHeaders":{"X-Test":"1"},"insecureConcurrency":3,"tls":{"enabled":true,"server_name":"cdn.example.com"}},
          {"type":"vless","tag":"vl","server":"example.com","server_port":443,"uuid":"u1","encryption_mode":"native","encryption_public_keys":"KEY","tls":{"enabled":true,"server_name":"cdn.example.com"}},
          {"type":"shadowsocks","tag":"ss","server":"example.com","server_port":443,"method":"aes-256-gcm","password":"p1","multiplex":{"enabled":true,"protocol":"yamux","max-connections":4,"brutal_opts":{"enabled":true,"up-mbps":10}}}
        ]}"#;
        let (nodes, warnings) = parse_import_text_report(sb);
        assert_eq!(nodes.len(), 4, "{warnings:?}");
        assert_eq!(nodes[0].settings["up"], "30");
        assert_eq!(nodes[0].settings["down"], "100");
        assert_eq!(nodes[0].settings["bbrProfile"], "aggressive");
        assert_eq!(nodes[0].settings["ignoreClientBandwidth"], true);
        assert_eq!(nodes[0].settings["obfsMinPacketSize"], 600);
        assert_eq!(nodes[0].settings["obfsMaxPacketSize"], 1100);
        assert_eq!(nodes[1].settings["extraHeaders"]["X-Test"], "1");
        assert_eq!(nodes[1].settings["insecureConcurrency"], 3);
        assert_eq!(nodes[2].settings["encryptionMode"], "native");
        assert!(node_vless_encryption_missing_client(&nodes[2]));
        assert_eq!(nodes[3].settings["multiplexOpts"]["maxConnections"], 4);
        assert_eq!(
            nodes[3].settings["multiplexOpts"]["brutal"]["upMbps"], 10
        );

        // Text: ss multiplex flat keys, hy2 snake gecko,
        // mieru traffic_pattern.
        let (nodes, _) = parse_import_text_report(
            "SS = ss, example.com, 443, aes-256-gcm, \"p1\", multiplex=true, multiplex-protocol=yamux, multiplex_max_connections=4\nHY = hysteria2, example.com, 443, password=<redacted>, sni=cdn.example.com, gecko-password=<redacted>, obfs_min_packet_size=600, max_packet_size=1100\nMR = mieru, example.com, 9999, \"u\", \"p1\", traffic_pattern=pattern1\n",
        );
        assert_eq!(nodes[0].settings["multiplexOpts"]["protocol"], "yamux");
        assert_eq!(nodes[0].settings["multiplexOpts"]["maxConnections"], 4);
        assert_eq!(nodes[1].settings["obfsMinPacketSize"], 600);
        assert_eq!(nodes[1].settings["obfsMaxPacketSize"], 1100);
        assert_eq!(nodes[2].settings["trafficPattern"], "pattern1");
    }

    #[test]
    fn ss_multiplex_opts_and_naive_headers_share_round_trip() {
        let ss = mk_node(
            "shadowsocks",
            json!({
                "method": "aes-256-gcm", "password": "p1", "multiplex": true,
                "multiplexOpts": { "protocol": "yamux", "padding": false, "maxConnections": 4 }
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&ss, None, None, None).unwrap();
        assert!(uri.contains("multiplexProtocol=yamux"), "{uri}");
        assert!(uri.contains("multiplexMaxConnections=4"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["multiplexOpts"]["protocol"], "yamux");
        assert_eq!(back[0].settings["multiplexOpts"]["maxConnections"], 4);

        let naive = mk_node(
            "naive",
            json!({
                "username": "u", "password": "p1",
                "extraHeaders": { "X-Test": "1" }, "streamReceiveWindow": 65536
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let uri = build_share_uri(&naive, None, None, None).unwrap();
        assert!(uri.contains("extraHeaders="), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["extraHeaders"]["X-Test"], "1");
        assert_eq!(back[0].settings["streamReceiveWindow"], 65536);
    }

    #[test]
    fn ss_multiplex_brutal_and_warning_counts_round_trip() {
        let ss = mk_node(
            "shadowsocks",
            json!({
                "method": "aes-256-gcm", "password": "p1", "multiplex": true,
                "multiplexOpts": { "protocol": "yamux", "padding": false,
                    "brutal": { "enabled": true, "upMbps": 100, "downMbps": 200 } }
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&ss, None, None, None).unwrap();
        assert!(uri.contains("multiplexBrutal=1"), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["multiplexOpts"]["brutal"]["upMbps"], 100);
        assert_eq!(back[0].settings["multiplexOpts"]["brutal"]["downMbps"], 200);
        // Clash smux brutal-opts and sing-box multiplex brutal import.
        let clash = "proxies:\n  - name: s\n    type: ss\n    server: example.com\n    port: 443\n    cipher: aes-256-gcm\n    password: p1\n    smux:\n      enabled: true\n      brutal-opts:\n        enabled: true\n        up: 50\n        down: 60\n";
        let (nodes, _) = parse_import_text_report(clash);
        assert_eq!(nodes[0].settings["multiplexOpts"]["brutal"]["upMbps"], 50);
        // Identical warnings collapse with a truthful count.
        let (_, skipped, _) =
            parse_import_text_report_split("garbage one\ngarbage two\ngarbage three\n");
        assert!(
            skipped.iter().any(|w| w.ends_with("×3")),
            "{skipped:?}"
        );
    }

    #[test]
    fn mieru_traffic_pattern_object_encoded_not_dropped() {
        let n = mk_node(
            "mieru",
            json!({
                "username": "u", "password": "p1",
                "trafficPattern": { "seed": 42, "unlockAll": true }
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let encoded = mieru_traffic_pattern_string(&n.settings)
            .flatten()
            .expect("object pattern encodes");
        assert!(!encoded.is_empty());
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("traffic-pattern="), "{uri}");
        let back = parse_import_text(&uri);
        assert_eq!(back[0].settings["trafficPattern"], encoded);
        // Unknown object fields cannot encode: no share link.
        let bad = mk_node(
            "mieru",
            json!({
                "username": "u", "password": "p1",
                "trafficPattern": { "nope": 1 }
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        assert!(build_share_uri(&bad, None, None, None).is_none());
    }

    #[test]
    fn import_warnings_redacted_split_and_unknown_keys() {
        let raw = "vless://secret-uuid@example.com:443?bogusKey=secret-value#n\nnot a proxy line with password=hunter2\n";
        let (nodes, skipped, degraded) = parse_import_text_report_split(raw);
        assert_eq!(nodes.len(), 1);
        assert!(degraded.iter().any(|w| w.contains("bogusKey")), "{degraded:?}");
        assert!(skipped.iter().any(|w| w.contains("unrecognized")), "{skipped:?}");
        for w in skipped.iter().chain(degraded.iter()) {
            assert!(!w.contains("secret-uuid"), "{w}");
            assert!(!w.contains("secret-value"), "{w}");
            assert!(!w.contains("hunter2"), "{w}");
        }
        // Clash unknown key warns (degraded), value never echoed.
        let clash = "proxies:\n  - name: vl\n    type: vless\n    server: example.com\n    port: 443\n    uuid: u1\n    mystery-key: secret-value\n";
        let (_, skipped, degraded) = parse_import_text_report_split(clash);
        assert!(degraded.iter().any(|w| w.contains("mystery-key")), "{degraded:?}");
        assert!(degraded.iter().all(|w| !w.contains("secret-value")));
        assert!(skipped.iter().all(|w| !w.contains("mystery-key")));
        // sing-box unknown key warns too.
        let sb = r#"{"outbounds":[{"type":"vless","tag":"vl","server":"example.com","server_port":443,"uuid":"u1","mystery_key":"secret-value"}]}"#;
        let (_, _, degraded) = parse_import_text_report_split(sb);
        assert!(degraded.iter().any(|w| w.contains("mystery_key")), "{degraded:?}");
        // A node-shaped line with an unknown protocol still
        // names it; a bare key=value stray line echoes nothing.
        let (_, skipped, _) =
            parse_import_text_report_split("X = foo, example.com, 443\ntoken=secret-value\n");
        assert!(
            skipped.iter().any(|w| w.contains("protocol foo")),
            "{skipped:?}"
        );
        assert!(
            skipped.iter().any(|w| w.contains("unrecognized")),
            "{skipped:?}"
        );
        assert!(skipped.iter().all(|w| !w.contains("secret-value")));
    }

    #[test]
    fn warning_values_sanitized_and_zero_nodes_never_degraded() {
        // A credential smuggled into a key name / type field /
        // obfs value must not ride out in a warning.
        assert_eq!(warning_token("mystery-key"), "mystery-key");
        assert_eq!(warning_token("token=<redacted>"), "[已脱敏]");
        assert_eq!(warning_token("a b c"), "[已脱敏]");
        assert_eq!(warning_token(&"x".repeat(200)), "[已脱敏]");
        let clash = "proxies:\n  - name: vl\n    type: vless\n    server: example.com\n    port: 443\n    uuid: u1\n    \"evil key with secret\": v\n";
        let (nodes, _, degraded) = parse_import_text_report_split(clash);
        assert_eq!(nodes.len(), 1);
        assert!(
            degraded.iter().all(|w| !w.contains("evil key")),
            "{degraded:?}"
        );
        // Zero imported nodes: nothing can be degraded-but-
        // imported, so every warning is a skip.
        let (nodes, skipped, degraded) = parse_import_text_report_split(
            "proxies:\n  - name: bad\n    type: vless\n    mystery-key: v\n",
        );
        assert!(nodes.is_empty());
        assert!(degraded.is_empty(), "{degraded:?}");
        assert!(!skipped.is_empty(), "{skipped:?}");
        assert!(
            skipped.iter().all(|w| w.starts_with("[skipped] ")),
            "{skipped:?}"
        );
    }

    #[test]
    fn vmess_snake_padding_and_hy2_alias_import() {
        let clash = "proxies:\n  - name: vm\n    type: vmess\n    server: example.com\n    port: 443\n    uuid: u1\n    alterId: 0\n    cipher: auto\n    packet_encoding: packetaddr\n    global_padding: true\n    authenticated_length: true\n";
        let (nodes, _) = parse_import_text_report(clash);
        assert_eq!(nodes[0].settings["packetEncoding"], "packetaddr");
        assert_eq!(nodes[0].settings["globalPadding"], true);
        assert_eq!(nodes[0].settings["authenticatedLength"], true);
        // Text lines carrying snake/camel spellings import too:
        // hy2 up_mbps/bbr_profile, vmess global_padding.
        let line = "HY = hysteria2, example.com, 443, password=p1, sni=cdn.example.com, up_mbps=30, downMbps=100, bbr_profile=aggressive, ignore_client_bandwidth=true";
        let (nodes, _) = parse_import_text_report(line);
        assert_eq!(nodes[0].settings["up"], "30");
        assert_eq!(nodes[0].settings["down"], "100");
        assert_eq!(nodes[0].settings["bbrProfile"], "aggressive");
        assert_eq!(nodes[0].settings["ignoreClientBandwidth"], true);
        let line = "VM = vmess, example.com, 443, aes-128-gcm, \"u1\", alterId=0, global_padding=true, authenticated_length=true";
        let (nodes, _) = parse_import_text_report(line);
        assert_eq!(nodes[0].settings["globalPadding"], true);
        assert_eq!(nodes[0].settings["authenticatedLength"], true);
    }

    #[test]
    fn clash_tuic_disable_sni_snake_alias_import() {
        let clash = "proxies:\n  - name: tu\n    type: tuic\n    server: example.com\n    port: 443\n    uuid: u1\n    password: p1\n    disable_sni: true\n    udp_over_stream: true\n";
        let (nodes, warnings) = parse_import_text_report(clash);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].settings["disableSni"], true);
        assert_eq!(nodes[0].settings["udpOverStream"], true);
        assert!(
            !warnings.iter().any(|w| w.contains("disable_sni")),
            "{warnings:?}"
        );
    }

    #[test]
    fn ss_share_multiplex_opts_only_when_multiplex_on() {
        for multiplex in [json!(false), json!(null)] {
            let mut settings = json!({
                "method": "aes-256-gcm", "password": "p1",
                "multiplexOpts": { "protocol": "yamux", "padding": false,
                    "maxConnections": 4,
                    "brutal": { "enabled": true, "upMbps": 100, "downMbps": 200 } }
            });
            if !multiplex.is_null() {
                settings["multiplex"] = multiplex;
            }
            let n = mk_node(
                "shadowsocks",
                settings,
                json!({ "type": "tcp" }),
                json!({ "type": "none" }),
            );
            let uri = build_share_uri(&n, None, None, None).unwrap();
            assert!(!uri.contains("multiplexProtocol"), "{uri}");
            assert!(!uri.contains("multiplexBrutal"), "{uri}");
            assert!(!uri.contains("multiplexMaxConnections"), "{uri}");
        }
        // multiplex=true still carries opts + brutal.
        let n = mk_node(
            "shadowsocks",
            json!({
                "method": "aes-256-gcm", "password": "p1", "multiplex": true,
                "multiplexOpts": { "protocol": "yamux",
                    "brutal": { "enabled": true, "upMbps": 100 } }
            }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("multiplexProtocol=yamux"), "{uri}");
        assert!(uri.contains("multiplexBrutalUp=100"), "{uri}");
    }

    #[test]
    fn vless_encryption_parts_without_client_string_missing_client() {
        for settings in [
            json!({ "uuid": "u1", "encryptionMode": "native" }),
            json!({ "uuid": "u1", "encryptionRtt": "0rtt" }),
            json!({ "uuid": "u1", "encryptionPublicKeys": "KEY" }),
            json!({ "uuid": "u1", "encryption-mode": "native",
                    "encryption-rtt": "600s",
                    "encryption-public-keys": "KEY" }),
        ] {
            let n = mk_node(
                "vless",
                settings,
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "cdn.example.com" }),
            );
            assert!(node_vless_encryption(&n));
            assert!(node_vless_encryption_missing_client(&n));
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        // Parts plus a valid client string: normal node.
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1", "encryptionMode": "native",
                    "encryption": "mlkem768x25519plus.native.600s.clientkey" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert!(!node_vless_encryption_missing_client(&n));
        assert!(build_share_uri(&n, None, None, None)
            .unwrap()
            .contains("encryption=mlkem768x25519plus"));
        // Text import: parts alone preserved, node flagged.
        let line = "VL = vless, example.com, 443, username=u1, tls=true, sni=cdn.example.com, encryption-mode=native, encryption-rtt=0rtt, encryption-public-keys=KEY";
        let (nodes, warnings) = parse_import_text_report(line);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].settings["encryptionMode"], "native");
        assert_eq!(nodes[0].settings["encryptionRtt"], "0rtt");
        assert_eq!(nodes[0].settings["encryptionPublicKeys"], "KEY");
        assert!(node_vless_encryption_missing_client(&nodes[0]));
        assert!(
            warnings.iter().any(|w| w.contains("encryption")),
            "{warnings:?}"
        );
    }

    #[test]
    fn vless_encryption_bare_flag_missing_client_and_traffic_alias_conflict() {
        // Bare flag in every truthy spelling: Encryption node,
        // missing client, no share URI (never plain VLESS).
        for flag in [json!(true), json!("true"), json!(1), json!("yes")] {
            let n = mk_node(
                "vless",
                json!({ "uuid": "u1", "vlessEncryption": flag }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "cdn.example.com" }),
            );
            assert!(node_vless_encryption(&n), "{flag}");
            assert!(node_vless_encryption_missing_client(&n), "{flag}");
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        // Off spellings are a plain node; flag + valid client
        // string is a normal Encryption node.
        for flag in [json!(false), json!("false"), json!(0), json!("none")] {
            let n = mk_node(
                "vless",
                json!({ "uuid": "u1", "vlessEncryption": flag }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "cdn.example.com" }),
            );
            assert!(!node_vless_encryption(&n), "{flag}");
            assert!(!node_vless_encryption_missing_client(&n), "{flag}");
        }
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1", "vlessEncryption": true,
                    "encryption": "mlkem768x25519plus.native.600s.clientkey" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert!(node_vless_encryption(&n));
        assert!(!node_vless_encryption_missing_client(&n));

        // trafficPattern alias conflicts are unencodable
        // (skip), agreeing spellings encode.
        assert_eq!(
            mieru_traffic_pattern_string(&json!({
                "trafficPattern": { "seed": 7 },
                "traffic_pattern": { "seed": 8 }
            })),
            Some(None)
        );
        assert_eq!(
            mieru_traffic_pattern_string(&json!({
                "trafficPattern": { "unlockAll": true, "unlock_all": false }
            })),
            Some(None)
        );
        assert!(matches!(
            mieru_traffic_pattern_string(&json!({
                "trafficPattern": { "seed": 7 },
                "traffic_pattern": { "seed": 7 }
            })),
            Some(Some(_))
        ));
        assert!(matches!(
            mieru_traffic_pattern_string(&json!({
                "trafficPattern": { "unlockAll": true, "unlock_all": true }
            })),
            Some(Some(_))
        ));
        // dual_stack spelling reaches the mierus share link.
        let n = mk_node(
            "mieru",
            json!({ "username": "alice", "password": "pw",
                    "dual_stack": "PREFER_IPv4" }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("dns-strategy=PREFER_IPv4"), "{uri}");
    }

    #[test]
    fn wg_peer_address_dual_stack_and_aliases() {
        let mut n = mk_node(
            "wireguard",
            json!({
                "peerPrivateKey": "CLIENT_PRIV", "publicKey": "SERVER_PUB",
                "peerAddress": "10.0.0.2/32, fd00::2/128",
                "dnsServers": "1.1.1.1,8.8.8.8",
                "remote_dns_resolve": true
            }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        n.extra = json!({ "_external": true });
        assert_eq!(
            wg_client_addresses(&n),
            vec!["10.0.0.2/32".to_string(), "fd00::2/128".to_string()]
        );
        assert_eq!(wg_dns_list(&n), vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(wg_remote_dns_resolve(&n), Some(true));
        // Clash import splits a dual-stack peerAddress and
        // honours dnsServers / remote_dns_resolve aliases.
        let clash = "proxies:\n  - name: wg\n    type: wireguard\n    server: example.com\n    port: 51820\n    private-key: CLIENT_PRIV\n    public-key: SERVER_PUB\n    peerAddress: 10.0.0.2/32,fd00::2/128\n    dnsServers: [1.1.1.1]\n    remote_dns_resolve: true\n";
        let (nodes, warnings) = parse_import_text_report(clash);
        assert_eq!(nodes.len(), 1, "{warnings:?}");
        assert_eq!(
            nodes[0].settings["address"],
            json!(["10.0.0.2/32", "fd00::2/128"])
        );
        assert_eq!(nodes[0].settings["dns"], "1.1.1.1");
        assert_eq!(nodes[0].settings["remoteDnsResolve"], true);
    }

    #[test]
    fn tuic_udp_over_stream_spellings_and_text_kv_case() {
        for key in ["udpOverStream", "udp-over-stream", "udp_over_stream"] {
            let mut settings = json!({ "uuid": "u1", "password": "p1" });
            settings[key] = json!(true);
            let n = mk_node(
                "tuic",
                settings,
                json!({ "type": "quic" }),
                json!({ "type": "tls", "sni": "cdn.example.com" }),
            );
            assert!(node_tuic_udp_over_stream(&n), "{key}");
            let uri = build_share_uri(&n, None, None, None).unwrap();
            assert!(uri.contains("udp_over_stream=1"), "{key}: {uri}");
        }
        // Text import camelCase keys match case-insensitively.
        let line = "VM = vmess, example.com, 443, aes-128-gcm, \"u1\", alterId=0, packetEncoding=packetaddr, globalPadding=true, authenticatedLength=true, transport=ws, path=/ws, host=cdn.example.com, maxEarlyData=2048, tls=true, sni=cdn.example.com";
        let (nodes, warnings) = parse_import_text_report(line);
        assert_eq!(nodes.len(), 1, "{warnings:?}");
        assert_eq!(nodes[0].settings["packetEncoding"], "packetaddr");
        assert_eq!(nodes[0].settings["globalPadding"], true);
        assert_eq!(nodes[0].settings["authenticatedLength"], true);
        assert_eq!(nodes[0].settings["alterId"], 0);
        assert_eq!(nodes[0].transport["maxEarlyData"], 2048);
        assert!(
            !warnings.iter().any(|w| w.contains("unknown parameter")),
            "{warnings:?}"
        );
        let line = "VL = vless, example.com, 443, username=u1, transport=grpc, grpc-service-name=svc, multiMode=true, tls=true, sni=cdn.example.com";
        let (nodes, _) = parse_import_text_report(line);
        assert_eq!(nodes[0].transport["multiMode"], true);
        let line = "TU = tuic-v5, example.com, 443, uuid=u1, password=p1, sni=cdn.example.com, udpOverStream=true, disableSni=true";
        let (nodes, _) = parse_import_text_report(line);
        assert_eq!(nodes[0].settings["udpOverStream"], true);
        assert_eq!(nodes[0].settings["disableSni"], true);
    }

    #[test]
    fn fingerprint_none_and_format_whitelists() {
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com",
                    "fingerprint": "none", "fp": "chrome" }),
        );
        assert_eq!(node_fingerprint(&n), "");
        assert_eq!(node_fingerprint_raw(&n), "none");
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(!uri.contains("fp="), "{uri}");
        // ShadowTLS explicit none is preserved (uTLS off, as in
        // the chained rendering), never folded into the empty
        // chrome default; the share link carries no
        // fingerprint option for it.
        let stls = |security: Value| {
            mk_node(
                "shadowsocks",
                json!({ "method": "aes-256-gcm", "password": "p1" }),
                json!({ "type": "tcp" }),
                security,
            )
        };
        let base = json!({ "type": "shadowtls", "sni": "cdn.example.com",
                "shadowTlsPassword": "sp", "shadowTlsVersion": 3,
                "shadowTlsHandshakeHost": "cdn.example.com" });
        let mut sec = base.clone();
        sec["shadowTlsFingerprint"] = json!("none");
        let n = stls(sec);
        assert_eq!(shadowtls_fingerprint(&n), "none");
        for fmt in ["mihomo", "stash", "singbox", "surge", "share"] {
            assert_eq!(shadowtls_utls_fingerprint(&n, fmt), Some(None), "{fmt}");
        }
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(!uri.contains("fingerprint"), "{uri}");
        // Unset -> chrome default in every format (Surge spells
        // it chromium-155).
        let n = stls(base.clone());
        assert_eq!(shadowtls_fingerprint(&n), "");
        for fmt in ["mihomo", "singbox", "share"] {
            assert_eq!(
                shadowtls_utls_fingerprint(&n, fmt),
                Some(Some("chrome".to_string())),
                "{fmt}"
            );
        }
        assert_eq!(
            shadowtls_utls_fingerprint(&n, "surge"),
            Some(Some("chromium-155".to_string()))
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("fingerprint%3Dchrome"), "{uri}");
        // Generic fingerprint=none fallback also means uTLS off.
        let mut sec = base.clone();
        sec["fingerprint"] = json!("none");
        let n = stls(sec);
        assert_eq!(shadowtls_fingerprint(&n), "none");
        assert_eq!(shadowtls_utls_fingerprint(&n, "singbox"), Some(None));
        // Unknown value -> None (callers skip the node).
        let mut sec = base;
        sec["shadowTlsFingerprint"] = json!("netscape");
        let n = stls(sec);
        assert_eq!(shadowtls_utls_fingerprint(&n, "mihomo"), None);
        assert!(build_share_uri(&n, None, None, None).is_none());
        // Per-format normalization.
        assert_eq!(
            normalize_fingerprint("random", "mihomo").as_deref(),
            Some("randomized")
        );
        assert_eq!(
            normalize_fingerprint("random", "singbox").as_deref(),
            Some("randomized")
        );
        assert_eq!(
            normalize_fingerprint("360", "mihomo").as_deref(),
            Some("360")
        );
        assert_eq!(normalize_fingerprint("360", "surge"), None);
        assert_eq!(normalize_fingerprint("qq", "surge"), None);
        assert_eq!(normalize_fingerprint("unsafe", "mihomo"), None);
        assert_eq!(
            normalize_fingerprint("unsafe", "share").as_deref(),
            Some("unsafe")
        );
        assert_eq!(normalize_fingerprint("netscape", "share"), None);
        // Surge spells explicit none (its default is auto).
        assert_eq!(
            normalize_fingerprint("none", "surge").as_deref(),
            Some("none")
        );
        assert_eq!(
            normalize_fingerprint("chrome", "surge").as_deref(),
            Some("chromium-155")
        );
        assert_eq!(
            normalize_fingerprint("safari", "surge").as_deref(),
            Some("apple-26")
        );
        assert_eq!(normalize_fingerprint("firefox", "surge"), None);
        // netscape share link skips instead of degrading.
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com",
                    "fingerprint": "netscape" }),
        );
        assert!(build_share_uri(&n, None, None, None).is_none());
        // Text tls-profile: whole-value whitelist, no truncation.
        let line = "VL = vless, example.com, 443, username=u1, tls=true, sni=cdn.example.com, tls-profile=chrome-120";
        let (nodes, warnings) = parse_import_text_report(line);
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].security.get("fingerprint").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("tls-profile")),
            "{warnings:?}"
        );
        let line = "VL = vless, example.com, 443, username=u1, tls=true, sni=cdn.example.com, tls-profile=firefox";
        let (nodes, _) = parse_import_text_report(line);
        assert_eq!(nodes[0].security["fingerprint"], "firefox");
        let line = "VL = vless, example.com, 443, username=u1, tls=true, sni=cdn.example.com, tls-profile=netscape";
        let (nodes, warnings) = parse_import_text_report(line);
        assert!(nodes[0].security.get("fingerprint").is_none());
        assert!(warnings.iter().any(|w| w.contains("tls-profile")));
    }

    #[test]
    fn non_string_encryption_is_missing_client() {
        for enc in [json!(true), json!(123), json!({ "mode": "native" })] {
            let n = mk_node(
                "vless",
                json!({ "uuid": "u1", "encryption": enc }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "cdn.example.com" }),
            );
            assert!(node_vless_encryption(&n));
            assert!(node_vless_encryption_missing_client(&n));
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        // Explicit off is not an Encryption node.
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1", "encryption": false }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert!(!node_vless_encryption_missing_client(&n));
        // Clash YAML `encryption: true` survives import as a
        // missing-client node with one degraded warning, not as
        // plain VLESS.
        let clash = "proxies:\n  - name: VL\n    type: vless\n    server: example.com\n    port: 443\n    uuid: u1\n    tls: true\n    servername: cdn.example.com\n    encryption: true\n";
        let (nodes, skipped, degraded) = parse_import_text_report_split(clash);
        assert_eq!(nodes.len(), 1, "{skipped:?} {degraded:?}");
        assert!(node_vless_encryption_missing_client(&nodes[0]));
        assert_eq!(
            degraded
                .iter()
                .filter(|w| w.contains("encryption client string"))
                .count(),
            1,
            "{degraded:?}"
        );
    }

    #[test]
    fn warning_classification_is_suffix_anchored_and_encryption_deduped() {
        assert!(!warning_is_degraded(
            "ignored on import: protocol bogus is not supported on import, node skipped"
        ));
        assert!(warning_is_degraded(
            "node: unknown clash key x ignored on import"
        ));
        // Encryption parts without a client string: exactly one
        // degraded warning (missing-client), not two.
        let line = "VL = vless, example.com, 443, username=u1, tls=true, sni=cdn.example.com, encryption-mode=native, encryption-rtt=0rtt, encryption-public-keys=KEY";
        let (nodes, skipped, degraded) = parse_import_text_report_split(line);
        assert_eq!(nodes.len(), 1);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(degraded.len(), 1, "{degraded:?}");
        assert!(degraded[0].contains("missing or invalid"), "{degraded:?}");
    }

    #[test]
    fn wg_peer_warnings_count_each_peer_once() {
        // Surge: two endpoint-less peers = two skips, no extra
        // section summary on top.
        let surge = "[Proxy]\nWG = wireguard, section-name=wg1\n[WireGuard wg1]\nprivate-key = CLIENTKEY=\npeer = (public-key = SERVERKEY=)\npeer = (public-key = SERVERKEY2=)\n";
        let (nodes, skipped, _) = parse_import_text_report_split(surge);
        assert!(nodes.is_empty());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].ends_with("×2"), "{skipped:?}");
        // Loon: empty peers list still warns once.
        let loon = "WG = WireGuard,private-key=\"CLIENTKEY=\",peers=[]";
        let (nodes, skipped, _) = parse_import_text_report_split(loon);
        assert!(nodes.is_empty());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        // sing-box endpoint: per-peer warnings, no endpoint summary.
        let sb = r#"{"endpoints":[{"type":"wireguard","tag":"WG","private_key":"CLIENTKEY=","address":["10.0.0.2/32"],"peers":[{"public_key":"K1="},{"public_key":"K2="}]}]}"#;
        let (nodes, skipped, _) = parse_import_text_report_split(sb);
        assert!(nodes.is_empty());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].ends_with("×2"), "{skipped:?}");
    }

    #[test]
    fn value_bool_garbage_is_absent() {
        let v = json!({ "a": "maybe", "b": true, "c": 2, "d": "off", "e": 1.5 });
        assert_eq!(value_bool(&v, &["a", "b"]), Some(true));
        assert_eq!(value_bool(&v, &["a"]), None);
        assert_eq!(value_bool(&v, &["c"]), None);
        assert_eq!(value_bool(&v, &["e"]), None);
        assert_eq!(value_bool(&v, &["d"]), Some(false));
        assert_eq!(value_bool(&json!({ "x": 0 }), &["x"]), Some(false));
        assert_eq!(value_bool(&json!({ "x": 1 }), &["x"]), Some(true));
    }

    #[test]
    fn wrapper_enabled_enable_conflict_is_invalid() {
        // Conflicting enabled/enable spellings are malformed
        // on every wrapper, in either order: subscriptions
        // skip the node instead of honouring the first
        // spelling while the chain hop strips the wrapper.
        for (enabled, enable) in [(true, false), (false, true)] {
            let ech = mk_node(
                "vless",
                json!({ "uuid": "u" }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "a.example.com",
                        "ech": { "enabled": enabled, "enable": enable,
                                 "config": "abc" } }),
            );
            assert!(node_ech_invalid(&ech), "{enabled}/{enable}");
            assert!(node_ech(&ech).is_none());
            let restls = mk_node(
                "trojan",
                json!({ "password": "pw" }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "a.example.com",
                        "restls": { "enabled": enabled, "enable": enable,
                                    "password": "x" } }),
            );
            assert!(node_restls_invalid(&restls), "{enabled}/{enable}");
            assert!(node_restls(&restls).is_none());
            let jls = mk_node(
                "trojan",
                json!({ "password": "pw" }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "a.example.com",
                        "jls": { "enabled": enabled, "enable": enable,
                                 "username": "u", "password": "x" } }),
            );
            assert!(node_jls_invalid(&jls), "{enabled}/{enable}");
            assert!(node_jls(&jls).is_none());
            let ss = mk_node(
                "trojan",
                json!({ "password": "pw",
                        "ssOpts": { "enabled": enabled, "enable": enable,
                                    "method": "aes-128-gcm",
                                    "password": "x" } }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls", "sni": "a.example.com" }),
            );
            assert!(node_trojan_ss_invalid(&ss), "{enabled}/{enable}");
            assert!(node_trojan_ss(&ss).is_none());
        }
        // Agreeing spellings keep their meaning: both-false is
        // the clean disable, both-true is enabled.
        let off = mk_node(
            "vless",
            json!({ "uuid": "u" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "a.example.com",
                    "ech": { "enabled": false, "enable": false } }),
        );
        assert!(!node_ech_invalid(&off));
        assert!(node_ech(&off).is_none());
        let on = mk_node(
            "trojan",
            json!({ "password": "pw" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "a.example.com",
                    "restls": { "enabled": true, "enable": true,
                                "password": "x" } }),
        );
        assert!(!node_restls_invalid(&on));
        assert!(node_restls(&on).is_some());
    }

    #[test]
    fn tuic_quic_congestion_control_alias_in_subscription() {
        // quicCongestionControl is in the one congestion table
        // render reads, so subscription/share output honours
        // it instead of falling back to the bbr default.
        assert!(TUIC_CONGESTION_KEYS.contains(&"quicCongestionControl"));
        let n = mk_node(
            "tuic",
            json!({ "uuid": "u1", "password": "pw",
                    "quicCongestionControl": "cubic" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("congestion_control=cubic"), "{uri}");
    }

    #[test]
    fn shadowtls_invalid_version_warns_and_skips() {
        for version in [json!(0), json!(1), json!(4), json!("x"), json!(true)] {
            let n = mk_node(
                "shadowsocks",
                json!({ "method": "aes-128-gcm", "password": "pw" }),
                json!({ "type": "tcp" }),
                json!({ "type": "shadowtls", "sni": "www.example.com",
                        "shadowTlsPassword": "sp", "shadowTlsVersion": version }),
            );
            assert!(shadowtls_version_invalid(&n), "{version}");
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        for version in [json!(2), json!(3)] {
            let n = mk_node(
                "shadowsocks",
                json!({ "method": "aes-128-gcm", "password": "pw" }),
                json!({ "type": "tcp" }),
                json!({ "type": "shadowtls", "sni": "www.example.com",
                        "shadowTlsPassword": "sp", "shadowTlsVersion": version }),
            );
            assert!(!shadowtls_version_invalid(&n));
        }
        // Absent version defaults to v3 and is fine; v2 rides
        // the plugin string instead of becoming the default.
        let n = mk_node(
            "shadowsocks",
            json!({ "method": "aes-128-gcm", "password": "pw" }),
            json!({ "type": "tcp" }),
            json!({ "type": "shadowtls", "sni": "www.example.com",
                    "shadowTlsPassword": "sp", "shadowTlsVersion": 2 }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        let decoded = urlencoding::decode(&uri).unwrap();
        assert!(decoded.contains("version=2"), "{decoded}");
        // Import: illegal version is a degraded warning.
        let clash = "proxies:\n  - name: ST\n    type: ss\n    server: example.com\n    port: 443\n    cipher: aes-128-gcm\n    password: pw\n    plugin: shadow-tls\n    plugin-opts: { host: www.example.com, password: sp, version: 1 }\n";
        let (nodes, _, degraded) = parse_import_text_report_split(clash);
        assert_eq!(nodes.len(), 1);
        assert!(
            degraded.iter().any(|w| w.contains("shadow-tls version invalid")),
            "{degraded:?}"
        );
    }

    #[test]
    fn wg_client_addresses_native_external_and_cidr() {
        // Native: custom server address is not the client's.
        let n = mk_node(
            "wireguard",
            json!({ "address": ["172.16.0.1/24", "fd00::1/64"] }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        assert_eq!(wg_client_addresses(&n), vec!["10.0.0.2/32".to_string()]);
        // External: address list is the client side; invalid
        // CIDRs and hostnames are dropped, bare IPs gain /32.
        let mut n = mk_node(
            "wireguard",
            json!({ "address": ["10.0.0.2", "10.0.0.3/33", "host.example.com/32", "fd00::2/128", "999.0.0.1"] }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        n.extra = json!({ "_external": true });
        assert_eq!(
            wg_client_addresses(&n),
            vec!["10.0.0.2/32".to_string(), "fd00::2/128".to_string()]
        );
        assert_eq!(wg_cidr("10.0.0.2/24").as_deref(), Some("10.0.0.2/24"));
        assert_eq!(wg_cidr("fd00::2").as_deref(), Some("fd00::2/128"));
        assert_eq!(wg_cidr("fd00::2/129"), None);
        assert_eq!(wg_cidr("example.com"), None);
        // PSK / keepalive alias helpers.
        let n = mk_node(
            "wireguard",
            json!({ "preshared-key": "PSK=", "persistent_keepalive_interval": 25 }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        assert_eq!(wg_preshared_key(&n), "PSK=");
        assert_eq!(wg_keepalive(&n), Some(25));
        let n = mk_node(
            "wireguard",
            json!({ "peerPreSharedKey": "PSK2=", "keepalive": 0 }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        assert_eq!(wg_preshared_key(&n), "PSK2=");
        assert_eq!(wg_keepalive(&n), None);
        for key in ["presharedkey", "psk", "peer-pre-shared-key"] {
            let n = mk_node(
                "wireguard",
                json!({ key: "PSK3=" }),
                json!({ "type": "udp" }),
                json!({ "type": "none" }),
            );
            assert_eq!(wg_preshared_key(&n), "PSK3=", "{key}");
        }
        // hy2 obfs_password alias: stored, object form, import.
        let n = mk_node(
            "hysteria2",
            json!({ "password": "p1", "obfsType": "gecko", "obfs_password": "op" }),
            json!({ "type": "udp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert_eq!(node_obfs(&n), ("gecko".to_string(), "op".to_string()));
        let (nodes, _, degraded) = parse_import_text_report_split(
            "hysteria2://p1@example.com:443?sni=cdn.example.com&obfs=salamander&obfs_password=op#HY",
        );
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].settings["obfsPassword"], "op");
        assert!(degraded.iter().all(|w| !w.contains("obfs_password")), "{degraded:?}");
    }

    #[test]
    fn known_but_swallowed_keys_warn_and_certificate_passes_through() {
        let clash = "proxies:\n  - name: VL\n    type: vless\n    server: example.com\n    port: 443\n    uuid: u1\n    interface-name: eth0\n    routing-mark: 1234\n";
        let (nodes, _, degraded) = parse_import_text_report_split(clash);
        assert_eq!(nodes.len(), 1);
        assert!(
            degraded.iter().any(|w| w.contains("interface-name")),
            "{degraded:?}"
        );
        assert!(
            degraded.iter().any(|w| w.contains("routing-mark")),
            "{degraded:?}"
        );
        // sing-box tls.certificate / certificate_path are kept.
        let sb = r#"{"outbounds":[{"type":"trojan","tag":"TJ","server":"example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"cdn.example.com","certificate":"-----BEGIN CERTIFICATE-----","certificate_path":"/etc/ca.pem"}}]}"#;
        let (nodes, warnings) = parse_import_text_report(sb);
        assert_eq!(nodes.len(), 1, "{warnings:?}");
        assert_eq!(
            nodes[0].security["certificate"],
            "-----BEGIN CERTIFICATE-----"
        );
        assert_eq!(nodes[0].security["certificatePath"], "/etc/ca.pem");
        assert!(
            !warnings.iter().any(|w| w.contains("certificate")),
            "{warnings:?}"
        );
    }

    #[test]
    fn p2_mlkem_structure_and_gecko_garbage_and_mux_generic() {
        // Truncated / bogus-mode mlkem strings are not client
        // strings, however good the prefix looks.
        for enc in [
            "mlkem768x25519plus.",
            "mlkem768x25519plus.native",
            "mlkem768x25519plus.native.0rtt",
            "mlkem768x25519plus.bogus.0rtt.key",
            "mlkem768x25519plus.native.soon.key",
            "mlkem768x25519plus.native.0rtt.",
            "auto",
        ] {
            let n = mk_node(
                "vless",
                json!({ "uuid": "u1", "encryption": enc }),
                json!({ "type": "tcp" }),
                json!({ "type": "tls" }),
            );
            assert!(node_vless_encryption_missing_client(&n), "{enc}");
            assert!(build_share_uri(&n, None, None, None).is_none(), "{enc}");
        }
        let ok = mk_node(
            "vless",
            json!({ "uuid": "u1",
                    "encryption": "mlkem768x25519plus.xorpub.0rtt.key1.key2" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls" }),
        );
        assert!(!node_vless_encryption_missing_client(&ok));

        // Gecko sizes: present-but-unparsable or over the 2048
        // kernel cap are unusable, never silently defaulted.
        for settings in [
            json!({ "password": "p1", "obfsType": "gecko",
                    "obfsPassword": "op", "obfsMinPacketSize": "abc" }),
            json!({ "password": "p1", "obfsType": "gecko",
                    "obfsPassword": "op", "obfsMaxPacketSize": 3000.5 }),
            json!({ "password": "p1", "obfsType": "gecko",
                    "obfsPassword": "op", "obfsMaxPacketSize": 65535 }),
            json!({ "password": "p1", "obfsType": "gecko",
                    "obfsPassword": "op", "obfsMinPacketSize": 2049,
                    "obfsMaxPacketSize": 4096 }),
        ] {
            let n = mk_node(
                "hysteria2",
                settings,
                json!({ "type": "quic" }),
                json!({ "type": "tls" }),
            );
            assert!(!hy2_obfs_usable(&n), "{}", n.settings);
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        // Import keeps an unparsable size verbatim and warns.
        let clash = "proxies:\n  - name: hy\n    type: hysteria2\n    server: example.com\n    port: 443\n    password: p1\n    obfs: gecko\n    obfs-password: op\n    obfs-min-packet-size: abc\n";
        let (nodes, warnings) = parse_import_text_report(clash);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].settings["obfsMinPacketSize"], "abc");
        assert!(
            warnings.iter().any(|w| w.contains("obfs form unusable")),
            "{warnings:?}"
        );
        let (nodes, warnings) = parse_import_text_report(
            "hysteria2://p1@example.com:443?obfs=gecko&obfs-password=op&obfs-max-packet-size=99999#hy",
        );
        assert_eq!(nodes.len(), 1);
        assert!(
            warnings.iter().any(|w| w.contains("obfs form unusable")),
            "{warnings:?}"
        );

        // Multiplex + opts + dialer ride generic share links,
        // not just ss, and come back on import.
        let vl = mk_node(
            "vless",
            json!({ "uuid": "u1", "multiplex": true,
                    "multiplexOpts": { "protocol": "yamux", "padding": false,
                        "maxConnections": 4,
                        "brutal": { "enabled": true, "upMbps": 50 } },
                    "dialerProxy": "relay-a" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls" }),
        );
        let uri = build_share_uri(&vl, None, None, None).unwrap();
        assert!(uri.contains("multiplex=1"), "{uri}");
        assert!(uri.contains("multiplexProtocol=yamux"), "{uri}");
        assert!(uri.contains("multiplexBrutalUp=50"), "{uri}");
        assert!(uri.contains("dialerProxy=relay-a"), "{uri}");
        let (back, warnings) = parse_import_text_report(&uri);
        assert_eq!(back.len(), 1, "{warnings:?}");
        assert_eq!(back[0].settings["multiplex"], true);
        assert_eq!(back[0].settings["multiplexOpts"]["protocol"], "yamux");
        assert_eq!(
            back[0].settings["multiplexOpts"]["brutal"]["upMbps"],
            50
        );
        assert_eq!(back[0].settings["dialerProxy"], "relay-a");
        assert!(
            !warnings.iter().any(|w| w.contains("unknown")),
            "{warnings:?}"
        );
        // VMess base64 form carries multiplex too.
        let vm = mk_node(
            "vmess",
            json!({ "uuid": "u1", "cipher": "auto", "multiplex": true,
                    "multiplexOpts": { "protocol": "smux", "padding": true } }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls" }),
        );
        let uri = build_share_uri(&vm, None, None, None).unwrap();
        let (back, warnings) = parse_import_text_report(&uri);
        assert_eq!(back.len(), 1, "{warnings:?}");
        assert_eq!(back[0].settings["multiplex"], true);
        assert_eq!(back[0].settings["multiplexOpts"]["protocol"], "smux");
        // SS brutal params are known keys, not unknown warnings.
        let ss = mk_node(
            "shadowsocks",
            json!({ "method": "aes-256-gcm", "password": "p1",
                    "multiplex": true,
                    "multiplexOpts": { "brutal": { "enabled": true,
                        "upMbps": 10, "downMbps": 20 } } }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&ss, None, None, None).unwrap();
        let (_, warnings) = parse_import_text_report(&uri);
        assert!(
            !warnings.iter().any(|w| w.contains("unknown")),
            "{warnings:?}"
        );
        // Naive extra headers under alias spellings still share.
        let nv = mk_node(
            "naive",
            json!({ "username": "alice", "password": "p1",
                    "extra_headers": { "X-Test": "1" } }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls" }),
        );
        let uri = build_share_uri(&nv, None, None, None).unwrap();
        assert!(uri.contains("extraHeaders="), "{uri}");
    }

    #[test]
    fn p2_unknown_subkeys_warn() {
        // clash smux brutal-opts unknown sub-key + obfs-opts on a
        // non-snell protocol (known top-level, never consumed).
        let clash = "proxies:\n  - name: TJ\n    type: trojan\n    server: example.com\n    port: 443\n    password: p1\n    obfs-opts: { mode: shadow-tls, host: www.example.com, password: sp }\n    smux: { enabled: true, brutal-opts: { enabled: true, up: 10, bogus-key: 1 } }\n";
        let (nodes, warnings) = parse_import_text_report(clash);
        assert_eq!(nodes.len(), 1);
        assert!(
            warnings.iter().any(|w| w.contains("bogus-key")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("obfs-opts")),
            "{warnings:?}"
        );
        // sing-box multiplex.brutal / udp_over_tcp unknown sub-keys.
        let sb = r#"{"outbounds":[{"type":"shadowsocks","tag":"SS","server":"example.com","server_port":8388,"method":"aes-256-gcm","password":"p1","multiplex":{"enabled":true,"brutal":{"enabled":true,"up_mbps":10,"bogus":1}},"udp_over_tcp":{"enabled":true,"version":2,"bogus2":1}}]}"#;
        let (nodes, warnings) = parse_import_text_report(sb);
        assert_eq!(nodes.len(), 1);
        assert!(warnings.iter().any(|w| w.contains("bogus")), "{warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("bogus2")),
            "{warnings:?}"
        );
        // Warnings never echo the whole line / credentials.
        let (nodes, warnings) = parse_import_text_report(
            "unknownproto://user:secretpw@example.com:443?x=1#n",
        );
        assert!(nodes.is_empty());
        assert!(
            !warnings.iter().any(|w| w.contains("secretpw")),
            "{warnings:?}"
        );
    }

    #[test]
    fn p2_alias_accessors_and_invalid_helpers() {
        // packetEncoding: illegal / non-string / conflicting.
        for settings in [
            json!({ "uuid": "u1", "packetEncoding": "bogus" }),
            json!({ "uuid": "u1", "packetEncoding": true }),
            json!({ "uuid": "u1", "packetEncoding": "xudp",
                    "packet_encoding": "none" }),
        ] {
            let n = mk_node("vless", settings, json!({ "type": "tcp" }),
                            json!({ "type": "tls" }));
            assert!(node_packet_encoding_invalid(&n));
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1", "packet-encoding": "packet-addr" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls" }),
        );
        assert!(!node_packet_encoding_invalid(&n));
        assert_eq!(node_packet_encoding(&n), "packetaddr");
        // mlkem support: snake alias read, garbage/conflict invalid.
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1", "support_x25519_mlkem768": false }),
            json!({ "type": "tcp" }),
            json!({ "type": "reality", "realityPublicKey": "PUB" }),
        );
        assert!(!node_support_x25519_mlkem768(&n));
        assert!(!node_support_x25519_mlkem768_invalid(&n));
        for settings in [
            json!({ "uuid": "u1", "supportX25519Mlkem768": "maybe" }),
            json!({ "uuid": "u1", "supportX25519Mlkem768": true,
                    "support_x25519_mlkem768": false }),
        ] {
            let n = mk_node("vless", settings, json!({ "type": "tcp" }),
                            json!({ "type": "reality",
                                    "realityPublicKey": "PUB" }));
            assert!(node_support_x25519_mlkem768_invalid(&n));
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        // mlkem string shape: padded/punctuated invalid, 1rtt ok.
        assert!(!valid_mlkem_string(
            " mlkem768x25519plus.native.0rtt.key "
        ));
        assert!(!valid_mlkem_string(
            "mlkem768x25519plus.native.0rtt.key!!"
        ));
        assert!(valid_mlkem_string(
            "mlkem768x25519plus.native.1rtt.key"
        ));
        // gRPC authority aliases all read; garbage invalid.
        for key in ["authority", "grpcAuthority", "grpc-authority",
                    "grpc_authority"] {
            let mut transport = json!({ "type": "grpc" });
            transport[key] = json!("auth.example.com");
            let n = mk_node("vless", json!({ "uuid": "u1" }), transport,
                            json!({ "type": "tls" }));
            assert_eq!(transport_authority(&n), "auth.example.com", "{key}");
            assert!(!transport_grpc_opts_invalid(&n), "{key}");
        }
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "grpc", "grpcAuthority": 123 }),
            json!({ "type": "tls" }),
        );
        assert!(transport_grpc_opts_invalid(&n));
        assert!(build_share_uri(&n, None, None, None).is_none());
        // Dialer snake alias + trim; garbage/conflict invalid,
        // dialer-vs-detour difference is not a conflict.
        let n = mk_node(
            "trojan",
            json!({ "password": "p1", "dialer_proxy": " RELAY " }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls" }),
        );
        assert_eq!(node_dialer_proxy(&n), "RELAY");
        assert!(!node_chain_target_invalid(&n));
        let n = mk_node(
            "trojan",
            json!({ "password": "p1", "dialerProxy": "a",
                    "detour": "b" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls" }),
        );
        assert!(!node_chain_target_invalid(&n));
        for settings in [
            json!({ "password": "p1", "dialerProxy": true }),
            json!({ "password": "p1", "dialerProxy": "a",
                    "dialer_proxy": "b" }),
            json!({ "password": "p1", "detour": 123 }),
        ] {
            let n = mk_node("trojan", settings, json!({ "type": "tcp" }),
                            json!({ "type": "tls" }));
            assert!(node_chain_target_invalid(&n));
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        // WG allowedIPs alias + bare-IP normalisation; empty /
        // garbage / conflicting invalid, absent is the default.
        let n = mk_node(
            "wireguard",
            json!({ "allowedIPs": ["10.0.0.1", "fd00::/8"] }),
            json!({ "type": "udp" }),
            json!({ "type": "none" }),
        );
        assert_eq!(wg_allowed_ips(&n), ["10.0.0.1/32", "fd00::/8"]);
        assert!(!wg_allowed_ips_invalid(&n));
        let n = mk_node("wireguard", json!({}), json!({ "type": "udp" }),
                        json!({ "type": "none" }));
        assert_eq!(wg_allowed_ips(&n), ["0.0.0.0/0", "::/0"]);
        assert!(!wg_allowed_ips_invalid(&n));
        for settings in [
            json!({ "allowedIps": [] }),
            json!({ "allowedIps": ["10.0.0.0/8", 123] }),
            json!({ "allowedIps": ["10.0.0.0/8"],
                    "allowedIPs": ["192.168.0.0/16"] }),
        ] {
            let n = mk_node("wireguard", settings, json!({ "type": "udp" }),
                            json!({ "type": "none" }));
            assert!(wg_allowed_ips_invalid(&n));
        }
        // ShadowTLS garbage / conflicting version invalid;
        // empty string is the untouched default.
        for security in [
            json!({ "type": "shadowtls", "shadowTlsPassword": "sp",
                    "shadowTlsVersion": "x" }),
            json!({ "type": "shadowtls", "shadowTlsPassword": "sp",
                    "shadowTlsVersion": 3, "version": 1 }),
            json!({ "type": "shadowtls", "shadowTlsPassword": "sp",
                    "shadow_tls_version": true }),
        ] {
            let n = mk_node(
                "shadowsocks",
                json!({ "method": "aes-256-gcm", "password": "p1" }),
                json!({ "type": "tcp" }),
                security,
            );
            assert!(shadowtls_version_invalid(&n));
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        let n = mk_node(
            "shadowsocks",
            json!({ "method": "aes-256-gcm", "password": "p1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "shadowtls", "shadowTlsPassword": "sp",
                    "shadowTlsVersion": "" }),
        );
        assert!(!shadowtls_version_invalid(&n));
    }



    #[test]
    fn residual_mlkem_non_vless_share_round_trip() {
        // Trojan Reality support=false rides the share link and
        // re-imports as false (was: dropped, flipped to default).
        let trojan = mk_node(
            "trojan",
            json!({ "password": "pw", "supportX25519Mlkem768": false }),
            json!({ "type": "tcp" }),
            json!({ "type": "reality", "sni": "cdn.example.com",
                    "publicKey": "pbk1", "shortId": "ab" }),
        );
        let uri = build_share_uri(&trojan, None, None, None).unwrap();
        assert!(uri.contains("supportX25519Mlkem768=0"), "{uri}");
        let back = parse_share_link(&uri).unwrap();
        assert_eq!(back.settings["supportX25519Mlkem768"], false);
        // VMess Reality JSON likewise.
        let vmess = mk_node(
            "vmess",
            json!({ "uuid": "u1", "cipher": "AES-128-GCM",
                    "supportX25519Mlkem768": false }),
            json!({ "type": "tcp" }),
            json!({ "type": "reality", "sni": "cdn.example.com",
                    "publicKey": "pbk1", "shortId": "ab" }),
        );
        let uri = build_share_uri(&vmess, None, None, None).unwrap();
        let back = parse_share_link(&uri).unwrap();
        assert_eq!(back.settings["supportX25519Mlkem768"], false);
        assert_eq!(back.settings["cipher"], "aes-128-gcm");
        // Import spellings: snake support on trojan URL, clash
        // top-level on vmess, text key, sing-box reality key.
        let (nodes, _) = parse_import_text_report(
            "trojan://pw@example.com:443?security=reality&pbk=pbk1&support_x25519_mlkem768=0#t",
        );
        assert_eq!(nodes[0].settings["supportX25519Mlkem768"], false);
        let (nodes, _) = parse_import_text_report(
            "proxies:\n  - name: v\n    type: vmess\n    server: example.com\n    port: 443\n    uuid: u1\n    alterId: 0\n    cipher: auto\n    tls: true\n    reality-opts: {public-key: pbk1}\n    support-x25519mlkem768: false\n",
        );
        assert_eq!(nodes[0].settings["supportX25519Mlkem768"], false);
        // Conflicting top-level vs reality-opts: degraded warning.
        let (_, skipped, degraded) = parse_import_text_report_split(
            "proxies:\n  - name: v\n    type: trojan\n    server: example.com\n    port: 443\n    password: pw\n    reality-opts: {public-key: pbk1, support-x25519mlkem768: true}\n    support-x25519mlkem768: false\n",
        );
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(
            degraded.iter().any(|w| w.contains("support-x25519mlkem768")),
            "{degraded:?}"
        );
    }

    #[test]
    fn residual_flow_udp443_and_case_forms() {
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1", "flow": "xtls-rprx-vision-udp443" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("flow=xtls-rprx-vision-udp443"), "{uri}");
        let back = parse_share_link(&uri).unwrap();
        assert_eq!(back.settings["flow"], "xtls-rprx-vision-udp443");
        assert!(node_flow_udp443(&n));
        // Scheme/protocol/cipher case forms.
        assert!(parse_share_link("HY2://pw@example.com:443#h").is_some());
        assert!(parse_share_link("SS://YWVzLTI1Ni1nY206cHc=@example.com:8388#s").is_some());
        let stored = mk_node(
            "VLESS",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        let uri = build_share_uri(&stored, None, None, None).unwrap();
        assert!(uri.starts_with("vless://u1@"), "{uri}");
    }

    #[test]
    fn residual_gecko_aliases_and_conflicts() {
        // Text obfs= spelling.
        let (nodes, _) = parse_import_text_report(
            "h = hysteria2, example.com, 443, pw, obfs=gecko, obfs-password=gp",
        );
        assert_eq!(nodes.len(), 1);
        assert_eq!(node_obfs(&nodes[0]).0, "gecko");
        assert_eq!(node_obfs(&nodes[0]).1, "gp");
        // Both type-specific passwords: skipped, not first-wins.
        let (nodes, skipped, _) = parse_import_text_report_split(
            "h = hysteria2, example.com, 443, pw, salamander-password=a, gecko-password=b",
        );
        assert!(nodes.is_empty());
        assert!(skipped.iter().any(|w| w.contains("obfs")), "{skipped:?}");
        // Share-link gecko-password implies gecko.
        let n = parse_share_link(
            "hysteria2://pw@example.com:443?gecko-password=gp#h",
        )
        .unwrap();
        assert_eq!(node_obfs(&n).0, "gecko");
        // Stored camelCase password key is read.
        let stored = mk_node(
            "hysteria2",
            json!({ "password": "pw", "obfsType": "gecko",
                    "geckoPassword": "gp" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert_eq!(node_obfs(&stored).1, "gp");
        assert!(hy2_obfs_usable(&stored));
        // Conflicting stored passwords are unusable.
        let conflict = mk_node(
            "hysteria2",
            json!({ "password": "pw", "obfsType": "gecko",
                    "geckoPassword": "a", "salamanderPassword": "b" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "cdn.example.com" }),
        );
        assert!(!hy2_obfs_usable(&conflict));
    }

    #[test]
    fn residual_numeric_bool_string_forms() {
        assert_eq!(parse_i64_str("3.0"), Some(3));
        assert_eq!(parse_i64_str("V3"), Some(3));
        assert_eq!(parse_i64_str("2.5"), None);
        let (nodes, _) = parse_import_text_report(
            "v = vmess, example.com, 443, username=u1, alterId=0.0, udp=t",
        );
        assert_eq!(nodes.len(), 1, "{nodes:?}");
        // Clash numeric-string alterId / bool-string udp.
        let (nodes, _) = parse_import_text_report(
            "proxies:\n  - {name: v, type: vmess, server: example.com, port: '443', uuid: u1, alterId: '0', cipher: AES-128-GCM, udp: 'yes'}\n",
        );
        assert_eq!(nodes[0].port, 443);
        assert_eq!(nodes[0].settings["cipher"], "aes-128-gcm");
    }


    #[test]
    fn residual_cert_pin_cross_format_alias() {
        // Whole-certificate hex and SPKI base64 are two
        // different pins that coexist, not one pin in two
        // encodings and not a conflict.
        let hex = "aa".repeat(32);
        let b64 = general_purpose::STANDARD.encode([0xaau8; 32]);
        assert_eq!(canonical_cert_pin_hex(&b64).as_deref(), Some(hex.as_str()));
        assert_eq!(canonical_cert_pin_hex("AA:BB"), None);
        let n = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com",
                    "certFingerprint": hex,
                    "certificate_public_key_sha256": b64 }),
        );
        assert!(!node_cert_fingerprint_invalid(&n));
        assert_eq!(node_cert_fingerprint_owned(&n), hex);
        let spki = node_cert_public_key_fingerprints_owned(&n);
        assert_eq!(spki.len(), 1);
        assert_eq!(
            canonical_cert_pin_hex(&spki[0]).as_deref(),
            Some(hex.as_str())
        );
        // Same-kind whole-certificate aliases disagreeing is
        // still invalid; several SPKI pins are legitimate.
        let conflict = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com",
                    "certFingerprint": "aa".repeat(32),
                    "pinSHA256": "bb".repeat(32) }),
        );
        assert!(node_cert_fingerprint_invalid(&conflict));
        let multi_spki = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "sni": "cdn.example.com",
                    "certPublicKeyFingerprint": ["aa".repeat(32), "bb".repeat(32)] }),
        );
        assert!(!node_cert_fingerprint_invalid(&multi_spki));
        assert_eq!(node_cert_public_key_fingerprints_owned(&multi_spki).len(), 2);
    }

    #[test]
    fn residual_cert_and_server_names() {
        // Stash spelling re-imports (was unknown + pin dropped).
        let (nodes, _) = parse_import_text_report(
            "proxies:\n  - {name: t, type: trojan, server: example.com, port: 443, password: pw, server-cert-fingerprint: 'AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA'}\n",
        );
        assert_eq!(node_cert_fingerprint(&nodes[0]), "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA");
        // Conflicting pin aliases: degraded, node kept but flagged.
        let (nodes, _, degraded) = parse_import_text_report_split(
            "trojan://pw@example.com:443?pinSHA256=AA&certFingerprint=BB#t",
        );
        assert_eq!(nodes.len(), 1);
        assert!(node_cert_fingerprint_invalid(&nodes[0]));
        assert!(degraded.iter().any(|w| w.contains("certificate pin")), "{degraded:?}");
        // serverNames import: SNI is the first entry.
        let (nodes, _) = parse_import_text_report(
            "vless://u1@example.com:443?security=reality&pbk=pbk1&serverNames=a.example.com,b.example.com#v",
        );
        assert_eq!(node_sni(&nodes[0]), "a.example.com");
        // Scalar SNI outside serverNames conflicts.
        let bad = mk_node(
            "vless",
            json!({ "uuid": "u1" }),
            json!({ "type": "tcp" }),
            json!({ "type": "reality", "sni": "x.example.com",
                    "serverNames": ["a.example.com"], "publicKey": "pbk1" }),
        );
        assert!(node_sni_invalid(&bad));
        assert!(build_share_uri(&bad, None, None, None).is_none());
        // Pin on ss share link: no pin parameter, skip not drop.
        let ss = mk_node(
            "shadowsocks",
            json!({ "method": "aes-256-gcm", "password": "pw" }),
            json!({ "type": "tcp" }),
            json!({ "type": "tls", "certFingerprint": "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA" }),
        );
        assert!(build_share_uri(&ss, None, None, None).is_none());
    }

    #[test]
    fn residual_packet_encoding_and_shadowtls_aliases() {
        // packet alias normalizes; snake text key is consumed.
        assert_eq!(normalize_packet_encoding(Some("packet")), "packetaddr");
        let (nodes, _, degraded) = parse_import_text_report_split(
            "v = vless, example.com, 443, username=u1, packet_encoding=bogus",
        );
        assert_eq!(nodes.len(), 1);
        assert!(
            degraded.iter().any(|w| w.contains("packetEncoding")),
            "{degraded:?}"
        );
        // ShadowTLS password alias + exact (untrimmed) credential.
        let n = mk_node(
            "trojan",
            json!({ "password": "pw" }),
            json!({ "type": "tcp" }),
            json!({ "type": "shadowtls", "shadow-tls-password": " sp ",
                    "shadowTlsHandshakeHost": "cdn.example.com" }),
        );
        assert_eq!(shadowtls_wrapper_params(&n).unwrap().1, " sp ");
        // Conflicting password spellings.
        let conflict = mk_node(
            "shadowsocks",
            json!({ "method": "aes-256-gcm", "password": "pw" }),
            json!({ "type": "tcp" }),
            json!({ "type": "shadowtls", "shadowTlsPassword": "a",
                    "shadow-tls-password": "b" }),
        );
        assert!(shadowtls_params_conflict(&conflict));
        assert!(build_share_uri(&conflict, None, None, None).is_none());
    }

    #[test]
    fn residual_duplicate_params_and_warning_counting() {
        // Duplicate query key with different values: skipped once,
        // key named, values never echoed.
        let (nodes, skipped, degraded) = parse_import_text_report_split(
            "trojan://pw@example.com:443?sni=a.example.com&sni=b.example.com&boguskey=1#t",
        );
        assert!(nodes.is_empty());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("duplicate parameter sni"), "{skipped:?}");
        assert!(!skipped[0].contains("a.example.com"));
        assert!(degraded.is_empty(), "{degraded:?}");
        // Unknown key on a node that then fails to parse counts
        // as skipped only (no degraded double-count).
        let (nodes, skipped, degraded) = parse_import_text_report_split(
            "hysteria2://pw@example.com:443?security=reality&boguskey=1#h",
        );
        assert!(nodes.is_empty());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(degraded.is_empty(), "{degraded:?}");
        // Text duplicate kv.
        let (nodes, skipped, _) = parse_import_text_report_split(
            "t = trojan, example.com, 443, password=a, password=b",
        );
        assert!(nodes.is_empty());
        assert!(skipped.iter().any(|w| w.contains("duplicate")), "{skipped:?}");
    }

    #[test]
    fn residual_stock_protocol_share_round_trips() {
        // Per-protocol stock-shape nodes -> share URI -> import,
        // asserting the credential/identity fields survive.
        let cases: Vec<(ShareNode, &str)> = vec![
            (mk_node("vless", json!({"uuid":"u1"}), json!({"type":"tcp"}),
                json!({"type":"tls","sni":"cdn.example.com"})), "vless"),
            (mk_node("vmess", json!({"uuid":"u1","cipher":"auto"}), json!({"type":"tcp"}),
                json!({"type":"tls","sni":"cdn.example.com"})), "vmess"),
            (mk_node("trojan", json!({"password":"pw"}), json!({"type":"tcp"}),
                json!({"type":"tls","sni":"cdn.example.com"})), "trojan"),
            (mk_node("shadowsocks", json!({"method":"aes-256-gcm","password":"pw"}),
                json!({"type":"tcp"}), json!({"type":"none"})), "shadowsocks"),
            (mk_node("hysteria2", json!({"password":"pw"}), json!({"type":"quic"}),
                json!({"type":"tls","sni":"cdn.example.com"})), "hysteria2"),
            (mk_node("tuic", json!({"uuid":"u1","password":"pw"}), json!({"type":"quic"}),
                json!({"type":"tls","sni":"cdn.example.com"})), "tuic"),
            (mk_node("anytls", json!({"password":"pw"}), json!({"type":"tcp"}),
                json!({"type":"tls","sni":"cdn.example.com"})), "anytls"),
            (mk_node("socks", json!({"username":"u","password":"pw"}),
                json!({"type":"tcp"}), json!({"type":"none"})), "socks"),
            (mk_node("http", json!({"username":"u","password":"pw"}),
                json!({"type":"tcp"}), json!({"type":"none"})), "http"),
        ];
        for (node, proto) in cases {
            let uri = build_share_uri(&node, None, None, None)
                .unwrap_or_else(|| panic!("{proto} share uri"));
            let back = parse_share_link(&uri)
                .unwrap_or_else(|| panic!("{proto} reimport {uri}"));
            assert_eq!(back.protocol, proto, "{uri}");
            assert_eq!(back.server, "example.com");
            assert_eq!(back.port, 443);
        }
    }

    fn gate_node(proto: &str, settings: Value, security: Value) -> ShareNode {
        ShareNode {
            id: 1,
            name: "G".into(),
            protocol: proto.into(),
            server: "example.com".into(),
            port: 443,
            settings,
            transport: json!({ "type": "tcp" }),
            security,
            extra: json!({}),
            region: String::new(),
            tags: String::new(),
            remark: String::new(),
        }
    }

    #[test]
    fn share_uri_security_and_credential_gates() {
        // Unknown protocol: no generic credential-less link.
        assert!(build_share_uri(
            &gate_node("bogus", json!({"password": "p"}), json!({"type": "none"})),
            None, None, None,
        )
        .is_none());
        // Unknown / misplaced security layers.
        for (proto, settings, security) in [
            ("vless", json!({"uuid": "u"}), json!({"type": "bogus"})),
            ("hysteria2", json!({"password": "p"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("anytls", json!({"password": "p"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("shadowsocks", json!({"method": "aes-256-gcm", "password": "p"}),
             json!({"type": "tls", "sni": "cdn.example.com"})),
            ("snell", json!({"password": "p"}),
             json!({"type": "tls", "sni": "cdn.example.com"})),
            ("socks", json!({"username": "a", "password": "p"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
            ("mieru", json!({"username": "a", "password": "p"}),
             json!({"type": "reality", "realityPublicKey": "PK"})),
        ] {
            assert!(
                build_share_uri(&gate_node(proto, settings, security), None, None, None)
                    .is_none(),
                "{proto}"
            );
        }
        // Empty credentials; socks/http no-auth stays.
        for (proto, settings, security) in [
            ("vless", json!({"uuid": ""}), json!({"type": "tls"})),
            ("trojan", json!({"password": ""}), json!({"type": "tls"})),
            ("shadowsocks", json!({"method": "aes-256-gcm", "password": ""}),
             json!({"type": "none"})),
            ("hysteria2", json!({"password": ""}), json!({"type": "tls"})),
            ("mieru", json!({"username": "a", "password": ""}), json!({"type": "none"})),
            ("naive", json!({"username": "a", "password": ""}), json!({"type": "tls"})),
        ] {
            assert!(
                build_share_uri(&gate_node(proto, settings, security), None, None, None)
                    .is_none(),
                "{proto}"
            );
        }
        assert!(build_share_uri(
            &gate_node("socks", json!({"username": "", "password": ""}), json!({"type": "none"})),
            None, None, None,
        )
        .is_some());
        // Query-only ECH cannot ride a share URI; config ECH can.
        let mut n = gate_node(
            "vless",
            json!({"uuid": "u"}),
            json!({"type": "tls", "sni": "cdn.example.com",
                   "ech": {"enabled": true, "query_server_name": "ech.example.com"}}),
        );
        assert!(build_share_uri(&n, None, None, None).is_none());
        n.security["ech"] = json!({"enabled": true, "config": "ECHCONFIG"});
        let uri = build_share_uri(&n, None, None, None).unwrap();
        assert!(uri.contains("ech=ECHCONFIG"), "{uri}");
        // restls empty password skips; disabled restls is plain.
        n.security = json!({"type": "tls", "sni": "cdn.example.com",
                            "restls": {"password": ""}});
        assert!(build_share_uri(&n, None, None, None).is_none());
        n.security["restls"] = json!({"enabled": false, "password": "rpw"});
        assert!(build_share_uri(&n, None, None, None).is_some());
        // Malformed jls / trojan ss_opts alias.
        n.security = json!({"type": "tls", "jls": "garbage"});
        assert!(build_share_uri(&n, None, None, None).is_none());
        let tj = gate_node(
            "trojan",
            json!({"password": "p",
                   "ss_opts": {"enabled": true, "method": "aes-128-gcm", "password": "sspw"}}),
            json!({"type": "tls", "sni": "cdn.example.com"}),
        );
        assert!(node_trojan_ss(&tj).is_some());
        assert!(build_share_uri(&tj, None, None, None).is_none());
        // naive ech alias config rides the link.
        let nv = gate_node(
            "naive",
            json!({"username": "a", "password": "p"}),
            json!({"type": "tls", "sni": "cdn.example.com",
                   "echOpts": {"enabled": true, "config": "ECHCONFIG"}}),
        );
        let uri = build_share_uri(&nv, None, None, None).unwrap();
        assert!(uri.contains("ech=ECHCONFIG"), "{uri}");
    }

    #[test]
    fn import_aliases_clash_text_share_singbox() {
        // Clash: wg allowedIPs/dnsServer, vmess alter_id,
        // ss udp_over_tcp, smux+multiplexOpts merge, mieru
        // port_range normalised to portRange.
        let clash = "\
proxies:
  - name: WG
    type: wireguard
    server: example.com
    port: 51820
    private-key: CLIENT_PRIV
    public-key: SERVER_PUB
    ip: 10.0.0.2/32
    allowedIPs: [\"10.0.0.0/8\"]
    dnsServer: [1.1.1.1]
  - name: VM
    type: vmess
    server: example.com
    port: 443
    uuid: u1
    alter_id: 64
    cipher: auto
  - name: SS
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: p1
    udp_over_tcp: true
    udp_over_tcp_version: 1
    smux: { enabled: true, protocol: yamux }
    multiplexOpts: { padding: false, maxConnections: 4 }
  - name: MR
    type: mieru
    server: example.com
    port: 9998
    username: alice
    password: wonder
    port_range: 9998-9999
";
        let (nodes, warnings) = parse_import_text_report(clash);
        assert_eq!(nodes.len(), 4, "{warnings:?}");
        let by_name = |name: &str| nodes.iter().find(|n| n.name == name).unwrap();
        assert_eq!(by_name("WG").settings["allowedIps"], json!(["10.0.0.0/8"]));
        assert_eq!(by_name("WG").settings["dns"], "1.1.1.1");
        assert_eq!(by_name("VM").settings["alterId"], 64);
        assert_eq!(by_name("SS").settings["udpOverTcp"], true);
        assert_eq!(by_name("SS").settings["udpOverTcpVersion"], 1);
        assert_eq!(by_name("SS").settings["multiplexOpts"]["protocol"], "yamux");
        assert_eq!(by_name("SS").settings["multiplexOpts"]["padding"], false);
        assert_eq!(by_name("SS").settings["multiplexOpts"]["maxConnections"], 4);
        assert_eq!(by_name("MR").settings["portRange"], "9998-9999");
        assert!(
            !warnings.iter().any(|w| w.contains("unknown")),
            "{warnings:?}"
        );
        // Clash wg allowed_ips spelling too.
        let (nodes, _) = parse_import_text_report(
            "proxies:\n  - {name: WG2, type: wireguard, server: example.com, port: 51820, private-key: CK, public-key: SK, ip: 10.0.0.2/32, allowed_ips: ['10.0.0.0/8']}\n",
        );
        assert_eq!(nodes[0].settings["allowedIps"], json!(["10.0.0.0/8"]));

        // Text: hy2 bandwidth aliases consumed without unknown
        // warnings; ss udp_over_tcp; vmess alter_id; mieru
        // port_range.
        let text = "\
HY = hysteria2, example.com, 443, password=p1, downloadBandwidth=100, up_mbps=50, sni=cdn.example.com
SS = ss, example.com, 8388, encrypt-method=aes-256-gcm, password=p1, udp_over_tcp=true
VM = vmess, example.com, 443, aes-128-gcm, \"u1\", alter_id=64
MR = mieru, example.com, 9998, username=alice, password=wonder, port_range=9998-9999
";
        let (nodes, warnings) = parse_import_text_report(text);
        assert_eq!(nodes.len(), 4, "{warnings:?}");
        let by_name = |name: &str| nodes.iter().find(|n| n.name == name).unwrap();
        assert_eq!(by_name("HY").settings["down"], "100");
        assert_eq!(by_name("HY").settings["up"], "50");
        assert_eq!(by_name("SS").settings["udpOverTcp"], true);
        assert_eq!(by_name("VM").settings["alterId"], 64);
        assert_eq!(by_name("MR").settings["portRange"], "9998-9999");
        assert!(
            !warnings.iter().any(|w| w.contains("unknown parameter")),
            "{warnings:?}"
        );

        // Text WG peer allowed_ips/dns aliases + unknown peer key.
        let wg_text = "\
[Proxy]
WG = wireguard, section-name=wg1
[WireGuard wg1]
private-key = CLIENT_PRIV
self-ip = 10.0.0.2
peer = (public-key = SERVER_PUB, allowed_ips = \"10.0.0.0/8\", dns = 1.1.1.1, endpoint = example.com:51820, bogus-key = 1)
";
        let (nodes, warnings) = parse_import_text_report(wg_text);
        assert_eq!(nodes.len(), 1, "{warnings:?}");
        assert_eq!(nodes[0].settings["allowedIps"], json!(["10.0.0.0/8"]));
        assert_eq!(nodes[0].settings["dns"], "1.1.1.1");
        assert!(
            warnings.iter().any(|w| w.contains("bogus-key")),
            "{warnings:?}"
        );

        // Share links: wg dnsServer/allowedIPs, mieru port_range.
        let (nodes, warnings) = parse_import_text_report(
            "wireguard://CLIENT_PRIV@example.com:51820?publickey=SERVER_PUB&address=10.0.0.2/32&dnsServer=1.1.1.1&allowedIPs=10.0.0.0/8#WG\n\
             mierus://alice:wonder@example.com?profile=MR&port_range=9998-9999&protocol=TCP#MR",
        );
        assert_eq!(nodes.len(), 2, "{warnings:?}");
        assert_eq!(nodes[0].settings["dns"], "1.1.1.1");
        assert_eq!(nodes[0].settings["allowedIps"], json!(["10.0.0.0/8"]));
        assert_eq!(nodes[1].settings["portRange"], "9998-9999");
        assert_eq!(nodes[1].port, 9998);

        // sing-box legacy WG outbound: dns/allowed_ips read and
        // degraded warnings preserved on the early return.
        let sb = r#"{"outbounds":[{"type":"wireguard","tag":"WG","server":"example.com","server_port":51820,"private_key":"CK","peer_public_key":"SK","local_address":["10.0.0.2/32"],"dns":["1.1.1.1"],"allowed_ips":["10.0.0.0/8"],"bogus_key":1}]}"#;
        let (nodes, warnings) = parse_import_text_report(sb);
        assert_eq!(nodes.len(), 1, "{warnings:?}");
        assert_eq!(nodes[0].settings["dns"], "1.1.1.1");
        assert_eq!(nodes[0].settings["allowedIps"], json!(["10.0.0.0/8"]));
        assert!(
            warnings.iter().any(|w| w.contains("bogus_key")),
            "{warnings:?}"
        );

        // ss orphan multiplexOpts: import warning names the skip.
        let (nodes, warnings) = parse_import_text_report(
            "proxies:\n  - {name: SS, type: ss, server: example.com, port: 8388, cipher: aes-256-gcm, password: p1, multiplexOpts: {protocol: yamux}}\n",
        );
        assert_eq!(nodes.len(), 1);
        assert!(
            warnings.iter().any(|w| w.contains("multiplexOpts")),
            "{warnings:?}"
        );
    }

    #[test]
    fn p2_fingerprint_wg_dns_extra_headers_gecko_alias_gates() {
        // Fingerprint: canonical none wins over stale fp; two
        // real values / non-string conflict and skip.
        let mk_fp = |security: Value| {
            mk_node(
                "vless",
                json!({ "uuid": "u1" }),
                json!({ "type": "tcp" }),
                security,
            )
        };
        let none = mk_fp(json!({ "type": "tls", "sni": "a.example.com",
            "fingerprint": "none", "fp": "chrome" }));
        assert!(!node_fingerprint_invalid(&none));
        assert!(build_share_uri(&none, None, None, None).is_some());
        for sec in [
            json!({ "type": "tls", "sni": "a.example.com",
                    "fingerprint": "chrome", "fp": "firefox" }),
            json!({ "type": "tls", "sni": "a.example.com", "fp": 7 }),
            json!({ "type": "tls", "sni": "a.example.com",
                    "fingerprint": "chrome", "client-fingerprint": "safari" }),
        ] {
            let n = mk_fp(sec);
            assert!(node_fingerprint_invalid(&n), "{}", n.security);
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        // WG dns: garbage/conflict/empty/over-cap invalid, absent fine.
        let mk_wg = |settings: Value| {
            mk_node("wireguard", settings, json!({ "type": "udp" }), json!({ "type": "none" }))
        };
        assert!(!wg_dns_invalid(&mk_wg(json!({}))));
        assert!(!wg_dns_invalid(&mk_wg(json!({ "dns": ["1.1.1.1"], "dnsServers": "1.1.1.1" }))));
        // Array entries that are comma lists split and dedupe,
        // matching wg_dns_invalid / render validation.
        let comma = mk_wg(json!({ "dns": ["1.1.1.1, 8.8.8.8", "1.1.1.1"] }));
        assert!(!wg_dns_invalid(&comma));
        assert_eq!(wg_dns_list(&comma), vec!["1.1.1.1", "8.8.8.8"]);
        // tcp_fast_open snake alias: share link emits it and
        // Clash/text import reads it.
        let ss = mk_node(
            "shadowsocks",
            json!({ "method": "aes-128-gcm", "password": "pw", "tcp_fast_open": true }),
            json!({ "type": "tcp" }),
            json!({ "type": "none" }),
        );
        let uri = build_share_uri(&ss, None, None, None).unwrap();
        assert!(uri.contains("tcpFastOpen=1"), "{uri}");
        let (nodes, _) = parse_import_text_report(
            "proxies:\n  - {name: SS, type: ss, server: example.com, port: 8388, cipher: aes-128-gcm, password: pw, tcp_fast_open: true}\n",
        );
        assert_eq!(nodes[0].settings["tcpFastOpen"], true);
        for settings in [
            json!({ "dns": 123 }),
            json!({ "dns": [] }),
            json!({ "dns": ["1.1.1.1", 8] }),
            json!({ "dns": ["1.1.1.1"], "dnsServers": ["8.8.8.8"] }),
            json!({ "dns": "not-an-ip" }),
            json!({ "dns": ["1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","9.9.9.9","149.112.112.112","208.67.222.222","208.67.220.220","94.140.14.14"] }),
        ] {
            assert!(wg_dns_invalid(&mk_wg(settings.clone())), "{settings}");
        }
        // Naive extraHeaders: alias conflict / garbage / bad
        // name / CRLF value invalid; agreeing aliases fine.
        let mk_nv = |settings: Value| {
            mk_node("naive", settings, json!({ "type": "tcp" }),
                    json!({ "type": "tls", "sni": "a.example.com" }))
        };
        let good = mk_nv(json!({ "username": "u", "password": "p1",
            "extraHeaders": { "X-Test": "1" }, "extra_headers": { "x-test": "1" } }));
        // Header-name case differs across aliases: maps differ
        // as stored, so this is a conflict, not agreement.
        assert!(naive_extra_headers_invalid(&good));
        let good = mk_nv(json!({ "username": "u", "password": "p1",
            "extraHeaders": { "X-Test": "1" }, "extra_headers": { "X-Test": "1" } }));
        assert!(!naive_extra_headers_invalid(&good));
        assert!(build_share_uri(&good, None, None, None).is_some());
        for settings in [
            json!({ "username": "u", "password": "p1",
                    "extraHeaders": { "X-Test": "1" }, "extra-headers": { "X-Test": "2" } }),
            json!({ "username": "u", "password": "p1", "extraHeaders": "X-Test: 1" }),
            json!({ "username": "u", "password": "p1", "extraHeaders": { "Bad Header": "1" } }),
            json!({ "username": "u", "password": "p1", "extraHeaders": { "X-Test": 1 } }),
            json!({ "username": "u", "password": "p1", "extraHeaders": { "X-Test": "a\r\nInjected: 1" } }),
        ] {
            let n = mk_nv(settings);
            assert!(naive_extra_headers_invalid(&n), "{}", n.settings);
            assert!(build_share_uri(&n, None, None, None).is_none());
        }
        // Gecko aliases: plain kebab sizes + obfs-object inner
        // aliases read; canonical type wins over stale legacy;
        // explicit none + lingering password does not resurrect.
        let hy = mk_node(
            "hysteria2",
            json!({ "password": "p1", "obfsType": "gecko", "obfs": "salamander",
                    "obfsPassword": "op", "min-packet-size": 600, "max-packet-size": 1100 }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "a.example.com" }),
        );
        assert!(hy2_obfs_usable(&hy));
        assert_eq!(node_gecko_packet_sizes(&hy), Some((Some(600), Some(1100))));
        let hy_obj = mk_node(
            "hysteria2",
            json!({ "password": "p1",
                    "obfs": { "type": "gecko", "gecko_password": "op",
                              "geckoMinPacketSize": 600, "gecko_max_packet_size": 1100 } }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "a.example.com" }),
        );
        assert!(hy2_obfs_usable(&hy_obj), "{:?}", node_obfs(&hy_obj));
        assert_eq!(node_obfs(&hy_obj), ("gecko".to_string(), "op".to_string()));
        let hy_none = mk_node(
            "hysteria2",
            json!({ "password": "p1", "obfsType": "none", "obfsPassword": "op" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "a.example.com" }),
        );
        assert!(!hy2_obfs_usable(&hy_none));
        assert!(build_share_uri(&hy_none, None, None, None).is_none());
        let hy_conflict = mk_node(
            "hysteria2",
            json!({ "password": "p1", "obfsType": "gecko", "obfs_type": "salamander",
                    "obfsPassword": "op" }),
            json!({ "type": "quic" }),
            json!({ "type": "tls", "sni": "a.example.com" }),
        );
        assert!(!hy2_obfs_usable(&hy_conflict));
    }
    #[test]
    fn surge_client_fingerprint_and_pin_kind_import() {
        // client-fingerprint reverse mapping; none is kept.
        for (raw, want) in [
            ("chromium-155", "chrome"),
            ("apple-26", "safari"),
            ("auto", "safari"),
            ("none", "none"),
        ] {
            let line = format!(
                "VL = vless, example.com, 443, username=u1, tls=true, sni=cdn.example.com, client-fingerprint={raw}"
            );
            let (nodes, _) = parse_import_text_report(&line);
            assert_eq!(nodes.len(), 1, "{raw}");
            assert_eq!(nodes[0].security["fingerprint"], want, "{raw}");
        }
        let (nodes, warnings) = parse_import_text_report(
            "VL = vless, example.com, 443, username=u1, tls=true, sni=cdn.example.com, client-fingerprint=firefox",
        );
        assert!(nodes[0].security.get("fingerprint").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("client-fingerprint")),
            "{warnings:?}"
        );
        // Pin kinds land in separate fields on text import.
        let whole = "aa".repeat(32);
        let spki = "bb".repeat(32);
        let line = format!(
            "TJ = trojan, example.com, 443, password=pw, sni=cdn.example.com, server-cert-fingerprint-sha256={whole}, tls-pubkey-sha256={spki}"
        );
        let (nodes, _) = parse_import_text_report(&line);
        assert_eq!(nodes[0].security["certFingerprint"], whole);
        assert_eq!(nodes[0].security["certPublicKeyFingerprint"], spki);
    }

    #[test]
    fn qx_server_local_import_round_trip() {
        let text = "[server_local]\n\
            shadowsocks=example.com:8388, method=aes-256-gcm, password=pw1, udp-relay=true, tag=SS1\n\
            trojan=example.com:443, password=pw2, obfs=wss, obfs-host=cdn.example.com, obfs-uri=/tj, tls-host=cdn.example.com, tls-verification=false, udp-relay=true, tag=TJ1\n\
            vless=example.com:443, method=none, password=u1, obfs=over-tls, public-key=PUBKEY, short-id=abcd, vless-flow=xtls-rprx-vision, udp-relay=true, tag=VL1\n\
            vmess=example.com:443, method=aes-128-gcm, password=u2, aead=false, udp-relay=true, tag=VM1\n\
            trojan=example.com:0, password=pw3, tag=BAD\n";
        let (nodes, warnings) = parse_import_text_report(text);
        assert_eq!(nodes.len(), 4, "{nodes:?} {warnings:?}");
        let by_name = |name: &str| nodes.iter().find(|n| n.name == name).unwrap();
        assert_eq!(by_name("SS1").protocol, "shadowsocks");
        assert_eq!(by_name("SS1").settings["method"], "aes-256-gcm");
        assert_eq!(by_name("SS1").port, 8388);
        let tj = by_name("TJ1");
        assert_eq!(tj.transport["type"], "ws");
        assert_eq!(tj.security["insecure"], true);
        let vl = by_name("VL1");
        assert_eq!(vl.settings["uuid"], "u1");
        assert_eq!(vl.security["type"], "reality");
        assert_eq!(by_name("VM1").settings["alterId"], 64);
        assert!(
            warnings.iter().any(|w| w.contains("skipped")),
            "{warnings:?}"
        );
        // A bare QX line without the section header also parses.
        let (nodes, _) = parse_import_text_report(
            "shadowsocks=example.com:8388, method=aes-256-gcm, password=pw1, tag=SS2",
        );
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "SS2");
    }

    #[test]
    fn import_port_range_and_raw_transport_normalized() {
        // Out-of-range ports skip instead of wrapping via `as u16`.
        let (nodes, _) = parse_import_text_report(
            "proxies:\n  - {name: t, type: trojan, server: example.com, port: 70000, password: pw}\n",
        );
        assert!(nodes.is_empty(), "{nodes:?}");
        let singbox = json!({"outbounds": [{
            "type": "trojan", "tag": "tj", "server": "example.com",
            "server_port": 0, "password": "pw",
            "tls": {"enabled": true, "server_name": "cdn.example.com"}
        }]}).to_string();
        let (nodes, _) = parse_import_text_report(&singbox);
        assert!(nodes.is_empty(), "{nodes:?}");
        let (nodes, _) = parse_import_text_report(
            "TJ = trojan, example.com, 0, password=pw, sni=cdn.example.com",
        );
        assert!(nodes.is_empty(), "{nodes:?}");
        // type=raw imports as tcp and never round-trips as raw.
        let (nodes, _) = parse_import_text_report(
            "vless://u1@example.com:443?type=raw&security=tls&sni=cdn.example.com#VL",
        );
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].transport["type"], "tcp");
        let uri = build_share_uri(&nodes[0], None, None, None).unwrap();
        assert!(!uri.contains("type=raw"), "{uri}");
    }

    #[test]
    fn vmess_reality_spx_share_round_trip() {
        let n = mk_node(
            "vmess",
            json!({ "uuid": "u1", "alterId": 0, "cipher": "auto" }),
            json!({ "type": "tcp" }),
            json!({ "type": "reality", "sni": "cdn.example.com",
                    "realityPublicKey": "PUBKEY", "realityShortIds": ["abcd"],
                    "spiderX": "/spx-path" }),
        );
        let uri = build_share_uri(&n, None, None, None).unwrap();
        let payload = uri
            .strip_prefix("vmess://")
            .and_then(|b| b.split('#').next())
            .unwrap();
        let decoded = String::from_utf8(
            general_purpose::STANDARD.decode(payload).unwrap(),
        )
        .unwrap();
        assert!(decoded.contains("\"spx\":\"/spx-path\""), "{decoded}");
        let (nodes, _) = parse_import_text_report(&uri);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].security["spiderX"], "/spx-path");
    }

}
