use crate::db::{get_config_value, set_config_value};
use crate::kernel::share::{
    anytls_idle_session, derive_ss2022_user_psk, mieru_handshake_mode, mieru_multiplexing,
    settings_port_hopping, snell_mode, ss_subscription_users_enabled,
};
use crate::kernel::subscription::{collect_subscription_nodes, TEMPLATE_CATEGORIES};
use crate::kernel::{
    catalog, generate_ss2022_password, geo_data_specs,
    kernel_download_spec, ss2022_key_len, GEODATA_FILES_KEY, KERNEL_SHA256_OVERRIDES_KEY,
};
use crate::state::AppState;
use anyhow::{anyhow, Result};
use base64::{
    engine::general_purpose::{
        STANDARD as B64_STANDARD, STANDARD_NO_PAD as B64_STANDARD_NO_PAD,
        URL_SAFE as B64_URL_SAFE, URL_SAFE_NO_PAD as B64_URL_SAFE_NO_PAD,
    },
    Engine as _,
};
use chrono::Utc;
use flyx_common::crypto::{
    derive_reality_public_key, derive_wireguard_public_key, generate_reality_keypair,
    generate_reality_short_id, generate_wireguard_keypair, sha256_hex,
};
use flyx_common::netsec::{
    is_always_forbidden_ip, is_forbidden_ssrf_ip, ALWAYS_FORBIDDEN_CIDRS,
    PRIVATE_CIDRS as EGRESS_PRIVATE_CIDRS,
};
use flyx_common::protocol::{
    KernelApplyRequest, KernelFile, KernelPort, MuxConfig, MuxRoute, ProcessSpec,
    STATS_PORT_RANGE_END, STATS_PORT_RANGE_START,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use tokio::time::Duration;
use uuid::Uuid;

/// The one Shadowsocks method default for every layer (ensure,
/// inbound render, chain, and — via this helper — share/subscription):
/// a missing/empty `settings.method` means this, never a per-layer
/// fallback like aes-256-gcm.
pub(crate) const SS_DEFAULT_METHOD: &str = "2022-blake3-aes-128-gcm";

/// Canonical Shadowsocks method for a stored value, or `None` when
/// the value is not a method either kernel renders. Aliases other
/// panels/clients write (`chacha20-poly1305` for the IETF variant)
/// normalize to the spelling Xray/sing-box/mihomo all accept; the
/// whitelist is the `ssMethods` list in capabilities (no `none`, no
/// legacy stream ciphers the kernels dropped).
pub(crate) fn normalize_ss_method(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "2022-blake3-aes-128-gcm" => Some("2022-blake3-aes-128-gcm"),
        "2022-blake3-aes-256-gcm" => Some("2022-blake3-aes-256-gcm"),
        "2022-blake3-chacha20-poly1305" => Some("2022-blake3-chacha20-poly1305"),
        "aes-256-gcm" => Some("aes-256-gcm"),
        "aes-128-gcm" => Some("aes-128-gcm"),
        "chacha20-ietf-poly1305" | "chacha20-poly1305" => Some("chacha20-ietf-poly1305"),
        "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => Some("xchacha20-ietf-poly1305"),
        _ => None,
    }
}

/// Effective SS method from a settings object: missing/empty/non-string
/// resolves to [`SS_DEFAULT_METHOD`], a known alias to its canonical
/// spelling, and an unknown value is returned trimmed as-is so
/// validation can name it in the error instead of silently swapping
/// the cipher (which would also invalidate the stored PSK length).
pub(crate) fn ss_method_from_settings(settings: &Value) -> String {
    match settings.get("method").and_then(|v| v.as_str()) {
        Some(raw) if !raw.trim().is_empty() => normalize_ss_method(raw)
            .map(ToString::to_string)
            .unwrap_or_else(|| raw.trim().to_string()),
        _ => SS_DEFAULT_METHOD.to_string(),
    }
}

/// Normalize a native SS-2022 server PSK to standard base64.
///
/// The stored server PSK is a *single* segment: the
/// `serverPSK:userPSK` pair is a client credential assembled at
/// share/chain time, so a colon here means a client password was
/// pasted into the server field and is an explicit error, never
/// truncated. Base64URL (padded or not) is accepted and re-encoded
/// as standard base64 — same key bytes, no silent re-key; anything
/// that does not decode to exactly the method's key length errors.
/// Legacy (non-2022) passwords pass through verbatim.
pub(crate) fn normalize_ss2022_server_psk(method: &str, password: &str) -> Result<String, String> {
    let Some(key_len) = ss2022_key_len(method) else {
        return Ok(password.to_string());
    };
    let pwd = password.trim();
    if pwd.contains(':') {
        return Err(
            "Shadowsocks 2022 serverPSK 只能是单段密钥（serverPSK:userPSK 是客户端凭据，userPSK 由订阅派生），请只填 serverPSK 一段"
                .into(),
        );
    }
    let decoded = B64_STANDARD
        .decode(pwd)
        .or_else(|_| B64_URL_SAFE.decode(pwd))
        .or_else(|_| B64_STANDARD_NO_PAD.decode(pwd))
        .or_else(|_| B64_URL_SAFE_NO_PAD.decode(pwd))
        .map_err(|_| {
            format!(
                "Shadowsocks 2022 密码不是合法 base64/base64url（{method} 需要 {key_len} 字节密钥），请重新生成或粘贴正确的 serverPSK"
            )
        })?;
    if decoded.len() != key_len {
        return Err(format!(
            "Shadowsocks 2022 密码长度无效（{method} 需要 {key_len} 字节，当前解码 {} 字节），请重新生成或粘贴正确的 serverPSK",
            decoded.len()
        ));
    }
    Ok(B64_STANDARD.encode(decoded))
}

/// uTLS fingerprint whitelist. Xray accepts a few sing-box does not
/// (`360`/`qq`/`unsafe`); `kernel_type` gates those so a value that
/// would crash the selected kernel is a save-time error. Empty means
/// "unset" (callers default to chrome); explicit `none` means the
/// admin turned uTLS off.
pub(crate) fn normalize_utls_fingerprint(
    raw: &str,
    kernel_type: &str,
) -> Result<Option<String>, String> {
    let fp = raw.trim().to_ascii_lowercase();
    match fp.as_str() {
        "" => Ok(Some("chrome".to_string())),
        "none" => Ok(None),
        "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "randomized"
        | "randomizednoalpn" => Ok(Some(fp)),
        "random" => Ok(Some("randomized".to_string())),
        "360" | "qq" | "unsafe" if kernel_type == "xray" => Ok(Some(fp)),
        "360" | "qq" | "unsafe" => Err(format!(
            "uTLS fingerprint {fp} 仅 Xray 支持，{kernel_type} 请改用 chrome/firefox/safari/ios/android/edge/randomized"
        )),
        other => Err(format!(
            "uTLS fingerprint 无效: {other}（支持 chrome/firefox/safari/ios/android/edge/randomized/randomizednoalpn/none，留空默认 chrome）"
        )),
    }
}

/// Stored `security.fingerprint` for a chain hop: the configured
/// value wins, unset defaults to chrome, explicit `none` disables
/// uTLS on that hop. An invalid stored value (imported target) is an
/// explicit error instead of an emitted fingerprint the source
/// kernel rejects at startup.
fn chain_fingerprint(t: &ChainTarget, kernel_type: &str) -> Result<Option<String>> {
    let raw = sec_str(&t.security, &["fingerprint"]);
    normalize_utls_fingerprint(raw, kernel_type).map_err(|e| {
        anyhow!(
            "入站链式代理目标入站 {}（{}）{e}",
            t.id, t.name
        )
    })
}

/// Read a boolean settings field that may be stored as bool or 0/1.
/// Anything else is an explicit error: a string "false" silently
/// read as truthy/falsy is how toggles end up inverted.
fn setting_bool(settings: &Value, key: &str) -> Result<Option<bool>, String> {
    match settings.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            _ => Err(format!("settings.{key} 必须是布尔值，当前为 {n}")),
        },
        Some(other) => Err(format!("settings.{key} 必须是布尔值，当前为 {other}")),
    }
}

/// Render-side bool with default; invalid shapes were already
/// rejected by validation, so anything unrecognized reads as default.
fn setting_bool_or(settings: &Value, key: &str, default: bool) -> bool {
    setting_bool(settings, key).ok().flatten().unwrap_or(default)
}

/// Effective VLESS/VMess UDP packet encoding for a client hop:
/// `settings.packetEncoding` (`xudp` default / `packetaddr` /
/// `none`), with `settings.udp=false` forcing `none` regardless of
/// the stored encoding. Invalid stored values error explicitly.
pub(crate) fn vless_packet_encoding(settings: &Value) -> Result<String, String> {
    if !setting_bool_or(settings, "udp", true) {
        return Ok("none".to_string());
    }
    match settings.get("packetEncoding") {
        None | Some(Value::Null) => Ok("xudp".to_string()),
        Some(Value::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
            "" | "xudp" => Ok("xudp".to_string()),
            "packetaddr" => Ok("packetaddr".to_string()),
            "none" => Ok("none".to_string()),
            other => Err(format!(
                "packetEncoding 无效: {other}（支持 xudp/packetaddr/none，留空默认 xudp）"
            )),
        },
        Some(other) => Err(format!(
            "settings.packetEncoding 必须是字符串，当前为 {other}"
        )),
    }
}

/// Integer settings field stored as number or numeric string.
/// Present-but-malformed is an explicit error, never a silent 0.
fn setting_i64(settings: &Value, keys: &[&str]) -> Result<Option<i64>, String> {
    for key in keys {
        match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::Number(n)) => {
                return n
                    .as_i64()
                    .map(Some)
                    .ok_or_else(|| format!("settings.{key} 必须是整数，当前为 {n}"));
            }
            Some(Value::String(t)) => {
                let t = t.trim();
                if t.is_empty() {
                    continue;
                }
                return t
                    .parse::<i64>()
                    .map(Some)
                    .map_err(|_| format!("settings.{key} 必须是整数，当前为 {t}"));
            }
            Some(other) => {
                return Err(format!("settings.{key} 必须是整数，当前为 {other}"));
            }
        }
    }
    Ok(None)
}

/// String settings field; present-but-non-string errors explicitly.
fn setting_string(settings: &Value, keys: &[&str]) -> Result<Option<String>, String> {
    for key in keys {
        match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let t = t.trim().to_string();
                if !t.is_empty() {
                    return Ok(Some(t));
                }
            }
            Some(other) => {
                return Err(format!("settings.{key} 必须是字符串，当前为 {other}"));
            }
        }
    }
    Ok(None)
}

/// Boolean settings field under any of its aliases. Two aliases
/// carrying different values is an explicit error: picking one
/// silently is how an imported `zero_rtt_handshake=true` plus a
/// form-saved `zeroRtt=false` would flip behavior unnoticed.
fn setting_bool_alias(
    settings: &Value,
    keys: &[&str],
    label: &str,
) -> Result<Option<bool>, String> {
    let mut found: Option<bool> = None;
    for key in keys {
        if let Some(v) = setting_bool(settings, key)? {
            match found {
                None => found = Some(v),
                Some(prev) if prev != v => {
                    return Err(format!(
                        "{label} 的别名字段取值冲突（{}），请只保留一处",
                        keys.join("/")
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(found)
}

/// Duration settings field in whole seconds, stored as a number,
/// a numeric string, or a sing-box-style duration string
/// (`30s` / `1m` / `1h`). 0/absent/empty means unset; anything
/// else outside `range` is an explicit error.
fn setting_duration_secs(
    settings: &Value,
    keys: &[&str],
    label: &str,
    range: std::ops::RangeInclusive<i64>,
) -> Result<Option<i64>, String> {
    for key in keys {
        let secs = match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::Number(n)) => n
                .as_i64()
                .ok_or_else(|| format!("{label} 必须是整数秒，当前为 {n}"))?,
            Some(Value::String(t)) => {
                let t = t.trim().to_ascii_lowercase();
                if t.is_empty() {
                    continue;
                }
                let (num, mult) = if let Some(m) = t.strip_suffix('h') {
                    (m.trim(), 3600i64)
                } else if let Some(m) = t.strip_suffix('m') {
                    (m.trim(), 60i64)
                } else if let Some(s) = t.strip_suffix('s') {
                    (s.trim(), 1i64)
                } else {
                    (t.as_str(), 1i64)
                };
                num.parse::<i64>()
                    .ok()
                    .and_then(|n| n.checked_mul(mult))
                    .ok_or_else(|| {
                        format!("{label} 必须是秒数或时长（如 30、30s、1m），当前为 {t}")
                    })?
            }
            Some(other) => {
                return Err(format!("{label} 必须是秒数，当前为 {other}"));
            }
        };
        if secs == 0 {
            return Ok(None);
        }
        if !range.contains(&secs) {
            return Err(format!(
                "{label} 应在 {}-{} 秒之间（0 表示不设置），当前为 {secs}",
                range.start(),
                range.end()
            ));
        }
        return Ok(Some(secs));
    }
    Ok(None)
}

/// Validate an HTTP header map (WS `transport.headers`, Naive
/// `settings.extraHeaders`): object of token names to strings,
/// no CRLF, no case-insensitive duplicates. Empty means unset.
fn validate_header_map(
    value: Option<&Value>,
    label: &str,
) -> Result<Option<serde_json::Map<String, Value>>, String> {
    let Some(value) = value else { return Ok(None) };
    if value.is_null() {
        return Ok(None);
    }
    let Some(map) = value.as_object() else {
        return Err(format!(
            "{label} 必须是对象（头名到字符串），当前为 {value}"
        ));
    };
    if map.is_empty() {
        return Ok(None);
    }
    if map.len() > 32 {
        return Err(format!("{label} 条目过多（上限 32）"));
    }
    let mut out = serde_json::Map::new();
    let mut seen: Vec<String> = Vec::new();
    for (k, v) in map {
        let name = k.trim();
        let token = !name.is_empty()
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-'
                            | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                    )
            });
        if !token {
            return Err(format!("{label} 头名无效: {k}"));
        }
        let lower = name.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Err(format!("{label} 头名重复（大小写不敏感）: {k}"));
        }
        seen.push(lower);
        let Some(val) = v.as_str() else {
            return Err(format!("{label}.{k} 必须是字符串，当前为 {v}"));
        };
        if val.contains(['\r', '\n', '\0']) || val.len() > 4096 {
            return Err(format!(
                "{label}.{k} 值无效（不能含换行，上限 4096 字节）"
            ));
        }
        out.insert(name.to_string(), json!(val));
    }
    Ok(Some(out))
}

/// P2 transport knobs shared by inbound + chain rendering:
/// WS `headers`/`maxEarlyData`, gRPC `authority`/`multiMode`.
/// Parsed (and type/range-checked) in one place so save-time
/// validation and both kernel renderers agree.
struct TransportFields {
    headers: Option<serde_json::Map<String, Value>>,
    max_early_data: Option<i64>,
    authority: Option<String>,
    multi_mode: Option<bool>,
}

fn transport_fields(transport: &Value) -> Result<TransportFields, String> {
    // path/host/serviceName/mode are read as strings everywhere;
    // a non-string stored value must error instead of silently
    // rendering the default path/host.
    for key in ["path", "host", "serviceName", "mode"] {
        if let Some(v) = transport.get(key) {
            if !v.is_null() && !v.is_string() {
                return Err(format!("transport.{key} 必须是字符串，当前为 {v}"));
            }
        }
    }
    let headers = validate_header_map(transport.get("headers"), "transport.headers")?;
    let max_early_data = {
        let mut found: Option<i64> = None;
        for key in ["maxEarlyData", "max_early_data", "max-early-data"] {
            let v = match transport.get(key) {
                None | Some(Value::Null) => continue,
                Some(Value::Number(n)) => n.as_i64().ok_or_else(|| {
                    format!("transport.maxEarlyData 必须是整数，当前为 {n}")
                })?,
                Some(Value::String(t)) => {
                    let t = t.trim();
                    if t.is_empty() {
                        continue;
                    }
                    t.parse::<i64>().map_err(|_| {
                        format!("transport.maxEarlyData 必须是整数，当前为 {t}")
                    })?
                }
                Some(other) => {
                    return Err(format!(
                        "transport.maxEarlyData 必须是整数，当前为 {other}"
                    ));
                }
            };
            if !(0..=1_048_576).contains(&v) {
                return Err(format!(
                    "transport.maxEarlyData 应在 0-1048576 之间（0 表示不启用），当前为 {v}"
                ));
            }
            match found {
                None => found = Some(v),
                Some(prev) if prev != v => {
                    return Err(
                        "transport.maxEarlyData 的别名字段取值冲突，请只保留一处".into(),
                    );
                }
                _ => {}
            }
        }
        found.filter(|v| *v > 0)
    };
    let authority = {
        let mut found: Option<String> = None;
        for key in ["authority", "grpcAuthority"] {
            match transport.get(key) {
                None | Some(Value::Null) => continue,
                Some(Value::String(t)) => {
                    let t = t.trim().to_string();
                    if t.is_empty() {
                        continue;
                    }
                    match &found {
                        None => found = Some(t),
                        Some(prev) if *prev != t => {
                            return Err(
                                "transport.authority 的别名字段取值冲突，请只保留一处"
                                    .into(),
                            );
                        }
                        _ => {}
                    }
                }
                Some(other) => {
                    return Err(format!(
                        "transport.authority 必须是字符串，当前为 {other}"
                    ));
                }
            }
        }
        if let Some(a) = &found {
            validate_authority(a)?;
        }
        found
    };
    let multi_mode = setting_bool_alias(
        transport,
        &["multiMode", "multi_mode", "multi-mode"],
        "transport.multiMode",
    )?;
    Ok(TransportFields {
        headers,
        max_early_data,
        authority,
        multi_mode,
    })
}

/// gRPC `:authority` value: hostname or IP, optional `:port`.
/// Schemes, userinfo, paths and whitespace are rejected — the
/// value lands verbatim in the HTTP/2 pseudo-header.
fn validate_authority(raw: &str) -> Result<(), String> {
    let bad = |why: &str| format!("transport.authority 无效: {raw}（{why}，应为主机名/IP，可带 :端口）");
    if raw.is_empty()
        || raw.contains(|c: char| {
            c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | '_' | '\\')
        })
    {
        return Err(bad("含非法字符"));
    }
    let host = if let Some(rest) = raw.strip_prefix('[') {
        // [ipv6] or [ipv6]:port
        let Some((ip, tail)) = rest.split_once(']') else {
            return Err(bad("IPv6 括号不完整"));
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad("不是合法 IPv6"));
        }
        if let Some(port) = tail.strip_prefix(':') {
            if port.parse::<u16>().is_err() {
                return Err(bad("端口不合法"));
            }
        } else if !tail.is_empty() {
            return Err(bad("尾部不合法"));
        }
        return Ok(());
    } else if let Some((host, port)) = raw.rsplit_once(':') {
        if host.contains(':') {
            // Bare IPv6 without brackets.
            if raw.parse::<std::net::Ipv6Addr>().is_ok() {
                return Ok(());
            }
            return Err(bad("不是合法主机名/IP"));
        }
        if port.parse::<u16>().is_err() {
            return Err(bad("端口不合法"));
        }
        host
    } else {
        raw
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err(bad("不是合法主机名/IP"));
    }
    Ok(())
}

/// The `ed` early-data threshold already carried in a WS path
/// query (`/ws?ed=2560`), if any.
fn ws_path_early_data(path: &str) -> Result<Option<i64>, String> {
    let Some((_, query)) = path.split_once('?') else {
        return Ok(None);
    };
    for pair in query.split('&') {
        if let Some(v) = pair.strip_prefix("ed=") {
            let n = v
                .parse::<i64>()
                .map_err(|_| format!("transport.path 的 ed 参数必须是整数，当前为 {v}"))?;
            if !(1..=1_048_576).contains(&n) {
                return Err(format!(
                    "transport.path 的 ed 参数应在 1-1048576 之间，当前为 {n}"
                ));
            }
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// Reject P2 transport knobs on transports/kernels that cannot
/// express them, instead of storing and silently dropping them.
/// Meaningful values only: empty headers, maxEarlyData=0,
/// authority="" and multiMode=false are inert form defaults.
fn validate_transport_fields(
    kernel_type: &str,
    net: &str,
    transport: &Value,
) -> Result<TransportFields, String> {
    let fields = transport_fields(transport)?;
    if net != "ws" {
        if fields.headers.is_some() {
            return Err(format!(
                "transport.headers 仅适用于 WebSocket 传输，当前 transport={net}，请清空 headers"
            ));
        }
        if fields.max_early_data.is_some() {
            return Err(format!(
                "transport.maxEarlyData 仅适用于 WebSocket 传输，当前 transport={net}，请清空 maxEarlyData"
            ));
        }
    }
    if net != "grpc" {
        if fields.authority.is_some() {
            return Err(format!(
                "transport.authority 仅适用于 gRPC 传输，当前 transport={net}，请清空 authority"
            ));
        }
        if fields.multi_mode == Some(true) {
            return Err(format!(
                "transport.multiMode 仅适用于 gRPC 传输，当前 transport={net}，请关闭 multiMode"
            ));
        }
    }
    if net == "ws" {
        // Xray carries early data as the path `?ed=N` threshold
        // (documented max 8192); sing-box takes max_early_data.
        if kernel_type == "xray" {
            if let Some(n) = fields.max_early_data {
                if n > 8192 {
                    return Err(format!(
                        "transport.maxEarlyData={n} 超过 Xray 的 ed 上限 8192，请调小或改用 sing-box 内核"
                    ));
                }
            }
        }
        let path = transport
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let (Some(ed), Some(n)) = (ws_path_early_data(path)?, fields.max_early_data) {
            if ed != n {
                return Err(format!(
                    "transport.path 的 ed={ed} 与 maxEarlyData={n} 不一致，请只保留一处"
                ));
            }
        }
        // transport.host and a Host header are the same knob;
        // conflicting values would render differently per kernel.
        let host = transport
            .get("host")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if !host.is_empty() {
            if let Some(headers) = &fields.headers {
                for (k, v) in headers {
                    if k.eq_ignore_ascii_case("host")
                        && v.as_str().unwrap_or("") != host
                    {
                        return Err(format!(
                            "transport.host（{host}）与 transport.headers.Host（{}）不一致，请只保留一处",
                            v.as_str().unwrap_or("")
                        ));
                    }
                }
            }
        }
    }
    if net == "grpc" && kernel_type == "singbox" {
        // sing-box gRPC transport has no authority/multi_mode
        // field (service_name/idle_timeout/ping_timeout only).
        if fields.authority.is_some() || fields.multi_mode == Some(true) {
            return Err(
                "sing-box gRPC 不支持 authority/multiMode（无对应字段），请清空 authority 并关闭 multiMode，或改用 Xray 内核"
                    .into(),
            );
        }
    }
    Ok(fields)
}

/// VMess client protocol flags (`settings.globalPadding` /
/// `settings.authenticatedLength`). sing-box outbound fields
/// `global_padding` / `authenticated_length`; neither kernel's
/// VMess inbound has a field (the server accepts per the option
/// flags in each connection header), and Xray has no outbound
/// field either (global padding is always on there). `false`
/// is the form default and reads as unset everywhere.
fn vmess_flags(settings: &Value) -> Result<(Option<bool>, Option<bool>), String> {
    Ok((
        setting_bool_alias(
            settings,
            &["globalPadding", "global_padding", "global-padding"],
            "settings.globalPadding",
        )?,
        setting_bool_alias(
            settings,
            &[
                "authenticatedLength",
                "authenticated_length",
                "authenticated-length",
            ],
            "settings.authenticatedLength",
        )?,
    ))
}

/// Hysteria2 BBR profile (`settings.bbrProfile`): sing-box
/// inbound/outbound `bbr_profile` (1.14+), enum
/// conservative/standard/aggressive.
fn hy2_bbr_profile(settings: &Value) -> Result<Option<String>, String> {
    let Some(raw) = setting_string(settings, &["bbrProfile", "bbr_profile"])? else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        v @ ("conservative" | "standard" | "aggressive") => Ok(Some(v.to_string())),
        other => Err(format!(
            "Hysteria2 bbrProfile 无效: {other}（支持 conservative/standard/aggressive，留空用默认 standard）"
        )),
    }
}

/// Hysteria2 port-hopping switch interval in seconds
/// (`settings.hopInterval`, number or `30s`/`1m` string).
/// sing-box has no inbound field; it renders on the chain /
/// subscription outbound as `hop_interval`.
fn hy2_hop_interval(settings: &Value) -> Result<Option<i64>, String> {
    setting_duration_secs(
        settings,
        &["hopInterval", "hop_interval", "hop-interval"],
        "Hysteria2 hopInterval",
        1..=3600,
    )
}

/// TUIC native knobs beyond congestion/relay-mode:
/// (auth_timeout secs, heartbeat secs, zero_rtt, udp_over_stream).
/// auth_timeout is inbound-only, udp_over_stream outbound-only;
/// heartbeat/zero_rtt render on both sides.
fn tuic_fields(
    settings: &Value,
) -> Result<(Option<i64>, Option<i64>, Option<bool>, Option<bool>), String> {
    Ok((
        setting_duration_secs(
            settings,
            &["authTimeout", "auth_timeout", "auth-timeout"],
            "TUIC authTimeout",
            1..=3600,
        )?,
        setting_duration_secs(settings, &["heartbeat"], "TUIC heartbeat", 1..=3600)?,
        setting_bool_alias(
            settings,
            &[
                "zeroRtt",
                "zero_rtt",
                "zeroRttHandshake",
                "zero_rtt_handshake",
                "reduceRtt",
                "reduce-rtt",
            ],
            "TUIC zeroRtt",
        )?,
        setting_bool_alias(
            settings,
            &["udpOverStream", "udp_over_stream", "udp-over-stream"],
            "TUIC udpOverStream",
        )?,
    ))
}

/// VMess alterId (`settings.alterId`, alias `aid`): 0 = AEAD,
/// >0 = legacy header protocol. Range-checked; the TLS gate for
/// legacy/plaintext combinations lives in validate_inbound_combo
/// (native) and in the chain renderers (imported targets).
pub(crate) fn vmess_alter_id(settings: &Value) -> Result<i64, String> {
    let aid = setting_i64(settings, &["alterId", "aid"])?.unwrap_or(0);
    if !(0..=65535).contains(&aid) {
        return Err(format!(
            "VMess alterId 无效: {aid}（应在 0-65535 之间，0 为 AEAD，>0 为 legacy）"
        ));
    }
    Ok(aid)
}

/// VMess body cipher (`settings.cipher`, alias `security`):
/// whitelist shared by Xray/sing-box/mihomo. `none`/`zero` are
/// plaintext body modes and are TLS-gated by callers.
pub(crate) fn vmess_cipher(settings: &Value) -> Result<String, String> {
    let raw = setting_string(settings, &["cipher", "security"])?
        .unwrap_or_else(|| "auto".to_string());
    match raw.to_ascii_lowercase().as_str() {
        "auto" => Ok("auto".into()),
        "aes-128-gcm" => Ok("aes-128-gcm".into()),
        "chacha20-poly1305" | "chacha20-ietf-poly1305" => {
            Ok("chacha20-poly1305".into())
        }
        "none" => Ok("none".into()),
        "zero" => Ok("zero".into()),
        other => Err(format!(
            "VMess cipher 无效: {other}（支持 auto/aes-128-gcm/chacha20-poly1305/none/zero，留空默认 auto）"
        )),
    }
}

/// Legacy/plaintext VMess combinations must ride TLS: alterId>0
/// (legacy header) or cipher none/zero (plaintext body) without
/// TLS is an explicit error, never a silently weak/unconnectable
/// inbound or chain hop.
fn validate_vmess_security_combo(
    settings: &Value,
    security_type: &str,
) -> Result<(i64, String), String> {
    let aid = vmess_alter_id(settings)?;
    let cipher = vmess_cipher(settings)?;
    // globalPadding/authenticatedLength are AEAD option flags;
    // the legacy header (alterId>0) has no place to carry them.
    let (global_padding, authenticated_length) = vmess_flags(settings)?;
    if aid > 0 && (global_padding == Some(true) || authenticated_length == Some(true)) {
        return Err(
            "VMess globalPadding/authenticatedLength 仅适用于 AEAD（alterId=0），legacy alterId>0 时请关闭这两个开关"
                .into(),
        );
    }
    if security_type.trim().to_ascii_lowercase() != "tls"
        && (aid > 0 || matches!(cipher.as_str(), "none" | "zero"))
    {
        return Err(format!(
            "VMess alterId={aid} cipher={cipher} 需要 TLS（alterId>0 为 legacy 头、cipher=none/zero 为明文体，无 TLS 时拒绝下发）；请启用 TLS，或改 alterId=0 且 cipher=auto/aes-128-gcm/chacha20-poly1305"
        ));
    }
    Ok((aid, cipher))
}

/// Hysteria2 obfs object to render (inbound + chain), or None.
/// Canonical stored fields: `settings.obfsType`
/// (salamander|gecko) + `settings.obfsPassword`, gecko packet
/// sizes `settings.obfsMinPacketSize`/`obfsMaxPacketSize`
/// (aliases minPacketSize/maxPacketSize and an `obfs` string /
/// `{type,password,min_packet_size,max_packet_size}` object from
/// imported nodes). A password with no type keeps the historical
/// salamander default; a type with no password is an error.
fn hy2_obfs(settings: &Value) -> Result<Option<Value>, String> {
    let obfs_obj = settings.get("obfs").filter(|v| v.is_object());
    let mut ty = setting_string(settings, &["obfsType", "obfs_type"])?;
    if ty.is_none() {
        if let Some(t) = settings.get("obfs").and_then(|v| v.as_str()) {
            if !t.trim().is_empty() {
                ty = Some(t.trim().to_string());
            }
        }
    }
    if ty.is_none() {
        ty = obfs_obj
            .and_then(|o| o.get("type"))
            .and_then(|v| v.as_str())
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
    }
    let mut password = setting_string(settings, &["obfsPassword", "obfs-password"])?;
    if password.is_none() {
        password = obfs_obj
            .and_then(|o| o.get("password"))
            .and_then(|v| v.as_str())
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
    }
    let min_size = setting_i64(
        settings,
        &["obfsMinPacketSize", "minPacketSize", "obfs_min_packet_size"],
    )?
    .or_else(|| {
        obfs_obj
            .and_then(|o| o.get("min_packet_size"))
            .and_then(|v| v.as_i64())
    });
    let max_size = setting_i64(
        settings,
        &["obfsMaxPacketSize", "maxPacketSize", "obfs_max_packet_size"],
    )?
    .or_else(|| {
        obfs_obj
            .and_then(|o| o.get("max_packet_size"))
            .and_then(|v| v.as_i64())
    });
    let ty = match ty.as_deref().map(|t| t.to_ascii_lowercase()).as_deref() {
        None | Some("") => {
            if password.is_some() {
                "salamander".to_string()
            } else if min_size.is_some() || max_size.is_some() {
                return Err(
                    "Hysteria2 obfs 包大小仅 gecko 支持，请先设置 obfsType=gecko 并填写 obfsPassword"
                        .into(),
                );
            } else {
                return Ok(None);
            }
        }
        Some("salamander") => "salamander".to_string(),
        Some("gecko") => "gecko".to_string(),
        Some(other) => {
            return Err(format!(
                "Hysteria2 obfsType 无效: {other}（支持 salamander/gecko，留空且无 obfsPassword 表示不启用）"
            ));
        }
    };
    let Some(password) = password else {
        return Err(format!(
            "Hysteria2 obfsType={ty} 需要填写 obfsPassword（两端必须一致）"
        ));
    };
    if ty != "gecko" && (min_size.is_some() || max_size.is_some()) {
        return Err(
            "Hysteria2 obfs 包大小（obfsMinPacketSize/obfsMaxPacketSize）仅 gecko 支持"
                .into(),
        );
    }
    let mut obj = json!({ "type": ty, "password": password });
    if ty == "gecko" {
        // Kernel defaults are 512/1200; cross-check against them so
        // a lone min above the default max errors at save time.
        let eff_min = min_size.unwrap_or(512);
        let eff_max = max_size.unwrap_or(1200);
        for (label, v) in [
            ("obfsMinPacketSize", eff_min),
            ("obfsMaxPacketSize", eff_max),
        ] {
            if !(1..=65535).contains(&v) {
                return Err(format!("Hysteria2 {label} 应在 1-65535 之间，当前为 {v}"));
            }
        }
        if eff_min > eff_max {
            return Err(format!(
                "Hysteria2 gecko obfsMinPacketSize({eff_min}) 不能大于 obfsMaxPacketSize({eff_max})"
            ));
        }
        if let Some(v) = min_size {
            obj["min_packet_size"] = json!(v);
        }
        if let Some(v) = max_size {
            obj["max_packet_size"] = json!(v);
        }
    }
    Ok(Some(obj))
}

/// Congestion control stored as `settings.congestionControl`
/// (aliases congestion_control/congestion). TUIC accepts
/// cubic/new_reno/bbr (`reno` normalizes to new_reno); naive
/// QUIC accepts bbr/cubic/reno. Empty means the caller default.
fn congestion_control(settings: &Value, protocol: &str) -> Result<Option<String>, String> {
    let Some(raw) =
        setting_string(settings, &["congestionControl", "congestion_control", "congestion"])?
    else {
        return Ok(None);
    };
    let v = raw.to_ascii_lowercase();
    match (protocol, v.as_str()) {
        ("tuic", "cubic") => Ok(Some("cubic".into())),
        ("tuic", "bbr") => Ok(Some("bbr".into())),
        ("tuic", "new_reno" | "reno") => Ok(Some("new_reno".into())),
        ("naive", "bbr" | "cubic" | "reno") => Ok(Some(v)),
        ("tuic", other) => Err(format!(
            "TUIC congestionControl 无效: {other}（支持 cubic/new_reno/bbr）"
        )),
        ("naive", other) => Err(format!(
            "Naive congestionControl 无效: {other}（支持 bbr/cubic/reno）"
        )),
        (_, other) => Err(format!(
            "congestionControl 无效: {other}（TUIC 支持 cubic/new_reno/bbr，Naive 支持 bbr/cubic/reno）"
        )),
    }
}

/// Naive client-side knobs stored on the inbound (chain/subscription
/// consume them; the sing-box naive inbound itself only takes
/// network + quic_congestion_control + users + tls).
fn naive_extra_headers(settings: &Value) -> Result<Option<Value>, String> {
    let value = settings
        .get("extraHeaders")
        .or_else(|| settings.get("extra_headers"));
    Ok(validate_header_map(value, "Naive extraHeaders")?.map(Value::Object))
}

fn naive_insecure_concurrency(settings: &Value) -> Result<Option<i64>, String> {
    let v = setting_i64(settings, &["insecureConcurrency", "insecure_concurrency"])?;
    if let Some(n) = v {
        if !(0..=128).contains(&n) {
            return Err(format!(
                "Naive insecureConcurrency 应在 0-128 之间，当前为 {n}"
            ));
        }
        if n > 0 {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// Bandwidth hint (`settings.up`/`upMbps`/`up_mbps`, down alike)
/// for Hysteria2; 0/absent means unset.
fn bandwidth_mbps(settings: &Value, keys: &[&str], label: &str) -> Result<Option<i64>, String> {
    // Stored as a number (Mbps) or a string with an optional unit
    // (`100`, `100 Mbps`, `1 Gbps`, `512 Kbps` — the form accepts
    // all of these); sing-box renders whole Mbps.
    for key in keys {
        let mbps = match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::Number(n)) => n.as_f64().ok_or_else(|| {
                format!("{label} 必须是数字（Mbps），当前为 {n}")
            })?,
            Some(Value::String(t)) => {
                let t = t.trim().to_ascii_lowercase();
                if t.is_empty() {
                    continue;
                }
                let (num, mult) = if let Some(m) = t.strip_suffix("gbps") {
                    (m.trim(), 1000.0)
                } else if let Some(m) = t.strip_suffix("mbps") {
                    (m.trim(), 1.0)
                } else if let Some(m) = t.strip_suffix("kbps") {
                    (m.trim(), 0.001)
                } else {
                    (t.as_str(), 1.0)
                };
                num.parse::<f64>()
                    .map(|n| n * mult)
                    .map_err(|_| {
                        format!("{label} 必须是数字（Mbps，可带 Mbps/Gbps/Kbps 单位），当前为 {t}")
                    })?
            }
            Some(other) => {
                return Err(format!("{label} 必须是数字（Mbps），当前为 {other}"));
            }
        };
        if mbps == 0.0 {
            return Ok(None);
        }
        let rounded = mbps.round();
        if !(1.0..=1_000_000.0).contains(&rounded) || (mbps - rounded).abs() > 0.001 {
            return Err(format!(
                "{label} 应在 1-1000000 Mbps 之间（0 表示不限制，整数 Mbps），当前为 {mbps}"
            ));
        }
        return Ok(Some(rounded as i64));
    }
    Ok(None)
}

/// Validate a native Hysteria2 `ports`/`mport` hopping value:
/// a single `from-to` range (the agent nft redirect and the
/// firewall hop range are single-range). Returns the range.
fn hy2_ports_range(settings: &Value) -> Result<Option<(u16, u16)>, String> {
    let Some(raw) = setting_string(settings, &["ports", "mport"])? else {
        return Ok(None);
    };
    let ranges: Vec<&str> = raw.split(',').map(str::trim).filter(|r| !r.is_empty()).collect();
    if ranges.len() != 1 {
        return Err(format!(
            "Hysteria2 ports 仅支持单个端口跳跃范围（如 20000-30000），当前为 {raw}"
        ));
    }
    crate::kernel::share::parse_port_hopping(ranges[0])
}

/// Snell obfs mode from stored settings (`settings.obfs` string,
/// aliases obfsMode/obfs-mode; `none`/`off`/empty = disabled).
/// Combination rules (v6 none, v4/v5 http only) are checked by
/// the caller, which knows the version.
fn snell_obfs_mode(settings: &Value) -> Result<Option<String>, String> {
    // An object form is the SS/Hy2 shape, not Snell's.
    if matches!(settings.get("obfs"), Some(Value::Object(_))) {
        return Err("Snell obfs 必须是字符串（http 或留空），当前为对象".into());
    }
    let raw = setting_string(settings, &["obfs", "obfsMode", "obfs-mode"])?;
    match raw.as_deref().map(|t| t.to_ascii_lowercase()).as_deref() {
        None | Some("" | "none" | "off") => Ok(None),
        Some("http") => Ok(Some("http".into())),
        Some("tls") => Ok(Some("tls".into())),
        Some(other) => Err(format!(
            "Snell obfs 无效: {other}（v4/v5 支持 http，v6 不支持 obfs，留空表示不启用）"
        )),
    }
}

fn snell_version_of(settings: &Value) -> Result<i64, String> {
    match settings.get("snellVersion").or_else(|| settings.get("version")) {
        None | Some(Value::Null) => Ok(5),
        Some(v) => {
            let parsed = v.as_i64().or_else(|| {
                v.as_str()
                    .and_then(|t| t.trim().trim_start_matches('v').parse().ok())
            });
            match parsed {
                Some(ver @ (4 | 5 | 6)) => Ok(ver),
                _ => Err(format!("Snell 版本无效: {v}（支持 4/5/6）")),
            }
        }
    }
}

/// Snell server binary major version from the kernel version
/// string; empty/latest keeps the pinned 5.0.1 default.
fn snell_kernel_major(kernel_version: &str) -> i64 {
    let v = kernel_version.trim().trim_start_matches('v');
    if v.is_empty() || v == "latest" {
        return 5;
    }
    v.split('.')
        .next()
        .and_then(|m| m.parse::<i64>().ok())
        .unwrap_or(5)
}

/// Cross-check inbound Snell versions against the node kernel
/// (server binary) version: v6 binary serves only v6, v5 binary
/// serves v4/v5 (same TCP wire), v4 binary serves only v4.
fn validate_snell_kernel_version(
    kernel_version: &str,
    inbounds: &[&InboundRow],
) -> Result<(), String> {
    let major = snell_kernel_major(kernel_version);
    for ib in inbounds {
        let ver = snell_version_of(&ib.settings)
            .map_err(|e| format!("入站 {} {e}", ib.id))?;
        let ok = match major {
            6 => ver == 6,
            5 => matches!(ver, 4 | 5),
            4 => ver == 4,
            _ => false,
        };
        if !ok {
            return Err(format!(
                "入站 {} Snell v{ver} 与节点内核版本 {} 不匹配（v6 内核仅服务 v6 入站，v5 内核服务 v4/v5，v4 内核仅服务 v4）；请调整入站 Snell 版本或内核版本",
                ib.id,
                if kernel_version.trim().is_empty() { "5.0.1（默认）" } else { kernel_version.trim() }
            ));
        }
    }
    Ok(())
}

/// sing-box version at least (major, minor); empty/latest is the
/// current release line and passes. Unparsable versions pass too
/// (the pinned-hash download spec rejects them earlier).
fn singbox_version_at_least(version: &str, major: u64, minor: u64) -> bool {
    let v = version.trim().trim_start_matches('v');
    if v.is_empty() || v == "latest" {
        return true;
    }
    let mut parts = v.split(['.', '-']);
    let (Some(maj), Some(min)) = (
        parts.next().and_then(|p| p.parse::<u64>().ok()),
        parts.next().and_then(|p| p.parse::<u64>().ok()),
    ) else {
        return true;
    };
    (maj, min) >= (major, minor)
}


/// Mieru `settings.portRange` (`9998-9999`): mita listens on the
/// whole range (`portBindings[].portRange`). Single range, span
/// capped like the agent hop range so one inbound cannot claim
/// the node's whole port space.
fn mieru_port_range(settings: &Value) -> Result<Option<(u16, u16)>, String> {
    let Some(raw) = setting_string(settings, &["portRange", "port-range"])? else {
        return Ok(None);
    };
    let mut parts = raw.split(['-', ':']);
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!(
            "Mieru portRange 格式应为 起始-结束（例如 9998-9999），当前为 {raw}"
        ));
    };
    let parse = |v: &str| -> Result<u32, String> {
        v.trim().parse::<u32>().map_err(|_| {
            format!("Mieru portRange 格式应为 起始-结束（例如 9998-9999），当前为 {raw}")
        })
    };
    let (from, to) = (parse(a)?, parse(b)?);
    if from < 1 || to > 65535 || from >= to {
        return Err(format!(
            "Mieru portRange 范围非法: {raw}（需 1 <= 起始 < 结束 <= 65535）"
        ));
    }
    if to - from > 16_384 {
        return Err(format!(
            "Mieru portRange {raw} 过宽（上限 16384 个端口）"
        ));
    }
    Ok(Some((from as u16, to as u16)))
}

/// Mieru `settings.dnsStrategy` mapped to mita `dns.dualStack`.
/// Accepts the official enum names plus hyphenated spellings.
fn mieru_dns_strategy(settings: &Value) -> Result<Option<&'static str>, String> {
    let Some(raw) = setting_string(
        settings,
        &["dnsStrategy", "dns_strategy", "dns-strategy", "dualStack"],
    )?
    else {
        return Ok(None);
    };
    let norm = raw
        .trim()
        .to_ascii_uppercase()
        .replace('-', "_")
        .replace(' ', "_");
    match norm.as_str() {
        "USE_FIRST_IP" | "FIRST" => Ok(Some("USE_FIRST_IP")),
        "PREFER_IPV4" | "PREFER_IP_V4" => Ok(Some("PREFER_IPv4")),
        "PREFER_IPV6" | "PREFER_IP_V6" => Ok(Some("PREFER_IPv6")),
        "ONLY_IPV4" | "ONLY_IP_V4" | "IPV4_ONLY" => Ok(Some("ONLY_IPv4")),
        "ONLY_IPV6" | "ONLY_IP_V6" | "IPV6_ONLY" => Ok(Some("ONLY_IPv6")),
        _ => Err(format!(
            "Mieru dnsStrategy 无效: {raw}（支持 USE_FIRST_IP/PREFER_IPv4/PREFER_IPv6/ONLY_IPv4/ONLY_IPv6，留空用默认）"
        )),
    }
}

/// Mieru listen override (`settings.listen`): a literal IP the
/// mita process binds (`listenIPAddress`). Unspecified addresses
/// mean all interfaces and render as absent.
fn mieru_listen_ip(settings: &Value) -> Result<Option<String>, String> {
    let Some(raw) = setting_string(settings, &["listen", "listenIPAddress"])? else {
        return Ok(None);
    };
    parse_listen_ip(&raw).map_err(|e| format!("Mieru listen {e}"))
}

/// Parse a stored listen value as a literal IP. Empty and the
/// unspecified addresses (`::` / `0.0.0.0`) mean all interfaces
/// (`Ok(None)`); hostnames and host:port forms are explicit
/// errors, never passed into a generated server config.
fn parse_listen_ip(raw: &str) -> Result<Option<String>, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(None);
    }
    let bare = t
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(t);
    match bare.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_unspecified() => Ok(None),
        Ok(ip) => Ok(Some(ip.to_string())),
        Err(_) => Err(format!(
            "不是合法 IP: {raw}（应为监听 IP，如 0.0.0.0、:: 或具体地址，不要带端口）"
        )),
    }
}

/// Validate a Mieru traffic-pattern object (the mita
/// `trafficPattern` JSON form) field by field against the
/// official schema; unknown keys are errors so a typo cannot
/// ride along silently. Returns the canonical object to render.
fn validate_traffic_pattern_object(
    obj: &serde_json::Map<String, Value>,
) -> Result<Value, String> {
    fn int_field(
        obj: &serde_json::Map<String, Value>,
        key: &str,
        range: std::ops::RangeInclusive<i64>,
        label: &str,
    ) -> Result<Option<i64>, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => {
                let n = v
                    .as_i64()
                    .ok_or_else(|| format!("{label}.{key} 必须是整数，当前为 {v}"))?;
                if !range.contains(&n) {
                    return Err(format!(
                        "{label}.{key} 应在 {}-{} 之间，当前为 {n}",
                        range.start(),
                        range.end()
                    ));
                }
                Ok(Some(n))
            }
        }
    }
    fn bool_field(
        obj: &serde_json::Map<String, Value>,
        key: &str,
        label: &str,
    ) -> Result<Option<bool>, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(other) => Err(format!("{label}.{key} 必须是布尔值，当前为 {other}")),
        }
    }
    fn enum_field(
        obj: &serde_json::Map<String, Value>,
        key: &str,
        allowed: &[&str],
        label: &str,
    ) -> Result<Option<String>, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(t)) => {
                let t = t.trim().to_string();
                if allowed.contains(&t.as_str()) {
                    Ok(Some(t))
                } else {
                    Err(format!(
                        "{label}.{key} 无效: {t}（支持 {}）",
                        allowed.join("/")
                    ))
                }
            }
            Some(other) => Err(format!("{label}.{key} 必须是字符串，当前为 {other}")),
        }
    }
    fn sub_object<'a>(
        obj: &'a serde_json::Map<String, Value>,
        key: &str,
        allowed: &[&str],
    ) -> Result<Option<&'a serde_json::Map<String, Value>>, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Object(sub)) => {
                for k in sub.keys() {
                    if !allowed.contains(&k.as_str()) {
                        return Err(format!(
                            "trafficPattern.{key} 含未知字段 {k}（支持 {}）",
                            allowed.join("/")
                        ));
                    }
                }
                Ok(Some(sub))
            }
            Some(other) => Err(format!(
                "trafficPattern.{key} 必须是对象，当前为 {other}"
            )),
        }
    }

    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "seed" | "unlockAll" | "tcpFragment" | "nonce" | "padding" | "lowEntropy"
        ) {
            return Err(format!(
                "trafficPattern 含未知字段 {k}（支持 seed/unlockAll/tcpFragment/nonce/padding/lowEntropy）"
            ));
        }
    }
    let mut out = serde_json::Map::new();
    if let Some(seed) = int_field(obj, "seed", -2_147_483_648..=2_147_483_647, "trafficPattern")? {
        out.insert("seed".into(), json!(seed));
    }
    if let Some(v) = bool_field(obj, "unlockAll", "trafficPattern")? {
        out.insert("unlockAll".into(), json!(v));
    }
    if let Some(sub) = sub_object(
        obj,
        "tcpFragment",
        &["enable", "maxSleepMs", "target", "minLen", "maxLen", "maxFragments"],
    )? {
        let label = "trafficPattern.tcpFragment";
        let mut m = serde_json::Map::new();
        if let Some(v) = bool_field(sub, "enable", label)? {
            m.insert("enable".into(), json!(v));
        }
        if let Some(v) = int_field(sub, "maxSleepMs", 0..=100, label)? {
            m.insert("maxSleepMs".into(), json!(v));
        }
        if let Some(v) = enum_field(
            sub,
            "target",
            &[
                "TCP_FRAGMENT_TARGET_SESSION",
                "TCP_FRAGMENT_TARGET_FIRST_WRITE",
            ],
            label,
        )? {
            m.insert("target".into(), json!(v));
        }
        let min_len = int_field(sub, "minLen", 0..=1024, label)?;
        let max_len = int_field(sub, "maxLen", 0..=1024, label)?;
        if let (Some(a), Some(b)) = (min_len, max_len) {
            if a > 0 && b > 0 && a > b {
                return Err(format!(
                    "{label}.minLen({a}) 不能大于 maxLen({b})"
                ));
            }
        }
        if let Some(v) = min_len {
            m.insert("minLen".into(), json!(v));
        }
        if let Some(v) = max_len {
            m.insert("maxLen".into(), json!(v));
        }
        if let Some(v) = int_field(sub, "maxFragments", 0..=16, label)? {
            if v == 1 {
                return Err(format!(
                    "{label}.maxFragments 应为 0（默认）或 2-16，当前为 1"
                ));
            }
            m.insert("maxFragments".into(), json!(v));
        }
        out.insert("tcpFragment".into(), Value::Object(m));
    }
    if let Some(sub) = sub_object(
        obj,
        "nonce",
        &["type", "applyToAllUDPPacket", "minLen", "maxLen", "customHexStrings"],
    )? {
        let label = "trafficPattern.nonce";
        let mut m = serde_json::Map::new();
        if let Some(v) = enum_field(
            sub,
            "type",
            &[
                "NONCE_TYPE_RANDOM",
                "NONCE_TYPE_PRINTABLE",
                "NONCE_TYPE_PRINTABLE_SUBSET",
                "NONCE_TYPE_FIXED",
            ],
            label,
        )? {
            m.insert("type".into(), json!(v));
        }
        if let Some(v) = bool_field(sub, "applyToAllUDPPacket", label)? {
            m.insert("applyToAllUDPPacket".into(), json!(v));
        }
        let min_len = int_field(sub, "minLen", 0..=12, label)?;
        let max_len = int_field(sub, "maxLen", 0..=12, label)?;
        if let (Some(a), Some(b)) = (min_len, max_len) {
            if a > b {
                return Err(format!("{label}.minLen({a}) 不能大于 maxLen({b})"));
            }
        }
        if let Some(v) = min_len {
            m.insert("minLen".into(), json!(v));
        }
        if let Some(v) = max_len {
            m.insert("maxLen".into(), json!(v));
        }
        match sub.get("customHexStrings") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                if items.len() > 32 {
                    return Err(format!("{label}.customHexStrings 条目过多（上限 32）"));
                }
                let mut list = Vec::new();
                for item in items {
                    let Some(t) = item.as_str() else {
                        return Err(format!(
                            "{label}.customHexStrings 必须是字符串数组，当前含 {item}"
                        ));
                    };
                    let t = t.trim();
                    if t.is_empty()
                        || t.len() % 2 != 0
                        || t.len() > 24
                        || !t.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(format!(
                            "{label}.customHexStrings 条目无效: {t}（须为至多 12 字节的偶数长度十六进制）"
                        ));
                    }
                    list.push(json!(t));
                }
                m.insert("customHexStrings".into(), json!(list));
            }
            Some(other) => {
                return Err(format!(
                    "{label}.customHexStrings 必须是字符串数组，当前为 {other}"
                ));
            }
        }
        out.insert("nonce".into(), Value::Object(m));
    }
    if let Some(sub) = sub_object(
        obj,
        "padding",
        &["maxMiddlePaddingLen", "maxEndPaddingLen"],
    )? {
        let label = "trafficPattern.padding";
        let mut m = serde_json::Map::new();
        for key in ["maxMiddlePaddingLen", "maxEndPaddingLen"] {
            if let Some(v) = int_field(sub, key, 0..=255, label)? {
                m.insert(key.into(), json!(v));
            }
        }
        out.insert("padding".into(), Value::Object(m));
    }
    if let Some(sub) = sub_object(obj, "lowEntropy", &["mode", "maskRotation"])? {
        let label = "trafficPattern.lowEntropy";
        let mut m = serde_json::Map::new();
        if let Some(v) = enum_field(
            sub,
            "mode",
            &[
                "LOW_ENTROPY_MODE_OFF",
                "LOW_ENTROPY_MODE_32",
                "LOW_ENTROPY_MODE_40",
                "LOW_ENTROPY_MODE_48",
                "LOW_ENTROPY_MODE_56",
            ],
            label,
        )? {
            m.insert("mode".into(), json!(v));
        }
        let mut rotations: Vec<String> = vec!["LOW_ENTROPY_MASK_NO_ROTATION".to_string()];
        for n in 1..=15 {
            rotations.push(format!("LOW_ENTROPY_MASK_ROTATE_RIGHT_{n}"));
            rotations.push(format!("LOW_ENTROPY_MASK_ROTATE_LEFT_{n}"));
        }
        let allowed: Vec<&str> = rotations.iter().map(String::as_str).collect();
        if let Some(v) = enum_field(sub, "maskRotation", &allowed, label)? {
            m.insert("maskRotation".into(), json!(v));
        }
        out.insert("lowEntropy".into(), Value::Object(m));
    }
    Ok(Value::Object(out))
}

/// Decode the base64 protobuf form of a Mieru traffic pattern
/// (what `mieru export traffic-pattern`, share links and mihomo
/// carry) into the mita JSON object form. Field numbers follow
/// the official appctl TrafficPattern message; unknown fields or
/// enum values are explicit errors, never silently dropped.
fn decode_traffic_pattern_base64(raw: &str) -> Result<Value, String> {
    let bytes = B64_STANDARD
        .decode(raw)
        .or_else(|_| B64_URL_SAFE.decode(raw))
        .or_else(|_| B64_STANDARD_NO_PAD.decode(raw))
        .or_else(|_| B64_URL_SAFE_NO_PAD.decode(raw))
        .map_err(|_| {
            "Mieru trafficPattern 不是合法的 base64 流量模式串（应为 mieru export traffic-pattern 的输出，或 trafficPattern 对象）"
                .to_string()
        })?;
    if bytes.len() > 8192 {
        return Err("Mieru trafficPattern 过长（上限 8192 字节）".into());
    }

    fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
        let mut value: u64 = 0;
        for i in 0..10 {
            let Some(&b) = buf.get(*pos) else {
                return Err("Mieru trafficPattern protobuf 不完整".into());
            };
            *pos += 1;
            value |= u64::from(b & 0x7f) << (i * 7);
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("Mieru trafficPattern protobuf varint 过长".into())
    }
    fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
        let len = read_varint(buf, pos)? as usize;
        let end = pos
            .checked_add(len)
            .filter(|e| *e <= buf.len())
            .ok_or_else(|| "Mieru trafficPattern protobuf 不完整".to_string())?;
        let out = &buf[*pos..end];
        *pos = end;
        Ok(out)
    }
    // One message level as (field, wire_type, varint|bytes).
    fn fields(buf: &[u8]) -> Result<Vec<(u64, u64, u64, Vec<u8>)>, String> {
        let mut pos = 0usize;
        let mut out = Vec::new();
        while pos < buf.len() {
            let tag = read_varint(buf, &mut pos)?;
            let (field, wire) = (tag >> 3, tag & 7);
            if field == 0 {
                return Err("Mieru trafficPattern protobuf 字段号为 0".into());
            }
            match wire {
                0 => out.push((field, wire, read_varint(buf, &mut pos)?, Vec::new())),
                2 => out.push((field, wire, 0, read_bytes(buf, &mut pos)?.to_vec())),
                _ => {
                    return Err(format!(
                        "Mieru trafficPattern protobuf 含不支持的 wire type {wire}"
                    ));
                }
            }
        }
        Ok(out)
    }
    fn as_i32(v: u64) -> i64 {
        i64::from(v as u32 as i32)
    }
    fn enum_name<'a>(
        v: u64,
        table: &[(u64, &'a str)],
        what: &str,
    ) -> Result<&'a str, String> {
        table
            .iter()
            .find(|(n, _)| *n == v)
            .map(|(_, name)| *name)
            .ok_or_else(|| format!("Mieru trafficPattern {what} 枚举值未知: {v}"))
    }

    let mut obj = serde_json::Map::new();
    for (field, wire, varint, bytes) in fields(&bytes)? {
        match (field, wire) {
            (1, 0) => {
                obj.insert("seed".into(), json!(as_i32(varint)));
            }
            (2, 0) => {
                obj.insert("unlockAll".into(), json!(varint != 0));
            }
            (3, 2) => {
                let mut m = serde_json::Map::new();
                for (f, w, v, _) in fields(&bytes)? {
                    match (f, w) {
                        (1, 0) => {
                            m.insert("enable".into(), json!(v != 0));
                        }
                        (2, 0) => {
                            m.insert("maxSleepMs".into(), json!(as_i32(v)));
                        }
                        (3, 0) => {
                            m.insert(
                                "target".into(),
                                json!(enum_name(
                                    v,
                                    &[
                                        (0, "TCP_FRAGMENT_TARGET_SESSION"),
                                        (1, "TCP_FRAGMENT_TARGET_FIRST_WRITE"),
                                    ],
                                    "tcpFragment.target",
                                )?),
                            );
                        }
                        (4, 0) => {
                            m.insert("minLen".into(), json!(as_i32(v)));
                        }
                        (5, 0) => {
                            m.insert("maxLen".into(), json!(as_i32(v)));
                        }
                        (6, 0) => {
                            m.insert("maxFragments".into(), json!(as_i32(v)));
                        }
                        _ => {
                            return Err(format!(
                                "Mieru trafficPattern tcpFragment 含未知字段 {f}"
                            ));
                        }
                    }
                }
                obj.insert("tcpFragment".into(), Value::Object(m));
            }
            (4, 2) => {
                let mut m = serde_json::Map::new();
                let mut custom: Vec<Value> = Vec::new();
                for (f, w, v, b) in fields(&bytes)? {
                    match (f, w) {
                        (1, 0) => {
                            m.insert(
                                "type".into(),
                                json!(enum_name(
                                    v,
                                    &[
                                        (0, "NONCE_TYPE_RANDOM"),
                                        (1, "NONCE_TYPE_PRINTABLE"),
                                        (2, "NONCE_TYPE_PRINTABLE_SUBSET"),
                                        (3, "NONCE_TYPE_FIXED"),
                                    ],
                                    "nonce.type",
                                )?),
                            );
                        }
                        (2, 0) => {
                            m.insert("applyToAllUDPPacket".into(), json!(v != 0));
                        }
                        (3, 0) => {
                            m.insert("minLen".into(), json!(as_i32(v)));
                        }
                        (4, 0) => {
                            m.insert("maxLen".into(), json!(as_i32(v)));
                        }
                        (5, 2) => {
                            let t = String::from_utf8(b).map_err(|_| {
                                "Mieru trafficPattern nonce.customHexStrings 不是 UTF-8"
                                    .to_string()
                            })?;
                            custom.push(json!(t));
                        }
                        _ => {
                            return Err(format!(
                                "Mieru trafficPattern nonce 含未知字段 {f}"
                            ));
                        }
                    }
                }
                if !custom.is_empty() {
                    m.insert("customHexStrings".into(), json!(custom));
                }
                obj.insert("nonce".into(), Value::Object(m));
            }
            (5, 2) => {
                let mut m = serde_json::Map::new();
                for (f, w, v, _) in fields(&bytes)? {
                    match (f, w) {
                        (1, 0) => {
                            m.insert("maxMiddlePaddingLen".into(), json!(as_i32(v)));
                        }
                        (2, 0) => {
                            m.insert("maxEndPaddingLen".into(), json!(as_i32(v)));
                        }
                        _ => {
                            return Err(format!(
                                "Mieru trafficPattern padding 含未知字段 {f}"
                            ));
                        }
                    }
                }
                obj.insert("padding".into(), Value::Object(m));
            }
            (6, 2) => {
                let mut m = serde_json::Map::new();
                for (f, w, v, _) in fields(&bytes)? {
                    match (f, w) {
                        (1, 0) => {
                            m.insert(
                                "mode".into(),
                                json!(enum_name(
                                    v,
                                    &[
                                        (0, "LOW_ENTROPY_MODE_OFF"),
                                        (1, "LOW_ENTROPY_MODE_32"),
                                        (2, "LOW_ENTROPY_MODE_40"),
                                        (3, "LOW_ENTROPY_MODE_48"),
                                        (4, "LOW_ENTROPY_MODE_56"),
                                    ],
                                    "lowEntropy.mode",
                                )?),
                            );
                        }
                        (2, 0) => {
                            let name = match v {
                                0 => "LOW_ENTROPY_MASK_NO_ROTATION".to_string(),
                                1..=15 => format!("LOW_ENTROPY_MASK_ROTATE_RIGHT_{v}"),
                                16 | 32 | 48 | 64 | 80 | 96 | 112 | 128 | 144 | 160
                                | 176 | 192 | 208 | 224 | 240 => {
                                    format!(
                                        "LOW_ENTROPY_MASK_ROTATE_LEFT_{}",
                                        v / 16
                                    )
                                }
                                other => {
                                    return Err(format!(
                                        "Mieru trafficPattern lowEntropy.maskRotation 枚举值未知: {other}"
                                    ));
                                }
                            };
                            m.insert("maskRotation".into(), json!(name));
                        }
                        _ => {
                            return Err(format!(
                                "Mieru trafficPattern lowEntropy 含未知字段 {f}"
                            ));
                        }
                    }
                }
                obj.insert("lowEntropy".into(), Value::Object(m));
            }
            _ => {
                return Err(format!(
                    "Mieru trafficPattern 含未知字段 {field}（面板版本可能不支持该模式串）"
                ));
            }
        }
    }
    // Range/enum validation shared with the object form.
    validate_traffic_pattern_object(&obj)
}

/// Mieru `settings.trafficPattern` as the mita object to render:
/// the stored form is the base64 pattern string (share/subscription
/// form) or, from API/import, the official object form.
fn mieru_traffic_pattern(settings: &Value) -> Result<Option<Value>, String> {
    for key in ["trafficPattern", "traffic-pattern"] {
        match settings.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let t = t.trim();
                if t.is_empty() {
                    continue;
                }
                return decode_traffic_pattern_base64(t).map(Some);
            }
            Some(Value::Object(obj)) => {
                if obj.is_empty() {
                    continue;
                }
                return validate_traffic_pattern_object(obj).map(Some);
            }
            Some(other) => {
                return Err(format!(
                    "settings.trafficPattern 必须是 base64 模式串或对象，当前为 {other}"
                ));
            }
        }
    }
    Ok(None)
}

/// Snell v6 `dns-ip-preference` from `settings.dnsIpPreference`
/// (aliases dns-ip-preference/dns_ip_preference); unset renders
/// the historical `default`.
fn snell_dns_ip_preference(settings: &Value) -> Result<Option<&'static str>, String> {
    let Some(raw) = setting_string(
        settings,
        &["dnsIpPreference", "dns-ip-preference", "dns_ip_preference"],
    )?
    else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        "default" => Ok(Some("default")),
        "prefer-ipv4" => Ok(Some("prefer-ipv4")),
        "prefer-ipv6" => Ok(Some("prefer-ipv6")),
        "ipv4-only" => Ok(Some("ipv4-only")),
        "ipv6-only" => Ok(Some("ipv6-only")),
        other => Err(format!(
            "Snell dnsIpPreference 无效: {other}（支持 default/prefer-ipv4/prefer-ipv6/ipv4-only/ipv6-only，v6 专用）"
        )),
    }
}

/// One inbound's port occupancy for the save-time overlap check:
/// (from, to, tcp, udp, label). The main port, the Hysteria2
/// hopping range (UDP redirect) and the Mieru portRange (mita
/// listens on the whole range) all claim node ports.
pub(crate) struct PortOccupancy {
    pub from: u16,
    pub to: u16,
    pub tcp: bool,
    pub udp: bool,
    pub label: String,
}

pub(crate) fn inbound_port_occupancy(
    protocol: &str,
    port: i64,
    mux_port: i64,
    transport: &Value,
    settings: &Value,
) -> Result<Vec<PortOccupancy>, String> {
    let proto = protocol.trim().to_ascii_lowercase();
    let udp_on = setting_bool_or(settings, "udp", true);
    let (tcp, udp) = match proto.as_str() {
        "hysteria2" | "tuic" | "wireguard" => (false, true),
        "naive" => (true, setting_bool_or(settings, "quic", false)),
        "mieru" => {
            let net = transport
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .trim()
                .to_ascii_lowercase();
            if net == "udp" {
                (false, true)
            } else {
                (true, false)
            }
        }
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "snell" => {
            (true, udp_on)
        }
        _ => (true, false),
    };
    let mut out = Vec::new();
    if (1..=65535).contains(&port) {
        out.push(PortOccupancy {
            from: port as u16,
            to: port as u16,
            tcp,
            udp,
            label: format!("端口 {port}"),
        });
    }
    // Behind the SNI mux the inbound itself listens on the
    // loopback mux target port; that port is claimed too.
    if (1..=65535).contains(&mux_port) && mux_port != port {
        out.push(PortOccupancy {
            from: mux_port as u16,
            to: mux_port as u16,
            tcp: true,
            udp: false,
            label: format!("mux 后端端口 {mux_port}"),
        });
    }
    if proto == "hysteria2" {
        let range = match settings_port_hopping(settings)? {
            Some(r) => Some(r),
            None => hy2_ports_range(settings)?,
        };
        if let Some((from, to)) = range {
            out.push(PortOccupancy {
                from,
                to,
                tcp: false,
                udp: true,
                label: format!("端口跳跃范围 {from}-{to}"),
            });
        }
    }
    if proto == "mieru" {
        if let Some((from, to)) = mieru_port_range(settings)? {
            out.push(PortOccupancy {
                from,
                to,
                tcp,
                udp,
                label: format!("Mieru 端口范围 {from}-{to}"),
            });
        }
    }
    Ok(out)
}

/// Save-time same-node port overlap check. `candidate` and each
/// entry of `others` are (id, name, enabled, mux_port, occupancy);
/// only enabled-vs-enabled pairs can collide at runtime, and two
/// mux-backed inbounds legitimately share the public mux port.
/// TCP and UDP claims on the same number do not collide.
#[allow(clippy::type_complexity)]
pub(crate) fn check_port_overlap(
    candidate: (i64, &str, bool, i64, &[PortOccupancy]),
    others: &[(i64, String, bool, i64, Vec<PortOccupancy>)],
) -> Result<(), String> {
    let (cand_id, _cand_name, cand_enabled, cand_mux, cand_occ) = candidate;
    if !cand_enabled {
        return Ok(());
    }
    for (id, name, enabled, mux_port, occ) in others {
        if !enabled || *id == cand_id {
            continue;
        }
        for a in cand_occ {
            for b in occ {
                let networks_collide = (a.tcp && b.tcp) || (a.udp && b.udp);
                if !networks_collide || a.from > b.to || b.from > a.to {
                    continue;
                }
                // Both behind the SNI mux: the shared public port
                // is the mux listener, not a collision. Their
                // loopback backend ports still check above/below
                // as separate occupancy entries.
                let shared_mux_port = cand_mux > 0
                    && *mux_port > 0
                    && a.from == a.to
                    && b.from == b.to
                    && a.from == b.from
                    && a.label.starts_with("端口 ")
                    && b.label.starts_with("端口 ");
                if shared_mux_port {
                    continue;
                }
                return Err(format!(
                    "端口冲突：本入站{}与同节点入站 {id}（{name}）的{}重叠，请调整端口或端口范围",
                    a.label, b.label
                ));
            }
        }
    }
    Ok(())
}

/// WireGuard stored fields beyond the key pair (frontend
/// camelCase): `address`/`localAddress` (CIDR string, comma list,
/// or array), `mtu`, `preSharedKey`, `reserved` (3 bytes as
/// array / "a,b,c" / base64), `persistentKeepalive` seconds,
/// `allowedIps`, optional peer `peerAddress`/`peerPort`.
fn wg_string_list(settings: &Value, keys: &[&str]) -> Result<Option<Vec<String>>, String> {
    for key in keys {
        match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let items: Vec<String> = t
                    .split(',')
                    .map(|x| x.trim().trim_matches(['[', ']']).to_string())
                    .filter(|x| !x.is_empty())
                    .collect();
                if !items.is_empty() {
                    return Ok(Some(items));
                }
            }
            Some(Value::Array(items)) => {
                let mut out = Vec::new();
                for item in items {
                    let Some(t) = item.as_str() else {
                        return Err(format!("settings.{key} 必须是字符串数组"));
                    };
                    if !t.trim().is_empty() {
                        out.push(t.trim().trim_matches(['[', ']']).to_string());
                    }
                }
                if !out.is_empty() {
                    return Ok(Some(out));
                }
            }
            Some(other) => {
                return Err(format!(
                    "settings.{key} 必须是字符串或字符串数组，当前为 {other}"
                ));
            }
        }
    }
    Ok(None)
}

fn wg_reserved(settings: &Value) -> Result<Option<Vec<i64>>, String> {
    match settings.get("reserved") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let Some(n) = item.as_i64() else {
                    return Err("WireGuard reserved 必须是 3 个 0-255 整数".into());
                };
                out.push(n);
            }
            if out.len() != 3 || out.iter().any(|n| !(0..=255).contains(n)) {
                return Err("WireGuard reserved 必须是 3 个 0-255 整数".into());
            }
            Ok(Some(out))
        }
        Some(Value::String(t)) => {
            let t = t.trim();
            if t.is_empty() {
                return Ok(None);
            }
            if t.contains(',') {
                let parts: Vec<&str> = t.split(',').map(str::trim).collect();
                let mut out = Vec::new();
                for part in parts {
                    out.push(
                        part.parse::<i64>()
                            .map_err(|_| "WireGuard reserved 必须是 3 个 0-255 整数".to_string())?,
                    );
                }
                if out.len() != 3 || out.iter().any(|n| !(0..=255).contains(n)) {
                    return Err("WireGuard reserved 必须是 3 个 0-255 整数".into());
                }
                return Ok(Some(out));
            }
            let decoded = B64_STANDARD
                .decode(t)
                .or_else(|_| B64_URL_SAFE.decode(t))
                .map_err(|_| "WireGuard reserved 不是合法的逗号字节或 base64".to_string())?;
            if decoded.len() != 3 {
                return Err("WireGuard reserved 必须是 3 字节".into());
            }
            Ok(Some(decoded.iter().map(|b| *b as i64).collect()))
        }
        Some(other) => Err(format!(
            "settings.reserved 必须是 3 字节数组/逗号字符串/base64，当前为 {other}"
        )),
    }
}

fn validate_wireguard_settings(settings: &Value) -> Result<(), String> {
    if let Some(addrs) = wg_string_list(settings, &["address", "localAddress", "addresses"])? {
        for addr in &addrs {
            if normalize_cidr(addr).is_none() {
                return Err(format!(
                    "WireGuard address 无效: {addr}（应为 CIDR，如 10.0.0.1/32）"
                ));
            }
        }
    }
    if let Some(allowed) = wg_string_list(settings, &["allowedIps", "allowedIPs", "allowed_ips"])? {
        for cidr in &allowed {
            if normalize_cidr(cidr).is_none() {
                return Err(format!("WireGuard allowedIps 无效: {cidr}（应为 CIDR）"));
            }
        }
    }
    if let Some(mtu) = setting_i64(settings, &["mtu"])? {
        if mtu != 0 && !(576..=9000).contains(&mtu) {
            return Err(format!("WireGuard mtu 应在 576-9000 之间，当前为 {mtu}"));
        }
    }
    if let Some(psk) =
        setting_string(settings, &["preSharedKey", "presharedKey", "peerPreSharedKey"])?
    {
        let decoded = B64_STANDARD
            .decode(psk.trim())
            .or_else(|_| B64_URL_SAFE.decode(psk.trim()));
        match decoded {
            Ok(bytes) if bytes.len() == 32 => {}
            _ => {
                return Err(
                    "WireGuard preSharedKey 无效（须为 base64 编码的 32 字节密钥）".into(),
                );
            }
        }
    }
    wg_reserved(settings)?;
    if let Some(keepalive) = setting_i64(
        settings,
        &["persistentKeepalive", "persistentKeepaliveInterval", "keepalive"],
    )? {
        if !(0..=3600).contains(&keepalive) {
            return Err(format!(
                "WireGuard persistentKeepalive 应在 0-3600 秒之间，当前为 {keepalive}"
            ));
        }
    }
    // Client DNS servers (`settings.dns`, comma list or array of
    // IPs): neither the Xray WireGuard inbound nor the sing-box
    // endpoint has a DNS field, so this is validated and stored
    // for subscription/client rendering, never written inbound.
    if let Some(dns) = wg_string_list(settings, &["dns", "dnsServers"])? {
        if dns.len() > 8 {
            return Err("WireGuard dns 条目过多（上限 8）".into());
        }
        for server in &dns {
            if server.parse::<std::net::IpAddr>().is_err() {
                return Err(format!(
                    "WireGuard dns 无效: {server}（应为 DNS 服务器 IP，如 1.1.1.1）"
                ));
            }
        }
    }
    if let Some(port) = setting_i64(settings, &["peerPort"])? {
        if port != 0 && !(1..=65535).contains(&port) {
            return Err(format!("WireGuard peerPort 无效: {port}"));
        }
    }
    if let Some(host) = setting_string(settings, &["peerAddress"])? {
        if host.contains(|c: char| {
            c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | '_')
        }) {
            return Err(format!("WireGuard peerAddress 不是合法主机名/IP: {host}"));
        }
    }
    Ok(())
}

/// Canonical WireGuard endpoint/inbound pieces from settings,
/// with the historical defaults (tunnel address 10.0.0.1/32 +
/// fd00::1/128, peer allowed 0.0.0.0/0 + ::/0) when unset.
struct WgFields {
    address: Vec<String>,
    mtu: Option<i64>,
    pre_shared_key: Option<String>,
    reserved: Option<Vec<i64>>,
    keepalive: Option<i64>,
    allowed_ips: Vec<String>,
    #[allow(dead_code)]
    dns: Vec<String>,
    peer_address: Option<String>,
    peer_port: Option<i64>,
}

fn wg_fields(settings: &Value) -> Result<WgFields, String> {
    validate_wireguard_settings(settings)?;
    // Normalize to CIDR form (`10.0.0.1` -> `10.0.0.1/32`) so
    // both kernels see the same prefix semantics.
    let normalize_list = |items: Vec<String>| -> Vec<String> {
        items
            .iter()
            .map(|a| normalize_cidr(a).unwrap_or_else(|| a.clone()))
            .collect()
    };
    Ok(WgFields {
        address: normalize_list(
            wg_string_list(settings, &["address", "localAddress", "addresses"])?
                .unwrap_or_else(|| vec!["10.0.0.1/32".into(), "fd00::1/128".into()]),
        ),
        mtu: setting_i64(settings, &["mtu"])?.filter(|v| *v > 0),
        pre_shared_key: setting_string(
            settings,
            &["preSharedKey", "presharedKey", "peerPreSharedKey"],
        )?,
        reserved: wg_reserved(settings)?,
        keepalive: setting_i64(
            settings,
            &["persistentKeepalive", "persistentKeepaliveInterval", "keepalive"],
        )?
        .filter(|v| *v > 0),
        allowed_ips: normalize_list(
            wg_string_list(settings, &["allowedIps", "allowedIPs", "allowed_ips"])?
                .unwrap_or_else(|| vec!["0.0.0.0/0".into(), "::/0".into()]),
        ),
        dns: wg_string_list(settings, &["dns", "dnsServers"])?.unwrap_or_default(),
        peer_address: setting_string(settings, &["peerAddress"])?,
        peer_port: setting_i64(settings, &["peerPort"])?.filter(|v| *v > 0),
    })
}


/// One Reality shortId: empty is legal (matches any), otherwise
/// even-length hex, at most 16 chars (8 bytes).
pub(crate) fn validate_reality_short_id(raw: &str) -> Result<(), String> {
    let sid = raw.trim();
    if sid.is_empty() {
        return Ok(());
    }
    if sid.len() > 16 || sid.len() % 2 != 0 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "Reality shortId 无效: {sid}（须为偶数长度、至多 16 位的十六进制）"
        ));
    }
    Ok(())
}

/// ShadowTLS parameters from `security`: version (default 3),
/// handshake host (default: SNI, then www.microsoft.com) and
/// handshake port (default 443). Values are validated in
/// validate_inbound_combo; unparsable stored values fall back to the
/// defaults here only for imported rows that never passed it.
pub(crate) fn shadowtls_params(security: &Value) -> (i64, String, i64) {
    let version = security
        .get("shadowTlsVersion")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        })
        .filter(|v| (1..=3).contains(v))
        .unwrap_or(3);
    let host = sec_str(security, &["shadowTlsHandshakeHost"]).trim();
    let host = if !host.is_empty() {
        host.to_string()
    } else {
        let sni = resolve_sni(security).trim();
        if sni.is_empty() {
            "www.microsoft.com".to_string()
        } else {
            sni.to_string()
        }
    };
    let port = security
        .get("shadowTlsHandshakePort")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        })
        .filter(|p| (1..=65535).contains(p))
        .unwrap_or(443);
    (version, host, port)
}

pub(crate) fn ensure_inbound_credentials(
    protocol: &str,
    settings: &mut Value,
    security: &mut Value,
    existing_security: Option<&Value>,
) -> bool {
    let mut changed = false;
    if !settings.is_object() {
        *settings = json!({});
        changed = true;
    }
    if !security.is_object() {
        *security = json!({});
        changed = true;
    }

    let proto = protocol.trim().to_ascii_lowercase();
    if matches!(proto.as_str(), "vless" | "vmess" | "tuic") {
        let missing = settings
            .get("uuid")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if missing {
            settings["uuid"] = json!(Uuid::new_v4().to_string());
            changed = true;
        }
    }
    // Naive/Mieru included: the rendered users are always the
    // subscription/admin credentials (clients_for), never
    // settings.username/password — those stored fields are dead
    // for native inbounds and are neither required nor read.
    // A settings.password is still ensured so every password
    // protocol has one stored credential shape.
    if matches!(
        proto.as_str(),
        "tuic" | "trojan" | "hysteria2" | "anytls" | "snell" | "mieru" | "naive"
    ) {
        let missing = settings
            .get("password")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if missing {
            settings["password"] = json!(Uuid::new_v4().simple().to_string());
            changed = true;
        }
    }
    if proto == "shadowsocks" {
        // Present-but-non-string method/password survive ensure so
        // validation rejects them instead of a silent default/re-key.
        let malformed: Vec<(&str, Value)> = ["method", "password"]
            .iter()
            .filter_map(|k| {
                settings
                    .get(*k)
                    .filter(|v| !v.is_null() && !v.is_string())
                    .map(|v| (*k, v.clone()))
            })
            .collect();
        let cur_method = settings
            .get("method")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        // Missing method defaults to the one panel-wide default; a
        // known alias is stored canonically; an unknown method is
        // kept verbatim so validate_inbound_combo can reject it by
        // name instead of ensure silently swapping the cipher.
        let method = match cur_method {
            Some(raw) => normalize_ss_method(&raw)
                .map(ToString::to_string)
                .unwrap_or(raw),
            None => {
                changed = true;
                SS_DEFAULT_METHOD.to_string()
            }
        };
        if settings.get("method").and_then(|v| v.as_str()) != Some(method.as_str()) {
            changed = true;
        }
        settings["method"] = json!(&method);
        let pwd = settings
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if pwd.trim().is_empty() {
            settings["password"] = json!(generate_ss2022_password(&method));
            changed = true;
        } else if let Ok(normalized) = normalize_ss2022_server_psk(&method, &pwd) {
            // Base64URL serverPSK -> standard base64, same key bytes.
            // An invalid/dual-segment PSK is left untouched here:
            // validate_inbound_combo rejects it explicitly rather
            // than ensure silently re-keying the inbound (which
            // would break every issued client without a word).
            if normalized != pwd {
                settings["password"] = json!(normalized);
                changed = true;
            }
        }
        for (key, value) in malformed {
            settings[key] = value;
        }
    }
    if proto == "wireguard" {
        let cur_priv = settings
            .get("privateKey")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if cur_priv.is_empty() {
            let (sk, pk) = generate_wireguard_keypair();
            settings["privateKey"] = json!(sk);
            settings["publicKey"] = json!(pk);
            changed = true;
        } else if settings
            .get("publicKey")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            if let Ok(pk) = derive_wireguard_public_key(&cur_priv) {
                settings["publicKey"] = json!(pk);
                changed = true;
            }
        }
        let cur_peer_priv = settings
            .get("peerPrivateKey")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if cur_peer_priv.is_empty() {
            let (sk, pk) = generate_wireguard_keypair();
            settings["peerPrivateKey"] = json!(sk);
            settings["peerPublicKey"] = json!(pk);
            changed = true;
        } else if settings
            .get("peerPublicKey")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            if let Ok(pk) = derive_wireguard_public_key(&cur_peer_priv) {
                settings["peerPublicKey"] = json!(pk);
                changed = true;
            }
        }
    }

    let sec_type = security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if sec_type == "reality" {
        // A present-but-malformed privateKey/shortIds (non-string,
        // non-array, non-string items) must survive ensure untouched
        // so validate_inbound_combo can reject it; filling from the
        // existing row here would silently keep the old key pair
        // while the admin believes they saved a new one.
        let priv_malformed = ["realityPrivateKey", "privateKey"].iter().any(|k| {
            matches!(security.get(*k), Some(v) if !v.is_null() && !v.is_string())
        });
        let incoming_priv = sec_str(security, &["realityPrivateKey", "privateKey"]).to_string();
        if priv_malformed {
            // Leave as-is for validation to reject.
        } else if incoming_priv.is_empty() {
            let existing_priv = existing_security
                .map(|e| sec_str(e, &["realityPrivateKey", "privateKey"]).to_string())
                .unwrap_or_default();
            if !existing_priv.is_empty() {
                security["realityPrivateKey"] = json!(&existing_priv);
                if let Ok(pk) = derive_reality_public_key(&existing_priv) {
                    security["realityPublicKey"] = json!(pk);
                } else if let Some(ex) = existing_security {
                    let old_pub = sec_str(ex, &["realityPublicKey", "publicKey"]);
                    if !old_pub.is_empty() {
                        security["realityPublicKey"] = json!(old_pub);
                    }
                }
            } else {
                let (sk, pk) = generate_reality_keypair();
                security["realityPrivateKey"] = json!(sk);
                security["realityPublicKey"] = json!(pk);
            }
            changed = true;
        } else if let Ok(derived_pk) = derive_reality_public_key(&incoming_priv) {
            let cur_pub = sec_str(security, &["realityPublicKey", "publicKey"]);
            if cur_pub != derived_pk {
                security["realityPublicKey"] = json!(derived_pk);
                changed = true;
            }
        } else {
            // Invalid privateKey: never keep the previous publicKey
            // paired with it (share links would advertise a pbk the
            // server cannot prove). Validation rejects the save;
            // clearing here keeps even a bypassed save from shipping
            // a mismatched pair.
            if let Some(obj) = security.as_object_mut() {
                if obj.remove("realityPublicKey").is_some()
                    | obj.remove("publicKey").is_some()
                {
                    changed = true;
                }
            }
        }

        let short_ids_malformed = ["realityShortIds", "shortIds"].iter().any(|k| {
            match security.get(*k) {
                None | Some(Value::Null) => false,
                Some(Value::Array(items)) => {
                    items.iter().any(|i| !i.is_string())
                }
                Some(_) => true,
            }
        });
        let has_short_ids = short_ids_malformed
            || sec_str_array(security, &["realityShortIds", "shortIds"]).is_some();
        if !has_short_ids {
            if let Some(ex_sids) =
                existing_security.and_then(|e| sec_str_array(e, &["realityShortIds", "shortIds"]))
            {
                security["realityShortIds"] = json!(ex_sids);
            } else {
                security["realityShortIds"] = json!([generate_reality_short_id()]);
            }
            changed = true;
        }
    } else if sec_type == "shadowtls" {
        let cur_pwd = sec_str(security, &["shadowTlsPassword"]).to_string();
        if cur_pwd.is_empty() {
            let existing_pwd = existing_security
                .map(|e| sec_str(e, &["shadowTlsPassword"]).to_string())
                .unwrap_or_default();
            let pwd = if existing_pwd.is_empty() {
                Uuid::new_v4().simple().to_string()
            } else {
                existing_pwd
            };
            security["shadowTlsPassword"] = json!(pwd);
            changed = true;
        }
    }

    changed
}

#[derive(Debug, Clone)]
pub struct InboundRow {
    pub id: i64,
    pub kernel_id: i64,
    pub node_id: i64,
    pub name: String,
    pub protocol: String,
    pub listen: String,
    pub port: i64,
    pub transport: Value,
    pub security: Value,
    pub settings: Value,
    pub extra: Value,
    pub mux_port: i64,
    pub accept_proxy_protocol: bool,
    pub relay_whitelist: bool,
    pub whitelist_extra: String,
    pub enabled: bool,
    pub rate_up_mbps: i32,
    pub rate_down_mbps: i32,
    pub outbound_id: i64,
    pub split_rules: Value,
    pub default_block: bool,
    pub outbound_ip_strategy: String,
}

/// Normalize protocol/security/transport type casing at load time.
/// Validation lowercases before checking, so a stored "TLS"/"VLESS"
/// (backup import, manual DB edit, older frontend) passed validation
/// but renderers matching exact lowercase silently emitted plaintext.
pub(crate) fn normalize_type_fields(protocol: &str, transport: &mut Value, security: &mut Value) -> String {
    for v in [transport, security] {
        if let Some(t) = v.get_mut("type").and_then(|t| t.as_str().map(|x| x.to_string())) {
            v["type"] = json!(t.trim().to_ascii_lowercase());
        }
        if let Some(cm) = v
            .get_mut("certMode")
            .and_then(|t| t.as_str().map(|x| x.to_string()))
        {
            v["certMode"] = json!(cm.trim().to_ascii_lowercase());
        }
    }
    protocol.trim().to_ascii_lowercase()
}

pub fn load_kernel_inbounds(conn: &Connection, kernel_id: i64) -> Vec<InboundRow> {
    let mut stmt = match conn.prepare(
        "SELECT id, kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, mux_port, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, rate_up_mbps, rate_down_mbps, outbound_id, split_rules, default_block, outbound_ip_strategy
         FROM node_inbound WHERE kernel_id = ?1 AND source_id = 0 AND COALESCE(external, 0) = 0 ORDER BY inx ASC, id ASC",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(params![kernel_id], |r| {
        let mut transport: Value =
            serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_else(|_| json!({}));
        let mut security: Value =
            serde_json::from_str(&r.get::<_, String>(8)?).unwrap_or_else(|_| json!({}));
        let protocol = normalize_type_fields(&r.get::<_, String>(4)?, &mut transport, &mut security);
        Ok(InboundRow {
            id: r.get(0)?,
            kernel_id: r.get(1)?,
            node_id: r.get(2)?,
            name: r.get(3)?,
            protocol,
            listen: r.get(5)?,
            port: r.get(6)?,
            transport,
            security,
            settings: serde_json::from_str(&r.get::<_, String>(9)?).unwrap_or_else(|_| json!({})),
            extra: normalize_extra(
                &serde_json::from_str(&r.get::<_, String>(10)?).unwrap_or_else(|_| json!({})),
            ),
            mux_port: r.get(11)?,
            accept_proxy_protocol: r.get::<_, i32>(12)? != 0,
            relay_whitelist: r.get::<_, i32>(13)? != 0,
            whitelist_extra: r.get(14)?,
            enabled: r.get::<_, i32>(15)? != 0,
            rate_up_mbps: r.get(16)?,
            rate_down_mbps: r.get(17)?,
            outbound_id: r.get(18)?,
            split_rules: serde_json::from_str(&r.get::<_, String>(19)?).unwrap_or_else(|_| json!([])),
            default_block: r.get::<_, i32>(20)? != 0,
            outbound_ip_strategy: r.get(21)?,
        })
    })
    .ok()
    .map(|it| it.flatten().collect())
    .unwrap_or_default()
}


/// One independently revocable client credential rendered into an inbound.
/// `subscription_id == 0` is the panel admin direct-share client, `-1` is
/// the global subscription token client. The inbound's own settings
/// credential is never rendered as a client for multi-user protocols: it
/// was previously distributed to every subscription and cannot be revoked.
#[derive(Debug, Clone)]
pub struct ClientCred {
    pub subscription_id: i64,
    pub uuid: String,
    pub password: String,
}

impl ClientCred {
    pub fn label(&self) -> String {
        match self.subscription_id {
            0 => "admin".to_string(),
            -1 => "global".to_string(),
            id => format!("sub-{id}"),
        }
    }
}

fn ensure_client_credential(conn: &Connection, prefix: &str) -> ClientCred {
    let uuid_key = format!("{prefix}_client_uuid");
    let pwd_key = format!("{prefix}_client_password");
    let uuid = get_config_value(conn, &uuid_key)
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| {
            let v = Uuid::new_v4().to_string();
            let _ = set_config_value(conn, &uuid_key, &v);
            v
        });
    let password = get_config_value(conn, &pwd_key)
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| {
            let v = Uuid::new_v4().simple().to_string();
            let _ = set_config_value(conn, &pwd_key, &v);
            v
        });
    ClientCred {
        subscription_id: if prefix == "admin" { 0 } else { -1 },
        uuid,
        password,
    }
}

pub fn admin_client_credential(conn: &Connection) -> ClientCred {
    ensure_client_credential(conn, "admin")
}

pub fn global_client_credential(conn: &Connection) -> ClientCred {
    ensure_client_credential(conn, "global")
}

/// Desired-active predicate shared by subscription rendering and kernel
/// client rendering: enabled, unexpired, under traffic limit, not
/// IP-suspended.
pub fn subscription_is_active(
    enabled: i32,
    expire_time: i64,
    upload: i64,
    download: i64,
    traffic_limit: i64,
    ip_suspended_until: i64,
    now_ms: i64,
) -> bool {
    enabled != 0
        && (expire_time <= 0 || expire_time > now_ms)
        && (traffic_limit <= 0 || upload.saturating_add(download) < traffic_limit)
        && ip_suspended_until <= now_ms
}

/// A subscription bound to a panel user is only active while that
/// user exists, is enabled and is unexpired. Unbound subscriptions
/// (user_id = 0, admin-issued share links) have no owner gate.
pub fn subscription_owner_active(
    user_id: i64,
    owner_exists: bool,
    owner_status: i32,
    owner_exp_time: i64,
    now_ms: i64,
) -> bool {
    user_id <= 0
        || (owner_exists
            && owner_status == 1
            && (owner_exp_time <= 0 || owner_exp_time > now_ms))
}

/// Map inbound_id -> client credentials entitled to use it, computed from
/// the same selector logic that renders subscription bodies, so what a
/// subscription is shown is exactly what the kernel accepts.
fn clients_by_inbound(conn: &Connection) -> HashMap<i64, Vec<ClientCred>> {
    let now = Utc::now().timestamp_millis();
    let mut map: HashMap<i64, Vec<ClientCred>> = HashMap::new();
    let admin = admin_client_credential(conn);
    let global_enabled = get_config_value(conn, "global_sub_token")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let global = if global_enabled {
        Some(global_client_credential(conn))
    } else {
        None
    };

    // Admin (and global, when configured) may use every local inbound.
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id FROM node_inbound WHERE source_id = 0 AND COALESCE(external, 0) = 0 AND enabled = 1",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, i64>(0)) {
            for ib_id in rows.flatten() {
                let entry = map.entry(ib_id).or_default();
                entry.push(admin.clone());
                if let Some(g) = &global {
                    entry.push(g.clone());
                }
            }
        }
    }

    let subs: Vec<(i64, String, String, String, i32, String, String, String, i64, i32, i64, i64, i64, i64, i64, i32, i64, i32)> =
        conn.prepare(
            "SELECT s.id, s.uuid, s.password, s.group_ids, s.source_all, s.inbound_ids, s.source_ids, s.options,
                    s.expire_time, s.enabled, s.upload_bytes, s.download_bytes, s.traffic_limit, s.ip_suspended_until,
                    s.user_id, COALESCE(u.status, 0), COALESCE(u.exp_time, 0), (u.id IS NOT NULL)
             FROM subscription s LEFT JOIN \"user\" u ON u.id = s.user_id ORDER BY s.id ASC",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                    r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?,
                    r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?, r.get(17)?,
                ))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();

    for (id, uuid, password, group_ids, source_all, inbound_ids, source_ids, options,
         expire_time, enabled, upload, download, limit, ip_suspended_until,
         user_id, owner_status, owner_exp, owner_exists) in subs
    {
        if uuid.trim().is_empty() || password.trim().is_empty() {
            continue;
        }
        if !subscription_is_active(
            enabled, expire_time, upload, download, limit, ip_suspended_until, now,
        ) || !subscription_owner_active(user_id, owner_exists != 0, owner_status, owner_exp, now)
        {
            continue;
        }
        let cred = ClientCred { subscription_id: id, uuid, password };
        // collect emits one node per line (direct + each relay entry,
        // and once per matching group), all sharing the inbound id:
        // entitlement is per inbound, so push the credential once.
        let mut seen_inbounds: HashSet<i64> = HashSet::new();
        for node in collect_subscription_nodes(
            conn, &group_ids, source_all != 0, &inbound_ids, &source_ids, &options,
        ) {
            if seen_inbounds.insert(node.id) {
                map.entry(node.id).or_default().push(cred.clone());
            }
        }
    }
    map
}

/// Dedupe one inbound's client list for rendering.
///
/// Exact repeats of the same identity (admin/global/subscription)
/// collapse to one entry. The same identity carrying a *different*
/// credential keeps the first entry and warns: rendering both would
/// duplicate the email/username the kernel keys stats and auth on.
/// Different identities that share the protocol's auth key (same UUID
/// on vless/vmess/tuic, same password on trojan/hysteria2/anytls/
/// shadowsocks) are a real credential conflict: both stay rendered
/// (never silently merged into one identity) and a warning names the
/// labels so the conflict is diagnosable; the kernel attributes such
/// traffic to whichever entry it matches first. Username-keyed
/// protocols (socks/http/naive/mieru) authenticate by label, so a
/// shared password there is not a conflict.
fn dedupe_client_creds(ib: &InboundRow, creds: &[ClientCred]) -> Vec<ClientCred> {
    let mut out: Vec<ClientCred> = Vec::with_capacity(creds.len());
    for cred in creds {
        if let Some(prev) = out
            .iter()
            .find(|c| c.subscription_id == cred.subscription_id)
        {
            if prev.uuid != cred.uuid || prev.password != cred.password {
                tracing::warn!(
                    inbound = ib.id,
                    label = %cred.label(),
                    "duplicate client identity with different credential; keeping first"
                );
            }
            continue;
        }
        let auth_key = |c: &ClientCred| -> Option<String> {
            let key = match ib.protocol.as_str() {
                "vless" | "vmess" | "tuic" => c.uuid.as_str(),
                "trojan" | "hysteria2" | "anytls" | "shadowsocks" => c.password.as_str(),
                _ => return None,
            };
            (!key.is_empty()).then(|| key.to_string())
        };
        if let Some(key) = auth_key(cred) {
            if let Some(prev) = out.iter().find(|c| auth_key(c).as_deref() == Some(key.as_str())) {
                tracing::warn!(
                    inbound = ib.id,
                    protocol = %ib.protocol,
                    first = %prev.label(),
                    second = %cred.label(),
                    "different client identities share the same protocol credential; \
                     traffic attribution is ambiguous until one credential rotates"
                );
            }
        }
        out.push(cred.clone());
    }
    out
}

fn clients_for(
    map: &HashMap<i64, Vec<ClientCred>>,
    ib: &InboundRow,
) -> Vec<ClientCred> {
    map.get(&ib.id)
        .map(|v| dedupe_client_creds(ib, v))
        .unwrap_or_default()
}

/// Whether traffic through this inbound can be attributed to a single
/// subscription and counted toward its traffic limit. Metering runs
/// over the kernel stats API: xray policy statsUserUplink/Downlink
/// (client email `sub-{id}`) and sing-box v2ray_api stats users
/// (user name `sub-{id}`); the agent queries the loopback API and
/// reports cumulative counters. Stats count every routed byte for
/// the user, direct and chain egress alike. (The previous
/// SO_MARK/nft scheme silently counted zero: SO_MARK needs
/// CAP_NET_ADMIN, which the per-kernel uid deliberately lacks.)
///
/// Not metered (shared credential or no per-user identity):
/// WireGuard (single peer), Snell/Mieru (no stats API), Shadowsocks
/// with ssSubscriptionUsers off (shared password), sing-box legacy
/// SS (no per-user users rendered), ShadowTLS (shared password).
/// Admin (0) and global (-1) clients are never metered.
/// Note: official sing-box builds lack `with_v2ray_api`; the agent
/// strips the v2ray_api block for such binaries and reports the
/// degradation instead of failing kernel startup, so sing-box
/// metering needs a custom build.
fn inbound_metered(kernel_type: &str, ib: &InboundRow) -> bool {
    if ib.security.get("type").and_then(|v| v.as_str()) == Some("shadowtls") {
        return false;
    }
    match ib.protocol.as_str() {
        "wireguard" | "snell" | "mieru" => false,
        "shadowsocks" => {
            let method = ss_method_from_settings(&ib.settings);
            ss_subscription_users_enabled(&ib.settings, &method)
                && (kernel_type == "xray" || ss2022_key_len(&method).is_some())
        }
        "vless" | "vmess" | "trojan" | "socks" | "http" => {
            matches!(kernel_type, "xray" | "singbox")
        }
        "hysteria2" | "tuic" | "anytls" | "naive" => kernel_type == "singbox",
        _ => false,
    }
}

/// Subscription ids entitled to at least one metered inbound of this
/// kernel, sorted and deduped. No id range limit: stats counters are
/// keyed by the `sub-{id}` label, not a fixed-width mark.
fn metered_user_ids(
    kernel_type: &str,
    inbounds: &[&InboundRow],
    clients: &HashMap<i64, Vec<ClientCred>>,
) -> Vec<i64> {
    let mut ids: Vec<i64> = Vec::new();
    for ib in inbounds {
        if !inbound_metered(kernel_type, ib) {
            continue;
        }
        for cred in clients_for(clients, ib) {
            if cred.subscription_id > 0 && !ids.contains(&cred.subscription_id) {
                ids.push(cred.subscription_id);
            }
        }
    }
    ids.sort_unstable();
    ids
}

/// Pick the loopback stats API port for one kernel on a node: first
/// free port in the reserved range with the kernel's parity (xray
/// even, sing-box odd) so the two kernels never collide, skipping
/// every inbound/mux/forward port and port-hopping range on the
/// node. Deterministic for a given node layout, so re-applies keep
/// the same port (and apply hash) unless the layout changes.
fn allocate_stats_port(conn: &Connection, node_id: i64, kernel_type: &str) -> Result<u16> {
    let mut used: HashSet<i64> = HashSet::new();
    let mut hop_ranges: Vec<(i64, i64)> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT port, mux_port, settings FROM node_inbound WHERE node_id = ?1",
    ) {
        if let Ok(rows) = stmt.query_map(params![node_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?))
        }) {
            for (port, mux_port, settings) in rows.flatten() {
                used.insert(port);
                if mux_port > 0 {
                    used.insert(mux_port);
                }
                let settings: Value = serde_json::from_str(&settings).unwrap_or_else(|_| json!({}));
                if let Ok(Some((from, to))) = settings_port_hopping(&settings) {
                    hop_ranges.push((from as i64, to as i64));
                }
            }
        }
    }
    for query in [
        "SELECT port FROM forward_port WHERE node_id = ?1",
        "SELECT port FROM node_port_mux WHERE node_id = ?1",
    ] {
        if let Ok(mut stmt) = conn.prepare(query) {
            if let Ok(rows) = stmt.query_map(params![node_id], |r| r.get::<_, i64>(0)) {
                for port in rows.flatten() {
                    used.insert(port);
                }
            }
        }
    }
    let parity = if kernel_type == "singbox" { 1 } else { 0 };
    let mut port = STATS_PORT_RANGE_START + parity;
    while port < STATS_PORT_RANGE_END {
        let p = port as i64;
        if !used.contains(&p) && !hop_ranges.iter().any(|(from, to)| p >= *from && p <= *to) {
            return Ok(port);
        }
        port += 2;
    }
    Err(anyhow!(
        "节点 {node_id} 的 stats API 端口段 {STATS_PORT_RANGE_START}-{STATS_PORT_RANGE_END} 已被入站/转发端口占满，无法计量，拒绝下发以免限额失效"
    ))
}

// ---------- chained proxy: 入站分流 outbound ----------
//
// An inbound's default `outbound_id` and each split rule with
// `action = "proxy"` name another inbound as the next hop. The source
// kernel gets a real client outbound dialing that target inbound
// (loopback when both live on the same node, the share address
// otherwise) plus routing rules sending matched traffic into it.
// Anything that cannot be expressed exactly — missing/disabled/self/
// cyclic target, unsupported target protocol/transport/security,
// unknown split category — is a render error, never a silent fallback
// to direct.

/// A potential chain target: any inbound in the DB (local or imported),
/// with the addressing fields needed to dial it from another node.
#[derive(Debug, Clone)]
pub struct ChainTarget {
    pub id: i64,
    pub node_id: i64,
    pub name: String,
    pub protocol: String,
    pub listen: String,
    pub port: i64,
    pub mux_port: i64,
    pub transport: Value,
    pub security: Value,
    pub settings: Value,
    pub extra: Value,
    pub enabled: bool,
    pub kernel_enabled: bool,
    pub source_id: i64,
    pub external: bool,
    pub share_host: String,
    pub share_port: i64,
    pub server_ip: String,
    pub server_ip_v4: String,
    pub outbound_id: i64,
    pub split_rules: Value,
    pub default_block: bool,
    pub accept_proxy_protocol: bool,
}

impl ChainTarget {
    /// Panel-owned inbound rendered by our kernels. Imported/external
    /// targets keep their upstream credential; the admin client must
    /// never be presented to them.
    pub fn is_local(&self) -> bool {
        self.source_id == 0 && !self.external
    }
}

pub struct ChainCtx {
    targets: HashMap<i64, ChainTarget>,
    admin: ClientCred,
}

impl ChainCtx {
    pub fn load(conn: &Connection) -> Self {
        Self {
            targets: load_chain_targets(conn),
            admin: admin_client_credential(conn),
        }
    }

    #[cfg(test)]
    fn from_targets(targets: Vec<ChainTarget>, admin: ClientCred) -> Self {
        Self {
            targets: targets.into_iter().map(|t| (t.id, t)).collect(),
            admin,
        }
    }
}

fn load_chain_targets(conn: &Connection) -> HashMap<i64, ChainTarget> {
    let mut map = HashMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT ib.id, ib.node_id, ib.name, ib.protocol, ib.listen, ib.port, ib.mux_port,
                ib.transport, ib.security, ib.settings, ib.extra, ib.enabled,
                COALESCE(k.enabled, 0), ib.source_id, ib.share_host, ib.share_port, COALESCE(ib.external, 0),
                COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''),
                ib.outbound_id, ib.split_rules, ib.default_block, ib.accept_proxy_protocol
         FROM node_inbound ib
         LEFT JOIN node n ON n.id = ib.node_id
         LEFT JOIN node_kernel k ON k.id = ib.kernel_id",
    ) else {
        return map;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        let mut transport: Value =
            serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_else(|_| json!({}));
        let mut security: Value =
            serde_json::from_str(&r.get::<_, String>(8)?).unwrap_or_else(|_| json!({}));
        let protocol = normalize_type_fields(&r.get::<_, String>(3)?, &mut transport, &mut security);
        Ok(ChainTarget {
            id: r.get(0)?,
            node_id: r.get(1)?,
            name: r.get(2)?,
            protocol,
            listen: r.get(4)?,
            port: r.get(5)?,
            mux_port: r.get(6)?,
            transport,
            security,
            settings: serde_json::from_str(&r.get::<_, String>(9)?)
                .unwrap_or_else(|_| json!({})),
            extra: serde_json::from_str(&r.get::<_, String>(10)?)
                .unwrap_or_else(|_| json!({})),
            enabled: r.get::<_, i32>(11)? != 0,
            kernel_enabled: r.get::<_, i32>(12)? != 0,
            source_id: r.get(13)?,
            share_host: r.get(14)?,
            share_port: r.get(15)?,
            external: r.get::<_, i32>(16)? != 0,
            server_ip: r.get(17)?,
            server_ip_v4: r.get(18)?,
            outbound_id: r.get(19)?,
            split_rules: serde_json::from_str(&r.get::<_, String>(20)?)
                .unwrap_or_else(|_| json!([])),
            default_block: r.get::<_, i32>(21)? != 0,
            accept_proxy_protocol: r.get::<_, i32>(22)? != 0,
        })
    }) else {
        return map;
    };
    for t in rows.flatten() {
        map.insert(t.id, t);
    }
    map
}

/// One parsed split rule. `action` is direct/block/proxy; proxy rules
/// always carry a positive `outbound_id`.
#[derive(Debug, Clone)]
struct SplitRule {
    categories: Vec<String>,
    domains: Vec<String>,
    ips: Vec<String>,
    action: String,
    outbound_id: i64,
}

fn split_str_list(ib_id: i64, rule: &Value, key: &str) -> Result<Vec<String>> {
    match rule.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::new();
            for v in arr {
                let Some(s) = v.as_str() else {
                    return Err(anyhow!(
                        "入站 {ib_id} 分流规则字段 {key} 必须是字符串数组"
                    ));
                };
                let s = s.trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
            Ok(out)
        }
        Some(_) => Err(anyhow!("入站 {ib_id} 分流规则字段 {key} 必须是数组")),
    }
}

fn parse_split_rules(ib_id: i64, raw: &Value) -> Result<Vec<SplitRule>> {
    let arr = match raw {
        Value::Null => return Ok(Vec::new()),
        Value::Array(a) => a,
        _ => return Err(anyhow!("入站 {ib_id} split_rules 不是数组，无法渲染分流")),
    };
    let mut out = Vec::new();
    for r in arr {
        if !r.is_object() {
            return Err(anyhow!("入站 {ib_id} 分流规则不是对象: {r}"));
        }
        let outbound_id = match r.get("outboundId") {
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
            Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
            _ => 0,
        };
        let action = match r.get("action").and_then(|v| v.as_str()) {
            Some(a) => a.trim().to_ascii_lowercase(),
            None if outbound_id > 0 => "proxy".to_string(),
            None => "direct".to_string(),
        };
        if !matches!(action.as_str(), "direct" | "block" | "proxy") {
            return Err(anyhow!(
                "入站 {ib_id} 分流规则 action 不合法: {action}（应为 direct/block/proxy）"
            ));
        }
        if action == "proxy" && outbound_id <= 0 {
            return Err(anyhow!(
                "入站 {ib_id} 分流规则 action=proxy 但未选择目标入站 (outboundId)"
            ));
        }
        let rule = SplitRule {
            categories: split_str_list(ib_id, r, "categories")?,
            domains: split_str_list(ib_id, r, "domains")?,
            ips: split_str_list(ib_id, r, "ips")?,
            action,
            outbound_id,
        };
        if rule.categories.is_empty() && rule.domains.is_empty() && rule.ips.is_empty() {
            // An empty direct rule is a no-op the UI can leave behind;
            // an empty block/proxy rule would silently not do what it
            // says, so refuse it.
            if rule.action == "direct" {
                continue;
            }
            return Err(anyhow!(
                "入站 {ib_id} 分流规则 action={} 但没有 categories/domains/ips 匹配条件",
                rule.action
            ));
        }
        out.push(rule);
    }
    Ok(out)
}

/// Frontend grouping for the split-category picker. Keys mirror
/// TEMPLATE_CATEGORIES; `noncn` is excluded from the picker because it
/// has no domain/geoip expansion (it means "everything else", which is
/// the default outbound's job).
fn split_category_group(key: &str) -> &'static str {
    match key {
        "private" | "ads" | "cn" | "noncn" => "基础",
        "ai" | "github" | "google" | "microsoft" | "apple" | "telegram" => "服务",
        "youtube" | "netflix" | "spotify" | "media" | "bilibili" => "媒体",
        _ => "其他",
    }
}

pub fn split_categories_json() -> Value {
    json!(TEMPLATE_CATEGORIES
        .iter()
        .filter(|c| !c.domains.is_empty() || c.geoip.is_some())
        .map(|c| json!({
            "key": c.key,
            "label": c.name,
            "group": split_category_group(c.key),
        }))
        .collect::<Vec<_>>())
}

/// `private` split category expansion: RFC1918/ULA plus the
/// always-forbidden ranges (loopback/link-local/CGNAT/metadata/...).
/// The egress guard rules run before admin rules for the
/// always-forbidden subset, so a `private -> direct` rule can never
/// re-open metadata/loopback; RFC1918 egress additionally requires
/// the agent-local allow_private_targets policy (nft egress guard).
/// Xray parses ::ffff:a.b.c.d/N as an IPv4 CIDR and rejects prefix
/// lengths >32, so mapped entries (whose IPv4 equivalents are already
/// in the tables) must not reach xray routing rules.
fn xray_cidrs(cidrs: &[&'static str]) -> Vec<&'static str> {
    cidrs.iter().copied().filter(|c| !c.starts_with("::ffff:")).collect()
}

fn private_category_cidrs() -> Vec<&'static str> {
    EGRESS_PRIVATE_CIDRS
        .iter()
        .chain(ALWAYS_FORBIDDEN_CIDRS.iter())
        .copied()
        .collect()
}

/// Expanded matchers for one rule. Domains keep xray-style prefixes
/// (domain:/full:/keyword:/regexp:/geosite:); sing-box rendering
/// converts the subset it can express. IPs are CIDRs or `geoip:xx`
/// (xray only; sing-box expansion rejects non-private geoip).
#[derive(Debug, Default)]
struct Matchers {
    domains: Vec<String>,
    ips: Vec<String>,
}

fn expand_matchers(kernel_type: &str, ib_id: i64, rule: &SplitRule) -> Result<Matchers> {
    let mut m = Matchers::default();
    let push_geoip = |m: &mut Matchers, code: &str| -> Result<()> {
        let code = code.trim().to_ascii_lowercase();
        if code.is_empty() {
            return Err(anyhow!("入站 {ib_id} 分流规则 geoip 代码为空"));
        }
        if code == "private" || code == "lan" {
            for cidr in private_category_cidrs() {
                if kernel_type == "xray" && cidr.starts_with("::ffff:") {
                    continue;
                }
                m.ips.push(cidr.to_string());
            }
            return Ok(());
        }
        if kernel_type == "singbox" {
            return Err(anyhow!(
                "入站 {ib_id} 分流规则 geoip:{code} 无法在 sing-box 中展开（无本地 geoip 库，且未启用远程 rule_set）；请改用域名匹配，或将该入站迁到 xray 内核"
            ));
        }
        m.ips.push(format!("geoip:{code}"));
        Ok(())
    };
    for key in &rule.categories {
        let Some(cat) = TEMPLATE_CATEGORIES.iter().find(|c| c.key == key) else {
            return Err(anyhow!(
                "入站 {ib_id} 分流规则引用了未知分类 categories={key}，请在分流设置中重新选择"
            ));
        };
        if cat.domains.is_empty() && cat.geoip.is_none() {
            return Err(anyhow!(
                "入站 {ib_id} 分流分类 {}（{}）没有可展开的域名/geoip（其语义是其余流量），请改用默认出站表达",
                cat.key, cat.name
            ));
        }
        for d in cat.domains {
            m.domains.push(format!("domain:{d}"));
        }
        if let Some(g) = cat.geoip {
            push_geoip(&mut m, g)?;
        }
    }
    for raw in &rule.domains {
        let d = raw.trim();
        if let Some(code) = d.strip_prefix("geoip:") {
            push_geoip(&mut m, code)?;
        } else if d.starts_with("geosite:") || d.starts_with("regexp:") {
            if kernel_type == "singbox" {
                return Err(anyhow!(
                    "入站 {ib_id} 分流规则域名 {d} 无法在 sing-box 中表达（geosite/regexp 需 rule_set）；请改用域名后缀或分类"
                ));
            }
            m.domains.push(d.to_string());
        } else if d.starts_with("domain:") || d.starts_with("full:") || d.starts_with("keyword:") {
            m.domains.push(d.to_string());
        } else if d.contains(':') || d.contains(char::is_whitespace) || d.contains('/') {
            return Err(anyhow!("入站 {ib_id} 分流规则域名不合法: {d}"));
        } else {
            m.domains.push(format!("domain:{}", d.strip_prefix("*.").unwrap_or(d)));
        }
    }
    for raw in &rule.ips {
        let ip = raw.trim();
        if let Some(code) = ip.strip_prefix("geoip:") {
            push_geoip(&mut m, code)?;
        } else {
            let cidr = normalize_cidr(ip).ok_or_else(|| {
                anyhow!("入站 {ib_id} 分流规则 IP/CIDR 不合法: {ip}")
            })?;
            m.ips.push(cidr);
        }
    }
    m.domains.sort();
    m.domains.dedup();
    m.ips.sort();
    m.ips.dedup();
    Ok(m)
}

/// Outbound references of a (potential intermediate) target, parsed
/// with the same leniency `parse_split_rules` applies when that
/// inbound itself renders (action case/whitespace-insensitive,
/// missing action with an outboundId means proxy, outboundId may be
/// a numeric string): anything the renderer would honor as a proxy
/// hop must be visible to cycle detection, or a stored `"Proxy"` /
/// `"outboundId": "2"` rule would evade it. Malformed matchers
/// surface when that inbound's own kernel renders; here only the
/// reference graph matters.
fn chain_refs_of(t: &ChainTarget) -> Vec<i64> {
    let mut refs = Vec::new();
    if !t.default_block && t.outbound_id > 0 {
        refs.push(t.outbound_id);
    }
    if let Some(rules) = t.split_rules.as_array() {
        for r in rules {
            let outbound_id = match r.get("outboundId") {
                Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
                Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
                _ => 0,
            };
            let is_proxy = match r.get("action").and_then(|v| v.as_str()) {
                Some(a) => a.trim().eq_ignore_ascii_case("proxy"),
                None => outbound_id > 0,
            };
            if is_proxy && outbound_id > 0 {
                refs.push(outbound_id);
            }
        }
    }
    refs
}

/// Chain depth cap (hops from the source inbound, inclusive) and the
/// total edge-examination budget for one cycle check. The budget is
/// a backstop on top of visited-state memoization: a diamond-shaped
/// split graph is linear with memoization, and anything still
/// exceeding the budget is an explicit render error, never a hang.
const MAX_CHAIN_DEPTH: usize = 16;
const MAX_CHAIN_EDGE_VISITS: usize = 4096;

fn check_chain_cycle(ctx: &ChainCtx, src_id: i64, target: &ChainTarget) -> Result<()> {
    #[derive(Clone, Copy, PartialEq)]
    enum Visit {
        Visiting,
        Done,
    }
    fn dfs(
        ctx: &ChainCtx,
        src_id: i64,
        cur: &ChainTarget,
        path: &mut Vec<i64>,
        state: &mut HashMap<i64, Visit>,
        edge_visits: &mut usize,
    ) -> Result<()> {
        if path.len() > MAX_CHAIN_DEPTH {
            return Err(anyhow!(
                "入站 {src_id} 链式代理链路过深（>{} 跳，疑似成环）: {}",
                MAX_CHAIN_DEPTH,
                path.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(" -> ")
            ));
        }
        for next_id in chain_refs_of(cur) {
            *edge_visits += 1;
            if *edge_visits > MAX_CHAIN_EDGE_VISITS {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理引用图过大（边访问超过 {MAX_CHAIN_EDGE_VISITS} 上限），拒绝渲染以防环路检测爆炸；请减少分流 proxy 引用"
                ));
            }
            if next_id == src_id || path.contains(&next_id) {
                let mut chain: Vec<String> =
                    path.iter().map(|i| i.to_string()).collect();
                chain.push(next_id.to_string());
                return Err(anyhow!(
                    "入站 {src_id} 链式代理成环: {}",
                    chain.join(" -> ")
                ));
            }
            let Some(next) = ctx.targets.get(&next_id) else {
                return Err(anyhow!(
                    "CHAIN_UNAVAILABLE: 入站 {src_id} 链式代理的中间入站 {} 引用的目标入站 {next_id} 不存在",
                    cur.id
                ));
            };
            if next.is_local() && (!next.enabled || !next.kernel_enabled) {
                return Err(anyhow!(
                    "CHAIN_UNAVAILABLE: 入站 {src_id} 链式代理的中间入站 {} 引用的目标入站 {next_id} 已禁用",
                    cur.id
                ));
            }
            // Memoize finished subgraphs: without this, a split graph
            // where each hop references two next hops costs 2^depth
            // path walks. A node already proven acyclic from another
            // branch stays acyclic; only the depth heuristic is
            // path-dependent, and it is checked on entry above.
            if next.is_local() && state.get(&next_id) != Some(&Visit::Done) {
                state.insert(next_id, Visit::Visiting);
                path.push(next_id);
                let r = dfs(ctx, src_id, next, path, state, edge_visits);
                path.pop();
                r?;
                state.insert(next_id, Visit::Done);
            }
        }
        Ok(())
    }
    if target.id == src_id {
        return Err(anyhow!(
            "入站 {src_id} 链式代理成环: {src_id} -> {}",
            target.id
        ));
    }
    let mut state = HashMap::from([(target.id, Visit::Visiting)]);
    dfs(
        ctx,
        src_id,
        target,
        &mut vec![src_id, target.id],
        &mut state,
        &mut 0,
    )
}

/// Chain/split target protocol whitelist per source kernel: the
/// single table validate_chain_target enforces at render time.
/// Save paths that hold a target row (routes) should pre-check
/// with this so an unsupported target is rejected when the
/// outbound/split rule is saved, not only at sync/render.
pub fn chain_target_protocol_supported(kernel_type: &str, protocol: &str) -> bool {
    let proto = protocol.trim().to_ascii_lowercase();
    let supported: &[&str] = match kernel_type.trim().to_ascii_lowercase().as_str() {
        "xray" => &["vless", "vmess", "trojan", "shadowsocks", "socks", "http"],
        "singbox" => &[
            "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria2",
            "tuic", "anytls", "naive",
        ],
        _ => return false,
    };
    supported.contains(&proto.as_str())
}

/// Chain targets whose outbound has no network/packet-encoding
/// field to express `udp=false` (sing-box anytls/tuic/naive,
/// Xray trojan/shadowsocks/socks): the source renderer rejects
/// relayed UDP for exactly the split/default selection that
/// would dial them, so TCP still chains and UDP never enters
/// a udp=false hop even when the source inbound allows UDP.
fn chain_target_needs_udp_route_reject(
    kernel_type: &str,
    chain: &ChainCtx,
    target_id: i64,
) -> bool {
    let Some(t) = chain.targets.get(&target_id) else {
        return false;
    };
    if setting_bool_or(&t.settings, "udp", true) {
        return false;
    }
    matches!(
        (kernel_type, t.protocol.trim().to_ascii_lowercase().as_str()),
        ("singbox", "anytls" | "tuic" | "naive")
            | ("xray", "trojan" | "shadowsocks" | "socks")
    )
}

fn validate_chain_target<'a>(
    ctx: &'a ChainCtx,
    src_id: i64,
    kernel_type: &str,
    target_id: i64,
) -> Result<&'a ChainTarget> {
    if target_id == src_id {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标不能是自身（自引用）"
        ));
    }
    let Some(t) = ctx.targets.get(&target_id) else {
        return Err(anyhow!(
            "CHAIN_UNAVAILABLE: 入站 {src_id} 链式代理目标入站 {target_id} 不存在（可能已被删除），请重新选择分流出站"
        ));
    };
    if !t.enabled {
        return Err(anyhow!(
            "CHAIN_UNAVAILABLE: 入站 {src_id} 链式代理目标入站 {target_id}（{}）已禁用",
            t.name
        ));
    }
    if t.is_local() && !t.kernel_enabled {
        return Err(anyhow!(
            "CHAIN_UNAVAILABLE: 入站 {src_id} 链式代理目标入站 {target_id}（{}）所在内核已禁用",
            t.name
        ));
    }
    if t.accept_proxy_protocol {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {target_id}（{}）启用了 PROXY protocol 接受，链式直连不会发送 PROXY 头，请改选目标或关闭该选项",
            t.name
        ));
    }
    let proto = t.protocol.trim().to_ascii_lowercase();
    if !matches!(kernel_type, "xray" | "singbox") {
        return Err(anyhow!(
            "入站 {src_id} 内核 {kernel_type} 不支持链式代理分流"
        ));
    }
    if !chain_target_protocol_supported(kernel_type, &proto) {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {target_id} 协议 {proto} 不支持作为 {kernel_type} 出站"
        ));
    }
    let sec = t
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    if !matches!(sec.as_str(), "none" | "tls" | "reality" | "shadowtls" | "") {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {target_id} security={sec} 不支持"
        ));
    }
    if sec == "shadowtls" && !(kernel_type == "singbox" && proto == "shadowsocks") {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {target_id} 为 ShadowTLS，仅 sing-box 源内核可链式连接"
        ));
    }
    // A Shadowsocks target behind a SIP003 plugin (obfs-local /
    // simple-obfs / ...) cannot be dialed by a plain SS outbound:
    // the plugin layer would be silently skipped and the hop would
    // fail (or worse, speak plain SS to a plugin port). Reject
    // explicitly. ShadowTLS is the one plugin form the sing-box
    // chain renderer does express (detour outbound), and only when
    // it is also the configured security.
    if proto == "shadowsocks" {
        if let Some(plugin) = ss_target_plugin(t) {
            let is_shadowtls = matches!(plugin.as_str(), "shadowtls" | "shadow-tls");
            if !is_shadowtls || sec != "shadowtls" {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {target_id}（{}）Shadowsocks 启用了 plugin/obfs（{plugin}），链式出站无法表达该插件层，拒绝下发；请改选无插件目标，或将 ShadowTLS 配置为 security=shadowtls 后用 sing-box 源内核链式连接",
                    t.name
                ));
            }
        }
    }
    if matches!(proto.as_str(), "trojan" | "anytls" | "naive" | "hysteria2" | "tuic")
        && !matches!(sec.as_str(), "tls" | "reality")
    {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {target_id} 协议 {proto} 必须启用 TLS/Reality，当前 security={sec}"
        ));
    }
    // Transport only applies to the stream protocols; hysteria2/tuic/
    // anytls/naive carry their own.
    if matches!(
        proto.as_str(),
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http"
    ) {
        let net = t
            .transport
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        let ok = match net.as_str() {
            "tcp" | "ws" | "grpc" | "httpupgrade" | "" => true,
            "xhttp" => kernel_type == "xray",
            "http" => kernel_type == "singbox",
            _ => false,
        };
        if !ok {
            return Err(anyhow!(
                "入站 {src_id} 链式代理目标入站 {target_id} transport={net} 无法由 {kernel_type} 出站表达"
            ));
        }
    }
    check_chain_cycle(ctx, src_id, t)?;
    Ok(t)
}

/// Dial address for a chain target plus the name to use for
/// SNI/Host. For imported/external targets `dial` is a pinned,
/// SSRF-validated IP literal while `name` keeps the original
/// hostname for TLS verification.
struct ChainEndpoint {
    dial: String,
    port: i64,
    name: String,
}

/// Where to dial the target: same node prefers loopback on the actual
/// listen port (mux_port when behind the SNI mux, bypassing it);
/// cross-node uses the share口径 share_host -> server_ip (-> v4) and
/// share_port -> port. Imported targets use share_host/extra.server.
///
/// SSRF boundary: always-forbidden destinations (metadata/loopback/
/// link-local/CGNAT/reserved) are rejected for every cross-node
/// target. Imported/external targets additionally may not point at
/// private/reserved addresses, and hostnames are resolved at render
/// time, every answer validated, and the dial address pinned to a
/// validated IP so DNS rebinding between render and dial cannot
/// redirect the source kernel (presenting target credentials) into
/// the node LAN. Panel-owned cross-node targets may use private
/// node addresses (LAN nodes), still subject to the agent nft
/// egress guard unless allow_private_targets is set there.
/// Rejections carry the CHAIN_UNAVAILABLE marker: the outbound
/// renders as block instead of keeping a stale previous outbound.
fn target_endpoint(src_id: i64, src_node_id: i64, t: &ChainTarget) -> Result<ChainEndpoint> {
    if t.is_local() && t.node_id == src_node_id {
        let port = if t.mux_port > 0 { t.mux_port } else { t.port };
        let host = if t.mux_port > 0 {
            "127.0.0.1".to_string()
        } else {
            let listen = t.listen.trim();
            match listen.parse::<std::net::IpAddr>() {
                Ok(ip) if !ip.is_unspecified() => listen.to_string(),
                _ if listen.is_empty() || listen == "::" || listen == "0.0.0.0" => {
                    "127.0.0.1".to_string()
                }
                _ => listen.to_string(),
            }
        };
        if !(1..=65535).contains(&port) {
            return Err(anyhow!(
                "入站 {src_id} 链式代理目标入站 {} 端口不合法: {port}",
                t.id
            ));
        }
        return Ok(ChainEndpoint { name: host.clone(), dial: host, port });
    }
    let extra_server = t
        .extra
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let host = [
        t.share_host.trim().to_string(),
        extra_server,
        t.server_ip.trim().to_string(),
        t.server_ip_v4.trim().to_string(),
    ]
    .into_iter()
    .find(|h| !h.is_empty())
    .ok_or_else(|| {
        anyhow!(
            "CHAIN_UNAVAILABLE: 入站 {src_id} 链式代理目标入站 {}（{}）没有可用地址（share_host/server_ip 均为空）",
            t.id, t.name
        )
    })?;
    let port = if t.share_port > 0 { t.share_port } else { t.port };
    if !(1..=65535).contains(&port) {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {} 端口不合法: {port}",
            t.id
        ));
    }
    let imported = !t.is_local();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let reject = |why: &str| {
        anyhow!(
            "CHAIN_UNAVAILABLE: 入站 {src_id} 链式代理目标入站 {}（{}）地址 {host} {why}，已阻断该链式出站",
            t.id, t.name
        )
    };
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        if is_always_forbidden_ip(ip) {
            return Err(reject("为元数据/loopback/link-local/CGNAT 等永远禁止地址"));
        }
        if imported && is_forbidden_ssrf_ip(ip) {
            return Err(reject("为私网/保留地址，导入/外部目标不允许指向节点内网"));
        }
        return Ok(ChainEndpoint { dial: host.clone(), name: host, port });
    }
    // Hostname: no userinfo/path/port smuggling.
    if bare.is_empty()
        || bare.contains(|c: char| c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | ':'))
    {
        return Err(reject("不是合法主机名"));
    }
    use std::net::ToSocketAddrs;
    let resolved: Vec<std::net::IpAddr> = match (bare, port as u16).to_socket_addrs() {
        Ok(iter) => {
            let mut ips: Vec<std::net::IpAddr> = iter.map(|a| a.ip()).collect();
            ips.sort();
            ips.dedup();
            ips
        }
        Err(_) => Vec::new(),
    };
    if resolved.iter().any(|ip| is_always_forbidden_ip(*ip)) {
        return Err(reject("解析到元数据/loopback/link-local/CGNAT 等永远禁止地址"));
    }
    if imported {
        if resolved.is_empty() {
            return Err(reject("无法解析，导入/外部目标要求渲染时解析并钉扎地址"));
        }
        if resolved.iter().any(|ip| is_forbidden_ssrf_ip(*ip)) {
            return Err(reject("解析到私网/保留地址，导入/外部目标不允许指向节点内网"));
        }
        // Pin to a validated answer (prefer IPv4 for reachability);
        // the kernel dials the IP, TLS still verifies `name`.
        let pinned = resolved
            .iter()
            .find(|ip| ip.is_ipv4())
            .copied()
            .unwrap_or(resolved[0]);
        return Ok(ChainEndpoint { dial: pinned.to_string(), name: host, port });
    }
    // Panel-owned cross-node hostname: validated above when it
    // resolves; keep the name for DDNS nodes. The agent nft egress
    // guard still blocks always-forbidden (and private, unless
    // allow_private_targets) destinations at dial time.
    Ok(ChainEndpoint { dial: host.clone(), name: host, port })
}

struct TargetCred {
    uuid: String,
    password: String,
    username: String,
}

/// Credential presented to the target. Local multi-user inbounds accept
/// the panel admin client (rendered into every local inbound); imported
/// inbounds keep their own single credential from settings.
fn target_cred(ctx: &ChainCtx, t: &ChainTarget) -> TargetCred {
    if !t.is_local() {
        let username = ["username", "user"]
            .iter()
            .find_map(|k| t.settings.get(*k).and_then(|v| v.as_str()))
            .filter(|s| !s.is_empty())
            .unwrap_or("admin")
            .to_string();
        TargetCred {
            uuid: t
                .settings
                .get("uuid")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            password: t
                .settings
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            username,
        }
    } else {
        TargetCred {
            uuid: ctx.admin.uuid.clone(),
            password: ctx.admin.password.clone(),
            username: ctx.admin.label(),
        }
    }
}

fn require_cred(src_id: i64, t: &ChainTarget, what: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {}（{}）缺少{what}凭据",
            t.id, t.name
        ));
    }
    Ok(())
}

/// Shadowsocks password to present to a chain target, following the
/// same ssSubscriptionUsers switch the inbound renderer and the
/// subscription share links use (absent switch: 2022 multi-user on,
/// legacy shared):
/// - 2022 + switch on:  `serverPSK:userPSK(admin-derived)`
/// - 2022 + switch off: server PSK alone (no users rendered)
/// - legacy + switch on: admin subscription password (the per-user
///   client password rendered into the xray inbound)
/// - legacy + switch off: shared inbound password
/// Imported/external targets keep their stored password verbatim:
/// the admin credential was never rendered into them.
fn target_ss_password(ctx: &ChainCtx, t: &ChainTarget) -> String {
    let method = ss_method_from_settings(&t.settings);
    let server_pwd_raw = t
        .settings
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !t.is_local() {
        // Imported client credential verbatim: it may legitimately
        // be the dual-segment serverPSK:userPSK pair.
        return server_pwd_raw.to_string();
    }
    // Local server PSK in the same standard-base64 form the inbound
    // renders; an invalid stored value stays verbatim here because
    // the target's own validate_inbound_combo is where it errors.
    let server_pwd = normalize_ss2022_server_psk(&method, server_pwd_raw)
        .unwrap_or_else(|_| server_pwd_raw.to_string());
    let server_pwd = server_pwd.as_str();
    let users_on = ss_subscription_users_enabled(&t.settings, &method);
    match (ss2022_key_len(&method), users_on) {
        (Some(key_len), true) => format!(
            "{server_pwd}:{}",
            derive_ss2022_user_psk(t.id, &ctx.admin.password, key_len)
        ),
        (None, true) => ctx.admin.password.clone(),
        _ => server_pwd.to_string(),
    }
}

/// Whether the chain client must skip TLS certificate verification
/// for this target: explicitly configured insecure, or the target
/// serves a self-signed certificate (certMode=self), which no chain
/// client can verify against a public root. Without this, a
/// self-signed target inbound is reachable by subscription clients
/// (which get insecure=1) but every chain hop to it fails the TLS
/// handshake.
fn chain_tls_insecure(t: &ChainTarget) -> bool {
    let flag = ["insecure", "allowInsecure", "skipCertVerify", "skip-cert-verify"]
        .iter()
        .any(|k| t.security.get(*k).and_then(|v| v.as_bool()).unwrap_or(false));
    flag
        || t.security
            .get("certMode")
            .and_then(|v| v.as_str())
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("self"))
}

/// SIP003 plugin name carried by an SS target's settings, if any:
/// `plugin` / `pluginRaw` (string, possibly `name;opts...`) or the
/// `obfs` alias (string mode or `{type: ...}` object). Returns the
/// normalized plugin name; an empty/whitespace value is no plugin.
fn ss_target_plugin(t: &ChainTarget) -> Option<String> {
    let name_of = |raw: &str| -> Option<String> {
        let name = raw
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        (!name.is_empty()).then_some(name)
    };
    for key in ["plugin", "pluginRaw"] {
        if let Some(raw) = t.settings.get(key).and_then(|v| v.as_str()) {
            if let Some(name) = name_of(raw) {
                return Some(name);
            }
        }
    }
    match t.settings.get("obfs") {
        Some(Value::String(raw)) => name_of(raw),
        Some(Value::Object(obj)) => obj
            .get("type")
            .and_then(|v| v.as_str())
            .and_then(name_of),
        Some(Value::Bool(true)) => Some("obfs".to_string()),
        _ => None,
    }
}

fn target_sni_or_host(src_id: i64, t: &ChainTarget, host: &str) -> Result<String> {
    let sni = resolve_sni(&t.security).trim().to_string();
    if !sni.is_empty() {
        return Ok(sni);
    }
    if host.parse::<std::net::IpAddr>().is_err() {
        return Ok(host.to_string());
    }
    if chain_tls_insecure(t) {
        return Ok(host.to_string());
    }
    Err(anyhow!(
        "入站 {src_id} 链式代理目标入站 {}（{}）启用了 TLS/Reality 但未设置 SNI，且拨号地址 {host} 是 IP，无法校验证书；请为目标入站设置 SNI",
        t.id, t.name
    ))
}

fn xray_client_stream(src_id: i64, t: &ChainTarget, host: &str) -> Result<Value> {
    let net = t
        .transport
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    let net = if net.is_empty() { "tcp".to_string() } else { net };
    let sec = t
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    let sec = if sec.is_empty() { "none".to_string() } else { sec };
    let mut stream = json!({ "network": net, "security": sec });
    let path = t
        .transport
        .get("path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let thost = t.transport.get("host").and_then(|v| v.as_str()).unwrap_or("");
    // P2 transport knobs, validated the same way as native
    // saves so an imported target cannot smuggle a shape the
    // source kernel would reject or silently drop.
    let tfields = validate_transport_fields("xray", &normalize_net(&net), &t.transport)
        .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
    match net.as_str() {
        "ws" => {
            // Xray early data rides the path `?ed=N` threshold
            // plus the Sec-WebSocket-Protocol header the client
            // sends its first packet in.
            let mut ws_path = path.to_string();
            if let Some(n) = tfields.max_early_data {
                if ws_path_early_data(&ws_path)
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
                    .is_none()
                {
                    ws_path = if ws_path.contains('?') {
                        format!("{ws_path}&ed={n}")
                    } else {
                        format!("{ws_path}?ed={n}")
                    };
                }
            }
            let mut ws = json!({ "path": ws_path });
            if !thost.is_empty() {
                ws["host"] = json!(thost);
            }
            if let Some(headers) = &tfields.headers {
                // transport.host already validated against a
                // conflicting Host header; drop the duplicate.
                let mut headers = headers.clone();
                if !thost.is_empty() {
                    headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
                }
                if !headers.is_empty() {
                    ws["headers"] = Value::Object(headers);
                }
            }
            stream["wsSettings"] = ws;
        }
        "grpc" => {
            let sn = t
                .transport
                .get("serviceName")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let mut grpc = json!({ "serviceName": sn });
            if let Some(authority) = &tfields.authority {
                grpc["authority"] = json!(authority);
            }
            if tfields.multi_mode == Some(true) {
                grpc["multiMode"] = json!(true);
            }
            stream["grpcSettings"] = grpc;
        }
        "xhttp" => {
            let mode = t
                .transport
                .get("mode")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("auto");
            let mut xh = json!({ "path": path, "mode": mode });
            if !thost.is_empty() {
                xh["host"] = json!(thost);
            }
            stream["xhttpSettings"] = xh;
        }
        "httpupgrade" => {
            let mut hu = json!({ "path": path });
            if !thost.is_empty() {
                hu["host"] = json!(thost);
            }
            stream["httpupgradeSettings"] = hu;
        }
        _ => {}
    }
    match sec.as_str() {
        "tls" => {
            let mut tls = json!({
                "serverName": target_sni_or_host(src_id, t, host)?,
            });
            if let Some(fp) = chain_fingerprint(t, "xray")? {
                tls["fingerprint"] = json!(fp);
            }
            if chain_tls_insecure(t) {
                tls["allowInsecure"] = json!(true);
            }
            if let Some(alpn) = sec_str_array(&t.security, &["alpn"]) {
                tls["alpn"] = json!(alpn);
            }
            stream["tlsSettings"] = tls;
        }
        "reality" => {
            let public_key = sec_str(&t.security, &["realityPublicKey", "publicKey"]);
            if public_key.is_empty() {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）Reality 缺少 publicKey",
                    t.id, t.name
                ));
            }
            let short_id = sec_str_array(&t.security, &["realityShortIds", "shortIds"])
                .and_then(|v| v.into_iter().next())
                .unwrap_or_default();
            let mut reality = json!({
                "serverName": target_sni_or_host(src_id, t, host)?,
                "publicKey": public_key,
                "shortId": short_id,
                "spiderX": "/",
            });
            if let Some(fp) = chain_fingerprint(t, "xray")? {
                reality["fingerprint"] = json!(fp);
            }
            if setting_bool_or(&t.settings, "supportX25519Mlkem768", false) {
                reality["supportX25519Mlkem768"] = json!(true);
            }
            stream["realitySettings"] = reality;
        }
        _ => {}
    }
    Ok(stream)
}

fn xray_chain_outbound(
    ctx: &ChainCtx,
    src_id: i64,
    src_node_id: i64,
    t: &ChainTarget,
) -> Result<Value> {
    let ep = target_endpoint(src_id, src_node_id, t)?;
    let (host, port) = (ep.dial.clone(), ep.port);
    let cred = target_cred(ctx, t);
    let proto = t.protocol.trim().to_ascii_lowercase();
    // Current Xray outbound schema is flat (settings.address/port/...
    // at the top level); the nested vnext[]/servers[] form is removed
    // in current Xray. Inbound users[] (below) is the matching rename
    // of clients[]/accounts[].
    let net = t
        .transport
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let sec = t
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let settings = match proto.as_str() {
        "vless" => {
            require_cred(src_id, t, "UUID", &cred.uuid)?;
            let encryption = t
                .settings
                .get("encryption")
                .and_then(|v| v.as_str())
                .filter(|s| s.starts_with("mlkem768x25519plus."))
                .unwrap_or("none");
            json!({
                "address": host, "port": port, "id": cred.uuid,
                "encryption": encryption,
                "flow": gated_vless_flow(&t.settings, net, sec),
                "packetEncoding": vless_packet_encoding(&t.settings)
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?,
            })
        }
        "vmess" => {
            require_cred(src_id, t, "UUID", &cred.uuid)?;
            // Stored alterId/cipher/packetEncoding win (imported
            // legacy targets included); legacy/plaintext without
            // TLS is an explicit error, never a silent downgrade.
            let (alter_id, cipher) =
                validate_vmess_security_combo(&t.settings, sec).map_err(|e| {
                    anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id)
                })?;
            // Xray has no globalPadding/authenticatedLength
            // outbound field (global padding is always on);
            // the flags are validated above and otherwise ride
            // the protocol option flags.
            json!({
                "address": host, "port": port, "id": cred.uuid,
                "alterId": alter_id,
                "security": cipher,
                "packetEncoding": vless_packet_encoding(&t.settings)
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?,
            })
        }
        "trojan" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            json!({
                "address": host, "port": port, "password": cred.password,
            })
        }
        "shadowsocks" => {
            // Missing method defaults like every other layer; an
            // unknown method is explicit, never passed to the kernel.
            let method = ss_method_from_settings(&t.settings);
            if normalize_ss_method(&method).is_none() {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {} Shadowsocks method 无效: {method}",
                    t.id
                ));
            }
            if setting_bool_or(&t.settings, "multiplex", false) {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）Shadowsocks 启用了 multiplex，Xray 出站无法表达 smux，请改用 sing-box 源内核或关闭目标 multiplex",
                    t.id, t.name
                ));
            }
            let password = target_ss_password(ctx, t);
            require_cred(src_id, t, "密码", &password)?;
            json!({
                "address": host, "port": port, "method": method, "password": password,
            })
        }
        "socks" | "http" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            json!({
                "address": host, "port": port,
                "user": cred.username, "pass": cred.password,
            })
        }
        other => return Err(anyhow!("链式目标协议 {other} 不被 xray 支持")),
    };
    Ok(json!({
        "tag": format!("chain-{}", t.id),
        "protocol": proto,
        "settings": settings,
        "streamSettings": xray_client_stream(src_id, t, &ep.name)?,
    }))
}

fn singbox_client_tls(src_id: i64, t: &ChainTarget, host: &str) -> Result<Option<Value>> {
    let sec = t
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    match sec.as_str() {
        "tls" => {
            let mut tls = json!({
                "enabled": true,
                "server_name": target_sni_or_host(src_id, t, host)?,
            });
            // Plain TLS hops get uTLS too (previously only Reality
            // did), with the stored fingerprint. QUIC protocols
            // (hysteria2/tuic) have no uTLS layer to shape.
            if matches!(
                t.protocol.trim().to_ascii_lowercase().as_str(),
                "vless" | "vmess" | "trojan" | "anytls"
            ) {
                if let Some(fp) = chain_fingerprint(t, "singbox")? {
                    tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
                }
            }
            let proto = t.protocol.trim().to_ascii_lowercase();
            // Naive outbound TLS only supports server_name (plus
            // certificate/ech): insecure/alpn/utls must not be
            // written, and a self-signed/insecure naive target
            // cannot be expressed at all — error explicitly in
            // the naive chain arm instead of emitting a TLS block
            // sing-box rejects or silently verifying against.
            if proto != "naive" && chain_tls_insecure(t) {
                tls["insecure"] = json!(true);
            }
            if matches!(proto.as_str(), "tuic" | "hysteria2") {
                // QUIC requires ALPN h3; a stored h2/http1.1
                // residual on an imported target is normalized
                // here (native saves reject it in validation).
                tls["alpn"] = json!(["h3"]);
            } else if proto != "naive" {
                if let Some(alpn) = sec_str_array(&t.security, &["alpn"]) {
                    tls["alpn"] = json!(alpn);
                }
            }
            Ok(Some(tls))
        }
        "reality" => {
            let public_key = sec_str(&t.security, &["realityPublicKey", "publicKey"]);
            if public_key.is_empty() {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）Reality 缺少 publicKey",
                    t.id, t.name
                ));
            }
            let short_id = sec_str_array(&t.security, &["realityShortIds", "shortIds"])
                .and_then(|v| v.into_iter().next())
                .unwrap_or_default();
            let mut tls = json!({
                "enabled": true,
                "server_name": target_sni_or_host(src_id, t, host)?,
                "reality": {
                    "enabled": true,
                    "public_key": public_key,
                    "short_id": short_id,
                },
            });
            if let Some(fp) = chain_fingerprint(t, "singbox")? {
                tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
            }
            Ok(Some(tls))
        }
        _ => Ok(None),
    }
}

fn singbox_client_transport(src_id: i64, t: &ChainTarget) -> Result<Option<Value>> {
    let net = t
        .transport
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    let net = if net.is_empty() { "tcp".to_string() } else { net };
    let path = t
        .transport
        .get("path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let thost = t.transport.get("host").and_then(|v| v.as_str()).unwrap_or("");
    // Same gating as native saves: sing-box gRPC has no
    // authority/multi_mode field, so a stored value errors here
    // instead of being silently dropped on the hop.
    let tfields = validate_transport_fields("singbox", &normalize_net(&net), &t.transport)
        .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
    let out = match net.as_str() {
        "ws" => {
            let mut tr = json!({ "type": "ws", "path": path });
            let mut headers = tfields.headers.clone().unwrap_or_default();
            if !thost.is_empty() {
                headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
                headers.insert("Host".into(), json!(thost));
            }
            if !headers.is_empty() {
                tr["headers"] = Value::Object(headers);
            }
            if let Some(n) = tfields.max_early_data {
                tr["max_early_data"] = json!(n);
                // Match the Xray/mihomo early-data form so the
                // same inbound accepts both client families.
                tr["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
            }
            Some(tr)
        }
        "grpc" => {
            let sn = t
                .transport
                .get("serviceName")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            Some(json!({ "type": "grpc", "service_name": sn }))
        }
        "httpupgrade" => {
            let mut tr = json!({ "type": "httpupgrade", "path": path });
            if !thost.is_empty() {
                tr["host"] = json!(thost);
            }
            Some(tr)
        }
        "http" => {
            let mut tr = json!({ "type": "http", "path": path });
            if !thost.is_empty() {
                tr["host"] = json!([thost]);
            }
            Some(tr)
        }
        _ => None,
    };
    Ok(out)
}

fn singbox_chain_outbounds(
    ctx: &ChainCtx,
    src_id: i64,
    src_node_id: i64,
    t: &ChainTarget,
) -> Result<Vec<Value>> {
    let ep = target_endpoint(src_id, src_node_id, t)?;
    let (host, port) = (ep.dial.clone(), ep.port);
    let cred = target_cred(ctx, t);
    let proto = t.protocol.trim().to_ascii_lowercase();
    let tag = format!("chain-{}", t.id);
    let mut obj = serde_json::Map::new();
    obj.insert("type".into(), json!(proto));
    obj.insert("tag".into(), json!(&tag));
    obj.insert("server".into(), json!(&host));
    obj.insert("server_port".into(), json!(port));
    match proto.as_str() {
        "vless" => {
            require_cred(src_id, t, "UUID", &cred.uuid)?;
            if let Some(enc) = t.settings.get("encryption").and_then(|v| v.as_str()) {
                if enc.starts_with("mlkem768x25519plus.") {
                    return Err(anyhow!(
                        "入站 {src_id} 链式代理目标入站 {}（{}）启用了 VLESS Encryption，sing-box 出站不支持，请改用 xray 源内核或关闭目标 Encryption",
                        t.id, t.name
                    ));
                }
            }
            obj.insert("uuid".into(), json!(cred.uuid));
            let net = t
                .transport
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp");
            let sec = t
                .security
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("none");
            let flow = gated_vless_flow(&t.settings, net, sec);
            if !flow.is_empty() {
                obj.insert("flow".into(), json!(flow));
            }
            let packet_encoding = vless_packet_encoding(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
            if packet_encoding != "none" {
                obj.insert("packet_encoding".into(), json!(packet_encoding));
            } else {
                obj.insert("network".into(), json!("tcp"));
            }
        }
        "vmess" => {
            require_cred(src_id, t, "UUID", &cred.uuid)?;
            let sec = t
                .security
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("none");
            let (alter_id, cipher) =
                validate_vmess_security_combo(&t.settings, sec).map_err(|e| {
                    anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id)
                })?;
            obj.insert("uuid".into(), json!(cred.uuid));
            obj.insert("security".into(), json!(cipher));
            obj.insert("alter_id".into(), json!(alter_id));
            let (global_padding, authenticated_length) = vmess_flags(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
            if global_padding == Some(true) {
                obj.insert("global_padding".into(), json!(true));
            }
            if authenticated_length == Some(true) {
                obj.insert("authenticated_length".into(), json!(true));
            }
            let packet_encoding = vless_packet_encoding(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
            if packet_encoding != "none" {
                obj.insert("packet_encoding".into(), json!(packet_encoding));
            } else {
                obj.insert("network".into(), json!("tcp"));
            }
        }
        "trojan" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            obj.insert("password".into(), json!(cred.password));
            if !setting_bool_or(&t.settings, "udp", true) {
                obj.insert("network".into(), json!("tcp"));
            }
        }
        "anytls" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            obj.insert("password".into(), json!(cred.password));
            let (check, timeout, min_idle) = anytls_idle_session(&t.settings);
            obj.insert("idle_session_check_interval".into(), json!(format!("{check}s")));
            obj.insert("idle_session_timeout".into(), json!(format!("{timeout}s")));
            obj.insert("min_idle_session".into(), json!(min_idle));
        }
        "hysteria2" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            obj.insert("password".into(), json!(cred.password));
            if let Some(obfs) = hy2_obfs(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("obfs".into(), obfs);
            }
            if let Some(up) = bandwidth_mbps(&t.settings, &["up", "upMbps", "up_mbps"], "Hysteria2 up")
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) =
                bandwidth_mbps(&t.settings, &["down", "downMbps", "down_mbps"], "Hysteria2 down")
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("down_mbps".into(), json!(down));
            }
            if let Some(profile) = hy2_bbr_profile(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("bbr_profile".into(), json!(profile));
            }
            // Port hopping on the hop: a same-node target is
            // dialed on its loopback main port directly; a
            // cross-node/imported target gets server_ports +
            // hop_interval so the client actually hops.
            let hop_range = match settings_port_hopping(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                Some(r) => Some(r),
                None => hy2_ports_range(&t.settings)
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?,
            };
            let hop_interval = hy2_hop_interval(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
            if hop_interval.is_some() && hop_range.is_none() {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {} Hysteria2 hopInterval 需要先设置端口跳跃范围（portHopping/ports）",
                    t.id
                ));
            }
            let same_node = t.is_local() && t.node_id == src_node_id;
            if !same_node {
                if let Some((from, to)) = hop_range {
                    obj.insert(
                        "server_ports".into(),
                        json!([format!("{from}:{to}")]),
                    );
                    if let Some(secs) = hop_interval {
                        obj.insert("hop_interval".into(), json!(format!("{secs}s")));
                    }
                }
            }
            if !setting_bool_or(&t.settings, "udp", true) {
                obj.insert("network".into(), json!("tcp"));
            }
        }
        "tuic" => {
            require_cred(src_id, t, "UUID", &cred.uuid)?;
            if Uuid::parse_str(cred.uuid.trim()).is_err() {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）TUIC UUID 无效: {}",
                    t.id, t.name, cred.uuid
                ));
            }
            require_cred(src_id, t, "密码", &cred.password)?;
            obj.insert("uuid".into(), json!(cred.uuid));
            obj.insert("password".into(), json!(cred.password));
            let congestion = congestion_control(&t.settings, "tuic")
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
                .unwrap_or_else(|| "bbr".to_string());
            obj.insert("congestion_control".into(), json!(congestion));
            if setting_bool_or(&t.settings, "udp", true) {
                if let Some(mode) =
                    setting_string(&t.settings, &["udpRelayMode", "udp_relay_mode"])
                        .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
                {
                    match mode.to_ascii_lowercase().as_str() {
                        "native" | "quic" => {
                            obj.insert(
                                "udp_relay_mode".into(),
                                json!(mode.to_ascii_lowercase()),
                            );
                        }
                        other => {
                            return Err(anyhow!(
                                "入站 {src_id} 链式代理目标入站 {} TUIC udpRelayMode 无效: {other}（支持 native/quic）",
                                t.id
                            ));
                        }
                    }
                }
            }
            let (_, heartbeat, zero_rtt, udp_over_stream) = tuic_fields(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
            if udp_over_stream == Some(true)
                && setting_string(&t.settings, &["udpRelayMode", "udp_relay_mode"])
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
                    .is_some()
            {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {} TUIC udpOverStream 与 udpRelayMode 不能同时设置（sing-box 两者互斥）",
                    t.id
                ));
            }
            if zero_rtt == Some(true) {
                obj.insert("zero_rtt_handshake".into(), json!(true));
            }
            if let Some(secs) = heartbeat {
                obj.insert("heartbeat".into(), json!(format!("{secs}s")));
            }
            if udp_over_stream == Some(true) && setting_bool_or(&t.settings, "udp", true) {
                obj.insert("udp_over_stream".into(), json!(true));
            }
        }
        "naive" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            if chain_tls_insecure(t) {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）Naive 使用自签名/跳过校验的 TLS，sing-box naive 出站不支持 insecure，请为目标配置可信证书（certMode=file/acme）",
                    t.id, t.name
                ));
            }
            obj.insert("username".into(), json!(cred.username));
            obj.insert("password".into(), json!(cred.password));
            let quic = setting_bool(&t.settings, "quic")
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
                .unwrap_or(false);
            if quic {
                obj.insert("quic".into(), json!(true));
            }
            if let Some(congestion) = congestion_control(&t.settings, "naive")
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("quic_congestion_control".into(), json!(congestion));
            }
            // udp=false wins over udpOverTcp: no UDP encapsulation
            // is offered on this hop at all.
            if setting_bool_or(&t.settings, "udp", true)
                && setting_bool_or(&t.settings, "udpOverTcp", false)
            {
                obj.insert(
                    "udp_over_tcp".into(),
                    json!({ "enabled": true }),
                );
            }
            if let Some(headers) = naive_extra_headers(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("extra_headers".into(), headers);
            }
            if let Some(n) = naive_insecure_concurrency(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("insecure_concurrency".into(), json!(n));
            }
        }
        "shadowsocks" => {
            let method = ss_method_from_settings(&t.settings);
            if normalize_ss_method(&method).is_none() {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {} Shadowsocks method 无效: {method}",
                    t.id
                ));
            }
            let password = target_ss_password(ctx, t);
            require_cred(src_id, t, "密码", &password)?;
            obj.insert("method".into(), json!(method));
            obj.insert("password".into(), json!(password));
            if !setting_bool_or(&t.settings, "udp", true) {
                obj.insert("network".into(), json!("tcp"));
            }
            // Paired with the inbound side: a multiplex/UoT target
            // must be dialed with the same encapsulation.
            if setting_bool_or(&t.settings, "multiplex", false) {
                obj.insert(
                    "multiplex".into(),
                    json!({ "enabled": true, "padding": true }),
                );
            }
            // udp=false wins over udpOverTcp on this hop too.
            if setting_bool_or(&t.settings, "udp", true)
                && setting_bool_or(&t.settings, "udpOverTcp", false)
            {
                let version = t
                    .settings
                    .get("udpOverTcpVersion")
                    .and_then(|v| {
                        v.as_i64()
                            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                    })
                    .unwrap_or(2);
                obj.insert(
                    "udp_over_tcp".into(),
                    json!({ "enabled": true, "version": version }),
                );
            }
        }
        "socks" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            obj.insert("version".into(), json!("5"));
            obj.insert("username".into(), json!(cred.username));
            obj.insert("password".into(), json!(cred.password));
            if !setting_bool_or(&t.settings, "udp", true) {
                obj.insert("network".into(), json!("tcp"));
            }
        }
        "http" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            obj.insert("username".into(), json!(cred.username));
            obj.insert("password".into(), json!(cred.password));
        }
        other => return Err(anyhow!("链式目标协议 {other} 不被 sing-box 支持")),
    }
    if matches!(
        proto.as_str(),
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http"
    ) {
        if let Some(tr) = singbox_client_transport(src_id, t)? {
            obj.insert("transport".into(), tr);
        }
    }
    let sec = t
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    if sec == "shadowtls" {
        // sing-box + Shadowsocks only (validate_chain_target): the SS
        // outbound detours through a shadowtls client outbound.
        let st_pwd = t
            .security
            .get("shadowTlsPassword")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        require_cred(src_id, t, "ShadowTLS 密码", st_pwd)?;
        let st_tag = format!("chain-{}-st", t.id);
        obj.insert("detour".into(), json!(&st_tag));
        // Version/handshake host/fingerprint/insecure come from the
        // stored security, matching the inbound wrapper; the
        // handshake port is server-side only (the client dials the
        // target's listen port above).
        let (st_version, st_host, _st_handshake_port) = shadowtls_params(&t.security);
        let server_name = if sec_str(&t.security, &["shadowTlsHandshakeHost"])
            .trim()
            .is_empty()
        {
            target_sni_or_host(src_id, t, &ep.name)?
        } else {
            st_host
        };
        let mut st_tls = json!({
            "enabled": true,
            "server_name": server_name,
        });
        let fp_raw = {
            let specific = sec_str(&t.security, &["shadowTlsFingerprint"]);
            if specific.trim().is_empty() {
                sec_str(&t.security, &["fingerprint"])
            } else {
                specific
            }
        };
        if let Some(fp) = normalize_utls_fingerprint(fp_raw, "singbox")
            .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
        {
            st_tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
        }
        if chain_tls_insecure(t) {
            st_tls["insecure"] = json!(true);
        }
        let shadow = json!({
            "type": "shadowtls",
            "tag": st_tag,
            "server": host,
            "server_port": port,
            "version": st_version,
            "password": st_pwd,
            "tls": st_tls,
        });
        return Ok(vec![Value::Object(obj), shadow]);
    }
    if let Some(tls) = singbox_client_tls(src_id, t, &ep.name)? {
        obj.insert("tls".into(), tls);
    }
    Ok(vec![Value::Object(obj)])
}

/// Validate every chain reference of the given inbounds and build the
/// deduplicated client outbounds. Returns target_id -> outbound tag.
/// `default_block` takes precedence over a default `outbound_id`
/// (the UI keeps them exclusive); split proxy rules are always honored.
fn collect_chain_outbounds(
    kernel_type: &str,
    inbounds: &[&InboundRow],
    ctx: &ChainCtx,
) -> Result<(HashMap<i64, String>, Vec<Value>)> {
    let mut tags: HashMap<i64, String> = HashMap::new();
    let mut outbounds: Vec<Value> = Vec::new();
    for ib in inbounds {
        let rules = parse_split_rules(ib.id, &ib.split_rules)?;
        let mut ids: Vec<i64> = Vec::new();
        if !ib.default_block && ib.outbound_id > 0 {
            ids.push(ib.outbound_id);
        }
        for r in &rules {
            if r.action == "proxy" {
                ids.push(r.outbound_id);
            }
        }
        for target_id in ids {
            if tags.contains_key(&target_id) {
                // The outbound is already built (or blocked) for an
                // earlier inbound, but cycle detection is per source:
                // this inbound may close a loop through the shared
                // target that the first source did not. Re-check;
                // CHAIN_UNAVAILABLE stays the already-rendered block.
                if let Some(t) = ctx.targets.get(&target_id) {
                    match check_chain_cycle(ctx, ib.id, t) {
                        Ok(()) => {}
                        Err(e) if e.to_string().starts_with("CHAIN_UNAVAILABLE:") => {}
                        Err(e) => return Err(e),
                    }
                }
                continue;
            }
            // A deleted/disabled/SSRF-rejected target renders as a
            // block outbound (fail-closed) instead of failing the
            // whole render, which would leave the previously applied
            // config — with the stale chain outbound — running.
            let built = (|| -> Result<Vec<Value>> {
                let t = validate_chain_target(ctx, ib.id, kernel_type, target_id)?;
                match kernel_type {
                    "xray" => Ok(vec![xray_chain_outbound(ctx, ib.id, ib.node_id, t)?]),
                    "singbox" => singbox_chain_outbounds(ctx, ib.id, ib.node_id, t),
                    other => Err(anyhow!(
                        "入站 {} 内核 {other} 不支持链式代理分流",
                        ib.id
                    )),
                }
            })();
            match built {
                Ok(built) => {
                    tags.insert(target_id, format!("chain-{target_id}"));
                    outbounds.extend(built);
                }
                Err(e) if e.to_string().starts_with("CHAIN_UNAVAILABLE:") => {
                    tracing::warn!(
                        inbound = ib.id,
                        target = target_id,
                        error = %e,
                        "chain target unavailable; rendering block outbound"
                    );
                    if kernel_type == "singbox" {
                        tags.insert(target_id, format!("chain-{target_id}"));
                        outbounds.push(json!({
                            "type": "block",
                            "tag": format!("chain-{target_id}"),
                        }));
                    } else {
                        tags.insert(target_id, "block".to_string());
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok((tags, outbounds))
}

/// Snell/Mieru have no routing/outbound concept: any split or chain
/// configuration on them is an explicit error instead of being
/// silently ignored (traffic would go direct).
fn reject_split_on_unsupported(kernel_type: &str, inbounds: &[&InboundRow]) -> Result<()> {
    for ib in inbounds {
        let rules = parse_split_rules(ib.id, &ib.split_rules)?;
        if ib.outbound_id > 0 || ib.default_block || !rules.is_empty() {
            return Err(anyhow!(
                "入站 {} 内核 {kernel_type} 不支持入站分流/链式代理（outbound_id/default_block/split_rules 已配置），请清除分流设置或改用 xray/sing-box 入站",
                ib.id
            ));
        }
    }
    Ok(())
}


// ---------- advanced config (extra) deep merge ----------

/// Normalize a stored `extra` value to a JSON object. The form sends
/// the advanced config as a JSON *string*, and older rows stored it
/// double-encoded (`"{\"sniffing\":...}"`); imported nodes store a
/// plain object (`{"server": ...}`). Both shapes become the object.
pub fn normalize_extra(value: &Value) -> Value {
    match value {
        Value::Object(_) => value.clone(),
        Value::String(text) => {
            let text = text.trim();
            if text.is_empty() {
                return json!({});
            }
            match serde_json::from_str::<Value>(text) {
                Ok(v @ Value::Object(_)) => v,
                // One more level of string encoding, just in case.
                Ok(Value::String(inner)) => {
                    serde_json::from_str::<Value>(inner.trim())
                        .ok()
                        .filter(|v| v.is_object())
                        .unwrap_or_else(|| json!({}))
                }
                _ => json!({}),
            }
        }
        _ => json!({}),
    }
}

/// Keys inside `extra` that are panel-internal bookkeeping, not kernel
/// config: imported-node address and the legacy hop range. They are
/// consumed elsewhere and never merged into a kernel inbound.
fn extra_internal_key(key: &str) -> bool {
    matches!(key, "server" | "hopFrom" | "hopTo") || key.starts_with('_')
}

/// Paths (dot-joined) the advanced config may never override: inbound
/// identity/addressing and every credential the panel renders. A
/// conflict is an explicit error, never a silent win for either side.
const EXTRA_PROTECTED_PATHS: &[&str] = &[
    "tag", "listen", "port", "protocol", "type", "listen_port", "users", "detour",
    "settings.clients", "settings.users", "settings.password", "settings.method",
    "settings.decryption", "settings.secretKey", "settings.peers", "settings.accounts",
    "settings.auth",
    "streamSettings.network", "streamSettings.security",
    "streamSettings.sockopt.acceptProxyProtocol",
    "streamSettings.realitySettings.privateKey",
    "streamSettings.tlsSettings.certificates",
    "streamSettings.tlsSettings.serverName",
    "streamSettings.tlsSettings.allowInsecure",
    "sniffing.routeOnly",
    "password", "method", "private_key", "peers", "transport.type",
    "masquerade", "padding_scheme",
    "tls.enabled", "tls.certificate", "tls.key", "tls.server_name",
    "tls.certificate_path", "tls.key_path", "tls.acme", "tls.reality.private_key",
    "tls.reality.handshake", "tls.insecure",
];

fn extra_path_protected(path: &str) -> bool {
    EXTRA_PROTECTED_PATHS.iter().any(|p| {
        path == *p || path.starts_with(&format!("{p}."))
    })
}

/// Top-level keys an advanced config may carry: the union of the
/// Xray and sing-box inbound objects the panel renders. Anything
/// else is almost certainly a typo or a field for the wrong kernel;
/// it is warned about (save + render) rather than rejected, because
/// imported rows legitimately carry kernel fields this panel does
/// not model yet, and kernels ignore/reject them on their own.
const EXTRA_KNOWN_TOP_KEYS: &[&str] = &[
    // Xray inbound
    "tag", "listen", "port", "protocol", "settings", "streamSettings", "sniffing",
    "allocate",
    // sing-box inbound (listen/tag shared above)
    "type", "listen_port", "listen_interface", "bind_interface", "routing_mark",
    "reuse_addr", "netns", "tcp_fast_open", "tcp_multi_path", "udp_fragment",
    "udp_timeout", "detour", "users", "transport", "tls", "multiplex", "network",
    "method", "password", "private_key", "peers", "masquerade", "padding_scheme",
    "obfs", "up_mbps", "down_mbps", "congestion_control", "auth_timeout",
    "zero_rtt_handshake", "heartbeat", "mtu", "address", "auto_route",
    "strict_route", "endpoint_independent_nat", "stack", "handshake", "version",
    "strict_mode", "wildcard_sni", "domain_resolver", "fallback", "fallback_delay",
    "fallback_for_alpn", "quic_congestion_control", "insecure_concurrency",
    "extra_headers", "udp_over_tcp", "quic", "ignore_client_bandwidth",
    "zero_rtt_handshake", "udp_relay_mode", "address", "listen_port",
];

/// Validate one Xray `settings.fallbacks` array (from extra or from
/// native settings). Structure per Xray FallbackObject; `dest` may
/// be a bare port, `host:port`, or a unix socket path. Loopback and
/// RFC1918 dests are the legitimate use (fallback to a local/LAN web
/// server), but metadata/link-local/CGNAT/reserved dests are
/// rejected with the same netsec tier as chain egress: an
/// unauthenticated fallback must not become a metadata oracle.
pub(crate) fn validate_fallbacks(value: &Value) -> Result<(), String> {
    let Some(items) = value.as_array() else {
        return Err("fallbacks 必须是数组".into());
    };
    if items.len() > 16 {
        return Err("fallbacks 条目过多（上限 16）".into());
    }
    for (i, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(format!("fallbacks[{i}] 必须是对象"));
        };
        for key in obj.keys() {
            if !matches!(key.as_str(), "name" | "alpn" | "path" | "dest" | "xver") {
                return Err(format!(
                    "fallbacks[{i}] 含未知字段 {key}（支持 name/alpn/path/dest/xver）"
                ));
            }
        }
        for key in ["name", "alpn", "path"] {
            if let Some(v) = obj.get(key) {
                let Some(s) = v.as_str() else {
                    return Err(format!("fallbacks[{i}].{key} 必须是字符串"));
                };
                if key == "path" && !s.is_empty() && !s.starts_with('/') {
                    return Err(format!("fallbacks[{i}].path 必须以 / 开头: {s}"));
                }
            }
        }
        if let Some(xver) = obj.get("xver") {
            match xver.as_i64() {
                Some(0..=2) => {}
                _ => return Err(format!("fallbacks[{i}].xver 必须是 0/1/2，当前为 {xver}")),
            }
        }
        let Some(dest) = obj.get("dest") else {
            return Err(format!("fallbacks[{i}] 缺少 dest"));
        };
        validate_fallback_dest(dest).map_err(|e| format!("fallbacks[{i}].dest {e}"))?;
    }
    Ok(())
}

fn validate_fallback_dest(dest: &Value) -> Result<(), String> {
    if let Some(port) = dest.as_i64() {
        return if (1..=65535).contains(&port) {
            Ok(())
        } else {
            Err(format!("端口无效: {port}"))
        };
    }
    let Some(raw) = dest.as_str() else {
        return Err(format!("必须是字符串或端口号，当前为 {dest}"));
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("不能为空".into());
    }
    // Unix socket dest (path or @abstract): local by construction.
    if raw.starts_with('/') || raw.starts_with('@') {
        if raw.contains(char::is_whitespace) {
            return Err(format!("unix socket 路径无效: {raw}"));
        }
        return Ok(());
    }
    if let Ok(port) = raw.parse::<i64>() {
        return if (1..=65535).contains(&port) {
            Ok(())
        } else {
            Err(format!("端口无效: {port}"))
        };
    }
    // host:port (bracketed IPv6 allowed).
    let (host, port_s) = if let Some(rest) = raw.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) => (h.to_string(), p.to_string()),
            None => return Err(format!("格式无效（应为 host:port）: {raw}")),
        }
    } else {
        match raw.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), p.to_string()),
            _ => return Err(format!("格式无效（应为 host:port 或端口号）: {raw}")),
        }
    };
    match port_s.trim().parse::<i64>() {
        Ok(1..=65535) => {}
        _ => return Err(format!("端口无效: {raw}")),
    }
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.contains(|c: char| c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | '_'))
    {
        return Err(format!("主机无效: {raw}"));
    }
    if matches!(
        host.as_str(),
        "metadata" | "metadata.google" | "metadata.google.internal" | "instance-data"
    ) || host.ends_with(".metadata.google.internal")
    {
        return Err(format!("指向云元数据服务 {host}，已拒绝"));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        // Loopback is the point of fallbacks; every other
        // always-forbidden tier (metadata/link-local/CGNAT/
        // reserved/multicast/unspecified) stays rejected.
        if !ip.is_loopback() && is_always_forbidden_ip(ip) {
            return Err(format!(
                "指向元数据/link-local/CGNAT 等禁止地址 {ip}，已拒绝"
            ));
        }
    }
    Ok(())
}

/// One sing-box fallback server object (`{server, server_port}`,
/// also accepting a `{dest: "host:port"}` shorthand) validated
/// with the same SSRF tier as Xray fallbacks: loopback/LAN dests
/// are the legitimate use, metadata/link-local/CGNAT/reserved
/// dests are rejected. Returns the canonical sing-box object.
fn validate_singbox_fallback_server(value: &Value) -> Result<Value, String> {
    let Some(obj) = value.as_object() else {
        return Err("fallback 必须是对象（{server, server_port}）".into());
    };
    for key in obj.keys() {
        if !matches!(key.as_str(), "server" | "server_port" | "dest") {
            return Err(format!(
                "fallback 含未知字段 {key}（支持 server/server_port 或 dest）"
            ));
        }
    }
    let (host, port) = if let Some(dest) = obj.get("dest") {
        if obj.contains_key("server") || obj.contains_key("server_port") {
            return Err("fallback 的 dest 与 server/server_port 不能同时填写".into());
        }
        validate_fallback_dest(dest).map_err(|e| format!("fallback.dest {e}"))?;
        match dest {
            Value::Number(n) => ("127.0.0.1".to_string(), n.as_i64().unwrap_or(0)),
            Value::String(raw) => {
                let raw = raw.trim();
                if raw.starts_with('/') || raw.starts_with('@') {
                    return Err(
                        "sing-box fallback 不支持 unix socket dest，请填 host:port".into(),
                    );
                }
                if let Ok(port) = raw.parse::<i64>() {
                    ("127.0.0.1".to_string(), port)
                } else {
                    let (host, port) = split_host_port(raw, 0);
                    (host, port as i64)
                }
            }
            _ => return Err("fallback.dest 必须是字符串或端口号".into()),
        }
    } else {
        let Some(host) = obj.get("server").and_then(|v| v.as_str()) else {
            return Err("fallback 缺少 server".into());
        };
        let host = host.trim().trim_start_matches('[').trim_end_matches(']');
        let port = match obj.get("server_port") {
            Some(v) => v
                .as_i64()
                .or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()))
                .ok_or_else(|| format!("fallback.server_port 必须是整数，当前为 {v}"))?,
            None => return Err("fallback 缺少 server_port".into()),
        };
        if !(1..=65535).contains(&port) {
            return Err(format!("fallback.server_port 无效: {port}"));
        }
        // Reuse the Xray dest SSRF validation on host:port form.
        let dest = if host.contains(':') {
            json!(format!("[{host}]:{port}"))
        } else {
            json!(format!("{host}:{port}"))
        };
        validate_fallback_dest(&dest).map_err(|e| format!("fallback {e}"))?;
        (host.to_string(), port)
    };
    if host.is_empty() || !(1..=65535).contains(&port) {
        return Err("fallback server/server_port 无效".into());
    }
    Ok(json!({ "server": host, "server_port": port }))
}

/// sing-box trojan/anytls fallback pair from native settings:
/// `settings.fallback` + `settings.fallbackForAlpn`
/// (alias fallback_for_alpn), or the Xray-style
/// `settings.fallbacks[]` list mapped onto them (entry without
/// alpn = default fallback, entry with alpn = per-ALPN; path/
/// name/xver have no sing-box equivalent and error explicitly).
/// Returns (fallback, fallback_for_alpn) canonical objects.
fn singbox_fallbacks(
    settings: &Value,
) -> Result<(Option<Value>, Option<Value>), String> {
    let mut fallback: Option<Value> = None;
    let mut for_alpn = serde_json::Map::new();
    if let Some(v) = settings.get("fallback") {
        if !v.is_null() && !(v.as_object().is_some_and(|o| o.is_empty())) {
            fallback = Some(validate_singbox_fallback_server(v)?);
        }
    }
    for key in ["fallbackForAlpn", "fallback_for_alpn"] {
        if let Some(v) = settings.get(key) {
            if v.is_null() {
                continue;
            }
            let Some(map) = v.as_object() else {
                return Err(format!(
                    "settings.{key} 必须是对象（ALPN 到 fallback server）"
                ));
            };
            if map.len() > 16 {
                return Err(format!("settings.{key} 条目过多（上限 16）"));
            }
            for (alpn, server) in map {
                let alpn = alpn.trim().to_ascii_lowercase();
                if alpn.is_empty()
                    || !alpn.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'/')
                    })
                {
                    return Err(format!("settings.{key} 的 ALPN 无效: {alpn}"));
                }
                if for_alpn.contains_key(&alpn) {
                    return Err(format!("settings.{key} 的 ALPN {alpn} 重复"));
                }
                for_alpn.insert(alpn, validate_singbox_fallback_server(server)?);
            }
        }
    }
    if let Some(list) = settings.get("fallbacks") {
        if !list.is_null() && !(list.as_array().is_some_and(|a| a.is_empty())) {
            validate_fallbacks(list)?;
            let items = list.as_array().expect("validated array");
            for (i, item) in items.iter().enumerate() {
                let obj = item.as_object().expect("validated object");
                for key in ["name", "path", "xver"] {
                    if obj.contains_key(key) {
                        return Err(format!(
                            "sing-box trojan/anytls fallback 不支持 fallbacks[{i}].{key}，请改用 settings.fallback/fallbackForAlpn"
                        ));
                    }
                }
                let server = validate_singbox_fallback_server(
                    &json!({ "dest": obj.get("dest").cloned().unwrap_or(Value::Null) }),
                )
                .map_err(|e| format!("fallbacks[{i}] {e}"))?;
                match obj.get("alpn").and_then(|v| v.as_str()).map(str::trim) {
                    None | Some("") => {
                        if fallback.is_some() {
                            return Err(
                                "fallback 在 settings.fallback 与 settings.fallbacks 中重复，请只保留一处"
                                    .into(),
                            );
                        }
                        fallback = Some(server);
                    }
                    Some(alpn) => {
                        let alpn = alpn.to_ascii_lowercase();
                        if for_alpn.contains_key(&alpn) {
                            return Err(format!(
                                "fallbackForAlpn 的 ALPN {alpn} 与 settings.fallbacks 重复，请只保留一处"
                            ));
                        }
                        for_alpn.insert(alpn, server);
                    }
                }
            }
        }
    }
    Ok((
        fallback,
        if for_alpn.is_empty() {
            None
        } else {
            Some(Value::Object(for_alpn))
        },
    ))
}

/// Whether any fallback form is configured (native settings or
/// advanced extra), for kernel/protocol/transport gating.
fn fallback_configured(settings: &Value, extra: &Value) -> bool {
    let nonempty = |v: Option<&Value>| match v {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(_) => true,
    };
    let extra_obj = normalize_extra(extra);
    nonempty(settings.get("fallback"))
        || nonempty(settings.get("fallbackForAlpn"))
        || nonempty(settings.get("fallback_for_alpn"))
        || nonempty(settings.get("fallbacks"))
        || nonempty(extra_obj.get("fallback"))
        || nonempty(extra_obj.get("fallback_for_alpn"))
        || nonempty(
            extra_obj
                .get("settings")
                .and_then(|s| s.get("fallbacks")),
        )
}


/// Validate an advanced-config object at save time: shape, size, and
/// no protected paths. Render re-checks the same way, so a legacy row
/// that restates a managed field errors explicitly until it is edited
/// (the field is shown in the form; deleting it fixes the inbound).
pub fn validate_advanced_extra(extra: &Value) -> Result<(), String> {
    let extra = normalize_extra(extra);
    let Some(obj) = extra.as_object() else {
        return Err("高级配置必须是 JSON 对象".into());
    };
    if extra.to_string().len() > 64 * 1024 {
        return Err("高级配置过大（上限 64KB）".into());
    }
    fn walk(value: &Value, path: &str, depth: usize) -> Result<(), String> {
        if depth > 8 {
            return Err("高级配置嵌套过深".into());
        }
        if let Value::Object(map) = value {
            for (k, v) in map {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if path.is_empty() && extra_internal_key(k) {
                    continue;
                }
                if extra_path_protected(&child) {
                    return Err(format!(
                        "高级配置不能覆盖关键字段 {child}（标签/监听/端口/协议/凭据由面板管理）"
                    ));
                }
                walk(v, &child, depth + 1)?;
            }
        } else if let Value::Array(items) = value {
            for item in items {
                walk(item, path, depth + 1)?;
            }
        }
        Ok(())
    }
    walk(&Value::Object(obj.clone()), "", 0)?;
    // Unknown top-level keys: warn, don't reject (see
    // EXTRA_KNOWN_TOP_KEYS). Protected paths above still reject.
    for key in obj.keys() {
        if !extra_internal_key(key) && !EXTRA_KNOWN_TOP_KEYS.contains(&key.as_str()) {
            tracing::warn!(
                key = %key,
                "advanced extra has unknown top-level key; it will be merged as-is and the kernel may ignore or reject it"
            );
        }
    }
    // settings.fallbacks is no longer protected, but it is
    // structure/dest validated wherever it appears; the
    // kernel/protocol gate lives in validate_inbound_settings,
    // which knows both.
    if let Some(fallbacks) = obj.get("settings").and_then(|s| s.get("fallbacks")) {
        if !fallbacks.is_null() {
            validate_fallbacks(fallbacks)
                .map_err(|e| format!("高级配置 settings.{e}"))?;
        }
    }
    // sing-box top-level fallback/fallback_for_alpn in extra get
    // the same SSRF dest validation as Xray fallbacks; the
    // kernel/protocol gate lives in validate_inbound_settings.
    if let Some(fallback) = obj.get("fallback") {
        if !fallback.is_null() && !(fallback.as_object().is_some_and(|o| o.is_empty())) {
            validate_singbox_fallback_server(fallback)
                .map_err(|e| format!("高级配置 {e}"))?;
        }
    }
    if let Some(for_alpn) = obj.get("fallback_for_alpn") {
        if !for_alpn.is_null() {
            let Some(map) = for_alpn.as_object() else {
                return Err("高级配置 fallback_for_alpn 必须是对象".into());
            };
            if map.len() > 16 {
                return Err("高级配置 fallback_for_alpn 条目过多（上限 16）".into());
            }
            for (alpn, server) in map {
                validate_singbox_fallback_server(server)
                    .map_err(|e| format!("高级配置 fallback_for_alpn[{alpn}] {e}"))?;
            }
        }
    }
    Ok(())
}

fn deep_merge_extra(
    ib_id: i64,
    target: &mut Value,
    extra: &Value,
    path: &str,
) -> Result<()> {
    let (Some(target_obj), Some(extra_obj)) = (target.as_object_mut(), extra.as_object())
    else {
        return Ok(());
    };
    for (key, value) in extra_obj {
        if path.is_empty() && extra_internal_key(key) {
            continue;
        }
        let child = if path.is_empty() {
            key.clone()
        } else {
            format!("{path}.{key}")
        };
        if extra_path_protected(&child) {
            match target_obj.get(key) {
                // Identical restatement of a managed value is harmless
                // (old rows); anything else is a conflict to surface.
                Some(existing) if existing == value => continue,
                _ => {
                    return Err(anyhow!(
                        "入站 {ib_id} 高级配置不能覆盖关键字段 {child}（标签/监听/端口/协议/凭据由面板管理），请删除该字段"
                    ))
                }
            }
        }
        match (target_obj.get_mut(key), value) {
            (Some(existing), Value::Object(_)) if existing.is_object() => {
                deep_merge_extra(ib_id, existing, value, &child)?;
            }
            _ => {
                target_obj.insert(key.clone(), value.clone());
            }
        }
    }
    Ok(())
}

/// Deep-merge the inbound's advanced config into its rendered kernel
/// inbound object (xray / sing-box). Extra fields win over rendered
/// defaults except protected identity/credential paths.
fn merge_advanced_extra(ib: &InboundRow, target: &mut Value) -> Result<()> {
    let extra = normalize_extra(&ib.extra);
    if extra.as_object().is_some_and(|o| o.is_empty()) {
        return Ok(());
    }
    validate_advanced_extra(&extra).map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
    // Sniffing the panel turned on for domain split rules must stay
    // on; turning it off via extra would silently break the rules.
    if target.get("sniffing").is_some()
        && extra
            .get("sniffing")
            .and_then(|v| v.get("enabled"))
            .and_then(|v| v.as_bool())
            == Some(false)
    {
        return Err(anyhow!(
            "入站 {} 高级配置不能关闭 sniffing（分流规则依赖它提取域名）",
            ib.id
        ));
    }
    deep_merge_extra(ib.id, target, &extra, "")
}

/// Panel default AnyTLS padding scheme (sing-box inbound
/// `padding_scheme` line array). Deliberately not the sing-anytls
/// built-in default (stop=8 / 0=30-30 / 1=100-400 / ...500-1000):
/// same shape and comparable overhead, different record sizes so
/// every panel node does not share the whole-network fingerprint.
/// The scheme is negotiated in-protocol (client reports its
/// padding-md5, server pushes its scheme), so mihomo/sing-box
/// clients need no matching client-side setting.
pub const ANYTLS_DEFAULT_PADDING_SCHEME: &[&str] = &[
    "stop=8",
    "0=36-84",
    "1=120-430",
    "2=430-560,c,520-980,c,520-980,c,480-920,c,520-980",
    "3=12-24,520-980",
    "4=520-980",
    "5=480-920",
    "6=520-980",
    "7=480-920",
];

/// Parse/validate an AnyTLS padding scheme from settings: array of
/// lines or one newline-joined string. `None`/empty means the panel
/// default above; `stop=0` alone disables padding. Grammar per
/// sing-anytls: `stop=N`, then one `i=min-max[,c,min-max...]` line
/// per packet index i < N (`c` = checkpoint: stop padding this
/// record if no payload remains).
pub fn anytls_padding_scheme(settings: &Value) -> Result<Vec<String>, String> {
    let raw: Vec<String> = match settings.get("paddingScheme").or_else(|| settings.get("padding_scheme")) {
        None | Some(Value::Null) => return Ok(ANYTLS_DEFAULT_PADDING_SCHEME.iter().map(|l| l.to_string()).collect()),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for it in items {
                let Some(line) = it.as_str() else {
                    return Err("AnyTLS padding_scheme 必须是字符串数组".into());
                };
                if !line.trim().is_empty() { out.push(line.trim().to_string()); }
            }
            out
        }
        Some(Value::String(text)) => text.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect(),
        Some(_) => return Err("AnyTLS padding_scheme 必须是字符串数组或多行文本".into()),
    };
    if raw.is_empty() {
        return Ok(ANYTLS_DEFAULT_PADDING_SCHEME.iter().map(|l| l.to_string()).collect());
    }
    if raw.len() > 33 {
        return Err("AnyTLS padding_scheme 行数过多（上限 33）".into());
    }
    let mut stop: Option<u32> = None;
    let mut seen: Vec<u32> = Vec::new();
    let mut total_max: u64 = 0;
    for line in &raw {
        if line.len() > 256 {
            return Err(format!("AnyTLS padding_scheme 行过长: {line}"));
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("AnyTLS padding_scheme 行格式无效（应为 stop=N 或 序号=min-max）: {line}"));
        };
        let (key, value) = (key.trim(), value.trim());
        if key == "stop" {
            if stop.is_some() {
                return Err("AnyTLS padding_scheme 的 stop 只能出现一次".into());
            }
            let n: u32 = value.parse().map_err(|_| format!("AnyTLS padding_scheme stop 无效: {value}"))?;
            if n > 32 {
                return Err("AnyTLS padding_scheme stop 应在 0-32 之间".into());
            }
            stop = Some(n);
            continue;
        }
        let idx: u32 = key.parse().map_err(|_| format!("AnyTLS padding_scheme 序号无效: {key}"))?;
        if seen.contains(&idx) {
            return Err(format!("AnyTLS padding_scheme 序号 {idx} 重复"));
        }
        seen.push(idx);
        let tokens: Vec<&str> = value.split(',').map(|t| t.trim()).collect();
        if tokens.is_empty() || tokens.len() > 16 {
            return Err(format!("AnyTLS padding_scheme 第 {idx} 行段数无效"));
        }
        let mut ranges = 0usize;
        for (i, tok) in tokens.iter().enumerate() {
            if *tok == "c" {
                if i == 0 || i + 1 == tokens.len() {
                    return Err(format!("AnyTLS padding_scheme 第 {idx} 行的 c 只能在段之间"));
                }
                continue;
            }
            let Some((lo, hi)) = tok.split_once('-') else {
                return Err(format!("AnyTLS padding_scheme 段格式无效（应为 min-max 或 c）: {tok}"));
            };
            let lo: u32 = lo.trim().parse().map_err(|_| format!("AnyTLS padding_scheme 段无效: {tok}"))?;
            let hi: u32 = hi.trim().parse().map_err(|_| format!("AnyTLS padding_scheme 段无效: {tok}"))?;
            if lo > hi || hi > 16384 {
                return Err(format!("AnyTLS padding_scheme 段范围无效（0-16384 且 min<=max）: {tok}"));
            }
            ranges += 1;
            total_max += hi as u64;
        }
        if ranges == 0 {
            return Err(format!("AnyTLS padding_scheme 第 {idx} 行至少要一个 min-max 段"));
        }
    }
    let Some(stop) = stop else {
        return Err("AnyTLS padding_scheme 缺少 stop=N 行".into());
    };
    if total_max > 65536 {
        return Err("AnyTLS padding_scheme 总填充上限过大（上限 65536 字节）".into());
    }
    // Complete coverage: a missing index silently means no padding
    // for that record in sing-anytls; require it be explicit.
    for i in 0..stop {
        if !seen.contains(&i) {
            return Err(format!("AnyTLS padding_scheme 缺少序号 {i} 的行（stop={stop} 需 0..{} 齐全）", stop - 1));
        }
    }
    if let Some(&extra) = seen.iter().find(|&&i| i >= stop) {
        return Err(format!("AnyTLS padding_scheme 序号 {extra} 超出 stop={stop}"));
    }
    Ok(raw)
}

/// Whether a VLESS flow (XTLS Vision) may be carried on this
/// transport/security pair. Vision splices the inner TLS stream, so
/// it only works on raw TCP (`tcp`/`raw`, empty = panel default tcp)
/// directly under TLS or REALITY. XHTTP/WebSocket/gRPC and plaintext
/// (`none`) must not carry a flow: XHTTP already frames the stream
/// itself, and kernels reject or silently drop Vision elsewhere.
pub fn vless_flow_allowed(transport: &str, security: &str) -> bool {
    let net = transport.trim().to_ascii_lowercase();
    let sec = security.trim().to_ascii_lowercase();
    matches!(net.as_str(), "" | "tcp" | "raw") && matches!(sec.as_str(), "tls" | "reality")
}

/// Validate a VLESS `flow` value against the transport/security it
/// will run on. Empty flow is always fine; the only legal values are
/// `xtls-rprx-vision` and its client-side `-udp443` variant, and only
/// where `vless_flow_allowed` holds.
pub fn validate_vless_flow(flow: &str, transport: &str, security: &str) -> Result<(), String> {
    let flow = flow.trim();
    if flow.is_empty() {
        return Ok(());
    }
    if !matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
        return Err(format!(
            "VLESS flow 无效: {flow}（仅支持 xtls-rprx-vision / xtls-rprx-vision-udp443，或留空）"
        ));
    }
    if !vless_flow_allowed(transport, security) {
        return Err(format!(
            "VLESS flow={flow} 仅支持 TCP(RAW) + TLS/REALITY，当前 transport={} security={}；XHTTP/WebSocket/gRPC 或无加密时请清空 flow",
            if transport.trim().is_empty() { "tcp" } else { transport.trim() },
            if security.trim().is_empty() { "none" } else { security.trim() },
        ));
    }
    Ok(())
}

/// The flow to actually render for a VLESS user/outbound: the
/// configured value only when it is legal on this transport/security
/// pair, empty otherwise. Renderers gate through here so a stored
/// illegal combination (which validate_inbound_combo rejects at
/// save/render-check time) can never be emitted half-applied.
fn gated_vless_flow(settings: &Value, transport: &str, security: &str) -> String {
    let flow = settings.get("flow").and_then(|v| v.as_str()).unwrap_or("");
    if validate_vless_flow(flow, transport, security).is_ok() {
        flow.trim().to_string()
    } else {
        String::new()
    }
}

/// Default transport when the stored transport object has no `type`:
/// QUIC protocols default to quic, WireGuard to udp, everything else
/// to tcp. An explicit unknown transport is never defaulted away.
fn default_transport(protocol: &str) -> &'static str {
    match protocol {
        "hysteria2" | "tuic" => "quic",
        "wireguard" => "udp",
        _ => "tcp",
    }
}

/// Canonical transport name: stored Xray aliases raw/websocket
/// mean tcp/ws everywhere (validation, rendering, occupancy).
fn normalize_net(net: &str) -> String {
    match net.trim().to_ascii_lowercase().as_str() {
        "raw" => "tcp".to_string(),
        "websocket" => "ws".to_string(),
        other => other.to_string(),
    }
}

/// Extract a normalized `type` field from a transport/security
/// object. Missing/null/empty falls back to `default`; a non-string
/// value is an explicit error instead of a silent default.
fn type_field(obj: &Value, default: &str, what: &str) -> Result<String, String> {
    match obj.get("type") {
        None | Some(Value::Null) => Ok(default.to_string()),
        Some(Value::String(t)) => {
            let t = t.trim().to_ascii_lowercase();
            Ok(if t.is_empty() { default.to_string() } else { t })
        }
        Some(other) => Err(format!("{what}.type 必须是字符串，当前为 {other}")),
    }
}

/// Validate the formerly-cold settings fields against what the
/// selected kernel/protocol can actually do. Unsupported or malformed
/// values are explicit errors at save and at render, never stored
/// and silently ignored.
pub fn validate_inbound_settings(
    kernel_type: &str,
    protocol: &str,
    settings: &Value,
    extra: &Value,
) -> Result<(), String> {
    let proto = protocol.trim().to_ascii_lowercase();
    let get_str = |key: &str| {
        settings
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };

    // backendPort has no UI and no kernel meaning; refuse it instead
    // of persisting a number nothing reads. (The form no longer sends
    // it, so editing an old inbound clears it.)
    if let Some(v) = settings.get("backendPort") {
        let nonzero = v.as_i64().is_some_and(|n| n != 0)
            || v.as_str().is_some_and(|t| !t.trim().is_empty() && t.trim() != "0");
        if nonzero {
            return Err("backendPort 不受支持（无对应内核字段），请清空该字段".into());
        }
    }

    // Hysteria2 port hopping: nft redirect on the agent + ports/mport
    // in client configs. Only sing-box Hysteria2 has the client side.
    let hopping = settings_port_hopping(settings)?;
    if hopping.is_some() && proto != "hysteria2" {
        return Err("端口跳跃仅支持 Hysteria2 入站".into());
    }
    if hopping.is_some() && kernel_type != "singbox" {
        return Err("端口跳跃需要 sing-box 内核的 Hysteria2 入站".into());
    }
    // Hysteria2 ports/mport is the same single hopping range in
    // client spelling; validate it and require agreement with
    // portHopping when both are stored.
    let ports_range = hy2_ports_range(settings)?;
    if ports_range.is_some() && proto != "hysteria2" {
        return Err("ports/mport 端口跳跃仅支持 Hysteria2 入站".into());
    }
    if let (Some(a), Some(b)) = (hopping, ports_range) {
        if a != b {
            return Err(format!(
                "Hysteria2 portHopping（{}-{}）与 ports（{}-{}）不一致，请只保留一处",
                a.0, a.1, b.0, b.1
            ));
        }
    }
    // Hysteria2 obfs (salamander/gecko) + bandwidth hints.
    if proto == "hysteria2" {
        if kernel_type != "singbox" {
            return Err("Hysteria2 入站需要 sing-box 内核".into());
        }
        hy2_obfs(settings)?;
        bandwidth_mbps(settings, &["up", "upMbps", "up_mbps"], "Hysteria2 up")?;
        bandwidth_mbps(settings, &["down", "downMbps", "down_mbps"], "Hysteria2 down")?;
        setting_bool_alias(
            settings,
            &["ignoreClientBandwidth", "ignore_client_bandwidth"],
            "settings.ignoreClientBandwidth",
        )?;
        hy2_bbr_profile(settings)?;
        if hy2_hop_interval(settings)?.is_some()
            && hopping.is_none()
            && ports_range.is_none()
        {
            return Err(
                "Hysteria2 hopInterval 需要先设置端口跳跃范围（portHopping/ports），否则切换间隔无处生效"
                    .into(),
            );
        }
    } else if setting_string(settings, &["obfsType", "obfs_type"])?.is_some()
        || setting_i64(settings, &["obfsMinPacketSize", "obfsMaxPacketSize"])?.is_some()
    {
        return Err("obfsType/obfs 包大小仅适用于 Hysteria2 入站".into());
    } else if hy2_bbr_profile(settings)?.is_some()
        || hy2_hop_interval(settings)?.is_some()
        || setting_bool_alias(
            settings,
            &["ignoreClientBandwidth", "ignore_client_bandwidth"],
            "settings.ignoreClientBandwidth",
        )? == Some(true)
    {
        return Err(
            "bbrProfile/hopInterval/ignoreClientBandwidth 仅适用于 Hysteria2 入站".into(),
        );
    }

    // Hysteria2 masquerade: sing-box inbound field (URL string form).
    let masquerade = get_str("masquerade");
    if !masquerade.is_empty() {
        if proto != "hysteria2" || kernel_type != "singbox" {
            return Err("伪装网站仅支持 sing-box 内核的 Hysteria2 入站".into());
        }
        let lower = masquerade.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return Err(
                "伪装网站必须是 http:// 或 https:// 地址（file:// 本地文件伪装不受支持）"
                    .into(),
            );
        }
        if hy2_obfs(settings)?.is_some() {
            return Err(
                "Hysteria2 obfs 混淆与伪装网站不能同时启用（混淆后端口不再呈现 HTTP/3 网站）"
                    .into(),
            );
        }
    }

    // Snell v6 shaping mode.
    let snell_mode_raw = get_str("snellMode");
    if !snell_mode_raw.is_empty() {
        if proto != "snell" {
            return Err("Snell 流量整形模式仅适用于 Snell 入站".into());
        }
        let version = settings
            .get("snellVersion")
            .and_then(|v| {
                v.as_i64().or_else(|| {
                    v.as_str()
                        .and_then(|t| t.trim().trim_start_matches('v').parse().ok())
                })
            })
            .unwrap_or(5);
        if version != 6 {
            return Err("Snell 流量整形模式仅 v6 支持，请先把 Snell 版本改为 v6".into());
        }
        match snell_mode_raw.to_ascii_lowercase().as_str() {
            "default" | "unshaped" => {}
            "unsafe-raw" => {
                return Err(
                    "Snell unsafe-raw 模式无加密无认证，面板拒绝下发；请用 default 或 unshaped"
                        .into(),
                )
            }
            other => return Err(format!("Snell 流量整形模式无效: {other}")),
        }
    }
    if proto == "snell" {
        // Version enum (malformed shapes error too, not just
        // out-of-range numbers), obfs combination, v6 PSK length.
        // The kernel-binary cross-check is in
        // build_kernel_apply_request, which knows the version.
        let version = snell_version_of(settings)?;
        match (version, snell_obfs_mode(settings)?.as_deref()) {
            (6, Some(mode)) => {
                return Err(format!(
                    "Snell v6 不支持 obfs（当前 obfs={mode}），请清空 obfs 或改用 v4/v5"
                ));
            }
            (4 | 5, Some("tls")) => {
                return Err(
                    "Snell v4/v5 的 obfs 仅支持 http（tls 仅 v1-v3），请改 obfs=http 或清空"
                        .into(),
                );
            }
            _ => {}
        }
        if let Some(host) = setting_string(settings, &["obfsHost", "obfs-host"])? {
            if host.contains(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | ':' | '_')
            }) {
                return Err(format!("Snell obfsHost 不是合法主机名: {host}"));
            }
        }
        // v6 dns-ip-preference replaces the v4/v5 ipv6 toggle.
        if let Some(pref) = snell_dns_ip_preference(settings)? {
            if version != 6 && pref != "default" {
                return Err(
                    "Snell dnsIpPreference 仅 v6 支持，请先把 Snell 版本改为 v6 或清空该字段"
                        .into(),
                );
            }
        }
        if setting_bool_alias(settings, &["ipv6"], "settings.ipv6")?.is_some()
            && version == 6
        {
            return Err(
                "Snell v6 已用 dnsIpPreference 取代 ipv6 开关，请清空 ipv6 字段".into(),
            );
        }
        if version == 6 {
            if let Some(psk) = setting_string(settings, &["password", "psk"])? {
                if !(12..=255).contains(&psk.len()) {
                    return Err(format!(
                        "Snell v6 PSK 长度应在 12-255 字节之间，当前 {} 字节",
                        psk.len()
                    ));
                }
            }
        }
    }

    // Mieru client knobs (multiplexing / handshake are client-side;
    // they are rendered into share links and mihomo configs, and the
    // MTU also into the mita server config).
    if proto == "mieru" {
        let mux = get_str("mieruMultiplexing");
        if !mux.is_empty() && mieru_multiplexing(settings).is_none() {
            return Err(format!("Mieru 多路复用级别无效: {mux}"));
        }
        let hs = get_str("mieruHandshakeMode");
        if !hs.is_empty() && mieru_handshake_mode(settings).is_none() {
            return Err(format!("Mieru 握手模式无效: {hs}"));
        }
        if let Some(mtu) = setting_i64(settings, &["mtu"])? {
            if mtu != 0 && !(1280..=1500).contains(&mtu) {
                return Err("Mieru MTU 应在 1280-1500 之间".into());
            }
        }
        mieru_port_range(settings)?;
        mieru_dns_strategy(settings)?;
        mieru_listen_ip(settings)?;
        mieru_traffic_pattern(settings)?;
    } else if !get_str("mieruMultiplexing").is_empty()
        || !get_str("mieruHandshakeMode").is_empty()
    {
        return Err("Mieru 多路复用/握手模式仅适用于 Mieru 入站".into());
    } else if mieru_port_range(settings)?.is_some()
        || mieru_dns_strategy(settings)?.is_some()
        || mieru_traffic_pattern(settings)?.is_some()
    {
        return Err(
            "portRange/trafficPattern/dnsStrategy 仅适用于 Mieru 入站".into(),
        );
    }

    // Shadowsocks per-subscription users.
    if let Some(flag) = settings.get("ssSubscriptionUsers") {
        let on = matches!(flag, Value::Bool(true))
            || flag.as_i64().is_some_and(|n| n != 0);
        if on && proto != "shadowsocks" {
            return Err("订阅用户开关仅适用于 Shadowsocks 入站".into());
        }
        if on && proto == "shadowsocks" {
            let method = ss_method_from_settings(settings);
            let is_2022 = crate::kernel::ss2022_key_len(&method).is_some();
            if kernel_type == "singbox" && !is_2022 {
                return Err(
                    "sing-box 的传统 Shadowsocks 方法不支持订阅多用户（仅 2022 方法支持）；请改用 Xray 内核或关闭订阅用户开关"
                        .into(),
                );
            }
            if kernel_type != "xray" && kernel_type != "singbox" {
                return Err("订阅多用户仅支持 Xray / sing-box 内核".into());
            }
        }
    }

    // AnyTLS padding scheme + client idle-session knobs.
    let anytls_keys = ["paddingScheme", "padding_scheme", "idleSessionCheckInterval", "idleSessionTimeout", "minIdleSession"];
    let anytls_set = anytls_keys.iter().any(|k| match settings.get(k) {
        Some(Value::Null) | None => false,
        Some(Value::String(t)) => !t.trim().is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    });
    if anytls_set && proto != "anytls" {
        return Err("AnyTLS padding/idle-session 参数仅适用于 AnyTLS 入站".into());
    }
    if proto == "anytls" {
        if kernel_type != "singbox" {
            return Err("AnyTLS 入站需要 sing-box 内核".into());
        }
        anytls_padding_scheme(settings)?;
        for (key, label, range) in [
            ("idleSessionCheckInterval", "idle-session 检查间隔", 5..=3600i64),
            ("idleSessionTimeout", "idle-session 超时", 5..=86400i64),
            ("minIdleSession", "min-idle-session", 0..=16i64),
        ] {
            if let Some(v) = settings.get(key) {
                if v.is_null() { continue; }
                let n = v.as_i64().or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()));
                let Some(n) = n else {
                    return Err(format!("AnyTLS {label} 必须是整数"));
                };
                if !range.contains(&n) {
                    return Err(format!("AnyTLS {label} 应在 {}-{} 之间", range.start(), range.end()));
                }
            }
        }
    }

    // VLESS/VMess client knobs stored on the inbound
    // (share/subscription/chain consume them; the inbound itself
    // has no packet-encoding field).
    if let Some(v) = settings.get("packetEncoding") {
        if !v.is_null() {
            if !matches!(proto.as_str(), "vless" | "vmess")
                && !matches!(v.as_str(), Some(s) if s.trim().is_empty())
            {
                return Err("packetEncoding 仅适用于 VLESS/VMess 入站".into());
            }
            vless_packet_encoding(settings)?;
        }
    }
    // VMess alterId/cipher shape (TLS combination in combo check).
    if proto == "vmess" {
        vmess_alter_id(settings)?;
        vmess_cipher(settings)?;
        vmess_flags(settings)?;
    } else if vmess_alter_id(settings)? > 0 {
        return Err("alterId 仅适用于 VMess 入站".into());
    } else {
        let (global_padding, authenticated_length) = vmess_flags(settings)?;
        if global_padding == Some(true) || authenticated_length == Some(true) {
            return Err(
                "globalPadding/authenticatedLength 仅适用于 VMess 入站".into(),
            );
        }
    }
    for key in ["supportX25519Mlkem768", "udp", "udpOverTcp", "multiplex", "tcpFastOpen", "quic"] {
        let flag = setting_bool(settings, key)?;
        if flag == Some(true) {
            match key {
                "supportX25519Mlkem768" if proto != "vless" => {
                    return Err("supportX25519Mlkem768 仅适用于 VLESS 入站".into());
                }
                "udpOverTcp" if !matches!(proto.as_str(), "shadowsocks" | "naive") => {
                    return Err("udpOverTcp 仅适用于 Shadowsocks/Naive 入站".into());
                }
                "multiplex" if proto != "shadowsocks" => {
                    return Err("multiplex 仅适用于 Shadowsocks 入站".into());
                }
                "quic" if proto != "naive" => {
                    return Err("quic 仅适用于 Naive 入站".into());
                }
                _ => {}
            }
        }
    }
    // TUIC enums + UUID; naive client knobs; congestion enum is
    // validated wherever a meaningful value is stored.
    if proto == "tuic" {
        if kernel_type != "singbox" {
            return Err("TUIC 入站需要 sing-box 内核".into());
        }
        congestion_control(settings, "tuic")?;
        if let Some(mode) = setting_string(settings, &["udpRelayMode", "udp_relay_mode"])? {
            if !matches!(mode.to_ascii_lowercase().as_str(), "native" | "quic") {
                return Err(format!(
                    "TUIC udpRelayMode 无效: {mode}（支持 native/quic）"
                ));
            }
        }
        let (_, _, _, udp_over_stream) = tuic_fields(settings)?;
        if udp_over_stream == Some(true)
            && setting_string(settings, &["udpRelayMode", "udp_relay_mode"])?.is_some()
        {
            return Err(
                "TUIC udpOverStream 与 udpRelayMode 不能同时设置（sing-box 两者互斥），请只保留一处"
                    .into(),
            );
        }
        match settings.get("uuid") {
            None | Some(Value::Null) => {}
            Some(Value::String(u)) => {
                if !u.trim().is_empty() && Uuid::parse_str(u.trim()).is_err() {
                    return Err(format!("TUIC uuid 无效: {u}（须为标准 UUID）"));
                }
            }
            Some(other) => {
                return Err(format!("settings.uuid 必须是字符串，当前为 {other}"));
            }
        }
    } else if setting_string(settings, &["udpRelayMode", "udp_relay_mode"])?.is_some() {
        return Err("udpRelayMode 仅适用于 TUIC 入站".into());
    } else {
        let (auth_timeout, heartbeat, zero_rtt, udp_over_stream) =
            tuic_fields(settings)?;
        if auth_timeout.is_some()
            || heartbeat.is_some()
            || zero_rtt == Some(true)
            || udp_over_stream == Some(true)
        {
            return Err(
                "authTimeout/heartbeat/zeroRtt/udpOverStream 仅适用于 TUIC 入站"
                    .into(),
            );
        }
    }
    if proto == "naive" {
        if kernel_type != "singbox" {
            return Err("Naive 入站需要 sing-box 内核".into());
        }
        congestion_control(settings, "naive")?;
        naive_extra_headers(settings)?;
        naive_insecure_concurrency(settings)?;
    } else {
        if naive_extra_headers(settings)?.is_some() {
            return Err("extraHeaders 仅适用于 Naive 入站".into());
        }
        if naive_insecure_concurrency(settings)?.is_some() {
            return Err("insecureConcurrency 仅适用于 Naive 入站".into());
        }
        // A stored congestion value on other protocols is still
        // enum-checked so a typo cannot ride along silently.
        if setting_string(
            settings,
            &["congestionControl", "congestion_control", "congestion"],
        )?
        .is_some()
        {
            congestion_control(settings, "tuic")
                .or_else(|_| congestion_control(settings, "naive"))?;
        }
    }
    // WireGuard endpoint knobs (address/mtu/psk/reserved/keepalive).
    if proto == "wireguard" {
        validate_wireguard_settings(settings)?;
    }
    // SS udpOverTcp: client-side encapsulation (sing-box outbound
    // udp_over_tcp / mihomo udp-over-tcp); neither kernel has an
    // inbound field for it — the plain SS TCP inbound already speaks
    // the UoT framing. Validate shape here, render nothing inbound.
    if let Some(v) = settings.get("udpOverTcpVersion") {
        if !v.is_null() {
            let version = v
                .as_i64()
                .or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()));
            match version {
                Some(1 | 2) => {}
                _ => {
                    return Err(format!(
                        "udpOverTcpVersion 必须是 1 或 2，当前为 {v}"
                    ));
                }
            }
            if proto != "shadowsocks" {
                return Err("udpOverTcpVersion 仅适用于 Shadowsocks 入站".into());
            }
        }
    }
    // SS multiplex is a sing-box inbound field (smux); Xray has no
    // inbound multiplex, so enabling it there would silently serve
    // plain SS to smux clients. Explicit error instead.
    if setting_bool(settings, "multiplex")? == Some(true)
        && proto == "shadowsocks"
        && kernel_type != "singbox"
    {
        return Err(
            "Shadowsocks multiplex 仅支持 sing-box 内核（Xray 入站无 smux），请改用 sing-box 或关闭 multiplex"
                .into(),
        );
    }
    // dialerProxy/detour are client-side dial preferences consumed
    // by subscription rendering; the native inbound cannot express
    // them (sing-box inbound detour is panel-managed for ShadowTLS).
    // Type-check only, never render inbound.
    for key in ["dialerProxy", "detour"] {
        if let Some(v) = settings.get(key) {
            if !v.is_null() && !v.is_string() {
                return Err(format!("settings.{key} 必须是字符串，当前为 {v}"));
            }
        }
    }

    // Fallbacks, by kernel form:
    // - Xray VLESS/Trojan: settings.fallbacks[] (or extra
    //   settings.fallbacks); TCP+TLS is gated in the combo check,
    //   which knows transport/security.
    // - sing-box Trojan/AnyTLS: settings.fallback /
    //   settings.fallbackForAlpn, the fallbacks[] list mapped onto
    //   them, or extra top-level fallback/fallback_for_alpn.
    // Anywhere else it would merge as an unknown field the kernel
    // rejects or silently ignores while the admin expects
    // fallback behavior.
    let extra_obj_for_fb = normalize_extra(extra);
    let xray_fallback_form = matches!(
        (kernel_type, proto.as_str()),
        ("xray", "vless" | "trojan")
    );
    let singbox_fallback_form = matches!(
        (kernel_type, proto.as_str()),
        ("singbox", "trojan" | "anytls")
    );
    for (where_, fallbacks) in [
        ("settings", settings.get("fallbacks")),
        (
            "高级配置 settings",
            extra_obj_for_fb.get("settings").and_then(|s| s.get("fallbacks")),
        ),
    ] {
        let Some(fallbacks) = fallbacks else { continue };
        if fallbacks.is_null()
            || fallbacks.as_array().is_some_and(|a| a.is_empty())
        {
            continue;
        }
        validate_fallbacks(fallbacks).map_err(|e| format!("{where_}.{e}"))?;
        if !xray_fallback_form && !singbox_fallback_form {
            return Err(format!(
                "fallbacks 仅支持 Xray VLESS/Trojan 或 sing-box Trojan/AnyTLS 入站，当前 {kernel_type}/{proto} 请删除 fallbacks"
            ));
        }
        if where_ == "高级配置 settings" && singbox_fallback_form {
            return Err(
                "sing-box Trojan/AnyTLS 的 fallback 请填 settings.fallback/fallbackForAlpn（或 settings.fallbacks），高级配置 settings.fallbacks 无对应字段"
                    .into(),
            );
        }
    }
    if fallback_configured(settings, extra) && !xray_fallback_form && !singbox_fallback_form {
        return Err(format!(
            "fallback 仅支持 Xray VLESS/Trojan（fallbacks）或 sing-box Trojan/AnyTLS（fallback/fallbackForAlpn）入站，当前 {kernel_type}/{proto} 请删除 fallback"
        ));
    }
    if singbox_fallback_form {
        // Native shape + SSRF dest validation; extra top-level
        // forms are validated in validate_advanced_extra and must
        // not duplicate the native ones.
        let (native_fb, native_alpn) = singbox_fallbacks(settings)?;
        let extra_fb = extra_obj_for_fb.get("fallback").filter(|v| {
            !v.is_null() && !(v.as_object().is_some_and(|o| o.is_empty()))
        });
        let extra_alpn = extra_obj_for_fb
            .get("fallback_for_alpn")
            .filter(|v| !v.is_null() && !(v.as_object().is_some_and(|o| o.is_empty())));
        if native_fb.is_some() && extra_fb.is_some() {
            return Err(
                "fallback 在 settings 与高级配置中重复，请只保留一处".into(),
            );
        }
        if native_alpn.is_some() && extra_alpn.is_some() {
            return Err(
                "fallbackForAlpn 在 settings 与高级配置中重复，请只保留一处".into(),
            );
        }
    } else if settings.get("fallback").is_some_and(|v| {
        !v.is_null() && !(v.as_object().is_some_and(|o| o.is_empty()))
    }) || settings
        .get("fallbackForAlpn")
        .or_else(|| settings.get("fallback_for_alpn"))
        .is_some_and(|v| !v.is_null() && !(v.as_object().is_some_and(|o| o.is_empty())))
    {
        return Err(format!(
            "settings.fallback/fallbackForAlpn 仅支持 sing-box Trojan/AnyTLS 入站，当前 {kernel_type}/{proto} 请删除"
        ));
    }
    // udp=false must not be re-opened through advanced extra.
    if !setting_bool_or(settings, "udp", true) {
        if let Some(network) = extra_obj_for_fb.get("network") {
            let text = match network {
                Value::String(t) => t.clone(),
                Value::Array(items) => items
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                _ => String::new(),
            };
            if text
                .split(',')
                .any(|n| n.trim().eq_ignore_ascii_case("udp"))
            {
                return Err(
                    "udp=false 与高级配置 network 含 udp 冲突，请删除高级配置 network 或开启 udp"
                        .into(),
                );
            }
        }
    }

    // Advanced config: only xray/sing-box inbounds have a JSON object
    // to merge into. Snell/Mieru configs are generated line/field
    // formats; refuse extra keys there instead of dropping them.
    let extra_obj = normalize_extra(extra);
    if let Some(obj) = extra_obj.as_object() {
        let native_keys: Vec<&String> =
            obj.keys().filter(|k| !extra_internal_key(k)).collect();
        if !native_keys.is_empty() {
            if matches!(kernel_type, "snell" | "mieru") {
                return Err(format!(
                    "高级配置 (JSON) 仅支持 Xray / sing-box 内核，{kernel_type} 入站的 {} 字段无处合并，请删除",
                    native_keys[0]
                ));
            }
            validate_advanced_extra(&extra_obj)?;
        }
    }
    Ok(())
}

/// Reject dangerous or silently-downgrading kernel/protocol/transport/
/// security combinations instead of shipping a config that runs weaker
/// than the admin configured (M9/M10). The kernel x protocol x
/// transport x security whitelist is `catalog()` — the same table the
/// capabilities API offers the frontend — so anything the UI can pick
/// renders, and anything else (unknown transport/security included)
/// is an explicit error here, at save time via
/// `validate_inbound_combo_pub` and again at render time via
/// `validate_inbound_combo`.
#[allow(clippy::too_many_arguments)]
fn validate_inbound_combo_parts(
    kernel_type: &str,
    protocol: &str,
    transport: &Value,
    security: &Value,
    settings: &Value,
    extra: &Value,
    mux_port: i64,
    ctx: &str,
) -> Result<(), String> {
    let kernel_type = kernel_type.trim().to_ascii_lowercase();
    let proto = protocol.trim().to_ascii_lowercase();
    for (what, obj) in [("transport", transport), ("security", security), ("settings", settings)] {
        if !obj.is_object() && !obj.is_null() {
            return Err(format!("{ctx}{what} 必须是 JSON 对象，当前为 {obj}"));
        }
    }
    let net = type_field(transport, default_transport(&proto), "transport")
        .map_err(|e| format!("{ctx}{e}"))?;
    // Panel/catalog spelling is tcp/ws; stored rows may carry the
    // Xray-core aliases raw/websocket for the same transports.
    let net = normalize_net(&net);
    let sec = type_field(security, "none", "security").map_err(|e| format!("{ctx}{e}"))?;

    // catalog() whitelist: kernel -> protocol -> transport -> security.
    let kernels = catalog();
    let Some(kernel) = kernels.iter().find(|k| k.r#type == kernel_type) else {
        return Err(format!(
            "{ctx}未知内核类型: {kernel_type}（支持: {}）",
            kernels.iter().map(|k| k.r#type.as_str()).collect::<Vec<_>>().join("/")
        ));
    };
    let Some(proto_cap) = kernel.protocols.iter().find(|p| p.protocol == proto) else {
        return Err(format!(
            "{ctx}协议 {proto} 不被内核 {kernel_type} 支持（支持: {}）",
            kernel
                .protocols
                .iter()
                .map(|p| p.protocol.as_str())
                .collect::<Vec<_>>()
                .join("/")
        ));
    };
    let Some(transport_cap) = proto_cap.transports.iter().find(|t| t.r#type == net) else {
        return Err(format!(
            "{ctx}协议 {proto} 在内核 {kernel_type} 下不支持 transport={net}（支持: {}）",
            proto_cap
                .transports
                .iter()
                .map(|t| t.r#type.as_str())
                .collect::<Vec<_>>()
                .join("/")
        ));
    };
    if !transport_cap.securities.iter().any(|x| x == &sec) {
        return Err(format!(
            "{ctx}协议 {proto} + transport={net} 在内核 {kernel_type} 下不支持 security={sec}（支持: {}）",
            transport_cap.securities.join("/")
        ));
    }

    validate_inbound_settings(&kernel_type, &proto, settings, extra)
        .map_err(|e| format!("{ctx}{e}"))?;
    // WS headers/maxEarlyData + gRPC authority/multiMode: type,
    // range, transport and kernel gating (sing-box gRPC has no
    // authority/multi_mode field).
    validate_transport_fields(&kernel_type, &net, transport)
        .map_err(|e| format!("{ctx}{e}"))?;
    if proto == "hysteria2" && mux_port > 0 {
        return Err(format!(
            "{ctx}Hysteria2 是 QUIC/UDP 协议，不支持 SNI mux，请取消 mux 端口"
        ));
    }
    if proto == "shadowsocks" {
        // Missing/empty method resolves to the panel-wide default
        // (ensure stores it on save); a present method must be on
        // the whitelist after alias normalization — `none` and
        // unknown ciphers are explicit errors, never passed through
        // to a kernel that would reject or downgrade them.
        match settings.get("method") {
            None | Some(Value::Null) => {}
            Some(Value::String(raw)) => {
                let raw = raw.trim();
                if !raw.is_empty() && normalize_ss_method(raw).is_none() {
                    return Err(format!(
                        "{ctx}Shadowsocks method 无效: {raw}（支持 2022-blake3-aes-128-gcm/2022-blake3-aes-256-gcm/2022-blake3-chacha20-poly1305/aes-256-gcm/aes-128-gcm/chacha20-ietf-poly1305/xchacha20-ietf-poly1305，留空默认 {SS_DEFAULT_METHOD}）"
                    ));
                }
            }
            Some(other) => {
                return Err(format!("{ctx}settings.method 必须是字符串，当前为 {other}"));
            }
        }
        // Native server PSK: single segment, base64/base64url of
        // exactly the key length for 2022 methods. Empty is left to
        // ensure (it generates on save); a present-but-invalid PSK
        // errors here instead of being silently re-keyed.
        let method = ss_method_from_settings(settings);
        match settings.get("password") {
            None | Some(Value::Null) => {}
            Some(Value::String(pwd)) => {
                if !pwd.trim().is_empty() {
                    normalize_ss2022_server_psk(&method, pwd)
                        .map_err(|e| format!("{ctx}{e}"))?;
                }
            }
            Some(other) => {
                return Err(format!(
                    "{ctx}settings.password 必须是字符串，当前为 {other}"
                ));
            }
        }
    }
    // Protocols that are meaningless or plaintext without TLS/Reality.
    // (The catalog whitelist above already excludes security=none for
    // them; this keeps the actionable message if the catalog changes.)
    if matches!(proto.as_str(), "trojan" | "anytls" | "naive" | "hysteria2" | "tuic")
        && !matches!(sec.as_str(), "tls" | "reality")
    {
        return Err(format!(
            "{ctx}协议 {proto} 必须启用 TLS/Reality，当前 security={sec}"
        ));
    }
    let cert_mode = match security.get("certMode") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(m)) => m.trim().to_ascii_lowercase(),
        Some(other) => {
            return Err(format!("{ctx}certMode 必须是字符串，当前为 {other}"));
        }
    };
    if !matches!(cert_mode.as_str(), "" | "self" | "file" | "acme") {
        return Err(format!(
            "{ctx}certMode 无效: {cert_mode}（支持 self/file/acme）"
        ));
    }
    // VMess legacy/plaintext combinations require TLS.
    if proto == "vmess" {
        validate_vmess_security_combo(settings, &sec)
            .map_err(|e| format!("{ctx}{e}"))?;
    }
    // NaiveProxy with a self-signed certificate defeats its
    // traffic-shape purpose and sing-box naive clients cannot
    // skip verification; refuse certMode=self at save time.
    if proto == "naive" && cert_mode == "self" {
        return Err(format!(
            "{ctx}Naive 不支持自签名证书（certMode=self），请改用 file/acme 可信证书"
        ));
    }
    // Certificate/key pairing + SNI presence for TLS-class
    // protocols. certMode=file must carry both paths; a lone
    // cert or key (any mode) and cert material on a non-TLS
    // security are explicit errors instead of rendering an
    // empty key_path / silently dropping the pair. TLS/Reality
    // without SNI cannot be verified by clients (and Reality
    // serverNames would fall back to a placeholder domain).
    {
        let cert_path = |keys: &[&str]| -> Result<String, String> {
            for key in keys {
                match security.get(*key) {
                    None | Some(Value::Null) => continue,
                    Some(Value::String(t)) => {
                        let t = t.trim().to_string();
                        if !t.is_empty() {
                            return Ok(t);
                        }
                    }
                    Some(other) => {
                        return Err(format!(
                            "{ctx}security.{key} 必须是字符串，当前为 {other}"
                        ));
                    }
                }
            }
            Ok(String::new())
        };
        let cert_file = cert_path(&["certFile", "certPath"])?;
        let key_file = cert_path(&["keyFile", "keyPath"])?;
        if sec != "tls" {
            if cert_mode == "file" || cert_mode == "acme" {
                return Err(format!(
                    "{ctx}certMode={cert_mode} 仅适用于 security=tls，当前 security={sec}，请清空 certMode"
                ));
            }
            if !cert_file.is_empty() || !key_file.is_empty() {
                return Err(format!(
                    "{ctx}certFile/keyFile 仅适用于 security=tls，当前 security={sec}，请清空证书路径"
                ));
            }
        } else if cert_mode == "file" {
            if cert_file.is_empty() || key_file.is_empty() {
                return Err(format!(
                    "{ctx}certMode=file 需要同时填写 certFile 与 keyFile（证书与私钥必须成对）"
                ));
            }
        } else if cert_mode == "self" || cert_mode == "acme" {
            if !cert_file.is_empty() || !key_file.is_empty() {
                return Err(format!(
                    "{ctx}certMode={cert_mode} 不使用 certFile/keyFile，请清空证书路径或改 certMode=file"
                ));
            }
        } else if cert_file.is_empty() != key_file.is_empty() {
            return Err(format!(
                "{ctx}certFile 与 keyFile 必须成对填写（当前只填了{}）",
                if cert_file.is_empty() { "keyFile" } else { "certFile" }
            ));
        }
        for key in ["sni", "serverName"] {
            if let Some(v) = security.get(key) {
                if !v.is_null() && !v.is_string() {
                    return Err(format!(
                        "{ctx}security.{key} 必须是字符串，当前为 {v}"
                    ));
                }
            }
        }
        if let Some(v) = security.get("serverNames") {
            if !v.is_null() {
                let Some(items) = v.as_array() else {
                    return Err(format!(
                        "{ctx}security.serverNames 必须是字符串数组，当前为 {v}"
                    ));
                };
                if items.iter().any(|i| !i.is_string()) {
                    return Err(format!(
                        "{ctx}security.serverNames 必须是字符串数组，当前为 {v}"
                    ));
                }
            }
        }
        if matches!(
            proto.as_str(),
            "naive" | "hysteria2" | "tuic" | "anytls" | "trojan" | "vless" | "vmess"
        ) && matches!(sec.as_str(), "tls" | "reality")
            && resolve_sni(security).trim().is_empty()
        {
            return Err(format!(
                "{ctx}协议 {proto} + security={sec} 需要填写 SNI（证书域名/Reality 伪装域名），不能为空"
            ));
        }
        // QUIC protocols have no uTLS layer: a stored fingerprint
        // is rejected at save (the form already strips it) rather
        // than silently carried. `none` stays legal as an
        // explicit off. Chain rendering likewise never emits
        // utls for these protocols.
        if matches!(proto.as_str(), "hysteria2" | "tuic" | "naive") {
            for key in ["fingerprint", "shadowTlsFingerprint"] {
                if let Some(raw) = security.get(key).and_then(|v| v.as_str()) {
                    let raw = raw.trim();
                    if !raw.is_empty() && !raw.eq_ignore_ascii_case("none") {
                        return Err(format!(
                            "{ctx}协议 {proto} 为 QUIC/Naive，无 uTLS fingerprint，请清空 security.{key}（当前为 {raw}）"
                        ));
                    }
                }
            }
        }
    }
    // ALPN shape + QUIC narrowing: Hysteria2/TUIC negotiate h3
    // only; a stored h2/http1.1 residual (from a TCP protocol
    // edit) is rejected here instead of failing every handshake.
    if let Some(alpn) = security.get("alpn") {
        if !alpn.is_null() {
            let Some(items) = alpn.as_array() else {
                return Err(format!("{ctx}security.alpn 必须是字符串数组，当前为 {alpn}"));
            };
            let mut values: Vec<String> = Vec::new();
            for item in items {
                let Some(t) = item.as_str() else {
                    return Err(format!("{ctx}security.alpn 必须是字符串数组，当前含 {item}"));
                };
                let t = t.trim().to_ascii_lowercase();
                if t.is_empty()
                    || !t.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'/')
                    })
                {
                    return Err(format!("{ctx}security.alpn 值无效: {t}"));
                }
                values.push(t);
            }
            if matches!(proto.as_str(), "hysteria2" | "tuic")
                && !values.is_empty()
                && values != ["h3".to_string()]
            {
                return Err(format!(
                    "{ctx}协议 {proto} 的 ALPN 只能是 h3（当前 {}），请改 alpn=[\"h3\"] 或留空",
                    values.join(",")
                ));
            }
        }
    }
    // Fallbacks only make sense on the raw TCP+TLS form: Xray
    // fallbacks are a TLS-decrypted stream handoff (WS/gRPC/
    // Reality cannot express them), and sing-box trojan/anytls
    // fallback likewise requires TCP+TLS without a transport.
    if fallback_configured(settings, extra) && (net != "tcp" || sec != "tls") {
        return Err(format!(
            "{ctx}fallback/fallbacks 仅支持 TCP+TLS 入站，当前 transport={net} security={sec}，请删除 fallback 或改 TCP+TLS"
        ));
    }
    if cert_mode == "acme" {
        if kernel_type != "singbox" {
            return Err(format!(
                "{ctx}ACME 自动证书目前仅支持 sing-box 内核（证书在 agent 所在机器上由 sing-box 申请）"
            ));
        }
        let sni = resolve_sni(security);
        if sni.is_empty() || sni.parse::<std::net::IpAddr>().is_ok() {
            return Err(format!(
                "{ctx}ACME 需要填写解析到本节点的域名（SNI），不能是 IP 或空"
            ));
        }
    }
    if sec == "shadowtls" && !(kernel_type == "singbox" && proto == "shadowsocks") {
        return Err(format!(
            "{ctx}ShadowTLS 目前仅支持 sing-box + Shadowsocks 组合"
        ));
    }
    if sec == "shadowtls" {
        let pwd = security
            .get("shadowTlsPassword")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if pwd.trim().is_empty() {
            return Err(format!("{ctx}ShadowTLS 需要设置 shadowTlsPassword"));
        }
    }
    // ShadowTLS parameters, validated whenever present (the form
    // may carry defaults on other securities; only shadowtls
    // rendering consumes them).
    if let Some(v) = security.get("shadowTlsVersion") {
        if !v.is_null() {
            let version = v
                .as_i64()
                .or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()));
            if !matches!(version, Some(1..=3)) {
                return Err(format!(
                    "{ctx}shadowTlsVersion 必须是 1/2/3，当前为 {v}"
                ));
            }
        }
    }
    if let Some(v) = security.get("shadowTlsHandshakePort") {
        if !v.is_null() {
            let port = v
                .as_i64()
                .or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()));
            if !matches!(port, Some(1..=65535)) {
                return Err(format!(
                    "{ctx}shadowTlsHandshakePort 必须是 1-65535，当前为 {v}"
                ));
            }
        }
    }
    if let Some(v) = security.get("shadowTlsHandshakeHost") {
        if !v.is_null() {
            let Some(host) = v.as_str() else {
                return Err(format!(
                    "{ctx}shadowTlsHandshakeHost 必须是字符串，当前为 {v}"
                ));
            };
            let host = host.trim();
            if !host.is_empty()
                && (host.contains(|c: char| {
                    c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | ':' | '_')
                }) || host.starts_with('.')
                    || host.ends_with('.'))
            {
                return Err(format!(
                    "{ctx}shadowTlsHandshakeHost 不是合法主机名/IP: {host}"
                ));
            }
        }
    }
    for key in ["fingerprint", "shadowTlsFingerprint"] {
        if let Some(v) = security.get(key) {
            if v.is_null() {
                continue;
            }
            let Some(raw) = v.as_str() else {
                return Err(format!("{ctx}security.{key} 必须是字符串，当前为 {v}"));
            };
            if !raw.trim().is_empty() {
                normalize_utls_fingerprint(raw, &kernel_type)
                    .map_err(|e| format!("{ctx}{e}"))?;
            }
        }
    }
    // Certificate pinning fingerprint (client-side; subscription
    // rendering consumes it): SHA-256 hex, colon-separated allowed.
    if let Some(v) = security.get("certFingerprint") {
        if !v.is_null() {
            let Some(raw) = v.as_str() else {
                return Err(format!(
                    "{ctx}security.certFingerprint 必须是字符串，当前为 {v}"
                ));
            };
            let hex: String = raw
                .trim()
                .chars()
                .filter(|c| !matches!(c, ':' | ' ' | '-'))
                .collect();
            if !hex.is_empty()
                && !(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(format!(
                    "{ctx}certFingerprint 必须是 64 位 SHA-256 十六进制（可带冒号分隔），当前为 {raw}"
                ));
            }
        }
    }
    if let Some(v) = security.get("insecure") {
        if !v.is_null() && !v.is_boolean() && !matches!(v.as_i64(), Some(0 | 1)) {
            return Err(format!("{ctx}security.insecure 必须是布尔值，当前为 {v}"));
        }
    }
    // Reality key material: a present privateKey must be base64url
    // (padded or not) decoding to exactly 32 bytes, and every
    // shortId must be even-length hex of at most 16 chars. Empty
    // values are ensure's job (generate/preserve on save); invalid
    // present values error here rather than pairing a stale pbk or
    // crashing the kernel at startup.
    if sec == "reality" {
        for key in ["realityPrivateKey", "privateKey"] {
            let Some(v) = security.get(key) else { continue };
            if v.is_null() {
                continue;
            }
            let Some(raw) = v.as_str() else {
                return Err(format!(
                    "{ctx}security.{key} 必须是字符串，当前为 {v}"
                ));
            };
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let unpadded = raw.trim_end_matches('=');
            let decoded = if unpadded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                B64_URL_SAFE_NO_PAD.decode(unpadded).ok()
            } else {
                None
            };
            match decoded {
                Some(bytes) if bytes.len() == 32 => {}
                _ => {
                    return Err(format!(
                        "{ctx}Reality privateKey 无效（须为 base64url 编码的 32 字节 X25519 私钥），请重新生成或粘贴正确的私钥"
                    ));
                }
            }
        }
        for key in ["realityShortIds", "shortIds"] {
            let Some(v) = security.get(key) else { continue };
            if v.is_null() {
                continue;
            }
            let Some(items) = v.as_array() else {
                return Err(format!(
                    "{ctx}security.{key} 必须是字符串数组，当前为 {v}"
                ));
            };
            for item in items {
                let Some(sid) = item.as_str() else {
                    return Err(format!(
                        "{ctx}security.{key} 必须是字符串数组，当前含 {item}"
                    ));
                };
                validate_reality_short_id(sid).map_err(|e| format!("{ctx}{e}"))?;
            }
        }
        for key in ["realityShortId", "shortId"] {
            let Some(v) = security.get(key) else { continue };
            if v.is_null() {
                continue;
            }
            let Some(sid) = v.as_str() else {
                return Err(format!(
                    "{ctx}security.{key} 必须是字符串，当前为 {v}"
                ));
            };
            validate_reality_short_id(sid).map_err(|e| format!("{ctx}{e}"))?;
        }
    }
    // VLESS flow: legal values only, and only on TCP(RAW)+TLS/REALITY
    // (XHTTP/WebSocket/gRPC/plaintext carry no flow). A flow left on
    // a non-VLESS protocol is likewise an explicit error, not a
    // silently ignored field.
    match settings.get("flow") {
        None | Some(Value::Null) => {}
        Some(Value::String(flow)) => {
            if proto == "vless" {
                validate_vless_flow(flow, &net, &sec).map_err(|e| format!("{ctx}{e}"))?;
            } else if !flow.trim().is_empty() {
                return Err(format!(
                    "{ctx}flow 仅适用于 VLESS 入站，协议 {proto} 请清空 flow"
                ));
            }
        }
        Some(other) => {
            return Err(format!("{ctx}settings.flow 必须是字符串，当前为 {other}"));
        }
    }
    // VLESS Encryption is Xray-only: `decryption` is the server-side
    // mlkem768x25519plus string (`xray vlessenc`), `encryption` the
    // matching client string stored for share/chain rendering.
    // sing-box has no VLESS Encryption; accepting either field there
    // would silently run unencrypted VLESS. The frontend's "auto"
    // placeholder is not a valid value on Xray either and crashes it
    // at startup, so reject it with an actionable message.
    for key in ["decryption", "encryption"] {
        let Some(raw) = settings.get(key) else { continue };
        if raw.is_null() {
            continue;
        }
        let Some(val) = raw.as_str() else {
            return Err(format!("{ctx}settings.{key} 必须是字符串，当前为 {raw}"));
        };
        let val = val.trim();
        if val.is_empty() || val.eq_ignore_ascii_case("none") {
            continue;
        }
        if proto != "vless" {
            return Err(format!(
                "{ctx}VLESS Encryption 的 {key} 仅适用于 VLESS 入站，协议 {proto} 请清空该字段"
            ));
        }
        if kernel_type != "xray" {
            return Err(format!(
                "{ctx}VLESS Encryption（{key}）仅支持 Xray 内核，{kernel_type} 不支持，请关闭 Encryption 开关或改用 Xray 内核"
            ));
        }
        if !val.starts_with("mlkem768x25519plus.") {
            return Err(format!(
                "{ctx}VLESS Encryption 的 {key} 无效（{val}）：请关闭 Encryption 开关，或填入 xray vlessenc 生成的 mlkem768x25519plus 密钥串"
            ));
        }
    }
    if proto == "mieru" && mux_port > 0 {
        return Err(format!(
            "{ctx}Mieru 不支持 SNI mux（无法绑定 loopback），请取消 mux 端口"
        ));
    }
    // Certificate paths: absolute, no traversal, under agreed prefixes.
    for key in ["certFile", "certPath", "keyFile", "keyPath"] {
        if let Some(path) = security.get(key).and_then(|v| v.as_str()) {
            let path = path.trim();
            if path.is_empty() {
                continue;
            }
            let allowed = ["/etc/ssl/", "/etc/letsencrypt/", "/var/lib/flyx", "/opt/flyx/"]
                .iter()
                .any(|prefix| path.starts_with(prefix));
            if !allowed || path.split('/').any(|seg| seg == "..") {
                return Err(format!(
                    "{ctx}证书路径不在允许目录内: {path}（允许 /etc/ssl、/etc/letsencrypt、/var/lib/flyx*、/opt/flyx）"
                ));
            }
        }
    }
    Ok(())
}

/// Render-time combo check for a stored inbound row.
pub fn validate_inbound_combo(kernel_type: &str, ib: &InboundRow) -> Result<()> {
    validate_inbound_combo_parts(
        kernel_type,
        &ib.protocol,
        &ib.transport,
        &ib.security,
        &ib.settings,
        &ib.extra,
        ib.mux_port,
        &format!("入站 {} ", ib.id),
    )
    .map_err(anyhow::Error::msg)
}

/// Save-time combo check for the inbound create/update routes, which
/// hold the request's transport/security/settings/extra as separate
/// values rather than an InboundRow. This is the full
/// kernel x protocol x transport x security whitelist plus flow and
/// VLESS-Encryption gating; `validate_inbound_settings` alone does
/// not see transport/security and cannot reject e.g. VLESS+WS+Reality,
/// Shadowsocks+WS, sing-box Snell, or flow on XHTTP.
pub fn validate_inbound_combo_pub(
    kernel_type: &str,
    protocol: &str,
    transport: &Value,
    security: &Value,
    settings: &Value,
    extra: &Value,
) -> Result<(), String> {
    validate_inbound_combo_parts(
        kernel_type,
        protocol,
        transport,
        security,
        settings,
        extra,
        0,
        "",
    )
}

pub fn build_kernel_apply_request(
    conn: &Connection,
    kernel_id: i64,
) -> Result<(i64, KernelApplyRequest)> {
    let krow: (i64, String, String, i32) = conn.query_row(
        "SELECT node_id, kernel_type, version, enabled FROM node_kernel WHERE id = ?1",
        params![kernel_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let (node_id, kernel_type, version, enabled) = krow;
    // Download URLs are always the official direct ones; there is no
    // mirror/proxy rewriting. download_via_panel nodes instead get
    // panel-cache tokens filled in at sync time (sync_node_kernel),
    // which needs async panel-side downloads and so cannot happen in
    // this synchronous render.
    let sha_overrides = get_config_value(conn, KERNEL_SHA256_OVERRIDES_KEY).unwrap_or_default();
    let geodata_config = get_config_value(conn, GEODATA_FILES_KEY).unwrap_or_default();
    // M20: an enabled kernel must have a pinned-hash download spec for
    // its exact version; a version change with no spec is an explicit
    // error, never a silent reuse of the binary already on the node.
    // A disabled kernel only needs the stop path, so it is exempt.
    let download = if enabled != 0 {
        Some(
            kernel_download_spec(&kernel_type, &version, &sha_overrides)
                .map_err(|e| anyhow!(e))?,
        )
    } else {
        None
    };
    let geo_data = if enabled != 0 {
        geo_data_specs(&geodata_config).map_err(|e| anyhow!(e))?
    } else {
        vec![]
    };
    let inbounds = load_kernel_inbounds(conn, kernel_id);

    let active_inbounds: Vec<&InboundRow> = inbounds.iter().filter(|i| i.enabled).collect();
    for ib in &active_inbounds {
        validate_inbound_combo(&kernel_type, ib)?;
    }
    // Kernel-version cross-checks that save-time validation cannot
    // do (it does not know the node kernel version): Snell inbound
    // version vs server binary, and sing-box feature floors
    // (naive inbound 1.13, gecko obfs 1.14; WireGuard endpoints
    // 1.11 with a legacy-inbound fallback in the renderer).
    if kernel_type == "snell" {
        validate_snell_kernel_version(&version, &active_inbounds)
            .map_err(anyhow::Error::msg)?;
    }
    if kernel_type == "singbox" {
        for ib in &active_inbounds {
            if ib.protocol == "naive" && !singbox_version_at_least(&version, 1, 13) {
                return Err(anyhow!(
                    "入站 {} Naive 入站需要 sing-box >= 1.13，节点内核版本为 {}，请升级内核或删除该入站",
                    ib.id, version
                ));
            }
            if ib.protocol == "hysteria2"
                && hy2_bbr_profile(&ib.settings)
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    .is_some()
                && !singbox_version_at_least(&version, 1, 14)
            {
                return Err(anyhow!(
                    "入站 {} Hysteria2 bbrProfile 需要 sing-box >= 1.14，节点内核版本为 {}，请升级内核或清空 bbrProfile",
                    ib.id, version
                ));
            }
            if ib.protocol == "hysteria2"
                && hy2_obfs(&ib.settings)
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    .is_some_and(|o| o["type"] == "gecko")
                && !singbox_version_at_least(&version, 1, 14)
            {
                return Err(anyhow!(
                    "入站 {} Hysteria2 gecko obfs 需要 sing-box >= 1.14，节点内核版本为 {}，请升级内核或改用 salamander",
                    ib.id, version
                ));
            }
        }
    }
    let mut ports = Vec::new();
    for ib in &active_inbounds {
        let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
        let network = inbound_network(ib);
        let allow = build_allow_list(conn, ib)?;
        let extra_obj = normalize_extra(&ib.extra);
        let mut hop_from = ib
            .transport
            .get("hopFrom")
            .or_else(|| extra_obj.get("hopFrom"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        let mut hop_to = ib
            .transport
            .get("hopTo")
            .or_else(|| extra_obj.get("hopTo"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        // Hysteria2 port hopping: the agent nft-redirects the whole
        // UDP range to the inbound port; clients learn the range via
        // ports/mport in share links and subscriptions.
        let hopping = settings_port_hopping(&ib.settings)
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
            .or_else(|| {
                if ib.protocol == "hysteria2" {
                    hy2_ports_range(&ib.settings).ok().flatten()
                } else {
                    None
                }
            });
        if let Some((from, to)) = hopping {
            if hop_from > 0 && (hop_from, hop_to) != (from, to) {
                return Err(anyhow!(
                    "入站 {} 端口跳跃与高级配置 hopFrom/hopTo 冲突（{}-{} vs {}-{}），请只保留一处",
                    ib.id, from, to, hop_from, hop_to
                ));
            }
            hop_from = from;
            hop_to = to;
        }

        ports.push(KernelPort {
            inbound_id: ib.id,
            port: eff_port as u16,
            network,
            allow,
            hop_from,
            hop_to,
            limit_up_mbps: ib.rate_up_mbps,
            limit_down_mbps: ib.rate_down_mbps,
        });
    }

    let clients = clients_by_inbound(conn);
    // Per-subscription metering over the kernel stats API. Only
    // xray/singbox expose per-user counters; the stats port is
    // allocated against every other port on the node.
    let stats_users = if matches!(kernel_type.as_str(), "xray" | "singbox") {
        metered_user_ids(&kernel_type, &active_inbounds, &clients)
    } else {
        Vec::new()
    };
    let stats_port = if stats_users.is_empty() {
        0
    } else {
        allocate_stats_port(conn, node_id, &kernel_type)?
    };
    let chain = ChainCtx::load(conn);
    let (files, args, processes) = match kernel_type.as_str() {
        "xray" => render_xray(&active_inbounds, &clients, &chain, stats_port)?,
        "singbox" => render_singbox(&active_inbounds, &clients, &chain, stats_port, &version)?,
        "snell" => render_snell(&active_inbounds)?,
        "mieru" => render_mieru(&active_inbounds, &clients)?,
        other => (
            vec![KernelFile {
                name: "config.json".into(),
                content: json!({"kernel": other}).to_string(),
            }],
            vec![],
            vec![],
        ),
    };

    // Include version + expected hashes so a version/hash change alone
    // produces a new apply hash and cannot be skipped as "unchanged".
    let hash_input = serde_json::to_string(&(
        &files,
        &args,
        &processes,
        &ports,
        &stats_port,
        &stats_users,
        enabled,
        &version,
        &download.as_ref().map(|d| &d.sha256),
    ))?;
    let hash = sha256_hex(hash_input.as_bytes());
    let req = KernelApplyRequest {
        r#type: kernel_type.clone(),
        version: version.clone(),
        download,
        files,
        args,
        processes,
        extras: vec![],
        hash,
        enabled: enabled != 0
            && (!active_inbounds.is_empty() || matches!(kernel_type.as_str(), "xray" | "singbox")),
        ports,
        stats_port,
        stats_users,
        geo_data,
    };
    Ok((node_id, req))
}

/// Firewall network for one inbound port. `udp=false` closes the
/// UDP side for the TCP+UDP protocols; naive QUIC opens UDP in
/// addition to TCP (HTTP/2), naive without QUIC is TCP only;
/// Snell opens UDP too (v5 QUIC proxy mode / UDP relay share the
/// listen port).
fn inbound_network(ib: &InboundRow) -> String {
    let proto = ib.protocol.trim().to_ascii_lowercase();
    let udp = setting_bool_or(&ib.settings, "udp", true);
    match proto.as_str() {
        "hysteria2" | "tuic" | "wireguard" => "udp".into(),
        "naive" => {
            if setting_bool_or(&ib.settings, "quic", false) {
                "tcp,udp".into()
            } else {
                "tcp".into()
            }
        }
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "snell" | "mieru" => {
            if udp {
                "tcp,udp".into()
            } else {
                "tcp".into()
            }
        }
        _ => "tcp".into(),
    }
}

fn build_allow_list(conn: &Connection, ib: &InboundRow) -> Result<Option<Vec<String>>> {
    if !ib.relay_whitelist && ib.whitelist_extra.trim().is_empty() {
        return Ok(None);
    }
    // Fail closed on malformed entries: silently dropping a typo'd CIDR
    // would widen or narrow the whitelist without anyone noticing, and a
    // /0 entry would whitelist the whole internet.
    let mut cidrs = vec!["127.0.0.1/32".to_string(), "::1/128".to_string()];
    let push_validated = |raw: &str, cidrs: &mut Vec<String>| -> Result<()> {
        let normalized = normalize_cidr(raw)
            .ok_or_else(|| anyhow!("入站 {} 白名单条目不合法: {raw}", ib.id))?;
        if normalized.ends_with("/0") {
            return Err(anyhow!(
                "入站 {} 白名单不允许 /0 全网放行: {raw}",
                ib.id
            ));
        }
        cidrs.push(normalized);
        Ok(())
    };
    if ib.relay_whitelist {
        // Queried live from the DB on every render (no cache), with
        // the same口径 as subscription relay entries: only enabled
        // forwards count, so disabling/deleting a forward or relay,
        // or a node IP change, is reflected on the next render
        // instead of whitelisting a stale relay node forever.
        if let Ok(mut stmt) = conn.prepare(
            "SELECT COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''),
                    COALESCE(n.server_ip_v6, '')
             FROM node_inbound_relay r
             JOIN forward f ON f.id = r.forward_id AND f.status = 1
             JOIN forward_port fp ON fp.forward_id = f.id
             JOIN node n ON n.id = fp.node_id
             WHERE r.inbound_id = ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![ib.id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            }) {
                for (server_ip, server_ip_v4, server_ip_v6) in rows.flatten() {
                    // server_ip may hold a hostname while the literal
                    // addresses live in server_ip_v4/v6: whitelist
                    // every candidate that parses as an IP/CIDR. A
                    // relay node with no parseable address at all is
                    // an explicit error, not a silently loopback-only
                    // whitelist that breaks the relay unnoticed.
                    let mut found = false;
                    for cand in [&server_ip, &server_ip_v4, &server_ip_v6] {
                        let t = cand.trim().trim_start_matches('[').trim_end_matches(']');
                        if normalize_cidr(t).is_some() {
                            push_validated(t, &mut cidrs)?;
                            found = true;
                        }
                    }
                    if !found {
                        return Err(anyhow!(
                            "入站 {} 中转节点没有可用的 IP 地址（server_ip/server_ip_v4/server_ip_v6 均非 IP），无法生成中转白名单；请在服务器设置中填写 IP，或用额外放行补充中转机出口 IP",
                            ib.id
                        ));
                    }
                }
            }
        }
    }
    for part in ib.whitelist_extra.split([',', '\n', ' ']) {
        let t = part.trim();
        if !t.is_empty() {
            push_validated(t, &mut cidrs)?;
        }
    }
    cidrs.sort();
    cidrs.dedup();
    Ok(Some(cidrs))
}
fn sec_str<'a>(sec: &'a Value, keys: &[&str]) -> &'a str {
    for k in keys {
        if let Some(s) = sec.get(*k).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            return s;
        }
    }
    ""
}

fn resolve_sni(sec: &Value) -> &str {
    let direct = sec_str(sec, &["sni", "serverName"]).trim();
    if !direct.is_empty() {
        return direct;
    }
    sec.get("serverNames")
        .and_then(|v| v.as_array())
        .and_then(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .find(|t| !t.is_empty())
        })
        .unwrap_or("")
}

fn sec_str_array(sec: &Value, keys: &[&str]) -> Option<Vec<String>> {
    for k in keys {
        if let Some(arr) = sec.get(*k).and_then(|v| v.as_array()) {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToString::to_string)
                .collect();
            if !items.is_empty() {
                return Some(items);
            }
        }
    }
    None
}

fn normalize_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(match ip {
            std::net::IpAddr::V4(_) => format!("{ip}/32"),
            std::net::IpAddr::V6(_) => format!("{ip}/128"),
        });
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip = ip_part.trim().parse::<std::net::IpAddr>().ok()?;
        let prefix: u8 = prefix_part.trim().parse().ok()?;
        let max_prefix = match ip {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if prefix <= max_prefix {
            return Some(format!("{ip}/{prefix}"));
        }
    }
    None
}

fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let t = raw.trim();
    if t.is_empty() {
        return ("www.microsoft.com".into(), default_port);
    }
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((host, port_s)) = rest.split_once("]:") {
            let port = port_s.parse().unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    if let Some((host, port_s)) = t.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_s.parse::<u16>() {
                return (host.to_string(), port);
            }
        }
    }
    (t.to_string(), default_port)
}

fn xray_domain_strategy(strategy: &str) -> Option<&'static str> {
    match strategy {
        "ipv4_only" => Some("UseIPv4"),
        "ipv6_only" => Some("UseIPv6"),
        "prefer_ipv4" => Some("UseIPv4v6"),
        "prefer_ipv6" => Some("UseIPv6v4"),
        _ => None,
    }
}

/// Xray rendering uses the current config schema throughout:
/// inbound `settings.users[]` (renamed from clients[]/accounts[]) and
/// flat chain outbounds (settings.address/port/...; nested
/// vnext[]/servers[] removed upstream). Nodes must run an Xray
/// release that accepts both spellings (users[] rename landed
/// 2026-05; flat outbounds earlier) — older cores silently ignore
/// unknown fields, which would drop every user.
fn render_xray(
    inbounds: &[&InboundRow],
    clients: &HashMap<i64, Vec<ClientCred>>,
    chain: &ChainCtx,
    stats_port: u16,
) -> Result<(Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>)> {
    let (chain_tags, chain_outbounds) = collect_chain_outbounds("xray", inbounds, chain)?;
    // Parse + expand split rules up front so category/matcher errors
    // surface before any config is produced.
    let mut per_ib_rules: Vec<Vec<(SplitRule, Matchers)>> = Vec::new();
    for ib in inbounds {
        let mut expanded = Vec::new();
        for rule in parse_split_rules(ib.id, &ib.split_rules)? {
            let matchers = expand_matchers("xray", ib.id, &rule)?;
            expanded.push((rule, matchers));
        }
        per_ib_rules.push(expanded);
    }
    let mut strategy_outbounds: Vec<String> = Vec::new();
    let mut routing_rules: Vec<Value> = Vec::new();

    let mut xray_inbounds: Vec<Value> = inbounds
        .iter()
        .enumerate()
        .map(|(idx, ib)| -> Result<Value> {
            let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
            let eff_listen = if ib.mux_port > 0 {
                "127.0.0.1"
            } else if ib.listen.is_empty() {
                "::"
            } else {
                ib.listen.as_str()
            };
            let net_type = ib
                .transport
                .get("type")
                .and_then(|v| v.as_str())
                .filter(|t| !t.trim().is_empty())
                .unwrap_or("tcp");
            let sec_type = ib
                .security
                .get("type")
                .and_then(|v| v.as_str())
                .filter(|t| !t.trim().is_empty())
                .unwrap_or("none");
            let mut stream = json!({
                "network": net_type,
                "security": sec_type,
            });
            if ib.accept_proxy_protocol
                || setting_bool_or(&ib.settings, "tcpFastOpen", false)
            {
                let mut sockopt = json!({});
                if ib.accept_proxy_protocol {
                    sockopt["acceptProxyProtocol"] = json!(true);
                }
                if setting_bool_or(&ib.settings, "tcpFastOpen", false) {
                    sockopt["tcpFastOpen"] = json!(true);
                }
                stream["sockopt"] = sockopt;
            }

            let path = ib.transport.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("/");
            let host = ib.transport.get("host").and_then(|v| v.as_str()).unwrap_or("");
            let net_norm = normalize_net(net_type);
            let tfields = validate_transport_fields("xray", &net_norm, &ib.transport)
                .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
            match net_norm.as_str() {
                "ws" => {
                    // Inbound early data needs no field: the
                    // client threshold rides its path `?ed=N`
                    // (validated consistent with maxEarlyData).
                    let mut ws = json!({ "path": path });
                    if !host.is_empty() {
                        ws["host"] = json!(host);
                    }
                    if let Some(headers) = &tfields.headers {
                        let mut headers = headers.clone();
                        if !host.is_empty() {
                            headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
                        }
                        if !headers.is_empty() {
                            ws["headers"] = Value::Object(headers);
                        }
                    }
                    stream["wsSettings"] = ws;
                }
                "grpc" => {
                    let sn = ib.transport.get("serviceName").and_then(|v| v.as_str()).unwrap_or("");
                    let mut grpc = json!({ "serviceName": sn });
                    if let Some(authority) = &tfields.authority {
                        grpc["authority"] = json!(authority);
                    }
                    if tfields.multi_mode == Some(true) {
                        grpc["multiMode"] = json!(true);
                    }
                    stream["grpcSettings"] = grpc;
                }
                "xhttp" => {
                    let mode = ib.transport.get("mode").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("auto");
                    let mut xh = json!({ "path": path, "mode": mode });
                    if !host.is_empty() {
                        xh["host"] = json!(host);
                    }
                    stream["xhttpSettings"] = xh;
                }
                "httpupgrade" => {
                    let mut hu = json!({ "path": path });
                    if !host.is_empty() {
                        hu["host"] = json!(host);
                    }
                    stream["httpupgradeSettings"] = hu;
                }
                _ => {}
            }

            let sni = resolve_sni(&ib.security);
            if sec_type == "reality" {
                let dest = sec_str(&ib.security, &["realityDest", "dest"]);
                if sni.is_empty() {
                    return Err(anyhow!(
                        "入站 {} Reality 需要填写 SNI（伪装域名），不能为空",
                        ib.id
                    ));
                }
                let dest_val = if !dest.is_empty() {
                    dest.to_string()
                } else {
                    format!("{sni}:443")
                };
                let server_names = sec_str_array(&ib.security, &["serverNames"])
                    .unwrap_or_else(|| vec![sni.to_string()]);
                let private_key = sec_str(&ib.security, &["realityPrivateKey", "privateKey"]);
                let short_ids = sec_str_array(&ib.security, &["realityShortIds", "shortIds"])
                    .unwrap_or_else(|| vec![String::new()]);
                let mut reality = json!({
                    "dest": dest_val,
                    "serverNames": server_names,
                    "privateKey": private_key,
                    "shortIds": short_ids,
                });
                // Xray >= 26.7 defaults minClientVer to 26.3.27, which
                // rejects mihomo/sing-box clients (they report 1.8.x).
                // Default to 1.8.0 for compatibility unless admin set one.
                let min_ver = sec_str(&ib.security, &["realityMinClientVer", "minClientVer"]);
                reality["minClientVer"] = json!(if min_ver.is_empty() { "1.8.0" } else { min_ver });
                let xver = ib
                    .security
                    .get("realityXver")
                    .or_else(|| ib.security.get("xver"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if xver > 0 {
                    reality["xver"] = json!(xver);
                }
                stream["realitySettings"] = reality;
            } else if sec_type == "tls" {
                // Whitelist TLS fields instead of cloning the whole
                // user-supplied object into the agent config.
                let mut tls_obj = json!({});
                if let Some(src) = ib.security.get("tls").filter(|v| v.is_object()) {
                    for key in [
                        "serverName", "alpn", "minVersion", "maxVersion", "cipherSuites",
                        "rejectUnknownSni", "disableSystemRoot", "enableSessionResumption",
                    ] {
                        if let Some(v) = src.get(key) {
                            tls_obj[key] = v.clone();
                        }
                    }
                }
                if !sni.is_empty() {
                    tls_obj["serverName"] = json!(sni);
                }
                if let Some(alpn) = sec_str_array(&ib.security, &["alpn"]) {
                    tls_obj["alpn"] = json!(alpn);
                }
                if matches!(
                    ib.protocol.as_str(),
                    "naive" | "hysteria2" | "tuic" | "anytls" | "trojan" | "vless"
                        | "vmess"
                ) && sni.trim().is_empty()
                {
                    return Err(anyhow!(
                        "入站 {} 协议 {} + security=tls 需要填写 SNI（证书域名），不能为空",
                        ib.id, ib.protocol
                    ));
                }
                let cert_file = sec_str(&ib.security, &["certFile", "certPath"]).trim();
                let key_file = sec_str(&ib.security, &["keyFile", "keyPath"]).trim();
                if cert_file.is_empty() != key_file.is_empty() {
                    return Err(anyhow!(
                        "入站 {} certFile 与 keyFile 必须成对填写（证书与私钥缺一不可）",
                        ib.id
                    ));
                }
                if !cert_file.is_empty() && !key_file.is_empty() {
                    tls_obj["certificates"] = json!([{
                        "certificateFile": cert_file,
                        "keyFile": key_file,
                    }]);
                }
                stream["tlsSettings"] = tls_obj;
            }

            let creds = clients_for(clients, ib);
            // Native settings.fallbacks renders here; extra
            // settings.fallbacks deep-merges over it below. Both
            // present and different is a conflict, not a silent win.
            let native_fallbacks = ib
                .settings
                .get("fallbacks")
                .filter(|f| f.as_array().is_some_and(|a| !a.is_empty()))
                .cloned();
            if let Some(native) = &native_fallbacks {
                let extra_fb = normalize_extra(&ib.extra)
                    .get("settings")
                    .and_then(|s| s.get("fallbacks"))
                    .cloned();
                if let Some(extra_fb) = extra_fb {
                    if &extra_fb != native {
                        return Err(anyhow!(
                            "入站 {} fallbacks 在 settings 与高级配置中不一致，请只保留一处",
                            ib.id
                        ));
                    }
                }
            }
            let settings = match ib.protocol.as_str() {
                "vless" => {
                    let mut s = json!({
                        "users": creds.iter().map(|c| json!({
                            "id": c.uuid,
                            "email": c.label(),
                            "flow": gated_vless_flow(&ib.settings, net_type, sec_type),
                        })).collect::<Vec<_>>(),
                        "decryption": ib.settings.get("decryption").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("none"),
                    });
                    if let Some(fb) = &native_fallbacks {
                        s["fallbacks"] = fb.clone();
                    }
                    s
                }
                "vmess" => {
                    // alterId rendered exactly as stored so the
                    // inbound header mode matches share/chain.
                    let alter_id = vmess_alter_id(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    json!({
                        "users": creds.iter().map(|c| json!({
                            "id": c.uuid,
                            "email": c.label(),
                            "alterId": alter_id,
                        })).collect::<Vec<_>>()
                    })
                }
                "trojan" => {
                    let mut s = json!({
                        "users": creds.iter().map(|c| json!({
                            "password": c.password,
                            "email": c.label(),
                        })).collect::<Vec<_>>()
                    });
                    if let Some(fb) = &native_fallbacks {
                        s["fallbacks"] = fb.clone();
                    }
                    s
                }
                "shadowsocks" => {
                    let method = ss_method_from_settings(&ib.settings);
                    // Standard-base64 server PSK; invalid stored
                    // values error instead of rendering a config
                    // Xray rejects at startup. (udpOverTcp has no
                    // Xray inbound field — UoT framing rides the
                    // plain TCP inbound; multiplex on Xray is
                    // rejected in validation.)
                    let server_pwd = normalize_ss2022_server_psk(
                        &method,
                        ib.settings.get("password").and_then(|v| v.as_str()).unwrap_or(""),
                    )
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    let network = if setting_bool_or(&ib.settings, "udp", true) {
                        "tcp,udp"
                    } else {
                        "tcp"
                    };
                    // ssSubscriptionUsers switch: on renders one user
                    // per entitled subscription (2022 derived PSK, or
                    // the subscription password itself for legacy AEAD
                    // methods, which Xray also supports multi-user);
                    // off renders only the shared inbound password.
                    if !ss_subscription_users_enabled(&ib.settings, &method) {
                        json!({
                            "method": method,
                            "password": server_pwd,
                            "network": network,
                        })
                    } else if let Some(key_len) = ss2022_key_len(&method) {
                        json!({
                            "method": method,
                            "password": server_pwd,
                            "network": network,
                            "users": creds.iter().map(|c| json!({
                                "password": derive_ss2022_user_psk(ib.id, &c.password, key_len),
                                "email": c.label(),
                            })).collect::<Vec<_>>(),
                        })
                    } else {
                        json!({
                            "method": method,
                            "password": server_pwd,
                            "network": network,
                            "users": creds.iter().map(|c| json!({
                                "password": c.password,
                                "email": c.label(),
                                "method": method,
                            })).collect::<Vec<_>>(),
                        })
                    }
                }
                "socks" | "http" => {
                    let users: Vec<Value> = creds
                        .iter()
                        .map(|c| json!({ "user": c.label(), "pass": c.password }))
                        .collect();
                    if ib.protocol == "socks" {
                        json!({
                            "udp": setting_bool_or(&ib.settings, "udp", true),
                            "auth": "password",
                            "users": users,
                        })
                    } else {
                        json!({ "users": users })
                    }
                }
                "wireguard" => {
                    let wg = wg_fields(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    let mut peer = json!({
                        "publicKey": ib.settings.get("peerPublicKey").and_then(|v| v.as_str()).unwrap_or(""),
                        "allowedIPs": wg.allowed_ips,
                    });
                    if let Some(psk) = &wg.pre_shared_key {
                        peer["preSharedKey"] = json!(psk);
                    }
                    if let Some(keepalive) = wg.keepalive {
                        peer["keepAlive"] = json!(keepalive);
                    }
                    let mut settings = json!({
                        "secretKey": ib.settings.get("privateKey").and_then(|v| v.as_str()).unwrap_or(""),
                        "peers": [peer],
                    });
                    if let Some(mtu) = wg.mtu {
                        settings["mtu"] = json!(mtu);
                    }
                    settings
                }
                // validate_inbound_combo rejects anything else before render.
                _ => json!({}),
            };

            let in_tag = format!("in-{}", ib.id);
            let strat = ib.outbound_ip_strategy.as_str();
            let direct_tag = if xray_domain_strategy(strat).is_some() {
                if !strategy_outbounds.iter().any(|s| s == strat) {
                    strategy_outbounds.push(strat.to_string());
                }
                format!("direct-{strat}")
            } else {
                "direct".to_string()
            };

            // udp=false: relayed UDP from this inbound is blocked
            // at routing (the TCP listen itself is unaffected);
            // this wins over admin split rules for UDP traffic.
            if !setting_bool_or(&ib.settings, "udp", true)
                && ib.protocol != "wireguard"
            {
                routing_rules.push(json!({
                    "type": "field",
                    "inboundTag": [&in_tag],
                    "network": "udp",
                    "outboundTag": "block",
                }));
            }
            let mut needs_sniffing = false;
            for (rule, matchers) in &per_ib_rules[idx] {
                if !matchers.domains.is_empty() {
                    needs_sniffing = true;
                }
                let out_tag: &str = match rule.action.as_str() {
                    "block" => "block",
                    "proxy" => chain_tags
                        .get(&rule.outbound_id)
                        .map(|t| t.as_str())
                        .unwrap_or("direct"),
                    _ => direct_tag.as_str(),
                };
                let mut routing_rule = json!({
                    "type": "field",
                    "inboundTag": [&in_tag],
                    "outboundTag": out_tag,
                });
                if !matchers.domains.is_empty() {
                    routing_rule["domain"] = json!(matchers.domains);
                }
                if !matchers.ips.is_empty() {
                    routing_rule["ip"] = json!(matchers.ips);
                }
                if rule.action == "proxy"
                    && setting_bool_or(&ib.settings, "udp", true)
                    && chain_target_needs_udp_route_reject("xray", chain, rule.outbound_id)
                {
                    let mut reject = routing_rule.clone();
                    reject["network"] = json!("udp");
                    reject["outboundTag"] = json!("block");
                    routing_rules.push(reject);
                }
                routing_rules.push(routing_rule);
            }
            // Egress SSRF guard (private tier): after explicit admin
            // split rules (their intent), before the default outbound.
            // RFC1918/ULA is blocked unless an admin rule above matched
            // AND the agent-local allow_private_targets policy permits
            // (agent nft egress guard is the final arbiter). The
            // always-forbidden tier is a global rule ahead of every
            // admin rule (cfg assembly) and cannot be re-opened.
            routing_rules.push(json!({
                "type": "field",
                "inboundTag": [&in_tag],
                "ip": xray_cidrs(EGRESS_PRIVATE_CIDRS),
                "outboundTag": "block",
            }));
            // Unmatched traffic: default_block wins over a default
            // chain outbound (UI keeps them exclusive); otherwise the
            // chain target, else the (possibly strategy) direct.
            if ib.default_block {
                routing_rules.push(json!({
                    "type": "field",
                    "inboundTag": [&in_tag],
                    "outboundTag": "block",
                }));
            } else if ib.outbound_id > 0 {
                if let Some(tag) = chain_tags.get(&ib.outbound_id) {
                    if setting_bool_or(&ib.settings, "udp", true)
                        && chain_target_needs_udp_route_reject(
                            "xray",
                            chain,
                            ib.outbound_id,
                        )
                    {
                        routing_rules.push(json!({
                            "type": "field",
                            "inboundTag": [&in_tag],
                            "network": "udp",
                            "outboundTag": "block",
                        }));
                    }
                    routing_rules.push(json!({
                        "type": "field",
                        "inboundTag": [&in_tag],
                        "outboundTag": tag,
                    }));
                }
            } else {
                if direct_tag != "direct" {
                    routing_rules.push(json!({
                        "type": "field",
                        "inboundTag": [&in_tag],
                        "outboundTag": direct_tag,
                    }));
                }
            }

            // WireGuard is its own UDP transport in Xray; a
            // streamSettings network of "udp" is rejected at startup
            // ("unknown transport protocol: udp") and kills the kernel.
            // Domain split rules only match IP-destined traffic when
            // sniffing extracts the domain; routeOnly keeps the
            // original destination for dialing.
            let sniffing = if needs_sniffing {
                Some(json!({
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": true,
                }))
            } else {
                None
            };
            let mut obj = if ib.protocol == "wireguard" {
                json!({
                    "tag": in_tag,
                    "listen": eff_listen,
                    "port": eff_port,
                    "protocol": ib.protocol,
                    "settings": settings,
                })
            } else {
                json!({
                    "tag": in_tag,
                    "listen": eff_listen,
                    "port": eff_port,
                    "protocol": ib.protocol,
                    "settings": settings,
                    "streamSettings": stream,
                })
            };
            if let Some(sn) = sniffing {
                obj["sniffing"] = sn;
            }
            // Advanced config (extra) deep-merge: sniffing/sockopt and
            // friends land here; identity/credential paths conflict
            // loudly instead of being silently overridden.
            merge_advanced_extra(ib, &mut obj)?;
            Ok(obj)
        })
        .collect::<Result<Vec<Value>>>()?;

    let mut outbounds = vec![
        json!({ "tag": "direct", "protocol": "freedom" }),
        json!({ "tag": "block", "protocol": "blackhole" }),
    ];
    outbounds.extend(chain_outbounds);
    for strat in strategy_outbounds {
        if let Some(ds) = xray_domain_strategy(&strat) {
            outbounds.push(json!({
                "tag": format!("direct-{strat}"),
                "protocol": "freedom",
                "streamSettings": {
                    "sockopt": {
                        "domainStrategy": ds,
                    }
                }
            }));
        }
    }

    // Per-user stats API (traffic metering): dokodemo-door inbound on
    // loopback only, routed to the api outbound tag. The api routing
    // rule must precede the always-forbidden egress guard below —
    // the api destination is 127.0.0.1, which the guard would block.
    // Only StatsService is exposed (no HandlerService: the agent
    // must not be able to add users/inbounds through this port, and
    // neither must any other local process that reaches it).
    let mut all_rules: Vec<Value> = Vec::new();
    if stats_port > 0 {
        xray_inbounds.push(json!({
            "tag": "api",
            "listen": "127.0.0.1",
            "port": stats_port,
            "protocol": "dokodemo-door",
            "settings": { "address": "127.0.0.1" },
        }));
        all_rules.push(json!({
            "type": "field",
            "inboundTag": ["api"],
            "outboundTag": "api",
        }));
    }
    let mut cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": xray_inbounds,
        "outbounds": outbounds,
    });
    if stats_port > 0 {
        cfg["api"] = json!({ "tag": "api", "services": ["StatsService"] });
        cfg["stats"] = json!({});
        cfg["policy"] = json!({
            "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true } }
        });
    }
    // Egress SSRF guard (always-forbidden tier) ahead of every admin
    // rule: metadata/loopback/link-local/CGNAT/reserved destinations
    // are blocked no matter what split rules say. IPOnDemand resolves
    // domain destinations before IP rules are evaluated, so a domain
    // rebinding to a forbidden address matches the guard; the IP
    // guard also matches the original destination IP when sniffing
    // (routeOnly) supplies a spoofed SNI/Host domain.
    all_rules.push(json!({
        "type": "field",
        "ip": xray_cidrs(ALWAYS_FORBIDDEN_CIDRS),
        "outboundTag": "block",
    }));
    all_rules.extend(routing_rules);
    cfg["routing"] = json!({
        "domainStrategy": "IPOnDemand",
        "rules": all_rules,
    });

    Ok((
        vec![KernelFile {
            name: "config.json".into(),
            content: serde_json::to_string_pretty(&cfg).unwrap_or_default(),
        }],
        vec!["run".into(), "-c".into(), "config.json".into()],
        vec![],
    ))
}

fn render_singbox(
    inbounds: &[&InboundRow],
    clients: &HashMap<i64, Vec<ClientCred>>,
    chain: &ChainCtx,
    stats_port: u16,
    kernel_version: &str,
) -> Result<(Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>)> {
    let (chain_tags, chain_outbounds) = collect_chain_outbounds("singbox", inbounds, chain)?;
    let mut per_ib_rules: Vec<Vec<(SplitRule, Matchers)>> = Vec::new();
    for ib in inbounds {
        let mut expanded = Vec::new();
        for rule in parse_split_rules(ib.id, &ib.split_rules)? {
            let matchers = expand_matchers("singbox", ib.id, &rule)?;
            expanded.push((rule, matchers));
        }
        per_ib_rules.push(expanded);
    }
    let mut route_rules: Vec<Value> = Vec::new();

    // (inbounds, endpoints): WireGuard renders as an endpoint on
    // sing-box >= 1.11 (the legacy wireguard inbound is deprecated
    // and removed in later releases); older kernels keep the
    // legacy inbound form.
    let wg_endpoint = singbox_version_at_least(kernel_version, 1, 11);
    let (sb_inbounds, sb_endpoints): (Vec<Value>, Vec<Value>) = {
        let pairs: Vec<(Vec<Value>, Vec<Value>)> = inbounds
        .iter()
        .enumerate()
        .map(|(idx, ib)| -> Result<(Vec<Value>, Vec<Value>)> {
            let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
            let eff_listen = if ib.mux_port > 0 {
                "127.0.0.1"
            } else if ib.listen.is_empty() {
                "::"
            } else {
                ib.listen.as_str()
            };
            let in_tag = format!("in-{}", ib.id);
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!(ib.protocol));
            obj.insert("tag".into(), json!(&in_tag));
            obj.insert("listen".into(), json!(eff_listen));
            obj.insert("listen_port".into(), json!(eff_port));

            let creds = clients_for(clients, ib);
            match ib.protocol.as_str() {
                "hysteria2" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "name": c.label(), "password": c.password })).collect::<Vec<_>>()),
                    );
                    if let Some(obfs) = hy2_obfs(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    {
                        obj.insert("obfs".into(), obfs);
                    }
                    if let Some(up) = bandwidth_mbps(
                        &ib.settings,
                        &["up", "upMbps", "up_mbps"],
                        "Hysteria2 up",
                    )
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    {
                        obj.insert("up_mbps".into(), json!(up));
                    }
                    if let Some(down) = bandwidth_mbps(
                        &ib.settings,
                        &["down", "downMbps", "down_mbps"],
                        "Hysteria2 down",
                    )
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    {
                        obj.insert("down_mbps".into(), json!(down));
                    }
                    if setting_bool_alias(
                        &ib.settings,
                        &["ignoreClientBandwidth", "ignore_client_bandwidth"],
                        "settings.ignoreClientBandwidth",
                    )
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                        == Some(true)
                    {
                        obj.insert("ignore_client_bandwidth".into(), json!(true));
                    }
                    if let Some(profile) = hy2_bbr_profile(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    {
                        obj.insert("bbr_profile".into(), json!(profile));
                    }
                    // hop_interval has no sing-box inbound field;
                    // it is validated at save and rendered on
                    // chain/subscription outbounds.
                    // Masquerade: unauthenticated HTTP/3 visitors get
                    // the configured site reverse-proxied by sing-box.
                    if let Some(masq) = ib.settings.get("masquerade").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                        obj.insert("masquerade".into(), json!(masq));
                    }
                }
                "tuic" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({
                            "name": c.label(),
                            "uuid": c.uuid,
                            "password": c.password,
                        })).collect::<Vec<_>>()),
                    );
                    let congestion = congestion_control(&ib.settings, "tuic")
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                        .unwrap_or_else(|| "bbr".to_string());
                    obj.insert("congestion_control".into(), json!(congestion));
                    let (auth_timeout, heartbeat, zero_rtt, _) =
                        tuic_fields(&ib.settings)
                            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    if let Some(secs) = auth_timeout {
                        obj.insert("auth_timeout".into(), json!(format!("{secs}s")));
                    }
                    if zero_rtt == Some(true) {
                        obj.insert("zero_rtt_handshake".into(), json!(true));
                    }
                    if let Some(secs) = heartbeat {
                        obj.insert("heartbeat".into(), json!(format!("{secs}s")));
                    }
                    // udp_over_stream is outbound-only in
                    // sing-box; validated at save, rendered on
                    // chain/subscription outbounds.
                }
                "trojan" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "name": c.label(), "password": c.password })).collect::<Vec<_>>()),
                    );
                    let (fallback, for_alpn) = singbox_fallbacks(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    if let Some(fallback) = fallback {
                        obj.insert("fallback".into(), fallback);
                    }
                    if let Some(for_alpn) = for_alpn {
                        obj.insert("fallback_for_alpn".into(), for_alpn);
                    }
                }
                "anytls" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "name": c.label(), "password": c.password })).collect::<Vec<_>>()),
                    );
                    // Always explicit: unset settings get the panel
                    // default scheme, not the sing-anytls built-in.
                    let scheme = anytls_padding_scheme(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    obj.insert("padding_scheme".into(), json!(scheme));
                    let (fallback, for_alpn) = singbox_fallbacks(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    if let Some(fallback) = fallback {
                        obj.insert("fallback".into(), fallback);
                    }
                    if let Some(for_alpn) = for_alpn {
                        obj.insert("fallback_for_alpn".into(), for_alpn);
                    }
                }
                "naive" => {
                    // sing-box naive inbound users key the login as
                    // `username` (like socks/http), not `name` like
                    // trojan/anytls; the client side already renders
                    // `username` (subscription outbound + share URI).
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "username": c.label(), "password": c.password })).collect::<Vec<_>>()),
                    );
                    // Listen network: QUIC (UDP) in addition to
                    // HTTP/2 (TCP) when settings.quic is on, TCP
                    // only otherwise. udpOverTcp/extraHeaders/
                    // insecureConcurrency are outbound-only and are
                    // validated/stored for chain+subscription, never
                    // written to the inbound.
                    let quic = setting_bool(&ib.settings, "quic")
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                        .unwrap_or(false);
                    obj.insert(
                        "network".into(),
                        json!(if quic { "tcp,udp" } else { "tcp" }),
                    );
                    if let Some(congestion) =
                        congestion_control(&ib.settings, "naive")
                            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    {
                        obj.insert("quic_congestion_control".into(), json!(congestion));
                    }
                }
                "vless" => {
                    let net_type = ib.transport.get("type").and_then(|v| v.as_str()).unwrap_or("tcp");
                    let sec_type = ib.security.get("type").and_then(|v| v.as_str()).unwrap_or("none");
                    let flow = gated_vless_flow(&ib.settings, net_type, sec_type);
                    let users: Vec<Value> = creds
                        .iter()
                        .map(|c| {
                            let mut user_obj = json!({ "name": c.label(), "uuid": c.uuid });
                            if !flow.is_empty() {
                                user_obj["flow"] = json!(flow);
                            }
                            user_obj
                        })
                        .collect();
                    obj.insert("users".into(), json!(users));
                }
                "vmess" => {
                    let alter_id = vmess_alter_id(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({
                            "name": c.label(),
                            "uuid": c.uuid,
                            "alter_id": alter_id,
                        })).collect::<Vec<_>>()),
                    );
                }
                "shadowsocks" => {
                    let method = ss_method_from_settings(&ib.settings);
                    obj.insert("method".into(), json!(&method));
                    // Standard-base64 single-segment server PSK;
                    // invalid stored values error explicitly.
                    // udpOverTcp has no sing-box inbound field (it
                    // is outbound-only; UoT framing rides the plain
                    // TCP inbound), so it is validated but not
                    // rendered here.
                    let server_pwd = normalize_ss2022_server_psk(
                        &method,
                        ib.settings.get("password").and_then(|v| v.as_str()).unwrap_or(""),
                    )
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    obj.insert("password".into(), json!(server_pwd));
                    obj.insert(
                        "network".into(),
                        json!(if setting_bool_or(&ib.settings, "udp", true) {
                            "tcp,udp"
                        } else {
                            "tcp"
                        }),
                    );
                    if setting_bool_or(&ib.settings, "multiplex", false) {
                        obj.insert(
                            "multiplex".into(),
                            json!({ "enabled": true, "padding": true }),
                        );
                    }
                    if let Some(key_len) = ss2022_key_len(&method) {
                        if ss_subscription_users_enabled(&ib.settings, &method) {
                            obj.insert(
                                "users".into(),
                                json!(creds.iter().map(|c| json!({
                                    "name": c.label(),
                                    "password": derive_ss2022_user_psk(ib.id, &c.password, key_len),
                                })).collect::<Vec<_>>()),
                            );
                        }
                    }
                }
                "wireguard" => {
                    let wg = wg_fields(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                    // Endpoint form (>= 1.11): no listen address,
                    // address/mtu on the endpoint, peer knobs on
                    // the peer. Legacy inbound form keeps listen +
                    // local_address.
                    if wg_endpoint {
                        obj.remove("listen");
                        obj.insert("address".into(), json!(wg.address));
                    } else {
                        obj.insert("local_address".into(), json!(wg.address));
                    }
                    if let Some(mtu) = wg.mtu {
                        obj.insert("mtu".into(), json!(mtu));
                    }
                    obj.insert(
                        "private_key".into(),
                        json!(ib.settings.get("privateKey").and_then(|v| v.as_str()).unwrap_or("")),
                    );
                    let mut peer = json!({
                        "public_key": ib.settings.get("peerPublicKey").and_then(|v| v.as_str()).unwrap_or(""),
                        "allowed_ips": wg.allowed_ips,
                    });
                    if let Some(psk) = &wg.pre_shared_key {
                        peer["pre_shared_key"] = json!(psk);
                    }
                    if let Some(reserved) = &wg.reserved {
                        peer["reserved"] = json!(reserved);
                    }
                    if let Some(keepalive) = wg.keepalive {
                        peer["persistent_keepalive_interval"] = json!(keepalive);
                    }
                    if let Some(address) = &wg.peer_address {
                        peer["address"] = json!(address);
                    }
                    if let Some(port) = wg.peer_port {
                        peer["port"] = json!(port);
                    }
                    obj.insert("peers".into(), json!([peer]));
                }
                "socks" | "http" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "username": c.label(), "password": c.password })).collect::<Vec<_>>()),
                    );
                }
                _ => {}
            }
            if ib.protocol != "wireguard"
                && setting_bool_or(&ib.settings, "tcpFastOpen", false)
            {
                obj.insert("tcp_fast_open".into(), json!(true));
            }

            let net_type = ib.transport.get("type").and_then(|v| v.as_str()).unwrap_or("tcp");
            let net_norm = normalize_net(net_type);
            let path = ib.transport.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("/");
            let host = ib.transport.get("host").and_then(|v| v.as_str()).unwrap_or("");
            let tfields = validate_transport_fields("singbox", &net_norm, &ib.transport)
                .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
            match net_norm.as_str() {
                "ws" => {
                    let mut tr = json!({ "type": "ws", "path": path });
                    let mut headers = tfields.headers.clone().unwrap_or_default();
                    if !host.is_empty() {
                        headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
                        headers.insert("Host".into(), json!(host));
                    }
                    if !headers.is_empty() {
                        tr["headers"] = Value::Object(headers);
                    }
                    if let Some(n) = tfields.max_early_data {
                        tr["max_early_data"] = json!(n);
                        tr["early_data_header_name"] =
                            json!("Sec-WebSocket-Protocol");
                    }
                    obj.insert("transport".into(), tr);
                }
                "grpc" => {
                    let sn = ib.transport.get("serviceName").and_then(|v| v.as_str()).unwrap_or("");
                    obj.insert("transport".into(), json!({ "type": "grpc", "service_name": sn }));
                }
                "httpupgrade" => {
                    let mut tr = json!({ "type": "httpupgrade", "path": path });
                    if !host.is_empty() {
                        tr["host"] = json!(host);
                    }
                    obj.insert("transport".into(), tr);
                }
                "http" => {
                    let mut tr = json!({ "type": "http", "path": path });
                    if !host.is_empty() {
                        tr["host"] = json!([host]);
                    }
                    obj.insert("transport".into(), tr);
                }
                _ => {}
            }

            let sec_type = ib.security.get("type").and_then(|v| v.as_str()).unwrap_or("none");
            if sec_type == "tls" || sec_type == "reality" {
                let sni = resolve_sni(&ib.security);
                if matches!(
                    ib.protocol.as_str(),
                    "naive" | "hysteria2" | "tuic" | "anytls" | "trojan" | "vless"
                        | "vmess"
                ) && sni.trim().is_empty()
                {
                    return Err(anyhow!(
                        "入站 {} 协议 {} + security={} 需要填写 SNI（证书域名/Reality 伪装域名），不能为空",
                        ib.id, ib.protocol, sec_type
                    ));
                }
                let mut tls = json!({
                    "enabled": true,
                    "server_name": sni,
                });
                if sec_type == "reality" {
                    let raw_dest = sec_str(&ib.security, &["realityDest", "dest"]);
                    let fallback_dest = if !raw_dest.is_empty() { raw_dest } else { sni };
                    let (server, server_port) = split_host_port(fallback_dest, 443);
                    let private_key = sec_str(&ib.security, &["realityPrivateKey", "privateKey"]);
                    let short_id = sec_str_array(&ib.security, &["realityShortIds", "shortIds"])
                        .unwrap_or_else(|| vec![String::new()]);
                    tls["reality"] = json!({
                        "enabled": true,
                        "handshake": {
                            "server": server,
                            "server_port": server_port
                        },
                        "private_key": private_key,
                        "short_id": short_id,
                    });
                } else if sec_str(&ib.security, &["certMode"]).eq_ignore_ascii_case("acme") {
                    // ACME runs inside sing-box on the agent host: it
                    // answers HTTP-01 on port 80 (or DNS-01 with the
                    // configured provider) and stores certs under
                    // ./acme in the kernel dir (agent makes it writable
                    // by the kernel uid).
                    let mut acme = json!({
                        "domain": [sni],
                        "data_directory": "acme",
                    });
                    let email = sec_str(&ib.security, &["acmeEmail"]);
                    if !email.is_empty() {
                        acme["email"] = json!(email);
                    }
                    let dns = sec_str(&ib.security, &["acmeDns"]).to_ascii_lowercase();
                    let dns_key = sec_str(&ib.security, &["acmeDnsKey"]);
                    let dns_secret = sec_str(&ib.security, &["acmeDnsSecret"]);
                    match dns.as_str() {
                        "cloudflare" if !dns_key.is_empty() => {
                            acme["dns01_challenge"] = json!({
                                "provider": "cloudflare",
                                "api_token": dns_key,
                            });
                        }
                        "alidns" if !dns_key.is_empty() => {
                            acme["dns01_challenge"] = json!({
                                "provider": "alidns",
                                "access_key_id": dns_key,
                                "access_key_secret": dns_secret,
                            });
                        }
                        _ => {}
                    }
                    tls["acme"] = acme;
                } else {
                    let cert = sec_str(&ib.security, &["certFile", "certPath"]).trim();
                    let key = sec_str(&ib.security, &["keyFile", "keyPath"]).trim();
                    // Cert/key render as a pair or not at all:
                    // an empty key_path crashes sing-box, and a
                    // lone key is a save-time error upstream.
                    if cert.is_empty() != key.is_empty() {
                        return Err(anyhow!(
                            "入站 {} certFile 与 keyFile 必须成对填写（证书与私钥缺一不可）",
                            ib.id
                        ));
                    }
                    if !cert.is_empty() {
                        tls["certificate_path"] = json!(cert);
                        tls["key_path"] = json!(key);
                    }
                }
                // ALPN, uniform across cert modes (ACME included):
                // QUIC protocols always h3, naive never writes
                // alpn (its TLS surface is server_name/cert only),
                // everything else takes the stored list.
                if sec_type == "tls" {
                    if matches!(ib.protocol.as_str(), "tuic" | "hysteria2") {
                        tls["alpn"] = json!(["h3"]);
                    } else if ib.protocol != "naive" {
                        if let Some(alpn) = sec_str_array(&ib.security, &["alpn"]) {
                            tls["alpn"] = json!(alpn);
                        }
                    }
                }
                obj.insert("tls".into(), tls);
            }

            // Domain split rules need sniffing to match IP-destined
            // traffic (SNI/Host extraction), before resolve/route.
            if per_ib_rules[idx]
                .iter()
                .any(|(_, m)| !m.domains.is_empty())
            {
                route_rules.push(json!({
                    "inbound": [&in_tag],
                    "action": "sniff",
                }));
            }
            if matches!(
                ib.outbound_ip_strategy.as_str(),
                "ipv4_only" | "ipv6_only" | "prefer_ipv4" | "prefer_ipv6"
            ) {
                route_rules.push(json!({
                    "inbound": [&in_tag],
                    "action": "resolve",
                    "strategy": ib.outbound_ip_strategy,
                }));
            }

            // udp=false: relayed UDP from this inbound is
            // rejected at routing (protocols without an inbound
            // network field are covered here; the listen socket
            // itself is unaffected). Wins over split rules.
            if !setting_bool_or(&ib.settings, "udp", true)
                && ib.protocol != "wireguard"
            {
                route_rules.push(json!({
                    "inbound": [&in_tag],
                    "network": "udp",
                    "action": "reject",
                }));
            }
            for (rule, matchers) in &per_ib_rules[idx] {
                let mut exact_domains = Vec::new();
                let mut suffix_domains = Vec::new();
                let mut keyword_domains = Vec::new();
                for d in &matchers.domains {
                    if let Some(x) = d.strip_prefix("full:") {
                        exact_domains.push(x.to_string());
                    } else if let Some(x) = d.strip_prefix("domain:") {
                        suffix_domains.push(x.to_string());
                    } else if let Some(x) = d.strip_prefix("keyword:") {
                        keyword_domains.push(x.to_string());
                    }
                    // geosite:/regexp: are rejected in expand_matchers
                    // for sing-box, so nothing else can appear here.
                }
                let mut route_rule = match rule.action.as_str() {
                    "block" => json!({
                        "inbound": [&in_tag],
                        "action": "reject",
                    }),
                    "proxy" => json!({
                        "inbound": [&in_tag],
                        "action": "route",
                        "outbound": chain_tags
                            .get(&rule.outbound_id)
                            .map(|t| t.as_str())
                            .unwrap_or("direct"),
                    }),
                    _ => json!({
                        "inbound": [&in_tag],
                        "action": "route",
                        "outbound": "direct",
                    }),
                };
                if !exact_domains.is_empty() {
                    route_rule["domain"] = json!(exact_domains);
                }
                if !suffix_domains.is_empty() {
                    route_rule["domain_suffix"] = json!(suffix_domains);
                }
                if !keyword_domains.is_empty() {
                    route_rule["domain_keyword"] = json!(keyword_domains);
                }
                if !matchers.ips.is_empty() {
                    route_rule["ip_cidr"] = json!(matchers.ips);
                }
                if rule.action == "proxy"
                    && setting_bool_or(&ib.settings, "udp", true)
                    && chain_target_needs_udp_route_reject(
                        "singbox",
                        chain,
                        rule.outbound_id,
                    )
                {
                    let mut reject = route_rule.clone();
                    reject["network"] = json!("udp");
                    reject["action"] = json!("reject");
                    if let Some(obj) = reject.as_object_mut() {
                        obj.remove("outbound");
                    }
                    route_rules.push(reject);
                }
                route_rules.push(route_rule);
            }

            // Egress SSRF guard (private tier): after explicit admin
            // split rules, before the default outbound. RFC1918/ULA
            // requires an admin rule above AND the agent-local
            // allow_private_targets policy (agent nft egress guard).
            route_rules.push(json!({
                "inbound": [&in_tag],
                "ip_cidr": EGRESS_PRIVATE_CIDRS,
                "action": "reject",
            }));
            // Unmatched traffic: default_block wins over a default
            // chain outbound; otherwise chain, else route final direct.
            if ib.default_block {
                route_rules.push(json!({
                    "inbound": [&in_tag],
                    "action": "reject",
                }));
            } else if ib.outbound_id > 0 {
                if let Some(tag) = chain_tags.get(&ib.outbound_id) {
                    if setting_bool_or(&ib.settings, "udp", true)
                        && chain_target_needs_udp_route_reject(
                            "singbox",
                            chain,
                            ib.outbound_id,
                        )
                    {
                        route_rules.push(json!({
                            "inbound": [&in_tag],
                            "network": "udp",
                            "action": "reject",
                        }));
                    }
                    route_rules.push(json!({
                        "inbound": [&in_tag],
                        "action": "route",
                        "outbound": tag,
                    }));
                }
            }
            // else: unmatched traffic falls to route.final = direct.

            // Advanced config deep-merge into the main inbound
            // (the ShadowTLS wrapper below is panel-managed).
            {
                let mut merged = Value::Object(std::mem::take(&mut obj));
                merge_advanced_extra(ib, &mut merged)?;
                if let Value::Object(map) = merged {
                    obj = map;
                }
            }
            // Canonicalize an extra-supplied fallback (dest
            // shorthand) into sing-box server/server_port form;
            // native settings already render canonical.
            if matches!(ib.protocol.as_str(), "trojan" | "anytls") {
                if let Some(fallback) = obj.get("fallback").cloned() {
                    if !fallback.is_null()
                        && !(fallback.as_object().is_some_and(|o| o.is_empty()))
                    {
                        let canonical = validate_singbox_fallback_server(&fallback)
                            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                        obj.insert("fallback".into(), canonical);
                    }
                }
                if let Some(for_alpn) = obj.get("fallback_for_alpn").cloned() {
                    if let Some(map) = for_alpn.as_object() {
                        let mut out = serde_json::Map::new();
                        for (alpn, server) in map {
                            out.insert(
                                alpn.clone(),
                                validate_singbox_fallback_server(server)
                                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?,
                            );
                        }
                        obj.insert("fallback_for_alpn".into(), Value::Object(out));
                    }
                }
            }

            // ShadowTLS: public shadowtls inbound detours to the
            // shadowsocks inbound, which must not listen itself.
            if sec_type == "shadowtls" {
                obj.remove("listen");
                obj.remove("listen_port");
                // Stored version/handshake host/port win; unset
                // keeps the historical 3/SNI/443. The fingerprint
                // is client-side uTLS (chain/subscription), the
                // sing-box inbound has no such field.
                let (st_version, handshake_host, handshake_port) =
                    shadowtls_params(&ib.security);
                let st_pwd = ib
                    .security
                    .get("shadowTlsPassword")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let shadow = json!({
                    "type": "shadowtls",
                    "tag": format!("in-{}-st", ib.id),
                    "listen": eff_listen,
                    "listen_port": eff_port,
                    "version": st_version,
                    "users": creds.iter().map(|c| json!({
                        "name": c.label(),
                        "password": st_pwd,
                    })).collect::<Vec<_>>(),
                    "handshake": { "server": handshake_host, "server_port": handshake_port },
                    "detour": in_tag,
                });
                return Ok((vec![shadow, Value::Object(obj)], Vec::new()));
            }
            if ib.protocol == "wireguard" && wg_endpoint {
                Ok((Vec::new(), vec![Value::Object(obj)]))
            } else {
                Ok((vec![Value::Object(obj)], Vec::new()))
            }
        })
        .collect::<Result<Vec<(Vec<Value>, Vec<Value>)>>>()?;
        let mut inbounds_out: Vec<Value> = Vec::new();
        let mut endpoints_out: Vec<Value> = Vec::new();
        for (ins, eps) in pairs {
            inbounds_out.extend(ins);
            endpoints_out.extend(eps);
        }
        (inbounds_out, endpoints_out)
    };

    let mut sb_outbounds = vec![json!({ "type": "direct", "tag": "direct" })];
    sb_outbounds.extend(chain_outbounds);
    let mut cfg = json!({
        "log": { "level": "warn" },
        "inbounds": sb_inbounds,
        "outbounds": sb_outbounds
    });
    if !sb_endpoints.is_empty() {
        cfg["endpoints"] = json!(sb_endpoints);
    }
    if stats_port > 0 {
        // Per-user stats API (traffic metering), loopback only.
        // Official sing-box builds are compiled without
        // with_v2ray_api and refuse this block at startup; the agent
        // checks the binary's build tags before every start and
        // strips the block (reporting the degradation) when the tag
        // is absent, so official binaries keep serving traffic and
        // only metering is lost. Clash API cannot substitute: its
        // /connections metadata carries no user identity.
        let users: Vec<String> = metered_user_ids("singbox", inbounds, clients)
            .iter()
            .map(|id| format!("sub-{id}"))
            .collect();
        cfg["experimental"] = json!({
            "v2ray_api": {
                "listen": format!("127.0.0.1:{stats_port}"),
                "stats": { "enabled": true, "users": users },
            }
        });
    }
    // Egress SSRF guard (always-forbidden tier) ahead of sniff/admin
    // rules: reject forbidden destination IPs outright, resolve
    // domain destinations, then reject again so a domain rebinding
    // to metadata/loopback/link-local/CGNAT cannot reach direct or a
    // chain outbound. Sniffed SNI/Host (per-inbound sniff rules
    // below) can only select among admin rules after this guard, so
    // a spoofed SNI cannot re-open a forbidden destination IP.
    let mut all_rules = vec![
        json!({ "ip_cidr": ALWAYS_FORBIDDEN_CIDRS, "action": "reject" }),
        json!({ "action": "resolve" }),
        json!({ "ip_cidr": ALWAYS_FORBIDDEN_CIDRS, "action": "reject" }),
    ];
    all_rules.extend(route_rules);
    cfg["route"] = json!({
        "rules": all_rules,
        "final": "direct",
    });

    Ok((
        vec![KernelFile {
            name: "config.json".into(),
            content: serde_json::to_string_pretty(&cfg).unwrap_or_default(),
        }],
        vec!["run".into(), "-c".into(), "config.json".into()],
        vec![],
    ))
}

fn render_snell(
    inbounds: &[&InboundRow],
) -> Result<(Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>)> {
    reject_split_on_unsupported("snell", inbounds)?;
    // One server binary serves the whole kernel: mixed inbound
    // versions cannot all be served (v6 binary is v6-only, v4
    // binary cannot serve v5 QUIC mode). The binary-version
    // cross-check itself is in build_kernel_apply_request.
    let mut versions = inbounds
        .iter()
        .map(|ib| snell_version_of(&ib.settings).map_err(|e| anyhow!("入站 {} {e}", ib.id)))
        .collect::<Result<Vec<i64>>>()?;
    versions.sort_unstable();
    versions.dedup();
    if versions.len() > 1 {
        return Err(anyhow!(
            "同一 Snell 内核的入站版本不一致（{}），一个 snell-server 二进制无法同时服务，请拆分内核或统一版本",
            versions
                .iter()
                .map(|v| format!("v{v}"))
                .collect::<Vec<_>>()
                .join("/")
        ));
    }
    let mut files = Vec::new();
    let mut processes = Vec::new();
    for ib in inbounds {
        let fname = format!("snell-{}.conf", ib.id);
        let psk: String = ib
            .settings
            .get("password")
            .or_else(|| ib.settings.get("psk"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .filter(|&c| c != '\r' && c != '\n' && c != '\0')
            .collect();
        if psk.trim().is_empty() {
            return Err(anyhow!(
                "入站 {} Snell 缺少 PSK（settings.password），拒绝下发空 PSK 配置",
                ib.id
            ));
        }
        // Listen must be a literal IP: a hostname or smuggled
        // config line here would land verbatim in snell-server.conf.
        // obfsHost is client-side only (the obfs handshake Host);
        // snell-server has no such directive, so it is validated
        // at save and never rendered here.
        let listen_ip = if ib.mux_port > 0 {
            // Behind the SNI mux: only loopback, on the mux target port.
            Some("127.0.0.1".to_string())
        } else {
            parse_listen_ip(&ib.listen)
                .map_err(|e| anyhow!("入站 {} Snell listen {e}", ib.id))?
        };
        let listen = match listen_ip {
            None => "0.0.0.0".to_string(),
            Some(ip) if ip.contains(':') => format!("[{ip}]"),
            Some(ip) => ip,
        };
        let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
        let version = snell_version_of(&ib.settings)
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
        let mut content = format!(
            "[snell-server]\nlisten = {listen}:{eff_port}\npsk = {psk}\n"
        );
        // Stored obfs renders server-side too (v4/v5 http); the
        // combination was validated at save/render-check, and is
        // re-checked here so a bypassed row errors instead of
        // serving plain Snell to obfs clients.
        match (version, snell_obfs_mode(&ib.settings)
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
            .as_deref())
        {
            (_, None) => {}
            (4 | 5, Some("http")) => content.push_str("obfs = http\n"),
            (ver, Some(mode)) => {
                return Err(anyhow!(
                    "入站 {} Snell v{ver} 不支持 obfs={mode}（v4/v5 仅 http，v6 无 obfs）",
                    ib.id
                ));
            }
        }
        if version == 6 {
            // v6 config dialect: dns-ip-preference replaces ipv6, and
            // the shaping mode must match the client exactly.
            let pref = snell_dns_ip_preference(&ib.settings)
                .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                .unwrap_or("default");
            content.push_str(&format!("dns-ip-preference = {pref}\n"));
            if let Some(mode) = snell_mode(&ib.settings) {
                content.push_str(&format!("mode = {mode}\n"));
            }
        } else {
            let ipv6 = setting_bool_alias(&ib.settings, &["ipv6"], "settings.ipv6")
                .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                .unwrap_or(true);
            content.push_str(&format!("ipv6 = {ipv6}\n"));
        }
        files.push(KernelFile {
            name: fname.clone(),
            content,
        });
        processes.push(ProcessSpec {
            name: format!("snell-{}", ib.id),
            bin: String::new(),
            args: vec!["-c".into(), fname],
            env: HashMap::new(),
        });
    }
    Ok((files, vec![], processes))
}

fn render_mieru(
    inbounds: &[&InboundRow],
    clients: &HashMap<i64, Vec<ClientCred>>,
) -> Result<(Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>)> {
    reject_split_on_unsupported("mieru", inbounds)?;
    // mita's `users` list is global to the process: one shared
    // process with several portBindings lets a credential entitled
    // to inbound A authenticate on inbound B's port too. Run one
    // mita process per inbound (like snell), each with only that
    // inbound's port and entitled users, so entitlements stay
    // isolated per port. Per-inbound MTU also stops conflicting
    // across inbounds. Each process needs its own RPC socket path:
    // mita's default /run/mita/mita.sock would collide.
    let mut files = Vec::new();
    let mut processes = Vec::new();
    for ib in inbounds {
        let proto = ib
            .transport
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp")
            .trim()
            .to_ascii_uppercase();
        if !matches!(proto.as_str(), "TCP" | "UDP") {
            return Err(anyhow!(
                "入站 {} Mieru transport 必须是 tcp/udp，当前为 {}",
                ib.id,
                proto.to_ascii_lowercase()
            ));
        }
        // Users are the subscription/admin credentials only;
        // settings.username/password are dead fields for native
        // Mieru inbounds and never render here.
        let users: Vec<Value> = clients_for(clients, ib)
            .iter()
            .map(|c| json!({ "name": c.label(), "password": c.password }))
            .collect();
        // portRange: mita listens on the whole range; the
        // inbound's main port must lie inside it (share links
        // and clients dial within the range).
        let binding = match mieru_port_range(&ib.settings)
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
        {
            Some((from, to)) => {
                if ib.port < i64::from(from) || ib.port > i64::from(to) {
                    return Err(anyhow!(
                        "入站 {} Mieru portRange {from}-{to} 必须包含入站端口 {}，请调整端口或范围",
                        ib.id, ib.port
                    ));
                }
                json!({ "portRange": format!("{from}-{to}"), "protocol": proto })
            }
            None => json!({ "port": ib.port, "protocol": proto }),
        };
        let mut cfg = json!({
            "portBindings": [binding],
            "users": users,
            "loggingLevel": "WARN",
        });
        // settings.listen overrides the inbound listen column;
        // either way a specific IP renders as listenIPAddress
        // and the unspecified addresses render as absent (all
        // interfaces). Hostnames are explicit errors.
        let listen_ip = match mieru_listen_ip(&ib.settings)
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
        {
            Some(ip) => Some(ip),
            None => parse_listen_ip(&ib.listen)
                .map_err(|e| anyhow!("入站 {} Mieru listen {e}", ib.id))?,
        };
        if let Some(ip) = listen_ip {
            cfg["listenIPAddress"] = json!(ip);
        }
        if let Some(strategy) = mieru_dns_strategy(&ib.settings)
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
        {
            cfg["dns"] = json!({ "dualStack": strategy });
        }
        if let Some(pattern) = mieru_traffic_pattern(&ib.settings)
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
        {
            cfg["trafficPattern"] = pattern;
        }
        if let Some(mtu) = setting_i64(&ib.settings, &["mtu"])
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
            .filter(|v| *v > 0)
        {
            if !(1280..=1500).contains(&mtu) {
                return Err(anyhow!(
                    "入站 {} Mieru MTU 应在 1280-1500 之间，当前为 {mtu}",
                    ib.id
                ));
            }
            cfg["mtu"] = json!(mtu);
        }
        let fname = format!("mieru-{}.json", ib.id);
        files.push(KernelFile {
            name: fname.clone(),
            content: serde_json::to_string_pretty(&cfg).unwrap_or_default(),
        });
        let mut env = HashMap::new();
        env.insert("MITA_CONFIG_JSON_FILE".into(), fname);
        env.insert(
            "MITA_UDS_PATH".into(),
            format!("/run/mita/mita-{}.sock", ib.id),
        );
        env.insert("MITA_LOG_NO_TIMESTAMP".into(), "1".into());
        processes.push(ProcessSpec {
            name: format!("mieru-{}", ib.id),
            bin: String::new(),
            args: vec!["run".into()],
            env,
        });
    }
    Ok((files, vec!["run".into()], processes))
}

/// Expand a kernel download URL template for one arch: `{VERSION}`
/// is the request version without a leading `v` (Snell `latest`
/// templates already carry the pinned 5.0.1 and have no placeholder),
/// `{ARCH}` is the mapped arch name keying `download.sha256`.
fn expand_kernel_download_url(template: &str, version: &str, arch: &str) -> String {
    let version = version.trim();
    let version = version.strip_prefix('v').unwrap_or(version);
    template
        .replace("{VERSION}", version)
        .replace("{ARCH}", arch)
}

/// For an enabled kernel on a `download_via_panel` node, ensure every
/// file the agent will need (each arch of the kernel archive, each
/// geodata file) is in the panel kernel cache and fill in the
/// per-node download tokens. Other nodes are left untouched: empty
/// tokens mean the agent downloads from the official URL directly.
/// Tokens are deliberately not part of `req.hash` (computed at render
/// time), so a re-sync with unchanged config is not churned by fresh
/// token nonces.
async fn fill_panel_download_tokens(
    state: &AppState,
    req: &mut KernelApplyRequest,
    node_id: i64,
) -> Result<()> {
    if !req.enabled {
        return Ok(());
    }
    let download_via_panel = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT COALESCE(download_via_panel, 0) FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
        })
        .is_some_and(|v| v != 0);
    if !download_via_panel {
        return Ok(());
    }
    let now = Utc::now().timestamp();
    let version = req.version.clone();
    if let Some(download) = req.download.as_mut() {
        let template = download.url.clone();
        // Sorted for a deterministic first failure across archs.
        let mut archs: Vec<(String, String)> = download
            .sha256
            .iter()
            .map(|(arch, sha)| (arch.clone(), sha.clone()))
            .collect();
        archs.sort();
        for (arch, sha256) in archs {
            let url = expand_kernel_download_url(&template, &version, &arch);
            crate::kernel_cache::ensure_kernel_file_cached(state, &url, &sha256)
                .await
                .map_err(|e| {
                    anyhow!("面板缓存内核文件失败（架构 {arch}），未下发指令: {e}")
                })?;
            let token = crate::kernel_cache::issue_kernel_file_token(
                &state.jwt_secret,
                node_id,
                &sha256,
                now,
            );
            download.panel_tokens.insert(arch, token);
        }
    }
    for geo in req.geo_data.iter_mut() {
        crate::kernel_cache::ensure_kernel_file_cached(state, &geo.url, &geo.sha256)
            .await
            .map_err(|e| {
                anyhow!("面板缓存 geodata 文件 {} 失败，未下发指令: {e}", geo.name)
            })?;
        geo.panel_token = crate::kernel_cache::issue_kernel_file_token(
            &state.jwt_secret,
            node_id,
            &geo.sha256,
            now,
        );
    }
    Ok(())
}

pub async fn sync_node_kernel(state: &AppState, kernel_id: i64) -> Result<()> {
    let (node_id, req) = {
        let conn = state.db.get()?;
        let heal_rows: Vec<(i64, String, String, String)> = conn
            .prepare("SELECT id, protocol, settings, security FROM node_inbound WHERE kernel_id = ?1 AND source_id = 0 AND COALESCE(external, 0) = 0")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![kernel_id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let heal_now = Utc::now().timestamp_millis();
        for (ib_id, proto, settings_s, security_s) in heal_rows {
            let mut settings_val: Value =
                serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
            let mut security_val: Value =
                serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
            if ensure_inbound_credentials(&proto, &mut settings_val, &mut security_val, None) {
                let _ = conn.execute(
                    "UPDATE node_inbound SET settings = ?1, security = ?2, updated_time = ?3 WHERE id = ?4",
                    params![
                        settings_val.to_string(),
                        security_val.to_string(),
                        heal_now,
                        ib_id
                    ],
                );
            }
        }
        // Render/validation failures (chain target whitelist,
        // version cross-checks, ...) record last_error and
        // propagate like dispatch failures: a sync that silently
        // kept the previous config must be visible, not swallowed.
        match build_kernel_apply_request(&conn, kernel_id) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = conn.execute(
                    "UPDATE node_kernel SET status = 'error', last_error = ?1, updated_time = ?2 WHERE id = ?3",
                    params![e.to_string(), Utc::now().timestamp_millis(), kernel_id],
                );
                return Err(e);
            }
        }
    };
    // download_via_panel nodes cannot reach the official download
    // hosts: cache every kernel archive / geodata file on the panel
    // first and hand the agent per-file panel tokens. Any cache
    // failure is explicit, records last_error like a dispatch
    // failure, and no command is sent (a token for a file the panel
    // does not hold would strand the agent mid-apply).
    let mut req = req;
    if let Err(e) = fill_panel_download_tokens(state, &mut req, node_id).await {
        let message = e.to_string();
        if let Ok(conn) = state.db.get() {
            let _ = conn.execute(
                "UPDATE node_kernel SET status = 'error', last_error = ?1, updated_time = ?2 WHERE id = ?3",
                params![message, Utc::now().timestamp_millis(), kernel_id],
            );
        }
        return Err(e);
    }
    let hash = req.hash.clone();
    let payload = serde_json::to_value(&req)?;
    let resp = state
        .ws
        .send_command(node_id, "KernelApply", payload, Duration::from_secs(120))
        .await;

    let now = Utc::now().timestamp_millis();
    let conn = state.db.get()?;
    match resp {
        Ok(r) if r.success => {
            let inst_ver = r
                .data
                .as_ref()
                .and_then(|d| d.get("version"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let running = r
                .data
                .as_ref()
                .and_then(|d| d.get("running"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let err_str = r
                .data
                .as_ref()
                .and_then(|d| d.get("error"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let status = if !req.enabled {
                "stopped"
            } else if running {
                "running"
            } else {
                "error"
            };
            let saved_err = if status == "error" { err_str } else { String::new() };
            let _ = conn.execute(
                "UPDATE node_kernel SET status = ?1, installed_version = CASE WHEN ?2 != '' THEN ?2 ELSE installed_version END, config_hash = ?3, applied_hash = ?3, last_error = ?4, updated_time = ?5 WHERE id = ?6",
                params![status, inst_ver, hash, saved_err, now, kernel_id],
            );
            Ok(())
        }
        Ok(r) => {
            let _ = conn.execute(
                "UPDATE node_kernel SET status = 'error', last_error = ?1, updated_time = ?2 WHERE id = ?3",
                params![r.message, now, kernel_id],
            );
            Err(anyhow!("{}", r.message))
        }
        Err(e) => {
            let _ = conn.execute(
                "UPDATE node_kernel SET status = 'error', last_error = ?1, updated_time = ?2 WHERE id = ?3",
                params![e.to_string(), now, kernel_id],
            );
            Err(e)
        }
    }
}


/// Sync every kernel on every node. Used after subscription mutations so
/// credential changes reach agents immediately instead of on next login.
/// Returns true only when every kernel sync succeeded; callers that
/// record applied state must not mark success on a partial failure.
pub async fn sync_all_kernels(state: &AppState) -> bool {
    let kernel_ids: Vec<i64> = state
        .db
        .get()
        .ok()
        .and_then(|c| {
            c.prepare("SELECT id FROM node_kernel ORDER BY id ASC")
                .ok()
                .and_then(|mut stmt| {
                    stmt.query_map([], |r| r.get(0))
                        .ok()
                        .map(|it| it.flatten().collect())
                })
        })
        .unwrap_or_default();
    let mut all_ok = true;
    for kid in kernel_ids {
        if let Err(err) = sync_node_kernel(state, kid).await {
            all_ok = false;
            tracing::warn!(kernel_id = kid, %err, "sync kernel after subscription change failed");
        }
    }
    all_ok
}

/// Inbound ids a selector (subscription or node group shape) reaches.
pub fn selector_inbound_ids(
    conn: &Connection,
    group_ids: &str,
    source_all: bool,
    inbound_ids: &str,
    source_ids: &str,
    options: &str,
) -> HashSet<i64> {
    collect_subscription_nodes(conn, group_ids, source_all, inbound_ids, source_ids, options)
        .into_iter()
        .map(|n| n.id)
        .collect()
}

/// Rotate shared credentials of single-credential local inbounds in
/// `ids`: Snell, shared-password Shadowsocks, and ShadowTLS (whose
/// password is shared by every client even though users are listed).
/// External/imported inbounds are never touched — their credential
/// belongs to the upstream operator.
pub fn rotate_single_credential_inbound_ids(conn: &Connection, ids: &HashSet<i64>) {
    if ids.is_empty() {
        return;
    }
    let now = Utc::now().timestamp_millis();
    for id in ids {
        let local: Option<(String, String, String)> = conn
            .query_row(
                "SELECT protocol, settings, security FROM node_inbound
                 WHERE id = ?1 AND source_id = 0 AND COALESCE(external, 0) = 0",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((protocol, settings_s, security_s)) = local else {
            continue;
        };
        let mut settings: Value = serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
        let mut security: Value = serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
        let mut changed = false;
        match protocol.as_str() {
            "snell" => {
                if settings.is_object() {
                    settings["password"] = json!(Uuid::new_v4().simple().to_string());
                    changed = true;
                }
            }
            "shadowsocks" => {
                let method = ss_method_from_settings(&settings);
                if !ss_subscription_users_enabled(&settings, &method) && settings.is_object() {
                    // SS-2022 server PSKs are base64 keys of a fixed
                    // length; generate the right form.
                    settings["password"] = json!(generate_ss2022_password(&method));
                    changed = true;
                }
                // ShadowTLS wrapper password is shared by all clients
                // regardless of the SS user mode.
                if security.get("type").and_then(|v| v.as_str())
                    .is_some_and(|t| t.eq_ignore_ascii_case("shadowtls"))
                    && security.is_object()
                {
                    security["shadowTlsPassword"] =
                        json!(Uuid::new_v4().simple().to_string());
                    changed = true;
                }
            }
            _ => {}
        }
        if changed {
            let _ = conn.execute(
                "UPDATE node_inbound SET settings = ?1, security = ?2, updated_time = ?3 WHERE id = ?4",
                params![settings.to_string(), security.to_string(), now, id],
            );
        }
    }
}

/// Rotate single-credential inbounds a subscription could reach.
/// Those protocols cannot carry per-subscription credentials, so
/// rotation is what makes deactivation / deletion / reset / selector
/// narrowing actually revoke previously distributed access; remaining
/// subscribers pick up the new password on their next pull. Must be
/// called while the subscription row still carries the OLD selector.
pub fn rotate_single_credential_inbounds(conn: &Connection, subscription_id: i64) {
    let row: Option<(String, i32, String, String, String)> = conn
        .query_row(
            "SELECT group_ids, source_all, inbound_ids, source_ids, options FROM subscription WHERE id = ?1",
            params![subscription_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((group_ids, source_all, inbound_ids, source_ids, options)) = row else {
        return;
    };
    let ids = selector_inbound_ids(conn, &group_ids, source_all != 0, &inbound_ids, &source_ids, &options);
    rotate_single_credential_inbound_ids(conn, &ids);
}

/// Rotate the admin/global client credential pair. Returns the new
/// credential. Caller must sync kernels afterwards.
pub fn rotate_client_credential(conn: &Connection, prefix: &str) -> ClientCred {
    let uuid = Uuid::new_v4().to_string();
    let password = Uuid::new_v4().simple().to_string();
    let _ = set_config_value(conn, &format!("{prefix}_client_uuid"), &uuid);
    let _ = set_config_value(conn, &format!("{prefix}_client_password"), &password);
    ClientCred {
        subscription_id: if prefix == "admin" { 0 } else { -1 },
        uuid,
        password,
    }
}

/// Reconcile desired subscription activity with what kernels have applied.
///
/// `applied_active`: 0 = inactive applied, 1 = active applied,
/// 2 = transition claimed (revocation rotated when going inactive)
/// but sync not yet confirmed. Runs periodically (expiry/quota/
/// IP-suspension/owner transitions) and after subscription mutations.
/// `applied_active` is only advanced to the desired state after every
/// kernel sync succeeds; on failure it stays 2 and the next tick
/// retries instead of believing the revocation landed.
pub async fn reconcile_subscription_access(state: &AppState) {
    let now = Utc::now().timestamp_millis();
    let transitions: Vec<(i64, bool)> = {
        let Ok(conn) = state.db.get() else { return };
        let rows: Vec<(i64, i32, i64, i64, i64, i64, i64, i32, i64, i32, i64, i32)> = conn
            .prepare(
                "SELECT s.id, s.enabled, s.expire_time, s.upload_bytes, s.download_bytes,
                        s.traffic_limit, s.ip_suspended_until, s.applied_active,
                        s.user_id, COALESCE(u.status, 0), COALESCE(u.exp_time, 0),
                        (u.id IS NOT NULL)
                 FROM subscription s LEFT JOIN \"user\" u ON u.id = s.user_id
                 ORDER BY s.id ASC",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let mut out = Vec::new();
        for (id, enabled, expire, up, down, limit, ip_susp, applied, user_id, owner_status, owner_exp, owner_exists) in rows {
            let desired = subscription_is_active(enabled, expire, up, down, limit, ip_susp, now)
                && subscription_owner_active(user_id, owner_exists != 0, owner_status, owner_exp, now);
            let needs = (desired && applied != 1) || (!desired && applied != 0);
            if needs {
                if !desired && applied == 1 {
                    rotate_single_credential_inbounds(&conn, id);
                }
                // Claim the transition before syncing so a concurrent
                // reconcile does not rotate twice; failure leaves 2.
                let _ = conn.execute(
                    "UPDATE subscription SET applied_active = 2 WHERE id = ?1",
                    params![id],
                );
                out.push((id, desired));
            }
        }
        out
    };
    if transitions.is_empty() {
        return;
    }
    if !sync_all_kernels(state).await {
        tracing::warn!(
            count = transitions.len(),
            "subscription access sync incomplete; applied_active left pending for retry"
        );
        return;
    }
    if let Ok(conn) = state.db.get() {
        for (id, desired) in transitions {
            // Only advance rows still claimed by this round; a newer
            // mutation may have re-claimed or settled the row.
            let _ = conn.execute(
                "UPDATE subscription SET applied_active = ?1 WHERE id = ?2 AND applied_active = 2",
                params![if desired { 1 } else { 0 }, id],
            );
        }
    }
}

pub async fn sync_node_port_mux(state: &AppState, node_id: i64) -> Result<()> {
    let mux_cfg: Option<MuxConfig> = {
        let conn = state.db.get()?;
        let row: Option<(i32, String, i64, String, String, i32)> = conn
            .query_row(
                "SELECT enabled, listen, port, rules, fallback_target, fallback_proxy FROM node_port_mux WHERE node_id = ?1",
                params![node_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        row.map(|(enabled, listen, port, rules_json, fb_target, fb_proxy)| {
            let routes: Vec<MuxRoute> = serde_json::from_str(&rules_json).unwrap_or_default();
            let hash_raw = format!("{enabled}|{listen}|{port}|{rules_json}|{fb_target}|{fb_proxy}");
            MuxConfig {
                enabled: enabled != 0,
                listen,
                port: port as u16,
                routes,
                fallback_target: fb_target,
                fallback_proxy: fb_proxy != 0,
                hash: sha256_hex(hash_raw.as_bytes()),
            }
        })
    };

    let Some(cfg) = mux_cfg else {
        return Ok(());
    };
    let resp = state
        .ws
        .send_command(
            node_id,
            "KernelMuxApply",
            serde_json::to_value(&cfg)?,
            Duration::from_secs(15),
        )
        .await;
    let now = Utc::now().timestamp_millis();
    let conn = state.db.get()?;
    match resp {
        Ok(r) if r.success => {
            let st = if cfg.enabled { "running" } else { "stopped" };
            let _ = conn.execute(
                "UPDATE node_port_mux SET status = ?1, last_error = '', config_hash = ?2, applied_hash = ?2, updated_time = ?3 WHERE node_id = ?4",
                params![st, cfg.hash, now, node_id],
            );
            Ok(())
        }
        Ok(r) => {
            let _ = conn.execute(
                "UPDATE node_port_mux SET status = 'error', last_error = ?1, updated_time = ?2 WHERE node_id = ?3",
                params![r.message, now, node_id],
            );
            Err(anyhow!("{}", r.message))
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{generate_ss2022_password, is_valid_ss2022_password};

    #[test]
    fn type_fields_normalized_lowercase() {
        let mut tr = json!({ "type": " WS " });
        let mut sec = json!({ "type": "TLS", "certMode": "ACME" });
        let proto = normalize_type_fields(" VLESS ", &mut tr, &mut sec);
        assert_eq!(proto, "vless");
        assert_eq!(tr["type"], "ws");
        assert_eq!(sec["type"], "tls");
        assert_eq!(sec["certMode"], "acme");
    }

    // Default test renders carry no stats API; metering tests call
    // the super:: fns with an explicit port.
    fn render_xray(
        inbounds: &[&InboundRow],
        clients: &HashMap<i64, Vec<ClientCred>>,
        chain: &ChainCtx,
    ) -> Result<(Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>)> {
        super::render_xray(inbounds, clients, chain, 0)
    }

    fn render_singbox(
        inbounds: &[&InboundRow],
        clients: &HashMap<i64, Vec<ClientCred>>,
        chain: &ChainCtx,
    ) -> Result<(Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>)> {
        super::render_singbox(inbounds, clients, chain, 0, "")
    }

    fn sample_inbound(id: i64, protocol: &str) -> InboundRow {
        InboundRow {
            id,
            kernel_id: 1,
            node_id: 1,
            name: format!("test-{id}"),
            protocol: protocol.into(),
            listen: "::".into(),
            port: 10000 + id,
            transport: json!({}),
            security: json!({}),
            settings: json!({}),
            extra: json!({}),
            mux_port: 0,
            accept_proxy_protocol: false,
            relay_whitelist: false,
            whitelist_extra: String::new(),
            enabled: true,
            rate_up_mbps: 0,
            rate_down_mbps: 0,
            outbound_id: 0,
            split_rules: json!([]),
            default_block: false,
            outbound_ip_strategy: "auto".into(),
        }
    }

    #[test]
    fn vless_encryption_decryption_validated() {
        let mut ib = sample_inbound(1, "vless");
        ib.settings = json!({ "decryption": "auto" });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.settings = json!({ "decryption": "none" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        ib.settings = json!({ "decryption": "mlkem768x25519plus.native.600s.abc" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        ib.settings = json!({});
        assert!(validate_inbound_combo("xray", &ib).is_ok());
    }

    #[test]
    fn ss2022_psk_generation_and_validation() {
        let k128 = generate_ss2022_password("2022-blake3-aes-128-gcm");
        assert!(is_valid_ss2022_password("2022-blake3-aes-128-gcm", &k128));
        assert!(!is_valid_ss2022_password(
            "2022-blake3-aes-128-gcm",
            "3e3eac72eda84648b0df97a53fed10a5"
        ));

        let k256 = generate_ss2022_password("2022-blake3-aes-256-gcm");
        assert!(is_valid_ss2022_password("2022-blake3-aes-256-gcm", &k256));
        assert!(!is_valid_ss2022_password("2022-blake3-aes-256-gcm", &k128));
    }

    #[test]
    fn render_singbox_transports_security_and_route() {
        let mut ib1 = sample_inbound(1, "vless");
        ib1.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision" });
        ib1.transport = json!({ "type": "ws", "path": "/ws", "host": "cdn.example.com" });
        ib1.security = json!({
            "type": "reality",
            "sni": "www.microsoft.com",
            "realityDest": "www.microsoft.com:443",
            "realityPrivateKey": "privkey",
            "realityShortIds": ["abcd"]
        });
        ib1.outbound_ip_strategy = "prefer_ipv4".into();
        ib1.split_rules = json!([
            { "domains": ["full:exact.example.com", "domain:ads.example.com"], "ips": ["1.1.1.1"], "action": "block" },
            { "domains": ["example.org"], "ips": [], "action": "direct" }
        ]);
        ib1.default_block = true;

        let mut ib2 = sample_inbound(2, "vless");
        ib2.settings = json!({ "uuid": "22222222-2222-2222-2222-222222222222" });
        ib2.transport = json!({ "type": "grpc", "serviceName": "grpc-svc" });
        ib2.security = json!({
            "type": "tls",
            "sni": "tls.example.com",
            "certFile": "/etc/ssl/cert.pem",
            "keyFile": "/etc/ssl/key.pem",
            "alpn": ["h2"]
        });

        let (files, _, _) = render_singbox(&[&ib1, &ib2], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["transport"]["type"], "ws");
        assert_eq!(cfg["inbounds"][0]["transport"]["headers"]["Host"], "cdn.example.com");
        assert_eq!(cfg["inbounds"][0]["tls"]["reality"]["handshake"]["server"], "www.microsoft.com");
        assert_eq!(cfg["inbounds"][0]["tls"]["reality"]["private_key"], "privkey");
        assert_eq!(cfg["inbounds"][1]["transport"]["service_name"], "grpc-svc");
        assert_eq!(cfg["inbounds"][1]["tls"]["certificate_path"], "/etc/ssl/cert.pem");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "reject");
        assert_eq!(rules[3]["action"], "sniff");
        assert_eq!(rules[4]["action"], "resolve");
        assert_eq!(rules[4]["strategy"], "prefer_ipv4");
        assert_eq!(rules[5]["action"], "reject");
        assert_eq!(rules[5]["domain"][0], "exact.example.com");
        assert_eq!(rules[5]["domain_suffix"][0], "ads.example.com");
        assert_eq!(rules[5]["ip_cidr"][0], "1.1.1.1/32");
        assert_eq!(rules[6]["action"], "route");
        assert_eq!(rules[6]["outbound"], "direct");
        assert_eq!(rules[7]["action"], "reject");
        assert_eq!(cfg["route"]["final"], "direct");
    }

    #[test]
    fn render_xray_transports_security_and_routing() {
        let mut ib1 = sample_inbound(1, "vless");
        ib1.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111" });
        ib1.transport = json!({ "type": "xhttp", "path": "/xh", "host": "x.example.com", "mode": "packet-up" });
        ib1.security = json!({
            "type": "reality",
            "sni": "www.apple.com",
            "realityDest": "www.apple.com:443",
            "realityPrivateKey": "privkey",
            "realityShortIds": ["1234"],
            "realityXver": 1
        });
        ib1.outbound_ip_strategy = "ipv4_only".into();
        ib1.split_rules = json!([
            { "domains": ["ads.example.com"], "ips": ["8.8.8.8/32"], "action": "block" }
        ]);

        let mut ib2 = sample_inbound(2, "vmess");
        ib2.settings = json!({ "uuid": "22222222-2222-2222-2222-222222222222" });
        ib2.transport = json!({ "type": "ws", "path": "/vm", "host": "ws.example.com" });
        ib2.security = json!({
            "type": "tls",
            "sni": "ws.example.com",
            "certFile": "/etc/ssl/cert.pem",
            "keyFile": "/etc/ssl/key.pem"
        });

        let (files, _, _) = render_xray(&[&ib1, &ib2], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["streamSettings"]["xhttpSettings"]["mode"], "packet-up");
        assert_eq!(cfg["inbounds"][0]["streamSettings"]["realitySettings"]["xver"], 1);
        assert_eq!(cfg["inbounds"][1]["streamSettings"]["wsSettings"]["host"], "ws.example.com");
        assert_eq!(cfg["inbounds"][1]["streamSettings"]["tlsSettings"]["certificates"][0]["certificateFile"], "/etc/ssl/cert.pem");
        assert_eq!(cfg["outbounds"][2]["tag"], "direct-ipv4_only");
        assert_eq!(cfg["outbounds"][2]["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4");
        // [0] always-forbidden egress guard, [1] admin block rule,
        // [2] private egress guard, [3] strategy direct default.
        assert_eq!(cfg["routing"]["domainStrategy"], "IPOnDemand");
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "block");
        assert!(cfg["routing"]["rules"][0]["ip"].as_array().unwrap()
            .iter().any(|c| c == "169.254.0.0/16"));
        assert_eq!(cfg["routing"]["rules"][1]["outboundTag"], "block");
        assert_eq!(cfg["routing"]["rules"][3]["outboundTag"], "direct-ipv4_only");
    }

    #[test]
    fn xray_users_are_per_subscription_not_inbound_credential() {
        let mut ib = sample_inbound(7, "vless");
        ib.settings = json!({ "uuid": "inbound-shared-uuid", "flow": "" });
        let mut clients = HashMap::new();
        clients.insert(7, vec![
            ClientCred { subscription_id: 0, uuid: "11111111-2222-3333-4444-555555555555".into(), password: "admin-pw".into() },
            ClientCred { subscription_id: 42, uuid: "sub-uuid".into(), password: "sub-pw".into() },
        ]);
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let rendered = cfg["inbounds"][0]["settings"]["users"].as_array().unwrap();
        assert_eq!(rendered.len(), 2);
        assert_eq!(rendered[1]["id"], "sub-uuid");
        assert_eq!(rendered[1]["email"], "sub-42");
        assert!(!files[0].content.contains("inbound-shared-uuid"));
    }

    #[test]
    fn ss2022_clients_use_derived_user_psk() {
        let mut ib = sample_inbound(9, "shadowsocks");
        ib.settings = json!({ "method": "2022-blake3-aes-128-gcm", "password": "MDEyMzQ1Njc4OWFiY2RlZg==" });
        let mut clients = HashMap::new();
        clients.insert(9, vec![
            ClientCred { subscription_id: 3, uuid: "u".into(), password: "sub-pw".into() },
        ]);
        let (files, _, _) = render_singbox(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let user_psk = cfg["inbounds"][0]["users"][0]["password"].as_str().unwrap();
        assert_eq!(user_psk, derive_ss2022_user_psk(9, "sub-pw", 16));
        assert_ne!(user_psk, "sub-pw");
    }

    #[test]
    fn metering_stats_api_render() {
        // Sub 70000 entitled to a vless inbound; admin/global must
        // not be metered. No mark range limit anymore.
        let ib = sample_inbound(7, "vless");
        let mut clients = HashMap::new();
        clients.insert(7, vec![
            ClientCred { subscription_id: 0, uuid: "11111111-2222-3333-4444-555555555555".into(), password: "admin-pw".into() },
            ClientCred { subscription_id: -1, uuid: "global-uuid".into(), password: "global-pw".into() },
            ClientCred { subscription_id: 70000, uuid: "sub-uuid".into(), password: "sub-pw".into() },
        ]);
        assert_eq!(metered_user_ids("xray", &[&ib], &clients), vec![70000]);

        // xray: StatsService-only api on loopback, policy per-user
        // stats, api routing rule ahead of the egress guard, and no
        // marked direct-u outbounds anywhere.
        let (files, _, _) = super::render_xray(&[&ib], &clients, &empty_chain(), 29100).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["api"]["services"], json!(["StatsService"]));
        assert_eq!(cfg["policy"]["levels"]["0"]["statsUserUplink"], true);
        assert_eq!(cfg["policy"]["levels"]["0"]["statsUserDownlink"], true);
        let api_in = cfg["inbounds"].as_array().unwrap().iter()
            .find(|i| i["tag"] == "api").unwrap();
        assert_eq!(api_in["listen"], "127.0.0.1");
        assert_eq!(api_in["port"], 29100);
        assert_eq!(api_in["protocol"], "dokodemo-door");
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inboundTag"], json!(["api"]));
        assert_eq!(rules[0]["outboundTag"], "api");
        assert_eq!(rules[1]["outboundTag"], "block");
        assert!(!files[0].content.contains("direct-u"));
        assert!(!files[0].content.contains("\"mark\""));

        // No stats port -> no api surface at all.
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        assert!(!files[0].content.contains("StatsService"));

        // sing-box: v2ray_api on loopback with only metered users.
        let (files, _, _) = super::render_singbox(&[&ib], &clients, &empty_chain(), 29101, "").unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["experimental"]["v2ray_api"]["listen"], "127.0.0.1:29101");
        assert_eq!(cfg["experimental"]["v2ray_api"]["stats"]["enabled"], true);
        assert_eq!(
            cfg["experimental"]["v2ray_api"]["stats"]["users"],
            json!(["sub-70000"])
        );
        assert!(!files[0].content.contains("direct-u"));
        assert!(!files[0].content.contains("routing_mark"));

        // Shared-credential protocols are not metered.
        let wg = sample_inbound(8, "wireguard");
        assert!(!inbound_metered("xray", &wg));
        let mut ss = sample_inbound(9, "shadowsocks");
        ss.settings = json!({ "method": "aes-256-gcm", "password": "pw", "ssSubscriptionUsers": false });
        assert!(!inbound_metered("xray", &ss));
        ss.settings = json!({ "method": "aes-256-gcm", "password": "pw", "ssSubscriptionUsers": true });
        assert!(inbound_metered("xray", &ss));
        assert!(!inbound_metered("singbox", &ss));
    }

    #[test]
    fn allocate_stats_port_avoids_node_ports() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_inbound (node_id INTEGER, port INTEGER, mux_port INTEGER, settings TEXT);
             CREATE TABLE forward_port (node_id INTEGER, port INTEGER);
             CREATE TABLE node_port_mux (node_id INTEGER, port INTEGER);
             INSERT INTO node_inbound VALUES (1, 29100, 0, '{}'), (1, 443, 29102, '{\"portHopping\":\"29104-29106\"}');
             INSERT INTO forward_port VALUES (1, 29101);
             INSERT INTO node_port_mux VALUES (1, 8443);",
        )
        .unwrap();
        // xray parity even: 29100 inbound, 29102 mux, 29104-29106 hop.
        assert_eq!(allocate_stats_port(&conn, 1, "xray").unwrap(), 29108);
        // singbox parity odd: 29101 forward, 29105 hop range.
        assert_eq!(allocate_stats_port(&conn, 1, "singbox").unwrap(), 29103);
        // Other node unaffected.
        assert_eq!(allocate_stats_port(&conn, 2, "xray").unwrap(), 29100);
    }

    #[test]
    fn subscription_active_predicate() {
        assert!(subscription_is_active(1, 0, 0, 0, 0, 0, 1000));
        assert!(!subscription_is_active(0, 0, 0, 0, 0, 0, 1000));
        assert!(!subscription_is_active(1, 999, 0, 0, 0, 0, 1000));
        assert!(!subscription_is_active(1, 0, 60, 40, 100, 0, 1000));
        assert!(!subscription_is_active(1, 0, 0, 0, 0, 2000, 1000));
    }

    #[test]
    fn validate_combo_rejects_downgrades() {
        let mut ib = sample_inbound(1, "trojan");
        ib.security = json!({ "type": "none" });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.security = json!({ "type": "tls", "sni": "t.example.com" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        // TLS without SNI is an explicit error now.
        ib.security = json!({ "type": "tls" });
        assert!(validate_inbound_combo("xray", &ib).is_err());

        let mut ss = sample_inbound(2, "shadowsocks");
        ss.settings = json!({ "method": "none", "password": "x" });
        assert!(validate_inbound_combo("singbox", &ss).is_err());
        ss.settings = json!({ "method": "aes-256-gcm", "password": "x" });
        ss.security = json!({ "type": "shadowtls" });
        assert!(validate_inbound_combo("singbox", &ss).is_err());

        let unknown = sample_inbound(3, "dokodemo-door");
        assert!(validate_inbound_combo("xray", &unknown).is_err());

        let mut cert = sample_inbound(4, "vless");
        cert.security = json!({ "type": "tls", "sni": "c.example.com", "certFile": "/root/.ssh/id_rsa", "keyFile": "/etc/ssl/key.pem" });
        assert!(validate_inbound_combo("xray", &cert).is_err());
        cert.security = json!({ "type": "tls", "sni": "c.example.com", "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem" });
        assert!(validate_inbound_combo("xray", &cert).is_ok());
    }

    #[test]
    fn ensure_reality_and_tuic_credentials() {
        let mut settings = json!({});
        let mut security = json!({ "type": "reality", "sni": "www.microsoft.com" });
        assert!(ensure_inbound_credentials("vless", &mut settings, &mut security, None));
        assert!(!settings["uuid"].as_str().unwrap_or("").is_empty());
        let sk = security["realityPrivateKey"].as_str().unwrap().to_string();
        let pk = security["realityPublicKey"].as_str().unwrap().to_string();
        assert_eq!(sk.len(), 43);
        assert_eq!(pk, derive_reality_public_key(&sk).unwrap());
        assert_eq!(security["realityShortIds"].as_array().unwrap().len(), 1);

        // Partial update preserving existing keys when omitted
        let existing_sec = security.clone();
        let mut incoming_sec = json!({ "type": "reality", "sni": "www.apple.com" });
        assert!(ensure_inbound_credentials(
            "vless",
            &mut settings,
            &mut incoming_sec,
            Some(&existing_sec)
        ));
        assert_eq!(incoming_sec["realityPrivateKey"], sk);
        assert_eq!(incoming_sec["realityPublicKey"], pk);
        assert_eq!(incoming_sec["realityShortIds"], existing_sec["realityShortIds"]);

        // TUIC gets both uuid and password
        let mut tuic_settings = json!({});
        let mut tuic_sec = json!({ "type": "tls" });
        assert!(ensure_inbound_credentials("tuic", &mut tuic_settings, &mut tuic_sec, None));
        assert!(!tuic_settings["uuid"].as_str().unwrap_or("").is_empty());
        assert!(!tuic_settings["password"].as_str().unwrap_or("").is_empty());
    }

    fn admin_cred() -> ClientCred {
        ClientCred {
            subscription_id: 0,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            password: "admin-pw".into(),
        }
    }

#[test]
    fn egress_guards_and_chain_ssrf() {
        // Admin explicitly allows private + a domain direct: always
        // guard still first, private guard after admin rules.
        let mut ib = sample_inbound(1, "vless");
        ib.split_rules = json!([
            { "categories": ["private"], "action": "direct" },
            { "domains": ["example.com"], "action": "direct" }
        ]);
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let has_ip = |r: &Value, cidr: &str| {
            r["ip"].as_array().is_some_and(|a| a.iter().any(|c| c == cidr))
        };
        assert!(has_ip(&rules[0], "169.254.0.0/16") && has_ip(&rules[0], "100.64.0.0/10"));
        assert_eq!(rules[0]["outboundTag"], "block");
        let admin_private = rules.iter().position(|r| r["outboundTag"] == "direct" && has_ip(r, "10.0.0.0/8")).unwrap();
        let private_guard = rules.iter().position(|r| r["outboundTag"] == "block" && has_ip(r, "10.0.0.0/8") && r.get("inboundTag").is_some()).unwrap();
        assert!(private_guard > admin_private);

        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "reject");
        assert_eq!(rules[1]["action"], "resolve");
        assert_eq!(rules[2]["action"], "reject");
        assert!(rules.iter().any(|r| r["action"] == "reject"
            && r["ip_cidr"].as_array().is_some_and(|a| a.iter().any(|c| c == "192.168.0.0/16"))));

        // Imported chain target at metadata / loopback hostname /
        // missing target: renders block, never the stale outbound.
        for (server, external, source_id) in [
            ("169.254.169.254", true, 5),
            ("10.0.0.9", true, 5),
            ("localhost", true, 5),
        ] {
            let mut ib = sample_inbound(1, "vless");
            ib.outbound_id = 2;
            let mut t = sample_target(2, "vless", 0);
            t.server_ip = server.into();
            t.external = external;
            t.source_id = source_id;
            t.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111" });
            let chain = ChainCtx::from_targets(vec![t], admin_cred());
            let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &chain).unwrap();
            assert!(!files[0].content.contains(server) || server == "localhost" && !files[0].content.contains("chain-2"));
            let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
            assert!(cfg["outbounds"].as_array().unwrap().iter().all(|o| o["tag"] != "chain-2"));
        }
        let mut ib = sample_inbound(1, "vless");
        ib.outbound_id = 99;
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["routing"]["rules"].as_array().unwrap().iter()
            .any(|r| r["outboundTag"] == "block"));

        // Panel-owned cross-node private node address stays allowed
        // at render (agent policy decides at dial time).
        let mut ib = sample_inbound(1, "vless");
        ib.outbound_id = 2;
        let mut t = sample_target(2, "vless", 2);
        t.server_ip = "192.168.1.5".into();
        let chain = ChainCtx::from_targets(vec![t], admin_cred());
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &chain).unwrap();
        assert!(files[0].content.contains("192.168.1.5"));
    }

    fn empty_chain() -> ChainCtx {
        ChainCtx::from_targets(vec![], admin_cred())
    }

    fn sample_target(id: i64, protocol: &str, node_id: i64) -> ChainTarget {
        ChainTarget {
            id,
            node_id,
            name: format!("target-{id}"),
            protocol: protocol.into(),
            listen: "::".into(),
            port: 20000 + id,
            mux_port: 0,
            transport: json!({ "type": "tcp" }),
            security: json!({ "type": "none" }),
            settings: json!({}),
            extra: json!({}),
            enabled: true,
            kernel_enabled: true,
            source_id: 0,
            external: false,
            share_host: String::new(),
            share_port: 0,
            server_ip: "203.0.113.7".into(),
            server_ip_v4: String::new(),
            outbound_id: 0,
            split_rules: json!([]),
            default_block: false,
            accept_proxy_protocol: false,
        }
    }

    fn expect_err<T>(r: Result<T>) -> String {
        match r {
            Ok(_) => panic!("expected Err"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn xray_chain_outbound_and_routing() {
        let mut ib = sample_inbound(1, "vless");
        ib.outbound_id = 2;
        ib.split_rules = json!([
            { "categories": ["ai"], "action": "proxy", "outboundId": 3 },
            { "domains": ["ads.example.com"], "action": "block" },
            { "categories": ["cn"], "action": "direct" }
        ]);
        // Same-node VLESS+Reality target: dialed via loopback with the
        // admin client credential.
        let mut t2 = sample_target(2, "vless", 1);
        t2.port = 2443;
        t2.settings = json!({ "flow": "xtls-rprx-vision" });
        t2.security = json!({
            "type": "reality", "sni": "www.microsoft.com",
            "realityPublicKey": "pubkey", "realityShortIds": ["ab"]
        });
        // Cross-node Trojan+WS+TLS target: share_host/share_port口径.
        let mut t3 = sample_target(3, "trojan", 2);
        t3.port = 443;
        t3.share_host = "203.0.113.9".into();
        t3.share_port = 8443;
        t3.transport = json!({ "type": "ws", "path": "/tj", "host": "cdn.example.com" });
        t3.security = json!({ "type": "tls", "sni": "jp.example.com" });
        let chain = ChainCtx::from_targets(vec![t2, t3], admin_cred());

        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let chain2 = outbounds.iter().find(|o| o["tag"] == "chain-2").unwrap();
        assert_eq!(chain2["protocol"], "vless");
        assert_eq!(chain2["settings"]["address"], "127.0.0.1");
        assert_eq!(chain2["settings"]["port"], 2443);
        assert_eq!(chain2["settings"]["id"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(chain2["settings"]["flow"], "xtls-rprx-vision");
        assert!(chain2["settings"].get("vnext").is_none());
        assert_eq!(chain2["streamSettings"]["realitySettings"]["publicKey"], "pubkey");
        assert_eq!(chain2["streamSettings"]["realitySettings"]["shortId"], "ab");
        assert_eq!(chain2["streamSettings"]["realitySettings"]["serverName"], "www.microsoft.com");
        let chain3 = outbounds.iter().find(|o| o["tag"] == "chain-3").unwrap();
        assert_eq!(chain3["protocol"], "trojan");
        assert_eq!(chain3["settings"]["address"], "203.0.113.9");
        assert_eq!(chain3["settings"]["port"], 8443);
        assert_eq!(chain3["settings"]["password"], "admin-pw");
        assert!(chain3["settings"].get("servers").is_none());
        assert_eq!(chain3["streamSettings"]["wsSettings"]["path"], "/tj");
        assert_eq!(chain3["streamSettings"]["wsSettings"]["host"], "cdn.example.com");
        assert_eq!(chain3["streamSettings"]["tlsSettings"]["serverName"], "jp.example.com");

        assert_eq!(cfg["inbounds"][0]["sniffing"]["enabled"], true);
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        // always-forbidden guard first, admin rules, private guard,
        // then unmatched traffic to the default chain outbound.
        assert_eq!(rules[0]["outboundTag"], "block");
        assert!(rules.iter().any(|r| r["outboundTag"] == "chain-3"
            && r["domain"].as_array().map(|d| d.iter().any(|x| x == "domain:openai.com")).unwrap_or(false)));
        assert!(rules.iter().any(|r| r["outboundTag"] == "direct"
            && r["ip"].as_array().map(|d| d.iter().any(|x| x == "geoip:cn")).unwrap_or(false)));
        let last = rules.last().unwrap();
        assert_eq!(last["outboundTag"], "chain-2");
        assert!(last.get("domain").is_none() && last.get("ip").is_none());
    }

    #[test]
    fn singbox_chain_outbound_and_routing() {
        let mut ib = sample_inbound(1, "vless");
        ib.outbound_id = 2;
        ib.split_rules = json!([
            { "categories": ["private"], "action": "direct" },
            { "domains": ["example.org"], "action": "proxy", "outboundId": 3 }
        ]);
        // Cross-node Hysteria2 default target via server_ip.
        let mut t2 = sample_target(2, "hysteria2", 2);
        t2.server_ip = "198.51.100.9".into();
        t2.port = 36712;
        t2.settings = json!({ "obfsPassword": "obfs-pw" });
        t2.security = json!({ "type": "tls", "sni": "hy.example.com" });
        // Same-node SS2022+ShadowTLS behind the SNI mux: dialed on the
        // loopback mux port, detouring through a shadowtls outbound.
        let mut t3 = sample_target(3, "shadowsocks", 1);
        t3.port = 18388;
        t3.mux_port = 28388;
        t3.settings = json!({ "method": "2022-blake3-aes-128-gcm", "password": "server-psk" });
        t3.security = json!({
            "type": "shadowtls", "sni": "www.microsoft.com",
            "shadowTlsPassword": "st-pw"
        });
        let chain = ChainCtx::from_targets(vec![t2, t3], admin_cred());

        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let chain2 = outbounds.iter().find(|o| o["tag"] == "chain-2").unwrap();
        assert_eq!(chain2["type"], "hysteria2");
        assert_eq!(chain2["server"], "198.51.100.9");
        assert_eq!(chain2["server_port"], 36712);
        assert_eq!(chain2["password"], "admin-pw");
        assert_eq!(chain2["obfs"]["password"], "obfs-pw");
        assert_eq!(chain2["tls"]["server_name"], "hy.example.com");
        assert_eq!(chain2["tls"]["alpn"][0], "h3");
        let chain3 = outbounds.iter().find(|o| o["tag"] == "chain-3").unwrap();
        assert_eq!(chain3["type"], "shadowsocks");
        assert_eq!(chain3["server"], "127.0.0.1");
        assert_eq!(chain3["server_port"], 28388);
        assert_eq!(
            chain3["password"],
            json!(format!("server-psk:{}", derive_ss2022_user_psk(3, "admin-pw", 16)))
        );
        assert_eq!(chain3["detour"], "chain-3-st");
        let st = outbounds.iter().find(|o| o["tag"] == "chain-3-st").unwrap();
        assert_eq!(st["type"], "shadowtls");
        assert_eq!(st["password"], "st-pw");
        assert_eq!(st["tls"]["server_name"], "www.microsoft.com");

        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "reject");
        assert!(rules.iter().any(|r| r["action"] == "sniff"));
        let direct_rule = rules.iter().find(|r| r["outbound"] == "direct" && r.get("ip_cidr").is_some()).unwrap();
        assert!(direct_rule["ip_cidr"].as_array().unwrap().iter().any(|d| d == "192.168.0.0/16"));
        assert!(direct_rule["domain_suffix"].as_array().unwrap().iter().any(|d| d == "lan"));
        assert!(rules.iter().any(|r| r["outbound"] == "chain-3"));
        assert!(rules.iter().any(|r| r["outbound"] == "chain-2"));
        assert_eq!(cfg["route"]["final"], "direct");
    }

    #[test]
    fn singbox_chain_tuic_anytls_naive() {
        for proto in ["tuic", "anytls", "naive"] {
            let mut ib = sample_inbound(1, "vless");
            ib.outbound_id = 2;
            let mut t = sample_target(2, proto, 2);
            t.security = json!({ "type": "tls", "sni": "t.example.com" });
            let chain = ChainCtx::from_targets(vec![t], admin_cred());
            let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &chain).unwrap();
            let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
            let ob = cfg["outbounds"].as_array().unwrap()
                .iter().find(|o| o["tag"] == "chain-2").unwrap().clone();
            assert_eq!(ob["type"], proto);
            assert_eq!(ob["server"], "203.0.113.7");
            assert_eq!(ob["password"], "admin-pw");
            assert_eq!(ob["tls"]["server_name"], "t.example.com");
            if proto == "tuic" {
                assert_eq!(ob["uuid"], "11111111-2222-3333-4444-555555555555");
            }
            if proto == "naive" {
                assert_eq!(ob["username"], "admin");
            }
            if proto == "anytls" {
                assert_eq!(ob["idle_session_check_interval"], "30s");
                assert_eq!(ob["idle_session_timeout"], "60s");
                assert_eq!(ob["min_idle_session"], 1);
            }
        }
    }

    #[test]
    fn anytls_padding_scheme_default_custom_and_invalid() {
        // Unset: panel default, explicitly not the sing-anytls built-in.
        let mut ib = sample_inbound(1, "anytls");
        ib.settings = json!({ "password": "p1" });
        ib.security = json!({ "type": "tls", "sni": "a.example.com" });
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["type"], "anytls");
        assert_eq!(inbound["padding_scheme"][0], "stop=8");
        assert_eq!(inbound["padding_scheme"][1], "0=36-84");
        // Custom scheme (array form) passes through verbatim.
        ib.settings = json!({ "password": "p1", "paddingScheme": ["stop=2", "0=40-40", "1=200-300,c,300-600"],
            "idleSessionCheckInterval": 15, "idleSessionTimeout": 90, "minIdleSession": 2 });
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["padding_scheme"][2], "1=200-300,c,300-600");
        // stop=0 disables.
        assert_eq!(anytls_padding_scheme(&json!({ "paddingScheme": ["stop=0"] })).unwrap(), vec!["stop=0"]);
        // Invalid shapes are explicit errors, never silently defaulted.
        for bad in [
            json!({ "paddingScheme": ["0=30-30"] }),
            json!({ "paddingScheme": ["stop=2", "0=30-30"] }),
            json!({ "paddingScheme": ["stop=1", "0=500-100"] }),
            json!({ "paddingScheme": ["stop=1", "0=c,100-200"] }),
            json!({ "paddingScheme": ["stop=1", "0=100"] }),
            json!({ "paddingScheme": [42] }),
        ] {
            assert!(anytls_padding_scheme(&bad).is_err(), "{bad}");
        }
        // Idle ranges + protocol gating at validate time.
        assert!(validate_inbound_settings("singbox", "anytls",
            &json!({ "idleSessionTimeout": 1 }), &json!({})).is_err());
        assert!(validate_inbound_settings("singbox", "trojan",
            &json!({ "paddingScheme": ["stop=0"] }), &json!({})).is_err());
        assert!(validate_inbound_settings("singbox", "anytls",
            &json!({ "paddingScheme": ["stop=0"], "minIdleSession": 0 }), &json!({})).is_ok());
    }

    #[test]
    fn chain_target_errors_are_explicit() {
        // Missing/disabled target renders a block outbound instead of
        // failing the whole kernel or leaving a stale chain outbound.
        let mut ib = sample_inbound(1, "vless");
        ib.outbound_id = 99;
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "block"));

        let mut t = sample_target(2, "vless", 1);
        t.enabled = false;
        ib.outbound_id = 2;
        let chain = ChainCtx::from_targets(vec![t], admin_cred());
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "block"));

        // Self reference.
        ib.outbound_id = 1;
        let chain = ChainCtx::from_targets(vec![sample_target(1, "vless", 1)], admin_cred());
        let e = expect_err(render_xray(&[&ib], &HashMap::new(), &chain));
        assert!(e.contains("自引用"), "{e}");

        // Cycle A -> B -> A.
        ib.outbound_id = 2;
        let mut tb = sample_target(2, "vless", 1);
        tb.outbound_id = 1;
        let chain = ChainCtx::from_targets(vec![tb], admin_cred());
        let e = expect_err(render_xray(&[&ib], &HashMap::new(), &chain));
        assert!(e.contains("成环"), "{e}");

        // Cycle B -> C -> B not involving the source.
        let mut tb = sample_target(2, "vless", 1);
        tb.outbound_id = 3;
        let mut tc = sample_target(3, "vless", 1);
        tc.outbound_id = 2;
        let chain = ChainCtx::from_targets(vec![tb, tc], admin_cred());
        let e = expect_err(render_singbox(&[&ib], &HashMap::new(), &chain));
        assert!(e.contains("成环"), "{e}");

        // Unsupported target protocols per source kernel.
        let chain = ChainCtx::from_targets(vec![sample_target(2, "snell", 1)], admin_cred());
        let e = expect_err(render_singbox(&[&ib], &HashMap::new(), &chain));
        assert!(e.contains("不支持作为"), "{e}");
        let mut th = sample_target(2, "hysteria2", 1);
        th.security = json!({ "type": "tls", "sni": "hy.example.com" });
        let chain = ChainCtx::from_targets(vec![th], admin_cred());
        let e = expect_err(render_xray(&[&ib], &HashMap::new(), &chain));
        assert!(e.contains("不支持作为"), "{e}");

        // Proxy rule without a target, unknown category, noncn, and
        // sing-box geoip categories are errors, not silent direct.
        let mut ib2 = sample_inbound(1, "vless");
        ib2.split_rules = json!([{ "domains": ["a.com"], "action": "proxy" }]);
        let e = expect_err(render_xray(&[&ib2], &HashMap::new(), &empty_chain()));
        assert!(e.contains("outboundId"), "{e}");
        ib2.split_rules = json!([{ "categories": ["nope"], "action": "direct" }]);
        let e = expect_err(render_xray(&[&ib2], &HashMap::new(), &empty_chain()));
        assert!(e.contains("未知分类"), "{e}");
        ib2.split_rules = json!([{ "categories": ["noncn"], "action": "direct" }]);
        let e = expect_err(render_xray(&[&ib2], &HashMap::new(), &empty_chain()));
        assert!(e.contains("默认出站"), "{e}");
        ib2.split_rules = json!([{ "categories": ["cn"], "action": "direct" }]);
        let e = expect_err(render_singbox(&[&ib2], &HashMap::new(), &empty_chain()));
        assert!(e.contains("geoip:cn"), "{e}");
    }

    #[test]
    fn snell_mieru_split_config_rejected() {
        let mut ib = sample_inbound(1, "snell");
        ib.settings = json!({ "password": "psk123456789" });
        ib.outbound_id = 2;
        let e = expect_err(render_snell(&[&ib]));
        assert!(e.contains("不支持入站分流"), "{e}");
        ib.outbound_id = 0;
        ib.split_rules = json!([{ "domains": ["a.com"], "action": "proxy", "outboundId": 2 }]);
        assert!(render_snell(&[&ib]).is_err());
        ib.split_rules = json!([]);
        assert!(render_snell(&[&ib]).is_ok());

        let mut ib = sample_inbound(1, "mieru");
        ib.split_rules = json!([{ "categories": ["ads"], "action": "block" }]);
        let e = expect_err(render_mieru(&[&ib], &HashMap::new()));
        assert!(e.contains("不支持入站分流"), "{e}");
        ib.split_rules = json!([]);
        ib.default_block = true;
        assert!(render_mieru(&[&ib], &HashMap::new()).is_err());
        ib.default_block = false;
        assert!(render_mieru(&[&ib], &HashMap::new()).is_ok());
    }

    #[test]
    fn split_categories_json_shape() {
        let cats = split_categories_json();
        let arr = cats.as_array().unwrap();
        assert!(!arr.is_empty());
        for c in arr {
            assert!(!c["key"].as_str().unwrap_or("").is_empty());
            assert!(!c["label"].as_str().unwrap_or("").is_empty());
            assert!(!c["group"].as_str().unwrap_or("").is_empty());
        }
        let keys: Vec<&str> = arr.iter().map(|c| c["key"].as_str().unwrap()).collect();
        assert!(keys.contains(&"ai") && keys.contains(&"cn") && keys.contains(&"private"));
        assert!(!keys.contains(&"noncn"));
    }

    #[test]
    fn advanced_extra_deep_merge_and_protected_paths() {
        // xray: sniffing + sockopt land, managed fields stay.
        let mut ib = sample_inbound(1, "vless");
        ib.settings = json!({ "uuid": "u1" });
        ib.transport = json!({ "type": "tcp" });
        ib.security = json!({ "type": "none" });
        ib.extra = json!({
            "sniffing": { "enabled": true, "destOverride": ["http", "tls"] },
            "streamSettings": { "sockopt": { "tcpFastOpen": true, "mark": 255 } },
            "settings": { "flow": "xtls-rprx-vision" }
        });
        let clients: HashMap<i64, Vec<ClientCred>> = HashMap::new();
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["sniffing"]["enabled"], true);
        assert_eq!(inbound["streamSettings"]["sockopt"]["tcpFastOpen"], true);
        assert_eq!(inbound["streamSettings"]["sockopt"]["mark"], 255);
        assert_eq!(inbound["streamSettings"]["network"], "tcp");
        assert_eq!(inbound["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(inbound["tag"], "in-1");
        assert_eq!(inbound["port"], ib.port);

        // Double-encoded extra (legacy stored form) still merges.
        ib.extra = json!(r#"{"sniffing":{"enabled":true}}"#);
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["sniffing"]["enabled"], true);

        // Protected paths conflict loudly.
        for bad in [
            json!({ "port": 9999 }),
            json!({ "tag": "evil" }),
            json!({ "settings": { "clients": [] } }),
            json!({ "settings": { "users": [] } }),
            json!({ "settings": { "accounts": [] } }),
            json!({ "settings": { "auth": "noauth" } }),
            json!({ "sniffing": { "routeOnly": true } }),
            json!({ "streamSettings": { "network": "ws" } }),
            json!({ "streamSettings": { "tlsSettings": { "allowInsecure": true } } }),
            json!({ "tls": { "enabled": false } }),
            json!({ "tls": { "certificate": "x" } }),
            json!({ "masquerade": "file:///etc" }),
        ] {
            ib.extra = bad;
            assert!(
                render_xray(&[&ib], &clients, &empty_chain()).is_err(),
                "extra {} must be rejected",
                ib.extra
            );
            assert!(validate_advanced_extra(&ib.extra).is_err());
        }
    }

    #[test]
    fn singbox_masquerade_and_extra_merge() {
        let mut ib = sample_inbound(2, "hysteria2");
        ib.settings = json!({
            "password": "p1",
            "masquerade": "https://www.bing.com",
            "portHopping": "20000-30000"
        });
        ib.transport = json!({ "type": "quic" });
        ib.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        ib.extra = json!({ "up_mbps": 100, "down_mbps": 200 });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let clients: HashMap<i64, Vec<ClientCred>> = HashMap::new();
        let (files, _, _) = render_singbox(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["masquerade"], "https://www.bing.com");
        assert_eq!(inbound["up_mbps"], 100);
        assert_eq!(inbound["listen_port"], ib.port);

        // masquerade + obfs conflict, file:// and bad hopping rejected.
        ib.settings["obfsPassword"] = json!("obfspw");
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.settings = json!({ "password": "p1", "masquerade": "file:///etc" });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.settings = json!({ "password": "p1", "portHopping": "80-30000" });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.settings = json!({ "password": "p1", "backendPort": 8443 });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
    }

    #[test]
    fn ss_subscription_users_render_gate() {
        let clients: HashMap<i64, Vec<ClientCred>> =
            HashMap::from([(3, vec![admin_cred()])]);
        // Legacy method + switch on: per-subscription clients rendered.
        let mut ib = sample_inbound(3, "shadowsocks");
        ib.settings = json!({
            "method": "aes-256-gcm", "password": "shared",
            "ssSubscriptionUsers": true
        });
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let settings = &cfg["inbounds"][0]["settings"];
        assert_eq!(settings["users"][0]["password"], "admin-pw");
        assert_eq!(settings["users"][0]["email"], "admin");
        assert!(settings.get("clients").is_none());
        // Switch off: shared password only, no users.
        ib.settings["ssSubscriptionUsers"] = json!(false);
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["inbounds"][0]["settings"].get("users").is_none());
        // 2022 + switch off on sing-box: no users either.
        let server_psk = generate_ss2022_password("2022-blake3-aes-128-gcm");
        ib.settings = json!({
            "method": "2022-blake3-aes-128-gcm", "password": server_psk,
            "ssSubscriptionUsers": false
        });
        let (files, _, _) = render_singbox(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["inbounds"][0].get("users").is_none());
        // sing-box legacy + switch on is an explicit error.
        ib.settings = json!({
            "method": "aes-256-gcm", "password": "shared",
            "ssSubscriptionUsers": true
        });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        assert!(validate_inbound_combo("xray", &ib).is_ok());
    }

    #[test]
    fn snell_mode_and_mieru_mtu_render() {
        let mut ib = sample_inbound(4, "snell");
        ib.settings = json!({
            "password": "psk-psk-psk-psk", "snellVersion": 6, "snellMode": "unshaped"
        });
        assert!(validate_inbound_combo("snell", &ib).is_ok());
        let (files, _, _) = render_snell(&[&ib]).unwrap();
        assert!(files[0].content.contains("mode = unshaped"), "{}", files[0].content);
        assert!(files[0].content.contains("dns-ip-preference = default"));
        // Mode on v5 and unsafe-raw are explicit errors.
        ib.settings["snellVersion"] = json!(5);
        assert!(validate_inbound_combo("snell", &ib).is_err());
        ib.settings["snellVersion"] = json!(6);
        ib.settings["snellMode"] = json!("unsafe-raw");
        assert!(validate_inbound_combo("snell", &ib).is_err());
        // Advanced JSON on snell has nowhere to merge.
        ib.settings["snellMode"] = json!("unshaped");
        ib.extra = json!({ "sniffing": { "enabled": true } });
        assert!(validate_inbound_combo("snell", &ib).is_err());

        let mut m1 = sample_inbound(5, "mieru");
        m1.settings = json!({
            "password": "p1", "mtu": 1400,
            "mieruMultiplexing": "MULTIPLEXING_HIGH",
            "mieruHandshakeMode": "HANDSHAKE_NO_WAIT"
        });
        m1.transport = json!({ "type": "tcp" });
        assert!(validate_inbound_combo("mieru", &m1).is_ok());
        let clients: HashMap<i64, Vec<ClientCred>> = HashMap::new();
        let (files, _, _) = render_mieru(&[&m1], &clients).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["mtu"], 1400);
        // Per-inbound processes: differing MTU across inbounds on one
        // kernel is fine, each process carries its own.
        let mut m2 = sample_inbound(6, "mieru");
        m2.settings = json!({ "password": "p2", "mtu": 1280 });
        m2.transport = json!({ "type": "tcp" });
        let (files, _, processes) = render_mieru(&[&m1, &m2], &clients).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(processes.len(), 2);
        let cfg2: Value = serde_json::from_str(&files[1].content).unwrap();
        assert_eq!(cfg2["mtu"], 1280);
        // Invalid enum values error at validation.
        m1.settings["mieruMultiplexing"] = json!("MULTIPLEXING_TURBO");
        assert!(validate_inbound_combo("mieru", &m1).is_err());
    }

    #[test]
    fn client_dedupe_exact_and_conflict_not_merged() {
        let ib = sample_inbound(7, "vless");
        let cred = |id: i64, uuid: &str, pw: &str| ClientCred {
            subscription_id: id,
            uuid: uuid.into(),
            password: pw.into(),
        };
        let mut clients = HashMap::new();
        clients.insert(7, vec![
            cred(0, "11111111-2222-3333-4444-555555555555", "admin-pw"),
            cred(0, "11111111-2222-3333-4444-555555555555", "admin-pw"), // exact repeat (relay lines)
            cred(42, "shared-uuid", "pw-42"),
            cred(42, "shared-uuid", "pw-42"), // exact repeat
            cred(42, "other-uuid", "pw-x"),   // same identity, other cred
            cred(43, "shared-uuid", "pw-43"), // different identity, same UUID
        ]);
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let rendered = cfg["inbounds"][0]["settings"]["users"].as_array().unwrap();
        // Exact repeats and the same-identity variant collapse; the
        // cross-identity UUID conflict is kept, not silently merged.
        let emails: Vec<&str> = rendered.iter().map(|c| c["email"].as_str().unwrap()).collect();
        assert_eq!(emails, vec!["admin", "sub-42", "sub-43"]);
        assert_eq!(rendered[1]["id"], "shared-uuid");

        // Username-keyed protocols: shared password is not a conflict.
        let ib = sample_inbound(8, "socks");
        let mut clients = HashMap::new();
        clients.insert(8, vec![cred(1, "u1", "same-pw"), cred(2, "u2", "same-pw")]);
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(
            cfg["inbounds"][0]["settings"]["users"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn singbox_naive_users_use_username_field() {
        // sing-box naive inbound users are {username, password};
        // trojan/anytls keep {name, password}.
        for (proto, field) in [("naive", "username"), ("trojan", "name"), ("anytls", "name")] {
            let mut ib = sample_inbound(9, proto);
            ib.security = json!({ "type": "tls", "sni": "n.example.com" });
            let mut clients = HashMap::new();
            clients.insert(9, vec![ClientCred {
                subscription_id: 42,
                uuid: "u".into(),
                password: "pw".into(),
            }]);
            let (files, _, _) = render_singbox(&[&ib], &clients, &empty_chain()).unwrap();
            let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
            let user = &cfg["inbounds"][0]["users"][0];
            assert_eq!(user[field], "sub-42", "{proto}: {user}");
            assert_eq!(user["password"], "pw");
            let other = if field == "username" { "name" } else { "username" };
            assert!(user.get(other).is_none(), "{proto}: {user}");
        }
    }

    #[test]
    fn chain_cycle_split_lenient_diamond_and_budget() {
        // Stored split rules the renderer honors (action casing /
        // whitespace, string outboundId, missing action) must also
        // be visible to cycle detection.
        for rules in [
            json!([{ "domains": ["a.example.com"], "action": " Proxy ", "outboundId": "1" }]),
            json!([{ "domains": ["a.example.com"], "outboundId": 1 }]),
        ] {
            let mut ib = sample_inbound(1, "vless");
            ib.outbound_id = 2;
            let mut t = sample_target(2, "vless", 1);
            t.split_rules = rules;
            let chain = ChainCtx::from_targets(vec![t], admin_cred());
            let e = expect_err(render_xray(&[&ib], &HashMap::new(), &chain));
            assert!(e.contains("成环"), "{e}");
        }

        // Diamond split graph: 13 layers x 2, each referencing both
        // nodes of the next layer. Memoized DFS is linear; naive
        // path-walking is 2^12 walks per source.
        let layers = 13i64;
        let mut targets = Vec::new();
        for l in 0..layers {
            for k in 0..2i64 {
                let id = 100 + l * 2 + k;
                let mut t = sample_target(id, "vless", 1);
                if l + 1 < layers {
                    t.split_rules = json!([
                        { "domains": ["a.example.com"], "action": "proxy", "outboundId": 100 + (l + 1) * 2 },
                        { "domains": ["b.example.com"], "action": "proxy", "outboundId": 101 + (l + 1) * 2 },
                    ]);
                }
                targets.push(t);
            }
        }
        let mut ib = sample_inbound(1, "vless");
        ib.split_rules = json!([
            { "domains": ["a.example.com"], "action": "proxy", "outboundId": 100 },
            { "domains": ["b.example.com"], "action": "proxy", "outboundId": 101 },
        ]);
        let chain = ChainCtx::from_targets(targets, admin_cred());
        assert!(render_singbox(&[&ib], &HashMap::new(), &chain).is_ok());

        // Edge-visit budget: 100 mids each referencing 100 leaves
        // exceeds the cap and errors explicitly instead of hanging.
        let proxy_rules = |ids: std::ops::Range<i64>| -> Value {
            Value::Array(ids.map(|id| json!({
                "domains": ["a.example.com"], "action": "proxy", "outboundId": id,
            })).collect())
        };
        let mut targets = Vec::new();
        let mut t2 = sample_target(2, "vless", 1);
        t2.split_rules = proxy_rules(1000..1100);
        targets.push(t2);
        for mid in 1000..1100 {
            let mut t = sample_target(mid, "vless", 1);
            t.split_rules = proxy_rules(2000..2100);
            targets.push(t);
        }
        for leaf in 2000..2100 {
            targets.push(sample_target(leaf, "vless", 1));
        }
        let mut ib = sample_inbound(1, "vless");
        ib.outbound_id = 2;
        let chain = ChainCtx::from_targets(targets, admin_cred());
        let e = expect_err(render_xray(&[&ib], &HashMap::new(), &chain));
        assert!(e.contains("上限"), "{e}");

        // Shared target: the second source inbound closes a loop
        // through an outbound already built for the first source.
        let ib_a = {
            let mut ib = sample_inbound(1, "vless");
            ib.outbound_id = 2;
            ib
        };
        let ib_b = {
            let mut ib = sample_inbound(3, "vless");
            ib.outbound_id = 2;
            ib
        };
        let mut t2 = sample_target(2, "vless", 1);
        t2.outbound_id = 3;
        let t3 = sample_target(3, "vless", 1);
        let chain = ChainCtx::from_targets(vec![t2, t3], admin_cred());
        let e = expect_err(render_xray(&[&ib_a, &ib_b], &HashMap::new(), &chain));
        assert!(e.contains("成环"), "{e}");
    }

    #[test]
    fn relay_whitelist_reads_live_db_state() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, server_ip TEXT,
               server_ip_v4 TEXT, server_ip_v6 TEXT);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, status INTEGER);
             CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER,
               port INTEGER, hop_index INTEGER);
             CREATE TABLE node_inbound_relay (id INTEGER PRIMARY KEY,
               inbound_id INTEGER, forward_id INTEGER);
             INSERT INTO node VALUES (2, 'relay.example.com', '203.0.113.9', '');
             INSERT INTO forward VALUES (10, 1);
             INSERT INTO forward_port VALUES (10, 2, 31000, 0);
             INSERT INTO node_inbound_relay VALUES (1, 5, 10);",
        )
        .unwrap();
        let mut ib = sample_inbound(5, "vless");
        ib.relay_whitelist = true;
        // Hostname in server_ip, literal in server_ip_v4.
        let allow = build_allow_list(&conn, &ib).unwrap().unwrap();
        assert!(allow.iter().any(|c| c == "203.0.113.9/32"), "{allow:?}");
        assert!(allow.iter().any(|c| c == "127.0.0.1/32"), "{allow:?}");
        // Node IP change is picked up on the next render (no cache).
        conn.execute("UPDATE node SET server_ip_v4 = '198.51.100.4'", []).unwrap();
        let allow = build_allow_list(&conn, &ib).unwrap().unwrap();
        assert!(allow.iter().any(|c| c == "198.51.100.4/32"), "{allow:?}");
        assert!(!allow.iter().any(|c| c == "203.0.113.9/32"), "{allow:?}");
        // Disabled forward no longer whitelists its node, matching
        // the subscription relay-entry口径.
        conn.execute("UPDATE forward SET status = 0", []).unwrap();
        let allow = build_allow_list(&conn, &ib).unwrap().unwrap();
        assert!(!allow.iter().any(|c| c == "198.51.100.4/32"), "{allow:?}");
        // Enabled relay node with no parseable IP: explicit error.
        conn.execute_batch(
            "UPDATE forward SET status = 1;
             UPDATE node SET server_ip_v4 = '';",
        )
        .unwrap();
        let e = expect_err(build_allow_list(&conn, &ib));
        assert!(e.contains("没有可用的 IP"), "{e}");
    }

    #[test]
    fn mieru_users_isolated_per_inbound() {
        let mut m1 = sample_inbound(5, "mieru");
        m1.transport = json!({ "type": "tcp" });
        let mut m2 = sample_inbound(6, "mieru");
        m2.transport = json!({ "type": "udp" });
        let cred = |id: i64, pw: &str| ClientCred {
            subscription_id: id,
            uuid: String::new(),
            password: pw.into(),
        };
        let clients = HashMap::from([
            (5, vec![cred(1, "pw-1")]),
            (6, vec![cred(2, "pw-2"), cred(0, "admin-pw")]),
        ]);
        let (files, _, processes) = render_mieru(&[&m1, &m2], &clients).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(processes.len(), 2);
        let cfg1: Value = serde_json::from_str(&files[0].content).unwrap();
        let cfg2: Value = serde_json::from_str(&files[1].content).unwrap();
        // Each process binds only its own port with only its own users:
        // sub-1 cannot authenticate on inbound 6's port and vice versa.
        assert_eq!(cfg1["portBindings"].as_array().unwrap().len(), 1);
        assert_eq!(cfg1["portBindings"][0]["port"], m1.port);
        assert_eq!(cfg1["users"], json!([{ "name": "sub-1", "password": "pw-1" }]));
        assert_eq!(cfg2["portBindings"][0]["port"], m2.port);
        assert_eq!(cfg2["portBindings"][0]["protocol"], "UDP");
        assert_eq!(cfg2["users"].as_array().unwrap().len(), 2);
        assert!(!files[1].content.contains("sub-1"));
        // Distinct config files and RPC sockets per process.
        assert_ne!(files[0].name, files[1].name);
        assert_ne!(processes[0].name, processes[1].name);
        assert_ne!(
            processes[0].env.get("MITA_UDS_PATH"),
            processes[1].env.get("MITA_UDS_PATH")
        );
        assert_eq!(
            processes[0].env.get("MITA_CONFIG_JSON_FILE"),
            Some(&files[0].name)
        );
    }

    #[test]
    fn subscription_owner_gate() {
        let now = 1_000_000;
        assert!(subscription_owner_active(0, false, 0, 0, now));
        assert!(subscription_owner_active(5, true, 1, 0, now));
        assert!(subscription_owner_active(5, true, 1, now + 1, now));
        assert!(!subscription_owner_active(5, false, 1, 0, now));
        assert!(!subscription_owner_active(5, true, 0, 0, now));
        assert!(!subscription_owner_active(5, true, 1, now, now));
    }

    #[test]
    fn external_chain_target_keeps_upstream_credential() {
        let mut t = sample_target(2, "vless", 0);
        t.external = true;
        t.settings = json!({ "uuid": "upstream-uuid" });
        assert!(!t.is_local());
        let chain = ChainCtx::from_targets(vec![t], admin_cred());
        let cred = target_cred(&chain, chain.targets.get(&2).unwrap());
        assert_eq!(cred.uuid, "upstream-uuid");
        assert_ne!(cred.uuid, admin_cred().uuid);
    }

    #[test]
    fn rotate_single_credential_skips_external_and_rotates_shadowtls() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, protocol TEXT, settings TEXT,
                security TEXT, source_id INTEGER DEFAULT 0,
                external INTEGER DEFAULT 0, updated_time INTEGER DEFAULT 0
            );
            INSERT INTO node_inbound VALUES
                (1, 'snell', '{\"password\":\"old-snell\"}', '{}', 0, 0, 0),
                (2, 'snell', '{\"password\":\"upstream\"}', '{}', 0, 1, 0),
                (3, 'shadowsocks',
                 '{\"method\":\"aes-256-gcm\",\"password\":\"old-ss\",\"ssSubscriptionUsers\":true}',
                 '{\"type\":\"shadowtls\",\"shadowTlsPassword\":\"old-st\"}', 0, 0, 0);",
        )
        .unwrap();
        rotate_single_credential_inbound_ids(&conn, &HashSet::from([1, 2, 3]));
        let get = |id: i64, col: &str| -> String {
            conn.query_row(
                &format!("SELECT {col} FROM node_inbound WHERE id = ?1"),
                params![id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert!(!get(1, "settings").contains("old-snell"));
        assert!(get(2, "settings").contains("upstream"));
        // Per-user SS keeps its server PSK; ShadowTLS wrapper rotates.
        assert!(get(3, "settings").contains("old-ss"));
        assert!(!get(3, "security").contains("old-st"));
    }

    #[test]
    fn combo_catalog_whitelist() {
        let check = |kernel: &str, proto: &str, transport: Value, security: Value, settings: Value| {
            validate_inbound_combo_pub(kernel, proto, &transport, &security, &settings, &json!({}))
        };
        let ss = json!({ "method": "aes-256-gcm", "password": "shared" });
        // Transport x security whitelist per kernel (catalog()).
        assert!(check("xray", "vless", json!({"type":"ws"}), json!({"type":"reality"}), json!({})).is_err());
        assert!(check("xray", "vless", json!({"type":"ws"}), json!({"type":"tls","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("xray", "vless", json!({"type":"xhttp"}), json!({"type":"reality","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("xray", "vless", json!({"type":"grpc"}), json!({"type":"reality","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("singbox", "vless", json!({"type":"grpc"}), json!({"type":"reality"}), json!({})).is_err());
        assert!(check("singbox", "vless", json!({"type":"grpc"}), json!({"type":"tls","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("xray", "trojan", json!({"type":"tcp"}), json!({"type":"none"}), json!({})).is_err());
        assert!(check("xray", "trojan", json!({"type":"ws"}), json!({"type":"reality"}), json!({})).is_err());
        assert!(check("xray", "trojan", json!({"type":"grpc"}), json!({"type":"reality","sni":"a.example.com"}), json!({})).is_ok());
        // Snell is a standalone kernel: sing-box must not accept it,
        // and the snell kernel accepts only snell/tcp/none.
        assert!(check("singbox", "snell", json!({"type":"tcp"}), json!({"type":"none"}), json!({})).is_err());
        assert!(check("snell", "snell", json!({}), json!({}), json!({"password":"psk"})).is_ok());
        assert!(check("snell", "snell", json!({"type":"tcp"}), json!({"type":"shadowtls","shadowTlsPassword":"x"}), json!({})).is_err());
        assert!(check("snell", "vless", json!({"type":"tcp"}), json!({"type":"none"}), json!({})).is_err());
        assert!(check("xray", "hysteria2", json!({"type":"quic"}), json!({"type":"tls"}), json!({})).is_err());
        assert!(check("nope", "vless", json!({}), json!({}), json!({})).is_err());
        // Unknown transport/security are explicit errors, never defaults.
        let e = check("xray", "vless", json!({"type":"kcp"}), json!({"type":"tls"}), json!({})).unwrap_err();
        assert!(e.contains("transport=kcp"), "{e}");
        let e = check("xray", "vless", json!({"type":"tcp"}), json!({"type":"xtls"}), json!({})).unwrap_err();
        assert!(e.contains("security=xtls"), "{e}");
        assert!(check("xray", "vless", json!({"type":42}), json!({}), json!({})).is_err());
        assert!(check("xray", "vless", json!({}), json!({"type":"tls","certMode":"banana"}), json!({})).is_err());
        // Missing transport defaults by protocol: quic / udp / tcp.
        assert!(check("singbox", "hysteria2", json!({}), json!({"type":"tls","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("singbox", "hysteria2", json!({"type":"tcp"}), json!({"type":"tls"}), json!({})).is_err());
        assert!(check("singbox", "tuic", json!({}), json!({"type":"tls","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("xray", "wireguard", json!({}), json!({}), json!({})).is_ok());
        assert!(check("xray", "wireguard", json!({"type":"tcp"}), json!({}), json!({})).is_err());
        assert!(check("mieru", "mieru", json!({"type":"udp"}), json!({}), json!({})).is_ok());
        assert!(check("mieru", "mieru", json!({"type":"ws"}), json!({}), json!({})).is_err());
        // Shadowsocks: tcp only; xray none only, sing-box none|shadowtls.
        assert!(check("xray", "shadowsocks", json!({"type":"tcp"}), json!({"type":"none"}), ss.clone()).is_ok());
        assert!(check("xray", "shadowsocks", json!({"type":"ws"}), json!({"type":"none"}), ss.clone()).is_err());
        assert!(check("xray", "shadowsocks", json!({"type":"tcp"}), json!({"type":"shadowtls","shadowTlsPassword":"x"}), ss.clone()).is_err());
        assert!(check("xray", "shadowsocks", json!({"type":"tcp"}), json!({"type":"tls"}), ss.clone()).is_err());
        assert!(check("singbox", "shadowsocks", json!({}), json!({}), ss.clone()).is_ok());
        assert!(check("singbox", "shadowsocks", json!({"type":"tcp"}),
            json!({"type":"shadowtls","shadowTlsPassword":"x"}), ss.clone()).is_ok());
        assert!(check("singbox", "shadowsocks", json!({"type":"tcp"}), json!({"type":"tls"}), ss).is_err());
    }

    #[test]
    fn vless_flow_validation_and_render_gate() {
        assert!(validate_vless_flow("", "ws", "tls").is_ok());
        assert!(validate_vless_flow("xtls-rprx-vision", "tcp", "tls").is_ok());
        assert!(validate_vless_flow("xtls-rprx-vision-udp443", "tcp", "reality").is_ok());
        assert!(validate_vless_flow("xtls-rprx-vision", "raw", "tls").is_ok());
        assert!(validate_vless_flow("xtls-rprx-vision", "", "tls").is_ok());
        // Vision only on raw TCP + TLS/REALITY; XHTTP carries no flow.
        for (transport, security) in [
            ("xhttp", "reality"), ("xhttp", "tls"), ("ws", "tls"),
            ("grpc", "reality"), ("tcp", "none"), ("quic", "tls"),
        ] {
            assert!(
                validate_vless_flow("xtls-rprx-vision", transport, security).is_err(),
                "{transport}/{security}"
            );
            assert!(!vless_flow_allowed(transport, security));
        }
        assert!(vless_flow_allowed("tcp", "tls"));
        assert!(validate_vless_flow("xtls-rprx-direct", "tcp", "tls").is_err());
        assert!(validate_vless_flow("vision", "tcp", "tls").is_err());
        // Combo check applies the same rule to settings.flow.
        let mut ib = sample_inbound(1, "vless");
        ib.settings = json!({ "flow": "xtls-rprx-vision" });
        ib.transport = json!({ "type": "xhttp" });
        ib.security = json!({ "type": "reality", "sni": "a.example.com", "sni": "a.example.com" });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.transport = json!({ "type": "tcp" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        ib.protocol = "trojan".into();
        assert!(validate_inbound_combo("xray", &ib).is_err());

        // Render gate: illegal flow is never emitted, legal flow is.
        let clients = HashMap::from([(1, vec![admin_cred()])]);
        let mut ib = sample_inbound(1, "vless");
        ib.settings = json!({ "flow": "xtls-rprx-vision" });
        ib.transport = json!({ "type": "ws", "path": "/ws" });
        ib.security = json!({ "type": "tls", "sni": "a.example.com" });
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["settings"]["users"][0]["flow"], "");
        let (files, _, _) = render_singbox(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["inbounds"][0]["users"][0].get("flow").is_none());
        ib.transport = json!({ "type": "tcp" });
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["settings"]["users"][0]["flow"], "xtls-rprx-vision");
        let (files, _, _) = render_singbox(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["users"][0]["flow"], "xtls-rprx-vision");

        // Chain outbounds gate the same way.
        let chain = empty_chain();
        let mut t = sample_target(2, "vless", 1);
        t.settings = json!({ "flow": "xtls-rprx-vision" });
        t.transport = json!({ "type": "xhttp", "path": "/xh" });
        t.security = json!({
            "type": "reality", "sni": "www.microsoft.com",
            "realityPublicKey": "pubkey", "realityShortIds": ["ab"]
        });
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["settings"]["flow"], "");
        t.transport = json!({ "type": "ws", "path": "/ws" });
        t.security = json!({ "type": "tls", "sni": "a.example.com" });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert!(obs[0].get("flow").is_none());
    }

    #[test]
    fn vless_encryption_xray_only() {
        let mlkem = "mlkem768x25519plus.native.600s.abc";
        for key in ["decryption", "encryption"] {
            let settings = json!({ key: mlkem });
            let e = validate_inbound_combo_pub(
                "singbox", "vless", &json!({"type":"tcp"}), &json!({"type":"tls","sni":"a.example.com"}),
                &settings, &json!({}),
            ).unwrap_err();
            assert!(e.contains("仅支持 Xray"), "{key}: {e}");
            assert!(validate_inbound_combo_pub(
                "xray", "vless", &json!({"type":"tcp"}), &json!({"type":"tls","sni":"a.example.com"}),
                &settings, &json!({}),
            ).is_ok(), "{key}");
        }
        // Placeholder / non-VLESS carriers are explicit errors too.
        assert!(validate_inbound_combo_pub(
            "xray", "vless", &json!({"type":"tcp"}), &json!({"type":"tls","sni":"a.example.com"}),
            &json!({ "encryption": "auto" }), &json!({}),
        ).is_err());
        assert!(validate_inbound_combo_pub(
            "xray", "trojan", &json!({"type":"tcp"}), &json!({"type":"tls","sni":"a.example.com"}),
            &json!({ "decryption": mlkem }), &json!({}),
        ).is_err());
        assert!(validate_inbound_combo_pub(
            "singbox", "vless", &json!({"type":"tcp"}), &json!({"type":"tls","sni":"a.example.com"}),
            &json!({ "decryption": "none", "encryption": "" }), &json!({}),
        ).is_ok());
    }

    #[test]
    fn ss_chain_password_switch_matrix() {
        let chain = empty_chain();
        let derived = format!("server-psk:{}", derive_ss2022_user_psk(3, "admin-pw", 16));
        let cases: Vec<(Value, &str)> = vec![
            // 2022 on: server:user(admin-derived); off: server PSK;
            // absent switch keeps the historical 2022 multi-user on.
            (json!({"method":"2022-blake3-aes-128-gcm","password":"server-psk","ssSubscriptionUsers":true}), derived.as_str()),
            (json!({"method":"2022-blake3-aes-128-gcm","password":"server-psk","ssSubscriptionUsers":false}), "server-psk"),
            (json!({"method":"2022-blake3-aes-128-gcm","password":"server-psk"}), derived.as_str()),
            // Legacy on: admin subscription password; off/absent: shared.
            (json!({"method":"aes-256-gcm","password":"shared","ssSubscriptionUsers":true}), "admin-pw"),
            (json!({"method":"aes-256-gcm","password":"shared","ssSubscriptionUsers":false}), "shared"),
            (json!({"method":"aes-256-gcm","password":"shared"}), "shared"),
        ];
        for (settings, want) in cases {
            let mut t = sample_target(3, "shadowsocks", 1);
            t.settings = settings;
            assert_eq!(target_ss_password(&chain, &t), want, "{}", t.settings);
        }
        // Imported targets: stored password verbatim, never admin-derived.
        let mut t = sample_target(3, "shadowsocks", 0);
        t.external = true;
        t.source_id = 5;
        t.settings = json!({"method":"2022-blake3-aes-128-gcm","password":"server-psk","ssSubscriptionUsers":true});
        assert_eq!(target_ss_password(&chain, &t), "server-psk");
        t.settings = json!({"method":"aes-256-gcm","password":"shared","ssSubscriptionUsers":true});
        assert_eq!(target_ss_password(&chain, &t), "shared");
    }

    #[test]
    fn ss_chain_plugin_target_rejected() {
        let mut ib = sample_inbound(1, "vless");
        ib.outbound_id = 2;
        for settings in [
            json!({"method":"aes-256-gcm","password":"shared","plugin":"obfs"}),
            json!({"method":"aes-256-gcm","password":"shared","plugin":"obfs-local;obfs=http;obfs-host=cdn.example.com"}),
            json!({"method":"aes-256-gcm","password":"shared","pluginRaw":"v2ray-plugin;mode=websocket"}),
            json!({"method":"aes-256-gcm","password":"shared","obfs":"http"}),
            json!({"method":"aes-256-gcm","password":"shared","obfs":{"type":"salamander"}}),
            // ShadowTLS named as plugin but not as security: the chain
            // renderer would not build the detour, so still reject.
            json!({"method":"aes-256-gcm","password":"shared","plugin":"shadow-tls"}),
        ] {
            let mut t = sample_target(2, "shadowsocks", 1);
            t.settings = settings;
            let chain = ChainCtx::from_targets(vec![t], admin_cred());
            let e = expect_err(render_singbox(&[&ib], &HashMap::new(), &chain));
            assert!(e.contains("plugin/obfs"), "{e}");
            let e = expect_err(render_xray(&[&ib], &HashMap::new(), &chain));
            assert!(e.contains("plugin/obfs"), "{e}");
        }
        // ShadowTLS as security (sing-box) is expressible and renders.
        let mut t = sample_target(2, "shadowsocks", 1);
        t.settings = json!({
            "method": "2022-blake3-aes-128-gcm", "password": "server-psk",
            "plugin": "shadow-tls", "ssSubscriptionUsers": false
        });
        t.security = json!({
            "type": "shadowtls", "sni": "www.microsoft.com",
            "shadowTlsPassword": "st-pw"
        });
        let chain = ChainCtx::from_targets(vec![t], admin_cred());
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let ob = cfg["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "chain-2").unwrap();
        assert_eq!(ob["detour"], "chain-2-st");
        assert_eq!(ob["password"], "server-psk");
        // Empty plugin/obfs values are no plugin.
        let mut t = sample_target(2, "shadowsocks", 1);
        t.settings = json!({"method":"aes-256-gcm","password":"shared","plugin":"","obfs":""});
        let chain = ChainCtx::from_targets(vec![t], admin_cred());
        assert!(render_xray(&[&ib], &HashMap::new(), &chain).is_ok());
    }

    #[test]
    fn chain_tls_self_signed_insecure() {
        let mut t = sample_target(2, "trojan", 2);
        t.security = json!({ "type": "tls", "certMode": "self" });
        assert!(chain_tls_insecure(&t));
        t.security = json!({ "type": "tls", "certMode": "file", "sni": "t.example.com" });
        assert!(!chain_tls_insecure(&t));
        t.security = json!({ "type": "tls", "insecure": true });
        assert!(chain_tls_insecure(&t));

        // certMode=self with an IP dial address and no SNI: both chain
        // renderers skip verification instead of failing the handshake.
        let mut ib = sample_inbound(1, "vless");
        ib.outbound_id = 2;
        let mut t = sample_target(2, "trojan", 2);
        t.server_ip = "203.0.113.9".into();
        t.security = json!({ "type": "tls", "certMode": "self" });
        let chain = ChainCtx::from_targets(vec![t.clone()], admin_cred());
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let ob = cfg["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "chain-2").unwrap();
        assert_eq!(ob["streamSettings"]["tlsSettings"]["allowInsecure"], true);
        assert_eq!(ob["streamSettings"]["tlsSettings"]["serverName"], "203.0.113.9");
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let ob = cfg["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "chain-2").unwrap();
        assert_eq!(ob["tls"]["insecure"], true);
        assert_eq!(ob["tls"]["server_name"], "203.0.113.9");

        // certMode=file keeps verification on.
        t.security = json!({ "type": "tls", "certMode": "file", "sni": "t.example.com" });
        let chain = ChainCtx::from_targets(vec![t], admin_cred());
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let ob = cfg["outbounds"].as_array().unwrap()
            .iter().find(|o| o["tag"] == "chain-2").unwrap();
        assert!(ob["tls"].get("insecure").is_none());
    }

    #[test]
    fn xray_users_inbound_and_flat_outbound_schema() {
        // Inbound: every multi-user protocol renders settings.users[],
        // never the legacy clients[]/accounts[] spellings.
        let mut inbounds: Vec<InboundRow> = Vec::new();
        let mut clients: HashMap<i64, Vec<ClientCred>> = HashMap::new();
        for (id, proto) in [
            (1, "vless"), (2, "vmess"), (3, "trojan"),
            (4, "shadowsocks"), (5, "socks"), (6, "http"),
        ] {
            let mut ib = sample_inbound(id, proto);
            ib.transport = json!({ "type": "tcp" });
            ib.security = json!({ "type": if proto == "trojan" { "tls" } else { "none" },
                                   "sni": "t.example.com" });
            if proto == "shadowsocks" {
                ib.settings = json!({
                    "method": "aes-256-gcm", "password": "shared",
                    "ssSubscriptionUsers": true
                });
            }
            clients.insert(id, vec![admin_cred()]);
            inbounds.push(ib);
        }
        let refs: Vec<&InboundRow> = inbounds.iter().collect();
        let (files, _, _) = render_xray(&refs, &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        for inbound in cfg["inbounds"].as_array().unwrap() {
            let settings = &inbound["settings"];
            assert_eq!(settings["users"].as_array().unwrap().len(), 1, "{inbound}");
            assert!(settings.get("clients").is_none(), "{inbound}");
            assert!(settings.get("accounts").is_none(), "{inbound}");
        }
        assert_eq!(cfg["inbounds"][3]["settings"]["users"][0]["password"], "admin-pw");
        assert_eq!(cfg["inbounds"][4]["settings"]["auth"], "password");
        assert_eq!(cfg["inbounds"][4]["settings"]["users"][0]["user"], "admin");

        // Chain outbound: flat settings for every protocol, no
        // vnext[]/servers[] nesting.
        let chain = empty_chain();
        for proto in ["vless", "vmess", "trojan", "shadowsocks", "socks", "http"] {
            let mut t = sample_target(2, proto, 1);
            t.port = 2443;
            if proto == "shadowsocks" {
                t.settings = json!({
                    "method": "aes-256-gcm", "password": "shared",
                    "ssSubscriptionUsers": false
                });
            }
            if proto == "trojan" {
                t.security = json!({ "type": "tls", "sni": "t.example.com" });
            }
            let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
            let settings = &ob["settings"];
            assert_eq!(settings["address"], "127.0.0.1", "{proto}: {settings}");
            assert_eq!(settings["port"], 2443, "{proto}: {settings}");
            assert!(settings.get("vnext").is_none(), "{proto}: {settings}");
            assert!(settings.get("servers").is_none(), "{proto}: {settings}");
            match proto {
                "vless" | "vmess" => assert_eq!(settings["id"], "11111111-2222-3333-4444-555555555555"),
                "trojan" => assert_eq!(settings["password"], "admin-pw"),
                "shadowsocks" => {
                    assert_eq!(settings["method"], "aes-256-gcm");
                    assert_eq!(settings["password"], "shared");
                }
                _ => {
                    assert_eq!(settings["user"], "admin");
                    assert_eq!(settings["pass"], "admin-pw");
                }
            }
        }
    }

    #[test]
    fn p2_fallbacks_extra_open_but_validated() {
        let mut ib = sample_inbound(1, "vless");
        ib.transport = json!({ "type": "tcp" });
        ib.security = json!({ "type": "tls", "sni": "a.example.com" });
        // Loopback/LAN dests are the legitimate fallback use.
        ib.extra = json!({ "settings": { "fallbacks": [
            { "dest": "127.0.0.1:8080", "xver": 1 },
            { "name": "b.example.com", "dest": "192.168.1.10:443" },
            { "path": "/ws", "dest": 8443 },
        ] } });
        assert!(validate_advanced_extra(&ib.extra).is_ok());
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(
            cfg["inbounds"][0]["settings"]["fallbacks"][0]["dest"],
            "127.0.0.1:8080"
        );
        // Metadata/link-local/CGNAT dests and bad shapes reject.
        for bad in [
            json!({ "settings": { "fallbacks": [{ "dest": "169.254.169.254:80" }] } }),
            json!({ "settings": { "fallbacks": [{ "dest": "metadata.google.internal:80" }] } }),
            json!({ "settings": { "fallbacks": [{ "dest": "100.64.0.1:80" }] } }),
            json!({ "settings": { "fallbacks": [{ "dest": "[::ffff:169.254.169.254]:80" }] } }),
            json!({ "settings": { "fallbacks": [{ "name": "x" }] } }),
            json!({ "settings": { "fallbacks": [{ "dest": "127.0.0.1:99999" }] } }),
            json!({ "settings": { "fallbacks": [{ "dest": "127.0.0.1:80", "bogus": 1 }] } }),
            json!({ "settings": { "fallbacks": "127.0.0.1:80" } }),
        ] {
            assert!(validate_advanced_extra(&bad).is_err(), "{bad}");
        }
        // Wrong kernel/protocol gate.
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        let mut ss = sample_inbound(2, "shadowsocks");
        ss.settings = json!({ "method": "aes-256-gcm", "password": "pw" });
        ss.extra = ib.extra.clone();
        assert!(validate_inbound_combo("xray", &ss).is_err());
        // Native settings.fallbacks renders; conflicting extra errors.
        ib.extra = json!({});
        ib.settings = json!({ "fallbacks": [{ "dest": "127.0.0.1:8080" }] });
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(
            cfg["inbounds"][0]["settings"]["fallbacks"][0]["dest"],
            "127.0.0.1:8080"
        );
        ib.extra = json!({ "settings": { "fallbacks": [{ "dest": "127.0.0.1:9090" }] } });
        assert!(render_xray(&[&ib], &HashMap::new(), &empty_chain()).is_err());
        // Unknown top-level extra keys warn but do not reject;
        // protected paths still reject.
        assert!(validate_advanced_extra(&json!({ "bogusTopKey": 1 })).is_ok());
        assert!(validate_advanced_extra(&json!({ "port": 1 })).is_err());
    }

    #[test]
    fn p2_reality_key_validation_and_prepare() {
        let check = |security: Value| {
            validate_inbound_combo_pub(
                "xray", "vless", &json!({ "type": "tcp" }), &security,
                &json!({}), &json!({}),
            )
        };
        let good_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        assert!(check(json!({
            "type": "reality", "sni": "a.example.com", "realityPrivateKey": good_key,
            "realityShortIds": ["ab12", ""], "shortId": "00ff",
        })).is_ok());
        for bad in [
            json!({ "type": "reality", "sni": "a.example.com", "realityPrivateKey": "not-a-key!!" }),
            json!({ "type": "reality", "sni": "a.example.com", "realityPrivateKey": "AAECAwQFBgc=" }),
            json!({ "type": "reality", "sni": "a.example.com", "privateKey": 42 }),
            json!({ "type": "reality", "sni": "a.example.com", "realityShortIds": ["abc"] }),
            json!({ "type": "reality", "sni": "a.example.com", "realityShortIds": ["zzzz"] }),
            json!({ "type": "reality", "sni": "a.example.com", "realityShortIds": ["001122334455667788"] }),
            json!({ "type": "reality", "sni": "a.example.com", "shortIds": "ab12" }),
            json!({ "type": "reality", "shortId": "xyz" }),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
        // Prepare: invalid incoming privateKey drops the stale pbk
        // instead of silently keeping the old pair.
        let mut settings = json!({});
        let mut security = json!({
            "type": "reality", "realityPrivateKey": "bogus!!",
            "realityPublicKey": "old-pbk",
        });
        ensure_inbound_credentials("vless", &mut settings, &mut security, None);
        assert!(security.get("realityPublicKey").is_none(), "{security}");
        // Malformed shortIds survive ensure for validation to reject.
        let mut security = json!({
            "type": "reality", "realityPrivateKey": good_key,
            "realityShortIds": [42],
        });
        let existing = json!({
            "type": "reality", "realityShortIds": ["ab12"],
        });
        ensure_inbound_credentials("vless", &mut settings, &mut security, Some(&existing));
        assert_eq!(security["realityShortIds"], json!([42]));
        assert!(check(security).is_err());
    }

    #[test]
    fn p2_ss_method_psk_and_inbound_knobs() {
        // Alias + default + whitelist.
        assert_eq!(normalize_ss_method("chacha20-poly1305"), Some("chacha20-ietf-poly1305"));
        assert_eq!(normalize_ss_method("none"), None);
        assert_eq!(ss_method_from_settings(&json!({})), SS_DEFAULT_METHOD);
        assert_eq!(
            ss_method_from_settings(&json!({ "method": " CHACHA20-POLY1305 " })),
            "chacha20-ietf-poly1305"
        );
        let mut ib = sample_inbound(3, "shadowsocks");
        ib.settings = json!({ "method": "rc4-md5", "password": "pw" });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        // Missing method: default everywhere, no longer an error.
        let psk = generate_ss2022_password(SS_DEFAULT_METHOD);
        ib.settings = json!({ "password": psk });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["method"], SS_DEFAULT_METHOD);
        assert_eq!(cfg["inbounds"][0]["network"], "tcp,udp");
        // Dual-segment and invalid PSKs reject; base64url normalizes
        // to standard base64 with identical bytes.
        ib.settings = json!({
            "method": SS_DEFAULT_METHOD,
            "password": format!("{psk}:{psk}"),
        });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.settings = json!({ "method": SS_DEFAULT_METHOD, "password": "server-psk" });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        assert_eq!(
            normalize_ss2022_server_psk(SS_DEFAULT_METHOD, "-__-AAAAAAAAAAAAAAAAAA==").unwrap(),
            "+//+AAAAAAAAAAAAAAAAAA=="
        );
        // Ensure normalizes urlsafe, never silently re-keys invalid.
        let mut settings = json!({
            "method": "chacha20-poly1305", "password": "pw",
        });
        let mut security = json!({ "type": "none" });
        ensure_inbound_credentials("shadowsocks", &mut settings, &mut security, None);
        assert_eq!(settings["method"], "chacha20-ietf-poly1305");
        let mut settings = json!({
            "method": SS_DEFAULT_METHOD, "password": "not-valid!!",
        });
        ensure_inbound_credentials("shadowsocks", &mut settings, &mut security, None);
        assert_eq!(settings["password"], "not-valid!!");
        // udp/multiplex/tcpFastOpen/udpOverTcp inbound rendering.
        ib.settings = json!({
            "method": SS_DEFAULT_METHOD, "password": psk,
            "udp": false, "multiplex": true, "tcpFastOpen": true,
            "udpOverTcp": true, "udpOverTcpVersion": 1,
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        assert!(validate_inbound_combo("xray", &ib).is_err(), "multiplex is sing-box only");
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["network"], "tcp");
        assert_eq!(inbound["multiplex"], json!({ "enabled": true, "padding": true }));
        assert_eq!(inbound["tcp_fast_open"], true);
        assert!(inbound.get("udp_over_tcp").is_none());
        ib.settings["multiplex"] = json!(false);
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["settings"]["network"], "tcp");
        assert_eq!(
            cfg["inbounds"][0]["streamSettings"]["sockopt"]["tcpFastOpen"],
            true
        );
        ib.settings["udpOverTcpVersion"] = json!(3);
        assert!(validate_inbound_combo("singbox", &ib).is_err());
    }

    #[test]
    fn p2_chain_fingerprint_packet_encoding_and_shadowtls() {
        let chain = empty_chain();
        // Stored fingerprint wins on both kernels; sing-box plain
        // TLS gains utls; unset defaults to chrome.
        let mut t = sample_target(2, "vless", 1);
        t.security = json!({
            "type": "tls", "sni": "a.example.com", "fingerprint": "firefox",
        });
        t.settings = json!({ "packetEncoding": "packetaddr" });
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["streamSettings"]["tlsSettings"]["fingerprint"], "firefox");
        assert_eq!(ob["settings"]["packetEncoding"], "packetaddr");
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(obs[0]["packet_encoding"], "packetaddr");
        t.security = json!({ "type": "tls", "sni": "a.example.com" });
        t.settings = json!({ "udp": false });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(obs[0]["network"], "tcp");
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["settings"]["packetEncoding"], "none");
        // Invalid fingerprint / packetEncoding are explicit errors.
        t.security = json!({
            "type": "tls", "sni": "a.example.com", "fingerprint": "netscape",
        });
        assert!(xray_chain_outbound(&chain, 1, 1, &t).is_err());
        assert!(validate_inbound_combo_pub(
            "singbox", "vless", &json!({ "type": "tcp" }), &t.security,
            &json!({ "packetEncoding": "bogus" }), &json!({}),
        ).is_err());
        // certFingerprint shape.
        assert!(validate_inbound_combo_pub(
            "xray", "vless", &json!({ "type": "tcp" }),
            &json!({ "type": "tls", "certFingerprint": "ab:cd" }),
            &json!({}), &json!({}),
        ).is_err());
        // ShadowTLS: inbound version/handshake + chain fingerprint.
        let mut ib = sample_inbound(4, "shadowsocks");
        ib.settings = json!({
            "method": SS_DEFAULT_METHOD,
            "password": generate_ss2022_password(SS_DEFAULT_METHOD),
        });
        ib.security = json!({
            "type": "shadowtls", "sni": "sni.example.com",
            "shadowTlsPassword": "st-pw", "shadowTlsVersion": 2,
            "shadowTlsHandshakeHost": "hs.example.com",
            "shadowTlsHandshakePort": 8443,
            "shadowTlsFingerprint": "safari", "insecure": true,
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let shadow = cfg["inbounds"].as_array().unwrap()
            .iter().find(|i| i["type"] == "shadowtls").unwrap();
        assert_eq!(shadow["version"], 2);
        assert_eq!(shadow["handshake"]["server"], "hs.example.com");
        assert_eq!(shadow["handshake"]["server_port"], 8443);
        let mut t = sample_target(4, "shadowsocks", 1);
        t.settings = ib.settings.clone();
        t.security = ib.security.clone();
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        let shadow = obs.iter().find(|o| o["type"] == "shadowtls").unwrap();
        assert_eq!(shadow["version"], 2);
        assert_eq!(shadow["tls"]["server_name"], "hs.example.com");
        assert_eq!(shadow["tls"]["utls"]["fingerprint"], "safari");
        assert_eq!(shadow["tls"]["insecure"], true);
        // Bad ShadowTLS parameters reject at save.
        ib.security["shadowTlsVersion"] = json!(4);
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.security["shadowTlsVersion"] = json!(3);
        ib.security["shadowTlsHandshakePort"] = json!(70000);
        assert!(validate_inbound_combo("singbox", &ib).is_err());
    }

    #[test]
    fn kernel_download_url_expansion() {
        assert_eq!(
            expand_kernel_download_url(
                "https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-linux-{ARCH}.zip",
                "v25.1.1",
                "64"
            ),
            "https://github.com/XTLS/Xray-core/releases/download/v25.1.1/Xray-linux-64.zip"
        );
        assert_eq!(
            expand_kernel_download_url(
                "https://github.com/SagerNet/sing-box/releases/download/v{VERSION}/sing-box-{VERSION}-linux-{ARCH}-musl.tar.gz",
                "1.14.9",
                "arm64"
            ),
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-linux-arm64-musl.tar.gz"
        );
        // Snell latest: the template already carries the pinned
        // version, only {ARCH} expands.
        assert_eq!(
            expand_kernel_download_url(
                "https://dl.nssurge.com/snell/snell-server-v5.0.1-linux-{ARCH}.zip",
                "latest",
                "aarch64"
            ),
            "https://dl.nssurge.com/snell/snell-server-v5.0.1-linux-aarch64.zip"
        );
    }

    #[test]
    fn p1_vmess_alter_cipher_packet_udp() {
        // alterId/cipher validation + TLS gate.
        let check = |settings: Value, sec: &str| {
            validate_inbound_combo_pub(
                "singbox", "vmess", &json!({ "type": "tcp" }),
                &json!({ "type": sec, "sni": "a.example.com" }),
                &settings, &json!({}),
            )
        };
        assert!(check(json!({ "alterId": 0, "cipher": "auto" }), "none").is_ok());
        assert!(check(json!({ "alterId": 64, "cipher": "aes-128-gcm" }), "tls").is_ok());
        assert!(check(json!({ "alterId": 64 }), "none").is_err());
        assert!(check(json!({ "cipher": "none" }), "none").is_err());
        assert!(check(json!({ "cipher": "zero" }), "tls").is_ok());
        assert!(check(json!({ "cipher": "rc4" }), "tls").is_err());
        assert!(check(json!({ "alterId": -1 }), "tls").is_err());
        assert!(check(json!({ "alterId": 70000 }), "tls").is_err());
        assert!(check(json!({ "packetEncoding": "packetaddr" }), "none").is_ok());
        assert!(check(json!({ "packetEncoding": "bogus" }), "none").is_err());

        // Inbound renders stored alterId on both kernels.
        let mut ib = sample_inbound(1, "vmess");
        ib.settings = json!({ "alterId": 64, "cipher": "chacha20-poly1305" });
        ib.security = json!({ "type": "tls", "sni": "a.example.com" });
        let clients = HashMap::from([(1, vec![admin_cred()])]);
        let (files, _, _) = render_singbox(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["users"][0]["alter_id"], 64);
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["settings"]["users"][0]["alterId"], 64);

        // Chain uses stored cipher/alterId/packetEncoding, not auto/0.
        let chain = empty_chain();
        let mut t = sample_target(2, "vmess", 2);
        t.settings = json!({
            "alterId": 64, "cipher": "aes-128-gcm", "packetEncoding": "packetaddr"
        });
        t.security = json!({ "type": "tls", "sni": "a.example.com" });
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["settings"]["alterId"], 64);
        assert_eq!(ob["settings"]["security"], "aes-128-gcm");
        assert_eq!(ob["settings"]["packetEncoding"], "packetaddr");
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["alter_id"], 64);
        assert_eq!(obs[0]["security"], "aes-128-gcm");
        assert_eq!(obs[0]["packet_encoding"], "packetaddr");
        // Default packet encoding is xudp; udp=false forces tcp/none.
        t.settings = json!({});
        t.security = json!({ "type": "none" });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["packet_encoding"], "xudp");
        t.settings = json!({ "udp": false });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["network"], "tcp");
        assert!(obs[0].get("packet_encoding").is_none());
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["settings"]["packetEncoding"], "none");
        // Legacy/plaintext chain target without TLS errors.
        t.settings = json!({ "alterId": 64 });
        assert!(singbox_chain_outbounds(&chain, 1, 1, &t).is_err());
        assert!(xray_chain_outbound(&chain, 1, 1, &t).is_err());

        // udp=false inbound: routing rejects relayed UDP + firewall tcp.
        ib.settings = json!({ "udp": false });
        ib.security = json!({ "type": "none" });
        assert_eq!(inbound_network(&ib), "tcp");
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["route"]["rules"].as_array().unwrap().iter().any(|r| {
            r["network"] == "udp" && r["action"] == "reject"
        }));
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["routing"]["rules"].as_array().unwrap().iter().any(|r| {
            r["network"] == "udp" && r["outboundTag"] == "block"
        }));

        // A udp=false chain target with no outbound network field
        // (sing-box anytls / Xray trojan) gets a UDP reject for the
        // default-chain selection even when the source allows UDP.
        let mut src = sample_inbound(10, "vless");
        src.outbound_id = 2;
        let mut anytls = sample_target(2, "anytls", 2);
        anytls.settings = json!({ "password": "pw", "udp": false });
        anytls.security = json!({ "type": "tls", "sni": "a.example.com" });
        let chain = ChainCtx::from_targets(vec![anytls], admin_cred());
        let (files, _, _) = render_singbox(&[&src], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let reject_at = rules
            .iter()
            .position(|r| r["network"] == "udp" && r["action"] == "reject")
            .unwrap();
        let chain_at = rules
            .iter()
            .position(|r| r["outbound"] == "chain-2")
            .unwrap();
        assert!(reject_at < chain_at, "{cfg}");
        let mut trojan = sample_target(2, "trojan", 2);
        trojan.settings = json!({ "password": "pw", "udp": false });
        trojan.security = json!({ "type": "tls", "sni": "a.example.com" });
        let chain = ChainCtx::from_targets(vec![trojan], admin_cred());
        let (files, _, _) = render_xray(&[&src], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let reject_at = rules
            .iter()
            .position(|r| r["network"] == "udp" && r["outboundTag"] == "block")
            .unwrap();
        let chain_at = rules
            .iter()
            .position(|r| r["outboundTag"] == "chain-2")
            .unwrap();
        assert!(reject_at < chain_at, "{cfg}");
    }

    #[test]
    fn p1_naive_quic_model() {
        let mut ib = sample_inbound(1, "naive");
        ib.settings = json!({
            "quic": true, "udpOverTcp": true, "congestionControl": "cubic",
            "extraHeaders": { "X-Test": "1" }, "insecureConcurrency": 2
        });
        ib.security = json!({
            "type": "tls", "sni": "n.example.com", "certMode": "file",
            "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem",
            "alpn": ["h2", "http/1.1"], "insecure": true
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        assert_eq!(inbound_network(&ib), "tcp,udp");
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["network"], "tcp,udp");
        assert_eq!(inbound["quic_congestion_control"], "cubic");
        assert!(inbound.get("udp_over_tcp").is_none());
        assert!(inbound.get("extra_headers").is_none());
        assert!(inbound.get("insecure_concurrency").is_none());
        assert!(inbound["tls"].get("alpn").is_none());
        assert!(inbound["tls"].get("insecure").is_none());
        // No QUIC: TCP only.
        ib.settings["quic"] = json!(false);
        assert_eq!(inbound_network(&ib), "tcp");
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["network"], "tcp");
        // certMode=self and bad enums reject at save.
        ib.security["certMode"] = json!("self");
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.security["certMode"] = json!("file");
        ib.settings["congestionControl"] = json!("bbr2");
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.settings["congestionControl"] = json!("bbr");
        ib.settings["extraHeaders"] = json!({ "Bad Header": "x" });
        assert!(validate_inbound_combo("singbox", &ib).is_err());

        // Chain outbound carries the client knobs; TLS is narrowed.
        let chain = empty_chain();
        let mut t = sample_target(2, "naive", 2);
        t.settings = json!({
            "quic": true, "udpOverTcp": true, "congestionControl": "reno",
            "extraHeaders": { "X-Test": "1" }, "insecureConcurrency": 2
        });
        t.security = json!({
            "type": "tls", "sni": "n.example.com",
            "alpn": ["h2"], "insecure": false, "fingerprint": "firefox"
        });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["quic"], true);
        assert_eq!(obs[0]["quic_congestion_control"], "reno");
        assert_eq!(obs[0]["udp_over_tcp"], json!({ "enabled": true }));
        assert_eq!(obs[0]["extra_headers"]["X-Test"], "1");
        assert_eq!(obs[0]["insecure_concurrency"], 2);
        assert!(obs[0]["tls"].get("alpn").is_none());
        assert!(obs[0]["tls"].get("insecure").is_none());
        assert!(obs[0]["tls"].get("utls").is_none());
        // udp=false drops udp_over_tcp; self-signed target errors.
        t.settings["udp"] = json!(false);
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert!(obs[0].get("udp_over_tcp").is_none());
        t.security["certMode"] = json!("self");
        assert!(singbox_chain_outbounds(&chain, 1, 1, &t).is_err());
    }

    #[test]
    fn p1_hy2_gecko_tuic_enums_alpn() {
        let mut ib = sample_inbound(1, "hysteria2");
        ib.transport = json!({ "type": "quic" });
        ib.security = json!({
            "type": "tls", "sni": "h.example.com", "certMode": "acme"
        });
        ib.settings = json!({
            "password": "pw", "obfsType": "gecko", "obfsPassword": "obfs-pw",
            "obfsMinPacketSize": 600, "obfsMaxPacketSize": 1100,
            "upMbps": 100, "down": 200, "ports": "20000-30000"
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["obfs"]["type"], "gecko");
        assert_eq!(inbound["obfs"]["min_packet_size"], 600);
        assert_eq!(inbound["obfs"]["max_packet_size"], 1100);
        assert_eq!(inbound["up_mbps"], 100);
        assert_eq!(inbound["down_mbps"], 200);
        // ACME branch carries alpn h3 like the file branch.
        assert_eq!(inbound["tls"]["alpn"], json!(["h3"]));
        assert!(inbound["tls"].get("acme").is_some());
        // Chain renders the same gecko obfs + bandwidth.
        let chain = empty_chain();
        let mut t = sample_target(2, "hysteria2", 2);
        t.settings = ib.settings.clone();
        t.security = json!({ "type": "tls", "sni": "h.example.com", "alpn": ["h2"] });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["obfs"]["type"], "gecko");
        assert_eq!(obs[0]["up_mbps"], 100);
        assert_eq!(obs[0]["tls"]["alpn"], json!(["h3"]));
        // Salamander default when only a password is stored.
        ib.settings = json!({ "password": "pw", "obfsPassword": "obfs-pw" });
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["obfs"]["type"], "salamander");
        // Invalid combinations reject.
        for bad in [
            json!({ "password": "pw", "obfsType": "bogus", "obfsPassword": "x" }),
            json!({ "password": "pw", "obfsType": "gecko" }),
            json!({ "password": "pw", "obfsType": "salamander", "obfsPassword": "x", "obfsMinPacketSize": 600 }),
            json!({ "password": "pw", "obfsType": "gecko", "obfsPassword": "x", "obfsMinPacketSize": 2000 }),
            json!({ "password": "pw", "upMbps": -5 }),
            json!({ "password": "pw", "ports": "80-90" }),
            json!({ "password": "pw", "ports": "20000-30000,31000-32000" }),
            json!({ "password": "pw", "portHopping": "20000-30000", "ports": "21000-22000" }),
        ] {
            ib.settings = bad;
            assert!(validate_inbound_combo("singbox", &ib).is_err(), "{}", ib.settings);
        }
        // ALPN residual rejects for QUIC protocols.
        ib.settings = json!({ "password": "pw" });
        ib.security = json!({ "type": "tls", "sni": "h.example.com", "alpn": ["h2", "http/1.1"] });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.security["alpn"] = json!(["h3"]);
        assert!(validate_inbound_combo("singbox", &ib).is_ok());

        // TUIC enums/UUID/congestion/relay mode.
        let mut tuic = sample_inbound(3, "tuic");
        tuic.transport = json!({ "type": "quic" });
        tuic.security = json!({ "type": "tls", "sni": "t.example.com" });
        tuic.settings = json!({
            "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw",
            "congestionControl": "cubic", "udpRelayMode": "quic",
            "zeroRttHandshake": true
        });
        assert!(validate_inbound_combo("singbox", &tuic).is_ok());
        let (files, _, _) = render_singbox(&[&tuic], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["congestion_control"], "cubic");
        assert_eq!(cfg["inbounds"][0]["zero_rtt_handshake"], true);
        assert_eq!(cfg["inbounds"][0]["tls"]["alpn"], json!(["h3"]));
        let mut t = sample_target(4, "tuic", 2);
        t.settings = tuic.settings.clone();
        t.security = tuic.security.clone();
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["congestion_control"], "cubic");
        assert_eq!(obs[0]["udp_relay_mode"], "quic");
        for bad in [
            json!({ "uuid": "not-a-uuid", "password": "pw" }),
            json!({ "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw", "congestionControl": "reno2" }),
            json!({ "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw", "udpRelayMode": "stream" }),
        ] {
            tuic.settings = bad;
            assert!(validate_inbound_combo("singbox", &tuic).is_err(), "{}", tuic.settings);
        }
    }

    #[test]
    fn p1_fallback_gates_and_singbox_model() {
        // Xray fallbacks: TCP+TLS only.
        let mut ib = sample_inbound(1, "trojan");
        ib.settings = json!({ "fallbacks": [{ "dest": "127.0.0.1:8080" }] });
        ib.transport = json!({ "type": "ws", "path": "/tj" });
        ib.security = json!({ "type": "tls", "sni": "a.example.com" });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.transport = json!({ "type": "grpc" });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.transport = json!({ "type": "tcp" });
        ib.security = json!({
            "type": "reality", "sni": "www.microsoft.com",
            "realityPrivateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "realityShortIds": ["ab"]
        });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.security = json!({ "type": "tls", "sni": "a.example.com" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());

        // sing-box trojan/anytls native fallback + per-ALPN.
        for proto in ["trojan", "anytls"] {
            let mut sb = sample_inbound(2, proto);
            sb.transport = json!({ "type": "tcp" });
            sb.security = json!({ "type": "tls", "sni": "a.example.com" });
            sb.settings = json!({
                "password": "pw",
                "fallback": { "server": "127.0.0.1", "server_port": 8080 },
                "fallbackForAlpn": {
                    "http/1.1": { "dest": "127.0.0.1:8081" }
                }
            });
            assert!(validate_inbound_combo("singbox", &sb).is_ok(), "{proto}");
            let (files, _, _) = render_singbox(&[&sb], &HashMap::new(), &empty_chain()).unwrap();
            let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
            assert_eq!(cfg["inbounds"][0]["fallback"]["server"], "127.0.0.1");
            assert_eq!(cfg["inbounds"][0]["fallback"]["server_port"], 8080);
            assert_eq!(
                cfg["inbounds"][0]["fallback_for_alpn"]["http/1.1"]["server_port"],
                8081
            );
            // fallbacks[] list maps onto the same model.
            sb.settings = json!({
                "password": "pw",
                "fallbacks": [
                    { "dest": "127.0.0.1:8080" },
                    { "alpn": "h2", "dest": "127.0.0.1:8082" }
                ]
            });
            assert!(validate_inbound_combo("singbox", &sb).is_ok(), "{proto}");
            let (files, _, _) = render_singbox(&[&sb], &HashMap::new(), &empty_chain()).unwrap();
            let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
            assert_eq!(cfg["inbounds"][0]["fallback"]["server_port"], 8080);
            assert_eq!(
                cfg["inbounds"][0]["fallback_for_alpn"]["h2"]["server_port"],
                8082
            );
            // SSRF dests reject in every form.
            sb.settings = json!({
                "password": "pw",
                "fallback": { "server": "169.254.169.254", "server_port": 80 }
            });
            assert!(validate_inbound_combo("singbox", &sb).is_err(), "{proto}");
            sb.settings = json!({ "password": "pw" });
            sb.extra = json!({ "fallback": { "dest": "100.64.0.1:80" } });
            assert!(validate_inbound_combo("singbox", &sb).is_err(), "{proto}");
            assert!(validate_advanced_extra(&sb.extra).is_err(), "{proto}");
            // Extra dest shorthand renders canonical.
            sb.extra = json!({ "fallback": { "dest": "127.0.0.1:9090" } });
            assert!(validate_inbound_combo("singbox", &sb).is_ok(), "{proto}");
            let (files, _, _) = render_singbox(&[&sb], &HashMap::new(), &empty_chain()).unwrap();
            let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
            assert_eq!(cfg["inbounds"][0]["fallback"]["server"], "127.0.0.1");
            assert_eq!(cfg["inbounds"][0]["fallback"]["server_port"], 9090);
            assert!(cfg["inbounds"][0]["fallback"].get("dest").is_none());
        }
        // WS trojan fallback rejects on sing-box too.
        let mut sb = sample_inbound(3, "trojan");
        sb.transport = json!({ "type": "ws", "path": "/tj" });
        sb.security = json!({ "type": "tls", "sni": "a.example.com" });
        sb.settings = json!({
            "password": "pw",
            "fallback": { "server": "127.0.0.1", "server_port": 8080 }
        });
        assert!(validate_inbound_combo("singbox", &sb).is_err());
    }

    #[test]
    fn p1_snell_obfs_and_version_crosscheck() {
        let mut ib = sample_inbound(1, "snell");
        ib.settings = json!({
            "password": "psk-psk-psk", "snellVersion": 5,
            "obfs": "http", "obfsHost": "cdn.example.com"
        });
        assert!(validate_inbound_combo("snell", &ib).is_ok());
        let (files, _, _) = render_snell(&[&ib]).unwrap();
        assert!(files[0].content.contains("obfs = http"), "{}", files[0].content);
        // v4/v5 + tls, v6 + obfs, unknown obfs, bad version reject.
        ib.settings["obfs"] = json!("tls");
        assert!(validate_inbound_combo("snell", &ib).is_err());
        ib.settings = json!({
            "password": "psk-psk-psk-psk", "snellVersion": 6, "obfs": "http"
        });
        assert!(validate_inbound_combo("snell", &ib).is_err());
        ib.settings["obfs"] = json!("bogus");
        ib.settings["snellVersion"] = json!(5);
        assert!(validate_inbound_combo("snell", &ib).is_err());
        ib.settings = json!({ "password": "psk", "snellVersion": "x" });
        assert!(validate_inbound_combo("snell", &ib).is_err());
        // Kernel binary cross-check matrix.
        let mut v5 = sample_inbound(1, "snell");
        v5.settings = json!({ "password": "psk", "snellVersion": 5 });
        let mut v4 = sample_inbound(2, "snell");
        v4.settings = json!({ "password": "psk", "snellVersion": 4 });
        let mut v6 = sample_inbound(3, "snell");
        v6.settings = json!({ "password": "psk-psk-psk-psk", "snellVersion": 6 });
        assert!(validate_snell_kernel_version("5.0.1", &[&v5]).is_ok());
        assert!(validate_snell_kernel_version("5.0.1", &[&v4]).is_ok());
        assert!(validate_snell_kernel_version("5.0.1", &[&v6]).is_err());
        assert!(validate_snell_kernel_version("6.0.0", &[&v6]).is_ok());
        assert!(validate_snell_kernel_version("6.0.0", &[&v5]).is_err());
        assert!(validate_snell_kernel_version("4.1.1", &[&v5]).is_err());
        assert!(validate_snell_kernel_version("", &[&v5]).is_ok());
        // Mixed versions on one kernel reject at render.
        assert!(render_snell(&[&v5, &v6]).is_err());
        assert!(render_snell(&[&v5]).is_ok());
    }

    #[test]
    fn p1_wireguard_endpoint_and_chain_whitelist() {
        let mut ib = sample_inbound(1, "wireguard");
        ib.transport = json!({ "type": "udp" });
        ib.settings = json!({
            "privateKey": "priv", "peerPublicKey": "peer-pub",
            "address": ["10.8.0.1/32"], "mtu": 1280,
            "preSharedKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "reserved": [1, 2, 3], "persistentKeepalive": 25
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let (files, _, _) =
            super::render_singbox(&[&ib], &HashMap::new(), &empty_chain(), 0, "1.12.0")
                .unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["inbounds"].as_array().unwrap().is_empty(), "{cfg}");
        let ep = &cfg["endpoints"][0];
        assert_eq!(ep["type"], "wireguard");
        assert_eq!(ep["tag"], "in-1");
        assert_eq!(ep["address"], json!(["10.8.0.1/32"]));
        assert_eq!(ep["mtu"], 1280);
        assert_eq!(ep["listen_port"], 10001);
        assert!(ep.get("listen").is_none());
        assert_eq!(ep["peers"][0]["pre_shared_key"], "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
        assert_eq!(ep["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
        // Legacy kernel keeps the inbound form.
        let (files, _, _) =
            super::render_singbox(&[&ib], &HashMap::new(), &empty_chain(), 0, "1.10.0")
                .unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["type"], "wireguard");
        assert_eq!(cfg["inbounds"][0]["local_address"], json!(["10.8.0.1/32"]));
        assert!(cfg.get("endpoints").is_none());
        // Invalid WG knobs reject.
        for bad in [
            json!({ "address": ["not-a-cidr"] }),
            json!({ "mtu": 100 }),
            json!({ "preSharedKey": "short" }),
            json!({ "reserved": [1, 2] }),
            json!({ "persistentKeepalive": 99999 }),
        ] {
            ib.settings = bad;
            assert!(validate_inbound_combo("singbox", &ib).is_err(), "{}", ib.settings);
        }
        // Chain whitelist helper (save-path pre-check table).
        assert!(chain_target_protocol_supported("xray", "vmess"));
        assert!(!chain_target_protocol_supported("xray", "hysteria2"));
        assert!(chain_target_protocol_supported("singbox", "naive"));
        assert!(!chain_target_protocol_supported("singbox", "snell"));
        assert!(!chain_target_protocol_supported("snell", "snell"));
    }

    #[test]
    fn p2_eight_naive_mieru_dead_credentials() {
        let mut settings = json!({});
        let mut security = json!({ "type": "tls", "sni": "naive.example.com" });
        assert!(ensure_inbound_credentials(
            "naive",
            &mut settings,
            &mut security,
            None
        ));
        assert!(!settings["password"].as_str().unwrap_or("").is_empty());
        assert!(settings.get("username").is_none());

        let mut clients = HashMap::new();
        clients.insert(
            1,
            vec![ClientCred {
                subscription_id: 42,
                uuid: "sub-uuid".into(),
                password: "sub-pw".into(),
            }],
        );

        let mut naive = sample_inbound(1, "naive");
        naive.security = json!({ "type": "tls", "sni": "naive.example.com" });
        naive.settings = json!({ "username": "dead-user", "password": "dead-pw" });
        assert!(validate_inbound_combo("singbox", &naive).is_ok());
        let (files, _, _) = render_singbox(&[&naive], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["users"][0]["username"], "sub-42");
        assert_eq!(cfg["inbounds"][0]["users"][0]["password"], "sub-pw");
        assert!(!files[0].content.contains("dead-user"));
        assert!(!files[0].content.contains("dead-pw"));

        // No stored account/password is required at save time.
        naive.settings = json!({});
        assert!(validate_inbound_combo("singbox", &naive).is_ok());

        let mut mieru = sample_inbound(1, "mieru");
        mieru.transport = json!({ "type": "tcp" });
        mieru.settings = json!({ "username": "dead-user", "password": "dead-pw" });
        assert!(validate_inbound_combo("mieru", &mieru).is_ok());
        let (files, _, _) = render_mieru(&[&mieru], &clients).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["users"][0]["name"], "sub-42");
        assert_eq!(cfg["users"][0]["password"], "sub-pw");
        assert!(!files[0].content.contains("dead-user"));
        assert!(!files[0].content.contains("dead-pw"));
        mieru.settings = json!({});
        assert!(validate_inbound_combo("mieru", &mieru).is_ok());
    }

    #[test]
    fn p2_eight_cert_pair_and_sni() {
        let mut ib = sample_inbound(1, "vless");
        ib.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111" });
        for security in [
            json!({ "type": "tls", "sni": "c.example.com", "certMode": "file", "certFile": "/etc/ssl/cert.pem" }),
            json!({ "type": "tls", "sni": "c.example.com", "certMode": "file", "keyFile": "/etc/ssl/key.pem" }),
            json!({ "type": "tls", "sni": "c.example.com", "certMode": "file" }),
            json!({ "type": "tls", "sni": "c.example.com", "certFile": "/etc/ssl/cert.pem" }),
            json!({ "type": "tls", "sni": "c.example.com", "certMode": "self", "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem" }),
            json!({ "type": "tls", "sni": "c.example.com", "certMode": "acme", "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem" }),
            json!({ "type": "none", "certMode": "file", "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem" }),
        ] {
            ib.security = security;
            assert!(
                validate_inbound_combo("xray", &ib).is_err(),
                "{}",
                ib.security
            );
            assert!(
                validate_inbound_combo("singbox", &ib).is_err(),
                "{}",
                ib.security
            );
        }
        ib.security = json!({
            "type": "tls", "sni": "c.example.com", "certMode": "file",
            "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem"
        });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(
            cfg["inbounds"][0]["tls"]["certificate_path"],
            "/etc/ssl/cert.pem"
        );
        assert_eq!(cfg["inbounds"][0]["tls"]["key_path"], "/etc/ssl/key.pem");
        assert!(!files[0].content.contains("\"key_path\": \"\""));

        // A lone cert is also a render error, never an empty key_path.
        ib.security = json!({
            "type": "tls", "sni": "c.example.com", "certFile": "/etc/ssl/cert.pem"
        });
        assert!(render_singbox(&[&ib], &HashMap::new(), &empty_chain()).is_err());
        assert!(render_xray(&[&ib], &HashMap::new(), &empty_chain()).is_err());

        for (kernel, protocol, settings) in [
            ("singbox", "naive", json!({})),
            ("singbox", "hysteria2", json!({ "password": "pw" })),
            (
                "singbox",
                "tuic",
                json!({ "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw" }),
            ),
            ("singbox", "anytls", json!({ "password": "pw" })),
            ("xray", "trojan", json!({ "password": "pw" })),
            (
                "xray",
                "vless",
                json!({ "uuid": "11111111-1111-1111-1111-111111111111" }),
            ),
            (
                "xray",
                "vmess",
                json!({ "uuid": "11111111-1111-1111-1111-111111111111" }),
            ),
        ] {
            let mut ib = sample_inbound(2, protocol);
            ib.settings = settings;
            ib.security = json!({ "type": "tls" });
            assert!(
                validate_inbound_combo(kernel, &ib).is_err(),
                "{protocol} tls without sni"
            );
            ib.security = json!({ "type": "tls", "sni": "  " });
            assert!(
                validate_inbound_combo(kernel, &ib).is_err(),
                "{protocol} blank sni"
            );
            ib.security = json!({ "type": "tls", "sni": "s.example.com" });
            assert!(
                validate_inbound_combo(kernel, &ib).is_ok(),
                "{protocol} tls with sni"
            );
        }

        // Reality serverNames can supply the SNI; dest alone cannot.
        let mut ib = sample_inbound(3, "vless");
        ib.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111" });
        ib.security = json!({
            "type": "reality", "realityDest": "www.example.com:443",
            "realityPrivateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "realityShortIds": ["abcd"]
        });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.security["serverNames"] = json!(["www.example.com"]);
        assert!(validate_inbound_combo("xray", &ib).is_ok());
    }

    #[test]
    fn p2_eight_ws_grpc_transport() {
        let mut ib = sample_inbound(1, "vless");
        ib.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111" });
        ib.transport = json!({
            "type": "ws", "path": "/ws", "host": "cdn.example.com",
            "headers": { "X-Test": "yes", "Host": "cdn.example.com" },
            "maxEarlyData": 2048
        });
        ib.security = json!({
            "type": "tls", "sni": "cdn.example.com", "certMode": "file",
            "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem"
        });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        assert!(validate_inbound_combo("singbox", &ib).is_ok());

        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let ws = &cfg["inbounds"][0]["streamSettings"]["wsSettings"];
        assert_eq!(ws["headers"]["X-Test"], "yes");
        assert!(ws.get("maxEarlyData").is_none());

        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let ws = &cfg["inbounds"][0]["transport"];
        assert_eq!(ws["headers"]["X-Test"], "yes");
        assert_eq!(ws["max_early_data"], 2048);
        assert_eq!(ws["early_data_header_name"], "Sec-WebSocket-Protocol");

        for transport in [
            json!({ "type": "ws", "path": "/ws", "headers": [] }),
            json!({ "type": "ws", "path": "/ws", "headers": { "Bad Header": "x" } }),
            json!({ "type": "ws", "path": "/ws", "headers": { "X-Test": 1 } }),
            json!({ "type": "ws", "path": "/ws", "maxEarlyData": -1 }),
            json!({ "type": "ws", "path": "/ws", "maxEarlyData": 1048577 }),
            json!({ "type": "ws", "path": "/ws?ed=1024", "maxEarlyData": 2048 }),
            json!({ "type": "ws", "path": "/ws", "host": "a.example.com", "headers": { "Host": "b.example.com" } }),
            json!({ "type": "tcp", "headers": { "X-Test": "yes" } }),
            json!({ "type": "tcp", "maxEarlyData": 2048 }),
            json!({ "type": "grpc", "serviceName": "svc", "headers": { "X-Test": "yes" } }),
        ] {
            ib.transport = transport;
            assert!(
                validate_inbound_combo("singbox", &ib).is_err(),
                "{}",
                ib.transport
            );
        }
        // Xray early-data threshold is capped at 8192.
        ib.transport = json!({ "type": "ws", "path": "/ws", "maxEarlyData": 16384 });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        assert!(validate_inbound_combo("singbox", &ib).is_ok());

        // Chain WS: Xray encodes early data in the path query,
        // sing-box uses its native fields.
        let mut t = sample_target(2, "vless", 2);
        t.transport = json!({
            "type": "ws", "path": "/ws", "host": "cdn.example.com",
            "headers": { "X-Test": "yes" }, "maxEarlyData": 2048
        });
        t.security = json!({ "type": "tls", "sni": "cdn.example.com" });
        let out = xray_chain_outbound(&empty_chain(), 1, 1, &t).unwrap();
        let ws = &out["streamSettings"]["wsSettings"];
        assert_eq!(ws["headers"]["X-Test"], "yes");
        assert!(
            ws["path"].as_str().unwrap_or("").contains("ed=2048"),
            "{ws}"
        );
        let obs = singbox_chain_outbounds(&empty_chain(), 1, 1, &t).unwrap();
        let ws = &obs[0]["transport"];
        assert_eq!(ws["headers"]["X-Test"], "yes");
        assert_eq!(ws["max_early_data"], 2048);
        assert_eq!(ws["early_data_header_name"], "Sec-WebSocket-Protocol");

        // gRPC authority/multiMode are Xray fields; sing-box rejects
        // them explicitly instead of silently dropping them.
        ib.transport = json!({
            "type": "grpc", "serviceName": "svc",
            "authority": "grpc.example.com", "multiMode": true
        });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let grpc = &cfg["inbounds"][0]["streamSettings"]["grpcSettings"];
        assert_eq!(grpc["authority"], "grpc.example.com");
        assert_eq!(grpc["multiMode"], true);
        assert!(render_singbox(&[&ib], &HashMap::new(), &empty_chain()).is_err());

        let mut t = sample_target(3, "vless", 2);
        t.transport = ib.transport.clone();
        t.security = json!({ "type": "tls", "sni": "grpc.example.com" });
        let out = xray_chain_outbound(&empty_chain(), 1, 1, &t).unwrap();
        let grpc = &out["streamSettings"]["grpcSettings"];
        assert_eq!(grpc["authority"], "grpc.example.com");
        assert_eq!(grpc["multiMode"], true);
        assert!(singbox_chain_outbounds(&empty_chain(), 1, 1, &t).is_err());

        for transport in [
            json!({ "type": "grpc", "serviceName": "svc", "authority": "https://grpc.example.com" }),
            json!({ "type": "grpc", "serviceName": "svc", "authority": "bad_host" }),
            json!({ "type": "grpc", "serviceName": "svc", "multiMode": "yes" }),
            json!({ "type": "ws", "path": "/ws", "authority": "grpc.example.com" }),
            json!({ "type": "ws", "path": "/ws", "multiMode": true }),
        ] {
            ib.transport = transport;
            assert!(
                validate_inbound_combo("xray", &ib).is_err(),
                "{}",
                ib.transport
            );
        }
        // Explicit false multiMode is a harmless frontend default.
        ib.transport = json!({ "type": "grpc", "serviceName": "svc", "multiMode": false });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
    }

    #[test]
    fn p2_eight_vmess_flags() {
        let mut ib = sample_inbound(1, "vmess");
        ib.transport = json!({ "type": "ws", "path": "/vm" });
        ib.security = json!({ "type": "tls", "sni": "vm.example.com" });
        ib.settings = json!({
            "uuid": "11111111-1111-1111-1111-111111111111",
            "globalPadding": true, "authenticatedLength": true
        });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        // Inbound render writes no unknown fields on either kernel.
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        assert!(!files[0].content.contains("global_padding"));
        assert!(!files[0].content.contains("authenticated_length"));
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        assert!(!files[0].content.contains("globalPadding"));
        assert!(!files[0].content.contains("authenticatedLength"));

        ib.settings["alterId"] = json!(1);
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.settings = json!({
            "uuid": "11111111-1111-1111-1111-111111111111",
            "globalPadding": false, "authenticatedLength": false
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        ib.settings["globalPadding"] = json!("yes");
        assert!(validate_inbound_combo("singbox", &ib).is_err());

        let mut other = sample_inbound(2, "vless");
        other.settings = json!({
            "uuid": "11111111-1111-1111-1111-111111111111",
            "globalPadding": true
        });
        assert!(validate_inbound_combo("singbox", &other).is_err());
        other.settings["globalPadding"] = json!(false);
        assert!(validate_inbound_combo("singbox", &other).is_ok());

        let mut t = sample_target(3, "vmess", 2);
        t.transport = json!({ "type": "ws", "path": "/vm" });
        t.security = json!({ "type": "tls", "sni": "vm.example.com" });
        t.settings = json!({ "globalPadding": true, "authenticatedLength": true });
        let obs = singbox_chain_outbounds(&empty_chain(), 1, 1, &t).unwrap();
        assert_eq!(obs[0]["global_padding"], true);
        assert_eq!(obs[0]["authenticated_length"], true);
        let out = xray_chain_outbound(&empty_chain(), 1, 1, &t).unwrap();
        let rendered = out.to_string();
        assert!(!rendered.contains("globalPadding"), "{out}");
        assert!(!rendered.contains("global_padding"), "{out}");
        assert!(!rendered.contains("authenticatedLength"), "{out}");
    }

    #[test]
    fn p2_eight_hy2_tuic_and_fingerprint() {
        let mut hy2 = sample_inbound(1, "hysteria2");
        hy2.security = json!({ "type": "tls", "sni": "hy.example.com" });
        hy2.settings = json!({
            "password": "pw", "up": "1 Gbps", "down": "100 Mbps",
            "ignoreClientBandwidth": true, "bbrProfile": "aggressive",
            "portHopping": "20000-20010", "hopInterval": "30s"
        });
        assert!(validate_inbound_combo("singbox", &hy2).is_ok());
        let (files, _, _) = render_singbox(&[&hy2], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["up_mbps"], 1000);
        assert_eq!(inbound["down_mbps"], 100);
        assert_eq!(inbound["ignore_client_bandwidth"], true);
        assert_eq!(inbound["bbr_profile"], "aggressive");
        assert!(inbound.get("hop_interval").is_none());

        let mut t = sample_target(2, "hysteria2", 2);
        t.security = json!({ "type": "tls", "sni": "hy.example.com" });
        t.settings = hy2.settings.clone();
        let obs = singbox_chain_outbounds(&empty_chain(), 1, 1, &t).unwrap();
        assert_eq!(obs[0]["server_ports"], json!(["20000:20010"]));
        assert_eq!(obs[0]["hop_interval"], "30s");
        assert_eq!(obs[0]["bbr_profile"], "aggressive");
        // Same-node local target dials the main port directly.
        t.node_id = 1;
        let obs = singbox_chain_outbounds(&empty_chain(), 1, 1, &t).unwrap();
        assert!(obs[0].get("server_ports").is_none(), "{}", obs[0]);
        assert!(obs[0].get("hop_interval").is_none(), "{}", obs[0]);

        hy2.settings = json!({ "password": "pw", "hopInterval": 30 });
        assert!(validate_inbound_combo("singbox", &hy2).is_err());
        hy2.settings = json!({ "password": "pw", "bbrProfile": "turbo" });
        assert!(validate_inbound_combo("singbox", &hy2).is_err());
        hy2.settings = json!({ "password": "pw", "up": "512 Kbps" });
        assert!(validate_inbound_combo("singbox", &hy2).is_err());

        let mut tuic = sample_inbound(3, "tuic");
        tuic.security = json!({ "type": "tls", "sni": "tuic.example.com" });
        tuic.settings = json!({
            "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw",
            "authTimeout": 5, "heartbeat": 10,
            "zeroRtt": true, "udpOverStream": true
        });
        assert!(validate_inbound_combo("singbox", &tuic).is_ok());
        let (files, _, _) = render_singbox(&[&tuic], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["congestion_control"], "bbr");
        assert_eq!(inbound["auth_timeout"], "5s");
        assert_eq!(inbound["heartbeat"], "10s");
        assert_eq!(inbound["zero_rtt_handshake"], true);
        assert!(inbound.get("udp_over_stream").is_none());

        let mut t = sample_target(4, "tuic", 2);
        t.security = json!({ "type": "tls", "sni": "tuic.example.com" });
        t.settings = tuic.settings.clone();
        let obs = singbox_chain_outbounds(&empty_chain(), 1, 1, &t).unwrap();
        assert_eq!(obs[0]["congestion_control"], "bbr");
        assert_eq!(obs[0]["heartbeat"], "10s");
        assert_eq!(obs[0]["zero_rtt_handshake"], true);
        assert_eq!(obs[0]["udp_over_stream"], true);
        assert!(obs[0].get("auth_timeout").is_none());

        tuic.settings["udpRelayMode"] = json!("native");
        assert!(validate_inbound_combo("singbox", &tuic).is_err());
        tuic.settings = json!({
            "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw",
            "zeroRtt": true, "zero_rtt": false
        });
        assert!(validate_inbound_combo("singbox", &tuic).is_err());
        tuic.settings = json!({
            "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw",
            "authTimeout": 3601
        });
        assert!(validate_inbound_combo("singbox", &tuic).is_err());

        // QUIC/Naive fingerprint: save-time error, "none" compatible,
        // and a stored residue never renders utls on chain.
        for (protocol, settings) in [
            ("hysteria2", json!({ "password": "pw" })),
            (
                "tuic",
                json!({ "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw" }),
            ),
            ("naive", json!({})),
        ] {
            let mut ib = sample_inbound(5, protocol);
            ib.settings = settings;
            ib.security = json!({
                "type": "tls", "sni": "q.example.com", "fingerprint": "chrome"
            });
            assert!(
                validate_inbound_combo("singbox", &ib).is_err(),
                "{protocol} fingerprint"
            );
            ib.security["fingerprint"] = json!("none");
            assert!(
                validate_inbound_combo("singbox", &ib).is_ok(),
                "{protocol} fingerprint none"
            );
        }
        let mut t = sample_target(6, "hysteria2", 2);
        t.security = json!({
            "type": "tls", "sni": "hy.example.com", "fingerprint": "chrome"
        });
        t.settings = json!({ "password": "pw" });
        let obs = singbox_chain_outbounds(&empty_chain(), 1, 1, &t).unwrap();
        assert!(!obs[0].to_string().contains("utls"), "{}", obs[0]);
    }

    #[test]
    fn p2_eight_mieru_wireguard_snell() {
        let mut clients = HashMap::new();
        clients.insert(
            1,
            vec![ClientCred {
                subscription_id: 42,
                uuid: "sub-uuid".into(),
                password: "sub-pw".into(),
            }],
        );
        let mut mieru = sample_inbound(1, "mieru");
        mieru.transport = json!({ "type": "tcp" });
        mieru.listen = "0.0.0.0".into();
        mieru.settings = json!({
            "portRange": "10000-10010",
            "listen": "127.0.0.1",
            "dnsStrategy": "PREFER_IPv4",
            "trafficPattern": "CCo="
        });
        assert!(validate_inbound_combo("mieru", &mieru).is_ok());
        let (files, _, _) = render_mieru(&[&mieru], &clients).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["portBindings"][0]["portRange"], "10000-10010");
        assert_eq!(cfg["portBindings"][0]["protocol"], "TCP");
        assert_eq!(cfg["listenIPAddress"], "127.0.0.1");
        assert_eq!(cfg["dns"]["dualStack"], "PREFER_IPv4");
        assert_eq!(cfg["trafficPattern"]["seed"], 42);

        mieru.settings["trafficPattern"] = json!({ "seed": 7, "unlockAll": true });
        assert!(validate_inbound_combo("mieru", &mieru).is_ok());
        let (files, _, _) = render_mieru(&[&mieru], &clients).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["trafficPattern"]["seed"], 7);
        assert_eq!(cfg["trafficPattern"]["unlockAll"], true);

        mieru.settings["portRange"] = json!("20000-20010");
        assert!(render_mieru(&[&mieru], &clients).is_err());
        mieru.settings["portRange"] = json!("10000-10010");
        mieru.settings["listen"] = json!("example.com");
        assert!(validate_inbound_combo("mieru", &mieru).is_err());
        assert!(render_mieru(&[&mieru], &clients).is_err());
        mieru.settings["listen"] = json!("127.0.0.1");
        mieru.settings["trafficPattern"] = json!("!!!");
        assert!(validate_inbound_combo("mieru", &mieru).is_err());
        mieru.settings["trafficPattern"] = json!({ "bogus": true });
        assert!(validate_inbound_combo("mieru", &mieru).is_err());
        mieru.settings = json!({ "dnsStrategy": "bogus" });
        assert!(validate_inbound_combo("mieru", &mieru).is_err());

        let mut wg = sample_inbound(2, "wireguard");
        wg.transport = json!({ "type": "udp" });
        wg.settings = json!({
            "privateKey": "priv", "peerPublicKey": "peer-pub",
            "address": ["10.8.0.1"], "allowedIps": ["0.0.0.0/0"],
            "mtu": 1280,
            "preSharedKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "reserved": [1, 2, 3], "keepalive": 25,
            "dns": "1.1.1.1, 8.8.8.8"
        });
        assert!(validate_inbound_combo("singbox", &wg).is_ok());
        let (files, _, _) =
            super::render_singbox(&[&wg], &HashMap::new(), &empty_chain(), 0, "1.12.0")
                .unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let ep = &cfg["endpoints"][0];
        assert_eq!(ep["address"], json!(["10.8.0.1/32"]));
        assert_eq!(ep["peers"][0]["allowed_ips"], json!(["0.0.0.0/0"]));
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
        // No official endpoint DNS field: validated and stored for
        // subscription use, never rendered as an unknown field.
        assert!(!files[0].content.contains("1.1.1.1"), "{}", files[0].content);

        assert!(validate_inbound_combo("xray", &wg).is_ok());
        let (files, _, _) = render_xray(&[&wg], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let peer = &cfg["inbounds"][0]["settings"]["peers"][0];
        assert_eq!(peer["allowedIPs"], json!(["0.0.0.0/0"]));
        assert_eq!(
            peer["preSharedKey"],
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        );
        assert_eq!(peer["keepAlive"], 25);
        assert!(peer.get("reserved").is_none());
        assert!(!files[0].content.contains("1.1.1.1"), "{}", files[0].content);

        wg.settings["dns"] = json!(["not-an-ip"]);
        assert!(validate_inbound_combo("singbox", &wg).is_err());

        let mut snell = sample_inbound(3, "snell");
        snell.settings = json!({
            "password": "psk-psk-psk-psk", "snellVersion": 6,
            "dnsIpPreference": "prefer-ipv6"
        });
        assert!(validate_inbound_combo("snell", &snell).is_ok());
        let (files, _, _) = render_snell(&[&snell]).unwrap();
        assert!(files[0].content.contains("dns-ip-preference"), "{}", files[0].content);
        assert!(files[0].content.contains("prefer-ipv6"), "{}", files[0].content);

        snell.settings = json!({
            "password": "psk", "snellVersion": 5, "ipv6": false,
            "obfs": "http", "obfsHost": "cdn.example.com"
        });
        assert!(validate_inbound_combo("snell", &snell).is_ok());
        let (files, _, _) = render_snell(&[&snell]).unwrap();
        assert!(files[0].content.contains("ipv6"), "{}", files[0].content);
        assert!(files[0].content.contains("false"), "{}", files[0].content);
        // obfs-host is client-side and must not enter server config.
        assert!(!files[0].content.contains("cdn.example.com"), "{}", files[0].content);

        snell.settings["dnsIpPreference"] = json!("prefer-ipv4");
        assert!(validate_inbound_combo("snell", &snell).is_err());
        snell.settings = json!({
            "password": "psk-psk-psk-psk", "snellVersion": 6, "ipv6": true
        });
        assert!(validate_inbound_combo("snell", &snell).is_err());
        snell.settings = json!({ "password": "", "snellVersion": 5 });
        assert!(render_snell(&[&snell]).is_err());
        snell.settings = json!({ "password": "psk", "snellVersion": 5 });
        snell.listen = "example.com".into();
        assert!(render_snell(&[&snell]).is_err());
    }

    #[test]
    fn p2_eight_port_overlap() {
        let occ = |protocol: &str, port: i64, mux: i64, transport: Value, settings: Value| {
            inbound_port_occupancy(protocol, port, mux, &transport, &settings).unwrap()
        };
        let other = |id: i64, enabled: bool, mux: i64, occupancy: Vec<PortOccupancy>| {
            (id, format!("other-{id}"), enabled, mux, occupancy)
        };

        // Same main port, same network.
        let cand = occ("vless", 443, 0, json!({ "type": "tcp" }), json!({}));
        let others = vec![other(
            2,
            true,
            0,
            occ("vless", 443, 0, json!({ "type": "tcp" }), json!({})),
        )];
        assert!(check_port_overlap((1, "cand", true, 0, &cand), &others).is_err());
        // Disabled on either side never collides.
        assert!(check_port_overlap((1, "cand", false, 0, &cand), &others).is_ok());
        let others = vec![other(
            2,
            false,
            0,
            occ("vless", 443, 0, json!({ "type": "tcp" }), json!({})),
        )];
        assert!(check_port_overlap((1, "cand", true, 0, &cand), &others).is_ok());

        // A main port inside a Hy2 hop range collides on UDP; a
        // TCP-only inbound on the same number does not.
        let cand = occ(
            "hysteria2",
            20000,
            0,
            json!({}),
            json!({ "portHopping": "20010-20020" }),
        );
        let others = vec![other(
            2,
            true,
            0,
            occ("vless", 20015, 0, json!({ "type": "tcp" }), json!({})),
        )];
        assert!(check_port_overlap((1, "cand", true, 0, &cand), &others).is_err());
        let others = vec![other(
            2,
            true,
            0,
            occ(
                "vless",
                20015,
                0,
                json!({ "type": "tcp" }),
                json!({ "udp": false }),
            ),
        )];
        assert!(check_port_overlap((1, "cand", true, 0, &cand), &others).is_ok());

        // Hop ranges intersecting each other collide.
        let others = vec![other(
            2,
            true,
            0,
            occ(
                "hysteria2",
                30000,
                0,
                json!({}),
                json!({ "portHopping": "20020-20030" }),
            ),
        )];
        assert!(check_port_overlap((1, "cand", true, 0, &cand), &others).is_err());

        // Mieru range claims its network only.
        let cand = occ(
            "mieru",
            10001,
            0,
            json!({ "type": "tcp" }),
            json!({ "portRange": "10000-10010" }),
        );
        let others = vec![other(
            2,
            true,
            0,
            occ("vless", 10005, 0, json!({ "type": "tcp" }), json!({ "udp": false })),
        )];
        assert!(check_port_overlap((1, "cand", true, 0, &cand), &others).is_err());
        let others = vec![other(
            2,
            true,
            0,
            occ("hysteria2", 10005, 0, json!({}), json!({})),
        )];
        assert!(check_port_overlap((1, "cand", true, 0, &cand), &others).is_ok());

        // Two mux-backed inbounds share the public mux port, but
        // their loopback backend ports still collide.
        let cand = occ("vless", 443, 10001, json!({ "type": "tcp" }), json!({}));
        let others = vec![other(
            2,
            true,
            10002,
            occ("vless", 443, 10002, json!({ "type": "tcp" }), json!({})),
        )];
        assert!(check_port_overlap((1, "cand", true, 10001, &cand), &others).is_ok());
        let others = vec![other(
            2,
            true,
            10001,
            occ("vless", 8443, 10001, json!({ "type": "tcp" }), json!({})),
        )];
        assert!(check_port_overlap((1, "cand", true, 10001, &cand), &others).is_err());
    }
}
