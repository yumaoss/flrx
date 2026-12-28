use crate::db::{get_config_value, set_config_value};
use crate::kernel::share::{
    anytls_idle_session_opt, derive_ss2022_user_psk, mieru_handshake_mode, mieru_multiplexing,
    settings_port_hopping, snell_mode, ss_subscription_users_enabled, valid_mlkem_string,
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

/// Stored spellings of the generic uTLS fingerprint (share.rs
/// `node_fingerprint_raw` reads exactly these): reading only the
/// canonical key silently dropped an imported `fp` /
/// `client-fingerprint` (render defaulted to chrome, an explicit
/// `fp=none` was ignored, and an invalid alias passed validation
/// while subscription rendering read it).
pub(crate) const FINGERPRINT_KEYS: &[&str] =
    &["fingerprint", "fp", "clientFingerprint", "client-fingerprint"];
pub(crate) const SHADOWTLS_FINGERPRINT_KEYS: &[&str] = &[
    "shadowTlsFingerprint",
    "shadow-tls-fingerprint",
    "shadow_tls_fingerprint",
];
/// Stored spellings of the ShadowTLS version (share.rs reads
/// exactly these): render/validate reading only the canonical
/// key silently re-versioned an alias-stored v2 inbound to v3.
pub(crate) const SHADOWTLS_PASSWORD_KEYS: &[&str] = &[
    "shadowTlsPassword",
    "password",
    "shadow-tls-password",
    "shadow_tls_password",
];
pub(crate) const SHADOWTLS_VERSION_KEYS: &[&str] = &[
    "shadowTlsVersion",
    "shadow-tls-version",
    "shadow_tls_version",
    "version",
];

/// ShadowTLS version from any alias: `None` absent/blank (v3
/// default), `Some(Ok(v))` agreed value, `Some(Err(()))`
/// unparsable or aliases disagreeing.
fn shadowtls_version_applies(sec: &str, security: &Value) -> bool {
    // Bare `version` is generic; only shadowtls rows (or a
    // dedicated alias) make it the ShadowTLS version.
    sec == "shadowtls"
        || SHADOWTLS_VERSION_KEYS[..3]
            .iter()
            .any(|k| security.get(k).is_some_and(|v| !v.is_null()))
}

fn shadowtls_version_alias(security: &Value) -> Option<Result<i64, ()>> {
    let mut seen: Option<i64> = None;
    for key in SHADOWTLS_VERSION_KEYS {
        let Some(v) = security.get(key) else { continue };
        if v.is_null() || v.as_str().is_some_and(|t| t.trim().is_empty()) {
            continue;
        }
        let parsed = v.as_i64().or_else(|| integral_f64(v)).or_else(|| {
            v.as_str().and_then(|t| {
                t.trim()
                    .trim_start_matches(['v', 'V'])
                    .parse()
                    .ok()
            })
        });
        match parsed {
            Some(n) if seen.is_none_or(|prev| prev == n) => seen = Some(n),
            _ => return Some(Err(())),
        }
    }
    seen.map(Ok)
}
pub(crate) const CERT_FINGERPRINT_KEYS: &[&str] = &[
    "certFingerprint",
    "cert-fingerprint",
    "certificateFingerprint",
    "pinSHA256",
    "pcs",
];

/// Integral float (`600.0` from a YAML/JSON importer) as i64;
/// a fractional or non-finite number is not an integer.
fn integral_f64(v: &Value) -> Option<i64> {
    let f = v.as_f64()?;
    (f.is_finite() && f.fract() == 0.0 && f.abs() <= 9.007_199_254_740_992e15)
        .then_some(f as i64)
}

/// One string field under any of its stored aliases. Blank values
/// count as missing (they must not shadow a real alias), a
/// present-but-non-string value is an explicit error, and two
/// aliases carrying different values conflict instead of the
/// first silently winning (render and subscription pick aliases
/// in different orders, so first-wins here is a divergence).
/// `normalize` folds spellings that mean the same value
/// (`reno`/`new_reno`, fingerprint case) before comparing.
fn aliased_string(
    obj: &Value,
    keys: &[&str],
    label: &str,
    normalize: impl Fn(&str) -> String,
) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    for key in keys {
        match obj.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let t = t.trim();
                if t.is_empty() {
                    continue;
                }
                let v = normalize(t);
                match &found {
                    None => found = Some(v),
                    Some(prev) if *prev != v => {
                        return Err(format!(
                            "{label} 的别名字段取值冲突（{}），请只保留一处",
                            keys.join("/")
                        ));
                    }
                    _ => {}
                }
            }
            Some(_) => return Err(format!("{label}（{key}）必须是字符串")),
        }
    }
    Ok(found)
}

/// Integer twin of `aliased_string`: every alias present must
/// parse and agree, instead of the first parseable spelling
/// winning while a conflicting/garbage alias rides along.
fn aliased_i64(obj: &Value, keys: &[&str], label: &str) -> Result<Option<i64>, String> {
    let mut found: Option<i64> = None;
    for key in keys {
        let v = match obj.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| integral_f64(&Value::Number(n.clone())))
                .ok_or_else(|| format!("{label}（{key}）必须是整数"))?,
            Some(Value::String(t)) => {
                let t = t.trim();
                if t.is_empty() {
                    continue;
                }
                t.parse::<i64>()
                    .map_err(|_| format!("{label}（{key}）必须是整数"))?
            }
            Some(_) => return Err(format!("{label}（{key}）必须是整数")),
        };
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
    Ok(found)
}

/// Merge two alias sources (top-level settings + nested object)
/// for one field: both present and different is a conflict.
fn merge_aliased<T: PartialEq>(
    a: Option<T>,
    b: Option<T>,
    label: &str,
) -> Result<Option<T>, String> {
    match (a, b) {
        (Some(x), Some(y)) if x != y => Err(format!(
            "{label} 在 settings 与 obfs 对象中取值冲突，请只保留一处"
        )),
        (Some(x), _) => Ok(Some(x)),
        (None, y) => Ok(y),
    }
}

/// uTLS fingerprint whitelist. Xray and sing-box share the
/// browser profiles plus `360`/`qq`/`randomized` (the same set
/// share.rs `normalize_fingerprint` documents for sing-box /
/// mihomo); only Xray additionally accepts `unsafe` and
/// `randomizednoalpn`, so those two are save-time errors on
/// sing-box instead of a fingerprint the kernel rejects at
/// startup. Empty means "unset" (callers default to chrome);
/// explicit `none` means the admin turned uTLS off.
pub(crate) fn normalize_utls_fingerprint(
    raw: &str,
    kernel_type: &str,
) -> Result<Option<String>, String> {
    let fp = raw.trim().to_ascii_lowercase();
    match fp.as_str() {
        "" => Ok(Some("chrome".to_string())),
        "none" => Ok(None),
        "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "360" | "qq"
        | "randomized" => Ok(Some(fp)),
        "random" => Ok(Some("randomized".to_string())),
        "unsafe" | "randomizednoalpn" if kernel_type == "xray" => Ok(Some(fp)),
        "unsafe" | "randomizednoalpn" => Err(format!(
            "该 uTLS fingerprint 仅 Xray 支持，{kernel_type} 请改用 chrome/firefox/safari/ios/android/edge/360/qq/randomized"
        )),
        _ => Err(
            "uTLS fingerprint 无效（支持 chrome/firefox/safari/ios/android/edge/360/qq/randomized/none，Xray 另支持 unsafe/randomizednoalpn，留空默认 chrome）"
                .to_string(),
        ),
    }
}

/// Stored generic fingerprint for a chain hop, under any alias:
/// the configured value wins, unset defaults to chrome, explicit
/// `none` disables uTLS on that hop. An invalid / non-string /
/// conflicting stored value (imported target) is an explicit
/// error instead of an emitted fingerprint the source kernel
/// rejects at startup (or a silent chrome default).
/// Fingerprint aliases must agree (share.rs
/// `node_fingerprint_invalid`口径), with one exception: an
/// explicit canonical `none` wins over a stale alias behind
/// it (`fingerprint: none` + `fp: chrome` keeps uTLS off in
/// chain rendering too, instead of save/render rejecting
/// what subscription rendering honours).
fn fingerprint_priority(
    security: &Value,
    keys: &[&str],
    label: &str,
) -> Result<Option<String>, String> {
    // Explicit canonical `none` wins over stale aliases.
    if let Some(first) = keys.first() {
        if matches!(security.get(*first), Some(Value::String(v)) if v.trim().eq_ignore_ascii_case("none")) {
            return Ok(Some("none".to_string()));
        }
    }
    aliased_string(security, keys, label, |v| v.to_ascii_lowercase())
}

fn chain_fingerprint(t: &ChainTarget, kernel_type: &str) -> Result<Option<String>> {
    let raw = fingerprint_priority(&t.security, FINGERPRINT_KEYS, "security.fingerprint")
        .map_err(|e| anyhow!("入站链式代理目标入站 {}（{}）{e}", t.id, t.name))?;
    normalize_utls_fingerprint(raw.as_deref().unwrap_or(""), kernel_type).map_err(|e| {
        anyhow!("入站链式代理目标入站 {}（{}）{e}", t.id, t.name)
    })
}

/// Validate every stored fingerprint alias (generic +
/// ShadowTLS-specific): each present value must be a string,
/// aliases must agree, and the value must be in the kernel's
/// uTLS whitelist. Checking only the canonical keys let an
/// invalid `fp`/`client-fingerprint`/`shadow-tls-fingerprint`
/// ride through save/precheck into subscription rendering.
fn validate_fingerprint_fields(security: &Value, kernel_type: &str) -> Result<(), String> {
    for (keys, label) in [
        (FINGERPRINT_KEYS, "security.fingerprint"),
        (SHADOWTLS_FINGERPRINT_KEYS, "security.shadowTlsFingerprint"),
    ] {
        if let Some(raw) = fingerprint_priority(security, keys, label)? {
            normalize_utls_fingerprint(&raw, kernel_type)?;
        }
    }
    Ok(())
}

/// First fingerprint alias carrying a non-`none` value, for the
/// QUIC/Naive residue check (those protocols have no uTLS
/// layer, under any spelling). Non-string values are reported
/// by `validate_fingerprint_fields`; here they count as residue
/// too so the collect path names them even if it runs first.
fn fingerprint_residue_key(security: &Value) -> Option<&'static str> {
    for key in FINGERPRINT_KEYS.iter().chain(SHADOWTLS_FINGERPRINT_KEYS) {
        match security.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(raw)) => {
                let raw = raw.trim();
                if !raw.is_empty() && !raw.eq_ignore_ascii_case("none") {
                    return Some(*key);
                }
            }
            Some(_) => return Some(*key),
        }
    }
    None
}

/// Canonical hex of a stored certificate pin: SHA-256 hex
/// (plain, colon/space/dash separated, any case — the mihomo /
/// pinSHA256 spelling) or base64/base64url of the 32 pin bytes
/// (the sing-box `certificate_public_key_sha256` spelling an
/// imported node carries). `None` for anything else. Comparing
/// canonical hex means a hex alias and a base64 alias naming
/// the same pin agree instead of false-conflicting, and a
/// base64 pin is no longer rejected at save/render while
/// subscription rendering happily emitted it.
fn canonical_cert_pin(raw: &str) -> Option<String> {
    let hex: String = raw
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(hex);
    }
    let raw = raw.trim();
    for engine in [B64_STANDARD, B64_URL_SAFE, B64_STANDARD_NO_PAD, B64_URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(raw) {
            if bytes.len() == 32 {
                return Some(bytes.iter().map(|b| format!("{b:02x}")).collect());
            }
        }
    }
    None
}

/// Validate the certificate pin under every alias share.rs
/// `node_cert_fingerprint` reads: hex or base64 SHA-256 (see
/// `canonical_cert_pin`), aliases must agree on the same pin.
fn validate_cert_fingerprint_fields(security: &Value) -> Result<(), String> {
    let mut seen: Option<String> = None;
    for key in CERT_FINGERPRINT_KEYS {
        match security.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) if t.trim().is_empty() => continue,
            Some(Value::String(t)) => {
                let Some(canon) = canonical_cert_pin(t) else {
                    return Err(
                        "certFingerprint 必须是 64 位 SHA-256 十六进制（可带冒号分隔）或 32 字节 SHA-256 的 base64"
                            .to_string(),
                    );
                };
                match &seen {
                    None => seen = Some(canon),
                    Some(prev) if *prev != canon => {
                        return Err(format!(
                            "security.certFingerprint 的别名字段取值冲突（{}），请只保留一处",
                            CERT_FINGERPRINT_KEYS.join("/")
                        ));
                    }
                    _ => {}
                }
            }
            Some(_) => {
                return Err(format!("security.certFingerprint（{key}）必须是字符串"));
            }
        }
    }
    Ok(())
}

/// JSON type name for validation errors: combo/settings errors
/// report the field and its type only, never the value (values
/// are credentials, keys and paths, and these errors land in
/// `node_kernel.last_error` and the precheck report).
fn value_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Read a boolean settings field stored as bool, 0/1, or the
/// string spellings importers write (`"true"`/`"false"`/`"1"`/
/// `"0"`/`"yes"`/`"no"`/`"on"`/`"off"`, any case — the same set
/// share.rs `value_bool` reads, so a stored `udp: "false"` is
/// off on every layer instead of erroring at save while
/// subscription rendering honoured it). Blank string = unset;
/// anything else is an explicit error, never a guessed toggle.
fn setting_bool(settings: &Value, key: &str) -> Result<Option<bool>, String> {
    match settings.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            _ => Err(format!("settings.{key} 必须是布尔值")),
        },
        Some(Value::String(t)) => match t.trim().to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "1" | "true" | "yes" | "on" => Ok(Some(true)),
            "0" | "false" | "no" | "off" => Ok(Some(false)),
            _ => Err(format!("settings.{key} 必须是布尔值")),
        },
        Some(_) => Err(format!("settings.{key} 必须是布尔值")),
    }
}

/// Render-side bool with default; invalid shapes were already
/// rejected by validation, so anything unrecognized reads as default.
fn setting_bool_or(settings: &Value, key: &str, default: bool) -> bool {
    setting_bool(settings, key).ok().flatten().unwrap_or(default)
}

/// `setting_bool_or` over every alias a stored row may carry
/// (canonical camelCase, mihomo kebab-case, sing-box snake_case):
/// reading only the canonical key silently drops a value another
/// layer stored under its own spelling.
fn setting_bool_or_alias(settings: &Value, keys: &[&str], default: bool) -> bool {
    for key in keys {
        if let Ok(Some(v)) = setting_bool(settings, key) {
            return v;
        }
    }
    default
}

/// Canonical packet encoding from a stored string, matching
/// share.rs `normalize_packet_encoding`: empty = xudp default,
/// `off`/`false`/`none` disable, `packet-addr`/`packet_addr`
/// are the packetaddr spelling other clients write.
fn canonical_packet_encoding(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "xudp" => Some("xudp"),
        "packetaddr" | "packet-addr" | "packet_addr" | "packet" => Some("packetaddr"),
        "none" | "off" | "false" => Some("none"),
        _ => None,
    }
}

/// Effective VLESS/VMess UDP packet encoding for a client hop:
/// `settings.packetEncoding` (`xudp` default / `packetaddr` /
/// `none`, every alias scanned — a blank first alias must not
/// shadow a real later one, and disagreeing aliases conflict
/// instead of first-wins, matching share.rs
/// `node_packet_encoding_invalid`), with `settings.udp=false`
/// (bool or string form) forcing `none`. The stored encoding
/// is validated even when udp is off: an invalid value must
/// not hide behind udp=false and resurface when udp returns.
pub(crate) fn vless_packet_encoding(settings: &Value) -> Result<String, String> {
    let mut seen: Option<&'static str> = None;
    for key in ["packetEncoding", "packet-encoding", "packet_encoding"] {
        match settings.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(raw)) => {
                if raw.trim().is_empty() {
                    continue;
                }
                let Some(canon) = canonical_packet_encoding(raw) else {
                    return Err(
                        "packetEncoding 无效（支持 xudp/packetaddr/none，留空默认 xudp）"
                            .to_string(),
                    );
                };
                match seen {
                    None => seen = Some(canon),
                    Some(prev) if prev != canon => {
                        return Err(
                            "packetEncoding 的别名字段取值冲突（packetEncoding/packet-encoding/packet_encoding），请只保留一处"
                                .to_string(),
                        );
                    }
                    _ => {}
                }
            }
            Some(_) => {
                return Err(format!("settings.packetEncoding（{key}）必须是字符串"));
            }
        }
    }
    if setting_bool(settings, "udp")? == Some(false) {
        return Ok("none".to_string());
    }
    Ok(seen.unwrap_or("xudp").to_string())
}

/// VLESS Encryption strings from settings, shape-validated:
/// `(encryption, decryption)`, each `None` when unset/empty/
/// `none`. A present value must be an `mlkem768x25519plus.`
/// string — placeholders such as `auto` are explicit errors,
/// never silently read as "no encryption" (that downgrade is
/// exactly how a chain hop ends up speaking plaintext to an
/// Encryption-required server, or worse, succeeding against a
/// plaintext one the operator believes is encrypted).
fn vless_encryption_strings(
    settings: &Value,
) -> Result<(Option<String>, Option<String>), String> {
    let mut out: [Option<String>; 2] = [None, None];
    for (slot, key) in out.iter_mut().zip(["encryption", "decryption"]) {
        match settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(raw)) => {
                let val = raw.trim();
                if val.is_empty() || val.eq_ignore_ascii_case("none") {
                    continue;
                }
                if !valid_mlkem_string(val) {
                    return Err(format!(
                        "VLESS Encryption 的 {key} 无效：请清空该字段，或填入 xray vlessenc 生成的 mlkem768x25519plus 密钥串"
                    ));
                }
                *slot = Some(val.to_string());
            }
            Some(other) => {
                return Err(format!("settings.{key} 必须是字符串"));
            }
        }
    }
    let [encryption, decryption] = out;
    Ok((encryption, decryption))
}

/// Surge/Loon-style VLESS Encryption parts
/// (`encryptionMode`/`encryptionRtt`/`encryptionPublicKeys` and
/// their kebab/snake spellings) are present in a form that means
/// "encryption is on". Mirrors share.rs `vless_encryption_parts`:
/// a non-empty, non-`none` string, or a truthy non-string
/// (`true`, a number, a non-empty array/object from YAML/JSON
/// import). Parts alone are not a client string and must never
/// be spliced into one, nor read as "no encryption".
fn vless_encryption_parts_present(settings: &Value) -> bool {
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
    .any(|key| match settings.get(key) {
        Some(Value::String(s)) => {
            let s = s.trim();
            !s.is_empty() && !s.eq_ignore_ascii_case("none")
        }
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        _ => false,
    })
}

/// The bare `vlessEncryption` toggle as stored: bool, 0/1, or
/// a string spelling (`"true"`/`"false"`/...). Anything else
/// is an explicit error — reading only `as_bool` silently
/// dropped a `"true"` flag and ran plaintext VLESS while the
/// operator believed Encryption was on.
fn vless_encryption_flag(settings: &Value) -> Result<Option<bool>, String> {
    setting_bool(settings, "vlessEncryption")
}

/// Client-side VLESS Encryption string for a chain hop, or
/// `None` for a genuinely unencrypted target. A target that
/// carries only the server-side `decryption` string — or only
/// the Surge/Loon encryption-mode/rtt/public-keys parts —
/// cannot be dialed: the matching client `encryption` string
/// cannot be derived from either, and falling back to `none`
/// would silently downgrade the hop to plaintext.
/// `kernel_type` is the source kernel: sing-box has no VLESS
/// Encryption outbound at all.
fn chain_vless_encryption(
    src_id: i64,
    t: &ChainTarget,
    kernel_type: &str,
) -> Result<Option<String>> {
    let (encryption, decryption) = vless_encryption_strings(&t.settings)
        .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
    match (encryption, decryption) {
        (Some(enc), _) => {
            if kernel_type != "xray" {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）启用了 VLESS Encryption，sing-box 出站不支持，请改用 xray 源内核或关闭目标 Encryption",
                    t.id, t.name
                ));
            }
            Ok(Some(enc))
        }
        (None, Some(_)) => Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {}（{}）只配置了 VLESS Encryption 的 decryption（服务端串），缺少客户端 encryption 串，链式出站无法表达，拒绝降级为明文；请为目标补齐 encryption，或关闭目标 Encryption",
            t.id, t.name
        )),
        (None, None) if vless_encryption_parts_present(&t.settings) => Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {}（{}）只配置了 VLESS Encryption 的分片字段（encryptionMode/encryptionRtt/encryptionPublicKeys），缺少完整客户端 encryption 串，链式出站无法表达，拒绝降级为明文；请为目标补齐 encryption/decryption 完整密钥串，或关闭目标 Encryption",
            t.id, t.name
        )),
        (None, None)
            if vless_encryption_flag(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
                == Some(true) =>
        {
            Err(anyhow!(
                "入站 {src_id} 链式代理目标入站 {}（{}）只配置了 VLESS Encryption 裸标志（vlessEncryption），缺少完整客户端 encryption 串，链式出站无法表达，拒绝降级为明文；请为目标补齐 encryption/decryption 完整密钥串，或关闭目标 Encryption",
                t.id, t.name
            ))
        }
        (None, None) => Ok(None),
    }
}

/// Integer settings field stored as number (integral float
/// included), numeric string, under any alias. Every alias
/// present must parse and agree: first-alias-wins let a
/// conflicting/garbage later alias (`alterId: 0, aid: 64`)
/// ride along to whichever consumer reads that spelling.
/// Present-but-malformed is an explicit error, never a silent 0.
fn setting_i64(settings: &Value, keys: &[&str]) -> Result<Option<i64>, String> {
    let mut found: Option<i64> = None;
    for key in keys {
        let v = match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| integral_f64(&Value::Number(n.clone())))
                .ok_or_else(|| format!("settings.{key} 必须是整数"))?,
            Some(Value::String(t)) => {
                let t = t.trim();
                if t.is_empty() {
                    continue;
                }
                t.parse::<i64>()
                    .map_err(|_| format!("settings.{key} 必须是整数"))?
            }
            Some(_) => return Err(format!("settings.{key} 必须是整数")),
        };
        match found {
            None => found = Some(v),
            Some(prev) if prev != v => {
                return Err(format!(
                    "settings.{} 的别名字段取值冲突（{}），请只保留一处",
                    keys[0],
                    keys.join("/")
                ));
            }
            _ => {}
        }
    }
    Ok(found)
}

/// String settings field under any alias; every alias present
/// must be a string and agree exactly (credentials are
/// case-sensitive). Blank counts as missing and must not
/// shadow a real alias behind it.
fn setting_string(settings: &Value, keys: &[&str]) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    for key in keys {
        match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let t = t.trim().to_string();
                if t.is_empty() {
                    continue;
                }
                match &found {
                    None => found = Some(t),
                    Some(prev) if *prev != t => {
                        return Err(format!(
                            "settings.{} 的别名字段取值冲突（{}），请只保留一处",
                            keys[0],
                            keys.join("/")
                        ));
                    }
                    _ => {}
                }
            }
            Some(_) => return Err(format!("settings.{key} 必须是字符串")),
        }
    }
    Ok(found)
}

/// Enum twin of `setting_string`: aliases must agree after
/// case folding (`cipher: AES-128-GCM` + `security:
/// aes-128-gcm` is one value, not a conflict), and the
/// returned value is lowercased for whitelist matching.
fn setting_string_ci(settings: &Value, keys: &[&str]) -> Result<Option<String>, String> {
    aliased_string(
        settings,
        keys,
        &format!("settings.{}", keys[0]),
        |v| v.to_ascii_lowercase(),
    )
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

/// Parse one duration value to whole seconds: a number, a
/// numeric string, or a sing-box-style duration string
/// (`30s` / `1m` / `1h` / `500ms` / compound `1m30s`, float
/// components allowed). Sub-second remainders round to the
/// nearest second — the same口径 share.rs `parse_duration_secs`
/// already applied when emitting the node, so a stored
/// `500ms` hop interval is 1s everywhere instead of blocking
/// save/render while subscription rendering used it.
fn parse_duration_value(v: &Value, label: &str) -> Result<Option<i64>, String> {
    let secs: f64 = match v {
        Value::Null => return Ok(None),
        Value::Number(n) => n
            .as_f64()
            .ok_or_else(|| format!("{label} 必须是整数秒"))?,
        Value::String(t) => {
            let t = t.trim().to_ascii_lowercase();
            if t.is_empty() {
                return Ok(None);
            }
            if let Ok(n) = t.parse::<f64>() {
                n
            } else {
                // Compound: one or more `<number><unit>` groups.
                let mut rest = t.as_str();
                let mut total = 0.0f64;
                let mut groups = 0usize;
                while !rest.is_empty() {
                    let num_len = rest
                        .find(|c: char| c.is_ascii_alphabetic())
                        .unwrap_or(rest.len());
                    if num_len == 0 {
                        return Err(format!(
                            "{label} 必须是秒数或时长（如 30、30s、1m、1m30s）"
                        ));
                    }
                    let (num, tail) = rest.split_at(num_len);
                    let n: f64 = num.trim().parse().map_err(|_| {
                        format!("{label} 必须是秒数或时长（如 30、30s、1m、1m30s）")
                    })?;
                    let (mult, tail) = if let Some(tail) = tail.strip_prefix("ms") {
                        (0.001, tail)
                    } else if let Some(tail) = tail.strip_prefix('s') {
                        (1.0, tail)
                    } else if let Some(tail) = tail.strip_prefix('m') {
                        (60.0, tail)
                    } else if let Some(tail) = tail.strip_prefix('h') {
                        (3600.0, tail)
                    } else {
                        return Err(format!(
                            "{label} 必须是秒数或时长（如 30、30s、1m、1m30s）"
                        ));
                    };
                    total += n * mult;
                    groups += 1;
                    rest = tail.trim_start();
                }
                if groups == 0 {
                    return Err(format!(
                        "{label} 必须是秒数或时长（如 30、30s、1m、1m30s）"
                    ));
                }
                total
            }
        }
        _ => return Err(format!("{label} 必须是秒数")),
    };
    if !secs.is_finite() || secs < 0.0 {
        return Err(format!("{label} 必须是秒数或时长（如 30、30s、1m、1m30s）"));
    }
    let rounded = secs.round() as i64;
    // A positive sub-half-second duration rounds to 0, which
    // every consumer reads as "unset" — that would silently
    // drop the knob, so it is an explicit error instead.
    if secs > 0.0 && rounded == 0 {
        return Err(format!("{label} 过小（最小 1 秒，0 表示不设置）"));
    }
    Ok((rounded != 0).then_some(rounded))
}

/// Duration settings field in whole seconds under any alias:
/// every alias present must parse and agree (0/blank = unset
/// and does not shadow a real alias); anything else outside
/// `range` is an explicit error.
fn setting_duration_secs(
    settings: &Value,
    keys: &[&str],
    label: &str,
    range: std::ops::RangeInclusive<i64>,
) -> Result<Option<i64>, String> {
    let mut found: Option<i64> = None;
    for key in keys {
        let Some(v) = settings.get(*key) else { continue };
        let Some(secs) = parse_duration_value(v, label)? else {
            continue;
        };
        if !range.contains(&secs) {
            return Err(format!(
                "{label} 应在 {}-{} 秒之间（0 表示不设置）",
                range.start(),
                range.end()
            ));
        }
        match found {
            None => found = Some(secs),
            Some(prev) if prev != secs => {
                return Err(format!(
                    "{label} 的别名字段取值冲突（{}），请只保留一处",
                    keys.join("/")
                ));
            }
            _ => {}
        }
    }
    Ok(found)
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
            "{label} 必须是对象（头名到字符串）"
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
            return Err(format!("{label} 头名无效"));
        }
        let lower = name.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Err(format!("{label} 头名重复（大小写不敏感）: {k}"));
        }
        seen.push(lower);
        let Some(val) = v.as_str() else {
            return Err(format!("{label}.{k} 必须是字符串"));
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
    /// Alias-resolved transport strings (ws-path / wsHost /
    /// service-name / grpcServiceName spellings share.rs and
    /// the form read): rendering only the canonical keys
    /// silently fell back to `/`/empty for alias-stored rows
    /// while subscription rendering used the alias value.
    path: String,
    host: String,
    service_name: String,
    mode: String,
}

fn transport_fields(transport: &Value) -> Result<TransportFields, String> {
    // path/host/serviceName/mode are read as strings everywhere;
    // a non-string stored value must error instead of silently
    // rendering the default path/host.
    let path = aliased_string(transport, &["path", "ws-path", "ws_path"], "transport.path", |v| {
        v.to_string()
    })?
    .unwrap_or_else(|| "/".to_string());
    let host = aliased_string(
        transport,
        &["host", "wsHost", "ws-host", "ws_host"],
        "transport.host",
        |v| v.to_ascii_lowercase(),
    )?
    .unwrap_or_default();
    let service_name = aliased_string(
        transport,
        &[
            "serviceName",
            "service-name",
            "service_name",
            "grpcServiceName",
            "grpc-service-name",
        ],
        "transport.serviceName",
        |v| v.to_string(),
    )?
    .unwrap_or_else(|| {
        // gRPC service name stored in `path` only (share-link /
        // vmess spelling): subscription/share honour it, render
        // used to fall back to an empty serviceName, so the
        // server listened on a different service than clients
        // were handed. A stored "/" is the ws default residue,
        // not a service name.
        let ty = transport
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if ty == "grpc" && path != "/" {
            path.clone()
        } else {
            String::new()
        }
    });
    let mode = aliased_string(transport, &["mode"], "transport.mode", |v| {
        v.to_ascii_lowercase()
    })?
    .unwrap_or_else(|| "auto".to_string());
    let headers = validate_header_map(transport.get("headers"), "transport.headers")?;
    let max_early_data = {
        let mut found: Option<i64> = None;
        for key in ["maxEarlyData", "max_early_data", "max-early-data"] {
            let v = match transport.get(key) {
                None | Some(Value::Null) => continue,
                Some(Value::Number(n)) => n
                    .as_i64()
                    .or_else(|| integral_f64(&Value::Number(n.clone())))
                    .ok_or_else(|| format!("transport.maxEarlyData 必须是整数"))?,
                Some(Value::String(t)) => {
                    let t = t.trim();
                    if t.is_empty() {
                        continue;
                    }
                    t.parse::<i64>().map_err(|_| {
                        format!("transport.maxEarlyData 必须是整数")
                    })?
                }
                Some(other) => {
                    return Err(format!(
                        "transport.maxEarlyData 必须是整数"
                    ));
                }
            };
            if !(0..=1_048_576).contains(&v) {
                return Err(format!(
                    "transport.maxEarlyData 应在 0-1048576 之间（0 表示不启用）"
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
        for key in ["authority", "grpcAuthority", "grpc-authority", "grpc_authority"] {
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
                        "transport.authority 必须是字符串"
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
        &["multiMode", "multi_mode", "multi-mode", "multimode"],
        "transport.multiMode",
    )?;
    Ok(TransportFields {
        headers,
        max_early_data,
        authority,
        multi_mode,
        path,
        host,
        service_name,
        mode,
    })
}

/// gRPC `:authority` value: hostname or IP, optional `:port`.
/// Schemes, userinfo, paths and whitespace are rejected — the
/// value lands verbatim in the HTTP/2 pseudo-header.
fn validate_authority(raw: &str) -> Result<(), String> {
    let bad = |why: &str| format!("transport.authority 无效（{why}，应为主机名/IP，可带 :端口）");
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
                .map_err(|_| format!("transport.path 的 ed 参数必须是整数"))?;
            if !(1..=1_048_576).contains(&n) {
                return Err(format!(
                    "transport.path 的 ed 参数应在 1-1048576 之间"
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
        let path = fields.path.as_str();
        if let (Some(ed), Some(n)) = (ws_path_early_data(path)?, fields.max_early_data) {
            if ed != n {
                return Err(format!(
                    "transport.path 的 ed={ed} 与 maxEarlyData={n} 不一致，请只保留一处"
                ));
            }
        }
        // transport.host and a Host header are the same knob;
        // conflicting values would render differently per kernel.
        let host = fields.host.trim();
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
    if net == "xhttp"
        && !matches!(
            fields.mode.as_str(),
            "auto" | "packet-up" | "stream-up" | "stream-one"
        )
    {
        return Err(
            "transport.mode 无效（XHTTP 支持 auto/packet-up/stream-up/stream-one）".into(),
        );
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
    // Conflict-aware: subscription reads bbr-profile before
    // bbr_profile, render used to read them the other way round,
    // so two spellings with different values diverged silently.
    let Some(raw) = aliased_string(
        settings,
        &["bbrProfile", "bbr_profile", "bbr-profile"],
        "settings.bbrProfile",
        |v| v.to_ascii_lowercase(),
    )?
    else {
        return Ok(None);
    };
    match raw.as_str() {
        v @ ("conservative" | "standard" | "aggressive") => Ok(Some(v.to_string())),
        _ => Err(
            "Hysteria2 bbrProfile 无效（支持 conservative/standard/aggressive，留空用默认 standard）"
                .to_string(),
        ),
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
pub(crate) fn tuic_disable_sni(settings: &Value) -> Result<Option<bool>, String> {
    setting_bool_alias(
        settings,
        &["disableSni", "disable-sni", "disable_sni"],
        "TUIC disableSni",
    )
}

/// SS multiplex (smux) options (`settings.multiplexOpts`):
/// protocol/padding/max-connections/min-streams/max-streams plus
/// brutal. Validated wherever stored; inbound renders
/// padding/brutal, chain/subscription render the full set, so a
/// stored yamux/padding=false shape is never silently served as
/// smux/padding=true.
#[derive(Default, PartialEq)]
pub(crate) struct MultiplexOpts {
    pub protocol: Option<String>,
    pub padding: Option<bool>,
    pub max_connections: Option<i64>,
    pub min_streams: Option<i64>,
    pub max_streams: Option<i64>,
    pub brutal_enabled: Option<bool>,
    pub brutal_up_mbps: Option<i64>,
    pub brutal_down_mbps: Option<i64>,
}

impl MultiplexOpts {
    pub fn is_empty(&self) -> bool {
        self.protocol.is_none()
            && self.padding.is_none()
            && self.max_connections.is_none()
            && self.min_streams.is_none()
            && self.max_streams.is_none()
            && self.brutal_enabled.is_none()
            && self.brutal_up_mbps.is_none()
            && self.brutal_down_mbps.is_none()
    }
    fn brutal_json(&self) -> Option<Value> {
        if self.brutal_enabled.is_none()
            && self.brutal_up_mbps.is_none()
            && self.brutal_down_mbps.is_none()
        {
            return None;
        }
        let mut b = serde_json::Map::new();
        b.insert("enabled".into(), json!(self.brutal_enabled.unwrap_or(true)));
        if let Some(v) = self.brutal_up_mbps {
            b.insert("up_mbps".into(), json!(v));
        }
        if let Some(v) = self.brutal_down_mbps {
            b.insert("down_mbps".into(), json!(v));
        }
        Some(Value::Object(b))
    }
    /// sing-box inbound multiplex: enabled/padding/brutal only.
    pub fn inbound_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("enabled".into(), json!(true));
        m.insert("padding".into(), json!(self.padding.unwrap_or(true)));
        if let Some(b) = self.brutal_json() {
            m.insert("brutal".into(), b);
        }
        Value::Object(m)
    }
    /// sing-box outbound multiplex: full option set.
    pub fn outbound_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("enabled".into(), json!(true));
        m.insert(
            "protocol".into(),
            json!(self.protocol.as_deref().unwrap_or("smux")),
        );
        m.insert("padding".into(), json!(self.padding.unwrap_or(true)));
        if let Some(v) = self.max_connections {
            m.insert("max_connections".into(), json!(v));
        }
        if let Some(v) = self.min_streams {
            m.insert("min_streams".into(), json!(v));
        }
        if let Some(v) = self.max_streams {
            m.insert("max_streams".into(), json!(v));
        }
        if let Some(b) = self.brutal_json() {
            m.insert("brutal".into(), b);
        }
        Value::Object(m)
    }
}

/// SS multiplex switch under every stored form: `multiplex` /
/// `smux`, each a bool/string/number or an object
/// (`{enabled, protocol, padding, brutal, ...}` — the sing-box /
/// mihomo shape importers and API rows carry, and the form the
/// frontend loader reads). An object with options but no
/// `enabled` is on (presence form); an empty object is unset and
/// shadows nothing. Aliases that disagree are a conflict, never
/// first-wins: render used to read only a bool `multiplex`, so a
/// `smux: {enabled: true, ...}` row validated/rendered as
/// multiplex-off while the form showed it on.
pub(crate) fn multiplex_enabled(settings: &Value) -> Result<Option<bool>, String> {
    let mut found: Option<bool> = None;
    for key in ["multiplex", "smux"] {
        let value = match settings.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::Object(obj)) => {
                if obj.is_empty() {
                    continue;
                }
                match setting_bool(&Value::Object(obj.clone()), "enabled")? {
                    Some(v) => Some(v),
                    // Options without an explicit switch: presence
                    // of the object is the on form.
                    None => Some(true),
                }
            }
            Some(_) => setting_bool(settings, key)?,
        };
        match (found, value) {
            (_, None) => {}
            (None, v) => found = v,
            (Some(prev), Some(v)) if prev != v => {
                return Err(
                    "settings.multiplex 的别名字段取值冲突（multiplex/smux），请只保留一处"
                        .into(),
                );
            }
            _ => {}
        }
    }
    Ok(found)
}

fn multiplex_opts_from_object(raw: &Value) -> Result<MultiplexOpts, String> {
    let Some(obj) = raw.as_object() else {
        return Err("settings.multiplexOpts 必须是对象".into());
    };
    const KNOWN: &[&str] = &[
        "enabled", "protocol", "padding", "maxConnections", "max-connections",
        "max_connections", "minStreams", "min-streams", "min_streams",
        "maxStreams", "max-streams", "max_streams", "brutal", "brutal-opts", "brutal_opts",
    ];
    for key in obj.keys() {
        if !KNOWN.contains(&key.as_str()) {
            return Err(format!(
                "settings.multiplexOpts.{key} 不受支持（支持 protocol/padding/maxConnections/minStreams/maxStreams/brutal）"
            ));
        }
    }
    let protocol = setting_string(raw, &["protocol"])?
        .map(|v| v.to_ascii_lowercase());
    if let Some(proto) = &protocol {
        if !matches!(proto.as_str(), "smux" | "yamux" | "h2mux") {
            return Err(
                "multiplexOpts.protocol 无效（支持 smux/yamux/h2mux）".into(),
            );
        }
    }
    let pos = |keys: &[&str], label: &str| -> Result<Option<i64>, String> {
        match setting_i64(raw, keys)? {
            Some(v) if !(1..=65535).contains(&v) => Err(format!(
                "multiplexOpts.{label} 无效（应在 1-65535 之间）"
            )),
            other => Ok(other),
        }
    };
    // brutal under any spelling: an empty object shadows
    // nothing, spellings that disagree conflict.
    let mut brutal_found: Option<(Option<bool>, Option<i64>, Option<i64>)> = None;
    for key in ["brutal", "brutal-opts", "brutal_opts"] {
        let Some(brutal) = raw.get(key) else { continue };
        if brutal.is_null() {
            continue;
        }
        let Some(bobj) = brutal.as_object() else {
            return Err("settings.multiplexOpts.brutal 必须是对象".into());
        };
        if bobj.is_empty() {
            continue;
        }
        const BKNOWN: &[&str] = &[
            "enabled", "upMbps", "up_mbps", "up-mbps", "up",
            "downMbps", "down_mbps", "down-mbps", "down",
        ];
        for k in bobj.keys() {
            if !BKNOWN.contains(&k.as_str()) {
                return Err(format!(
                    "settings.multiplexOpts.brutal.{k} 不受支持（支持 enabled/upMbps/downMbps）"
                ));
            }
        }
        let bw = |keys: &[&str], label: &str| -> Result<Option<i64>, String> {
            match setting_i64(brutal, keys)? {
                Some(v) if !(1..=100000).contains(&v) => Err(format!(
                    "multiplexOpts.brutal.{label} 无效（应在 1-100000 Mbps 之间）"
                )),
                other => Ok(other),
            }
        };
        let parsed = (
            setting_bool(brutal, "enabled")?,
            bw(&["upMbps", "up_mbps", "up-mbps", "up"], "upMbps")?,
            bw(&["downMbps", "down_mbps", "down-mbps", "down"], "downMbps")?,
        );
        match &brutal_found {
            None => brutal_found = Some(parsed),
            Some(prev) if *prev != parsed => {
                return Err(
                    "settings.multiplexOpts.brutal 的别名字段取值冲突（brutal/brutal-opts/brutal_opts），请只保留一处"
                        .into(),
                );
            }
            _ => {}
        }
    }
    let (brutal_enabled, brutal_up, brutal_down) =
        brutal_found.unwrap_or((None, None, None));
    Ok(MultiplexOpts {
        protocol,
        padding: setting_bool(raw, "padding")?,
        max_connections: pos(
            &["maxConnections", "max-connections", "max_connections"],
            "maxConnections",
        )?,
        min_streams: pos(&["minStreams", "min-streams", "min_streams"], "minStreams")?,
        max_streams: pos(&["maxStreams", "max-streams", "max_streams"], "maxStreams")?,
        brutal_enabled,
        brutal_up_mbps: brutal_up,
        brutal_down_mbps: brutal_down,
    })
}

pub(crate) fn multiplex_opts(settings: &Value) -> Result<MultiplexOpts, String> {
    // Options may live in multiplexOpts (any spelling) or inside
    // a multiplex/smux object itself. An empty object under one
    // spelling shadows nothing (the frontend loader agrees);
    // two non-empty spellings that parse differently conflict
    // instead of the first silently winning.
    let mut found: Option<MultiplexOpts> = None;
    let mut consider = |parsed: MultiplexOpts| -> Result<(), String> {
        if parsed.is_empty() {
            return Ok(());
        }
        match &found {
            None => {
                found = Some(parsed);
                Ok(())
            }
            Some(prev) if *prev != parsed => Err(
                "settings.multiplexOpts 的别名字段取值冲突（multiplexOpts/multiplex-opts/multiplex_opts/multiplex/smux 对象），请只保留一处"
                    .into(),
            ),
            _ => Ok(()),
        }
    };
    for key in ["multiplexOpts", "multiplex-opts", "multiplex_opts"] {
        match settings.get(key) {
            None | Some(Value::Null) => continue,
            Some(v) => consider(multiplex_opts_from_object(v)?)?,
        }
    }
    for key in ["multiplex", "smux"] {
        if let Some(obj @ Value::Object(map)) = settings.get(key) {
            if !map.is_empty() {
                consider(multiplex_opts_from_object(obj)?)?;
            }
        }
    }
    Ok(found.unwrap_or_default())
}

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
        setting_duration_secs(settings, &["heartbeat", "heartbeat-interval", "heartbeat_interval"], "TUIC heartbeat", 1..=3600)?,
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
    let aid = setting_i64(settings, &["alterId", "aid", "alter_id", "alter-id"])?.unwrap_or(0);
    if !(0..=65535).contains(&aid) {
        return Err(format!(
            "VMess alterId 无效（应在 0-65535 之间，0 为 AEAD，>0 为 legacy）"
        ));
    }
    Ok(aid)
}

/// VMess body cipher (`settings.cipher`, alias `security`):
/// whitelist shared by Xray/sing-box/mihomo. `none`/`zero` are
/// plaintext body modes and are TLS-gated by callers.
pub(crate) fn vmess_cipher(settings: &Value) -> Result<String, String> {
    let raw = setting_string_ci(settings, &["cipher", "security"])?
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
            "VMess cipher 无效（支持 auto/aes-128-gcm/chacha20-poly1305/none/zero，留空默认 auto）"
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

/// Gecko packet-size alias spellings (top level). Every alias
/// share.rs `node_gecko_packet_sizes` reads, plus the plain
/// kebab `min-packet-size`/`max-packet-size`, so a size stored
/// by subscription/share/import under its own spelling is not
/// dropped (or read as absent) at save/render.
pub(crate) const GECKO_MIN_KEYS: &[&str] = &[
    "obfsMinPacketSize", "geckoMinPacketSize", "minPacketSize",
    "obfs-min-packet-size", "gecko-min-packet-size", "min-packet-size",
    "obfs_min_packet_size", "gecko_min_packet_size", "min_packet_size",
];
pub(crate) const GECKO_MAX_KEYS: &[&str] = &[
    "obfsMaxPacketSize", "geckoMaxPacketSize", "maxPacketSize",
    "obfs-max-packet-size", "gecko-max-packet-size", "max-packet-size",
    "obfs_max_packet_size", "gecko_max_packet_size", "max_packet_size",
];
const OBFS_TYPE_KEYS: &[&str] = &["obfsType", "obfs_type", "obfs-type"];
const OBFS_PASSWORD_KEYS: &[&str] = &[
    "obfsPassword",
    "obfs-password",
    "obfs_password",
    "geckoPassword",
    "gecko-password",
    "gecko_password",
    "salamanderPassword",
    "salamander-password",
    "salamander_password",
];
const GECKO_PASSWORD_KEYS: &[&str] =
    &["geckoPassword", "gecko-password", "gecko_password"];
const SALAMANDER_PASSWORD_KEYS: &[&str] = &[
    "salamanderPassword",
    "salamander-password",
    "salamander_password",
];

/// Hysteria2 obfs object to render (inbound + chain), or None.
/// Canonical stored fields: `settings.obfsType`
/// (salamander|gecko|none) + `settings.obfsPassword`, gecko
/// packet sizes `settings.obfsMinPacketSize`/
/// `obfsMaxPacketSize` (every alias above, and an `obfs` string
/// / `{type,password,min_packet_size,max_packet_size}` object
/// from imported nodes, whose inner keys accept the same alias
/// spellings). A password with no type keeps the historical
/// salamander default; a type with no password is an error; an
/// explicit `none` disables obfs even if a legacy password /
/// `obfs` value lingers (matching share.rs `node_obfs`, which
/// already emitted no obfs for such a node while render/save
/// rejected it as an invalid type). A non-string/non-object
/// `obfs`, an unknown key inside the obfs object, and aliases
/// that disagree are explicit errors, never silently dropped.
fn hy2_obfs(settings: &Value) -> Result<Option<Value>, String> {
    let obfs_obj = match settings.get("obfs") {
        None | Some(Value::Null) => None,
        Some(v @ Value::Object(_)) => Some(v),
        Some(Value::String(_)) => None,
        Some(_) => {
            return Err(
                "Hysteria2 settings.obfs 必须是字符串（salamander/gecko）或对象（type/password/min_packet_size/max_packet_size）"
                    .into(),
            );
        }
    };
    if let Some(obj) = obfs_obj.and_then(|v| v.as_object()) {
        const KNOWN: &[&str] = &[
            "type", "obfsType", "obfs_type", "obfs-type",
            "password", "obfsPassword", "obfs-password", "obfs_password",
            "geckoPassword", "gecko-password", "gecko_password",
            "salamanderPassword", "salamander-password", "salamander_password",
            "min_packet_size", "minPacketSize", "min-packet-size",
            "obfsMinPacketSize", "geckoMinPacketSize",
            "obfs-min-packet-size", "gecko-min-packet-size",
            "obfs_min_packet_size", "gecko_min_packet_size",
            "max_packet_size", "maxPacketSize", "max-packet-size",
            "obfsMaxPacketSize", "geckoMaxPacketSize",
            "obfs-max-packet-size", "gecko-max-packet-size",
            "obfs_max_packet_size", "gecko_max_packet_size",
        ];
        for key in obj.keys() {
            if !KNOWN.contains(&key.as_str()) {
                return Err(format!(
                    "Hysteria2 settings.obfs.{key} 不受支持（支持 type/password/min_packet_size/max_packet_size）"
                ));
            }
        }
    }
    let lower = |v: &str| v.to_ascii_lowercase();
    let canonical_ty = aliased_string(settings, OBFS_TYPE_KEYS, "settings.obfsType", lower)?;
    let obfs_str_ty = match settings.get("obfs") {
        Some(Value::String(t)) if !t.trim().is_empty() => {
            Some(t.trim().to_ascii_lowercase())
        }
        _ => None,
    };
    let obj_ty = match obfs_obj {
        Some(o) => aliased_string(
            o,
            &["type", "obfsType", "obfs_type", "obfs-type"],
            "settings.obfs.type",
            lower,
        )?,
        None => None,
    };
    // A canonical obfsType (including explicit `none`) wins
    // over stale legacy spellings behind it (share.rs
    // semantics: switching the form to gecko/none must not be
    // undone by a lingering obfs=salamander). With no canonical
    // type, legacy sources that disagree are a conflict.
    let ty = if canonical_ty.is_some() {
        canonical_ty
    } else {
        merge_aliased(obfs_str_ty, obj_ty, "settings.obfsType")?
    };
    let password = merge_aliased(
        aliased_string(settings, OBFS_PASSWORD_KEYS, "settings.obfsPassword", |v| {
            v.to_string()
        })?,
        match obfs_obj {
            Some(o) => aliased_string(
                o,
                &[
                    "password", "obfsPassword", "obfs-password", "obfs_password",
                    "geckoPassword", "gecko-password", "gecko_password",
                    "salamanderPassword", "salamander-password",
                    "salamander_password",
                ],
                "settings.obfs.password",
                |v| v.to_string(),
            )?,
            None => None,
        },
        "settings.obfsPassword",
    )?;
    let min_size = merge_aliased(
        aliased_i64(settings, GECKO_MIN_KEYS, "settings.obfsMinPacketSize")?,
        match obfs_obj {
            Some(o) => aliased_i64(
                o,
                &[
                    "min_packet_size", "minPacketSize", "min-packet-size",
                    "obfsMinPacketSize", "geckoMinPacketSize",
                    "obfs-min-packet-size", "gecko-min-packet-size",
                    "obfs_min_packet_size", "gecko_min_packet_size",
                ],
                "settings.obfs.min_packet_size",
            )?,
            None => None,
        },
        "settings.obfsMinPacketSize",
    )?;
    let max_size = merge_aliased(
        aliased_i64(settings, GECKO_MAX_KEYS, "settings.obfsMaxPacketSize")?,
        match obfs_obj {
            Some(o) => aliased_i64(
                o,
                &[
                    "max_packet_size", "maxPacketSize", "max-packet-size",
                    "obfsMaxPacketSize", "geckoMaxPacketSize",
                    "obfs-max-packet-size", "gecko-max-packet-size",
                    "obfs_max_packet_size", "gecko_max_packet_size",
                ],
                "settings.obfs.max_packet_size",
            )?,
            None => None,
        },
        "settings.obfsMaxPacketSize",
    )?;
    // Type-specific password keys name their type when no type
    // was stored (`geckoPassword` alone is a gecko node — the
    // share.rs `node_obfs`口径), and contradict a stored type
    // of the other kind. Both present is a conflict even with
    // the same password: the type itself is ambiguous.
    let gecko_pwd = aliased_string(settings, GECKO_PASSWORD_KEYS, "settings.geckoPassword", |v| {
        v.to_string()
    })?
    .is_some();
    let salamander_pwd = aliased_string(
        settings,
        SALAMANDER_PASSWORD_KEYS,
        "settings.salamanderPassword",
        |v| v.to_string(),
    )?
    .is_some();
    if gecko_pwd && salamander_pwd {
        return Err(
            "Hysteria2 geckoPassword 与 salamanderPassword 不能同时设置，请只保留与 obfsType 对应的一处"
                .into(),
        );
    }
    let ty = match (ty.as_deref(), gecko_pwd, salamander_pwd) {
        (Some("salamander"), true, _) | (Some("gecko"), _, true) => {
            return Err(
                "Hysteria2 obfsType 与类型专属密码字段（geckoPassword/salamanderPassword）不一致，请只保留对应的一处"
                    .into(),
            );
        }
        (None, true, _) => Some("gecko".to_string()),
        (None, _, true) => Some("salamander".to_string()),
        _ => ty,
    };
    let ty = match ty.as_deref() {
        None => {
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
        Some("none") => {
            if min_size.is_some() || max_size.is_some() {
                return Err(
                    "Hysteria2 obfs 包大小（obfsMinPacketSize/obfsMaxPacketSize）仅 gecko 支持，obfsType=none 时请清空包大小"
                        .into(),
                );
            }
            return Ok(None);
        }
        Some("salamander") => "salamander".to_string(),
        Some("gecko") => "gecko".to_string(),
        Some(_) => {
            return Err(
                "Hysteria2 obfsType 无效（支持 salamander/gecko/none，留空且无 obfsPassword 表示不启用）"
                    .into(),
            );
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
            // Gecko packet sizes are bounded by the QUIC datagram
            // the obfs layer pads into; anything above 2048 cannot
            // be carried and is rejected at save/render instead of
            // being handed to the kernel.
            if !(1..=2048).contains(&v) {
                return Err(format!("Hysteria2 {label} 应在 1-2048 之间"));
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

/// Congestion-control alias spellings: canonical
/// `congestionControl`, sing-box `congestion_control` (TUIC) /
/// `quic_congestion_control` (Naive), mihomo
/// `congestion-controller`, Surge `congestion-control`. Reading
/// only the first four silently dropped a TUIC node stored
/// under `congestion-controller=cubic` (render fell back to the
/// bbr default) and a Naive node stored under
/// `quic_congestion_control`.
pub(crate) const CONGESTION_KEYS: &[&str] = &[
    "congestionControl",
    "congestion_control",
    "congestion-control",
    "congestion",
    "congestion-controller",
    "congestion_controller",
    "quicCongestionControl",
    "quic_congestion_control",
    "quic-congestion-control",
];

/// Congestion control stored as `settings.congestionControl`
/// (aliases above). TUIC accepts cubic/new_reno/bbr (`reno`
/// normalizes to new_reno); naive QUIC accepts bbr/cubic/reno.
/// Empty means the caller default. Every alias present is
/// validated and must agree after normalization.
fn congestion_control(settings: &Value, protocol: &str) -> Result<Option<String>, String> {
    let Some(raw) = aliased_string(settings, CONGESTION_KEYS, "settings.congestionControl", |v| {
        let v = v.to_ascii_lowercase();
        // reno/new_reno are one TUIC value under two spellings;
        // fold them so carrying both is not a false conflict.
        // (Naive rejects new_reno below either way.)
        if protocol == "tuic" && v == "reno" {
            "new_reno".to_string()
        } else {
            v
        }
    })?
    else {
        return Ok(None);
    };
    match (protocol, raw.as_str()) {
        ("tuic", "cubic") => Ok(Some("cubic".into())),
        ("tuic", "bbr") => Ok(Some("bbr".into())),
        ("tuic", "new_reno") => Ok(Some("new_reno".into())),
        ("naive", "bbr" | "cubic" | "reno") => Ok(Some(raw)),
        ("tuic", _) => Err("TUIC congestionControl 无效（支持 cubic/new_reno/bbr）".into()),
        ("naive", _) => Err("Naive congestionControl 无效（支持 bbr/cubic/reno）".into()),
        _ => Err(
            "congestionControl 无效（TUIC 支持 cubic/new_reno/bbr，Naive 支持 bbr/cubic/reno）"
                .into(),
        ),
    }
}

/// Naive client-side knobs stored on the inbound (chain/subscription
/// consume them; the sing-box naive inbound itself only takes
/// network + quic_congestion_control + users + tls).
fn naive_extra_headers(settings: &Value) -> Result<Option<Value>, String> {
    // Alias order matches the frontend field table
    // (extraHeaders/extra_headers/extra-headers). An empty
    // spelling ({}/""/[]) shadows nothing; spellings that parse
    // to different header maps conflict instead of first-wins
    // (the chain/subscription hop must dial with the headers
    // the form showed).
    let mut found: Option<serde_json::Map<String, Value>> = None;
    for key in ["extraHeaders", "extra_headers", "extra-headers"] {
        let Some(value) = settings.get(key) else { continue };
        if value.is_null()
            || value.as_str().is_some_and(|t| t.trim().is_empty())
            || value.as_array().is_some_and(|a| a.is_empty())
        {
            continue;
        }
        let Some(map) = validate_header_map(Some(value), "Naive extraHeaders")? else {
            continue;
        };
        if map.is_empty() {
            continue;
        }
        match &found {
            None => found = Some(map),
            Some(prev) if *prev != map => {
                return Err(
                    "settings.extraHeaders 的别名字段取值冲突（extraHeaders/extra_headers/extra-headers），请只保留一处"
                        .into(),
                );
            }
            _ => {}
        }
    }
    Ok(found.map(Value::Object))
}

fn naive_insecure_concurrency(settings: &Value) -> Result<Option<i64>, String> {
    let v = setting_i64(settings, &["insecureConcurrency", "insecure_concurrency", "insecure-concurrency"])?;
    if let Some(n) = v {
        if !(0..=128).contains(&n) {
            return Err(format!(
                "Naive insecureConcurrency 应在 0-128 之间"
            ));
        }
        if n > 0 {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// Bandwidth hint (`settings.up`/`upMbps`/`up_mbps`, down alike)
/// for Hysteria2; 0/absent means unset. Stored as a number
/// (Mbps) or a string with an optional unit (`100`, `100 Mbps`,
/// `1 Gbps`, `512 Kbps`, `1000000 bps` — the forms mihomo /
/// the form accept); every alias present must agree. Whole
/// Mbps is what sing-box renders, so a fractional hint rounds
/// to the nearest Mbps — the same口径 share.rs
/// `parse_bandwidth_mbps` already used when emitting the node
/// (rejecting `512 Kbps` here while subscription rendered 1
/// Mbps blocked save/render for a usable stored row). A hint
/// too small to round to 1 Mbps errors instead of vanishing.
fn bandwidth_mbps(settings: &Value, keys: &[&str], label: &str) -> Result<Option<i64>, String> {
    let mut found: Option<i64> = None;
    for key in keys {
        let mbps = match settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::Number(n)) => n.as_f64().ok_or_else(|| {
                format!("{label} 必须是数字（Mbps）")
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
                } else if let Some(m) = t.strip_suffix("bps") {
                    (m.trim(), 0.000_001)
                } else {
                    (t.as_str(), 1.0)
                };
                num.parse::<f64>()
                    .map(|n| n * mult)
                    .map_err(|_| {
                        format!("{label} 必须是数字（Mbps，可带 Mbps/Gbps/Kbps 单位）")
                    })?
            }
            Some(_) => return Err(format!("{label} 必须是数字（Mbps）")),
        };
        if mbps == 0.0 {
            continue;
        }
        if !mbps.is_finite() || mbps < 0.0 {
            return Err(format!(
                "{label} 应在 1-1000000 Mbps 之间（0 表示不限制）"
            ));
        }
        let rounded = mbps.round();
        if !(1.0..=1_000_000.0).contains(&rounded) {
            return Err(format!(
                "{label} 应在 1-1000000 Mbps 之间（0 表示不限制）"
            ));
        }
        let rounded = rounded as i64;
        match found {
            None => found = Some(rounded),
            Some(prev) if prev != rounded => {
                return Err(format!(
                    "{label} 的别名字段取值冲突（{}），请只保留一处",
                    keys.join("/")
                ));
            }
            _ => {}
        }
    }
    Ok(found)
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
            "Hysteria2 ports 仅支持单个端口跳跃范围（如 20000-30000）"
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
    let raw = setting_string_ci(settings, &["obfs", "obfsMode", "obfs-mode"])?;
    match raw.as_deref().map(|t| t.to_ascii_lowercase()).as_deref() {
        None | Some("" | "none" | "off") => Ok(None),
        Some("http") => Ok(Some("http".into())),
        Some("tls") => Ok(Some("tls".into())),
        Some(other) => Err(format!(
            "Snell obfs 无效（v4/v5 支持 http，v6 不支持 obfs，留空表示不启用）"
        )),
    }
}

/// Snell PSK from `password` or the `psk` alias, first
/// non-blank wins (an empty canonical key must not shadow a
/// real alias: heal copies the alias, render must agree).
fn snell_psk(settings: &Value) -> &str {
    ["password", "psk"]
        .iter()
        .filter_map(|k| settings.get(k).and_then(|v| v.as_str()))
        .find(|v| !v.trim().is_empty())
        .unwrap_or("")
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
                _ => Err(format!("Snell 版本无效（支持 4/5/6）")),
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
            "Mieru portRange 格式应为 起始-结束（例如 9998-9999）"
        ));
    };
    let parse = |v: &str| -> Result<u32, String> {
        v.trim().parse::<u32>().map_err(|_| {
            format!("Mieru portRange 格式应为 起始-结束（例如 9998-9999）")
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
    // Every spelling of the field counts — `dual_stack` /
    // `dual-stack` included: reading only `dualStack` let a
    // snake/kebab row pass save and render without the DNS
    // strategy the operator stored. Aliases are compared after
    // canonicalisation, so `dnsStrategy: prefer_ipv4` plus
    // `dual_stack: PREFER_IPv4` is one value, while genuinely
    // different strategies conflict instead of first-wins.
    fn canon(raw: &str) -> String {
        let norm = raw
            .trim()
            .to_ascii_uppercase()
            .replace('-', "_")
            .replace(' ', "_");
        match norm.as_str() {
            "USE_FIRST_IP" | "FIRST" => "USE_FIRST_IP".to_string(),
            "PREFER_IPV4" | "PREFER_IP_V4" => "PREFER_IPv4".to_string(),
            "PREFER_IPV6" | "PREFER_IP_V6" => "PREFER_IPv6".to_string(),
            "ONLY_IPV4" | "ONLY_IP_V4" | "IPV4_ONLY" => "ONLY_IPv4".to_string(),
            "ONLY_IPV6" | "ONLY_IP_V6" | "IPV6_ONLY" => "ONLY_IPv6".to_string(),
            _ => norm,
        }
    }
    let Some(raw) = aliased_string(
        settings,
        &[
            "dnsStrategy",
            "dns_strategy",
            "dns-strategy",
            "dualStack",
            "dual_stack",
            "dual-stack",
        ],
        "settings.dnsStrategy",
        canon,
    )?
    else {
        return Ok(None);
    };
    match raw.as_str() {
        "USE_FIRST_IP" => Ok(Some("USE_FIRST_IP")),
        "PREFER_IPv4" => Ok(Some("PREFER_IPv4")),
        "PREFER_IPv6" => Ok(Some("PREFER_IPv6")),
        "ONLY_IPv4" => Ok(Some("ONLY_IPv4")),
        "ONLY_IPv6" => Ok(Some("ONLY_IPv6")),
        _ => Err(format!(
            "Mieru dnsStrategy 无效（支持 USE_FIRST_IP/PREFER_IPv4/PREFER_IPv6/ONLY_IPv4/ONLY_IPv6，留空用默认）"
        )),
    }
}

/// Generic (non-Mieru) `settings.dnsStrategy`: the client
/// IP-version strategy the frontend sends for every protocol and
/// subscriptions emit as sing-box `domain_strategy` / mihomo
/// `ip-version`. Only that enum is accepted; anything else (a
/// Mieru dualStack spelling, a typo) is an explicit error at
/// save, never silently cleared or dropped on emit.
fn generic_dns_strategy(settings: &Value) -> Result<Option<&'static str>, String> {
    let Some(raw) = setting_string_ci(
        settings,
        &["dnsStrategy", "dns_strategy", "dns-strategy"],
    )?
    else {
        return Ok(None);
    };
    match raw.trim().replace('-', "_").as_str() {
        "prefer_ipv4" => Ok(Some("prefer_ipv4")),
        "prefer_ipv6" => Ok(Some("prefer_ipv6")),
        "ipv4_only" => Ok(Some("ipv4_only")),
        "ipv6_only" => Ok(Some("ipv6_only")),
        _ => Err(format!(
            "dnsStrategy 无效（支持 prefer_ipv4/prefer_ipv6/ipv4_only/ipv6_only，留空用默认；Mieru 入站用 USE_FIRST_IP/PREFER_IPv4/PREFER_IPv6/ONLY_IPv4/ONLY_IPv6）"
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
pub(crate) fn parse_listen_ip(raw: &str) -> Result<Option<String>, String> {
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
            "不是合法 IP（应为监听 IP，如 0.0.0.0、:: 或具体地址，不要带端口）"
        )),
    }
}


/// Normalize snake/kebab aliases inside a Mieru trafficPattern
/// object to the canonical camelCase mita spellings, so a pattern
/// stored by another layer is not rejected/dropped for its
/// spelling. Unknown keys pass through (callers reject them).
fn normalize_traffic_pattern_aliases(
    obj: &serde_json::Map<String, Value>,
) -> Result<serde_json::Map<String, Value>, String> {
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
    // Two spellings of one field must agree: collecting into a
    // map silently kept whichever alias iterated last, so
    // `unlockAll: true` + `unlock_all: false` rendered one of
    // them by map order while another consumer could read the
    // other. A null spelling is unset and shadows nothing.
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
            Some(prev) if *prev != v => {
                return Err(format!(
                    "trafficPattern.{key} 的别名字段取值冲突，请只保留一处"
                ));
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Validate a Mieru traffic-pattern object (the mita
/// `trafficPattern` JSON form) field by field against the
/// official schema; unknown keys are errors so a typo cannot
/// ride along silently. Returns the canonical object to render.
fn validate_traffic_pattern_object(
    obj: &serde_json::Map<String, Value>,
) -> Result<Value, String> {
    let normalized = normalize_traffic_pattern_aliases(obj)?;
    let obj = &normalized;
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
                    .ok_or_else(|| format!("{label}.{key} 必须是整数"))?;
                if !range.contains(&n) {
                    return Err(format!(
                        "{label}.{key} 应在 {}-{} 之间",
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
            Some(other) => Err(format!("{label}.{key} 必须是布尔值")),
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
                        "{label}.{key} 无效（支持 {}）",
                        allowed.join("/")
                    ))
                }
            }
            Some(other) => Err(format!("{label}.{key} 必须是字符串")),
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
                "trafficPattern.{key} 必须是对象"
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
                            "{label}.customHexStrings 必须是字符串数组"
                        ));
                    };
                    let t = t.trim();
                    if t.is_empty()
                        || t.len() % 2 != 0
                        || t.len() > 24
                        || !t.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(format!(
                            "{label}.customHexStrings 条目无效（须为至多 12 字节的偶数长度十六进制）"
                        ));
                    }
                    list.push(json!(t));
                }
                m.insert("customHexStrings".into(), json!(list));
            }
            Some(other) => {
                return Err(format!(
                    "{label}.customHexStrings 必须是字符串数组"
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
    // Every non-empty spelling is parsed and must describe the
    // same pattern: first-wins let a shadowed alias resurface
    // on a consumer reading the other spelling (the frontend
    // names the same conflict). An empty string/object is
    // unset and shadows nothing.
    let mut found: Option<Value> = None;
    for key in ["trafficPattern", "traffic-pattern", "traffic_pattern"] {
        let parsed = match settings.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let t = t.trim();
                if t.is_empty() {
                    continue;
                }
                decode_traffic_pattern_base64(t)?
            }
            Some(Value::Object(obj)) => {
                if obj.is_empty() {
                    continue;
                }
                validate_traffic_pattern_object(obj)?
            }
            Some(_) => {
                return Err(
                    "settings.trafficPattern 必须是 base64 模式串或对象".into(),
                );
            }
        };
        match &found {
            None => found = Some(parsed),
            Some(prev) if *prev != parsed => {
                return Err(
                    "settings.trafficPattern 的别名字段取值冲突（trafficPattern/traffic-pattern/traffic_pattern），请只保留一处"
                        .into(),
                );
            }
            _ => {}
        }
    }
    Ok(found)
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
    match raw.to_ascii_lowercase().replace('_', "-").as_str() {
        "default" => Ok(Some("default")),
        "prefer-ipv4" => Ok(Some("prefer-ipv4")),
        "prefer-ipv6" => Ok(Some("prefer-ipv6")),
        "ipv4-only" => Ok(Some("ipv4-only")),
        "ipv6-only" => Ok(Some("ipv6-only")),
        other => Err(format!(
            "Snell dnsIpPreference 无效（支持 default/prefer-ipv4/prefer-ipv6/ipv4-only/ipv6-only，v6 专用）"
        )),
    }
}

/// One inbound's port occupancy for the save-time overlap check:
/// (from, to, tcp, udp, label). The main port, the Hysteria2
/// hopping range (UDP redirect) and the Mieru portRange (mita
/// listens on the whole range) all claim node ports.
#[derive(Clone)]
pub(crate) struct PortOccupancy {
    pub from: u16,
    pub to: u16,
    pub tcp: bool,
    pub udp: bool,
    pub label: String,
}

/// Advanced-config hop range (`transport.hopFrom/hopTo`, falling
/// back to `extra.hopFrom/hopTo`): `(0, 0)` when unset. Shared by
/// the render path (which refuses malformed/one-sided/inverted
/// ranges), the stock precheck and the save-time occupancy check,
/// so all three report identically. `id` only prefixes the error
/// with the inbound id; the save path has no id for a candidate
/// yet and wraps the bare message itself.
fn advanced_hop_range_parts(
    transport: &Value,
    extra: &Value,
    id: Option<i64>,
) -> Result<(u16, u16), String> {
    let prefix = id.map(|i| format!("入站 {i} ")).unwrap_or_default();
    let extra_obj = normalize_extra(extra);
    let hop_raw = |key: &str| -> Result<u16, String> {
        match transport.get(key).or_else(|| extra_obj.get(key)) {
            None | Some(Value::Null) => Ok(0),
            Some(v) => match v.as_u64() {
                Some(n) if n <= 65535 => Ok(n as u16),
                _ => Err(format!(
                    "{prefix}{key} 不合法（应在 0-65535 之间），拒绝下发截断后的端口跳跃范围"
                )),
            },
        }
    };
    let hop_from = hop_raw("hopFrom")?;
    let hop_to = hop_raw("hopTo")?;
    if (hop_from == 0) != (hop_to == 0) || (hop_from > 0 && hop_from >= hop_to) {
        return Err(format!(
            "{prefix}端口跳跃范围不合法: {hop_from}-{hop_to}（需 1 <= 起始 < 结束 <= 65535，或两者都留空）"
        ));
    }
    Ok((hop_from, hop_to))
}

fn advanced_hop_range(ib: &InboundRow) -> Result<(u16, u16), String> {
    advanced_hop_range_parts(&ib.transport, &ib.extra, Some(ib.id))
}

/// Every node port one inbound claims. `extra` is required, not
/// optional: the advanced hop range may live only in
/// `extra.hopFrom/hopTo`, and a caller that cannot see it would
/// wave through a save whose hop range covers another inbound's
/// port (the precheck used to patch the range in by hand while
/// the save path missed it entirely).
pub(crate) fn inbound_port_occupancy(
    protocol: &str,
    port: i64,
    mux_port: i64,
    transport: &Value,
    settings: &Value,
    extra: &Value,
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
    // Port hopping is an agent nft UDP redirect of the whole
    // range, whatever spelling states it: settings
    // `portHopping` (render redirects it for any protocol, even
    // though save validation only allows it on Hysteria2 — a
    // stock row may still carry it), the Hysteria2
    // `ports`/`mport` spelling, and the advanced
    // `transport`/`extra` hopFrom/hopTo. All three claim the
    // range; identical ranges stated twice claim it once.
    let mut hop_ranges: Vec<(u16, u16)> = Vec::new();
    if let Some(range) = settings_port_hopping(settings)? {
        hop_ranges.push(range);
    } else if proto == "hysteria2" {
        if let Some(range) = hy2_ports_range(settings)? {
            hop_ranges.push(range);
        }
    }
    let (hop_from, hop_to) = advanced_hop_range_parts(transport, extra, None)?;
    if hop_from > 0 && !hop_ranges.contains(&(hop_from, hop_to)) {
        hop_ranges.push((hop_from, hop_to));
    }
    for (from, to) in hop_ranges {
        out.push(PortOccupancy {
            from,
            to,
            tcp: false,
            udp: true,
            label: format!("端口跳跃范围 {from}-{to}"),
        });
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
/// camelCase), with the frontend's semantics: `address`/
/// `localAddress` is the *server* tunnel address (CIDR string,
/// comma list, or array), `peerAddress` is the *client* tunnel
/// address (IP/CIDR, comma list for dual-stack), and
/// `allowedIps` is the *client-side* allowed-IP list (which
/// destination networks the client routes into the tunnel;
/// subscription/share rendering consumes it). The server-side
/// cryptokey-routing list is neither of those verbatim: it is
/// the client tunnel address as a host route. Also `mtu`,
/// `preSharedKey`, `reserved` (3 bytes as array / "a,b,c" /
/// base64), `persistentKeepalive` seconds, and a legacy
/// `peerPort` (validated, never rendered server-side).
///
/// One alias table for every WireGuard consumer (validate,
/// kernel render, client `.conf`): a field stored under any
/// spelling the importers/frontend write must read the same
/// everywhere, or the conf silently drops what the kernel
/// applied (PSK, allowedIps, DNS, keepalive).
pub(crate) const WG_ADDRESS_KEYS: &[&str] = &["address", "localAddress", "addresses"];
pub(crate) const WG_PEER_ADDRESS_KEYS: &[&str] =
    &["peerAddress", "peer-address", "peer_address"];
pub(crate) const WG_ALLOWED_IPS_KEYS: &[&str] =
    &["allowedIps", "allowedIPs", "allowed_ips", "allowed-ips", "allowedips"];
pub(crate) const WG_DNS_KEYS: &[&str] = &[
    "dns", "dnsServers", "dns-servers", "dns_servers", "dns-server", "dnsServer",
];
pub(crate) const WG_KEEPALIVE_KEYS: &[&str] = &[
    "persistentKeepalive",
    "persistentKeepaliveInterval",
    "persistent-keepalive",
    "keepalive",
];
pub(crate) const WG_PSK_KEYS: &[&str] = &[
    "preSharedKey",
    "presharedKey",
    "peerPreSharedKey",
    "pre-shared-key",
    "preshared-key",
    "peer-pre-shared-key",
    "presharedkey",
    "pre_shared_key",
    "psk",
];
/// The four stored key halves; every non-empty one must be a
/// base64-encoded 32-byte X25519 key.
const WG_KEY_FIELDS: &[&str] = &[
    "privateKey",
    "private-key",
    "publicKey",
    "peerPrivateKey",
    "peer-private-key",
    "peerPublicKey",
];

/// Base64 (standard or URL-safe, padded or not) decoding to
/// exactly 32 bytes — the WireGuard key/PSK shape.
fn wg_b64_32(raw: &str) -> bool {
    let raw = raw.trim();
    [B64_STANDARD, B64_URL_SAFE, B64_STANDARD_NO_PAD, B64_URL_SAFE_NO_PAD]
        .iter()
        .any(|engine| {
            engine
                .decode(raw)
                .is_ok_and(|bytes| bytes.len() == 32)
        })
}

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
                    "settings.{key} 必须是字符串或字符串数组"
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
            "settings.reserved 必须是 3 字节数组/逗号字符串/base64"
        )),
    }
}

/// Client tunnel addresses from `peerAddress`: one IP/CIDR, or a
/// comma list (dual-stack client). Returned as bare IPs — the
/// server-side peer `allowed_ips` is these as host routes
/// (/32, /128), whatever prefix the stored form carried (a
/// stored /24 is the client's interface prefix, not permission
/// for the peer to source the whole subnet). A hostname here is
/// an explicit error: `peerAddress` is the client address, not
/// a dial endpoint, and rendering it as one would make the
/// server try to dial its own client.
/// `(ip, stored CIDR)` pairs: the bare IP drives the server
/// peer host route, the stored CIDR (bare IPs gain their host
/// prefix) is the client interface `Address` — dual-stack
/// entries each carry their own prefix.
fn wg_client_tunnel_ips(
    settings: &Value,
) -> Result<Vec<(std::net::IpAddr, String)>, String> {
    let Some(raw_items) = wg_string_list(settings, WG_PEER_ADDRESS_KEYS)? else {
        return Ok(Vec::new());
    };
    let mut out: Vec<(std::net::IpAddr, String)> = Vec::new();
    for raw in &raw_items {
        for part in raw.split(',') {
            let part = part.trim().trim_matches(['[', ']']);
            if part.is_empty() {
                continue;
            }
            let ip_part = part.split('/').next().unwrap_or(part).trim();
            let ip: std::net::IpAddr = ip_part.parse().map_err(|_| {
                format!(
                    "WireGuard peerAddress（客户端隧道地址）无效（应为 IP 或 CIDR，如 10.66.66.2 或 10.66.66.2/32，多个逗号分隔；不是拨号主机名）"
                )
            })?;
            let Some(cidr) = normalize_cidr(part) else {
                return Err(format!(
                    "WireGuard peerAddress（客户端隧道地址）无效（应为 IP 或 CIDR，如 10.66.66.2/32）"
                ));
            };
            if !out.iter().any(|(seen, _)| *seen == ip) {
                out.push((ip, cidr));
            }
        }
    }
    Ok(out)
}

/// Decode a WireGuard key/PSK in any accepted base64 spelling
/// to its 32 bytes, for comparing values stored under
/// different aliases/encodings.
fn wg_b64_32_bytes(raw: &str) -> Option<Vec<u8>> {
    let raw = raw.trim();
    [B64_STANDARD, B64_URL_SAFE, B64_STANDARD_NO_PAD, B64_URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| {
            engine
                .decode(raw)
                .ok()
                .filter(|bytes| bytes.len() == 32)
        })
}

/// One WireGuard list field read through *every* alias: each
/// present alias must parse (a garbage `localAddress` hiding
/// behind a valid `address` used to pass validation and then
/// diverge between consumers that read different spellings),
/// and aliases that disagree are an explicit error instead
/// of first-alias-wins. Returns the normalized list (sorted,
/// deduped) or `None` when no alias carries a value.
/// `normalize` maps one stored entry to its canonical form
/// or fails with the field's error message.
fn wg_aliased_list(
    settings: &Value,
    keys: &[&str],
    label: &str,
    normalize: impl Fn(&str) -> Result<String, String>,
) -> Result<Option<Vec<String>>, String> {
    let mut seen: Option<Vec<String>> = None;
    for key in keys {
        let Some(items) = wg_string_list(settings, &[key])? else {
            continue;
        };
        let mut normalized: Vec<String> = Vec::new();
        for item in &items {
            // Entries may themselves be comma lists (the
            // dual-stack peerAddress form).
            for part in item.split(',') {
                let part = part.trim().trim_matches(['[', ']']);
                if part.is_empty() {
                    continue;
                }
                let canon = normalize(part)?;
                if !normalized.contains(&canon) {
                    normalized.push(canon);
                }
            }
        }
        if normalized.is_empty() {
            continue;
        }
        normalized.sort();
        match &seen {
            None => seen = Some(normalized),
            Some(prev) if *prev != normalized => {
                return Err(format!(
                    "WireGuard {label} 的别名字段取值冲突（{}），请只保留一处",
                    keys.join("/")
                ));
            }
            _ => {}
        }
    }
    Ok(seen)
}

/// Collecting WireGuard validation: address/allowedIps/mtu/
/// PSK/each key half/reserved/keepalive/dns/peerPort/
/// peerAddress problems are all named in one pass for the
/// stock precheck; save/render keep the first-error form.
fn validate_wireguard_settings_collect(settings: &Value) -> Vec<String> {
    let mut issues: Vec<String> = Vec::new();
    let mut push = |issues: &mut Vec<String>, e: String| {
        if !issues.contains(&e) {
            issues.push(e);
        }
    };
    if let Err(e) = wg_aliased_list(settings, WG_ADDRESS_KEYS, "address", |addr| {
        normalize_cidr(addr).ok_or_else(|| {
            "WireGuard address 无效（应为 CIDR，如 10.0.0.1/32）".to_string()
        })
    }) { push(&mut issues, e); }
    if let Err(e) = wg_aliased_list(settings, WG_ALLOWED_IPS_KEYS, "allowedIps", |cidr| {
        normalize_cidr(cidr)
            .ok_or_else(|| "WireGuard allowedIps 无效（应为 CIDR）".to_string())
    }) { push(&mut issues, e); }
    match setting_i64(settings, &["mtu"]) {
        Ok(Some(mtu)) if mtu != 0 && !(576..=9000).contains(&mtu) => {
            push(&mut issues, "WireGuard mtu 应在 576-9000 之间".into());
        }
        Ok(_) => {}
        Err(e) => push(&mut issues, e),
    }
    // Every PSK alias must be a valid key and they must all
    // be the *same* key: first-alias-wins let a shadowed
    // garbage/conflicting `psk` ride along to whichever
    // consumer reads that spelling.
    {
        let mut seen: Option<Vec<u8>> = None;
        for key in WG_PSK_KEYS {
            match setting_string(settings, &[key]) {
                Ok(Some(psk)) => {
                    let Some(bytes) = wg_b64_32_bytes(&psk) else {
                        push(
                            &mut issues,
                            "WireGuard preSharedKey 无效（须为 base64 编码的 32 字节密钥）"
                                .into(),
                        );
                        continue;
                    };
                    match &seen {
                        None => seen = Some(bytes),
                        Some(prev) if *prev != bytes => {
                            push(
                                &mut issues,
                                format!(
                                    "WireGuard preSharedKey 的别名字段取值冲突（{}），请只保留一处",
                                    WG_PSK_KEYS.join("/")
                                ),
                            );
                        }
                        _ => {}
                    }
                }
                Ok(None) => {}
                Err(e) => push(&mut issues, e),
            }
        }
    }
    // All four key halves: empty means "ensure generates it",
    // but a present value that is not base64-32 can never start
    // a kernel / handshake, so it errors here instead of at
    // apply time (or worse, rendering into a client conf).
    for key in WG_KEY_FIELDS {
        match setting_string(settings, &[key]) {
            Ok(Some(value)) => {
                if !wg_b64_32(&value) {
                    push(
                        &mut issues,
                        format!(
                            "WireGuard {key} 无效（须为 base64 编码的 32 字节密钥）"
                        ),
                    );
                }
            }
            Ok(None) => {}
            Err(e) => push(&mut issues, e),
        }
    }
    // Private-key aliases must name the same key as the
    // canonical field (ensure heals alias-only rows by copying;
    // a disagreement is a conflict, not first-wins).
    for (canon, alias) in [
        ("privateKey", "private-key"),
        ("peerPrivateKey", "peer-private-key"),
    ] {
        let a = match setting_string(settings, &[canon]) {
            Ok(v) => v,
            Err(e) => {
                push(&mut issues, e);
                None
            }
        };
        let b = match setting_string(settings, &[alias]) {
            Ok(v) => v,
            Err(e) => {
                push(&mut issues, e);
                None
            }
        };
        if let (Some(a), Some(b)) = (a, b) {
            if wg_b64_32_bytes(&a) != wg_b64_32_bytes(&b) {
                push(
                    &mut issues,
                    format!(
                        "WireGuard {canon}/{alias} 别名字段取值冲突，请只保留一处"
                    ),
                );
            }
        }
    }
    if let Err(e) = wg_reserved(settings) { push(&mut issues, e); }
    {
        let mut seen: Option<i64> = None;
        for key in WG_KEEPALIVE_KEYS {
            match setting_i64(settings, &[key]) {
                Ok(Some(keepalive)) => {
                    if !(0..=3600).contains(&keepalive) {
                        push(
                            &mut issues,
                            "WireGuard persistentKeepalive 应在 0-3600 秒之间".into(),
                        );
                    }
                    match seen {
                        None => seen = Some(keepalive),
                        Some(prev) if prev != keepalive => {
                            push(
                                &mut issues,
                                format!(
                                    "WireGuard persistentKeepalive 的别名字段取值冲突（{}），请只保留一处",
                                    WG_KEEPALIVE_KEYS.join("/")
                                ),
                            );
                        }
                        _ => {}
                    }
                }
                Ok(None) => {}
                Err(e) => push(&mut issues, e),
            }
        }
    }
    // Client DNS servers (`settings.dns`, comma list or array of
    // IPs): neither the Xray WireGuard inbound nor the sing-box
    // endpoint has a DNS field, so this is validated and stored
    // for subscription/client rendering, never written inbound.
    match wg_aliased_list(settings, WG_DNS_KEYS, "dns", |server| {
        server
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_string())
            .map_err(|_| {
                "WireGuard dns 无效（应为 DNS 服务器 IP，如 1.1.1.1）".to_string()
            })
    }) {
        Ok(Some(dns)) if dns.len() > 8 => {
            push(&mut issues, "WireGuard dns 条目过多（上限 8）".into());
        }
        Ok(_) => {}
        Err(e) => push(&mut issues, e),
    }
    match setting_i64(settings, &["peerPort"]) {
        Ok(Some(port)) if port != 0 && !(1..=65535).contains(&port) => {
            push(&mut issues, "WireGuard peerPort 无效".into());
        }
        Ok(_) => {}
        Err(e) => push(&mut issues, e),
    }
    // peerAddress is the client tunnel address (see
    // wg_client_tunnel_ips); allowedIps above is likewise the
    // client-side routing list. Neither is a server dial target
    // or the server cryptokey-routing list. Every alias is
    // checked, not just the first wg_client_tunnel_ips reads.
    if let Err(e) = wg_aliased_list(settings, WG_PEER_ADDRESS_KEYS, "peerAddress", |addr| {
        normalize_cidr(addr).ok_or_else(|| {
            "WireGuard peerAddress（客户端隧道地址）无效（应为 IP 或 CIDR，如 10.66.66.2/32）"
                .to_string()
        })
    }) { push(&mut issues, e); }
    if let Err(e) = wg_client_tunnel_ips(settings) { push(&mut issues, e); }
    issues
}

fn validate_wireguard_settings(settings: &Value) -> Result<(), String> {
    match validate_wireguard_settings_collect(settings).into_iter().next() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
/// Canonical WireGuard endpoint/inbound pieces from settings.
///
/// Semantics (matching the frontend labels): `address` is the
/// server tunnel address, `peerAddress` the client tunnel
/// address, `allowedIps` the client-side routing list (kept
/// here only as validated dead weight for subscription
/// rendering — it must never become the server peer's
/// cryptokey-routing list, or a split-tunnel client list such
/// as 10.0.0.0/8 would make the server reject the client's own
/// tunnel source IP). The server peer `allowed_ips` is the
/// client tunnel address as a host route. Defaults when unset:
/// client 10.0.0.2/32 (the share/subscription default), server
/// 10.0.0.1/32 + fd00::1/128; with a client address set but no
/// server address, the server takes the .1 / ::1 of the
/// client's subnet, as the form promises.
pub(crate) struct WgFields {
    /// Server tunnel addresses, rendered on both kernels
    /// (sing-box endpoint `address` / legacy `local_address`,
    /// Xray settings `address`).
    pub(crate) address: Vec<String>,
    pub(crate) mtu: Option<i64>,
    pub(crate) pre_shared_key: Option<String>,
    pub(crate) reserved: Option<Vec<i64>>,
    pub(crate) keepalive: Option<i64>,
    /// Server-side peer cryptokey routing: client tunnel
    /// address(es) as host routes.
    pub(crate) peer_allowed_ips: Vec<String>,
    /// Client interface addresses with their stored prefixes
    /// (bare IPs gain /32 or /128; default 10.0.0.2/32).
    pub(crate) client_address: Vec<String>,
    /// Client-side allowedIps (client conf / subscription).
    pub(crate) client_allowed_ips: Vec<String>,
    pub(crate) dns: Vec<String>,
}

pub(crate) fn wg_fields(settings: &Value) -> Result<WgFields, String> {
    validate_wireguard_settings(settings)?;
    // Normalize to CIDR form (`10.0.0.1` -> `10.0.0.1/32`) so
    // both kernels see the same prefix semantics.
    let normalize_list = |items: Vec<String>| -> Vec<String> {
        items
            .iter()
            .map(|a| normalize_cidr(a).unwrap_or_else(|| a.clone()))
            .collect()
    };
    let client_pairs = wg_client_tunnel_ips(settings)?;
    let client_ips: Vec<std::net::IpAddr> =
        client_pairs.iter().map(|(ip, _)| *ip).collect();
    let peer_allowed_ips: Vec<String> = if client_ips.is_empty() {
        vec!["10.0.0.2/32".into()]
    } else {
        client_ips
            .iter()
            .map(|ip| match ip {
                std::net::IpAddr::V4(_) => format!("{ip}/32"),
                std::net::IpAddr::V6(_) => format!("{ip}/128"),
            })
            .collect()
    };
    let client_address: Vec<String> = if client_pairs.is_empty() {
        vec!["10.0.0.2/32".into()]
    } else {
        client_pairs.iter().map(|(_, cidr)| cidr.clone()).collect()
    };
    let stored_address =
        wg_string_list(settings, WG_ADDRESS_KEYS)?.map(|items| normalize_list(items));
    let address = match &stored_address {
        Some(items) => items.clone(),
        None if !client_ips.is_empty() => {
            // Server = .1 / ::1 of the client's subnet.
            let mut derived: Vec<String> = Vec::new();
            for ip in &client_ips {
                let server = match ip {
                    std::net::IpAddr::V4(v4) => {
                        let mut octets = v4.octets();
                        if octets[3] == 1 {
                            return Err(format!(
                                "WireGuard peerAddress（客户端隧道地址）与服务端派生地址冲突（服务端取同网段 .1），请把客户端地址改为 .2 或填写 settings.address"
                            ));
                        }
                        octets[3] = 1;
                        format!("{}/32", std::net::Ipv4Addr::from(octets))
                    }
                    std::net::IpAddr::V6(v6) => {
                        let mut segments = v6.segments();
                        if segments[7] == 1 {
                            return Err(format!(
                                "WireGuard peerAddress（客户端隧道地址）与服务端派生地址冲突（服务端取同网段 ::1），请把客户端地址改为 ::2 或填写 settings.address"
                            ));
                        }
                        segments[7] = 1;
                        format!("{}/128", std::net::Ipv6Addr::from(segments))
                    }
                };
                if !derived.contains(&server) {
                    derived.push(server);
                }
            }
            derived
        }
        None => vec!["10.0.0.1/32".into(), "fd00::1/128".into()],
    };
    // Server and client tunnel addresses must not collide, or
    // the peer's own source address is also the interface
    // address and cryptokey routing can never deliver to it.
    for server in &address {
        if let Some(server_ip) = server
            .split('/')
            .next()
            .and_then(|t| t.trim().parse::<std::net::IpAddr>().ok())
        {
            if client_ips.contains(&server_ip) {
                return Err(format!(
                    "WireGuard 服务端隧道地址 {server} 与客户端隧道地址 peerAddress 相同，请错开（如服务端 .1、客户端 .2）"
                ));
            }
        }
    }
    Ok(WgFields {
        address,
        mtu: setting_i64(settings, &["mtu"])?.filter(|v| *v > 0),
        pre_shared_key: setting_string(settings, WG_PSK_KEYS)?,
        reserved: wg_reserved(settings)?,
        keepalive: setting_i64(settings, WG_KEEPALIVE_KEYS)?.filter(|v| *v > 0),
        peer_allowed_ips,
        client_address,
        client_allowed_ips: normalize_list(
            wg_string_list(settings, WG_ALLOWED_IPS_KEYS)?
                .unwrap_or_else(|| vec!["0.0.0.0/0".into(), "::/0".into()]),
        ),
        dns: wg_string_list(settings, WG_DNS_KEYS)?.unwrap_or_default(),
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
            "Reality shortId 无效（须为偶数长度、至多 16 位的十六进制）"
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
    let version = shadowtls_version_alias(security)
        .and_then(|r| r.ok())
        .filter(|v| (1..=3).contains(v))
        .unwrap_or(3);
    let host = sec_str(security, SHADOWTLS_HANDSHAKE_HOST_KEYS).trim();
    let host = if !host.is_empty() {
        host.to_string()
    } else {
        let sni_owned = resolve_sni(security);
        let sni = sni_owned.trim();
        if sni.is_empty() {
            "www.microsoft.com".to_string()
        } else {
            sni.to_string()
        }
    };
    let port = aliased_i64(security, SHADOWTLS_HANDSHAKE_PORT_KEYS, "shadowTlsHandshakePort")
        .ok()
        .flatten()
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
    // vless/vmess/tuic UUID and trojan/hysteria2/tuic/anytls/
    // socks/http username/password in settings are dead fields
    // on a local inbound: the rendered users are always the
    // per-subscription/admin credentials (clients_for), never
    // the settings credential. Minting one here only created a
    // stored secret that looks like the login credential but
    // authenticates nobody, so ensure no longer generates
    // them. A stored value (stock row / import shape) is left
    // untouched — clearing it is the operator's edit, not a
    // silent rewrite.
    // Only Snell (shared PSK) and Shadowsocks (server PSK,
    // below) render their settings password on a local inbound.
    if proto == "snell" {
        let malformed = settings
            .get("password")
            .is_some_and(|v| !v.is_null() && !v.is_string());
        let missing = !malformed
            && settings
                .get("password")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().is_empty())
                .unwrap_or(true);
        if missing {
            // Snell PSK may live only under the `psk` alias
            // (render/precheck read it): heal by copying it to
            // the canonical key, never by generating a fresh
            // password that silently re-keys the inbound and
            // breaks every issued client. A non-string alias is
            // left for validation to reject, not overwritten.
            let alias = if proto == "snell" {
                settings
                    .get("psk")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            } else {
                None
            };
            let malformed_alias = proto == "snell"
                && settings
                    .get("psk")
                    .is_some_and(|v| !v.is_null() && !v.is_string());
            if let Some(psk) = alias {
                settings["password"] = json!(psk);
                changed = true;
            } else if !malformed_alias {
                settings["password"] = json!(Uuid::new_v4().simple().to_string());
                changed = true;
            }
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
        // Heal alias-only private keys to the canonical key
        // instead of generating a fresh pair over a stored
        // `private-key` (which silently re-keys the tunnel).
        // Non-string/conflicting aliases are left for validation.
        for (canon, alias) in [
            ("privateKey", "private-key"),
            ("peerPrivateKey", "peer-private-key"),
        ] {
            let canon_empty = settings
                .get(canon)
                .and_then(|v| v.as_str())
                .map(|v| v.trim().is_empty())
                .unwrap_or(true);
            let canon_malformed = settings
                .get(canon)
                .is_some_and(|v| !v.is_null() && !v.is_string());
            if canon_empty && !canon_malformed {
                if let Some(alias_val) = settings
                    .get(alias)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(ToString::to_string)
                {
                    settings[canon] = json!(alias_val);
                    changed = true;
                }
            }
        }
        let cur_priv = settings
            .get("privateKey")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let priv_malformed = settings
            .get("privateKey")
            .is_some_and(|v| !v.is_null() && !v.is_string());
        if cur_priv.is_empty() && !priv_malformed {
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
        let peer_priv_malformed = settings
            .get("peerPrivateKey")
            .is_some_and(|v| !v.is_null() && !v.is_string());
        if cur_peer_priv.is_empty() && !peer_priv_malformed {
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
    // Legacy TLS row with a cert/key pair but no certMode: that
    // shape is file mode; store it explicitly so every layer
    // (form, share, render) reads the same mode. Empty certMode
    // without the pair is rejected by validate_inbound_combo,
    // never defaulted to self-signed here.
    if sec_type == "tls"
        && sec_str(security, &["certMode", "cert-mode"]).trim().is_empty()
        && !sec_str(security, &["certFile", "certPath"]).trim().is_empty()
        && !sec_str(security, &["keyFile", "keyPath"]).trim().is_empty()
    {
        security["certMode"] = json!("file");
        changed = true;
    }
    if sec_type == "reality" {
        // A present-but-malformed privateKey/shortIds (non-string,
        // non-array, non-string items) must survive ensure untouched
        // so validate_inbound_combo can reject it; filling from the
        // existing row here would silently keep the old key pair
        // while the admin believes they saved a new one.
        let priv_malformed = ["realityPrivateKey", "privateKey"].iter().any(|k| {
            matches!(security.get(*k), Some(v) if !v.is_null() && !v.is_string())
        }) || aliased_string(
            security,
            &["realityPrivateKey", "privateKey"],
            "security.realityPrivateKey",
            |v| v.to_string(),
        )
        .is_err();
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
            || !reality_short_ids(security).is_empty();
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
        match shadowtls_password(security) {
            Ok(Some(pwd)) => {
                // Heal alias-only storage to the canonical key
                // so canonical-only consumers see the same
                // password; never generate over a stored alias.
                if security.get("shadowTlsPassword").and_then(|v| v.as_str())
                    != Some(pwd.as_str())
                {
                    security["shadowTlsPassword"] = json!(pwd);
                    changed = true;
                }
            }
            Ok(None) => {
                let existing_pwd = existing_security
                    .and_then(|e| shadowtls_password(e).ok().flatten())
                    .unwrap_or_default();
                let pwd = if existing_pwd.is_empty() {
                    Uuid::new_v4().simple().to_string()
                } else {
                    existing_pwd
                };
                security["shadowTlsPassword"] = json!(pwd);
                changed = true;
            }
            // Conflicting/non-string aliases: leave untouched
            // for validation to reject, never re-key silently.
            Err(_) => {}
        }
        // Heal wrapper-option aliases to the canonical
        // shadowTls* spellings, same as the password above.
        // Malformed/conflicting aliases stay untouched for
        // validation to reject.
        if let Ok(wrapper) = shadowtls_wrapper_options(security) {
            if let Some(strict) = wrapper.strict {
                if security.get("shadowTlsStrictMode").and_then(|v| v.as_bool())
                    != Some(strict)
                {
                    security["shadowTlsStrictMode"] = json!(strict);
                    changed = true;
                }
            }
            if let Some(wildcard) = &wrapper.wildcard {
                if security.get("shadowTlsWildcardSni").and_then(|v| v.as_str())
                    != Some(wildcard.as_str())
                {
                    security["shadowTlsWildcardSni"] = json!(wildcard);
                    changed = true;
                }
            }
            if let Some(map) = &wrapper.handshake_for {
                if security.get("shadowTlsHandshakeForServerName") != Some(map) {
                    security["shadowTlsHandshakeForServerName"] = map.clone();
                    changed = true;
                }
            }
        }
    } else if sec_type == "tls"
        && sec_str(security, &["certMode", "cert-mode"]).eq_ignore_ascii_case("self")
    {
        // Self-signed TLS certificate: generate once per (inbound, SNI)
        // and reuse across edits so clients' pinned `certFingerprint`
        // stays stable unless the admin changes SNI or rotates credentials.
        let sni = resolve_sni(security).trim().to_string();
        let existing_cert = security
            .get("selfCertPem")
            .and_then(|v| v.as_str())
            .filter(|s| s.contains("BEGIN CERTIFICATE"))
            .map(str::to_string)
            .or_else(|| {
                existing_security
                    .and_then(|e| e.get("selfCertPem"))
                    .and_then(|v| v.as_str())
                    .filter(|s| s.contains("BEGIN CERTIFICATE"))
                    .map(str::to_string)
            });
        let existing_key = security
            .get("selfKeyPem")
            .and_then(|v| v.as_str())
            .filter(|s| s.contains("BEGIN PRIVATE KEY"))
            .map(str::to_string)
            .or_else(|| {
                existing_security
                    .and_then(|e| e.get("selfKeyPem"))
                    .and_then(|v| v.as_str())
                    .filter(|s| s.contains("BEGIN PRIVATE KEY"))
                    .map(str::to_string)
            });
        let existing_sni = security
            .get("selfCertSni")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                existing_security
                    .and_then(|e| e.get("selfCertSni"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let prev_auto_fp = existing_security
            .and_then(|e| e.get("selfCertSha256"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        if let (Some(cert_pem), Some(key_pem)) = (existing_cert, existing_key) {
            if existing_sni.eq_ignore_ascii_case(&sni) {
                let sha = crate::kernel::self_cert::cert_pem_sha256_hex(&cert_pem)
                    .unwrap_or_default();
                if security.get("selfCertPem").and_then(|v| v.as_str()) != Some(cert_pem.as_str()) {
                    security["selfCertPem"] = json!(cert_pem);
                    changed = true;
                }
                if security.get("selfKeyPem").and_then(|v| v.as_str()) != Some(key_pem.as_str()) {
                    security["selfKeyPem"] = json!(key_pem);
                    changed = true;
                }
                if security.get("selfCertSni").and_then(|v| v.as_str()) != Some(sni.as_str()) {
                    security["selfCertSni"] = json!(sni);
                    changed = true;
                }
                if !sha.is_empty() {
                    if security.get("selfCertSha256").and_then(|v| v.as_str())
                        != Some(sha.as_str())
                    {
                        security["selfCertSha256"] = json!(&sha);
                        changed = true;
                    }
                    let cur_fp = sec_str(security, &["certFingerprint", "pinSHA256"]);
                    if cur_fp.is_empty() {
                        security["certFingerprint"] = json!(&sha);
                        changed = true;
                    }
                }
            } else {
                let generated = crate::kernel::self_cert::generate_self_signed_tls_cert(&sni);
                let cur_fp = sec_str(security, &["certFingerprint", "pinSHA256"]).to_string();
                security["selfCertPem"] = json!(generated.cert_pem);
                security["selfKeyPem"] = json!(generated.key_pem);
                security["selfCertSni"] = json!(sni);
                security["selfCertSha256"] = json!(&generated.sha256_hex);
                if cur_fp.is_empty() || cur_fp.eq_ignore_ascii_case(&prev_auto_fp) {
                    security["certFingerprint"] = json!(&generated.sha256_hex);
                }
                changed = true;
            }
        } else {
            let generated = crate::kernel::self_cert::generate_self_signed_tls_cert(&sni);
            let cur_fp = sec_str(security, &["certFingerprint", "pinSHA256"]).to_string();
            security["selfCertPem"] = json!(generated.cert_pem);
            security["selfKeyPem"] = json!(generated.key_pem);
            security["selfCertSni"] = json!(sni);
            security["selfCertSha256"] = json!(&generated.sha256_hex);
            if cur_fp.is_empty() || cur_fp.eq_ignore_ascii_case(&prev_auto_fp) {
                security["certFingerprint"] = json!(&generated.sha256_hex);
            }
            changed = true;
        }
    } else if let Some(obj) = security.as_object_mut() {
        // Leaving certMode=self: clean up stored self-signed cert material.
        let prev_auto_fp = obj
            .remove("selfCertSha256")
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        let removed = obj.remove("selfCertPem").is_some()
            | obj.remove("selfKeyPem").is_some()
            | obj.remove("selfCertSni").is_some();
        if !prev_auto_fp.is_empty() {
            if obj
                .get("certFingerprint")
                .and_then(|v| v.as_str())
                .is_some_and(|fp| fp.eq_ignore_ascii_case(&prev_auto_fp))
            {
                obj.remove("certFingerprint");
            }
            changed = true;
        }
        if removed {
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

/// Lazy-mint the admin/global client credential, confirmed
/// persisted. A write failure must be an error: handing back an
/// unpersisted pair means the next render/share mints a
/// different one, so the kernel and the distributed config
/// silently disagree while every sync reports success.
pub fn ensure_client_credential_result(
    conn: &Connection,
    prefix: &str,
) -> Result<ClientCred> {
    let uuid_key = format!("{prefix}_client_uuid");
    let pwd_key = format!("{prefix}_client_password");
    let mut mint = |key: &str, value: String| -> Result<String> {
        match get_config_value(conn, key).filter(|v| !v.trim().is_empty()) {
            Some(v) => Ok(v),
            None => {
                set_config_value(conn, key, &value).map_err(|e| {
                    anyhow!("{prefix} 客户端凭据落库失败（{key}）: {e}")
                })?;
                if get_config_value(conn, key).as_deref() != Some(value.as_str()) {
                    return Err(anyhow!(
                        "{prefix} 客户端凭据写后校验失败（{key} 未确认落库）"
                    ));
                }
                Ok(value)
            }
        }
    };
    let uuid = mint(&uuid_key, Uuid::new_v4().to_string())?;
    let password = mint(&pwd_key, Uuid::new_v4().simple().to_string())?;
    Ok(ClientCred {
        subscription_id: if prefix == "admin" { 0 } else { -1 },
        uuid,
        password,
    })
}

fn ensure_client_credential(conn: &Connection, prefix: &str) -> ClientCred {
    // Infallible wrapper for read paths that cannot report an
    // error; render/share entry points call the _result form
    // first so a persistence failure is never a silent success.
    match ensure_client_credential_result(conn, prefix) {
        Ok(cred) => cred,
        Err(err) => {
            tracing::warn!(%err, prefix, "client credential persistence failed");
            ClientCred {
                subscription_id: if prefix == "admin" { 0 } else { -1 },
                uuid: String::new(),
                password: String::new(),
            }
        }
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
    // The stats API is a TCP listener: only TCP claims block
    // it. A UDP port-hopping range or a QUIC inbound on the
    // same number does not collide, and neither do disabled
    // inbounds/forwards/muxes (they do not listen). Occupancy
    // read failures and malformed stored JSON propagate:
    // allocating against an unread layout can hand out a
    // colliding stats port and still report sync success.
    let table_columns = |table: &str| -> Vec<String> {
        let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})")) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
            return Vec::new();
        };
        rows.flatten().collect()
    };
    let mut used: HashSet<i64> = HashSet::new();
    let mut tcp_ranges: Vec<(i64, i64)> = Vec::new();
    {
        // Minimal test DBs may lack the enabled/source columns;
        // the real schema always has them, and there only
        // enabled local inbounds listen on the node.
        let cols = table_columns("node_inbound");
        let mut filters = String::new();
        if cols.iter().any(|c| c == "enabled") {
            filters.push_str(" AND enabled = 1");
        }
        if cols.iter().any(|c| c == "source_id") {
            filters.push_str(" AND source_id = 0");
        }
        if cols.iter().any(|c| c == "external") {
            filters.push_str(" AND COALESCE(external, 0) = 0");
        }
        let id_expr = if cols.iter().any(|c| c == "id") { "id" } else { "0" };
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {id_expr}, protocol, port, mux_port, transport, settings, extra \
                 FROM node_inbound WHERE node_id = ?1{filters}"
            ))
            .map_err(|e| anyhow!("stats 端口分配读取入站端口失败: {e}"))?;
        let rows = stmt
            .query_map(params![node_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| anyhow!("stats 端口分配读取入站端口失败: {e}"))?;
        for row in rows {
            let (ib_id, protocol, port, mux_port, transport, settings, extra) =
                row.map_err(|e| anyhow!("stats 端口分配读取入站端口失败: {e}"))?;
            let parse_obj = |label: &str, raw: &str| -> Result<Value> {
                match serde_json::from_str::<Value>(raw) {
                    Ok(v @ Value::Object(_)) => Ok(v),
                    _ => Err(anyhow!(
                        "stats 端口分配读取入站 {ib_id} {label} 失败：不是合法的 JSON 对象（存量数据损坏），拒绝在未知占用下分配 stats 端口"
                    )),
                }
            };
            let transport_v = parse_obj("transport", &transport)?;
            let settings_v = parse_obj("settings", &settings)?;
            // extra may be string-encoded (normalize_extra's
            // forms); anything else malformed propagates too.
            let extra_v = match serde_json::from_str::<Value>(&extra) {
                Ok(v @ Value::Object(_)) => v,
                Ok(Value::String(t))
                    if t.trim().is_empty()
                        || serde_json::from_str::<Value>(t.trim())
                            .is_ok_and(|v| v.is_object()) =>
                {
                    normalize_extra(&Value::String(t))
                }
                _ => {
                    return Err(anyhow!(
                        "stats 端口分配读取入站 {ib_id} extra 失败：不是合法的 JSON 对象（存量数据损坏），拒绝在未知占用下分配 stats 端口"
                    ));
                }
            };
            let occupancy = inbound_port_occupancy(
                &protocol,
                port,
                mux_port,
                &transport_v,
                &settings_v,
                &extra_v,
            )
            .map_err(|e| anyhow!("stats 端口分配读取入站端口范围失败: {e}"))?;
            for occ in occupancy {
                if !occ.tcp {
                    continue;
                }
                if occ.from == occ.to {
                    used.insert(occ.from as i64);
                } else {
                    tcp_ranges.push((occ.from as i64, occ.to as i64));
                }
            }
        }
    }
    // Enabled forwards (nft DNAT, TCP+UDP) and enabled SNI mux
    // listeners (TCP) claim their port; disabled ones do not.
    {
        let fwd_cols = table_columns("forward");
        let fp_cols = table_columns("forward_port");
        if !fp_cols.is_empty() {
            let query = if fwd_cols.iter().any(|c| c == "status")
                && fp_cols.iter().any(|c| c == "forward_id")
            {
                "SELECT fp.port FROM forward_port fp \
                 JOIN forward f ON f.id = fp.forward_id \
                 WHERE fp.node_id = ?1 AND f.status = 1"
            } else {
                "SELECT port FROM forward_port WHERE node_id = ?1"
            };
            let mut stmt = conn
                .prepare(query)
                .map_err(|e| anyhow!("stats 端口分配读取占用端口失败: {e}"))?;
            let rows = stmt
                .query_map(params![node_id], |r| r.get::<_, i64>(0))
                .map_err(|e| anyhow!("stats 端口分配读取占用端口失败: {e}"))?;
            for row in rows {
                used.insert(
                    row.map_err(|e| anyhow!("stats 端口分配读取占用端口失败: {e}"))?,
                );
            }
        }
        let mux_cols = table_columns("node_port_mux");
        if !mux_cols.is_empty() {
            let enabled_filter = if mux_cols.iter().any(|c| c == "enabled") {
                " AND enabled = 1"
            } else {
                ""
            };
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT port FROM node_port_mux WHERE node_id = ?1{enabled_filter}"
                ))
                .map_err(|e| anyhow!("stats 端口分配读取占用端口失败: {e}"))?;
            let rows = stmt
                .query_map(params![node_id], |r| r.get::<_, i64>(0))
                .map_err(|e| anyhow!("stats 端口分配读取占用端口失败: {e}"))?;
            for row in rows {
                used.insert(
                    row.map_err(|e| anyhow!("stats 端口分配读取占用端口失败: {e}"))?,
                );
            }
        }
    }
    let parity = if kernel_type == "singbox" { 1 } else { 0 };
    let mut port = STATS_PORT_RANGE_START + parity;
    while port < STATS_PORT_RANGE_END {
        let p = port as i64;
        if !used.contains(&p) && !tcp_ranges.iter().any(|(from, to)| p >= *from && p <= *to) {
            return Ok(port);
        }
        port += 2;
    }
    Err(anyhow!(
        "节点 {node_id} 的 stats API 端口段 {}-{} 中{}端口已被启用入站/转发/端口复用的 TCP 占用占满，无法计量，拒绝下发以免限额失效",
        STATS_PORT_RANGE_START,
        STATS_PORT_RANGE_END - 1,
        if parity == 1 { "奇数（sing-box）" } else { "偶数（xray）" },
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

/// Collecting split-rule parse for the stock precheck: every
/// bad rule is named (with its 1-based index, so two identical
/// errors on different rules count twice instead of deduping
/// into one), and the parseable rules still come back for the
/// matcher deep-check. Render keeps the first-error form.
fn parse_split_rules_collect(
    ib_id: i64,
    raw: &Value,
) -> (Vec<SplitRule>, Vec<String>) {
    let arr = match raw {
        Value::Null => return (Vec::new(), Vec::new()),
        Value::Array(a) => a,
        _ => {
            return (
                Vec::new(),
                vec![format!("入站 {ib_id} split_rules 不是数组，无法渲染分流")],
            )
        }
    };
    let mut out = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for (idx, r) in arr.iter().enumerate() {
        let nth = idx + 1;
        if !r.is_object() {
            errors.push(format!(
                "入站 {ib_id} 第 {nth} 条分流规则不是对象（当前类型为 {}）",
                value_type_name(r)
            ));
            continue;
        }
        let mut rule_errors: Vec<String> = Vec::new();
        let outbound_id = match r.get("outboundId") {
            None | Some(Value::Null) => 0,
            Some(Value::Number(n)) => match n.as_i64() {
                Some(v) => v,
                None => {
                    rule_errors.push(format!(
                        "入站 {ib_id} 第 {nth} 条分流规则 outboundId 必须是整数"
                    ));
                    0
                }
            },
            Some(Value::String(t)) => {
                let t = t.trim();
                if t.is_empty() {
                    0
                } else {
                    match t.parse::<i64>() {
                        Ok(v) => v,
                        Err(_) => {
                            rule_errors.push(format!(
                                "入站 {ib_id} 第 {nth} 条分流规则 outboundId 必须是整数"
                            ));
                            0
                        }
                    }
                }
            }
            Some(_) => {
                rule_errors.push(format!(
                    "入站 {ib_id} 第 {nth} 条分流规则 outboundId 必须是整数"
                ));
                0
            }
        };
        let action = match r.get("action") {
            None | Some(Value::Null) => {
                if outbound_id > 0 {
                    "proxy".to_string()
                } else {
                    "direct".to_string()
                }
            }
            Some(Value::String(a)) => a.trim().to_ascii_lowercase(),
            Some(_) => {
                rule_errors.push(format!(
                    "入站 {ib_id} 第 {nth} 条分流规则 action 必须是字符串（direct/block/proxy）"
                ));
                String::new()
            }
        };
        if !action.is_empty() && !matches!(action.as_str(), "direct" | "block" | "proxy") {
            rule_errors.push(format!(
                "入站 {ib_id} 第 {nth} 条分流规则 action 不合法（应为 direct/block/proxy）"
            ));
        }
        if action == "proxy" && outbound_id <= 0 {
            rule_errors.push(format!(
                "入站 {ib_id} 第 {nth} 条分流规则 action=proxy 但未选择目标入站 (outboundId)"
            ));
        }
        let mut lists: [Vec<String>; 3] = Default::default();
        for (slot, key) in ["categories", "domains", "ips"].iter().enumerate() {
            match split_str_list(ib_id, r, key) {
                Ok(v) => lists[slot] = v,
                Err(e) => rule_errors.push(format!(
                    "入站 {ib_id} 第 {nth} 条分流规则{}",
                    e.to_string()
                        .strip_prefix(&format!("入站 {ib_id} 分流规则"))
                        .unwrap_or("")
                )),
            }
        }
        let [categories, domains, ips] = lists;
        let rule = SplitRule {
            categories,
            domains,
            ips,
            action,
            outbound_id,
        };
        if rule.categories.is_empty() && rule.domains.is_empty() && rule.ips.is_empty() {
            // An empty direct rule is a no-op the UI can leave behind;
            // an empty block/proxy rule would silently not do what it
            // says, so refuse it.
            if rule.action == "direct" && rule_errors.is_empty() {
                continue;
            }
            if matches!(rule.action.as_str(), "block" | "proxy") {
                rule_errors.push(format!(
                    "入站 {ib_id} 第 {nth} 条分流规则 action={} 但没有 categories/domains/ips 匹配条件",
                    rule.action
                ));
            }
        }
        if rule_errors.is_empty() {
            out.push(rule);
        } else {
            errors.extend(rule_errors);
        }
    }
    (out, errors)
}

fn parse_split_rules(ib_id: i64, raw: &Value) -> Result<Vec<SplitRule>> {
    let (rules, errors) = parse_split_rules_collect(ib_id, raw);
    match errors.into_iter().next() {
        Some(e) => Err(anyhow!(e)),
        None => Ok(rules),
    }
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
            return Err(anyhow!("入站 {ib_id} 分流规则域名不合法"));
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
                anyhow!("入站 {ib_id} 分流规则 IP/CIDR 不合法")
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

/// Chain targets relayed UDP must be route-rejected for, even
/// when the source inbound allows UDP:
/// - `udp=false` targets whose outbound has no network /
///   packet-encoding field to express it (sing-box
///   anytls/tuic/naive, Xray trojan/shadowsocks/socks);
/// - a Shadowsocks target behind a stream transport
///   (ws/grpc/xhttp/httpupgrade, the imported SS-over-stream
///   shape): the hop is a TCP stream with no UDP relay
///   channel, whatever `settings.udp` claims — UDP sent into
///   it would fail inside the kernel or leak past the chain,
///   so the route rejects it and TCP still chains.
fn chain_target_needs_udp_route_reject(
    kernel_type: &str,
    chain: &ChainCtx,
    target_id: i64,
) -> bool {
    let Some(t) = chain.targets.get(&target_id) else {
        return false;
    };
    let proto = t.protocol.trim().to_ascii_lowercase();
    if proto == "shadowsocks" {
        let net = normalize_net(
            t.transport
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp"),
        );
        if !matches!(net.as_str(), "tcp" | "") {
            return true;
        }
    }
    if setting_bool_or(&t.settings, "udp", true) {
        return false;
    }
    matches!(
        (kernel_type, proto.as_str()),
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
    // sing-box shadowsocks/socks outbounds have no `tls` field:
    // a TLS/Reality-wrapped SS/socks target (imported shape)
    // cannot be expressed from a sing-box source. Writing the
    // tls block anyway makes sing-box refuse the whole config;
    // dropping it would dial plaintext into a TLS port. Error
    // explicitly (xray sources express it via streamSettings).
    if kernel_type == "singbox"
        && matches!(proto.as_str(), "shadowsocks" | "socks")
        && matches!(sec.as_str(), "tls" | "reality")
    {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {target_id}（{}）协议 {proto} 启用了 security={sec}，sing-box 的 {proto} 出站没有 tls 字段无法表达该 TLS 层，请改用 xray 源内核链式连接或改选无 TLS 目标",
            t.name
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
    // Wrapper layers a plain client outbound cannot express:
    // restls/jls (security.restls/jls), ECH (security.ech*) and
    // the trojan-go SS layer (settings.ssOpts). Subscription
    // rendering skips/formats-around these; a chain hop that
    // silently dropped the wrapper would dial the bare protocol
    // into a wrapped port (or leak the inner SNI for ECH).
    let wrapper_present = |obj: &Value, keys: &[&str]| -> bool {
        keys.iter().any(|k| match obj.get(*k) {
            None | Some(Value::Null) => false,
            Some(Value::Object(map)) => {
                !map.is_empty()
                    && setting_bool(&Value::Object(map.clone()), "enabled")
                        .ok()
                        .flatten()
                        != Some(false)
            }
            Some(Value::String(t)) => !t.trim().is_empty(),
            Some(Value::Bool(b)) => *b,
            Some(_) => true,
        })
    };
    for (keys, label) in [
        (&["restls"][..], "restls"),
        (&["jls"][..], "jls"),
        (&["ech", "echOpts", "ech-opts"][..], "ECH"),
    ] {
        if wrapper_present(&t.security, keys) {
            return Err(anyhow!(
                "入站 {src_id} 链式代理目标入站 {target_id}（{}）启用了 {label} 包装层，链式出站无法表达该层，拒绝静默丢弃后直连；请改选无 {label} 的目标",
                t.name
            ));
        }
    }
    if proto == "trojan" && wrapper_present(&t.settings, &["ssOpts", "ss-opts"]) {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {target_id}（{}）启用了 trojan ss-opts（SS 层），链式出站无法表达该层，拒绝静默丢弃后直连；请改选无 ss-opts 的目标",
            t.name
        ));
    }
    // Reality is a TCP/TLS-layer handshake: QUIC/Naive targets
    // (hysteria2/tuic/naive) have no Reality form in either
    // kernel's outbound, so a stored security=reality on them
    // cannot be dialed as configured.
    if sec == "reality" && matches!(proto.as_str(), "hysteria2" | "tuic" | "naive") {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {target_id}（{}）协议 {proto} 不支持 Reality（QUIC/Naive 无 Reality 形态），链式出站无法表达，请将目标改用 TLS 或改选目标",
            t.name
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
    target_endpoint_mode(src_id, src_node_id, t, false)
}

/// `dry_run` (stock precheck): hostname targets get static
/// checks only — syntax, IP-literal SSRF tiers, and the
/// well-known local/metadata names — with no DNS resolution,
/// so the precheck never does network I/O and a name that
/// merely does not resolve *from the panel right now* is not
/// reported. Render still resolves, validates every answer
/// and pins imported targets at sync time.
fn target_endpoint_mode(
    src_id: i64,
    src_node_id: i64,
    t: &ChainTarget,
    dry_run: bool,
) -> Result<ChainEndpoint> {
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
    if dry_run {
        let lower = bare.trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost"
            || lower.ends_with(".localhost")
            || lower == "metadata.google.internal"
        {
            return Err(reject("为本机/元数据主机名，永远禁止"));
        }
        return Ok(ChainEndpoint { dial: host.clone(), name: host, port });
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
    // Same alias/form口径 as share.rs `node_insecure` and the
    // save-time validator: bool, 0/1 and string spellings under
    // any alias (garbage/conflicts are rejected at save; here a
    // parseable true still wins so a legacy row keeps working).
    let flag = setting_bool_alias(&t.security, INSECURE_KEYS, "security.insecure")
        .ok()
        .flatten()
        .unwrap_or_else(|| {
            INSECURE_KEYS.iter().any(|k| {
                setting_bool(&t.security, k).ok().flatten() == Some(true)
            })
        });
    flag
        || ["certMode", "cert-mode"].iter().any(|k| {
            t.security
                .get(*k)
                .and_then(|v| v.as_str())
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("self"))
        })
}

/// SIP003 plugin name carried by an SS settings object, if any:
/// `plugin` / `pluginRaw` (string, possibly `name;opts...`) or the
/// `obfs` alias (string mode or `{type: ...}` object). Returns the
/// normalized plugin name; an empty/whitespace value is no plugin.
fn ss_settings_plugin_name(settings: &Value) -> Option<String> {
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
        if let Some(raw) = settings.get(key).and_then(|v| v.as_str()) {
            if let Some(name) = name_of(raw) {
                return Some(name);
            }
        }
    }
    match settings.get("obfs") {
        Some(Value::String(raw)) => name_of(raw),
        Some(Value::Object(obj)) => obj
            .get("type")
            .and_then(|v| v.as_str())
            .and_then(name_of),
        Some(Value::Bool(true)) => Some("obfs".to_string()),
        _ => None,
    }
}

fn ss_target_plugin(t: &ChainTarget) -> Option<String> {
    ss_settings_plugin_name(&t.settings)
}

/// Local Shadowsocks inbound plugin gate, same口径 as the chain
/// target check (`validate_chain_target`): neither kernel's SS
/// inbound renderer expresses a SIP003 plugin layer, so a stored
/// plugin/pluginRaw/obfs/pluginOpts would be silently ignored by
/// the server while subscription rendering hands clients the
/// plugin form — the hop then speaks plain SS to a plugin port
/// (or vice versa). The one expressible form is ShadowTLS, and
/// only when it is also the configured security (the sing-box
/// wrapper detour). Returns the rejection reason, if any.
fn ss_local_plugin_issue(settings: &Value, sec: &str) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    for key in ["plugin", "pluginRaw"] {
        match settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(raw)) => {
                let name = raw
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
            Some(_) => {
                return Some(format!("settings.{key} 必须是字符串（SIP003 插件名）"));
            }
        }
    }
    match settings.get("obfs") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(Value::String(raw)) => {
            let name = raw.trim().to_ascii_lowercase();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
        Some(Value::Bool(true)) => {
            if !names.contains(&"obfs".to_string()) {
                names.push("obfs".to_string());
            }
        }
        // An obfs object on a non-Hysteria2 row is already
        // rejected by validate_inbound_settings; other shapes
        // are named here instead of riding along silently.
        Some(Value::Object(_)) => {}
        Some(_) => {
            return Some(
                "settings.obfs 必须是字符串（simple-obfs 模式）或布尔值".to_string(),
            );
        }
    }
    let mut opts_present = false;
    for key in ["pluginOpts", "plugin-opts"] {
        match settings.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Object(map)) => {
                if !map.is_empty() {
                    opts_present = true;
                }
            }
            Some(_) => {
                return Some(format!("settings.{key} 必须是对象（插件参数）"));
            }
        }
    }
    if let Some(name) = names
        .iter()
        .find(|n| !matches!(n.as_str(), "shadowtls" | "shadow-tls"))
    {
        return Some(format!(
            "Shadowsocks 启用了 plugin/obfs（{name}），本地入站渲染无法表达该插件层，拒绝静默忽略后以裸 SS 下发；请清空 plugin/pluginRaw/obfs/pluginOpts，或将 ShadowTLS 配置为 security=shadowtls（sing-box 内核）"
        ));
    }
    if (!names.is_empty() || opts_present) && sec != "shadowtls" {
        return Some(
            "Shadowsocks 的 plugin/pluginOpts 为 ShadowTLS 形态，但 security 不是 shadowtls，本地入站不会渲染 ShadowTLS 包装层而订阅会下发插件形态；请将 security 改为 shadowtls（sing-box 内核）或清空 plugin/pluginRaw/pluginOpts"
                .to_string(),
        );
    }
    None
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

/// Every spelling of the Reality X25519MLKEM768 toggle a stored
/// row may carry (canonical, mihomo kebab, the all-caps MLKEM
/// form importers write, sing-box snake) — the same table
/// share.rs `SUPPORT_X25519_MLKEM768_KEYS` reads. The chain
/// renderer used to read only three of the four with a
/// default of false, so an absent toggle (subscription
/// default: on), a `"true"` string, or the MLKEM spelling all
/// silently rendered as off, and garbage/conflicting aliases
/// were folded to off instead of named.
const SUPPORT_X25519_MLKEM768_KEYS: &[&str] = &[
    "supportX25519Mlkem768",
    "support-x25519mlkem768",
    "supportX25519MLKEM768",
    "support_x25519_mlkem768",
];

/// Reality X25519MLKEM768 support for a chain hop, with the
/// subscription口径 (share.rs `node_support_x25519_mlkem768` /
/// `..._invalid`): absent means on; bool, 0/1 and the string
/// spellings importers write (`"true"`/`"0"`/…) are read; a
/// present-but-unparsable value or aliases that disagree is
/// an explicit error, never a silent flip of the hybrid key
/// exchange in either direction.
fn chain_reality_mlkem768(src_id: i64, t: &ChainTarget) -> Result<bool> {
    let mut seen: Option<bool> = None;
    for key in SUPPORT_X25519_MLKEM768_KEYS {
        let value = match t.settings.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::Bool(b)) => Some(*b),
            Some(Value::Number(n)) => match n.as_i64() {
                Some(0) => Some(false),
                Some(1) => Some(true),
                _ => None,
            },
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "" => continue,
                "1" | "true" | "yes" | "on" => Some(true),
                "0" | "false" | "no" | "off" => Some(false),
                _ => None,
            },
            Some(_) => None,
        };
        let Some(value) = value else {
            return Err(anyhow!(
                "入站 {src_id} 链式代理目标入站 {}（{}）supportX25519Mlkem768 值无效（须为布尔值），拒绝猜测 Reality 混合密钥交换开关，请修正或清空该字段",
                t.id, t.name
            ));
        };
        match seen {
            None => seen = Some(value),
            Some(prev) if prev != value => {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）supportX25519Mlkem768 的别名字段取值冲突（{}），请只保留一处",
                    t.id,
                    t.name,
                    SUPPORT_X25519_MLKEM768_KEYS.join("/")
                ));
            }
            _ => {}
        }
    }
    Ok(seen.unwrap_or(true))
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
    // P2 transport knobs, validated the same way as native
    // saves so an imported target cannot smuggle a shape the
    // source kernel would reject or silently drop.
    let tfields = validate_transport_fields("xray", &normalize_net(&net), &t.transport)
        .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
    let path = tfields.path.as_str();
    let thost = tfields.host.as_str();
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
            let sn = tfields.service_name.as_str();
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
            let short_id = reality_client_short_id(&t.security);
            let mut reality = json!({
                "serverName": target_sni_or_host(src_id, t, host)?,
                "publicKey": public_key,
                "shortId": short_id,
                "spiderX": "/",
            });
            if let Some(fp) = chain_fingerprint(t, "xray")? {
                reality["fingerprint"] = json!(fp);
            }
            // Always explicit: omitting the field left the hop
            // at Xray's own default instead of the panel's
            // (absent = on, explicit false = off), so a stored
            // false and a stored nothing rendered identically.
            reality["supportX25519Mlkem768"] =
                json!(chain_reality_mlkem768(src_id, t)?);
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
    xray_chain_outbound_mode(ctx, src_id, src_node_id, t, false)
}

fn xray_chain_outbound_mode(
    ctx: &ChainCtx,
    src_id: i64,
    src_node_id: i64,
    t: &ChainTarget,
    dry_run: bool,
) -> Result<Value> {
    let ep = target_endpoint_mode(src_id, src_node_id, t, dry_run)?;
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
            // Decryption-only / malformed encryption strings
            // error here instead of falling back to "none".
            let encryption = chain_vless_encryption(src_id, t, "xray")?
                .unwrap_or_else(|| "none".to_string());
            let flow = gated_vless_flow(&t.settings, net, sec);
            let mut s = json!({
                "address": host, "port": port, "id": cred.uuid,
                "encryption": encryption,
                "packetEncoding": vless_packet_encoding(&t.settings)
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?,
            });
            if !flow.is_empty() {
                s["flow"] = json!(flow);
            }
            s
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
                    "入站 {src_id} 链式代理目标入站 {} Shadowsocks method 无效",
                    t.id
                ));
            }
            if multiplex_enabled(&t.settings).ok().flatten().unwrap_or(false) {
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
            if proto == "tuic"
                && tuic_disable_sni(&t.settings)
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
                    == Some(true)
            {
                tls["disable_sni"] = json!(true);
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
            // sing-box Reality has no support-x25519mlkem768
            // spelling: on/absent is its native behavior, but a
            // stored false (or garbage/conflicting aliases)
            // cannot be expressed and must not silently flip
            // the hybrid key exchange on — the subscription
            // sing-box renderer skips such nodes for the same
            // reason; a chain hop errors explicitly instead.
            if !chain_reality_mlkem768(src_id, t)? {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）Reality supportX25519Mlkem768=false，sing-box 出站无此字段无法表达，拒绝静默开启混合密钥交换；请改用 xray 源内核链式连接，或开启目标的 supportX25519Mlkem768",
                    t.id, t.name
                ));
            }
            let public_key = sec_str(&t.security, &["realityPublicKey", "publicKey"]);
            if public_key.is_empty() {
                return Err(anyhow!(
                    "入站 {src_id} 链式代理目标入站 {}（{}）Reality 缺少 publicKey",
                    t.id, t.name
                ));
            }
            let short_id = reality_client_short_id(&t.security);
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
    // Same gating as native saves: sing-box gRPC has no
    // authority/multi_mode field, so a stored value errors here
    // instead of being silently dropped on the hop.
    let tfields = validate_transport_fields("singbox", &normalize_net(&net), &t.transport)
        .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
    let path = tfields.path.as_str();
    let thost = tfields.host.as_str();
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
            let sn = tfields.service_name.as_str();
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
    singbox_chain_outbounds_mode(ctx, src_id, src_node_id, t, false)
}

fn singbox_chain_outbounds_mode(
    ctx: &ChainCtx,
    src_id: i64,
    src_node_id: i64,
    t: &ChainTarget,
    dry_run: bool,
) -> Result<Vec<Value>> {
    let ep = target_endpoint_mode(src_id, src_node_id, t, dry_run)?;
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
            // Any Encryption form (encryption, decryption-only,
            // or a malformed placeholder) errors on sing-box
            // instead of dialing plaintext.
            chain_vless_encryption(src_id, t, "singbox")?;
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
            let (check, timeout, min_idle) = anytls_idle_session_opt(&t.settings);
            if let Some(v) = check {
                obj.insert("idle_session_check_interval".into(), json!(format!("{v}s")));
            }
            if let Some(v) = timeout {
                obj.insert("idle_session_timeout".into(), json!(format!("{v}s")));
            }
            if let Some(v) = min_idle {
                obj.insert("min_idle_session".into(), json!(v));
            }
        }
        "hysteria2" => {
            require_cred(src_id, t, "密码", &cred.password)?;
            obj.insert("password".into(), json!(cred.password));
            if let Some(obfs) = hy2_obfs(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("obfs".into(), obfs);
            }
            if let Some(up) = bandwidth_mbps(&t.settings, &["up", "upMbps", "up_mbps", "up-mbps", "uploadBandwidth", "upload-bandwidth", "upload_bandwidth"], "Hysteria2 up")
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) =
                bandwidth_mbps(&t.settings, &["down", "downMbps", "down_mbps", "down-mbps", "downloadBandwidth", "download-bandwidth", "download_bandwidth"], "Hysteria2 down")
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("down_mbps".into(), json!(down));
            }
            if let Some(profile) = hy2_bbr_profile(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            {
                obj.insert("bbr_profile".into(), json!(profile));
            }
            // ignore_client_bandwidth is inbound-only in sing-box;
            // emitting it on Hysteria2OutboundOptions fails strict JSON decode.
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
                    "入站 {src_id} 链式代理目标入站 {}（{}）TUIC UUID 无效",
                    t.id, t.name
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
                    setting_string_ci(&t.settings, &["udpRelayMode", "udp_relay_mode", "udp-relay-mode"])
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
                                "入站 {src_id} 链式代理目标入站 {} TUIC udpRelayMode 无效（支持 native/quic）",
                                t.id
                            ));
                        }
                    }
                }
            }
            let (_, heartbeat, zero_rtt, udp_over_stream) = tuic_fields(&t.settings)
                .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
            if udp_over_stream == Some(true)
                && setting_string_ci(&t.settings, &["udpRelayMode", "udp_relay_mode", "udp-relay-mode"])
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
                && setting_bool_or_alias(&t.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"], false)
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
                    "入站 {src_id} 链式代理目标入站 {} Shadowsocks method 无效",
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
            if multiplex_enabled(&t.settings).ok().flatten().unwrap_or(false) {
                let opts = multiplex_opts(&t.settings).map_err(|e| {
                    anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id)
                })?;
                obj.insert("multiplex".into(), opts.outbound_json());
            }
            // udp=false wins over udpOverTcp on this hop too.
            if setting_bool_or(&t.settings, "udp", true)
                && setting_bool_or_alias(&t.settings, &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"], false)
            {
                let version = ["udpOverTcpVersion", "udp-over-tcp-version", "udp_over_tcp_version"]
                    .iter()
                    .find_map(|k| t.settings.get(*k))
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
    // Only vless/vmess/trojan sing-box outbounds have a
    // `transport` field. Writing it into shadowsocks/socks/http
    // (or any other) outbounds is an unknown field under
    // strict decoding and the whole config is refused; and a
    // non-TCP transport on those protocols cannot be expressed
    // at all, so it errors explicitly instead of silently
    // dialing plain TCP to a WS/gRPC endpoint.
    if matches!(proto.as_str(), "vless" | "vmess" | "trojan") {
        if let Some(tr) = singbox_client_transport(src_id, t)? {
            obj.insert("transport".into(), tr);
        }
    } else {
        let net = t
            .transport
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        let net = normalize_net(&net);
        // QUIC protocols carry their own transport; a stored
        // quic/tcp marker on them is native, not a V2Ray
        // transport to express.
        let native = match proto.as_str() {
            "hysteria2" | "tuic" => matches!(net.as_str(), "quic" | "tcp" | ""),
            _ => matches!(net.as_str(), "tcp" | ""),
        };
        if !native {
            return Err(anyhow!(
                "入站 {src_id} 链式代理目标入站 {}（{}）协议 {proto} 的 sing-box 出站没有 transport 字段，无法表达 transport={net}，请改用 xray 源内核（若该协议支持）或将目标改为 TCP",
                t.id, t.name
            ));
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
        let st_pwd = shadowtls_password(&t.security)
            .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
            .unwrap_or_default();
        require_cred(src_id, t, "ShadowTLS 密码", &st_pwd)?;
        let st_tag = format!("chain-{}-st", t.id);
        obj.insert("detour".into(), json!(&st_tag));
        // Version/handshake host/fingerprint/insecure come from the
        // stored security, matching the inbound wrapper; the
        // handshake port is server-side only (the client dials the
        // target's listen port above).
        let (st_version, st_host, _st_handshake_port) = shadowtls_params(&t.security);
        if st_version == 1 {
            return Err(anyhow!(
                "入站 {src_id} 链式代理目标入站 {}（{}）ShadowTLS v1 无认证，拒绝链式连接，请将目标改用 v2 或 v3",
                t.id, t.name
            ));
        }
        let server_name = if sec_str(&t.security, SHADOWTLS_HANDSHAKE_HOST_KEYS)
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
        // ShadowTLS-specific fingerprint under either spelling,
        // else the generic fingerprint under any of its aliases
        // (share.rs `shadowtls_fingerprint` reads the same set);
        // non-string/conflicting aliases error instead of
        // silently defaulting to chrome.
        let fp_raw = {
            let lower = |v: &str| v.to_ascii_lowercase();
            let _ = lower;
            let specific = fingerprint_priority(
                &t.security,
                SHADOWTLS_FINGERPRINT_KEYS,
                "security.shadowTlsFingerprint",
            )
            .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?;
            match specific {
                Some(v) => v,
                None => fingerprint_priority(&t.security, FINGERPRINT_KEYS, "security.fingerprint")
                    .map_err(|e| anyhow!("入站 {src_id} 链式代理目标入站 {} {e}", t.id))?
                    .unwrap_or_default(),
            }
        };
        if let Some(fp) = normalize_utls_fingerprint(&fp_raw, "singbox")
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
    if matches!(proto.as_str(), "shadowsocks" | "socks")
        && matches!(sec.as_str(), "tls" | "reality")
    {
        return Err(anyhow!(
            "入站 {src_id} 链式代理目标入站 {}（{}）协议 {proto} 启用了 security={sec}，sing-box 的 {proto} 出站没有 tls 字段无法表达该 TLS 层，请改用 xray 源内核链式连接或改选无 TLS 目标",
            t.id, t.name
        ));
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
                        // Sentinel: sing-box 1.13+ removed the legacy `block`
                        // outbound; route rules emit `{ "action": "reject" }`.
                        tags.insert(target_id, "__reject__".to_string());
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

/// Stock-precheck dry run of one chain reference: the same
/// `validate_chain_target` + outbound build render runs, so
/// expressiveness problems (unsupported protocol/transport/
/// security for the source kernel, SS plugin, missing SNI for
/// an IP dial, missing external credential, cycle, …) are
/// named before sync instead of discovered as `last_error`.
/// Classification mirrors render: `CHAIN_UNAVAILABLE` (direct
/// target missing/disabled/kernel-disabled, no usable
/// address, SSRF-rejected address) renders fail-closed as
/// block, so it is a notice; everything else blocks the whole
/// kernel sync, so it is a sync-block.
///
/// False-positive guards: the caller passes a placeholder
/// admin credential (precheck must not write the DB to ensure
/// the real one), hostname targets get static checks only
/// (no DNS), and a local target's empty SS password /
/// ShadowTLS password / Reality publicKey — all generated or
/// derived by the sync-time credential heal — are filled with
/// placeholders on a clone. An external target's missing
/// credential is *not* filled: nothing heals it, so it is a
/// real sync-block.
fn precheck_chain_issue(
    ctx: &ChainCtx,
    kernel_type: &str,
    src_id: i64,
    src_node_id: i64,
    target_id: i64,
) -> Option<(String, &'static str)> {
    let built = (|| -> Result<()> {
        let t = validate_chain_target(ctx, src_id, kernel_type, target_id)?;
        let mut t = t.clone();
        if t.is_local() {
            if t.protocol.trim().eq_ignore_ascii_case("shadowsocks")
                && t.settings
                    .get("password")
                    .and_then(|v| v.as_str())
                    .is_none_or(|v| v.trim().is_empty())
                && t.settings.is_object()
            {
                t.settings["password"] = json!("precheck-placeholder");
            }
            if t.security.is_object() {
                let sec = t
                    .security
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if sec == "shadowtls"
                    && sec_str(&t.security, SHADOWTLS_PASSWORD_KEYS)
                        .trim()
                        .is_empty()
                {
                    t.security["shadowTlsPassword"] =
                        json!("precheck-placeholder");
                }
                if sec == "reality"
                    && sec_str(&t.security, &["realityPublicKey", "publicKey"])
                        .trim()
                        .is_empty()
                {
                    t.security["realityPublicKey"] =
                        json!("precheck-placeholder");
                }
            }
        }
        match kernel_type {
            "xray" => {
                xray_chain_outbound_mode(ctx, src_id, src_node_id, &t, true)?;
            }
            "singbox" => {
                singbox_chain_outbounds_mode(ctx, src_id, src_node_id, &t, true)?;
            }
            other => {
                return Err(anyhow!(
                    "入站 {src_id} 内核 {other} 不支持链式代理分流"
                ));
            }
        }
        Ok(())
    })();
    match built {
        Ok(()) => None,
        Err(e) => {
            let msg = e.to_string();
            if let Some(rest) = msg.strip_prefix("CHAIN_UNAVAILABLE: ") {
                Some((
                    format!("{rest}，下发时将渲染为 block（fail-closed）"),
                    "notice",
                ))
            } else {
                Some((msg, "sync-block"))
            }
        }
    }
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
    // Case-insensitive: both kernels decode JSON with Go's
    // encoding/json, whose field matching falls back to a
    // case-insensitive match, so `{"Port": 1234}` or
    // `{"settings": {"Clients": [...]}}` would override the
    // managed field at the kernel while slipping past an
    // exact-case protected check here.
    let path = path.to_ascii_lowercase();
    EXTRA_PROTECTED_PATHS.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        path == p || path.starts_with(&format!("{p}."))
    })
}

/// Top-level advanced-extra keys allowed per kernel x protocol:
/// the fields that protocol's rendered inbound object can
/// actually carry (listen options shared by every sing-box
/// inbound, plus the protocol's own fields). Anything else —
/// a field for the other kernel, another protocol's field, or
/// an unknown key — would merge into the kernel object and be
/// silently ignored (Xray) or refuse the whole config under
/// sing-box strict decoding, while the operator believes it
/// took effect. Save, render and the stock precheck all reject
/// it with this one table (protected identity/credential paths
/// and panel-internal keys are handled by their own checks and
/// skipped here). ShadowTLS wrapper fields are deliberately
/// absent from the Shadowsocks list: extra merges into the
/// inner SS object, never the panel-managed wrapper, so they
/// belong in `security` (shadowTlsStrictMode /
/// shadowTlsWildcardSni / shadowTlsHandshakeForServerName).
fn extra_top_key_issues(kernel_type: &str, protocol: &str, extra: &Value) -> Vec<String> {
    let kernel_type = kernel_type.trim().to_ascii_lowercase();
    let proto = protocol.trim().to_ascii_lowercase();
    let extra_obj = normalize_extra(extra);
    let Some(obj) = extra_obj.as_object() else {
        return Vec::new();
    };
    // sing-box listen options every inbound accepts.
    const SINGBOX_LISTEN_KEYS: &[&str] = &[
        "listen_interface", "bind_interface", "routing_mark", "reuse_addr",
        "netns", "tcp_fast_open", "tcp_multi_path", "udp_fragment",
        "udp_timeout",
    ];
    let allowed: &[&str] = match (kernel_type.as_str(), proto.as_str()) {
        // Xray WireGuard has no streamSettings (its own UDP
        // transport); every other Xray inbound carries one.
        ("xray", "wireguard") => &["settings", "sniffing", "allocate"],
        ("xray", _) => &["settings", "streamSettings", "sniffing", "allocate"],
        ("singbox", "vless" | "vmess") => &["transport", "tls", "multiplex"],
        ("singbox", "trojan") => &[
            "transport", "tls", "multiplex", "fallback", "fallback_for_alpn",
            "fallback_delay",
        ],
        ("singbox", "anytls") => &["tls"],
        ("singbox", "hysteria2") => &[
            "obfs", "up_mbps", "down_mbps", "ignore_client_bandwidth",
            "bbr_profile", "tls",
        ],
        ("singbox", "tuic") => &[
            "congestion_control", "auth_timeout", "zero_rtt_handshake",
            "heartbeat", "tls",
        ],
        ("singbox", "naive") => &["network", "quic", "quic_congestion_control", "tls"],
        ("singbox", "shadowsocks") => &["network", "multiplex", "udp_over_tcp"],
        ("singbox", "socks") => &[],
        ("singbox", "http") => &["tls"],
        ("singbox", "wireguard") => &[
            "address", "local_address", "mtu", "auto_route", "strict_route",
            "stack", "endpoint_independent_nat",
        ],
        // Unknown kernel/protocol: the combo whitelist rejects
        // the row itself; do not pile extra complaints on it.
        _ => return Vec::new(),
    };
    let mut issues = Vec::new();
    for key in obj.keys() {
        if extra_internal_key(key) || extra_path_protected(key) {
            continue;
        }
        if allowed.contains(&key.as_str())
            || (kernel_type == "singbox" && SINGBOX_LISTEN_KEYS.contains(&key.as_str()))
        {
            continue;
        }
        if proto == "shadowsocks"
            && matches!(
                key.as_str(),
                "version" | "handshake" | "handshake_for_server_name"
                    | "strict_mode" | "wildcard_sni"
            )
        {
            issues.push(format!(
                "高级配置 {key} 是 ShadowTLS 包装层字段，高级配置只合并进内层 Shadowsocks 入站、不会落到包装层；请改填 security 的 shadowTlsStrictMode/shadowTlsWildcardSni/shadowTlsHandshakeForServerName（版本/握手用 shadowTlsVersion/shadowTlsHandshakeHost），并删除高级配置 {key}"
            ));
        } else {
            issues.push(format!(
                "高级配置 {key} 不适用于 {kernel_type} {proto} 入站（顶层字段白名单外，内核会忽略它或拒绝整个配置），请删除该字段"
            ));
        }
    }
    issues
}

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
                _ => return Err(format!("fallbacks[{i}].xver 必须是 0/1/2")),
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
            Err("端口无效".to_string())
        };
    }
    let Some(raw) = dest.as_str() else {
        return Err("必须是字符串或端口号".to_string());
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("不能为空".into());
    }
    // Unix socket dest (path or @abstract): local by construction.
    if raw.starts_with('/') || raw.starts_with('@') {
        if raw.contains(char::is_whitespace) {
            return Err("unix socket 路径无效".to_string());
        }
        return Ok(());
    }
    if let Ok(port) = raw.parse::<i64>() {
        return if (1..=65535).contains(&port) {
            Ok(())
        } else {
            Err("端口无效".to_string())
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
        _ => return Err("端口无效".to_string()),
    }
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.contains(|c: char| c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | '_'))
    {
        return Err("主机无效".to_string());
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
                .ok_or_else(|| format!("fallback.server_port 必须是整数"))?,
            None => return Err("fallback 缺少 server_port".into()),
        };
        if !(1..=65535).contains(&port) {
            return Err(format!("fallback.server_port 无效"));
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
                    return Err(format!("settings.{key} 的 ALPN 无效"));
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
/// Collecting advanced-extra validation for the stock
/// precheck: every protected path, mistyped known object and
/// bad fallback entry is named in one pass instead of one per
/// sync attempt. Save/render keep the first-error form below.
pub fn validate_advanced_extra_collect(extra: &Value) -> Vec<String> {
    let extra = normalize_extra(extra);
    let Some(obj) = extra.as_object() else {
        return vec!["高级配置必须是 JSON 对象".into()];
    };
    let mut issues: Vec<String> = Vec::new();
    if extra.to_string().len() > 64 * 1024 {
        issues.push("高级配置过大（上限 64KB）".into());
    }
    fn walk(value: &Value, path: &str, depth: usize, issues: &mut Vec<String>) {
        if depth > 8 {
            issues.push(format!(
                "高级配置嵌套过深（{path} 超过 8 层）"
            ));
            return;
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
                    issues.push(format!(
                        "高级配置不能覆盖关键字段 {child}（标签/监听/端口/协议/凭据由面板管理）"
                    ));
                    continue;
                }
                walk(v, &child, depth + 1, issues);
            }
        } else if let Value::Array(items) = value {
            for item in items {
                walk(item, path, depth + 1, issues);
            }
        }
    }
    walk(&Value::Object(obj.clone()), "", 0, &mut issues);
    // Known object-typed top-level keys must actually be
    // objects: `{"settings": "x"}` / `{"tls": [...]}` would
    // deep-merge over the rendered object and the kernel
    // would refuse the whole config at startup, so it is a
    // validation error here (save, render and precheck share
    // this path), not a startup surprise.
    // Reject non-canonical casing of security-relevant keys in extra:
    // Go's encoding/json (Xray & sing-box) matches struct fields
    // case-insensitively, so `Settings`/`Fallback`/`Sniffing` would
    // bypass case-sensitive checks below while still taking effect.
    const CANONICAL_SENSITIVE_TOP_KEYS: &[&str] = &[
        "settings",
        "streamSettings",
        "sniffing",
        "allocate",
        "transport",
        "tls",
        "multiplex",
        "obfs",
        "domain_resolver",
        "fallback",
        "fallback_for_alpn",
        "udp_over_tcp",
        "extra_headers",
        "network",
    ];
    for key in obj.keys() {
        if let Some(&canon) = CANONICAL_SENSITIVE_TOP_KEYS
            .iter()
            .find(|&&c| c.eq_ignore_ascii_case(key) && c != key.as_str())
        {
            issues.push(format!(
                "高级配置键名 {key} 大小写不规范，请使用标准键名 {canon}"
            ));
        }
    }
    if let Some(settings_obj) = obj.get("settings").and_then(|v| v.as_object()) {
        for key in settings_obj.keys() {
            if key.eq_ignore_ascii_case("fallbacks") && key != "fallbacks" {
                issues.push(format!(
                    "高级配置 settings.{key} 大小写不规范，请使用标准键名 settings.fallbacks"
                ));
            }
        }
    }
    if let Some(sniff_obj) = obj.get("sniffing").and_then(|v| v.as_object()) {
        for key in sniff_obj.keys() {
            if key.eq_ignore_ascii_case("enabled") && key != "enabled" {
                issues.push(format!(
                    "高级配置 sniffing.{key} 大小写不规范，请使用标准键名 sniffing.enabled"
                ));
            }
        }
    }
    for key in [
        "settings", "streamSettings", "sniffing", "allocate", "transport",
        "tls", "multiplex", "obfs", "domain_resolver", "fallback",
        "fallback_for_alpn", "udp_over_tcp", "extra_headers",
    ] {
        if let Some(value) = obj.get(key) {
            if !value.is_null() && !value.is_object() {
                issues.push(format!(
                    "高级配置 {key} 必须是 JSON 对象（当前类型为 {}）",
                    value_type_name(value)
                ));
            }
        }
    }
    // Unknown / protocol-inapplicable top-level keys are
    // rejected by extra_top_key_issues, which knows the
    // kernel x protocol; this context-free check only covers
    // shape and protected paths.
    // settings.fallbacks is no longer protected, but it is
    // structure/dest validated wherever it appears; the
    // kernel/protocol gate lives in validate_inbound_settings,
    // which knows both.
    if let Some(fallbacks) = obj.get("settings").and_then(|s| s.get("fallbacks")) {
        if !fallbacks.is_null() {
            if let Err(e) = validate_fallbacks(fallbacks) {
                issues.push(format!("高级配置 settings.{e}"));
            }
        }
    }
    // sing-box top-level fallback/fallback_for_alpn in extra get
    // the same SSRF dest validation as Xray fallbacks; the
    // kernel/protocol gate lives in validate_inbound_settings.
    if let Some(fallback) = obj.get("fallback") {
        if !fallback.is_null() && !(fallback.as_object().is_some_and(|o| o.is_empty())) {
            if let Err(e) = validate_singbox_fallback_server(fallback) {
                issues.push(format!("高级配置 {e}"));
            }
        }
    }
    if let Some(for_alpn) = obj.get("fallback_for_alpn") {
        if !for_alpn.is_null() {
            match for_alpn.as_object() {
                None => issues.push("高级配置 fallback_for_alpn 必须是对象".into()),
                Some(map) => {
                    if map.len() > 16 {
                        issues.push(
                            "高级配置 fallback_for_alpn 条目过多（上限 16）".into(),
                        );
                    }
                    for (alpn, server) in map {
                        if let Err(e) = validate_singbox_fallback_server(server) {
                            issues.push(format!(
                                "高级配置 fallback_for_alpn[{alpn}] {e}"
                            ));
                        }
                    }
                }
            }
        }
    }
    issues
}

pub fn validate_advanced_extra(extra: &Value) -> Result<(), String> {
    match validate_advanced_extra_collect(extra).into_iter().next() {
        Some(e) => Err(e),
        None => Ok(()),
    }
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

/// Parse/validate an optional AnyTLS padding scheme from settings:
/// array of lines or one newline-joined string. `Ok(None)` when unset/empty
/// so `render_singbox` omits `padding_scheme` and lets sing-box use its
/// built-in official default (matching 233boy/sing-box). `stop=0` alone
/// disables padding. Grammar per sing-anytls: `stop=N`, then one
/// `i=min-max[,c,min-max...]` line per packet index i < N (`c` = checkpoint:
/// stop padding this record if no payload remains).
pub fn anytls_padding_scheme(settings: &Value) -> Result<Option<Vec<String>>, String> {
    // Both spellings present must describe the same scheme:
    // first-wins would let the shadowed alias resurface on a
    // consumer that reads the other spelling.
    let mut alias_raw: Option<Vec<String>> = None;
    for key in ["paddingScheme", "padding_scheme"] {
        let lines: Vec<String> = match settings.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::Array(items)) => {
                let mut out = Vec::new();
                for it in items {
                    let Some(line) = it.as_str() else {
                        return Err("AnyTLS padding_scheme 必须是字符串数组".into());
                    };
                    if !line.trim().is_empty() {
                        out.push(line.trim().to_string());
                    }
                }
                out
            }
            Some(Value::String(text)) => text
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect(),
            Some(_) => {
                return Err("AnyTLS padding_scheme 必须是字符串数组或多行文本".into());
            }
        };
        if lines.is_empty() {
            continue;
        }
        match &alias_raw {
            None => alias_raw = Some(lines),
            Some(prev) if *prev != lines => {
                return Err(
                    "AnyTLS paddingScheme/padding_scheme 别名字段取值冲突，请只保留一处"
                        .into(),
                );
            }
            _ => {}
        }
    }
    let raw: Vec<String> = match alias_raw {
        None => return Ok(None),
        Some(lines) if lines.is_empty() => return Ok(None),
        Some(lines) => lines,
    };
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
            let n: u32 = value.parse().map_err(|_| "AnyTLS padding_scheme stop 无效".to_string())?;
            if n > 32 {
                return Err("AnyTLS padding_scheme stop 应在 0-32 之间".into());
            }
            stop = Some(n);
            continue;
        }
        let idx: u32 = key.parse().map_err(|_| "AnyTLS padding_scheme 序号无效".to_string())?;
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
            let lo: u32 = lo.trim().parse().map_err(|_| "AnyTLS padding_scheme 段无效".to_string())?;
            let hi: u32 = hi.trim().parse().map_err(|_| "AnyTLS padding_scheme 段无效".to_string())?;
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
    Ok(Some(raw))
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
/// `xtls-rprx-vision` and its client-side `-udp443` variant (any
/// case — share.rs `vless_flow_valid` already accepted the
/// uppercase spelling and emitted it canonicalized, so rejecting
/// it here blocked save/render for a row subscription rendered),
/// and only where `vless_flow_allowed` holds.
pub fn validate_vless_flow(flow: &str, transport: &str, security: &str) -> Result<(), String> {
    let flow = flow.trim().to_ascii_lowercase();
    if flow.is_empty() {
        return Ok(());
    }
    if !matches!(flow.as_str(), "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
        return Err(
            "VLESS flow 无效（仅支持 xtls-rprx-vision / xtls-rprx-vision-udp443，或留空）"
                .to_string(),
        );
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

/// The flow to render for a VLESS *client* hop (chain outbound):
/// the canonical (lowercase) configured value only when legal on
/// this transport/security pair, empty otherwise. The `-udp443`
/// variant is a client-side instruction (also proxy UDP/443
/// through Vision) and is kept here.
fn gated_vless_flow(settings: &Value, transport: &str, security: &str) -> String {
    let flow = settings.get("flow").and_then(|v| v.as_str()).unwrap_or("");
    if validate_vless_flow(flow, transport, security).is_ok() {
        flow.trim().to_ascii_lowercase()
    } else {
        String::new()
    }
}

/// The flow to render on a VLESS *inbound* user: like the client
/// form, but `-udp443` collapses to plain `xtls-rprx-vision` —
/// the suffix is client-only (Xray/sing-box inbound users take
/// `xtls-rprx-vision`; emitting the suffixed form server-side is
/// at best ignored, at worst a startup rejection), while the
/// stored value keeps its client meaning for chain/subscription.
fn gated_vless_flow_inbound(settings: &Value, transport: &str, security: &str) -> String {
    match gated_vless_flow(settings, transport, security).as_str() {
        "xtls-rprx-vision-udp443" => "xtls-rprx-vision".to_string(),
        other => other.to_string(),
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
        Some(other) => Err(format!(
            "{what}.type 必须是字符串（当前类型为 {}）",
            value_type_name(other)
        )),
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
    // Credential fields are strings on every protocol: a
    // present-but-non-string uuid/password (YAML import typing
    // a numeric password as a number) must error here instead
    // of ensure minting a replacement credential over it.
    for key in ["uuid", "password", "username", "psk"] {
        if let Some(v) = settings.get(key) {
            if !v.is_null() && !v.is_string() {
                return Err(format!("settings.{key} 必须是字符串"));
            }
        }
    }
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
        bandwidth_mbps(settings, &["up", "upMbps", "up_mbps", "up-mbps", "uploadBandwidth", "upload-bandwidth", "upload_bandwidth"], "Hysteria2 up")?;
        bandwidth_mbps(settings, &["down", "downMbps", "down_mbps", "down-mbps", "downloadBandwidth", "download-bandwidth", "download_bandwidth"], "Hysteria2 down")?;
        setting_bool_alias(
            settings,
            &["ignoreClientBandwidth", "ignore_client_bandwidth", "ignore-client-bandwidth"],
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
    } else if aliased_string(settings, OBFS_TYPE_KEYS, "settings.obfsType", |v| {
        v.to_ascii_lowercase()
    })?
    .is_some()
        || aliased_string(settings, OBFS_PASSWORD_KEYS, "settings.obfsPassword", |v| {
            v.to_string()
        })?
        .is_some()
        || aliased_i64(settings, GECKO_MIN_KEYS, "settings.obfsMinPacketSize")?.is_some()
        || aliased_i64(settings, GECKO_MAX_KEYS, "settings.obfsMaxPacketSize")?.is_some()
        || settings.get("obfs").is_some_and(|v| v.is_object())
    {
        // Every gecko alias counts: a `geckoMinPacketSize` (or an
        // obfs object / obfsPassword) left on a non-Hysteria2 row
        // used to pass save validation untouched.
        return Err("obfsType/obfsPassword/obfs 包大小仅适用于 Hysteria2 入站".into());
    } else if hy2_bbr_profile(settings)?.is_some()
        || hy2_hop_interval(settings)?.is_some()
        || setting_bool_alias(
            settings,
            &["ignoreClientBandwidth", "ignore_client_bandwidth", "ignore-client-bandwidth"],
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
        let parsed = url::Url::parse(&masquerade).map_err(|_| {
            "伪装网站必须是合法的 http:// 或 https:// URL（file:// 本地文件伪装不受支持）"
                .to_string()
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(
                "伪装网站必须是 http:// 或 https:// 地址（file:// 本地文件伪装不受支持）"
                    .into(),
            );
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("伪装网站 URL 不允许包含用户名或密码".into());
        }
        let host = parsed
            .host_str()
            .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase())
            .unwrap_or_default();
        if host.is_empty()
            || host == "localhost"
            || host.ends_with(".localhost")
            || host == "metadata.google.internal"
            || host == "metadata"
        {
            return Err("伪装网站不允许指向本机回环或云元数据地址".into());
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if flyx_common::netsec::is_always_forbidden_ip(ip)
                || flyx_common::netsec::is_forbidden_ssrf_ip(ip)
            {
                return Err("伪装网站不允许指向内网、回环或保留 IP 地址".into());
            }
        }
        if hy2_obfs(settings)?.is_some() {
            return Err(
                "Hysteria2 obfs 混淆与伪装网站不能同时启用（混淆后端口不再呈现 HTTP/3 网站）"
                    .into(),
            );
        }
    }

    // Snell v6 shaping mode (include bare `mode` alias read by render_snell).
    let snell_mode_raw =
        setting_string_ci(settings, &["snellMode", "snell-mode", "snell_mode", "mode"])?
            .unwrap_or_default();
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
            other => return Err(format!("Snell 流量整形模式无效")),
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
                    "Snell v6 不支持 obfs，请清空 obfs 或改用 v4/v5"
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
        let mux = setting_string_ci(settings, &["mieruMultiplexing", "mieru-multiplexing", "mieru_multiplexing", "multiplexing"])?.unwrap_or_default();
        if !mux.is_empty() && mieru_multiplexing(settings).is_none() {
            return Err(format!("Mieru 多路复用级别无效"));
        }
        let hs = setting_string_ci(settings, &["mieruHandshakeMode", "mieru-handshake-mode", "mieru_handshake_mode", "handshakeMode", "handshake-mode"])?.unwrap_or_default();
        if !hs.is_empty() && mieru_handshake_mode(settings).is_none() {
            return Err(format!("Mieru 握手模式无效"));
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
    } else if setting_string_ci(settings, &["mieruMultiplexing", "mieru-multiplexing", "mieru_multiplexing", "multiplexing"])?.is_some()
        || setting_string_ci(settings, &["mieruHandshakeMode", "mieru-handshake-mode", "mieru_handshake_mode", "handshakeMode", "handshake-mode"])?.is_some()
    {
        return Err("Mieru 多路复用/握手模式仅适用于 Mieru 入站".into());
    } else if mieru_port_range(settings)?.is_some()
        || mieru_traffic_pattern(settings)?.is_some()
        || setting_string(settings, &["dualStack", "dual-stack", "dual_stack"])?.is_some()
    {
        return Err(
            "portRange/trafficPattern/dualStack 仅适用于 Mieru 入站".into(),
        );
    } else {
        // dnsStrategy is generic: every protocol may carry the
        // client IP-version strategy (the frontend sends it for
        // all of them); validate the enum instead of rejecting
        // or silently clearing it.
        generic_dns_strategy(settings)?;
    }

    // Shadowsocks per-subscription users. Bool/string/0-1 forms
    // under any alias (a stored `"true"` must mean on here too,
    // not silently off while share.rs reads it as on).
    if let Some(on) = setting_bool_alias(
        settings,
        &["ssSubscriptionUsers", "ss-subscription-users", "ss_subscription_users"],
        "settings.ssSubscriptionUsers",
    )? {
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

    // AnyTLS padding scheme + client idle-session knobs, under
    // every alias share.rs `anytls_idle_session` reads and in
    // duration-string form (`"30s"`/`"1m"`): validating only the
    // canonical integer form rejected a stored duration string
    // subscription rendering honoured, and let alias residue on
    // other protocols pass untouched.
    let anytls_keys = [
        "paddingScheme", "padding_scheme",
        "idleSessionCheckInterval", "idle-session-check-interval",
        "idle_session_check_interval",
        "idleSessionTimeout", "idle-session-timeout", "idle_session_timeout",
        "minIdleSession", "min-idle-session", "min_idle_session",
    ];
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
        setting_duration_secs(
            settings,
            &["idleSessionCheckInterval", "idle-session-check-interval", "idle_session_check_interval"],
            "AnyTLS idle-session 检查间隔",
            5..=3600,
        )?;
        setting_duration_secs(
            settings,
            &["idleSessionTimeout", "idle-session-timeout", "idle_session_timeout"],
            "AnyTLS idle-session 超时",
            5..=86400,
        )?;
        if let Some(n) = setting_i64(
            settings,
            &["minIdleSession", "min-idle-session", "min_idle_session"],
        )? {
            if !(0..=16).contains(&n) {
                return Err("AnyTLS min-idle-session 应在 0-16 之间".into());
            }
        }
    }

    // VLESS/VMess client knobs stored on the inbound
    // (share/subscription/chain consume them; the inbound itself
    // has no packet-encoding field). Every alias counts: a blank
    // canonical key must not let a real `packet_encoding` on a
    // Trojan row (or an invalid/conflicting pair) pass save.
    {
        let mut meaningful = false;
        for key in ["packetEncoding", "packet-encoding", "packet_encoding"] {
            match settings.get(key) {
                None | Some(Value::Null) => {}
                Some(Value::String(t)) if t.trim().is_empty() => {}
                Some(_) => meaningful = true,
            }
        }
        if meaningful {
            if !matches!(proto.as_str(), "vless" | "vmess") {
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
    // Every alias spelling counts: a snake/kebab `udp_over_tcp`
    // on the wrong protocol is the same stored knob as the
    // canonical camelCase one.
    for (key, aliases) in [
        ("supportX25519Mlkem768", SUPPORT_X25519_MLKEM768_KEYS),
        ("udp", &["udp"][..]),
        ("udpOverTcp", &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"][..]),
        ("tcpFastOpen", &["tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo"][..]),
        ("quic", &["quic"][..]),
    ] {
        let flag = setting_bool_alias(settings, aliases, key)?;
        if flag == Some(true) {
            match key {
                // Reality hybrid key exchange is a property of
                // the Reality layer, not of VLESS: subscription
                // rendering emits support-x25519mlkem768 for
                // VLESS/VMess/Trojan Reality alike and the chain
                // renderer honours it for every Reality target,
                // so an explicit true on VMess/Trojan must save
                // (false already did — the asymmetry meant the
                // default-on value could not be written back).
                // Protocols with no Reality form still reject
                // an explicit true; a false residue there is
                // inert and kept.
                "supportX25519Mlkem768"
                    if !matches!(proto.as_str(), "vless" | "vmess" | "trojan") =>
                {
                    return Err(
                        "supportX25519Mlkem768 仅适用于 VLESS/VMess/Trojan 入站".into(),
                    );
                }
                "udpOverTcp" if !matches!(proto.as_str(), "shadowsocks" | "naive") => {
                    return Err("udpOverTcp 仅适用于 Shadowsocks/Naive 入站".into());
                }
                "quic" if proto != "naive" => {
                    return Err("quic 仅适用于 Naive 入站".into());
                }
                _ => {}
            }
        }
    }
    if multiplex_enabled(settings)? == Some(true) && proto != "shadowsocks" {
        return Err("multiplex 仅适用于 Shadowsocks 入站".into());
    }
    // TUIC enums + UUID; naive client knobs; congestion enum is
    // validated wherever a meaningful value is stored.
    if proto == "tuic" {
        if kernel_type != "singbox" {
            return Err("TUIC 入站需要 sing-box 内核".into());
        }
        congestion_control(settings, "tuic")?;
        if let Some(mode) = setting_string_ci(settings, &["udpRelayMode", "udp_relay_mode", "udp-relay-mode"])? {
            if !matches!(mode.to_ascii_lowercase().as_str(), "native" | "quic") {
                return Err(format!(
                    "TUIC udpRelayMode 无效（支持 native/quic）"
                ));
            }
        }
        tuic_disable_sni(settings)?;
        let (_, _, _, udp_over_stream) = tuic_fields(settings)?;
        if udp_over_stream == Some(true)
            && setting_string_ci(settings, &["udpRelayMode", "udp_relay_mode", "udp-relay-mode"])?.is_some()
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
                    return Err(format!("TUIC uuid 无效（须为标准 UUID）"));
                }
            }
            Some(other) => {
                return Err(format!("settings.uuid 必须是字符串"));
            }
        }
    } else if setting_string_ci(settings, &["udpRelayMode", "udp_relay_mode", "udp-relay-mode"])?.is_some() {
        return Err("udpRelayMode 仅适用于 TUIC 入站".into());
    } else if tuic_disable_sni(settings)? == Some(true) {
        return Err("disableSni 仅适用于 TUIC 入站".into());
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
        if aliased_string(settings, CONGESTION_KEYS, "settings.congestionControl", |v| {
            v.to_ascii_lowercase()
        })?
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
    if let Some(v) = ["udpOverTcpVersion", "udp-over-tcp-version", "udp_over_tcp_version"]
        .iter()
        .find_map(|k| settings.get(*k))
    {
        if !v.is_null() {
            let version = v
                .as_i64()
                .or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()));
            match version {
                Some(1 | 2) => {}
                _ => {
                    return Err(format!(
                        "udpOverTcpVersion 必须是 1 或 2"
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
    {
        let opts = multiplex_opts(settings)?;
        if !opts.is_empty() && proto != "shadowsocks" {
            return Err(
                "multiplexOpts 仅适用于 Shadowsocks 入站".into(),
            );
        }
        if !opts.is_empty()
            && multiplex_enabled(settings)? != Some(true)
        {
            return Err(
                "已设置 multiplexOpts 但 multiplex 未开启，请开启 multiplex 或清空 multiplexOpts"
                    .into(),
            );
        }
    }
    if multiplex_enabled(settings)? == Some(true)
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
                return Err(format!("settings.{key} 必须是字符串"));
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
        ("singbox", "trojan")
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
            if let Some(issue) =
                extra_top_key_issues(kernel_type, &proto, &extra_obj).into_iter().next()
            {
                return Err(issue);
            }
        }
    }
    Ok(())
}


/// Collecting form of `validate_inbound_settings` for the
/// stock precheck: the authoritative first error plus every
/// independent sub-check, so a legacy Hysteria2/Mieru/Naive/
/// AnyTLS/WireGuard row reports all of its problems in one
/// pass (bad obfs *and* bad bandwidth *and* bad bbrProfile),
/// not one per sync attempt. Identical wording dedupes.
pub fn validate_inbound_settings_collect(
    kernel_type: &str,
    protocol: &str,
    settings: &Value,
    extra: &Value,
) -> Vec<String> {
    let proto = protocol.trim().to_ascii_lowercase();
    let mut issues: Vec<String> = Vec::new();
    let mut push = |issues: &mut Vec<String>, e: String| {
        if !issues.contains(&e) {
            issues.push(e);
        }
    };
    if let Err(e) = validate_inbound_settings(kernel_type, &proto, settings, extra) {
        push(&mut issues, e);
    }
    if !settings.is_object() {
        return issues;
    }
    for key in ["uuid", "password", "username", "psk"] {
        if let Some(v) = settings.get(key) {
            if !v.is_null() && !v.is_string() {
                push(&mut issues, format!("settings.{key} 必须是字符串"));
            }
        }
    }
    // Port hopping spellings, each parsed on its own.
    let hopping = match settings_port_hopping(settings) {
        Ok(v) => v,
        Err(e) => {
            push(&mut issues, e);
            None
        }
    };
    let ports_range = match hy2_ports_range(settings) {
        Ok(v) => v,
        Err(e) => {
            push(&mut issues, e);
            None
        }
    };
    if let (Some(a), Some(b)) = (hopping, ports_range) {
        if a != b {
            push(
                &mut issues,
                format!(
                    "Hysteria2 portHopping（{}-{}）与 ports（{}-{}）不一致，请只保留一处",
                    a.0, a.1, b.0, b.1
                ),
            );
        }
    }
    match proto.as_str() {
        "hysteria2" => {
            if let Err(e) = hy2_obfs(settings) {
                push(&mut issues, e);
            }
            for (keys, label) in [
                (
                    &["up", "upMbps", "up_mbps", "up-mbps", "uploadBandwidth", "upload-bandwidth", "upload_bandwidth"][..],
                    "Hysteria2 up",
                ),
                (
                    &["down", "downMbps", "down_mbps", "down-mbps", "downloadBandwidth", "download-bandwidth", "download_bandwidth"][..],
                    "Hysteria2 down",
                ),
            ] {
                if let Err(e) = bandwidth_mbps(settings, keys, label) {
                    push(&mut issues, e);
                }
            }
            if let Err(e) = setting_bool_alias(
                settings,
                &["ignoreClientBandwidth", "ignore_client_bandwidth", "ignore-client-bandwidth"],
                "settings.ignoreClientBandwidth",
            ) {
                push(&mut issues, e);
            }
            if let Err(e) = hy2_bbr_profile(settings) {
                push(&mut issues, e);
            }
            match hy2_hop_interval(settings) {
                Ok(Some(_)) if hopping.is_none() && ports_range.is_none() => {
                    push(
                        &mut issues,
                        "Hysteria2 hopInterval 需要先设置端口跳跃范围（portHopping/ports），否则切换间隔无处生效"
                            .into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            let masquerade = settings
                .get("masquerade")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if !masquerade.is_empty() {
                let lower = masquerade.to_ascii_lowercase();
                if !(lower.starts_with("https://") || lower.starts_with("http://")) {
                    push(
                        &mut issues,
                        "伪装网站必须是 http:// 或 https:// 地址（file:// 本地文件伪装不受支持）"
                            .into(),
                    );
                }
                if hy2_obfs(settings).ok().flatten().is_some() {
                    push(
                        &mut issues,
                        "Hysteria2 obfs 混淆与伪装网站不能同时启用（混淆后端口不再呈现 HTTP/3 网站）"
                            .into(),
                    );
                }
            }
        }
        "mieru" => {
            match setting_string_ci(
                settings,
                &["mieruMultiplexing", "mieru-multiplexing", "mieru_multiplexing", "multiplexing"],
            ) {
                Ok(Some(mux)) if !mux.is_empty() && mieru_multiplexing(settings).is_none() => {
                    push(&mut issues, "Mieru 多路复用级别无效".into());
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            match setting_string_ci(
                settings,
                &["mieruHandshakeMode", "mieru-handshake-mode", "mieru_handshake_mode", "handshakeMode", "handshake-mode"],
            ) {
                Ok(Some(hs)) if !hs.is_empty() && mieru_handshake_mode(settings).is_none() => {
                    push(&mut issues, "Mieru 握手模式无效".into());
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            match setting_i64(settings, &["mtu"]) {
                Ok(Some(mtu)) if mtu != 0 && !(1280..=1500).contains(&mtu) => {
                    push(&mut issues, "Mieru MTU 应在 1280-1500 之间".into());
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            if let Err(e) = mieru_port_range(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = mieru_dns_strategy(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = mieru_listen_ip(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = mieru_traffic_pattern(settings) {
                push(&mut issues, e);
            }
        }
        "naive" => {
            if let Err(e) = congestion_control(settings, "naive") {
                push(&mut issues, e);
            }
            if let Err(e) = naive_extra_headers(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = naive_insecure_concurrency(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = setting_bool(settings, "quic") {
                push(&mut issues, e);
            }
            if let Err(e) = setting_bool_alias(
                settings,
                &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"],
                "udpOverTcp",
            ) {
                push(&mut issues, e);
            }
        }
        "anytls" => {
            if let Err(e) = anytls_padding_scheme(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = setting_duration_secs(
                settings,
                &["idleSessionCheckInterval", "idle-session-check-interval", "idle_session_check_interval"],
                "AnyTLS idle-session 检查间隔",
                5..=3600,
            ) {
                push(&mut issues, e);
            }
            if let Err(e) = setting_duration_secs(
                settings,
                &["idleSessionTimeout", "idle-session-timeout", "idle_session_timeout"],
                "AnyTLS idle-session 超时",
                5..=86400,
            ) {
                push(&mut issues, e);
            }
            match setting_i64(
                settings,
                &["minIdleSession", "min-idle-session", "min_idle_session"],
            ) {
                Ok(Some(n)) if !(0..=16).contains(&n) => {
                    push(&mut issues, "AnyTLS min-idle-session 应在 0-16 之间".into());
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
        }
        "wireguard" => {
            for e in validate_wireguard_settings_collect(settings) {
                push(&mut issues, e);
            }
        }
        "tuic" => {
            if let Err(e) = congestion_control(settings, "tuic") {
                push(&mut issues, e);
            }
            if let Err(e) = tuic_disable_sni(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = tuic_fields(settings) {
                push(&mut issues, e);
            }
        }
        "shadowsocks" => {
            if let Err(e) = multiplex_opts(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = multiplex_enabled(settings) {
                push(&mut issues, e);
            }
        }
        "snell" => {
            // Version, obfs combination, obfsHost, dns
            // preference and the v6 PSK length are independent:
            // report each, not only whichever the authoritative
            // pass hits first.
            let version = match snell_version_of(settings) {
                Ok(v) => Some(v),
                Err(e) => {
                    push(&mut issues, e);
                    None
                }
            };
            match snell_obfs_mode(settings) {
                Ok(mode) => {
                    if let (Some(version), Some(mode)) = (version, mode.as_deref()) {
                        if version == 6 {
                            push(
                                &mut issues,
                                "Snell v6 不支持 obfs，请清空 obfs 或改用 v4/v5".into(),
                            );
                        } else if matches!(version, 4 | 5) && mode == "tls" {
                            push(
                                &mut issues,
                                "Snell v4/v5 的 obfs 仅支持 http（tls 仅 v1-v3），请改 obfs=http 或清空"
                                    .into(),
                            );
                        }
                    }
                }
                Err(e) => push(&mut issues, e),
            }
            match setting_string(settings, &["obfsHost", "obfs-host"]) {
                Ok(Some(host))
                    if host.contains(|c: char| {
                        c.is_whitespace()
                            || matches!(c, '/' | '@' | '#' | '?' | ':' | '_')
                    }) =>
                {
                    push(
                        &mut issues,
                        format!("Snell obfsHost 不是合法主机名: {host}"),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            match snell_dns_ip_preference(settings) {
                Ok(Some(pref)) => {
                    if let Some(version) = version {
                        if version != 6 && pref != "default" {
                            push(
                                &mut issues,
                                "Snell dnsIpPreference 仅 v6 支持，请先把 Snell 版本改为 v6 或清空该字段"
                                    .into(),
                            );
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            match setting_bool_alias(settings, &["ipv6"], "settings.ipv6") {
                Ok(Some(_)) if version == Some(6) => {
                    push(
                        &mut issues,
                        "Snell v6 已用 dnsIpPreference 取代 ipv6 开关，请清空 ipv6 字段"
                            .into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            if version == Some(6) {
                match setting_string(settings, &["password", "psk"]) {
                    Ok(Some(psk)) if !(12..=255).contains(&psk.len()) => {
                        push(
                            &mut issues,
                            format!(
                                "Snell v6 PSK 长度应在 12-255 字节之间，当前 {} 字节",
                                psk.len()
                            ),
                        );
                    }
                    Ok(_) => {}
                    Err(e) => push(&mut issues, e),
                }
            }
            match setting_string_ci(
                settings,
                &["snellMode", "snell-mode", "snell_mode"],
            ) {
                Ok(Some(mode)) if !mode.is_empty() => {
                    if version.is_some_and(|v| v != 6) {
                        push(
                            &mut issues,
                            "Snell 流量整形模式仅 v6 支持，请先把 Snell 版本改为 v6"
                                .into(),
                        );
                    }
                    match mode.to_ascii_lowercase().as_str() {
                        "default" | "unshaped" => {}
                        "unsafe-raw" => push(
                            &mut issues,
                            "Snell unsafe-raw 模式无加密无认证，面板拒绝下发；请用 default 或 unshaped"
                                .into(),
                        ),
                        _ => push(
                            &mut issues,
                            "Snell 流量整形模式无效".into(),
                        ),
                    }
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
        }
        "vmess" => {
            if let Err(e) = vmess_alter_id(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = vmess_cipher(settings) {
                push(&mut issues, e);
            }
            if let Err(e) = vmess_flags(settings) {
                push(&mut issues, e);
            }
        }
        _ => {}
    }
    // Cross-protocol residue and shared knobs: the authoritative
    // pass stops at the first of these, so a row carrying e.g. a
    // bad packetEncoding *and* bad fallbacks *and* a residue
    // udpOverTcp reported one problem per sync attempt. Each
    // independent check runs here with the authoritative
    // wording (exact duplicates dedupe above).
    {
        if let Some(v) = settings.get("backendPort") {
            let nonzero = v.as_i64().is_some_and(|n| n != 0)
                || v.as_str()
                    .is_some_and(|t| !t.trim().is_empty() && t.trim() != "0");
            if nonzero {
                push(
                    &mut issues,
                    "backendPort 不受支持（无对应内核字段），请清空该字段".into(),
                );
            }
        }
        if hopping.is_some() && proto != "hysteria2" {
            push(&mut issues, "端口跳跃仅支持 Hysteria2 入站".into());
        }
        if hopping.is_some() && kernel_type != "singbox" {
            push(
                &mut issues,
                "端口跳跃需要 sing-box 内核的 Hysteria2 入站".into(),
            );
        }
        if ports_range.is_some() && proto != "hysteria2" {
            push(
                &mut issues,
                "ports/mport 端口跳跃仅支持 Hysteria2 入站".into(),
            );
        }
        let masquerade = settings
            .get("masquerade")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if !masquerade.is_empty() && (proto != "hysteria2" || kernel_type != "singbox") {
            push(
                &mut issues,
                "伪装网站仅支持 sing-box 内核的 Hysteria2 入站".into(),
            );
        }
        // packetEncoding shape + protocol gate.
        let packet_meaningful = ["packetEncoding", "packet-encoding", "packet_encoding"]
            .iter()
            .any(|k| match settings.get(k) {
                None | Some(Value::Null) => false,
                Some(Value::String(t)) => !t.trim().is_empty(),
                Some(_) => true,
            });
        if packet_meaningful {
            if !matches!(proto.as_str(), "vless" | "vmess") {
                push(
                    &mut issues,
                    "packetEncoding 仅适用于 VLESS/VMess 入站".into(),
                );
            }
            if let Err(e) = vless_packet_encoding(settings) {
                push(&mut issues, e);
            }
        }
        // VMess residue on other protocols.
        if proto != "vmess" {
            match vmess_alter_id(settings) {
                Ok(n) if n > 0 => {
                    push(&mut issues, "alterId 仅适用于 VMess 入站".into());
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            match vmess_flags(settings) {
                Ok((global_padding, authenticated_length))
                    if global_padding == Some(true)
                        || authenticated_length == Some(true) =>
                {
                    push(
                        &mut issues,
                        "globalPadding/authenticatedLength 仅适用于 VMess 入站"
                            .into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
        }
        // Boolean knob shapes + protocol gates.
        for (key, aliases) in [
            ("supportX25519Mlkem768", SUPPORT_X25519_MLKEM768_KEYS),
            ("udp", &["udp"][..]),
            ("udpOverTcp", &["udpOverTcp", "udp-over-tcp", "udp_over_tcp"][..]),
            (
                "tcpFastOpen",
                &["tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo"][..],
            ),
            ("quic", &["quic"][..]),
        ] {
            match setting_bool_alias(settings, aliases, key) {
                Ok(Some(true)) => match key {
                    "supportX25519Mlkem768"
                        if !matches!(proto.as_str(), "vless" | "vmess" | "trojan") =>
                    {
                        push(
                            &mut issues,
                            "supportX25519Mlkem768 仅适用于 VLESS/VMess/Trojan 入站"
                                .into(),
                        );
                    }
                    "udpOverTcp"
                        if !matches!(proto.as_str(), "shadowsocks" | "naive") =>
                    {
                        push(
                            &mut issues,
                            "udpOverTcp 仅适用于 Shadowsocks/Naive 入站".into(),
                        );
                    }
                    "quic" if proto != "naive" => {
                        push(&mut issues, "quic 仅适用于 Naive 入站".into());
                    }
                    _ => {}
                },
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
        }
        match multiplex_enabled(settings) {
            Ok(Some(true)) if proto != "shadowsocks" => {
                push(
                    &mut issues,
                    "multiplex 仅适用于 Shadowsocks 入站".into(),
                );
            }
            Ok(_) => {}
            Err(e) => push(&mut issues, e),
        }
        if proto != "shadowsocks" {
            match multiplex_opts(settings) {
                Ok(opts) if !opts.is_empty() => {
                    push(
                        &mut issues,
                        "multiplexOpts 仅适用于 Shadowsocks 入站".into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
        }
        // TUIC / Naive residue.
        if proto != "tuic" {
            match setting_string_ci(
                settings,
                &["udpRelayMode", "udp_relay_mode", "udp-relay-mode"],
            ) {
                Ok(Some(_)) => {
                    push(
                        &mut issues,
                        "udpRelayMode 仅适用于 TUIC 入站".into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            match tuic_disable_sni(settings) {
                Ok(Some(true)) => {
                    push(&mut issues, "disableSni 仅适用于 TUIC 入站".into());
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            match tuic_fields(settings) {
                Ok((auth_timeout, heartbeat, zero_rtt, udp_over_stream))
                    if auth_timeout.is_some()
                        || heartbeat.is_some()
                        || zero_rtt == Some(true)
                        || udp_over_stream == Some(true) =>
                {
                    push(
                        &mut issues,
                        "authTimeout/heartbeat/zeroRtt/udpOverStream 仅适用于 TUIC 入站"
                            .into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
        }
        if proto != "naive" {
            match naive_extra_headers(settings) {
                Ok(Some(_)) => {
                    push(
                        &mut issues,
                        "extraHeaders 仅适用于 Naive 入站".into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
            match naive_insecure_concurrency(settings) {
                Ok(Some(_)) => {
                    push(
                        &mut issues,
                        "insecureConcurrency 仅适用于 Naive 入站".into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
        }
        // SS subscription-users switch shape + gate.
        match setting_bool_alias(
            settings,
            &["ssSubscriptionUsers", "ss-subscription-users", "ss_subscription_users"],
            "settings.ssSubscriptionUsers",
        ) {
            Ok(Some(true)) if proto != "shadowsocks" => {
                push(
                    &mut issues,
                    "订阅用户开关仅适用于 Shadowsocks 入站".into(),
                );
            }
            Ok(_) => {}
            Err(e) => push(&mut issues, e),
        }
        // udpOverTcpVersion shape + gate.
        if let Some(v) = [
            "udpOverTcpVersion",
            "udp-over-tcp-version",
            "udp_over_tcp_version",
        ]
        .iter()
        .find_map(|k| settings.get(*k))
        {
            if !v.is_null() {
                let version = v
                    .as_i64()
                    .or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()));
                if !matches!(version, Some(1 | 2)) {
                    push(&mut issues, "udpOverTcpVersion 必须是 1 或 2".into());
                }
                if proto != "shadowsocks" {
                    push(
                        &mut issues,
                        "udpOverTcpVersion 仅适用于 Shadowsocks 入站".into(),
                    );
                }
            }
        }
        for key in ["dialerProxy", "detour"] {
            if let Some(v) = settings.get(key) {
                if !v.is_null() && !v.is_string() {
                    push(&mut issues, format!("settings.{key} 必须是字符串"));
                }
            }
        }
        // Fallbacks shape, independent of the form gate.
        let extra_obj_fb = normalize_extra(extra);
        for (where_, fallbacks) in [
            ("settings", settings.get("fallbacks")),
            (
                "高级配置 settings",
                extra_obj_fb
                    .get("settings")
                    .and_then(|s| s.get("fallbacks")),
            ),
        ] {
            let Some(fallbacks) = fallbacks else { continue };
            if fallbacks.is_null()
                || fallbacks.as_array().is_some_and(|a| a.is_empty())
            {
                continue;
            }
            if let Err(e) = validate_fallbacks(fallbacks) {
                push(&mut issues, format!("{where_}.{e}"));
            }
        }
        if matches!((kernel_type, proto.as_str()), ("singbox", "trojan")) {
            if let Err(e) = singbox_fallbacks(settings) {
                push(&mut issues, e);
            }
        }
        // Generic dnsStrategy enum on non-Mieru rows (Mieru is
        // checked in its own arm, dual_stack spellings included).
        if proto != "mieru" {
            if let Err(e) = generic_dns_strategy(settings) {
                push(&mut issues, e);
            }
            match setting_string(
                settings,
                &["dualStack", "dual-stack", "dual_stack"],
            ) {
                Ok(Some(_)) => {
                    push(
                        &mut issues,
                        "portRange/trafficPattern/dualStack 仅适用于 Mieru 入站"
                            .into(),
                    );
                }
                Ok(_) => {}
                Err(e) => push(&mut issues, e),
            }
        }
    }
    // Advanced extra problems collect alongside settings ones.
    let extra_obj = normalize_extra(extra);
    if matches!(kernel_type, "xray" | "singbox")
        && extra_obj.as_object().is_some_and(|o| !o.is_empty())
    {
        for e in validate_advanced_extra_collect(&extra_obj) {
            push(&mut issues, e);
        }
        for e in extra_top_key_issues(kernel_type, &proto, &extra_obj) {
            push(&mut issues, e);
        }
    }
    issues
}

/// ACME DNS-01 provider completeness, collecting: a provider
/// without its key (or alidns without its secret), a key
/// without a provider, an unknown provider, or ACME fields
/// riding on a non-ACME cert mode must never silently degrade
/// to HTTP-01 / no challenge — the operator configured DNS-01
/// precisely because HTTP-01 cannot work on that node.
fn validate_acme_fields_collect(
    security: &Value,
    cert_mode: &str,
    ctx: &str,
) -> Vec<String> {
    let mut issues: Vec<String> = Vec::new();
    let mut field = |key: &str, issues: &mut Vec<String>| -> String {
        match security.get(key) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(t)) => t.trim().to_string(),
            Some(other) => {
                issues.push(format!(
                    "{ctx}security.{key} 必须是字符串（当前类型为 {}）",
                    value_type_name(other)
                ));
                String::new()
            }
        }
    };
    let provider = field("acmeDns", &mut issues).to_ascii_lowercase();
    let key = field("acmeDnsKey", &mut issues);
    let secret = field("acmeDnsSecret", &mut issues);
    let email = field("acmeEmail", &mut issues);
    if cert_mode != "acme" {
        if !provider.is_empty() || !key.is_empty() || !secret.is_empty() {
            issues.push(format!(
                "{ctx}ACME DNS 验证字段（acmeDns/acmeDnsKey/acmeDnsSecret）仅适用于 certMode=acme，当前 certMode={}，请清空或改 certMode=acme",
                if cert_mode.is_empty() { "（未设置）" } else { cert_mode }
            ));
        }
        return issues;
    }
    if !email.is_empty() && !email.contains('@') {
        issues.push(format!("{ctx}ACME 邮箱 acmeEmail 不是合法邮箱地址"));
    }
    match provider.as_str() {
        "" => {
            if !key.is_empty() || !secret.is_empty() {
                issues.push(format!(
                    "{ctx}已填写 ACME DNS 凭据（acmeDnsKey/acmeDnsSecret）但未选择 DNS 服务商 acmeDns（cloudflare/alidns），拒绝静默降级为 HTTP 验证；请补选服务商或清空凭据"
                ));
            }
        }
        "cloudflare" => {
            if key.is_empty() {
                issues.push(format!(
                    "{ctx}ACME DNS 服务商为 cloudflare 但缺少 acmeDnsKey（API Token），拒绝静默降级为 HTTP 验证；请补填 Token 或清空 acmeDns 改用 HTTP 验证"
                ));
            }
            if !secret.is_empty() {
                issues.push(format!(
                    "{ctx}cloudflare DNS 验证不需要 acmeDnsSecret，请清空该字段"
                ));
            }
        }
        "alidns" => {
            if key.is_empty() || secret.is_empty() {
                issues.push(format!(
                    "{ctx}ACME DNS 服务商为 alidns 但 acmeDnsKey/acmeDnsSecret 不完整（需要 AccessKey ID 与 Secret），拒绝静默降级为 HTTP 验证；请补齐或清空 acmeDns 改用 HTTP 验证"
                ));
            }
        }
        other => {
            issues.push(format!(
                "{ctx}ACME DNS 服务商 acmeDns={other} 不受支持（支持 cloudflare/alidns，留空为 HTTP 验证），拒绝静默降级为 HTTP 验证"
            ));
        }
    }
    issues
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
            return Err(format!(
                "{ctx}{what} 必须是 JSON 对象（当前类型为 {}）",
                value_type_name(obj)
            ));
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
            "{ctx}未知内核类型（支持: {}）",
            kernels.iter().map(|k| k.r#type.as_str()).collect::<Vec<_>>().join("/")
        ));
    };
    let Some(proto_cap) = kernel.protocols.iter().find(|p| p.protocol == proto) else {
        return Err(format!(
            "{ctx}该协议不被内核 {kernel_type} 支持（支持: {}）",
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
            "{ctx}协议 {proto} 在内核 {kernel_type} 下不支持该 transport={net}（支持: {}）",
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
            "{ctx}协议 {proto} + transport={net} 在内核 {kernel_type} 下不支持该 security={sec}（支持: {}）",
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
    if matches!(proto.as_str(), "hysteria2" | "tuic" | "wireguard") && mux_port > 0 {
        return Err(format!(
            "{ctx}{} 是 UDP 协议，不支持 TCP SNI mux，请取消 mux 端口",
            proto.to_uppercase()
        ));
    }
    if proto == "shadowsocks" {
        if let Some(issue) = ss_local_plugin_issue(settings, &sec) {
            return Err(format!("{ctx}{issue}"));
        }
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
                        "{ctx}Shadowsocks method 无效（支持 2022-blake3-aes-128-gcm/2022-blake3-aes-256-gcm/2022-blake3-chacha20-poly1305/aes-256-gcm/aes-128-gcm/chacha20-ietf-poly1305/xchacha20-ietf-poly1305，留空默认 {SS_DEFAULT_METHOD}）"
                    ));
                }
            }
            Some(other) => {
                return Err(format!("{ctx}settings.method 必须是字符串"));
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
                    "{ctx}settings.password 必须是字符串"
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
    let cert_mode = cert_mode_of(security, ctx)?;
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
            aliased_string(security, keys, "security.certFile", |v| v.to_string())
                .map(|v| v.unwrap_or_default())
                .map_err(|e| format!("{ctx}{e}"))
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
        } else if cert_file.is_empty() {
            // security=tls with no certMode and no cert/key pair
            // renders a TLS listener with no certificate at all
            // (kernel start failure / empty tls block). An empty
            // certMode is only the legacy spelling of file mode
            // when the pair is present (ensure normalizes it to
            // certMode=file on save/sync).
            return Err(format!(
                "{ctx}security=tls 未设置 certMode 且未填写 certFile/keyFile，入站将没有证书可用；请选择 certMode=self/file/acme（file 需成对填写 certFile 与 keyFile）"
            ));
        }
        validate_sni_fields(security, ctx)?;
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
            if let Some(key) = fingerprint_residue_key(security) {
                return Err(format!(
                    "{ctx}协议 {proto} 为 QUIC/Naive，无 uTLS fingerprint，请清空 security.{key}"
                ));
            }
        }
    }
    // ALPN shape + QUIC narrowing: Hysteria2/TUIC negotiate h3
    // only; a stored h2/http1.1 residual (from a TCP protocol
    // edit) is rejected here instead of failing every handshake.
    validate_alpn_fields(security, &proto, ctx)?;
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
    if let Some(e) = validate_acme_fields_collect(security, &cert_mode, ctx)
        .into_iter()
        .next()
    {
        return Err(e);
    }
    if sec == "shadowtls" && !(kernel_type == "singbox" && proto == "shadowsocks") {
        return Err(format!(
            "{ctx}ShadowTLS 目前仅支持 sing-box + Shadowsocks 组合"
        ));
    }
    validate_shadowtls_fields(security, &sec, ctx)?;
    validate_fingerprint_fields(security, &kernel_type)
        .map_err(|e| format!("{ctx}{e}"))?;
    // Certificate pinning fingerprint (client-side; subscription
    // rendering consumes it), under every stored alias.
    validate_cert_fingerprint_fields(security).map_err(|e| format!("{ctx}{e}"))?;
    validate_insecure_fields(security, ctx)?;
    if sec == "reality" {
        validate_reality_fields(security, ctx)?;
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
            return Err(format!("{ctx}settings.flow 必须是字符串"));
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
            return Err(format!("{ctx}settings.{key} 必须是字符串"));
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
        if !valid_mlkem_string(val) {
            return Err(format!(
                "{ctx}VLESS Encryption 的 {key} 无效：请关闭 Encryption 开关，或填入 xray vlessenc 生成的 mlkem768x25519plus 密钥串"
            ));
        }
    }
    // Bare `vlessEncryption` toggle with no key strings: the
    // save route reconciles it into a generated/restored pair
    // (and strips the flag), so a stored bare flag means the
    // row arrived via import/backup/stock data and would
    // render decryption="none" — plaintext while the operator
    // believes Encryption is on. Reject it at save/render/
    // precheck like the parts-only form below. A flag riding
    // alongside a decryption string is redundant and kept;
    // `false` alongside stored halves contradicts them
    // (subscriptions would still hand out the encryption
    // string), so that is an explicit error too.
    match vless_encryption_flag(settings).map_err(|e| format!("{ctx}{e}"))? {
        Some(true) => {
            if proto != "vless" {
                return Err(format!(
                    "{ctx}VLESS Encryption（vlessEncryption）仅适用于 VLESS 入站，协议 {proto} 请清空该字段"
                ));
            }
            if kernel_type != "xray" {
                return Err(format!(
                    "{ctx}VLESS Encryption（vlessEncryption）仅支持 Xray 内核，{kernel_type} 不支持，请关闭 Encryption 开关或改用 Xray 内核"
                ));
            }
            let (_, dec) = vless_encryption_strings(settings)
                .map_err(|e| format!("{ctx}{e}"))?;
            if dec.is_none() {
                return Err(format!(
                    "{ctx}VLESS Encryption 只配置了裸标志（vlessEncryption），缺少完整 encryption/decryption 密钥串，拒绝降级为明文；请在面板开启 Encryption 生成密钥对，或清空 vlessEncryption"
                ));
            }
        }
        Some(false) => {
            let (enc, dec) = vless_encryption_strings(settings)
                .map_err(|e| format!("{ctx}{e}"))?;
            if enc.is_some() || dec.is_some() {
                return Err(format!(
                    "{ctx}vlessEncryption=false 与已存的 encryption/decryption 密钥串矛盾，订阅仍会下发加密串；请删除 vlessEncryption 标志，或清空密钥串关闭 Encryption"
                ));
            }
        }
        None => {}
    }
    // Parts-only Encryption (Surge/Loon encryption-mode/rtt/
    // public-keys spellings, any alias) has no server string to
    // render: accepting it would run plaintext VLESS while the
    // operator believes Encryption is on. Parts alongside a
    // complete encryption+decryption pair are redundant and kept.
    if vless_encryption_parts_present(settings) {
        if proto != "vless" {
            return Err(format!(
                "{ctx}VLESS Encryption 分片字段（encryptionMode/encryptionRtt/encryptionPublicKeys）仅适用于 VLESS 入站，协议 {proto} 请清空该字段"
            ));
        }
        if kernel_type != "xray" {
            return Err(format!(
                "{ctx}VLESS Encryption（encryptionMode/encryptionRtt/encryptionPublicKeys）仅支持 Xray 内核，{kernel_type} 不支持，请关闭 Encryption 开关或改用 Xray 内核"
            ));
        }
        let (enc, dec) = vless_encryption_strings(settings)
            .map_err(|e| format!("{ctx}{e}"))?;
        if enc.is_none() || dec.is_none() {
            return Err(format!(
                "{ctx}VLESS Encryption 只配置了分片字段（encryptionMode/encryptionRtt/encryptionPublicKeys），缺少完整 encryption/decryption 密钥串，拒绝降级为明文；请补齐 xray vlessenc 生成的完整密钥串，或清空分片字段"
            ));
        }
    }
    // Encryption-only (client string stored, no server
    // decryption): the inbound would render decryption="none"
    // (plaintext) while subscriptions hand out the encryption
    // string — clients then fail, or worse the operator
    // believes Encryption is on. Decryption-only is the
    // legitimate server form (share formats skip it); the
    // reverse is never usable, so save/render/precheck all
    // reject it instead of silently running plaintext.
    if proto == "vless" && kernel_type == "xray" {
        let (enc, dec) = vless_encryption_strings(settings)
            .map_err(|e| format!("{ctx}{e}"))?;
        if enc.is_some() && dec.is_none() {
            return Err(format!(
                "{ctx}VLESS Encryption 只配置了客户端 encryption 串，缺少服务端 decryption 串，入站会以明文运行而订阅下发加密串；请补齐 xray vlessenc 生成的 decryption，或清空 encryption"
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
                    "{ctx}证书路径不在允许目录内（允许 /etc/ssl、/etc/letsencrypt、/var/lib/flyx*、/opt/flyx）"
                ));
            }
        }
    }
    Ok(())
}

/// Render-time combo check for a stored inbound row.
pub fn validate_inbound_combo(kernel_type: &str, ib: &InboundRow) -> Result<()> {
    // acceptProxyProtocol renders only into Xray streamSettings
    // sockopt; on any other kernel the flag would be stored and
    // silently do nothing while the operator expects PROXY
    // headers to be consumed.
    let kernel_norm = kernel_type.trim().to_ascii_lowercase();
    if ib.accept_proxy_protocol && kernel_norm != "xray" {
        return Err(anyhow!(
            "入站 {} acceptProxyProtocol（PROXY protocol 接受）仅支持 Xray 内核，当前内核 {kernel_norm} 不会生效，请关闭该选项或改用 Xray 内核",
            ib.id
        ));
    }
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

/// Collecting combo check for the stock precheck: the render
/// path stops at the first combo error (one `last_error`), but
/// the operator cleaning up legacy rows needs every problem on
/// the inbound in one pass — missing SNI *and* a lone cert/key
/// *and* QUIC fingerprint residue, not one per sync attempt.
/// Runs the authoritative single-error check first, then the
/// independent sub-checks below with identical wording, so an
/// issue both raise is reported once (exact-string dedupe) and
/// the rest accumulate. Sub-checks whose inputs are meaningless
/// after an earlier failure (unknown type fields, non-object
/// blobs) are skipped rather than guessed at.
fn combo_collect_issues(kernel_type: &str, ib: &InboundRow) -> Vec<String> {
    let ctx = format!("入站 {} ", ib.id);
    let mut issues: Vec<String> = Vec::new();
    let mut push = |issues: &mut Vec<String>, reason: String| {
        if !issues.contains(&reason) {
            issues.push(reason);
        }
    };
    if let Err(e) = validate_inbound_combo(kernel_type, ib) {
        push(&mut issues, e.to_string());
    }
    let kernel_type = kernel_type.trim().to_ascii_lowercase();
    let proto = ib.protocol.trim().to_ascii_lowercase();
    let (transport, security, settings, extra) =
        (&ib.transport, &ib.security, &ib.settings, &ib.extra);
    for (what, obj) in [
        ("transport", transport),
        ("security", security),
        ("settings", settings),
    ] {
        if !obj.is_object() && !obj.is_null() {
            push(
                &mut issues,
                format!(
                    "{ctx}{what} 必须是 JSON 对象（当前类型为 {}）",
                    value_type_name(obj)
                ),
            );
        }
    }
    // A non-object section or a non-string `type` field does
    // not stop the rest of the collection: the operator gets
    // the type error *and* every other problem on the row in
    // one pass. Dependent checks run against the protocol
    // default transport / no security, which is what render
    // would fall back to for such a row.
    let empty_obj = json!({});
    let transport = if transport.is_object() { transport } else { &empty_obj };
    let security = if security.is_object() { security } else { &empty_obj };
    let settings = if settings.is_object() { settings } else { &empty_obj };
    let net = match type_field(transport, default_transport(&proto), "transport") {
        Ok(n) => normalize_net(&n),
        Err(e) => {
            push(&mut issues, format!("{ctx}{e}"));
            default_transport(&proto).to_string()
        }
    };
    let sec = match type_field(security, "none", "security") {
        Ok(n) => n,
        Err(e) => {
            push(&mut issues, format!("{ctx}{e}"));
            "none".to_string()
        }
    };

    for e in validate_inbound_settings_collect(&kernel_type, &proto, settings, extra) {
        push(&mut issues, format!("{ctx}{e}"));
    }
    if let Err(e) = validate_transport_fields(&kernel_type, &net, transport) {
        push(&mut issues, format!("{ctx}{e}"));
    }
    if proto == "hysteria2" && ib.mux_port > 0 {
        push(
            &mut issues,
            format!("{ctx}Hysteria2 是 QUIC/UDP 协议，不支持 SNI mux，请取消 mux 端口"),
        );
    }
    if proto == "mieru" && ib.mux_port > 0 {
        push(
            &mut issues,
            format!("{ctx}Mieru 不支持 SNI mux（无法绑定 loopback），请取消 mux 端口"),
        );
    }
    if proto == "shadowsocks" {
        if let Some(issue) = ss_local_plugin_issue(settings, &sec) {
            push(&mut issues, format!("{ctx}{issue}"));
        }
        match settings.get("method") {
            None | Some(Value::Null) => {}
            Some(Value::String(raw)) => {
                let raw = raw.trim();
                if !raw.is_empty() && normalize_ss_method(raw).is_none() {
                    push(&mut issues, format!(
                        "{ctx}Shadowsocks method 无效（支持 2022-blake3-aes-128-gcm/2022-blake3-aes-256-gcm/2022-blake3-chacha20-poly1305/aes-256-gcm/aes-128-gcm/chacha20-ietf-poly1305/xchacha20-ietf-poly1305，留空默认 {SS_DEFAULT_METHOD}）"
                    ));
                }
            }
            Some(_) => push(
                &mut issues,
                format!("{ctx}settings.method 必须是字符串"),
            ),
        }
        let method = ss_method_from_settings(settings);
        match settings.get("password") {
            None | Some(Value::Null) => {}
            Some(Value::String(pwd)) => {
                if !pwd.trim().is_empty() {
                    if let Err(e) = normalize_ss2022_server_psk(&method, pwd) {
                        push(&mut issues, format!("{ctx}{e}"));
                    }
                }
            }
            Some(_) => push(
                &mut issues,
                format!("{ctx}settings.password 必须是字符串"),
            ),
        }
    }
    if matches!(proto.as_str(), "trojan" | "anytls" | "naive" | "hysteria2" | "tuic")
        && !matches!(sec.as_str(), "tls" | "reality")
    {
        push(
            &mut issues,
            format!("{ctx}协议 {proto} 必须启用 TLS/Reality，当前 security={sec}"),
        );
    }
    let cert_mode = match cert_mode_of(security, &ctx) {
        Ok(m) => m,
        Err(e) => {
            push(&mut issues, e);
            String::new()
        }
    };
    if proto == "vmess" {
        if let Err(e) = validate_vmess_security_combo(settings, &sec) {
            push(&mut issues, format!("{ctx}{e}"));
        }
    }
    if proto == "naive" && cert_mode == "self" {
        push(&mut issues, format!(
            "{ctx}Naive 不支持自签名证书（certMode=self），请改用 file/acme 可信证书"
        ));
    }
    // Certificate/key pairing, SNI presence, QUIC fingerprint:
    // the trio legacy rows most often carry together.
    {
        let mut cert_path = |keys: &[&str], issues: &mut Vec<String>| -> String {
            match aliased_string(security, keys, "security.certFile", |v| v.to_string()) {
                Ok(v) => v.unwrap_or_default(),
                Err(e) => {
                    push(issues, format!("{ctx}{e}"));
                    String::new()
                }
            }
        };
        let cert_file = cert_path(&["certFile", "certPath"], &mut issues);
        let key_file = cert_path(&["keyFile", "keyPath"], &mut issues);
        if sec != "tls" {
            if cert_mode == "file" || cert_mode == "acme" {
                push(&mut issues, format!(
                    "{ctx}certMode={cert_mode} 仅适用于 security=tls，当前 security={sec}，请清空 certMode"
                ));
            }
            if !cert_file.is_empty() || !key_file.is_empty() {
                push(&mut issues, format!(
                    "{ctx}certFile/keyFile 仅适用于 security=tls，当前 security={sec}，请清空证书路径"
                ));
            }
        } else if cert_mode == "file" {
            if cert_file.is_empty() || key_file.is_empty() {
                push(&mut issues, format!(
                    "{ctx}certMode=file 需要同时填写 certFile 与 keyFile（证书与私钥必须成对）"
                ));
            }
        } else if cert_mode == "self" || cert_mode == "acme" {
            if !cert_file.is_empty() || !key_file.is_empty() {
                push(&mut issues, format!(
                    "{ctx}certMode={cert_mode} 不使用 certFile/keyFile，请清空证书路径或改 certMode=file"
                ));
            }
        } else if cert_file.is_empty() != key_file.is_empty() {
            push(&mut issues, format!(
                "{ctx}certFile 与 keyFile 必须成对填写（当前只填了{}）",
                if cert_file.is_empty() { "keyFile" } else { "certFile" }
            ));
        } else if cert_file.is_empty() {
            push(&mut issues, format!(
                "{ctx}security=tls 未设置 certMode 且未填写 certFile/keyFile，入站将没有证书可用；请选择 certMode=self/file/acme（file 需成对填写 certFile 与 keyFile）"
            ));
        }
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
                    push(&mut issues, format!(
                        "{ctx}证书路径不在允许目录内（允许 /etc/ssl、/etc/letsencrypt、/var/lib/flyx*、/opt/flyx）"
                    ));
                }
            }
        }
        if let Err(e) = validate_sni_fields(security, &ctx) {
            push(&mut issues, e);
        }
        if matches!(
            proto.as_str(),
            "naive" | "hysteria2" | "tuic" | "anytls" | "trojan" | "vless" | "vmess"
        ) && matches!(sec.as_str(), "tls" | "reality")
            && resolve_sni(security).trim().is_empty()
        {
            push(&mut issues, format!(
                "{ctx}协议 {proto} + security={sec} 需要填写 SNI（证书域名/Reality 伪装域名），不能为空"
            ));
        }
        if matches!(proto.as_str(), "hysteria2" | "tuic" | "naive") {
            if let Some(key) = fingerprint_residue_key(security) {
                push(&mut issues, format!(
                    "{ctx}协议 {proto} 为 QUIC/Naive，无 uTLS fingerprint，请清空 security.{key}"
                ));
            }
        }
    }
    if let Err(e) = validate_alpn_fields(security, &proto, &ctx) {
        push(&mut issues, e);
    }
    if fallback_configured(settings, extra) && (net != "tcp" || sec != "tls") {
        push(&mut issues, format!(
            "{ctx}fallback/fallbacks 仅支持 TCP+TLS 入站，当前 transport={net} security={sec}，请删除 fallback 或改 TCP+TLS"
        ));
    }
    if cert_mode == "acme" {
        if kernel_type != "singbox" {
            push(&mut issues, format!(
                "{ctx}ACME 自动证书目前仅支持 sing-box 内核（证书在 agent 所在机器上由 sing-box 申请）"
            ));
        }
        let sni = resolve_sni(security);
        if sni.is_empty() || sni.parse::<std::net::IpAddr>().is_ok() {
            push(&mut issues, format!(
                "{ctx}ACME 需要填写解析到本节点的域名（SNI），不能是 IP 或空"
            ));
        }
    }
    for e in validate_acme_fields_collect(security, &cert_mode, &ctx) {
        push(&mut issues, e);
    }
    if sec == "shadowtls" && !(kernel_type == "singbox" && proto == "shadowsocks") {
        push(
            &mut issues,
            format!("{ctx}ShadowTLS 目前仅支持 sing-box + Shadowsocks 组合"),
        );
    }
    if let Err(e) = validate_shadowtls_fields(security, &sec, &ctx) {
        push(&mut issues, e);
    }
    if let Err(e) = validate_fingerprint_fields(security, &kernel_type) {
        push(&mut issues, format!("{ctx}{e}"));
    }
    if let Err(e) = validate_cert_fingerprint_fields(security) {
        push(&mut issues, format!("{ctx}{e}"));
    }
    if let Err(e) = validate_insecure_fields(security, &ctx) {
        push(&mut issues, e);
    }
    if sec == "reality" {
        if let Err(e) = validate_reality_fields(security, &ctx) {
            push(&mut issues, e);
        }
    }
    match settings.get("flow") {
        None | Some(Value::Null) => {}
        Some(Value::String(flow)) => {
            if proto == "vless" {
                if let Err(e) = validate_vless_flow(flow, &net, &sec) {
                    push(&mut issues, format!("{ctx}{e}"));
                }
            } else if !flow.trim().is_empty() {
                push(&mut issues, format!(
                    "{ctx}flow 仅适用于 VLESS 入站，协议 {proto} 请清空 flow"
                ));
            }
        }
        Some(_) => push(
            &mut issues,
            format!("{ctx}settings.flow 必须是字符串"),
        ),
    }
    for key in ["decryption", "encryption"] {
        let Some(raw) = settings.get(key) else { continue };
        if raw.is_null() {
            continue;
        }
        match raw.as_str() {
            None => push(
                &mut issues,
                format!("{ctx}settings.{key} 必须是字符串"),
            ),
            Some(val) => {
                let val = val.trim();
                if val.is_empty() || val.eq_ignore_ascii_case("none") {
                    continue;
                }
                if proto != "vless" {
                    push(&mut issues, format!(
                        "{ctx}VLESS Encryption 的 {key} 仅适用于 VLESS 入站，协议 {proto} 请清空该字段"
                    ));
                } else if kernel_type != "xray" {
                    push(&mut issues, format!(
                        "{ctx}VLESS Encryption（{key}）仅支持 Xray 内核，{kernel_type} 不支持，请关闭 Encryption 开关或改用 Xray 内核"
                    ));
                } else if !valid_mlkem_string(val) {
                    push(&mut issues, format!(
                        "{ctx}VLESS Encryption 的 {key} 无效：请关闭 Encryption 开关，或填入 xray vlessenc 生成的 mlkem768x25519plus 密钥串"
                    ));
                }
            }
        }
    }
    if vless_encryption_parts_present(settings) {
        if proto != "vless" {
            push(&mut issues, format!(
                "{ctx}VLESS Encryption 分片字段（encryptionMode/encryptionRtt/encryptionPublicKeys）仅适用于 VLESS 入站，协议 {proto} 请清空该字段"
            ));
        } else if kernel_type != "xray" {
            push(&mut issues, format!(
                "{ctx}VLESS Encryption（encryptionMode/encryptionRtt/encryptionPublicKeys）仅支持 Xray 内核，{kernel_type} 不支持，请关闭 Encryption 开关或改用 Xray 内核"
            ));
        } else {
            match vless_encryption_strings(settings) {
                Ok((Some(_), Some(_))) => {}
                Ok(_) => push(&mut issues, format!(
                    "{ctx}VLESS Encryption 只配置了分片字段（encryptionMode/encryptionRtt/encryptionPublicKeys），缺少完整 encryption/decryption 密钥串，拒绝降级为明文；请补齐 xray vlessenc 生成的完整密钥串，或清空分片字段"
                )),
                Err(_) => {}
            }
        }
    }
    // Encryption-only stock row (see validate_inbound_combo_pub):
    // precheck must name it, not just save/render.
    if proto == "vless" && kernel_type == "xray" {
        if let Ok((Some(_), None)) = vless_encryption_strings(settings) {
            push(&mut issues, format!(
                "{ctx}VLESS Encryption 只配置了客户端 encryption 串，缺少服务端 decryption 串，入站会以明文运行而订阅下发加密串；请补齐 xray vlessenc 生成的 decryption，或清空 encryption"
            ));
        }
    }
    issues
}

/// Kernel-version cross-checks for one inbound — the checks
/// save-time validation cannot do because it does not know the
/// node kernel version: Snell inbound version vs server binary
/// (v6 binary serves only v6, v5 binary serves v4/v5 on the same
/// TCP wire, v4 binary serves only v4) and the sing-box feature
/// floors (naive inbound 1.13, Hysteria2 bbrProfile / gecko obfs
/// 1.14; WireGuard endpoints 1.11 with a legacy-inbound fallback
/// in the renderer, so no issue here). Returns every problem for
/// the inbound in check order (empty = clean);
/// `build_kernel_apply_request` takes the first as its error and
/// `precheck_enabled_inbounds` collects them all, so both report
/// with one口径 and identical wording. A malformed
/// bbrProfile/obfs is an issue in its own right, whatever the
/// kernel version — matching the render path, where parsing them
/// errors before the version floor is even consulted.
fn kernel_version_issues(
    kernel_type: &str,
    kernel_version: &str,
    ib: &InboundRow,
) -> Vec<String> {
    let mut issues = Vec::new();
    // Gated on the protocol as well as the kernel: render only
    // reaches this check after the combo whitelist passed (so a
    // snell kernel holds only snell inbounds), and the precheck
    // must not pin a Snell-version complaint on some other
    // protocol's row that is already failing the combo check.
    if kernel_type == "snell" && ib.protocol == "snell" {
        match snell_version_of(&ib.settings) {
            Err(e) => issues.push(format!("入站 {} {e}", ib.id)),
            Ok(ver) => {
                let ok = match snell_kernel_major(kernel_version) {
                    6 => ver == 6,
                    5 => matches!(ver, 4 | 5),
                    4 => ver == 4,
                    _ => false,
                };
                if !ok {
                    issues.push(format!(
                        "入站 {} Snell v{ver} 与节点内核版本 {} 不匹配（v6 内核仅服务 v6 入站，v5 内核服务 v4/v5，v4 内核仅服务 v4）；请调整入站 Snell 版本或内核版本",
                        ib.id,
                        if kernel_version.trim().is_empty() { "5.0.1（默认）" } else { kernel_version.trim() }
                    ));
                }
            }
        }
    }
    if kernel_type == "xray" {
        // The rendered schema (VLESS Encryption strings, XHTTP
        // settings, Reality MLKEM toggle) needs Xray >= 26.5.9;
        // an older pinned binary rejects or silently ignores
        // fields the panel emits. Empty/latest passes (current
        // release line); an unparsable version is the download
        // spec's problem, reported separately.
        let v = kernel_version.trim().trim_start_matches('v');
        if !v.is_empty() && v != "latest" {
            let parts: Vec<u64> = v
                .split(['.', '-'])
                .take(3)
                .map(|part| part.parse::<u64>().unwrap_or(0))
                .collect();
            let parsed = v
                .split(['.', '-'])
                .next()
                .is_some_and(|m| m.parse::<u64>().is_ok());
            if parsed {
                let mut ver = [0u64; 3];
                ver[..parts.len()].copy_from_slice(&parts);
                if ver < [26, 5, 9] {
                    issues.push(format!(
                        "入站 {} 当前渲染配置需要 Xray >= 26.5.9，节点内核版本为 {}，请升级内核",
                        ib.id, kernel_version
                    ));
                }
            }
        }
    }
    if kernel_type == "singbox" {
        // AnyTLS (with padding_scheme / idle-session) landed in
        // sing-box 1.12; older binaries have no anytls inbound.
        if ib.protocol == "anytls" && !singbox_version_at_least(kernel_version, 1, 12) {
            issues.push(format!(
                "入站 {} AnyTLS 入站需要 sing-box >= 1.12，节点内核版本为 {}，请升级内核或删除该入站",
                ib.id, kernel_version
            ));
        }
        // ShadowTLS wildcard_sni landed in sing-box 1.12;
        // older binaries strict-decode-reject the wrapper.
        let sec_type = ib
            .security
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if sec_type == "shadowtls"
            && shadowtls_wrapper_options(&ib.security)
                .ok()
                .and_then(|w| w.wildcard)
                .is_some_and(|w| w != "off")
            && !singbox_version_at_least(kernel_version, 1, 12)
        {
            issues.push(format!(
                "入站 {} ShadowTLS wildcard_sni 需要 sing-box >= 1.12，节点内核版本为 {}，请升级内核或将 shadowTlsWildcardSni 改为 off",
                ib.id, kernel_version
            ));
        }
        if ib.protocol == "naive" && !singbox_version_at_least(kernel_version, 1, 13) {
            issues.push(format!(
                "入站 {} Naive 入站需要 sing-box >= 1.13，节点内核版本为 {}，请升级内核或删除该入站",
                ib.id, kernel_version
            ));
        }
        if ib.protocol == "hysteria2" {
            match hy2_bbr_profile(&ib.settings) {
                Err(e) => issues.push(format!("入站 {} {e}", ib.id)),
                Ok(Some(_)) if !singbox_version_at_least(kernel_version, 1, 14) => {
                    issues.push(format!(
                        "入站 {} Hysteria2 bbrProfile 需要 sing-box >= 1.14，节点内核版本为 {}，请升级内核或清空 bbrProfile",
                        ib.id, kernel_version
                    ));
                }
                Ok(_) => {}
            }
            match hy2_obfs(&ib.settings) {
                Err(e) => issues.push(format!("入站 {} {e}", ib.id)),
                Ok(Some(obfs))
                    if obfs["type"] == "gecko"
                        && !singbox_version_at_least(kernel_version, 1, 14) =>
                {
                    issues.push(format!(
                        "入站 {} Hysteria2 gecko obfs 需要 sing-box >= 1.14，节点内核版本为 {}，请升级内核或改用 salamander",
                        ib.id, kernel_version
                    ));
                }
                Ok(_) => {}
            }
        }
    }
    issues
}

/// Stock-row problems the combo check deliberately does not
/// reject at save time (empty credentials are generated by
/// ensure on save, so an empty one in the DB is a legacy/bypassed
/// row that render will refuse) plus cross-field inconsistencies
/// render errors on. Read-only, like the rest of the precheck.

/// Nested advanced-extra keys/types the top-level check cannot
/// see: `tls.bogus`, `transport.bogus`, `multiplex.bogus`,
/// `streamSettings.wsSettings.bogus`, a string where a bool
/// belongs, ... sing-box strict decoding refuses the whole
/// config for unknown nested fields (start-failure); Xray
/// ignores them (the operator's intent silently does nothing
/// — notice). Known-key tables are generous (kernel fields
/// the panel does not model are legitimate extra), and
/// protected paths are already sync-blocks via the combo
/// check, so they are skipped here.
fn extra_nested_issues(
    kernel_type: &str,
    ib: &InboundRow,
) -> Vec<(String, &'static str)> {
    let category: &'static str = if kernel_type == "singbox" {
        "start-failure"
    } else {
        "notice"
    };
    let extra_obj = normalize_extra(&ib.extra);
    let Some(obj) = extra_obj.as_object() else {
        return Vec::new();
    };
    // (parent path, known child keys)
    let tables: &[(&str, &[&str])] = if kernel_type == "singbox" {
        &[
            ("tls", &["enabled", "server_name", "alpn", "insecure", "certificate_path", "key_path", "certificate", "key", "utls", "reality", "acme", "ech", "min_version", "max_version", "cipher_suites", "curve_preferences", "client_authentication", "client_certificate", "client_certificate_path", "kernel_tx", "kernel_rx", "handshake_timeout"]),
            ("tls.utls", &["enabled", "fingerprint"]),
            ("tls.reality", &["enabled", "handshake", "private_key", "short_id", "max_time_difference"]),
            ("tls.reality.handshake", &["server", "server_port"]),
            ("tls.acme", &["domain", "email", "data_directory", "default_server_name", "disable_http_challenge", "disable_tls_alpn_challenge", "alternative_http_port", "alternative_tls_port", "external_account", "dns01_challenge"]),
            ("tls.acme.dns01_challenge", &["provider", "api_token", "access_key_id", "access_key_secret", "zone_token", "ttl", "propagation_delay", "propagation_timeout", "resolvers", "override_domain"]),
            ("tls.ech", &["enabled", "config", "config_path", "query_server_name"]),
            ("transport", &["type", "path", "host", "headers", "max_early_data", "early_data_header_name", "service_name", "method", "idle_timeout", "ping_timeout"]),
            ("multiplex", &["enabled", "protocol", "padding", "brutal", "max_connections", "min_streams", "max_streams"]),
            ("multiplex.brutal", &["enabled", "up_mbps", "down_mbps"]),
            ("obfs", &["type", "password", "min_packet_size", "max_packet_size"]),
            ("udp_over_tcp", &["enabled", "version"]),
            ("domain_resolver", &["server", "server_port", "strategy", "detour", "client_subnet", "disable_cache", "disable_expire", "rewrite_ttl"]),
        ]
    } else {
        &[
            ("streamSettings", &["network", "security", "tlsSettings", "realitySettings", "wsSettings", "grpcSettings", "xhttpSettings", "httpupgradeSettings", "tcpSettings", "kcpSettings", "quicSettings", "sockopt", "dsSettings"]),
            ("streamSettings.tlsSettings", &["serverName", "alpn", "certificates", "allowInsecure", "fingerprint", "echConfigList", "echForceQuery", "echSockopt", "pinnedPeerCertSha256", "verifyPeerCertByName", "enableSessionResumption", "disableSystemRoot", "masterKeyLog", "rejectUnknownSni"]),
            ("streamSettings.realitySettings", &["show", "dest", "xver", "serverNames", "privateKey", "shortIds", "minClientVer", "maxClientVer", "maxTimeDiff", "spiderX", "mldsa65Seed"]),
            ("streamSettings.wsSettings", &["path", "host", "headers", "maxEarlyData", "acceptProxyProtocol", "heartbeatPeriod"]),
            ("streamSettings.grpcSettings", &["serviceName", "multiMode", "authority", "idle_timeout", "health_check_timeout", "permit_without_stream", "initial_windows_size", "user_agent"]),
            ("streamSettings.xhttpSettings", &["path", "host", "mode", "headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionPlacement", "sessionKey", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "noGRPCHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes", "extra"]),
            ("streamSettings.httpupgradeSettings", &["path", "host", "headers", "acceptProxyProtocol"]),
            ("streamSettings.tcpSettings", &["header", "acceptProxyProtocol"]),
            ("streamSettings.sockopt", &["mark", "tcpFastOpen", "tproxy", "tcpMptcp", "penetrate", "acceptProxyProtocol", "domainStrategy", "dialerProxy", "tcpKeepAliveInterval", "tcpKeepAliveIdle", "tcpUserTimeout", "tcpWindowClamp", "tcpCongestion", "interface", "V6Only", "tcpMaxSeg", "tcpNoDelay", "customSockopt", "happyEyeballs", "addressPortStrategy"]),
            ("sniffing", &["enabled", "destOverride", "metadataOnly", "routeOnly", "domainsExcluded", "ipsExcluded", "fakeDns"]),
            ("allocate", &["strategy", "refresh", "concurrency"]),
        ]
    };
    let lookup = |path: &str| -> Option<&Value> {
        let mut cur = &extra_obj;
        for part in path.split('.') {
            cur = cur.get(part)?;
        }
        Some(cur)
    };
    let mut issues: Vec<(String, &'static str)> = Vec::new();
    for (parent, known) in tables {
        let Some(map) = lookup(parent).and_then(|v| v.as_object()) else {
            continue;
        };
        for key in map.keys() {
            let child = format!("{parent}.{key}");
            if extra_path_protected(&child) {
                continue;
            }
            if !known.contains(&key.as_str()) {
                issues.push((
                    format!(
                        "入站 {} 高级配置含未知嵌套字段 {child}，{}，请删除或修正拼写",
                        ib.id,
                        if kernel_type == "singbox" {
                            "sing-box 严格解码会拒绝整个配置"
                        } else {
                            "Xray 多半会忽略它（不会生效）"
                        }
                    ),
                    category,
                ));
            }
        }
    }
    // Mistyped known nested fields reach the kernel verbatim.
    let type_checks: &[(&str, &str)] = &[
        ("tls.enabled", "bool"), ("tls.insecure", "bool"),
        ("tls.utls.enabled", "bool"), ("tls.reality.enabled", "bool"),
        ("tls.ech.enabled", "bool"), ("multiplex.enabled", "bool"),
        ("multiplex.padding", "bool"), ("multiplex.brutal.enabled", "bool"),
        ("udp_over_tcp.enabled", "bool"), ("sniffing.enabled", "bool"),
        ("sniffing.metadataOnly", "bool"), ("sniffing.fakeDns", "bool"),
        ("streamSettings.realitySettings.show", "bool"),
        ("streamSettings.grpcSettings.multiMode", "bool"),
        ("streamSettings.sockopt.tcpFastOpen", "bool"),
        ("tls.server_name", "string"), ("transport.type", "string"),
        ("transport.path", "string"), ("transport.service_name", "string"),
        ("multiplex.protocol", "string"), ("obfs.type", "string"),
        ("streamSettings.wsSettings.path", "string"),
        ("streamSettings.grpcSettings.serviceName", "string"),
        ("tls.alpn", "array"), ("sniffing.destOverride", "array"),
        ("multiplex.brutal.up_mbps", "number"),
        ("multiplex.brutal.down_mbps", "number"),
        ("transport.max_early_data", "number"),
        ("allocate.refresh", "number"), ("allocate.concurrency", "number"),
    ];
    for (path, want) in type_checks {
        let Some(value) = lookup(path) else { continue };
        if value.is_null() || extra_path_protected(path) {
            continue;
        }
        let ok = match *want {
            "bool" => value.is_boolean(),
            "string" => value.is_string(),
            "array" => value.is_array(),
            "number" => value.is_number(),
            _ => true,
        };
        if !ok {
            issues.push((
                format!(
                    "入站 {} 高级配置 {path} 类型不合法（应为 {}，当前类型为 {}），内核可能拒绝该配置",
                    ib.id,
                    match *want {
                        "bool" => "布尔值",
                        "string" => "字符串",
                        "array" => "数组",
                        _ => "数字",
                    },
                    value_type_name(value)
                ),
                category,
            ));
        }
    }
    // extra_headers values must be strings.
    if let Some(map) = obj.get("extra_headers").and_then(|v| v.as_object()) {
        for (k, v) in map {
            if !v.is_string() {
                issues.push((
                    format!(
                        "入站 {} 高级配置 extra_headers.{k} 必须是字符串（当前类型为 {}）",
                        ib.id,
                        value_type_name(v)
                    ),
                    category,
                ));
            }
        }
    }
    issues
}

fn precheck_stock_issues(kernel_type: &str, ib: &InboundRow) -> Vec<(String, &'static str)> {
    let mut issues: Vec<(String, &'static str)> = Vec::new();
    let mut push = |reason: String, category: &'static str| {
        issues.push((reason, category));
    };
    // Port classification mirrors render exactly: the
    // effective listen port (mux_port when > 0, else port) is
    // what build_kernel_apply_request validates, so an invalid
    // effective port is a sync-block with render's wording. A
    // negative mux_port is "no mux" everywhere in render and
    // is not reported. An invalid public port behind a valid
    // mux backend still breaks the mux route/share address:
    // start-failure, not a second sync-block for one row.
    let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
    if !(1..=65535).contains(&eff_port) {
        push(
            format!(
                "入站 {} 端口不合法: {}（应在 1-65535 之间），拒绝下发截断后的端口",
                ib.id, eff_port
            ),
            "sync-block",
        );
    } else if ib.mux_port > 0 && !(1..=65535).contains(&ib.port) {
        push(
            format!(
                "入站 {} 公开端口不合法: {}（应在 1-65535 之间），端口复用路由与分享地址将不可用",
                ib.id, ib.port
            ),
            "start-failure",
        );
    }
    // Negative rate limits: the agent nft layer rejects them
    // at apply time; name each direction here.
    for (label, rate) in [
        ("上行", ib.rate_up_mbps),
        ("下行", ib.rate_down_mbps),
    ] {
        if rate < 0 {
            push(
                format!(
                    "入站 {} {label}限速不合法: {rate} Mbps（应为 0=不限速或正数），同步会被拒绝",
                    ib.id
                ),
                "sync-block",
            );
        }
    }
    let proto = ib.protocol.trim().to_ascii_lowercase();
    // Empty credentials self-heal at sync (ensure generates and
    // writes back); notice-level, not a sync blocker.
    if proto == "snell" {
        let psk = snell_psk(&ib.settings);
        if psk.trim().is_empty() {
            push(
                format!(
                    "入站 {} Snell PSK 为空，同步时将自动生成并回写",
                    ib.id
                ),
                "notice",
            );
        }
    }
    if proto == "shadowsocks" {
        let pwd = ib
            .settings
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if pwd.trim().is_empty() {
            push(
                format!(
                    "入站 {} Shadowsocks 密码为空，同步时将自动生成并回写",
                    ib.id
                ),
                "notice",
            );
        }
    }
    // Empty credentials on every ensure-healed protocol: sync
    // generates a fresh one and writes it back over the empty
    // value, so previously distributed configs stop working.
    // Notice-level (sync succeeds), but the overwrite must be
    // visible before it happens, not discovered after.
    {
        let empty_str = |obj: &Value, keys: &[&str]| {
            keys.iter().all(|k| {
                obj.get(*k)
                    .and_then(|v| v.as_str())
                    .is_none_or(|t| t.trim().is_empty())
            })
        };
        let heal_notice = |what: &str| {
            format!(
                "入站 {} {what}为空，同步时将自动生成新凭据并回写覆盖空值，已分发的客户端配置将失效，请同步后重新分发",
                ib.id
            )
        };
        // vless/vmess/tuic UUID and trojan/hysteria2/tuic/
        // anytls settings passwords are dead fields on a local
        // inbound (subscription credentials render instead);
        // ensure no longer mints them, so an empty one is not
        // a heal event and is not reported.
        if proto == "wireguard"
            && (empty_str(&ib.settings, &["privateKey", "private-key"])
                || empty_str(&ib.settings, &["peerPrivateKey", "peer-private-key"]))
        {
            push(heal_notice("WireGuard 密钥"), "notice");
        }
        let sec_type = ib
            .security
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if sec_type == "reality"
            && empty_str(&ib.security, &["realityPrivateKey", "privateKey"])
        {
            push(heal_notice("Reality 私钥"), "notice");
        }
        if sec_type == "shadowtls"
            && shadowtls_password(&ib.security).ok().flatten().is_none()
        {
            push(heal_notice("ShadowTLS 密码"), "notice");
        }
    }
    if ib.accept_proxy_protocol && kernel_type != "xray" {
        push(
            format!(
                "入站 {} acceptProxyProtocol（PROXY protocol 接受）仅支持 Xray 内核，当前内核 {kernel_type} 不会生效，请关闭该选项或改用 Xray 内核",
                ib.id
            ),
            "sync-block",
        );
    }
    // Whitelist entries render rejects (malformed / /0). Each
    // bad entry is indexed so identical errors on several
    // entries count separately instead of deduping into one.
    for (idx, part) in ib
        .whitelist_extra
        .split([',', '\n', ' '])
        .filter(|part| !part.trim().is_empty())
        .enumerate()
    {
        let t = part.trim();
        match normalize_cidr(t) {
            None => push(
                format!(
                    "入站 {} 第 {} 条白名单条目不合法（非 IP/CIDR）",
                    ib.id,
                    idx + 1
                ),
                "sync-block",
            ),
            Some(n) if n.ends_with("/0") => push(
                format!(
                    "入站 {} 第 {} 条白名单不允许 /0 全网放行",
                    ib.id,
                    idx + 1
                ),
                "sync-block",
            ),
            _ => {}
        }
    }
    // Port-hopping stated in settings vs advanced hopFrom/hopTo.
    // The advanced range itself is validated with the render
    // path's own parser: a malformed ("abc"/70000), one-sided or
    // inverted hopFrom/hopTo blocks the sync, so it must not
    // read as "unset" here.
    {
        let (hop_from, hop_to) = match advanced_hop_range(ib) {
            Ok(range) => range,
            Err(e) => {
                push(e, "sync-block");
                (0, 0)
            }
        };
        let hopping = settings_port_hopping(&ib.settings)
            .ok()
            .flatten()
            .or_else(|| {
                if proto == "hysteria2" {
                    hy2_ports_range(&ib.settings).ok().flatten()
                } else {
                    None
                }
            });
        if let Some((from, to)) = hopping {
            if hop_from > 0 && (hop_from, hop_to) != (from, to) {
                push(
                    format!(
                        "入站 {} 端口跳跃与高级配置 hopFrom/hopTo 冲突（{from}-{to} vs {hop_from}-{hop_to}），请只保留一处",
                        ib.id
                    ),
                    "sync-block",
                );
            }
        }
        if let Err(e) = settings_port_hopping(&ib.settings) {
            push(format!("入站 {} {e}", ib.id), "sync-block");
        }
    }
    // Listen must be a literal IP on every protocol: render
    // writes it verbatim into the kernel config, so a hostname
    // / host:port / garbage listen is a kernel start failure
    // the precheck can name statically. Behind the SNI mux
    // (mux_port > 0) render binds loopback and ignores the
    // listen column entirely — Snell included — so it is not
    // reported there. Mieru's settings.listen override wins
    // over the inbound listen column, as in render.
    if proto == "snell" {
        if ib.mux_port <= 0 {
            if let Err(e) = parse_listen_ip(&ib.listen) {
                push(format!("入站 {} Snell listen {e}", ib.id), "sync-block");
            }
        }
    } else if proto != "mieru" && ib.mux_port <= 0 {
        if let Err(e) = parse_listen_ip(&ib.listen) {
            push(
                format!("入站 {} listen {e}，下发后内核可能启动失败", ib.id),
                "start-failure",
            );
        }
    }
    if proto == "mieru" {
        match mieru_listen_ip(&ib.settings) {
            Err(e) => push(format!("入站 {} {e}", ib.id), "sync-block"),
            Ok(None) => {
                if let Err(e) = parse_listen_ip(&ib.listen) {
                    push(
                        format!("入站 {} Mieru listen {e}", ib.id),
                        "sync-block",
                    );
                }
            }
            Ok(Some(_)) => {}
        }
    }
    // Split/chain on kernels without routing. The collecting
    // parse names every bad rule (indexed), and the matcher
    // deep-check runs per parseable rule with its index, so
    // identical errors on different rules count separately.
    {
        let (rules, errors) = parse_split_rules_collect(ib.id, &ib.split_rules);
        for e in errors {
            push(e, "sync-block");
        }
        if matches!(kernel_type, "snell" | "mieru") {
            if ib.outbound_id > 0 || ib.default_block || !rules.is_empty() {
                push(
                    format!(
                        "入站 {} 内核 {kernel_type} 不支持入站分流/链式代理（outbound_id/default_block/split_rules 已配置），请清除分流设置",
                        ib.id
                    ),
                    "sync-block",
                );
            }
        } else {
            for (idx, rule) in rules.iter().enumerate() {
                if let Err(e) = expand_matchers(kernel_type, ib.id, rule) {
                    let msg = e.to_string();
                    let rest = msg
                        .strip_prefix(&format!("入站 {} 分流", ib.id))
                        .unwrap_or(&msg);
                    push(
                        format!("入站 {} 第 {} 条分流{}", ib.id, idx + 1, rest),
                        "sync-block",
                    );
                }
            }
        }
    }
    // Mieru portRange must contain the inbound port.
    if proto == "mieru" {
        if let Ok(Some((from, to))) = mieru_port_range(&ib.settings) {
            if !(from..=to).contains(&(ib.port as u16)) {
                push(
                    format!(
                        "入站 {} Mieru portRange {from}-{to} 必须包含入站端口 {}，请调整端口或范围",
                        ib.id, ib.port
                    ),
                    "sync-block",
                );
            }
        }
    }
    // fallbacks stated in both settings and advanced extra must
    // agree, with render's exact口径: only a non-empty native
    // array conflicts, and an extra value present at all
    // (including null, which deep-merge would substitute) must
    // equal it. An empty native array defers to extra.
    let native_fb = ib
        .settings
        .get("fallbacks")
        .filter(|f| f.as_array().is_some_and(|a| !a.is_empty()));
    let extra_obj = normalize_extra(&ib.extra);
    let extra_fb = extra_obj.get("settings").and_then(|v| v.get("fallbacks"));
    if let (Some(native), Some(extra)) = (native_fb, extra_fb) {
        if native != extra {
            push(
                format!(
                    "入站 {} fallbacks 在 settings 与高级配置中不一致，请只保留一处",
                    ib.id
                ),
                "sync-block",
            );
        }
    }
    // WireGuard render surface the combo check does not reach:
    // `wg_fields` is what both kernel renderers call, and its
    // derived-address conflicts (peerAddress .1/::1, server ==
    // client tunnel address) error at render while
    // `validate_wireguard_settings` alone passes. Run the
    // renderer's own derivation here. (Errors the combo check
    // already raises carry identical wording and dedupe in
    // the caller.)
    if proto == "wireguard" {
        if let Err(e) = wg_fields(&ib.settings) {
            push(format!("入站 {} {e}", ib.id), "sync-block");
        }
        // Key pairs that do not match: render succeeds (the
        // server uses privateKey + peerPublicKey, the client
        // conf publicKey + peerPrivateKey) but no handshake
        // can ever complete. Empty halves self-heal at sync
        // (ensure generates/derives), so only present pairs
        // are compared, by decoded bytes so a urlsafe/no-pad
        // spelling of the same key is not a false mismatch.
        for (priv_key, pub_key, label) in [
            ("privateKey", "publicKey", "服务端"),
            ("peerPrivateKey", "peerPublicKey", "客户端(peer)"),
        ] {
            let priv_s = ib
                .settings
                .get(priv_key)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let pub_s = ib
                .settings
                .get(pub_key)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if priv_s.is_empty() || pub_s.is_empty() {
                continue;
            }
            if let Ok(derived) = derive_wireguard_public_key(priv_s) {
                if wg_b64_32_bytes(pub_s) != wg_b64_32_bytes(&derived) {
                    push(
                        format!(
                            "入站 {} WireGuard {label}密钥对不匹配（{pub_key} 不是 {priv_key} 的公钥），握手永远无法完成，请重新生成或修正密钥对",
                            ib.id
                        ),
                        "start-failure",
                    );
                }
            }
        }
        // Advanced extra can restate the tunnel address
        // (sing-box `address`/`local_address`, Xray
        // `settings.address` — none of them protected paths):
        // a malformed entry reaches the kernel verbatim and
        // refuses startup, and a valid-but-different one
        // silently desyncs the kernel from the client conf
        // (which is rendered from settings).
        let extra_obj = normalize_extra(&ib.extra);
        let mut extra_addrs: Vec<(&str, &Value)> = Vec::new();
        if kernel_type == "singbox" {
            for key in ["address", "local_address"] {
                if let Some(v) = extra_obj.get(key) {
                    extra_addrs.push((key, v));
                }
            }
        }
        if kernel_type == "xray" {
            if let Some(v) =
                extra_obj.get("settings").and_then(|s| s.get("address"))
            {
                extra_addrs.push(("settings.address", v));
            }
        }
        let settings_addrs: Option<Vec<String>> = wg_fields(&ib.settings)
            .ok()
            .map(|wg| wg.address);
        for (key, value) in extra_addrs {
            let entries: Option<Vec<String>> = match value {
                Value::String(t) => Some(
                    t.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect(),
                ),
                Value::Array(items) => items
                    .iter()
                    .map(|i| i.as_str().map(|s| s.trim().to_string()))
                    .collect(),
                _ => None,
            };
            let Some(entries) = entries else {
                push(
                    format!(
                        "入站 {} 高级配置 {key} 必须是 CIDR 字符串或字符串数组，内核会拒绝该配置",
                        ib.id
                    ),
                    "start-failure",
                );
                continue;
            };
            let mut normalized: Vec<String> = Vec::new();
            let mut malformed = false;
            for entry in &entries {
                match normalize_cidr(entry) {
                    Some(cidr) => normalized.push(cidr),
                    None => malformed = true,
                }
            }
            if malformed {
                push(
                    format!(
                        "入站 {} 高级配置 {key} 含无效的隧道地址（应为 CIDR，如 10.0.0.1/32），内核会拒绝该配置",
                        ib.id
                    ),
                    "start-failure",
                );
            } else if let Some(want) = &settings_addrs {
                let mut got = normalized.clone();
                let mut want_sorted = want.clone();
                got.sort();
                want_sorted.sort();
                if got != want_sorted {
                    push(
                        format!(
                            "入站 {} 高级配置 {key} 与 settings 的 WireGuard 服务端隧道地址不一致，内核与客户端配置将对不上，请删除高级配置 {key} 或改 settings.address",
                            ib.id
                        ),
                        "start-failure",
                    );
                }
            }
        }
    }
    // Advanced-extra top-level keys outside the kernel x
    // protocol whitelist: save/render reject them
    // (extra_top_key_issues via validate_inbound_settings),
    // so the precheck names them as sync-blocks with the
    // identical wording instead of the old notice/start-
    // failure split that let a stored row look merely
    // advisory while every save/sync refused it.
    if matches!(kernel_type, "xray" | "singbox") {
        let extra_obj = normalize_extra(&ib.extra);
        for issue in extra_top_key_issues(kernel_type, &proto, &extra_obj) {
            push(format!("入站 {} {issue}", ib.id), "sync-block");
        }
        for issue in extra_nested_issues(kernel_type, ib) {
            push(issue.0, issue.1);
        }
        // merge_advanced_extra refuses extra sniffing.enabled
        // =false only when the rendered inbound carries
        // sniffing (domain split rules need it) — a render
        // error the combo check cannot see. Mirror it.
        if kernel_type == "xray"
            && extra_obj
                .get("sniffing")
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                == Some(false)
        {
            let needs_sniffing = parse_split_rules(ib.id, &ib.split_rules)
                .map(|rules| {
                    rules.iter().any(|rule| {
                        expand_matchers(kernel_type, ib.id, rule)
                            .is_ok_and(|m| !m.domains.is_empty())
                    })
                })
                .unwrap_or(false);
            if needs_sniffing {
                push(
                    format!(
                        "入站 {} 高级配置不能关闭 sniffing（分流规则依赖它提取域名）",
                        ib.id
                    ),
                    "sync-block",
                );
            }
        }
    }
    issues
}

/// Read-only stock check over every enabled local inbound: the
/// combo validation render runs (in collecting form, see
/// `combo_collect_issues`: one inbound reports its missing SNI,
/// lone cert/key and QUIC fingerprint residue together, not one
/// per sync attempt) plus the kernel-version cross-checks,
/// chain-cycle and split-matcher deep checks, and the stock
/// checks below. Render still stops at the first error and
/// reports it as that kernel's `last_error`. Lets the operator
/// see the rows that need cleanup — missing SNI, lone cert/key,
/// QUIC fingerprint residue, Snell/kernel version mismatch,
/// Snell version mixing within a kernel, empty Snell/SS2022
/// credentials, fallbacks stated inconsistently, same-node
/// port conflicts, chain cycles, hostname listens on
/// Snell/Mieru, … — in one pass.
/// Disabled inbounds are
/// skipped (they do not render); imported/external rows never
/// reach here (`load_kernel_inbounds` filters them). Pure reads:
/// no DB writes and no credential-ensuring side effects. One
/// inbound can yield several issues; an identical reason raised
/// by both the combo check and the version cross-check (a
/// malformed bbrProfile/obfs/Snell version is parsed by both) is
/// reported once.

/// Relay-whitelist stock check: render's `build_allow_list`
/// refuses a relay node with no parseable IP (the whitelist
/// would silently shrink to loopback and break the relay).
/// Read-only mirror for the precheck; a DB read failure is
/// itself an issue, never a clean bill.
fn precheck_relay_whitelist_issue(conn: &Connection, ib: &InboundRow) -> Option<String> {
    // whitelist_extra entries themselves are reported (indexed,
    // per entry) by precheck_stock_issues; re-checking them here
    // reported the same bad entry twice in one precheck. This
    // function only mirrors the relay half of build_allow_list.
    if !ib.relay_whitelist {
        return None;
    }
    let rows: std::result::Result<Vec<(String, String, String)>, String> = (|| {
        let mut stmt = conn
            .prepare(
                "SELECT COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''),
                        COALESCE(n.server_ip_v6, '')
                 FROM node_inbound_relay r
                 JOIN forward f ON f.id = r.forward_id AND f.status = 1
                 JOIN forward_port fp ON fp.forward_id = f.id
                 JOIN node n ON n.id = fp.node_id
                 WHERE r.inbound_id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mapped = stmt
            .query_map(params![ib.id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        mapped
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    })();
    match rows {
        Err(e) => Some(format!("入站 {} 中转白名单读取失败: {e}", ib.id)),
        Ok(rows) => {
            // Relay whitelist on but no enabled relay forward
            // reaches this inbound: render would emit a
            // loopback(+extra)-only whitelist and silently cut
            // the relay path. Name it instead of prechecking
            // clean (build_allow_list now errors the same way).
            if rows.is_empty() && ib.whitelist_extra.trim().is_empty() {
                return Some(format!(
                    "入站 {} 已开启中转白名单，但没有启用的中转转发指向该入站，白名单只剩回环地址会切断中转；请添加/启用中转转发，或关闭中转白名单",
                    ib.id
                ));
            }
            // Mirror build_allow_list exactly: a relay node with
            // no parseable address errors, and so does any
            // parseable candidate that is a /0 (push_validated
            // refuses it even when a sibling candidate is fine).
            let bad = rows.iter().any(|(a, b, c)| {
                let parsed: Vec<String> = [a, b, c]
                    .iter()
                    .filter_map(|cand| {
                        let t = cand.trim().trim_start_matches('[').trim_end_matches(']');
                        normalize_cidr(t)
                    })
                    .collect();
                parsed.is_empty() || parsed.iter().any(|n| n.ends_with("/0"))
            });
            bad.then(|| {
                format!(
                    "入站 {} 中转节点没有可用的 IP 地址（server_ip/server_ip_v4/server_ip_v6 均非 IP），无法生成中转白名单；请在服务器设置中填写 IP，或用额外放行补充中转机出口 IP",
                    ib.id
                )
            })
        }
    }
}

/// Whether any active subscription actually meters on this
/// kernel (read-only entitlement mirror of `clients_by_inbound`
/// + `metered_user_ids`, without the credential lazy-mint side
/// effects the precheck must not perform). Decides whether an
/// exhausted stats port range is a sync blocker or no issue
/// at all — the old unconditional notice both cried wolf on
/// unmetered kernels and under-claimed a real blocker.
fn precheck_kernel_metered(
    conn: &Connection,
    kernel_type: &str,
    inbounds: &[InboundRow],
) -> std::result::Result<bool, String> {
    let metered_ids: HashSet<i64> = inbounds
        .iter()
        .filter(|ib| inbound_metered(kernel_type, ib))
        .map(|ib| ib.id)
        .collect();
    if metered_ids.is_empty() {
        return Ok(false);
    }
    // Minimal DBs (unit tests) may lack the subscription table;
    // the real schema always has it.
    let has_subs: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'subscription')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|v| v != 0)
        .unwrap_or(false);
    if !has_subs {
        return Ok(false);
    }
    let now = Utc::now().timestamp_millis();
    let subs: Vec<(String, String, String, i32, String, String, String, i64, i32, i64, i64, i64, i64, i64, i32, i64, i32)> = {
        let mut stmt = conn
            .prepare(
                "SELECT s.uuid, s.password, s.group_ids, s.source_all, s.inbound_ids, s.source_ids, s.options,
                        s.expire_time, s.enabled, s.upload_bytes, s.download_bytes,
                        s.traffic_limit, s.ip_suspended_until,
                        s.user_id, COALESCE(u.status, 0), COALESCE(u.exp_time, 0),
                        (u.id IS NOT NULL)
                 FROM subscription s LEFT JOIN \"user\" u ON u.id = s.user_id",
            )
            .map_err(|e| format!("数据库错误：预检读取订阅失败: {e}"))?;
        let mapped = stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?,
                    r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?,
                    r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?,
                    r.get(15)?, r.get(16)?,
                ))
            })
            .map_err(|e| format!("数据库错误：预检读取订阅失败: {e}"))?;
        mapped
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| format!("数据库错误：预检读取订阅失败: {e}"))?
    };
    for (uuid, password, gids, all, ibs, srcs, opts, exp, en, up, down, limit, susp, uid, ust, uexp, uexists) in subs {
        // clients_by_inbound skips empty-credential subscriptions
        // (they render no client, so nothing meters): counting
        // them here cried wolf over an exhausted stats range
        // that sync would never allocate from.
        if uuid.trim().is_empty() || password.trim().is_empty() {
            continue;
        }
        if !subscription_is_active(en, exp, up, down, limit, susp, now)
            || !subscription_owner_active(uid, uexists != 0, ust, uexp, now)
        {
            continue;
        }
        let reached = selector_inbound_ids(conn, &gids, all != 0, &ibs, &srcs, &opts);
        if reached.intersection(&metered_ids).next().is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn precheck_enabled_inbounds(
    conn: &Connection,
) -> std::result::Result<(usize, Vec<Value>), String> {
    // LEFT JOIN: a kernel whose node row is gone still gets its
    // inbounds checked, just with an empty node name.
    // Disabled kernels do not sync, so their inbounds are not
    // checked (and not counted). DB errors propagate: an empty
    // issue list must mean "clean", never "could not look".
    let kernels: Vec<(i64, i64, String, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT k.id, k.node_id, COALESCE(n.name, ''), k.kernel_type, k.version
                 FROM node_kernel k LEFT JOIN node n ON n.id = k.node_id
                 WHERE k.enabled = 1
                 ORDER BY k.id ASC",
            )
            .map_err(|e| format!("数据库错误：预检读取内核失败: {e}"))?;
        let mapped = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .map_err(|e| format!("数据库错误：预检读取内核失败: {e}"))?;
        mapped
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| format!("数据库错误：预检读取内核失败: {e}"))?
    };
    // Load every enabled inbound once: the cross-inbound checks
    // (Snell version mixing within a kernel, same-node port
    // conflicts across kernels) need the whole stock, not one
    // kernel at a time.
    // Raw stock probe: load_kernel_inbounds reads a malformed
    // JSON blob as `{}` and drops a row whose columns have the
    // wrong type, so without this a stock row with broken
    // settings JSON prechecked clean (render then silently
    // applied defaults) and a dropped row vanished from
    // `checked`. The probe is the scope authority: DB errors
    // propagate, malformed blobs and load-dropped rows are
    // sync-block issues, and `checked` counts raw enabled rows.
    let raw_rows: Vec<(i64, i64, i64, String, String, String, String, String, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT ib.id, ib.kernel_id, ib.node_id, ib.name, ib.protocol,
                        ib.transport, ib.security, ib.settings, ib.extra, ib.split_rules
                 FROM node_inbound ib
                 JOIN node_kernel k ON k.id = ib.kernel_id AND k.enabled = 1
                 WHERE ib.enabled = 1 AND ib.source_id = 0
                   AND COALESCE(ib.external, 0) = 0
                 ORDER BY ib.id ASC",
            )
            .map_err(|e| format!("数据库错误：预检读取入站失败: {e}"))?;
        let mapped = stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?,
                    r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?,
                ))
            })
            .map_err(|e| format!("数据库错误：预检读取入站失败: {e}"))?;
        mapped
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| format!("数据库错误：预检读取入站失败: {e}"))?
    };
    let checked = raw_rows.len();
    // Malformed stock JSON, classified by what sync actually
    // does with it (not uniformly sync-block — sync does not
    // block on any of these): settings/security are read as
    // {} and the credential heal then generates fresh
    // credentials and writes them back, overwriting the
    // damaged original (start-failure class: the applied
    // config is not the stored one, and the overwrite is
    // destructive); transport defaults silently; extra is
    // dropped (notice); split_rules reads as no split, so
    // traffic that should chain/block goes direct.
    let mut raw_json_issues: HashMap<i64, Vec<(String, &'static str)>> =
        HashMap::new();
    for (id, _, _, _, _, transport, security, settings, extra, split_rules) in &raw_rows {
        let mut reasons: Vec<(String, &'static str)> = Vec::new();
        for (label, raw, consequence) in [
            (
                "transport",
                transport,
                "渲染会静默按默认 transport 处理",
            ),
            (
                "security",
                security,
                "渲染会静默按无 security 处理，且同步凭据自愈会生成新凭据回写覆盖损坏的原文",
            ),
            (
                "settings",
                settings,
                "渲染会静默按空对象处理，且同步凭据自愈会生成新凭据回写覆盖损坏的原文，已分发配置将失效",
            ),
        ] {
            match serde_json::from_str::<Value>(raw) {
                Ok(v) if v.is_object() => {}
                _ => reasons.push((
                    format!(
                        "入站 {id} {label} 不是合法的 JSON 对象（存量数据损坏，{consequence}），请在同步前修复或重建该入站"
                    ),
                    "start-failure",
                )),
            }
        }
        match serde_json::from_str::<Value>(extra) {
            Ok(v) if v.is_object() => {}
            Ok(Value::String(t))
                if t.trim().is_empty()
                    || serde_json::from_str::<Value>(t.trim())
                        .is_ok_and(|v| v.is_object()) => {}
            _ => reasons.push((
                format!(
                    "入站 {id} extra 不是合法的 JSON 对象（存量数据损坏，渲染会静默丢弃高级配置），请修复或重建该入站"
                ),
                "notice",
            )),
        }
        match serde_json::from_str::<Value>(split_rules) {
            Ok(v) if v.is_array() || v.is_null() => {}
            _ => reasons.push((
                format!(
                    "入站 {id} split_rules 不是合法的 JSON 数组（存量数据损坏，渲染会静默按无分流处理，本应链式/阻断的流量将直连），请修复或重建该入站"
                ),
                "start-failure",
            )),
        }
        if !reasons.is_empty() {
            raw_json_issues.insert(*id, reasons);
        }
    }
    let mut loaded: Vec<(i64, i64, String, String, String, Vec<InboundRow>)> =
        Vec::new();
    // Kernel rows whose stored type render would refuse
    // (unknown, or not the exact lowercase spelling
    // build_kernel_apply_request matches on): combo validation
    // lowercases before checking, so without this a `SingBox`
    // kernel prechecked clean and then failed every sync as an
    // unknown kernel type. Checks below run on the normalized
    // spelling so the rest of the stock is still reported.
    let mut kernel_type_issues: Vec<Value> = Vec::new();
    for (kernel_id, node_id, node_name, kernel_type, kernel_version) in kernels {
        let normalized = kernel_type.trim().to_ascii_lowercase();
        if kernel_type != normalized
            || !matches!(normalized.as_str(), "xray" | "singbox" | "snell" | "mieru")
        {
            kernel_type_issues.push(json!({
                "nodeId": node_id, "nodeName": node_name,
                "kernelId": kernel_id, "kernelType": kernel_type,
                "kernelVersion": kernel_version, "inboundId": 0,
                "inboundName": "", "protocol": kernel_type,
                "category": "sync-block",
                "reason": format!(
                    "内核类型 {kernel_type:?} 不合法（应为 xray/singbox/snell/mieru 的小写拼写），同步会被拒绝，请修正内核记录"
                ),
            }));
        }
        let inbounds: Vec<InboundRow> = load_kernel_inbounds(conn, kernel_id)
            .into_iter()
            .filter(|i| i.enabled)
            .collect();
        loaded.push((
            kernel_id,
            node_id,
            node_name,
            normalized,
            kernel_version,
            inbounds,
        ));
    }
    let mut extra_reasons: HashMap<i64, Vec<(String, &'static str)>> = HashMap::new();
    let mut push_extra = |extra_reasons: &mut HashMap<i64, Vec<(String, &'static str)>>,
                          id: i64,
                          reason: String,
                          category: &'static str| {
        let entry = extra_reasons.entry(id).or_default();
        if !entry.iter().any(|(r, _)| r == &reason) {
            entry.push((reason, category));
        }
    };
    for (id, reasons) in &raw_json_issues {
        for (reason, category) in reasons {
            push_extra(&mut extra_reasons, *id, reason.clone(), category);
        }
    }
    // Chain graph for the dry run below. Built read-only from
    // load_chain_targets directly: ChainCtx::load would also
    // ensure the admin credential, a DB write the precheck must
    // never do. The admin credential is a placeholder (valid
    // UUID shape for TUIC): it is only ever rendered into a
    // discarded dry-run outbound, and it keeps require_cred
    // from flagging every local target as credential-less.
    let chain_ctx = ChainCtx {
        targets: load_chain_targets(conn),
        admin: ClientCred {
            subscription_id: 0,
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            password: "precheck-placeholder".to_string(),
        },
    };
    for (_, _, _, kernel_type, _, inbounds) in &loaded {
        for ib in inbounds {
            for (reason, category) in precheck_stock_issues(kernel_type, ib) {
                push_extra(&mut extra_reasons, ib.id, reason, category);
            }
            if let Some(reason) = precheck_relay_whitelist_issue(conn, ib) {
                push_extra(&mut extra_reasons, ib.id, reason, "sync-block");
            }
            // Chain references: dry-run validate + outbound
            // build per referenced target (see
            // precheck_chain_issue). A missing/disabled/
            // address-less direct target renders fail-closed as
            // block (notice); an inexpressible target, a cycle
            // or a missing external credential blocks the whole
            // kernel sync (sync-block). Snell/Mieru chain config
            // is already reported by the stock check above.
            if matches!(kernel_type.as_str(), "xray" | "singbox") {
                if let Some(source) = chain_ctx.targets.get(&ib.id) {
                    let mut seen: Vec<i64> = Vec::new();
                    for target_id in chain_refs_of(source) {
                        if seen.contains(&target_id) {
                            continue;
                        }
                        seen.push(target_id);
                        if let Some((reason, category)) = precheck_chain_issue(
                            &chain_ctx,
                            kernel_type,
                            ib.id,
                            ib.node_id,
                            target_id,
                        ) {
                            push_extra(
                                &mut extra_reasons,
                                ib.id,
                                reason,
                                category,
                            );
                        }
                    }
                }
            }
        }
        // One snell-server binary serves the whole kernel: mixed
        // inbound versions cannot all be served, even when each
        // version individually matches the binary (v4+v5 on a v5
        // binary). Render rejects this; precheck names every
        // inbound in the mix.
        if kernel_type == "snell" {
            let mut versions: Vec<i64> = inbounds
                .iter()
                .filter(|i| i.protocol.trim().eq_ignore_ascii_case("snell"))
                .filter_map(|i| snell_version_of(&i.settings).ok())
                .collect();
            versions.sort_unstable();
            versions.dedup();
            if versions.len() > 1 {
                let listed = versions
                    .iter()
                    .map(|v| format!("v{v}"))
                    .collect::<Vec<_>>()
                    .join("/");
                for ib in inbounds
                    .iter()
                    .filter(|i| i.protocol.trim().eq_ignore_ascii_case("snell"))
                {
                    push_extra(
                        &mut extra_reasons,
                        ib.id,
                        format!(
                            "入站 {} 同一 Snell 内核入站版本不一致（{listed}），一个 snell-server 二进制无法同时服务，请拆分内核或统一版本",
                            ib.id
                        ),
                        "sync-block",
                    );
                }
            }
        }
    }
    // Same-node port conflicts across every kernel on the node,
    // with the same occupancy semantics as the save-time check
    // (TCP/UDP claims, mux sharing, hop ranges).
    {
        let mut flat: Vec<(i64, &InboundRow, Option<Vec<PortOccupancy>>)> = Vec::new();
        for (_, node_id, _, _, _, inbounds) in &loaded {
            for ib in inbounds {
                // Occupancy sees extra, so the advanced
                // hopFrom/hopTo range is claimed here exactly as
                // at save time; a malformed range errors with the
                // same wording the stock check already reported
                // (push_extra dedups the identical reason).
                let occ = match inbound_port_occupancy(
                    &ib.protocol,
                    ib.port,
                    ib.mux_port,
                    &ib.transport,
                    &ib.settings,
                    &ib.extra,
                ) {
                    Ok(occ) => Some(occ),
                    Err(e) => {
                        // The stock check already reported a
                        // malformed hop range with the inbound
                        // prefix baked in; the occupancy error
                        // is the same problem in bare wording.
                        // Count it once.
                        let already = extra_reasons.get(&ib.id).is_some_and(|rs| {
                            rs.iter().any(|(r, _)| {
                                r.contains("hopFrom")
                                    || r.contains("hopTo")
                                    || r.contains("端口跳跃")
                            })
                        });
                        if !already {
                            push_extra(
                                &mut extra_reasons,
                                ib.id,
                                format!("入站 {} {e}", ib.id),
                                "sync-block",
                            );
                        }
                        None
                    }
                };
                flat.push((*node_id, ib, occ));
            }
        }
        for i in 0..flat.len() {
            for j in (i + 1)..flat.len() {
                let (node_a, a, occ_a) = &flat[i];
                let (node_b, b, occ_b) = &flat[j];
                if node_a != node_b || a.id == b.id {
                    continue;
                }
                let (Some(occ_a), Some(occ_b)) = (occ_a, occ_b) else {
                    continue;
                };
                if let Err(e) = check_port_overlap(
                    (a.id, &a.name, true, a.mux_port, occ_a),
                    &[(b.id, b.name.clone(), true, b.mux_port, occ_b.clone())],
                ) {
                    push_extra(&mut extra_reasons, a.id, format!("入站 {} {e}", a.id), "start-failure");
                }
                if let Err(e) = check_port_overlap(
                    (b.id, &b.name, true, b.mux_port, occ_b),
                    &[(a.id, a.name.clone(), true, a.mux_port, occ_a.clone())],
                ) {
                    push_extra(&mut extra_reasons, b.id, format!("入站 {} {e}", b.id), "start-failure");
                }
            }
        }
        // Inbounds also collide with same-node forwards (nft
        // DNAT, TCP+UDP) and the SNI mux listener (TCP): neither
        // is an inbound, so the pair loop above never saw them
        // and the conflict only surfaced as a bind failure.
        // Mux-backed inbounds legitimately share the mux public
        // port; their loopback backend port must not equal it.
        let table_exists = |name: &str| -> bool {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                params![name],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false)
        };
        let mut forwards: Vec<(i64, i64, String, i64)> = Vec::new();
        if table_exists("forward") && table_exists("forward_port") {
            match (|| -> std::result::Result<Vec<(i64, i64, String, i64)>, String> {
                let mut stmt = conn
                    .prepare(
                        "SELECT fp.node_id, f.id, f.name, fp.port
                         FROM forward_port fp JOIN forward f ON f.id = fp.forward_id
                         WHERE f.status = 1 ORDER BY fp.id ASC",
                    )
                    .map_err(|e| format!("数据库错误：预检读取转发端口失败: {e}"))?;
                let mapped = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| format!("数据库错误：预检读取转发端口失败: {e}"))?;
                mapped
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| format!("数据库错误：预检读取转发端口失败: {e}"))
            })() {
                Ok(rows) => forwards = rows,
                Err(e) => kernel_type_issues.push(json!({
                    "nodeId": 0, "nodeName": "", "kernelId": 0,
                    "kernelType": "forward", "kernelVersion": "",
                    "inboundId": 0, "inboundName": "", "protocol": "forward",
                    "category": "sync-block", "reason": e,
                })),
            }
        }
        let mut muxes: Vec<(i64, i64)> = Vec::new();
        if table_exists("node_port_mux") {
            match (|| -> std::result::Result<Vec<(i64, i64)>, String> {
                let mut stmt = conn
                    .prepare(
                        "SELECT node_id, port FROM node_port_mux WHERE enabled = 1 ORDER BY node_id ASC",
                    )
                    .map_err(|e| format!("数据库错误：预检读取端口复用失败: {e}"))?;
                let mapped = stmt
                    .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                    .map_err(|e| format!("数据库错误：预检读取端口复用失败: {e}"))?;
                mapped
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| format!("数据库错误：预检读取端口复用失败: {e}"))
            })() {
                Ok(rows) => muxes = rows,
                Err(e) => kernel_type_issues.push(json!({
                    "nodeId": 0, "nodeName": "", "kernelId": 0,
                    "kernelType": "port-mux", "kernelVersion": "",
                    "inboundId": 0, "inboundName": "", "protocol": "port-mux",
                    "category": "sync-block", "reason": e,
                })),
            }
        }
        for (node_id, ib, occ) in &flat {
            let Some(occ) = occ else { continue };
            for (f_node, f_id, f_name, f_port) in &forwards {
                if f_node != node_id || !(1..=65535).contains(f_port) {
                    continue;
                }
                if let Some(claim) = occ
                    .iter()
                    .find(|c| (c.tcp || c.udp) && c.from as i64 <= *f_port && *f_port <= c.to as i64)
                {
                    push_extra(
                        &mut extra_reasons,
                        ib.id,
                        format!(
                            "入站 {} 端口冲突：本入站{}与同节点转发 {f_id}（{f_name}）的端口 {f_port} 重叠，请调整端口或端口范围",
                            ib.id, claim.label
                        ),
                        "start-failure",
                    );
                }
            }
            for (m_node, m_port) in &muxes {
                if m_node != node_id || !(1..=65535).contains(m_port) {
                    continue;
                }
                if let Some(claim) = occ.iter().find(|c| {
                    c.tcp
                        && c.from as i64 <= *m_port
                        && *m_port <= c.to as i64
                        && !(ib.mux_port > 0
                            && c.from == c.to
                            && c.from as i64 == *m_port
                            && c.label.starts_with("端口 "))
                }) {
                    push_extra(
                        &mut extra_reasons,
                        ib.id,
                        format!(
                            "入站 {} 端口冲突：本入站{}与同节点端口复用监听端口 {m_port} 重叠，请调整端口或端口范围",
                            ib.id, claim.label
                        ),
                        "start-failure",
                    );
                }
            }
        }
        for (m_node, m_port) in &muxes {
            for (f_node, f_id, f_name, f_port) in &forwards {
                if m_node == f_node && m_port == f_port && (1..=65535).contains(m_port) {
                    kernel_type_issues.push(json!({
                        "nodeId": m_node, "nodeName": "", "kernelId": 0,
                        "kernelType": "port-mux", "kernelVersion": "",
                        "inboundId": 0, "inboundName": "", "protocol": "port-mux",
                        "category": "start-failure",
                        "reason": format!(
                            "节点 {m_node} 端口冲突：端口复用监听端口 {m_port} 与转发 {f_id}（{f_name}）的端口 {f_port} 重叠"
                        ),
                    }));
                }
            }
        }
    }
    let mut issues = Vec::new();
    for (kernel_id, node_id, node_name, kernel_type, kernel_version, inbounds) in &loaded {
        // Kernel-level sync blockers render hits before any
        // inbound: no pinned download spec / bad geodata config.
        let sha_overrides =
            get_config_value(conn, KERNEL_SHA256_OVERRIDES_KEY).unwrap_or_default();
        if let Err(e) = kernel_download_spec(kernel_type, kernel_version, &sha_overrides) {
            issues.push(json!({
                "nodeId": node_id, "nodeName": node_name,
                "kernelId": kernel_id, "kernelType": kernel_type,
                "kernelVersion": kernel_version, "inboundId": 0,
                "inboundName": "", "protocol": kernel_type,
                "category": "sync-block",
                "reason": format!("内核下载规格不可用，同步会被拒绝: {e}"),
            }));
        }
        let geodata_config = get_config_value(conn, GEODATA_FILES_KEY).unwrap_or_default();
        if let Err(e) = geo_data_specs(&geodata_config) {
            issues.push(json!({
                "nodeId": node_id, "nodeName": node_name,
                "kernelId": kernel_id, "kernelType": kernel_type,
                "kernelVersion": kernel_version, "inboundId": 0,
                "inboundName": "", "protocol": kernel_type,
                "category": "sync-block",
                "reason": format!("geodata 配置不可用，同步会被拒绝: {e}"),
            }));
        }
        if matches!(kernel_type.as_str(), "xray" | "singbox") && !inbounds.is_empty() {
            match precheck_kernel_metered(conn, kernel_type, inbounds) {
                Ok(true) => {
                    if let Err(e) = allocate_stats_port(conn, *node_id, kernel_type) {
                        issues.push(json!({
                            "nodeId": node_id, "nodeName": node_name,
                            "kernelId": kernel_id, "kernelType": kernel_type,
                            "kernelVersion": kernel_version, "inboundId": 0,
                            "inboundName": "", "protocol": kernel_type,
                            "category": "sync-block",
                            "reason": format!("订阅计量已启用但 stats API 端口不可用，同步会被拒绝: {e}"),
                        }));
                    }
                }
                Ok(false) => {}
                Err(e) => issues.push(json!({
                    "nodeId": node_id, "nodeName": node_name,
                    "kernelId": kernel_id, "kernelType": kernel_type,
                    "kernelVersion": kernel_version, "inboundId": 0,
                    "inboundName": "", "protocol": kernel_type,
                    "category": "sync-block",
                    "reason": e,
                })),
            }
        }
        for ib in inbounds {
            let mut reasons: Vec<(String, &'static str)> = Vec::new();
            for reason in combo_collect_issues(kernel_type, ib) {
                reasons.push((reason, "sync-block"));
            }
            for reason in kernel_version_issues(kernel_type, kernel_version, ib) {
                if !reasons.iter().any(|(r, _)| r == &reason) {
                    reasons.push((reason, "sync-block"));
                }
            }
            if let Some(extra) = extra_reasons.get(&ib.id) {
                for (reason, category) in extra {
                    if !reasons.iter().any(|(r, _)| r == reason) {
                        reasons.push((reason.clone(), category));
                    }
                }
            }
            for (reason, category) in reasons {
                issues.push(json!({
                    "nodeId": node_id,
                    "nodeName": node_name,
                    "kernelId": kernel_id,
                    "kernelType": kernel_type,
                    "kernelVersion": kernel_version,
                    "inboundId": ib.id,
                    "inboundName": ib.name,
                    "protocol": ib.protocol,
                    "category": category,
                    "reason": reason,
                }));
            }
        }
    }
    issues.extend(kernel_type_issues);
    // Rows the raw probe saw but load_kernel_inbounds dropped
    // (column type mismatch): they are in `checked`, so they
    // must carry an issue instead of reading as clean.
    {
        let loaded_ids: HashSet<i64> = loaded
            .iter()
            .flat_map(|l| l.5.iter().map(|ib| ib.id))
            .collect();
        for (id, kernel_id, node_id, name, protocol, ..) in &raw_rows {
            if !loaded_ids.contains(id) {
                issues.push(json!({
                    "nodeId": node_id, "nodeName": "",
                    "kernelId": kernel_id, "kernelType": "",
                    "kernelVersion": "", "inboundId": id,
                    "inboundName": name, "protocol": protocol,
                    "category": "sync-block",
                    "reason": format!(
                        "入站 {id} 存量数据无法读取（字段类型损坏），渲染会跳过该入站，请修复或重建该入站"
                    ),
                }));
            }
        }
    }
    // Port-mux stock: an enabled mux whose rules JSON is
    // malformed or whose port is out of range fails its sync
    // (sync_node_port_mux refuses both); name it here instead
    // of leaving it to the mux last_error. Guarded on the
    // table existing so minimal test DBs still precheck.
    {
        let has_mux: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'node_port_mux')",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false);
        if has_mux {
            let rows: std::result::Result<Vec<(i64, i64, String, i64)>, String> = (|| {
                let mut stmt = conn
                    .prepare(
                        "SELECT node_id, port, rules, enabled FROM node_port_mux ORDER BY node_id ASC",
                    )
                    .map_err(|e| format!("数据库错误：预检读取端口复用失败: {e}"))?;
                let mapped = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| format!("数据库错误：预检读取端口复用失败: {e}"))?;
                mapped
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| format!("数据库错误：预检读取端口复用失败: {e}"))
            })();
            match rows {
                Err(e) => issues.push(json!({
                    "nodeId": 0, "nodeName": "", "kernelId": 0,
                    "kernelType": "port-mux", "kernelVersion": "",
                    "inboundId": 0, "inboundName": "", "protocol": "port-mux",
                    "category": "sync-block", "reason": e,
                })),
                Ok(rows) => {
                    for (mux_node_id, mux_port, rules, mux_enabled) in rows {
                        // A disabled mux does not sync, so its
                        // bad config is a notice (it will block
                        // the moment it is re-enabled), not a
                        // sync-block.
                        let (category, suffix) = if mux_enabled != 0 {
                            ("sync-block", "同步会被拒绝")
                        } else {
                            ("notice", "当前已禁用，启用后同步会被拒绝")
                        };
                        let mut reasons: Vec<String> = Vec::new();
                        if !(1..=65535).contains(&mux_port) {
                            reasons.push(format!(
                                "节点 {mux_node_id} 端口复用端口不合法: {mux_port}（应在 1-65535 之间），{suffix}"
                            ));
                        }
                        if serde_json::from_str::<Vec<MuxRoute>>(&rules).is_err() {
                            reasons.push(format!(
                                "节点 {mux_node_id} 端口复用 rules 不是合法的路由数组，{suffix}"
                            ));
                        }
                        for reason in reasons {
                            issues.push(json!({
                                "nodeId": mux_node_id, "nodeName": "",
                                "kernelId": 0, "kernelType": "port-mux",
                                "kernelVersion": "", "inboundId": 0,
                                "inboundName": "", "protocol": "port-mux",
                                "category": category, "reason": reason,
                            }));
                        }
                    }
                }
            }
        }
    }
    // Disabled kernels do not sync, so their inbounds are not
    // in `checked` and nothing here blocks a sync today — but
    // a bad stock row on a disabled kernel blocks the moment
    // it is re-enabled, and the operator cleaning up legacy
    // rows needs it named now. Report combo/version/stock
    // problems as notices (never red sync-blocks).
    {
        let disabled_kernels: Vec<(i64, i64, String, String, String)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT k.id, k.node_id, COALESCE(n.name, ''), k.kernel_type, k.version
                     FROM node_kernel k LEFT JOIN node n ON n.id = k.node_id
                     WHERE k.enabled = 0
                     ORDER BY k.id ASC",
                )
                .map_err(|e| format!("数据库错误：预检读取禁用内核失败: {e}"))?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .map_err(|e| format!("数据库错误：预检读取禁用内核失败: {e}"))?;
            mapped
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| format!("数据库错误：预检读取禁用内核失败: {e}"))?
        };
        for (kernel_id, node_id, node_name, kernel_type, kernel_version) in
            disabled_kernels
        {
            let normalized = kernel_type.trim().to_ascii_lowercase();
            if kernel_type != normalized
                || !matches!(normalized.as_str(), "xray" | "singbox" | "snell" | "mieru")
            {
                issues.push(json!({
                    "nodeId": node_id, "nodeName": node_name,
                    "kernelId": kernel_id, "kernelType": kernel_type,
                    "kernelVersion": kernel_version, "inboundId": 0,
                    "inboundName": "", "protocol": kernel_type,
                    "category": "notice",
                    "reason": format!(
                        "禁用内核类型 {kernel_type:?} 不合法（应为 xray/singbox/snell/mieru 的小写拼写），当前已禁用，启用后同步会被拒绝，请修正内核记录"
                    ),
                }));
            }
            let inbounds: Vec<InboundRow> = load_kernel_inbounds(conn, kernel_id)
                .into_iter()
                .filter(|i| i.enabled)
                .collect();
            for ib in &inbounds {
                let mut reasons: Vec<String> = Vec::new();
                for reason in combo_collect_issues(&normalized, ib) {
                    if !reasons.contains(&reason) {
                        reasons.push(reason);
                    }
                }
                for reason in kernel_version_issues(&normalized, &kernel_version, ib) {
                    if !reasons.contains(&reason) {
                        reasons.push(reason);
                    }
                }
                for (reason, _) in precheck_stock_issues(&normalized, ib) {
                    if !reasons.contains(&reason) {
                        reasons.push(reason);
                    }
                }
                for reason in reasons {
                    issues.push(json!({
                        "nodeId": node_id, "nodeName": node_name,
                        "kernelId": kernel_id, "kernelType": normalized,
                        "kernelVersion": kernel_version, "inboundId": ib.id,
                        "inboundName": ib.name, "protocol": ib.protocol,
                        "category": "notice",
                        "reason": format!("禁用内核上的入站（当前不阻断同步，启用内核后将阻断）：{reason}"),
                    }));
                }
            }
        }
    }
    // Orphan inbounds whose kernel row is gone (or kernel_id=0,
    // never assigned) never sync. They are not in `checked`
    // (which counts enabled inbounds on enabled kernels), so
    // affected-inbound counts can exceed `checked`.
    {
        let mut stmt = conn
            .prepare(
                "SELECT ib.id, ib.node_id, ib.name, ib.protocol, ib.kernel_id
                 FROM node_inbound ib
                 LEFT JOIN node_kernel k ON k.id = ib.kernel_id
                 WHERE ib.enabled = 1 AND ib.source_id = 0
                   AND COALESCE(ib.external, 0) = 0 AND k.id IS NULL",
            )
            .map_err(|e| format!("数据库错误：预检读取孤儿入站失败: {e}"))?;
        let mapped = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| format!("数据库错误：预检读取孤儿入站失败: {e}"))?;
        for row in mapped {
            let (ib_id, node_id, name, protocol, kernel_id) =
                row.map_err(|e| format!("数据库错误：预检读取孤儿入站失败: {e}"))?;
            issues.push(json!({
                "nodeId": node_id, "nodeName": "",
                "kernelId": kernel_id, "kernelType": "",
                "kernelVersion": "", "inboundId": ib_id,
                "inboundName": name, "protocol": protocol,
                "category": "sync-block",
                "reason": format!(
                    "入站 {ib_id} {}，无法同步，请删除或重新归属该入站",
                    if kernel_id == 0 {
                        "未归属任何内核（kernel_id=0）".to_string()
                    } else {
                        format!("所属内核 {kernel_id} 不存在")
                    }
                ),
            }));
        }
    }
    Ok((checked, issues))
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
    if enabled != 0 {
        // load_kernel_inbounds / clients_by_inbound are infallible
        // helpers that read DB failures as "empty": probe the
        // tables they read so a broken DB is a sync error, not
        // an empty config applied under a success report.
        for (table, sql) in [
            (
                "node_inbound",
                "SELECT COUNT(*) FROM node_inbound WHERE kernel_id = ?1",
            ),
            ("subscription", "SELECT COUNT(*) FROM subscription WHERE id > ?1"),
        ] {
            conn.query_row(sql, params![kernel_id], |r| r.get::<_, i64>(0))
                .map_err(|e| anyhow!("渲染读取 {table} 失败，未下发: {e}"))?;
        }
    }
    let inbounds = load_kernel_inbounds(conn, kernel_id);

    let active_inbounds: Vec<&InboundRow> = inbounds.iter().filter(|i| i.enabled).collect();
    for ib in &active_inbounds {
        validate_inbound_combo(&kernel_type, ib)?;
    }
    // Kernel-version cross-checks that save-time validation cannot
    // do (it does not know the node kernel version), shared with
    // the stock precheck via kernel_version_issues. Kept as its
    // own loop after the combo loop so the first error render
    // reports is unchanged: any combo failure anywhere on the
    // kernel still wins over any version mismatch.
    for ib in &active_inbounds {
        if let Some(first) = kernel_version_issues(&kernel_type, &version, ib)
            .into_iter()
            .next()
        {
            return Err(anyhow::Error::msg(first));
        }
    }
    // Admin/global client credentials are lazy-minted during
    // render; confirm they persist before rendering with them,
    // or the applied config and the distributed share config
    // would carry different credentials under a success report.
    ensure_client_credential_result(conn, "admin")?;
    if get_config_value(conn, "global_sub_token")
        .is_some_and(|v| !v.trim().is_empty())
    {
        ensure_client_credential_result(conn, "global")?;
    }
    let mut ports = Vec::new();
    for ib in &active_inbounds {
        let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
        if !(1..=65535).contains(&eff_port) {
            return Err(anyhow!(
                "入站 {} 端口不合法: {}（应在 1-65535 之间），拒绝下发截断后的端口",
                ib.id, eff_port
            ));
        }
        let network = inbound_network(ib);
        let allow = build_allow_list(conn, ib)?;
        let (mut hop_from, mut hop_to) =
            advanced_hop_range(ib).map_err(anyhow::Error::msg)?;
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

        if ib.protocol == "mieru" {
            // mita listens on the whole portRange: emit ONE interval
            // KernelPort (`tcp@from-to`) so the agent renders a single
            // interval guard/limit/counter rule covering every port.
            // Expanding per port capped protection at 128 ports and
            // silently left wider ranges bypassable off the main port.
            // An invalid range is a sync error, never a silent
            // main-port-only fallback. Older agents reject the `@`
            // network form in validation (fail-closed; upgrade agent).
            match mieru_port_range(&ib.settings) {
                Ok(Some((from, to))) => {
                    // The range is mita's listen range around the
                    // inbound port itself, not the SNI mux backend port.
                    if !(i64::from(from) <= ib.port && ib.port <= i64::from(to)) {
                        return Err(anyhow!(
                            "入站 {} Mieru portRange {from}-{to} 必须包含入站端口 {}，请调整端口或范围",
                            ib.id, ib.port
                        ));
                    }
                    ports.push(KernelPort {
                        inbound_id: ib.id,
                        port: ib.port as u16,
                        network: format!("{network}@{from}-{to}"),
                        allow,
                        hop_from: 0,
                        hop_to: 0,
                        limit_up_mbps: ib.rate_up_mbps,
                        limit_down_mbps: ib.rate_down_mbps,
                    });
                    continue;
                }
                Ok(None) => {}
                Err(e) => return Err(anyhow!("入站 {} {e}", ib.id)),
            }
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
        other => {
            return Err(anyhow!(
                "未知内核类型 {other}，拒绝下发占位配置冒充同步成功"
            ));
        }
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
        "mieru" => {
            let t = ib
                .transport
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .trim();
            if t.eq_ignore_ascii_case("udp") {
                "udp".into()
            } else {
                "tcp".into()
            }
        }
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "snell" => {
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
            .ok_or_else(|| anyhow!("入站 {} 白名单条目不合法", ib.id))?;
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
        {
            let mut stmt = conn
                .prepare(
                    "SELECT COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''),
                            COALESCE(n.server_ip_v6, '')
                     FROM node_inbound_relay r
                     JOIN forward f ON f.id = r.forward_id AND f.status = 1
                     JOIN forward_port fp ON fp.forward_id = f.id
                     JOIN node n ON n.id = fp.node_id
                     WHERE r.inbound_id = ?1",
                )
                .map_err(|e| anyhow!("入站 {} 中转白名单读取失败: {e}", ib.id))?;
            let rows = stmt
                .query_map(params![ib.id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| anyhow!("入站 {} 中转白名单读取失败: {e}", ib.id))?;
            {
                let rows: Vec<_> = rows.collect();
                if rows.is_empty() && ib.whitelist_extra.trim().is_empty() {
                    return Err(anyhow!(
                        "入站 {} 已开启中转白名单，但没有启用的中转转发指向该入站，白名单只剩回环地址会切断中转；请添加/启用中转转发，或关闭中转白名单",
                        ib.id
                    ));
                }
                for row in rows {
                    let (server_ip, server_ip_v4, server_ip_v6) = row
                        .map_err(|e| anyhow!("入站 {} 中转白名单读取失败: {e}", ib.id))?;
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

/// Stored SNI spellings, in share.rs `node_sni` order. Reading
/// only `sni`/`serverName` here made a `tlsHost`-only (or
/// `servername`-only) stored row fail the SNI-required check
/// and render an empty server_name while subscription
/// rendering used the alias.
pub(crate) const SNI_KEYS: &[&str] = &["sni", "serverName", "servername", "tlsHost"];

/// String list stored as an array or a comma-separated string
/// (the form YAML/clash importers write for `serverNames` /
/// `alpn` / `shortIds`); share.rs `value_str_list` already
/// reads both. Non-string items / non-list shapes error.
fn parse_string_list(v: &Value, label: &str) -> Result<Vec<String>, String> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                let Some(t) = item.as_str() else {
                    return Err(format!("{label} 必须是字符串数组"));
                };
                let t = t.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
            Ok(out)
        }
        Value::String(t) => Ok(t
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()),
        _ => Err(format!("{label} 必须是字符串数组")),
    }
}

/// `security.serverNames` as a list (array or comma string),
/// deduplicated case-insensitively, order preserved.
fn server_names_list(security: &Value) -> Result<Vec<String>, String> {
    let Some(v) = security.get("serverNames") else {
        return Ok(Vec::new());
    };
    let items = parse_string_list(v, "security.serverNames")?;
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&item)) {
            out.push(item);
        }
    }
    Ok(out)
}

/// `security.certMode` / `cert-mode`, case-folded, aliases in
/// agreement. Reading only the canonical key let a stored
/// `cert-mode: acme` bypass every ACME gate and render as no
/// cert mode at all while share.rs read it as ACME/self.
fn cert_mode_of(security: &Value, ctx: &str) -> Result<String, String> {
    let mode = aliased_string(security, &["certMode", "cert-mode"], "security.certMode", |v| {
        v.to_ascii_lowercase()
    })
    .map_err(|e| format!("{ctx}{e}"))?
    .unwrap_or_default();
    if !matches!(mode.as_str(), "" | "self" | "file" | "acme") {
        return Err(format!("{ctx}certMode 无效（支持 self/file/acme）"));
    }
    Ok(mode)
}

pub(crate) const REALITY_SHORT_ID_KEYS: &[&str] =
    &["realityShortId", "shortId", "short-id", "sid"];

/// Reality shortIds for the inbound whitelist: the list form,
/// else the singular form an importer stored (`shortId` alone
/// used to render an empty whitelist while subscription
/// rendering handed that sid to clients, which the server
/// then rejected).
fn reality_short_ids(security: &Value) -> Vec<String> {
    if let Some(list) = sec_str_array(security, &["realityShortIds", "shortIds"]) {
        return list;
    }
    let single = sec_str(security, REALITY_SHORT_ID_KEYS).trim();
    if single.is_empty() {
        Vec::new()
    } else {
        vec![single.to_string()]
    }
}

/// Client shortId for a chain hop: singular form first (the
/// share.rs `node_short_id`口径), else the first list entry.
fn reality_client_short_id(security: &Value) -> String {
    let single = sec_str(security, REALITY_SHORT_ID_KEYS).trim();
    if !single.is_empty() {
        return single.to_string();
    }
    reality_short_ids(security)
        .into_iter()
        .next()
        .unwrap_or_default()
}

/// Reality key material + dest/shortId aliases: every alias
/// present must be well-formed and aliases must agree (a stale
/// `privateKey` behind a rotated `realityPrivateKey` was
/// silently ignored here while another consumer read it, and
/// `shortIds` in comma-string form was rejected while render
/// accepted it). Empty values are ensure's job.
fn validate_reality_fields(security: &Value, ctx: &str) -> Result<(), String> {
    if let Some(priv_key) = aliased_string(
        security,
        &["realityPrivateKey", "privateKey"],
        "security.realityPrivateKey",
        |v| v.to_string(),
    )
    .map_err(|e| format!("{ctx}{e}"))?
    {
        let unpadded = priv_key.trim_end_matches('=');
        let decoded = if unpadded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            B64_URL_SAFE_NO_PAD.decode(unpadded).ok()
        } else {
            None
        };
        if !matches!(decoded, Some(bytes) if bytes.len() == 32) {
            return Err(format!(
                "{ctx}Reality privateKey 无效（须为 base64url 编码的 32 字节 X25519 私钥），请重新生成或粘贴正确的私钥"
            ));
        }
    }
    aliased_string(security, &["realityDest", "dest"], "security.realityDest", |v| {
        v.to_string()
    })
    .map_err(|e| format!("{ctx}{e}"))?;
    aliased_string(
        security,
        &["realityMinClientVer", "minClientVer"],
        "security.realityMinClientVer",
        |v| v.to_string(),
    )
    .map_err(|e| format!("{ctx}{e}"))?;
    if let Some(xver) = aliased_i64(security, &["realityXver", "xver"], "security.realityXver")
        .map_err(|e| format!("{ctx}{e}"))?
    {
        if !(0..=2).contains(&xver) {
            return Err(format!("{ctx}realityXver 必须是 0/1/2"));
        }
    }
    // ShortIds: array or comma string, under either alias;
    // both aliases present must name the same set.
    let mut seen: Option<Vec<String>> = None;
    for key in ["realityShortIds", "shortIds"] {
        let Some(v) = security.get(key) else { continue };
        if v.is_null() {
            continue;
        }
        let items = parse_string_list(v, &format!("security.{key}"))
            .map_err(|e| format!("{ctx}{e}"))?;
        if items.is_empty() {
            continue;
        }
        for sid in &items {
            validate_reality_short_id(sid).map_err(|e| format!("{ctx}{e}"))?;
        }
        let mut norm: Vec<String> =
            items.iter().map(|x| x.to_ascii_lowercase()).collect();
        norm.sort();
        norm.dedup();
        match &seen {
            None => seen = Some(norm),
            Some(prev) if *prev != norm => {
                return Err(format!(
                    "{ctx}security.realityShortIds 的别名字段取值冲突（realityShortIds/shortIds），请只保留一处"
                ));
            }
            _ => {}
        }
    }
    let single = aliased_string(
        security,
        REALITY_SHORT_ID_KEYS,
        "security.realityShortId",
        |v| v.to_ascii_lowercase(),
    )
    .map_err(|e| format!("{ctx}{e}"))?;
    if let Some(sid) = &single {
        validate_reality_short_id(sid).map_err(|e| format!("{ctx}{e}"))?;
        // The singular form is what subscription rendering
        // hands clients; if a list is also stored it must
        // contain it, or every client is rejected server-side.
        if let Some(list) = &seen {
            if !list.contains(sid) {
                return Err(format!(
                    "{ctx}security.realityShortId 不在 realityShortIds 列表中，请把该 shortId 加入列表或清空单数形式"
                ));
            }
        }
    }
    Ok(())
}

/// Bare hostname / IP shape for an SNI or handshake host:
/// labels of alphanumerics and hyphens, or an IP literal.
/// Schemes, ports, paths, userinfo, underscores and wildcards
/// are not an SNI a client can send or a certificate can
/// cover, however the value was stored.
fn valid_host_shape(raw: &str) -> bool {
    let host = raw.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if host.contains(':') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_alphanumeric() || c == '-')
    })
}

/// Validate the SNI surface: every direct alias must be a
/// string, a bare hostname/IP shape, and they must name the
/// same host (case/trailing-dot insensitive) — first-wins here
/// vs share.rs order is exactly how render and subscription
/// end up dialing different SNIs. `serverNames` entries must
/// be bare hostnames/IPs (no scheme/port/path), in array or
/// comma-string form.
fn validate_sni_fields(security: &Value, ctx: &str) -> Result<(), String> {
    let mut seen: Option<String> = None;
    for key in SNI_KEYS {
        match security.get(*key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(t)) => {
                let host = t.trim().trim_end_matches('.').to_ascii_lowercase();
                if host.is_empty() {
                    continue;
                }
                if !valid_host_shape(&host) {
                    return Err(format!(
                        "{ctx}security.{key} 不是合法 SNI（应为裸域名/IP，不能含 scheme、端口、路径或通配符）: {}",
                        t.trim()
                    ));
                }
                match &seen {
                    None => seen = Some(host),
                    Some(prev) if *prev != host => {
                        return Err(format!(
                            "{ctx}security.sni 的别名字段取值冲突（{}），请只保留一处",
                            SNI_KEYS.join("/")
                        ));
                    }
                    _ => {}
                }
            }
            Some(_) => {
                return Err(format!("{ctx}security.{key} 必须是字符串"));
            }
        }
    }
    for name in server_names_list(security).map_err(|e| format!("{ctx}{e}"))? {
        let host = name.trim_end_matches('.');
        if host.is_empty()
            || host.contains(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | '_' | '*')
            })
            || host.starts_with('.')
            || host.contains("..")
        {
            return Err(format!(
                "{ctx}security.serverNames 值无效（应为裸域名/IP 列表，不能含 scheme/路径/通配符）"
            ));
        }
    }
    Ok(())
}

/// Validate `security.alpn` (array or comma string, the shape
/// share.rs reads) + the QUIC h3-only narrowing.
fn validate_alpn_fields(security: &Value, proto: &str, ctx: &str) -> Result<(), String> {
    let Some(alpn) = security.get("alpn") else {
        return Ok(());
    };
    if alpn.is_null() {
        return Ok(());
    }
    let items = parse_string_list(alpn, "security.alpn")
        .map_err(|e| format!("{ctx}{e}"))?;
    let mut values: Vec<String> = Vec::new();
    for item in items {
        let t = item.trim().to_ascii_lowercase();
        if t.is_empty()
            || !t.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'/')
            })
        {
            return Err(format!("{ctx}security.alpn 值无效"));
        }
        if !values.contains(&t) {
            values.push(t);
        }
    }
    if matches!(proto, "hysteria2" | "tuic")
        && !values.is_empty()
        && values != ["h3".to_string()]
    {
        return Err(format!(
            "{ctx}协议 {proto} 的 ALPN 只能是 h3，请改 alpn=[\"h3\"] 或留空"
        ));
    }
    Ok(())
}

pub(crate) const INSECURE_KEYS: &[&str] = &[
    "insecure",
    "allowInsecure",
    "allow-insecure",
    "skipCertVerify",
    "skip-cert-verify",
];

/// Validate the skip-verify flag under every alias share.rs
/// `node_insecure` reads, in bool/0-1/string form; aliases
/// must agree (insecure=false + allowInsecure=true is a
/// conflict, not a silent true on one layer and false on
/// another).
fn validate_insecure_fields(security: &Value, ctx: &str) -> Result<(), String> {
    setting_bool_alias(security, INSECURE_KEYS, "security.insecure")
        .map_err(|e| format!("{ctx}{e}"))?;
    Ok(())
}

pub(crate) const SHADOWTLS_HANDSHAKE_HOST_KEYS: &[&str] = &[
    "shadowTlsHandshakeHost",
    "shadow-tls-handshake-host",
    "shadow_tls_handshake_host",
];
pub(crate) const SHADOWTLS_HANDSHAKE_PORT_KEYS: &[&str] = &[
    "shadowTlsHandshakePort",
    "shadow-tls-handshake-port",
    "shadow_tls_handshake_port",
];
/// ShadowTLS wrapper options modeled in `security` (the sing-box
/// shadowtls inbound fields that used to be reachable only as
/// advanced-extra keys, where they merged into the inner
/// Shadowsocks object and never reached the wrapper):
/// `strict_mode` (v3), `wildcard_sni` (v3, sing-box >= 1.12)
/// and `handshake_for_server_name` (v2/v3 per-SNI handshake
/// targets). Canonical stored spellings are the shadowTls*
/// forms; the sing-box snake_case and camelCase spellings are
/// read as aliases and must agree.
pub(crate) const SHADOWTLS_STRICT_KEYS: &[&str] = &[
    "shadowTlsStrictMode",
    "shadow-tls-strict-mode",
    "shadow_tls_strict_mode",
    "strictMode",
    "strict_mode",
];
pub(crate) const SHADOWTLS_WILDCARD_KEYS: &[&str] = &[
    "shadowTlsWildcardSni",
    "shadow-tls-wildcard-sni",
    "shadow_tls_wildcard_sni",
    "wildcardSni",
    "wildcard_sni",
];
pub(crate) const SHADOWTLS_HANDSHAKE_FOR_KEYS: &[&str] = &[
    "shadowTlsHandshakeForServerName",
    "shadow-tls-handshake-for-server-name",
    "shadow_tls_handshake_for_server_name",
    "handshakeForServerName",
    "handshake_for_server_name",
];

#[derive(Debug, Default, PartialEq)]
pub(crate) struct ShadowTlsWrapperOptions {
    pub strict: Option<bool>,
    pub wildcard: Option<String>,
    /// Canonical `{sni: {server, server_port}}` map.
    pub handshake_for: Option<Value>,
}

/// Parse the ShadowTLS wrapper options from `security` under
/// every alias. Shapes are validated here (enum, host shape,
/// port range, entry keys); version/kernel gating lives in
/// validate_shadowtls_fields / kernel_version_issues / render.
pub(crate) fn shadowtls_wrapper_options(
    security: &Value,
) -> Result<ShadowTlsWrapperOptions, String> {
    let strict = setting_bool_alias(
        security,
        SHADOWTLS_STRICT_KEYS,
        "security.shadowTlsStrictMode",
    )?;
    let wildcard = aliased_string(
        security,
        SHADOWTLS_WILDCARD_KEYS,
        "security.shadowTlsWildcardSni",
        |v| v.to_ascii_lowercase(),
    )?;
    if let Some(w) = &wildcard {
        if !matches!(w.as_str(), "off" | "authed" | "all") {
            return Err(
                "shadowTlsWildcardSni 无效（支持 off/authed/all，留空默认 off）"
                    .to_string(),
            );
        }
    }
    let mut handshake_for: Option<Value> = None;
    for key in SHADOWTLS_HANDSHAKE_FOR_KEYS {
        let Some(raw) = security.get(key) else { continue };
        if raw.is_null() {
            continue;
        }
        let Some(map) = raw.as_object() else {
            return Err(format!(
                "security.{key} 必须是对象（SNI 到 {{server, server_port}} 的映射）"
            ));
        };
        if map.is_empty() {
            continue;
        }
        if map.len() > 32 {
            return Err(format!("security.{key} 条目过多（上限 32）"));
        }
        let mut out = serde_json::Map::new();
        for (sni, entry) in map {
            let sni_norm = sni.trim().trim_end_matches('.').to_ascii_lowercase();
            if !valid_host_shape(&sni_norm) {
                return Err(format!(
                    "security.{key} 的 SNI 键无效（应为裸域名/IP）: {sni}"
                ));
            }
            let (server, port) = match entry {
                Value::String(text) => {
                    let text = text.trim();
                    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
                        match rest.split_once("]:") {
                            Some((h, p)) => (
                                h.to_string(),
                                p.trim().parse::<i64>().map_err(|_| {
                                    format!(
                                        "security.{key}[{sni}] 端口无效（应为 host:port）"
                                    )
                                })?,
                            ),
                            None => (text.trim_matches(['[', ']']).to_string(), 443),
                        }
                    } else if let Some((h, p)) = text.rsplit_once(':') {
                        if !h.contains(':') {
                            match p.trim().parse::<i64>() {
                                Ok(port) => (h.trim().to_string(), port),
                                Err(_) => (text.to_string(), 443),
                            }
                        } else {
                            (text.to_string(), 443)
                        }
                    } else {
                        (text.to_string(), 443)
                    };
                    (host, port)
                }
                Value::Object(obj) => {
                    for k in obj.keys() {
                        if !matches!(
                            k.as_str(),
                            "server" | "host" | "server_port" | "serverPort" | "port"
                        ) {
                            return Err(format!(
                                "security.{key}[{sni}] 含未知字段 {k}（支持 server/server_port）"
                            ));
                        }
                    }
                    let server = ["server", "host"]
                        .iter()
                        .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| {
                            format!("security.{key}[{sni}] 缺少 server")
                        })?;
                    let port = ["server_port", "serverPort", "port"]
                        .iter()
                        .find_map(|k| obj.get(*k))
                        .map(|v| {
                            v.as_i64()
                                .or_else(|| {
                                    v.as_str().and_then(|t| t.trim().parse().ok())
                                })
                                .ok_or_else(|| {
                                    format!(
                                        "security.{key}[{sni}].server_port 必须是整数"
                                    )
                                })
                        })
                        .transpose()?
                        .unwrap_or(443);
                    (server, port)
                }
                _ => {
                    return Err(format!(
                        "security.{key}[{sni}] 必须是对象（{{server, server_port}}）或 host:port 字符串"
                    ));
                }
            };
            if !valid_host_shape(&server) {
                return Err(format!(
                    "security.{key}[{sni}].server 不是合法主机名/IP: {server}"
                ));
            }
            if !(1..=65535).contains(&port) {
                return Err(format!(
                    "security.{key}[{sni}].server_port 必须是 1-65535"
                ));
            }
            let canonical = json!({ "server": server, "server_port": port });
            if let Some(prev) = out.get(&sni_norm) {
                if *prev != canonical {
                    return Err(format!(
                        "security.{key} 的 SNI {sni_norm} 重复且取值冲突"
                    ));
                }
            }
            out.insert(sni_norm, canonical);
        }
        let canonical = Value::Object(out);
        match &handshake_for {
            None => handshake_for = Some(canonical),
            Some(prev) if *prev != canonical => {
                return Err(format!(
                    "security.shadowTlsHandshakeForServerName 的别名字段取值冲突（{}），请只保留一处",
                    SHADOWTLS_HANDSHAKE_FOR_KEYS.join("/")
                ));
            }
            _ => {}
        }
    }
    Ok(ShadowTlsWrapperOptions {
        strict,
        wildcard,
        handshake_for,
    })
}

/// ShadowTLS password from any alias: aliases must agree
/// exactly and be strings — first-wins silently re-keyed the
/// wrapper when a stale `password` shadowed the rotated
/// `shadowTlsPassword` (or vice versa), and a non-string
/// password was skipped by `sec_str` and then regenerated by
/// ensure, changing the credential without a word.
fn shadowtls_password(security: &Value) -> Result<Option<String>, String> {
    aliased_string(security, SHADOWTLS_PASSWORD_KEYS, "security.shadowTlsPassword", |v| {
        v.to_string()
    })
}

/// Validate the ShadowTLS parameter surface (password aliases,
/// version aliases, handshake host/port aliases) whenever the
/// row is a ShadowTLS row or carries a dedicated ShadowTLS
/// alias. Bare `password`/`version` only count on ShadowTLS
/// rows (they are generic keys elsewhere).
fn validate_shadowtls_fields(security: &Value, sec: &str, ctx: &str) -> Result<(), String> {
    let dedicated = [
        "shadowTlsPassword",
        "shadow-tls-password",
        "shadow_tls_password",
        "shadowTlsVersion",
        "shadow-tls-version",
        "shadow_tls_version",
        "shadowTlsHandshakeHost",
        "shadow-tls-handshake-host",
        "shadow_tls_handshake_host",
        "shadowTlsHandshakePort",
        "shadow-tls-handshake-port",
        "shadow_tls_handshake_port",
        "shadowTlsStrictMode",
        "shadow-tls-strict-mode",
        "shadow_tls_strict_mode",
        "strictMode",
        "strict_mode",
        "shadowTlsWildcardSni",
        "shadow-tls-wildcard-sni",
        "shadow_tls_wildcard_sni",
        "wildcardSni",
        "wildcard_sni",
        "shadowTlsHandshakeForServerName",
        "shadow-tls-handshake-for-server-name",
        "shadow_tls_handshake_for_server_name",
        "handshakeForServerName",
        "handshake_for_server_name",
    ]
    .iter()
    .any(|k| security.get(k).is_some_and(|v| !v.is_null()));
    if sec != "shadowtls" && !dedicated {
        return Ok(());
    }
    if sec == "shadowtls" {
        match shadowtls_password(security).map_err(|e| format!("{ctx}{e}"))? {
            Some(pwd) if !pwd.trim().is_empty() => {}
            _ => {
                return Err(format!("{ctx}ShadowTLS 需要设置 shadowTlsPassword"));
            }
        }
        // sing-box ShadowTLS v1 has no authentication at all.
        if shadowtls_params(security).0 == 1 {
            return Err(format!(
                "{ctx}ShadowTLS v1 无认证（sing-box v1 入站没有 password/users 字段），拒绝下发无认证配置，请改用 v2 或 v3"
            ));
        }
    } else if dedicated {
        // Residue on another security: still shape-check the
        // dedicated aliases so garbage cannot ride along.
        shadowtls_password(security).map_err(|e| format!("{ctx}{e}"))?;
        shadowtls_wrapper_options(security).map_err(|e| format!("{ctx}{e}"))?;
    }
    if shadowtls_version_applies(sec, security) {
        if let Some(version) = shadowtls_version_alias(security) {
            if !matches!(version, Ok(1..=3)) {
                return Err(format!(
                    "{ctx}shadowTlsVersion 必须是 1/2/3（别名字段取值冲突或无法解析）"
                ));
            }
        }
    }
    if let Some(host) = aliased_string(
        security,
        SHADOWTLS_HANDSHAKE_HOST_KEYS,
        "security.shadowTlsHandshakeHost",
        |v| v.to_ascii_lowercase(),
    )
    .map_err(|e| format!("{ctx}{e}"))?
    {
        if host.contains(|c: char| {
            c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?' | ':' | '_')
        }) || host.starts_with('.')
            || host.ends_with('.')
        {
            return Err(format!(
                "{ctx}shadowTlsHandshakeHost 不是合法主机名/IP"
            ));
        }
    }
    if let Some(port) = aliased_i64(
        security,
        SHADOWTLS_HANDSHAKE_PORT_KEYS,
        "security.shadowTlsHandshakePort",
    )
    .map_err(|e| format!("{ctx}{e}"))?
    {
        if !(1..=65535).contains(&port) {
            return Err(format!("{ctx}shadowTlsHandshakePort 必须是 1-65535"));
        }
    }
    // Wrapper options: strict_mode / wildcard_sni are v3-only
    // in sing-box (writing them on a v2 wrapper is an unknown
    // field under strict decoding); handshake_for_server_name
    // is v2/v3. Inert values (strict=false, wildcard=off) may
    // ride along on any version and render as absent.
    let wrapper =
        shadowtls_wrapper_options(security).map_err(|e| format!("{ctx}{e}"))?;
    if sec == "shadowtls" {
        let version = shadowtls_params(security).0;
        if wrapper.strict == Some(true) && version != 3 {
            return Err(format!(
                "{ctx}shadowTlsStrictMode（strict_mode）仅 ShadowTLS v3 支持，当前版本 v{version}，请改用 v3 或关闭 strictMode"
            ));
        }
        if wrapper
            .wildcard
            .as_deref()
            .is_some_and(|w| w != "off")
            && version != 3
        {
            return Err(format!(
                "{ctx}shadowTlsWildcardSni（wildcard_sni）仅 ShadowTLS v3 支持，当前版本 v{version}，请改用 v3 或将 wildcardSni 改为 off"
            ));
        }
        if wrapper.handshake_for.is_some() && version < 2 {
            return Err(format!(
                "{ctx}shadowTlsHandshakeForServerName 仅 ShadowTLS v2/v3 支持，当前版本 v{version}"
            ));
        }
    }
    Ok(())
}

fn sec_str<'a>(sec: &'a Value, keys: &[&str]) -> &'a str {
    for k in keys {
        if let Some(s) = sec.get(*k).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            return s;
        }
    }
    ""
}

fn resolve_sni(sec: &Value) -> String {
    let direct = sec_str(sec, SNI_KEYS).trim();
    if !direct.is_empty() {
        return direct.to_string();
    }
    server_names_list(sec)
        .ok()
        .and_then(|names| names.into_iter().next())
        .unwrap_or_default()
}

fn sec_str_array(sec: &Value, keys: &[&str]) -> Option<Vec<String>> {
    for k in keys {
        if let Some(v) = sec.get(*k) {
            if let Ok(items) = parse_string_list(v, k) {
                if !items.is_empty() {
                    return Some(items);
                }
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
    let mut extra_files: Vec<KernelFile> = Vec::new();
    let mut routing_rules: Vec<Value> = Vec::new();
    let mut direct_inbounds: Vec<String> = Vec::new();
    let mut has_chain_only_inbounds = false;
    let mut has_admin_ip_rules = false;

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
                || setting_bool_or_alias(&ib.settings, &["tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo"], false)
            {
                let mut sockopt = json!({});
                if ib.accept_proxy_protocol {
                    sockopt["acceptProxyProtocol"] = json!(true);
                }
                if setting_bool_or_alias(&ib.settings, &["tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo"], false) {
                    sockopt["tcpFastOpen"] = json!(true);
                }
                stream["sockopt"] = sockopt;
            }

            let net_norm = normalize_net(net_type);
            let tfields = validate_transport_fields("xray", &net_norm, &ib.transport)
                .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
            let path = tfields.path.as_str();
            let host = tfields.host.as_str();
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
                    let sn = tfields.service_name.as_str();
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
                    let mode = tfields.mode.as_str();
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
                // The client's SNI must be inside the Reality
                // serverNames whitelist or Xray rejects the
                // handshake: union it in instead of rendering a
                // list that excludes the very SNI subscription
                // rendering hands out.
                let mut server_names = server_names_list(&ib.security)
                    .unwrap_or_default();
                if !server_names.iter().any(|n| n.eq_ignore_ascii_case(&sni)) {
                    server_names.insert(0, sni.clone());
                }
                let private_key = sec_str(&ib.security, &["realityPrivateKey", "privateKey"]);
                let short_ids = {
                    let ids = reality_short_ids(&ib.security);
                    if ids.is_empty() { vec![String::new()] } else { ids }
                };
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
                let xver = aliased_i64(&ib.security, &["realityXver", "xver"], "realityXver")
                    .ok()
                    .flatten()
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
                if sec_str(&ib.security, &["certMode", "cert-mode"]).eq_ignore_ascii_case("self") {
                    let (cert_pem, key_pem) = match (
                        ib.security.get("selfCertPem").and_then(|v| v.as_str()),
                        ib.security.get("selfKeyPem").and_then(|v| v.as_str()),
                    ) {
                        (Some(c), Some(k))
                            if c.contains("BEGIN CERTIFICATE") && k.contains("BEGIN PRIVATE KEY") =>
                        {
                            (c.to_string(), k.to_string())
                        }
                        _ => {
                            let generated =
                                crate::kernel::self_cert::generate_self_signed_tls_cert(&sni);
                            (generated.cert_pem, generated.key_pem)
                        }
                    };
                    let cert_name = format!("self-cert-in-{}.pem", ib.id);
                    let key_name = format!("self-key-in-{}.pem", ib.id);
                    extra_files.push(KernelFile {
                        name: cert_name.clone(),
                        content: cert_pem,
                    });
                    extra_files.push(KernelFile {
                        name: key_name.clone(),
                        content: key_pem,
                    });
                    tls_obj["certificates"] = json!([{
                        "certificateFile": cert_name,
                        "keyFile": key_name,
                    }]);
                } else {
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
            // A malformed decryption placeholder (e.g. "auto")
            // errors instead of reaching Xray, which would
            // refuse to start; unset/none renders "none".
            let vless_decryption = if ib.protocol == "vless" {
                vless_encryption_strings(&ib.settings)
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    .1
                    .unwrap_or_else(|| "none".to_string())
            } else {
                "none".to_string()
            };
            let settings = match ib.protocol.as_str() {
                "vless" => {
                    let flow = gated_vless_flow_inbound(&ib.settings, net_type, sec_type);
                    let users: Vec<Value> = creds
                        .iter()
                        .map(|c| {
                            let mut u = json!({
                                "id": c.uuid,
                                "email": c.label(),
                            });
                            if !flow.is_empty() {
                                u["flow"] = json!(flow);
                            }
                            u
                        })
                        .collect();
                    let mut s = json!({
                        "users": users,
                        "decryption": vless_decryption,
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
                    // Server cryptokey routing is the client
                    // tunnel address (peerAddress) as a host
                    // route — never the client-side allowedIps
                    // routing list.
                    let mut peer = json!({
                        "publicKey": ib.settings.get("peerPublicKey").and_then(|v| v.as_str()).unwrap_or(""),
                        "allowedIPs": wg.peer_allowed_ips,
                    });
                    if let Some(psk) = &wg.pre_shared_key {
                        peer["preSharedKey"] = json!(psk);
                    }
                    if let Some(keepalive) = wg.keepalive {
                        peer["keepAlive"] = json!(keepalive);
                    }
                    let mut settings = json!({
                        "secretKey": sec_str(&ib.settings, &["privateKey", "private-key"]),
                        // Server tunnel address(es); without this
                        // Xray assigns its own and return routing
                        // to the client subnet is guesswork.
                        "address": wg.address,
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
            let mut can_exit_direct = !ib.default_block && ib.outbound_id <= 0;
            for (rule, matchers) in &per_ib_rules[idx] {
                if !matchers.domains.is_empty() {
                    needs_sniffing = true;
                }
                if !matchers.ips.is_empty() {
                    has_admin_ip_rules = true;
                }
                let out_tag: &str = match rule.action.as_str() {
                    "block" => "block",
                    "proxy" => chain_tags
                        .get(&rule.outbound_id)
                        .map(|t| t.as_str())
                        .unwrap_or("direct"),
                    _ => direct_tag.as_str(),
                };
                if out_tag == "direct" || out_tag == direct_tag.as_str() {
                    can_exit_direct = true;
                }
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
            // Only needed for inbounds that can exit directly on this
            // node — pure-chain relay inbounds forward every destination
            // to a downstream outbound and must not trigger IPOnDemand
            // local DNS resolution on the relay node (which causes DNS
            // leaks / latency / GFW pollution on transit hops).
            if can_exit_direct {
                direct_inbounds.push(in_tag.clone());
                routing_rules.push(json!({
                    "type": "field",
                    "inboundTag": [&in_tag],
                    "ip": xray_cidrs(EGRESS_PRIVATE_CIDRS),
                    "outboundTag": "block",
                }));
            } else {
                has_chain_only_inbounds = true;
            }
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
                if strat == "ipv4_only" {
                    routing_rules.push(json!({
                        "type": "field",
                        "inboundTag": [&in_tag],
                        "ip": ["::/0"],
                        "outboundTag": "block",
                    }));
                } else if strat == "ipv6_only" {
                    routing_rules.push(json!({
                        "type": "field",
                        "inboundTag": [&in_tag],
                        "ip": ["0.0.0.0/0"],
                        "outboundTag": "block",
                    }));
                }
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
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "tcpKeepAliveIdle": 300,
                    "tcpKeepAliveInterval": 30,
                    "tcpNoDelay": true,
                }
            }
        }),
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
                        "tcpKeepAliveIdle": 300,
                        "tcpKeepAliveInterval": 30,
                        "tcpNoDelay": true,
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
    // rule for inbounds that can exit directly on this node:
    // metadata/loopback/link-local/CGNAT/reserved destinations are
    // blocked no matter what split rules say. When pure-chain relay
    // inbounds coexist with direct inbounds, scope the IP rule to
    // `direct_inbounds` so chained relay traffic does not trigger
    // IPOnDemand local DNS lookups on the relay node; when all
    // inbounds are pure-chain without admin IP rules, use `AsIs`.
    if !direct_inbounds.is_empty() {
        let mut always_rule = json!({
            "type": "field",
            "ip": xray_cidrs(ALWAYS_FORBIDDEN_CIDRS),
            "outboundTag": "block",
        });
        if has_chain_only_inbounds {
            always_rule["inboundTag"] = json!(direct_inbounds);
        }
        all_rules.push(always_rule);
    }
    all_rules.extend(routing_rules);
    let domain_strategy = if !direct_inbounds.is_empty() || has_admin_ip_rules {
        "IPOnDemand"
    } else {
        "AsIs"
    };
    cfg["routing"] = json!({
        "domainStrategy": domain_strategy,
        "rules": all_rules,
    });

    let mut files = vec![KernelFile {
        name: "config.json".into(),
        content: serde_json::to_string_pretty(&cfg).unwrap_or_default(),
    }];
    files.extend(extra_files);
    Ok((
        files,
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
    let mut sniff_rules: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = Vec::new();
    let mut cert_providers: Vec<Value> = Vec::new();
    let mut extra_files: Vec<KernelFile> = Vec::new();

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
                        &["up", "upMbps", "up_mbps", "up-mbps", "uploadBandwidth", "upload-bandwidth", "upload_bandwidth"],
                        "Hysteria2 up",
                    )
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    {
                        obj.insert("up_mbps".into(), json!(up));
                    }
                    if let Some(down) = bandwidth_mbps(
                        &ib.settings,
                        &["down", "downMbps", "down_mbps", "down-mbps", "downloadBandwidth", "download-bandwidth", "download_bandwidth"],
                        "Hysteria2 down",
                    )
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    {
                        obj.insert("down_mbps".into(), json!(down));
                    }
                    if setting_bool_alias(
                        &ib.settings,
                        &["ignoreClientBandwidth", "ignore_client_bandwidth", "ignore-client-bandwidth"],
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
                    if let Some(scheme) = anytls_padding_scheme(&ib.settings)
                        .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    {
                        obj.insert("padding_scheme".into(), json!(scheme));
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
                        if quic { json!(["tcp", "udp"]) } else { json!("tcp") },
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
                    let flow = gated_vless_flow_inbound(&ib.settings, net_type, sec_type);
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
                        if setting_bool_or(&ib.settings, "udp", true) {
                            json!(["tcp", "udp"])
                        } else {
                            json!("tcp")
                        },
                    );
                    if multiplex_enabled(&ib.settings).ok().flatten().unwrap_or(false) {
                        let opts = multiplex_opts(&ib.settings)
                            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                        obj.insert("multiplex".into(), opts.inbound_json());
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
                        json!(sec_str(&ib.settings, &["privateKey", "private-key"])),
                    );
                    // Server cryptokey routing is the client
                    // tunnel address (peerAddress) as a host
                    // route — never the client-side allowedIps
                    // routing list, and peerAddress/peerPort are
                    // not a dial endpoint for the server to call.
                    let mut peer = json!({
                        "public_key": ib.settings.get("peerPublicKey").and_then(|v| v.as_str()).unwrap_or(""),
                        "allowed_ips": wg.peer_allowed_ips,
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
                && setting_bool_or_alias(&ib.settings, &["tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo"], false)
            {
                obj.insert("tcp_fast_open".into(), json!(true));
            }

            let net_type = ib.transport.get("type").and_then(|v| v.as_str()).unwrap_or("tcp");
            let net_norm = normalize_net(net_type);
            let tfields = validate_transport_fields("singbox", &net_norm, &ib.transport)
                .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
            let path = tfields.path.as_str();
            let host = tfields.host.as_str();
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
                    let sn = tfields.service_name.as_str();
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
                    let fallback_dest = if !raw_dest.is_empty() { raw_dest } else { &sni };
                    let (server, server_port) = split_host_port(fallback_dest, 443);
                    let private_key = sec_str(&ib.security, &["realityPrivateKey", "privateKey"]);
                    let short_id = {
                        let ids = reality_short_ids(&ib.security);
                        if ids.is_empty() { vec![String::new()] } else { ids }
                    };
                    tls["reality"] = json!({
                        "enabled": true,
                        "handshake": {
                            "server": server,
                            "server_port": server_port
                        },
                        "private_key": private_key,
                        "short_id": short_id,
                    });
                } else if sec_str(&ib.security, &["certMode", "cert-mode"]).eq_ignore_ascii_case("acme") {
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
                    if let Some(e) =
                        validate_acme_fields_collect(&ib.security, "acme", "")
                            .into_iter()
                            .next()
                    {
                        return Err(anyhow!("入站 {} {e}", ib.id));
                    }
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
                    // sing-box >= 1.14.0 deprecates inline `tls.acme` in favor
                    // of top-level `certificate_providers` referenced by tag.
                    if singbox_version_at_least(kernel_version, 1, 14) {
                        let tag = format!("acme-in-{}", ib.id);
                        acme["type"] = json!("acme");
                        acme["tag"] = json!(&tag);
                        cert_providers.push(acme);
                        tls["certificate_provider"] = json!(tag);
                    } else {
                        tls["acme"] = acme;
                    }
                } else if sec_str(&ib.security, &["certMode", "cert-mode"]).eq_ignore_ascii_case("self") {
                    let (cert_pem, key_pem) = match (
                        ib.security.get("selfCertPem").and_then(|v| v.as_str()),
                        ib.security.get("selfKeyPem").and_then(|v| v.as_str()),
                    ) {
                        (Some(c), Some(k))
                            if c.contains("BEGIN CERTIFICATE") && k.contains("BEGIN PRIVATE KEY") =>
                        {
                            (c.to_string(), k.to_string())
                        }
                        _ => {
                            let generated =
                                crate::kernel::self_cert::generate_self_signed_tls_cert(&sni);
                            (generated.cert_pem, generated.key_pem)
                        }
                    };
                    let cert_name = format!("self-cert-in-{}.pem", ib.id);
                    let key_name = format!("self-key-in-{}.pem", ib.id);
                    extra_files.push(KernelFile {
                        name: cert_name.clone(),
                        content: cert_pem,
                    });
                    extra_files.push(KernelFile {
                        name: key_name.clone(),
                        content: key_pem,
                    });
                    tls["certificate_path"] = json!(cert_name);
                    tls["key_path"] = json!(key_name);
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
            // traffic (SNI/Host extraction), placed BEFORE resolve/route.
            if per_ib_rules[idx]
                .iter()
                .any(|(_, m)| !m.domains.is_empty())
            {
                sniff_rules.push(json!({
                    "inbound": [&in_tag],
                    "action": "sniff",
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
                    "proxy" => match chain_tags.get(&rule.outbound_id).map(|t| t.as_str()) {
                        Some("__reject__") => json!({
                            "inbound": [&in_tag],
                            "action": "reject",
                        }),
                        Some(tag) => json!({
                            "inbound": [&in_tag],
                            "action": "route",
                            "outbound": tag,
                        }),
                        None => json!({
                            "inbound": [&in_tag],
                            "action": "route",
                            "outbound": "direct",
                        }),
                    },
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
                    if tag == "__reject__" {
                        route_rules.push(json!({
                            "inbound": [&in_tag],
                            "action": "reject",
                        }));
                    } else {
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
            } else {
                // Opposite-family literal IP reject sits after explicit
                // admin split_rules (matching render_xray), so split rules
                // routing to a downstream chain outbound are not shadowed.
                match ib.outbound_ip_strategy.as_str() {
                    "ipv4_only" => {
                        route_rules.push(json!({
                            "inbound": [&in_tag],
                            "ip_version": 6,
                            "action": "reject",
                        }));
                    }
                    "ipv6_only" => {
                        route_rules.push(json!({
                            "inbound": [&in_tag],
                            "ip_version": 4,
                            "action": "reject",
                        }));
                    }
                    _ => {}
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
            // native settings already render canonical. Only trojan
            // supports fallback/fallback_for_alpn in sing-box.
            if ib.protocol == "trojan" {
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
                let st_pwd = shadowtls_password(&ib.security)
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                    .unwrap_or_default();
                if st_pwd.trim().is_empty() {
                    return Err(anyhow!(
                        "入站 {} ShadowTLS 需要设置 shadowTlsPassword，拒绝下发无认证配置",
                        ib.id
                    ));
                }
                // sing-box field split by version: v2 takes the
                // top-level `password` only, v3 takes `users[]`
                // only, and v1 has no authentication field at
                // all. Writing users[] on v2 (or password on v3)
                // is an unknown field under strict decoding, and
                // v1 would silently serve unauthenticated.
                let mut shadow = json!({
                    "type": "shadowtls",
                    "tag": format!("in-{}-st", ib.id),
                    "listen": eff_listen,
                    "listen_port": eff_port,
                    "version": st_version,
                    "handshake": { "server": handshake_host, "server_port": handshake_port },
                    "detour": in_tag,
                });
                // tcp_fast_open belongs on the outer listening shadowtls
                // inbound, not the inner non-listening shadowsocks detour.
                if let Some(tfo) = obj.remove("tcp_fast_open") {
                    shadow["tcp_fast_open"] = tfo;
                }
                // Modeled wrapper options from security (never
                // from advanced extra, which merges into the
                // inner SS object above).
                let wrapper = shadowtls_wrapper_options(&ib.security)
                    .map_err(|e| anyhow!("入站 {} {e}", ib.id))?;
                if wrapper.strict == Some(true) {
                    shadow["strict_mode"] = json!(true);
                }
                if let Some(wildcard) =
                    wrapper.wildcard.as_deref().filter(|w| *w != "off")
                {
                    if !singbox_version_at_least(kernel_version, 1, 12) {
                        return Err(anyhow!(
                            "入站 {} ShadowTLS wildcard_sni 需要 sing-box >= 1.12，节点内核版本为 {}，请升级内核或将 shadowTlsWildcardSni 改为 off",
                            ib.id, kernel_version
                        ));
                    }
                    shadow["wildcard_sni"] = json!(wildcard);
                }
                if let Some(map) = wrapper.handshake_for {
                    shadow["handshake_for_server_name"] = map;
                }
                match st_version {
                    2 => {
                        shadow["password"] = json!(st_pwd);
                    }
                    3 => {
                        shadow["users"] = json!(creds
                            .iter()
                            .map(|c| json!({
                                "name": c.label(),
                                "password": st_pwd,
                            }))
                            .collect::<Vec<_>>());
                    }
                    other => {
                        return Err(anyhow!(
                            "入站 {} ShadowTLS v{other} 无认证（sing-box v1 入站没有 password/users 字段），拒绝下发无认证配置，请改用 v2 或 v3",
                            ib.id
                        ));
                    }
                }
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

    let mut sb_outbounds = vec![json!({
        "type": "direct",
        "tag": "direct",
        "udp_fragment": true,
    })];
    sb_outbounds.extend(chain_outbounds);
    let sb_1_12 = singbox_version_at_least(kernel_version, 1, 12);
    let sb_dns = if sb_1_12 {
        json!({
            "servers": [{ "tag": "local", "type": "local" }],
            "final": "local",
        })
    } else {
        json!({
            "servers": [{ "tag": "local", "address": "local" }],
            "final": "local",
        })
    };
    let mut cfg = json!({
        "log": { "level": "warn" },
        "dns": sb_dns,
        "inbounds": sb_inbounds,
        "outbounds": sb_outbounds
    });
    if !cert_providers.is_empty() {
        cfg["certificate_providers"] = json!(cert_providers);
    }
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
    // Egress SSRF guard (always-forbidden tier):
    // 1. Reject literal forbidden destination IPs immediately.
    // 2. Run per-inbound `sniff` (for domain split rules) before `resolve`.
    // 3. Resolve domain destinations for direct-egress inbounds, carrying
    //    each inbound's `outbound_ip_strategy` (ipv4_only/prefer_ipv4/...)
    //    directly in this single resolve step so there is no duplicate DNS
    //    lookup and the strategy is never overridden by an earlier untyped
    //    resolve. Chained inbounds (outbound_id > 0) skip entry-node local
    //    DNS resolution unless they have no remote chain default.
    // 4. Reject forbidden destination IPs again so DNS rebinding cannot
    //    reach metadata/loopback/link-local/CGNAT.
    let direct_inbounds: Vec<&InboundRow> = inbounds
        .iter()
        .copied()
        .filter(|ib| ib.outbound_id <= 0)
        .collect();
    let has_chain_inbounds = inbounds.iter().any(|ib| ib.outbound_id > 0);
    let has_any_strategy = direct_inbounds.iter().any(|ib| {
        matches!(
            ib.outbound_ip_strategy.as_str(),
            "ipv4_only" | "ipv6_only" | "prefer_ipv4" | "prefer_ipv6"
        )
    });
    let mut all_rules = vec![json!({ "ip_cidr": ALWAYS_FORBIDDEN_CIDRS, "action": "reject" })];
    all_rules.extend(sniff_rules);
    if !has_chain_inbounds && !has_any_strategy {
        all_rules.push(json!({ "action": "resolve" }));
    } else {
        for ib in &direct_inbounds {
            let in_tag = format!("in-{}", ib.id);
            if matches!(
                ib.outbound_ip_strategy.as_str(),
                "ipv4_only" | "ipv6_only" | "prefer_ipv4" | "prefer_ipv6"
            ) {
                all_rules.push(json!({
                    "inbound": [&in_tag],
                    "action": "resolve",
                    "strategy": ib.outbound_ip_strategy,
                }));
            } else {
                all_rules.push(json!({
                    "inbound": [&in_tag],
                    "action": "resolve",
                }));
            }
        }
    }
    all_rules.push(json!({ "ip_cidr": ALWAYS_FORBIDDEN_CIDRS, "action": "reject" }));
    all_rules.extend(route_rules);
    let mut route_obj = json!({
        "rules": all_rules,
        "final": "direct",
    });
    if sb_1_12 {
        route_obj["default_domain_resolver"] = json!("local");
    }
    cfg["route"] = route_obj;

    let mut files = vec![KernelFile {
        name: "config.json".into(),
        content: serde_json::to_string_pretty(&cfg).unwrap_or_default(),
    }];
    files.extend(extra_files);
    Ok((
        files,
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
        let psk: String = snell_psk(&ib.settings)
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
        let listen = if ib.mux_port > 0 {
            // Behind the SNI mux: only loopback, on the mux target port.
            "127.0.0.1".to_string()
        } else {
            // Default (unset / `::`) is dual-stack `[::]`, like
            // every other kernel's default listen; an explicit
            // 0.0.0.0 stays IPv4-only. parse_listen_ip collapses
            // both unspecified forms to None, so distinguish the
            // stored form first.
            match ib.listen.trim() {
                "" | "::" | "[::]" => "[::]".to_string(),
                "0.0.0.0" => "0.0.0.0".to_string(),
                _ => match parse_listen_ip(&ib.listen)
                    .map_err(|e| anyhow!("入站 {} Snell listen {e}", ib.id))?
                {
                    None => "[::]".to_string(),
                    Some(ip) if ip.contains(':') => format!("[{ip}]"),
                    Some(ip) => ip,
                },
            }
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
                if mode.eq_ignore_ascii_case("unsafe-raw") {
                    return Err(anyhow!(
                        "入站 {} Snell unsafe-raw 模式无加密无认证，拒绝渲染",
                        ib.id
                    ));
                }
                content.push_str(&format!("mode = {mode}\n"));
            }
        } else {
            let ipv6 = setting_bool_alias(&ib.settings, &["ipv6"], "settings.ipv6")
                .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
                .unwrap_or(true);
            content.push_str(&format!("ipv6 = {ipv6}\n"));
        }
        if setting_bool_or_alias(
            &ib.settings,
            &["tcpFastOpen", "tcp-fast-open", "tcp_fast_open", "tfo"],
            false,
        ) {
            content.push_str("tfo = true\n");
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
                "入站 {} Mieru transport 必须是 tcp/udp",
                ib.id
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
        let dns_strat = mieru_dns_strategy(&ib.settings)
            .map_err(|e| anyhow!("入站 {} {e}", ib.id))?
            .or_else(|| match ib.outbound_ip_strategy.as_str() {
                "ipv4_only" => Some("ONLY_IPv4"),
                "ipv6_only" => Some("ONLY_IPv6"),
                "prefer_ipv4" => Some("PREFER_IPv4"),
                "prefer_ipv6" => Some("PREFER_IPv6"),
                _ => None,
            });
        if let Some(strategy) = dns_strat {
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
                    "入站 {} Mieru MTU 应在 1280-1500 之间",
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

/// Redact a render/dispatch error before it lands in
/// `node_kernel.last_error` (or the port-mux equivalent): agent
/// and kernel errors can embed config fragments, URLs and
/// credential assignments. Combo validation already reports
/// field/type only; this is the second line for everything else
/// (URLs dropped wholesale, `key=value`/`key: value` credential
/// assignments masked, `user:pass@host` authorities masked,
/// length capped). The unredacted error still propagates to the
/// caller / admin response.
/// Secret key names, normalized (lowercase, `-`/`_` removed) so
/// `api-key`, `api_key`, `apiKey` and `x-api-key`-style spellings
/// all match the same entry instead of leaking by punctuation.
/// Kept in step with routes/subscription's last_error redactor.
const LAST_ERROR_SECRET_KEYS: &[&str] = &[
    "token", "accesstoken", "refreshtoken", "password", "passwd", "pwd",
    "pass", "secret", "clientsecret", "psk", "uuid", "privatekey",
    "realityprivatekey", "peerprivatekey", "presharedkey", "apikey",
    "xapikey", "accesskey", "auth", "authtoken", "authorization",
    "credential", "credentials", "key", "shadowtlspassword",
    "shadowtlspass", "acmednskey", "acmednssecret", "decryption",
    "encryption", "obfspassword", "geckopassword",
    "salamanderpassword", "userkey", "cookie", "session", "sessionid",
];
/// Chinese credential labels (`密码：…`, `令牌 …`): agent/kernel
/// errors in this panel are Chinese-first, so an ASCII-only key
/// list leaked exactly the phrasing our own errors use.
const LAST_ERROR_SECRET_LABELS: &[&str] = &["密码", "令牌", "密钥", "私钥", "凭证"];

fn normalized_secret_key(raw: &str) -> String {
    raw.trim_matches(|c| {
        matches!(c, '"' | '\'' | '{' | '}' | ',' | '(' | ')' | '[' | ']' | '?' | '&')
    })
    .chars()
    .filter(|c| !matches!(c, '-' | '_'))
    .flat_map(|c| c.to_lowercase())
    .collect()
}

fn is_secret_key(raw: &str) -> bool {
    let trimmed = raw.trim_matches(|c| {
        matches!(c, '"' | '\'' | '{' | '}' | ',' | '(' | ')' | '[' | ']' | '?' | '&')
    });
    LAST_ERROR_SECRET_LABELS.contains(&trimmed)
        || LAST_ERROR_SECRET_KEYS.contains(&normalized_secret_key(raw).as_str())
}

/// A bare UUID is a node credential on its own (vless/vmess/tuic
/// user id), even with no `uuid=` label in front of it.
fn looks_like_uuid(token: &str) -> bool {
    let t = token.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '(' | ')' | '[' | ']'));
    let parts: Vec<&str> = t.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, part)| part.len() == *len && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Auth scheme word whose following token is the credential
/// (`Authorization: Bearer <v>` / `Authorization: Basic <v>`).
fn is_auth_scheme(token: &str) -> bool {
    let bare = token.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '(' | ')' | ':'));
    bare.eq_ignore_ascii_case("bearer") || bare.eq_ignore_ascii_case("basic")
}

pub(crate) fn sanitize_kernel_last_error(err: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut mask_next = false;
    for token in err.split_whitespace() {
        if mask_next {
            out.push("[已脱敏]".to_string());
            // "Authorization: Bearer <value>": the scheme word is
            // not the credential, the token after it is.
            mask_next = is_auth_scheme(token);
            continue;
        }
        let lower = token.to_ascii_lowercase();
        let bare = lower.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '(' | ')' | '[' | ']' | ':'));
        if token.contains("://")
            || token
                .split_once('@')
                .is_some_and(|(authority, _)| authority.contains(':'))
            || is_auth_scheme(bare)
            || lower.ends_with(":bearer")
            || lower.ends_with(":basic")
            || looks_like_uuid(token)
        {
            out.push("[已脱敏]".to_string());
            mask_next = is_auth_scheme(bare)
                || lower.ends_with(":bearer")
                || lower.ends_with(":basic");
            continue;
        }
        // key=value / key:value / key：value / "key":"value"
        // assignments (attached values included: `token:abc`
        // used to pass through whole), query pairs riding in one
        // token (a=1&api-key=…), and a bare secret key/label
        // whose value is the next token.
        let key_part = lower
            .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | '(' | ')' | '[' | ']'))
            .split(['=', ':', '：'])
            .next()
            .unwrap_or("");
        let query_secret = token.split('&').any(|pair| {
            pair.split(['=', ':', '：'])
                .next()
                .is_some_and(is_secret_key)
        });
        if is_secret_key(key_part) || query_secret {
            let attached = token
                .split_once(['=', ':', '：'])
                .map(|(_, v)| {
                    v.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '}' | ']'))
                        .to_string()
                })
                .filter(|v| !v.is_empty());
            if query_secret && !is_secret_key(key_part) {
                // A path/query token carrying a secret pair: the
                // path itself may embed a token segment, drop the
                // whole token rather than echoing its head.
                out.push("[已脱敏]".to_string());
            } else if let Some(value) = attached {
                let sep = if token.contains('=') { "=" } else { ":" };
                out.push(format!("{}{sep}[已脱敏]", normalized_secret_key(key_part)));
                // "Authorization:Basic <value>": the attached word
                // is the scheme, the credential is the next token.
                mask_next = is_auth_scheme(&value);
            } else {
                out.push(token.to_string());
                mask_next = true;
            }
            continue;
        }
        out.push(token.to_string());
    }
    let mut joined = out.join(" ");
    if joined.chars().count() > 500 {
        joined = joined.chars().take(500).collect::<String>() + "…";
    }
    joined
}

/// Persist a kernel sync outcome. A failed writeback (DB
/// error, or the kernel row vanished mid-sync) is an error in
/// its own right: reporting the sync as recorded when
/// status/last_error/applied_hash never landed is exactly the
/// false-success the kernel page then displays. `applied`
/// carries `(installed_version, hash)` only for an outcome the
/// agent actually applied (running, or stopped on request);
/// an error outcome must not advance `applied_hash`.
fn writeback_kernel_sync(
    conn: &Connection,
    kernel_id: i64,
    status: &str,
    applied: Option<(&str, &str)>,
    last_error: &str,
) -> Result<()> {
    let now = Utc::now().timestamp_millis();
    let rows = match applied {
        Some((inst_ver, hash)) => conn.execute(
            "UPDATE node_kernel SET status = ?1, installed_version = CASE WHEN ?2 != '' THEN ?2 ELSE installed_version END, config_hash = ?3, applied_hash = ?3, last_error = ?4, updated_time = ?5 WHERE id = ?6",
            params![status, inst_ver, hash, last_error, now, kernel_id],
        ),
        None => conn.execute(
            "UPDATE node_kernel SET status = ?1, last_error = ?2, updated_time = ?3 WHERE id = ?4",
            params![status, last_error, now, kernel_id],
        ),
    }
    .map_err(|e| anyhow!("内核 {kernel_id} 同步状态回写失败: {e}"))?;
    if rows != 1 {
        return Err(anyhow!(
            "内核 {kernel_id} 同步状态回写失败: 内核记录不存在（影响 {rows} 行）"
        ));
    }
    Ok(())
}

/// Record an error outcome and return the original error,
/// naming the writeback failure too when that also failed.
fn kernel_sync_error(
    conn: &Connection,
    kernel_id: i64,
    err: anyhow::Error,
) -> anyhow::Error {
    match writeback_kernel_sync(
        conn,
        kernel_id,
        "error",
        None,
        &sanitize_kernel_last_error(&err.to_string()),
    ) {
        Ok(()) => err,
        Err(write_err) => anyhow!("{err}（且{write_err}）"),
    }
}

pub async fn sync_node_kernel(state: &AppState, kernel_id: i64) -> Result<()> {
    let (node_id, req) = {
        let conn = state.db.get()?;
        // Credential heal is part of the sync: a read/write
        // failure here must not fall through to rendering the
        // un-healed rows and reporting success.
        let heal_rows: Vec<(i64, String, String, String)> = {
            let mut stmt = conn.prepare(
                "SELECT id, protocol, settings, security FROM node_inbound WHERE kernel_id = ?1 AND source_id = 0 AND COALESCE(external, 0) = 0",
            )?;
            let mapped = stmt.query_map(params![kernel_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
            mapped.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let heal_now = Utc::now().timestamp_millis();
        for (ib_id, proto, settings_s, security_s) in heal_rows {
            let mut settings_val: Value =
                serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
            let mut security_val: Value =
                serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
            if ensure_inbound_credentials(&proto, &mut settings_val, &mut security_val, None) {
                let rows = conn.execute(
                    "UPDATE node_inbound SET settings = ?1, security = ?2, updated_time = ?3 WHERE id = ?4",
                    params![
                        settings_val.to_string(),
                        security_val.to_string(),
                        heal_now,
                        ib_id
                    ],
                )?;
                if rows != 1 {
                    return Err(anyhow!(
                        "入站 {ib_id} 凭据自愈回写失败: 入站记录不存在（影响 {rows} 行），未下发"
                    ));
                }
            }
        }
        // Render/validation failures (chain target whitelist,
        // version cross-checks, ...) record last_error and
        // propagate like dispatch failures: a sync that silently
        // kept the previous config must be visible, not swallowed.
        match build_kernel_apply_request(&conn, kernel_id) {
            Ok(pair) => pair,
            Err(e) => return Err(kernel_sync_error(&conn, kernel_id, e)),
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
        return Err(match state.db.get() {
            Ok(conn) => kernel_sync_error(&conn, kernel_id, e),
            Err(db_err) => anyhow!("{e}（且同步状态回写失败: 数据库错误 {db_err}）"),
        });
    }
    let hash = req.hash.clone();
    let payload = serde_json::to_value(&req)?;
    let resp = state
        .ws
        .send_command(node_id, "KernelApply", payload, Duration::from_secs(120))
        .await;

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
            let saved_err = if status == "error" {
                sanitize_kernel_last_error(&err_str)
            } else {
                String::new()
            };
            // An enabled kernel the agent reports not running
            // is a failed sync, however the command itself was
            // acked: callers (save/delete/toggle/rotate) must
            // surface it, and applied_hash must not advance.
            let applied = (status != "error").then_some((inst_ver.as_str(), hash.as_str()));
            writeback_kernel_sync(&conn, kernel_id, status, applied, &saved_err)?;
            if req.enabled && !running {
                return Err(anyhow!(
                    "内核 {kernel_id} 已下发但未运行{}",
                    if err_str.trim().is_empty() {
                        String::new()
                    } else {
                        format!(": {err_str}")
                    }
                ));
            }
            crate::routes::firewall::spawn_sync_node_firewall_if_confirmed(state.clone(), node_id);
            Ok(())
        }
        Ok(r) => Err(kernel_sync_error(
            &conn,
            kernel_id,
            anyhow!("{}", r.message),
        )),
        Err(e) => Err(kernel_sync_error(&conn, kernel_id, e)),
    }
}


/// Sync every kernel on every node. Used after subscription mutations so
/// credential changes reach agents immediately instead of on next login.
/// Returns true only when every kernel sync succeeded; callers that
/// record applied state must not mark success on a partial failure.
pub async fn sync_all_kernels(state: &AppState) -> bool {
    // Enumeration failure is not "zero kernels, all synced":
    // callers advance applied state on `true`, so a DB error
    // here must read as incomplete.
    let kernels: Vec<(i64, i64)> = match (|| -> Result<Vec<(i64, i64)>> {
        let conn = state.db.get()?;
        let mut stmt =
            conn.prepare("SELECT id, node_id FROM node_kernel ORDER BY node_id ASC, id ASC")?;
        let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(mapped.collect::<std::result::Result<Vec<_>, _>>()?)
    })() {
        Ok(ids) => ids,
        Err(err) => {
            tracing::warn!(%err, "sync_all_kernels: enumerating kernels failed");
            return false;
        }
    };
    // Group by node: kernels on one agent sync serially (one
    // command lane per agent), nodes in parallel. The old
    // fully-serial loop waited up to 120s *per kernel* while
    // the frontend gives these saves 300s, so three slow
    // agents already reported "save failed" for a save that
    // had landed and was still delivering (and a retry of a
    // credential reset rotated twice). A total deadline below
    // the frontend budget bounds the wait; work past it keeps
    // running detached and still writes back last_error /
    // applied state, it just no longer holds the response.
    let mut by_node: Vec<Vec<i64>> = Vec::new();
    let mut last_node: Option<i64> = None;
    for (kid, node_id) in kernels {
        if last_node == Some(node_id) {
            by_node.last_mut().unwrap().push(kid);
        } else {
            by_node.push(vec![kid]);
            last_node = Some(node_id);
        }
    }
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut handles = Vec::new();
    for kids in by_node {
        let state = state.clone();
        let semaphore = semaphore.clone();
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await;
            let mut all_ok = true;
            for kid in kids {
                if let Err(err) = sync_node_kernel(&state, kid).await {
                    all_ok = false;
                    tracing::warn!(kernel_id = kid, %err, "sync kernel after subscription change failed");
                }
            }
            all_ok
        }));
    }
    await_sync_handles(handles, SYNC_ALL_DEADLINE).await
}

/// Total wait budget for `sync_all_kernels`, below the
/// frontend's 300s SYNC_TIMEOUT for the saves that await it.
const SYNC_ALL_DEADLINE: Duration = Duration::from_secs(240);

/// Await spawned per-node syncs up to `deadline`. On timeout
/// the remaining handles are dropped, which detaches (does
/// not abort) the tasks: delivery and writeback continue,
/// only the caller's wait ends, reported as incomplete.
async fn await_sync_handles(
    handles: Vec<tokio::task::JoinHandle<bool>>,
    deadline: Duration,
) -> bool {
    let wait = async {
        let mut all_ok = true;
        for handle in handles {
            match handle.await {
                Ok(ok) => all_ok &= ok,
                Err(err) => {
                    all_ok = false;
                    tracing::warn!(%err, "sync_all_kernels: sync task failed");
                }
            }
        }
        all_ok
    };
    match tokio::time::timeout(deadline, wait).await {
        Ok(all_ok) => all_ok,
        Err(_) => {
            tracing::warn!(
                "sync_all_kernels: deadline exceeded; remaining syncs continue in background"
            );
            false
        }
    }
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
/// Legacy infallible wrapper for callers outside this module
/// whose signatures cannot change here; the failure is logged
/// rather than swallowed silently. New callers use the
/// `Result` form and must not claim revocation on `Err`.
pub fn rotate_single_credential_inbound_ids(conn: &Connection, ids: &HashSet<i64>) {
    if let Err(err) = rotate_single_credential_inbound_ids_result(conn, ids) {
        tracing::warn!(%err, "single-credential rotation failed; previously distributed credentials may still work");
    }
}

pub fn rotate_single_credential_inbound_ids_result(
    conn: &Connection,
    ids: &HashSet<i64>,
) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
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
            .map_err(|e| anyhow!("入站 {id} 凭据轮换读取失败: {e}"))?;
        let Some((protocol, settings_s, security_s)) = local else {
            continue;
        };
        let mut settings: Value = serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
        let mut security: Value = serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
        let mut changed = false;
        match protocol.as_str() {
            "snell" => {
                let Some(map) = settings.as_object_mut() else {
                    return Err(anyhow!(
                        "入站 {id} Snell settings 不是对象，凭据轮换未执行"
                    ));
                };
                map.remove("psk");
                map.insert("password".into(), json!(Uuid::new_v4().simple().to_string()));
                changed = true;
            }
            "shadowsocks" => {
                let method = ss_method_from_settings(&settings);
                if !ss_subscription_users_enabled(&settings, &method) {
                    if !settings.is_object() {
                        return Err(anyhow!(
                            "入站 {id} Shadowsocks settings 不是对象，凭据轮换未执行"
                        ));
                    }
                    // SS-2022 server PSKs are base64 keys of a fixed
                    // length; generate the right form.
                    settings["password"] = json!(generate_ss2022_password(&method));
                    changed = true;
                }
                // ShadowTLS wrapper password is shared by all clients
                // regardless of the SS user mode.
                if security.get("type").and_then(|v| v.as_str())
                    .is_some_and(|t| t.eq_ignore_ascii_case("shadowtls"))
                {
                    let Some(sec_map) = security.as_object_mut() else {
                        return Err(anyhow!(
                            "入站 {id} ShadowTLS security 不是对象，凭据轮换未执行"
                        ));
                    };
                    sec_map.remove("password");
                    sec_map.remove("shadow-tls-password");
                    sec_map.remove("shadow_tls_password");
                    sec_map.insert(
                        "shadowTlsPassword".into(),
                        json!(Uuid::new_v4().simple().to_string()),
                    );
                    changed = true;
                }
            }
            _ => {}
        }
        if changed {
            let rows = conn
                .execute(
                    "UPDATE node_inbound SET settings = ?1, security = ?2, updated_time = ?3 WHERE id = ?4",
                    params![settings.to_string(), security.to_string(), now, id],
                )
                .map_err(|e| anyhow!("入站 {id} 凭据轮换回写失败: {e}"))?;
            if rows != 1 {
                return Err(anyhow!(
                    "入站 {id} 凭据轮换回写失败: 入站记录不存在（影响 {rows} 行）"
                ));
            }
        }
    }
    Ok(())
}

/// Rotate single-credential inbounds a subscription could reach.
/// Those protocols cannot carry per-subscription credentials, so
/// rotation is what makes deactivation / deletion / reset / selector
/// narrowing actually revoke previously distributed access; remaining
/// subscribers pick up the new password on their next pull. Must be
/// called while the subscription row still carries the OLD selector.
pub fn rotate_single_credential_inbounds(conn: &Connection, subscription_id: i64) {
    if let Err(err) = rotate_single_credential_inbounds_result(conn, subscription_id) {
        tracing::warn!(subscription_id, %err, "single-credential rotation failed; previously distributed credentials may still work");
    }
}

pub fn rotate_single_credential_inbounds_result(
    conn: &Connection,
    subscription_id: i64,
) -> Result<()> {
    let row: Option<(String, i32, String, String, String)> = conn
        .query_row(
            "SELECT group_ids, source_all, inbound_ids, source_ids, options FROM subscription WHERE id = ?1",
            params![subscription_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| anyhow!("订阅 {subscription_id} 凭据轮换读取失败: {e}"))?;
    let Some((group_ids, source_all, inbound_ids, source_ids, options)) = row else {
        return Ok(());
    };
    let ids = selector_inbound_ids(conn, &group_ids, source_all != 0, &inbound_ids, &source_ids, &options);
    rotate_single_credential_inbound_ids_result(conn, &ids)
}

/// Rotate the admin/global client credential pair. Both halves
/// land in one transaction and are read back before returning:
/// a half-rotated or unpersisted pair reported as rotated
/// would leave the old credential working while the operator
/// believes it revoked. Caller must sync kernels afterwards.
pub fn rotate_client_credential(conn: &Connection, prefix: &str) -> Result<ClientCred> {
    let uuid = Uuid::new_v4().to_string();
    let password = Uuid::new_v4().simple().to_string();
    let uuid_key = format!("{prefix}_client_uuid");
    let pwd_key = format!("{prefix}_client_password");
    {
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| anyhow!("凭据轮换开启事务失败: {e}"))?;
        set_config_value(&tx, &uuid_key, &uuid)
            .map_err(|e| anyhow!("凭据轮换写入 {uuid_key} 失败: {e}"))?;
        set_config_value(&tx, &pwd_key, &password)
            .map_err(|e| anyhow!("凭据轮换写入 {pwd_key} 失败: {e}"))?;
        tx.commit()
            .map_err(|e| anyhow!("凭据轮换提交失败: {e}"))?;
    }
    if get_config_value(conn, &uuid_key).as_deref() != Some(uuid.as_str())
        || get_config_value(conn, &pwd_key).as_deref() != Some(password.as_str())
    {
        return Err(anyhow!(
            "凭据轮换写后校验失败: {prefix} 客户端凭据未确认落库"
        ));
    }
    Ok(ClientCred {
        subscription_id: if prefix == "admin" { 0 } else { -1 },
        uuid,
        password,
    })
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
                    // A failed rotation means the old shared
                    // credential still works: do not claim or
                    // sync this transition as if revoked; the
                    // next tick retries from applied == 1.
                    if let Err(err) =
                        rotate_single_credential_inbounds_result(&conn, id)
                    {
                        tracing::warn!(subscription_id = id, %err, "revocation rotation failed; transition not claimed");
                        continue;
                    }
                }
                // Claim the transition before syncing so a concurrent
                // reconcile does not rotate twice; failure leaves 2.
                match conn.execute(
                    "UPDATE subscription SET applied_active = 2 WHERE id = ?1",
                    params![id],
                ) {
                    Ok(1) => out.push((id, desired)),
                    Ok(rows) => tracing::warn!(
                        subscription_id = id, rows,
                        "applied_active claim matched no row; transition skipped"
                    ),
                    Err(err) => tracing::warn!(
                        subscription_id = id, %err,
                        "applied_active claim failed; transition skipped"
                    ),
                }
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
    match state.db.get() {
        Ok(conn) => {
            for (id, desired) in transitions {
                // Only advance rows still claimed by this round; a newer
                // mutation may have re-claimed or settled the row. A
                // failed advance leaves applied_active = 2, so the
                // next tick re-syncs instead of believing it landed.
                if let Err(err) = conn.execute(
                    "UPDATE subscription SET applied_active = ?1 WHERE id = ?2 AND applied_active = 2",
                    params![if desired { 1 } else { 0 }, id],
                ) {
                    tracing::warn!(subscription_id = id, %err, "applied_active advance failed; left pending for retry");
                }
            }
        }
        Err(err) => {
            tracing::warn!(%err, "applied_active advance skipped: database unavailable; left pending for retry");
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
        match row {
            None => None,
            Some((enabled, listen, port, rules_json, fb_target, fb_proxy)) => {
                if !(1..=65535).contains(&port) {
                    return Err(anyhow!(
                        "节点 {node_id} 端口复用端口不合法: {port}（应在 1-65535 之间），拒绝下发截断后的端口"
                    ));
                }
                // Malformed rules must not apply as an empty route
                // set under a success report.
                let routes: Vec<MuxRoute> = serde_json::from_str(&rules_json)
                    .map_err(|e| anyhow!("节点 {node_id} 端口复用 rules 不是合法的路由数组，未下发: {e}"))?;
                let hash_raw =
                    format!("{enabled}|{listen}|{port}|{rules_json}|{fb_target}|{fb_proxy}");
                Some(MuxConfig {
                    enabled: enabled != 0,
                    listen,
                    port: port as u16,
                    routes,
                    fallback_target: fb_target,
                    fallback_proxy: fb_proxy != 0,
                    hash: sha256_hex(hash_raw.as_bytes()),
                })
            }
        }
    };

    // No mux row = nothing configured on this node (the
    // node-online auto-sync calls this for every node); the
    // save path confirms its own insert before syncing, so
    // this is not a false success there.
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
    // Status writeback failures propagate like kernel sync:
    // an unrecorded mux outcome must not read as applied.
    let writeback = |status: &str, applied: bool, last_error: &str| -> Result<()> {
        let rows = if applied {
            conn.execute(
                "UPDATE node_port_mux SET status = ?1, last_error = '', config_hash = ?2, applied_hash = ?2, updated_time = ?3 WHERE node_id = ?4",
                params![status, cfg.hash, now, node_id],
            )
        } else {
            conn.execute(
                "UPDATE node_port_mux SET status = ?1, last_error = ?2, updated_time = ?3 WHERE node_id = ?4",
                params![status, last_error, now, node_id],
            )
        }
        .map_err(|e| anyhow!("节点 {node_id} 端口复用状态回写失败: {e}"))?;
        if rows != 1 {
            return Err(anyhow!(
                "节点 {node_id} 端口复用状态回写失败: 记录不存在（影响 {rows} 行）"
            ));
        }
        Ok(())
    };
    match resp {
        Ok(r) if r.success => {
            // Same contract as KernelApply: the ack alone is not
            // success. MuxState.running must confirm an enabled
            // mux actually bound; a missing/false running (or an
            // error string) is a failed sync, and applied_hash
            // must not advance.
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
            if cfg.enabled && !running {
                let msg = if err_str.trim().is_empty() {
                    format!("节点 {node_id} 端口复用已下发但未运行")
                } else {
                    format!("节点 {node_id} 端口复用已下发但未运行: {err_str}")
                };
                return match writeback(
                    "error",
                    false,
                    &sanitize_kernel_last_error(&msg),
                ) {
                    Ok(()) => Err(anyhow!(msg)),
                    Err(write_err) => Err(anyhow!("{msg}（且{write_err}）")),
                };
            }
            let st = if cfg.enabled { "running" } else { "stopped" };
            let res = writeback(st, true, "");
            if res.is_ok() {
                crate::routes::firewall::spawn_sync_node_firewall_if_confirmed(
                    state.clone(),
                    node_id,
                );
            }
            res
        }
        Ok(r) => {
            let err = anyhow!("{}", r.message);
            match writeback("error", false, &sanitize_kernel_last_error(&r.message)) {
                Ok(()) => Err(err),
                Err(write_err) => Err(anyhow!("{err}（且{write_err}）")),
            }
        }
        Err(e) => {
            match writeback(
                "error",
                false,
                &sanitize_kernel_last_error(&e.to_string()),
            ) {
                Ok(()) => Err(e),
                Err(write_err) => Err(anyhow!("{e}（且{write_err}）")),
            }
        }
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
        assert_eq!(rules[1]["action"], "sniff");
        assert_eq!(rules[2]["action"], "resolve");
        assert_eq!(rules[2]["strategy"], "prefer_ipv4");
        assert_eq!(rules[3]["action"], "resolve");
        assert_eq!(rules[4]["action"], "reject");
        assert_eq!(rules[5]["action"], "reject");
        assert_eq!(rules[5]["domain"][0], "exact.example.com");
        assert_eq!(rules[5]["domain_suffix"][0], "ads.example.com");
        assert_eq!(rules[5]["ip_cidr"][0], "1.1.1.1/32");
        assert_eq!(rules[6]["action"], "route");
        assert_eq!(rules[6]["outbound"], "direct");
        assert_eq!(rules[7]["action"], "reject");
        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["route"]["default_domain_resolver"], "local");
        assert_eq!(cfg["outbounds"][0]["udp_fragment"], true);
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
        // [2] private egress guard, [3] ipv4_only literal IPv6 reject,
        // [4] strategy direct default.
        assert_eq!(cfg["routing"]["domainStrategy"], "IPOnDemand");
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "block");
        assert!(cfg["routing"]["rules"][0]["ip"].as_array().unwrap()
            .iter().any(|c| c == "169.254.0.0/16"));
        assert_eq!(cfg["routing"]["rules"][1]["outboundTag"], "block");
        assert_eq!(cfg["routing"]["rules"][3]["outboundTag"], "block");
        assert_eq!(cfg["routing"]["rules"][3]["ip"][0], "::/0");
        assert_eq!(cfg["routing"]["rules"][4]["outboundTag"], "direct-ipv4_only");
    }

    #[test]
    fn outbound_ip_only_rejects_opposite_literal_family_in_singbox_and_xray() {
        let mut ib_v4 = sample_inbound(1, "shadowsocks");
        ib_v4.settings = json!({ "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==" });
        ib_v4.outbound_ip_strategy = "ipv4_only".into();
        ib_v4.split_rules = json!([
            { "domains": ["full:allow-v6.example.com"], "ips": [], "action": "direct" }
        ]);

        let mut ib_v6 = sample_inbound(2, "shadowsocks");
        ib_v6.settings = json!({ "method": "2022-blake3-aes-128-gcm", "password": "AQEBAQEBAQEBAQEBAQEBAQ==" });
        ib_v6.outbound_ip_strategy = "ipv6_only".into();

        let mut ib_pref = sample_inbound(3, "shadowsocks");
        ib_pref.settings = json!({ "method": "2022-blake3-aes-128-gcm", "password": "AgICAgICAgICAgICAgICAg==" });
        ib_pref.outbound_ip_strategy = "prefer_ipv4".into();

        let (sb_files, _, _) = render_singbox(&[&ib_v4, &ib_v6, &ib_pref], &HashMap::new(), &empty_chain()).unwrap();
        let sb_cfg: Value = serde_json::from_str(&sb_files[0].content).unwrap();
        let sb_rules = sb_cfg["route"]["rules"].as_array().unwrap();
        let split_pos = sb_rules.iter().position(|r| {
            r["inbound"] == json!(["in-1"]) && r["domain"] == json!(["allow-v6.example.com"])
        }).unwrap();
        let reject_v6_pos = sb_rules.iter().position(|r| {
            r["inbound"] == json!(["in-1"]) && r["ip_version"] == 6 && r["action"] == "reject"
        }).unwrap();
        assert!(split_pos < reject_v6_pos, "split_rules must precede ip_version reject in sing-box");
        assert!(sb_rules.iter().any(|r| {
            r["inbound"] == json!(["in-2"]) && r["ip_version"] == 4 && r["action"] == "reject"
        }));
        assert!(!sb_rules.iter().any(|r| {
            r["inbound"] == json!(["in-3"]) && r.get("ip_version").is_some()
        }));

        let (xr_files, _, _) = render_xray(&[&ib_v4, &ib_v6, &ib_pref], &HashMap::new(), &empty_chain()).unwrap();
        let xr_cfg: Value = serde_json::from_str(&xr_files[0].content).unwrap();
        let xr_rules = xr_cfg["routing"]["rules"].as_array().unwrap();
        assert!(xr_rules.iter().any(|r| {
            r["inboundTag"] == json!(["in-1"]) && r["ip"] == json!(["::/0"]) && r["outboundTag"] == "block"
        }));
        assert!(xr_rules.iter().any(|r| {
            r["inboundTag"] == json!(["in-2"]) && r["ip"] == json!(["0.0.0.0/0"]) && r["outboundTag"] == "block"
        }));
        assert!(!xr_rules.iter().any(|r| {
            r["inboundTag"] == json!(["in-3"]) && (r["ip"] == json!(["::/0"]) || r["ip"] == json!(["0.0.0.0/0"]))
        }));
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
            "CREATE TABLE node_inbound (node_id INTEGER, protocol TEXT, port INTEGER, mux_port INTEGER, transport TEXT, settings TEXT, extra TEXT);
             CREATE TABLE forward_port (node_id INTEGER, port INTEGER);
             CREATE TABLE node_port_mux (node_id INTEGER, port INTEGER);
             INSERT INTO node_inbound VALUES
               (1, 'vless', 29100, 0, '{}', '{}', '{}'),
               (1, 'hysteria2', 443, 29102, '{}', '{\"portHopping\":\"29104-29106\"}', '{}'),
               (1, 'mieru', 29110, 0, '{\"type\":\"tcp\"}', '{\"portRange\":\"29108-29112\"}', '{}'),
               (1, 'hysteria2', 8443, 0, '{}', '{\"ports\":\"29114-29116\"}', '{}'),
               (1, 'vless', 9443, 0, '{\"hopFrom\":29118,\"hopTo\":29120}', '{}', '{}');
             INSERT INTO forward_port VALUES (1, 29101);
             INSERT INTO node_port_mux VALUES (1, 8443);",
        )
        .unwrap();
        // xray parity even: 29100 inbound and 29102 mux are TCP
        // claims; the 29104-29106 / 29114-29116 / 29118-29120
        // hop ranges are UDP redirects and do not block the TCP
        // stats listener, so 29104 is free.
        assert_eq!(allocate_stats_port(&conn, 1, "xray").unwrap(), 29104);
        // singbox parity odd: 29101 forward claims TCP, 29103 free.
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "t.example.com" });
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
        // Settings UUID is a dead field on a local inbound
        // (subscription credentials render); ensure mints none.
        assert!(settings.get("uuid").is_none(), "{settings}");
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

        // TUIC uuid/password are likewise subscription-side:
        // ensure generates neither, and a stored dead value is
        // left untouched rather than rewritten.
        let mut tuic_settings = json!({ "uuid": "stock-uuid", "password": "stock-pw" });
        let mut tuic_sec = json!({ "type": "tls" });
        assert!(!ensure_inbound_credentials("tuic", &mut tuic_settings, &mut tuic_sec, None));
        assert_eq!(tuic_settings["uuid"], "stock-uuid");
        assert_eq!(tuic_settings["password"], "stock-pw");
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
        assert_eq!(rules[1]["action"], "sniff");
        assert_eq!(rules[2]["action"], "resolve");
        assert_eq!(rules[3]["action"], "reject");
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
        t3.security = json!({ "type": "tls", "certMode": "self", "sni": "jp.example.com" });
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
        t2.security = json!({ "type": "tls", "certMode": "self", "sni": "hy.example.com" });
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
            t.security = json!({ "type": "tls", "certMode": "self", "sni": "t.example.com" });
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
                assert!(ob.get("idle_session_check_interval").is_none());
                assert!(ob.get("idle_session_timeout").is_none());
                assert!(ob.get("min_idle_session").is_none());
            }
        }
    }

    #[test]
    fn anytls_padding_scheme_default_custom_and_invalid() {
        // Unset: omitted so sing-box uses its official built-in default (like 233boy),
        // and ensure_inbound_credentials does not inject a random paddingScheme.
        let mut s = json!({ "password": "p1" });
        let mut sec = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
        ensure_inbound_credentials("anytls", &mut s, &mut sec, None);
        assert!(s.get("paddingScheme").is_none(), "should not auto-inject paddingScheme: {s}");

        let mut ib = sample_inbound(1, "anytls");
        ib.settings = json!({ "password": "p1" });
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["type"], "anytls");
        assert!(inbound.get("padding_scheme").is_none(), "unset padding_scheme must be omitted: {inbound}");
        // Custom scheme (array form) passes through verbatim.
        ib.settings = json!({ "password": "p1", "paddingScheme": ["stop=2", "0=40-40", "1=200-300,c,300-600"],
            "idleSessionCheckInterval": 15, "idleSessionTimeout": 90, "minIdleSession": 2 });
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["padding_scheme"][2], "1=200-300,c,300-600");
        // stop=0 disables.
        assert_eq!(anytls_padding_scheme(&json!({ "paddingScheme": ["stop=0"] })).unwrap(), Some(vec!["stop=0".to_string()]));
        assert_eq!(anytls_padding_scheme(&json!({})).unwrap(), None);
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
        th.security = json!({ "type": "tls", "certMode": "self", "sni": "hy.example.com" });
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "cdn.example.com" });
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
        // outbound_ip_strategy falls through to dns.dualStack when
        // settings.dnsStrategy is unset; explicit dnsStrategy wins.
        m2.outbound_ip_strategy = "ipv4_only".into();
        let (files_s, _, _) = render_mieru(&[&m2], &clients).unwrap();
        let cfg_s: Value = serde_json::from_str(&files_s[0].content).unwrap();
        assert_eq!(cfg_s["dns"]["dualStack"], "ONLY_IPv4");
        m2.settings["dnsStrategy"] = json!("PREFER_IPv6");
        let (files_o, _, _) = render_mieru(&[&m2], &clients).unwrap();
        let cfg_o: Value = serde_json::from_str(&files_o[0].content).unwrap();
        assert_eq!(cfg_o["dns"]["dualStack"], "PREFER_IPv6");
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
            ib.security = json!({ "type": "tls", "certMode": "self", "sni": "n.example.com" });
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
        // the subscription relay-entry口径 — and with no enabled
        // relay left (and no whitelist_extra supplement) that is
        // an explicit error, not a loopback-only whitelist that
        // silently cuts the relay path.
        conn.execute("UPDATE forward SET status = 0", []).unwrap();
        let e = expect_err(build_allow_list(&conn, &ib));
        assert!(e.contains("没有启用的中转转发"), "{e}");
        // whitelist_extra supplementing the relay egress IP is
        // the documented escape hatch and renders again.
        let mut ib_extra = ib.clone();
        ib_extra.whitelist_extra = "198.51.100.4".into();
        let allow = build_allow_list(&conn, &ib_extra).unwrap().unwrap();
        assert!(allow.iter().any(|c| c == "198.51.100.4/32"), "{allow:?}");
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
        assert!(check("xray", "vless", json!({"type":"ws"}), json!({"type":"tls","certMode":"self","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("xray", "vless", json!({"type":"xhttp"}), json!({"type":"reality","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("xray", "vless", json!({"type":"grpc"}), json!({"type":"reality","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("singbox", "vless", json!({"type":"grpc"}), json!({"type":"reality"}), json!({})).is_err());
        assert!(check("singbox", "vless", json!({"type":"grpc"}), json!({"type":"tls","certMode":"self","sni":"a.example.com"}), json!({})).is_ok());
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
        // Unknown transport/security are explicit errors, never
        // defaults — and the rejected original is not echoed back
        // (these errors land in last_error / precheck reports).
        let e = check("xray", "vless", json!({"type":"kcp"}), json!({"type":"tls"}), json!({})).unwrap_err();
        assert!(e.contains("不支持该 transport"), "{e}");
        assert!(!e.contains("kcp"), "{e}");
        let e = check("xray", "vless", json!({"type":"tcp"}), json!({"type":"xtls"}), json!({})).unwrap_err();
        assert!(e.contains("不支持该 security"), "{e}");
        assert!(!e.contains("xtls"), "{e}");
        assert!(check("xray", "vless", json!({"type":42}), json!({}), json!({})).is_err());
        assert!(check("xray", "vless", json!({}), json!({"type":"tls","certMode":"banana"}), json!({})).is_err());
        // Missing transport defaults by protocol: quic / udp / tcp.
        assert!(check("singbox", "hysteria2", json!({}), json!({"type":"tls","certMode":"self","sni":"a.example.com"}), json!({})).is_ok());
        assert!(check("singbox", "hysteria2", json!({"type":"tcp"}), json!({"type":"tls"}), json!({})).is_err());
        assert!(check("singbox", "tuic", json!({}), json!({"type":"tls","certMode":"self","sni":"a.example.com"}), json!({})).is_ok());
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert!(cfg["inbounds"][0]["settings"]["users"][0].get("flow").is_none());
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
        assert!(ob["settings"].get("flow").is_none());
        t.transport = json!({ "type": "ws", "path": "/ws" });
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert!(obs[0].get("flow").is_none());
    }

    #[test]
    fn vless_encryption_xray_only() {
        let mlkem = "mlkem768x25519plus.native.600s.abc";
        for key in ["decryption", "encryption"] {
            let settings = json!({ key: mlkem });
            let e = validate_inbound_combo_pub(
                "singbox", "vless", &json!({"type":"tcp"}), &json!({"type":"tls","certMode":"self","sni":"a.example.com"}),
                &settings, &json!({}),
            ).unwrap_err();
            assert!(e.contains("仅支持 Xray"), "{key}: {e}");
            // decryption-only is the legitimate server form;
            // encryption-only would run plaintext while
            // subscriptions hand out the client string.
            let r = validate_inbound_combo_pub(
                "xray", "vless", &json!({"type":"tcp"}), &json!({"type":"tls","certMode":"self","sni":"a.example.com"}),
                &settings, &json!({}),
            );
            if key == "decryption" {
                assert!(r.is_ok(), "{key}: {r:?}");
            } else {
                assert!(r.unwrap_err().contains("encryption"), "{key}");
            }
        }
        // Placeholder / non-VLESS carriers are explicit errors too.
        assert!(validate_inbound_combo_pub(
            "xray", "vless", &json!({"type":"tcp"}), &json!({"type":"tls","certMode":"self","sni":"a.example.com"}),
            &json!({ "encryption": "auto" }), &json!({}),
        ).is_err());
        assert!(validate_inbound_combo_pub(
            "xray", "trojan", &json!({"type":"tcp"}), &json!({"type":"tls","certMode":"self","sni":"a.example.com"}),
            &json!({ "decryption": mlkem }), &json!({}),
        ).is_err());
        assert!(validate_inbound_combo_pub(
            "singbox", "vless", &json!({"type":"tcp"}), &json!({"type":"tls","certMode":"self","sni":"a.example.com"}),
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
                t.security = json!({ "type": "tls", "certMode": "self", "sni": "t.example.com" });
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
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
        // Unknown top-level extra keys pass this layer (the
        // kernel x protocol whitelist in
        // validate_inbound_settings rejects them); protected
        // paths reject here.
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
            "realityShortIds": ["ab12", ""], "shortId": "ab12",
        })).is_ok());
        for bad in [
            json!({ "type": "reality", "sni": "a.example.com", "realityPrivateKey": "not-a-key!!" }),
            json!({ "type": "reality", "sni": "a.example.com", "realityPrivateKey": "AAECAwQFBgc=" }),
            json!({ "type": "reality", "sni": "a.example.com", "privateKey": 42 }),
            json!({ "type": "reality", "sni": "a.example.com", "realityShortIds": ["abc"] }),
            json!({ "type": "reality", "sni": "a.example.com", "realityShortIds": ["zzzz"] }),
            json!({ "type": "reality", "sni": "a.example.com", "realityShortIds": ["001122334455667788"] }),
            json!({ "type": "reality", "sni": "a.example.com", "realityShortIds": ["ab12"], "shortId": "00ff" }),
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
        assert_eq!(cfg["inbounds"][0]["network"], json!(["tcp", "udp"]));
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
            "type": "tls", "certMode": "self", "sni": "a.example.com", "fingerprint": "firefox",
        });
        t.settings = json!({ "packetEncoding": "packetaddr" });
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["streamSettings"]["tlsSettings"]["fingerprint"], "firefox");
        assert_eq!(ob["settings"]["packetEncoding"], "packetaddr");
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(obs[0]["packet_encoding"], "packetaddr");
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
        t.settings = json!({ "udp": false });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(obs[0]["network"], "tcp");
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["settings"]["packetEncoding"], "none");
        // Invalid fingerprint / packetEncoding are explicit errors.
        t.security = json!({
            "type": "tls", "certMode": "self", "sni": "a.example.com", "fingerprint": "netscape",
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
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
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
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
        anytls.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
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
        trojan.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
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
        assert_eq!(inbound["network"], json!(["tcp", "udp"]));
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
            "type": "tls", "certMode": "self", "sni": "n.example.com",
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
        // sing-box >= 1.14 uses top-level certificate_providers; < 1.14 keeps inline tls.acme.
        assert_eq!(inbound["tls"]["alpn"], json!(["h3"]));
        assert_eq!(inbound["tls"]["certificate_provider"], "acme-in-1");
        assert_eq!(cfg["certificate_providers"][0]["type"], "acme");
        assert_eq!(cfg["certificate_providers"][0]["tag"], "acme-in-1");
        let (files_13, _, _) = super::render_singbox(&[&ib], &HashMap::new(), &empty_chain(), 0, "1.13.0").unwrap();
        let cfg_13: Value = serde_json::from_str(&files_13[0].content).unwrap();
        assert!(cfg_13["inbounds"][0]["tls"].get("acme").is_some());
        assert!(cfg_13.get("certificate_providers").is_none());
        // Chain renders the same gecko obfs + bandwidth.
        let chain = empty_chain();
        let mut t = sample_target(2, "hysteria2", 2);
        t.settings = ib.settings.clone();
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "h.example.com", "alpn": ["h2"] });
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "h.example.com", "alpn": ["h2", "http/1.1"] });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        ib.security["alpn"] = json!(["h3"]);
        assert!(validate_inbound_combo("singbox", &ib).is_ok());

        // TUIC enums/UUID/congestion/relay mode.
        let mut tuic = sample_inbound(3, "tuic");
        tuic.transport = json!({ "type": "quic" });
        tuic.security = json!({ "type": "tls", "certMode": "self", "sni": "t.example.com" });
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());

        // sing-box trojan native fallback + per-ALPN (anytls does not
        // support fallback/fallback_for_alpn in upstream sing-box).
        {
            let mut anytls_fb = sample_inbound(3, "anytls");
            anytls_fb.transport = json!({ "type": "tcp" });
            anytls_fb.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
            anytls_fb.settings = json!({
                "password": "pw",
                "fallback": { "server": "127.0.0.1", "server_port": 8080 },
            });
            assert!(validate_inbound_combo("singbox", &anytls_fb).is_err());
        }
        for proto in ["trojan"] {
            let mut sb = sample_inbound(2, proto);
            sb.transport = json!({ "type": "tcp" });
            sb.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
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
        sb.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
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
        assert!(kernel_version_issues("snell", "5.0.1", &v5).is_empty());
        assert!(kernel_version_issues("snell", "5.0.1", &v4).is_empty());
        assert!(!kernel_version_issues("snell", "5.0.1", &v6).is_empty());
        assert!(kernel_version_issues("snell", "6.0.0", &v6).is_empty());
        assert!(!kernel_version_issues("snell", "6.0.0", &v5).is_empty());
        assert!(!kernel_version_issues("snell", "4.1.1", &v5).is_empty());
        assert!(kernel_version_issues("snell", "", &v5).is_empty());
        // Mixed versions on one kernel reject at render.
        assert!(render_snell(&[&v5, &v6]).is_err());
        assert!(render_snell(&[&v5]).is_ok());
    }

    #[test]
    fn precheck_enabled_inbounds_reports_all_issues() {
        // Real DB path (node/node_kernel/node_inbound with the
        // columns load_kernel_inbounds reads), one stock row per
        // legacy failure shape: every problem must be reported,
        // not just the first, while clean/disabled/external rows
        // stay silent.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE node_kernel (
                id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                kernel_type TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT 'latest',
                enabled INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, kernel_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '::',
                port INTEGER NOT NULL,
                transport TEXT NOT NULL DEFAULT '{}',
                security TEXT NOT NULL DEFAULT '{}',
                settings TEXT NOT NULL DEFAULT '{}',
                extra TEXT NOT NULL DEFAULT '{}',
                mux_port INTEGER NOT NULL DEFAULT 0,
                accept_proxy_protocol INTEGER NOT NULL DEFAULT 0,
                relay_whitelist INTEGER NOT NULL DEFAULT 0,
                whitelist_extra TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                rate_up_mbps INTEGER NOT NULL DEFAULT 0,
                rate_down_mbps INTEGER NOT NULL DEFAULT 0,
                outbound_id INTEGER NOT NULL DEFAULT 0,
                split_rules TEXT NOT NULL DEFAULT '[]',
                default_block INTEGER NOT NULL DEFAULT 0,
                outbound_ip_strategy TEXT NOT NULL DEFAULT 'auto',
                inx INTEGER NOT NULL DEFAULT 0,
                source_id INTEGER NOT NULL DEFAULT 0,
                external INTEGER NOT NULL DEFAULT 0);
             INSERT INTO node VALUES (1, 'node-a'), (2, 'node-b');
             INSERT INTO node_kernel VALUES
                (1, 1, 'singbox', '1.14.0', 1),
                (2, 1, 'snell', '6.0.0', 1),
                (3, 2, 'singbox', '1.12.0', 1);",
        )
        .unwrap();
        #[allow(clippy::too_many_arguments)]
        let mut add = |id: i64,
                       kernel_id: i64,
                       node_id: i64,
                       name: &str,
                       protocol: &str,
                       transport: &str,
                       security: &str,
                       settings: &str,
                       enabled: i64,
                       external: i64| {
            conn.execute(
                "INSERT INTO node_inbound
                    (id, kernel_id, node_id, name, protocol, port,
                     transport, security, settings, enabled, external, inx)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?1)",
                params![
                    id,
                    kernel_id,
                    node_id,
                    name,
                    protocol,
                    10000 + id,
                    transport,
                    security,
                    settings,
                    enabled,
                    external
                ],
            )
            .unwrap();
        };
        // 1: TLS without SNI.
        add(1, 1, 1, "no-sni", "trojan", r#"{"type":"tcp"}"#,
            r#"{"type":"tls","certMode":"self"}"#, r#"{"password":"pw"}"#, 1, 0);
        // 2: lone certFile without keyFile.
        add(2, 1, 1, "lone-cert", "vless", r#"{"type":"tcp"}"#,
            r#"{"type":"tls","sni":"a.example.com","certFile":"/etc/ssl/cert.pem"}"#,
            r#"{"uuid":"11111111-1111-1111-1111-111111111111"}"#, 1, 0);
        // 3: QUIC fingerprint residue.
        add(3, 1, 1, "quic-fp", "hysteria2", r#"{"type":"quic"}"#,
            r#"{"type":"tls","sni":"h.example.com","certMode":"self","fingerprint":"chrome"}"#,
            r#"{"password":"pw"}"#, 1, 0);
        // 4: Snell v5 inbound on a v6 kernel.
        add(4, 2, 1, "snell-v5", "snell", "{}", "{}",
            r#"{"password":"psk-psk-psk","snellVersion":5}"#, 1, 0);
        // 5: clean inbound — must not be reported.
        add(5, 1, 1, "clean", "vless", r#"{"type":"tcp"}"#,
            r#"{"type":"tls","sni":"a.example.com","certFile":"/etc/ssl/cert.pem","keyFile":"/etc/ssl/key.pem"}"#,
            r#"{"uuid":"22222222-2222-2222-2222-222222222222"}"#, 1, 0);
        // 6: same failure as 1 but disabled — must not be reported.
        add(6, 1, 1, "disabled-no-sni", "trojan", r#"{"type":"tcp"}"#,
            r#"{"type":"tls","certMode":"self"}"#, r#"{"password":"pw"}"#, 0, 0);
        // 7: naive on sing-box 1.12 (< 1.13 floor), otherwise clean.
        add(7, 3, 2, "naive-old", "naive", "{}",
            r#"{"type":"tls","sni":"n.example.com","certMode":"file","certFile":"/etc/ssl/cert.pem","keyFile":"/etc/ssl/key.pem"}"#,
            "{}", 1, 0);
        // 8: bbrProfile + gecko on sing-box 1.12 — two issues, one inbound.
        add(8, 3, 2, "hy2-old", "hysteria2", r#"{"type":"quic"}"#,
            r#"{"type":"tls","sni":"h.example.com","certMode":"self"}"#,
            r#"{"password":"pw","bbrProfile":"aggressive","obfsType":"gecko","obfsPassword":"obfs-pw"}"#,
            1, 0);
        // 9: malformed bbrProfile and obfsType on a current kernel —
        // both parse errors collected (the obfs one is also the
        // combo error; it must appear once, not twice).
        add(9, 1, 1, "hy2-bad-enums", "hysteria2", r#"{"type":"quic"}"#,
            r#"{"type":"tls","sni":"h.example.com","certMode":"self"}"#,
            r#"{"password":"pw","bbrProfile":"bogus","obfsType":"bogus","obfsPassword":"x"}"#,
            1, 0);
        // 10: external row — the loader filters it out.
        add(10, 1, 1, "external-no-sni", "trojan", r#"{"type":"tcp"}"#,
            r#"{"type":"tls","certMode":"self"}"#, r#"{"password":"pw"}"#, 1, 1);

        let snapshot = |conn: &Connection| -> (i64, String) {
            conn.query_row(
                "SELECT (SELECT COUNT(*) FROM node_inbound),
                        (SELECT settings FROM node_inbound WHERE id = 1)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        let before = snapshot(&conn);
        let (_checked, issues) = precheck_enabled_inbounds(&conn).unwrap();
        // Read-only: nothing written back.
        assert_eq!(snapshot(&conn), before);

        let reasons_for = |inbound_id: i64| -> Vec<String> {
            issues
                .iter()
                .filter(|i| i["inboundId"] == inbound_id)
                .map(|i| i["reason"].as_str().unwrap().to_string())
                .collect()
        };
        // 1+1+1+1 (legacy shapes) + 1 (naive floor) + 2 + 2 = 9:
        // all of them, not just the first.
        assert_eq!(
            issues.iter().filter(|i| i["inboundId"] != 0).count(),
            9,
            "{issues:#?}"
        );
        assert!(reasons_for(1)[0].contains("需要填写 SNI"), "{issues:#?}");
        assert!(
            reasons_for(2)[0].contains("certFile 与 keyFile 必须成对填写"),
            "{issues:#?}"
        );
        assert!(
            reasons_for(3)[0].contains("无 uTLS fingerprint"),
            "{issues:#?}"
        );
        assert!(
            reasons_for(4)[0].contains("Snell v5 与节点内核版本 6.0.0 不匹配"),
            "{issues:#?}"
        );
        assert!(reasons_for(5).is_empty(), "clean inbound reported: {issues:#?}");
        assert!(
            reasons_for(6).is_empty(),
            "disabled inbound reported: {issues:#?}"
        );
        assert!(
            reasons_for(7)[0].contains("Naive 入站需要 sing-box >= 1.13"),
            "{issues:#?}"
        );
        let hy2_old = reasons_for(8);
        assert_eq!(hy2_old.len(), 2, "{issues:#?}");
        assert!(hy2_old.iter().any(|r| r.contains("bbrProfile 需要 sing-box >= 1.14")));
        assert!(hy2_old.iter().any(|r| r.contains("gecko obfs 需要 sing-box >= 1.14")));
        let hy2_bad = reasons_for(9);
        assert_eq!(hy2_bad.len(), 2, "{issues:#?}");
        assert!(hy2_bad.iter().any(|r| r.contains("bbrProfile 无效")));
        assert!(hy2_bad.iter().any(|r| r.contains("obfsType 无效")));
        assert!(
            reasons_for(10).is_empty(),
            "external inbound reported: {issues:#?}"
        );

        // Issue shape: node/kernel/inbound identity rides along.
        let first = issues.iter().find(|i| i["inboundId"] == 1).unwrap();
        assert_eq!(first["nodeId"], 1);
        assert_eq!(first["nodeName"], "node-a");
        assert_eq!(first["kernelId"], 1);
        assert_eq!(first["kernelType"], "singbox");
        assert_eq!(first["kernelVersion"], "1.14.0");
        assert_eq!(first["inboundId"], 1);
        assert_eq!(first["inboundName"], "no-sni");
        assert_eq!(first["protocol"], "trojan");
        let snell = issues.iter().find(|i| i["inboundId"] == 4).unwrap();
        assert_eq!(snell["kernelType"], "snell");
        assert_eq!(snell["kernelVersion"], "6.0.0");
        let naive = issues.iter().find(|i| i["inboundId"] == 7).unwrap();
        assert_eq!(naive["nodeId"], 2);
        assert_eq!(naive["nodeName"], "node-b");
        assert_eq!(naive["kernelVersion"], "1.12.0");
    }

    #[test]
    fn p1_wireguard_endpoint_and_chain_whitelist() {
        let mut ib = sample_inbound(1, "wireguard");
        ib.transport = json!({ "type": "udp" });
        ib.settings = json!({
            "privateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "peerPublicKey": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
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
        let mut security = json!({ "type": "tls", "certMode": "self", "sni": "naive.example.com" });
        // Naive/mieru use subscription/admin credentials only:
        // no dead settings.password is generated.
        let _ = ensure_inbound_credentials(
            "naive",
            &mut settings,
            &mut security,
            None,
        );
        assert!(settings.get("password").is_none());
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
        naive.security = json!({ "type": "tls", "certMode": "self", "sni": "naive.example.com" });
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
            ib.security = json!({ "type": "tls", "certMode": "self", "sni": "  " });
            assert!(
                validate_inbound_combo(kernel, &ib).is_err(),
                "{protocol} blank sni"
            );
            ib.security = json!({ "type": "tls", "certMode": "self", "sni": "s.example.com" });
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
    fn p2_grpc_service_name_from_path_render() {
        // path-only gRPC rows (share-link spelling) render the
        // same service name subscriptions hand out, both kernels.
        let mut ib = sample_inbound(1, "vless");
        ib.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111" });
        ib.transport = json!({ "type": "grpc", "path": "svc-path" });
        ib.security = json!({
            "type": "tls", "sni": "cdn.example.com", "certMode": "file",
            "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem"
        });
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(
            cfg["inbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
            "svc-path"
        );
        let (files, _, _) = render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["transport"]["service_name"], "svc-path");
        // Explicit serviceName wins over a leftover path.
        ib.transport = json!({ "type": "grpc", "path": "old", "serviceName": "svc" });
        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(
            cfg["inbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
            "svc"
        );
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
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "cdn.example.com" });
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
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "grpc.example.com" });
        let out = xray_chain_outbound(&empty_chain(), 1, 1, &t).unwrap();
        let grpc = &out["streamSettings"]["grpcSettings"];
        assert_eq!(grpc["authority"], "grpc.example.com");
        assert_eq!(grpc["multiMode"], true);
        assert!(singbox_chain_outbounds(&empty_chain(), 1, 1, &t).is_err());

        for transport in [
            json!({ "type": "grpc", "serviceName": "svc", "authority": "https://grpc.example.com" }),
            json!({ "type": "grpc", "serviceName": "svc", "authority": "bad_host" }),
            json!({ "type": "grpc", "serviceName": "svc", "multiMode": "maybe" }),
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
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "vm.example.com" });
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
        // Boolean-string stored form reads as on (share口径);
        // garbage still errors.
        ib.settings["globalPadding"] = json!("yes");
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        ib.settings["globalPadding"] = json!("maybe");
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
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "vm.example.com" });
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
        hy2.security = json!({ "type": "tls", "certMode": "self", "sni": "hy.example.com" });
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
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "hy.example.com" });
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
        // Fractional-Mbps unit form rounds like subscription
        // rendering (512 Kbps -> 1 Mbps), not a save blocker.
        hy2.settings = json!({ "password": "pw", "up": "512 Kbps" });
        assert!(validate_inbound_combo("singbox", &hy2).is_ok());

        let mut tuic = sample_inbound(3, "tuic");
        tuic.security = json!({ "type": "tls", "certMode": "self", "sni": "tuic.example.com" });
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
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "tuic.example.com" });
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
                "type": "tls", "certMode": "self", "sni": "q.example.com", "fingerprint": "chrome"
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
            "type": "tls", "certMode": "self", "sni": "hy.example.com", "fingerprint": "chrome"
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

        // Generic dnsStrategy: the frontend sends the client
        // IP-version enum for every protocol, so non-Mieru
        // inbounds accept exactly that enum (never silently
        // cleared), reject Mieru spellings/typos explicitly, and
        // portRange/trafficPattern stay Mieru-only.
        for strategy in ["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"] {
            assert!(validate_inbound_combo_pub(
                "xray", "vless", &json!({ "type": "tcp" }), &json!({}),
                &json!({ "dnsStrategy": strategy }), &json!({}),
            )
            .is_ok(), "{strategy}");
        }
        for settings in [
            json!({ "dnsStrategy": "bogus" }),
            json!({ "dnsStrategy": 42 }),
            json!({ "dualStack": "PREFER_IPv4" }),
            json!({ "portRange": "10000-10010" }),
            json!({ "trafficPattern": "CCo=" }),
        ] {
            assert!(validate_inbound_combo_pub(
                "xray", "vless", &json!({ "type": "tcp" }), &json!({}),
                &settings, &json!({}),
            )
            .is_err(), "{settings}");
        }

        let mut wg = sample_inbound(2, "wireguard");
        wg.transport = json!({ "type": "udp" });
        wg.settings = json!({
            "privateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "peerPublicKey": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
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
        // allowedIps is the client routing list; the server peer
        // allowed_ips is the client tunnel address (default
        // 10.0.0.2/32 when peerAddress is unset).
        assert_eq!(ep["peers"][0]["allowed_ips"], json!(["10.0.0.2/32"]));
        assert!(ep["peers"][0].get("address").is_none());
        assert!(ep["peers"][0].get("port").is_none());
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
        // No official endpoint DNS field: validated and stored for
        // subscription use, never rendered as an unknown field.
        assert!(!files[0].content.contains("1.1.1.1"), "{}", files[0].content);

        assert!(validate_inbound_combo("xray", &wg).is_ok());
        let (files, _, _) = render_xray(&[&wg], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let peer = &cfg["inbounds"][0]["settings"]["peers"][0];
        assert_eq!(peer["allowedIPs"], json!(["10.0.0.2/32"]));
        // Server tunnel address renders on Xray too.
        assert_eq!(
            cfg["inbounds"][0]["settings"]["address"],
            json!(["10.8.0.1/32"])
        );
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
            inbound_port_occupancy(protocol, port, mux, &transport, &settings, &json!({}))
                .unwrap()
        };
        let occ_extra = |protocol: &str,
                         port: i64,
                         transport: Value,
                         settings: Value,
                         extra: Value| {
            inbound_port_occupancy(protocol, port, 0, &transport, &settings, &extra)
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

        // Advanced hop range stated only in extra.hopFrom/hopTo
        // (the save path used to be blind to it): a UDP inbound
        // whose port falls inside the range collides, a TCP-only
        // one does not, and the range claims UDP for any
        // protocol, matching the render-time nft redirect.
        let cand = occ_extra(
            "hysteria2",
            20000,
            json!({}),
            json!({}),
            json!({ "hopFrom": 20010, "hopTo": 20020 }),
        )
        .unwrap();
        let others = vec![other(
            2,
            true,
            0,
            occ("tuic", 20015, 0, json!({}), json!({})),
        )];
        let e = check_port_overlap((1, "cand", true, 0, &cand), &others).unwrap_err();
        assert!(e.contains("端口跳跃范围 20010-20020"), "{e}");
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
        // The other side's extra hop range is claimed too.
        let cand = occ("tuic", 20015, 0, json!({}), json!({}));
        let others = vec![other(
            2,
            true,
            0,
            occ_extra(
                "vless",
                8443,
                json!({ "type": "tcp" }),
                json!({}),
                json!({ "hopFrom": 20010, "hopTo": 20020 }),
            )
            .unwrap(),
        )];
        assert!(check_port_overlap((1, "cand", true, 0, &cand), &others).is_err());
        // transport.hopFrom/hopTo wins over extra, as in render;
        // a string-encoded extra object is read the same way.
        let cand = occ_extra(
            "hysteria2",
            20000,
            json!({ "hopFrom": 30010, "hopTo": 30020 }),
            json!({}),
            json!({ "hopFrom": 20010, "hopTo": 20020 }),
        )
        .unwrap();
        assert!(cand.iter().any(|o| o.from == 30010 && o.to == 30020 && o.udp));
        assert!(!cand.iter().any(|o| o.from == 20010));
        let cand = occ_extra(
            "hysteria2",
            20000,
            json!({}),
            json!({}),
            json!("{\"hopFrom\":20010,\"hopTo\":20020}"),
        )
        .unwrap();
        assert!(cand.iter().any(|o| o.from == 20010 && o.to == 20020 && o.udp));
        // The same range in settings and extra claims once;
        // malformed/one-sided advanced ranges are errors, never
        // silently unclaimed (render refuses them too).
        let cand = occ_extra(
            "hysteria2",
            20000,
            json!({}),
            json!({ "portHopping": "20010-20020" }),
            json!({ "hopFrom": 20010, "hopTo": 20020 }),
        )
        .unwrap();
        assert_eq!(
            cand.iter().filter(|o| o.from == 20010 && o.to == 20020).count(),
            1
        );
        for extra in [
            json!({ "hopFrom": "abc", "hopTo": 20020 }),
            json!({ "hopFrom": 20010 }),
            json!({ "hopFrom": 20020, "hopTo": 20010 }),
            json!({ "hopFrom": 70000, "hopTo": 70010 }),
        ] {
            assert!(
                occ_extra("hysteria2", 20000, json!({}), json!({}), extra).is_err()
            );
        }
    }

    #[test]
    fn p1_shadowtls_version_fields_and_v1_rejected() {
        let mut ib = sample_inbound(4, "shadowsocks");
        ib.settings = json!({
            "method": SS_DEFAULT_METHOD,
            "password": generate_ss2022_password(SS_DEFAULT_METHOD),
        });
        let clients = HashMap::from([(4, vec![admin_cred()])]);
        let shadow_of = |ib: &InboundRow| -> Value {
            let (files, _, _) =
                render_singbox(&[ib], &clients, &empty_chain()).unwrap();
            let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
            cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["type"] == "shadowtls")
                .unwrap()
                .clone()
        };
        // v2: top-level password only, no users[].
        ib.security = json!({
            "type": "shadowtls", "sni": "sni.example.com",
            "shadowTlsPassword": "st-pw", "shadowTlsVersion": 2,
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let shadow = shadow_of(&ib);
        assert_eq!(shadow["version"], 2);
        assert_eq!(shadow["password"], "st-pw");
        assert!(shadow.get("users").is_none(), "{shadow}");
        // v3: users[] only, no top-level password.
        ib.security["shadowTlsVersion"] = json!(3);
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let shadow = shadow_of(&ib);
        assert_eq!(shadow["version"], 3);
        assert!(shadow.get("password").is_none(), "{shadow}");
        assert_eq!(shadow["users"][0]["password"], "st-pw");
        // v1: no authentication field exists — explicit error at
        // save validation and at render, never silent unauth.
        ib.security["shadowTlsVersion"] = json!(1);
        let e = validate_inbound_combo("singbox", &ib).unwrap_err().to_string();
        assert!(e.contains("ShadowTLS v1 无认证"), "{e}");
        assert!(render_singbox(&[&ib], &clients, &empty_chain()).is_err());
        // Chain hop to a v1 target likewise refuses.
        let mut t = sample_target(4, "shadowsocks", 1);
        t.settings = ib.settings.clone();
        t.security = ib.security.clone();
        assert!(singbox_chain_outbounds(&empty_chain(), 1, 1, &t).is_err());
    }

    #[test]
    fn p1_wireguard_peer_allowed_is_client_tunnel_address() {
        // Split-tunnel allowedIps must not become the server
        // cryptokey-routing list (that would reject the client's
        // own tunnel source IP); peerAddress is the client
        // address, not a dial endpoint.
        let mut ib = sample_inbound(2, "wireguard");
        ib.transport = json!({ "type": "udp" });
        ib.settings = json!({
            "privateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "peerPublicKey": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
            "peerAddress": "10.66.66.2",
            "allowedIps": ["10.0.0.0/8", "192.168.0.0/16"],
            "peerPort": 51820,
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let (files, _, _) =
            super::render_singbox(&[&ib], &HashMap::new(), &empty_chain(), 0, "1.12.0")
                .unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let ep = &cfg["endpoints"][0];
        // Server address derived as the .1 of the client subnet.
        assert_eq!(ep["address"], json!(["10.66.66.1/32"]));
        assert_eq!(ep["peers"][0]["allowed_ips"], json!(["10.66.66.2/32"]));
        assert!(ep["peers"][0].get("address").is_none(), "{ep}");
        assert!(ep["peers"][0].get("port").is_none(), "{ep}");
        // The split-tunnel list must not appear on the endpoint
        // (the private-IP reject route legitimately names
        // 192.168.0.0/16 elsewhere in the document).
        assert!(!ep.to_string().contains("192.168.0.0"), "{ep}");
        assert!(!ep.to_string().contains("10.0.0.0/8"), "{ep}");

        let (files, _, _) = render_xray(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let settings = &cfg["inbounds"][0]["settings"];
        assert_eq!(settings["address"], json!(["10.66.66.1/32"]));
        assert_eq!(settings["peers"][0]["allowedIPs"], json!(["10.66.66.2/32"]));
        assert!(!settings.to_string().contains("192.168.0.0"), "{settings}");
        assert!(!settings.to_string().contains("10.0.0.0/8"), "{settings}");

        // Dual-stack client address, stored prefixes collapse to
        // host routes on the server peer.
        let wg = wg_fields(&json!({
            "peerAddress": "10.66.66.2/24, fd00::2",
            "allowedIps": ["0.0.0.0/0"],
        }))
        .unwrap();
        assert_eq!(wg.peer_allowed_ips, vec!["10.66.66.2/32", "fd00::2/128"]);
        assert_eq!(wg.address, vec!["10.66.66.1/32", "fd00::1/128"]);
        // Explicit server address wins over derivation.
        let wg = wg_fields(&json!({
            "address": ["10.8.0.1/32"], "peerAddress": "10.66.66.2",
        }))
        .unwrap();
        assert_eq!(wg.address, vec!["10.8.0.1/32"]);
        assert_eq!(wg.peer_allowed_ips, vec!["10.66.66.2/32"]);
        // Hostname peerAddress / .1 collision / server==client
        // are explicit errors.
        assert!(wg_fields(&json!({ "peerAddress": "client.example.com" })).is_err());
        assert!(wg_fields(&json!({ "peerAddress": "10.66.66.1" })).is_err());
        assert!(wg_fields(&json!({
            "address": ["10.66.66.2/32"], "peerAddress": "10.66.66.2",
        }))
        .is_err());
        assert!(validate_inbound_combo_pub(
            "singbox", "wireguard", &json!({ "type": "udp" }), &json!({}),
            &json!({ "peerAddress": "client.example.com" }), &json!({}),
        )
        .is_err());
    }

    #[test]
    fn chain_encryption_parts_only_and_malformed_fail_closed() {
        let chain = empty_chain();
        // Parts-only in every alias spelling: neither kernel may
        // dial plaintext.
        for settings in [
            json!({ "encryptionMode": "native" }),
            json!({ "encryption-rtt": "0rtt", "encryption-public-keys": "KEY" }),
            json!({ "encryption_mode": "native", "encryption_rtt": "0rtt",
                    "encryption_public_keys": "KEY" }),
            json!({ "encryptionPublicKeys": ["KEY"] }),
            // Structurally invalid mlkem strings (prefix only /
            // bogus mode / missing key) are not client strings.
            json!({ "encryption": "mlkem768x25519plus." }),
            json!({ "encryption": "mlkem768x25519plus.bogus.0rtt.key" }),
            json!({ "decryption": "mlkem768x25519plus.native.0rtt" }),
        ] {
            let mut t = sample_target(2, "vless", 1);
            t.settings = settings;
            assert!(
                xray_chain_outbound(&chain, 1, 1, &t).is_err(),
                "xray {}",
                t.settings
            );
            assert!(
                singbox_chain_outbounds(&chain, 1, 1, &t).is_err(),
                "singbox {}",
                t.settings
            );
        }
        // Parts alongside a complete client string: xray dials
        // with the string, sing-box still refuses Encryption.
        let mut t = sample_target(2, "vless", 1);
        t.settings = json!({
            "encryptionMode": "native",
            "encryption": "mlkem768x25519plus.native.600s.xyz",
            "decryption": "mlkem768x25519plus.native.600s.abc",
        });
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["settings"]["encryption"], "mlkem768x25519plus.native.600s.xyz");
        assert!(singbox_chain_outbounds(&chain, 1, 1, &t).is_err());
        // Inbound save: parts-only rejected on xray and sing-box;
        // complete pair + parts accepted on xray.
        for (kernel, settings, ok) in [
            ("xray", json!({ "encryption_mode": "native" }), false),
            ("singbox", json!({ "encryptionMode": "native" }), false),
            ("xray", json!({ "encryption": "mlkem768x25519plus.native.0rtt" }), false),
            ("xray", json!({
                "encryptionMode": "native",
                "encryption": "mlkem768x25519plus.native.600s.xyz",
                "decryption": "mlkem768x25519plus.native.600s.abc",
            }), true),
        ] {
            let r = validate_inbound_combo_pub(
                kernel, "vless", &json!({"type":"tcp"}),
                &json!({"type":"tls","certMode":"self","sni":"a.example.com"}), &settings, &json!({}),
            );
            assert_eq!(r.is_ok(), ok, "{kernel} {settings}: {r:?}");
        }
    }

    #[test]
    fn alias_spellings_render_side_gecko_naive_mieru_multiplex() {
        // Gecko sizes under kebab/snake/obfs-object aliases.
        for settings in [
            json!({ "obfsType": "gecko", "obfsPassword": "op",
                    "obfs-max-packet-size": 1100, "gecko_min_packet_size": 600 }),
            json!({ "obfs": { "type": "gecko", "password": "op",
                    "minPacketSize": "600", "max-packet-size": 1100 } }),
            json!({ "obfsType": "gecko", "obfsPassword": "op",
                    "min_packet_size": 600, "maxPacketSize": 1100 }),
        ] {
            let obfs = hy2_obfs(&settings).unwrap().unwrap();
            assert_eq!(obfs["min_packet_size"], 600, "{settings}");
            assert_eq!(obfs["max_packet_size"], 1100, "{settings}");
        }
        assert!(hy2_obfs(&json!({
            "obfs": { "type": "gecko", "password": "op", "min_packet_size": "abc" }
        })).is_err());
        // Naive extra-headers kebab + insecure-concurrency kebab.
        let headers = naive_extra_headers(&json!({
            "extra-headers": { "X-Test": "1" }
        })).unwrap().unwrap();
        assert_eq!(headers["X-Test"], "1");
        assert_eq!(
            naive_insecure_concurrency(&json!({ "insecure-concurrency": 3 })).unwrap(),
            Some(3)
        );
        // Mieru traffic_pattern snake + object inner aliases.
        let pattern = mieru_traffic_pattern(&json!({
            "traffic_pattern": { "seed": 7, "unlock_all": true,
                "tcp_fragment": { "enable": true, "max_sleep_ms": 5 },
                "low_entropy": { "mask_rotation": "LOW_ENTROPY_MASK_NO_ROTATION" } }
        })).unwrap().unwrap();
        assert_eq!(pattern["seed"], 7);
        assert_eq!(pattern["unlockAll"], true);
        assert_eq!(pattern["tcpFragment"]["maxSleepMs"], 5);
        assert_eq!(
            pattern["lowEntropy"]["maskRotation"],
            "LOW_ENTROPY_MASK_NO_ROTATION"
        );
        // Multiplex brutal_opts alias.
        let opts = multiplex_opts(&json!({
            "multiplex_opts": { "protocol": "yamux",
                "brutal_opts": { "enabled": true, "up-mbps": 10 } }
        })).unwrap();
        assert_eq!(opts.brutal_up_mbps, Some(10));
    }

    #[test]
    fn p1_chain_encryption_and_transport_fail_closed() {
        let chain = empty_chain();
        // packetEncoding "" is the xudp default on the render
        // side, on both kernels (subscription side aligns).
        assert_eq!(vless_packet_encoding(&json!({ "packetEncoding": "" })).unwrap(), "xudp");
        let mut t = sample_target(2, "vless", 1);
        t.settings = json!({ "packetEncoding": "" });
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["settings"]["packetEncoding"], "xudp");
        assert_eq!(ob["settings"]["encryption"], "none");
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["packet_encoding"], "xudp");

        // Decryption-only target: no client string exists, so
        // both kernels refuse instead of downgrading to none.
        t.settings = json!({ "decryption": "mlkem768x25519plus.native.600s.abc" });
        let e = expect_err(xray_chain_outbound(&chain, 1, 1, &t));
        assert!(e.contains("decryption"), "{e}");
        assert!(singbox_chain_outbounds(&chain, 1, 1, &t).is_err());
        // Malformed placeholder encryption is not "none" either.
        t.settings = json!({ "encryption": "auto" });
        assert!(xray_chain_outbound(&chain, 1, 1, &t).is_err());
        assert!(singbox_chain_outbounds(&chain, 1, 1, &t).is_err());
        t.settings = json!({ "decryption": "auto" });
        assert!(xray_chain_outbound(&chain, 1, 1, &t).is_err());
        // Proper client string: xray carries it, sing-box refuses.
        t.settings = json!({
            "encryption": "mlkem768x25519plus.native.600s.xyz",
            "decryption": "mlkem768x25519plus.native.600s.abc",
        });
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(
            ob["settings"]["encryption"],
            "mlkem768x25519plus.native.600s.xyz"
        );
        assert!(singbox_chain_outbounds(&chain, 1, 1, &t).is_err());

        // Transport is only written into sing-box outbounds that
        // have the field (vless/vmess/trojan); ss/socks/http with
        // a non-TCP transport error instead of emitting an
        // unknown field strict decoding refuses.
        let mut ss = sample_target(3, "shadowsocks", 1);
        ss.settings = json!({
            "method": SS_DEFAULT_METHOD,
            "password": generate_ss2022_password(SS_DEFAULT_METHOD),
        });
        ss.transport = json!({ "type": "ws", "path": "/ss" });
        let e = expect_err(singbox_chain_outbounds(&chain, 1, 1, &ss));
        assert!(e.contains("transport"), "{e}");
        ss.transport = json!({ "type": "tcp" });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &ss).unwrap();
        assert!(obs[0].get("transport").is_none(), "{}", obs[0]);
        for proto in ["socks", "http"] {
            let mut t = sample_target(3, proto, 1);
            t.transport = json!({ "type": "grpc", "serviceName": "svc" });
            assert!(
                singbox_chain_outbounds(&chain, 1, 1, &t).is_err(),
                "{proto} + grpc must not render a transport field"
            );
        }
        // Trojan keeps its transport; QUIC protocols keep their
        // native marker without a transport field.
        let mut tj = sample_target(3, "trojan", 1);
        tj.transport = json!({ "type": "ws", "path": "/tj" });
        tj.security = json!({ "type": "tls", "certMode": "self", "sni": "tj.example.com" });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &tj).unwrap();
        assert_eq!(obs[0]["transport"]["type"], "ws");
        let mut hy2 = sample_target(3, "hysteria2", 1);
        hy2.transport = json!({ "type": "quic" });
        hy2.security = json!({ "type": "tls", "certMode": "self", "sni": "hy.example.com" });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &hy2).unwrap();
        assert!(obs[0].get("transport").is_none(), "{}", obs[0]);
    }

    #[test]
    fn p2_gecko_cap_and_snell_dual_stack_listen() {
        let ok = hy2_obfs(&json!({
            "obfsType": "gecko", "obfsPassword": "x",
            "obfsMinPacketSize": 512, "obfsMaxPacketSize": 2048,
        }))
        .unwrap()
        .unwrap();
        assert_eq!(ok["max_packet_size"], 2048);
        for bad in [
            json!({ "obfsType": "gecko", "obfsPassword": "x", "obfsMaxPacketSize": 2049 }),
            json!({ "obfsType": "gecko", "obfsPassword": "x", "obfsMinPacketSize": 2049, "obfsMaxPacketSize": 4096 }),
        ] {
            let e = hy2_obfs(&bad).unwrap_err();
            assert!(e.contains("1-2048"), "{e}");
        }

        let mut ib = sample_inbound(1, "snell");
        ib.settings = json!({ "password": "psk", "snellVersion": 5 });
        // Default listen is dual-stack.
        ib.listen = "::".into();
        let (files, _, _) = render_snell(&[&ib]).unwrap();
        assert!(files[0].content.contains("listen = [::]:10001"), "{}", files[0].content);
        ib.listen = String::new();
        let (files, _, _) = render_snell(&[&ib]).unwrap();
        assert!(files[0].content.contains("listen = [::]:10001"), "{}", files[0].content);
        // Explicit IPv4-only stays IPv4-only.
        ib.listen = "0.0.0.0".into();
        let (files, _, _) = render_snell(&[&ib]).unwrap();
        assert!(files[0].content.contains("listen = 0.0.0.0:10001"), "{}", files[0].content);
    }

    #[test]
    fn ensure_naive_mieru_no_dead_password() {
        // Every protocol whose rendered users are the
        // subscription/admin credentials: no dead settings
        // uuid/username/password is minted.
        for proto in [
            "naive", "mieru", "vless", "vmess", "tuic", "trojan",
            "hysteria2", "anytls", "socks", "http",
        ] {
            let mut settings = json!({});
            let mut security = json!({});
            ensure_inbound_credentials(proto, &mut settings, &mut security, None);
            assert!(
                settings.get("password").is_none(),
                "{proto} must not mint a dead settings.password: {settings}"
            );
            assert!(settings.get("username").is_none(), "{settings}");
            assert!(settings.get("uuid").is_none(), "{settings}");
        }
        // Snell PSK and Shadowsocks serverPSK are real shared
        // credentials and still generate.
        for proto in ["snell", "shadowsocks"] {
            let mut settings = json!({});
            let mut security = json!({});
            assert!(ensure_inbound_credentials(
                proto,
                &mut settings,
                &mut security,
                None
            ));
            assert!(
                settings["password"].as_str().is_some_and(|p| !p.is_empty()),
                "{proto}: {settings}"
            );
        }
    }

    #[test]
    fn combo_errors_report_field_and_type_not_values() {
        // settings non-object: type only, object content never echoed.
        let e = validate_inbound_combo_pub(
            "xray",
            "vless",
            &json!({"type": "tcp"}),
            &json!({"type": "none"}),
            &json!("secret-settings-value"),
            &json!({}),
        )
        .unwrap_err();
        assert!(e.contains("settings 必须是 JSON 对象"), "{e}");
        assert!(e.contains("string"), "{e}");
        assert!(!e.contains("secret-settings-value"), "{e}");
        // Credential-typed field with a wrong JSON type.
        let e = validate_inbound_combo_pub(
            "singbox",
            "shadowsocks",
            &json!({"type": "tcp"}),
            &json!({"type": "none"}),
            &json!({"method": "aes-256-gcm", "password": {"nested": "secret-pw"}}),
            &json!({}),
        )
        .unwrap_err();
        assert!(e.contains("settings.password 必须是字符串"), "{e}");
        assert!(!e.contains("secret-pw"), "{e}");
        // Whitelist enum values are not echoed.
        let e = validate_inbound_combo_pub(
            "singbox",
            "shadowsocks",
            &json!({"type": "tcp"}),
            &json!({"type": "none"}),
            &json!({"method": "secret-method", "password": "pw"}),
            &json!({}),
        )
        .unwrap_err();
        assert!(e.contains("method 无效"), "{e}");
        assert!(!e.contains("secret-method"), "{e}");
        // Decryption string value is not echoed.
        let e = validate_inbound_combo_pub(
            "xray",
            "vless",
            &json!({"type": "tcp"}),
            &json!({"type": "none"}),
            &json!({"decryption": "secret-decryption-value"}),
            &json!({}),
        )
        .unwrap_err();
        assert!(e.contains("decryption"), "{e}");
        assert!(!e.contains("secret-decryption-value"), "{e}");
    }

    #[test]
    fn kernel_last_error_sanitized_before_storage() {
        let dirty = "apply failed url https://example.com/sub?token=secret-token \
                     password=hunter2 user:secret-pass@host.example.com \
                     \"uuid\": \"11111111-2222-3333-4444-555555555555\" \
                     decryption: mlkem768x25519plus.native.secret";
        let clean = sanitize_kernel_last_error(dirty);
        for secret in [
            "secret-token",
            "hunter2",
            "secret-pass",
            "example.com",
            "11111111-2222",
            "mlkem768x25519plus.native.secret",
        ] {
            assert!(!clean.contains(secret), "{clean}");
        }
        assert!(clean.contains("[已脱敏]"), "{clean}");
        // Ordinary render errors pass through readable.
        let plain = "入站 3 协议 trojan + security=tls 需要填写 SNI";
        assert_eq!(sanitize_kernel_last_error(plain), plain);
    }

#[test]
    fn p2_fingerprint_gecko_tuic_bbr_aliases_fail_closed() {
        // Fingerprint aliases are read on the chain hop, not
        // silently defaulted to chrome; fp=none disables uTLS.
        let chain = empty_chain();
        let mut t = sample_target(2, "vless", 1);
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com", "fp": "firefox" });
        let ob = xray_chain_outbound(&chain, 1, 1, &t).unwrap();
        assert_eq!(ob["streamSettings"]["tlsSettings"]["fingerprint"], "firefox");
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com", "client-fingerprint": "none" });
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert!(obs[0]["tls"].get("utls").is_none(), "{}", obs[0]);
        // Invalid / non-string / conflicting aliases error.
        for sec in [
            json!({ "type": "tls", "certMode": "self", "sni": "a.example.com", "fp": "netscape" }),
            json!({ "type": "tls", "certMode": "self", "sni": "a.example.com", "clientFingerprint": 7 }),
            json!({ "type": "tls", "certMode": "self", "sni": "a.example.com",
                    "fingerprint": "chrome", "fp": "firefox" }),
        ] {
            t.security = sec;
            assert!(xray_chain_outbound(&chain, 1, 1, &t).is_err(), "{}", t.security);
            assert!(singbox_chain_outbounds(&chain, 1, 1, &t).is_err(), "{}", t.security);
        }
        // sing-box whitelist: 360/qq are valid there, unsafe /
        // randomizednoalpn are Xray-only.
        assert_eq!(
            normalize_utls_fingerprint("360", "singbox").unwrap(),
            Some("360".to_string())
        );
        assert!(normalize_utls_fingerprint("unsafe", "singbox").is_err());
        assert!(normalize_utls_fingerprint("randomizednoalpn", "singbox").is_err());
        assert!(normalize_utls_fingerprint("randomizednoalpn", "xray").is_ok());
        // Save-time validation sees the aliases too: QUIC residue
        // under fp, invalid shadow-tls-fingerprint, bad cert pin
        // under pcs.
        let combo = |proto: &str, security: Value| {
            validate_inbound_combo_pub(
                "singbox", proto, &json!({ "type": "quic" }), &security,
                &json!({ "password": "pw", "uuid": "11111111-1111-1111-1111-111111111111" }),
                &json!({}),
            )
        };
        assert!(combo("tuic", json!({ "type": "tls", "certMode": "self", "sni": "a.example.com", "fp": "chrome" })).is_err());
        assert!(combo("tuic", json!({ "type": "tls", "certMode": "self", "sni": "a.example.com", "fp": "none" })).is_ok());
        assert!(validate_inbound_combo_pub(
            "singbox", "shadowsocks", &json!({ "type": "tcp" }),
            &json!({ "type": "shadowtls", "shadowTlsPassword": "pw",
                     "shadow-tls-fingerprint": "netscape" }),
            &json!({ "method": "aes-256-gcm", "password": "pw" }), &json!({}),
        ).is_err());
        assert!(combo("tuic", json!({ "type": "tls", "certMode": "self", "sni": "a.example.com", "pcs": "ab:cd" })).is_err());

        // Gecko: explicit none disables (legacy password/object
        // may linger), sizes under none still error, non-object
        // obfs and unknown obfs-object keys error, alias
        // conflicts error, inner-object alias spellings read.
        assert!(hy2_obfs(&json!({ "obfsType": "none", "obfsPassword": "op" })).unwrap().is_none());
        assert!(hy2_obfs(&json!({
            "obfsType": "none",
            "obfs": { "type": "gecko", "password": "op" }
        })).unwrap().is_none());
        for bad in [
            json!({ "obfsType": "none", "geckoMinPacketSize": 600 }),
            json!({ "obfs": true, "obfsPassword": "op" }),
            json!({ "obfs": { "type": "gecko", "password": "op", "enabled": true } }),
            json!({ "obfsType": "gecko", "obfs_type": "salamander", "obfsPassword": "op" }),
            json!({ "obfsType": "gecko", "obfsPassword": "op",
                    "obfsMinPacketSize": 600, "gecko-min-packet-size": 700 }),
            json!({ "obfs": { "type": "gecko", "password": "op", "min_packet_size": 600 },
                    "minPacketSize": 700 }),
        ] {
            assert!(hy2_obfs(&bad).is_err(), "{bad}");
        }
        let obfs = hy2_obfs(&json!({
            "obfs": { "obfs-type": "gecko", "obfs_password": "op",
                      "geckoMinPacketSize": 600, "gecko_max_packet_size": 1100 }
        })).unwrap().unwrap();
        assert_eq!(obfs["min_packet_size"], 600);
        assert_eq!(obfs["max_packet_size"], 1100);
        // Gecko residue on a non-Hysteria2 row is rejected under
        // every alias, not just the canonical pair.
        assert!(validate_inbound_combo_pub(
            "xray", "vless", &json!({ "type": "tcp" }),
            &json!({ "type": "tls", "sni": "a.example.com", "certMode": "self" }),
            &json!({ "uuid": "11111111-1111-1111-1111-111111111111",
                     "geckoMinPacketSize": 600 }),
            &json!({}),
        ).is_err());

        // TUIC bbr: mihomo congestion-controller is read (cubic
        // must not fall back to the bbr default), Naive
        // quic_congestion_control is read, conflicts/invalid
        // aliases error, reno/new_reno agree for TUIC.
        assert_eq!(
            congestion_control(&json!({ "congestion-controller": "cubic" }), "tuic").unwrap(),
            Some("cubic".to_string())
        );
        assert_eq!(
            congestion_control(&json!({ "quic_congestion_control": "bbr" }), "naive").unwrap(),
            Some("bbr".to_string())
        );
        assert_eq!(
            congestion_control(
                &json!({ "congestionControl": "reno", "congestion-controller": "new_reno" }),
                "tuic",
            ).unwrap(),
            Some("new_reno".to_string())
        );
        for (settings, proto) in [
            (json!({ "congestionControl": "bbr", "congestion-controller": "cubic" }), "tuic"),
            (json!({ "congestion-controller": "bbr2" }), "tuic"),
            (json!({ "quic-congestion-control": "new_reno" }), "naive"),
        ] {
            assert!(congestion_control(&settings, proto).is_err(), "{settings}");
        }
        // Hy2 bbrProfile alias conflict (render/subscription
        // read the spellings in opposite orders).
        assert!(hy2_bbr_profile(&json!({
            "bbr_profile": "conservative", "bbr-profile": "aggressive"
        })).is_err());
    }

    #[test]
    fn p2_kernel_last_error_redacts_attached_basic_and_labels() {
        let dirty = "Authorization: Basic dXNlcjpwYXNz token:abc123 \
                     \"realityPrivateKey\":\"privkeymaterial\" \
                     obfs-password=obfspw cookie: session=sessvalue \
                     密码：hunter2 令牌 tokvalue \
                     11111111-2222-3333-4444-555555555555";
        let clean = sanitize_kernel_last_error(dirty);
        for secret in [
            "dXNlcjpwYXNz", "abc123", "privkeymaterial", "obfspw",
            "sessvalue", "hunter2", "tokvalue", "11111111-2222",
        ] {
            assert!(!clean.contains(secret), "{clean}");
        }
        // Attached scheme: credential is the next token.
        let clean = sanitize_kernel_last_error("Authorization:Basic dXNlcjpwYXNz failed");
        assert!(!clean.contains("dXNlcjpwYXNz"), "{clean}");
        assert!(clean.contains("failed"), "{clean}");
    }

    #[test]
    fn p2_precheck_malformed_stock_json_and_kernel_type() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                server_ip TEXT NOT NULL DEFAULT '',
                server_ip_v4 TEXT NOT NULL DEFAULT '');
             CREATE TABLE node_kernel (
                id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                kernel_type TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT 'latest',
                enabled INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, kernel_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '::',
                port INTEGER NOT NULL,
                transport TEXT NOT NULL DEFAULT '{}',
                security TEXT NOT NULL DEFAULT '{}',
                settings TEXT NOT NULL DEFAULT '{}',
                extra TEXT NOT NULL DEFAULT '{}',
                mux_port INTEGER NOT NULL DEFAULT 0,
                accept_proxy_protocol INTEGER NOT NULL DEFAULT 0,
                relay_whitelist INTEGER NOT NULL DEFAULT 0,
                whitelist_extra TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                rate_up_mbps INTEGER NOT NULL DEFAULT 0,
                rate_down_mbps INTEGER NOT NULL DEFAULT 0,
                outbound_id INTEGER NOT NULL DEFAULT 0,
                split_rules TEXT NOT NULL DEFAULT '[]',
                default_block INTEGER NOT NULL DEFAULT 0,
                outbound_ip_strategy TEXT NOT NULL DEFAULT 'auto',
                inx INTEGER NOT NULL DEFAULT 0,
                source_id INTEGER NOT NULL DEFAULT 0,
                external INTEGER NOT NULL DEFAULT 0,
                share_host TEXT NOT NULL DEFAULT '',
                share_port INTEGER NOT NULL DEFAULT 0,
                imported_name TEXT NOT NULL DEFAULT '',
                tags TEXT NOT NULL DEFAULT '');
             INSERT INTO node VALUES (1, 'node-a', '203.0.113.7', '203.0.113.7');
             INSERT INTO node_kernel VALUES (1, 1, 'SingBox', '1.14.0', 1);
             INSERT INTO node_inbound
                (id, kernel_id, node_id, name, protocol, port,
                 transport, security, settings, extra, split_rules)
             VALUES
                (1, 1, 1, 'bad-settings', 'vless', 10001,
                 '{\"type\":\"tcp\"}',
                 '{\"type\":\"tls\",\"sni\":\"a.example.com\",\"certMode\":\"self\"}',
                 'not-json', '{}', '[]'),
                (2, 1, 1, 'bad-split', 'vless', 10002,
                 '{\"type\":\"tcp\"}',
                 '{\"type\":\"tls\",\"sni\":\"a.example.com\",\"certMode\":\"self\"}',
                 '{\"uuid\":\"11111111-1111-1111-1111-111111111111\"}',
                 '{}', 'oops');",
        )
        .unwrap();
        let (checked, issues) = precheck_enabled_inbounds(&conn).unwrap();
        assert_eq!(checked, 2);
        let reasons: Vec<&str> = issues
            .iter()
            .filter_map(|i| i["reason"].as_str())
            .collect();
        assert!(
            reasons.iter().any(|r| r.contains("settings 不是合法的 JSON 对象")),
            "{reasons:?}"
        );
        assert!(
            reasons.iter().any(|r| r.contains("split_rules 不是合法的 JSON 数组")),
            "{reasons:?}"
        );
        assert!(
            reasons.iter().any(|r| r.contains("内核类型")),
            "{reasons:?}"
        );
    }

    #[test]
    fn precheck_collects_combo_chain_split_and_listen_issues() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                server_ip TEXT NOT NULL DEFAULT '',
                server_ip_v4 TEXT NOT NULL DEFAULT '');
             CREATE TABLE node_kernel (
                id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                kernel_type TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT 'latest',
                enabled INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, kernel_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '::',
                port INTEGER NOT NULL,
                transport TEXT NOT NULL DEFAULT '{}',
                security TEXT NOT NULL DEFAULT '{}',
                settings TEXT NOT NULL DEFAULT '{}',
                extra TEXT NOT NULL DEFAULT '{}',
                mux_port INTEGER NOT NULL DEFAULT 0,
                accept_proxy_protocol INTEGER NOT NULL DEFAULT 0,
                relay_whitelist INTEGER NOT NULL DEFAULT 0,
                whitelist_extra TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                rate_up_mbps INTEGER NOT NULL DEFAULT 0,
                rate_down_mbps INTEGER NOT NULL DEFAULT 0,
                outbound_id INTEGER NOT NULL DEFAULT 0,
                split_rules TEXT NOT NULL DEFAULT '[]',
                default_block INTEGER NOT NULL DEFAULT 0,
                outbound_ip_strategy TEXT NOT NULL DEFAULT 'auto',
                inx INTEGER NOT NULL DEFAULT 0,
                source_id INTEGER NOT NULL DEFAULT 0,
                external INTEGER NOT NULL DEFAULT 0,
                share_host TEXT NOT NULL DEFAULT '',
                share_port INTEGER NOT NULL DEFAULT 0,
                imported_name TEXT NOT NULL DEFAULT '',
                tags TEXT NOT NULL DEFAULT '');
             INSERT INTO node VALUES (1, 'node-a', '203.0.113.7', '203.0.113.7');
             INSERT INTO node_kernel VALUES
                (1, 1, 'singbox', '1.14.0', 1),
                (2, 1, 'snell', '5.0.1', 1),
                (3, 1, 'mieru', 'latest', 1);",
        )
        .unwrap();
        // 1: hysteria2 with missing SNI + lone certFile + QUIC
        // fingerprint residue — all three in one pass.
        // 2 <-> 3: chain cycle via outbound_id.
        // 4: split rule with an unknown category (matcher deep check).
        // 5: snell hostname listen. 6: mieru hostname listen override.
        conn.execute_batch(
            "INSERT INTO node_inbound
                (id, kernel_id, node_id, name, protocol, listen, port,
                 transport, security, settings, outbound_id, split_rules, inx)
             VALUES
                (1, 1, 1, 'hy2-trio', 'hysteria2', '::', 10001,
                 '{\"type\":\"quic\"}',
                 '{\"type\":\"tls\",\"certFile\":\"/etc/ssl/cert.pem\",\"fingerprint\":\"chrome\"}',
                 '{\"password\":\"pw\"}', 0, '[]', 1),
                (2, 1, 1, 'chain-a', 'vless', '::', 10002,
                 '{\"type\":\"tcp\"}',
                 '{\"type\":\"tls\",\"sni\":\"a.example.com\",\"certMode\":\"self\"}',
                 '{\"uuid\":\"11111111-1111-1111-1111-111111111111\"}', 3, '[]', 2),
                (3, 1, 1, 'chain-b', 'vless', '::', 10003,
                 '{\"type\":\"tcp\"}',
                 '{\"type\":\"tls\",\"sni\":\"a.example.com\",\"certMode\":\"self\"}',
                 '{\"uuid\":\"22222222-2222-2222-2222-222222222222\"}', 2, '[]', 3),
                (4, 1, 1, 'split-bad', 'vless', '::', 10004,
                 '{\"type\":\"tcp\"}',
                 '{\"type\":\"tls\",\"sni\":\"a.example.com\",\"certMode\":\"self\"}',
                 '{\"uuid\":\"33333333-3333-3333-3333-333333333333\"}', 0,
                 '[{\"categories\":[\"no-such-category\"],\"action\":\"block\"}]', 4),
                (5, 2, 1, 'snell-host', 'snell', 'example.com', 10005,
                 '{}', '{}', '{\"password\":\"psk-psk\",\"snellVersion\":5}', 0, '[]', 5),
                (6, 3, 1, 'mieru-host', 'mieru', '::', 10006,
                 '{\"type\":\"tcp\"}', '{}',
                 '{\"listen\":\"example.com\"}', 0, '[]', 6);",
        )
        .unwrap();
        let (_checked, issues) = precheck_enabled_inbounds(&conn).unwrap();
        let reasons_for = |inbound_id: i64| -> Vec<String> {
            issues
                .iter()
                .filter(|i| i["inboundId"] == inbound_id)
                .map(|i| i["reason"].as_str().unwrap().to_string())
                .collect()
        };
        let trio = reasons_for(1);
        assert!(
            trio.iter().any(|r| r.contains("需要填写 SNI")),
            "{trio:#?}"
        );
        assert!(
            trio.iter().any(|r| r.contains("certFile 与 keyFile 必须成对填写")),
            "{trio:#?}"
        );
        assert!(
            trio.iter().any(|r| r.contains("无 uTLS fingerprint")),
            "{trio:#?}"
        );
        for id in [2, 3] {
            assert!(
                reasons_for(id).iter().any(|r| r.contains("成环")),
                "inbound {id}: {:#?}",
                reasons_for(id)
            );
        }
        assert!(
            reasons_for(4).iter().any(|r| r.contains("未知分类")),
            "{:#?}",
            reasons_for(4)
        );
        assert!(
            reasons_for(5).iter().any(|r| r.contains("Snell listen")),
            "{:#?}",
            reasons_for(5)
        );
        assert!(
            reasons_for(6).iter().any(|r| r.contains("Mieru listen")),
            "{:#?}",
            reasons_for(6)
        );
    }

    #[test]
    fn p2_precheck_stock_cross_checks() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE node_kernel (
                id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                kernel_type TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT 'latest',
                enabled INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, kernel_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '::',
                port INTEGER NOT NULL,
                transport TEXT NOT NULL DEFAULT '{}',
                security TEXT NOT NULL DEFAULT '{}',
                settings TEXT NOT NULL DEFAULT '{}',
                extra TEXT NOT NULL DEFAULT '{}',
                mux_port INTEGER NOT NULL DEFAULT 0,
                accept_proxy_protocol INTEGER NOT NULL DEFAULT 0,
                relay_whitelist INTEGER NOT NULL DEFAULT 0,
                whitelist_extra TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                rate_up_mbps INTEGER NOT NULL DEFAULT 0,
                rate_down_mbps INTEGER NOT NULL DEFAULT 0,
                outbound_id INTEGER NOT NULL DEFAULT 0,
                split_rules TEXT NOT NULL DEFAULT '[]',
                default_block INTEGER NOT NULL DEFAULT 0,
                outbound_ip_strategy TEXT NOT NULL DEFAULT 'auto',
                inx INTEGER NOT NULL DEFAULT 0,
                source_id INTEGER NOT NULL DEFAULT 0,
                external INTEGER NOT NULL DEFAULT 0);
             INSERT INTO node VALUES (1, 'node-a');
             INSERT INTO node_kernel VALUES
                (1, 1, 'snell', '5.0.1', 1),
                (2, 1, 'singbox', '1.14.0', 1),
                (3, 1, 'xray', 'latest', 1);",
        )
        .unwrap();
        #[allow(clippy::too_many_arguments)]
        let mut add = |id: i64,
                       kernel_id: i64,
                       name: &str,
                       protocol: &str,
                       port: i64,
                       transport: &str,
                       security: &str,
                       settings: &str,
                       extra: &str| {
            conn.execute(
                "INSERT INTO node_inbound
                    (id, kernel_id, node_id, name, protocol, port,
                     transport, security, settings, extra, inx)
                 VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?1)",
                params![id, kernel_id, name, protocol, port, transport, security, settings, extra],
            )
            .unwrap();
        };
        // Snell v4+v5 mixed on one kernel (each matches the v5
        // binary individually), plus an empty-PSK v5.
        add(1, 1, "snell-v4", "snell", 20001, "{}", "{}",
            r#"{"password":"psk","snellVersion":4}"#, "{}");
        add(2, 1, "snell-v5", "snell", 20002, "{}", "{}",
            r#"{"password":"psk","snellVersion":5}"#, "{}");
        add(3, 1, "snell-empty", "snell", 20003, "{}", "{}",
            r#"{"password":"","snellVersion":5}"#, "{}");
        // SS2022 with an empty password.
        add(4, 2, "ss2022-empty", "shadowsocks", 20004,
            r#"{"type":"tcp"}"#, r#"{"type":"none"}"#,
            r#"{"method":"2022-blake3-aes-128-gcm","password":""}"#, "{}");
        // fallbacks stated inconsistently in settings vs extra,
        // and a same-node port conflict with inbound 6.
        add(5, 3, "fb-conflict", "vless", 20005,
            r#"{"type":"tcp"}"#,
            r#"{"type":"tls","sni":"a.example.com","certMode":"self"}"#,
            r#"{"uuid":"11111111-1111-1111-1111-111111111111","fallbacks":[{"dest":"127.0.0.1:80"}]}"#,
            r#"{"settings":{"fallbacks":[{"dest":"127.0.0.1:81"}]}}"#);
        add(6, 2, "port-clash", "vless", 20005,
            r#"{"type":"tcp"}"#, r#"{"type":"none"}"#,
            r#"{"uuid":"22222222-2222-2222-2222-222222222222"}"#, "{}");
        // Clean inbound stays silent.
        add(7, 2, "clean", "vless", 20007,
            r#"{"type":"tcp"}"#, r#"{"type":"none"}"#,
            r#"{"uuid":"33333333-3333-3333-3333-333333333333"}"#, "{}");
        // Advanced hopFrom/hopTo: malformed and one-sided ranges
        // block render and must be named, not read as unset.
        add(8, 2, "hop-malformed", "vless", 20008,
            r#"{"type":"tcp","hopFrom":"abc","hopTo":21000}"#, r#"{"type":"none"}"#,
            r#"{"uuid":"44444444-4444-4444-4444-444444444444"}"#, "{}");
        add(9, 2, "hop-one-sided", "vless", 20009,
            r#"{"type":"tcp","hopFrom":21010}"#, r#"{"type":"none"}"#,
            r#"{"uuid":"55555555-5555-5555-5555-555555555555"}"#, "{}");
        // A hop range covering another inbound's port conflicts
        // even though neither inbound's own port overlaps.
        add(10, 2, "hop-range", "vless", 20010,
            r#"{"type":"tcp","hopFrom":21020,"hopTo":21025}"#, r#"{"type":"none"}"#,
            r#"{"uuid":"66666666-6666-6666-6666-666666666666"}"#, "{}");
        add(11, 2, "hop-victim", "vless", 21020,
            r#"{"type":"tcp"}"#, r#"{"type":"none"}"#,
            r#"{"uuid":"77777777-7777-7777-7777-777777777777"}"#, "{}");
        // fallbacks口径 mirrors render: empty native array defers
        // to extra (clean); extra null against a non-empty native
        // array conflicts.
        add(12, 3, "fb-empty-native", "vless", 20012,
            r#"{"type":"tcp"}"#,
            r#"{"type":"tls","sni":"a.example.com","certMode":"self"}"#,
            r#"{"uuid":"88888888-8888-8888-8888-888888888888","fallbacks":[]}"#,
            r#"{"settings":{"fallbacks":[{"dest":"127.0.0.1:80"}]}}"#);
        add(13, 3, "fb-extra-null", "vless", 20013,
            r#"{"type":"tcp"}"#,
            r#"{"type":"tls","sni":"a.example.com","certMode":"self"}"#,
            r#"{"uuid":"99999999-9999-9999-9999-999999999999","fallbacks":[{"dest":"127.0.0.1:80"}]}"#,
            r#"{"settings":{"fallbacks":null}}"#);

        let (_checked, issues) = precheck_enabled_inbounds(&conn).unwrap();
        let reasons_for = |inbound_id: i64| -> Vec<String> {
            issues
                .iter()
                .filter(|i| i["inboundId"] == inbound_id)
                .map(|i| i["reason"].as_str().unwrap().to_string())
                .collect()
        };
        for id in [1, 2, 3] {
            assert!(
                reasons_for(id).iter().any(|r| r.contains("同一 Snell 内核入站版本不一致")),
                "inbound {id}: {issues:#?}"
            );
        }
        assert!(
            reasons_for(3).iter().any(|r| r.contains("Snell PSK 为空，同步时将自动生成")),
            "{issues:#?}"
        );
        assert!(
            reasons_for(4).iter().any(|r| r.contains("Shadowsocks 密码为空，同步时将自动生成")),
            "{issues:#?}"
        );
        assert!(
            reasons_for(5).iter().any(|r| r.contains("fallbacks 在 settings 与高级配置中不一致")),
            "{issues:#?}"
        );
        for id in [5, 6] {
            assert!(
                reasons_for(id).iter().any(|r| r.contains("端口冲突")),
                "inbound {id}: {issues:#?}"
            );
        }
        assert!(reasons_for(7).is_empty(), "clean inbound reported: {issues:#?}");
        assert!(
            reasons_for(8).iter().any(|r| r.contains("hopFrom 不合法")),
            "{issues:#?}"
        );
        assert!(
            reasons_for(9).iter().any(|r| r.contains("端口跳跃范围不合法")),
            "{issues:#?}"
        );
        for id in [10, 11] {
            assert!(
                reasons_for(id).iter().any(|r| r.contains("端口冲突")),
                "inbound {id}: {issues:#?}"
            );
        }
        assert!(
            !reasons_for(12)
                .iter()
                .any(|r| r.contains("fallbacks 在 settings 与高级配置中不一致")),
            "{issues:#?}"
        );
        assert!(
            reasons_for(13)
                .iter()
                .any(|r| r.contains("fallbacks 在 settings 与高级配置中不一致")),
            "{issues:#?}"
        );
    }

    #[test]
    fn alias_spellings_read_across_render_layers() {
        // Hysteria2 kebab/snake spellings (mihomo/sing-box stored
        // forms) validate and chain-render like the canonical
        // camelCase ones.
        let hy2 = json!({
            "password": "pw", "up-mbps": 30, "down_mbps": 100,
            "bbr-profile": "aggressive", "ignore-client-bandwidth": true
        });
        assert!(validate_inbound_settings("singbox", "hysteria2", &hy2, &json!({})).is_ok());
        let mut t = sample_target(2, "hysteria2", 1);
        t.settings = hy2;
        t.security = json!({ "type": "tls", "certMode": "self", "sni": "cdn.example.com" });
        let chain = ChainCtx::from_targets(vec![t.clone()], admin_cred());
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert_eq!(obs[0]["up_mbps"], 30);
        assert_eq!(obs[0]["down_mbps"], 100);
        assert_eq!(obs[0]["bbr_profile"], "aggressive");
        // VMess snake padding + packet_encoding + alter_id.
        let vm = json!({
            "uuid": "11111111-2222-3333-4444-555555555555",
            "alter_id": 0, "packet_encoding": "packetaddr",
            "global_padding": true, "authenticated_length": true
        });
        assert_eq!(vless_packet_encoding(&vm).unwrap(), "packetaddr");
        assert_eq!(vmess_flags(&vm).unwrap(), (Some(true), Some(true)));
        assert!(validate_inbound_settings("singbox", "vmess", &vm, &json!({})).is_ok());
        // SS snake udp_over_tcp (+version) chains with UoT on.
        let mut ss = sample_target(3, "shadowsocks", 1);
        ss.settings = json!({
            "method": "aes-256-gcm", "password": "pw",
            "udp_over_tcp": true, "udp_over_tcp_version": 1
        });
        let chain = ChainCtx::from_targets(vec![ss.clone()], admin_cred());
        let obs = singbox_chain_outbounds(&chain, 1, 1, &ss).unwrap();
        assert_eq!(obs[0]["udp_over_tcp"]["enabled"], true);
        assert_eq!(obs[0]["udp_over_tcp"]["version"], 1);
        // Alias spellings on the wrong protocol still reject.
        assert!(validate_inbound_settings(
            "singbox", "vless",
            &json!({ "uuid": "u", "udp_over_tcp": true }), &json!({})
        ).is_err());
        assert!(validate_inbound_settings(
            "singbox", "trojan",
            &json!({ "password": "pw", "udp_over_tcp_version": 3 }), &json!({})
        ).is_err());
    }

    #[test]
    fn wg_four_keys_validated_and_aliases_unified() {
        let k1 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let k2 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
        // Each of the four key halves rejects a non-base64-32
        // value by name; empty (ensure generates) is fine.
        for key in ["privateKey", "publicKey", "peerPrivateKey", "peerPublicKey"] {
            let mut settings = json!({
                "privateKey": k1, "publicKey": k2,
                "peerPrivateKey": k2, "peerPublicKey": k1,
            });
            assert!(validate_wireguard_settings(&settings).is_ok(), "{key}");
            settings[key] = json!("not-a-key");
            let e = validate_wireguard_settings(&settings).unwrap_err();
            assert!(e.contains(key), "{e}");
            settings[key] = json!("");
            assert!(validate_wireguard_settings(&settings).is_ok(), "{key} empty");
            settings[key] = json!(42);
            assert!(validate_wireguard_settings(&settings).is_err(), "{key} type");
        }
        // Alias spellings read through the one table: dual-stack
        // peer address keeps each prefix on the client address
        // and collapses to host routes for the server peer.
        let wg = wg_fields(&json!({
            "peer-address": ["10.66.66.2/24", "fd00::2"],
            "pre-shared-key": k1,
            "allowed-ips": ["10.0.0.0/8"],
            "dns-servers": "1.1.1.1, 8.8.8.8",
            "persistent-keepalive": 30,
        }))
        .unwrap();
        assert_eq!(wg.client_address, vec!["10.66.66.2/24", "fd00::2/128"]);
        assert_eq!(wg.peer_allowed_ips, vec!["10.66.66.2/32", "fd00::2/128"]);
        assert_eq!(wg.pre_shared_key.as_deref(), Some(k1));
        assert_eq!(wg.client_allowed_ips, vec!["10.0.0.0/8"]);
        assert_eq!(wg.dns, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(wg.keepalive, Some(30));
        // Unset DNS/keepalive/PSK stay unset (no hardcoded
        // defaults for the client conf to inherit).
        let wg = wg_fields(&json!({})).unwrap();
        assert!(wg.dns.is_empty());
        assert_eq!(wg.keepalive, None);
        assert_eq!(wg.pre_shared_key, None);
        assert_eq!(wg.client_address, vec!["10.0.0.2/32"]);
    }

    #[test]
    fn chain_ss_socks_tls_singbox_rejected_and_ss_stream_udp_rejected() {
        for proto in ["shadowsocks", "socks"] {
            for sec in ["tls", "reality"] {
                let mut t = sample_target(2, proto, 1);
                t.security = json!({ "type": sec, "sni": "a.example.com" });
                t.settings = json!({ "password": "pw", "method": "aes-256-gcm" });
                let chain = ChainCtx::from_targets(vec![t.clone()], admin_cred());
                let e = expect_err(validate_chain_target(&chain, 1, "singbox", 2));
                assert!(e.contains("没有 tls 字段"), "{proto}/{sec}: {e}");
                assert!(!e.starts_with("CHAIN_UNAVAILABLE"), "{e}");
                // The outbound builder itself refuses too.
                let e = expect_err(singbox_chain_outbounds(&chain, 1, 1, &t));
                assert!(e.contains("没有 tls 字段"), "{proto}/{sec}: {e}");
                // Xray source expresses it via streamSettings.
                assert!(
                    validate_chain_target(&chain, 1, "xray", 2).is_ok(),
                    "{proto}/{sec} xray"
                );
            }
        }
        // SS behind a stream transport: UDP route-reject even
        // with udp=true; plain TCP SS with udp=true does not.
        let mut t = sample_target(2, "shadowsocks", 1);
        t.transport = json!({ "type": "ws", "path": "/ws" });
        t.settings = json!({ "password": "pw", "udp": true });
        let chain = ChainCtx::from_targets(vec![t.clone()], admin_cred());
        assert!(chain_target_needs_udp_route_reject("xray", &chain, 2));
        t.transport = json!({ "type": "tcp" });
        let chain = ChainCtx::from_targets(vec![t], admin_cred());
        assert!(!chain_target_needs_udp_route_reject("xray", &chain, 2));
    }

    #[test]
    fn precheck_chain_dry_run_classifies_notice_vs_sync_block() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                server_ip TEXT NOT NULL DEFAULT '',
                server_ip_v4 TEXT NOT NULL DEFAULT '');
             CREATE TABLE node_kernel (
                id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                kernel_type TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT 'latest',
                enabled INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, kernel_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '::',
                port INTEGER NOT NULL,
                transport TEXT NOT NULL DEFAULT '{}',
                security TEXT NOT NULL DEFAULT '{}',
                settings TEXT NOT NULL DEFAULT '{}',
                extra TEXT NOT NULL DEFAULT '{}',
                mux_port INTEGER NOT NULL DEFAULT 0,
                accept_proxy_protocol INTEGER NOT NULL DEFAULT 0,
                relay_whitelist INTEGER NOT NULL DEFAULT 0,
                whitelist_extra TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                rate_up_mbps INTEGER NOT NULL DEFAULT 0,
                rate_down_mbps INTEGER NOT NULL DEFAULT 0,
                outbound_id INTEGER NOT NULL DEFAULT 0,
                split_rules TEXT NOT NULL DEFAULT '[]',
                default_block INTEGER NOT NULL DEFAULT 0,
                outbound_ip_strategy TEXT NOT NULL DEFAULT 'auto',
                inx INTEGER NOT NULL DEFAULT 0,
                source_id INTEGER NOT NULL DEFAULT 0,
                external INTEGER NOT NULL DEFAULT 0,
                share_host TEXT NOT NULL DEFAULT '',
                share_port INTEGER NOT NULL DEFAULT 0,
                imported_name TEXT NOT NULL DEFAULT '',
                tags TEXT NOT NULL DEFAULT '');
             INSERT INTO node VALUES (1, 'node-a', '203.0.113.7', '203.0.113.7');
             INSERT INTO node_kernel VALUES (1, 1, 'singbox', '1.14.0', 1);",
        )
        .unwrap();
        #[allow(clippy::too_many_arguments)]
        let add = |id: i64,
                   kernel_id: i64,
                   node_id: i64,
                   protocol: &str,
                   port: i64,
                   security: &str,
                   settings: &str,
                   outbound_id: i64,
                   enabled: i64,
                   source_id: i64,
                   share_host: &str| {
            conn.execute(
                "INSERT INTO node_inbound
                    (id, kernel_id, node_id, name, protocol, port,
                     transport, security, settings, outbound_id,
                     enabled, source_id, external, share_host, inx)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, '{\"type\":\"tcp\"}',
                         ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?1)",
                params![
                    id,
                    kernel_id,
                    node_id,
                    format!("ib-{id}"),
                    protocol,
                    port,
                    security,
                    settings,
                    outbound_id,
                    enabled,
                    source_id,
                    if source_id > 0 { 1 } else { 0 },
                    share_host,
                ],
            )
            .unwrap();
        };
        let vless = r#"{"uuid":"11111111-1111-1111-1111-111111111111"}"#;
        // 1 -> 2: external SS+TLS, inexpressible on sing-box.
        add(1, 1, 1, "vless", 30001, r#"{"type":"none"}"#, vless, 2, 1, 0, "");
        add(2, 0, 0, "shadowsocks", 30002, r#"{"type":"tls","certMode":"self","sni":"a.example.com"}"#,
            r#"{"method":"aes-256-gcm","password":"pw"}"#, 0, 1, 1, "203.0.113.8");
        // 3 -> 4: disabled direct target (notice).
        add(3, 1, 1, "vless", 30003, r#"{"type":"none"}"#, vless, 4, 1, 0, "");
        add(4, 1, 1, "vless", 30004, r#"{"type":"none"}"#, vless, 0, 0, 0, "");
        // 5 -> 6: external target with no address (notice).
        add(5, 1, 1, "vless", 30005, r#"{"type":"none"}"#, vless, 6, 1, 0, "");
        add(6, 0, 0, "vless", 30006, r#"{"type":"none"}"#, vless, 0, 1, 1, "");
        // 7 -> 8: external hostname target, static check only
        // (unresolvable name must not be reported, no DNS here).
        add(7, 1, 1, "vless", 30007, r#"{"type":"none"}"#, vless, 8, 1, 0, "");
        add(8, 0, 0, "vless", 30008, r#"{"type":"none"}"#, vless, 0, 1, 1,
            "node.example.invalid");
        // 9 -> 10: external trojan without password (sync-block).
        add(9, 1, 1, "vless", 30009, r#"{"type":"none"}"#, vless, 10, 1, 0, "");
        add(10, 0, 0, "trojan", 30010, r#"{"type":"tls","certMode":"self","sni":"a.example.com"}"#,
            r#"{"password":""}"#, 0, 1, 1, "203.0.113.9");
        // 11 -> 12: local SS with empty password self-heals at
        // sync; the dry run must not flag the source.
        add(11, 1, 1, "vless", 30011, r#"{"type":"none"}"#, vless, 12, 1, 0, "");
        add(12, 1, 1, "shadowsocks", 30012, r#"{"type":"none"}"#,
            r#"{"method":"2022-blake3-aes-128-gcm","password":""}"#, 0, 1, 0, "");
        // 13 -> 999: missing direct target (notice).
        add(13, 1, 1, "vless", 30013, r#"{"type":"none"}"#, vless, 999, 1, 0, "");

        let (_checked, issues) = precheck_enabled_inbounds(&conn).unwrap();
        let for_id = |id: i64| -> Vec<(&str, &str)> {
            issues
                .iter()
                .filter(|i| i["inboundId"] == id)
                .map(|i| {
                    (
                        i["category"].as_str().unwrap(),
                        i["reason"].as_str().unwrap(),
                    )
                })
                .collect()
        };
        assert!(
            for_id(1).iter().any(|(c, r)| *c == "sync-block" && r.contains("没有 tls 字段")),
            "{issues:#?}"
        );
        assert!(
            for_id(3).iter().any(|(c, r)| *c == "notice" && r.contains("已禁用")),
            "{issues:#?}"
        );
        assert!(
            for_id(5).iter().any(|(c, r)| *c == "notice" && r.contains("没有可用地址")),
            "{issues:#?}"
        );
        assert!(for_id(7).is_empty(), "hostname target flagged: {issues:#?}");
        assert!(
            for_id(9).iter().any(|(c, r)| *c == "sync-block" && r.contains("缺少密码凭据")),
            "{issues:#?}"
        );
        assert!(for_id(11).is_empty(), "local SS heal flagged: {issues:#?}");
        assert!(
            for_id(13).iter().any(|(c, r)| *c == "notice" && r.contains("不存在")),
            "{issues:#?}"
        );
    }

    #[test]
    fn p2_precheck_relay_whitelist_mux_and_stats_metering() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                server_ip TEXT NOT NULL DEFAULT '',
                server_ip_v4 TEXT NOT NULL DEFAULT '',
                server_ip_v6 TEXT NOT NULL DEFAULT '');
             CREATE TABLE node_kernel (
                id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                kernel_type TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT 'latest',
                enabled INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, kernel_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '::',
                port INTEGER NOT NULL,
                transport TEXT NOT NULL DEFAULT '{}',
                security TEXT NOT NULL DEFAULT '{}',
                settings TEXT NOT NULL DEFAULT '{}',
                extra TEXT NOT NULL DEFAULT '{}',
                mux_port INTEGER NOT NULL DEFAULT 0,
                accept_proxy_protocol INTEGER NOT NULL DEFAULT 0,
                relay_whitelist INTEGER NOT NULL DEFAULT 0,
                whitelist_extra TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                rate_up_mbps INTEGER NOT NULL DEFAULT 0,
                rate_down_mbps INTEGER NOT NULL DEFAULT 0,
                outbound_id INTEGER NOT NULL DEFAULT 0,
                split_rules TEXT NOT NULL DEFAULT '[]',
                default_block INTEGER NOT NULL DEFAULT 0,
                outbound_ip_strategy TEXT NOT NULL DEFAULT 'auto',
                inx INTEGER NOT NULL DEFAULT 0,
                source_id INTEGER NOT NULL DEFAULT 0,
                external INTEGER NOT NULL DEFAULT 0,
                share_host TEXT NOT NULL DEFAULT '',
                share_port INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, status INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER, port INTEGER);
             CREATE TABLE node_inbound_relay (id INTEGER PRIMARY KEY, inbound_id INTEGER, forward_id INTEGER);
             CREATE TABLE node_port_mux (
                node_id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
                listen TEXT NOT NULL DEFAULT '::', port INTEGER NOT NULL,
                rules TEXT NOT NULL DEFAULT '[]',
                fallback_target TEXT NOT NULL DEFAULT '',
                fallback_proxy INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE subscription (
                id INTEGER PRIMARY KEY, group_ids TEXT NOT NULL DEFAULT '',
                source_all INTEGER NOT NULL DEFAULT 0,
                inbound_ids TEXT NOT NULL DEFAULT '',
                source_ids TEXT NOT NULL DEFAULT '',
                options TEXT NOT NULL DEFAULT '{}',
                expire_time INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                upload_bytes INTEGER NOT NULL DEFAULT 0,
                download_bytes INTEGER NOT NULL DEFAULT 0,
                traffic_limit INTEGER NOT NULL DEFAULT 0,
                ip_suspended_until INTEGER NOT NULL DEFAULT 0,
                user_id INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE \"user\" (
                id INTEGER PRIMARY KEY, status INTEGER NOT NULL DEFAULT 1,
                exp_time INTEGER NOT NULL DEFAULT 0);
             INSERT INTO node VALUES
                (1, 'node-a', '203.0.113.7', '203.0.113.7', ''),
                (2, 'relay-host', 'relay.example.com', '', '');
             INSERT INTO node_kernel VALUES (1, 1, 'singbox', '1.14.0', 1);
             INSERT INTO node_inbound
                (id, kernel_id, node_id, name, protocol, port, transport,
                 security, settings, relay_whitelist, inx)
             VALUES (1, 1, 1, 'vless-relay', 'vless', 10001,
                     '{\"type\":\"tcp\"}', '{\"type\":\"none\"}',
                     '{\"uuid\":\"11111111-1111-1111-1111-111111111111\"}', 1, 1);
             INSERT INTO forward VALUES (10, 1);
             INSERT INTO forward_port VALUES (10, 2, 31000);
             INSERT INTO node_inbound_relay VALUES (1, 1, 10);
             INSERT INTO node_port_mux VALUES (1, 1, '::', 70000, 'not-json', '', 0);",
        )
        .unwrap();
        let (_checked, issues) = precheck_enabled_inbounds(&conn).unwrap();
        let reasons: Vec<String> = issues
            .iter()
            .map(|i| i["reason"].as_str().unwrap().to_string())
            .collect();
        assert!(
            reasons.iter().any(|r| r.contains("中转节点没有可用的 IP")),
            "{reasons:#?}"
        );
        assert!(
            reasons.iter().any(|r| r.contains("端口复用端口不合法")),
            "{reasons:#?}"
        );
        assert!(
            reasons.iter().any(|r| r.contains("端口复用 rules 不是合法")),
            "{reasons:#?}"
        );
        // No active subscription meters on this kernel: the
        // exhausted-stats notice must not cry wolf.
        assert!(
            !reasons.iter().any(|r| r.contains("stats API")),
            "{reasons:#?}"
        );
        // build_allow_list / allocate_stats_port DB failures
        // propagate instead of shrinking silently.
        let bare = Connection::open_in_memory().unwrap();
        let mut ib = sample_inbound(9, "vless");
        ib.relay_whitelist = true;
        assert!(build_allow_list(&bare, &ib).is_err());
        assert!(allocate_stats_port(&bare, 1, "xray").is_err());
        // Client credential lazy-mint is confirmed persisted.
        assert!(ensure_client_credential_result(&bare, "admin").is_err());
        let with_cfg = Connection::open_in_memory().unwrap();
        with_cfg
            .execute_batch(
                "CREATE TABLE vite_config (name TEXT PRIMARY KEY, value TEXT, time INTEGER);",
            )
            .unwrap();
        let cred = ensure_client_credential_result(&with_cfg, "admin").unwrap();
        let again = ensure_client_credential_result(&with_cfg, "admin").unwrap();
        assert_eq!(cred.uuid, again.uuid);
        assert_eq!(cred.password, again.password);
    }

    #[test]
    fn credential_rotation_and_sync_writeback_are_confirmed() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE vite_config (name TEXT PRIMARY KEY, value TEXT, time INTEGER);",
        )
        .unwrap();
        let first = rotate_client_credential(&conn, "admin").unwrap();
        assert_eq!(
            get_config_value(&conn, "admin_client_uuid").as_deref(),
            Some(first.uuid.as_str())
        );
        assert_eq!(
            get_config_value(&conn, "admin_client_password").as_deref(),
            Some(first.password.as_str())
        );
        let second = rotate_client_credential(&conn, "admin").unwrap();
        assert_ne!(first.uuid, second.uuid);
        assert_ne!(first.password, second.password);
        // Missing config table: rotation is an error, not a
        // silently unpersisted pair.
        let bare = Connection::open_in_memory().unwrap();
        assert!(rotate_client_credential(&bare, "admin").is_err());

        // Single-credential rotation propagates write failures.
        conn.execute_batch(
            "CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, protocol TEXT, settings TEXT,
                security TEXT, source_id INTEGER DEFAULT 0,
                external INTEGER DEFAULT 0, updated_time INTEGER DEFAULT 0);
             INSERT INTO node_inbound (id, protocol, settings, security)
             VALUES (1, 'snell', '{\"password\":\"old\"}', '{}'),
                    (2, 'snell', '\"not-an-object\"', '{}');",
        )
        .unwrap();
        rotate_single_credential_inbound_ids_result(&conn, &HashSet::from([1])).unwrap();
        let settings: String = conn
            .query_row("SELECT settings FROM node_inbound WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(!settings.contains("old"), "{settings}");
        assert!(
            rotate_single_credential_inbound_ids_result(&conn, &HashSet::from([2]))
                .is_err()
        );

        // Sync writeback: error outcomes do not advance
        // applied_hash; a vanished kernel row is an error.
        conn.execute_batch(
            "CREATE TABLE node_kernel (
                id INTEGER PRIMARY KEY, status TEXT,
                installed_version TEXT DEFAULT '',
                config_hash TEXT DEFAULT '', applied_hash TEXT DEFAULT '',
                last_error TEXT DEFAULT '', updated_time INTEGER DEFAULT 0);
             INSERT INTO node_kernel (id, status, config_hash, applied_hash)
             VALUES (1, 'running', 'old', 'old');",
        )
        .unwrap();
        writeback_kernel_sync(&conn, 1, "error", None, "boom").unwrap();
        let (status, applied): (String, String) = conn
            .query_row(
                "SELECT status, applied_hash FROM node_kernel WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((status.as_str(), applied.as_str()), ("error", "old"));
        writeback_kernel_sync(&conn, 1, "running", Some(("1.0", "new")), "").unwrap();
        let applied: String = conn
            .query_row("SELECT applied_hash FROM node_kernel WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(applied, "new");
        assert!(writeback_kernel_sync(&conn, 999, "running", None, "").is_err());
    }

    #[test]
    fn multiplex_opts_validated_and_rendered_both_sides() {
        let settings = json!({
            "multiplex": true,
            "multiplexOpts": { "protocol": "yamux", "padding": false,
                "maxConnections": 4,
                "brutal": { "enabled": true, "upMbps": 100, "downMbps": 200 } }
        });
        let opts = multiplex_opts(&settings).unwrap();
        assert_eq!(
            opts.inbound_json(),
            json!({ "enabled": true, "padding": false,
                "brutal": { "enabled": true, "up_mbps": 100, "down_mbps": 200 } })
        );
        assert_eq!(opts.outbound_json()["protocol"], "yamux");
        assert_eq!(opts.outbound_json()["max_connections"], 4);
        // Unknown protocol / key / range are explicit errors.
        for bad in [
            json!({ "multiplexOpts": { "protocol": "bogus" } }),
            json!({ "multiplexOpts": { "nope": 1 } }),
            json!({ "multiplexOpts": { "maxConnections": 0 } }),
            json!({ "multiplexOpts": { "brutal": { "upMbps": -1 } } }),
        ] {
            assert!(multiplex_opts(&bad).is_err(), "{bad}");
        }
        // TUIC disableSni type/conflict validation.
        assert_eq!(
            tuic_disable_sni(&json!({ "disable_sni": true })).unwrap(),
            Some(true)
        );
        assert_eq!(
            tuic_disable_sni(&json!({ "disableSni": "yes" })).unwrap(),
            Some(true)
        );
        assert!(tuic_disable_sni(&json!({ "disableSni": "maybe" })).is_err());
    }

    #[test]
    fn chain_reality_mlkem768_explicit_both_kernels() {
        // Reality chain target; only the mlkem toggle varies.
        let target = |settings: Value| {
            let mut t = sample_target(2, "vless", 1);
            t.security = json!({
                "type": "reality", "sni": "www.microsoft.com",
                "realityPublicKey": "PUBKEY", "realityShortIds": ["abcd"],
            });
            let mut settings = settings;
            settings["uuid"] = json!("11111111-1111-1111-1111-111111111111");
            t.settings = settings;
            t
        };
        let chain = ChainCtx::from_targets(vec![], admin_cred());
        let xray_mlkem = |settings: Value| {
            let t = target(settings);
            xray_chain_outbound(&chain, 1, 1, &t)
                .map(|ob| {
                    ob["streamSettings"]["realitySettings"]
                        ["supportX25519Mlkem768"]
                        .clone()
                })
                .map_err(|e| e.to_string())
        };
        // Absent = on (subscription口径), always explicit on
        // the wire; explicit false stays false instead of
        // rendering identically to absent.
        assert_eq!(xray_mlkem(json!({})).unwrap(), json!(true));
        assert_eq!(
            xray_mlkem(json!({ "supportX25519Mlkem768": false })).unwrap(),
            json!(false)
        );
        assert_eq!(
            xray_mlkem(json!({ "supportX25519Mlkem768": true })).unwrap(),
            json!(true)
        );
        // Every alias spelling, incl. the all-caps MLKEM form
        // and the string/0-1 forms importers write.
        for settings in [
            json!({ "support-x25519mlkem768": false }),
            json!({ "supportX25519MLKEM768": false }),
            json!({ "support_x25519_mlkem768": 0 }),
            json!({ "supportX25519Mlkem768": "false" }),
            json!({ "supportX25519Mlkem768": "0" }),
        ] {
            assert_eq!(xray_mlkem(settings).unwrap(), json!(false));
        }
        assert_eq!(
            xray_mlkem(json!({ "supportX25519MLKEM768": "true" })).unwrap(),
            json!(true)
        );
        // Garbage and conflicting aliases error explicitly on
        // both kernels instead of folding to off/on.
        for settings in [
            json!({ "supportX25519Mlkem768": "maybe" }),
            json!({ "supportX25519Mlkem768": 2 }),
            json!({ "supportX25519Mlkem768": {} }),
            json!({ "supportX25519Mlkem768": true,
                    "support_x25519_mlkem768": false }),
            json!({ "supportX25519MLKEM768": false,
                    "support-x25519mlkem768": true }),
        ] {
            let e = xray_mlkem(settings.clone()).unwrap_err();
            assert!(e.contains("supportX25519Mlkem768"), "{settings} {e}");
            let t = target(settings);
            let e = expect_err(singbox_chain_outbounds(&chain, 1, 1, &t));
            assert!(e.contains("supportX25519Mlkem768"), "{e}");
        }
        // sing-box has no spelling for false: explicit error
        // (like the subscription skip), while on/absent dials.
        for settings in [
            json!({ "supportX25519Mlkem768": false }),
            json!({ "supportX25519MLKEM768": "off" }),
        ] {
            let t = target(settings);
            let e = expect_err(singbox_chain_outbounds(&chain, 1, 1, &t));
            assert!(e.contains("supportX25519Mlkem768=false"), "{e}");
            assert!(e.contains("sing-box"), "{e}");
        }
        for settings in [json!({}), json!({ "supportX25519Mlkem768": true })] {
            let t = target(settings);
            let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
            assert_eq!(obs[0]["tls"]["reality"]["enabled"], true);
        }
        // The MLKEM alias is also validated at save/combo
        // time: Trojan/VMess Reality may store explicit true
        // (subscription + chain honour it there); a protocol
        // with no Reality form rejects it, garbage errors.
        assert!(validate_inbound_settings(
            "xray", "trojan",
            &json!({ "supportX25519MLKEM768": true }), &json!({})
        )
        .is_ok());
        assert!(validate_inbound_settings(
            "singbox", "shadowsocks",
            &json!({ "supportX25519MLKEM768": true }), &json!({})
        )
        .is_err());
        assert!(validate_inbound_settings(
            "xray", "vless",
            &json!({ "supportX25519MLKEM768": "maybe" }), &json!({})
        )
        .is_err());
    }

    #[test]
    fn precheck_wg_and_extra_render_surface() {
        let reasons = |kernel: &str, ib: &InboundRow| {
            precheck_stock_issues(kernel, ib)
                .into_iter()
                .map(|(r, c)| format!("{c}: {r}"))
                .collect::<Vec<_>>()
        };
        // WG derived-address conflict: validate passes, the
        // renderer (wg_fields) errors — precheck must name it.
        let mut wg = sample_inbound(1, "wireguard");
        wg.settings = json!({ "peerAddress": "10.66.66.1" });
        assert!(validate_wireguard_settings(&wg.settings).is_ok());
        assert!(wg_fields(&wg.settings).is_err());
        let r = reasons("singbox", &wg);
        assert!(
            r.iter().any(|x| x.starts_with("sync-block:")
                && x.contains("派生地址冲突")),
            "{r:?}"
        );
        // Server == client tunnel address, same story.
        wg.settings = json!({
            "address": ["10.66.66.2/32"], "peerAddress": "10.66.66.2"
        });
        let r = reasons("xray", &wg);
        assert!(
            r.iter().any(|x| x.starts_with("sync-block:")
                && x.contains("服务端隧道地址")),
            "{r:?}"
        );
        // Mismatched key pair: renders, never handshakes.
        let (sk, pk) = generate_wireguard_keypair();
        let (_sk2, pk2) = generate_wireguard_keypair();
        wg.settings = json!({
            "privateKey": sk, "publicKey": pk2,
            "peerPrivateKey": sk, "peerPublicKey": pk,
        });
        let r = reasons("singbox", &wg);
        assert!(
            r.iter().any(|x| x.starts_with("start-failure:")
                && x.contains("服务端密钥对不匹配")),
            "{r:?}"
        );
        // The matching pair stays silent apart from the
        // empty-peer-key self-heal overwrite notice.
        wg.settings = json!({ "privateKey": sk, "publicKey": pk });
        let r = reasons("singbox", &wg);
        assert!(
            r.iter().all(|x| x.starts_with("notice:") && x.contains("自愈")
                || x.contains("自动生成")),
            "{r:?}"
        );
        // Alias conflicts / shadowed garbage now fail
        // validation itself (save + combo + precheck).
        for settings in [
            json!({ "address": ["10.0.0.1/32"],
                    "localAddress": ["10.0.0.9/32"] }),
            json!({ "address": ["10.0.0.1/32"],
                    "localAddress": ["bogus"] }),
            json!({ "allowedIps": ["0.0.0.0/0"],
                    "allowed_ips": ["10.0.0.0/8"] }),
            json!({ "peerAddress": "10.66.66.2",
                    "peer_address": "10.66.66.3" }),
            json!({ "dns": ["1.1.1.1"], "dnsServers": ["8.8.8.8"] }),
            json!({ "persistentKeepalive": 30, "keepalive": 60 }),
        ] {
            assert!(
                validate_wireguard_settings(&settings).is_err(),
                "{settings}"
            );
        }
        // Agreeing aliases (normalized) are fine.
        assert!(validate_wireguard_settings(&json!({
            "address": ["10.0.0.1"], "localAddress": "10.0.0.1/32",
            "allowedIps": ["0.0.0.0/0"], "allowed-ips": ["0.0.0.0/0"],
            "persistentKeepalive": 30, "keepalive": "30",
        }))
        .is_ok());
        // Extra tunnel address: malformed or desynced from
        // settings is a start failure on the kernel that
        // would consume it.
        wg.settings = json!({ "address": ["10.66.66.1/32"] });
        wg.extra = json!({ "address": ["bogus"] });
        let r = reasons("singbox", &wg);
        assert!(
            r.iter().any(|x| x.starts_with("start-failure:")
                && x.contains("高级配置 address")),
            "{r:?}"
        );
        wg.extra = json!({ "address": ["10.66.66.9/32"] });
        let r = reasons("singbox", &wg);
        assert!(
            r.iter().any(|x| x.contains("不一致")),
            "{r:?}"
        );
        wg.extra = json!({ "address": ["10.66.66.1/32"] });
        // Only the empty-key self-heal notice remains.
        assert!(reasons("singbox", &wg)
            .iter()
            .all(|x| x.starts_with("notice:")));
        // Xray consumes settings.address, not the top level.
        wg.extra = json!({ "settings": { "address": ["10.66.66.9/32"] } });
        let r = reasons("xray", &wg);
        assert!(r.iter().any(|x| x.contains("settings.address")), "{r:?}");

        // Extra keys outside the kernel x protocol whitelist
        // are sync-blocks on both kernels, matching save/render
        // rejection (no more notice/start-failure split).
        let mut vl = sample_inbound(2, "vless");
        vl.extra = json!({ "bogusTopKey": 1 });
        for kernel in ["singbox", "xray"] {
            let r = reasons(kernel, &vl);
            assert!(
                r.iter().any(|x| x.starts_with("sync-block:")
                    && x.contains("bogusTopKey")),
                "{kernel}: {r:?}"
            );
        }
        vl.extra = json!({ "streamSettings": { "sockopt": {} } });
        let r = reasons("singbox", &vl);
        assert!(
            r.iter().any(|x| x.starts_with("sync-block:")
                && x.contains("streamSettings")),
            "{r:?}"
        );
        // Whitelisted on Xray: no sync-block/start-failure.
        assert!(reasons("xray", &vl)
            .iter()
            .all(|x| x.starts_with("notice:")));
        // Case variant of a known key is outside the whitelist.
        vl.extra = json!({ "Transport": { "type": "ws" } });
        let r = reasons("singbox", &vl);
        assert!(
            r.iter().any(|x| x.starts_with("sync-block:")
                && x.contains("Transport")),
            "{r:?}"
        );
        vl.extra = json!({ "transport": { "type": "ws" } });
        let r = reasons("xray", &vl);
        assert!(
            r.iter().any(|x| x.starts_with("sync-block:")
                && x.contains("transport")),
            "{r:?}"
        );
        // Protocol-inapplicable sing-box fields.
        let mut ss = sample_inbound(3, "shadowsocks");
        ss.extra = json!({ "tls": { "enabled": true } });
        let r = reasons("singbox", &ss);
        assert!(
            r.iter().any(|x| x.starts_with("sync-block:")
                && x.contains("tls")),
            "{r:?}"
        );
        let mut hy = sample_inbound(4, "hysteria2");
        hy.extra = json!({ "transport": { "type": "ws" } });
        let r = reasons("singbox", &hy);
        assert!(
            r.iter().any(|x| x.starts_with("sync-block:")
                && x.contains("transport")),
            "{r:?}"
        );
        // Protected paths are case-insensitive (Go JSON
        // field matching) and object-typed keys must be
        // objects — both fail validate_advanced_extra, hence
        // save, render and precheck alike.
        for bad in [
            json!({ "Port": 1234 }),
            json!({ "settings": { "Clients": [] } }),
            json!({ "streamSettings": { "RealitySettings":
                    { "PrivateKey": "x" } } }),
            json!({ "tls": { "Enabled": false } }),
            json!({ "settings": "x" }),
            json!({ "tls": [] }),
            json!({ "sniffing": false }),
        ] {
            assert!(validate_advanced_extra(&bad).is_err(), "{bad}");
        }
        // Sniffing-off extra + domain split rules is the
        // merge_advanced_extra render error; without domain
        // rules it is the operator's choice.
        vl.extra = json!({ "sniffing": { "enabled": false } });
        vl.split_rules = json!([
            { "domains": ["example.com"], "action": "block" }
        ]);
        let r = reasons("xray", &vl);
        assert!(
            r.iter().any(|x| x.starts_with("sync-block:")
                && x.contains("不能关闭 sniffing")),
            "{r:?}"
        );
        vl.split_rules = json!([]);
        assert!(reasons("xray", &vl)
            .iter()
            .all(|x| x.starts_with("notice:")));
    }

    #[test]
    fn p2_alias_heal_and_precheck_port_conflicts() {
        // ShadowTLS version aliases read in render/validate.
        for key in ["shadow-tls-version", "shadow_tls_version", "version"] {
            let sec = json!({ "type": "shadowtls", "shadowTlsPassword": "sp", key: 2 });
            assert_eq!(shadowtls_params(&sec).0, 2, "{key}");
        }
        let conflict = json!({ "type": "shadowtls", "shadowTlsPassword": "sp",
            "shadowTlsVersion": 3, "shadow_tls_version": 2 });
        assert!(shadowtls_version_alias(&conflict).is_some_and(|r| r.is_err()));
        // Snell psk alias heals into password, never re-keys.
        let mut settings = json!({ "psk": "keep-me-psk", "snellVersion": 5 });
        let mut security = json!({ "type": "none" });
        assert!(ensure_inbound_credentials("snell", &mut settings, &mut security, None));
        assert_eq!(settings["password"], "keep-me-psk");
        let mut settings = json!({ "password": "", "psk": "keep-me-psk" });
        assert!(ensure_inbound_credentials("snell", &mut settings, &mut security, None));
        assert_eq!(settings["password"], "keep-me-psk");
        assert_eq!(snell_psk(&settings), "keep-me-psk");
        // WG PSK alias table includes every spelling.
        for key in WG_PSK_KEYS {
            let settings = json!({ *key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" });
            assert!(wg_fields(&settings).is_ok(), "{key}");
        }
    }

    #[test]
    fn p2_precheck_inbound_vs_forward_and_mux_conflicts() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE node_kernel (id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                kernel_type TEXT NOT NULL, version TEXT NOT NULL DEFAULT 'latest',
                enabled INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, kernel_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, listen TEXT NOT NULL DEFAULT '::',
                port INTEGER NOT NULL, transport TEXT NOT NULL DEFAULT '{}',
                security TEXT NOT NULL DEFAULT '{}', settings TEXT NOT NULL DEFAULT '{}',
                extra TEXT NOT NULL DEFAULT '{}', mux_port INTEGER NOT NULL DEFAULT 0,
                accept_proxy_protocol INTEGER NOT NULL DEFAULT 0,
                relay_whitelist INTEGER NOT NULL DEFAULT 0,
                whitelist_extra TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                rate_up_mbps INTEGER NOT NULL DEFAULT 0,
                rate_down_mbps INTEGER NOT NULL DEFAULT 0,
                outbound_id INTEGER NOT NULL DEFAULT 0,
                split_rules TEXT NOT NULL DEFAULT '[]',
                default_block INTEGER NOT NULL DEFAULT 0,
                outbound_ip_strategy TEXT NOT NULL DEFAULT 'auto',
                inx INTEGER NOT NULL DEFAULT 0,
                source_id INTEGER NOT NULL DEFAULT 0,
                external INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                status INTEGER NOT NULL DEFAULT 1);
             CREATE TABLE forward_port (id INTEGER PRIMARY KEY, forward_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL, port INTEGER NOT NULL);
             CREATE TABLE node_port_mux (id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 0, port INTEGER NOT NULL DEFAULT 443,
                rules TEXT NOT NULL DEFAULT '[]');
             INSERT INTO node VALUES (1, 'node-a');
             INSERT INTO node_kernel VALUES (1, 1, 'xray', '26.11.9', 1);
             INSERT INTO node_inbound (id, kernel_id, node_id, name, protocol, port, transport, security, settings)
                VALUES (1, 1, 1, 'vl', 'vless', 8443, '{\"type\":\"tcp\"}',
                        '{\"type\":\"tls\",\"sni\":\"cdn.example.com\"}', '{\"uuid\":\"11111111-1111-1111-1111-111111111111\"}');
             INSERT INTO forward VALUES (1, 'fwd', 1);
             INSERT INTO forward_port VALUES (1, 1, 1, 8443);
             INSERT INTO node_port_mux VALUES (1, 1, 1, 8443, '[]');",
        )
        .unwrap();
        let (_checked, issues) = precheck_enabled_inbounds(&conn).unwrap();
        let reasons: Vec<&str> = issues.iter().filter_map(|i| i["reason"].as_str()).collect();
        assert!(reasons.iter().any(|r| r.contains("与同节点转发")), "{reasons:?}");
        assert!(reasons.iter().any(|r| r.contains("与同节点端口复用监听端口")), "{reasons:?}");
        assert!(reasons.iter().any(|r| r.contains("端口复用监听端口 8443 与转发")), "{reasons:?}");
    }

    #[test]
    fn residual_alias_string_and_case_forms() {
        // mlkem toggle: VMess/Trojan Reality may store explicit
        // true (subscription + chain already honour it there);
        // a protocol with no Reality form rejects true, keeps
        // an inert false.
        for proto in ["vless", "vmess", "trojan"] {
            assert!(
                validate_inbound_settings(
                    "xray",
                    proto,
                    &json!({ "supportX25519MLKEM768": "true" }),
                    &json!({}),
                )
                .is_ok(),
                "{proto}"
            );
        }
        assert!(validate_inbound_settings(
            "singbox",
            "shadowsocks",
            &json!({ "supportX25519Mlkem768": true }),
            &json!({}),
        )
        .is_err());
        assert!(validate_inbound_settings(
            "singbox",
            "shadowsocks",
            &json!({ "supportX25519Mlkem768": "false" }),
            &json!({}),
        )
        .is_ok());
        // packetEncoding "packet" is the packetaddr spelling
        // share/subscription already accept; render must agree.
        assert_eq!(
            vless_packet_encoding(&json!({ "packetEncoding": "packet" })).unwrap(),
            "packetaddr"
        );
        // ShadowTLS fingerprint snake alias is validated like
        // the canonical/kebab spellings, not silently ignored.
        assert!(validate_inbound_settings(
            "singbox",
            "shadowsocks",
            &json!({ "method": "aes-128-gcm", "password": "pw" }),
            &json!({ "type": "shadowtls", "shadowTlsPassword": "sp",
                     "shadow_tls_fingerprint": "netscape" }),
        )
        .is_err());

        // flow: uppercase + udp443 validates; inbound renders
        // plain vision, client hop keeps udp443.
        assert!(validate_vless_flow("XTLS-RPRX-VISION-UDP443", "TCP", "REALITY").is_ok());
        let flow_settings = json!({ "flow": "XTLS-RPRX-VISION-UDP443" });
        assert_eq!(
            gated_vless_flow(&flow_settings, "tcp", "reality"),
            "xtls-rprx-vision-udp443"
        );
        assert_eq!(
            gated_vless_flow_inbound(&flow_settings, "tcp", "reality"),
            "xtls-rprx-vision"
        );

        // packetEncoding: off/packet-addr spellings, blank alias
        // does not shadow, conflicts error, udp string form
        // forces none, invalid value cannot hide behind udp=false.
        assert_eq!(
            vless_packet_encoding(&json!({ "packetEncoding": "OFF" })).unwrap(),
            "none"
        );
        assert_eq!(
            vless_packet_encoding(&json!({ "packetEncoding": "", "packet_encoding": "packet-addr" }))
                .unwrap(),
            "packetaddr"
        );
        assert!(vless_packet_encoding(
            &json!({ "packetEncoding": "xudp", "packet-encoding": "packetaddr" })
        )
        .is_err());
        assert_eq!(
            vless_packet_encoding(&json!({ "packetEncoding": "xudp", "udp": "false" })).unwrap(),
            "none"
        );
        assert!(vless_packet_encoding(
            &json!({ "packetEncoding": "bogus", "udp": false })
        )
        .is_err());
        // Meaningful alias on a non-VLESS/VMess row is rejected
        // even behind a blank canonical key.
        assert!(validate_inbound_settings(
            "xray",
            "trojan",
            &json!({ "packetEncoding": "", "packet_encoding": "xudp" }),
            &json!({}),
        )
        .is_err());

        // Boolean strings everywhere setting_bool reads.
        for (raw, want) in [
            (json!("true"), true),
            (json!("FALSE"), false),
            (json!("1"), true),
            (json!("0"), false),
            (json!("on"), true),
            (json!("off"), false),
        ] {
            assert_eq!(
                setting_bool(&json!({ "udp": raw }), "udp").unwrap(),
                Some(want)
            );
        }
        assert!(setting_bool(&json!({ "udp": "maybe" }), "udp").is_err());
        assert_eq!(setting_bool(&json!({ "udp": "" }), "udp").unwrap(), None);

        // Numeric strings / integral floats / alias conflicts.
        assert_eq!(
            setting_i64(&json!({ "alterId": "64", "aid": 64.0 }), &["alterId", "aid"]).unwrap(),
            Some(64)
        );
        assert!(setting_i64(
            &json!({ "alterId": 0, "aid": 64 }),
            &["alterId", "aid"]
        )
        .is_err());
        assert_eq!(
            bandwidth_mbps(&json!({ "up": "512 Kbps" }), &["up"], "up").unwrap(),
            Some(1)
        );
        assert!(bandwidth_mbps(
            &json!({ "up": 100, "upMbps": "200 Mbps" }),
            &["up", "upMbps"],
            "up"
        )
        .is_err());
        assert_eq!(
            setting_duration_secs(
                &json!({ "hopInterval": "1m30s" }),
                &["hopInterval"],
                "hop",
                1..=3600
            )
            .unwrap(),
            Some(90)
        );
        assert_eq!(
            setting_duration_secs(
                &json!({ "hopInterval": "500ms" }),
                &["hopInterval"],
                "hop",
                1..=3600
            )
            .unwrap(),
            Some(1)
        );
        assert!(setting_duration_secs(
            &json!({ "hopInterval": 30, "hop_interval": "1m" }),
            &["hopInterval", "hop_interval"],
            "hop",
            1..=3600
        )
        .is_err());

        // certFingerprint: base64 pin (sing-box spelling) and a
        // hex alias naming the same pin agree; a different pin
        // conflicts; garbage errors.
        let pin_hex = "ab".repeat(32);
        let pin_b64 = B64_STANDARD.encode([0xabu8; 32]);
        assert!(validate_cert_fingerprint_fields(&json!({
            "certFingerprint": pin_b64, "pinSHA256": pin_hex
        }))
        .is_ok());
        assert!(validate_cert_fingerprint_fields(&json!({
            "certFingerprint": "cd".repeat(32), "pcs": pin_hex
        }))
        .is_err());
        assert!(validate_cert_fingerprint_fields(&json!({
            "certFingerprint": "not-a-pin"
        }))
        .is_err());

        // SNI aliases / serverNames string form / conflicts.
        assert_eq!(
            resolve_sni(&json!({ "tlsHost": "cdn.example.com" })),
            "cdn.example.com"
        );
        assert_eq!(
            resolve_sni(&json!({ "serverNames": "a.example.com,b.example.com" })),
            "a.example.com"
        );
        assert!(validate_sni_fields(
            &json!({ "sni": "a.example.com", "serverName": "b.example.com" }),
            ""
        )
        .is_err());
        assert!(validate_sni_fields(
            &json!({ "sni": "A.Example.COM.", "tlsHost": "a.example.com" }),
            ""
        )
        .is_ok());
        assert!(validate_sni_fields(
            &json!({ "serverNames": ["https://a.example.com"] }),
            ""
        )
        .is_err());
        assert!(validate_alpn_fields(&json!({ "alpn": "h2,http/1.1" }), "vless", "").is_ok());
        assert!(validate_alpn_fields(&json!({ "alpn": "h2" }), "tuic", "").is_err());

        // insecure string form + alias conflict; cert-mode alias.
        assert!(validate_insecure_fields(&json!({ "insecure": "true" }), "").is_ok());
        assert!(validate_insecure_fields(
            &json!({ "insecure": false, "allowInsecure": true }),
            ""
        )
        .is_err());
        assert_eq!(
            cert_mode_of(&json!({ "cert-mode": "ACME" }), "").unwrap(),
            "acme"
        );
        assert!(cert_mode_of(
            &json!({ "certMode": "self", "cert-mode": "acme" }),
            ""
        )
        .is_err());

        // ShadowTLS password aliases: conflict/non-string error,
        // alias-only heals to canonical, version V2 + handshake
        // aliases read.
        assert!(shadowtls_password(&json!({
            "shadowTlsPassword": "a", "password": "b"
        }))
        .is_err());
        assert!(shadowtls_password(&json!({ "shadowTlsPassword": 42 })).is_err());
        let mut settings = json!({ "method": "aes-128-gcm", "password": "pw" });
        let mut security = json!({
            "type": "shadowtls", "shadow-tls-password": "st-pw",
            "shadowTlsVersion": "V2",
            "shadow-tls-handshake-host": "www.example.com",
            "shadow_tls_handshake_port": "8443"
        });
        assert!(validate_shadowtls_fields(&security, "shadowtls", "").is_ok());
        assert_eq!(shadowtls_params(&security), (2, "www.example.com".into(), 8443));
        ensure_inbound_credentials("shadowsocks", &mut settings, &mut security, None);
        assert_eq!(security["shadowTlsPassword"], "st-pw");

        // Non-string credentials are never overwritten by ensure.
        let mut settings = json!({ "uuid": 42 });
        let mut security = json!({ "type": "none" });
        ensure_inbound_credentials("vless", &mut settings, &mut security, None);
        assert_eq!(settings["uuid"], 42);
        assert!(validate_inbound_settings("xray", "vless", &settings, &json!({})).is_err());
        let mut settings = json!({ "password": 123456 });
        ensure_inbound_credentials("trojan", &mut settings, &mut security, None);
        assert_eq!(settings["password"], 123456);

        // Gecko type-specific passwords.
        let obfs = hy2_obfs(&json!({
            "geckoPassword": "op", "geckoMinPacketSize": "600"
        }))
        .unwrap()
        .unwrap();
        assert_eq!(obfs["type"], "gecko");
        assert_eq!(obfs["min_packet_size"], 600);
        assert!(hy2_obfs(&json!({
            "obfsType": "salamander", "geckoPassword": "op"
        }))
        .is_err());
        assert!(hy2_obfs(&json!({
            "geckoPassword": "op", "salamanderPassword": "op"
        }))
        .is_err());

        // AnyTLS idle duration aliases + padding alias conflict.
        assert!(validate_inbound_settings(
            "singbox",
            "anytls",
            &json!({ "idle_session_timeout": "2m", "min-idle-session": "2" }),
            &json!({}),
        )
        .is_ok());
        assert!(anytls_padding_scheme(&json!({
            "paddingScheme": ["stop=0"], "padding_scheme": ["stop=1", "0=30-30"]
        }))
        .is_err());

        // WireGuard private-key alias heals; conflict errors.
        let wg_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let mut settings = json!({ "private-key": wg_key });
        let mut security = json!({ "type": "none" });
        ensure_inbound_credentials("wireguard", &mut settings, &mut security, None);
        assert_eq!(settings["privateKey"], wg_key);
        assert!(validate_wireguard_settings(&json!({
            "privateKey": wg_key,
            "private-key": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="
        }))
        .is_err());

        // Reality shortIds string form + private alias conflict.
        assert!(validate_reality_fields(
            &json!({ "shortIds": "abcd,1234" }),
            ""
        )
        .is_ok());
        assert!(validate_reality_fields(
            &json!({
                "realityPrivateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
                "privateKey": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"
            }),
            ""
        )
        .is_err());
    }

    #[test]
    fn stock_alias_rows_validate_per_protocol() {
        // One stored row per protocol in alias / numeric-string /
        // boolean-string / uppercase-enum form: save validation
        // must accept every form the render/subscription layers
        // already read (往返), not just the canonical form.
        let uuid = "11111111-1111-1111-1111-111111111111";
        let wg_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let cases: Vec<(&str, &str, Value, Value, Value)> = vec![
            ("xray", "vless",
             json!({ "type": "TCP" }),
             json!({ "type": "REALITY", "tlsHost": "www.example.com",
                     "serverNames": "www.example.com,cdn.example.com",
                     "shortIds": "abcd" }),
             json!({ "uuid": uuid, "flow": "XTLS-RPRX-VISION-UDP443",
                     "packet-encoding": "packet-addr",
                     "supportX25519MLKEM768": "false", "udp": "true" })),
            ("xray", "vmess",
             json!({ "type": "WS", "path": "/ws" }),
             json!({ "type": "TLS", "cert-mode": "self",
                     "servername": "cdn.example.com", "alpn": "h2" }),
             json!({ "uuid": uuid, "aid": "0", "cipher": "AES-128-GCM",
                     "global_padding": "true", "packet_encoding": "off" })),
            ("xray", "trojan",
             json!({ "type": "tcp" }),
             json!({ "type": "reality", "sni": "www.example.com" }),
             json!({ "password": "pw", "support-x25519mlkem768": true })),
            ("singbox", "shadowsocks",
             json!({ "type": "tcp" }),
             json!({ "type": "shadowtls", "shadow-tls-password": "st-pw",
                     "shadowTlsVersion": "V2",
                     "shadow-tls-handshake-host": "www.example.com" }),
             json!({ "method": "AES-128-GCM", "password": "pw", "udp": "false" })),
            ("singbox", "hysteria2",
             json!({ "type": "quic" }),
             json!({ "type": "tls", "certMode": "self", "sni": "cdn.example.com" }),
             json!({ "password": "pw", "geckoPassword": "op",
                     "gecko_min_packet_size": "600",
                     "obfs-max-packet-size": 1100,
                     "up": "512 Kbps", "downMbps": "100 Mbps",
                     "portHopping": "20000-30000", "hop_interval": "30s",
                     "ignore_client_bandwidth": "false" })),
            ("singbox", "tuic",
             json!({ "type": "quic" }),
             json!({ "type": "tls", "certMode": "self", "sni": "cdn.example.com" }),
             json!({ "uuid": uuid, "password": "pw",
                     "congestion-controller": "CUBIC",
                     "udp_relay_mode": "QUIC", "heartbeat-interval": "1m",
                     "zero_rtt": "true", "disable-sni": "false" })),
            ("singbox", "anytls",
             json!({ "type": "tcp" }),
             json!({ "type": "tls", "certMode": "self", "sni": "cdn.example.com" }),
             json!({ "password": "pw", "idle_session_timeout": "2m",
                     "min-idle-session": "2" })),
            ("singbox", "naive",
             json!({ "type": "tcp" }),
             json!({ "type": "tls", "certMode": "self", "sni": "cdn.example.com",
                     "certMode": "file",
                     "certFile": "/etc/ssl/cert.pem",
                     "keyFile": "/etc/ssl/key.pem" }),
             json!({ "quic": "true", "quic_congestion_control": "BBR",
                     "extra-headers": { "X-Test": "1" },
                     "insecure_concurrency": "4" })),
            ("snell", "snell",
             json!({ "type": "tcp" }),
             json!({ "type": "none" }),
             json!({ "psk": "psk-psk-psk-psk", "snellVersion": "v6",
                     "snell-mode": "UNSHAPED" })),
            ("mieru", "mieru",
             json!({ "type": "tcp" }),
             json!({ "type": "none" }),
             json!({ "password": "pw", "mtu": "1400",
                     "multiplexing": "multiplexing_high",
                     "handshake-mode": "handshake_no_wait" })),
            ("singbox", "wireguard",
             json!({ "type": "udp" }),
             json!({ "type": "none" }),
             json!({ "private-key": wg_key, "mtu": "1280",
                     "persistent-keepalive": "25",
                     "allowed_ips": "0.0.0.0/0" })),
            ("xray", "socks",
             json!({ "type": "tcp" }),
             json!({ "type": "none" }),
             json!({ "username": "u", "password": "pw", "udp": "false" })),
            ("xray", "http",
             json!({ "type": "tcp" }),
             json!({ "type": "none" }),
             json!({ "username": "u", "password": "pw" })),
        ];
        for (kernel, proto, transport, security, settings) in cases {
            let result = validate_inbound_combo_pub(
                kernel,
                &proto.to_ascii_uppercase(),
                &transport,
                &security,
                &settings,
                &json!({}),
            );
            assert!(result.is_ok(), "{kernel}/{proto}: {:?}", result.err());
        }

        // Xray Reality render: stored serverNames unioned with
        // the client SNI, inbound flow collapsed from udp443.
        let mut ib = sample_inbound(9, "vless");
        ib.transport = json!({ "type": "tcp" });
        ib.security = json!({
            "type": "reality", "sni": "www.example.com",
            "serverNames": "cdn.example.com",
            "realityPrivateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "shortIds": "abcd"
        });
        ib.settings = json!({ "uuid": uuid, "flow": "xtls-rprx-vision-udp443" });
        let clients: HashMap<i64, Vec<ClientCred>> =
            HashMap::from([(9, vec![admin_cred()])]);
        let (files, _, _) = render_xray(&[&ib], &clients, &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let reality = &cfg["inbounds"][0]["streamSettings"]["realitySettings"];
        let names: Vec<&str> = reality["serverNames"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(names.contains(&"www.example.com"), "{names:?}");
        assert!(names.contains(&"cdn.example.com"), "{names:?}");
        assert_eq!(
            cfg["inbounds"][0]["settings"]["users"][0]["flow"],
            "xtls-rprx-vision"
        );
    }

    #[test]
    fn collecting_validators_report_all_errors() {
        // Hysteria2: obfs + up + down + bbr + hopInterval all bad.
        let issues = validate_inbound_settings_collect(
            "singbox",
            "hysteria2",
            &json!({
                "password": "pw", "obfsType": "bogus", "obfsPassword": "x",
                "up": "bogus", "down": -5, "bbrProfile": "turbo",
                "hopInterval": 30, "ignoreClientBandwidth": "maybe"
            }),
            &json!({}),
        );
        assert!(issues.len() >= 5, "{issues:#?}");
        // Mieru: multiplexing + handshake + mtu + portRange +
        // dnsStrategy + listen + trafficPattern all bad.
        let issues = validate_inbound_settings_collect(
            "mieru",
            "mieru",
            &json!({
                "mieruMultiplexing": "bogus", "mieruHandshakeMode": "bogus",
                "mtu": 100, "portRange": "bogus", "dnsStrategy": "bogus",
                "listen": "example.com", "trafficPattern": "!!!"
            }),
            &json!({}),
        );
        assert!(issues.len() >= 6, "{issues:#?}");
        // Naive: congestion + extraHeaders + insecureConcurrency.
        let issues = validate_inbound_settings_collect(
            "singbox",
            "naive",
            &json!({
                "congestionControl": "bogus",
                "extraHeaders": { "Bad Header": "x" },
                "insecureConcurrency": 999
            }),
            &json!({}),
        );
        assert!(issues.len() >= 3, "{issues:#?}");
        // AnyTLS: padding + both idle durations + minIdleSession.
        let issues = validate_inbound_settings_collect(
            "singbox",
            "anytls",
            &json!({
                "password": "pw", "paddingScheme": ["bogus"],
                "idleSessionCheckInterval": 1, "idleSessionTimeout": 1,
                "minIdleSession": 99
            }),
            &json!({}),
        );
        assert!(issues.len() >= 4, "{issues:#?}");
        // WireGuard: address + allowedIps + mtu + key + reserved
        // + keepalive + dns + peerPort + peerAddress.
        let issues = validate_wireguard_settings_collect(&json!({
            "address": "bogus", "allowedIps": "bogus", "mtu": 100,
            "privateKey": "bogus", "reserved": [1, 2],
            "persistentKeepalive": 9999, "dns": "bogus",
            "peerPort": 70000, "peerAddress": "bogus"
        }));
        assert!(issues.len() >= 8, "{issues:#?}");
        // Advanced extra: two protected paths + two mistyped
        // known objects in one pass.
        let issues = validate_advanced_extra_collect(&json!({
            "port": 1, "listen": "0.0.0.0", "tls": "x", "transport": []
        }));
        assert!(issues.len() >= 4, "{issues:#?}");
        // Split rules: every bad rule indexed, good rules kept.
        let (rules, errors) = parse_split_rules_collect(
            7,
            &json!([
                { "action": "bogus", "domains": ["a.example.com"] },
                { "action": "proxy", "domains": ["b.example.com"] },
                { "action": "block" },
                { "action": "block", "domains": ["c.example.com"] },
                "nope"
            ]),
        );
        assert_eq!(rules.len(), 1);
        assert!(errors.len() >= 4, "{errors:#?}");
        assert!(errors.iter().any(|e| e.contains("第 1 条")), "{errors:#?}");
        assert!(errors.iter().any(|e| e.contains("第 5 条")), "{errors:#?}");
        // Non-string transport/security `type` fields do not
        // stop the rest of the combo collection.
        let mut ib = sample_inbound(9, "hysteria2");
        ib.transport = json!({ "type": 123 });
        ib.security = json!({ "type": 456 });
        ib.settings = json!({ "password": "pw", "bbrProfile": "turbo" });
        let issues = combo_collect_issues("singbox", &ib);
        assert!(
            issues.iter().any(|r| r.contains("transport.type")),
            "{issues:#?}"
        );
        assert!(
            issues.iter().any(|r| r.contains("security.type")),
            "{issues:#?}"
        );
        assert!(
            issues.iter().any(|r| r.contains("bbrProfile")),
            "{issues:#?}"
        );
    }

    #[test]
    fn p2_settings_collect_bare_flag_dual_stack_traffic_alias() {
        // Snell: version/obfs/host/dns-preference/mode problems
        // all report in one pass, not only the first.
        let issues = validate_inbound_settings_collect(
            "snell",
            "snell",
            &json!({
                "snellVersion": 6, "obfs": "http", "obfsHost": "bad_host",
                "ipv6": true, "password": "short", "snellMode": "bogus"
            }),
            &json!({}),
        );
        assert!(issues.len() >= 5, "{issues:#?}");
        // Trojan residue: packetEncoding + udpOverTcp + bad
        // fallbacks + backendPort together.
        let issues = validate_inbound_settings_collect(
            "xray",
            "trojan",
            &json!({
                "password": "pw", "packetEncoding": "bogus",
                "udpOverTcp": true, "backendPort": 8443,
                "fallbacks": [{ "dest": "169.254.169.254:80" }]
            }),
            &json!({}),
        );
        assert!(issues.len() >= 4, "{issues:#?}");
        // VMess alterId + cipher + flags together.
        let issues = validate_inbound_settings_collect(
            "xray",
            "vmess",
            &json!({
                "alterId": 70000, "cipher": "bogus",
                "globalPadding": "maybe"
            }),
            &json!({}),
        );
        assert!(issues.len() >= 3, "{issues:#?}");

        // Bare vlessEncryption flag: stock row errors at combo
        // validation (save/render/precheck), string form too;
        // flag + decryption is redundant-but-kept; false +
        // stored halves contradicts.
        let combo = |settings: Value| {
            validate_inbound_combo_pub(
                "xray",
                "vless",
                &json!({ "type": "tcp" }),
                &json!({ "type": "none" }),
                &settings,
                &json!({}),
            )
        };
        let e = combo(json!({ "vlessEncryption": true })).unwrap_err();
        assert!(e.contains("裸标志"), "{e}");
        assert!(combo(json!({ "vlessEncryption": "true" })).is_err());
        assert!(combo(json!({ "vlessEncryption": "maybe" })).is_err());
        let mlkem = "mlkem768x25519plus.native.600s.abc";
        assert!(combo(json!({
            "vlessEncryption": true, "decryption": mlkem
        }))
        .is_ok());
        assert!(combo(json!({
            "vlessEncryption": false, "decryption": mlkem
        }))
        .is_err());
        assert!(combo(json!({ "vlessEncryption": false })).is_ok());
        // Chain target with only the bare flag refuses plaintext.
        let mut t = sample_target(2, "vless", 1);
        t.settings = json!({ "uuid": "u", "vlessEncryption": true });
        let chain = ChainCtx::from_targets(vec![t.clone()], admin_cred());
        let e = expect_err(chain_vless_encryption(1, &t, "xray"));
        assert!(e.contains("裸标志"), "{e}");
        let _ = chain;

        // Mieru dual_stack / dual-stack spellings render, agree
        // with dnsStrategy after canonicalisation, and conflict
        // when genuinely different.
        assert_eq!(
            mieru_dns_strategy(&json!({ "dual_stack": "PREFER_IPv4" })).unwrap(),
            Some("PREFER_IPv4")
        );
        assert_eq!(
            mieru_dns_strategy(&json!({ "dual-stack": "prefer-ipv6" })).unwrap(),
            Some("PREFER_IPv6")
        );
        assert_eq!(
            mieru_dns_strategy(&json!({
                "dnsStrategy": "prefer_ipv4", "dual_stack": "PREFER_IPv4"
            }))
            .unwrap(),
            Some("PREFER_IPv4")
        );
        assert!(mieru_dns_strategy(&json!({
            "dnsStrategy": "PREFER_IPv4", "dual_stack": "ONLY_IPv6"
        }))
        .is_err());
        assert!(mieru_dns_strategy(&json!({ "dual_stack": "bogus" })).is_err());
        // Non-Mieru dual_stack residue collects too.
        let issues = validate_inbound_settings_collect(
            "xray",
            "vless",
            &json!({ "dual_stack": "PREFER_IPv4" }),
            &json!({}),
        );
        assert!(
            issues.iter().any(|e| e.contains("dualStack")),
            "{issues:#?}"
        );

        // trafficPattern object-internal alias conflict errors;
        // agreeing spellings and a null spelling are fine.
        assert!(mieru_traffic_pattern(&json!({
            "trafficPattern": { "unlockAll": true, "unlock_all": false }
        }))
        .is_err());
        assert!(mieru_traffic_pattern(&json!({
            "trafficPattern": {
                "tcpFragment": { "maxSleepMs": 10, "max_sleep_ms": 20 }
            }
        }))
        .is_err());
        assert!(mieru_traffic_pattern(&json!({
            "trafficPattern": { "unlockAll": true, "unlock_all": true }
        }))
        .unwrap()
        .is_some());
        assert!(mieru_traffic_pattern(&json!({
            "trafficPattern": { "unlockAll": true, "unlock_all": null }
        }))
        .unwrap()
        .is_some());
    }

    #[test]
    fn alias_object_forms_and_empty_shadowing() {
        // smux object form is recognized by the backend.
        let settings = json!({
            "method": "aes-256-gcm", "password": "pw",
            "smux": { "enabled": true, "protocol": "yamux", "padding": false,
                      "brutal_opts": { "enabled": true, "up": 10 } }
        });
        assert_eq!(multiplex_enabled(&settings).unwrap(), Some(true));
        let opts = multiplex_opts(&settings).unwrap();
        assert_eq!(opts.protocol.as_deref(), Some("yamux"));
        assert_eq!(opts.padding, Some(false));
        assert_eq!(opts.brutal_up_mbps, Some(10));
        assert!(validate_inbound_settings(
            "singbox", "shadowsocks", &settings, &json!({})
        )
        .is_ok());
        // Empty multiplexOpts / extraHeaders / trafficPattern
        // spellings shadow nothing; differing spellings conflict.
        let settings = json!({
            "multiplex": true, "multiplexOpts": {},
            "multiplex_opts": { "protocol": "h2mux" }
        });
        assert_eq!(
            multiplex_opts(&settings).unwrap().protocol.as_deref(),
            Some("h2mux")
        );
        assert!(multiplex_opts(&json!({
            "multiplexOpts": { "protocol": "smux" },
            "multiplex_opts": { "protocol": "yamux" }
        }))
        .is_err());
        assert!(multiplex_enabled(&json!({
            "multiplex": true, "smux": { "enabled": false }
        }))
        .is_err());
        let headers = naive_extra_headers(&json!({
            "extraHeaders": {}, "extra_headers": { "X-Test": "1" }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(headers["X-Test"], "1");
        assert!(naive_extra_headers(&json!({
            "extraHeaders": { "X-Test": "1" },
            "extra-headers": { "X-Test": "2" }
        }))
        .is_err());
        assert!(mieru_traffic_pattern(&json!({
            "trafficPattern": "", "traffic_pattern": { "seed": 7 }
        }))
        .unwrap()
        .is_some());
        assert!(mieru_traffic_pattern(&json!({
            "trafficPattern": { "seed": 7 },
            "traffic_pattern": { "seed": 8 }
        }))
        .is_err());
        // brutal spellings inside multiplexOpts conflict too.
        assert!(multiplex_opts(&json!({
            "multiplexOpts": {
                "brutal": { "upMbps": 10 },
                "brutal_opts": { "upMbps": 20 }
            }
        }))
        .is_err());
    }

    #[test]
    fn chain_wrapper_and_reality_targets_rejected() {
        for (proto, security, settings, needle) in [
            (
                "trojan",
                json!({ "type": "tls", "certMode": "self", "sni": "a.example.com",
                        "restls": { "password": "x" } }),
                json!({}),
                "restls",
            ),
            (
                "trojan",
                json!({ "type": "tls", "certMode": "self", "sni": "a.example.com",
                        "jls": { "username": "u", "password": "x" } }),
                json!({}),
                "jls",
            ),
            (
                "vless",
                json!({ "type": "tls", "certMode": "self", "sni": "a.example.com",
                        "ech": { "enabled": true, "config": "abc" } }),
                json!({}),
                "ECH",
            ),
            (
                "trojan",
                json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" }),
                json!({ "ssOpts": { "enabled": true, "method": "aes-128-gcm", "password": "x" } }),
                "ss-opts",
            ),
            (
                "hysteria2",
                json!({ "type": "reality", "sni": "a.example.com" }),
                json!({}),
                "Reality",
            ),
            (
                "tuic",
                json!({ "type": "reality", "sni": "a.example.com" }),
                json!({}),
                "Reality",
            ),
            (
                "naive",
                json!({ "type": "reality", "sni": "a.example.com" }),
                json!({}),
                "Reality",
            ),
        ] {
            let mut t = sample_target(2, proto, 1);
            t.security = security;
            t.settings = settings;
            let chain = ChainCtx::from_targets(vec![t], admin_cred());
            let e = expect_err(validate_chain_target(&chain, 1, "singbox", 2));
            assert!(e.contains(needle), "{proto}: {e}");
        }
        // Chained Hysteria2 outbound must NOT emit inbound-only ignore_client_bandwidth.
        let mut t = sample_target(2, "hysteria2", 1);
        t.security = json!({ "type": "tls", "sni": "a.example.com", "certMode": "self" });
        t.settings = json!({ "password": "pw", "ignoreClientBandwidth": true });
        let chain = ChainCtx::from_targets(vec![t.clone()], admin_cred());
        let obs = singbox_chain_outbounds(&chain, 1, 1, &t).unwrap();
        assert!(obs[0].get("ignore_client_bandwidth").is_none());
    }

    #[test]
    fn acme_provider_completeness_no_silent_downgrade() {
        for (security, needle) in [
            (
                json!({ "type": "tls", "sni": "a.example.com", "certMode": "acme",
                        "acmeDns": "cloudflare" }),
                "cloudflare",
            ),
            (
                json!({ "type": "tls", "sni": "a.example.com", "certMode": "acme",
                        "acmeDns": "alidns", "acmeDnsKey": "id" }),
                "alidns",
            ),
            (
                json!({ "type": "tls", "sni": "a.example.com", "certMode": "acme",
                        "acmeDnsKey": "orphan-key" }),
                "未选择 DNS 服务商",
            ),
            (
                json!({ "type": "tls", "sni": "a.example.com", "certMode": "acme",
                        "acmeDns": "route53", "acmeDnsKey": "k" }),
                "不受支持",
            ),
        ] {
            let e = validate_inbound_combo_pub(
                "singbox",
                "trojan",
                &json!({ "type": "tcp" }),
                &security,
                &json!({ "password": "pw" }),
                &json!({}),
            )
            .unwrap_err();
            assert!(e.contains(needle), "{e}");
        }
        // Complete cloudflare and plain HTTP forms pass.
        for security in [
            json!({ "type": "tls", "sni": "a.example.com", "certMode": "acme",
                    "acmeDns": "cloudflare", "acmeDnsKey": "token" }),
            json!({ "type": "tls", "sni": "a.example.com", "certMode": "acme" }),
        ] {
            assert!(validate_inbound_combo_pub(
                "singbox",
                "trojan",
                &json!({ "type": "tcp" }),
                &security,
                &json!({ "password": "pw" }),
                &json!({}),
            )
            .is_ok());
        }
    }

    #[test]
    fn stats_port_tcp_enabled_only_and_bad_json() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_inbound (id INTEGER, node_id INTEGER, protocol TEXT, port INTEGER, mux_port INTEGER, transport TEXT, settings TEXT, extra TEXT, enabled INTEGER, source_id INTEGER, external INTEGER);
             CREATE TABLE forward (id INTEGER, status INTEGER);
             CREATE TABLE forward_port (node_id INTEGER, port INTEGER, forward_id INTEGER);
             CREATE TABLE node_port_mux (node_id INTEGER, port INTEGER, enabled INTEGER);
             INSERT INTO node_inbound VALUES
               (1, 1, 'vless', 29100, 0, '{}', '{}', '{}', 1, 0, 0),
               (2, 1, 'vless', 29102, 0, '{}', '{}', '{}', 0, 0, 0),
               (3, 1, 'hysteria2', 29104, 0, '{}', '{\"portHopping\":\"29104-29120\"}', '{}', 1, 0, 0);
             INSERT INTO forward VALUES (1, 0), (2, 1);
             INSERT INTO forward_port VALUES (1, 29106, 1), (1, 29101, 2);
             INSERT INTO node_port_mux VALUES (1, 29108, 0);",
        )
        .unwrap();
        // xray even: 29100 enabled TCP; 29102 disabled inbound,
        // 29104+ UDP hop, 29106 disabled forward, 29108 disabled
        // mux — none block, so 29102 is free.
        assert_eq!(allocate_stats_port(&conn, 1, "xray").unwrap(), 29102);
        // singbox odd: 29101 enabled forward blocks, 29103 free.
        assert_eq!(allocate_stats_port(&conn, 1, "singbox").unwrap(), 29103);
        // Malformed stored JSON propagates instead of allocating
        // against an unknown layout.
        conn.execute(
            "UPDATE node_inbound SET settings = 'not-json' WHERE id = 1",
            [],
        )
        .unwrap();
        let e = allocate_stats_port(&conn, 1, "xray").unwrap_err().to_string();
        assert!(e.contains("settings"), "{e}");
    }

    #[test]
    fn precheck_stock_classification_and_coverage() {
        // mux negative: no port issue. eff_port invalid:
        // sync-block. Snell behind mux: hostname listen ignored.
        // Negative rate + hostname listen + whitelist index +
        // extra nested unknown (empty dead UUID is not reported).
        let mut ib = sample_inbound(1, "vless");
        ib.port = 10001;
        ib.mux_port = -5;
        ib.listen = "example.com".into();
        ib.rate_up_mbps = -1;
        ib.whitelist_extra = "bogus,also-bogus,0.0.0.0/0".into();
        ib.settings = json!({});
        ib.extra = json!({ "tls": { "bogus": 1 }, "multiplex": { "padding": "yes" } });
        let issues = precheck_stock_issues("singbox", &ib);
        let has = |needle: &str, cat: &str| {
            issues
                .iter()
                .any(|(r, c)| r.contains(needle) && *c == cat)
        };
        assert!(!issues.iter().any(|(r, _)| r.contains("mux 端口")), "{issues:#?}");
        assert!(has("listen", "start-failure"), "{issues:#?}");
        assert!(has("上行限速", "sync-block"), "{issues:#?}");
        assert!(has("第 1 条白名单", "sync-block"), "{issues:#?}");
        assert!(has("第 2 条白名单", "sync-block"), "{issues:#?}");
        assert!(has("第 3 条白名单", "sync-block"), "{issues:#?}");
        assert!(has("tls.bogus", "start-failure"), "{issues:#?}");
        assert!(has("multiplex.padding 类型不合法", "start-failure"), "{issues:#?}");
        // Empty settings UUID is a dead field, not a heal event.
        assert!(!issues.iter().any(|(r, _)| r.contains("UUID为空")), "{issues:#?}");

        let mut snell = sample_inbound(2, "snell");
        snell.port = 10002;
        snell.mux_port = 20002;
        snell.listen = "example.com".into();
        snell.settings = json!({ "password": "psk-psk", "snellVersion": 5 });
        let issues = precheck_stock_issues("snell", &snell);
        assert!(
            !issues.iter().any(|(r, _)| r.contains("listen")),
            "{issues:#?}"
        );
        snell.mux_port = 70000;
        let issues = precheck_stock_issues("snell", &snell);
        assert!(
            issues
                .iter()
                .any(|(r, c)| r.contains("端口不合法: 70000") && *c == "sync-block"),
            "{issues:#?}"
        );
        // Kernel version gates: anytls on sing-box 1.11, xray old.
        let mut anytls = sample_inbound(3, "anytls");
        anytls.settings = json!({ "password": "pw" });
        assert!(kernel_version_issues("singbox", "1.11.0", &anytls)
            .iter()
            .any(|r| r.contains("AnyTLS 入站需要 sing-box >= 1.12")));
        assert!(kernel_version_issues("xray", "25.1.1", &anytls)
            .iter()
            .any(|r| r.contains("Xray >= 26.5.9")));
        assert!(kernel_version_issues("xray", "26.11.9", &anytls).is_empty());
    }

    #[test]
    fn p2_encryption_only_and_relay_whitelist_precheck() {
        // Encryption-only: save validation and the collecting
        // precheck both name it; decryption-only and the pair pass.
        let mlkem = "mlkem768x25519plus.native.600s.abc";
        let combo = |settings: Value| {
            validate_inbound_combo_pub(
                "xray", "vless", &json!({"type":"tcp"}),
                &json!({"type":"tls","certMode":"self","sni":"a.example.com"}), &settings, &json!({}),
            )
        };
        assert!(combo(json!({ "encryption": mlkem })).unwrap_err().contains("encryption"));
        assert!(combo(json!({ "decryption": mlkem })).is_ok());
        assert!(combo(json!({ "encryption": mlkem, "decryption": mlkem })).is_ok());
        let mut ib = sample_inbound(9, "vless");
        ib.settings = json!({ "encryption": mlkem });
        ib.security = json!({ "type": "tls", "certMode": "self", "sni": "a.example.com" });
        let issues = combo_collect_issues("xray", &ib);
        assert!(
            issues.iter().any(|r| r.contains("只配置了客户端 encryption")),
            "{issues:#?}"
        );
        // Relay whitelist precheck: bad whitelist_extra is named
        // once by the stock check (indexed), not again here;
        // relay on with no enabled relay and no extra named too.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, server_ip TEXT,
               server_ip_v4 TEXT, server_ip_v6 TEXT);
             CREATE TABLE forward (id INTEGER PRIMARY KEY, status INTEGER);
             CREATE TABLE forward_port (forward_id INTEGER, node_id INTEGER,
               port INTEGER, hop_index INTEGER);
             CREATE TABLE node_inbound_relay (id INTEGER PRIMARY KEY,
               inbound_id INTEGER, forward_id INTEGER);",
        )
        .unwrap();
        let mut ib = sample_inbound(5, "vless");
        ib.whitelist_extra = "0.0.0.0/0".into();
        assert!(precheck_relay_whitelist_issue(&conn, &ib).is_none());
        let stock = precheck_stock_issues("xray", &ib);
        assert_eq!(
            stock.iter().filter(|(r, _)| r.contains("白名单")).count(),
            1,
            "{stock:#?}"
        );
        ib.whitelist_extra = "not-an-ip".into();
        assert!(precheck_relay_whitelist_issue(&conn, &ib).is_none());
        assert_eq!(
            precheck_stock_issues("xray", &ib)
                .iter()
                .filter(|(r, _)| r.contains("白名单"))
                .count(),
            1
        );
        ib.whitelist_extra = String::new();
        assert!(precheck_relay_whitelist_issue(&conn, &ib).is_none());
        ib.relay_whitelist = true;
        let issue = precheck_relay_whitelist_issue(&conn, &ib).unwrap();
        assert!(issue.contains("没有启用的中转转发"), "{issue}");
        ib.whitelist_extra = "203.0.113.9".into();
        assert!(precheck_relay_whitelist_issue(&conn, &ib).is_none());
        // Gecko canonical type wins over stale legacy in render too.
        let obfs = hy2_obfs(&json!({
            "obfsType": "gecko", "obfs": "salamander", "obfsPassword": "op",
            "min-packet-size": 600
        })).unwrap().unwrap();
        assert_eq!(obfs["type"], "gecko");
        assert_eq!(obfs["min_packet_size"], 600);
    }

    #[tokio::test]
    async fn p2_await_sync_deadline_detaches_not_aborts() {
        // Fast handles report their real result.
        let fast = vec![tokio::spawn(async { true }), tokio::spawn(async { false })];
        assert!(!await_sync_handles(fast, Duration::from_secs(5)).await);
        // A handle past the deadline reports incomplete but is
        // detached, not aborted: its work still completes.
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let slow = vec![tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(());
            true
        })];
        assert!(!await_sync_handles(slow, Duration::from_millis(20)).await);
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("detached sync task must keep running")
            .unwrap();
        assert!(SYNC_ALL_DEADLINE < Duration::from_secs(300));
    }

    #[test]
    fn self_signed_tls_cert_auto_generates_pins_and_renders_both_kernels() {
        let mut settings = json!({ "password": "pw" });
        let mut security = json!({
            "type": "tls",
            "certMode": "self",
            "sni": "self.example.com"
        });
        ensure_inbound_credentials("anytls", &mut settings, &mut security, None);
        let cert_pem = security["selfCertPem"].as_str().unwrap().to_string();
        let key_pem = security["selfKeyPem"].as_str().unwrap().to_string();
        let fp = security["certFingerprint"].as_str().unwrap().to_string();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        assert_eq!(fp.len(), 64);
        assert_eq!(fp, security["selfCertSha256"].as_str().unwrap());

        // Re-saving from frontend (which never receives selfCertPem/selfKeyPem)
        // preserves the existing cert and fingerprint via `existing_security`.
        let prev_security = security.clone();
        let mut resaved_security = json!({
            "type": "tls",
            "certMode": "self",
            "sni": "self.example.com"
        });
        ensure_inbound_credentials("anytls", &mut settings, &mut resaved_security, Some(&prev_security));
        assert_eq!(resaved_security["certFingerprint"].as_str().unwrap(), fp);
        assert_eq!(resaved_security["selfCertPem"].as_str().unwrap(), cert_pem);
        assert_eq!(resaved_security["selfKeyPem"].as_str().unwrap(), key_pem);

        // sing-box render emits self-cert/self-key files and wires certificate_path/key_path.
        let mut ib_sb = sample_inbound(11, "anytls");
        ib_sb.settings = settings.clone();
        ib_sb.security = security.clone();
        let (sb_files, _, _) = render_singbox(&[&ib_sb], &HashMap::new(), &empty_chain()).unwrap();
        assert!(sb_files.iter().any(|f| f.name == "self-cert-in-11.pem" && f.content == cert_pem));
        assert!(sb_files.iter().any(|f| f.name == "self-key-in-11.pem" && f.content == key_pem));
        let sb_cfg: Value = serde_json::from_str(&sb_files[0].content).unwrap();
        assert_eq!(sb_cfg["inbounds"][0]["tls"]["certificate_path"], "self-cert-in-11.pem");
        assert_eq!(sb_cfg["inbounds"][0]["tls"]["key_path"], "self-key-in-11.pem");

        // Xray render emits self-cert/self-key files and wires tlsSettings.certificates.
        let mut ib_xr = sample_inbound(12, "vless");
        ib_xr.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111" });
        ib_xr.security = security.clone();
        let (xr_files, _, _) = render_xray(&[&ib_xr], &HashMap::new(), &empty_chain()).unwrap();
        assert!(xr_files.iter().any(|f| f.name == "self-cert-in-12.pem" && f.content == cert_pem));
        assert!(xr_files.iter().any(|f| f.name == "self-key-in-12.pem" && f.content == key_pem));
        let xr_cfg: Value = serde_json::from_str(&xr_files[0].content).unwrap();
        assert_eq!(
            xr_cfg["inbounds"][0]["streamSettings"]["tlsSettings"]["certificates"][0]["certificateFile"],
            "self-cert-in-12.pem"
        );

        // Switching away from certMode=self clears the generated cert & auto-populated fingerprint.
        security["certMode"] = json!("acme");
        ensure_inbound_credentials("anytls", &mut settings, &mut security, Some(&prev_security));
        assert!(security.get("selfCertPem").is_none());
        assert!(security.get("selfKeyPem").is_none());
        assert!(security.get("certFingerprint").is_none());
    }

    #[test]
    fn xray_pure_chain_inbound_skips_local_dns_resolution() {
        let mut t = sample_target(2, "vless", 2);
        t.settings = json!({ "uuid": "22222222-2222-2222-2222-222222222222" });
        let chain = ChainCtx::from_targets(vec![t], admin_cred());

        // Pure-chain relay only: AsIs, no IP rules forcing relay-node DNS.
        let mut relay = sample_inbound(1, "vless");
        relay.outbound_id = 2;
        let (files, _, _) = render_xray(&[&relay], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["routing"]["domainStrategy"], "AsIs");
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("ip").is_none()), "{rules:#?}");

        // Mixed direct + pure-chain: IPOnDemand kept, always-forbidden scoped to direct inbound.
        let direct = sample_inbound(3, "vless");
        let (files, _, _) = render_xray(&[&direct, &relay], &HashMap::new(), &chain).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["routing"]["domainStrategy"], "IPOnDemand");
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let always = &rules[0];
        assert_eq!(always["outboundTag"], "block");
        assert_eq!(always["inboundTag"], json!(["in-3"]));
    }

    #[test]
    fn ss_local_plugin_rejected_not_silently_dropped() {
        let mut ib = sample_inbound(1, "shadowsocks");
        // Non-ShadowTLS plugin spellings: save/render/precheck
        // all refuse instead of serving bare SS.
        for settings in [
            json!({ "method": "aes-256-gcm", "password": "pw",
                    "plugin": "obfs-local;obfs=http;obfs-host=cdn.example.com" }),
            json!({ "method": "aes-256-gcm", "password": "pw",
                    "pluginRaw": "v2ray-plugin;mode=websocket" }),
            json!({ "method": "aes-256-gcm", "password": "pw",
                    "obfs": "simple-obfs" }),
            json!({ "method": "aes-256-gcm", "password": "pw",
                    "obfs": true }),
            json!({ "method": "aes-256-gcm", "password": "pw",
                    "plugin": 42 }),
        ] {
            ib.settings = settings;
            ib.security = json!({ "type": "none" });
            let e = validate_inbound_combo("singbox", &ib).unwrap_err();
            assert!(e.contains("plugin"), "{e}");
            assert!(
                combo_collect_issues("singbox", &ib)
                    .iter()
                    .any(|r| r.contains("plugin")),
                "{}",
                ib.settings
            );
            assert!(validate_inbound_combo("xray", &ib).is_err());
        }
        // ShadowTLS plugin shape without the wrapper security:
        // subscriptions would hand out the plugin form while the
        // local inbound renders bare SS.
        ib.settings = json!({ "method": "aes-256-gcm", "password": "pw",
                              "plugin": "shadow-tls;host=www.example.com;version=3" });
        ib.security = json!({ "type": "none" });
        let e = validate_inbound_combo("singbox", &ib).unwrap_err();
        assert!(e.contains("security=shadowtls"), "{e}");
        ib.settings = json!({ "method": "aes-256-gcm", "password": "pw",
                              "plugin-opts": { "host": "www.example.com" } });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        // The same shape with security=shadowtls is the modeled
        // wrapper (redundant plugin spelling tolerated).
        ib.settings = json!({ "method": "aes-256-gcm", "password": "pw",
                              "plugin": "shadow-tls;host=www.example.com;version=3" });
        ib.security = json!({ "type": "shadowtls",
                              "shadowTlsPassword": "st-pw",
                              "shadowTlsHandshakeHost": "www.example.com" });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        // Plain SS unchanged.
        ib.settings = json!({ "method": "aes-256-gcm", "password": "pw" });
        ib.security = json!({ "type": "none" });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
    }

    #[test]
    fn tls_empty_cert_mode_needs_cert_pair() {
        let mut ib = sample_inbound(1, "trojan");
        ib.settings = json!({ "password": "pw" });
        // Empty certMode, no cert/key: rejected everywhere.
        ib.security = json!({ "type": "tls", "sni": "t.example.com" });
        let e = validate_inbound_combo("xray", &ib).unwrap_err();
        assert!(e.contains("certMode"), "{e}");
        assert!(
            combo_collect_issues("xray", &ib)
                .iter()
                .any(|r| r.contains("未设置 certMode")),
        );
        ib.security = json!({ "type": "tls", "sni": "t.example.com",
                              "certMode": "" });
        assert!(validate_inbound_combo("singbox", &ib).is_err());
        // Empty certMode with the pair is legacy file mode:
        // allowed, and ensure stores it explicitly.
        ib.security = json!({ "type": "tls", "sni": "t.example.com",
                              "certFile": "/etc/ssl/cert.pem",
                              "keyFile": "/etc/ssl/key.pem" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        let mut settings = ib.settings.clone();
        let mut security = ib.security.clone();
        assert!(ensure_inbound_credentials(
            "trojan",
            &mut settings,
            &mut security,
            None
        ));
        assert_eq!(security["certMode"], "file");
        // Explicit modes unchanged.
        ib.security = json!({ "type": "tls", "sni": "t.example.com",
                              "certMode": "self" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
    }

    #[test]
    fn accept_proxy_protocol_xray_only() {
        let mut ib = sample_inbound(1, "vless");
        ib.accept_proxy_protocol = true;
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        let e = validate_inbound_combo("singbox", &ib).unwrap_err();
        assert!(e.contains("acceptProxyProtocol"), "{e}");
        assert!(precheck_stock_issues("singbox", &ib)
            .iter()
            .any(|(r, c)| r.contains("acceptProxyProtocol") && *c == "sync-block"));
        assert!(!precheck_stock_issues("xray", &ib)
            .iter()
            .any(|(r, _)| r.contains("acceptProxyProtocol")));
    }

    #[test]
    fn extra_top_key_whitelist_per_kernel_protocol() {
        let check = |kernel: &str, proto: &str, security: Value, extra: Value| {
            let settings = match proto {
                "shadowsocks" => {
                    json!({ "method": "aes-256-gcm", "password": "pw" })
                }
                "wireguard" => json!({
                    "privateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
                }),
                "hysteria2" => json!({ "password": "pw" }),
                _ => json!({}),
            };
            validate_inbound_combo_pub(
                kernel,
                proto,
                &json!({ "type": "tcp" }),
                &security,
                &settings,
                &extra,
            )
        };
        let none = json!({ "type": "none" });
        // Whitelisted shapes pass.
        assert!(check("xray", "vless", none.clone(),
                      json!({ "sniffing": { "enabled": true } })).is_ok());
        assert!(check("singbox", "vless", none.clone(),
                      json!({ "transport": { "type": "ws" },
                              "tcp_fast_open": true })).is_ok());
        assert!(check("singbox", "hysteria2",
                      json!({ "type": "tls", "certMode": "self",
                              "sni": "h.example.com" }),
                      json!({ "obfs": { "type": "salamander" } })).is_ok());
        // Wrong kernel / wrong protocol / unknown: rejected.
        for (kernel, proto, extra) in [
            ("singbox", "vless", json!({ "streamSettings": {} })),
            ("xray", "vless", json!({ "transport": { "type": "ws" } })),
            ("singbox", "shadowsocks", json!({ "tls": { "enabled": true } })),
            ("singbox", "vless", json!({ "bogusTopKey": 1 })),
            ("xray", "wireguard", json!({ "streamSettings": {} })),
            ("singbox", "vless", json!({ "detour": "x" })),
            ("singbox", "vless", json!({ "domain_resolver": "x" })),
        ] {
            let e = check(kernel, proto, none.clone(), extra.clone())
                .unwrap_err();
            assert!(e.contains("高级配置"), "{kernel} {proto} {extra}: {e}");
        }
        // ShadowTLS wrapper fields in extra would merge into the
        // inner SS object; the error points at security instead.
        let shadow = json!({ "type": "shadowtls",
                             "shadowTlsPassword": "st-pw",
                             "shadowTlsHandshakeHost": "www.example.com" });
        for key in ["strict_mode", "wildcard_sni",
                    "handshake_for_server_name", "version", "handshake"] {
            let e = check("singbox", "shadowsocks", shadow.clone(),
                          json!({ key: true })).unwrap_err();
            assert!(e.contains("shadowTlsStrictMode"), "{key}: {e}");
        }
    }

    #[test]
    fn httpupgrade_catalog_and_combo() {
        // Catalog: vless/vmess on both kernels, tls/none only.
        for kernel in catalog() {
            for proto in &kernel.protocols {
                let has = proto
                    .transports
                    .iter()
                    .any(|t| t.r#type == "httpupgrade");
                let want = matches!(kernel.r#type.as_str(), "xray" | "singbox")
                    && matches!(proto.protocol.as_str(), "vless" | "vmess");
                assert_eq!(has, want, "{} {}", kernel.r#type, proto.protocol);
                if has {
                    let cap = proto
                        .transports
                        .iter()
                        .find(|t| t.r#type == "httpupgrade")
                        .unwrap();
                    assert_eq!(cap.securities, ["tls", "none"]);
                }
            }
        }
        let tls = json!({ "type": "tls", "certMode": "self",
                          "sni": "a.example.com" });
        for kernel in ["xray", "singbox"] {
            for proto in ["vless", "vmess"] {
                assert!(validate_inbound_combo_pub(
                    kernel,
                    proto,
                    &json!({ "type": "httpupgrade", "path": "/up" }),
                    &tls,
                    &json!({}),
                    &json!({}),
                )
                .is_ok(), "{kernel} {proto}");
            }
        }
        // Trojan httpupgrade and VMess/Trojan XHTTP stay
        // explicitly unsupported (subscriptions cannot express
        // them), and the error names the transport.
        for (kernel, proto, net) in [
            ("xray", "trojan", "httpupgrade"),
            ("singbox", "trojan", "httpupgrade"),
            ("xray", "vmess", "xhttp"),
            ("singbox", "trojan", "xhttp"),
            ("singbox", "vless", "http"),
            ("xray", "vless", "quic"),
        ] {
            let e = validate_inbound_combo_pub(
                kernel,
                proto,
                &json!({ "type": net }),
                &tls,
                &json!({ "password": "pw" }),
                &json!({}),
            )
            .unwrap_err();
            assert!(
                e.contains(&format!("transport={net}")),
                "{kernel} {proto} {net}: {e}"
            );
        }
    }

    #[test]
    fn shadowtls_wrapper_options_modeled() {
        let mut ib = sample_inbound(1, "shadowsocks");
        ib.settings = json!({ "method": "aes-256-gcm", "password": "pw" });
        ib.security = json!({
            "type": "shadowtls",
            "shadowTlsPassword": "st-pw",
            "shadowTlsHandshakeHost": "www.example.com",
            "shadowTlsStrictMode": true,
            "shadowTlsWildcardSni": "authed",
            "shadowTlsHandshakeForServerName": {
                "cdn.example.com": { "server": "origin.example.com",
                                     "server_port": 8443 },
                "plain.example.com": "origin2.example.com:9443"
            }
        });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());
        let (files, _, _) =
            render_singbox(&[&ib], &HashMap::new(), &empty_chain()).unwrap();
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let wrapper = &cfg["inbounds"][0];
        assert_eq!(wrapper["type"], "shadowtls");
        assert_eq!(wrapper["strict_mode"], true);
        assert_eq!(wrapper["wildcard_sni"], "authed");
        assert_eq!(
            wrapper["handshake_for_server_name"]["cdn.example.com"],
            json!({ "server": "origin.example.com", "server_port": 8443 })
        );
        assert_eq!(
            wrapper["handshake_for_server_name"]["plain.example.com"],
            json!({ "server": "origin2.example.com", "server_port": 9443 })
        );
        // The inner SS object carries none of the wrapper fields.
        let inner = &cfg["inbounds"][1];
        assert_eq!(inner["type"], "shadowsocks");
        assert!(inner.get("strict_mode").is_none());
        assert!(inner.get("wildcard_sni").is_none());
        assert!(inner.get("handshake_for_server_name").is_none());

        // snake_case aliases parse and heal to canonical keys.
        let mut settings = ib.settings.clone();
        let mut security = json!({
            "type": "shadowtls", "shadowTlsPassword": "st-pw",
            "strict_mode": true, "wildcard_sni": "ALL",
            "handshake_for_server_name": { "a.example.com": "b.example.com" }
        });
        assert!(ensure_inbound_credentials(
            "shadowsocks",
            &mut settings,
            &mut security,
            None
        ));
        assert_eq!(security["shadowTlsStrictMode"], true);
        assert_eq!(security["shadowTlsWildcardSni"], "all");
        assert_eq!(
            security["shadowTlsHandshakeForServerName"]["a.example.com"],
            json!({ "server": "b.example.com", "server_port": 443 })
        );

        // Version gates: strict/wildcard are v3-only.
        for extra_sec in [
            json!({ "shadowTlsVersion": 2, "shadowTlsStrictMode": true }),
            json!({ "shadowTlsVersion": 2, "shadowTlsWildcardSni": "all" }),
            json!({ "shadowTlsWildcardSni": "sometimes" }),
            json!({ "shadowTlsHandshakeForServerName":
                    { "a.example.com": { "server_port": 443 } } }),
            json!({ "shadowTlsHandshakeForServerName":
                    { "https://a.example.com": "b.example.com" } }),
            json!({ "shadowTlsHandshakeForServerName":
                    { "a.example.com": { "server": "b.example.com",
                                         "bogus": 1 } } }),
        ] {
            let mut sec = json!({ "type": "shadowtls",
                                  "shadowTlsPassword": "st-pw",
                                  "shadowTlsHandshakeHost": "www.example.com" });
            for (k, v) in extra_sec.as_object().unwrap() {
                sec[k] = v.clone();
            }
            ib.security = sec;
            assert!(
                validate_inbound_combo("singbox", &ib).is_err(),
                "{}",
                ib.security
            );
        }
        // Inert values ride along on v2.
        ib.security = json!({ "type": "shadowtls", "shadowTlsVersion": 2,
                              "shadowTlsPassword": "st-pw",
                              "shadowTlsHandshakeHost": "www.example.com",
                              "shadowTlsStrictMode": false,
                              "shadowTlsWildcardSni": "off" });
        assert!(validate_inbound_combo("singbox", &ib).is_ok());

        // wildcard_sni needs sing-box >= 1.12: precheck + render.
        ib.security = json!({ "type": "shadowtls",
                              "shadowTlsPassword": "st-pw",
                              "shadowTlsHandshakeHost": "www.example.com",
                              "shadowTlsWildcardSni": "authed" });
        assert!(kernel_version_issues("singbox", "1.11.0", &ib)
            .iter()
            .any(|r| r.contains("wildcard_sni")));
        assert!(kernel_version_issues("singbox", "1.12.0", &ib).is_empty());
        assert!(super::render_singbox(
            &[&ib],
            &HashMap::new(),
            &empty_chain(),
            0,
            "1.11.0",
        )
        .is_err());
    }

    #[test]
    fn direct_sni_shape_validated() {
        let check = |sni: &str| {
            validate_inbound_combo_pub(
                "xray",
                "trojan",
                &json!({ "type": "tcp" }),
                &json!({ "type": "tls", "certMode": "self", "sni": sni }),
                &json!({ "password": "pw" }),
                &json!({}),
            )
        };
        for good in ["a.example.com", "example.com.", "localhost",
                     "203.0.113.7", "2001:db8::1"] {
            assert!(check(good).is_ok(), "{good}");
        }
        for bad in ["https://a.example.com", "a.example.com:443",
                    "a.example.com/path", "*.example.com",
                    "a_b.example.com", "-a.example.com",
                    "a..example.com", "user@a.example.com"] {
            let e = check(bad).unwrap_err();
            assert!(e.contains("SNI"), "{bad}: {e}");
        }
    }
}
