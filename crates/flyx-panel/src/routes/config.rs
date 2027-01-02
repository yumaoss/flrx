use crate::config::PanelConfig;
use crate::db::{get_config_value, record_audit, set_config_value};
use crate::middleware::AuthUser;
use crate::routes::helpers::{
    bool_field, err_code, err_msg, extract_client_ip, i64_field, ok, str_field,
    ApiResult,
};
use crate::routes::node::is_valid_node_secret;
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use chrono::Utc;
use flyx_common::crypto::{decrypt_backup, encrypt_backup, BackupEnvelope, BACKUP_ENVELOPE_FORMAT};
use flyx_common::netsec::is_forbidden_ssrf_ip;
use flyx_common::nft::parse_multi_target;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

const PUBLIC_CONFIG_KEYS: &[&str] = &[
    "app_name",
    "app_logo",
    "app_favicon",
    "app_bg_image",
    "app_bg_image_light",
    "app_bg_image_dark",
    "captcha_enabled",
    "cloudflare_site_key",
    "hide_footer_brand",
    "status_page_enabled",
    // Display preference the settings copy promises applies to every
    // user; ordinary users read it through config/get.
    "forward_compact_mode",
];


// ---------------------------------------------------------------------------
// Backup trust boundary (H6/M23)
//
// A backup file is untrusted input even though import is admin-only: it may
// come from another operator or have been tampered with. Sensitive fields
// (credentials that grant access) are therefore skipped on import unless
// the admin explicitly passes confirmSensitive=true after reviewing the
// skippedSensitive list returned by a first, unconfirmed import. Only
// password-encrypted exports carry secret values; plaintext exports
// mask every secret (mask_backup_secrets), say so in
// secretsMasked/secretNotice, and import skips masked values so a
// restore never plants the mask as a live credential.
// ---------------------------------------------------------------------------

/// Config keys whose values are access-granting secrets. Sensitive
/// values are masked in config/get + config/list for every caller
/// (admin included) and in plaintext backups; only an encrypted
/// backup carries them. Saving the mask back keeps the stored value
/// (see prepare_config_value), so settings forms round-trip safely.
fn is_sensitive_config_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    matches!(
        k.as_str(),
        "jwt_secret"
            | "global_sub_token"
            | "kernel_sha256_overrides"
            | "admin_client_uuid"
            | "admin_client_password"
            | "global_client_uuid"
            | "global_client_password"
            // Webhook URLs commonly embed an access token in the path.
            | "notify_webhook_url"
    ) || k.contains("secret")
        || k.contains("token")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("private_key")
        || k.contains("privatekey")
        || k.contains("api_key")
        || k.contains("apikey")
        || k.contains("credential")
}

/// Config keys that are not secrets themselves but change the panel's
/// trust posture when a backup plants them: lockout switches, outbound
/// endpoints that receive stored tokens, fetch/SSRF relaxation, the
/// panel address baked into install commands, geodata sources,
/// captcha/status-page exposure, theme update
/// sources. Importing them requires confirmSensitive and they are
/// applied through the same guarded path as a settings save.
fn is_dangerous_config_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    matches!(
        k.as_str(),
        "admin_password_login_disabled"
            | "cf_access_enabled"
            | "cf_access_team_domain"
            | "cf_access_aud"
            | "github_login_enabled"
            | "github_oauth_client_id"
            | "notify_telegram_api_base"
            | "fetch_allow_local"
            | "panel_direct_url"
            | "ip"
            | "panel_domain"
            | "panel_url"
            | "site_url"
            | "app_url"
            | "geodata_files"
            | "captcha_enabled"
            // Site key pairs with the Turnstile secret; planting a
            // foreign one breaks captcha verification.
            | "cloudflare_site_key"
            // Notification destinations / master switch: enabling
            // notifications or retargeting the Telegram chat sends
            // panel events (with stored bot token) elsewhere.
            | "notify_enabled"
            | "notify_telegram_chat_id"
            | "notify_tg_chat_id"
            | "kernel_sha256_overrides"
            | "latency_targets"
            | "region_detect_enabled"
            | "sub_icon_libraries"
    ) || k.starts_with("status_page_")
        || k.starts_with("status_theme_src_")
        || k == "status_theme_selected"
}

/// Allowlist of config keys a backup may carry at all. Unknown keys
/// are dropped (reported) instead of landing in vite_config where a
/// future reader might trust them; runtime state keys (daily-report
/// markers, route-change state, sent-notification markers) are
/// deliberately absent so a backup cannot forge them.
fn is_importable_config_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    if is_dangerous_config_key(&k) {
        return true;
    }
    if matches!(
        k.as_str(),
        "global_sub_token" | "admin_client_uuid" | "admin_client_password"
            | "global_client_uuid" | "global_client_password" | "notify_webhook_url"
            | "notify_telegram_bot_token" | "notify_telegram_token" | "notify_tg_bot_token"
            | "cloudflare_secret_key" | "turnstile_secret_key" | "github_oauth_secret"
    ) {
        return true;
    }
    matches!(
        k.as_str(),
        "app_name" | "app_logo" | "app_favicon" | "app_bg_image" | "app_bg_image_light"
            | "app_bg_image_dark" | "cloudflare_site_key" | "hide_footer_brand"
            | "forward_compact_mode" | "forward_group_collapsed_map"
            | "forward_group_order_map" | "monitor_retention_days"
            | "monitor_tunnel_quality_enabled" | "monitor_tunnel_quality_interval_sec"
            | "notify_enabled" | "notify_events" | "notify_daily_hour" | "notify_timezone"
            | "notify_latency_loss_pct" | "notify_latency_ms" | "notify_route_change_target"
            | "notify_telegram_chat_id" | "notify_tg_chat_id"
    )
}

/// Retired config keys: the removed GitHub download proxy, and
/// `captcha_type` (only Turnstile was ever implemented; the type
/// selector was dead config).
/// Old backups and old settings forms may still carry them: they are
/// silently ignored everywhere (backup import drops them without a
/// skippedSensitive entry, a settings save succeeds and deletes any
/// stored row) instead of erroring or landing back in vite_config.
/// Kernel/geodata downloads for panel-channel nodes now go through
/// the content-addressed panel cache (see crate::kernel_cache).
/// Canonical config key: trimmed, lowercased, legacy alias
/// folded. `turnstile_secret_key` was importable/storable but
/// nothing ever read it (captcha reads
/// `cloudflare_secret_key`), so a restored backup with only
/// the legacy name silently broke Turnstile. Case/whitespace
/// variants were the same bug class: `JWT_SECRET` slipped past
/// the jwt_secret refusal, `Geodata_Files` past its validator
/// (stored uppercase, never read), `GLOBAL_SUB_TOKEN` past the
/// credential-sync trigger. Every read/write path
/// (settings save/get/list, backup import/export)
/// canonicalizes; the startup migration in master_key moves
/// stored legacy/variant secret rows. The one exception is
/// `status_theme_src_<short>`: the short id is a theme slug
/// whose case is part of its identity, so only the prefix is
/// lowercased.
fn canonical_config_key(key: &str) -> String {
    let trimmed = key.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "turnstile_secret_key" {
        return "cloudflare_secret_key".to_string();
    }
    if let Some(suffix) = lower.strip_prefix("status_theme_src_") {
        let _ = suffix;
        return format!(
            "status_theme_src_{}",
            &trimmed["status_theme_src_".len()..]
        );
    }
    lower
}

fn is_legacy_ignored_config_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "github_proxy_enabled" | "github_proxy_url" | "captcha_type"
    )
}

/// Validate a `geodata_files` config value before it is stored (and
/// later dispatched to agents): bare file names only (no paths, no
/// config.json/acme collisions), https URLs with a real host and no
/// userinfo, and a well-formed sha256 per entry.
fn validate_geodata_files_value(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let entries: Vec<Value> = serde_json::from_str(trimmed)
        .map_err(|e| format!("geodata_files 不是合法 JSON 数组: {e}"))?;
    if entries.len() > 64 {
        return Err("geodata_files 条目过多（上限 64）".into());
    }
    for entry in &entries {
        let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
        let url = entry.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
        let hash = entry.get("sha256").and_then(|v| v.as_str()).unwrap_or("").trim();
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.starts_with('.')
            || name.eq_ignore_ascii_case("config.json")
            || name.eq_ignore_ascii_case("acme")
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(format!("geodata 文件名不合法: {name}"));
        }
        let parsed = url::Url::parse(url).map_err(|_| format!("geodata URL 不合法: {url}"))?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none_or(|h| h.is_empty())
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(format!("geodata URL 必须为 https 且带主机名、无 userinfo: {url}"));
        }
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("geodata 文件 {name} 缺少合法 sha256"));
        }
    }
    Ok(())
}

/// Validate a `kernel_sha256_overrides` value before storage:
/// `{"kernel":{"version":{"arch":"<64 hex>"}}}`. A malformed pin
/// stored via settings/backup would otherwise only surface as a
/// sync-blocking download-spec error on every kernel.
fn validate_kernel_sha256_overrides(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let root: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("kernel_sha256_overrides 不是合法 JSON: {e}"))?;
    let Some(root) = root.as_object() else {
        return Err("kernel_sha256_overrides 必须是 JSON 对象".into());
    };
    if root.len() > 16 {
        return Err("kernel_sha256_overrides 内核条目过多（上限 16）".into());
    }
    for (kernel, versions) in root {
        let Some(versions) = versions.as_object() else {
            return Err(format!("kernel_sha256_overrides 中 {kernel} 必须是版本对象"));
        };
        if versions.len() > 64 {
            return Err(format!("kernel_sha256_overrides 中 {kernel} 版本条目过多（上限 64）"));
        }
        for (version, arches) in versions {
            if !kernel_version_valid(version) {
                return Err(format!(
                    "kernel_sha256_overrides 中 {kernel} 版本号不合法: {version}"
                ));
            }
            let Some(arches) = arches.as_object() else {
                return Err(format!(
                    "kernel_sha256_overrides 中 {kernel} {version} 必须是架构对象"
                ));
            };
            if arches.is_empty() || arches.len() > 16 {
                return Err(format!(
                    "kernel_sha256_overrides 中 {kernel} {version} 架构条目为空或过多"
                ));
            }
            for (arch, hash) in arches {
                let Some(hash) = hash.as_str() else {
                    return Err(format!(
                        "kernel_sha256_overrides 中 {kernel} {version} {arch} 的 sha256 必须是字符串"
                    ));
                };
                if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "kernel_sha256_overrides 中 {kernel} {version} {arch} 的 sha256 格式非法（须为 64 位十六进制）"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Subscription tokens are bearer credentials: require real entropy
/// on import even when confirmed (panel-generated tokens are
/// 122-bit). A 1-char token is enumerable.
fn subscription_token_strong_enough(token: &str) -> bool {
    token.len() >= 16
        && token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && token.chars().collect::<HashSet<_>>().len() >= 8
}

/// Imported user password hashes: only formats the login path
/// understands, with bcrypt cost capped so a planted cost-31 hash
/// cannot turn every login attempt into a CPU DoS. Legacy MD5 is
/// refused on import (it upgrades on login for existing users; a
/// backup must not plant a known-weak hash).
fn password_hash_acceptable(hash: &str) -> bool {
    let h = hash.trim();
    if let Some(rest) = h.strip_prefix("$2a$").or_else(|| h.strip_prefix("$2b$")).or_else(|| h.strip_prefix("$2y$")) {
        let Some((cost, body)) = rest.split_once('$') else { return false };
        let Ok(cost) = cost.parse::<u32>() else { return false };
        return (4..=14).contains(&cost) && body.len() >= 50;
    }
    if h.starts_with("$argon2") {
        return h.len() >= 40;
    }
    false
}

/// Redact credential material from a stored last_error before
/// it leaves in a plaintext backup. Delegates to the shared
/// redactor (subscription.rs) so the backup口径 can never be
/// weaker than the last_error口径: the old local copy only
/// masked words starting with http(s)://, leaking
/// "(https://…?token=x)", share links, `token=x` pairs and
/// `user:pass@host` authorities into the plaintext file.
fn redact_last_error(raw: &str) -> String {
    crate::routes::subscription::redact_error_for_last_error(raw)
}

/// Node secrets must carry real entropy: panel-generated secrets are
/// 32 hex chars (128-bit). Anything shorter is rejected on import even
/// with confirmSensitive, because a 1-char secret lets anyone impersonate
/// the node.
fn node_secret_strong_enough(secret: &str) -> bool {
    secret.len() >= 32
        && is_valid_node_secret(secret)
        && secret.chars().collect::<HashSet<_>>().len() >= 8
}

/// M10 certificate-path allowlist, mirrored at import time so a backup
/// cannot plant arbitrary paths that kernels would later read.
fn cert_path_allowed(path: &str) -> bool {
    let path = path.trim();
    ["/etc/ssl/", "/etc/letsencrypt/", "/var/lib/flyx", "/opt/flyx/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
        && !path.split('/').any(|seg| seg == "..")
}

/// Strip disallowed certificate paths from an inbound `security` JSON
/// string. Returns (cleaned_json, stripped_paths).
fn strip_disallowed_cert_paths(security: &str) -> (String, Vec<String>) {
    let Ok(mut value) = serde_json::from_str::<Value>(security) else {
        return (security.to_string(), Vec::new());
    };
    let mut stripped = Vec::new();
    fn clean_obj(obj: &mut serde_json::Map<String, Value>, stripped: &mut Vec<String>) {
        for key in [
            "certFile",
            "certPath",
            "keyFile",
            "keyPath",
            "certificateFile",
            "certificatePath",
            "certificate_path",
            "certificate_file",
            "cert_path",
            "key_path",
            "certfile",
            "keyfile",
            "certificatefile",
            "key_file",
            "cert_file",
        ] {
            if let Some(path) = obj.get(key).and_then(|v| v.as_str()) {
                if !path.trim().is_empty() && !cert_path_allowed(path) {
                    stripped.push(path.to_string());
                    obj.remove(key);
                }
            }
        }
        for v in obj.values_mut() {
            if let Value::Object(inner) = v {
                clean_obj(inner, stripped);
            }
        }
    }
    if let Value::Object(ref mut obj) = value {
        clean_obj(obj, &mut stripped);
    }
    if stripped.is_empty() {
        (security.to_string(), stripped)
    } else {
        (value.to_string(), stripped)
    }
}

/// Hostnames that are private by definition (no DNS needed):
/// localhost names, mDNS/internal suffixes, cloud metadata names,
/// and non-canonical IPv4 encodings (single integer, hex, octal
/// parts) that some resolvers still interpret as addresses.
fn host_is_private_name(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".intranet")
        || h.ends_with(".lan")
        || h.ends_with(".home")
        || h.ends_with(".corp")
        || h == "metadata.google"
        || h == "metadata"
        || h == "instance-data"
    {
        return true;
    }
    // Single-integer / hex IPv4 forms: 2130706433, 0x7f000001.
    let numeric = h
        .strip_prefix("0x")
        .map(|hex| u32::from_str_radix(hex, 16).ok())
        .unwrap_or_else(|| h.parse::<u32>().ok());
    if let Some(n) = numeric {
        return is_forbidden_ssrf_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::from(n)));
    }
    // Dotted forms with hex/octal parts: 0x7f.0.0.1, 0177.0.0.1.
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && (p.bytes().all(|b| b.is_ascii_digit())
                    || p.strip_prefix("0x")
                        .is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_hexdigit())))
        })
    {
        let mut octets = [0u8; 4];
        for (i, part) in parts.iter().enumerate() {
            let v = if let Some(hex) = part.strip_prefix("0x") {
                u32::from_str_radix(hex, 16).unwrap_or(256)
            } else if part.len() > 1 && part.starts_with('0') {
                u32::from_str_radix(part, 8).unwrap_or(256)
            } else {
                part.parse::<u32>().unwrap_or(256)
            };
            if v > 255 {
                return false;
            }
            octets[i] = v as u8;
        }
        return is_forbidden_ssrf_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets)));
    }
    false
}

/// True when a forward target is in private/loopback/link-local/
/// metadata space: IP literals, private-by-definition hostnames and
/// non-canonical IP encodings. Ordinary public hostnames cannot be
/// judged statically (DNS can rebind) and remain subject to
/// agent-side checks at apply/dial time.
fn target_is_private(addr: &str) -> bool {
    let Ok(targets) = parse_multi_target(addr) else {
        return false;
    };
    targets.iter().any(|(host, _port)| {
        host.parse::<std::net::IpAddr>()
            .map(is_forbidden_ssrf_ip)
            .unwrap_or_else(|_| host_is_private_name(host))
    })
}

/// Kernel version strings end up interpolated into download URLs by
/// the agent; only a strict version charset may be stored/dispatched
/// (no path traversal, query or fragment injection via a backup or
/// settings value). "latest"/empty stay allowed (auto-resolve).
pub(crate) fn kernel_version_valid(version: &str) -> bool {
    let v = version.trim();
    if v.is_empty() || v == "latest" {
        return true;
    }
    let v = v.strip_prefix('v').unwrap_or(v);
    if v.len() > 64 || v.contains("..") {
        return false;
    }
    let (core, suffix) = match v.split_once(['-', '+']) {
        Some((c, s)) => (c, Some(s)),
        None => (v, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if !(2..=4).contains(&parts.len())
        || parts
            .iter()
            .any(|p| p.is_empty() || p.len() > 6 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    suffix.is_none_or(|s| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    })
}

/// Record one backup-import row failure. Partial import
/// failures used to be silent: the row was skipped, the rest
/// committed, and the report showed only the success counts —
/// an operator could restore a backup, see "导入完成", and
/// never learn that some nodes/inbounds/subscriptions failed
/// to land. The list is capped; the total is exact.
fn record_import_error(
    errors: &mut Vec<Value>,
    total: &mut i64,
    kind: &str,
    err: &str,
) {
    *total += 1;
    if errors.len() < 100 {
        errors.push(json!({
            "kind": kind,
            "error": redact_last_error(err),
        }));
    }
}

fn skipped_entry(category: &str, identifier: &str, reason: &str) -> Value {
    // Identifiers/reasons come from the backup file (names, keys,
    // validator messages echoing values): bound both so one
    // hostile row cannot bloat the response, and redact the
    // reason so a validator message embedding a URL/token value
    // cannot echo it back in the import report.
    let trunc = |v: &str, max: usize| -> String {
        if v.chars().count() > max {
            v.chars().take(max).collect::<String>() + "…"
        } else {
            v.to_string()
        }
    };
    json!({
        "category": category,
        "identifier": trunc(identifier, 256),
        "reason": trunc(&crate::routes::subscription::scrub_last_error_value(reason), 512),
    })
}

fn audit_backup(
    state: &AppState,
    auth: &Option<Extension<AuthUser>>,
    action: &str,
    detail: &str,
) {
    let (actor_id, actor_name) = match auth {
        Some(Extension(u)) => (u.user_id, u.username.clone()),
        None => (0, "admin".to_string()),
    };
    tracing::info!(actor_id, actor_name = %actor_name, action, detail, "backup operation");
    if let Ok(conn) = state.db.get() {
        record_audit(&conn, actor_id, &actor_name, action, "", detail);
    }
}

/// Values as stored: the GitHub OAuth secret is AES-GCM-encrypted at
/// rest; the masked placeholder round-trips as "keep existing".
/// Saving the mask placeholder for a sensitive key means "keep the
/// stored value" (config/get + config/list only ever return the mask,
/// and settings forms submit it back unchanged). Returns the value to
/// store, or None when `val` is a real new value.
fn mask_keep_existing(key: &str, val: &str, existing: Option<String>) -> Option<String> {
    if is_sensitive_config_key(key) && val.trim() == SECRET_MASK {
        Some(existing.unwrap_or_default())
    } else {
        None
    }
}

fn prepare_config_value(
    state: &AppState,
    conn: &rusqlite::Connection,
    key: &str,
    val: &str,
) -> Result<String, String> {
    if let Some(kept) = mask_keep_existing(key, val, get_config_value(conn, key)) {
        return Ok(kept);
    }
    // Weak credential values are refused on save and import:
    // the global subscription token and admin/global client
    // credentials are bearer secrets.
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() && trimmed != SECRET_MASK {
            let weak = match key {
                "global_sub_token" | "admin_client_password"
                | "global_client_password" => {
                    !subscription_token_strong_enough(trimmed)
                }
                "admin_client_uuid" | "global_client_uuid" => {
                    uuid::Uuid::parse_str(trimmed).is_err()
                }
                _ => false,
            };
            if weak {
                return Err(format!(
                    "{key} 值太弱：token/password 至少 16 字符且足够随机，uuid 必须是合法 UUID"
                ));
            }
        }
    }
    if crate::cf_access::is_cf_access_key(key) {
        return crate::cf_access::prepare_cf_access_value(key, val);
    }
    if key == "panel_direct_url" {
        // Direct panel address for download_via_panel nodes, baked
        // into install scripts and agent download URLs: only a bare
        // http(s)://host[:port] origin may be stored.
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Ok(String::new());
        }
        return crate::agent_cache::normalize_panel_base_url(trimmed).ok_or_else(|| {
            "panel_direct_url 格式非法：应为 http://面板IP:6365 形式（仅协议+主机+端口，无路径/查询/userinfo）"
                .to_string()
        });
    }
    if key != "github_oauth_secret" && !crate::master_key::is_encrypted_config_key(key) {
        return Ok(val.to_string());
    }
    let trimmed = val.trim();
    if trimmed == SECRET_MASK {
        return Ok(get_config_value(conn, key).unwrap_or_default());
    }
    if trimmed.is_empty() {
        // GitHub secret: empty form field keeps the stored secret.
        // Other encrypted keys: empty clears (webhook/token removal
        // must stay possible from settings).
        if key == "github_oauth_secret" {
            return Ok(get_config_value(conn, key).unwrap_or_default());
        }
        return Ok(String::new());
    }
    if key != "github_oauth_secret" {
        if crate::master_key::MasterKey::is_encrypted(trimmed) {
            // Pasted ciphertext (old backup): keep only if this
            // panel's master key decrypts it, re-encrypted current.
            return match state.master_key.decrypt_config_value(&state.jwt_secret, key, trimmed) {
                Ok(Some(plain)) if crate::master_key::MasterKey::is_encrypted(trimmed) => state
                    .master_key
                    .encrypt_config_value(key, &plain)
                    .map_err(|_| "配置 secret 加密失败".to_string()),
                _ => Err(format!(
                    "该 {key} 密文无法用当前主密钥解密（恢复备份时未迁移 master.key/FLYX_MASTER_KEY？）；请填写明文重新保存"
                )),
            };
        }
        return state
            .master_key
            .encrypt_config_value(key, trimmed)
            .map_err(|_| "配置 secret 加密失败".to_string());
    }
    if crate::master_key::MasterKey::is_encrypted(trimmed) {
        // A pasted ciphertext is only kept when this panel's master
        // key can decrypt it; foreign-master-key ciphertext (e.g.
        // from a backup restored without master.key) must be
        // re-entered as plaintext instead of silently stored dead.
        if crate::routes::alt_auth::github_secret_decryptable(
            &state.master_key,
            &state.jwt_secret,
            trimmed,
        ) {
            // Re-encrypt legacy ciphertext under the master key.
            if let Some(plain) = state.master_key.decrypt(
                &state.jwt_secret,
                "github-oauth",
                b"github_oauth_secret",
                trimmed,
            )
            .ok()
            .flatten()
            {
                if let Some(enc) =
                    crate::routes::alt_auth::encrypt_github_secret(&state.master_key, &plain)
                {
                    return Ok(enc);
                }
            }
            return Ok(trimmed.to_string());
        }
        return Err(
            "该 GitHub Client Secret 密文无法用当前主密钥解密（恢复备份时未迁移 master.key/FLYX_MASTER_KEY？）；请填写明文 Secret 重新保存"
                .to_string(),
        );
    }
    crate::routes::alt_auth::encrypt_github_secret(&state.master_key, trimmed)
        .ok_or_else(|| "GitHub Client Secret 加密失败".to_string())
}

const SECRET_MASK: &str = "********";

/// Mask every sensitive value, for every caller: no endpoint returns a
/// stored secret, not even to an admin (the mask round-trips as
/// "keep existing" on save). Empty stays empty so forms can tell
/// "not configured" from "configured".
fn mask_config_value(key: &str, val: &str) -> String {
    if is_sensitive_config_key(key) && !val.trim().is_empty() {
        SECRET_MASK.to_string()
    } else {
        val.to_string()
    }
}

pub async fn config_list(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
) -> ApiResult {
    // The middleware already restricts this route to admins; enforce
    // it here too so a routing change can never leak the full config
    // (non-admins only ever see the public allowlist, masked).
    let is_admin = matches!(auth, Some(Extension(ref u)) if u.role_id == 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare("SELECT name, value FROM vite_config WHERE lower(name) != 'jwt_secret'")
    else {
        return err_code(-2, "数据库错误");
    };
    let mut map = HashMap::new();
    if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
        for (k, v) in rows.flatten() {
            let canon = canonical_config_key(&k);
            if !is_admin && !PUBLIC_CONFIG_KEYS.contains(&canon.as_str()) {
                continue;
            }
            let masked = mask_config_value(&canon, &v);
            // Stock case-variant/alias rows present under the
            // canonical name; the exact canonical row wins.
            if k == canon {
                map.insert(canon, masked);
            } else {
                map.entry(canon).or_insert(masked);
            }
        }
    }
    if is_admin {
        // Probe points live in probe_point now; the legacy
        // latency_targets key is synthesized for old frontends and
        // never read from (or written to) vite_config anymore.
        let points = crate::probe_point::list_points(&conn);
        if !points.is_empty() || map.contains_key(crate::probe_point::LEGACY_POOL_KEY) {
            map.insert(
                crate::probe_point::LEGACY_POOL_KEY.to_string(),
                crate::probe_point::legacy_pool_json(&conn),
            );
        }
    }
    ok(json!(map))
}

pub async fn config_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let name = canonical_config_key(&str_field(&req, &["name"]));
    if name.is_empty() || name == "jwt_secret" {
        return err_msg("配置名称无效");
    }
    let is_admin = matches!(auth, Some(Extension(ref u)) if u.role_id == 0);
    if !is_admin {
        let client_ip =
            extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
        if !state
            .check_rate_limit_ns("config_get_ip", &client_ip, 60, 60)
            .await
        {
            return err_code(429, "请求过于频繁，请稍后再试");
        }
    }
    if !is_admin && !PUBLIC_CONFIG_KEYS.contains(&name.as_str()) {
        return err_code(403, "无权访问该配置");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if name == crate::probe_point::LEGACY_POOL_KEY {
        // Synthesized from probe_point (see config_list).
        let points = crate::probe_point::list_points(&conn);
        if !points.is_empty() || get_config_value(&conn, &name).is_some() {
            return ok(json!({
                "name": name,
                "value": crate::probe_point::legacy_pool_json(&conn),
            }));
        }
        return err_code(-1, "配置不存在");
    }
    let Some(val) = get_config_value(&conn, &name) else {
        return err_code(-1, "配置不存在");
    };
    // Masked for admins and non-admins alike: the public allowlist
    // contains no secrets today, and masking keeps that true even if
    // a sensitive key is ever added to it by mistake.
    let val = mask_config_value(&name, &val);
    ok(json!({ "name": name, "value": val }))
}

pub async fn public_config_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state.check_rate_limit_ns("public_config_ip", &client_ip, 60, 60).await {
        return err_code(429, "请求过于频繁，请稍后再试");
    }
    let name = canonical_config_key(&str_field(&req, &["name"]));
    if !PUBLIC_CONFIG_KEYS.contains(&name.as_str()) {
        return ok(json!({ "name": name, "value": "" }));
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Some(val) = get_config_value(&conn, &name) else {
        return err_code(-1, "配置不存在");
    };
    ok(json!({ "name": name, "value": mask_config_value(&name, &val) }))
}


fn config_truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1")
}

/// Enabling `admin_password_login_disabled` without a working
/// alternative (bound GitHub account or registered passkey) would lock
/// the admin out. Refuse to turn it on until one exists; turning it
/// off is always allowed, and re-saving an already-enabled value is
/// allowed so other settings stay editable (login-side defense +
/// FLYX_ALLOW_PASSWORD_LOGIN=1 cover recovery).
fn password_login_disable_rejected(
    key: &str,
    new_val: &str,
    current_val: Option<&str>,
    alternative_available: bool,
) -> bool {
    key == "admin_password_login_disabled"
        && config_truthy(new_val)
        && !current_val.is_some_and(config_truthy)
        && !alternative_available
}

const PASSWORD_LOGIN_DISABLE_ERR: &str =
    "尚未绑定 GitHub 账号或注册通行证密钥，禁止密码登录会锁死管理员账号，已拒绝保存";

/// Keys whose change can strand the admin when password login is
/// disabled: the disable switch itself and the GitHub credentials
/// that form the alternative.
fn lockout_relevant_key(key: &str) -> bool {
    matches!(
        key,
        "admin_password_login_disabled"
            | "github_login_enabled"
            | "github_oauth_client_id"
            | "github_oauth_secret"
    )
}

/// Apply one config change inside `tx`, refusing any change that
/// would leave password login disabled with no working alternative
/// (GitHub secret is trial-decrypted by the availability check).
/// Shared by the batch and single update endpoints. A panel that is
/// already locked (disabled + no alternative) may still edit these
/// keys — that is how it gets fixed — as long as the edit does not
/// newly enable the disable switch.
fn apply_guarded_config(
    state: &AppState,
    tx: &rusqlite::Transaction,
    key: &str,
    val_str: &str,
) -> Result<(), String> {
    let key_owned = canonical_config_key(key);
    let key = key_owned.as_str();
    if is_legacy_ignored_config_key(key) {
        // Retired proxy keys: saving them (old form / old backup via
        // the guarded path) is a no-op success that also cleans any
        // stored row, never an error and never re-stored.
        let _ = tx.execute(
            "DELETE FROM vite_config WHERE lower(name) = lower(?1)",
            params![key.trim()],
        );
        return Ok(());
    }
    let relevant = lockout_relevant_key(key);
    let (pwd_disabled_before, alternative_before) = if relevant {
        (
            config_truthy(
                get_config_value(tx, "admin_password_login_disabled")
                    .as_deref()
                    .unwrap_or(""),
            ),
            crate::routes::alt_auth::alternative_login_available(&state.master_key, &state.jwt_secret, tx),
        )
    } else {
        (false, false)
    };
    if password_login_disable_rejected(
        key,
        val_str,
        get_config_value(tx, key).as_deref(),
        alternative_before,
    ) {
        return Err(PASSWORD_LOGIN_DISABLE_ERR.to_string());
    }
    // Same validators as backup import, on the settings path
    // too: an invalid geodata/sha-pin value saved here would
    // otherwise only fail later as a sync-blocking precheck
    // issue on every kernel.
    if key == "geodata_files" {
        validate_geodata_files_value(val_str)?;
    }
    if key == "kernel_sha256_overrides" {
        validate_kernel_sha256_overrides(val_str)?;
    }
    if key == crate::probe_point::LEGACY_POOL_KEY {
        // Legacy pool writes (old frontend, backup import) land on
        // probe_point; the vite_config key itself is never written
        // again. SSRF host validation applies inside.
        let arr: Vec<Value> = if val_str.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(val_str)
                .map_err(|e| format!("latency_targets 不是合法 JSON 数组: {e}"))?
        };
        crate::probe_point::apply_legacy_pool(tx, &arr, Utc::now().timestamp_millis())?;
        return Ok(());
    }
    let stored_val = prepare_config_value(state, tx, key, val_str)?;
    set_config_value(tx, key, &stored_val).map_err(|e| e.to_string())?;
    if !key.starts_with("status_theme_src_") {
        // Drop case-variant shadow rows of the same key: reads
        // are exact-name, so a variant row is dead weight that
        // list/export would otherwise resurrect.
        let _ = tx.execute(
            "DELETE FROM vite_config WHERE lower(name) = ?1 AND name != ?1",
            params![key],
        );
    }
    if key == "cloudflare_secret_key" {
        // The legacy alias row must not resurrect on a later
        // migration/export once the canonical key is written.
        let _ = tx.execute(
            "DELETE FROM vite_config WHERE lower(name) = 'turnstile_secret_key'",
            [],
        );
    }
    if relevant {
        let pwd_disabled_after = config_truthy(
            get_config_value(tx, "admin_password_login_disabled")
                .as_deref()
                .unwrap_or(""),
        );
        if pwd_disabled_after
            && !crate::routes::alt_auth::alternative_login_available(&state.master_key, &state.jwt_secret, tx)
            && (alternative_before || !pwd_disabled_before)
        {
            return Err(
                "密码登录已禁用，该修改会使最后一个可用的替代登录方式失效，已拒绝保存"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Config keys whose change must reach kernel client lists: clearing
/// global_sub_token removes the global client, and editing the
/// admin/global client credential rotates it in place.
fn credential_config_key(key: &str) -> bool {
    matches!(
        key,
        "global_sub_token"
            | "admin_client_uuid"
            | "admin_client_password"
            | "global_client_uuid"
            | "global_client_password"
    )
}

/// Await kernel delivery after a credential-config change and
/// report failure honestly. The old fire-and-forget spawn
/// returned plain success before (and regardless of) delivery,
/// so rotating admin/global credentials in settings claimed a
/// revocation while unsynced nodes kept accepting the old
/// credential. Bounded by the per-kernel command timeout.
async fn credential_sync_error(state: &AppState) -> Option<String> {
    if crate::kernel::render::sync_all_kernels(state).await {
        None
    } else {
        Some("部分内核同步失败，旧凭据在未同步节点上仍可用".to_string())
    }
}

/// Code-0 response whose payload is saved but whose kernel
/// delivery failed: warning `msg` plus `syncError` in the data.
fn ok_with_sync_error(mut data: Value, sync_error: Option<String>) -> ApiResult {
    match sync_error {
        None => ok(data),
        Some(e) => {
            let msg = format!("已保存，但下发到节点失败（节点仍运行旧配置）: {e}");
            if let Some(obj) = data.as_object_mut() {
                obj.insert("syncError".into(), json!(e));
            }
            Json(flyx_common::api::ApiResponse {
                code: 0,
                msg,
                ts: chrono::Utc::now().timestamp_millis(),
                data: Some(data),
            })
        }
    }
}

/// Post-save CF Access combination check, run inside the config
/// transaction after all keys of the batch are applied (key order in
/// the request must not matter). Enabling with an incomplete team
/// domain / AUD would reject every login, so refuse the save.
fn check_cf_access_combination(tx: &rusqlite::Transaction) -> Result<(), String> {
    let enabled = config_truthy(
        get_config_value(tx, "cf_access_enabled")
            .as_deref()
            .unwrap_or(""),
    );
    let team = get_config_value(tx, "cf_access_team_domain").unwrap_or_default();
    let aud = get_config_value(tx, "cf_access_aud").unwrap_or_default();
    crate::cf_access::validate_cf_access_combination(enabled, &team, &aud)
}

pub async fn config_update(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let Some(obj) = req.as_object() else {
        return err_msg("请求参数错误");
    };
    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        for (k, v) in obj {
            let key_owned = canonical_config_key(k);
            let key = key_owned.as_str();
            if key.is_empty() {
                continue;
            }
            if key == "jwt_secret" {
                // Never settable via settings; refusing loudly
                // instead of silently succeeding without applying
                // it (config/list never returns it, so no legit
                // form round-trips it).
                return err_msg("jwt_secret 不能通过系统设置修改，未保存任何配置");
            }
            let val_str = if let Some(s) = v.as_str() {
                s.to_string()
            } else {
                v.to_string()
            };
            if let Err(e) = apply_guarded_config(&state, &tx, key, &val_str) {
                return err_msg(e);
            }
        }
        if let Err(e) = check_cf_access_combination(&tx) {
            return err_msg(e);
        }
        if let Err(e) = tx.commit() {
            return err_code(-2, e.to_string());
        }
    }
    let sync_error = if obj
        .keys()
        .any(|k| credential_config_key(&canonical_config_key(k)))
    {
        credential_sync_error(&state).await
    } else {
        None
    };
    state.invalidate_public_status_cache().await;
    // Audit key names only, never values (secrets included).
    let keys: Vec<String> = obj
        .keys()
        .map(|k| {
            let k = canonical_config_key(k);
            if is_sensitive_config_key(&k) || is_dangerous_config_key(&k) {
                format!("{k}*")
            } else {
                k
            }
        })
        .collect();
    audit_backup(&state, &auth, "config.update", &format!("keys={}", keys.join(",")));
    ok_with_sync_error(json!({}), sync_error)
}

pub async fn config_update_single(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let name = canonical_config_key(&str_field(&req, &["name"]));
    if name.is_empty() || name == "jwt_secret" {
        return err_msg("配置名称无效");
    }
    let val = req
        .get("value")
        .map(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| v.to_string())
        })
        .unwrap_or_default();

    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        if let Err(e) = apply_guarded_config(&state, &tx, &name, &val) {
            return err_msg(e);
        }
        if let Err(e) = check_cf_access_combination(&tx) {
            return err_msg(e);
        }
        if let Err(e) = tx.commit() {
            return err_code(-2, e.to_string());
        }
    }
    let sync_error = if credential_config_key(&name) {
        credential_sync_error(&state).await
    } else {
        None
    };
    state.invalidate_public_status_cache().await;
    let marked = if is_sensitive_config_key(&name) || is_dangerous_config_key(&name) {
        format!("{name}*")
    } else {
        name.clone()
    };
    audit_backup(&state, &auth, "config.update", &format!("keys={marked}"));
    ok_with_sync_error(json!({}), sync_error)
}

pub async fn storage_summary(State(state): State<AppState>) -> ApiResult {
    let db_bytes = std::fs::metadata(&state.cfg.db_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let text = if db_bytes >= 1024 * 1024 {
        format!("{:.1} MB", db_bytes as f64 / (1024.0 * 1024.0))
    } else if db_bytes >= 1024 {
        format!("{:.1} KB", db_bytes as f64 / 1024.0)
    } else {
        format!("{db_bytes} B")
    };
    ok(json!({
        "dbType": "sqlite",
        "databaseSizeBytes": db_bytes,
        "databaseSizeText": text,
    }))
}

pub async fn audit_list(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let limit = i64_field(&req, &["limit"], 200).clamp(1, 500);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, timestamp, actor_id, actor_name, action, ip, detail FROM audit_log ORDER BY id DESC LIMIT ?1",
    ) else {
        return err_code(-2, "数据库错误");
    };
    let rows: Vec<Value> = stmt
        .query_map(params![limit], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "timestamp": r.get::<_, i64>(1)?,
                "actorId": r.get::<_, i64>(2)?,
                "actorName": r.get::<_, String>(3)?,
                "action": r.get::<_, String>(4)?,
                "ip": r.get::<_, String>(5)?,
                "detail": r.get::<_, String>(6)?,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    ok(json!(rows))
}

/// Real self-upgrade capability: the panel runs unprivileged and
/// cannot replace its own root-owned binary, so online upgrade goes
/// through the root systemd path-unit helper (see
/// crate::self_upgrade). `capable`/`reasons` reflect the actual
/// install layout; a missing path unit tells the admin to re-run
/// install-panel.sh once. Single source of truth is
/// /system/upgrade/status (self_upgrade::status_json); the version
/// and check-updates payloads carry the same value from this same
/// function only for older frontends — current UI reads status only.
fn system_upgrade_capability(cfg: &PanelConfig) -> Value {
    crate::self_upgrade::capability_json(cfg)
}

/// POST /api/v1/system/upgrade — admin only. Starts the async
/// download/verify/trigger pipeline and returns immediately;
/// progress is polled via /system/upgrade/status.
pub async fn system_upgrade(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let Some(Extension(user)) = auth else {
        return err_code(403, "无权执行面板升级");
    };
    if user.role_id != 0 {
        return err_code(403, "仅管理员可执行面板升级");
    }
    let version = str_field(&req, &["version", "targetVersion"]);
    if version.is_empty() {
        return err_msg("缺少目标版本号");
    }
    let confirm_downgrade = bool_field(&req, &["confirmDowngrade", "confirm_downgrade"], false);
    match crate::self_upgrade::start_upgrade(
        state.clone(),
        &version,
        confirm_downgrade,
        &user.username,
    ) {
        Ok(data) => {
            audit_backup(
                &state,
                &Some(Extension(user.clone())),
                "system.upgrade",
                &format!("version={version} actor={}", user.username),
            );
            ok(data)
        }
        Err(message) => err_msg(message),
    }
}

/// POST /api/v1/system/upgrade/status — admin only. Merged
/// in-memory + result.json state; survives the upgrade restart.
pub async fn system_upgrade_status(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
) -> ApiResult {
    let is_admin = matches!(auth, Some(Extension(ref u)) if u.role_id == 0);
    if !is_admin {
        return err_code(403, "仅管理员可查看面板升级状态");
    }
    ok(crate::self_upgrade::status_json(&state.cfg))
}

/// True when a version string carries a prerelease suffix (e.g. `4.3.1-rc18`,
/// `4.2.0-beta.1`), used to auto-default RC installs to the RC update channel.
pub(crate) fn is_prerelease_version(raw: &str) -> bool {
    parse_version(raw).is_some_and(|(_, _, _, pre)| !pre.is_empty())
}

/// Normalize a requested release channel. The frontend speaks
/// stable/dev; "rc" / "prerelease" are accepted as aliases for dev.
/// When `raw` is empty, defaults to `dev` if `current_version` is itself a
/// prerelease/RC build, or `stable` otherwise. Returns (cache key, label).
fn normalize_release_channel_for(
    raw: &str,
    current_version: &str,
) -> Option<(&'static str, &'static str)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => {
            if is_prerelease_version(current_version) {
                Some(("dev", "dev"))
            } else {
                Some(("stable", "stable"))
            }
        }
        "stable" => Some(("stable", "stable")),
        "dev" | "rc" => Some(("dev", "dev")),
        "prerelease" | "pre-release" | "beta" => Some(("dev", "prerelease")),
        _ => None,
    }
}

#[cfg(test)]
fn normalize_release_channel(raw: &str) -> Option<(&'static str, &'static str)> {
    normalize_release_channel_for(raw, "4.0.0")
}

#[derive(Clone)]
struct CachedUpdateCheck {
    latest_version: String,
    release_url: String,
    notes: String,
    releases: Vec<Value>,
    checked_at_ms: i64,
}

fn update_check_cache() -> &'static std::sync::Mutex<HashMap<&'static str, CachedUpdateCheck>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<HashMap<&'static str, CachedUpdateCheck>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn cached_update_check(channel_key: &str) -> Option<CachedUpdateCheck> {
    update_check_cache()
        .lock()
        .ok()
        .and_then(|guard| guard.get(channel_key).cloned())
}

/// Parse a GitHub releases list into the entries eligible for a
/// channel: `stable` keeps only non-prereleases (`prerelease == false`),
/// `dev` (RC/prerelease) keeps only prereleases (`prerelease == true`) so
/// RC installs stay strictly on the RC track instead of being pushed onto
/// same-core stable releases. Sorted newest-version-first; drafts dropped.
/// Only official project release URLs are ever returned to the UI
/// (the value comes from GitHub's html_url and is rendered as an href).
fn safe_release_url(raw: &str) -> String {
    const FALLBACK: &str = "https://github.com/yumaoss/flrx/releases";
    let t = raw.trim();
    if t.starts_with("https://github.com/yumaoss/flrx/releases/")
        && !t.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        t.to_string()
    } else {
        FALLBACK.to_string()
    }
}

fn parse_panel_releases(body: &Value, channel_key: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let Some(items) = body.as_array() else {
        return out;
    };
    for item in items {
        if item.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let prerelease = item
            .get("prerelease")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if channel_key == "stable" && prerelease {
            continue;
        }
        if channel_key == "dev" && !prerelease {
            continue;
        }
        let Some(tag) = item.get("tag_name").and_then(|v| v.as_str()) else {
            continue;
        };
        let version = tag.trim().trim_start_matches(['v', 'V']).to_string();
        if parse_version(&version).is_none() {
            continue;
        }
        let release_url = safe_release_url(
            item.get("html_url")
                .and_then(|v| v.as_str())
                .unwrap_or("https://github.com/yumaoss/flrx/releases"),
        );
        let notes: String = item
            .get("body")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .take(2000)
            .collect();
        out.push(json!({
            "version": version,
            "name": item.get("name").and_then(|v| v.as_str()).filter(|n| !n.trim().is_empty()).unwrap_or(tag),
            "publishedAt": item.get("published_at").and_then(|v| v.as_str()).unwrap_or(""),
            "prerelease": prerelease,
            "channel": if prerelease { "dev" } else { "stable" },
            "releaseUrl": release_url,
            "notes": notes,
        }));
    }
    out.sort_by(|a, b| {
        let av = a.get("version").and_then(|v| v.as_str()).unwrap_or("");
        let bv = b.get("version").and_then(|v| v.as_str()).unwrap_or("");
        version_is_newer(av, bv).cmp(&version_is_newer(bv, av))
    });
    out
}

/// Unauthenticated runtime version for the footer / stale-shell check.
/// Only the version string: no capability, latest-release or config data.
/// The login page footer and a stale PWA shell (whose session may be
/// gone) must be able to learn the backend version to self-heal.
pub async fn public_version(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> ApiResult {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state.check_rate_limit_ns("public_version_ip", &client_ip, 60, 60).await {
        return err_code(429, "请求过于频繁，请稍后再试");
    }
    ok(json!({ "currentVersion": current_panel_version(&state.cfg.version) }))
}

pub async fn system_version(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let current = current_panel_version(&state.cfg.version);
    let Some((channel_key, channel_label)) =
        normalize_release_channel_for(&str_field(&req, &["channel"]), &current)
    else {
        return err_msg("更新通道无效，可选 stable 或 dev/rc");
    };
    // Only report what a previous check-updates actually learned.
    // Without a cache entry the latest version is unknown — never
    // claim "already latest".
    match cached_update_check(channel_key) {
        Some(cached) => {
            let has_update = version_is_newer(&current, &cached.latest_version);
            ok(json!({
                "currentVersion": current,
                "latestVersion": cached.latest_version,
                "hasUpdate": has_update,
                "updateKnown": true,
                "checkedAt": cached.checked_at_ms,
                "channel": channel_label,
                "reason": if has_update {
                    "发现新版本，可点升级按钮在线升级"
                } else {
                    "当前已是最新版本"
                },
                "releaseUrl": safe_release_url(&cached.release_url),
                "notes": cached.notes,
                "capability": system_upgrade_capability(&state.cfg),
            }))
        }
        None => ok(json!({
            "currentVersion": current,
            "latestVersion": "",
            "hasUpdate": false,
            "updateKnown": false,
            "checkedAt": 0,
            "channel": channel_label,
            "reason": "尚未检查更新，点击“检查更新”获取最新版本",
            "releaseUrl": "https://github.com/yumaoss/flrx/releases",
            "notes": "",
            "capability": system_upgrade_capability(&state.cfg),
        })),
    }
}

/// Parse a semver-ish version ("v4.1.0", "4.0.0-rust") into
/// (major, minor, patch, prerelease). Missing components default to 0.
fn parse_version(raw: &str) -> Option<(u64, u64, u64, String)> {
    let t = raw.trim().trim_start_matches(['v', 'V']);
    if t.is_empty() {
        return None;
    }
    let (core, pre) = match t.split_once('-') {
        Some((c, p)) => (c, p.split('+').next().unwrap_or("").to_string()),
        None => (t.split('+').next().unwrap_or(t), String::new()),
    };
    let mut parts = [0u64; 3];
    for (i, part) in core.split('.').enumerate() {
        if i >= 3 {
            return None;
        }
        parts[i] = part.parse().ok()?;
    }
    Some((parts[0], parts[1], parts[2], pre))
}

fn split_alpha_num(s: &str) -> Option<(&str, u64)> {
    let idx = s.find(|c: char| c.is_ascii_digit())?;
    let (prefix, rest) = s.split_at(idx);
    if prefix.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((prefix, rest.parse::<u64>().ok()?))
}

fn compare_prerelease_str(a: &str, b: &str) -> std::cmp::Ordering {
    let parts_a: Vec<&str> = a.split('.').collect();
    let parts_b: Vec<&str> = b.split('.').collect();
    for i in 0..parts_a.len().max(parts_b.len()) {
        let (Some(x), Some(y)) = (parts_a.get(i), parts_b.get(i)) else {
            return parts_a.len().cmp(&parts_b.len());
        };
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(nx), Ok(ny)) => nx.cmp(&ny),
            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
            (Err(_), Err(_)) => match (split_alpha_num(x), split_alpha_num(y)) {
                (Some((px, nx)), Some((py, ny))) => px
                    .to_ascii_lowercase()
                    .cmp(&py.to_ascii_lowercase())
                    .then_with(|| nx.cmp(&ny)),
                _ => x.cmp(y),
            },
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    std::cmp::Ordering::Equal
}

/// True when `latest` is a newer release than `current`. A release
/// without a prerelease suffix outranks the same core with one; prerelease
/// suffixes compare naturally (`rc18` > `rc10` > `rc9`).
fn version_is_newer(current: &str, latest: &str) -> bool {
    let (Some(cur), Some(lat)) = (parse_version(current), parse_version(latest)) else {
        return false;
    };
    if (lat.0, lat.1, lat.2) != (cur.0, cur.1, cur.2) {
        return (lat.0, lat.1, lat.2) > (cur.0, cur.1, cur.2);
    }
    match (cur.3.is_empty(), lat.3.is_empty()) {
        (true, false) => false,
        (false, true) => true,
        _ => compare_prerelease_str(&lat.3, &cur.3) == std::cmp::Ordering::Greater,
    }
}

/// Current panel version. `FLYX_VERSION` may override the display
/// version, but the legacy "4.0.0-rust" default is not the real
/// binary version, so fall back to the Cargo package version.
fn current_panel_version(cfg_version: &str) -> String {
    if cfg_version.trim().is_empty() || cfg_version.trim() == "4.0.0-rust" {
        env!("CARGO_PKG_VERSION").to_string()
    } else {
        cfg_version.trim().to_string()
    }
}

pub async fn system_check_updates(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> ApiResult {
    let current = current_panel_version(&state.cfg.version);
    let Some((channel_key, channel_label)) =
        normalize_release_channel_for(&str_field(&req, &["channel"]), &current)
    else {
        return err_msg("更新通道无效，可选 stable 或 dev/rc");
    };
    // Really query GitHub; on any failure return an explicit error
    // instead of falsely reporting "already latest". The list endpoint
    // is used for both channels: stable filters prereleases out,
    // dev/prerelease keeps them.
    let resp = state
        .http
        .get("https://api.github.com/repos/yumaoss/flrx/releases?per_page=30")
        .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .header(header::ACCEPT, "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await;
    let mut resp = match resp {
        Ok(r) => r,
        Err(e) => return err_msg(format!("检查更新失败：无法连接 GitHub（{e}）")),
    };
    if !resp.status().is_success() {
        return err_msg(format!(
            "检查更新失败：GitHub 返回 HTTP {}（可能触发 API 限流，请稍后再试）",
            resp.status()
        ));
    }
    // Streamed with a hard cap (the 10 s request timeout bounds
    // time, not memory): resp.json() would buffer an unbounded
    // or gzip-inflated body before parsing.
    const MAX_UPDATE_CHECK_BYTES: usize = 4 * 1024 * 1024;
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_UPDATE_CHECK_BYTES as u64)
    {
        return err_msg("检查更新失败：GitHub 响应过大");
    }
    let mut raw: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if raw.len() + chunk.len() > MAX_UPDATE_CHECK_BYTES {
                    return err_msg("检查更新失败：GitHub 响应过大");
                }
                raw.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                return err_msg(format!("检查更新失败：读取 GitHub 响应失败（{e}）"));
            }
        }
    }
    let body: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => return err_msg(format!("检查更新失败：解析 GitHub Release 信息失败（{e}）")),
    };
    let releases = parse_panel_releases(&body, channel_key);
    let Some(latest_entry) = releases.first() else {
        return err_msg(if channel_key == "stable" {
            "检查更新失败：GitHub 上暂无稳定版发布"
        } else {
            "检查更新失败：GitHub 上暂无可用发布版本"
        });
    };
    let latest = latest_entry
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let release_url = safe_release_url(
        latest_entry
            .get("releaseUrl")
            .and_then(|v| v.as_str())
            .unwrap_or("https://github.com/yumaoss/flrx/releases"),
    );
    let notes = latest_entry
        .get("notes")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let has_update = version_is_newer(&current, &latest);
    let checked_at = Utc::now().timestamp_millis();
    if let Ok(mut guard) = update_check_cache().lock() {
        guard.insert(
            channel_key,
            CachedUpdateCheck {
                latest_version: latest.clone(),
                release_url: release_url.clone(),
                notes: notes.clone(),
                releases: releases.clone(),
                checked_at_ms: checked_at,
            },
        );
    }
    ok(json!({
        "currentVersion": current,
        "latestVersion": latest,
        "hasUpdate": has_update,
        "updateKnown": true,
        "checkedAt": checked_at,
        "channel": channel_label,
        "reason": if has_update {
            "发现新版本，可点升级按钮在线升级"
        } else {
            "当前已是最新版本"
        },
        "releaseUrl": release_url,
        "notes": notes,
        "capability": system_upgrade_capability(&state.cfg),
        "releases": releases,
    }))
}


/// Backup type selection. The settings UI offers six legacy types;
/// selecting all six (or sending no types) is a full backup and also
/// carries subscriptions / remote sources / node groups / templates,
/// which have no dedicated checkbox yet. Explicit new type names are
/// honoured for API callers.
fn backup_type_selected(types: &[String], name: &str) -> bool {
    const LEGACY: [&str; 6] = ["users", "nodes", "tunnels", "forwards", "configs", "inbounds"];
    if types.is_empty() || types.iter().any(|t| t == name) {
        return true;
    }
    let full_legacy = LEGACY.iter().all(|t| types.iter().any(|x| x == t));
    full_legacy
        && matches!(
            name,
            "subscriptions" | "remoteSources" | "nodeGroups" | "subscriptionTemplates"
        )
}

/// Notice carried by every export so the admin knows the secret
///口径 without reading docs: encrypted backups carry secret values,
/// plaintext backups mask them and restoring one requires re-filling.
const BACKUP_SECRET_NOTICE_ENCRYPTED: &str =
    "加密备份包含 secret 明文值（配置 secret、节点 secret、订阅凭据、用户密码哈希、入站凭据等），请妥善保管备份口令；Gist 令牌/备份密码、Cloudflare 故障转移令牌、通行证与 GitHub 绑定不在备份内，两步验证 secret 在加密备份内（管理员两步验证不从备份恢复），恢复后需重新填写/绑定";
const BACKUP_SECRET_NOTICE_MASKED: &str =
    "明文备份已掩码全部 secret（配置 secret、节点 secret、订阅 token/uuid/password、用户密码哈希、远程源 URL、入站凭据等显示为 ********）；恢复后这些 secret 需重新填写/重置，如需完整恢复请改用加密备份导出";

fn mask_json_string_field(obj: &mut serde_json::Map<String, Value>, field: &str) {
    if let Some(v) = obj.get(field).and_then(|v| v.as_str()) {
        if !v.trim().is_empty() {
            obj.insert(field.to_string(), json!(SECRET_MASK));
        }
    }
}

/// Credential-ish keys inside inbound settings/security/extra JSON.
fn is_credential_json_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    matches!(
        k.as_str(),
        "id" | "uuid" | "auth" | "shortid" | "shortids" | "psk" | "key" | "pass"
            | "decryption" | "encryption" | "acmednskey" | "acme_dns_key"
            | "authorization" | "cookie" | "seed" | "pluginopts" | "plugin_opts"
            | "plugin-opts"
    ) || k.ends_with("key")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("secret")
        || k.contains("token")
        || k.contains("private")
        || k.contains("credential")
}

fn scrub_credential_json(value: &mut Value) {
    match value {
        Value::Object(obj) => {
            for (k, v) in obj.iter_mut() {
                if is_credential_json_key(k) {
                    match v {
                        Value::String(s) if !s.trim().is_empty() => *s = SECRET_MASK.to_string(),
                        Value::Array(items) => {
                            for item in items.iter_mut() {
                                if let Value::String(s) = item {
                                    if !s.trim().is_empty() {
                                        *s = SECRET_MASK.to_string();
                                    }
                                } else {
                                    scrub_credential_json(item);
                                }
                            }
                        }
                        other => scrub_credential_json(other),
                    }
                } else {
                    scrub_credential_json(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_credential_json(item);
            }
        }
        _ => {}
    }
}

/// Mask credential values inside a JSON-string field (inbound
/// settings/security/extra). Unparseable non-empty content is masked
/// whole rather than leaked.
fn mask_json_string_credentials(obj: &mut serde_json::Map<String, Value>, field: &str) {
    let Some(raw) = obj.get(field).and_then(|v| v.as_str()).map(|s| s.to_string()) else {
        return;
    };
    if raw.trim().is_empty() {
        return;
    }
    match serde_json::from_str::<Value>(&raw) {
        Ok(mut parsed) => {
            scrub_credential_json(&mut parsed);
            obj.insert(field.to_string(), json!(parsed.to_string()));
        }
        Err(_) => {
            obj.insert(field.to_string(), json!(SECRET_MASK));
        }
    }
}

/// Plaintext-backup口径: no secret value leaves in a plaintext file.
/// Every known secret field is replaced with the mask; import skips
/// masked values (see backup_import) so a restore never plants the
/// mask as a live credential — the admin re-fills them instead.
fn mask_backup_secrets(payload: &mut serde_json::Map<String, Value>) {
    if let Some(cfgs) = payload.get_mut("configs").and_then(|v| v.as_object_mut()) {
        for (k, v) in cfgs.iter_mut() {
            if is_sensitive_config_key(k) {
                if let Value::String(s) = v {
                    if !s.trim().is_empty() {
                        *s = SECRET_MASK.to_string();
                    }
                }
            }
        }
    }
    let row_fields: [(&str, &[&str]); 6] = [
        ("users", &["pwd"]),
        ("nodes", &["secret"]),
        ("subscriptions", &["token", "uuid", "password"]),
        ("remoteSources", &["url", "userinfo"]),
        ("subscriptionTemplates", &["sourceUrl", "content"]),
        ("userTotp", &["secret", "recoveryHashes"]),
    ];
    for (table, fields) in row_fields {
        if let Some(rows) = payload.get_mut(table).and_then(|v| v.as_array_mut()) {
            for row in rows {
                if let Value::Object(obj) = row {
                    for field in fields {
                        mask_json_string_field(obj, field);
                    }
                }
            }
        }
    }
    for table in ["remoteSources", "subscriptionTemplates"] {
        if let Some(rows) = payload.get_mut(table).and_then(|v| v.as_array_mut()) {
            for row in rows {
                if let Value::Object(obj) = row {
                    if let Some(v) = obj.get("lastError").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                        if !v.trim().is_empty() {
                            obj.insert("lastError".to_string(), json!(redact_last_error(&v)));
                        }
                    }
                }
            }
        }
    }
    if let Some(rows) = payload.get_mut("nodeInbounds").and_then(|v| v.as_array_mut()) {
        for row in rows {
            if let Value::Object(obj) = row {
                // transport too: ws/grpc headers can carry
                // Authorization/Cookie values.
                for field in ["settings", "security", "extra", "transport"] {
                    mask_json_string_credentials(obj, field);
                }
            }
        }
    }
    // JSON-string option blobs can embed credentials too
    // (subscription options, group options, template builder).
    for (table, fields) in [
        ("subscriptions", &["options"][..]),
        ("nodeGroups", &["options"][..]),
        ("subscriptionTemplates", &["builderConfig"][..]),
    ] {
        if let Some(rows) = payload.get_mut(table).and_then(|v| v.as_array_mut()) {
            for row in rows {
                if let Value::Object(obj) = row {
                    for field in fields {
                        mask_json_string_credentials(obj, field);
                    }
                }
            }
        }
    }
}

pub async fn backup_export(
    state: State<AppState>,
    auth: Option<Extension<AuthUser>>,
    req: Json<Value>,
) -> impl IntoResponse {
    backup_export_inner(state, auth, req, false).await
}

/// Full-fidelity export for a caller that encrypts the returned body
/// itself before it leaves the panel (Gist upload with a backup
/// password, via `gist_backup::gist_backup_export`). The HTTP route
/// must never use this: a plaintext response body would carry every
/// secret. The plaintext Gist path uses `backup_export` instead, so
/// its secrets stay masked.
pub(crate) async fn backup_export_for_encrypted_envelope(
    state: State<AppState>,
    auth: Option<Extension<AuthUser>>,
    req: Json<Value>,
) -> impl IntoResponse {
    backup_export_inner(state, auth, req, true).await
}

async fn backup_export_inner(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
    caller_will_encrypt: bool,
) -> impl IntoResponse {
    // Secret口径 is decided up front: only an encrypted backup (a
    // password here, or a caller that encrypts the envelope itself)
    // carries secret values; a plaintext backup masks them all.
    let password = str_field(&req, &["password", "backupPassword"]);
    let include_secrets = caller_will_encrypt || !password.is_empty();
    let types: Vec<String> = req
        .get("types")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let has = |name: &str| backup_type_selected(&types, name);

    let Ok(conn) = state.db.get() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"code": -2, "msg": "数据库错误"})),
        )
            .into_response();
    };

    let mut export_error: Option<String> = None;
    let mut payload = serde_json::Map::new();
    payload.insert("version".into(), json!(state.cfg.version));
    payload.insert("exportedAt".into(), json!(Utc::now().timestamp_millis()));

    if has("configs") {
        let mut cfgs = serde_json::Map::new();
        let cfg_rows: Result<Vec<(String, String)>, String> = (|| {
            let mut stmt = conn
                .prepare("SELECT name, value FROM vite_config WHERE lower(name) != 'jwt_secret'")
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| e.to_string())?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
        })();
        match cfg_rows {
            Err(e) => {
                if export_error.is_none() {
                    export_error = Some(format!("读取备份配置失败，未生成不完整备份: {e}"));
                }
            }
            Ok(rows) => {
                for (k, v) in rows {
                    // Encrypted backup carries the GitHub secret as a
                    // plaintext value (import re-encrypts it under
                    // the restoring panel's master key), so a restore
                    // does not depend on migrating master.key. When
                    // it cannot be decrypted the ciphertext is kept
                    // and import reports it must be re-entered.
                    let canon = canonical_config_key(&k);
                    if canon == "jwt_secret" {
                        continue;
                    }
                    let v = if include_secrets && canon == "github_oauth_secret" {
                        state
                            .master_key
                            .decrypt(&state.jwt_secret, "github-oauth", b"github_oauth_secret", &v)
                            .ok()
                            .flatten()
                            .unwrap_or(v)
                    } else if include_secrets && crate::master_key::is_encrypted_config_key(&k) {
                        state
                            .master_key
                            .decrypt_config_value(&state.jwt_secret, &k, &v)
                            .ok()
                            .flatten()
                            .unwrap_or(v)
                    } else {
                        v
                    };
                    // Export under the canonical name (decrypt
                    // above used the stored name's AAD); the
                    // exact canonical row wins over variants.
                    if k == canon {
                        cfgs.insert(canon, json!(v));
                    } else {
                        cfgs.entry(canon).or_insert(json!(v));
                    }
                }
            }
        }
        // Probe points are entities now: export the current pool
        // synthesized into the legacy key (so an old panel can
        // restore it) instead of the stale stored row, and as a
        // first-class probePoints section below.
        let points = crate::probe_point::list_points(&conn);
        if !points.is_empty() || cfgs.contains_key(crate::probe_point::LEGACY_POOL_KEY) {
            cfgs.insert(
                crate::probe_point::LEGACY_POOL_KEY.to_string(),
                json!(crate::probe_point::legacy_pool_json(&conn)),
            );
        }
        payload.insert("configs".into(), Value::Object(cfgs));
    }

    // Tunnels ride along too: on rc a tunnel may bind a reference
    // point, and exporting the binding without the point section
    // would leave a dangling id on restore.
    if has("configs") || has("nodes") || has("tunnels") {
        let points: Vec<Value> = crate::probe_point::list_points(&conn)
            .iter()
            .map(|p| p.to_json())
            .collect();
        payload.insert("probePoints".into(), json!(points));
    }

    if has("users") {
        payload.insert("users".into(), dump_table(&conn, &mut export_error, "SELECT id, user, pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time FROM \"user\"", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "user": r.get::<_, String>(1)?,
                "pwd": r.get::<_, String>(2)?,
                "roleId": r.get::<_, i32>(3)?,
                "expTime": r.get::<_, i64>(4)?,
                "flow": r.get::<_, i64>(5)?,
                "flowMiB": r.get::<_, i64>(6)?,
                "inFlow": r.get::<_, i64>(7)?,
                "outFlow": r.get::<_, i64>(8)?,
                "flowResetTime": r.get::<_, i64>(9)?,
                "num": r.get::<_, i64>(10)?,
                "status": r.get::<_, i32>(11)?,
                "createdTime": r.get::<_, i64>(12)?,
            }))
        }));
    }

    if has("nodes") {
        payload.insert("nodes".into(), dump_table(&conn, &mut export_error, "SELECT id, name, secret, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, interface_name, remark, expiry_time, renewal_cycle, tcp_listen_addr, udp_listen_addr, inx, region, group_name, public_note, price, currency, traffic_quota_gb, traffic_calc, traffic_reset_day, created_time, COALESCE(download_via_panel, 0), COALESCE(forward_mode, 'agent'), COALESCE(probe_port, 0) FROM node", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "secret": r.get::<_, String>(2)?,
                "serverIp": r.get::<_, String>(3)?,
                "serverIpV4": r.get::<_, Option<String>>(4)?,
                "serverIpV6": r.get::<_, Option<String>>(5)?,
                "extraIPs": r.get::<_, Option<String>>(6)?,
                "port": r.get::<_, String>(7)?,
                "interfaceName": r.get::<_, Option<String>>(8)?,
                "remark": r.get::<_, Option<String>>(9)?,
                "expiryTime": r.get::<_, Option<i64>>(10)?,
                "renewalCycle": r.get::<_, Option<String>>(11)?,
                "tcpListenAddr": r.get::<_, String>(12)?,
                "udpListenAddr": r.get::<_, String>(13)?,
                "inx": r.get::<_, i64>(14)?,
                "region": r.get::<_, String>(15)?,
                "group": r.get::<_, String>(16)?,
                "publicNote": r.get::<_, String>(17)?,
                "price": r.get::<_, f64>(18)?,
                "currency": r.get::<_, String>(19)?,
                "trafficQuotaGb": r.get::<_, i64>(20)?,
                "trafficCalc": r.get::<_, String>(21)?,
                "trafficResetDay": r.get::<_, i64>(22)?,
                "createdTime": r.get::<_, i64>(23)?,
                "downloadViaPanel": r.get::<_, i64>(24)? != 0,
                "external": r.get::<_, String>(25)? == "external",
                "probePort": r.get::<_, i64>(26)?,
                }))
        }));
        // Per-node probe-point selection (custom flag + point ids);
        // points themselves ride the probePoints section.
        let selections = crate::probe_point::selections_by_node(&conn);
        if let Some(nodes) = payload.get_mut("nodes").and_then(|v| v.as_array_mut()) {
            for node in nodes.iter_mut() {
                let id = node.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                if let Some(ids) = selections.get(&id) {
                    if let Some(obj) = node.as_object_mut() {
                        obj.insert("latencyCustom".into(), json!(true));
                        obj.insert("latencyPointIds".into(), json!(ids));
                    }
                }
            }
        }
    }

    if has("tunnels") {
        payload.insert("tunnels".into(), dump_table(&conn, &mut export_error, "SELECT id, name, traffic_ratio, type, protocol, flow, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, created_time, COALESCE(hop_source_restrict, 1) FROM tunnel", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "trafficRatio": r.get::<_, f64>(2)?,
                "type": r.get::<_, i32>(3)?,
                "protocol": r.get::<_, String>(4)?,
                "flow": r.get::<_, i64>(5)?,
                "status": r.get::<_, i32>(6)?,
                "inIp": r.get::<_, Option<String>>(7)?,
                "inx": r.get::<_, i64>(8)?,
                "ipPreference": r.get::<_, String>(9)?,
                "probeTargetHost": r.get::<_, String>(10)?,
                "probeTargetPort": r.get::<_, i64>(11)?,
                "createdTime": r.get::<_, i64>(12)?,
                "hopSourceRestrict": r.get::<_, i64>(13)?,
            }))
        }));
    }

    if has("tunnels") || has("chainTunnels") {
        payload.insert("chainTunnels".into(), dump_table(&conn, &mut export_error, "SELECT id, tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip FROM chain_tunnel", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "tunnelId": r.get::<_, i64>(1)?,
                "chainType": r.get::<_, String>(2)?,
                "nodeId": r.get::<_, i64>(3)?,
                "port": r.get::<_, Option<i64>>(4)?,
                "strategy": r.get::<_, Option<String>>(5)?,
                "inx": r.get::<_, Option<i64>>(6)?,
                "protocol": r.get::<_, Option<String>>(7)?,
                "connectIp": r.get::<_, Option<String>>(8)?,
            }))
        }));
    }

    if has("forwards") {
        payload.insert("forwards".into(), dump_table(&conn, &mut export_error, "SELECT id, user_id, user_name, name, tunnel_id, remote_addr, in_flow, out_flow, status, inx, created_time, COALESCE(strategy, 'fifo'), COALESCE(paused_reason, '') FROM forward", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "userId": r.get::<_, i64>(1)?,
                "userName": r.get::<_, String>(2)?,
                "name": r.get::<_, String>(3)?,
                "tunnelId": r.get::<_, i64>(4)?,
                "remoteAddr": r.get::<_, String>(5)?,
                "inFlow": r.get::<_, i64>(6)?,
                "outFlow": r.get::<_, i64>(7)?,
                "status": r.get::<_, i32>(8)?,
                "inx": r.get::<_, i64>(9)?,
                "createdTime": r.get::<_, i64>(10)?,
                "strategy": r.get::<_, String>(11)?,
                "pausedReason": r.get::<_, String>(12)?,
            }))
        }));
    }

    if has("forwards") || has("forwardPorts") {
        payload.insert("forwardPorts".into(), dump_table(&conn, &mut export_error, "SELECT id, forward_id, node_id, port, in_ip, hop_index, target_addr FROM forward_port", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "forwardId": r.get::<_, i64>(1)?,
                "nodeId": r.get::<_, i64>(2)?,
                "port": r.get::<_, i64>(3)?,
                "inIp": r.get::<_, Option<String>>(4)?,
                "hopIndex": r.get::<_, i64>(5)?,
                "targetAddr": r.get::<_, String>(6)?,
            }))
        }));
        payload.insert("forwardUnblockPending".into(), dump_table(&conn, &mut export_error, "SELECT forward_id, node_id, port, created_time FROM forward_unblock_pending", |r| {
            Ok(json!({
                "forwardId": r.get::<_, i64>(0)?,
                "nodeId": r.get::<_, i64>(1)?,
                "port": r.get::<_, i64>(2)?,
                "createdTime": r.get::<_, i64>(3)?,
            }))
        }));
    }

    if has("users") {
        // TOTP: encrypted backups carry the decrypted secret (import
        // re-encrypts under the restoring panel's master key) plus
        // recovery-code hashes; plaintext backups mask both via
        // mask_backup_secrets. Admin rows are exported but never
        // imported (admin accounts are not restored from backups).
        let mut rows = Vec::new();
        let totp_rows: Result<Vec<(i64, String, String)>, String> = (|| {
            let mut stmt = conn
                .prepare("SELECT user_id, secret_enc, recovery_hashes FROM user_totp WHERE enabled = 1")
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
                })
                .map_err(|e| e.to_string())?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
        })();
        match totp_rows {
            Err(e) => {
                if export_error.is_none() {
                    export_error = Some(format!("读取备份两步验证数据失败，未生成不完整备份: {e}"));
                }
            }
            Ok(totp_rows) => {
                for (uid, enc, hashes) in totp_rows {
                    let secret = if include_secrets {
                        state
                            .master_key
                            .decrypt(&state.jwt_secret, "totp-secret", format!("user-totp:{uid}").as_bytes(), &enc)
                            .ok()
                            .flatten()
                            .unwrap_or(enc)
                    } else {
                        enc
                    };
                    rows.push(json!({
                        "userId": uid,
                        "secret": secret,
                        "recoveryHashes": hashes,
                    }));
                }
            }
        }
        payload.insert("userTotp".into(), json!(rows));
    }

    if has("users") || has("tunnels") || has("userTunnels") {
        payload.insert("userTunnels".into(), dump_table(&conn, &mut export_error, "SELECT id, user_id, tunnel_id, speed_id, num, flow, flow_mib, in_flow, out_flow, flow_reset_time, flow_reset_at, exp_time, status FROM user_tunnel", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "userId": r.get::<_, i64>(1)?,
                "tunnelId": r.get::<_, i64>(2)?,
                "speedId": r.get::<_, Option<i64>>(3)?,
                "num": r.get::<_, i64>(4)?,
                "flow": r.get::<_, i64>(5)?,
                "flowMiB": r.get::<_, i64>(6)?,
                "inFlow": r.get::<_, i64>(7)?,
                "outFlow": r.get::<_, i64>(8)?,
                "flowResetTime": r.get::<_, i64>(9)?,
                "flowResetAt": r.get::<_, i64>(10)?,
                "expTime": r.get::<_, i64>(11)?,
                "status": r.get::<_, i32>(12)?,
            }))
        }));
    }

    if has("nodes") || has("inbounds") || has("kernels") || has("nodeKernels") {
        payload.insert("nodeKernels".into(), dump_table(&conn, &mut export_error, "SELECT id, node_id, kernel_type, version, enabled, created_time, updated_time FROM node_kernel", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "nodeId": r.get::<_, i64>(1)?,
                "kernelType": r.get::<_, String>(2)?,
                "version": r.get::<_, String>(3)?,
                "enabled": r.get::<_, i32>(4)?,
                "createdTime": r.get::<_, i64>(5)?,
                "updatedTime": r.get::<_, i64>(6)?,
            }))
        }));
    }

    if has("nodes") || has("firewalls") || has("nodeFirewalls") {
        payload.insert("nodeFirewalls".into(), dump_table(&conn, &mut export_error, "SELECT node_id, enabled, config_json, updated_time FROM node_firewall", |r| {
            Ok(json!({
                "nodeId": r.get::<_, i64>(0)?,
                "enabled": r.get::<_, i32>(1)?,
                "configJson": r.get::<_, String>(2)?,
                "updatedTime": r.get::<_, i64>(3)?,
            }))
        }));
    }

    if has("nodes") || has("inbounds") || has("kernels") || has("nodeInbounds") {
        payload.insert("nodeInbounds".into(), dump_table(&conn, &mut export_error, "SELECT id, kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_address_mode, share_host, share_port, mux_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, inx, created_time, updated_time, outbound_id, split_rules, default_block, rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags, source_id, source_order, imported_name, COALESCE(external, 0) FROM node_inbound", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "kernelId": r.get::<_, i64>(1)?,
                "nodeId": r.get::<_, i64>(2)?,
                "name": r.get::<_, String>(3)?,
                "protocol": r.get::<_, String>(4)?,
                "listen": r.get::<_, String>(5)?,
                "port": r.get::<_, i64>(6)?,
                "transport": r.get::<_, String>(7)?,
                "security": r.get::<_, String>(8)?,
                "settings": r.get::<_, String>(9)?,
                "extra": r.get::<_, String>(10)?,
                "shareAddressMode": r.get::<_, String>(11)?,
                "shareHost": r.get::<_, String>(12)?,
                "sharePort": r.get::<_, i64>(13)?,
                "muxPort": r.get::<_, i64>(14)?,
                "remark": r.get::<_, String>(15)?,
                "relayOnly": r.get::<_, i32>(16)?,
                "acceptProxyProtocol": r.get::<_, i32>(17)?,
                "relayWhitelist": r.get::<_, i32>(18)?,
                "whitelistExtra": r.get::<_, String>(19)?,
                "enabled": r.get::<_, i32>(20)?,
                "inx": r.get::<_, i64>(21)?,
                "createdTime": r.get::<_, i64>(22)?,
                "updatedTime": r.get::<_, i64>(23)?,
                "outboundId": r.get::<_, i64>(24)?,
                "splitRules": r.get::<_, String>(25)?,
                "defaultBlock": r.get::<_, i32>(26)?,
                "rateUpMbps": r.get::<_, i64>(27)?,
                "rateDownMbps": r.get::<_, i64>(28)?,
                "outboundIpStrategy": r.get::<_, String>(29)?,
                "tags": r.get::<_, String>(30)?,
                "sourceId": r.get::<_, i64>(31)?,
                "sourceOrder": r.get::<_, i64>(32)?,
                "importedName": r.get::<_, String>(33)?,
                "external": r.get::<_, i32>(34)?,
            }))
        }));
    }


    if has("nodes") || has("inbounds") || has("kernels") || has("nodeInbounds") {
        // Relay lines are part of the inbound's subscription
        // identity; without them a restore loses every relay
        // line (and relay-only inbounds vanish from subs).
        payload.insert("nodeInboundRelays".into(), dump_table(&conn, &mut export_error, "SELECT id, inbound_id, forward_id, name, share_host, managed, direct_inbound, created_time FROM node_inbound_relay", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "inboundId": r.get::<_, i64>(1)?,
                "forwardId": r.get::<_, i64>(2)?,
                "name": r.get::<_, String>(3)?,
                "shareHost": r.get::<_, String>(4)?,
                "managed": r.get::<_, i32>(5)?,
                "directInbound": r.get::<_, i32>(6)?,
                "createdTime": r.get::<_, i64>(7)?,
            }))
        }));
    }

    if has("remoteSources") {
        payload.insert("remoteSources".into(), dump_table(&conn, &mut export_error, "SELECT id, name, url, interval_hours, relay_only, kind, role, enabled, last_fetch, last_error, node_count, userinfo, user_agent, created_time, updated_time FROM remote_source", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "url": r.get::<_, String>(2)?,
                "intervalHours": r.get::<_, i64>(3)?,
                "relayOnly": r.get::<_, i32>(4)?,
                "kind": r.get::<_, String>(5)?,
                "role": r.get::<_, String>(6)?,
                "enabled": r.get::<_, i32>(7)?,
                "lastFetch": r.get::<_, i64>(8)?,
                "lastError": r.get::<_, String>(9)?,
                "nodeCount": r.get::<_, i32>(10)?,
                "userinfo": r.get::<_, String>(11)?,
                "userAgent": r.get::<_, String>(12)?,
                "createdTime": r.get::<_, i64>(13)?,
                "updatedTime": r.get::<_, i64>(14)?,
            }))
        }));
    }

    if has("nodeGroups") {
        payload.insert("nodeGroups".into(), dump_table(&conn, &mut export_error, "SELECT id, name, source_all, inbound_ids, source_ids, options, inx, created_time, updated_time FROM node_group", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "sourceAll": r.get::<_, i32>(2)?,
                "inboundIds": r.get::<_, String>(3)?,
                "sourceIds": r.get::<_, String>(4)?,
                "options": r.get::<_, String>(5)?,
                "inx": r.get::<_, i64>(6)?,
                "createdTime": r.get::<_, i64>(7)?,
                "updatedTime": r.get::<_, i64>(8)?,
            }))
        }));
    }

    if has("subscriptionTemplates") {
        payload.insert("subscriptionTemplates".into(), dump_table(&conn, &mut export_error, "SELECT id, name, kind, content, builder_config, source_url, last_fetch, last_error, created_time, updated_time FROM subscription_template", |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "content": r.get::<_, String>(3)?,
                "builderConfig": r.get::<_, String>(4)?,
                "sourceUrl": r.get::<_, String>(5)?,
                "lastFetch": r.get::<_, i64>(6)?,
                "lastError": r.get::<_, String>(7)?,
                "createdTime": r.get::<_, i64>(8)?,
                "updatedTime": r.get::<_, i64>(9)?,
            }))
        }));
    }

    if has("subscriptions") {
        payload.insert("subscriptions".into(), dump_table(&conn, &mut export_error, "SELECT id, name, kind, token, uuid, password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, applied_active, upload_bytes, download_bytes, traffic_limit, reset_day, traffic_reset_time, traffic_since, max_online_ips, ip_action, ip_suspend_minutes, ip_suspended_until, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, updated_time FROM subscription", |r| {
            use crate::subscription_crypto::{decrypt_credential, CredentialKind};
            let decrypt = |kind, raw: String| -> rusqlite::Result<String> {
                decrypt_credential(
                    Some(state.master_key.as_ref()),
                    &state.jwt_secret,
                    kind,
                    &raw,
                )
                .map_err(|e| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e,
                    )))
                })
            };
            let token = decrypt(CredentialKind::Token, r.get::<_, String>(3)?)?;
            let uuid = decrypt(CredentialKind::Uuid, r.get::<_, String>(4)?)?;
            let password = decrypt(CredentialKind::Password, r.get::<_, String>(5)?)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "token": token,
                "uuid": uuid,
                "password": password,
                "sourceAll": r.get::<_, i32>(6)?,
                "inboundIds": r.get::<_, String>(7)?,
                "sourceIds": r.get::<_, String>(8)?,
                "groupIds": r.get::<_, String>(9)?,
                "options": r.get::<_, String>(10)?,
                "expireTime": r.get::<_, i64>(11)?,
                "enabled": r.get::<_, i32>(12)?,
                "appliedActive": r.get::<_, i32>(13)?,
                "uploadBytes": r.get::<_, i64>(14)?,
                "downloadBytes": r.get::<_, i64>(15)?,
                "trafficLimit": r.get::<_, i64>(16)?,
                "resetDay": r.get::<_, i64>(17)?,
                "trafficResetTime": r.get::<_, i64>(18)?,
                "trafficSince": r.get::<_, i64>(19)?,
                "maxOnlineIps": r.get::<_, i64>(20)?,
                "ipAction": r.get::<_, String>(21)?,
                "ipSuspendMinutes": r.get::<_, i64>(22)?,
                "ipSuspendedUntil": r.get::<_, i64>(23)?,
                "maxPullIps": r.get::<_, i64>(24)?,
                "remark": r.get::<_, String>(25)?,
                "pinned": r.get::<_, i32>(26)?,
                "groupName": r.get::<_, String>(27)?,
                "tags": r.get::<_, String>(28)?,
                "userId": r.get::<_, i64>(29)?,
                "inx": r.get::<_, i64>(30)?,
                "createdTime": r.get::<_, i64>(31)?,
                "updatedTime": r.get::<_, i64>(32)?,
            }))
        }));
    }

    if let Some(e) = export_error {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"code": -2, "msg": e})),
        )
            .into_response();
    }

    // M23: label exactly what this export contains. `includedTypes` is the
    // actual scope after dependency expansion, so selecting e.g. "tunnels"
    // cannot silently surprise the admin with chainTunnels/userTunnels.
    let included_types: Vec<String> = payload
        .keys()
        .filter(|k| k.as_str() != "version" && k.as_str() != "exportedAt")
        .cloned()
        .collect();
    let mut sensitive_categories: Vec<&str> = Vec::new();
    if let Some(cfgs) = payload.get("configs").and_then(|v| v.as_object()) {
        if cfgs.iter().any(|(k, v)| {
            is_sensitive_config_key(k)
                && v.as_str().is_some_and(|s| !s.trim().is_empty())
        }) {
            sensitive_categories.push("config_secrets");
        }
    }
    let non_empty = |key: &str| {
        payload
            .get(key)
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    };
    if non_empty("users") {
        sensitive_categories.push("user_password_hashes");
    }
    if non_empty("nodes") {
        sensitive_categories.push("node_secrets");
    }
    if non_empty("userTotp") {
        sensitive_categories.push("user_totp_secrets");
    }
    if non_empty("nodeInbounds") {
        sensitive_categories.push("inbound_credentials_and_private_keys");
    }
    if non_empty("subscriptions") {
        sensitive_categories.push("subscription_tokens_and_credentials");
    }
    if non_empty("remoteSources") {
        // Source URLs commonly embed access tokens.
        sensitive_categories.push("remote_source_urls");
    }
    if payload
        .get("subscriptionTemplates")
        .and_then(|v| v.as_array())
        .is_some_and(|rows| {
            rows.iter().any(|r| {
                r.get("sourceUrl")
                    .and_then(|v| v.as_str())
                    .is_some_and(|u| !u.trim().is_empty())
            })
        })
    {
        sensitive_categories.push("subscription_template_source_urls");
    }
    // Plaintext口径: mask every secret value before serialization.
    // `sensitiveCategories` then lists what was masked, and
    // `containsSecrets` describes the file as written (false once
    // masked), with `secretsMasked` + `secretNotice` telling the
    // admin a restore needs those secrets re-filled.
    let secrets_masked = !include_secrets && !sensitive_categories.is_empty();
    if !include_secrets {
        mask_backup_secrets(&mut payload);
    }
    let contains_secrets = include_secrets && !sensitive_categories.is_empty();
    let secret_notice = if include_secrets {
        BACKUP_SECRET_NOTICE_ENCRYPTED
    } else {
        BACKUP_SECRET_NOTICE_MASKED
    };
    payload.insert("requestedTypes".into(), json!(types));
    payload.insert("includedTypes".into(), json!(included_types.clone()));
    payload.insert("containsSecrets".into(), json!(contains_secrets));
    payload.insert("secretsMasked".into(), json!(secrets_masked));
    payload.insert("secretNotice".into(), json!(secret_notice));
    payload.insert(
        "sensitiveCategories".into(),
        json!(sensitive_categories.clone()),
    );

    let plain_body = serde_json::to_vec_pretty(&Value::Object(payload)).unwrap_or_default();
    // Release the pooled DB connection BEFORE spawning blocking encryption
    // and auditing (avoids pinning a connection across .await or deadlocking).
    drop(conn);
    let (body, encrypted) = if password.is_empty() {
        (plain_body, false)
    } else {
        let plain_for_enc = plain_body;
        let pwd_for_enc = password.clone();
        let enc_res = tokio::task::spawn_blocking(move || encrypt_backup(&plain_for_enc, &pwd_for_enc))
            .await
            .map_err(|e| format!("备份加密任务异常: {e}"))
            .and_then(|r| r.map_err(|e| e.to_string()));
        match enc_res {
            Ok(envelope) => {
                let mut outer = serde_json::to_value(&envelope).unwrap_or_else(|_| json!({}));
                if let Value::Object(ref mut obj) = outer {
                    obj.insert("encrypted".into(), json!(true));
                    obj.insert("containsSecrets".into(), json!(contains_secrets));
                    obj.insert("secretsMasked".into(), json!(secrets_masked));
                    obj.insert("secretNotice".into(), json!(secret_notice));
                    obj.insert(
                        "sensitiveCategories".into(),
                        json!(sensitive_categories.clone()),
                    );
                    obj.insert("exportedAt".into(), json!(Utc::now().timestamp_millis()));
                }
                (serde_json::to_vec_pretty(&outer).unwrap_or_default(), true)
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"code": -1, "msg": format!("备份加密失败: {e}（口令至少 8 位）")})),
                )
                    .into_response();
            }
        }
    };

    audit_backup(
        &state,
        &auth,
        "backup.export",
        &format!(
            "encrypted={encrypted} containsSecrets={contains_secrets} secretsMasked={secrets_masked} categories={} includedTypes={}",
            sensitive_categories.join(","),
            included_types.join(",")
        ),
    );

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    headers.insert(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"flyx-backup.json\"".parse().unwrap(),
    );
    headers.insert(
        "x-flyx-contains-secrets",
        if contains_secrets { "true" } else { "false" }
            .parse()
            .unwrap(),
    );
    headers.insert(
        "x-flyx-backup-encrypted",
        if encrypted { "true" } else { "false" }.parse().unwrap(),
    );
    // Lets the UI warn "明文备份 secret 已掩码，恢复后需重填" without
    // parsing the downloaded file.
    headers.insert(
        "x-flyx-secrets-masked",
        if secrets_masked { "true" } else { "false" }.parse().unwrap(),
    );
    (StatusCode::OK, headers, body).into_response()
}

/// Import id-list field in either stored form: CSV/JSON string
/// (our export) or a JSON array (hand-edited / other panels).
fn import_id_list(row: &Value, key: &str) -> String {
    match row.get(key) {
        Some(Value::Array(items)) => {
            let ids: Vec<i64> = items.iter().filter_map(|v| v.as_i64()).collect();
            serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into())
        }
        Some(Value::String(text)) => text.clone(),
        _ => "[]".to_string(),
    }
}

/// Import JSON-text field in either form: string (our export)
/// or inline object. None when the key is absent entirely, so
/// callers can keep the existing value instead of overwriting.
fn import_json_text(row: &Value, key: &str) -> Option<String> {
    match row.get(key) {
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Object(_)) | Some(Value::Array(_)) => {
            row.get(key).map(|v| v.to_string())
        }
        _ => None,
    }
}

pub async fn backup_import(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    // Encrypted envelope: decrypt first; control fields (types /
    // confirmSensitive) may ride on the outer object.
    let req = if req.get("format").and_then(|v| v.as_str()) == Some(BACKUP_ENVELOPE_FORMAT)
        || req.get("encrypted").and_then(|v| v.as_bool()) == Some(true)
    {
        let password = str_field(&req, &["password", "backupPassword"]);
        if password.is_empty() {
            return err_msg("这是加密备份，导入时必须提供 password");
        }
        let envelope: BackupEnvelope = match serde_json::from_value(req.clone()) {
            Ok(e) => e,
            Err(e) => return err_msg(format!("加密备份格式无效: {e}")),
        };
        let pwd_for_dec = password.clone();
        let plain = match tokio::task::spawn_blocking(move || decrypt_backup(&envelope, &pwd_for_dec))
            .await
            .map_err(|e| format!("备份解密任务异常: {e}"))
            .and_then(|r| r.map_err(|e| e.to_string()))
        {
            Ok(p) => p,
            Err(e) => return err_msg(format!("备份解密失败（口令错误或文件损坏）: {e}")),
        };
        let mut inner: Value = match serde_json::from_slice(&plain) {
            Ok(v) => v,
            Err(e) => return err_msg(format!("解密后的备份不是有效 JSON: {e}")),
        };
        if let Value::Object(ref mut obj) = inner {
            for key in ["types", "confirmSensitive", "confirm_sensitive"] {
                if let Some(v) = req.get(key) {
                    obj.insert(key.to_string(), v.clone());
                }
            }
        }
        inner
    } else {
        req
    };
    // H6: an unconfirmed import is a true preview: the whole import
    // runs inside the transaction (so counts and skippedSensitive are
    // exact) and is then rolled back — no entity, sensitive or
    // structural, is overwritten until confirmSensitive=true.
    let confirm_sensitive = req
        .get("confirmSensitive")
        .or_else(|| req.get("confirm_sensitive"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut skipped_sensitive: Vec<Value> = Vec::new();
    let mut import_errors: Vec<Value> = Vec::new();
    let mut import_error_total = 0i64;
    let types: Vec<String> = req
        .get("types")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let has = |name: &str| backup_type_selected(&types, name);

    let now = Utc::now().timestamp_millis();
    let mut configs_imported = 0i64;
    let mut users_imported = 0i64;
    let mut nodes_imported = 0i64;
    let mut probe_points_imported = 0i64;
    let mut probe_points_merged: Vec<String> = Vec::new();
    // Backup probe-point id -> landed id for every triple merge
    // (backup entry onto a stock id, stock twin into its keep
    // id). Node selections and tunnel bindings from the backup
    // are mapped through this before validation, so they follow
    // the merge instead of dangling or inheriting an unrelated
    // stock point that shares the backup id.
    let mut probe_point_id_remap: std::collections::HashMap<i64, i64> =
        std::collections::HashMap::new();
    let mut tunnels_imported = 0i64;
    let mut chain_tunnels_imported = 0i64;
    let mut forwards_imported = 0i64;
    let mut forward_ports_imported = 0i64;
    let mut forward_unblock_pending_imported = 0i64;
    let mut user_tunnels_imported = 0i64;
    let mut node_kernels_imported = 0i64;
    let mut node_inbounds_imported = 0i64;
    let mut admin_users_skipped = 0i64;
    let mut subscriptions_imported = 0i64;
    let mut remote_sources_imported = 0i64;
    let mut node_groups_imported = 0i64;
    let mut subscription_templates_imported = 0i64;
    // Nodes whose live row this import overwrites with a different
    // secret or forward_mode: their existing agent session was
    // authenticated under the old secret/mode and must be evicted
    // once the import commits (never on preview rollback).
    let mut nodes_to_evict: HashSet<i64> = HashSet::new();
    // A backup carrying the first-class probePoints section also
    // carries the synthesized legacy latency_targets config key
    // (for old panels). Applying both would double-apply the pool:
    // the legacy path matches by triple and deletes unselected
    // stock points, then the section upserts by (sparse) id,
    // duplicating / misaligning points. The section is
    // authoritative; the legacy key is skipped whenever it exists.
    let has_probe_points_section = req
        .get("probePoints")
        .is_some_and(|v| v.is_array());

    {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
            return err_code(-2, "开启导入事务失败");
        };

        if has("configs") {
            if let Some(cfgs) = req.get("configs").and_then(|v| v.as_object()) {
                // Canonicalize the legacy Turnstile alias before
                // the loop so key order cannot decide the winner:
                // a real cloudflare_secret_key wins, otherwise the
                // legacy value migrates onto the canonical key.
                let mut cfg_entries: Vec<(String, Value)> =
                    cfgs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                if let Some(pos) = cfg_entries
                    .iter()
                    .position(|(k, _)| k.trim().eq_ignore_ascii_case("turnstile_secret_key"))
                {
                    let (_, legacy_val) = cfg_entries.remove(pos);
                    let canonical_real = cfg_entries.iter().any(|(k, v)| {
                        k.trim().eq_ignore_ascii_case("cloudflare_secret_key")
                            && v.as_str().is_some_and(|t| {
                                !t.trim().is_empty() && t.trim() != SECRET_MASK
                            })
                    });
                    if !canonical_real {
                        cfg_entries.retain(|(k, _)| {
                            !k.trim().eq_ignore_ascii_case("cloudflare_secret_key")
                        });
                        cfg_entries.push(("cloudflare_secret_key".to_string(), legacy_val));
                    }
                }
                for (k, v) in &cfg_entries {
                    let k = k.as_str();
                    let v = v;
                    if has_probe_points_section
                        && canonical_config_key(k) == crate::probe_point::LEGACY_POOL_KEY
                    {
                        continue;
                    }
                    if canonical_config_key(k) == "jwt_secret" {
                        // Never importable, even confirmed: a known JWT
                        // secret is instant admin forgery.
                        skipped_sensitive.push(skipped_entry(
                            "config_secret",
                            k,
                            "jwt_secret 永不从备份导入",
                        ));
                        continue;
                    }
                    if is_legacy_ignored_config_key(k) {
                        // Retired proxy keys in an old backup: drop
                        // silently, do not store, do not report.
                        continue;
                    }
                    if !is_importable_config_key(k) {
                        skipped_sensitive.push(skipped_entry(
                            "config_unknown",
                            k,
                            "未知/运行时配置键不在导入白名单内，已丢弃",
                        ));
                        continue;
                    }
                    if (is_sensitive_config_key(k) || is_dangerous_config_key(k))
                        && !confirm_sensitive
                    {
                        skipped_sensitive.push(skipped_entry(
                            "config_secret",
                            k,
                            "敏感/危险配置需 confirmSensitive=true 才导入",
                        ));
                        continue;
                    }
                    if let Some(s) = v.as_str() {
                        // Masked plaintext-backup value: never plant
                        // the mask as a live secret; keep whatever is
                        // configured here and tell the admin to refill.
                        if is_sensitive_config_key(k) && s.trim() == SECRET_MASK {
                            skipped_sensitive.push(skipped_entry(
                                "config_secret",
                                k,
                                "明文备份中该 secret 已掩码，未导入；恢复后请在系统设置中重新填写",
                            ));
                            continue;
                        }
                        if canonical_config_key(k) == "geodata_files" {
                            if let Err(e) = validate_geodata_files_value(s) {
                                skipped_sensitive.push(skipped_entry("config_dangerous", k, &e));
                                continue;
                            }
                        }
                        if is_dangerous_config_key(k) {
                            // Same guarded path as a settings save:
                            // lockout protection cannot be bypassed
                            // by importing instead of saving.
                            match apply_guarded_config(&state, &tx, k, s) {
                                Ok(()) => configs_imported += 1,
                                Err(e) => skipped_sensitive
                                    .push(skipped_entry("config_dangerous", k, &e)),
                            }
                            continue;
                        }
                        // GitHub secret arrives as plaintext from an
                        // encrypted backup (or ciphertext from an old
                        // one): store it encrypted under this panel's
                        // master key, exactly like a settings save.
                        let canon = canonical_config_key(k);
                        let stored = match prepare_config_value(&state, &tx, &canon, s) {
                            Ok(stored) => stored,
                            Err(e) => {
                                skipped_sensitive.push(skipped_entry("config_secret", k, &e));
                                continue;
                            }
                        };
                        match tx.execute(
                            "INSERT INTO vite_config (name, value, time) VALUES (?1, ?2, ?3)
                             ON CONFLICT(name) DO UPDATE SET value = excluded.value, time = excluded.time",
                            params![canon, stored, now],
                        ) {
                            Ok(_) => {
                                configs_imported += 1;
                                if !canon.starts_with("status_theme_src_") {
                                    let _ = tx.execute(
                                        "DELETE FROM vite_config WHERE lower(name) = ?1 AND name != ?1",
                                        params![canon],
                                    );
                                }
                                if canon == "cloudflare_secret_key" {
                                    let _ = tx.execute(
                                        "DELETE FROM vite_config WHERE lower(name) = 'turnstile_secret_key'",
                                        [],
                                    );
                                }
                            }
                            Err(e) => record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "configs",
                                &e.to_string(),
                            ),
                        }
                    }
                }
            }
        }

        // A backup that enables CF Access without a complete team
        // domain / AUD would reject every login after restore; keep
        // the imported values but leave the feature disabled and say
        // so, instead of planting a lockout.
        if has("configs") && check_cf_access_combination(&tx).is_err() {
            if let Err(e) = set_config_value(&tx, "cf_access_enabled", "false") {
                record_import_error(
                    &mut import_errors,
                    &mut import_error_total,
                    "configs",
                    &format!("禁用不完整的 Cloudflare Access 配置失败: {e}"),
                );
            }
            skipped_sensitive.push(skipped_entry(
                "config_dangerous",
                "cf_access_enabled",
                "备份中 Cloudflare Access 配置不完整（团队域名/AUD），已保持禁用；补全后在系统设置中启用",
            ));
        }

        // Probe points: hosts are probe targets (SSRF surface), so
        // the section is dangerous-gated like the legacy
        // latency_targets config key. Imported before nodes so node
        // selections can reference them; node_id links to nodes
        // imported later are landed by the re-run after the nodes
        // section. A backup carrying only the legacy config key was
        // already converted in the configs section above; a backup
        // carrying both applies only this section (see
        // has_probe_points_section).
        if (has("configs") || has("nodes") || has("tunnels"))
            && req.get("probePoints").is_some()
        {
            if let Some(points) = req.get("probePoints").and_then(|v| v.as_array()) {
                if !confirm_sensitive {
                    if !points.is_empty() {
                        skipped_sensitive.push(skipped_entry(
                            "config_dangerous",
                            "probePoints",
                            "测点含探测目标地址，需 confirmSensitive=true 才导入",
                        ));
                    }
                } else {
                    match crate::probe_point::import_points(&tx, points, now) {
                        Ok(outcome) => {
                            probe_points_imported = outcome.upserted as i64;
                            // Triple merges onto stock ids are
                            // reported, never silent. (The
                            // post-nodes re-run below would
                            // re-report the same merges, so only
                            // this first run is captured.)
                            probe_points_merged = outcome.merged;
                            probe_point_id_remap = outcome.id_remap;
                        }
                        Err(e) => skipped_sensitive
                            .push(skipped_entry("config_dangerous", "probePoints", &e)),
                    }
                }
            }
        }

        if has("users") {
            if let Some(users) = req.get("users").and_then(|v| v.as_array()) {
                for u in users {
                    let id = u.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let uname = u.get("user").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let pwd = u.get("pwd").and_then(|v| v.as_str()).unwrap_or("");
                    let role_id = u.get("roleId").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    if role_id == 0 {
                        // Security stance: admin accounts (and their
                        // password hashes) are never restored from a
                        // backup, even with confirmSensitive. Report
                        // the skip instead of silently dropping it;
                        // the entry rides skippedSensitive so the UI
                        // shows it, but confirming will not restore it.
                        admin_users_skipped += 1;
                        skipped_sensitive.push(skipped_entry(
                            "admin_account",
                            if uname.is_empty() { "(unnamed admin)" } else { uname },
                            "管理员账号不从备份恢复（安全口径，确认敏感导入也不会恢复其密码）",
                        ));
                        continue;
                    }
                    if uname.is_empty() || pwd.is_empty() {
                        continue;
                    }
                    if pwd.trim() == SECRET_MASK {
                        skipped_sensitive.push(skipped_entry(
                            "user_password_hash",
                            uname,
                            "明文备份中密码哈希已掩码，未导入该用户；恢复后请重新创建用户或重置密码（完整恢复请用加密备份）",
                        ));
                        continue;
                    }
                    if confirm_sensitive && !password_hash_acceptable(pwd) {
                        skipped_sensitive.push(skipped_entry(
                            "user_password_hash",
                            uname,
                            "密码哈希格式不接受或 bcrypt cost 过高，整条拒绝（防弱口令种植/登录 CPU DoS）",
                        ));
                        continue;
                    }
                    let exp_time = u.get("expTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow = u.get("flow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_mib = u.get("flowMiB").and_then(|v| v.as_i64()).unwrap_or(0);
                    let in_flow = u.get("inFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let out_flow = u.get("outFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_reset_time = u.get("flowResetTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let num = u.get("num").and_then(|v| v.as_i64()).unwrap_or(0);
                    let status = u.get("status").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let created_time = u.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);

                    // Password hashes are sensitive: unconfirmed import
                    // keeps the existing hash (and does not invalidate
                    // sessions); a brand-new user is skipped entirely
                    // rather than created with a backup-supplied password.
                    let existing: Option<(String, i64)> = if id > 0 {
                        tx.query_row(
                            "SELECT pwd, password_changed_at FROM \"user\" WHERE id = ?1 AND role_id != 0",
                            params![id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .ok()
                    } else {
                        tx.query_row(
                            "SELECT pwd, password_changed_at FROM \"user\" WHERE user = ?1 AND role_id != 0",
                            params![uname],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .ok()
                    };
                    let (effective_pwd, pwd_changed_at, token_bump): (String, i64, i64) =
                        if confirm_sensitive {
                            (pwd.to_string(), now, 1)
                        } else {
                            match existing {
                                Some((old_pwd, old_changed)) => {
                                    skipped_sensitive.push(skipped_entry(
                                        "user_password_hash",
                                        uname,
                                        "未确认：保留现有密码哈希",
                                    ));
                                    (old_pwd, old_changed, 0)
                                }
                                None => {
                                    skipped_sensitive.push(skipped_entry(
                                        "user_password_hash",
                                        uname,
                                        "未确认：新用户不以备份密码创建，整条跳过",
                                    ));
                                    continue;
                                }
                            }
                        };

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO \"user\" (id, user, pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time, updated_time, password_changed_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                             ON CONFLICT(id) DO UPDATE SET
                                user = excluded.user,
                                pwd = excluded.pwd,
                                exp_time = excluded.exp_time,
                                flow = excluded.flow,
                                flow_mib = excluded.flow_mib,
                                in_flow = excluded.in_flow,
                                out_flow = excluded.out_flow,
                                flow_reset_time = excluded.flow_reset_time,
                                num = excluded.num,
                                status = excluded.status,
                                updated_time = excluded.updated_time,
                                password_changed_at = ?15,
                                token_version = token_version + ?16
                             WHERE \"user\".role_id != 0",
                            params![id, uname, effective_pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time, now, pwd_changed_at, token_bump],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO \"user\" (user, pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time, updated_time, password_changed_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                             ON CONFLICT(user) DO UPDATE SET
                                pwd = excluded.pwd,
                                exp_time = excluded.exp_time,
                                flow = excluded.flow,
                                flow_mib = excluded.flow_mib,
                                in_flow = excluded.in_flow,
                                out_flow = excluded.out_flow,
                                flow_reset_time = excluded.flow_reset_time,
                                num = excluded.num,
                                status = excluded.status,
                                updated_time = excluded.updated_time,
                                password_changed_at = ?14,
                                token_version = token_version + ?15
                             WHERE \"user\".role_id != 0",
                            params![uname, effective_pwd, role_id, exp_time, flow, flow_mib, in_flow, out_flow, flow_reset_time, num, status, created_time, now, pwd_changed_at, token_bump],
                        )
                    };
                    match res {
                        Ok(changed) if changed > 0 => users_imported += 1,
                        Ok(_) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "users",
                            "用户行未写入（目标为受保护的管理员行或冲突）",
                        ),
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "users",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("users") {
            if let Some(rows) = req.get("userTotp").and_then(|v| v.as_array()) {
                for row in rows {
                    let uid = row.get("userId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let secret = row.get("secret").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if uid <= 0 || secret.is_empty() {
                        continue;
                    }
                    if secret == SECRET_MASK {
                        skipped_sensitive.push(skipped_entry(
                            "user_totp_secret",
                            &format!("userId={uid}"),
                            "明文备份中两步验证 secret 已掩码，未导入；恢复后请重新开启两步验证（完整恢复请用加密备份）",
                        ));
                        continue;
                    }
                    if !confirm_sensitive {
                        skipped_sensitive.push(skipped_entry(
                            "user_totp_secret",
                            &format!("userId={uid}"),
                            "未确认：两步验证 secret 未导入",
                        ));
                        continue;
                    }
                    // Admin 2FA is never restored (admin accounts are
                    // not restored from backups at all).
                    let role: Option<i32> = tx
                        .query_row("SELECT role_id FROM \"user\" WHERE id = ?1", params![uid], |r| r.get(0))
                        .ok();
                    match role {
                        None => continue,
                        Some(0) => {
                            skipped_sensitive.push(skipped_entry(
                                "user_totp_secret",
                                &format!("userId={uid}"),
                                "管理员两步验证不从备份恢复，请重新开启",
                            ));
                            continue;
                        }
                        _ => {}
                    }
                    let Some(raw) = crate::totp::base32_decode(secret) else {
                        continue;
                    };
                    if raw.len() < 16 {
                        continue;
                    }
                    let hashes_raw = row
                        .get("recoveryHashes")
                        .and_then(|v| v.as_str())
                        .unwrap_or("[]");
                    let hashes: Vec<String> = serde_json::from_str::<Vec<String>>(hashes_raw)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                        .collect();
                    let Ok(enc) = crate::totp::encrypt_secret(&state.master_key, uid, secret) else {
                        continue;
                    };
                    if let Err(e) = tx.execute(
                        "INSERT INTO user_totp (user_id, enabled, secret_enc, pending_secret_enc, pending_expires_at, last_used_step, recovery_hashes, created_at, updated_at)
                         VALUES (?1, 1, ?2, '', 0, -1, ?3, ?4, ?4)
                         ON CONFLICT(user_id) DO UPDATE SET enabled = 1, secret_enc = excluded.secret_enc,
                            pending_secret_enc = '', pending_expires_at = 0,
                            recovery_hashes = excluded.recovery_hashes, updated_at = excluded.updated_at",
                        params![uid, enc, serde_json::to_string(&hashes).unwrap_or_else(|_| "[]".into()), now],
                    ) {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "user_totp",
                            &e.to_string(),
                        );
                    }
                }
            }
        }

        if has("nodes") {
            if let Some(nodes) = req.get("nodes").and_then(|v| v.as_array()) {
                for n in nodes {
                    let id = n.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = n.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let secret = n.get("secret").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let server_ip = n.get("serverIp").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if secret == SECRET_MASK {
                        skipped_sensitive.push(skipped_entry(
                            "node_secret",
                            name,
                            "明文备份中节点 secret 已掩码，未导入该节点；恢复后请重新创建节点/轮换 secret（完整恢复请用加密备份）",
                        ));
                        continue;
                    }
                    if name.is_empty() || server_ip.is_empty() || !is_valid_node_secret(secret) {
                        continue;
                    }
                    if !node_secret_strong_enough(secret) {
                        // Rejected even when confirmed: a weak secret lets
                        // anyone impersonate the node.
                        skipped_sensitive.push(skipped_entry(
                            "node_secret",
                            name,
                            "节点 secret 弱于 32 字符/熵不足，整条拒绝",
                        ));
                        continue;
                    }
                    // Unconfirmed: keep the existing node's secret; a new
                    // node is skipped rather than created with a
                    // backup-supplied secret.
                    let existing_secret: Option<String> = if id > 0 {
                        tx.query_row(
                            "SELECT secret FROM node WHERE id = ?1",
                            params![id],
                            |r| r.get(0),
                        )
                        .ok()
                    } else {
                        None
                    };
                    let effective_secret: String = if confirm_sensitive {
                        secret.to_string()
                    } else {
                        match existing_secret {
                            Some(old) => {
                                skipped_sensitive.push(skipped_entry(
                                    "node_secret",
                                    name,
                                    "未确认：保留现有节点 secret",
                                ));
                                old
                            }
                            None => {
                                skipped_sensitive.push(skipped_entry(
                                    "node_secret",
                                    name,
                                    "未确认：新节点不以备份 secret 创建，整条跳过",
                                ));
                                continue;
                            }
                        }
                    };
                    let secret = effective_secret.as_str();
                    let server_ip_v4 = n
                        .get("serverIpV4")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let server_ip_v6 = n
                        .get("serverIpV6")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let extra_ips = n
                        .get("extraIPs")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let interface_name = n
                        .get("interfaceName")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let remark = n.get("remark").and_then(|v| v.as_str());
                    let expiry_time = n.get("expiryTime").and_then(|v| v.as_i64());
                    let renewal_cycle = n.get("renewalCycle").and_then(|v| v.as_str());
                    let tcp_listen_addr = n
                        .get("tcpListenAddr")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("[::]");
                    let udp_listen_addr = n
                        .get("udpListenAddr")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("[::]");
                    let raw_port = n
                        .get("port")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("1-65535");
                    let port = if raw_port.is_empty() { "1-65535" } else { raw_port };
                    let inx = n.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let region = n.get("region").and_then(|v| v.as_str()).unwrap_or("");
                    let group_name = n.get("group").and_then(|v| v.as_str()).unwrap_or("");
                    let public_note = n.get("publicNote").and_then(|v| v.as_str()).unwrap_or("");
                    let price = n.get("price").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let currency = n.get("currency").and_then(|v| v.as_str()).unwrap_or("CNY");
                    let traffic_quota_gb = n.get("trafficQuotaGb").and_then(|v| v.as_i64()).unwrap_or(0);
                    let traffic_calc = n.get("trafficCalc").and_then(|v| v.as_str()).unwrap_or("");
                    let traffic_reset_day = n.get("trafficResetDay").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = n.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let raw_forward_mode = n
                        .get("forwardMode")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    if !raw_forward_mode.is_empty()
                        && raw_forward_mode != "agent"
                        && raw_forward_mode != "external"
                    {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "nodes",
                            &format!("节点 {name} forwardMode 非法（{raw_forward_mode}），未导入"),
                        );
                        continue;
                    }
                    let is_external = n.get("external").and_then(|v| v.as_bool()).unwrap_or(false)
                        || raw_forward_mode == "external";
                    // Old backups have no such field: default off.
                    let download_via_panel = if is_external {
                        0
                    } else {
                        match n.get("downloadViaPanel").or_else(|| n.get("download_via_panel")) {
                            Some(Value::Bool(b)) => i64::from(*b),
                            Some(v) => i64::from(v.as_i64().unwrap_or(0) != 0),
                            None => 0,
                        }
                    };
                    let forward_mode = if is_external { "external" } else { "agent" };
                    let probe_port = if is_external {
                        n.get("probePort")
                            .or_else(|| n.get("probe_port"))
                            .and_then(|v| v.as_i64())
                            .filter(|p| (0..=65535).contains(p))
                            .unwrap_or(0)
                    } else {
                        0
                    };

                    if let Err(e) = crate::routes::node::validate_node_fields(
                        name,
                        server_ip,
                        server_ip_v4.unwrap_or(""),
                        server_ip_v6.unwrap_or(""),
                        extra_ips.unwrap_or(""),
                        port,
                        interface_name.unwrap_or(""),
                        tcp_listen_addr,
                        udp_listen_addr,
                    ) {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "nodes",
                            &format!("节点 {name} 字段校验失败，未导入: {e}"),
                        );
                        continue;
                    }
                    let key_id = flyx_common::crypto::ws_auth_key_id(secret);

                    // Resurrecting/overwriting a live node supersedes
                    // any pending-uninstall tombstone for the imported
                    // secret or for the secret of a row this upsert
                    // replaces (matched by id or by secret): otherwise
                    // the tombstone stays latent while the live row
                    // matches, then fires on the kept agent once that
                    // match disappears (rotation / external switch).
                    // Reusing a deleted node's id with a different
                    // secret supersedes its tombstone too: no live
                    // row matches the old secret, so clearing by
                    // key_id alone would leave the tombstone armed
                    // under the resurrected id. The upsert and the
                    // tombstone clear run under a per-node savepoint
                    // in this same import transaction, clear only
                    // after the upsert succeeds: an upsert failure
                    // (e.g. the imported secret collides with a
                    // different live node) rolls this node back and
                    // leaves the tombstone armed — the node was not
                    // resurrected, so the pending uninstall is still
                    // owed — and a clear failure likewise rolls the
                    // upsert back instead of importing the node over
                    // a live tombstone. Other nodes in the import
                    // are unaffected either way.
                    let replaced_rows: Vec<(i64, String, String)> = match tx
                        .prepare(
                            "SELECT id, secret, COALESCE(forward_mode, 'agent')
                             FROM node WHERE id = ?1 OR secret = ?2",
                        )
                        .and_then(|mut stmt| {
                            stmt.query_map(params![id, secret], |r| {
                                Ok((
                                    r.get::<_, i64>(0)?,
                                    r.get::<_, String>(1)?,
                                    r.get::<_, String>(2)?,
                                ))
                            })
                            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
                        }) {
                        Ok(rows) => rows,
                        Err(e) => {
                            record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "nodes",
                                &format!("查询被覆盖节点失败，未导入该节点: {e}"),
                            );
                            continue;
                        }
                    };
                    // Session to revoke if this upsert lands: the row
                    // it actually overwrites (by id when id > 0, by
                    // secret conflict when id <= 0) when its secret
                    // or forward_mode changes under the live session.
                    let evict_candidate: Option<i64> = replaced_rows
                        .iter()
                        .find(|(row_id, row_secret, _)| {
                            if id > 0 {
                                *row_id == id
                            } else {
                                row_secret == secret
                            }
                        })
                        .filter(|(_, row_secret, row_mode)| {
                            row_secret != secret || row_mode != forward_mode
                        })
                        .map(|(row_id, _, _)| *row_id);
                    let mut clear_keys: Vec<String> = vec![key_id.clone()];
                    for (_, old, _) in &replaced_rows {
                        if !old.trim().is_empty() {
                            clear_keys.push(flyx_common::crypto::ws_auth_key_id(old));
                        }
                    }
                    clear_keys.sort();
                    clear_keys.dedup();
                    if let Err(e) = tx.execute_batch("SAVEPOINT flyx_import_node") {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "nodes",
                            &format!("开启节点导入 savepoint 失败，未导入该节点: {e}"),
                        );
                        continue;
                    }

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO node (id, name, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, interface_name, remark, expiry_time, renewal_cycle, tcp_listen_addr, udp_listen_addr, inx, region, group_name, public_note, price, currency, traffic_quota_gb, traffic_calc, traffic_reset_day, created_time, updated_time, status, forward_mode, download_via_panel, probe_port)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, 0, ?27, ?28, ?29)
                             ON CONFLICT(id) DO UPDATE SET
                                name = excluded.name,
                                secret = excluded.secret,
                                key_id = excluded.key_id,
                                server_ip = excluded.server_ip,
                                server_ip_v4 = excluded.server_ip_v4,
                                server_ip_v6 = excluded.server_ip_v6,
                                extra_ips = excluded.extra_ips,
                                port = excluded.port,
                                interface_name = excluded.interface_name,
                                remark = excluded.remark,
                                expiry_time = excluded.expiry_time,
                                renewal_cycle = excluded.renewal_cycle,
                                tcp_listen_addr = excluded.tcp_listen_addr,
                                udp_listen_addr = excluded.udp_listen_addr,
                                inx = excluded.inx,
                                region = excluded.region,
                                group_name = excluded.group_name,
                                public_note = excluded.public_note,
                                price = excluded.price,
                                currency = excluded.currency,
                                traffic_quota_gb = excluded.traffic_quota_gb,
                                traffic_calc = excluded.traffic_calc,
                                traffic_reset_day = excluded.traffic_reset_day,
                                forward_mode = excluded.forward_mode,
                                download_via_panel = excluded.download_via_panel,
                                probe_port = excluded.probe_port,
                                updated_time = excluded.updated_time",
                            params![
                                id, name, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips,
                                port, interface_name, remark, expiry_time, renewal_cycle,
                                tcp_listen_addr, udp_listen_addr, inx, region, group_name,
                                public_note, price, currency, traffic_quota_gb, traffic_calc,
                                traffic_reset_day, created_time, now, forward_mode, download_via_panel, probe_port
                            ],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO node (name, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips, port, interface_name, remark, expiry_time, renewal_cycle, tcp_listen_addr, udp_listen_addr, inx, region, group_name, public_note, price, currency, traffic_quota_gb, traffic_calc, traffic_reset_day, created_time, updated_time, status, forward_mode, download_via_panel, probe_port)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, 0, ?26, ?27, ?28)
                             ON CONFLICT(secret) DO UPDATE SET
                                name = excluded.name,
                                key_id = excluded.key_id,
                                server_ip = excluded.server_ip,
                                port = excluded.port,
                                forward_mode = excluded.forward_mode,
                                download_via_panel = excluded.download_via_panel,
                                probe_port = excluded.probe_port,
                                updated_time = excluded.updated_time",
                            params![
                                name, secret, key_id, server_ip, server_ip_v4, server_ip_v6, extra_ips,
                                port, interface_name, remark, expiry_time, renewal_cycle,
                                tcp_listen_addr, udp_listen_addr, inx, region, group_name,
                                public_note, price, currency, traffic_quota_gb, traffic_calc,
                                traffic_reset_day, created_time, now, forward_mode, download_via_panel, probe_port
                            ],
                        )
                    };
                    // Clear the superseded tombstone(s) only now
                    // that the upsert landed; any failure in either
                    // step rolls back to the savepoint, undoing
                    // this node alone (tombstone included).
                    let node_result = res.and_then(|_| {
                        if id > 0 {
                            crate::pending_uninstall::clear_in_tx(&tx, id, None)?;
                        }
                        for clear_key in &clear_keys {
                            crate::pending_uninstall::clear_by_key_id_in_tx(&tx, clear_key)?;
                        }
                        Ok(())
                    });
                    match node_result {
                        Ok(()) => {
                            match tx.execute_batch("RELEASE flyx_import_node") {
                                Ok(()) => {
                                    nodes_imported += 1;
                                    if let Some(evict_id) = evict_candidate {
                                        nodes_to_evict.insert(evict_id);
                                    }
                                    // Probe-point selection from the
                                    // backup row, when present. Ids
                                    // that do not resolve (points
                                    // section skipped/not selected)
                                    // are dropped and reported, never
                                    // planted as dangling references.
                                    if n.get("latencyCustom").is_some() {
                                        let node_row_id = if id > 0 {
                                            id
                                        } else {
                                            tx.query_row(
                                                "SELECT id FROM node WHERE secret = ?1",
                                                params![secret],
                                                |r| r.get::<_, i64>(0),
                                            )
                                            .unwrap_or(0)
                                        };
                                        if node_row_id > 0 {
                                            let custom = n
                                                .get("latencyCustom")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            if custom {
                                                let wanted: Vec<i64> = n
                                                    .get("latencyPointIds")
                                                    .and_then(|v| v.as_array())
                                                    .map(|arr| {
                                                        arr.iter()
                                                            .filter_map(|v| v.as_i64())
                                                            .collect()
                                                    })
                                                    .unwrap_or_default();
                                                let existing: std::collections::HashSet<i64> =
                                                    crate::probe_point::list_points(&tx)
                                                        .into_iter()
                                                        .map(|p| p.id)
                                                        .collect();
                                                // Map merged-away backup
                                                // ids to their landed id
                                                // first: unmapped, a
                                                // merged selection would
                                                // dangle (dropped) or
                                                // land on an unrelated
                                                // stock point sharing
                                                // the backup id.
                                                let mut resolved: Vec<i64> = Vec::new();
                                                let mut unresolved = 0usize;
                                                for pid in &wanted {
                                                    let mapped = probe_point_id_remap
                                                        .get(pid)
                                                        .copied()
                                                        .unwrap_or(*pid);
                                                    if existing.contains(&mapped) {
                                                        if !resolved.contains(&mapped) {
                                                            resolved.push(mapped);
                                                        }
                                                    } else {
                                                        unresolved += 1;
                                                    }
                                                }
                                                if unresolved > 0 {
                                                    skipped_sensitive.push(skipped_entry(
                                                        "config_dangerous",
                                                        name,
                                                        "备份中部分测点不存在（未导入测点段），该服务器的测点选择已按可解析部分恢复",
                                                    ));
                                                }
                                                if let Err(e) = crate::probe_point::set_node_selection(
                                                    &tx,
                                                    node_row_id,
                                                    Some(&resolved),
                                                    now,
                                                ) {
                                                    record_import_error(
                                                        &mut import_errors,
                                                        &mut import_error_total,
                                                        "nodes",
                                                        &format!("恢复测点选择失败: {e}"),
                                                    );
                                                }
                                            } else if let Err(e) =
                                                crate::probe_point::set_node_selection(
                                                    &tx, node_row_id, None, now,
                                                )
                                            {
                                                record_import_error(
                                                    &mut import_errors,
                                                    &mut import_error_total,
                                                    "nodes",
                                                    &format!("恢复测点选择失败: {e}"),
                                                );
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = tx.execute_batch(
                                        "ROLLBACK TO flyx_import_node; RELEASE flyx_import_node",
                                    );
                                    record_import_error(
                                        &mut import_errors,
                                        &mut import_error_total,
                                        "nodes",
                                        &format!(
                                            "提交节点导入 savepoint 失败，未导入该节点: {e}"
                                        ),
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            let _ = tx.execute_batch(
                                "ROLLBACK TO flyx_import_node; RELEASE flyx_import_node",
                            );
                            record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "nodes",
                                &e.to_string(),
                            );
                        }
                    }
                }
            }
        }

        // Land probe-point node_id links now that nodes exist.
        if confirm_sensitive && (has("configs") || has("nodes") || has("tunnels")) {
            if let Some(points) = req.get("probePoints").and_then(|v| v.as_array()) {
                match crate::probe_point::import_points(&tx, points, now) {
                    Ok(outcome) => {
                        // Merges were already reported from the
                        // first run; only fold in any remap this
                        // re-run adds (tunnel bindings below map
                        // through the combined table).
                        for (from_id, to_id) in outcome.id_remap {
                            probe_point_id_remap.entry(from_id).or_insert(to_id);
                        }
                    }
                    Err(e) => record_import_error(
                        &mut import_errors,
                        &mut import_error_total,
                        "probePoints",
                        &format!("测点关联服务器恢复失败: {e}"),
                    ),
                }
            }
        }

        if has("tunnels") {
            if let Some(tunnels) = req.get("tunnels").and_then(|v| v.as_array()) {
                for t in tunnels {
                    let id = t.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() {
                        continue;
                    }
                    let ratio = t.get("trafficRatio").and_then(|v| v.as_f64()).unwrap_or(1.0);
                    let typ = match t.get("type").and_then(|v| v.as_i64()).unwrap_or(1) {
                        1 => 1,
                        2 => 2,
                        other => {
                            record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "tunnels",
                                &format!("隧道 {name} 类型非法（{other}），未导入"),
                            );
                            continue;
                        }
                    };
                    let flow = t.get("flow").and_then(|v| v.as_i64()).unwrap_or(1);
                    let status = t.get("status").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let in_ip = t.get("inIp").and_then(|v| v.as_str());
                    let inx = t.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let ip_preference = match crate::routes::tunnel::validate_tunnel_ip_preference(
                        t.get("ipPreference").and_then(|v| v.as_str()).unwrap_or(""),
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "tunnels",
                                &format!("隧道 {name} {e}，未导入"),
                            );
                            continue;
                        }
                    };
                    let probe_target_host = t
                        .get("probeTargetHost")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    let probe_target_port = t
                        .get("probeTargetPort")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    if let Err(e) = crate::routes::tunnel::validate_tunnel_probe_target(
                        probe_target_host,
                        probe_target_port,
                    ) {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "tunnels",
                            &format!("隧道 {name} {e}，未导入"),
                        );
                        continue;
                    }
                    // Old backups have no field: default auto (1).
                    // Invalid values also fall back to auto rather
                    // than silently disabling the restriction.
                    let hop_source_restrict = match t
                        .get("hopSourceRestrict")
                        .or_else(|| t.get("hop_source_restrict"))
                        .and_then(|v| {
                            v.as_i64()
                                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                        })
                    {
                        Some(v @ 0..=2) => v,
                        _ => 1,
                    };
                    let created_time = t.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO tunnel (id, name, traffic_ratio, type, protocol, flow, created_time, updated_time, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, engine, hop_source_restrict)
                             VALUES (?1, ?2, ?3, ?4, 'nft', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'nft', ?14)
                             ON CONFLICT(id) DO UPDATE SET
                                name = excluded.name,
                                type = excluded.type,
                                traffic_ratio = excluded.traffic_ratio,
                                flow = excluded.flow,
                                updated_time = excluded.updated_time,
                                status = excluded.status,
                                in_ip = excluded.in_ip,
                                inx = excluded.inx,
                                ip_preference = excluded.ip_preference,
                                probe_target_host = excluded.probe_target_host,
                                probe_target_port = excluded.probe_target_port,
                                hop_source_restrict = excluded.hop_source_restrict",
                            params![id, name, ratio, typ, flow, created_time, now, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, hop_source_restrict],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO tunnel (name, traffic_ratio, type, protocol, flow, created_time, updated_time, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, engine, hop_source_restrict)
                             VALUES (?1, ?2, ?3, 'nft', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'nft', ?13)",
                            params![name, ratio, typ, flow, created_time, now, status, in_ip, inx, ip_preference, probe_target_host, probe_target_port, hop_source_restrict],
                        )
                    };
                    match res {
                        Ok(_) => tunnels_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "tunnels",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("tunnels") || has("chainTunnels") {
            if let Some(chains) = req.get("chainTunnels").and_then(|v| v.as_array()) {
                let mut cleared_tunnels = HashSet::new();
                let mut seen_chain_nodes: HashMap<i64, HashSet<i64>> = HashMap::new();
                for ct in chains {
                    let id = ct.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let tunnel_id = ct.get("tunnelId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = ct.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let chain_type = ct.get("chainType").and_then(|v| v.as_str()).unwrap_or("1");
                    if tunnel_id <= 0 || node_id <= 0 {
                        continue;
                    }
                    if !matches!(chain_type, "1" | "2" | "3") {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "chain_tunnels",
                            &format!("链路 tunnel_id={tunnel_id} chainType 非法（{chain_type}），已跳过"),
                        );
                        continue;
                    }
                    let tunnel_type: Option<i64> = tx
                        .query_row(
                            "SELECT type FROM tunnel WHERE id = ?1",
                            params![tunnel_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .ok()
                        .flatten();
                    let Some(tunnel_type) = tunnel_type else {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "chain_tunnels",
                            &format!("链路引用不存在的隧道 tunnel_id={tunnel_id}，已跳过"),
                        );
                        continue;
                    };
                    if tunnel_type == 1 && chain_type != "1" {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "chain_tunnels",
                            &format!("端口转发隧道 {tunnel_id} 不支持 chainType={chain_type} 链路，已跳过"),
                        );
                        continue;
                    }
                    let node_mode: Option<String> = tx
                        .query_row(
                            "SELECT COALESCE(forward_mode, 'agent') FROM node WHERE id = ?1",
                            params![node_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .ok()
                        .flatten();
                    let Some(node_mode) = node_mode else {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "chain_tunnels",
                            &format!("链路引用不存在的节点 node_id={node_id}，已跳过"),
                        );
                        continue;
                    };
                    if node_mode == "external" && chain_type != "1" {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "chain_tunnels",
                            &format!("外部入口节点 {node_id} 不能作为中转/出口，已跳过"),
                        );
                        continue;
                    }
                    if !seen_chain_nodes
                        .entry(tunnel_id)
                        .or_default()
                        .insert(node_id)
                    {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "chain_tunnels",
                            &format!("隧道 {tunnel_id} 重复引用节点 {node_id}，已跳过"),
                        );
                        continue;
                    }
                    let port = ct.get("port").and_then(|v| v.as_i64());
                    if let Some(p) = port {
                        if !(1..=65535).contains(&p) {
                            record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "chain_tunnels",
                                &format!("链路端口非法（{p}），已跳过"),
                            );
                            continue;
                        }
                    }
                    let inx = ct.get("inx").and_then(|v| v.as_i64());
                    if let Some(i) = inx {
                        if i < 0 {
                            record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "chain_tunnels",
                                "链路顺序号不能为负数，已跳过",
                            );
                            continue;
                        }
                    }
                    if cleared_tunnels.insert(tunnel_id) {
                        let _ = tx.execute("DELETE FROM chain_tunnel WHERE tunnel_id = ?1", params![tunnel_id]);
                    }
                    let strategy = ct.get("strategy").and_then(|v| v.as_str());
                    let protocol = ct.get("protocol").and_then(|v| v.as_str());
                    let connect_ip = ct.get("connectIp").and_then(|v| v.as_str());
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO chain_tunnel (id, tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                             ON CONFLICT(id) DO UPDATE SET
                                tunnel_id = excluded.tunnel_id,
                                chain_type = excluded.chain_type,
                                node_id = excluded.node_id,
                                port = excluded.port,
                                strategy = excluded.strategy,
                                inx = excluded.inx,
                                protocol = excluded.protocol,
                                connect_ip = excluded.connect_ip",
                            params![id, tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO chain_tunnel (tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![tunnel_id, chain_type, node_id, port, strategy, inx, protocol, connect_ip],
                        )
                    };
                    match res {
                        Ok(_) => chain_tunnels_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "chain_tunnels",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("forwards") {
            if let Some(forwards) = req.get("forwards").and_then(|v| v.as_array()) {
                for f in forwards {
                    let id = f.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let user_id = f.get("userId").and_then(|v| v.as_i64()).unwrap_or(1);
                    let user_name = f.get("userName").and_then(|v| v.as_str()).unwrap_or("admin_user");
                    let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let tunnel_id = f.get("tunnelId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let remote_addr = f.get("remoteAddr").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() || tunnel_id <= 0 || parse_multi_target(remote_addr).is_err() {
                        continue;
                    }
                    if !confirm_sensitive && target_is_private(remote_addr) {
                        skipped_sensitive.push(skipped_entry(
                            "private_target_forward",
                            &format!("{name} -> {remote_addr}"),
                            "私网/回环/元数据目标需 confirmSensitive=true 才导入",
                        ));
                        continue;
                    }
                    let in_flow = f.get("inFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let out_flow = f.get("outFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    // Only 0/1 are valid forward states; out-of-range values
                    // fail closed to paused. Missing field (very old backup)
                    // keeps the historical active default.
                    let status = match f.get("status").and_then(|v| v.as_i64()) {
                        Some(1) => 1,
                        Some(_) => 0,
                        None => 1,
                    };
                    let paused_reason = if status == 1 {
                        ""
                    } else {
                        match f.get("pausedReason").and_then(|v| v.as_str()) {
                            Some("quota") => crate::db::FORWARD_PAUSE_QUOTA,
                            Some("manual") => crate::db::FORWARD_PAUSE_MANUAL,
                            _ => "",
                        }
                    };
                    let inx = f.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = f.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let strategy = flyx_common::protocol::normalized_strategy(
                        f.get("strategy").and_then(|v| v.as_str()).unwrap_or("fifo"),
                    );

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO forward (id, user_id, user_name, name, tunnel_id, remote_addr, strategy, in_flow, out_flow, created_time, updated_time, status, inx, paused_reason)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                             ON CONFLICT(id) DO UPDATE SET
                                user_id = excluded.user_id,
                                user_name = excluded.user_name,
                                name = excluded.name,
                                tunnel_id = excluded.tunnel_id,
                                remote_addr = excluded.remote_addr,
                                strategy = excluded.strategy,
                                in_flow = excluded.in_flow,
                                out_flow = excluded.out_flow,
                                updated_time = excluded.updated_time,
                                status = excluded.status,
                                inx = excluded.inx,
                                paused_reason = excluded.paused_reason",
                            params![id, user_id, user_name, name, tunnel_id, remote_addr, strategy, in_flow, out_flow, created_time, now, status, inx, paused_reason],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO forward (user_id, user_name, name, tunnel_id, remote_addr, strategy, in_flow, out_flow, created_time, updated_time, status, inx, paused_reason)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                            params![user_id, user_name, name, tunnel_id, remote_addr, strategy, in_flow, out_flow, created_time, now, status, inx, paused_reason],
                        )
                    };
                    match res {
                        Ok(_) => forwards_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "forwards",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("forwards") || has("forwardPorts") {
            if let Some(fps) = req.get("forwardPorts").and_then(|v| v.as_array()) {
                let mut cleared_forwards = HashSet::new();
                for fp in fps {
                    let id = fp.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let forward_id = fp.get("forwardId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = fp.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let port = fp.get("port").and_then(|v| v.as_i64()).unwrap_or(0);
                    let in_ip = fp.get("inIp").and_then(|v| v.as_str());
                    let hop_index = fp.get("hopIndex").and_then(|v| v.as_i64()).unwrap_or(0);
                    let target_addr = fp.get("targetAddr").and_then(|v| v.as_str()).unwrap_or("");
                    if forward_id <= 0 || node_id <= 0 || !(1..=65535).contains(&port) {
                        continue;
                    }
                    if !confirm_sensitive
                        && !target_addr.trim().is_empty()
                        && target_is_private(target_addr)
                    {
                        skipped_sensitive.push(skipped_entry(
                            "private_target_forward_port",
                            &format!("forward {forward_id} -> {target_addr}"),
                            "私网/回环/元数据目标需 confirmSensitive=true 才导入",
                        ));
                        continue;
                    }
                    if cleared_forwards.insert(forward_id) {
                        let _ = tx.execute("DELETE FROM forward_port WHERE forward_id = ?1", params![forward_id]);
                    }
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO forward_port (id, forward_id, node_id, port, in_ip, hop_index, target_addr)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                             ON CONFLICT(id) DO UPDATE SET
                                forward_id = excluded.forward_id,
                                node_id = excluded.node_id,
                                port = excluded.port,
                                in_ip = excluded.in_ip,
                                hop_index = excluded.hop_index,
                                target_addr = excluded.target_addr",
                            params![id, forward_id, node_id, port, in_ip, hop_index, target_addr],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO forward_port (forward_id, node_id, port, in_ip, hop_index, target_addr)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                            params![forward_id, node_id, port, in_ip, hop_index, target_addr],
                        )
                    };
                    match res {
                        Ok(_) => forward_ports_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "forward_ports",
                            &e.to_string(),
                        ),
                    }
                }
            }
            let mut imported_pending_keys: std::collections::HashSet<(i64, i64, i64)> =
                std::collections::HashSet::new();
            if let Some(pendings) = req.get("forwardUnblockPending").and_then(|v| v.as_array()) {
                for p in pendings {
                    let forward_id = p.get("forwardId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = p.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let port = p.get("port").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = p
                        .get("createdTime")
                        .and_then(|v| v.as_i64())
                        .filter(|&v| v > 0)
                        .unwrap_or(now);
                    if forward_id <= 0 || node_id <= 0 || !(1..=65535).contains(&port) {
                        continue;
                    }
                    match tx.execute(
                        "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(forward_id, node_id, port) DO UPDATE SET
                            created_time = excluded.created_time",
                        params![forward_id, node_id, port, created_time],
                    ) {
                        Ok(_) => {
                            imported_pending_keys.insert((forward_id, node_id, port));
                        }
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "forward_unblock_pending",
                            &e.to_string(),
                        ),
                    }
                }
            }
            // Drop stale/mismatched/paused/external pending unblock entries after import.
            if let Err(e) = tx.execute(
                "DELETE FROM forward_unblock_pending
                 WHERE NOT EXISTS (
                     SELECT 1 FROM forward_port fp
                     JOIN forward f ON f.id = fp.forward_id
                     JOIN node n ON n.id = fp.node_id
                     WHERE fp.forward_id = forward_unblock_pending.forward_id
                       AND fp.node_id = forward_unblock_pending.node_id
                       AND fp.port = forward_unblock_pending.port
                       AND f.status = 1
                       AND COALESCE(n.forward_mode, 'agent') != 'external'
                 )",
                [],
            ) {
                record_import_error(
                    &mut import_errors,
                    &mut import_error_total,
                    "forward_unblock_pending_prune",
                    &e.to_string(),
                );
            }
            // Count only imported rows that survived pruning.
            for (fid, nid, port) in imported_pending_keys {
                let exists: i64 = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3)",
                        params![fid, nid, port],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if exists != 0 {
                    forward_unblock_pending_imported += 1;
                }
            }
        }

        if has("users") || has("tunnels") || has("userTunnels") {
            if let Some(uts) = req.get("userTunnels").and_then(|v| v.as_array()) {
                for ut in uts {
                    let user_id = ut.get("userId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let tunnel_id = ut.get("tunnelId").and_then(|v| v.as_i64()).unwrap_or(0);
                    if user_id <= 0 || tunnel_id <= 0 {
                        continue;
                    }
                    let speed_id = ut.get("speedId").and_then(|v| v.as_i64());
                    let num = ut.get("num").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow = ut.get("flow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_mib = ut.get("flowMiB").and_then(|v| v.as_i64()).unwrap_or(0);
                    let in_flow = ut.get("inFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let out_flow = ut.get("outFlow").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_reset_time = ut.get("flowResetTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let flow_reset_at = ut.get("flowResetAt").and_then(|v| v.as_i64()).unwrap_or(0);
                    let exp_time = ut.get("expTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let status = ut.get("status").and_then(|v| v.as_i64()).unwrap_or(1) as i32;

                    match tx.execute(
                            "INSERT INTO user_tunnel (user_id, tunnel_id, speed_id, num, flow, flow_mib, in_flow, out_flow, flow_reset_time, flow_reset_at, exp_time, status)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                             ON CONFLICT(user_id, tunnel_id) DO UPDATE SET
                                speed_id = excluded.speed_id,
                                num = excluded.num,
                                flow = excluded.flow,
                                flow_mib = excluded.flow_mib,
                                in_flow = excluded.in_flow,
                                out_flow = excluded.out_flow,
                                flow_reset_time = excluded.flow_reset_time,
                                flow_reset_at = excluded.flow_reset_at,
                                exp_time = excluded.exp_time,
                                status = excluded.status",
                            params![user_id, tunnel_id, speed_id, num, flow, flow_mib, in_flow, out_flow, flow_reset_time, flow_reset_at, exp_time, status],
                    ) {
                        Ok(_) => user_tunnels_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "user_tunnels",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("nodes") || has("inbounds") || has("kernels") || has("nodeKernels") {
            if let Some(nks) = req.get("nodeKernels").and_then(|v| v.as_array()) {
                for nk in nks {
                    let id = nk.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = nk.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let kernel_type = nk.get("kernelType").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if node_id <= 0 || kernel_type.is_empty() {
                        continue;
                    }
                    let version = nk.get("version").and_then(|v| v.as_str()).unwrap_or("latest");
                    if !kernel_version_valid(version)
                        || !matches!(kernel_type, "xray" | "singbox" | "snell" | "mieru")
                    {
                        skipped_sensitive.push(skipped_entry(
                            "node_kernel",
                            &format!("{kernel_type} {version}"),
                            "内核类型或版本格式不合法，未导入（版本会拼入下载 URL）",
                        ));
                        continue;
                    }
                    // Version-compat gate on import/restore:
                    // known-bad / below-minimum versions are not
                    // imported at all. Over-maximum / prerelease
                    // versions import but WITHOUT confirmation
                    // (version_risk_confirmed_for reset below, like
                    // restored firewalls stay unconfirmed): sync
                    // stays blocked with a prompt until the admin
                    // explicitly confirms in the kernel page, so a
                    // backup cannot silently install an unverified
                    // kernel version.
                    if let crate::kernel::compat::VersionGate::Blocked(reason) =
                        crate::kernel::compat::evaluate_version(kernel_type, version, Some(false))
                    {
                        skipped_sensitive.push(skipped_entry(
                            "node_kernel",
                            &format!("{kernel_type} {version}"),
                            &format!("{reason}，未导入"),
                        ));
                        continue;
                    }
                    let enabled = nk.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let created_time = nk.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);

                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO node_kernel (id, node_id, kernel_type, version, enabled, version_risk_confirmed_for, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, ?7)
                             ON CONFLICT(node_id, kernel_type) DO UPDATE SET
                                version = excluded.version,
                                enabled = excluded.enabled,
                                version_risk_confirmed_for = '',
                                updated_time = excluded.updated_time",
                            params![id, node_id, kernel_type, version, enabled, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO node_kernel (node_id, kernel_type, version, enabled, version_risk_confirmed_for, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, '', ?5, ?6)
                             ON CONFLICT(node_id, kernel_type) DO UPDATE SET
                                version = excluded.version,
                                enabled = excluded.enabled,
                                version_risk_confirmed_for = '',
                                updated_time = excluded.updated_time",
                            params![node_id, kernel_type, version, enabled, created_time, now],
                        )
                    };
                    match res {
                        Ok(_) => node_kernels_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "node_kernels",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("nodes") || has("firewalls") || has("nodeFirewalls") {
            if let Some(fws) = req.get("nodeFirewalls").and_then(|v| v.as_array()) {
                for fw in fws {
                    let node_id = fw.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    if node_id <= 0 {
                        continue;
                    }
                    let cfg_json = fw.get("configJson").and_then(|v| v.as_str()).unwrap_or("{}");
                    let Ok(parsed_cfg) = serde_json::from_str::<flyx_common::firewall::FirewallConfig>(cfg_json) else {
                        skipped_sensitive.push(skipped_entry(
                            "node_firewall",
                            &format!("node_id={node_id}"),
                            "防火墙配置 JSON 解析失败，未导入",
                        ));
                        continue;
                    };
                    if let Err(e) = flyx_common::firewall::validate_firewall_config(&parsed_cfg) {
                        skipped_sensitive.push(skipped_entry(
                            "node_firewall",
                            &format!("node_id={node_id}"),
                            &format!("防火墙配置校验失败，未导入: {e}"),
                        ));
                        continue;
                    }
                    let enabled = fw.get("enabled").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let canonical = serde_json::to_string(&parsed_cfg).unwrap_or_else(|_| "{}".into());
                    // Restored firewalls stay unconfirmed (confirmed=0) so an imported
                    // backup cannot silently lock out SSH on a migrated host before review.
                    // Operator acknowledgements (SSH key-login confirmation, warning
                    // "已知悉" acks + snapshot) are not carried over either: they were
                    // made against the old host/config and must be re-made after restore.
                    // The old row's last_error / last_applied_hash / pending expiry
                    // are cleared too (FW-43): a restored node must not immediately
                    // badge with the previous host's failure.
                    if let Err(e) = tx.execute(
                        "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json, last_applied_hash, last_error, updated_time)
                         VALUES (?1, ?2, 0, ?3, '', '', '', ?4)
                         ON CONFLICT(node_id) DO UPDATE SET
                            enabled = excluded.enabled,
                            confirmed = 0,
                            config_json = excluded.config_json,
                            pending_config_json = '',
                            pending_expires_at = 0,
                            last_applied_hash = '',
                            last_error = '',
                            ssh_key_login_confirmed = 0,
                            ssh_key_login_confirmed_ports = '',
                            ssh_key_login_confirmed_fingerprint = '',
                            ssh_key_login_confirmed_at = 0,
                            warning_acks_json = '',
                            last_warnings_json = '',
                            updated_time = excluded.updated_time",
                        params![node_id, enabled, canonical, now],
                    ) {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "node_firewalls",
                            &e.to_string(),
                        );
                    }
                }
            }
        }

        if has("nodes") || has("inbounds") || has("kernels") || has("nodeInbounds") {
            if let Some(nis) = req.get("nodeInbounds").and_then(|v| v.as_array()) {
                for ni in nis {
                    let id = ni.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let kernel_id = ni.get("kernelId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let node_id = ni.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = ni.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let protocol = ni.get("protocol").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let port = ni.get("port").and_then(|v| v.as_i64()).unwrap_or(0);
                    let source_id = ni.get("sourceId").and_then(|v| v.as_i64()).unwrap_or(0);
                    // Older backups have no external flag: kernel/node
                    // 0 rows are imported nodes by construction.
                    let external: i32 = match ni.get("external") {
                        Some(v) => {
                            if v.as_i64().unwrap_or(0) != 0 || v.as_bool().unwrap_or(false) {
                                1
                            } else {
                                0
                            }
                        }
                        None => {
                            if kernel_id == 0 && node_id == 0 {
                                1
                            } else {
                                0
                            }
                        }
                    };
                    let external = if source_id > 0 { 1 } else { external };
                    let source_order = ni.get("sourceOrder").and_then(|v| v.as_i64()).unwrap_or(0);
                    let imported_name = ni.get("importedName").and_then(|v| v.as_str()).unwrap_or("");
                    // Local inbounds need kernel+node; remote-source
                    // inbounds legitimately carry kernel_id/node_id 0
                    // with a source_id.
                    let local_ok = kernel_id > 0 && node_id > 0 && external == 0;
                    let remote_ok = kernel_id == 0 && node_id == 0 && (source_id > 0 || external != 0);
                    if !(local_ok || remote_ok) || name.is_empty() || protocol.is_empty() || !(1..=65535).contains(&port) {
                        continue;
                    }
                    let listen = ni.get("listen").and_then(|v| v.as_str()).unwrap_or("::");
                    let transport = ni.get("transport").and_then(|v| v.as_str()).unwrap_or("");
                    let mut security = ni.get("security").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let mut settings = ni.get("settings").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let extra = ni.get("extra").and_then(|v| v.as_str()).unwrap_or("");
                    if security.contains(SECRET_MASK)
                        || settings.contains(SECRET_MASK)
                        || extra.contains(SECRET_MASK)
                    {
                        // Never plant the mask as a live credential
                        // (a known ******** SS password): skip the
                        // whole inbound, like every other category.
                        skipped_sensitive.push(skipped_entry(
                            "inbound_credentials",
                            name,
                            "明文备份中入站凭据已掩码，整条跳过不种掩码凭据；恢复后请重新创建入站（完整恢复请用加密备份）",
                        ));
                        continue;
                    }
                    // extra is deep-merged into kernel config: apply
                    // the same protected-path validation as a save.
                    let extra_value = match if extra.trim().is_empty() {
                        Ok(json!({}))
                    } else {
                        serde_json::from_str::<Value>(extra)
                    } {
                        Ok(v) => crate::kernel::render::normalize_extra(&v),
                        Err(e) => {
                            skipped_sensitive.push(skipped_entry(
                                "inbound_extra",
                                name,
                                &format!("extra 不是合法 JSON，整条跳过: {e}"),
                            ));
                            continue;
                        }
                    };
                    if let Err(e) = crate::kernel::render::validate_advanced_extra(&extra_value) {
                        skipped_sensitive.push(skipped_entry(
                            "inbound_extra",
                            name,
                            &format!("高级配置校验失败，整条跳过: {e}"),
                        ));
                        continue;
                    }
                    let share_address_mode = ni.get("shareAddressMode").and_then(|v| v.as_str()).unwrap_or("auto");
                    let share_host = ni.get("shareHost").and_then(|v| v.as_str()).unwrap_or("");
                    let share_port = ni.get("sharePort").and_then(|v| v.as_i64()).unwrap_or(0);
                    let mux_port = ni.get("muxPort").and_then(|v| v.as_i64()).unwrap_or(0);
                    let remark = ni.get("remark").and_then(|v| v.as_str()).unwrap_or("");
                    let relay_only = ni.get("relayOnly").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let accept_pp = ni.get("acceptProxyProtocol").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let relay_wl = ni.get("relayWhitelist").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let wl_extra = ni.get("whitelistExtra").and_then(|v| v.as_str()).unwrap_or("");
                    let enabled = ni.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let inx = ni.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = ni.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let outbound_id = ni.get("outboundId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let split_rules = ni.get("splitRules").and_then(|v| v.as_str()).unwrap_or("");
                    let default_block = ni.get("defaultBlock").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let rate_up_mbps = ni.get("rateUpMbps").and_then(|v| v.as_i64()).unwrap_or(0);
                    let rate_down_mbps = ni.get("rateDownMbps").and_then(|v| v.as_i64()).unwrap_or(0);
                    let outbound_ip_strategy = ni.get("outboundIpStrategy").and_then(|v| v.as_str()).unwrap_or("auto");
                    let tags = ni.get("tags").and_then(|v| v.as_str()).unwrap_or("");

                    // Certificate paths outside the M10 allowlist are
                    // stripped even when confirmed; kernels would reject
                    // them at render time anyway.
                    let (cleaned_security, stripped_paths) = strip_disallowed_cert_paths(&security);
                    if !stripped_paths.is_empty() {
                        security = cleaned_security;
                        for path in &stripped_paths {
                            skipped_sensitive.push(skipped_entry(
                                "inbound_cert_path",
                                &format!("{name}: {path}"),
                                "证书路径不在允许目录内，已剥离",
                            ));
                        }
                    }
                    // Inbound settings/security carry credentials and
                    // private keys (Reality/WireGuard/PSK). Unconfirmed:
                    // keep the existing inbound's, skip brand-new ones.
                    if !confirm_sensitive {
                        let existing: Option<(String, String)> = if id > 0 {
                            tx.query_row(
                                "SELECT settings, security FROM node_inbound WHERE id = ?1",
                                params![id],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )
                            .ok()
                        } else {
                            None
                        };
                        match existing {
                            Some((old_settings, old_security)) => {
                                skipped_sensitive.push(skipped_entry(
                                    "inbound_credentials",
                                    name,
                                    "未确认：保留现有入站 settings/security",
                                ));
                                settings = old_settings;
                                security = old_security;
                            }
                            None => {
                                skipped_sensitive.push(skipped_entry(
                                    "inbound_credentials",
                                    name,
                                    "未确认：新入站不以备份凭据创建，整条跳过",
                                ));
                                continue;
                            }
                        }
                    }

                    // Local rows must pass the same protocol/
                    // transport/security/settings/extra validator as
                    // inbound_create; otherwise a hostile confirmed
                    // backup can plant configs the normal save path
                    // refuses (relying only on later render failure).
                    if local_ok {
                        let ktype: Option<String> = tx
                            .query_row(
                                "SELECT kernel_type FROM node_kernel WHERE id = ?1",
                                params![kernel_id],
                                |r| r.get(0),
                            )
                            .ok();
                        let Some(ktype) = ktype.filter(|k: &String| !k.trim().is_empty()) else {
                            skipped_sensitive.push(skipped_entry(
                                "inbound_config",
                                name,
                                "入站所属内核不存在，整条跳过",
                            ));
                            continue;
                        };
                        let parse_obj = |raw: &str, label: &str| -> Result<Value, String> {
                            if raw.trim().is_empty() {
                                return Ok(json!({}));
                            }
                            serde_json::from_str::<Value>(raw)
                                .map_err(|e| format!("{label} 不是合法 JSON: {e}"))
                        };
                        let validated = (|| -> Result<(), String> {
                            let transport_v = parse_obj(&transport, "transport")?;
                            let security_v = parse_obj(&security, "security")?;
                            let settings_v = parse_obj(&settings, "settings")?;
                            crate::kernel::render::validate_inbound_combo_pub(
                                &ktype,
                                &protocol,
                                &transport_v,
                                &security_v,
                                &settings_v,
                                &extra_value,
                            )
                        })();
                        if let Err(e) = validated {
                            skipped_sensitive.push(skipped_entry(
                                "inbound_config",
                                name,
                                &format!("入站配置校验失败，整条跳过: {e}"),
                            ));
                            continue;
                        }
                    }
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO node_inbound (id, kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_address_mode, share_host, share_port, mux_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, inx, created_time, updated_time, outbound_id, split_rules, default_block, rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags, source_id, source_order, imported_name, external)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35)
                             ON CONFLICT(id) DO UPDATE SET
                                kernel_id = excluded.kernel_id,
                                node_id = excluded.node_id,
                                name = excluded.name,
                                protocol = excluded.protocol,
                                listen = excluded.listen,
                                port = excluded.port,
                                transport = excluded.transport,
                                security = excluded.security,
                                settings = excluded.settings,
                                extra = excluded.extra,
                                share_address_mode = excluded.share_address_mode,
                                share_host = excluded.share_host,
                                share_port = excluded.share_port,
                                mux_port = excluded.mux_port,
                                remark = excluded.remark,
                                relay_only = excluded.relay_only,
                                accept_proxy_protocol = excluded.accept_proxy_protocol,
                                relay_whitelist = excluded.relay_whitelist,
                                whitelist_extra = excluded.whitelist_extra,
                                enabled = excluded.enabled,
                                inx = excluded.inx,
                                updated_time = excluded.updated_time,
                                outbound_id = excluded.outbound_id,
                                split_rules = excluded.split_rules,
                                default_block = excluded.default_block,
                                rate_up_mbps = excluded.rate_up_mbps,
                                rate_down_mbps = excluded.rate_down_mbps,
                                outbound_ip_strategy = excluded.outbound_ip_strategy,
                                tags = excluded.tags,
                                source_id = excluded.source_id,
                                source_order = excluded.source_order,
                                imported_name = excluded.imported_name,
                                external = excluded.external",
                            params![
                                id, kernel_id, node_id, name, protocol, listen, port, transport,
                                security, settings, extra, share_address_mode, share_host, share_port,
                                mux_port, remark, relay_only, accept_pp, relay_wl, wl_extra, enabled,
                                inx, created_time, now, outbound_id, split_rules, default_block,
                                rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags,
                                source_id, source_order, imported_name, external
                            ],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_address_mode, share_host, share_port, mux_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, inx, created_time, updated_time, outbound_id, split_rules, default_block, rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags, source_id, source_order, imported_name, external)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34)",
                            params![
                                kernel_id, node_id, name, protocol, listen, port, transport,
                                security, settings, extra, share_address_mode, share_host, share_port,
                                mux_port, remark, relay_only, accept_pp, relay_wl, wl_extra, enabled,
                                inx, created_time, now, outbound_id, split_rules, default_block,
                                rate_up_mbps, rate_down_mbps, outbound_ip_strategy, tags,
                                source_id, source_order, imported_name, external
                            ],
                        )
                    };
                    match res {
                        Ok(_) => node_inbounds_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "node_inbounds",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }


        if has("nodes") || has("inbounds") || has("kernels") || has("nodeInbounds") {
            match req.get("nodeInboundRelays").and_then(|v| v.as_array()) {
                Some(rows) => {
                    for row in rows {
                        let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                        let inbound_id = row.get("inboundId").and_then(|v| v.as_i64()).unwrap_or(0);
                        let forward_id = row.get("forwardId").and_then(|v| v.as_i64()).unwrap_or(0);
                        let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let share_host = row.get("shareHost").and_then(|v| v.as_str()).unwrap_or("");
                        let managed = row.get("managed").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                        let direct_inbound = row.get("directInbound").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                        let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                        let refs_ok = inbound_id > 0 && forward_id > 0
                            && tx.query_row("SELECT COUNT(*) FROM node_inbound WHERE id = ?1", params![inbound_id], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0
                            && tx.query_row("SELECT COUNT(*) FROM forward WHERE id = ?1", params![forward_id], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0;
                        if !refs_ok {
                            record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "node_inbound_relays",
                                &format!("relay {id} 引用的入站/转发不存在，已跳过"),
                            );
                            continue;
                        }
                        let res = if id > 0 {
                            tx.execute(
                                "INSERT INTO node_inbound_relay (id, inbound_id, forward_id, name, share_host, managed, direct_inbound, created_time)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                                 ON CONFLICT(id) DO UPDATE SET inbound_id = excluded.inbound_id,
                                    forward_id = excluded.forward_id, name = excluded.name,
                                    share_host = excluded.share_host, managed = excluded.managed,
                                    direct_inbound = excluded.direct_inbound",
                                params![id, inbound_id, forward_id, name, share_host, managed, direct_inbound, created_time],
                            )
                        } else {
                            tx.execute(
                                "INSERT INTO node_inbound_relay (inbound_id, forward_id, name, share_host, managed, direct_inbound, created_time)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                                 ON CONFLICT(forward_id) DO UPDATE SET inbound_id = excluded.inbound_id,
                                    name = excluded.name, share_host = excluded.share_host,
                                    managed = excluded.managed, direct_inbound = excluded.direct_inbound",
                                params![inbound_id, forward_id, name, share_host, managed, direct_inbound, created_time],
                            )
                        };
                        if let Err(e) = res {
                            record_import_error(
                                &mut import_errors,
                                &mut import_error_total,
                                "node_inbound_relays",
                                &e.to_string(),
                            );
                        }
                    }
                }
                None => {
                    // Old backup without the relay section:
                    // restoring inbounds alone loses relay lines.
                    skipped_sensitive.push(skipped_entry(
                        "node_inbound_relays",
                        "",
                        "该备份不含入站中继线（nodeInboundRelays，旧版备份），恢复后中继线需手动重建",
                    ));
                }
            }
        }

        if has("remoteSources") {
            if let Some(rows) = req.get("remoteSources").and_then(|v| v.as_array()) {
                for row in rows {
                    let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let url = row.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if url == SECRET_MASK {
                        skipped_sensitive.push(skipped_entry(
                            "remote_source_url",
                            name,
                            "明文备份中远程源 URL 已掩码，未导入该远程源；恢复后请重新填写 URL（完整恢复请用加密备份）",
                        ));
                        continue;
                    }
                    if name.is_empty() || !(url.starts_with("https://") || url.starts_with("http://")) {
                        continue;
                    }
                    // Source URLs often embed access tokens: unconfirmed
                    // import keeps the existing URL, new sources skip.
                    let effective_url: String = if confirm_sensitive {
                        url.to_string()
                    } else {
                        let existing: Option<String> = if id > 0 {
                            tx.query_row(
                                "SELECT url FROM remote_source WHERE id = ?1",
                                params![id],
                                |r| r.get(0),
                            )
                            .ok()
                        } else {
                            None
                        };
                        match existing {
                            Some(old) => {
                                skipped_sensitive.push(skipped_entry(
                                    "remote_source_url",
                                    name,
                                    "未确认：保留现有远程源 URL",
                                ));
                                old
                            }
                            None => {
                                skipped_sensitive.push(skipped_entry(
                                    "remote_source_url",
                                    name,
                                    "未确认：新远程源不以备份 URL 创建，整条跳过",
                                ));
                                continue;
                            }
                        }
                    };
                    let interval_hours = row.get("intervalHours").and_then(|v| v.as_i64()).unwrap_or(6).clamp(1, 720);
                    let relay_only = row.get("relayOnly").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let kind = row.get("kind").and_then(|v| v.as_str()).unwrap_or("subscription");
                    let role = row.get("role").and_then(|v| v.as_str()).unwrap_or("landing");
                    let enabled = row.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let user_agent = row.get("userAgent").and_then(|v| v.as_str()).unwrap_or("");
                    let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO remote_source (id, name, url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                             ON CONFLICT(id) DO UPDATE SET name = excluded.name, url = excluded.url,
                                interval_hours = excluded.interval_hours, relay_only = excluded.relay_only,
                                kind = excluded.kind, role = excluded.role, enabled = excluded.enabled,
                                user_agent = excluded.user_agent, updated_time = excluded.updated_time",
                            params![id, name, effective_url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO remote_source (name, url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                            params![name, effective_url, interval_hours, relay_only, kind, role, enabled, user_agent, created_time, now],
                        )
                    };
                    match res {
                        Ok(_) => remote_sources_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "remote_sources",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("nodeGroups") {
            if let Some(rows) = req.get("nodeGroups").and_then(|v| v.as_array()) {
                for row in rows {
                    let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() {
                        continue;
                    }
                    let source_all = row.get("sourceAll").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let inbound_ids = import_id_list(row, "inboundIds");
                    let source_ids = import_id_list(row, "sourceIds");
                    let options = import_json_text(row, "options").unwrap_or_else(|| "{}".into());
                    if crate::kernel::subscription::validate_subscription_options(&options).is_err() {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "node_groups",
                            &format!("节点组 {name} 的 options 不合法，已跳过"),
                        );
                        continue;
                    }
                    let inx = row.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO node_group (id, name, source_all, inbound_ids, source_ids, options, inx, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                             ON CONFLICT(id) DO UPDATE SET name = excluded.name, source_all = excluded.source_all,
                                inbound_ids = excluded.inbound_ids, source_ids = excluded.source_ids,
                                options = excluded.options, inx = excluded.inx, updated_time = excluded.updated_time",
                            params![id, name, source_all, inbound_ids, source_ids, options, inx, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO node_group (name, source_all, inbound_ids, source_ids, options, inx, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![name, source_all, inbound_ids, source_ids, options, inx, created_time, now],
                        )
                    };
                    match res {
                        Ok(_) => node_groups_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "node_groups",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("subscriptionTemplates") {
            if let Some(rows) = req.get("subscriptionTemplates").and_then(|v| v.as_array()) {
                for row in rows {
                    let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() {
                        continue;
                    }
                    let kind = row.get("kind").and_then(|v| v.as_str()).unwrap_or("clash");
                    if !matches!(kind, "clash" | "singbox" | "surge") {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "subscription_templates",
                            &format!("模板 {name} 类型 {kind} 不合法，已跳过"),
                        );
                        continue;
                    }
                    let raw_content = row.get("content").and_then(|v| v.as_str()).unwrap_or("");
                    // Plaintext backups mask template content
                    // (it can embed credentials): keep the
                    // existing content, never plant the mask.
                    let content: String = if raw_content.trim() == SECRET_MASK {
                        skipped_sensitive.push(skipped_entry(
                            "template_content",
                            name,
                            "明文备份中模板内容已掩码，保留现有内容（新模板需重新填写）",
                        ));
                        if id > 0 {
                            tx.query_row(
                                "SELECT content FROM subscription_template WHERE id = ?1",
                                params![id],
                                |r| r.get::<_, String>(0),
                            )
                            .unwrap_or_default()
                        } else {
                            String::new()
                        }
                    } else {
                        raw_content.to_string()
                    };
                    // builderConfig absent must not overwrite the
                    // stored builder (or the content it generates).
                    let builder_config = match import_json_text(row, "builderConfig")
                        .or_else(|| import_json_text(row, "builder"))
                    {
                        Some(b) => b,
                        None if id > 0 => tx
                            .query_row(
                                "SELECT builder_config FROM subscription_template WHERE id = ?1",
                                params![id],
                                |r| r.get::<_, String>(0),
                            )
                            .unwrap_or_else(|_| "{}".into()),
                        None => "{}".to_string(),
                    };
                    // Template source URLs can embed tokens too.
                    let source_url = row.get("sourceUrl").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let source_url = if source_url == SECRET_MASK {
                        skipped_sensitive.push(skipped_entry(
                            "template_source_url",
                            name,
                            "明文备份中模板来源 URL 已掩码，未导入该 URL；恢复后请重新填写",
                        ));
                        ""
                    } else {
                        source_url
                    };
                    let effective_source_url: String = if confirm_sensitive || source_url.is_empty() {
                        source_url.to_string()
                    } else {
                        let existing: Option<String> = if id > 0 {
                            tx.query_row(
                                "SELECT source_url FROM subscription_template WHERE id = ?1",
                                params![id],
                                |r| r.get(0),
                            )
                            .ok()
                        } else {
                            None
                        };
                        match existing {
                            Some(old) => {
                                skipped_sensitive.push(skipped_entry(
                                    "template_source_url",
                                    name,
                                    "未确认：保留现有模板来源 URL",
                                ));
                                old
                            }
                            None => {
                                skipped_sensitive.push(skipped_entry(
                                    "template_source_url",
                                    name,
                                    "未确认：新模板不带备份来源 URL 导入（内容照常恢复）",
                                ));
                                String::new()
                            }
                        }
                    };
                    let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO subscription_template (id, name, kind, content, builder_config, source_url, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                             ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind,
                                content = excluded.content, builder_config = excluded.builder_config,
                                source_url = excluded.source_url, updated_time = excluded.updated_time",
                            params![id, name, kind, content, builder_config, effective_source_url, created_time, now],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO subscription_template (name, kind, content, builder_config, source_url, created_time, updated_time)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![name, kind, content, builder_config, effective_source_url, created_time, now],
                        )
                    };
                    match res {
                        Ok(_) => subscription_templates_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "subscription_templates",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if has("subscriptions") {
            if let Some(rows) = req.get("subscriptions").and_then(|v| v.as_array()) {
                for row in rows {
                    let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                    let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let token = row.get("token").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let uuid = row.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let password = row.get("password").and_then(|v| v.as_str()).unwrap_or("");
                    if name.is_empty() || token.is_empty() {
                        continue;
                    }
                    if token == SECRET_MASK || uuid == SECRET_MASK || password.trim() == SECRET_MASK {
                        skipped_sensitive.push(skipped_entry(
                            "subscription_credentials",
                            name,
                            "明文备份中订阅 token/uuid/password 已掩码，未导入该订阅；恢复后请重新创建订阅（完整恢复请用加密备份）",
                        ));
                        continue;
                    }
                    if confirm_sensitive
                        && (!uuid.is_empty()
                            && uuid::Uuid::parse_str(uuid).is_err()
                            || !password.is_empty()
                                && !subscription_token_strong_enough(password.trim()))
                    {
                        skipped_sensitive.push(skipped_entry(
                            "subscription_credentials",
                            name,
                            "订阅 uuid 不是合法 UUID 或 password 熵不足，整条拒绝",
                        ));
                        continue;
                    }
                    if confirm_sensitive && !subscription_token_strong_enough(token) {
                        skipped_sensitive.push(skipped_entry(
                            "subscription_credentials",
                            name,
                            "订阅 token 熵不足（至少 16 字符），整条拒绝（防枚举）",
                        ));
                        continue;
                    }
                    // Token/uuid/password are live credentials: same
                    // confirmSensitive stance as user password hashes.
                    // Stored credentials are always master-key encrypted;
                    // preserving an existing row normalizes legacy
                    // plaintext/ciphertext to current ciphertext.
                    use crate::subscription_crypto::{encrypt_credential, ensure_encrypted, CredentialKind};
                    let (effective_token, effective_uuid, effective_password): (String, String, String) =
                        if confirm_sensitive {
                            match (
                                encrypt_credential(state.master_key.as_ref(), CredentialKind::Token, token),
                                encrypt_credential(state.master_key.as_ref(), CredentialKind::Uuid, uuid),
                                encrypt_credential(state.master_key.as_ref(), CredentialKind::Password, password),
                            ) {
                                (Ok(t), Ok(u), Ok(p)) => (t, u, p),
                                _ => {
                                    skipped_sensitive.push(skipped_entry(
                                        "subscription_credentials",
                                        name,
                                        "订阅凭据加密失败，未导入该订阅",
                                    ));
                                    continue;
                                }
                            }
                        } else {
                            let existing: Option<(String, String, String)> = if id > 0 {
                                tx.query_row(
                                    "SELECT token, uuid, password FROM subscription WHERE id = ?1",
                                    params![id],
                                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                                )
                                .ok()
                            } else {
                                None
                            };
                            match existing {
                                Some((old_token, old_uuid, old_password)) => {
                                    let normalized = (
                                        ensure_encrypted(
                                            state.master_key.as_ref(),
                                            &state.jwt_secret,
                                            CredentialKind::Token,
                                            &old_token,
                                        ),
                                        ensure_encrypted(
                                            state.master_key.as_ref(),
                                            &state.jwt_secret,
                                            CredentialKind::Uuid,
                                            &old_uuid,
                                        ),
                                        ensure_encrypted(
                                            state.master_key.as_ref(),
                                            &state.jwt_secret,
                                            CredentialKind::Password,
                                            &old_password,
                                        ),
                                    );
                                    match normalized {
                                        (Ok(t), Ok(u), Ok(p)) => {
                                            skipped_sensitive.push(skipped_entry(
                                                "subscription_credentials",
                                                name,
                                                "未确认：保留现有订阅 token/uuid/password",
                                            ));
                                            (t, u, p)
                                        }
                                        _ => {
                                            skipped_sensitive.push(skipped_entry(
                                                "subscription_credentials",
                                                name,
                                                "现有订阅凭据无法解密，未覆盖该订阅",
                                            ));
                                            continue;
                                        }
                                    }
                                }
                                None => {
                                    skipped_sensitive.push(skipped_entry(
                                        "subscription_credentials",
                                        name,
                                        "未确认：新订阅不以备份凭据创建，整条跳过",
                                    ));
                                    continue;
                                }
                            }
                        };
                    let kind = row.get("kind").and_then(|v| v.as_str()).unwrap_or("clash");
                    let source_all = row.get("sourceAll").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let inbound_ids = import_id_list(row, "inboundIds");
                    let source_ids = import_id_list(row, "sourceIds");
                    let group_ids = import_id_list(row, "groupIds");
                    let options = import_json_text(row, "options").unwrap_or_else(|| "{}".into());
                    if crate::kernel::subscription::validate_subscription_options(&options).is_err() {
                        record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "subscriptions",
                            &format!("订阅 {name} 的 options 不合法，已跳过"),
                        );
                        continue;
                    }
                    let upload_bytes = row.get("uploadBytes").and_then(|v| v.as_i64()).unwrap_or(0).max(0);
                    let download_bytes = row.get("downloadBytes").and_then(|v| v.as_i64()).unwrap_or(0).max(0);
                    let traffic_reset_time = row.get("trafficResetTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let traffic_since = row.get("trafficSince").and_then(|v| v.as_i64()).unwrap_or(0);
                    let ip_suspended_until = row.get("ipSuspendedUntil").and_then(|v| v.as_i64()).unwrap_or(0);
                    let expire_time = row.get("expireTime").and_then(|v| v.as_i64()).unwrap_or(0);
                    let enabled = row.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let traffic_limit = row.get("trafficLimit").and_then(|v| v.as_i64()).unwrap_or(0);
                    let reset_day = row.get("resetDay").and_then(|v| v.as_i64()).unwrap_or(0);
                    let max_online_ips = row.get("maxOnlineIps").and_then(|v| v.as_i64()).unwrap_or(0);
                    let ip_action = row.get("ipAction").and_then(|v| v.as_str()).unwrap_or("suspend");
                    let ip_suspend_minutes = row.get("ipSuspendMinutes").and_then(|v| v.as_i64()).unwrap_or(60);
                    let max_pull_ips = row.get("maxPullIps").and_then(|v| v.as_i64()).unwrap_or(0);
                    let remark = row.get("remark").and_then(|v| v.as_str()).unwrap_or("");
                    let pinned = row.get("pinned").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let group_name = row.get("groupName").and_then(|v| v.as_str()).unwrap_or("");
                    let tags = row.get("tags").and_then(|v| v.as_str()).unwrap_or("");
                    let user_id = row.get("userId").and_then(|v| v.as_i64()).unwrap_or(0);
                    let inx = row.get("inx").and_then(|v| v.as_i64()).unwrap_or(0);
                    let created_time = row.get("createdTime").and_then(|v| v.as_i64()).filter(|&v| v > 0).unwrap_or(now);
                    // Import does not auto-sync (H6): applied_active is
                    // recorded as the desired state so the reconciler
                    // does not push restored access to kernels on its
                    // own. A manual re-sync applies it; until then
                    // kernels keep whatever they already run.
                    let owner_ok = if user_id <= 0 {
                        true
                    } else {
                        tx.query_row(
                            "SELECT status, exp_time, COALESCE(flow, 0), COALESCE(flow_mib, 0),
                                    COALESCE(in_flow, 0), COALESCE(out_flow, 0)
                             FROM \"user\" WHERE id = ?1",
                            params![user_id],
                            |r| {
                                Ok((
                                    r.get::<_, i32>(0)?,
                                    r.get::<_, i64>(1)?,
                                    r.get::<_, i64>(2)?,
                                    r.get::<_, i64>(3)?,
                                    r.get::<_, i64>(4)?,
                                    r.get::<_, i64>(5)?,
                                ))
                            },
                        )
                        .optional()
                        .ok()
                        .flatten()
                        .map(|(st, uexp, fgb, fmib, inf, outf)| {
                            crate::kernel::render::subscription_owner_active_quota(
                                user_id, true, st, uexp, fgb, fmib, inf, outf, now,
                            )
                        })
                        .unwrap_or(false)
                    };
                    let applied_active: i32 = if enabled != 0
                        && (expire_time <= 0 || expire_time > now)
                        && owner_ok
                    {
                        1
                    } else {
                        0
                    };
                    let res = if id > 0 {
                        tx.execute(
                            "INSERT INTO subscription (id, name, kind, token, uuid, password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, applied_active, traffic_limit, reset_day, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, updated_time, upload_bytes, download_bytes, traffic_reset_time, traffic_since, ip_suspended_until)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?28, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?29, ?30, ?31, ?32, ?33)
                             ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind,
                                token = excluded.token, uuid = excluded.uuid, password = excluded.password,
                                source_all = excluded.source_all, inbound_ids = excluded.inbound_ids,
                                source_ids = excluded.source_ids, group_ids = excluded.group_ids,
                                options = excluded.options, expire_time = excluded.expire_time,
                                enabled = excluded.enabled, applied_active = excluded.applied_active,
                                traffic_limit = excluded.traffic_limit, reset_day = excluded.reset_day,
                                max_online_ips = excluded.max_online_ips, ip_action = excluded.ip_action,
                                ip_suspend_minutes = excluded.ip_suspend_minutes,
                                max_pull_ips = excluded.max_pull_ips, remark = excluded.remark,
                                pinned = excluded.pinned, group_name = excluded.group_name,
                                tags = excluded.tags, user_id = excluded.user_id, inx = excluded.inx,
                                updated_time = excluded.updated_time,
                                upload_bytes = excluded.upload_bytes,
                                download_bytes = excluded.download_bytes,
                                traffic_reset_time = excluded.traffic_reset_time,
                                traffic_since = excluded.traffic_since,
                                ip_suspended_until = excluded.ip_suspended_until",
                            params![id, name, kind, effective_token, effective_uuid, effective_password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, traffic_limit, reset_day, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, now, applied_active, upload_bytes, download_bytes, traffic_reset_time, traffic_since, ip_suspended_until],
                        )
                    } else {
                        tx.execute(
                            "INSERT INTO subscription (name, kind, token, uuid, password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, applied_active, traffic_limit, reset_day, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, updated_time, upload_bytes, download_bytes, traffic_reset_time, traffic_since, ip_suspended_until)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?27, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?28, ?29, ?30, ?31, ?32)",
                            params![name, kind, effective_token, effective_uuid, effective_password, source_all, inbound_ids, source_ids, group_ids, options, expire_time, enabled, traffic_limit, reset_day, max_online_ips, ip_action, ip_suspend_minutes, max_pull_ips, remark, pinned, group_name, tags, user_id, inx, created_time, now, applied_active, upload_bytes, download_bytes, traffic_reset_time, traffic_since, ip_suspended_until],
                        )
                    };
                    match res {
                        Ok(_) => subscriptions_imported += 1,
                        Err(e) => record_import_error(
                            &mut import_errors,
                            &mut import_error_total,
                            "subscriptions",
                            &e.to_string(),
                        ),
                    }
                }
            }
        }

        if confirm_sensitive {
            if let Err(e) = tx.commit() {
                return err_code(-2, format!("提交导入事务失败: {e}"));
            }
        } else if let Err(e) = tx.rollback() {
            return err_code(-2, format!("回滚预览事务失败: {e}"));
        }
    }

    if confirm_sensitive {
        // Import committed (commit failure returns above): revoke
        // sessions authenticated under a secret/mode the import
        // overwrote, like secret rotation / external switch do.
        // Preview rolled back, so its candidates must not evict.
        for node_id in nodes_to_evict {
            state.ws.evict_node(node_id).await;
            // Same gate as the evict: a node overwritten with a
            // new secret or switched to external (or back) is a
            // new nft identity, so the old agent's retained
            // sync failure / build warnings / dispatched
            // generation / resync attempts and the stored
            // nft_error + bindings must not carry over to it.
            if let Err(e) = crate::nft_sync::forget_node_nft_state(&state, node_id, true) {
                tracing::warn!(node_id, %e, "forget retained nft state on backup import overwrite failed");
            }
        }
    }

    state.invalidate_public_status_cache().await;

    // H6: no automatic nft/kernel sync after import. Restored rules only
    // take effect when an admin reviews and manually re-syncs nodes, so a
    // tampered backup cannot silently go live on connected agents.
    audit_backup(
        &state,
        &auth,
        "backup.import",
        &format!(
            "preview={} confirmSensitive={confirm_sensitive} skippedSensitive={} importErrors={import_error_total} configs={configs_imported} users={users_imported} nodes={nodes_imported} forwards={forwards_imported} inbounds={node_inbounds_imported}",
            !confirm_sensitive,
            skipped_sensitive.len()
        ),
    );

    // Bound the returned list (a hostile backup can carry tens
    // of thousands of skipped rows); the count stays exact.
    let skipped_sensitive_count = skipped_sensitive.len();
    let skipped_sensitive_truncated = skipped_sensitive_count > 200;
    let skipped_sensitive: Vec<Value> = skipped_sensitive.into_iter().take(200).collect();
    ok(json!({
        "preview": !confirm_sensitive,
        "confirmSensitive": confirm_sensitive,
        "skippedSensitive": skipped_sensitive,
        "skippedSensitiveCount": skipped_sensitive_count,
        "skippedSensitiveTruncated": skipped_sensitive_truncated,
        // Rows that failed to land (capped list, exact total):
        // a partial import must never read as a clean one.
        "importErrors": import_errors,
        "importErrorCount": import_error_total,
        "autoSync": false,
        // Imported rules only go live after a manual re-sync (H6);
        // needsSync lets the UI say so instead of implying success.
        "needsSync": confirm_sensitive,
        "notice": if confirm_sensitive { "导入完成，未自动同步 nft/内核；请检查 skippedSensitive 后手动重新下发/同步节点配置。管理员账号不从备份恢复。备份不含主密钥（数据目录 master.key / FLYX_MASTER_KEY）：若本机主密钥与备份来源不同，Gist、Cloudflare、GitHub 等加密凭据将无法解密，需在对应设置中重新填写。" } else { "预览完成，未写入任何数据；确认后以 confirmSensitive=true 重新导入才会生效。skippedSensitive 列出确认后将导入/仍跳过的敏感与危险项。" },
        "configsImported": configs_imported,
        "usersImported": users_imported,
        "nodesImported": nodes_imported,
        "probePointsImported": probe_points_imported,
        "probePointsMerged": probe_points_merged,
        "tunnelsImported": tunnels_imported,
        "chainTunnelsImported": chain_tunnels_imported,
        "forwardsImported": forwards_imported,
        "forwardPortsImported": forward_ports_imported,
        "forwardUnblockPendingImported": forward_unblock_pending_imported,
        "userTunnelsImported": user_tunnels_imported,
        "nodeKernelsImported": node_kernels_imported,
        "nodeInboundsImported": node_inbounds_imported,
        // Frontend summary key for the 入站配置 type.
        "inboundsImported": node_inbounds_imported,
        "adminUsersSkipped": admin_users_skipped,
        "subscriptionsImported": subscriptions_imported,
        "remoteSourcesImported": remote_sources_imported,
        "nodeGroupsImported": node_groups_imported,
        "subscriptionTemplatesImported": subscription_templates_imported,
    }))
}

/// Dump one table for backup export. A read failure records
/// into `export_error` (first failure wins) instead of silently
/// producing an empty array: a backup that quietly omits a whole
/// table reads as "that table was empty" at restore time. The
/// caller fails the export when `export_error` is set, so a
/// partial backup is never handed out as a complete one.
fn dump_table<F>(
    conn: &rusqlite::Connection,
    export_error: &mut Option<String>,
    sql: &str,
    f: F,
) -> Value
where
    F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<Value>,
{
    let result = (|| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = conn.prepare(sql)?;
        let mapped = stmt.query_map([], f)?;
        mapped.collect()
    })();
    match result {
        Ok(rows) => Value::Array(rows),
        Err(e) => {
            if export_error.is_none() {
                *export_error = Some(format!("读取备份数据失败，未生成不完整备份: {e}"));
            }
            Value::Array(Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turnstile_alias_canonicalizes_to_cloudflare_key() {
        assert_eq!(canonical_config_key("turnstile_secret_key"), "cloudflare_secret_key");
        assert_eq!(canonical_config_key(" Turnstile_Secret_Key "), "cloudflare_secret_key");
        assert_eq!(canonical_config_key("cloudflare_secret_key"), "cloudflare_secret_key");
        assert_eq!(canonical_config_key(" app_name "), "app_name");
        // Case variants fold onto the canonical key so the
        // jwt_secret refusal, validators and sync triggers
        // cannot be bypassed by casing.
        assert_eq!(canonical_config_key("JWT_SECRET"), "jwt_secret");
        assert_eq!(canonical_config_key(" Geodata_Files "), "geodata_files");
        assert_eq!(canonical_config_key("GLOBAL_SUB_TOKEN"), "global_sub_token");
        // Theme short id keeps its case; only the prefix folds.
        assert_eq!(
            canonical_config_key("Status_Theme_Src_MyTheme"),
            "status_theme_src_MyTheme"
        );
        // Still importable (migrated), still sensitive (masked).
        assert!(is_importable_config_key("turnstile_secret_key"));
        assert!(is_sensitive_config_key("turnstile_secret_key"));
    }

    #[test]
    fn sensitive_config_key_classification() {
        for key in [
            "jwt_secret",
            "global_sub_token",
            "admin_client_uuid",
            "admin_client_password",
            "global_client_password",
            "turnstile_secret_key",
            "cloudflare_secret_key",
            "github_oauth_secret",
            "notify_telegram_bot_token",
            "notify_webhook_url",
            "api_token",
            "some_api_key",
        ] {
            assert!(is_sensitive_config_key(key), "{key}");
        }
        for key in ["site_name", "app_name", "status_page_enabled", "captcha_enabled", "cloudflare_site_key", "ip", "panel_domain"] {
            assert!(!is_sensitive_config_key(key), "{key}");
        }
        // The public allowlist must never contain a sensitive key.
        for key in PUBLIC_CONFIG_KEYS {
            assert!(!is_sensitive_config_key(key), "public key {key} is sensitive");
        }
    }

    #[test]
    fn dangerous_and_importable_config_keys() {
        for key in [
            "admin_password_login_disabled", "notify_telegram_api_base",
            "cf_access_enabled", "cf_access_team_domain", "cf_access_aud",
            "fetch_allow_local", "panel_direct_url", "ip", "geodata_files",
            "captcha_enabled", "cloudflare_site_key", "notify_enabled",
            "notify_telegram_chat_id", "notify_tg_chat_id",
            "status_page_enabled", "status_page_title",
            "status_theme_src_default", "status_theme_selected",
        ] {
            assert!(is_dangerous_config_key(key), "{key}");
            assert!(is_importable_config_key(key), "{key}");
        }
        for key in ["app_name", "monitor_retention_days"] {
            assert!(!is_dangerous_config_key(key), "{key}");
            assert!(is_importable_config_key(key), "{key}");
        }
        // Unknown and runtime-state keys never import.
        for key in ["evil_key", "notify_daily_last_date", "notify_route_change_state",
                    "notify_sent_node_expiry", "gist_backup_token"] {
            assert!(!is_importable_config_key(key), "{key}");
        }
        // Retired GitHub-proxy keys: not dangerous, not importable,
        // explicitly ignored so old backups/forms neither error nor
        // re-store them.
        for key in ["github_proxy_enabled", "github_proxy_url", " GitHub_Proxy_URL "] {
            assert!(is_legacy_ignored_config_key(key), "{key}");
            assert!(!is_dangerous_config_key(key), "{key}");
            assert!(!is_importable_config_key(key), "{key}");
        }
        assert!(!is_legacy_ignored_config_key("panel_direct_url"));
    }

    #[test]
    fn geodata_files_validation() {
        let hash = "a".repeat(64);
        let ok = format!(r#"[{{"name":"geoip.dat","url":"https://example.com/geoip.dat","sha256":"{hash}"}}]"#);
        assert!(validate_geodata_files_value(&ok).is_ok());
        assert!(validate_geodata_files_value("").is_ok());
        for bad in [
            format!(r#"[{{"name":"../geoip.dat","url":"https://example.com/g","sha256":"{hash}"}}]"#),
            format!(r#"[{{"name":"config.json","url":"https://example.com/g","sha256":"{hash}"}}]"#),
            format!(r#"[{{"name":"acme","url":"https://example.com/g","sha256":"{hash}"}}]"#),
            format!(r#"[{{"name":"geoip.dat","url":"http://example.com/g","sha256":"{hash}"}}]"#),
            format!(r#"[{{"name":"geoip.dat","url":"https://user:pw@example.com/g","sha256":"{hash}"}}]"#),
            r#"[{"name":"geoip.dat","url":"https://example.com/g","sha256":"xyz"}]"#.to_string(),
        ] {
            assert!(validate_geodata_files_value(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn kernel_sha256_overrides_validation_and_dangerous_notify_keys() {
        let hash = "b".repeat(64);
        assert!(validate_kernel_sha256_overrides("").is_ok());
        assert!(validate_kernel_sha256_overrides(&format!(
            r#"{{"xray":{{"25.1.1":{{"64":"{hash}"}}}}}}"#
        ))
        .is_ok());
        for bad in [
            "not json".to_string(),
            "[]".to_string(),
            r#"{"xray":{"25.1.1":{"64":"xyz"}}}"#.to_string(),
            format!(r#"{{"xray":{{"../etc":{{"64":"{hash}"}}}}}}"#),
            r#"{"xray":{"25.1.1":{}}}"#.to_string(),
            r#"{"xray":"nope"}"#.to_string(),
        ] {
            assert!(validate_kernel_sha256_overrides(&bad).is_err(), "{bad}");
        }
        // Notification destination/switch + captcha site key need
        // confirmSensitive on backup import.
        for key in [
            "notify_enabled",
            "notify_telegram_chat_id",
            "notify_tg_chat_id",
            "cloudflare_site_key",
        ] {
            assert!(is_dangerous_config_key(key), "{key}");
            assert!(is_importable_config_key(key), "{key}");
        }
    }

    #[test]
    fn mask_covers_transport_headers_encryption_and_options() {
        let mut payload = serde_json::Map::new();
        payload.insert("nodeInbounds".into(), json!([{
            "name": "in1",
            "settings": "{\"encryption\":\"vless-enc-secret\"}",
            "security": "{}",
            "extra": "{}",
            "transport": "{\"type\":\"ws\",\"headers\":{\"Authorization\":\"Bearer headertoken\",\"Host\":\"example.com\"}}",
        }]));
        payload.insert("subscriptions".into(), json!([{
            "name": "s1", "token": "tok",
            "options": "{\"apiKey\":\"opt-secret\"}",
        }]));
        payload.insert("subscriptionTemplates".into(), json!([{
            "name": "t1", "sourceUrl": "https://h/t?token=<redacted>",
            "builderConfig": "{\"password\":\"builder-pw\"}",
        }]));
        mask_backup_secrets(&mut payload);
        let text = Value::Object(payload).to_string();
        for leaked in ["vless-enc-secret", "headertoken", "opt-secret", "builder-pw"] {
            assert!(!text.contains(leaked), "leaked {leaked}: {text}");
        }
        // Non-credential transport data survives.
        assert!(text.contains("example.com"), "{text}");
    }

    #[test]
    fn dump_table_records_export_error_instead_of_empty() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (id INTEGER); INSERT INTO t VALUES (1);")
            .unwrap();
        let mut err: Option<String> = None;
        let rows = dump_table(&conn, &mut err, "SELECT id FROM t", |r| {
            Ok(json!({ "id": r.get::<_, i64>(0)? }))
        });
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert!(err.is_none());
        // Missing table: error recorded, not a silent empty dump.
        let rows = dump_table(&conn, &mut err, "SELECT id FROM missing_table", |r| {
            Ok(json!({ "id": r.get::<_, i64>(0)? }))
        });
        assert!(rows.as_array().unwrap().is_empty());
        assert!(err.unwrap().contains("未生成不完整备份"));
        // skipped_entry bounds + redacts.
        let entry = skipped_entry(
            "config_secret",
            &"n".repeat(1000),
            "fetch https://h/sub?token=<redacted> failed",
        );
        assert!(entry["identifier"].as_str().unwrap().chars().count() <= 257);
        assert!(!entry["reason"].as_str().unwrap().contains("secret-token"));
    }

    #[test]
    fn import_credential_strength() {
        assert!(subscription_token_strong_enough("aB3dE5gH7jK9mN2pQ4"));
        assert!(!subscription_token_strong_enough("a"));
        assert!(!subscription_token_strong_enough("aaaaaaaaaaaaaaaa"));
        assert!(password_hash_acceptable(&format!("$2b$12${}", "x".repeat(53))));
        assert!(!password_hash_acceptable(&format!("$2b$31${}", "x".repeat(53))));
        assert!(!password_hash_acceptable("5f4dcc3b5aa765d61d8327deb882cf99"));
        assert!(!password_hash_acceptable("plaintext"));
    }

    #[test]
    fn mask_covers_decryption_acme_pass_and_last_error() {
        for key in ["decryption", "acmeDnsKey", "pass", "apiKey", "privateKey"] {
            assert!(is_credential_json_key(key), "{key}");
        }
        let mut payload = serde_json::Map::new();
        payload.insert("remoteSources".into(), json!([{
            "name": "r1", "url": "https://h/sub?token=abc",
            "lastError": "fetch https://h/sub?token=abc failed",
        }]));
        payload.insert("nodeInbounds".into(), json!([{
            "name": "in1",
            "settings": "{\"decryption\":\"mlkem-secret\",\"accounts\":[{\"pass\":\"pw1\"}]}",
            "security": "{\"acmeDnsKey\":\"cf-token\"}",
            "extra": "{}",
        }]));
        mask_backup_secrets(&mut payload);
        let text = Value::Object(payload).to_string();
        for leaked in ["mlkem-secret", "pw1", "cf-token", "token=abc"] {
            assert!(!text.contains(leaked), "leaked {leaked}: {text}");
        }
    }

    #[test]
    fn backup_last_error_redaction_and_import_error_reporting() {
        // Forms the old http(s)-prefix-only redactor leaked into
        // plaintext backups.
        for dirty in [
            "fetch (https://h/sub?token=<redacted> failed",
            "fetch vless://11111111-2222-3333-4444-555555555555@h:443 failed",
            "fetch token=<redacted> failed",
            "dial user:secret-pass@host.example failed",
            "fetch api-key=abc123secret failed",
        ] {
            let clean = redact_last_error(dirty);
            for secret in ["secret-token", "secret-pass", "abc123secret", "11111111-2222"] {
                assert!(!clean.contains(secret), "{dirty} -> {clean}");
            }
        }
        // Import-error list is capped, total is exact, and the
        // stored error text is redacted.
        let mut errors = Vec::new();
        let mut total = 0i64;
        for i in 0..150 {
            record_import_error(&mut errors, &mut total, "nodes", &format!("boom {i} token=<redacted>"));
        }
        assert_eq!(total, 150);
        assert_eq!(errors.len(), 100);
        assert!(!errors[0]["error"].as_str().unwrap().contains("secret-token"));
    }

    #[test]
    fn config_values_masked_for_every_caller() {
        assert_eq!(mask_config_value("github_oauth_secret", "enc2:abc"), SECRET_MASK);
        assert_eq!(mask_config_value("cloudflare_secret_key", "plain"), SECRET_MASK);
        assert_eq!(mask_config_value("notify_telegram_bot_token", "123:abc"), SECRET_MASK);
        assert_eq!(mask_config_value("notify_webhook_url", "https://h/hook?t=1"), SECRET_MASK);
        assert_eq!(mask_config_value("global_sub_token", "tok"), SECRET_MASK);
        // Empty stays empty (not configured), non-sensitive untouched.
        assert_eq!(mask_config_value("github_oauth_secret", ""), "");
        assert_eq!(mask_config_value("app_name", "FLYX"), "FLYX");
        assert_eq!(mask_config_value("cloudflare_site_key", "0x-site"), "0x-site");
        // Saving the mask back keeps the stored secret; a real new
        // value (or clearing) passes through.
        assert_eq!(
            mask_keep_existing("cloudflare_secret_key", SECRET_MASK, Some("old".into())).as_deref(),
            Some("old")
        );
        assert_eq!(mask_keep_existing("cloudflare_secret_key", "new", Some("old".into())), None);
        assert_eq!(mask_keep_existing("cloudflare_secret_key", "", Some("old".into())), None);
        assert_eq!(mask_keep_existing("app_name", SECRET_MASK, Some("old".into())), None);
    }

    #[test]
    fn plaintext_backup_masks_all_secret_fields() {
        let mut payload = serde_json::Map::new();
        payload.insert(
            "configs".into(),
            json!({
                "app_name": "FLYX",
                "github_oauth_secret": "enc2:cipher",
                "cloudflare_secret_key": "cf-secret",
                "notify_telegram_bot_token": "123:abc",
                "notify_webhook_url": "https://h/hook?t=1",
                "global_sub_token": "sub-token",
                "ip": "https://panel.example.com",
            }),
        );
        payload.insert("users".into(), json!([{ "user": "alice", "pwd": "$2b$hash" }]));
        payload.insert("nodes".into(), json!([{ "name": "n1", "secret": "node-secret" }]));
        payload.insert(
            "subscriptions".into(),
            json!([{ "name": "s1", "token": "tok", "uuid": "uuid-1", "password": "pw" }]),
        );
        payload.insert(
            "remoteSources".into(),
            json!([{ "name": "r1", "url": "https://h/sub?token=x", "userinfo": "u:p" }]),
        );
        payload.insert(
            "subscriptionTemplates".into(),
            json!([{ "name": "t1", "sourceUrl": "https://h/t?token=x", "content": "keep" }]),
        );
        payload.insert(
            "nodeInbounds".into(),
            json!([{
                "name": "in1",
                "settings": "{\"clients\":[{\"id\":\"uuid-1\",\"password\":\"pw\"}],\"decryption\":\"none\"}",
                "security": "{\"realitySettings\":{\"privateKey\":\"priv\",\"shortIds\":[\"abcd\"]}}",
                "extra": "not-json-secret",
            }]),
        );
        mask_backup_secrets(&mut payload);
        let payload = Value::Object(payload);
        let text = payload.to_string();
        for leaked in [
            "enc2:cipher", "cf-secret", "123:abc", "hook?t=1", "sub-token", "$2b$hash",
            "node-secret", "uuid-1", "sub?token=x", "t?token=x", "abcd",
            "not-json-secret",
        ] {
            assert!(!text.contains(leaked), "leaked {leaked}: {text}");
        }
        // Non-secret structure survives for restore.
        assert_eq!(payload["configs"]["app_name"], "FLYX");
        assert_eq!(payload["configs"]["ip"], "https://panel.example.com");
        assert_eq!(payload["users"][0]["user"], "alice");
        assert_eq!(payload["subscriptionTemplates"][0]["content"], SECRET_MASK);
        let settings: Value =
            serde_json::from_str(payload["nodeInbounds"][0]["settings"].as_str().unwrap()).unwrap();
        assert_eq!(settings["clients"][0]["id"], SECRET_MASK);
        assert_eq!(settings["decryption"], SECRET_MASK);
    }

    #[test]
    fn password_login_disable_rejected_without_alternative() {
        let key = "admin_password_login_disabled";
        // Turning it on is refused without an alternative login,
        // allowed once a GitHub binding or passkey exists.
        assert!(password_login_disable_rejected(key, "true", None, false));
        assert!(password_login_disable_rejected(key, "1", Some("false"), false));
        assert!(!password_login_disable_rejected(key, "true", None, true));
        // Turning off, and re-saving an already-on value, stay allowed.
        assert!(!password_login_disable_rejected(key, "false", Some("true"), false));
        assert!(!password_login_disable_rejected(key, "true", Some("true"), false));
        // Other keys unaffected.
        assert!(!password_login_disable_rejected("captcha_enabled", "true", None, false));
    }

    #[test]
    fn weak_node_secret_rejected() {
        assert!(!node_secret_strong_enough("x"));
        assert!(!node_secret_strong_enough("short-secret-123"));
        assert!(!node_secret_strong_enough(&"a".repeat(32)));
        assert!(node_secret_strong_enough("0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn cert_paths_stripped_outside_allowlist() {
        let security = r#"{"type":"tls","certFile":"/root/.ssh/id_rsa","keyFile":"/etc/ssl/key.pem","tls":{"certificateFile":"/etc/passwd","certificatePath":"/root/a","key_path":"/root/b","certificate_path":"/root/c","keyPath":"/root/d","certificate_file":"/root/e"}}"#;
        let (cleaned, stripped) = strip_disallowed_cert_paths(security);
        assert_eq!(stripped.len(), 7);
        assert!(!cleaned.contains("id_rsa"));
        assert!(!cleaned.contains("/etc/passwd"));
        assert!(!cleaned.contains("/root/"));
        assert!(cleaned.contains("/etc/ssl/key.pem"));
        assert!(cert_path_allowed("/etc/letsencrypt/live/x/fullchain.pem"));
        assert!(!cert_path_allowed("/etc/ssl/../shadow"));
    }

    #[test]
    fn private_forward_targets_detected() {
        assert!(target_is_private("127.0.0.1:8080"));
        assert!(target_is_private("10.0.0.5:443"));
        assert!(target_is_private("169.254.169.254:80"));
        assert!(target_is_private("[::1]:443"));
        assert!(!target_is_private("1.1.1.1:443"));
        assert!(!target_is_private("example.com:443"));
        // Private-by-definition names and non-canonical IP encodings.
        assert!(target_is_private("localhost:8080"));
        assert!(target_is_private("db.internal:5432"));
        assert!(target_is_private("metadata.google.internal:80"));
        assert!(target_is_private("printer.local:9100"));
        assert!(target_is_private("2130706433:8080"));
        assert!(target_is_private("0x7f000001:8080"));
        assert!(target_is_private("0177.0.0.1:8080"));
        assert!(!target_is_private("8.8.8.8:53"));
        assert!(!target_is_private("134744072:53")); // 8.8.8.8 as integer
        // Kernel version charset.
        assert!(kernel_version_valid("26.11.9"));
        assert!(kernel_version_valid("v1.14.9"));
        assert!(kernel_version_valid("5.0.1"));
        assert!(kernel_version_valid("latest"));
        assert!(kernel_version_valid("1.2.3-beta.1"));
        assert!(!kernel_version_valid("../../etc/passwd"));
        assert!(!kernel_version_valid("1.2.3/../../x"));
        assert!(!kernel_version_valid("1.2.3?x=1"));
        assert!(!kernel_version_valid("1.2.3#frag"));
        assert!(!kernel_version_valid("1.2.3%2f..%2f"));
        assert!(!kernel_version_valid("abc"));
    }

    #[test]
    fn version_compare_semver() {
        assert!(version_is_newer("4.0.1", "4.1.0"));
        assert!(version_is_newer("4.0.1", "v4.0.2"));
        assert!(!version_is_newer("4.0.1", "4.0.1"));
        assert!(!version_is_newer("4.1.0", "4.0.9"));
        assert!(version_is_newer("4.0.0-rust", "4.0.0"));
        assert!(!version_is_newer("4.0.0", "4.0.0-beta"));
        assert!(!version_is_newer("4.0.1", "not-a-version"));
        assert_eq!(current_panel_version("4.0.0-rust"), env!("CARGO_PKG_VERSION"));
        assert_eq!(current_panel_version(" 9.9.9 "), "9.9.9");
    }

    #[test]
    fn backup_type_selection_full_legacy_includes_subscriptions() {
        let legacy: Vec<String> = ["users", "nodes", "tunnels", "forwards", "configs", "inbounds"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(backup_type_selected(&legacy, "inbounds"));
        assert!(backup_type_selected(&legacy, "subscriptions"));
        assert!(backup_type_selected(&legacy, "remoteSources"));
        assert!(backup_type_selected(&legacy, "nodeGroups"));
        let only_inbounds = vec!["inbounds".to_string()];
        assert!(backup_type_selected(&only_inbounds, "inbounds"));
        assert!(!backup_type_selected(&only_inbounds, "subscriptions"));
        assert!(backup_type_selected(&[], "subscriptions"));
    }

    #[test]
    fn release_channel_normalization() {
        assert_eq!(normalize_release_channel(""), Some(("stable", "stable")));
        assert_eq!(
            normalize_release_channel_for("", "4.3.1-rc18"),
            Some(("dev", "dev"))
        );
        assert_eq!(normalize_release_channel("stable"), Some(("stable", "stable")));
        assert_eq!(normalize_release_channel("dev"), Some(("dev", "dev")));
        assert_eq!(normalize_release_channel("rc"), Some(("dev", "dev")));
        assert_eq!(
            normalize_release_channel("prerelease"),
            Some(("dev", "prerelease"))
        );
        assert_eq!(normalize_release_channel("nightly"), None);
    }

    #[test]
    fn panel_releases_filtered_by_channel_and_sorted() {
        let body = json!([
            { "tag_name": "v4.3.1", "name": "FLYX v4.3.1", "published_at": "2026-12-26T00:00:00Z", "prerelease": false, "draft": false, "html_url": "https://example/4.3.1", "body": "notes" },
            { "tag_name": "v4.3.1-rc18", "name": "", "published_at": "", "prerelease": true, "draft": false },
            { "tag_name": "v4.3.1-rc9", "name": "", "published_at": "", "prerelease": true, "draft": false },
            { "tag_name": "v4.0.1", "name": "", "published_at": "", "prerelease": false, "draft": false },
            { "tag_name": "v9.9.9", "prerelease": false, "draft": true },
            { "tag_name": "not-a-version", "prerelease": false, "draft": false }
        ]);
        let stable = parse_panel_releases(&body, "stable");
        assert_eq!(stable.len(), 2);
        assert_eq!(stable[0]["version"], "4.3.1");
        assert_eq!(stable[0]["channel"], "stable");
        assert_eq!(stable[1]["version"], "4.0.1");

        // RC / dev channel stays strictly on prerelease track and orders rc18 > rc9.
        let dev = parse_panel_releases(&body, "dev");
        assert_eq!(dev.len(), 2);
        assert_eq!(dev[0]["version"], "4.3.1-rc18");
        assert_eq!(dev[0]["channel"], "dev");
        assert_eq!(dev[0]["prerelease"], true);
        assert_eq!(dev[1]["version"], "4.3.1-rc9");
    }

    #[test]
    fn version_newer_comparison() {
        assert!(version_is_newer("4.0.1", "4.1.0"));
        assert!(!version_is_newer("4.1.0", "4.1.0"));
        assert!(!version_is_newer("4.1.0", "4.1.0-beta.1"));
        assert!(version_is_newer("4.1.0-beta.1", "4.1.0"));
        assert!(version_is_newer("4.3.1-rc9", "4.3.1-rc10"));
        assert!(version_is_newer("4.3.1-rc9", "4.3.1-rc18"));
        assert!(!version_is_newer("4.3.1-rc18", "4.3.1-rc9"));
        assert!(!version_is_newer("4.1.0", "garbage"));
    }

    #[tokio::test]
    async fn backup_import_probe_points_section_wins_over_legacy_key() {
        // P1: a new-panel backup carries BOTH the probePoints
        // section (sparse ids A=2, B=5) and the synthesized legacy
        // latency_targets config key. Applying both duplicated /
        // misaligned points and deleted stock points absent from
        // the legacy pool. The section must be the only apply.
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        // Stock panel: point 9 already exists (not in the backup)
        // and a node selecting it.
        {
            let conn = state.db.get().unwrap();
            crate::probe_point::import_points(
                &conn,
                &[json!({"id": 9, "name": "存量点", "host": "stock.example.com",
                         "port": 80, "kind": "reference", "enabled": true,
                         "isDefault": false})],
                1_000,
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (31, 'n31', 'Xk9mQ2vR8nL4pW7zA3bC6dE1fG5hJ0sT', '192.0.2.31', 0)",
                [],
            )
            .unwrap();
            crate::probe_point::set_node_selection(&conn, 31, Some(&[9]), 1_000).unwrap();
        }
        let legacy_pool = json!([
            {"id": 2, "name": "A", "host": "a.example.com", "port": 80,
             "enabled": true, "probeEnabled": true, "kind": "reference"},
            {"id": 5, "name": "B", "host": "b.example.com", "port": 443,
             "enabled": false, "probeEnabled": true, "kind": "health"},
        ])
        .to_string();
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["configs", "nodes"],
                "configs": { "latency_targets": legacy_pool, "app_name": "restored" },
                "probePoints": [
                    {"id": 2, "name": "A", "region": "广东", "provider": "电信",
                     "countryCode": "CN", "host": "a.example.com", "port": 80,
                     "kind": "reference", "enabled": true, "isDefault": true},
                    {"id": 5, "name": "B", "host": "b.example.com", "port": 443,
                     "kind": "health", "enabled": true, "isDefault": false},
                ],
                "nodes": [{
                    "id": 31, "name": "n31",
                    "secret": "Xk9mQ2vR8nL4pW7zA3bC6dE1fG5hJ0sT",
                    "serverIp": "192.0.2.31",
                    "latencyCustom": true, "latencyPointIds": [2, 5, 9],
                }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let data = resp.0.data.unwrap();
        assert_eq!(data["probePointsImported"], 2, "{data}");
        let conn = state.db.get().unwrap();
        let points = crate::probe_point::list_points(&conn);
        let ids: Vec<i64> = points.iter().map(|p| p.id).collect();
        assert_eq!(ids.len(), 3, "no duplicates, stock kept: {points:?}");
        assert!(ids.contains(&2) && ids.contains(&5) && ids.contains(&9), "{ids:?}");
        let a = crate::probe_point::point_by_id(&conn, 2).unwrap();
        assert_eq!((a.name.as_str(), a.region.as_str(), a.provider.as_str()), ("A", "广东", "电信"));
        assert!(a.is_default);
        let b = crate::probe_point::point_by_id(&conn, 5).unwrap();
        assert_eq!(b.name, "B");
        assert!(!b.is_default);
        let stock = crate::probe_point::point_by_id(&conn, 9).unwrap();
        assert_eq!(stock.name, "存量点", "stock point not deleted/overwritten");
        // Node selection resolves to exactly the sparse ids + stock.
        assert_eq!(
            crate::probe_point::node_selection(&conn, 31),
            Some(vec![2, 5, 9]),
            "import report: {data}"
        );
        // Re-importing the same backup is a no-op for points.
        drop(conn);
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["configs"],
                "configs": { "latency_targets": legacy_pool },
                "probePoints": [
                    {"id": 2, "name": "A", "region": "广东", "provider": "电信",
                     "countryCode": "CN", "host": "a.example.com", "port": 80,
                     "kind": "reference", "enabled": true, "isDefault": true},
                    {"id": 5, "name": "B", "host": "b.example.com", "port": 443,
                     "kind": "health", "enabled": true, "isDefault": false},
                ],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let conn = state.db.get().unwrap();
        assert_eq!(crate::probe_point::list_points(&conn).len(), 3);
    }

    #[tokio::test]
    async fn backup_import_selection_follows_point_merge() {
        // P2-1: a backup point whose triple already exists in
        // stock under a different id merges onto the stock id;
        // the node's latencyPointIds must follow the merge —
        // not dangle (selection lost) and not land on an
        // unrelated stock point sharing the backup id. Stock
        // twins likewise: a selection of the twin id follows to
        // the keep id.
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        {
            let conn = state.db.get().unwrap();
            // Stock: id=3 triple X, id=5 triple Y, id=7 an
            // unrelated point occupying a backup id, twins
            // id=11/id=12 (12 planted directly, as an older
            // import would have).
            crate::probe_point::import_points(
                &conn,
                &[
                    json!({"id": 3, "name": "广东电信", "host": "gd.example.com",
                           "port": 443, "kind": "reference", "enabled": true,
                           "isDefault": true}),
                    json!({"id": 5, "name": "四川移动", "host": "sc.example.com",
                           "port": 80, "kind": "health", "enabled": true,
                           "isDefault": false}),
                    json!({"id": 7, "name": "上海联通", "host": "sh.example.com",
                           "port": 80, "kind": "health", "enabled": true,
                           "isDefault": false}),
                    json!({"id": 11, "name": "北京移动", "host": "bj.example.com",
                           "port": 80, "kind": "reference", "enabled": true,
                           "isDefault": false}),
                ],
                1_000,
            )
            .unwrap();
            conn.execute(
                "INSERT INTO probe_point (id, name, region, provider, country_code,
                    host, port, kind, node_id, enabled, is_default, inx,
                    created_time, updated_time)
                 VALUES (12, '北京移动', '', '', '', 'bj.example.com', 80,
                         'reference', NULL, 1, 0, 12, 0, 0)",
                [],
            )
            .unwrap();
        }
        // Backup: id=7 carries stock id=3's triple (merges to 3;
        // selection of 7 must NOT land on stock 上海联通 id=7),
        // id=9 carries stock id=5's triple (merges to 5; id=9
        // does not exist in stock, selection must not be lost),
        // id=12 is the twin entry (merges to keep id=11).
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "probePoints": [
                    {"id": 7, "name": "广东电信", "host": "gd.example.com",
                     "port": 443, "kind": "reference", "enabled": true,
                     "isDefault": true},
                    {"id": 9, "name": "四川移动", "host": "sc.example.com",
                     "port": 80, "kind": "health", "enabled": true,
                     "isDefault": false},
                    {"id": 12, "name": "北京移动", "host": "bj.example.com",
                     "port": 80, "kind": "reference", "enabled": true,
                     "isDefault": false},
                ],
                "nodes": [{
                    "id": 31, "name": "n31",
                    "secret": "Xk9mQ2vR8nL4pW7zA3bC6dE1fG5hJ0sT",
                    "serverIp": "192.0.2.31",
                    "latencyCustom": true, "latencyPointIds": [7, 9, 12],
                }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let data = resp.0.data.unwrap();
        assert_eq!(
            data["probePointsMerged"].as_array().map(|a| a.len()),
            Some(3),
            "all three merges reported: {data}"
        );
        let conn = state.db.get().unwrap();
        assert_eq!(
            crate::probe_point::node_selection(&conn, 31),
            Some(vec![3, 5, 11]),
            "selection follows merges, nothing lost, no wrong point: {data}"
        );
        // The unrelated stock point 7 kept its identity and was
        // not selected.
        assert_eq!(
            crate::probe_point::point_by_id(&conn, 7).unwrap().name,
            "上海联通"
        );
        assert!(crate::probe_point::point_by_id(&conn, 12).is_none());
    }

    #[tokio::test]
    async fn backup_import_node_clears_latent_tombstone() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let secret = "aB3dE5gH7jK9mN2pQ4sT6vX8zA1cE3gH5";
        let seed = |id: i64, secret: &str| {
            let mut conn = state.db.get().unwrap();
            let prepared =
                crate::pending_uninstall::prepare(&state.master_key, id, secret, "offline")
                    .unwrap();
            let tx = conn.transaction().unwrap();
            crate::pending_uninstall::record_in_tx(&tx, id, &prepared).unwrap();
            tx.commit().unwrap();
        };
        let tombstones = || -> i64 {
            state
                .db
                .get()
                .unwrap()
                .query_row("SELECT COUNT(*) FROM pending_agent_uninstall", [], |r| {
                    r.get(0)
                })
                .unwrap()
        };

        // Resurrecting a deleted node from backup supersedes its
        // pending uninstall.
        seed(11, secret);
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [{ "id": 11, "name": "n11", "secret": secret, "serverIp": "192.0.2.11" }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert_eq!(resp.0.data.unwrap()["nodesImported"], 1);
        assert_eq!(tombstones(), 0);

        // Overwriting an existing node with a different secret
        // clears the tombstone recorded for the replaced secret.
        let old_secret = "zY9xW8vU7tS6rQ5pO4nM3lK2jH1gF0dS9";
        let new_secret = "mN4bV6cX8zL0kJ2hG4fD6sA8qW0eR2tY4";
        seed(12, old_secret);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (12, 'n12', ?1, '192.0.2.12', 0)",
                params![old_secret],
            )
            .unwrap();
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [{ "id": 12, "name": "n12", "secret": new_secret, "serverIp": "192.0.2.12" }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert_eq!(tombstones(), 0);

        // Resurrecting a deleted node's id with a *different*
        // secret: no live row matches the tombstone's secret, so
        // key-id clearing alone would leave it armed under the
        // reused id. Import clears by node id in the same tx.
        let deleted_secret = "qW2eR4tY6uI8oP0aS3dF5gH7jK9lZ1xC3";
        let reused_secret = "vB4nM6kJ8hG0fD2sA5qW7eR9tY1uI3oP5";
        seed(13, deleted_secret);
        assert_eq!(tombstones(), 1);
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [{ "id": 13, "name": "n13", "secret": reused_secret, "serverIp": "192.0.2.13" }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert_eq!(resp.0.data.unwrap()["nodesImported"], 1);
        assert_eq!(tombstones(), 0);
        let stored: String = state
            .db
            .get()
            .unwrap()
            .query_row("SELECT secret FROM node WHERE id = 13", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, reused_secret);

        // Import whose secret collides with a *different* live
        // node: the upsert fails on the unique secret, so the
        // deleted node's tombstone must stay armed (the node was
        // not resurrected; its pending uninstall is still owed)
        // instead of the clear committing with the rest of the
        // import. A good node in the same batch still imports:
        // the rollback is per-node (savepoint).
        let tombstoned_secret = "qW9eR7tY5uI3oP1aS8dF6gH4jK2lZ0xC";
        let live_secret = "zX2cV4bN6mQ8wE1rT3yU5iO7pA9sD0fG";
        let good_secret = "hJ3kL5zX7cV9bN1mQ4wE6rT8yU0iO2pA";
        seed(14, tombstoned_secret);
        state
            .db
            .get()
            .unwrap()
            .execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (15, 'n15', ?1, '192.0.2.15', 0)",
                params![live_secret],
            )
            .unwrap();
        assert_eq!(tombstones(), 1);
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [
                    { "id": 14, "name": "n14", "secret": live_secret, "serverIp": "192.0.2.14" },
                    { "id": 16, "name": "n16", "secret": good_secret, "serverIp": "192.0.2.16" },
                ],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let data = resp.0.data.unwrap();
        assert_eq!(data["nodesImported"], 1, "{data}");
        assert!(
            !data["importErrors"].as_array().unwrap().is_empty(),
            "{data}"
        );
        assert_eq!(tombstones(), 1);
        let node14: i64 = state
            .db
            .get()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM node WHERE id = 14", [], |r| r.get(0))
            .unwrap();
        assert_eq!(node14, 0);
        let live_name: String = state
            .db
            .get()
            .unwrap()
            .query_row("SELECT name FROM node WHERE id = 15", [], |r| r.get(0))
            .unwrap();
        assert_eq!(live_name, "n15");
        let node16: i64 = state
            .db
            .get()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM node WHERE id = 16", [], |r| r.get(0))
            .unwrap();
        assert_eq!(node16, 1);
    }

    #[tokio::test]
    async fn backup_import_validates_node_fields() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let good_secret = "ValidNodeAaBbCcDdEeFfGgHhIiJjKk01";
        let ext_secret = "ExternalNodeAaBbCcDdEeFfGgHhJj01";
        let bad_secret = "InvalidRowsSecretAaBbCcDdEeFfGg01";
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [
                    {
                        "id": 31, "name": "valid-one", "secret": good_secret,
                        "serverIp": "203.0.113.10", "port": "30000-30010",
                        "extraIPs": "198.51.100.0/24, 2001:db8::2",
                        "serverIpV4": "203.0.113.10", "serverIpV6": "2001:db8::10",
                        "tcpListenAddr": "[::]", "udpListenAddr": "0.0.0.0",
                        "interfaceName": "eth0"
                    },
                    {
                        "id": 40, "name": "ext-one", "secret": ext_secret,
                        "serverIp": "203.0.113.40", "forwardMode": "external",
                        "downloadViaPanel": true, "port": "443"
                    },
                    { "id": 32, "name": "bad-port", "secret": bad_secret, "serverIp": "203.0.113.32", "port": "abc" },
                    { "id": 33, "name": "bad-port-range", "secret": bad_secret, "serverIp": "203.0.113.33", "port": "100-50" },
                    { "id": 34, "name": "bad-tcp", "secret": bad_secret, "serverIp": "203.0.113.34", "tcpListenAddr": "bogus" },
                    { "id": 35, "name": "bad-udp", "secret": bad_secret, "serverIp": "203.0.113.35", "udpListenAddr": "bogus" },
                    { "id": 36, "name": "bad-iface", "secret": bad_secret, "serverIp": "203.0.113.36", "interfaceName": "eth0 bad" },
                    { "id": 37, "name": "bad-v4", "secret": bad_secret, "serverIp": "203.0.113.37", "serverIpV4": "999.1.1.1" },
                    { "id": 38, "name": "bad-v6", "secret": bad_secret, "serverIp": "203.0.113.38", "serverIpV6": "2001:db8::gg" },
                    { "id": 39, "name": "bad-extra", "secret": bad_secret, "serverIp": "203.0.113.39", "extraIPs": "not-an-ip" },
                    { "id": 41, "name": "bad-host", "secret": bad_secret, "serverIp": "http://203.0.113.41" },
                    { "id": 42, "name": "bad-mode", "secret": bad_secret, "serverIp": "203.0.113.42", "forwardMode": "bogus" }
                ],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let data = resp.0.data.unwrap();
        assert_eq!(data["nodesImported"], 2, "{data}");
        assert_eq!(data["importErrorCount"], 10, "{data}");
        assert_eq!(data["importErrors"].as_array().unwrap().len(), 10, "{data}");

        let conn = state.db.get().unwrap();
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM node", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total, 2);
        let bad_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM node WHERE id > 32 AND id != 40", [], |r| r.get(0))
            .unwrap();
        assert_eq!(bad_rows, 0);
        let (port, v4, v6, extra, iface): (String, String, String, String, String) = conn
            .query_row(
                "SELECT port, server_ip_v4, server_ip_v6, extra_ips, interface_name
                 FROM node WHERE id = 31",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(port, "30000-30010");
        assert_eq!(v4, "203.0.113.10");
        assert_eq!(v6, "2001:db8::10");
        assert_eq!(extra, "198.51.100.0/24, 2001:db8::2");
        assert_eq!(iface, "eth0");
        let (mode, dvp): (String, i64) = conn
            .query_row(
                "SELECT forward_mode, download_via_panel FROM node WHERE id = 40",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(mode, "external");
        assert_eq!(dvp, 0, "external node must not keep downloadViaPanel");
    }

    #[tokio::test]
    async fn backup_import_validates_tunnel_and_chain_fields() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let secret = "TunnelImportSecretAaBbCcDdEeFf01";
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes", "tunnels", "chainTunnels"],
                "nodes": [{
                    "id": 1, "name": "n1", "secret": secret,
                    "serverIp": "203.0.113.10", "port": "30000-30010"
                }],
                "tunnels": [
                    {
                        "id": 10, "name": "good-tunnel", "type": 1,
                        "ipPreference": "v6", "probeTargetHost": "www.bing.com",
                        "probeTargetPort": 443
                    },
                    {
                        "id": 11, "name": "bad-ip-pref", "type": 1,
                        "ipPreference": "ipv9"
                    },
                    {
                        "id": 12, "name": "bad-probe", "type": 1,
                        "probeTargetHost": "http://evil/", "probeTargetPort": 70000
                    }
                ],
                "chainTunnels": [
                    {"id": 20, "tunnelId": 10, "nodeId": 1, "chainType": "1"},
                    {"id": 21, "tunnelId": 10, "nodeId": 1, "chainType": "9"},
                    {"id": 22, "tunnelId": 10, "nodeId": 999, "chainType": "1"}
                ],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let data = resp.0.data.unwrap();
        assert_eq!(data["nodesImported"], 1, "{data}");
        assert_eq!(data["tunnelsImported"], 1, "{data}");
        assert_eq!(data["chainTunnelsImported"], 1, "{data}");
        assert_eq!(data["importErrorCount"], 4, "{data}");
        let conn = state.db.get().unwrap();
        let tunnel_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM tunnel", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tunnel_count, 1);
        let (ip_pref, host, port): (String, String, i64) = conn
            .query_row(
                "SELECT ip_preference, probe_target_host, probe_target_port FROM tunnel WHERE id = 10",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(ip_pref, "v6");
        assert_eq!(host, "www.bing.com");
        assert_eq!(port, 443);
        let chain_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM chain_tunnel", [], |r| r.get(0))
            .unwrap();
        assert_eq!(chain_count, 1);
    }

    #[tokio::test]
    async fn backup_import_evicts_session_on_secret_or_mode_overwrite() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let secret_old = "aS3dF5gH7jK9lZ1xC3vB5nM7qW9eR2tY4";
        let secret_new = "uI6oP8aS0dF2gH4jK6lZ8xC1vB3nM5qW7";
        let secret_mode = "eR8tY0uI2oP4aS6dF8gH1jK3lZ5xC7vB9";
        for (id, secret) in [(21, secret_old), (22, secret_mode)] {
            state
                .db
                .get()
                .unwrap()
                .execute(
                    "INSERT INTO node (id, name, secret, server_ip, created_time, forward_mode)
                     VALUES (?1, 'n', ?2, '192.0.2.1', 0, 'agent')",
                    params![id, secret],
                )
                .unwrap();
        }
        let _rx21 = state.ws.insert_test_session(21, secret_old).await;
        let _rx22 = state.ws.insert_test_session(22, secret_mode).await;
        assert!(state.ws.is_node_online(21).await);
        assert!(state.ws.is_node_online(22).await);
        // Retained nft state of the old agent identity, plus its
        // stored error and a binding row.
        let seed_retained = |id: i64| {
            crate::nft_sync::seed_retained_node_nft_state_for_test(&state, id);
            let conn = state.db.get().unwrap();
            conn.execute(
                "UPDATE node SET nft_error = 'retained sync failure' WHERE id = ?1",
                params![id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO nft_rule_binding
                    (forward_id, node_id, in_port, target_addr, created_time, updated_time)
                 VALUES (1, ?1, 443, '192.0.2.1:443', 0, 0)",
                params![id],
            )
            .unwrap();
        };
        let assert_retained_cleared = |id: i64| {
            assert_eq!(
                crate::nft_sync::retained_node_nft_state_for_test(&state, id),
                (false, false, false, 0)
            );
            let conn = state.db.get().unwrap();
            let nft_error: String = conn
                .query_row("SELECT nft_error FROM node WHERE id = ?1", params![id], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(nft_error, "");
            let bindings: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM nft_rule_binding WHERE node_id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(bindings, 0);
        };
        seed_retained(21);

        // Preview (unconfirmed) rolls back: no evict, row unchanged,
        // even though the previewed import changes secret + mode.
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "types": ["nodes"],
                "nodes": [{ "id": 21, "name": "n21", "secret": secret_new, "serverIp": "192.0.2.21", "forwardMode": "external" }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert!(state.ws.is_node_online(21).await);
        let (stored_secret, stored_mode): (String, String) = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT secret, forward_mode FROM node WHERE id = 21",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(stored_secret, secret_old);
        assert_eq!(stored_mode, "agent");
        // Preview must not forget the retained nft state either.
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, 21),
            (true, true, true, 3)
        );

        // Confirmed secret overwrite evicts the old session.
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [{ "id": 21, "name": "n21", "secret": secret_new, "serverIp": "192.0.2.21" }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert!(!state.ws.is_node_online(21).await);
        // The new secret is a new nft identity: retained state,
        // stored error, and bindings do not carry over.
        assert_retained_cleared(21);

        // id <= 0 upsert by secret conflict, same secret + mode:
        // session stays valid, no evict.
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [{ "name": "n22", "secret": secret_mode, "serverIp": "192.0.2.22" }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert!(state.ws.is_node_online(22).await);

        // id <= 0 secret-conflict row switched to external: the
        // overwritten row's session is evicted after commit.
        seed_retained(22);
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [{ "name": "n22", "secret": secret_mode, "serverIp": "192.0.2.22", "forwardMode": "external" }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert!(!state.ws.is_node_online(22).await);
        let stored_mode: String = state
            .db
            .get()
            .unwrap()
            .query_row("SELECT forward_mode FROM node WHERE id = 22", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored_mode, "external");
        assert_retained_cleared(22);
    }

    #[tokio::test]
    async fn delete_then_import_reusing_id_does_not_inherit_retained_nft_state() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let id = 990_304;
        state
            .db
            .get()
            .unwrap()
            .execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time, nft_error)
                 VALUES (?1, 'old', 'secret-deleted-nft', '192.0.2.1', 0, 'retained sync failure')",
                params![id],
            )
            .unwrap();
        crate::nft_sync::seed_retained_node_nft_state_for_test(&state, id);
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, id),
            (true, true, true, 3)
        );

        // Deleting the node forgets its retained nft state.
        let resp = crate::routes::node::node_delete(
            State(state.clone()),
            Json(json!({ "id": id, "uninstall": false })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, id),
            (false, false, false, 0)
        );

        // A backup import reusing the id (new secret) must not
        // resurrect the deleted agent's retained error,
        // generation, or resync budget.
        let new_secret = "aB3dE5gH7jK9mN2pQ4sT6vX8zA1cE3gH5";
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["nodes"],
                "nodes": [{ "id": id, "name": "new", "secret": new_secret, "serverIp": "192.0.2.2" }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        assert_eq!(resp.0.data.unwrap()["nodesImported"], 1);
        assert_eq!(
            crate::nft_sync::retained_node_nft_state_for_test(&state, id),
            (false, false, false, 0)
        );
        let nft_error: String = state
            .db
            .get()
            .unwrap()
            .query_row("SELECT nft_error FROM node WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(nft_error, "");
    }

    #[tokio::test]
    async fn backup_import_firewall_clears_acks_snapshot_and_ssh_confirmation() {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: jwt.clone(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.0.0-test".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        let state = AppState::new(cfg, pool, jwt);
        let id = 990_305;
        {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO node (id, name, secret, server_ip, created_time)
                 VALUES (?1, 'n', 'secret-import-fw', '192.0.2.1', 0)",
                params![id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_firewall (node_id, enabled, confirmed, config_json, pending_config_json,
                                            pending_expires_at, last_applied_hash, last_error, updated_time,
                                            ssh_key_login_confirmed, ssh_key_login_confirmed_ports,
                                            ssh_key_login_confirmed_fingerprint, ssh_key_login_confirmed_at,
                                            warning_acks_json, last_warnings_json)
                 VALUES (?1, 1, 1, '{\"enabled\":true}', '{\"enabled\":true}', 9999999999999,
                         'oldhash', '后台同步防火墙失败：旧机报错', 0, 1, '[52021]', 'fp', 1,
                         '[{\"kind\":\"acme_http_80\",\"fingerprint\":\"x\",\"ackedAt\":1}]',
                         '[{\"kind\":\"acme_http_80\",\"message\":\"m\",\"fingerprint\":\"x\",\"ackable\":true}]')",
                params![id],
            )
            .unwrap();
        }
        let resp = backup_import(
            State(state.clone()),
            None,
            Json(json!({
                "confirmSensitive": true,
                "types": ["firewalls"],
                "nodeFirewalls": [{
                    "nodeId": id,
                    "enabled": 1,
                    "configJson": "{\"enabled\":true,\"inputPolicy\":\"drop\"}"
                }],
            })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let row: (i64, i64, String, String) = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT confirmed, ssh_key_login_confirmed, warning_acks_json, last_warnings_json
                 FROM node_firewall WHERE node_id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(row, (0, 0, String::new(), String::new()));
        // FW-43: the previous host's failure/hash/pending
        // expiry must not survive the restore either.
        let row: (String, String, String, i64) = state
            .db
            .get()
            .unwrap()
            .query_row(
                "SELECT COALESCE(last_error, ''), COALESCE(last_applied_hash, ''),
                        COALESCE(pending_config_json, ''), COALESCE(pending_expires_at, 0)
                 FROM node_firewall WHERE node_id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(row, (String::new(), String::new(), String::new(), 0));
    }
}
