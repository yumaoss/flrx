//! Telegram / Webhook notifications.
//!
//! Config keys (vite_config): `notify_enabled` ("true" to enable),
//! `notify_events` (comma list of event keys; empty = all events,
//! "none" = none), `notify_telegram_bot_token`,
//! `notify_telegram_chat_id`, `notify_telegram_api_base`,
//! `notify_webhook_url`. Legacy token/chat key aliases are honoured
//! for reads, matching the notify-test endpoint.
//!
//! The bot token is a credential: it is only ever placed in the
//! Telegram API URL path, never logged. Send errors are therefore
//! reported generically — reqwest/validation errors can embed the
//! request URL (and with it the token).

use crate::db::get_config_value;
use crate::routes::helpers::post_public_json;
use crate::state::AppState;
use chrono::Utc;
use serde_json::json;
use tracing::warn;

/// Whether `event_key` is selected by a `notify_events` config value:
/// empty = all events, "none" = no events, otherwise a comma list.
pub fn event_selected(config_value: Option<&str>, event_key: &str) -> bool {
    let raw = config_value.unwrap_or("").trim();
    if raw.is_empty() {
        return true;
    }
    if raw.eq_ignore_ascii_case("none") {
        return false;
    }
    raw.split(',')
        .map(|s| s.trim())
        .any(|s| s.eq_ignore_ascii_case(event_key))
}

/// Whether notifications are enabled and `event_key` is selected.
/// Event evaluators check this before advancing state machines or
/// writing once-only markers, so enabling an event later does not
/// lose the first alert to a marker written while it was off.
pub fn event_enabled(conn: &rusqlite::Connection, event_key: &str) -> bool {
    get_config_value(conn, "notify_enabled").as_deref() == Some("true")
        && event_selected(get_config_value(conn, "notify_events").as_deref(), event_key)
}

/// Per-node opt-out from `node.notify_events` (JSON object of
/// event -> bool). Absent/invalid means enabled; only an explicit
/// `false` disables, matching the node form's semantics. The global
/// switch/selection (`event_enabled` / `send_notify`) still applies
/// on top: global off silences everything, a per-node `false`
/// silences that node only.
pub fn node_event_enabled(raw: &str, event_key: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else {
        return true;
    };
    v.get(event_key).and_then(|x| x.as_bool()) != Some(false)
}

pub fn valid_telegram_token(token: &str) -> bool {
    token
        .split_once(':')
        .map(|(id, secret)| {
            !id.is_empty()
                && id.chars().all(|c| c.is_ascii_digit())
                && !secret.is_empty()
                && secret
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
        .unwrap_or(false)
}

/// Send one Telegram message. `token_from_db` enforces an HTTPS API
/// base so a saved token is never sent over plaintext (a token typed
/// into the test form may use a custom base). Errors are user-facing
/// strings that never contain the token or the request URL.
pub async fn send_telegram(
    token: &str,
    chat_id: &str,
    api_base: &str,
    text: &str,
    token_from_db: bool,
) -> Result<reqwest::StatusCode, String> {
    if !valid_telegram_token(token) {
        return Err("Telegram Bot Token 格式无效".into());
    }
    let clean_base = if api_base.trim().is_empty() {
        "https://api.telegram.org".to_string()
    } else {
        api_base.trim().trim_end_matches('/').to_string()
    };
    if token_from_db && !clean_base.starts_with("https://") {
        return Err("使用已保存的 Bot Token 时 Telegram API 地址必须为 HTTPS".into());
    }
    let api_url = format!("{clean_base}/bot{token}/sendMessage");
    post_public_json(&api_url, &json!({ "chat_id": chat_id, "text": text }))
        .await
        .map_err(|_| "Telegram API 请求失败: 发送失败".to_string())
}

/// Human title for a webhook payload: the notice's first line with
/// leading decoration (emoji / symbols) stripped, falling back to a
/// per-event label.
fn webhook_title(event_key: &str, text: &str) -> String {
    let first = text.lines().next().unwrap_or("").trim();
    let cleaned: String = first
        .trim_start_matches(|c: char| !c.is_alphanumeric())
        .trim()
        .chars()
        .take(80)
        .collect();
    if !cleaned.is_empty() {
        return cleaned;
    }
    match event_key {
        "node_offline" => "服务器掉线 / 恢复",
        "inbound_down" => "节点连不上 / 恢复",
        "latency_bad" => "延迟 / 丢包异常",
        "tunnel_failover" => "入口故障切换 / 恢复",
        "route_change" => "回程线路变化",
        "kernel_error" => "内核运行出错",
        "firewall_error" => "宿主机防火墙异常",
        "kernel_deprecation" => "内核弃用警告",
        "node_expiry" => "服务器即将到期",
        "user_quota" => "订阅流量 / 到期",
        "backup_failed" => "Gist 备份失败",
        "daily_report" => "每日汇总",
        "test" => "通知测试",
        _ => "FLYX 通知",
    }
    .to_string()
}

/// Webhook payload, matching the shape promised in the settings UI:
/// `{"event","title","message","text","time","app"}`. `ts` (epoch
/// ms) is kept as a compatibility field for receivers built against
/// the earlier payload. `time` is RFC 3339 UTC.
pub fn webhook_payload(event_key: &str, text: &str, app: &str, now_ms: i64) -> serde_json::Value {
    let time = chrono::DateTime::from_timestamp_millis(now_ms)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default();
    let app = if app.trim().is_empty() { "FLYX" } else { app.trim() };
    json!({
        "event": event_key,
        "title": webhook_title(event_key, text),
        "message": text,
        "text": text,
        "time": time,
        "app": app,
        "ts": now_ms,
    })
}

/// Send one webhook notification. Error is generic (the URL may carry
/// a secret path/query).
pub async fn send_webhook(
    url: &str,
    event_key: &str,
    text: &str,
) -> Result<reqwest::StatusCode, String> {
    send_webhook_app(url, event_key, text, "FLYX").await
}

pub async fn send_webhook_app(
    url: &str,
    event_key: &str,
    text: &str,
    app: &str,
) -> Result<reqwest::StatusCode, String> {
    post_public_json(
        url,
        &webhook_payload(event_key, text, app, Utc::now().timestamp_millis()),
    )
    .await
    .map_err(|_| "Webhook URL 被拒绝或发送失败: 发送失败".to_string())
}

/// Fire a notification for `event_key` on every configured channel
/// (Telegram and Webhook both send when both are configured).
/// No-op when notifications are disabled or the event is not
/// selected. Failures are logged (channel + generic reason only).
pub async fn send_notify(state: &AppState, event_key: &str, text: &str) {
    let (token, chat_id, api_base, webhook, app) = {
        let Ok(conn) = state.db.get() else {
            return;
        };
        if !event_enabled(&conn, event_key) {
            return;
        }
        let token = crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "notify_telegram_bot_token")
            .or_else(|| crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "notify_telegram_token"))
            .or_else(|| crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "notify_tg_bot_token"))
            .unwrap_or_default();
        let chat_id = get_config_value(&conn, "notify_telegram_chat_id")
            .or_else(|| get_config_value(&conn, "notify_tg_chat_id"))
            .unwrap_or_default();
        let api_base = get_config_value(&conn, "notify_telegram_api_base")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "https://api.telegram.org".into());
        let webhook = crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "notify_webhook_url").unwrap_or_default();
        let app = get_config_value(&conn, "app_name")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "FLYX".into());
        (token, chat_id, api_base, webhook, app)
    };

    if !token.trim().is_empty() && !chat_id.trim().is_empty() {
        match send_telegram(token.trim(), chat_id.trim(), &api_base, text, true).await {
            Ok(status) if status.is_success() => {}
            Ok(status) => warn!(event_key, %status, "telegram notify rejected"),
            Err(e) => warn!(event_key, error = %e, "telegram notify failed"),
        }
    }
    if !webhook.trim().is_empty() {
        match send_webhook_app(webhook.trim(), event_key, text, &app).await {
            Ok(status) if status.is_success() => {}
            Ok(status) => warn!(event_key, %status, "webhook notify rejected"),
            Err(e) => warn!(event_key, error = %e, "webhook notify failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_selection_parsing() {
        // Empty / unset = all events.
        assert!(event_selected(None, "latency_bad"));
        assert!(event_selected(Some(""), "latency_bad"));
        assert!(event_selected(Some("  "), "node_offline"));
        // "none" = no events.
        assert!(!event_selected(Some("none"), "latency_bad"));
        assert!(!event_selected(Some("NONE"), "latency_bad"));
        // Comma list, whitespace/case tolerant.
        assert!(event_selected(
            Some("node_offline, latency_bad"),
            "latency_bad"
        ));
        assert!(event_selected(Some("LATENCY_BAD"), "latency_bad"));
        assert!(!event_selected(Some("node_offline,expiry"), "latency_bad"));
        assert!(!event_selected(Some("latency_bad2"), "latency_bad"));
    }

    #[test]
    fn webhook_payload_shape() {
        // 2026-12-16T01:00:00Z
        let p = webhook_payload(
            "node_offline",
            "🔴 服务器掉线\n节点: hk-1",
            "My Panel",
            1_797_000_000_000,
        );
        assert_eq!(p["event"], "node_offline");
        assert_eq!(p["title"], "服务器掉线");
        assert_eq!(p["message"], p["text"]);
        assert!(p["message"].as_str().unwrap().contains("hk-1"));
        assert_eq!(p["app"], "My Panel");
        assert_eq!(p["ts"], 1_797_000_000_000i64);
        assert!(p["time"].as_str().unwrap().ends_with('Z'));
        // Empty app / empty text fall back honestly.
        let p = webhook_payload("route_change", "", "  ", 0);
        assert_eq!(p["title"], "回程线路变化");
        assert_eq!(p["app"], "FLYX");
        assert_eq!(p["time"], "1970-01-01T00:00:00Z");
    }

    #[test]
    fn telegram_token_shape() {
        assert!(valid_telegram_token("123456:ABC-DEF_123"));
        assert!(!valid_telegram_token(""));
        assert!(!valid_telegram_token("nocolon"));
        assert!(!valid_telegram_token("abc:secret"));
        assert!(!valid_telegram_token("123:"));
        assert!(!valid_telegram_token("123:has space"));
    }
}
