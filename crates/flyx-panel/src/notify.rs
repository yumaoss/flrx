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

/// Send one webhook notification. Error is generic (the URL may carry
/// a secret path/query).
pub async fn send_webhook(
    url: &str,
    event_key: &str,
    text: &str,
) -> Result<reqwest::StatusCode, String> {
    post_public_json(
        url,
        &json!({
            "event": event_key,
            "message": text,
            "ts": Utc::now().timestamp_millis(),
        }),
    )
    .await
    .map_err(|_| "Webhook URL 被拒绝或发送失败: 发送失败".to_string())
}

/// Fire a notification for `event_key` on every configured channel
/// (Telegram and Webhook both send when both are configured).
/// No-op when notifications are disabled or the event is not
/// selected. Failures are logged (channel + generic reason only).
pub async fn send_notify(state: &AppState, event_key: &str, text: &str) {
    let (token, chat_id, api_base, webhook) = {
        let Ok(conn) = state.db.get() else {
            return;
        };
        if !event_enabled(&conn, event_key) {
            return;
        }
        let token = get_config_value(&conn, "notify_telegram_bot_token")
            .or_else(|| get_config_value(&conn, "notify_telegram_token"))
            .or_else(|| get_config_value(&conn, "notify_tg_bot_token"))
            .unwrap_or_default();
        let chat_id = get_config_value(&conn, "notify_telegram_chat_id")
            .or_else(|| get_config_value(&conn, "notify_tg_chat_id"))
            .unwrap_or_default();
        let api_base = get_config_value(&conn, "notify_telegram_api_base")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "https://api.telegram.org".into());
        let webhook = get_config_value(&conn, "notify_webhook_url").unwrap_or_default();
        (token, chat_id, api_base, webhook)
    };

    if !token.trim().is_empty() && !chat_id.trim().is_empty() {
        match send_telegram(token.trim(), chat_id.trim(), &api_base, text, true).await {
            Ok(status) if status.is_success() => {}
            Ok(status) => warn!(event_key, %status, "telegram notify rejected"),
            Err(e) => warn!(event_key, error = %e, "telegram notify failed"),
        }
    }
    if !webhook.trim().is_empty() {
        match send_webhook(webhook.trim(), event_key, text).await {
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
        assert!(event_selected(None, "link_anomaly"));
        assert!(event_selected(Some(""), "link_anomaly"));
        assert!(event_selected(Some("  "), "node_offline"));
        // "none" = no events.
        assert!(!event_selected(Some("none"), "link_anomaly"));
        assert!(!event_selected(Some("NONE"), "link_anomaly"));
        // Comma list, whitespace/case tolerant.
        assert!(event_selected(
            Some("node_offline, link_anomaly"),
            "link_anomaly"
        ));
        assert!(event_selected(Some("LINK_ANOMALY"), "link_anomaly"));
        assert!(!event_selected(Some("node_offline,expiry"), "link_anomaly"));
        assert!(!event_selected(Some("link_anomaly2"), "link_anomaly"));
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
