pub mod alt_auth;
pub mod auth;
pub mod config;
pub mod firewall;
pub mod forward;
pub mod helpers;
pub mod iperf;
pub mod kernel;
pub mod monitor;
pub mod node;
pub mod status;
pub mod subscription;
pub mod tunnel;
pub mod upgrade_batch;

use crate::middleware::jwt_middleware;
use crate::state::AppState;
use crate::ws_hub::ws_handler;
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use tower_http::cors::{AllowOrigin, CorsLayer};

pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        // Auth & Users
        .route("/api/v1/user/login", post(auth::login))
        .route("/api/v1/user/logout", post(auth::logout))
        .route("/api/v1/user/login/methods", post(alt_auth::login_methods))
        .route("/api/v1/user/passkey/status", post(alt_auth::passkey_status))
        .route("/api/v1/user/passkey/login/begin", post(alt_auth::passkey_login_begin))
        .route("/api/v1/user/passkey/login/finish", post(alt_auth::passkey_login_finish))
        .route("/api/v1/user/passkey/register/begin", post(alt_auth::passkey_register_begin))
        .route("/api/v1/user/passkey/register/finish", post(alt_auth::passkey_register_finish))
        .route("/api/v1/user/passkey/list", post(alt_auth::passkey_list))
        .route("/api/v1/user/passkey/delete", post(alt_auth::passkey_delete))
        .route("/api/v1/user/github/status", post(alt_auth::github_status))
        .route("/api/v1/user/github/login/begin", post(alt_auth::github_login_begin))
        .route("/api/v1/user/github/login/finish", post(alt_auth::github_login_finish))
        .route("/api/v1/user/github/info", post(alt_auth::github_info))
        .route("/api/v1/user/github/bind/begin", post(alt_auth::github_bind_begin))
        .route("/api/v1/user/github/bind/finish", post(alt_auth::github_bind_finish))
        .route("/api/v1/user/github/unbind", post(alt_auth::github_unbind))
        .route("/api/v1/user/totp/status", post(crate::totp::totp_status))
        .route("/api/v1/user/totp/setup/begin", post(crate::totp::totp_setup_begin))
        .route("/api/v1/user/totp/setup/confirm", post(crate::totp::totp_setup_confirm))
        .route("/api/v1/user/totp/disable", post(crate::totp::totp_disable))
        .route("/api/v1/user/totp/recovery/regenerate", post(crate::totp::totp_recovery_regenerate))
        .route("/api/v1/user/totp/admin/reset", post(crate::totp::totp_admin_reset))
        .route("/api/v1/captcha/check", post(auth::check_captcha))
        .route("/api/v1/user/updatePassword", post(auth::update_password))
        .route("/api/v1/user/list", post(auth::user_list))
        .route("/api/v1/user/create", post(auth::user_create))
        .route("/api/v1/user/update", post(auth::user_update))
        .route("/api/v1/user/delete", post(auth::user_delete))
        .route("/api/v1/user/reset", post(auth::user_reset_flow))
        .route("/api/v1/user/package", post(auth::user_package))
        .route("/api/v1/user/subscriptions", post(auth::user_subscriptions))
        .route("/api/v1/user/subscription/reset", post(auth::user_subscription_reset))
        .route("/api/v1/user/subscription/traffic", post(auth::user_subscription_traffic))
        .route("/api/v1/ws/ticket", post(auth::ws_ticket))
        // Config & System & Backup
        .route("/api/v1/config/get", post(config::config_get))
        .route("/api/v1/config/list", post(config::config_list))
        .route("/api/v1/config/update", post(config::config_update))
        .route("/api/v1/config/update-single", post(config::config_update_single))
        .route("/api/v1/public/config/get", post(config::public_config_get))
        .route("/api/v1/system/storage", get(config::storage_summary))
        .route("/api/v1/system/audit", post(config::audit_list))
        .route("/api/v1/system/version", post(config::system_version))
        .route("/api/v1/public/version", get(config::public_version))
        .route("/api/v1/system/check-updates", post(config::system_check_updates))
        .route("/api/v1/system/upgrade", post(config::system_upgrade))
        .route("/api/v1/system/upgrade/status", post(config::system_upgrade_status))
        .route("/api/v1/backup/export", post(config::backup_export))
        .route("/api/v1/backup/import", post(config::backup_import))
        .route("/api/v1/backup/restore", post(config::backup_import))
        .route("/api/v1/backup/gist/status", post(crate::gist_backup::gist_status))
        .route("/api/v1/backup/gist/save", post(crate::gist_backup::gist_save))
        .route("/api/v1/backup/gist/upload", post(crate::gist_backup::gist_upload))
        .route("/api/v1/backup/gist/versions", post(crate::gist_backup::gist_versions))
        .route("/api/v1/backup/gist/restore", post(crate::gist_backup::gist_restore))
        // Nodes & Agent Install & Nftables
        .route("/api/v1/node/list", post(node::node_list))
        .route("/api/v1/node/create", post(node::node_create))
        .route("/api/v1/node/update", post(node::node_update))
        .route("/api/v1/node/delete", post(node::node_delete))
        .route("/api/v1/node/install", post(node::node_install))
        .route("/api/v1/node/rotate-secret", post(node::node_rotate_secret))
        .route("/api/v1/node/update-order", post(node::node_update_order))
        .route("/api/v1/node/dismiss-expiry-reminder", post(node::node_dismiss_expiry_reminder))
        .route("/api/v1/node/batch-delete", post(node::node_batch_delete))
        .route("/api/v1/node/check-status", post(node::node_check_status))
        .route("/api/v1/node/tune", post(node::node_tune))
        .route("/api/v1/node/billing", post(node::node_billing))
        .route("/api/v1/node/traffic/month", post(node::node_traffic_month))
        .route("/api/v1/node/traffic/history", post(node::node_traffic_history))
        .route("/api/v1/node/releases", post(node::node_releases))
        .route("/api/v1/node/agent-cache/status", post(node::agent_cache_status))
        .route("/api/v1/node/agent-cache/refresh", post(node::agent_cache_refresh))
        .route("/api/v1/node/upgrade", post(node::node_upgrade))
        .route("/api/v1/node/batch-upgrade", post(node::node_batch_upgrade))
        .route("/api/v1/node/rollback", post(node::node_rollback))
        .route(
            "/api/v1/node/upgrade-batch/preview",
            post(upgrade_batch::upgrade_batch_preview),
        )
        .route(
            "/api/v1/node/upgrade-batch/create",
            post(upgrade_batch::upgrade_batch_create),
        )
        .route(
            "/api/v1/node/upgrade-batch/status",
            post(upgrade_batch::upgrade_batch_status),
        )
        .route(
            "/api/v1/node/upgrade-batch/cancel",
            post(upgrade_batch::upgrade_batch_cancel),
        )
        .route(
            "/api/v1/node/upgrade-batch/continue",
            post(upgrade_batch::upgrade_batch_continue),
        )
        .route(
            "/api/v1/node/upgrade-batch/retry-failed",
            post(upgrade_batch::upgrade_batch_retry_failed),
        )
        .route("/api/v1/node/iperf/meta", post(iperf::iperf_meta))
        .route("/api/v1/node/iperf/create", post(iperf::iperf_create))
        .route("/api/v1/node/iperf/list", post(iperf::iperf_list))
        .route("/api/v1/node/iperf/status", post(iperf::iperf_status))
        .route("/api/v1/node/iperf/cancel", post(iperf::iperf_cancel))
        .route("/api/v1/node/nftables/test", post(node::node_nftables_test))
        .route("/api/v1/node/nftables/reconcile", post(node::node_nftables_reconcile))
        .route("/api/v1/node/nftables/clear", post(node::node_nftables_clear))
        .route("/api/v1/node/firewall/get", post(firewall::node_firewall_get))
        .route("/api/v1/node/firewall/preview", post(firewall::node_firewall_preview))
        .route("/api/v1/node/firewall/apply", post(firewall::node_firewall_apply))
        .route("/api/v1/node/firewall/confirm", post(firewall::node_firewall_confirm))
        .route("/api/v1/node/firewall/rollback", post(firewall::node_firewall_rollback))
        .route("/api/v1/node/firewall/takeover", post(firewall::node_firewall_takeover))
        .route(
            "/api/v1/node/firewall/ssh-key-login-confirm",
            post(firewall::node_firewall_ssh_key_login_confirm),
        )
        .route(
            "/api/v1/node/firewall/warning-ack",
            post(firewall::node_firewall_warning_ack),
        )
        .route("/api/v1/open_api/agent/challenge", get(node::agent_challenge))
        .route("/api/v1/open_api/agent/install.sh", get(node::agent_install_script))
        .route("/api/v1/open_api/agent/binary", get(node::agent_binary_download))
        .route(
            "/api/v1/open_api/agent/release/{version}/{file}",
            get(crate::agent_cache::agent_release_download),
        )
        .route(
            "/api/v1/open_api/kernel/file/{sha256}",
            get(crate::kernel_cache::kernel_file_download),
        )
        // Tunnels
        .route("/api/v1/tunnel/list", post(tunnel::tunnel_list))
        .route("/api/v1/tunnel/create", post(tunnel::tunnel_create))
        .route("/api/v1/tunnel/get", post(tunnel::tunnel_get))
        .route("/api/v1/tunnel/update", post(tunnel::tunnel_update))
        .route("/api/v1/tunnel/delete", post(tunnel::tunnel_delete))
        .route("/api/v1/tunnel/delete-preview", post(tunnel::tunnel_delete_preview))
        .route("/api/v1/tunnel/delete-with-forwards", post(tunnel::tunnel_delete_with_forwards))
        .route("/api/v1/tunnel/batch-delete-preview", post(tunnel::tunnel_batch_delete_preview))
        .route("/api/v1/tunnel/batch-delete-with-forwards", post(tunnel::tunnel_batch_delete_with_forwards))
        .route("/api/v1/tunnel/diagnose", post(tunnel::tunnel_diagnose))
        .route("/api/v1/tunnel/diagnose/stream", post(tunnel::tunnel_diagnose_stream))
        .route("/api/v1/tunnel/entry-failover/get", post(tunnel::tunnel_entry_failover_get))
        .route("/api/v1/tunnel/entry-failover/save", post(tunnel::tunnel_entry_failover_save))
        .route("/api/v1/tunnel/update-order", post(tunnel::tunnel_update_order))
        .route("/api/v1/tunnel/batch-delete", post(tunnel::tunnel_batch_delete))
        .route("/api/v1/tunnel/batch-redeploy", post(tunnel::tunnel_batch_redeploy))
        .route("/api/v1/tunnel/user/tunnel", post(tunnel::user_tunnel_visible_list))
        .route("/api/v1/tunnel/user/batch-assign", post(tunnel::batch_assign_user_tunnel))
        // Forwards
        .route("/api/v1/forward/list", post(forward::forward_list))
        .route("/api/v1/forward/create", post(forward::forward_create))
        .route("/api/v1/forward/update", post(forward::forward_update))
        .route("/api/v1/forward/delete", post(forward::forward_delete))
        .route("/api/v1/forward/force-delete", post(forward::forward_force_delete))
        .route("/api/v1/forward/pause", post(forward::forward_pause))
        .route("/api/v1/forward/resume", post(forward::forward_resume))
        .route("/api/v1/forward/reset-flow", post(forward::forward_reset_flow))
        .route("/api/v1/forward/diagnose", post(forward::forward_diagnose))
        .route("/api/v1/forward/diagnose/stream", post(forward::forward_diagnose_stream))
        .route("/api/v1/forward/update-order", post(forward::forward_update_order))
        .route("/api/v1/forward/batch-delete", post(forward::forward_batch_delete))
        .route("/api/v1/forward/batch-pause", post(forward::forward_batch_pause))
        .route("/api/v1/forward/batch-resume", post(forward::forward_batch_resume))
        .route("/api/v1/forward/batch-redeploy", post(forward::forward_batch_redeploy))
        .route("/api/v1/forward/batch-change-tunnel", post(forward::forward_batch_change_tunnel))
        // Proxy Kernels, Inbounds & SNI Mux
        .route("/api/v1/kernel/capabilities", post(kernel::kernel_capabilities))
        .route("/api/v1/kernel/list", post(kernel::kernel_list))
        .route("/api/v1/kernel/install", post(kernel::kernel_install))
        .route("/api/v1/kernel/versions", post(kernel::kernel_versions))
        .route("/api/v1/kernel/control", post(kernel::kernel_control))
        .route("/api/v1/kernel/logs", post(kernel::kernel_logs))
        .route("/api/v1/node/port-mux/get", post(kernel::port_mux_get))
        .route("/api/v1/node/port-mux/list", post(kernel::port_mux_list))
        .route("/api/v1/node/port-mux/save", post(kernel::port_mux_save))
        .route("/api/v1/inbound/list", post(kernel::inbound_list))
        .route("/api/v1/inbound/precheck", post(kernel::inbound_precheck))
        .route("/api/v1/inbound/create", post(kernel::inbound_create))
        .route("/api/v1/inbound/update", post(kernel::inbound_update))
        .route("/api/v1/inbound/delete", post(kernel::inbound_delete))
        .route("/api/v1/inbound/batch-delete", post(kernel::inbound_batch_delete))
        .route("/api/v1/inbound/batch-toggle", post(kernel::inbound_batch_toggle))
        .route("/api/v1/inbound/toggle", post(kernel::inbound_toggle))
        .route("/api/v1/inbound/probe", post(kernel::inbound_probe))
        .route("/api/v1/inbound/tags", post(kernel::inbound_tags))
        .route("/api/v1/inbound/split", post(kernel::inbound_split))
        .route("/api/v1/inbound/reset-traffic", post(kernel::inbound_reset_traffic))
        .route("/api/v1/inbound/regenerate", post(kernel::inbound_regenerate))
        .route("/api/v1/inbound/share", post(kernel::inbound_share))
        .route("/api/v1/inbound/import", post(kernel::inbound_import))
        .route("/api/v1/inbound/external/update", post(kernel::inbound_external_update))
        .route("/api/v1/inbound/sub/info", post(kernel::inbound_sub_info))
        .route("/api/v1/inbound/credential/rotate", post(kernel::credential_rotate))
        .route("/api/v1/inbound/relay/list", post(kernel::inbound_relay_list))
        .route("/api/v1/inbound/relay/create", post(kernel::inbound_relay_create))
        .route("/api/v1/inbound/relay/update", post(kernel::inbound_relay_update))
        .route("/api/v1/inbound/relay/delete", post(kernel::inbound_relay_delete))
        .route("/api/v1/inbound/relay/probe", post(kernel::inbound_relay_probe))
        // Subscriptions, Groups, Sources, Templates
        .route("/api/v1/subscription/list", post(subscription::subscription_list))
        .route("/api/v1/subscription/save", post(subscription::subscription_save))
        .route("/api/v1/subscription/delete", post(subscription::subscription_delete))
        .route("/api/v1/subscription/order", post(subscription::subscription_order))
        .route("/api/v1/subscription/batch", post(subscription::subscription_batch))
        .route("/api/v1/subscription/reset", post(subscription::subscription_reset))
        .route("/api/v1/subscription/reset-traffic", post(subscription::subscription_reset_traffic))
        .route("/api/v1/subscription/traffic", post(subscription::subscription_traffic))
        .route("/api/v1/subscription/ip-activity", post(subscription::subscription_ip_activity))
        .route("/api/v1/subscription/preview", post(subscription::subscription_preview))
        .route("/api/v1/subscription/group/list", post(subscription::node_group_list))
        .route("/api/v1/subscription/group/save", post(subscription::node_group_save))
        .route("/api/v1/subscription/group/delete", post(subscription::node_group_delete))
        .route("/api/v1/subscription/group/order", post(subscription::node_group_order))
        .route("/api/v1/subscription/group/preview", post(subscription::node_group_preview))
        .route("/api/v1/subscription/source/list", post(subscription::remote_source_list))
        .route("/api/v1/subscription/source/save", post(subscription::remote_source_save))
        .route("/api/v1/subscription/source/refresh", post(subscription::remote_source_refresh))
        .route("/api/v1/subscription/source/delete", post(subscription::remote_source_delete))
        .route("/api/v1/subscription/template/catalog", post(subscription::template_catalog))
        .route("/api/v1/subscription/template/list", post(subscription::template_list))
        .route("/api/v1/subscription/template/check", post(subscription::template_check))
        .route("/api/v1/subscription/template/save", post(subscription::template_save))
        .route("/api/v1/subscription/template/refresh", post(subscription::template_refresh))
        .route("/api/v1/subscription/template/delete", post(subscription::template_delete))
        .route("/api/v1/subscription/icon-library/list", post(subscription::icon_library_list))
        .route("/api/v1/subscription/icon-library/icons", post(subscription::icon_library_icons))
        .route("/api/v1/subscription/icon-library/save", post(subscription::icon_library_save))
        .route("/api/v1/subscription/icon-library/delete", post(subscription::icon_library_delete))
        .route("/api/v1/open_api/sub/{token}", get(subscription::open_subscription))
        // Latency, Route, Monitoring, Notifications
        .route("/api/v1/probe-point/list", post(monitor::probe_point_list))
        .route("/api/v1/probe-point/save", post(monitor::probe_point_save))
        .route("/api/v1/node/latency/probe", post(monitor::node_latency_probe))
        .route("/api/v1/node/latency/targets", post(monitor::node_latency_targets))
        .route("/api/v1/node/latency/history", post(monitor::node_latency_history))
        .route("/api/v1/node/route", post(monitor::node_route_get))
        .route("/api/v1/node/route/probe", post(monitor::node_route_probe))
        .route("/api/v1/notify/test", post(monitor::notify_test))
        .route("/api/v1/monitor/nodes", get(monitor::monitor_nodes_list))
        .route("/api/v1/monitor/nodes/{*tail}", get(monitor::monitor_node_metrics))
        .route("/api/v1/monitor/tunnels", get(monitor::monitor_tunnels_list))
        .route("/api/v1/monitor/tunnels/quality", get(monitor::monitor_tunnels_quality))
        .route("/api/v1/monitor/tunnels/{*tail}", get(monitor::monitor_tunnel_metrics))
        .route("/api/v1/monitor/services", get(monitor::monitor_services_list))
        .route("/api/v1/monitor/services/limits", get(monitor::monitor_services_limits))
        .route("/api/v1/monitor/services/latest-results", get(monitor::monitor_services_latest_results))
        .route("/api/v1/monitor/services/create", post(monitor::monitor_service_create))
        .route("/api/v1/monitor/services/update", post(monitor::monitor_service_update))
        .route("/api/v1/monitor/services/delete", post(monitor::monitor_service_delete))
        .route("/api/v1/monitor/services/run", post(monitor::monitor_service_run))
        .route("/api/v1/monitor/services/{*tail}", get(monitor::monitor_service_results))
        // Public Status Page & Themes
        .route("/api/v1/public/status", get(status::public_status).options(status::public_status_options))
        .route("/api/v1/public/status/history", get(status::public_status_history).options(status::public_status_options))
        .route("/api/v1/public/status/ping-history", get(status::public_status_ping_history).options(status::public_status_options))
        .route("/api/v1/public/status/theme-config", get(status::public_status_theme_config).options(status::public_status_options))
        .route("/api/v1/status-theme/list", post(status::status_theme_list))
        .route("/api/v1/status-theme/select", post(status::status_theme_select))
        .route("/api/v1/status-theme/delete", post(status::status_theme_delete))
        .route("/api/v1/status-theme/upload", post(status::status_theme_upload).layer(axum::extract::DefaultBodyLimit::max(33 * 1024 * 1024)))
        .route("/api/v1/status-theme/install", post(status::status_theme_install))
        .route("/api/v1/status-theme/update", post(status::status_theme_update))
        .route("/api/v1/status-theme/preview", get(status::status_theme_preview))
        .route("/api/v1/status-theme/config/get", post(status::status_theme_config_get))
        .route("/api/v1/status-theme/config/save", post(status::status_theme_config_save))
        .layer(middleware::from_fn_with_state(state.clone(), jwt_middleware));

    let router = Router::new()
        .merge(api)
        .route("/flow/test", get(forward::flow_test).post(forward::flow_test))
        .route("/flow/config", get(forward::flow_config).post(forward::flow_config))
        .route("/system-info", get(ws_handler))
        .route("/status", get(status::serve_status_root))
        .route("/status/", get(status::serve_status_root))
        .route("/status/{*path}", get(status::serve_status_path))
        .route("/status-preview/{short}", get(status::serve_status_preview_root))
        .route("/status-preview/{short}/", get(status::serve_status_preview_root))
        .route("/status-preview/{short}/{*path}", get(status::serve_status_preview_path))
        .route("/", get(serve_frontend_root))
        .fallback(api_or_frontend_fallback)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ));

    let allowed_origins: Vec<HeaderValue> = state
        .cfg
        .cors_allowed_origins
        .iter()
        .filter_map(|o| o.parse::<HeaderValue>().ok())
        .collect();
    let router = if allowed_origins.is_empty() {
        router
    } else {
        router.layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(allowed_origins))
                .allow_credentials(true)
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]),
        )
    };
    router.with_state(state)
}

/// Requests slower than this get a warn log so page-switch stalls
/// are visible in the panel log instead of only as frontend timeouts.
const SLOW_REQUEST_THRESHOLD_MS: u64 = 1_000;

fn is_slow_request(elapsed: std::time::Duration) -> bool {
    elapsed > std::time::Duration::from_millis(SLOW_REQUEST_THRESHOLD_MS)
}

/// Mask token-bearing path segments before logging (M5). Query
/// strings are already excluded; the subscription token lives in
/// the path itself (`/api/v1/open_api/sub/{token}`) and must never
/// land in logs. Swept token-in-path routes: subscription token
/// (secret) and status-preview short id (masked defensively).
/// Other parameterized routes carry only ids/versions/hashes.
fn redact_path_for_log(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/api/v1/open_api/sub/") {
        if !rest.is_empty() {
            return "/api/v1/open_api/sub/***".to_string();
        }
        return path.to_string();
    }
    if let Some(rest) = path.strip_prefix("/status-preview/") {
        if !rest.is_empty() {
            let tail = rest.split_once('/').map(|(_, t)| t).unwrap_or("");
            return if tail.is_empty() {
                "/status-preview/***".to_string()
            } else {
                format!("/status-preview/***/{tail}")
            };
        }
    }
    path.to_string()
}

async fn security_headers_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let started = std::time::Instant::now();
    let method = req.method().clone();
    let req_secure = crate::middleware::request_is_secure(
        req.headers(),
        req.extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0),
    );
    // Path only, never the query string: subscription/WS URLs carry
    // tokens there and must not land in logs. The subscription token
    // is in the path itself, so the logged copy is redacted (M5);
    // routing/CSP checks below keep using the real path.
    let path = req.uri().path().to_string();
    let log_path = redact_path_for_log(&path);
    let is_api = path.starts_with("/api/");
    // Third-party status themes run in a sandboxed opaque origin so
    // theme scripts can never act with the admin's session; see
    // STATUS_THEME_CSP. The builtin theme is first-party and its
    // handler presets the panel CSP (respected below), as does the
    // third-party handler with the sandbox CSP; the sandbox value here
    // is only the fail-closed fallback for status-path responses that
    // preset nothing (disabled page, rejected preview, …). The public
    // status data APIs themes read get credential-free CORS, since a
    // sandboxed theme's opaque origin is cross-origin.
    let is_status_theme = status::is_status_theme_path(&path);
    let is_public_status_api = status::is_public_status_api_path(&path);
    let mut resp = next.run(req).await;
    let elapsed = started.elapsed();
    if is_slow_request(elapsed) {
        tracing::warn!(
            method = %method,
            path = %log_path,
            status = resp.status().as_u16(),
            elapsed_ms = elapsed.as_millis() as u64,
            "slow request"
        );
    }
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        let csp = if is_status_theme {
            status::STATUS_THEME_CSP_FALLBACK.to_string()
        } else {
            state.csp.clone()
        };
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_str(&csp).unwrap_or_else(|_| {
                HeaderValue::from_static(
                    "frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
                )
            }),
        );
    }
    if is_status_theme || is_public_status_api {
        // Readable from a sandboxed theme's opaque origin: its module
        // scripts/styles/fonts are CORS-mode loads, and the public
        // data APIs are cross-origin fetches from there. (Builtin
        // assets are same-origin and do not need this, but they are
        // public files; preview assets stay admin-gated either way.)
        // Deliberately no Access-Control-Allow-Credentials and no
        // Authorization in the allowed headers: nothing here may ever
        // carry the panel session, and ACAO:* does not help a
        // credentialed cross-origin read of admin-gated preview assets.
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    }
    if is_public_status_api {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Accept, Content-Type"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("86400"),
        );
    }
    if is_api && !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    if req_secure {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

async fn api_or_frontend_fallback(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    req_headers: HeaderMap,
    peer: Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
) -> impl IntoResponse {
    let path = uri.path();
    if path.starts_with("/api/") {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({"code": 404, "msg": "API endpoint not found"})),
        )
            .into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    let clean = path.trim_start_matches('/');
    let mut resp = serve_frontend_asset(&state, clean).await;
    if method == Method::GET && (path == "/login" || path == "/login/") {
        let is_secure = crate::middleware::request_is_secure(
            &req_headers,
            peer.map(|axum::extract::Extension(axum::extract::ConnectInfo(a))| a),
        );
        if let Some(cookie) =
            crate::cf_access::maybe_bridge_cookie_for_login(&state, &req_headers, is_secure).await
        {
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
                resp.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store"),
                );
            }
        }
    }
    resp
}

async fn serve_frontend_root(State(state): State<AppState>) -> impl IntoResponse {
    serve_frontend_asset(&state, "index.html").await
}

async fn serve_frontend_asset(state: &AppState, rel_path: &str) -> axum::response::Response {
    if rel_path.contains("..") || rel_path.contains('\\') || rel_path.contains('\0') {
        return (StatusCode::BAD_REQUEST, "invalid path").into_response();
    }
    let dir = &state.cfg.frontend_dir;
    let Ok(canon_dir) = tokio::fs::canonicalize(dir).await else {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body><h3>FLYX Panel</h3><p>Frontend assets not built yet. Run pnpm build inside vite-frontend.</p></body></html>"
                .as_bytes()
                .to_vec(),
        )
            .into_response();
    };
    let rel = if rel_path.is_empty() { "index.html" } else { rel_path };
    let candidate = canon_dir.join(rel);
    let target = match tokio::fs::canonicalize(&candidate).await {
        Ok(canon_t) if canon_t.starts_with(&canon_dir) && canon_t.is_file() => canon_t,
        _ => {
            if status::is_missing_asset_path(rel) {
                return (StatusCode::NOT_FOUND, "not found").into_response();
            }
            let fallback = canon_dir.join("index.html");
            match tokio::fs::canonicalize(&fallback).await {
                Ok(canon_fb) if canon_fb.starts_with(&canon_dir) => canon_fb,
                _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
            }
        }
    };
    match tokio::fs::read(&target).await {
        Ok(bytes) => {
            let mime = status::guess_mime(&target);
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, mime.parse().unwrap());
            if let Some(cc) = status::asset_cache_control(&canon_dir, &target) {
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
            }
            (StatusCode::OK, headers, bytes).into_response()
        }
        Err(_) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body><h3>FLYX Panel</h3><p>Frontend assets not built yet. Run pnpm build inside vite-frontend.</p></body></html>"
                .as_bytes()
                .to_vec(),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::{is_slow_request, redact_path_for_log};
    use std::time::Duration;

    #[test]
    fn slow_request_threshold_is_strictly_over_one_second() {
        assert!(!is_slow_request(Duration::ZERO));
        assert!(!is_slow_request(Duration::from_millis(999)));
        assert!(!is_slow_request(Duration::from_millis(1_000)));
        assert!(is_slow_request(Duration::from_millis(1_001)));
        assert!(is_slow_request(Duration::from_secs(30)));
    }

    #[test]
    fn slow_log_path_redacts_subscription_token() {
        assert_eq!(
            redact_path_for_log("/api/v1/open_api/sub/abc123secrettoken"),
            "/api/v1/open_api/sub/***"
        );
        assert_eq!(
            redact_path_for_log("/api/v1/open_api/sub/abc123/extra"),
            "/api/v1/open_api/sub/***"
        );
        assert_eq!(
            redact_path_for_log("/status-preview/shortid/assets/app.js"),
            "/status-preview/***/assets/app.js"
        );
        assert_eq!(redact_path_for_log("/status-preview/shortid"), "/status-preview/***");
        // Non-token paths are logged verbatim for diagnosability.
        assert_eq!(redact_path_for_log("/api/v1/user/list"), "/api/v1/user/list");
        assert_eq!(
            redact_path_for_log("/api/v1/open_api/kernel/file/deadbeef"),
            "/api/v1/open_api/kernel/file/deadbeef"
        );
        assert_eq!(redact_path_for_log("/api/v1/open_api/sub/"), "/api/v1/open_api/sub/");
    }
}
