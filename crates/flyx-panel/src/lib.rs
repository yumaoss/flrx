#![recursion_limit = "256"]

pub mod agent_cache;
pub mod cf_access;
pub mod config;
pub mod db;
pub mod failover;
pub mod gist_backup;
pub mod jobs;
pub mod kernel;
pub mod kernel_cache;
pub mod master_key;
pub mod middleware;
pub mod nft_sync;
pub mod notify;
pub mod notify_events;
pub mod pending_uninstall;
pub mod pending_teardown;
pub mod probe_point;
pub mod routes;
pub mod self_upgrade;
pub mod state;
pub mod subscription_crypto;
pub mod totp;
pub mod ws_hub;

use axum::Router;
use config::PanelConfig;
use state::AppState;
use tokio::sync::watch;

pub fn build_app_with_pool(
    cfg: PanelConfig,
    pool: db::DbPool,
    jwt_secret: String,
    shutdown_rx: watch::Receiver<bool>,
) -> (Router, AppState) {
    routes::helpers::set_trusted_proxies(cfg.trusted_proxies.clone());
    let state = AppState::new(cfg, pool, jwt_secret);
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute("UPDATE node SET status = 0 WHERE status != 0", []);
        // Once an admin password has ever been changed, the initial
        // plaintext password file is stale and must not linger on disk
        // (covers user_update / restore / upgrades that bypassed the
        // normal updatePassword path).
        let admin_changed: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(password_changed_at), 0) FROM \"user\" WHERE role_id = 0",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if admin_changed > 0 {
            if let Some(parent) = state.cfg.db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::remove_file(parent.join("initial-admin-password"));
                }
            }
        }
    }
    // Re-encrypt legacy JWT-derived credential ciphertexts under the
    // master key (no-op once everything is enc2:).
    master_key::migrate_stored_secrets(&state);
    // A persisted active upgrade-all batch has no runner in this
    // fresh process: mark it interrupted honestly (in-flight
    // items failed/unknown, waiting items cancelled).
    routes::upgrade_batch::mark_interrupted_batches(&state, None);
    // Same for iperf: persisted active tasks have no runner in
    // this process — mark failed now, reclaim firewall openings
    // in the background.
    routes::iperf::reconcile_iperf_on_startup(&state);
    jobs::register_ws_hooks(state.clone());
    jobs::spawn_background_jobs(state.clone(), shutdown_rx);
    let router = routes::build_router(state.clone());
    (router, state)
}
