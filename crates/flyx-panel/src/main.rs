use flyx_panel::build_app_with_pool;
use flyx_panel::config::PanelConfig;
use flyx_panel::db::init_pool;
use tokio::sync::watch;
use tracing::info;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = PanelConfig::from_env();
    let (pool, jwt_secret) = init_pool(&cfg.db_path, &cfg.jwt_secret)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let addr = cfg.addr.clone();
    let (app, _state) = build_app_with_pool(cfg, pool, jwt_secret, shutdown_rx);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!(addr = %addr, "flyx-panel listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = wait_sigterm() => {}
            }
            info!("shutting down flyx-panel");
            let _ = shutdown_tx.send(true);
        })
        .await?;

    Ok(())
}

#[cfg(unix)]
async fn wait_sigterm() {
    if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        sig.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(unix))]
async fn wait_sigterm() {
    std::future::pending::<()>().await;
}
