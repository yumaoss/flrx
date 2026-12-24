use flyx_panel::build_app_with_pool;
use flyx_panel::config::PanelConfig;
use flyx_panel::db::init_pool;
use tokio::sync::watch;
use tracing::info;

const USAGE: &str = "usage: flyx-panel [--version | --self-upgrade-apply]";

fn main() -> anyhow::Result<()> {
    // Argument handling before starting the Tokio runtime or any
    // config/logging setup: `--version` is the self-upgrade smoke
    // probe, and `--self-upgrade-apply` is the synchronous root helper
    // triggered by flyx-panel-upgrade.path (which creates its own
    // isolated runtime for upstream checksum verification and must not
    // run inside `#[tokio::main]`).
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(|a| a.as_str()).collect::<Vec<_>>().as_slice() {
        [] => {}
        ["--version"] | ["-V"] => {
            println!("flyx-panel {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        ["--help"] | ["-h"] => {
            println!("{USAGE}");
            return Ok(());
        }
        ["--self-upgrade-apply"] => {
            std::process::exit(flyx_panel::self_upgrade::run_self_upgrade_apply());
        }
        _ => {
            eprintln!("flyx-panel: unknown argument(s): {}", args.join(" "));
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve_main())
}

async fn serve_main() -> anyhow::Result<()> {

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
