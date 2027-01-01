mod config;
mod firewall;
mod iperf;
mod kernel;
mod metrics;
mod nft_forward;
mod privs;
mod root_daemon;
mod root_helper;
mod probe;
mod tune;
mod upgrade;
mod ws_client;

use clap::Parser;
use config::{AgentConfig, Cli};
use firewall::FirewallManager;
use kernel::KernelManager;
use nft_forward::NftForwardManager;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

fn main() {
    // The root daemon entrypoint must be dispatched before any
    // tracing/CLI/runtime initialization or environment handling:
    // the daemon binary (`--flyx-root-daemon`) is root-only 0700 and
    // never runs the normal agent path.
    if root_daemon::is_daemon_invocation() {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("failed to start root daemon runtime: {e}");
                std::process::exit(1);
            }
        };
        if let Err(e) = rt.block_on(root_daemon::run_daemon()) {
            eprintln!("flyx-agent-rootd: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    // Early-boot firewall restore runs this same root-owned binary to
    // validate the agent-writable nft fragment against the FLYX-table
    // allowlist before invoking nft. Dispatch before normal-agent
    // setup/guards; the mode itself requires euid 0.
    if root_daemon::is_early_apply_invocation() {
        if let Err(e) = root_daemon::run_early_apply() {
            eprintln!("flyx-fw-early: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    // The root daemon binary is the same executable; its normal-agent
    // entrypoint must never run as root or from the daemon path. Only
    // the explicit --flyx-root-daemon flag above may run privileged.
    root_helper::refuse_privileged_normal_mode();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start tokio runtime: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(agent_main()) {
        eprintln!("Error: {e:?}");
        std::process::exit(1);
    }
}

async fn agent_main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg = AgentConfig::load(cli)?;
    cfg.save_if_writable();

    // R-03: the upgrade-time early-unit install runs in the
    // old process with the old embedded unit text, so the
    // new process re-checks its own unit once at startup.
    // Detached and best-effort: never blocks startup, the
    // firewall restore below, or the upgrade watchdog.
    upgrade::set_data_dir(cfg.data_dir.clone());
    root_daemon::log_startup_compatibility();
    upgrade::ensure_fw_early_unit_on_startup();

    // Migrate the persisted tune conf to its new name and
    // reapply tuned sysctl values that boot-time loading may
    // have overridden (procps reads /etc/sysctl.conf last, a
    // later-sorting sysctl.d file wins over the tune conf).
    // Best effort: failures are logged inside and never block
    // agent startup.
    tune::reapply_persisted_tune_on_startup();

    let nft = Arc::new(NftForwardManager::new(&cfg.data_dir));
    nft.restore_on_startup().await;

    let firewall = Arc::new(FirewallManager::new(&cfg.data_dir));
    firewall.restore_on_startup().await;

    // Panel file-cache downloads are built from the agent's own
    // configured panel origin; an invalid scheme yields None and
    // such downloads fail explicitly (no GitHub fallback).
    let kernel = Arc::new(KernelManager::new(&cfg.data_dir, cfg.http_base_url().ok()));
    kernel.restore_on_startup().await;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut agent_handle = tokio::spawn({
        let cfg = cfg.clone();
        let nft = nft.clone();
        let firewall = firewall.clone();
        let kernel = kernel.clone();
        async move {
            ws_client::run_agent(cfg, nft, firewall, kernel, shutdown_rx).await;
        }
    });

    let mut unexpected_exit = false;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("received SIGINT, shutting down flyx-agent");
        }
        _ = wait_sigterm() => {
            info!("received SIGTERM, shutting down flyx-agent");
        }
        res = &mut agent_handle => {
            tracing::error!(?res, "flyx-agent websocket loop exited unexpectedly");
            unexpected_exit = true;
        }
    }

    let _ = shutdown_tx.send(true);
    if !unexpected_exit {
        let _ = agent_handle.await;
        // Best-effort final counter snapshot before shutdown/reboot so
        // the tail since the last 10s telemetry tick is not lost.
        nft.persist_counters_for_shutdown().await;
    }
    kernel.stop_all().await;
    if unexpected_exit {
        anyhow::bail!("flyx-agent websocket loop exited unexpectedly");
    }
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
