mod cli;
mod config;
mod handlers;
mod server;
mod work;
mod worker;

use cli::{Cli, Commands};
use config::Config;

use simplicity_unchained_core::BitcoinNetwork;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use axum::Router;
use clap::Parser;
use log::{error, info};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};

use crate::handlers::SignerState;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let logs = tracing_subscriber::fmt().with_max_level(tracing::Level::INFO);

    let result = match cli.command {
        Commands::Start { config } => {
            logs.init();
            start(config)
        }
        Commands::Worker => {
            // The worker's stdout carries its reply.
            logs.with_writer(std::io::stderr).init();
            worker::main()
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{}", e);
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn start(config_path: PathBuf) -> Result<(), String> {
    let config =
        Config::from_file(config_path).map_err(|e| format!("Failed to load config: {}", e))?;

    let bitcoin_network = BitcoinNetwork::from_str(&config.service.bitcoin_network)
        .map_err(|e| format!("Failed to parse Bitcoin network: {}", e))?;

    let liquid_network = config
        .service
        .liquid_network
        .parse()
        .map_err(|e| format!("Failed to parse Liquid policy network: {e}"))?;

    let signer_state = SignerState::new(
        &config.service.private_key,
        bitcoin_network,
        liquid_network,
        config.service.work_pool()?,
    )
    .map_err(|e| format!("Failed to initialize signer state: {}", e))?;

    let shutdown =
        stop_signal().map_err(|e| format!("Failed to install stop signal handlers: {e}"))?;
    let app = Router::new().merge(handlers::routes(signer_state));

    let bind_addr = format!("0.0.0.0:{}", config.service.port);
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| format!("Failed to bind to {}: {}", bind_addr, e))?;
    // Report the real port: with port 0 the system assigns a free one.
    let address = listener
        .local_addr()
        .map_err(|e| format!("Failed to read the listening address: {e}"))?;
    info!("Starting service on {address}...");

    server::serve(listener, app, shutdown).await;
    info!("Service stopped");
    Ok(())
}

/// Returns a future that completes on SIGTERM, which Docker and systemd send, or Ctrl-C.
/// Containers need the handlers: the kernel ignores unhandled signals for process 1.
fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        let name = tokio::select! {
            _ = terminate.recv() => "SIGTERM",
            _ = interrupt.recv() => "SIGINT",
        };
        info!("Received {name}; finishing requests in progress");
    })
}
