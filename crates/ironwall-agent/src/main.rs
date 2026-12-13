use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use ironwall_agent::config::AgentConfig;
use ironwall_agent::http_client::HttpControlPlaneClient;
use ironwall_agent::logs::SystemLogCollector;
use ironwall_agent::nft::SystemNftExecutor;
use ironwall_agent::runner::{parse_cli_args, AgentRunner};
use ironwall_agent::sync::{AgentState, SyncEngine};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && matches!(args[1].as_str(), "--version" | "-V") {
        println!(
            "ironwall-agent {} (protocol v{})",
            env!("CARGO_PKG_VERSION"),
            ironwall_shared::PROTOCOL_VERSION
        );
        return ExitCode::SUCCESS;
    }

    init_tracing();

    let cli = match parse_cli_args(&args) {
        Ok(parsed) => parsed,
        Err(err) => {
            error!(error = %err, "invalid CLI arguments; usage: ironwall-agent [--config /etc/ironwall-agent/config.toml]");
            return ExitCode::from(2);
        }
    };

    let config = match AgentConfig::from_file(&cli.config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(path = %cli.config_path.display(), error = %err, "failed to load agent config");
            return ExitCode::FAILURE;
        }
    };

    let verifying_key = match config.verifying_key() {
        Ok(vk) => vk,
        Err(err) => {
            error!(error = %err, "invalid verifying_key_hex");
            return ExitCode::FAILURE;
        }
    };

    let initial_state = match AgentState::load_from_file(&config.state_path) {
        Ok(state) => state,
        Err(err) => {
            warn!(path = %config.state_path.display(), error = %err, "failed to load persisted state, starting from revision 0");
            AgentState::default()
        }
    };

    let client = match HttpControlPlaneClient::new(config.control_plane_url, config.agent_token) {
        Ok(c) => c,
        Err(err) => {
            error!(error = %err, "failed to initialize Control Plane HTTP client");
            return ExitCode::FAILURE;
        }
    };

    let nft = SystemNftExecutor::new(PathBuf::from("nft"));
    let since_window = format!("{}s ago", config.poll_interval_secs.saturating_mul(2));
    let logs = SystemLogCollector::new(PathBuf::from("journalctl"), since_window)
        .with_cursor_file(config.cursor_path.clone());

    let engine = SyncEngine::new(
        nft,
        client,
        verifying_key,
        config.conf_path.clone(),
        Duration::from_secs(config.confirm_timeout_secs),
        initial_state,
    )
    .with_state_path(config.state_path.clone());
    let mut runner = AgentRunner::new(engine, logs);

    info!(
        version = env!("CARGO_PKG_VERSION"),
        poll_interval_secs = config.poll_interval_secs,
        conf_path = %config.conf_path.display(),
        state_path = %config.state_path.display(),
        cursor_path = %config.cursor_path.display(),
        "ironwall-agent started"
    );

    runner
        .run_until_shutdown(
            Duration::from_secs(config.poll_interval_secs),
            shutdown_signal(),
        )
        .await;

    info!("ironwall-agent stopped cleanly");
    ExitCode::SUCCESS
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
