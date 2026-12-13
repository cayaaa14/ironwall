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

    let cli = match parse_cli_args(&args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("ironwall-agent CLI error: {err}");
            eprintln!("Usage: ironwall-agent [--config /etc/ironwall-agent/config.toml]");
            return ExitCode::from(2);
        }
    };

    let config = match AgentConfig::from_file(&cli.config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!(
                "Failed to load agent config from '{}': {err}",
                cli.config_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let verifying_key = match config.verifying_key() {
        Ok(vk) => vk,
        Err(err) => {
            eprintln!("Invalid verifying_key_hex: {err}");
            return ExitCode::FAILURE;
        }
    };

    let client = match HttpControlPlaneClient::new(config.control_plane_url, config.agent_token) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Failed to initialize Control Plane HTTP client: {err}");
            return ExitCode::FAILURE;
        }
    };

    let nft = SystemNftExecutor::new(PathBuf::from("nft"));
    let since_window = format!("{}s ago", config.poll_interval_secs.saturating_mul(2));
    let logs = SystemLogCollector::new(PathBuf::from("journalctl"), since_window);

    let engine = SyncEngine::new(
        nft,
        client,
        verifying_key,
        config.conf_path,
        Duration::from_secs(config.confirm_timeout_secs),
        AgentState::default(),
    );
    let mut runner = AgentRunner::new(engine, logs);

    println!(
        "ironwall-agent {} started (poll_interval={}s)",
        env!("CARGO_PKG_VERSION"),
        config.poll_interval_secs
    );

    runner
        .run_until_shutdown(
            Duration::from_secs(config.poll_interval_secs),
            shutdown_signal(),
        )
        .await;

    println!("ironwall-agent stopped cleanly");
    ExitCode::SUCCESS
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
