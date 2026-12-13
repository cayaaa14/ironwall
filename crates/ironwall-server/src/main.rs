use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ironwall_server::app::{build_combined_router, ServerConfig};
use ironwall_server::auth::{create_admin_user, GoogleOidcProvider, OidcProvider};
use ironwall_server::db::Repository;
use ironwall_server::keys::KeyManager;
use ironwall_server::rollout::RolloutService;
use tokio::net::TcpListener;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const DEFAULT_RETENTION_DAYS: u32 = 30;
const PRUNE_INTERVAL: Duration = Duration::from_secs(86_400);

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();

    if args.len() >= 2 && args[1] == "create-admin" {
        if args.len() < 4 {
            eprintln!("Usage: ironwall-server create-admin <email> <password> [database_url]");
            return ExitCode::from(2);
        }
        let email = &args[2];
        let password = &args[3];
        let db_url = args
            .get(4)
            .cloned()
            .or_else(|| env::var("IRONWALL_DATABASE_URL").ok())
            .unwrap_or_else(|| "sqlite://ironwall.db".to_string());

        match run_create_admin(&db_url, email, password).await {
            Ok(id) => {
                println!("Created admin user '{}' (id={})", email, id);
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("Failed to create admin user: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if args.len() >= 2 && matches!(args[1].as_str(), "--version" | "-V") {
        println!(
            "ironwall-server {} (protocol v{})",
            env!("CARGO_PKG_VERSION"),
            ironwall_shared::PROTOCOL_VERSION
        );
        return ExitCode::SUCCESS;
    }

    init_tracing();

    match run_daemon().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "ironwall-server exited with error");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

async fn run_create_admin(db_url: &str, email: &str, password: &str) -> Result<i64, String> {
    let repo = Repository::connect(db_url)
        .await
        .map_err(|e| e.to_string())?;
    repo.run_migrations().await.map_err(|e| e.to_string())?;
    let user = create_admin_user(&repo, email, password)
        .await
        .map_err(|e| e.to_string())?;
    Ok(user.id)
}

async fn run_daemon() -> Result<(), String> {
    let config = ServerConfig::from_env().map_err(|e| e.to_string())?;
    let repo = Repository::connect(&config.database_url)
        .await
        .map_err(|e| e.to_string())?;
    repo.run_migrations().await.map_err(|e| e.to_string())?;

    let keys = Arc::new(KeyManager::load_or_generate(&config.key_path).map_err(|e| e.to_string())?);
    let rollout = RolloutService::new(repo.clone(), Arc::clone(&keys));

    let oidc: Option<Arc<dyn OidcProvider>> = match config.google_oidc {
        Some(oidc_cfg) => {
            let provider = GoogleOidcProvider::new(oidc_cfg).map_err(|e| e.to_string())?;
            Some(Arc::new(provider))
        }
        None => None,
    };

    // Background periodic pruning of old telemetry, security events, and expired web sessions
    let prune_repo = repo.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PRUNE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let now = ironwall_shared::now_unix_secs();
            match prune_repo
                .prune_telemetry_and_events(DEFAULT_RETENTION_DAYS, now)
                .await
            {
                Ok((snaps, events)) if snaps > 0 || events > 0 => {
                    info!(
                        pruned_snapshots = snaps,
                        pruned_events = events,
                        retention_days = DEFAULT_RETENTION_DAYS,
                        "pruned expired telemetry and security events"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, "failed to prune telemetry and security events");
                }
            }
            match prune_repo.prune_expired_sessions(now).await {
                Ok(pruned_sessions) if pruned_sessions > 0 => {
                    info!(pruned_sessions, "pruned expired web sessions");
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, "failed to prune expired web sessions");
                }
            }
        }
    });

    let app = build_combined_router(repo, keys, rollout, config.auth, oidc);
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", config.bind_addr))?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        bind_addr = %config.bind_addr,
        "ironwall-server listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| e.to_string())?;

    info!("ironwall-server stopped cleanly");
    Ok(())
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
