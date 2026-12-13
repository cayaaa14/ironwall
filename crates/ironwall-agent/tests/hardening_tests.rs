use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use ironwall_agent::config::AgentConfig;
use ironwall_agent::http_client::HttpControlPlaneClient;
use ironwall_agent::logs::SystemLogCollector;
use ironwall_agent::sync::{AgentState, SyncEngine, SyncOutcome};
use ironwall_agent::traits::{AgentError, ControlPlaneClient, NftExecutor};
use ironwall_shared::crypto::{sign_bundle, verifying_key_to_hex, UnsignedConfigBundle};
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, ApplyMode, SetDelta, SetName,
    SignedConfigBundle,
};
use tempfile::tempdir;
use tokio::net::TcpListener;

#[test]
fn default_paths_stay_inside_var_lib_ironwall_agent_for_protect_system_strict() {
    let key = SigningKey::from_bytes(&[11u8; 32]);
    let vk_hex = verifying_key_to_hex(&key.verifying_key());
    let toml = format!(
        r#"
control_plane_url = "https://ironwall.example.internal"
agent_token = "iw_test_token"
verifying_key_hex = "{vk_hex}"
"#
    );

    let cfg = AgentConfig::from_toml_str(&toml).unwrap();
    assert_eq!(
        cfg.conf_path,
        PathBuf::from("/var/lib/ironwall-agent/nftables.conf")
    );
    assert_eq!(
        cfg.state_path,
        PathBuf::from("/var/lib/ironwall-agent/state.json")
    );
    assert_eq!(
        cfg.cursor_path,
        PathBuf::from("/var/lib/ironwall-agent/journal.cursor")
    );
}

#[derive(Clone)]
struct OkNft;

#[async_trait]
impl NftExecutor for OkNft {
    async fn check(&self, _conf_content: &str) -> Result<(), AgentError> {
        Ok(())
    }
    async fn apply(&self, _conf_content: &str) -> Result<(), AgentError> {
        Ok(())
    }
    async fn snapshot(&self) -> Result<String, AgentError> {
        Ok("flush ruleset\n".to_string())
    }
    async fn apply_delta(&self, _deltas: &[SetDelta]) -> Result<(), AgentError> {
        Ok(())
    }
    async fn list_set_json(&self, _set_name: SetName) -> Result<String, AgentError> {
        Ok(r#"{"nftables":[]}"#.to_string())
    }
}

#[derive(Clone)]
struct StaticClient {
    bundle: SignedConfigBundle,
}

#[async_trait]
impl ControlPlaneClient for StaticClient {
    async fn fetch_manifest(
        &self,
        _active_sha256: Option<&str>,
    ) -> Result<AgentManifest, AgentError> {
        Ok(AgentManifest {
            revision: self.bundle.revision,
            config_sha256: self.bundle.config_sha256.clone(),
            apply_mode: self.bundle.apply_mode,
            issued_at: self.bundle.issued_at,
        })
    }
    async fn fetch_bundle(&self) -> Result<SignedConfigBundle, AgentError> {
        Ok(self.bundle.clone())
    }
    async fn confirm(&self, _req: &AgentConfirmRequest) -> Result<(), AgentError> {
        Ok(())
    }
    async fn send_telemetry(&self, _report: &AgentTelemetryReport) -> Result<(), AgentError> {
        Ok(())
    }
}

#[tokio::test]
async fn agent_state_persists_atomically_across_restarts_and_prevents_reapply() {
    let dir = tempdir().unwrap();
    let conf_path = dir.path().join("nftables.conf");
    let state_path = dir.path().join("state.json");

    let signing_key = SigningKey::from_bytes(&[22u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let bundle = sign_bundle(
        UnsignedConfigBundle {
            revision: 3,
            apply_mode: ApplyMode::FullReload,
            nftables_conf: Some("table inet filter {}\n".to_string()),
            deltas: vec![],
            issued_at: 1_765_670_000,
        },
        &signing_key,
    )
    .unwrap();

    // First run persists state to disk
    let mut engine1 = SyncEngine::new(
        OkNft,
        StaticClient {
            bundle: bundle.clone(),
        },
        verifying_key,
        conf_path.clone(),
        Duration::from_secs(5),
        AgentState::load_from_file(&state_path).unwrap(),
    )
    .with_state_path(state_path.clone());

    let out1 = engine1.sync_once().await.unwrap();
    assert_eq!(
        out1,
        SyncOutcome::Applied {
            revision: 3,
            mode: ApplyMode::FullReload
        }
    );
    assert!(state_path.exists());

    // Simulated restart: load persisted AgentState from state.json
    let reloaded = AgentState::load_from_file(&state_path).unwrap();
    assert_eq!(reloaded.active_revision, 3);
    assert_eq!(
        reloaded.active_sha256.as_deref(),
        Some(bundle.config_sha256.as_str())
    );

    let mut engine2 = SyncEngine::new(
        OkNft,
        StaticClient { bundle },
        verifying_key,
        conf_path,
        Duration::from_secs(5),
        reloaded,
    )
    .with_state_path(state_path);

    let out2 = engine2.sync_once().await.unwrap();
    assert_eq!(out2, SyncOutcome::UpToDate { revision: 3 });
}

#[test]
fn system_log_collector_builds_cursor_file_args_for_deduplication() {
    let collector = SystemLogCollector::new(PathBuf::from("/usr/bin/journalctl"), "-5min".into())
        .with_cursor_file(PathBuf::from("/var/lib/ironwall-agent/journal.cursor"));
    let args = collector.build_journalctl_args();
    assert!(args.contains(&"--cursor-file".to_string()));
    assert!(args.contains(&"/var/lib/ironwall-agent/journal.cursor".to_string()));
    assert!(!args.contains(&"--since".to_string()));
}

#[tokio::test]
async fn http_client_retries_transient_503_with_light_backoff() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);

    let app = Router::new().route(
        "/api/v1/agent/manifest",
        get(move || {
            let counter = Arc::clone(&attempts_clone);
            async move {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({})));
                }
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "revision": 5,
                        "config_sha256": "abc123",
                        "apply_mode": "full_reload",
                        "issued_at": 1765670000
                    })),
                )
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = HttpControlPlaneClient::new(format!("http://{addr}"), "iw_tok".to_string())
        .unwrap()
        .with_retry(2, Duration::from_millis(20));

    let manifest = client.fetch_manifest(None).await.unwrap();
    assert_eq!(manifest.revision, 5);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}
