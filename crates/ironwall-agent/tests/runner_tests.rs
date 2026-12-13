use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use ironwall_agent::runner::{parse_cli_args, AgentRunner, DEFAULT_CONFIG_PATH};
use ironwall_agent::sync::{AgentState, SyncEngine, SyncOutcome};
use ironwall_agent::traits::{AgentError, ControlPlaneClient, LogCollector, NftExecutor};
use ironwall_shared::crypto::{sign_bundle, UnsignedConfigBundle};
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, ApplyMode, KernelEvent,
    KernelEventKind, SetDelta, SetName, SignedConfigBundle,
};
use tempfile::tempdir;

#[derive(Clone, Default)]
struct MockNft;

#[async_trait]
impl NftExecutor for MockNft {
    async fn check(&self, _conf_content: &str) -> Result<(), AgentError> {
        Ok(())
    }
    async fn apply(&self, _conf_content: &str) -> Result<(), AgentError> {
        Ok(())
    }
    async fn snapshot(&self) -> Result<String, AgentError> {
        Ok("flush ruleset\ntable inet filter {}\n".to_string())
    }
    async fn apply_delta(&self, _deltas: &[SetDelta]) -> Result<(), AgentError> {
        Ok(())
    }
    async fn list_set_json(&self, set_name: SetName) -> Result<String, AgentError> {
        if set_name == SetName::BannedIps {
            Ok(
                r#"{"nftables":[{"set":{"name":"banned_ips","elem":["198.51.100.77"]}}]}"#
                    .to_string(),
            )
        } else {
            Ok(r#"{"nftables":[{"set":{"elem":[]}}]}"#.to_string())
        }
    }
}

#[derive(Clone)]
struct MockClient {
    bundle: SignedConfigBundle,
    telemetry_reports: Arc<Mutex<Vec<AgentTelemetryReport>>>,
}

#[async_trait]
impl ControlPlaneClient for MockClient {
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
    async fn send_telemetry(&self, report: &AgentTelemetryReport) -> Result<(), AgentError> {
        self.telemetry_reports.lock().unwrap().push(report.clone());
        Ok(())
    }
}

struct MockLogs;

#[async_trait]
impl LogCollector for MockLogs {
    async fn read_kernel_events(&self) -> Result<Vec<KernelEvent>, AgentError> {
        Ok(vec![KernelEvent {
            kind: KernelEventKind::InternalDeny,
            source_ip: "10.20.30.40".to_string(),
            dest_port: Some(5432),
            observed_at: 1_765_660_000,
            raw_line: Some("nft-internal-deny: SRC=10.20.30.40 DPT=5432".to_string()),
        }])
    }
}

#[test]
fn cli_args_parse_default_and_custom_config_paths() {
    let default_args = parse_cli_args(["ironwall-agent"]).unwrap();
    assert_eq!(
        default_args.config_path.to_str().unwrap(),
        DEFAULT_CONFIG_PATH
    );

    let custom_args = parse_cli_args(["ironwall-agent", "--config", "/tmp/custom.toml"]).unwrap();
    assert_eq!(
        custom_args.config_path.to_str().unwrap(),
        "/tmp/custom.toml"
    );

    let eq_args = parse_cli_args(["ironwall-agent", "--config=/tmp/eq.toml"]).unwrap();
    assert_eq!(eq_args.config_path.to_str().unwrap(), "/tmp/eq.toml");

    assert!(parse_cli_args(["ironwall-agent", "--config"]).is_err());
    assert!(parse_cli_args(["ironwall-agent", "--unknown-flag"]).is_err());
}

#[tokio::test]
async fn agent_runner_executes_sync_and_sends_collected_telemetry() {
    let signing_key = SigningKey::from_bytes(&[77u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let bundle = sign_bundle(
        UnsignedConfigBundle {
            revision: 1,
            apply_mode: ApplyMode::FullReload,
            nftables_conf: Some("table inet filter {}\n".to_string()),
            deltas: vec![],
            issued_at: 1_765_660_000,
        },
        &signing_key,
    )
    .unwrap();

    let reports = Arc::new(Mutex::new(Vec::new()));
    let client = MockClient {
        bundle,
        telemetry_reports: Arc::clone(&reports),
    };
    let dir = tempdir().unwrap();
    let conf_path = dir.path().join("nftables.conf");
    let engine = SyncEngine::new(
        MockNft,
        client,
        verifying_key,
        conf_path,
        Duration::from_secs(5),
        AgentState::default(),
    );

    let mut runner = AgentRunner::new(engine, MockLogs);
    let cycle = runner.run_cycle().await.unwrap();
    assert_eq!(
        cycle.sync_outcome,
        SyncOutcome::Applied {
            revision: 1,
            mode: ApplyMode::FullReload
        }
    );
    assert!(cycle.telemetry_sent);
    assert_eq!(cycle.events_sent, 1);

    let sent = reports.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].active_revision, 1);
    assert_eq!(sent[0].banned_ips, vec!["198.51.100.77".to_string()]);
    assert_eq!(sent[0].kernel_events.len(), 1);
    assert_eq!(sent[0].kernel_events[0].source_ip, "10.20.30.40");
}
