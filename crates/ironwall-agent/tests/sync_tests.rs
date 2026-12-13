#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use ironwall_agent::sync::{AgentState, SyncEngine, SyncOutcome};
use ironwall_agent::traits::{AgentError, ControlPlaneClient, NftExecutor};
use ironwall_shared::crypto::{sign_bundle, UnsignedConfigBundle};
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, ApplyMode, ConfirmStatus, SetDelta,
    SetName, SignedConfigBundle,
};
use tempfile::tempdir;

#[derive(Default, Clone)]
struct FakeNftState {
    check_calls: Vec<String>,
    apply_calls: Vec<String>,
    delta_calls: Vec<Vec<SetDelta>>,
    fail_check: bool,
    active_conf: String,
    dynamic_banned_ips: Vec<String>,
}

#[derive(Clone)]
struct FakeNftExecutor {
    inner: Arc<Mutex<FakeNftState>>,
}

impl FakeNftExecutor {
    fn new(initial_conf: &str) -> Self {
        Self {
            inner: Arc::new(Mutex::new(FakeNftState {
                active_conf: initial_conf.to_string(),
                dynamic_banned_ips: vec!["192.0.2.99".to_string()],
                ..Default::default()
            })),
        }
    }

    fn set_fail_check(&self, fail: bool) {
        self.inner.lock().unwrap().fail_check = fail;
    }

    fn state(&self) -> FakeNftState {
        self.inner.lock().unwrap().clone()
    }
}

#[async_trait]
impl NftExecutor for FakeNftExecutor {
    async fn check(&self, conf_content: &str) -> Result<(), AgentError> {
        let mut st = self.inner.lock().unwrap();
        st.check_calls.push(conf_content.to_string());
        if st.fail_check {
            return Err(AgentError::NftCommand("syntax error at line 3".to_string()));
        }
        Ok(())
    }

    async fn apply(&self, conf_content: &str) -> Result<(), AgentError> {
        let mut st = self.inner.lock().unwrap();
        st.apply_calls.push(conf_content.to_string());
        st.active_conf = conf_content.to_string();
        // FullReload flushes dynamic sets in real nftables
        st.dynamic_banned_ips.clear();
        Ok(())
    }

    async fn snapshot(&self) -> Result<String, AgentError> {
        Ok(self.inner.lock().unwrap().active_conf.clone())
    }

    async fn apply_delta(&self, deltas: &[SetDelta]) -> Result<(), AgentError> {
        let mut st = self.inner.lock().unwrap();
        st.delta_calls.push(deltas.to_vec());
        // SetDelta preserves dynamic_banned_ips!
        Ok(())
    }

    async fn list_set_json(&self, _set_name: SetName) -> Result<String, AgentError> {
        Ok("{\"nftables\":[]}".to_string())
    }
}

#[derive(Clone)]
enum ConfirmBehavior {
    Succeed,
    FailFirstThenSucceed,
    HangForever,
}

#[derive(Clone)]
struct FakeControlPlane {
    manifest: AgentManifest,
    bundle: SignedConfigBundle,
    confirm_behavior: ConfirmBehavior,
    confirms: Arc<Mutex<Vec<AgentConfirmRequest>>>,
}

impl FakeControlPlane {
    fn new(bundle: SignedConfigBundle, confirm_behavior: ConfirmBehavior) -> Self {
        let manifest = AgentManifest {
            revision: bundle.revision,
            config_sha256: bundle.config_sha256.clone(),
            apply_mode: bundle.apply_mode,
            issued_at: bundle.issued_at,
        };
        Self {
            manifest,
            bundle,
            confirm_behavior,
            confirms: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn confirms(&self) -> Vec<AgentConfirmRequest> {
        self.confirms.lock().unwrap().clone()
    }
}

#[async_trait]
impl ControlPlaneClient for FakeControlPlane {
    async fn fetch_manifest(
        &self,
        _active_sha256: Option<&str>,
    ) -> Result<AgentManifest, AgentError> {
        Ok(self.manifest.clone())
    }

    async fn fetch_bundle(&self) -> Result<SignedConfigBundle, AgentError> {
        Ok(self.bundle.clone())
    }

    async fn confirm(&self, req: &AgentConfirmRequest) -> Result<(), AgentError> {
        let attempt = {
            let mut list = self.confirms.lock().unwrap();
            let attempt = list.len();
            list.push(req.clone());
            attempt
        };

        match self.confirm_behavior {
            ConfirmBehavior::Succeed => Ok(()),
            ConfirmBehavior::FailFirstThenSucceed => {
                if attempt == 0 {
                    Err(AgentError::ControlPlane("connection reset".to_string()))
                } else {
                    Ok(())
                }
            }
            ConfirmBehavior::HangForever => {
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
                Ok(())
            }
        }
    }

    async fn send_telemetry(&self, _report: &AgentTelemetryReport) -> Result<(), AgentError> {
        Ok(())
    }
}

fn make_signed_full_reload(sk: &SigningKey, revision: u64, conf: &str) -> SignedConfigBundle {
    sign_bundle(
        UnsignedConfigBundle {
            revision,
            apply_mode: ApplyMode::FullReload,
            nftables_conf: Some(conf.to_string()),
            deltas: vec![],
            issued_at: 1_765_640_000,
        },
        sk,
    )
    .unwrap()
}

#[tokio::test]
async fn rejects_invalid_signature_tampered_hash_and_downgrade_before_touching_nft() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();
    let dir = tempdir().unwrap();

    // 1. Invalid signature
    let mut bad_sig = make_signed_full_reload(&sk, 2, "flush ruleset\n");
    bad_sig.signature_hex = "00".repeat(64);
    let nft = FakeNftExecutor::new("old-conf");
    let client = FakeControlPlane::new(bad_sig, ConfirmBehavior::Succeed);
    let mut engine = SyncEngine::new(
        nft.clone(),
        client,
        vk,
        dir.path().join("nftables.conf"),
        Duration::from_secs(1),
        AgentState {
            active_revision: 1,
            active_sha256: None,
        },
    );
    assert!(matches!(
        engine.sync_once().await.unwrap(),
        SyncOutcome::RejectedSecurity { .. }
    ));
    assert!(nft.state().check_calls.is_empty());
    assert!(nft.state().apply_calls.is_empty());

    // 2. Tampered payload (SHA-256 mismatch)
    let mut tampered = make_signed_full_reload(&sk, 2, "flush ruleset\n");
    tampered.nftables_conf = Some("flush ruleset\n# evil\n".to_string());
    let nft2 = FakeNftExecutor::new("old-conf");
    let client2 = FakeControlPlane::new(tampered, ConfirmBehavior::Succeed);
    let mut engine2 = SyncEngine::new(
        nft2.clone(),
        client2,
        vk,
        dir.path().join("nftables.conf"),
        Duration::from_secs(1),
        AgentState {
            active_revision: 1,
            active_sha256: None,
        },
    );
    assert!(matches!(
        engine2.sync_once().await.unwrap(),
        SyncOutcome::RejectedSecurity { .. }
    ));
    assert!(nft2.state().check_calls.is_empty());

    // 3. Downgrade / replay (revision <= active_revision)
    let downgrade = make_signed_full_reload(&sk, 1, "flush ruleset\n");
    let nft3 = FakeNftExecutor::new("old-conf");
    let client3 = FakeControlPlane::new(downgrade, ConfirmBehavior::Succeed);
    let mut engine3 = SyncEngine::new(
        nft3.clone(),
        client3,
        vk,
        dir.path().join("nftables.conf"),
        Duration::from_secs(1),
        AgentState {
            active_revision: 5,
            active_sha256: None,
        },
    );
    assert_eq!(
        engine3.sync_once().await.unwrap(),
        SyncOutcome::UpToDate { revision: 5 }
    );
    assert!(nft3.state().check_calls.is_empty());
}

#[tokio::test]
async fn aborts_apply_and_reports_failed_when_nft_check_fails() {
    let sk = SigningKey::from_bytes(&[8u8; 32]);
    let dir = tempdir().unwrap();
    let conf_path = dir.path().join("nftables.conf");
    let bundle = make_signed_full_reload(&sk, 2, "invalid nft syntax");

    let nft = FakeNftExecutor::new("old-good-conf");
    nft.set_fail_check(true);
    let client = FakeControlPlane::new(bundle, ConfirmBehavior::Succeed);

    let mut engine = SyncEngine::new(
        nft.clone(),
        client.clone(),
        sk.verifying_key(),
        conf_path.clone(),
        Duration::from_secs(1),
        AgentState {
            active_revision: 1,
            active_sha256: None,
        },
    );

    let outcome = engine.sync_once().await.unwrap();
    assert!(matches!(
        outcome,
        SyncOutcome::CheckFailed { revision: 2, .. }
    ));
    assert_eq!(nft.state().check_calls.len(), 1);
    assert!(nft.state().apply_calls.is_empty());
    assert!(!conf_path.exists());
    assert_eq!(client.confirms().len(), 1);
    assert_eq!(client.confirms()[0].status, ConfirmStatus::Failed);
}

#[tokio::test]
async fn persists_config_atomically_on_successful_full_reload_and_confirm() {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let dir = tempdir().unwrap();
    let conf_path = dir.path().join("nftables.conf");
    let new_conf = "flush ruleset\ntable inet filter {}\n";
    let bundle = make_signed_full_reload(&sk, 2, new_conf);

    let nft = FakeNftExecutor::new("old-good-conf");
    let client = FakeControlPlane::new(bundle, ConfirmBehavior::Succeed);

    let mut engine = SyncEngine::new(
        nft.clone(),
        client.clone(),
        sk.verifying_key(),
        conf_path.clone(),
        Duration::from_secs(2),
        AgentState {
            active_revision: 1,
            active_sha256: None,
        },
    );

    let outcome = engine.sync_once().await.unwrap();
    assert_eq!(
        outcome,
        SyncOutcome::Applied {
            revision: 2,
            mode: ApplyMode::FullReload
        }
    );
    assert_eq!(std::fs::read_to_string(&conf_path).unwrap(), new_conf);
    assert_eq!(engine.state().active_revision, 2);
    assert_eq!(nft.state().apply_calls, vec![new_conf.to_string()]);
    assert_eq!(client.confirms()[0].status, ConfirmStatus::Applied);
}

#[tokio::test]
async fn rolls_back_automatically_when_confirm_fails_or_times_out() {
    let sk = SigningKey::from_bytes(&[10u8; 32]);
    let dir = tempdir().unwrap();
    let conf_path = dir.path().join("nftables.conf");
    let new_conf = "flush ruleset\n# breaks control plane connectivity\n";
    let bundle = make_signed_full_reload(&sk, 2, new_conf);

    // Case A: confirm returns network error
    let nft_err = FakeNftExecutor::new("old-good-conf");
    let client_err = FakeControlPlane::new(bundle.clone(), ConfirmBehavior::FailFirstThenSucceed);
    let mut engine_err = SyncEngine::new(
        nft_err.clone(),
        client_err.clone(),
        sk.verifying_key(),
        conf_path.clone(),
        Duration::from_secs(1),
        AgentState {
            active_revision: 1,
            active_sha256: None,
        },
    );

    let out_err = engine_err.sync_once().await.unwrap();
    assert!(matches!(
        out_err,
        SyncOutcome::RolledBack { revision: 2, .. }
    ));
    assert_eq!(nft_err.state().active_conf, "old-good-conf");
    assert_eq!(nft_err.state().apply_calls.len(), 2); // apply new, then rollback backup
    assert!(!conf_path.exists());
    assert_eq!(engine_err.state().active_revision, 1);
    assert_eq!(
        client_err.confirms().last().unwrap().status,
        ConfirmStatus::RolledBack
    );

    // Case B: confirm hangs past dead-man's switch timeout
    let nft_to = FakeNftExecutor::new("old-good-conf");
    let client_to = FakeControlPlane::new(bundle, ConfirmBehavior::HangForever);
    let mut engine_to = SyncEngine::new(
        nft_to.clone(),
        client_to.clone(),
        sk.verifying_key(),
        conf_path.clone(),
        Duration::from_millis(50),
        AgentState {
            active_revision: 1,
            active_sha256: None,
        },
    );

    let out_to = engine_to.sync_once().await.unwrap();
    assert!(matches!(
        out_to,
        SyncOutcome::RolledBack { revision: 2, .. }
    ));
    assert_eq!(nft_to.state().active_conf, "old-good-conf");
    assert_eq!(engine_to.state().active_revision, 1);
    assert_eq!(
        client_to.confirms().last().unwrap().status,
        ConfirmStatus::RolledBack
    );
}

#[tokio::test]
async fn set_delta_mode_applies_only_deltas_and_preserves_dynamic_sets() {
    let sk = SigningKey::from_bytes(&[12u8; 32]);
    let dir = tempdir().unwrap();

    let delta_bundle = sign_bundle(
        UnsignedConfigBundle {
            revision: 3,
            apply_mode: ApplyMode::SetDelta,
            nftables_conf: None,
            deltas: vec![SetDelta {
                set_name: SetName::StaffIps,
                add: vec!["203.0.113.55".to_string()],
                remove: vec![],
            }],
            issued_at: 1_765_640_100,
        },
        &sk,
    )
    .unwrap();

    let nft = FakeNftExecutor::new("existing-conf");
    let client = FakeControlPlane::new(delta_bundle, ConfirmBehavior::Succeed);
    let mut engine = SyncEngine::new(
        nft.clone(),
        client.clone(),
        sk.verifying_key(),
        dir.path().join("nftables.conf"),
        Duration::from_secs(1),
        AgentState {
            active_revision: 2,
            active_sha256: None,
        },
    );

    let outcome = engine.sync_once().await.unwrap();
    assert_eq!(
        outcome,
        SyncOutcome::Applied {
            revision: 3,
            mode: ApplyMode::SetDelta
        }
    );
    assert!(nft.state().apply_calls.is_empty());
    assert_eq!(nft.state().delta_calls.len(), 1);
    assert_eq!(
        nft.state().dynamic_banned_ips,
        vec!["192.0.2.99".to_string()]
    );
    assert_eq!(engine.state().active_revision, 3);
}
