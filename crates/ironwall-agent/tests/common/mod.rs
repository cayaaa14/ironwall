#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ironwall_agent::traits::{AgentError, ControlPlaneClient, NftExecutor};
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, SetDelta, SetName, SignedConfigBundle,
};

/// No-op mock `NftExecutor` returning configurable `banned_ips` JSON for telemetry tests.
#[derive(Clone, Default)]
pub struct OkMockNft {
    pub banned_ips_json: Option<String>,
}

#[async_trait]
impl NftExecutor for OkMockNft {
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
            if let Some(ref json) = self.banned_ips_json {
                return Ok(json.clone());
            }
        }
        Ok(r#"{"nftables":[{"set":{"elem":[]}}]}"#.to_string())
    }
}

/// Static mock `ControlPlaneClient` serving a fixed signed bundle and recording telemetry reports.
#[derive(Clone)]
pub struct StaticMockClient {
    pub bundle: SignedConfigBundle,
    pub telemetry_reports: Arc<Mutex<Vec<AgentTelemetryReport>>>,
}

impl StaticMockClient {
    pub fn new(bundle: SignedConfigBundle) -> Self {
        Self {
            bundle,
            telemetry_reports: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl ControlPlaneClient for StaticMockClient {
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
        if let Ok(mut guard) = self.telemetry_reports.lock() {
            guard.push(report.clone());
        }
        Ok(())
    }
}
