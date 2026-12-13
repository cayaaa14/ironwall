use std::time::Duration;

use async_trait::async_trait;
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, SignedConfigBundle,
};
use reqwest::Client;

use crate::traits::{AgentError, ControlPlaneClient};

/// Production HTTP client backed by `reqwest` (`rustls-tls`, zero OpenSSL).
#[derive(Debug, Clone)]
pub struct HttpControlPlaneClient {
    base_url: String,
    bearer_token: String,
    client: Client,
}

impl HttpControlPlaneClient {
    pub fn new(base_url: String, bearer_token: String) -> Result<Self, AgentError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| {
                AgentError::ControlPlane(format!("failed to build HTTP client: {err}"))
            })?;

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            bearer_token,
            client,
        })
    }
}

#[async_trait]
impl ControlPlaneClient for HttpControlPlaneClient {
    async fn fetch_manifest(
        &self,
        active_sha256: Option<&str>,
    ) -> Result<AgentManifest, AgentError> {
        let mut req = self
            .client
            .get(format!("{}/api/v1/agent/manifest", self.base_url))
            .bearer_auth(&self.bearer_token);

        if let Some(sha) = active_sha256 {
            req = req.query(&[("active_sha256", sha)]);
        }

        let resp = req
            .send()
            .await
            .map_err(|err| AgentError::ControlPlane(err.to_string()))?
            .error_for_status()
            .map_err(|err| AgentError::ControlPlane(err.to_string()))?;

        resp.json::<AgentManifest>()
            .await
            .map_err(|err| AgentError::ControlPlane(err.to_string()))
    }

    async fn fetch_bundle(&self) -> Result<SignedConfigBundle, AgentError> {
        let resp = self
            .client
            .get(format!("{}/api/v1/agent/bundle", self.base_url))
            .bearer_auth(&self.bearer_token)
            .send()
            .await
            .map_err(|err| AgentError::ControlPlane(err.to_string()))?
            .error_for_status()
            .map_err(|err| AgentError::ControlPlane(err.to_string()))?;

        resp.json::<SignedConfigBundle>()
            .await
            .map_err(|err| AgentError::ControlPlane(err.to_string()))
    }

    async fn confirm(&self, req_body: &AgentConfirmRequest) -> Result<(), AgentError> {
        self.client
            .post(format!("{}/api/v1/agent/confirm", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(req_body)
            .send()
            .await
            .map_err(|err| AgentError::ControlPlane(err.to_string()))?
            .error_for_status()
            .map_err(|err| AgentError::ControlPlane(err.to_string()))?;
        Ok(())
    }

    async fn send_telemetry(&self, report: &AgentTelemetryReport) -> Result<(), AgentError> {
        self.client
            .post(format!("{}/api/v1/agent/telemetry", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(report)
            .send()
            .await
            .map_err(|err| AgentError::ControlPlane(err.to_string()))?
            .error_for_status()
            .map_err(|err| AgentError::ControlPlane(err.to_string()))?;
        Ok(())
    }
}
