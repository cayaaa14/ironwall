use std::time::Duration;

use async_trait::async_trait;
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, SignedConfigBundle,
};
use reqwest::Client;

use crate::traits::{AgentError, ControlPlaneClient};

/// Production HTTP client backed by `reqwest` (`rustls-tls`, zero OpenSSL)
/// with explicit connect/request timeouts and lightweight retry backoff.
#[derive(Debug, Clone)]
pub struct HttpControlPlaneClient {
    base_url: String,
    bearer_token: String,
    client: Client,
    max_retries: usize,
    base_backoff: Duration,
}

impl HttpControlPlaneClient {
    pub fn new(base_url: String, bearer_token: String) -> Result<Self, AgentError> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| {
                AgentError::ControlPlane(format!("failed to build HTTP client: {err}"))
            })?;

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            bearer_token,
            client,
            max_retries: 2,
            base_backoff: Duration::from_millis(250),
        })
    }

    /// Configures retry attempts and initial backoff duration for transient HTTP/network errors.
    pub fn with_retry(mut self, max_retries: usize, base_backoff: Duration) -> Self {
        self.max_retries = max_retries;
        self.base_backoff = base_backoff;
        self
    }

    async fn send_with_retry<F, Fut>(
        &self,
        mut make_req: F,
    ) -> Result<reqwest::Response, AgentError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<reqwest::Response, reqwest::Error>>,
    {
        let mut attempt = 0usize;
        loop {
            match make_req().await {
                Ok(resp) => {
                    if resp.status().is_server_error() && attempt < self.max_retries {
                        attempt += 1;
                        let delay = self.base_backoff.saturating_mul(attempt as u32);
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return resp
                        .error_for_status()
                        .map_err(|err| AgentError::ControlPlane(err.to_string()));
                }
                Err(err) => {
                    if attempt < self.max_retries {
                        attempt += 1;
                        let delay = self.base_backoff.saturating_mul(attempt as u32);
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(AgentError::ControlPlane(err.to_string()));
                }
            }
        }
    }
}

#[async_trait]
impl ControlPlaneClient for HttpControlPlaneClient {
    async fn fetch_manifest(
        &self,
        active_sha256: Option<&str>,
    ) -> Result<AgentManifest, AgentError> {
        let url = format!("{}/api/v1/agent/manifest", self.base_url);
        let resp = self
            .send_with_retry(|| {
                let mut req = self.client.get(&url).bearer_auth(&self.bearer_token);
                if let Some(sha) = active_sha256 {
                    req = req.query(&[("active_sha256", sha)]);
                }
                req.send()
            })
            .await?;

        resp.json::<AgentManifest>()
            .await
            .map_err(|err| AgentError::ControlPlane(err.to_string()))
    }

    async fn fetch_bundle(&self) -> Result<SignedConfigBundle, AgentError> {
        let url = format!("{}/api/v1/agent/bundle", self.base_url);
        let resp = self
            .send_with_retry(|| self.client.get(&url).bearer_auth(&self.bearer_token).send())
            .await?;

        resp.json::<SignedConfigBundle>()
            .await
            .map_err(|err| AgentError::ControlPlane(err.to_string()))
    }

    async fn confirm(&self, req_body: &AgentConfirmRequest) -> Result<(), AgentError> {
        let url = format!("{}/api/v1/agent/confirm", self.base_url);
        let _ = self
            .send_with_retry(|| {
                self.client
                    .post(&url)
                    .bearer_auth(&self.bearer_token)
                    .json(req_body)
                    .send()
            })
            .await?;
        Ok(())
    }

    async fn send_telemetry(&self, report: &AgentTelemetryReport) -> Result<(), AgentError> {
        let url = format!("{}/api/v1/agent/telemetry", self.base_url);
        let _ = self
            .send_with_retry(|| {
                self.client
                    .post(&url)
                    .bearer_auth(&self.bearer_token)
                    .json(report)
                    .send()
            })
            .await?;
        Ok(())
    }
}
