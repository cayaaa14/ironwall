use async_trait::async_trait;
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, KernelEvent, SetDelta, SetName,
    SignedConfigBundle,
};
use thiserror::Error;

/// Errors returned by Pull Agent components.
#[derive(Debug, Error)]
pub enum AgentError {
    #[error("nftables command failed: {0}")]
    NftCommand(String),
    #[error("control plane communication failed: {0}")]
    ControlPlane(String),
    #[error("log collection failed: {0}")]
    LogCollection(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
}

/// OS abstraction for executing `nftables` commands without a shell.
#[async_trait]
pub trait NftExecutor: Send + Sync {
    /// Runs `nft -c -f` syntax validation on `conf_content`.
    async fn check(&self, conf_content: &str) -> Result<(), AgentError>;

    /// Applies a full ruleset atomically via `nft -f`.
    async fn apply(&self, conf_content: &str) -> Result<(), AgentError>;

    /// Captures the current active ruleset via `nft list ruleset` for rollback backup.
    async fn snapshot(&self) -> Result<String, AgentError>;

    /// Applies incremental `add`/`delete` set element deltas without flushing dynamic sets.
    async fn apply_delta(&self, deltas: &[SetDelta]) -> Result<(), AgentError>;

    /// Lists elements of a named set in JSON format (`nft -j list set inet filter <name>`).
    async fn list_set_json(&self, set_name: SetName) -> Result<String, AgentError>;
}

/// Network abstraction for communicating with `ironwall-server`.
#[async_trait]
pub trait ControlPlaneClient: Send + Sync {
    async fn fetch_manifest(
        &self,
        active_sha256: Option<&str>,
    ) -> Result<AgentManifest, AgentError>;
    async fn fetch_bundle(&self) -> Result<SignedConfigBundle, AgentError>;
    async fn confirm(&self, req: &AgentConfirmRequest) -> Result<(), AgentError>;
    async fn send_telemetry(&self, report: &AgentTelemetryReport) -> Result<(), AgentError>;
}

/// OS abstraction for reading kernel audit events emitted by Ironwall's `nftables` ruleset.
#[async_trait]
pub trait LogCollector: Send + Sync {
    async fn read_kernel_events(&self) -> Result<Vec<KernelEvent>, AgentError>;
}
