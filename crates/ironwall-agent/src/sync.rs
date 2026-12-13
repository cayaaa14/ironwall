use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use ironwall_shared::crypto::verify_bundle;
use ironwall_shared::models::{AgentConfirmRequest, ApplyMode, ConfirmStatus};
use serde::{Deserialize, Serialize};

use crate::traits::{AgentError, ControlPlaneClient, NftExecutor};

/// Local persisted/in-memory sync state of the Pull Agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentState {
    pub active_revision: u64,
    pub active_sha256: Option<String>,
}

impl AgentState {
    /// Loads persisted [`AgentState`] from `path`, returning `AgentState::default()` if absent.
    pub fn load_from_file(path: &Path) -> Result<Self, AgentError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let state: Self = serde_json::from_str(&raw)?;
        Ok(state)
    }

    /// Atomically persists [`AgentState`] to `path` via a sibling temporary file + `rename`.
    pub fn save_to_file(&self, path: &Path) -> Result<(), AgentError> {
        let serialized = serde_json::to_string_pretty(self)?;
        persist_atomically(path, &serialized)
    }
}

/// Outcome of a single [`SyncEngine::sync_once`] cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    UpToDate { revision: u64 },
    Applied { revision: u64, mode: ApplyMode },
    RejectedSecurity { reason: String },
    CheckFailed { revision: u64, error: String },
    RolledBack { revision: u64, error: String },
}

/// Pull Agent synchronization engine enforcing Ed25519 verification, anti-downgrade,
/// local `nft -c -f` validation, atomic persistence, and dead-man's switch rollback.
pub struct SyncEngine<N, C> {
    nft: N,
    client: C,
    verifying_key: VerifyingKey,
    conf_path: PathBuf,
    state_path: Option<PathBuf>,
    confirm_timeout: Duration,
    state: AgentState,
}

impl<N, C> SyncEngine<N, C>
where
    N: NftExecutor,
    C: ControlPlaneClient,
{
    pub fn new(
        nft: N,
        client: C,
        verifying_key: VerifyingKey,
        conf_path: PathBuf,
        confirm_timeout: Duration,
        state: AgentState,
    ) -> Self {
        Self {
            nft,
            client,
            verifying_key,
            conf_path,
            state_path: None,
            confirm_timeout,
            state,
        }
    }

    /// Enables atomic persistence of [`AgentState`] to `state_path` after each applied revision.
    pub fn with_state_path(mut self, state_path: PathBuf) -> Self {
        self.state_path = Some(state_path);
        self
    }

    pub fn state(&self) -> &AgentState {
        &self.state
    }

    pub fn nft(&self) -> &N {
        &self.nft
    }

    pub fn client(&self) -> &C {
        &self.client
    }

    fn persist_state_if_configured(&self) -> Result<(), AgentError> {
        if let Some(path) = &self.state_path {
            self.state.save_to_file(path)?;
        }
        Ok(())
    }

    /// Executes a single pull-verify-apply-confirm cycle.
    pub async fn sync_once(&mut self) -> Result<SyncOutcome, AgentError> {
        let manifest = self
            .client
            .fetch_manifest(self.state.active_sha256.as_deref())
            .await?;

        if manifest.revision <= self.state.active_revision {
            return Ok(SyncOutcome::UpToDate {
                revision: self.state.active_revision,
            });
        }

        let bundle = self.client.fetch_bundle().await?;

        // Security Guard 1: Monotonic revision check (anti-downgrade / anti-replay)
        if bundle.revision <= self.state.active_revision {
            return Ok(SyncOutcome::RejectedSecurity {
                reason: format!(
                    "bundle revision {} is not newer than active revision {}",
                    bundle.revision, self.state.active_revision
                ),
            });
        }

        // Security Guard 2: Strict Ed25519 signature + SHA-256 integrity verification
        if let Err(err) = verify_bundle(&bundle, &self.verifying_key) {
            return Ok(SyncOutcome::RejectedSecurity {
                reason: err.to_string(),
            });
        }

        match bundle.apply_mode {
            ApplyMode::SetDelta => {
                self.nft.apply_delta(&bundle.deltas).await?;
                self.client
                    .confirm(&AgentConfirmRequest {
                        revision: bundle.revision,
                        config_sha256: bundle.config_sha256.clone(),
                        status: ConfirmStatus::Applied,
                        error_message: None,
                    })
                    .await?;
                self.state.active_revision = bundle.revision;
                self.state.active_sha256 = Some(bundle.config_sha256);
                self.persist_state_if_configured()?;
                Ok(SyncOutcome::Applied {
                    revision: bundle.revision,
                    mode: ApplyMode::SetDelta,
                })
            }
            ApplyMode::FullReload => {
                let conf = match bundle.nftables_conf.as_deref() {
                    Some(c) => c,
                    None => {
                        let reason = "full_reload bundle missing nftables_conf".to_string();
                        let _ = self
                            .client
                            .confirm(&AgentConfirmRequest {
                                revision: bundle.revision,
                                config_sha256: bundle.config_sha256,
                                status: ConfirmStatus::Failed,
                                error_message: Some(reason.clone()),
                            })
                            .await;
                        return Ok(SyncOutcome::CheckFailed {
                            revision: bundle.revision,
                            error: reason,
                        });
                    }
                };

                // Dry-run validation (`nft -c -f`) before touching live firewall rules
                if let Err(err) = self.nft.check(conf).await {
                    let msg = err.to_string();
                    let _ = self
                        .client
                        .confirm(&AgentConfirmRequest {
                            revision: bundle.revision,
                            config_sha256: bundle.config_sha256,
                            status: ConfirmStatus::Failed,
                            error_message: Some(msg.clone()),
                        })
                        .await;
                    return Ok(SyncOutcome::CheckFailed {
                        revision: bundle.revision,
                        error: msg,
                    });
                }

                // Capture snapshot backup for dead-man's switch rollback
                let backup = self.nft.snapshot().await?;
                self.nft.apply(conf).await?;

                let confirm_req = AgentConfirmRequest {
                    revision: bundle.revision,
                    config_sha256: bundle.config_sha256.clone(),
                    status: ConfirmStatus::Applied,
                    error_message: None,
                };

                // Dead-Man's Switch: confirm to Control Plane within `confirm_timeout`
                let confirm_result =
                    tokio::time::timeout(self.confirm_timeout, self.client.confirm(&confirm_req))
                        .await;

                match confirm_result {
                    Ok(Ok(())) => {
                        persist_atomically(&self.conf_path, conf)?;
                        self.state.active_revision = bundle.revision;
                        self.state.active_sha256 = Some(bundle.config_sha256);
                        self.persist_state_if_configured()?;
                        Ok(SyncOutcome::Applied {
                            revision: bundle.revision,
                            mode: ApplyMode::FullReload,
                        })
                    }
                    Ok(Err(err)) => {
                        let reason = format!("confirm failed: {err}");
                        self.nft.apply(&backup).await?;
                        let _ = self
                            .client
                            .confirm(&AgentConfirmRequest {
                                revision: bundle.revision,
                                config_sha256: bundle.config_sha256,
                                status: ConfirmStatus::RolledBack,
                                error_message: Some(reason.clone()),
                            })
                            .await;
                        Ok(SyncOutcome::RolledBack {
                            revision: bundle.revision,
                            error: reason,
                        })
                    }
                    Err(_) => {
                        let reason = format!(
                            "confirm timed out after {}ms (dead-man's switch triggered)",
                            self.confirm_timeout.as_millis()
                        );
                        self.nft.apply(&backup).await?;
                        let _ = self
                            .client
                            .confirm(&AgentConfirmRequest {
                                revision: bundle.revision,
                                config_sha256: bundle.config_sha256,
                                status: ConfirmStatus::RolledBack,
                                error_message: Some(reason.clone()),
                            })
                            .await;
                        Ok(SyncOutcome::RolledBack {
                            revision: bundle.revision,
                            error: reason,
                        })
                    }
                }
            }
        }
    }
}

/// Atomically writes `content` to `dest` via a sibling temporary file + `rename`.
fn persist_atomically(dest: &Path, content: &str) -> Result<(), AgentError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_path = dest.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, dest)?;
    Ok(())
}
