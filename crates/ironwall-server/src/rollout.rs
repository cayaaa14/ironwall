use std::str::FromStr;
use std::sync::Arc;

use ironwall_shared::crypto::{sign_bundle, CryptoError, UnsignedConfigBundle};
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, ApplyMode, ConfirmStatus, SetDelta, SignedConfigBundle,
};
use thiserror::Error;

use crate::db::{
    ConfigRevisionRecord, DbError, NewConfigRevision, Repository, ServerRecord, SetEntryRecord,
};
use crate::generator::{render_nftables_conf, GeneratorError, ServerConfigProfile};
use crate::keys::KeyManager;
use crate::resolver::{
    resolve_server_sets, EntryAction, EntryScope, LogicalSet, ResolverError, ScopedSetEntry,
};

/// Synchronization status tracked per server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    Pending,
    Applied,
    RolledBack,
    Failed,
    Drift,
}

impl SyncStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
            Self::Drift => "drift",
        }
    }
}

/// Errors produced during rollout, confirmation, or drift evaluation.
#[derive(Debug, Error)]
pub enum RolloutError {
    #[error("server {0} not found")]
    ServerNotFound(i64),
    #[error("no configuration revision available for server {0}")]
    RevisionNotFound(i64),
    #[error("invalid persisted set entry scope/action: {0}")]
    InvalidEntryMetadata(String),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("resolver error: {0}")]
    Resolver(#[from] ResolverError),
    #[error("generator error: {0}")]
    Generator(#[from] GeneratorError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

fn server_profile(server: &ServerRecord) -> ServerConfigProfile {
    ServerConfigProfile {
        ssh_port: u16::try_from(server.ssh_port).unwrap_or(0),
        ssh_knock_port: u16::try_from(server.ssh_knock_port).unwrap_or(0),
        snmp_port: u16::try_from(server.snmp_port).unwrap_or(0),
        enable_public_udp: server.enable_public_udp,
        enable_port_knock: server.enable_port_knock,
        enable_trap_ban: server.enable_trap_ban,
    }
}

fn to_scoped_entry(row: &SetEntryRecord) -> Result<ScopedSetEntry, RolloutError> {
    let scope = match row.scope.as_str() {
        "global" => EntryScope::Global,
        "group" => EntryScope::Group(row.scope_id.ok_or_else(|| {
            RolloutError::InvalidEntryMetadata("group entry missing scope_id".to_string())
        })?),
        "server" => EntryScope::Server(row.scope_id.ok_or_else(|| {
            RolloutError::InvalidEntryMetadata("server entry missing scope_id".to_string())
        })?),
        other => {
            return Err(RolloutError::InvalidEntryMetadata(format!(
                "unknown scope: {other}"
            )))
        }
    };

    let action = match row.action.as_str() {
        "include" => EntryAction::Include,
        "exclude" => EntryAction::Exclude,
        other => {
            return Err(RolloutError::InvalidEntryMetadata(format!(
                "unknown action: {other}"
            )))
        }
    };

    let set = LogicalSet::from_str(&row.set_name)?;
    Ok(ScopedSetEntry {
        scope,
        set,
        value: row.value.clone(),
        action,
    })
}

fn parse_apply_mode(raw: &str) -> Result<ApplyMode, RolloutError> {
    match raw {
        "full_reload" => Ok(ApplyMode::FullReload),
        "set_delta" => Ok(ApplyMode::SetDelta),
        other => Err(RolloutError::InvalidEntryMetadata(format!(
            "unknown apply_mode: {other}"
        ))),
    }
}

/// Rendered configuration preview and line-by-line diff against the server's active revision.
#[derive(Debug, Clone)]
pub struct ServerConfigPreview {
    pub rendered_conf: String,
    pub active_conf: Option<String>,
    pub diff_lines: Vec<String>,
}

fn compute_line_diff(old: &str, new: &str) -> Vec<String> {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut diff = Vec::new();
    let max_len = old_lines.len().max(new_lines.len());
    for i in 0..max_len {
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(a), Some(b)) if a == b => diff.push(format!("  {b}")),
            (Some(a), Some(b)) => {
                diff.push(format!("- {a}"));
                diff.push(format!("+ {b}"));
            }
            (Some(a), None) => diff.push(format!("- {a}")),
            (None, Some(b)) => diff.push(format!("+ {b}")),
            (None, None) => {}
        }
    }
    diff
}

/// Orchestrates canary rollouts, Ed25519 bundle signing, agent confirmation, and drift detection.
#[derive(Debug, Clone)]
pub struct RolloutService {
    repo: Repository,
    keys: Arc<KeyManager>,
}

impl RolloutService {
    pub fn new(repo: Repository, keys: Arc<KeyManager>) -> Self {
        Self { repo, keys }
    }

    /// Generates, signs, and stages a new `desired_revision` ONLY for the specified `server_ids`
    /// (supporting canary rollouts without modifying unselected servers).
    pub async fn rollout_to_servers(
        &self,
        server_ids: &[i64],
        issued_at: i64,
    ) -> Result<Vec<ConfigRevisionRecord>, RolloutError> {
        let mut created = Vec::with_capacity(server_ids.len());

        for &server_id in server_ids {
            let server = self
                .repo
                .get_server(server_id)
                .await?
                .ok_or(RolloutError::ServerNotFound(server_id))?;

            let rows = self.repo.list_set_entries_for_server(server_id).await?;
            let scoped: Vec<ScopedSetEntry> =
                rows.iter().map(to_scoped_entry).collect::<Result<_, _>>()?;
            let resolved = resolve_server_sets(&scoped)?;

            let profile = server_profile(&server);
            let rendered_conf = render_nftables_conf(&profile, &resolved)?;

            let next_revision = u64::try_from(server.desired_revision.max(0))
                .unwrap_or(0)
                .saturating_add(1);

            let unsigned = UnsignedConfigBundle {
                revision: next_revision,
                apply_mode: ApplyMode::FullReload,
                nftables_conf: Some(rendered_conf),
                deltas: vec![],
                issued_at,
            };

            let signed = sign_bundle(unsigned, self.keys.signing_key())?;
            let deltas_json = serde_json::to_string(&signed.deltas)?;

            let record = self
                .repo
                .create_config_revision(NewConfigRevision {
                    server_id,
                    revision: signed.revision,
                    apply_mode: signed.apply_mode,
                    config_sha256: signed.config_sha256,
                    nftables_conf: signed.nftables_conf,
                    deltas_json,
                    signature_hex: signed.signature_hex,
                })
                .await?;

            self.repo
                .update_server_desired_revision(server_id, next_revision)
                .await?;

            created.push(record);
        }

        Ok(created)
    }

    /// Loads the latest manifest for `server_id`. If `reported_active_sha256` is provided and
    /// differs from the server's recorded `active_sha256`, marks the server as `drift`.
    pub async fn get_manifest(
        &self,
        server_id: i64,
        reported_active_sha256: Option<&str>,
    ) -> Result<AgentManifest, RolloutError> {
        let server = self
            .repo
            .get_server(server_id)
            .await?
            .ok_or(RolloutError::ServerNotFound(server_id))?;

        if let (Some(reported), Some(expected)) =
            (reported_active_sha256, server.active_sha256.as_deref())
        {
            if reported != expected {
                self.repo
                    .update_server_sync_status(
                        server_id,
                        SyncStatus::Drift.as_str(),
                        Some("reported active_sha256 differs from control plane active_sha256"),
                    )
                    .await?;
            }
        } else {
            self.repo.touch_server_last_seen(server_id).await?;
        }

        let rev = self
            .repo
            .latest_config_revision(server_id)
            .await?
            .ok_or(RolloutError::RevisionNotFound(server_id))?;

        Ok(AgentManifest {
            revision: u64::try_from(rev.revision).unwrap_or(0),
            config_sha256: rev.config_sha256,
            apply_mode: parse_apply_mode(&rev.apply_mode)?,
            issued_at: rev.created_at,
        })
    }

    /// Loads and signs the bundle for the server's latest staged revision.
    pub async fn get_signed_bundle(
        &self,
        server_id: i64,
    ) -> Result<SignedConfigBundle, RolloutError> {
        let rev = self
            .repo
            .latest_config_revision(server_id)
            .await?
            .ok_or(RolloutError::RevisionNotFound(server_id))?;

        let deltas: Vec<SetDelta> = serde_json::from_str(&rev.deltas_json)?;
        let unsigned = UnsignedConfigBundle {
            revision: u64::try_from(rev.revision).unwrap_or(0),
            apply_mode: parse_apply_mode(&rev.apply_mode)?,
            nftables_conf: rev.nftables_conf,
            deltas,
            issued_at: rev.created_at,
        };
        Ok(sign_bundle(unsigned, self.keys.signing_key())?)
    }

    /// Processes `POST /api/v1/agent/confirm`, updating `active_revision`, `sync_status`,
    /// and flagging `Drift` when `config_sha256` does not match the staged revision.
    pub async fn handle_confirm(
        &self,
        server_id: i64,
        req: &AgentConfirmRequest,
    ) -> Result<SyncStatus, RolloutError> {
        let rev = self
            .repo
            .get_config_revision(server_id, req.revision)
            .await?
            .ok_or(RolloutError::RevisionNotFound(server_id))?;

        match req.status {
            ConfirmStatus::Applied => {
                if rev.config_sha256 != req.config_sha256 {
                    self.repo
                        .update_server_sync_status(
                            server_id,
                            SyncStatus::Drift.as_str(),
                            Some("confirmed config_sha256 does not match staged revision"),
                        )
                        .await?;
                    Ok(SyncStatus::Drift)
                } else {
                    self.repo
                        .update_server_applied(server_id, req.revision, &req.config_sha256)
                        .await?;
                    Ok(SyncStatus::Applied)
                }
            }
            ConfirmStatus::RolledBack => {
                self.repo
                    .update_server_sync_status(
                        server_id,
                        SyncStatus::RolledBack.as_str(),
                        req.error_message.as_deref(),
                    )
                    .await?;
                Ok(SyncStatus::RolledBack)
            }
            ConfirmStatus::Failed => {
                self.repo
                    .update_server_sync_status(
                        server_id,
                        SyncStatus::Failed.as_str(),
                        req.error_message.as_deref(),
                    )
                    .await?;
                Ok(SyncStatus::Failed)
            }
        }
    }

    /// Renders the server's current effective `nftables.conf` and computes a diff
    /// against the active revision (or latest stored full revision if none is active yet).
    pub async fn preview_server_config(
        &self,
        server_id: i64,
    ) -> Result<ServerConfigPreview, RolloutError> {
        let server = self
            .repo
            .get_server(server_id)
            .await?
            .ok_or(RolloutError::ServerNotFound(server_id))?;

        let rows = self.repo.list_set_entries_for_server(server_id).await?;
        let scoped: Vec<ScopedSetEntry> =
            rows.iter().map(to_scoped_entry).collect::<Result<_, _>>()?;
        let resolved = resolve_server_sets(&scoped)?;

        let profile = server_profile(&server);
        let rendered_conf = render_nftables_conf(&profile, &resolved)?;

        let active_rev = if server.active_revision > 0 {
            self.repo
                .get_config_revision(
                    server_id,
                    u64::try_from(server.active_revision).unwrap_or(0),
                )
                .await?
        } else {
            self.repo.latest_config_revision(server_id).await?
        };
        let active_conf = active_rev.and_then(|r| r.nftables_conf);
        let diff_lines = match active_conf.as_deref() {
            Some(old) => compute_line_diff(old, &rendered_conf),
            None => rendered_conf.lines().map(|l| format!("+ {l}")).collect(),
        };

        Ok(ServerConfigPreview {
            rendered_conf,
            active_conf,
            diff_lines,
        })
    }

    /// Stages a new monotonic `SetDelta` revision for `server_id` (e.g. runtime unban/revoke).
    pub async fn stage_set_delta(
        &self,
        server_id: i64,
        deltas: Vec<SetDelta>,
        issued_at: i64,
    ) -> Result<ConfigRevisionRecord, RolloutError> {
        let server = self
            .repo
            .get_server(server_id)
            .await?
            .ok_or(RolloutError::ServerNotFound(server_id))?;

        let next_revision = u64::try_from(server.desired_revision.max(0))
            .unwrap_or(0)
            .saturating_add(1);

        let unsigned = UnsignedConfigBundle {
            revision: next_revision,
            apply_mode: ApplyMode::SetDelta,
            nftables_conf: None,
            deltas,
            issued_at,
        };

        let signed = sign_bundle(unsigned, self.keys.signing_key())?;
        let deltas_json = serde_json::to_string(&signed.deltas)?;

        let record = self
            .repo
            .create_config_revision(NewConfigRevision {
                server_id,
                revision: signed.revision,
                apply_mode: signed.apply_mode,
                config_sha256: signed.config_sha256,
                nftables_conf: signed.nftables_conf,
                deltas_json,
                signature_hex: signed.signature_hex,
            })
            .await?;

        self.repo
            .update_server_desired_revision(server_id, next_revision)
            .await?;

        Ok(record)
    }

    /// Rolls a server back to the configuration content of `target_revision` by creating
    /// a new monotonically increasing signed revision.
    pub async fn rollback_to_revision(
        &self,
        server_id: i64,
        target_revision: u64,
        issued_at: i64,
    ) -> Result<ConfigRevisionRecord, RolloutError> {
        let server = self
            .repo
            .get_server(server_id)
            .await?
            .ok_or(RolloutError::ServerNotFound(server_id))?;

        let target = self
            .repo
            .get_config_revision(server_id, target_revision)
            .await?
            .ok_or(RolloutError::RevisionNotFound(server_id))?;

        let next_revision = u64::try_from(server.desired_revision.max(0))
            .unwrap_or(0)
            .saturating_add(1);

        let deltas: Vec<SetDelta> = serde_json::from_str(&target.deltas_json)?;
        let apply_mode = parse_apply_mode(&target.apply_mode)?;
        let unsigned = UnsignedConfigBundle {
            revision: next_revision,
            apply_mode,
            nftables_conf: target.nftables_conf,
            deltas,
            issued_at,
        };

        let signed = sign_bundle(unsigned, self.keys.signing_key())?;
        let deltas_json = serde_json::to_string(&signed.deltas)?;

        let record = self
            .repo
            .create_config_revision(NewConfigRevision {
                server_id,
                revision: signed.revision,
                apply_mode: signed.apply_mode,
                config_sha256: signed.config_sha256,
                nftables_conf: signed.nftables_conf,
                deltas_json,
                signature_hex: signed.signature_hex,
            })
            .await?;

        self.repo
            .update_server_desired_revision(server_id, next_revision)
            .await?;

        Ok(record)
    }
}
