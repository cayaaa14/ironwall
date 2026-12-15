use std::str::FromStr;

use ironwall_shared::crypto::sha256_hex;
use ironwall_shared::models::ApplyMode;
use thiserror::Error;

use crate::db::{
    ConfigRevisionRecord, DbError, NewConfigRevision, Repository, ServerRecord, SetEntryRecord,
};
use crate::generator::{render_nftables_conf, GeneratorError, ServerConfigProfile};
use crate::resolver::{
    resolve_server_sets, EntryAction, EntryScope, LogicalSet, ResolverError, ScopedSetEntry,
};

/// Errors produced while rendering, publishing, or rolling back `nftables.conf` revisions.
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

/// Rendered configuration preview and line-by-line diff against the server's latest published revision.
#[derive(Debug, Clone)]
pub struct ServerConfigPreview {
    pub rendered_conf: String,
    pub published_conf: Option<String>,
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

/// Orchestrates 3-layer set resolution, `nftables.conf` rendering, revision publishing, and rollback.
#[derive(Debug, Clone)]
pub struct RolloutService {
    repo: Repository,
}

impl RolloutService {
    pub fn new(repo: Repository) -> Self {
        Self { repo }
    }

    /// Renders and freezes a new `nftables.conf` revision with SHA-256 checksum for each server.
    pub async fn publish_servers(
        &self,
        server_ids: &[i64],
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
            let config_sha256 = sha256_hex(rendered_conf.as_bytes());

            let next_revision = u64::try_from(server.desired_revision.max(0))
                .unwrap_or(0)
                .saturating_add(1);

            let record = self
                .repo
                .create_config_revision(NewConfigRevision {
                    server_id,
                    revision: next_revision,
                    apply_mode: ApplyMode::FullReload,
                    config_sha256: config_sha256.clone(),
                    nftables_conf: Some(rendered_conf),
                    deltas_json: "[]".to_string(),
                    signature_hex: String::new(),
                })
                .await?;

            self.repo
                .update_server_desired_revision(server_id, next_revision)
                .await?;
            self.repo
                .update_server_sync_status(server_id, "published", None)
                .await?;

            created.push(record);
        }

        Ok(created)
    }

    /// Renders the server's current effective `nftables.conf` and computes a diff
    /// against the latest published revision (if any).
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

        let latest_rev = self.repo.latest_config_revision(server_id).await?;
        let published_conf = latest_rev.and_then(|r| r.nftables_conf);
        let diff_lines = match published_conf.as_deref() {
            Some(old) => compute_line_diff(old, &rendered_conf),
            None => rendered_conf.lines().map(|l| format!("+ {l}")).collect(),
        };

        Ok(ServerConfigPreview {
            rendered_conf,
            published_conf,
            diff_lines,
        })
    }

    /// Rolls a server back to the `nftables.conf` content of `target_revision` by publishing
    /// a new monotonically increasing revision.
    pub async fn rollback_to_revision(
        &self,
        server_id: i64,
        target_revision: u64,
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

        let conf = target
            .nftables_conf
            .ok_or(RolloutError::RevisionNotFound(server_id))?;
        let config_sha256 = sha256_hex(conf.as_bytes());

        let next_revision = u64::try_from(server.desired_revision.max(0))
            .unwrap_or(0)
            .saturating_add(1);

        let record = self
            .repo
            .create_config_revision(NewConfigRevision {
                server_id,
                revision: next_revision,
                apply_mode: ApplyMode::FullReload,
                config_sha256,
                nftables_conf: Some(conf),
                deltas_json: "[]".to_string(),
                signature_hex: String::new(),
            })
            .await?;

        self.repo
            .update_server_desired_revision(server_id, next_revision)
            .await?;
        self.repo
            .update_server_sync_status(server_id, "published", None)
            .await?;

        Ok(record)
    }
}
