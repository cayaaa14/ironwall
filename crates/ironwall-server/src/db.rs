use std::str::FromStr;

use ironwall_shared::models::{ApplyMode, KernelEventKind};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{FromRow, SqlitePool};
use thiserror::Error;

/// Errors returned by the SQLite persistence layer.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("invalid persisted enum value for {field}: {value}")]
    InvalidEnumValue { field: &'static str, value: String },
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct ServerRecord {
    pub id: i64,
    pub name: String,
    pub hostname: String,
    pub agent_token_hash: String,
    pub ssh_port: i64,
    pub ssh_knock_port: i64,
    pub snmp_port: i64,
    pub enable_public_udp: bool,
    pub enable_port_knock: bool,
    pub enable_trap_ban: bool,
    pub active_revision: i64,
    pub desired_revision: i64,
    pub active_sha256: Option<String>,
    pub sync_status: String,
    pub last_error: Option<String>,
    pub last_seen_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewServer {
    pub name: String,
    pub hostname: String,
    pub agent_token_hash: String,
    pub ssh_port: u16,
    pub ssh_knock_port: u16,
    pub snmp_port: u16,
    pub enable_public_udp: bool,
    pub enable_port_knock: bool,
    pub enable_trap_ban: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct GroupRecord {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewGroup {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct SetEntryRecord {
    pub id: i64,
    pub scope: String,
    pub scope_id: Option<i64>,
    pub set_name: String,
    pub value: String,
    pub action: String,
    pub label: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewSetEntry {
    pub scope: String,
    pub scope_id: Option<i64>,
    pub set_name: String,
    pub value: String,
    pub action: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct ConfigRevisionRecord {
    pub id: i64,
    pub server_id: i64,
    pub revision: i64,
    pub apply_mode: String,
    pub config_sha256: String,
    pub nftables_conf: Option<String>,
    pub deltas_json: String,
    pub signature_hex: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewConfigRevision {
    pub server_id: i64,
    pub revision: u64,
    pub apply_mode: ApplyMode,
    pub config_sha256: String,
    pub nftables_conf: Option<String>,
    pub deltas_json: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct AuditLogRecord {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub detail_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub actor: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub detail_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct TelemetrySnapshotRecord {
    pub id: i64,
    pub server_id: i64,
    pub active_revision: i64,
    pub banned_ips_json: String,
    pub banned_ipv6_json: String,
    pub knock_allowed_ips_json: String,
    pub knock_allowed_ipv6_json: String,
    pub reported_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewTelemetrySnapshot {
    pub server_id: i64,
    pub active_revision: u64,
    pub banned_ips_json: String,
    pub banned_ipv6_json: String,
    pub knock_allowed_ips_json: String,
    pub knock_allowed_ipv6_json: String,
    pub reported_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct SecurityEventRecord {
    pub id: i64,
    pub server_id: i64,
    pub kind: String,
    pub source_ip: String,
    pub dest_port: Option<i64>,
    pub observed_at: i64,
    pub raw_line: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewSecurityEvent {
    pub server_id: i64,
    pub kind: KernelEventKind,
    pub source_ip: String,
    pub dest_port: Option<u16>,
    pub observed_at: i64,
    pub raw_line: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct AdminUserRecord {
    pub id: i64,
    pub email: String,
    pub password_hash: String,
    pub is_active: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewAdminUser {
    pub email: String,
    pub password_hash: String,
}

fn apply_mode_str(mode: ApplyMode) -> &'static str {
    match mode {
        ApplyMode::FullReload => "full_reload",
        ApplyMode::SetDelta => "set_delta",
    }
}

fn kernel_event_kind_str(kind: KernelEventKind) -> &'static str {
    match kind {
        KernelEventKind::KnockOk => "knock_ok",
        KernelEventKind::InternalDeny => "internal_deny",
        KernelEventKind::TrapBan => "trap_ban",
    }
}

/// SQLite-backed repository for Ironwall Control Plane state.
#[derive(Debug, Clone)]
pub struct Repository {
    pool: SqlitePool,
}

impl Repository {
    /// Connects to a SQLite database (in-memory or file) with foreign keys enabled.
    pub async fn connect(database_url: &str) -> Result<Self, DbError> {
        let options = SqliteConnectOptions::from_str(database_url)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal);
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    /// Runs embedded SQLx migrations.
    pub async fn run_migrations(&self) -> Result<(), DbError> {
        sqlx::migrate!("./migrations").run(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    // ---- servers ----

    pub async fn create_server(&self, input: NewServer) -> Result<ServerRecord, DbError> {
        let row = sqlx::query_as::<_, ServerRecord>(
            r#"
            INSERT INTO servers (
                name, hostname, agent_token_hash,
                ssh_port, ssh_knock_port, snmp_port,
                enable_public_udp, enable_port_knock, enable_trap_ban
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            RETURNING *
            "#,
        )
        .bind(input.name)
        .bind(input.hostname)
        .bind(input.agent_token_hash)
        .bind(i64::from(input.ssh_port))
        .bind(i64::from(input.ssh_knock_port))
        .bind(i64::from(input.snmp_port))
        .bind(input.enable_public_udp)
        .bind(input.enable_port_knock)
        .bind(input.enable_trap_ban)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn get_server(&self, id: i64) -> Result<Option<ServerRecord>, DbError> {
        let row = sqlx::query_as::<_, ServerRecord>("SELECT * FROM servers WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn get_server_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<ServerRecord>, DbError> {
        let row =
            sqlx::query_as::<_, ServerRecord>("SELECT * FROM servers WHERE agent_token_hash = ?")
                .bind(token_hash)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row)
    }

    pub async fn list_servers(&self) -> Result<Vec<ServerRecord>, DbError> {
        let rows = sqlx::query_as::<_, ServerRecord>("SELECT * FROM servers ORDER BY name ASC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn update_server_desired_revision(
        &self,
        server_id: i64,
        desired_revision: u64,
    ) -> Result<(), DbError> {
        sqlx::query(
            r#"
            UPDATE servers
            SET desired_revision = ?, sync_status = 'pending', updated_at = unixepoch()
            WHERE id = ?
            "#,
        )
        .bind(desired_revision as i64)
        .bind(server_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_server_applied(
        &self,
        server_id: i64,
        active_revision: u64,
        active_sha256: &str,
    ) -> Result<(), DbError> {
        sqlx::query(
            r#"
            UPDATE servers
            SET active_revision = ?,
                active_sha256 = ?,
                sync_status = 'applied',
                last_error = NULL,
                last_seen_at = unixepoch(),
                updated_at = unixepoch()
            WHERE id = ?
            "#,
        )
        .bind(active_revision as i64)
        .bind(active_sha256)
        .bind(server_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_server_sync_status(
        &self,
        server_id: i64,
        sync_status: &str,
        last_error: Option<&str>,
    ) -> Result<(), DbError> {
        sqlx::query(
            r#"
            UPDATE servers
            SET sync_status = ?,
                last_error = ?,
                last_seen_at = unixepoch(),
                updated_at = unixepoch()
            WHERE id = ?
            "#,
        )
        .bind(sync_status)
        .bind(last_error)
        .bind(server_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn touch_server_last_seen(&self, server_id: i64) -> Result<(), DbError> {
        sqlx::query(
            "UPDATE servers SET last_seen_at = unixepoch(), updated_at = unixepoch() WHERE id = ?",
        )
        .bind(server_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ---- groups & server_groups ----

    pub async fn create_group(&self, input: NewGroup) -> Result<GroupRecord, DbError> {
        let row = sqlx::query_as::<_, GroupRecord>(
            "INSERT INTO groups (name, description) VALUES (?, ?) RETURNING *",
        )
        .bind(input.name)
        .bind(input.description)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_groups(&self) -> Result<Vec<GroupRecord>, DbError> {
        let rows = sqlx::query_as::<_, GroupRecord>("SELECT * FROM groups ORDER BY name ASC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn assign_server_to_group(
        &self,
        server_id: i64,
        group_id: i64,
    ) -> Result<(), DbError> {
        sqlx::query("INSERT OR IGNORE INTO server_groups (server_id, group_id) VALUES (?, ?)")
            .bind(server_id)
            .bind(group_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_groups_for_server(
        &self,
        server_id: i64,
    ) -> Result<Vec<GroupRecord>, DbError> {
        let rows = sqlx::query_as::<_, GroupRecord>(
            r#"
            SELECT g.*
            FROM groups g
            INNER JOIN server_groups sg ON sg.group_id = g.id
            WHERE sg.server_id = ?
            ORDER BY g.name ASC
            "#,
        )
        .bind(server_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    // ---- set_entries ----

    pub async fn create_set_entry(&self, input: NewSetEntry) -> Result<SetEntryRecord, DbError> {
        let row = sqlx::query_as::<_, SetEntryRecord>(
            r#"
            INSERT INTO set_entries (scope, scope_id, set_name, value, action, label)
            VALUES (?, ?, ?, ?, ?, ?)
            RETURNING *
            "#,
        )
        .bind(input.scope)
        .bind(input.scope_id)
        .bind(input.set_name)
        .bind(input.value)
        .bind(input.action)
        .bind(input.label)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn delete_set_entry(&self, id: i64) -> Result<bool, DbError> {
        let result = sqlx::query("DELETE FROM set_entries WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Returns all applicable set entries for a server across Global, its assigned Groups, and Server scopes.
    pub async fn list_set_entries_for_server(
        &self,
        server_id: i64,
    ) -> Result<Vec<SetEntryRecord>, DbError> {
        let rows = sqlx::query_as::<_, SetEntryRecord>(
            r#"
            SELECT * FROM set_entries
            WHERE scope = 'global'
               OR (scope = 'group' AND scope_id IN (
                    SELECT group_id FROM server_groups WHERE server_id = ?
                  ))
               OR (scope = 'server' AND scope_id = ?)
            ORDER BY id ASC
            "#,
        )
        .bind(server_id)
        .bind(server_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    // ---- config_revisions ----

    pub async fn create_config_revision(
        &self,
        input: NewConfigRevision,
    ) -> Result<ConfigRevisionRecord, DbError> {
        let row = sqlx::query_as::<_, ConfigRevisionRecord>(
            r#"
            INSERT INTO config_revisions (
                server_id, revision, apply_mode, config_sha256,
                nftables_conf, deltas_json, signature_hex
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            RETURNING *
            "#,
        )
        .bind(input.server_id)
        .bind(input.revision as i64)
        .bind(apply_mode_str(input.apply_mode))
        .bind(input.config_sha256)
        .bind(input.nftables_conf)
        .bind(input.deltas_json)
        .bind(input.signature_hex)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn get_config_revision(
        &self,
        server_id: i64,
        revision: u64,
    ) -> Result<Option<ConfigRevisionRecord>, DbError> {
        let row = sqlx::query_as::<_, ConfigRevisionRecord>(
            "SELECT * FROM config_revisions WHERE server_id = ? AND revision = ?",
        )
        .bind(server_id)
        .bind(revision as i64)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn latest_config_revision(
        &self,
        server_id: i64,
    ) -> Result<Option<ConfigRevisionRecord>, DbError> {
        let row = sqlx::query_as::<_, ConfigRevisionRecord>(
            r#"
            SELECT * FROM config_revisions
            WHERE server_id = ?
            ORDER BY revision DESC
            LIMIT 1
            "#,
        )
        .bind(server_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    // ---- audit_logs ----

    pub async fn append_audit_log(&self, input: NewAuditLog) -> Result<AuditLogRecord, DbError> {
        let row = sqlx::query_as::<_, AuditLogRecord>(
            r#"
            INSERT INTO audit_logs (actor, action, target_type, target_id, detail_json)
            VALUES (?, ?, ?, ?, ?)
            RETURNING *
            "#,
        )
        .bind(input.actor)
        .bind(input.action)
        .bind(input.target_type)
        .bind(input.target_id)
        .bind(input.detail_json)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogRecord>, DbError> {
        let rows = sqlx::query_as::<_, AuditLogRecord>(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    // ---- telemetry_snapshots ----

    pub async fn insert_telemetry_snapshot(
        &self,
        input: NewTelemetrySnapshot,
    ) -> Result<TelemetrySnapshotRecord, DbError> {
        let row = sqlx::query_as::<_, TelemetrySnapshotRecord>(
            r#"
            INSERT INTO telemetry_snapshots (
                server_id, active_revision,
                banned_ips_json, banned_ipv6_json,
                knock_allowed_ips_json, knock_allowed_ipv6_json,
                reported_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            RETURNING *
            "#,
        )
        .bind(input.server_id)
        .bind(input.active_revision as i64)
        .bind(input.banned_ips_json)
        .bind(input.banned_ipv6_json)
        .bind(input.knock_allowed_ips_json)
        .bind(input.knock_allowed_ipv6_json)
        .bind(input.reported_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn latest_telemetry_snapshot(
        &self,
        server_id: i64,
    ) -> Result<Option<TelemetrySnapshotRecord>, DbError> {
        let row = sqlx::query_as::<_, TelemetrySnapshotRecord>(
            r#"
            SELECT * FROM telemetry_snapshots
            WHERE server_id = ?
            ORDER BY reported_at DESC, id DESC
            LIMIT 1
            "#,
        )
        .bind(server_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    // ---- security_events ----

    pub async fn insert_security_event(
        &self,
        input: NewSecurityEvent,
    ) -> Result<SecurityEventRecord, DbError> {
        let row = sqlx::query_as::<_, SecurityEventRecord>(
            r#"
            INSERT INTO security_events (
                server_id, kind, source_ip, dest_port, observed_at, raw_line
            )
            VALUES (?, ?, ?, ?, ?, ?)
            RETURNING *
            "#,
        )
        .bind(input.server_id)
        .bind(kernel_event_kind_str(input.kind))
        .bind(input.source_ip)
        .bind(input.dest_port.map(i64::from))
        .bind(input.observed_at)
        .bind(input.raw_line)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_security_events(
        &self,
        server_id: i64,
        limit: i64,
    ) -> Result<Vec<SecurityEventRecord>, DbError> {
        let rows = sqlx::query_as::<_, SecurityEventRecord>(
            r#"
            SELECT * FROM security_events
            WHERE server_id = ?
            ORDER BY observed_at DESC, id DESC
            LIMIT ?
            "#,
        )
        .bind(server_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_all_set_entries(&self) -> Result<Vec<SetEntryRecord>, DbError> {
        let rows =
            sqlx::query_as::<_, SetEntryRecord>("SELECT * FROM set_entries ORDER BY id DESC")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows)
    }

    pub async fn list_config_revisions(
        &self,
        server_id: i64,
    ) -> Result<Vec<ConfigRevisionRecord>, DbError> {
        let rows = sqlx::query_as::<_, ConfigRevisionRecord>(
            r#"
            SELECT * FROM config_revisions
            WHERE server_id = ?
            ORDER BY revision DESC
            "#,
        )
        .bind(server_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    // ---- admin_users ----

    pub async fn create_admin_user(&self, input: NewAdminUser) -> Result<AdminUserRecord, DbError> {
        let row = sqlx::query_as::<_, AdminUserRecord>(
            r#"
            INSERT INTO admin_users (email, password_hash)
            VALUES (?, ?)
            RETURNING *
            "#,
        )
        .bind(input.email)
        .bind(input.password_hash)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn get_admin_user_by_email(
        &self,
        email: &str,
    ) -> Result<Option<AdminUserRecord>, DbError> {
        let row = sqlx::query_as::<_, AdminUserRecord>(
            "SELECT * FROM admin_users WHERE lower(email) = lower(?) AND is_active = 1",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_admin_users(&self) -> Result<Vec<AdminUserRecord>, DbError> {
        let rows =
            sqlx::query_as::<_, AdminUserRecord>("SELECT * FROM admin_users ORDER BY email ASC")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows)
    }

    /// Runs a lightweight `SELECT 1` liveness probe against SQLite.
    pub async fn health_check(&self) -> Result<(), DbError> {
        let _: (i64,) = sqlx::query_as("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    /// Replaces the stored `agent_token_hash` for a server without re-registering it.
    pub async fn update_server_agent_token_hash(
        &self,
        server_id: i64,
        new_token_hash: &str,
    ) -> Result<bool, DbError> {
        let res = sqlx::query(
            "UPDATE servers SET agent_token_hash = ?, updated_at = unixepoch() WHERE id = ?",
        )
        .bind(new_token_hash)
        .bind(server_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Deletes `telemetry_snapshots` and `security_events` older than `retention_days`.
    /// Returns `(pruned_snapshots, pruned_events)`.
    pub async fn prune_telemetry_and_events(
        &self,
        retention_days: u32,
        now_unix: i64,
    ) -> Result<(u64, u64), DbError> {
        let cutoff = now_unix.saturating_sub(i64::from(retention_days).saturating_mul(86_400));
        let snaps = sqlx::query("DELETE FROM telemetry_snapshots WHERE reported_at < ?")
            .bind(cutoff)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let events = sqlx::query("DELETE FROM security_events WHERE observed_at < ?")
            .bind(cutoff)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok((snaps, events))
    }
}
