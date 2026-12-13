use ironwall_shared::models::KernelEventKind;

use super::{
    DbError, NewSecurityEvent, NewTelemetrySnapshot, Repository, SecurityEventRecord,
    TelemetrySnapshotRecord,
};

fn kernel_event_kind_str(kind: KernelEventKind) -> &'static str {
    match kind {
        KernelEventKind::KnockOk => "knock_ok",
        KernelEventKind::InternalDeny => "internal_deny",
        KernelEventKind::TrapBan => "trap_ban",
    }
}

impl Repository {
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

    // ---- retention pruning ----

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

    /// Deletes expired rows from `web_sessions` whose `expiry_date <= now_unix`.
    pub async fn prune_expired_sessions(&self, now_unix: i64) -> Result<u64, DbError> {
        let deleted = sqlx::query("DELETE FROM web_sessions WHERE expiry_date <= ?")
            .bind(now_unix)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(deleted)
    }
}
