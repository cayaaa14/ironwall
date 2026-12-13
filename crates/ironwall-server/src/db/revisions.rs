use ironwall_shared::models::ApplyMode;

use super::{
    AuditLogRecord, ConfigRevisionRecord, DbError, NewAuditLog, NewConfigRevision, Repository,
};

fn apply_mode_str(mode: ApplyMode) -> &'static str {
    match mode {
        ApplyMode::FullReload => "full_reload",
        ApplyMode::SetDelta => "set_delta",
    }
}

impl Repository {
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
}
