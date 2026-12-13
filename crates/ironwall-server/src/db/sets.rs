use super::{DbError, NewSetEntry, Repository, SetEntryRecord};

impl Repository {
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

    pub async fn list_all_set_entries(&self) -> Result<Vec<SetEntryRecord>, DbError> {
        let rows =
            sqlx::query_as::<_, SetEntryRecord>("SELECT * FROM set_entries ORDER BY id DESC")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows)
    }
}
