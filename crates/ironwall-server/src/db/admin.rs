use super::{AdminUserRecord, DbError, NewAdminUser, Repository};

impl Repository {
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

    /// Deletes expired persistent `web_sessions` rows whose `expiry_date <= now_unix`.
    pub async fn prune_expired_sessions(&self, now_unix: i64) -> Result<u64, DbError> {
        let res = sqlx::query("DELETE FROM web_sessions WHERE expiry_date <= ?")
            .bind(now_unix)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}
