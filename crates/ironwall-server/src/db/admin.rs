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

    pub async fn create_sso_admin_user(&self, email: &str) -> Result<AdminUserRecord, DbError> {
        let row = sqlx::query_as::<_, AdminUserRecord>(
            r#"
            INSERT INTO admin_users (email, password_hash)
            VALUES (?, '')
            RETURNING *
            "#,
        )
        .bind(email)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn get_admin_user_by_id(&self, id: i64) -> Result<Option<AdminUserRecord>, DbError> {
        let row = sqlx::query_as::<_, AdminUserRecord>("SELECT * FROM admin_users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn count_active_admin_users(&self) -> Result<i64, DbError> {
        let (count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM admin_users WHERE is_active = 1")
                .fetch_one(&self.pool)
                .await?;
        Ok(count)
    }

    pub async fn update_admin_user(
        &self,
        id: i64,
        is_active: Option<bool>,
        password_hash: Option<&str>,
    ) -> Result<Option<AdminUserRecord>, DbError> {
        let row = sqlx::query_as::<_, AdminUserRecord>(
            r#"
            UPDATE admin_users
            SET is_active = COALESCE(?, is_active),
                password_hash = COALESCE(?, password_hash)
            WHERE id = ?
            RETURNING *
            "#,
        )
        .bind(is_active)
        .bind(password_hash)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn delete_admin_user(&self, id: i64) -> Result<bool, DbError> {
        let res = sqlx::query("DELETE FROM admin_users WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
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
