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
}
