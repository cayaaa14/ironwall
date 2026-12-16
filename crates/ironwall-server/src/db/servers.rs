use std::collections::HashMap;

use super::{
    DbError, GroupRecord, NewGroup, NewServer, Repository, ServerRecord, ServerSettingsUpdate,
};

impl Repository {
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

    /// Updates a server's port configuration and feature flags, returning the updated record if found.
    pub async fn update_server_settings(
        &self,
        server_id: i64,
        settings: ServerSettingsUpdate,
    ) -> Result<Option<ServerRecord>, DbError> {
        let row = sqlx::query_as::<_, ServerRecord>(
            r#"
            UPDATE servers
            SET ssh_port = ?,
                ssh_knock_port = ?,
                snmp_port = ?,
                enable_public_udp = ?,
                enable_port_knock = ?,
                enable_trap_ban = ?,
                updated_at = unixepoch()
            WHERE id = ?
            RETURNING *
            "#,
        )
        .bind(i64::from(settings.ssh_port))
        .bind(i64::from(settings.ssh_knock_port))
        .bind(i64::from(settings.snmp_port))
        .bind(settings.enable_public_udp)
        .bind(settings.enable_port_knock)
        .bind(settings.enable_trap_ban)
        .bind(server_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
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

    pub async fn get_group(&self, id: i64) -> Result<Option<GroupRecord>, DbError> {
        let row = sqlx::query_as::<_, GroupRecord>("SELECT * FROM groups WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn delete_group(&self, id: i64) -> Result<bool, DbError> {
        let res = sqlx::query("DELETE FROM groups WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Replaces a server's group assignment in `server_groups` atomically.
    pub async fn set_server_group(
        &self,
        server_id: i64,
        group_id: Option<i64>,
    ) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM server_groups WHERE server_id = ?")
            .bind(server_id)
            .execute(&mut *tx)
            .await?;
        if let Some(gid) = group_id {
            sqlx::query("INSERT INTO server_groups (server_id, group_id) VALUES (?, ?)")
                .bind(server_id)
                .bind(gid)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Returns a map of `server_id -> (group_id, group_name)` for all assigned servers.
    pub async fn list_server_group_map(&self) -> Result<HashMap<i64, (i64, String)>, DbError> {
        let rows = sqlx::query_as::<_, (i64, i64, String)>(
            r#"
            SELECT sg.server_id, g.id, g.name
            FROM server_groups sg
            INNER JOIN groups g ON g.id = sg.group_id
            ORDER BY g.id ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut map = HashMap::new();
        for (server_id, group_id, group_name) in rows {
            map.entry(server_id).or_insert((group_id, group_name));
        }
        Ok(map)
    }

    /// Atomically clones a server's settings, group memberships, and server-scoped set entries.
    pub async fn clone_server(
        &self,
        source_server_id: i64,
        new_name: &str,
        new_hostname: &str,
        new_token_hash: &str,
    ) -> Result<Option<ServerRecord>, DbError> {
        let mut tx = self.pool.begin().await?;
        let Some(source) = sqlx::query_as::<_, ServerRecord>("SELECT * FROM servers WHERE id = ?")
            .bind(source_server_id)
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };

        let cloned = sqlx::query_as::<_, ServerRecord>(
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
        .bind(new_name)
        .bind(new_hostname)
        .bind(new_token_hash)
        .bind(source.ssh_port)
        .bind(source.ssh_knock_port)
        .bind(source.snmp_port)
        .bind(source.enable_public_udp)
        .bind(source.enable_port_knock)
        .bind(source.enable_trap_ban)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO server_groups (server_id, group_id)
            SELECT ?, group_id
            FROM server_groups
            WHERE server_id = ?
            "#,
        )
        .bind(cloned.id)
        .bind(source_server_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO set_entries (scope, scope_id, set_name, value, action, label)
            SELECT 'server', ?, set_name, value, action, label
            FROM set_entries
            WHERE scope = 'server' AND scope_id = ?
            "#,
        )
        .bind(cloned.id)
        .bind(source_server_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(Some(cloned))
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
}
