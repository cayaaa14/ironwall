#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwall_server::db::{
    NewAuditLog, NewConfigRevision, NewGroup, NewSecurityEvent, NewServer, NewSetEntry,
    NewTelemetrySnapshot, Repository,
};
use ironwall_shared::models::{ApplyMode, KernelEventKind};
use tempfile::NamedTempFile;

#[tokio::test]
async fn runs_migrations_and_performs_crud_across_all_tables_in_memory() {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();

    // 1. servers
    let server = repo
        .create_server(NewServer {
            name: "web-01".to_string(),
            hostname: "web-01.example.internal".to_string(),
            agent_token_hash: "sha256:token-hash-01".to_string(),
            ssh_port: 22,
            ssh_knock_port: 2222,
            snmp_port: 161,
            enable_public_udp: false,
            enable_port_knock: true,
            enable_trap_ban: true,
        })
        .await
        .unwrap();
    assert_eq!(server.name, "web-01");
    assert_eq!(server.active_revision, 0);

    let fetched = repo.get_server(server.id).await.unwrap().unwrap();
    assert_eq!(fetched.hostname, "web-01.example.internal");
    assert_eq!(repo.list_servers().await.unwrap().len(), 1);

    // 2. groups & 3. server_groups
    let group = repo
        .create_group(NewGroup {
            name: "web-tier".to_string(),
            description: Some("Public HTTP/HTTPS nodes".to_string()),
        })
        .await
        .unwrap();
    assert_eq!(group.name, "web-tier");

    repo.assign_server_to_group(server.id, group.id)
        .await
        .unwrap();
    let server_groups = repo.list_groups_for_server(server.id).await.unwrap();
    assert_eq!(server_groups.len(), 1);
    assert_eq!(server_groups[0].id, group.id);

    // 4. set_entries (global, group, server)
    let global_entry = repo
        .create_set_entry(NewSetEntry {
            scope: "global".to_string(),
            scope_id: None,
            set_name: "staff".to_string(),
            value: "203.0.113.10".to_string(),
            action: "include".to_string(),
            label: Some("Admin laptop".to_string()),
        })
        .await
        .unwrap();
    let _group_entry = repo
        .create_set_entry(NewSetEntry {
            scope: "group".to_string(),
            scope_id: Some(group.id),
            set_name: "public_tcp_ports".to_string(),
            value: "443".to_string(),
            action: "include".to_string(),
            label: Some("HTTPS".to_string()),
        })
        .await
        .unwrap();
    let server_entries = repo.list_set_entries_for_server(server.id).await.unwrap();
    assert_eq!(server_entries.len(), 2);

    repo.delete_set_entry(global_entry.id).await.unwrap();
    assert_eq!(
        repo.list_set_entries_for_server(server.id)
            .await
            .unwrap()
            .len(),
        1
    );

    // 5. config_revisions
    let rev = repo
        .create_config_revision(NewConfigRevision {
            server_id: server.id,
            revision: 1,
            apply_mode: ApplyMode::FullReload,
            config_sha256: "abc123".to_string(),
            nftables_conf: Some("flush ruleset\n".to_string()),
            deltas_json: "[]".to_string(),
            signature_hex: "deadbeef".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(rev.revision, 1);
    let latest_rev = repo
        .latest_config_revision(server.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest_rev.config_sha256, "abc123");

    // 6. audit_logs
    let log = repo
        .append_audit_log(NewAuditLog {
            actor: "admin@example.com".to_string(),
            action: "create_server".to_string(),
            target_type: "server".to_string(),
            target_id: server.id.to_string(),
            detail_json: "{\"name\":\"web-01\"}".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(log.actor, "admin@example.com");
    assert_eq!(repo.list_audit_logs(10).await.unwrap().len(), 1);

    // 7. telemetry_snapshots
    let snap = repo
        .insert_telemetry_snapshot(NewTelemetrySnapshot {
            server_id: server.id,
            active_revision: 1,
            banned_ips_json: "[\"192.0.2.99\"]".to_string(),
            banned_ipv6_json: "[]".to_string(),
            knock_allowed_ips_json: "[]".to_string(),
            knock_allowed_ipv6_json: "[]".to_string(),
            reported_at: 1_765_620_000,
        })
        .await
        .unwrap();
    assert_eq!(snap.active_revision, 1);
    let latest_snap = repo
        .latest_telemetry_snapshot(server.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest_snap.reported_at, 1_765_620_000);

    // 8. security_events
    let evt = repo
        .insert_security_event(NewSecurityEvent {
            server_id: server.id,
            kind: KernelEventKind::InternalDeny,
            source_ip: "10.10.9.9".to_string(),
            dest_port: Some(5432),
            observed_at: 1_765_620_100,
            raw_line: Some("nft-internal-deny: SRC=10.10.9.9 DPT=5432".to_string()),
        })
        .await
        .unwrap();
    assert_eq!(evt.dest_port, Some(5432));
    assert_eq!(
        repo.list_security_events(server.id, 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn persists_data_in_temp_sqlite_file() {
    let tmp = NamedTempFile::new().unwrap();
    let db_url = format!("sqlite://{}", tmp.path().display());

    {
        let repo = Repository::connect(&db_url).await.unwrap();
        repo.run_migrations().await.unwrap();
        repo.create_group(NewGroup {
            name: "db-tier".to_string(),
            description: None,
        })
        .await
        .unwrap();
    }

    let repo2 = Repository::connect(&db_url).await.unwrap();
    let groups = repo2.list_groups().await.unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].name, "db-tier");
}
