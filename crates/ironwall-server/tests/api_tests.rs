#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use ironwall_server::api::{build_router, AppState};
use ironwall_server::db::{NewServer, NewSetEntry, Repository};
use ironwall_server::keys::{hash_agent_token, KeyManager};
use ironwall_server::rollout::RolloutService;
use ironwall_shared::crypto::verify_bundle;
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, ConfirmStatus, KernelEvent,
    KernelEventKind, SignedConfigBundle,
};
use tower::ServiceExt;

async fn setup_test_env() -> (AppState, i64, i64) {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();

    let server_a = repo
        .create_server(NewServer {
            name: "web-canary".to_string(),
            hostname: "web-canary.internal".to_string(),
            agent_token_hash: hash_agent_token("token-server-a"),
            ssh_port: 22,
            ssh_knock_port: 2222,
            snmp_port: 161,
            enable_public_udp: false,
            enable_port_knock: true,
            enable_trap_ban: true,
        })
        .await
        .unwrap();

    let server_b = repo
        .create_server(NewServer {
            name: "web-prod".to_string(),
            hostname: "web-prod.internal".to_string(),
            agent_token_hash: hash_agent_token("token-server-b"),
            ssh_port: 22,
            ssh_knock_port: 2222,
            snmp_port: 161,
            enable_public_udp: false,
            enable_port_knock: true,
            enable_trap_ban: true,
        })
        .await
        .unwrap();

    repo.create_set_entry(NewSetEntry {
        scope: "global".to_string(),
        scope_id: None,
        set_name: "staff".to_string(),
        value: "203.0.113.10".to_string(),
        action: "include".to_string(),
        label: Some("Ops".to_string()),
    })
    .await
    .unwrap();

    let keys = Arc::new(KeyManager::from_signing_key(SigningKey::from_bytes(
        &[11u8; 32],
    )));
    let rollout = RolloutService::new(repo.clone(), Arc::clone(&keys));
    let state = AppState::new(repo, keys, rollout);
    (state, server_a.id, server_b.id)
}

#[tokio::test]
async fn enforces_agent_bearer_token_authentication_and_cross_server_isolation() {
    let (state, server_a_id, server_b_id) = setup_test_env().await;
    state
        .rollout
        .rollout_to_servers(&[server_a_id], 1_765_630_000)
        .await
        .unwrap();
    let app = build_router(state);

    // 1. Missing token -> 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 2. Wrong token -> 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest")
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid token for server A trying to access server B via X-Server-Id -> 403
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest")
                .header(header::AUTHORIZATION, "Bearer token-server-a")
                .header("X-Server-Id", server_b_id.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 4. Valid token for server A -> 200
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest")
                .header(header::AUTHORIZATION, "Bearer token-server-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn serves_manifest_and_verifiable_ed25519_signed_bundle() {
    let (state, server_a_id, _server_b_id) = setup_test_env().await;
    let verifying_key = state.keys.verifying_key();

    state
        .rollout
        .rollout_to_servers(&[server_a_id], 1_765_630_100)
        .await
        .unwrap();
    let app = build_router(state);

    // GET manifest
    let manifest_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest")
                .header(header::AUTHORIZATION, "Bearer token-server-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(manifest_res.status(), StatusCode::OK);
    let manifest_bytes = manifest_res.into_body().collect().await.unwrap().to_bytes();
    let manifest: AgentManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest.revision, 1);

    // GET bundle
    let bundle_res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/bundle")
                .header(header::AUTHORIZATION, "Bearer token-server-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bundle_res.status(), StatusCode::OK);
    let bundle_bytes = bundle_res.into_body().collect().await.unwrap().to_bytes();
    let bundle: SignedConfigBundle = serde_json::from_slice(&bundle_bytes).unwrap();

    assert_eq!(bundle.revision, manifest.revision);
    assert_eq!(bundle.config_sha256, manifest.config_sha256);
    assert!(bundle
        .nftables_conf
        .as_deref()
        .unwrap()
        .contains("203.0.113.10"));

    // Must verify cryptographically with ironwall-shared helper
    verify_bundle(&bundle, &verifying_key).unwrap();
}

#[tokio::test]
async fn canary_rollout_confirm_and_drift_detection_work_end_to_end() {
    let (state, server_a_id, server_b_id) = setup_test_env().await;

    // Canary rollout only targets server A
    let revs = state
        .rollout
        .rollout_to_servers(&[server_a_id], 1_765_630_200)
        .await
        .unwrap();
    assert_eq!(revs.len(), 1);

    let srv_a = state.repo.get_server(server_a_id).await.unwrap().unwrap();
    let srv_b = state.repo.get_server(server_b_id).await.unwrap().unwrap();
    assert_eq!(srv_a.desired_revision, 1);
    assert_eq!(srv_b.desired_revision, 0);

    let app = build_router(state.clone());

    // Confirm applied with matching SHA-256
    let confirm_ok = AgentConfirmRequest {
        revision: 1,
        config_sha256: revs[0].config_sha256.clone(),
        status: ConfirmStatus::Applied,
        error_message: None,
    };
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agent/confirm")
                .header(header::AUTHORIZATION, "Bearer token-server-a")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&confirm_ok).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let srv_a = state.repo.get_server(server_a_id).await.unwrap().unwrap();
    assert_eq!(srv_a.active_revision, 1);
    assert_eq!(srv_a.sync_status, "applied");
    assert_eq!(
        srv_a.active_sha256.as_deref(),
        Some(revs[0].config_sha256.as_str())
    );

    // Drift detection via manifest query reporting mismatched active_sha256
    let drift_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest?active_sha256=drifted_hash_0000")
                .header(header::AUTHORIZATION, "Bearer token-server-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(drift_res.status(), StatusCode::OK);

    let srv_a_drifted = state.repo.get_server(server_a_id).await.unwrap().unwrap();
    assert_eq!(srv_a_drifted.sync_status, "drift");

    // Confirm rolled_back updates sync_status and stores error_message
    let confirm_rb = AgentConfirmRequest {
        revision: 1,
        config_sha256: revs[0].config_sha256.clone(),
        status: ConfirmStatus::RolledBack,
        error_message: Some("dead-man switch rollback".to_string()),
    };
    let rb_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agent/confirm")
                .header(header::AUTHORIZATION, "Bearer token-server-a")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&confirm_rb).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rb_res.status(), StatusCode::OK);

    let srv_a_rb = state.repo.get_server(server_a_id).await.unwrap().unwrap();
    assert_eq!(srv_a_rb.sync_status, "rolled_back");
    assert_eq!(
        srv_a_rb.last_error.as_deref(),
        Some("dead-man switch rollback")
    );
}

#[tokio::test]
async fn stores_telemetry_snapshots_and_security_events() {
    let (state, server_a_id, _server_b_id) = setup_test_env().await;
    let app = build_router(state.clone());

    let report = AgentTelemetryReport {
        active_revision: 1,
        banned_ips: vec!["192.0.2.77".to_string()],
        banned_ipv6: vec!["2001:db8::bad".to_string()],
        knock_allowed_ips: vec!["203.0.113.10".to_string()],
        knock_allowed_ipv6: vec![],
        kernel_events: vec![
            KernelEvent {
                kind: KernelEventKind::InternalDeny,
                source_ip: "10.10.9.9".to_string(),
                dest_port: Some(5432),
                observed_at: 1_765_630_300,
                raw_line: Some("nft-internal-deny: SRC=10.10.9.9 DPT=5432".to_string()),
            },
            KernelEvent {
                kind: KernelEventKind::TrapBan,
                source_ip: "192.0.2.77".to_string(),
                dest_port: Some(23),
                observed_at: 1_765_630_301,
                raw_line: Some("nft-trap-ban: SRC=192.0.2.77 DPT=23".to_string()),
            },
            KernelEvent {
                kind: KernelEventKind::KnockOk,
                source_ip: "203.0.113.10".to_string(),
                dest_port: Some(2222),
                observed_at: 1_765_630_302,
                raw_line: Some("nft-knock-ok: SRC=203.0.113.10 DPT=2222".to_string()),
            },
        ],
        reported_at: 1_765_630_305,
    };

    let res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agent/telemetry")
                .header(header::AUTHORIZATION, "Bearer token-server-a")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&report).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let snap = state
        .repo
        .latest_telemetry_snapshot(server_a_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snap.active_revision, 1);
    assert!(snap.banned_ips_json.contains("192.0.2.77"));
    assert!(snap.knock_allowed_ips_json.contains("203.0.113.10"));

    let events = state
        .repo
        .list_security_events(server_a_id, 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 3);
}
