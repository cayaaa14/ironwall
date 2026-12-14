#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use ironwall_server::app::build_combined_router;
use ironwall_server::auth::{create_admin_user, AuthConfig};
use ironwall_server::db::{NewGroup, NewSecurityEvent, NewTelemetrySnapshot, Repository};
use ironwall_server::keys::KeyManager;
use ironwall_server::rollout::RolloutService;
use ironwall_shared::models::KernelEventKind;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn setup_app() -> (Repository, axum::Router) {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();
    create_admin_user(&repo, "admin@example.com", "AdminPass!2026")
        .await
        .unwrap();
    let keys = Arc::new(KeyManager::from_signing_key(SigningKey::from_bytes(
        &[42u8; 32],
    )));
    let rollout = RolloutService::new(repo.clone(), Arc::clone(&keys));
    let app = build_combined_router(
        repo.clone(),
        keys,
        rollout,
        AuthConfig::default_for_tests(),
        None,
    );
    (repo, app)
}

async fn read_json(res: axum::http::Response<Body>) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn login_json(app: &axum::Router) -> (String, String) {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "10.0.0.10")
                .body(Body::from(
                    json!({
                        "email": "admin@example.com",
                        "password": "AdminPass!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cookie = common::extract_cookie(&res);
    let body = read_json(res).await;
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["email"], "admin@example.com");
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    assert!(!csrf.is_empty());
    (cookie, csrf)
}

#[tokio::test]
async fn admin_api_enforces_session_auth_csrf_and_login_logout() {
    let (_repo, app) = setup_app().await;

    // 1. /me when unauthenticated returns 200 with authenticated: false
    let me_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_unauth.status(), StatusCode::OK);
    let me_body = read_json(me_unauth).await;
    assert_eq!(me_body["authenticated"], false);
    assert_eq!(me_body["password_auth_enabled"], true);
    assert_eq!(me_body["google_sso_enabled"], false);

    // 2. Protected GET without session -> 401 JSON
    let unauth_servers = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_servers.status(), StatusCode::UNAUTHORIZED);
    let err_json = read_json(unauth_servers).await;
    assert!(err_json["error"].as_str().is_some());

    // 3. Invalid password -> 401 JSON
    let bad_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "10.0.0.11")
                .body(Body::from(
                    json!({
                        "email": "admin@example.com",
                        "password": "WrongPassword"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid login -> session cookie + CSRF token
    let (cookie, csrf) = login_json(&app).await;

    // 5. /me when authenticated returns email + csrf_token
    let me_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_auth.status(), StatusCode::OK);
    let me_auth_body = read_json(me_auth).await;
    assert_eq!(me_auth_body["authenticated"], true);
    assert_eq!(me_auth_body["email"], "admin@example.com");
    assert_eq!(me_auth_body["csrf_token"], csrf);

    // 6. Mutation without X-CSRF-Token -> 403 Forbidden
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "edge-01", "hostname": "edge-01.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 7. Logout with valid CSRF invalidates session
    let logout_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/logout")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::OK);

    let after_logout = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_api_servers_groups_sets_preview_rollout_runtime_and_audit_flow() {
    let (repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // Seed a group for dropdown verification
    repo.create_group(NewGroup {
        name: "web-tier".to_string(),
        description: Some("Frontend web servers".to_string()),
    })
    .await
    .unwrap();

    // 1. Register server
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "app-01", "hostname": "app-01.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json = read_json(reg).await;
    let server_id = reg_json["server_id"].as_i64().unwrap();
    let token1 = reg_json["agent_token"].as_str().unwrap().to_string();
    assert!(token1.starts_with("iw_"));
    assert!(reg_json["verifying_key_hex"].as_str().unwrap().len() == 64);
    assert!(reg_json["config_toml"].as_str().unwrap().contains(&token1));

    // 2. Rotate server token
    let rot = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/rotate-token"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot.status(), StatusCode::OK);
    let rot_json = read_json(rot).await;
    let token2 = rot_json["agent_token"].as_str().unwrap().to_string();
    assert_ne!(token1, token2);

    // 3. List servers & groups & set-catalog
    let list_srv = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/servers")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list_srv["servers"].as_array().unwrap().len(), 1);
    assert_eq!(list_srv["servers"][0]["name"], "app-01");

    let list_grp = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/groups")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list_grp["groups"][0]["name"], "web-tier");

    let catalog = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/set-catalog")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let sets_meta = catalog["sets"].as_array().unwrap();
    assert_eq!(sets_meta.len(), 10);
    assert!(sets_meta.iter().any(|s| s["key"] == "staff"));

    // 4. Create & list & delete set entry
    let add_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/sets")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "scope": "global",
                        "scope_id": null,
                        "set_name": "staff",
                        "value": "203.0.113.10",
                        "action": "include",
                        "label": "HQ VPN"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_set.status(), StatusCode::CREATED);
    let entry_id = read_json(add_set).await["entry"]["id"].as_i64().unwrap();

    let sets_list = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/sets")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(sets_list["entries"].as_array().unwrap().len(), 1);

    // 5. Canary rollout -> revision 1, then preview, then deploy-all, then rollback
    let canary = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/rollout/canary")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "server_id": server_id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(canary.status(), StatusCode::OK);

    // Delete set entry & deploy-all -> revision 2
    let del_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/sets/{entry_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_set.status(), StatusCode::OK);

    let deploy_all = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/rollout/deploy-all")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deploy_all.status(), StatusCode::OK);

    let preview = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(preview["rendered_conf"]
        .as_str()
        .unwrap()
        .contains("table inet filter"));
    assert_eq!(preview["revisions"].as_array().unwrap().len(), 2);

    let rollback = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/rollback"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "target_revision": 1 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rollback.status(), StatusCode::OK);
    let rb_json = read_json(rollback).await;
    assert_eq!(rb_json["new_revision"], 3);

    // 6. Runtime telemetry, unban & 1-click promote
    repo.insert_telemetry_snapshot(NewTelemetrySnapshot {
        server_id,
        active_revision: 3,
        banned_ips_json: json!(["198.51.100.99"]).to_string(),
        banned_ipv6_json: "[]".to_string(),
        knock_allowed_ips_json: json!(["203.0.113.5"]).to_string(),
        knock_allowed_ipv6_json: "[]".to_string(),
        reported_at: 1_765_800_000,
    })
    .await
    .unwrap();
    repo.insert_security_event(NewSecurityEvent {
        server_id,
        kind: KernelEventKind::InternalDeny,
        source_ip: "10.20.30.40".to_string(),
        dest_port: Some(5432),
        observed_at: 1_765_800_010,
        raw_line: Some("nft-internal-deny: SRC=10.20.30.40 DPT=5432".to_string()),
    })
    .await
    .unwrap();

    let rt = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/runtime"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(rt["banned_ips"][0], "198.51.100.99");
    assert_eq!(rt["security_events"][0]["source_ip"], "10.20.30.40");

    let unban = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/runtime/unban"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "set_name": "banned_ips", "ip": "198.51.100.99" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unban.status(), StatusCode::OK);

    let promote = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/runtime/promote"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "ip": "10.20.30.40", "label": "App worker" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(promote.status(), StatusCode::OK);

    // 7. Audit logs contain our recorded actions
    let audit = read_json(
        app.oneshot(
            Request::builder()
                .uri("/api/v1/admin/audit-logs?limit=20")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    let logs = audit["logs"].as_array().unwrap();
    assert!(logs.len() >= 6);
    assert!(logs
        .iter()
        .any(|l| l["action"] == "promote_internal_client"));
}
