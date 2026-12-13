use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use ironwall_server::auth::{create_admin_user, AuthConfig};
use ironwall_server::db::{NewSecurityEvent, NewTelemetrySnapshot, Repository};
use ironwall_server::keys::KeyManager;
use ironwall_server::rollout::RolloutService;
use ironwall_server::web::{build_web_router, WebState};
use ironwall_shared::models::KernelEventKind;
use tower::ServiceExt;

fn extract_cookie(res: &axum::http::Response<Body>) -> String {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").to_string())
        .collect::<Vec<_>>()
        .join("; ")
}

fn extract_csrf_from_html(html: &str) -> String {
    let marker = "name=\"_csrf\" value=\"";
    let start = html.find(marker).expect("csrf hidden input missing") + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    html[start..end].to_string()
}

async fn login_admin(app: &axum::Router) -> (String, String) {
    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/password")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=admin%40example.com&password=AdminPass%212026",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::SEE_OTHER);
    let cookie = extract_cookie(&login_res);

    let dash = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dash.status(), StatusCode::OK);
    let body = String::from_utf8(
        dash.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let csrf = extract_csrf_from_html(&body);
    (cookie, csrf)
}

async fn setup_authed_app() -> (WebState, axum::Router, String, String) {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();
    create_admin_user(&repo, "admin@example.com", "AdminPass!2026")
        .await
        .unwrap();
    let keys = Arc::new(KeyManager::from_signing_key(SigningKey::from_bytes(
        &[31u8; 32],
    )));
    let rollout = RolloutService::new(repo.clone(), Arc::clone(&keys));
    let state = WebState::new(repo, keys, rollout, AuthConfig::default_for_tests(), None);
    let app = build_web_router(state.clone());
    let (cookie, csrf) = login_admin(&app).await;
    (state, app, cookie, csrf)
}

#[tokio::test]
async fn dashboard_registers_node_shows_onetime_token_and_triggers_canary_rollout() {
    let (state, app, cookie, csrf) = setup_authed_app().await;

    // Register a new server
    let form = format!("_csrf={csrf}&name=web-01&hostname=web-01.internal");
    let reg_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/servers")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_res.status(), StatusCode::OK);
    let html = String::from_utf8(
        reg_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("agent_token = \"iw_"));
    assert!(html.contains("verifying_key_hex"));

    let servers = state.repo.list_servers().await.unwrap();
    assert_eq!(servers.len(), 1);
    let srv_id = servers[0].id;

    // Trigger canary rollout for web-01
    let canary_form = format!("_csrf={csrf}&server_id={srv_id}");
    let canary_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/rollout/canary")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(canary_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(canary_res.status(), StatusCode::SEE_OTHER);

    let updated = state.repo.get_server(srv_id).await.unwrap().unwrap();
    assert_eq!(updated.desired_revision, 1);

    // Dashboard renders server name and Pending status
    let dash_res = app
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let dash_html = String::from_utf8(
        dash_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(dash_html.contains("web-01"));
    assert!(dash_html.contains("Pending"));
}

#[tokio::test]
async fn set_management_validates_entries_and_preview_supports_diff_and_rollback() {
    let (state, app, cookie, csrf) = setup_authed_app().await;

    // Create a server
    let reg_form = format!("_csrf={csrf}&name=db-01&hostname=db-01.internal");
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/servers")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(reg_form))
                .unwrap(),
        )
        .await
        .unwrap();
    let srv_id = state.repo.list_servers().await.unwrap()[0].id;

    // Reject malicious input with 422 and clear error message
    let bad_entry = format!(
        "_csrf={csrf}&scope=global&set_name=staff&value=203.0.113.10%3B+flush+ruleset&action=include&label=Evil"
    );
    let bad_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sets/entries")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(bad_entry))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Add valid global IPv4 entry with owner label
    let good_entry = format!(
        "_csrf={csrf}&scope=global&set_name=staff&value=203.0.113.10&action=include&label=Admin+Budi"
    );
    let ok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sets/entries")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(good_entry))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_res.status(), StatusCode::SEE_OTHER);

    // Rollout rev 1
    state
        .rollout
        .rollout_to_servers(&[srv_id], 1_765_650_000)
        .await
        .unwrap();

    // Add second entry & rollout rev 2
    let second_entry = format!(
        "_csrf={csrf}&scope=server&scope_id={srv_id}&set_name=internal_tcp_ports&value=5432&action=include&label=Postgres"
    );
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sets/entries")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(second_entry))
                .unwrap(),
        )
        .await
        .unwrap();
    state
        .rollout
        .rollout_to_servers(&[srv_id], 1_765_650_100)
        .await
        .unwrap();

    // Preview page shows rendered nftables.conf & revision history
    let preview_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/servers/{srv_id}/preview"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preview_res.status(), StatusCode::OK);
    let preview_html = String::from_utf8(
        preview_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(preview_html.contains("table inet filter"));
    assert!(preview_html.contains("5432"));

    // Rollback to rev 1 -> creates monotonic rev 3 & audit log
    let rb_form = format!("_csrf={csrf}&target_revision=1");
    let rb_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/servers/{srv_id}/rollback"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(rb_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rb_res.status(), StatusCode::SEE_OTHER);

    let srv_after = state.repo.get_server(srv_id).await.unwrap().unwrap();
    assert_eq!(srv_after.desired_revision, 3);
    let logs = state.repo.list_audit_logs(20).await.unwrap();
    assert!(logs.iter().any(|l| l.action == "rollback_revision"));
}

#[tokio::test]
async fn runtime_unban_creates_delta_and_one_click_promote_adds_internal_client() {
    let (state, app, cookie, csrf) = setup_authed_app().await;

    let reg_form = format!("_csrf={csrf}&name=app-01&hostname=app-01.internal");
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/servers")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(reg_form))
                .unwrap(),
        )
        .await
        .unwrap();
    let srv_id = state.repo.list_servers().await.unwrap()[0].id;

    state
        .repo
        .insert_telemetry_snapshot(NewTelemetrySnapshot {
            server_id: srv_id,
            active_revision: 1,
            banned_ips_json: "[\"192.0.2.88\"]".to_string(),
            banned_ipv6_json: "[]".to_string(),
            knock_allowed_ips_json: "[]".to_string(),
            knock_allowed_ipv6_json: "[]".to_string(),
            reported_at: 1_765_650_200,
        })
        .await
        .unwrap();

    state
        .repo
        .insert_security_event(NewSecurityEvent {
            server_id: srv_id,
            kind: KernelEventKind::InternalDeny,
            source_ip: "10.10.5.12".to_string(),
            dest_port: Some(5432),
            observed_at: 1_765_650_205,
            raw_line: Some("nft-internal-deny: SRC=10.10.5.12 DPT=5432".to_string()),
        })
        .await
        .unwrap();

    // Runtime page renders banned IP & internal-deny event
    let rt_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/servers/{srv_id}/runtime"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rt_res.status(), StatusCode::OK);
    let rt_html = String::from_utf8(
        rt_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(rt_html.contains("192.0.2.88"));
    assert!(rt_html.contains("10.10.5.12"));

    // Unban 192.0.2.88 -> stages SetDelta revision removing IP from banned_ips
    let unban_form = format!("_csrf={csrf}&set_name=banned_ips&ip=192.0.2.88");
    let unban_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/servers/{srv_id}/runtime/unban"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(unban_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unban_res.status(), StatusCode::SEE_OTHER);
    let latest_after_unban = state
        .repo
        .latest_config_revision(srv_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest_after_unban.apply_mode, "set_delta");
    assert!(latest_after_unban.deltas_json.contains("192.0.2.88"));

    // 1-click Promote 10.10.5.12 from nft-internal-deny -> adds to server internal_client + increments revision + audit log
    let promote_form = format!("_csrf={csrf}&ip=10.10.5.12&label=Promoted+App");
    let promote_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/servers/{srv_id}/runtime/promote"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(promote_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(promote_res.status(), StatusCode::SEE_OTHER);

    let entries = state
        .repo
        .list_set_entries_for_server(srv_id)
        .await
        .unwrap();
    assert!(entries
        .iter()
        .any(|e| e.set_name == "internal_client" && e.value == "10.10.5.12"));
    let srv_after = state.repo.get_server(srv_id).await.unwrap().unwrap();
    assert!(srv_after.desired_revision >= 2);
    let logs = state.repo.list_audit_logs(20).await.unwrap();
    assert!(logs.iter().any(|l| l.action == "promote_internal_client"));
}
