#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use ironwall_server::app::build_combined_router;
use ironwall_server::auth::{create_admin_user, AuthConfig};
use ironwall_server::db::Repository;
use ironwall_server::rollout::RolloutService;
use ironwall_shared::crypto::sha256_hex;
use serde_json::Value;
use tower::ServiceExt;

async fn setup_app_and_login() -> (axum::Router, Repository, String, String) {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();
    create_admin_user(&repo, "admin@example.com", "Sup3rS3cretPass!")
        .await
        .unwrap();

    let rollout = RolloutService::new(repo.clone());
    let auth_cfg = AuthConfig {
        allowed_admin_emails: vec![],
        allowed_hosted_domains: vec![],
        password_auth_enabled: true,
        cookie_secure: false,
    };
    let app = build_combined_router(repo.clone(), rollout, auth_cfg, None);

    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"email":"admin@example.com","password":"Sup3rS3cretPass!"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let cookie = common::extract_cookie(&login_res);
    let body_bytes = login_res.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body_bytes).unwrap();
    let csrf = json["csrf_token"].as_str().unwrap().to_string();

    (app, repo, cookie, csrf)
}

#[tokio::test]
async fn pull_endpoint_requires_valid_bearer_token() {
    let (app, _repo, _cookie, _csrf) = setup_app_and_login().await;

    let res_no_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/pull/nftables.conf")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_no_auth.status(), StatusCode::UNAUTHORIZED);

    let res_bad_auth = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/pull/nftables.conf")
                .header(header::AUTHORIZATION, "Bearer iw_invalid_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_bad_auth.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn publish_pull_and_download_workflow() {
    let (app, _repo, cookie, csrf) = setup_app_and_login().await;

    // Register server
    let reg_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"name":"edge-01","hostname":"edge-01.example.com"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_res.status(), StatusCode::CREATED);
    let reg_bytes = reg_res.into_body().collect().await.unwrap().to_bytes();
    let reg_json: Value = serde_json::from_slice(&reg_bytes).unwrap();
    let server_id = reg_json["server_id"].as_i64().unwrap();
    let server_token = reg_json["server_token"]
        .as_str()
        .expect("server_token must be returned")
        .to_string();
    assert!(reg_json["pull_command"]
        .as_str()
        .expect("pull_command must be returned")
        .contains("/api/v1/pull/nftables.conf"));

    // Pull before any revision is published -> 404 Not Found
    let pre_pull = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/pull/nftables.conf")
                .header(header::AUTHORIZATION, format!("Bearer {server_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pre_pull.status(), StatusCode::NOT_FOUND);

    // Publish revision for server
    let pub_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/servers/{server_id}/publish"))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_res.status(), StatusCode::OK);

    // Pull published nftables.conf with Bearer token -> 200 OK
    let pull_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/pull/nftables.conf")
                .header(header::AUTHORIZATION, format!("Bearer {server_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pull_res.status(), StatusCode::OK);
    let rev_hdr = pull_res
        .headers()
        .get("x-ironwall-revision")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let sha_hdr = pull_res
        .headers()
        .get("x-ironwall-sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let pull_body = pull_res.into_body().collect().await.unwrap().to_bytes();
    let conf_text = std::str::from_utf8(&pull_body).unwrap();
    assert_eq!(rev_hdr, "1");
    assert_eq!(sha_hdr, sha256_hex(&pull_body));
    assert!(conf_text.contains("table inet filter"));

    // Admin download endpoint -> 200 OK with Content-Disposition attachment
    let dl_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/admin/servers/{server_id}/download"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_res.status(), StatusCode::OK);
    let disp = dl_res
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(disp, "attachment; filename=\"edge-01-nftables.conf\"");
    let dl_body = dl_res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(dl_body, pull_body);

    // Publish all endpoint
    let pub_all_res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/publish-all")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_all_res.status(), StatusCode::OK);
    let pub_all_bytes = pub_all_res.into_body().collect().await.unwrap().to_bytes();
    let pub_all_json: Value = serde_json::from_slice(&pub_all_bytes).unwrap();
    assert_eq!(pub_all_json["server_count"], 1);
}
