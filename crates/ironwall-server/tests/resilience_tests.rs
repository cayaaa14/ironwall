#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use ironwall_server::app::build_combined_router;
use ironwall_server::auth::{
    create_admin_user, AuthConfig, GoogleOidcConfig, GoogleOidcProvider, OidcProvider,
};
use ironwall_server::db::Repository;
use ironwall_server::rollout::RolloutService;
use ironwall_server::web::{build_web_router, WebState};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::Serialize;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

#[derive(Clone)]
struct RotatingOidcState {
    issuer: String,
    discovery_hits: Arc<AtomicUsize>,
    jwks_hits: Arc<AtomicUsize>,
    active_kid: Arc<RwLock<String>>,
    active_n: Arc<RwLock<String>>,
    active_e: Arc<RwLock<String>>,
    active_token: Arc<RwLock<String>>,
}

#[derive(Serialize)]
struct IdClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    email: String,
    email_verified: bool,
    nonce: String,
}

fn generate_rsa_and_token(issuer: &str, kid: &str) -> (String, String, String) {
    let (n_b64, e_b64, pem) = common::generate_rsa_jwk_and_pem();
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let claims = IdClaims {
        iss: issuer.to_string(),
        sub: "sub-1".to_string(),
        aud: "cid-cache".to_string(),
        exp,
        email: "ops@example.com".to_string(),
        email_verified: true,
        nonce: "n-1".to_string(),
    };
    let mut hdr = Header::new(Algorithm::RS256);
    hdr.kid = Some(kid.to_string());
    let enc = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    let tok = encode(&hdr, &claims, &enc).unwrap();
    (n_b64, e_b64, tok)
}

#[tokio::test]
async fn oidc_provider_caches_discovery_and_jwks_and_refreshes_on_new_kid() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");

    let (n1, e1, tok1) = generate_rsa_and_token(&issuer, "kid-1");
    let discovery_hits = Arc::new(AtomicUsize::new(0));
    let jwks_hits = Arc::new(AtomicUsize::new(0));

    let state = RotatingOidcState {
        issuer: issuer.clone(),
        discovery_hits: Arc::clone(&discovery_hits),
        jwks_hits: Arc::clone(&jwks_hits),
        active_kid: Arc::new(RwLock::new("kid-1".to_string())),
        active_n: Arc::new(RwLock::new(n1)),
        active_e: Arc::new(RwLock::new(e1)),
        active_token: Arc::new(RwLock::new(tok1)),
    };
    let state_for_rotate = state.clone();

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(s): State<RotatingOidcState>| async move {
                s.discovery_hits.fetch_add(1, Ordering::SeqCst);
                Json(json!({
                    "issuer": s.issuer,
                    "authorization_endpoint": format!("{}/auth", s.issuer),
                    "token_endpoint": format!("{}/token", s.issuer),
                    "jwks_uri": format!("{}/jwks", s.issuer),
                }))
            }),
        )
        .route(
            "/jwks",
            get(|State(s): State<RotatingOidcState>| async move {
                s.jwks_hits.fetch_add(1, Ordering::SeqCst);
                let kid = s.active_kid.read().unwrap().clone();
                let n = s.active_n.read().unwrap().clone();
                let e = s.active_e.read().unwrap().clone();
                Json(json!({
                    "keys": [{ "kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": n, "e": e }]
                }))
            }),
        )
        .route(
            "/token",
            post(|State(s): State<RotatingOidcState>| async move {
                let tok = s.active_token.read().unwrap().clone();
                Json(json!({ "access_token": "at", "token_type": "Bearer", "id_token": tok }))
            }),
        )
        .with_state(state);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let provider = GoogleOidcProvider::new(GoogleOidcConfig {
        client_id: "cid-cache".to_string(),
        client_secret: "csec".to_string(),
        redirect_uri: "https://fw.example.com/auth/google/callback".to_string(),
        issuer_url: issuer.clone(),
    })
    .unwrap();

    // First exchange -> populates cache (1 discovery, 1 jwks)
    let c1 = provider.exchange_code("code1", "v1").await.unwrap();
    assert_eq!(c1.email, "ops@example.com");
    assert_eq!(discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

    // Second exchange with same kid -> served from cache (still 1 discovery, 1 jwks)
    let c2 = provider.exchange_code("code2", "v2").await.unwrap();
    assert_eq!(c2.email, "ops@example.com");
    assert_eq!(discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

    // Rotate to kid-2 -> provider auto-refreshes JWKS and verifies new token!
    let (n2, e2, tok2) = generate_rsa_and_token(&issuer, "kid-2");
    *state_for_rotate.active_kid.write().unwrap() = "kid-2".to_string();
    *state_for_rotate.active_n.write().unwrap() = n2;
    *state_for_rotate.active_e.write().unwrap() = e2;
    *state_for_rotate.active_token.write().unwrap() = tok2;

    let c3 = provider.exchange_code("code3", "v3").await.unwrap();
    assert_eq!(c3.email, "ops@example.com");
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn sqlite_session_persists_across_router_restarts() {
    let dir = tempdir().unwrap();
    let db_url = format!("sqlite://{}", dir.path().join("sessions.db").display());

    let repo1 = Repository::connect(&db_url).await.unwrap();
    repo1.run_migrations().await.unwrap();
    create_admin_user(&repo1, "admin@example.com", "Pass!12345")
        .await
        .unwrap();
    let rollout1 = RolloutService::new(repo1.clone());
    let app1 = build_web_router(WebState::new(
        repo1,
        rollout1,
        AuthConfig::default_for_tests(),
        None,
    ));

    let login_res = app1
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"email": "admin@example.com", "password": "Pass!12345"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let cookie = common::extract_cookie(&login_res);

    // Simulate full process restart: new Repository & new Router
    let repo2 = Repository::connect(&db_url).await.unwrap();
    let rollout2 = RolloutService::new(repo2.clone());
    let app2 = build_web_router(WebState::new(
        repo2,
        rollout2,
        AuthConfig::default_for_tests(),
        None,
    ));

    let servers_res = app2
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(servers_res.status(), StatusCode::OK);
}

#[tokio::test]
async fn login_rate_limiter_token_rotation_healthz_and_wal() {
    let dir = tempdir().unwrap();
    let db_url = format!("sqlite://{}", dir.path().join("resilience.db").display());

    let repo = Repository::connect(&db_url).await.unwrap();
    repo.run_migrations().await.unwrap();
    create_admin_user(&repo, "admin@example.com", "Pass!12345")
        .await
        .unwrap();

    // 1. Verify SQLite WAL mode is enabled on file DB
    let journal_mode: (String,) = sqlx::query_as("PRAGMA journal_mode;")
        .fetch_one(repo.pool())
        .await
        .unwrap();
    assert_eq!(journal_mode.0.to_ascii_lowercase(), "wal");

    let rollout = RolloutService::new(repo.clone());
    let app = build_combined_router(repo.clone(), rollout, AuthConfig::default_for_tests(), None);

    // 2. GET /healthz returns 200 OK
    let hz = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hz.status(), StatusCode::OK);

    // 3. Rate limit on /api/v1/admin/login per IP -> 429 after excessive failures
    let mut got_429 = false;
    for _ in 0..15 {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/login")
                    .header("x-forwarded-for", "198.51.100.99")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"email": "admin@example.com", "password": "wrong"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "expected 429 Too Many Requests for abusive IP");

    // Different IP can still login cleanly
    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header("x-forwarded-for", "203.0.113.10")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"email": "admin@example.com", "password": "Pass!12345"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let cookie = common::extract_cookie(&login_res);
    let login_json: Value =
        serde_json::from_slice(&login_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_string();

    // 4. Register server & rotate server_token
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
                    json!({"name": "edge-01", "hostname": "edge-01.internal"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json: Value =
        serde_json::from_slice(&reg.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let old_token = reg_json["server_token"].as_str().unwrap().to_string();
    let srv_id = reg_json["server_id"].as_i64().unwrap();

    let rot = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{srv_id}/rotate-token"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot.status(), StatusCode::OK);
    let rot_json: Value =
        serde_json::from_slice(&rot.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let new_token = rot_json["server_token"].as_str().unwrap().to_string();
    assert_ne!(old_token, new_token);

    // Old token must be rejected with 401
    let old_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/pull/nftables.conf")
                .header(header::AUTHORIZATION, format!("Bearer {old_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_res.status(), StatusCode::UNAUTHORIZED);

    // New token passes auth (404 because no revision published yet, NOT 401)
    let new_res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/pull/nftables.conf")
                .header(header::AUTHORIZATION, format!("Bearer {new_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_res.status(), StatusCode::NOT_FOUND);
}
