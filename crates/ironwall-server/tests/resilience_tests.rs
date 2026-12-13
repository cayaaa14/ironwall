use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use ironwall_server::app::build_combined_router;
use ironwall_server::auth::{
    create_admin_user, AuthConfig, GoogleOidcConfig, GoogleOidcProvider, OidcProvider,
};
use ironwall_server::db::{NewSecurityEvent, NewTelemetrySnapshot, Repository};
use ironwall_server::keys::KeyManager;
use ironwall_server::rollout::RolloutService;
use ironwall_server::web::{build_web_router, WebState};
use ironwall_shared::models::KernelEventKind;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::Serialize;
use serde_json::json;
use tempfile::tempdir;
use tokio::net::TcpListener;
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

fn extract_agent_token(html: &str) -> String {
    let marker = "agent_token = \"";
    let start = html.find(marker).expect("agent_token missing") + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    html[start..end].to_string()
}

mod rand_core_compat {
    use rsa::rand_core::{CryptoRng, Error, RngCore};
    pub struct OsRng;
    impl RngCore for OsRng {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            getrandom::getrandom(dest).expect("getrandom");
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            getrandom::getrandom(dest)
                .map_err(|_| Error::from(core::num::NonZeroU32::new(1).unwrap()))
        }
    }
    impl CryptoRng for OsRng {}
}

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
    let mut rng = rand_core_compat::OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let n_b64 = URL_SAFE_NO_PAD.encode(priv_key.n().to_bytes_be());
    let e_b64 = URL_SAFE_NO_PAD.encode(priv_key.e().to_bytes_be());
    let pem = priv_key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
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
    let keys1 = Arc::new(KeyManager::from_signing_key(SigningKey::from_bytes(
        &[55u8; 32],
    )));
    let rollout1 = RolloutService::new(repo1.clone(), Arc::clone(&keys1));
    let app1 = build_web_router(WebState::new(
        repo1,
        keys1,
        rollout1,
        AuthConfig::default_for_tests(),
        None,
    ));

    let login_res = app1
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/password")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=admin%40example.com&password=Pass%2112345",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::SEE_OTHER);
    let cookie = extract_cookie(&login_res);

    // Simulate full process restart: new Repository & new Router
    let repo2 = Repository::connect(&db_url).await.unwrap();
    let keys2 = Arc::new(KeyManager::from_signing_key(SigningKey::from_bytes(
        &[55u8; 32],
    )));
    let rollout2 = RolloutService::new(repo2.clone(), Arc::clone(&keys2));
    let app2 = build_web_router(WebState::new(
        repo2,
        keys2,
        rollout2,
        AuthConfig::default_for_tests(),
        None,
    ));

    let dash = app2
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
}

#[tokio::test]
async fn login_rate_limiter_token_rotation_healthz_wal_and_pruning() {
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

    let keys = Arc::new(KeyManager::from_signing_key(SigningKey::from_bytes(
        &[66u8; 32],
    )));
    let rollout = RolloutService::new(repo.clone(), Arc::clone(&keys));
    let app = build_combined_router(
        repo.clone(),
        keys,
        rollout,
        AuthConfig::default_for_tests(),
        None,
    );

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

    // 3. Rate limit on /auth/password per IP -> 429 after excessive failures
    let mut got_429 = false;
    for _ in 0..15 {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/password")
                    .header("x-forwarded-for", "198.51.100.99")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("email=admin%40example.com&password=wrong"))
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
                .uri("/auth/password")
                .header("x-forwarded-for", "203.0.113.10")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=admin%40example.com&password=Pass%2112345",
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
    let dash_html = String::from_utf8(
        dash.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let csrf = extract_csrf_from_html(&dash_html);

    // 4. Register server & rotate agent_token
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/servers")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "_csrf={csrf}&name=edge-01&hostname=edge-01.internal"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let reg_html =
        String::from_utf8(reg.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let old_token = extract_agent_token(&reg_html);
    let srv_id = repo.list_servers().await.unwrap()[0].id;

    let rot = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/servers/{srv_id}/rotate-token"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot.status(), StatusCode::OK);
    let rot_html =
        String::from_utf8(rot.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let new_token = extract_agent_token(&rot_html);
    assert_ne!(old_token, new_token);

    // Old token must be rejected with 401
    let old_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest")
                .header(header::AUTHORIZATION, format!("Bearer {old_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_res.status(), StatusCode::UNAUTHORIZED);

    // New token passes auth (404 because no revision staged yet, NOT 401)
    let new_res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest")
                .header(header::AUTHORIZATION, format!("Bearer {new_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_res.status(), StatusCode::NOT_FOUND);

    // 5. Pruning old telemetry_snapshots & security_events
    let now = 1_765_700_000i64;
    let old_ts = now - (40 * 86_400);
    let recent_ts = now - (2 * 86_400);

    for ts in [old_ts, recent_ts] {
        repo.insert_telemetry_snapshot(NewTelemetrySnapshot {
            server_id: srv_id,
            active_revision: 1,
            banned_ips_json: "[]".to_string(),
            banned_ipv6_json: "[]".to_string(),
            knock_allowed_ips_json: "[]".to_string(),
            knock_allowed_ipv6_json: "[]".to_string(),
            reported_at: ts,
        })
        .await
        .unwrap();
        repo.insert_security_event(NewSecurityEvent {
            server_id: srv_id,
            kind: KernelEventKind::InternalDeny,
            source_ip: "10.0.0.5".to_string(),
            dest_port: Some(5432),
            observed_at: ts,
            raw_line: None,
        })
        .await
        .unwrap();
    }

    let (pruned_snaps, pruned_events) = repo.prune_telemetry_and_events(30, now).await.unwrap();
    assert_eq!(pruned_snaps, 1);
    assert_eq!(pruned_events, 1);
    assert_eq!(
        repo.list_security_events(srv_id, 10).await.unwrap().len(),
        1
    );
}
