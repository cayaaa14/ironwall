#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use ironwall_server::app::build_combined_router;
use ironwall_server::auth::{
    create_admin_user, create_sso_admin_user, verify_password, AuthConfig, AuthError,
    OidcAuthRequest, OidcProvider, OidcUserClaims,
};
use ironwall_server::db::Repository;
use ironwall_server::rollout::RolloutService;
use ironwall_server::web::{build_web_router, WebState};
use serde_json::json;
use tower::ServiceExt;

#[derive(Clone)]
struct MockOidcProvider {
    expected_state: String,
    expected_nonce: String,
    claims: OidcUserClaims,
}

#[async_trait]
impl OidcProvider for MockOidcProvider {
    fn start_login(&self) -> Result<OidcAuthRequest, AuthError> {
        Ok(OidcAuthRequest {
            auth_url: format!(
                "https://accounts.google.test/o/oauth2/v2/auth?state={}",
                self.expected_state
            ),
            state: self.expected_state.clone(),
            nonce: self.expected_nonce.clone(),
            pkce_verifier: "mock-pkce-verifier".to_string(),
        })
    }

    async fn exchange_code(
        &self,
        _code: &str,
        pkce_verifier: &str,
    ) -> Result<OidcUserClaims, AuthError> {
        if pkce_verifier != "mock-pkce-verifier" {
            return Err(AuthError::OidcExchange("pkce mismatch".to_string()));
        }
        Ok(self.claims.clone())
    }
}

async fn setup_web_state(auth_config: AuthConfig, oidc: Option<Arc<dyn OidcProvider>>) -> WebState {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();
    let rollout = RolloutService::new(repo.clone());
    WebState::new(repo, rollout, auth_config, oidc)
}

#[tokio::test]
async fn google_oidc_allows_verified_allowlisted_user_and_rejects_unverified_or_disallowed() {
    // 1. Valid email in allowlist with matching state & nonce
    let oidc_ok = Arc::new(MockOidcProvider {
        expected_state: "state-ok-1".to_string(),
        expected_nonce: "nonce-ok-1".to_string(),
        claims: OidcUserClaims {
            email: "ops@example.com".to_string(),
            email_verified: true,
            hosted_domain: Some("example.com".to_string()),
            nonce: "nonce-ok-1".to_string(),
        },
    });
    let mut cfg = AuthConfig::default_for_tests();
    cfg.allowed_admin_emails = vec!["ops@example.com".to_string()];
    let state = setup_web_state(cfg, Some(oidc_ok)).await;
    let app = build_web_router(state.clone());

    let start_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_res.status(), StatusCode::SEE_OTHER);
    let cookie = common::extract_cookie(&start_res);

    // Invalid state -> 400
    let bad_state_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google/callback?code=abc&state=wrong-state")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_state_res.status(), StatusCode::BAD_REQUEST);

    // Valid callback -> 302 to /
    let cb_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google/callback?code=abc&state=state-ok-1")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(cb_res.headers().get(header::LOCATION).unwrap(), "/");
    let session_cookie = common::extract_cookie(&cb_res);
    let active_cookie = if session_cookie.is_empty() {
        cookie
    } else {
        session_cookie
    };

    // Authenticated GET /api/v1/admin/servers -> 200
    let servers_res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &active_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(servers_res.status(), StatusCode::OK);

    // 2. email_verified == false -> 403
    let oidc_unverified = Arc::new(MockOidcProvider {
        expected_state: "state-unv".to_string(),
        expected_nonce: "nonce-unv".to_string(),
        claims: OidcUserClaims {
            email: "ops@example.com".to_string(),
            email_verified: false,
            hosted_domain: Some("example.com".to_string()),
            nonce: "nonce-unv".to_string(),
        },
    });
    let mut cfg2 = AuthConfig::default_for_tests();
    cfg2.allowed_admin_emails = vec!["ops@example.com".to_string()];
    let app2 = build_web_router(setup_web_state(cfg2, Some(oidc_unverified)).await);
    let s2 = app2
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let c2 = common::extract_cookie(&s2);
    let cb2 = app2
        .oneshot(
            Request::builder()
                .uri("/auth/google/callback?code=abc&state=state-unv")
                .header(header::COOKIE, &c2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb2.status(), StatusCode::FORBIDDEN);

    // 3. Email outside allowlist -> 403
    let oidc_outside = Arc::new(MockOidcProvider {
        expected_state: "state-out".to_string(),
        expected_nonce: "nonce-out".to_string(),
        claims: OidcUserClaims {
            email: "stranger@other.org".to_string(),
            email_verified: true,
            hosted_domain: Some("other.org".to_string()),
            nonce: "nonce-out".to_string(),
        },
    });
    let mut cfg3 = AuthConfig::default_for_tests();
    cfg3.allowed_hosted_domains = vec!["example.com".to_string()];
    let app3 = build_web_router(setup_web_state(cfg3, Some(oidc_outside)).await);
    let s3 = app3
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let c3 = common::extract_cookie(&s3);
    let cb3 = app3
        .oneshot(
            Request::builder()
                .uri("/auth/google/callback?code=abc&state=state-out")
                .header(header::COOKIE, &c3)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb3.status(), StatusCode::FORBIDDEN);

    // 4. Nonce mismatch -> 400
    let oidc_bad_nonce = Arc::new(MockOidcProvider {
        expected_state: "state-bn".to_string(),
        expected_nonce: "expected-nonce".to_string(),
        claims: OidcUserClaims {
            email: "ops@example.com".to_string(),
            email_verified: true,
            hosted_domain: Some("example.com".to_string()),
            nonce: "tampered-nonce".to_string(),
        },
    });
    let mut cfg4 = AuthConfig::default_for_tests();
    cfg4.allowed_admin_emails = vec!["ops@example.com".to_string()];
    let app4 = build_web_router(setup_web_state(cfg4, Some(oidc_bad_nonce)).await);
    let s4 = app4
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let c4 = common::extract_cookie(&s4);
    let cb4 = app4
        .oneshot(
            Request::builder()
                .uri("/auth/google/callback?code=abc&state=state-bn")
                .header(header::COOKIE, &c4)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb4.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn argon2_password_login_audit_logs_disable_flag_and_csrf_protection() {
    let mut cfg = AuthConfig::default_for_tests();
    cfg.password_auth_enabled = true;
    let state = setup_web_state(cfg, None).await;
    create_admin_user(&state.repo, "admin@example.com", "SuperSecret!123")
        .await
        .unwrap();

    let app = build_web_router(state.clone());

    // Wrong password -> 401 + audit log
    let bad_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"email": "admin@example.com", "password": "wrong"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_res.status(), StatusCode::UNAUTHORIZED);

    // Correct password -> 200 + session cookie
    let ok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"email": "admin@example.com", "password": "SuperSecret!123"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_res.status(), StatusCode::OK);
    let cookie = common::extract_cookie(&ok_res);
    assert!(!cookie.is_empty());

    let logs = state.repo.list_audit_logs(10).await.unwrap();
    assert!(logs.iter().any(|l| l.action == "password_login"));
    assert!(logs.iter().any(|l| l.action == "password_login_failed"));

    // Authenticated POST mutation WITHOUT CSRF header -> 403
    let no_csrf_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"name": "web-01", "hostname": "web-01.internal"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_res.status(), StatusCode::FORBIDDEN);

    // Disabled password auth -> 403
    let mut cfg_disabled = AuthConfig::default_for_tests();
    cfg_disabled.password_auth_enabled = false;
    let state_disabled = setup_web_state(cfg_disabled, None).await;
    create_admin_user(&state_disabled.repo, "admin@example.com", "SuperSecret!123")
        .await
        .unwrap();
    let app_disabled = build_web_router(state_disabled);
    let dis_res = app_disabled
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"email": "admin@example.com", "password": "SuperSecret!123"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dis_res.status(), StatusCode::FORBIDDEN);
    let _ = dis_res.into_body().collect().await.unwrap();
}

#[tokio::test]
async fn sso_only_admin_allows_oidc_login_and_rejects_password_login() {
    assert!(!verify_password("", ""));
    assert!(!verify_password("anything", ""));

    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();
    let created = create_sso_admin_user(&repo, "sso-admin@example.com")
        .await
        .unwrap();
    assert!(created.password_hash.is_empty());

    let oidc = Arc::new(MockOidcProvider {
        expected_state: "state-sso-1".to_string(),
        expected_nonce: "nonce-sso-1".to_string(),
        claims: OidcUserClaims {
            email: "sso-admin@example.com".to_string(),
            email_verified: true,
            hosted_domain: Some("example.com".to_string()),
            nonce: "nonce-sso-1".to_string(),
        },
    });
    let rollout = RolloutService::new(repo.clone());
    let app = build_combined_router(repo, rollout, AuthConfig::default_for_tests(), Some(oidc));

    // 1. Password login must be rejected for SSO-only account (empty password or any password)
    for attempt in ["", "AdminPass!2026"] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-forwarded-for", "10.0.0.21")
                    .body(Body::from(
                        json!({
                            "email": "sso-admin@example.com",
                            "password": attempt
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    // 2. Google OIDC login succeeds even without IRONWALL_ALLOWED_ADMIN_EMAILS
    let start_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_res.status(), StatusCode::SEE_OTHER);
    let cookie = common::extract_cookie(&start_res);

    let cb_res = app
        .oneshot(
            Request::builder()
                .uri("/auth/google/callback?state=state-sso-1&code=code-ok")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_res.status(), StatusCode::SEE_OTHER);
}
