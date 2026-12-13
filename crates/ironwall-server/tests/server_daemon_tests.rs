#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use ironwall_server::app::{build_combined_router, ServerConfig};
use ironwall_server::auth::AuthConfig;
use ironwall_server::db::Repository;
use ironwall_server::keys::KeyManager;
use ironwall_server::rollout::RolloutService;
use tower::ServiceExt;

#[test]
fn server_config_parses_defaults_and_custom_environment_variables() {
    let empty: HashMap<String, String> = HashMap::new();
    let defaults = ServerConfig::from_env_map(&empty).unwrap();
    assert_eq!(defaults.bind_addr.to_string(), "127.0.0.1:8080");
    assert!(defaults.auth.password_auth_enabled);
    assert!(defaults.google_oidc.is_none());

    let mut env = HashMap::new();
    env.insert(
        "IRONWALL_BIND_ADDR".to_string(),
        "127.0.0.1:9090".to_string(),
    );
    env.insert(
        "IRONWALL_DATABASE_URL".to_string(),
        "sqlite:///tmp/test-ironwall.db".to_string(),
    );
    env.insert(
        "IRONWALL_KEY_PATH".to_string(),
        "/tmp/ironwall-signing.key".to_string(),
    );
    env.insert(
        "IRONWALL_ALLOWED_ADMIN_EMAILS".to_string(),
        "a@example.com, b@example.com".to_string(),
    );
    env.insert(
        "IRONWALL_ALLOWED_HOSTED_DOMAINS".to_string(),
        "example.com".to_string(),
    );
    env.insert(
        "IRONWALL_PASSWORD_AUTH_ENABLED".to_string(),
        "false".to_string(),
    );
    env.insert("IRONWALL_COOKIE_SECURE".to_string(), "true".to_string());
    env.insert("GOOGLE_CLIENT_ID".to_string(), "cid-123".to_string());
    env.insert("GOOGLE_CLIENT_SECRET".to_string(), "csec-456".to_string());
    env.insert(
        "GOOGLE_REDIRECT_URI".to_string(),
        "https://fw.example.com/auth/google/callback".to_string(),
    );

    let cfg = ServerConfig::from_env_map(&env).unwrap();
    assert_eq!(cfg.bind_addr.to_string(), "127.0.0.1:9090");
    assert_eq!(cfg.database_url, "sqlite:///tmp/test-ironwall.db");
    assert_eq!(cfg.key_path.to_str().unwrap(), "/tmp/ironwall-signing.key");
    assert_eq!(
        cfg.auth.allowed_admin_emails,
        vec!["a@example.com".to_string(), "b@example.com".to_string()]
    );
    assert_eq!(
        cfg.auth.allowed_hosted_domains,
        vec!["example.com".to_string()]
    );
    assert!(!cfg.auth.password_auth_enabled);
    assert!(cfg.auth.cookie_secure);
    let oidc = cfg
        .google_oidc
        .expect("google oidc config should be present");
    assert_eq!(oidc.client_id, "cid-123");
    assert_eq!(oidc.client_secret, "csec-456");
    assert_eq!(
        oidc.redirect_uri,
        "https://fw.example.com/auth/google/callback"
    );
}

#[tokio::test]
async fn combined_router_serves_both_web_ui_and_agent_api() {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();
    let keys = Arc::new(KeyManager::from_signing_key(SigningKey::from_bytes(
        &[42u8; 32],
    )));
    let rollout = RolloutService::new(repo.clone(), Arc::clone(&keys));
    let app = build_combined_router(repo, keys, rollout, AuthConfig::default_for_tests(), None);

    // Web UI route works
    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);

    // Agent API route works (returns 401 without Bearer token)
    let api_res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/manifest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_res.status(), StatusCode::UNAUTHORIZED);
}
