pub(crate) mod auth;
mod error;
pub(crate) mod rate_limit;

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tower_sessions::cookie::SameSite;
use tower_sessions::SessionManagerLayer;

use crate::auth::{AuthConfig, OidcProvider};
use crate::db::Repository;
use crate::rollout::RolloutService;
use crate::session_store::SqliteSessionStore;

pub use error::WebError;

use rate_limit::LoginRateLimiter;

/// Shared application state for the Ironwall OIDC auth callbacks and Admin JSON API.
#[derive(Clone)]
pub struct WebState {
    pub repo: Repository,
    pub rollout: RolloutService,
    pub auth_config: AuthConfig,
    pub oidc: Option<Arc<dyn OidcProvider>>,
    pub public_url: Option<String>,
    login_limiter: Arc<LoginRateLimiter>,
}

impl WebState {
    pub fn new(
        repo: Repository,
        rollout: RolloutService,
        auth_config: AuthConfig,
        oidc: Option<Arc<dyn OidcProvider>>,
    ) -> Self {
        Self {
            repo,
            rollout,
            auth_config,
            oidc,
            public_url: None,
            login_limiter: Arc::new(LoginRateLimiter::default()),
        }
    }

    pub fn with_public_url(mut self, public_url: Option<String>) -> Self {
        self.public_url = public_url
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub(crate) fn check_login_rate_limit(&self, key: &str) -> bool {
        self.login_limiter.check_and_record(key)
    }
}

async fn healthz(State(state): State<WebState>) -> Response {
    match state.repo.health_check().await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "database": "ok",
                "version": env!("CARGO_PKG_VERSION"),
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "database": "error",
            })),
        )
            .into_response(),
    }
}

/// Builds the Axum router for `/healthz`, Google OIDC redirects, and Admin JSON API (`/api/v1/admin/*`).
pub fn build_web_router(state: WebState) -> Router {
    let store = SqliteSessionStore::new(state.repo.pool().clone());
    let session_layer = SessionManagerLayer::new(store)
        .with_http_only(true)
        .with_same_site(SameSite::Lax)
        .with_secure(state.auth_config.cookie_secure);

    Router::new()
        .route("/healthz", get(healthz))
        .route("/auth/google/start", get(auth::oidc_start))
        .route("/auth/google/callback", get(auth::oidc_callback))
        .merge(crate::admin_api::routes())
        .with_state(state)
        .layer(session_layer)
}
