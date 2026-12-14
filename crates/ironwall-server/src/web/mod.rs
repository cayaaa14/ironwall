pub(crate) mod auth;
mod error;
pub(crate) mod rate_limit;
mod runtime;
mod servers;
mod sets;
pub(crate) mod templates;

use std::sync::Arc;

use axum::routing::{get, post};
use axum::Router;
use tower_sessions::cookie::SameSite;
use tower_sessions::SessionManagerLayer;

use crate::auth::{AuthConfig, OidcProvider};
use crate::db::Repository;
use crate::keys::KeyManager;
use crate::rollout::RolloutService;
use crate::session_store::SqliteSessionStore;

pub use error::WebError;

use rate_limit::LoginRateLimiter;

/// Shared application state for the Ironwall Admin Web UI and Admin JSON API.
#[derive(Clone)]
pub struct WebState {
    pub repo: Repository,
    pub keys: Arc<KeyManager>,
    pub rollout: RolloutService,
    pub auth_config: AuthConfig,
    pub oidc: Option<Arc<dyn OidcProvider>>,
    login_limiter: Arc<LoginRateLimiter>,
}

impl WebState {
    pub fn new(
        repo: Repository,
        keys: Arc<KeyManager>,
        rollout: RolloutService,
        auth_config: AuthConfig,
        oidc: Option<Arc<dyn OidcProvider>>,
    ) -> Self {
        Self {
            repo,
            keys,
            rollout,
            auth_config,
            oidc,
            login_limiter: Arc::new(LoginRateLimiter::default()),
        }
    }

    pub(crate) fn check_login_rate_limit(&self, key: &str) -> bool {
        self.login_limiter.check_and_record(key)
    }
}

/// Builds the Axum router for the Admin Web UI, Hybrid Auth endpoints, and Admin JSON API (`/api/v1/admin/*`).
pub fn build_web_router(state: WebState) -> Router {
    let store = SqliteSessionStore::new(state.repo.pool().clone());
    let session_layer = SessionManagerLayer::new(store)
        .with_http_only(true)
        .with_same_site(SameSite::Lax)
        .with_secure(state.auth_config.cookie_secure);

    Router::new()
        .route("/healthz", get(servers::healthz))
        .route("/login", get(auth::login_page))
        .route("/auth/google/start", get(auth::oidc_start))
        .route("/auth/google/callback", get(auth::oidc_callback))
        .route("/auth/password", post(auth::password_login))
        .route("/logout", post(auth::logout))
        .route("/", get(servers::dashboard_page))
        .route("/servers", post(servers::register_server))
        .route(
            "/servers/{id}/rotate-token",
            post(servers::rotate_server_token),
        )
        .route("/rollout/canary", post(servers::rollout_canary))
        .route("/rollout/deploy-all", post(servers::rollout_deploy_all))
        .route("/sets", get(sets::sets_page))
        .route("/sets/entries", post(sets::create_set_entry))
        .route("/sets/entries/{id}/delete", post(sets::delete_set_entry))
        .route("/servers/{id}/preview", get(sets::preview_page))
        .route("/servers/{id}/rollback", post(sets::rollback_server))
        .route("/servers/{id}/runtime", get(runtime::runtime_page))
        .route("/servers/{id}/runtime/unban", post(runtime::runtime_unban))
        .route(
            "/servers/{id}/runtime/promote",
            post(runtime::runtime_promote),
        )
        .merge(crate::admin_api::routes())
        .with_state(state)
        .layer(session_layer)
}
