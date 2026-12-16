mod audit;
mod auth;
mod servers;
mod sets;
mod users;

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::json;
use tower_sessions::Session;
use tracing::error;

use crate::auth::{constant_time_eq, generate_random_hex};
use crate::db::DbError;
use crate::web::WebState;

pub(crate) const SESSION_ADMIN_EMAIL: &str = "admin_email";
pub(crate) const SESSION_CSRF_TOKEN: &str = "csrf_token";
pub(crate) const CSRF_HEADER: &str = "x-csrf-token";

/// JSON error response type for `/api/v1/admin/*` endpoints.
#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    Unprocessable(String),
    TooManyRequests(String),
    Internal(String),
}

impl From<DbError> for ApiError {
    fn from(err: DbError) -> Self {
        error!(error = %err, "database error in admin json api");
        Self::Internal("database error".to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, msg),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, msg),
            Self::Conflict(msg) => (StatusCode::CONFLICT, msg),
            Self::Unprocessable(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg),
            Self::TooManyRequests(msg) => (StatusCode::TOO_MANY_REQUESTS, msg),
            Self::Internal(msg) => {
                error!(message = %msg, "internal error in admin json api");
                (StatusCode::INTERNAL_SERVER_ERROR, msg)
            }
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}

pub(super) async fn is_admin_email_authorized(
    state: &WebState,
    email: &str,
) -> Result<bool, ApiError> {
    if state.repo.get_admin_user_by_email(email).await?.is_some() {
        return Ok(true);
    }
    Ok(state.auth_config.is_bootstrap_admin_email(email))
}

pub(super) async fn require_admin_json(
    state: &WebState,
    session: &Session,
) -> Result<String, ApiError> {
    let email = session
        .get::<String>(SESSION_ADMIN_EMAIL)
        .await
        .ok()
        .flatten()
        .filter(|addr| !addr.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("authentication required".to_string()))?;

    if !is_admin_email_authorized(state, &email).await? {
        return Err(ApiError::Unauthorized(
            "authentication required".to_string(),
        ));
    }

    Ok(email)
}

pub(super) async fn ensure_csrf_token_json(session: &Session) -> Result<String, ApiError> {
    if let Ok(Some(existing)) = session.get::<String>(SESSION_CSRF_TOKEN).await {
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let token = generate_random_hex(32)
        .map_err(|_| ApiError::Internal("csrf generation error".to_string()))?;
    session
        .insert(SESSION_CSRF_TOKEN, token.clone())
        .await
        .map_err(|_| ApiError::Internal("session error".to_string()))?;
    Ok(token)
}

pub(super) async fn verify_csrf_header(
    session: &Session,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let expected = session
        .get::<String>(SESSION_CSRF_TOKEN)
        .await
        .ok()
        .flatten();
    let provided = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok());
    match (expected, provided) {
        (Some(exp), Some(got)) if !exp.is_empty() && constant_time_eq(&exp, got) => Ok(()),
        _ => Err(ApiError::Forbidden(
            "invalid or missing X-CSRF-Token header".to_string(),
        )),
    }
}

/// Returns all `/api/v1/admin/*` routes bound to the shared `WebState` and session store.
pub fn routes() -> Router<WebState> {
    Router::new()
        .route("/api/v1/admin/me", get(auth::me))
        .route("/api/v1/admin/login", post(auth::login))
        .route("/api/v1/admin/logout", post(auth::logout))
        .route(
            "/api/v1/admin/servers",
            get(servers::list_servers).post(servers::register_server),
        )
        .route(
            "/api/v1/admin/servers/{id}",
            patch(servers::update_server_settings),
        )
        .route(
            "/api/v1/admin/servers/{id}/clone",
            post(servers::clone_server),
        )
        .route(
            "/api/v1/admin/servers/{id}/rotate-token",
            post(servers::rotate_server_token),
        )
        .route(
            "/api/v1/admin/servers/{id}/preview",
            get(servers::preview_server),
        )
        .route(
            "/api/v1/admin/servers/{id}/download",
            get(servers::download_server_config),
        )
        .route(
            "/api/v1/admin/servers/{id}/publish",
            post(servers::publish_server),
        )
        .route(
            "/api/v1/admin/servers/{id}/rollback",
            post(servers::rollback_server),
        )
        .route("/api/v1/admin/publish-all", post(servers::publish_all))
        .route(
            "/api/v1/admin/groups",
            get(servers::list_groups).post(servers::create_group),
        )
        .route("/api/v1/admin/groups/{id}", delete(servers::delete_group))
        .route("/api/v1/admin/set-catalog", get(sets::set_catalog))
        .route(
            "/api/v1/admin/sets",
            get(sets::list_sets).post(sets::create_set_entry),
        )
        .route("/api/v1/admin/sets/{id}", delete(sets::delete_set_entry))
        .route("/api/v1/admin/audit-logs", get(audit::list_audit_logs))
        .route(
            "/api/v1/admin/users",
            get(users::list_users).post(users::create_user),
        )
        .route(
            "/api/v1/admin/users/{id}",
            patch(users::update_user).delete(users::delete_user),
        )
}
