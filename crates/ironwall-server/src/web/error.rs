use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use tracing::error;

use crate::auth::AuthError;
use crate::db::DbError;

/// Unified HTTP error type for Ironwall Web UI handlers.
#[derive(Debug)]
pub enum WebError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    Unprocessable(String),
    TooManyRequests(String),
    Internal(String),
    Redirect(String),
}

impl From<DbError> for WebError {
    fn from(err: DbError) -> Self {
        error!(error = %err, "database error in web handler");
        Self::Internal("database error".to_string())
    }
}

impl From<AuthError> for WebError {
    fn from(err: AuthError) -> Self {
        error!(error = %err, "auth error in web handler");
        Self::Internal("authentication error".to_string())
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg).into_response(),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, msg).into_response(),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, msg).into_response(),
            Self::Unprocessable(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg).into_response(),
            Self::TooManyRequests(msg) => (StatusCode::TOO_MANY_REQUESTS, msg).into_response(),
            Self::Internal(msg) => {
                error!(message = %msg, "internal server error in web handler");
                (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response()
            }
            Self::Redirect(target) => Redirect::to(&target).into_response(),
        }
    }
}
