use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::db::{Repository, ServerRecord};
use crate::keys::{hash_server_token, verify_server_token};

/// Shared state for the manual pull endpoint (`GET /api/v1/pull/nftables.conf`).
#[derive(Clone)]
pub struct PullState {
    pub repo: Repository,
}

impl PullState {
    pub fn new(repo: Repository) -> Self {
        Self { repo }
    }
}

/// Builds the Axum router for manual `nftables.conf` pulling.
pub fn build_pull_router(state: PullState) -> Router {
    Router::new()
        .route("/api/v1/pull/nftables.conf", get(pull_nftables_conf))
        .with_state(state)
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

async fn authenticate_server(
    repo: &Repository,
    headers: &HeaderMap,
) -> Result<ServerRecord, Response> {
    let Some(raw_token) = extract_bearer_token(headers) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid Authorization Bearer token" })),
        )
            .into_response());
    };

    let token_hash = hash_server_token(raw_token);
    let server = match repo.get_server_by_token_hash(&token_hash).await {
        Ok(Some(s)) if verify_server_token(raw_token, &s.agent_token_hash) => s,
        Ok(_) => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid server token" })),
            )
                .into_response());
        }
        Err(_) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "database error" })),
            )
                .into_response());
        }
    };

    Ok(server)
}

async fn pull_nftables_conf(State(state): State<PullState>, headers: HeaderMap) -> Response {
    let server = match authenticate_server(&state.repo, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let _ = state.repo.touch_server_last_seen(server.id).await;

    let rev = match state.repo.latest_config_revision(server.id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "no published revision available for this server" })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "database error" })),
            )
                .into_response();
        }
    };

    let Some(conf) = rev.nftables_conf else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "latest revision does not contain nftables.conf" })),
        )
            .into_response();
    };

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&rev.revision.to_string()) {
        resp_headers.insert(HeaderName::from_static("x-ironwall-revision"), val);
    }
    if let Ok(val) = HeaderValue::from_str(&rev.config_sha256) {
        resp_headers.insert(HeaderName::from_static("x-ironwall-sha256"), val);
    }

    (StatusCode::OK, resp_headers, conf).into_response()
}
