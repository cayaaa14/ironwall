use std::sync::Arc;

use axum::extract::{Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use ironwall_shared::models::{AgentConfirmRequest, AgentTelemetryReport};
use serde::{Deserialize, Serialize};

use crate::db::{NewSecurityEvent, NewTelemetrySnapshot, Repository, ServerRecord};
use crate::keys::{hash_agent_token, KeyManager};
use crate::rollout::{RolloutError, RolloutService};

/// Shared application state injected into Axum routes.
#[derive(Debug, Clone)]
pub struct AppState {
    pub repo: Repository,
    pub keys: Arc<KeyManager>,
    pub rollout: RolloutService,
}

impl AppState {
    pub fn new(repo: Repository, keys: Arc<KeyManager>, rollout: RolloutService) -> Self {
        Self {
            repo,
            keys,
            rollout,
        }
    }
}

/// Authenticated server identity attached by the Bearer token middleware.
#[derive(Debug, Clone)]
struct AuthenticatedServer(ServerRecord);

#[derive(Debug, Deserialize)]
struct ManifestQuery {
    active_sha256: Option<String>,
}

#[derive(Debug, Serialize)]
struct ConfirmResponse {
    status: String,
}

#[derive(Debug, Serialize)]
struct TelemetryResponse {
    stored_events: usize,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorBody {
            error: message.into(),
        }),
    )
        .into_response()
}

fn map_rollout_error(err: RolloutError) -> Response {
    match err {
        RolloutError::ServerNotFound(_) | RolloutError::RevisionNotFound(_) => {
            json_error(StatusCode::NOT_FOUND, err.to_string())
        }
        other => json_error(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    }
}

async fn agent_auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let auth_header = match req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => v,
        None => return json_error(StatusCode::UNAUTHORIZED, "missing Authorization header"),
    };

    let raw_token = match auth_header.strip_prefix("Bearer ") {
        Some(t) if !t.trim().is_empty() => t.trim(),
        _ => return json_error(StatusCode::UNAUTHORIZED, "invalid Bearer token format"),
    };

    let token_hash = hash_agent_token(raw_token);
    let server = match state.repo.get_server_by_token_hash(&token_hash).await {
        Ok(Some(s)) => s,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, "invalid agent token"),
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    // Enforce cross-server isolation if the caller explicitly declares X-Server-Id.
    if let Some(claimed_header) = req.headers().get("X-Server-Id") {
        let claimed_str = match claimed_header.to_str() {
            Ok(s) => s.trim(),
            Err(_) => return json_error(StatusCode::BAD_REQUEST, "invalid X-Server-Id header"),
        };
        let claimed_id: i64 = match claimed_str.parse() {
            Ok(id) => id,
            Err(_) => return json_error(StatusCode::BAD_REQUEST, "X-Server-Id must be an integer"),
        };
        if claimed_id != server.id {
            return json_error(
                StatusCode::FORBIDDEN,
                "token does not belong to requested server",
            );
        }
    }

    req.extensions_mut().insert(AuthenticatedServer(server));
    next.run(req).await
}

async fn handle_manifest(
    State(state): State<AppState>,
    Extension(AuthenticatedServer(server)): Extension<AuthenticatedServer>,
    Query(query): Query<ManifestQuery>,
) -> Response {
    match state
        .rollout
        .get_manifest(server.id, query.active_sha256.as_deref())
        .await
    {
        Ok(manifest) => (StatusCode::OK, Json(manifest)).into_response(),
        Err(err) => map_rollout_error(err),
    }
}

async fn handle_bundle(
    State(state): State<AppState>,
    Extension(AuthenticatedServer(server)): Extension<AuthenticatedServer>,
) -> Response {
    match state.rollout.get_signed_bundle(server.id).await {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(err) => map_rollout_error(err),
    }
}

async fn handle_confirm(
    State(state): State<AppState>,
    Extension(AuthenticatedServer(server)): Extension<AuthenticatedServer>,
    Json(payload): Json<AgentConfirmRequest>,
) -> Response {
    match state.rollout.handle_confirm(server.id, &payload).await {
        Ok(status) => (
            StatusCode::OK,
            Json(ConfirmResponse {
                status: status.as_str().to_string(),
            }),
        )
            .into_response(),
        Err(err) => map_rollout_error(err),
    }
}

async fn handle_telemetry(
    State(state): State<AppState>,
    Extension(AuthenticatedServer(server)): Extension<AuthenticatedServer>,
    Json(report): Json<AgentTelemetryReport>,
) -> Response {
    let banned_ips_json = match serde_json::to_string(&report.banned_ips) {
        Ok(v) => v,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let banned_ipv6_json = match serde_json::to_string(&report.banned_ipv6) {
        Ok(v) => v,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let knock_allowed_ips_json = match serde_json::to_string(&report.knock_allowed_ips) {
        Ok(v) => v,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let knock_allowed_ipv6_json = match serde_json::to_string(&report.knock_allowed_ipv6) {
        Ok(v) => v,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };

    if let Err(err) = state
        .repo
        .insert_telemetry_snapshot(NewTelemetrySnapshot {
            server_id: server.id,
            active_revision: report.active_revision,
            banned_ips_json,
            banned_ipv6_json,
            knock_allowed_ips_json,
            knock_allowed_ipv6_json,
            reported_at: report.reported_at,
        })
        .await
    {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }

    let mut stored_events = 0usize;
    for evt in report.kernel_events {
        if let Err(err) = state
            .repo
            .insert_security_event(NewSecurityEvent {
                server_id: server.id,
                kind: evt.kind,
                source_ip: evt.source_ip,
                dest_port: evt.dest_port,
                observed_at: evt.observed_at,
                raw_line: evt.raw_line,
            })
            .await
        {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
        }
        stored_events += 1;
    }

    let _ = state.repo.touch_server_last_seen(server.id).await;

    (StatusCode::OK, Json(TelemetryResponse { stored_events })).into_response()
}

/// Builds the Axum router for the Ironwall Control Plane Agent API.
pub fn build_router(state: AppState) -> Router {
    let agent_routes = Router::new()
        .route("/manifest", get(handle_manifest))
        .route("/bundle", get(handle_bundle))
        .route("/confirm", post(handle_confirm))
        .route("/telemetry", post(handle_telemetry))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            agent_auth_middleware,
        ));

    Router::new()
        .nest("/api/v1/agent", agent_routes)
        .with_state(state)
}
