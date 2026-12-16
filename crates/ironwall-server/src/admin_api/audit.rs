use axum::extract::{Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use tower_sessions::Session;

use crate::web::WebState;

use super::{require_admin_json, ApiError};

#[derive(Deserialize)]
pub(super) struct AuditQuery {
    limit: Option<i64>,
}

#[derive(Serialize)]
pub(super) struct AuditLogItem {
    id: i64,
    actor: String,
    action: String,
    target_type: String,
    target_id: String,
    detail_json: String,
    created_at: i64,
}

#[derive(Serialize)]
pub(super) struct AuditLogsResponse {
    logs: Vec<AuditLogItem>,
}

pub(super) async fn list_audit_logs(
    State(state): State<WebState>,
    session: Session,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditLogsResponse>, ApiError> {
    require_admin_json(&state, &session).await?;
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let rows = state.repo.list_audit_logs(limit).await?;
    Ok(Json(AuditLogsResponse {
        logs: rows
            .into_iter()
            .map(|r| AuditLogItem {
                id: r.id,
                actor: r.actor,
                action: r.action,
                target_type: r.target_type,
                target_id: r.target_id,
                detail_json: r.detail_json,
                created_at: r.created_at,
            })
            .collect(),
    }))
}
