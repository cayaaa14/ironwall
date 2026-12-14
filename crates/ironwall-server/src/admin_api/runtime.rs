use std::str::FromStr;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use ironwall_shared::models::{SetDelta, SetName};
use ironwall_shared::now_unix_secs;
use ironwall_shared::validation::validate_ip_or_cidr;
use serde::{Deserialize, Serialize};
use tower_sessions::Session;

use crate::db::{NewAuditLog, NewSetEntry};
use crate::web::WebState;

use super::{require_admin_json, verify_csrf_header, ApiError};

#[derive(Serialize)]
pub(super) struct SecurityEventItem {
    id: i64,
    kind: String,
    source_ip: String,
    dest_port: Option<i64>,
    observed_at: i64,
    raw_line: Option<String>,
}

#[derive(Serialize)]
pub(super) struct RuntimeResponse {
    server_id: i64,
    server_name: String,
    banned_ips: Vec<String>,
    banned_ipv6: Vec<String>,
    knock_allowed_ips: Vec<String>,
    knock_allowed_ipv6: Vec<String>,
    security_events: Vec<SecurityEventItem>,
}

#[derive(Deserialize)]
pub(super) struct UnbanRequest {
    set_name: String,
    ip: String,
}

#[derive(Serialize)]
pub(super) struct UnbanResponse {
    server_id: i64,
    set_name: String,
    ip: String,
}

#[derive(Deserialize)]
pub(super) struct PromoteRequest {
    ip: String,
    label: Option<String>,
}

#[derive(Serialize)]
pub(super) struct PromoteResponse {
    server_id: i64,
    ip: String,
    label: String,
}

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

pub(super) async fn server_runtime(
    State(state): State<WebState>,
    session: Session,
    Path(server_id): Path<i64>,
) -> Result<Json<RuntimeResponse>, ApiError> {
    require_admin_json(&session).await?;
    let server = state
        .repo
        .get_server(server_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("server not found".to_string()))?;

    let snap = state.repo.latest_telemetry_snapshot(server_id).await?;
    let (banned_ips, banned_ipv6, knock_allowed_ips, knock_allowed_ipv6) = match snap {
        Some(s) => (
            serde_json::from_str::<Vec<String>>(&s.banned_ips_json).unwrap_or_default(),
            serde_json::from_str::<Vec<String>>(&s.banned_ipv6_json).unwrap_or_default(),
            serde_json::from_str::<Vec<String>>(&s.knock_allowed_ips_json).unwrap_or_default(),
            serde_json::from_str::<Vec<String>>(&s.knock_allowed_ipv6_json).unwrap_or_default(),
        ),
        None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
    };

    let security_events = state
        .repo
        .list_security_events(server_id, 100)
        .await?
        .into_iter()
        .map(|e| SecurityEventItem {
            id: e.id,
            kind: e.kind,
            source_ip: e.source_ip,
            dest_port: e.dest_port,
            observed_at: e.observed_at,
            raw_line: e.raw_line,
        })
        .collect();

    Ok(Json(RuntimeResponse {
        server_id: server.id,
        server_name: server.name,
        banned_ips,
        banned_ipv6,
        knock_allowed_ips,
        knock_allowed_ipv6,
        security_events,
    }))
}

pub(super) async fn runtime_unban(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Json(req): Json<UnbanRequest>,
) -> Result<Json<UnbanResponse>, ApiError> {
    let admin_email = require_admin_json(&session).await?;
    verify_csrf_header(&session, &headers).await?;

    let set_name = SetName::from_str(req.set_name.trim())
        .map_err(|_| ApiError::Unprocessable("invalid set_name".to_string()))?;
    let parsed_ip = validate_ip_or_cidr(&req.ip)
        .map_err(|_| ApiError::Unprocessable("invalid IP".to_string()))?;

    let delta = SetDelta {
        set_name,
        add: Vec::new(),
        remove: vec![parsed_ip.canonical.clone()],
    };
    state
        .rollout
        .stage_set_delta(server_id, vec![delta], now_unix_secs())
        .await
        .map_err(|_| ApiError::Unprocessable("failed to stage unban delta".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "runtime_unban".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({
                "set_name": req.set_name,
                "ip": parsed_ip.canonical,
            })
            .to_string(),
        })
        .await;

    Ok(Json(UnbanResponse {
        server_id,
        set_name: req.set_name,
        ip: parsed_ip.canonical,
    }))
}

pub(super) async fn runtime_promote(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Json(req): Json<PromoteRequest>,
) -> Result<Json<PromoteResponse>, ApiError> {
    let admin_email = require_admin_json(&session).await?;
    verify_csrf_header(&session, &headers).await?;

    let parsed_ip = validate_ip_or_cidr(&req.ip)
        .map_err(|_| ApiError::Unprocessable("invalid IP".to_string()))?;

    let label = req
        .label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Promoted from nft-internal-deny".to_string());

    state
        .repo
        .create_set_entry(NewSetEntry {
            scope: "server".to_string(),
            scope_id: Some(server_id),
            set_name: "internal_client".to_string(),
            value: parsed_ip.canonical.clone(),
            action: "include".to_string(),
            label: Some(label.clone()),
        })
        .await
        .map_err(|_| ApiError::Unprocessable("failed to add internal_client entry".to_string()))?;

    state
        .rollout
        .rollout_to_servers(&[server_id], now_unix_secs())
        .await
        .map_err(|_| ApiError::Unprocessable("failed to stage promoted revision".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "promote_internal_client".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({
                "ip": parsed_ip.canonical,
                "label": label,
            })
            .to_string(),
        })
        .await;

    Ok(Json(PromoteResponse {
        server_id,
        ip: parsed_ip.canonical,
        label,
    }))
}

pub(super) async fn list_audit_logs(
    State(state): State<WebState>,
    session: Session,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditLogsResponse>, ApiError> {
    require_admin_json(&session).await?;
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
