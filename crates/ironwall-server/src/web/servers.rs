use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use ironwall_shared::now_unix_secs;
use tower_sessions::Session;

use crate::auth::generate_random_hex;
use crate::db::{NewAuditLog, NewServer};
use crate::keys::hash_agent_token;

use super::auth::{ensure_csrf_token, require_admin, verify_csrf};
use super::templates::{
    render_template, status_label, CanaryRolloutForm, CsrfOnlyForm, DashboardServerRow,
    DashboardTemplate, NodeRegisteredTemplate, RegisterServerForm,
};
use super::{WebError, WebState};

pub(super) async fn healthz(State(state): State<WebState>) -> Response {
    match state.repo.health_check().await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"status": "ok"}))).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status": "error"})),
        )
            .into_response(),
    }
}

pub(super) async fn dashboard_page(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    let csrf_token = ensure_csrf_token(&session).await?;
    let servers = state.repo.list_servers().await?;

    let rows = servers
        .iter()
        .map(|s| DashboardServerRow {
            id: s.id,
            name: s.name.clone(),
            hostname: s.hostname.clone(),
            status_label: status_label(s),
            active_revision: s.active_revision,
            desired_revision: s.desired_revision,
        })
        .collect();

    let tpl = DashboardTemplate {
        admin_email,
        csrf_token,
        servers: rows,
    };
    render_template(StatusCode::OK, &tpl)
}

pub(super) async fn register_server(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<RegisterServerForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;

    let name = form.name.trim();
    let hostname = form.hostname.trim();
    if name.is_empty() || hostname.is_empty() {
        return Err(WebError::Unprocessable(
            "name and hostname are required".to_string(),
        ));
    }

    let token_suffix = generate_random_hex(24)
        .map_err(|_| WebError::Internal("token generation failed".to_string()))?;
    let raw_token = format!("iw_{token_suffix}");
    let token_hash = hash_agent_token(&raw_token);

    let created = state
        .repo
        .create_server(NewServer {
            name: name.to_string(),
            hostname: hostname.to_string(),
            agent_token_hash: token_hash,
            ssh_port: 22,
            ssh_knock_port: 54321,
            snmp_port: 161,
            enable_public_udp: false,
            enable_port_knock: true,
            enable_trap_ban: true,
        })
        .await
        .map_err(|_| WebError::Unprocessable("failed to create server".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "register_server".to_string(),
            target_type: "server".to_string(),
            target_id: created.id.to_string(),
            detail_json: serde_json::json!({
                "name": created.name,
                "hostname": created.hostname,
            })
            .to_string(),
        })
        .await;

    let tpl = NodeRegisteredTemplate {
        server_id: created.id,
        server_name: created.name,
        agent_token: raw_token,
        verifying_key_hex: state.keys.verifying_key_hex(),
    };
    render_template(StatusCode::OK, &tpl)
}

pub(super) async fn rotate_server_token(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;

    let server = state
        .repo
        .get_server(server_id)
        .await?
        .ok_or_else(|| WebError::NotFound("server not found".to_string()))?;

    let token_suffix = generate_random_hex(24)
        .map_err(|_| WebError::Internal("token generation failed".to_string()))?;
    let raw_token = format!("iw_{token_suffix}");
    let token_hash = hash_agent_token(&raw_token);

    let updated = state
        .repo
        .update_server_agent_token_hash(server_id, &token_hash)
        .await?;
    if !updated {
        return Err(WebError::NotFound("server not found".to_string()));
    }

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "rotate_agent_token".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({ "name": server.name }).to_string(),
        })
        .await;

    let tpl = NodeRegisteredTemplate {
        server_id: server.id,
        server_name: server.name,
        agent_token: raw_token,
        verifying_key_hex: state.keys.verifying_key_hex(),
    };
    render_template(StatusCode::OK, &tpl)
}

pub(super) async fn rollout_canary(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<CanaryRolloutForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;

    state
        .rollout
        .rollout_to_servers(&[form.server_id], now_unix_secs())
        .await
        .map_err(|_| WebError::Unprocessable("canary rollout failed".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "rollout_canary".to_string(),
            target_type: "server".to_string(),
            target_id: form.server_id.to_string(),
            detail_json: "{}".to_string(),
        })
        .await;

    Ok(Redirect::to("/").into_response())
}

pub(super) async fn rollout_deploy_all(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;

    let servers = state.repo.list_servers().await?;
    let ids: Vec<i64> = servers.iter().map(|s| s.id).collect();
    state
        .rollout
        .rollout_to_servers(&ids, now_unix_secs())
        .await
        .map_err(|_| WebError::Unprocessable("deploy all failed".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "rollout_deploy_all".to_string(),
            target_type: "fleet".to_string(),
            target_id: "all".to_string(),
            detail_json: serde_json::json!({ "server_count": ids.len() }).to_string(),
        })
        .await;

    Ok(Redirect::to("/").into_response())
}
