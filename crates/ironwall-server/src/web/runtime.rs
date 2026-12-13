use std::str::FromStr;

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use ironwall_shared::models::{SetDelta, SetName};
use ironwall_shared::now_unix_secs;
use ironwall_shared::validation::validate_ip_or_cidr;
use tower_sessions::Session;

use crate::db::{NewAuditLog, NewSetEntry};

use super::auth::{ensure_csrf_token, require_admin, verify_csrf};
use super::templates::{
    render_template, PromoteForm, RuntimeTemplate, SecurityEventView, UnbanForm,
};
use super::{WebError, WebState};

pub(super) async fn runtime_page(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
) -> Result<Response, WebError> {
    require_admin(&session, &headers).await?;
    let csrf_token = ensure_csrf_token(&session).await?;

    let server = state
        .repo
        .get_server(server_id)
        .await?
        .ok_or_else(|| WebError::NotFound("server not found".to_string()))?;

    let snap = state
        .repo
        .latest_telemetry_snapshot(server_id)
        .await
        .ok()
        .flatten();

    let (banned_ips, banned_ipv6, knock_allowed_ips) = match snap {
        Some(s) => (
            serde_json::from_str::<Vec<String>>(&s.banned_ips_json).unwrap_or_default(),
            serde_json::from_str::<Vec<String>>(&s.banned_ipv6_json).unwrap_or_default(),
            serde_json::from_str::<Vec<String>>(&s.knock_allowed_ips_json).unwrap_or_default(),
        ),
        None => (Vec::new(), Vec::new(), Vec::new()),
    };

    let events = state
        .repo
        .list_security_events(server_id, 50)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|e| SecurityEventView {
            is_internal_deny: e.kind == "internal_deny",
            kind: e.kind,
            source_ip: e.source_ip,
            dest_port_display: e
                .dest_port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_string()),
        })
        .collect();

    let tpl = RuntimeTemplate {
        server_id: server.id,
        server_name: server.name,
        csrf_token,
        banned_ips,
        banned_ipv6,
        knock_allowed_ips,
        events,
    };
    render_template(StatusCode::OK, &tpl)
}

pub(super) async fn runtime_unban(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Form(form): Form<UnbanForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;

    let set_name = SetName::from_str(form.set_name.trim())
        .map_err(|_| WebError::Unprocessable("invalid set_name".to_string()))?;
    let parsed_ip = validate_ip_or_cidr(&form.ip)
        .map_err(|_| WebError::Unprocessable("invalid IP".to_string()))?;

    let delta = SetDelta {
        set_name,
        add: Vec::new(),
        remove: vec![parsed_ip.canonical.clone()],
    };
    state
        .rollout
        .stage_set_delta(server_id, vec![delta], now_unix_secs())
        .await
        .map_err(|_| WebError::Unprocessable("failed to stage unban delta".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "runtime_unban".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({
                "set_name": form.set_name,
                "ip": parsed_ip.canonical,
            })
            .to_string(),
        })
        .await;

    Ok(Redirect::to(&format!("/servers/{server_id}/runtime")).into_response())
}

pub(super) async fn runtime_promote(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Form(form): Form<PromoteForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;

    let parsed_ip = validate_ip_or_cidr(&form.ip)
        .map_err(|_| WebError::Unprocessable("invalid IP".to_string()))?;

    let label = form
        .label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some("Promoted from nft-internal-deny".to_string()));

    state
        .repo
        .create_set_entry(NewSetEntry {
            scope: "server".to_string(),
            scope_id: Some(server_id),
            set_name: "internal_client".to_string(),
            value: parsed_ip.canonical.clone(),
            action: "include".to_string(),
            label: label.clone(),
        })
        .await
        .map_err(|_| WebError::Unprocessable("failed to add internal_client entry".to_string()))?;

    state
        .rollout
        .rollout_to_servers(&[server_id], now_unix_secs())
        .await
        .map_err(|_| WebError::Unprocessable("failed to stage promoted revision".to_string()))?;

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

    Ok(Redirect::to(&format!("/servers/{server_id}/runtime")).into_response())
}
