use std::str::FromStr;

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use ironwall_shared::now_unix_secs;
use tower_sessions::Session;

use crate::db::{NewAuditLog, NewSetEntry, Repository};
use crate::resolver::LogicalSet;

use super::auth::{ensure_csrf_token, require_admin, verify_csrf};
use super::templates::{
    render_template, CreateSetEntryForm, CsrfOnlyForm, PreviewTemplate, RevisionRow, RollbackForm,
    SetEntryView, SetsTemplate,
};
use super::{WebError, WebState};

async fn load_set_views(repo: &Repository) -> Result<Vec<SetEntryView>, WebError> {
    let rows = repo.list_all_set_entries().await?;
    Ok(rows
        .into_iter()
        .map(|r| SetEntryView {
            id: r.id,
            scope: r.scope,
            set_name: r.set_name,
            value: r.value,
            action: r.action,
            label: r.label.unwrap_or_default(),
        })
        .collect())
}

pub(super) async fn sets_page(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
) -> Result<Response, WebError> {
    require_admin(&session, &headers).await?;
    let csrf_token = ensure_csrf_token(&session).await?;
    let entries = load_set_views(&state.repo).await?;
    let tpl = SetsTemplate {
        csrf_token,
        error_message: None,
        entries,
    };
    render_template(StatusCode::OK, &tpl)
}

pub(super) async fn create_set_entry(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<CreateSetEntryForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;
    let csrf_token = ensure_csrf_token(&session).await?;

    let render_err = |msg: String, entries: Vec<SetEntryView>| {
        let tpl = SetsTemplate {
            csrf_token: csrf_token.clone(),
            error_message: Some(msg),
            entries,
        };
        render_template(StatusCode::UNPROCESSABLE_ENTITY, &tpl)
    };

    let scope = form.scope.trim();
    if !matches!(scope, "global" | "group" | "server") {
        let entries = load_set_views(&state.repo).await.unwrap_or_default();
        return render_err(format!("Invalid scope: {scope}"), entries);
    }

    let scope_id: Option<i64> = match form.scope_id.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match raw.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => {
                let entries = load_set_views(&state.repo).await.unwrap_or_default();
                return render_err("scope_id must be an integer".to_string(), entries);
            }
        },
    };
    if scope != "global" && scope_id.is_none() {
        let entries = load_set_views(&state.repo).await.unwrap_or_default();
        return render_err(format!("scope '{scope}' requires scope_id"), entries);
    }

    let action = form.action.trim();
    if !matches!(action, "include" | "exclude") {
        let entries = load_set_views(&state.repo).await.unwrap_or_default();
        return render_err(format!("Invalid action: {action}"), entries);
    }

    let logical_set = match LogicalSet::from_str(form.set_name.trim()) {
        Ok(ls) => ls,
        Err(err) => {
            let entries = load_set_views(&state.repo).await.unwrap_or_default();
            return render_err(err.to_string(), entries);
        }
    };

    let (_target_set, canonical_val) = match logical_set.validate_entry_value(&form.value) {
        Ok(v) => v,
        Err(err) => {
            let entries = load_set_views(&state.repo).await.unwrap_or_default();
            return render_err(format!("Validation failed: {err}"), entries);
        }
    };

    let label = form
        .label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let created = match state
        .repo
        .create_set_entry(NewSetEntry {
            scope: scope.to_string(),
            scope_id,
            set_name: form.set_name.trim().to_string(),
            value: canonical_val,
            action: action.to_string(),
            label,
        })
        .await
    {
        Ok(rec) => rec,
        Err(err) => {
            let entries = load_set_views(&state.repo).await.unwrap_or_default();
            return render_err(format!("Failed to save entry: {err}"), entries);
        }
    };

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "create_set_entry".to_string(),
            target_type: "set_entry".to_string(),
            target_id: created.id.to_string(),
            detail_json: serde_json::json!({
                "scope": created.scope,
                "set_name": created.set_name,
                "value": created.value,
                "action": created.action,
            })
            .to_string(),
        })
        .await;

    Ok(Redirect::to("/sets").into_response())
}

pub(super) async fn delete_set_entry(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(entry_id): Path<i64>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;

    state.repo.delete_set_entry(entry_id).await?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "delete_set_entry".to_string(),
            target_type: "set_entry".to_string(),
            target_id: entry_id.to_string(),
            detail_json: "{}".to_string(),
        })
        .await;

    Ok(Redirect::to("/sets").into_response())
}

pub(super) async fn preview_page(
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

    let preview = state
        .rollout
        .preview_server_config(server_id)
        .await
        .map_err(|_| WebError::Internal("preview failed".to_string()))?;

    let revisions = state
        .repo
        .list_config_revisions(server_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| RevisionRow {
            revision: r.revision,
            apply_mode: r.apply_mode,
            config_sha256: r.config_sha256,
        })
        .collect();

    let tpl = PreviewTemplate {
        server_id: server.id,
        server_name: server.name,
        csrf_token,
        rendered_conf: preview.rendered_conf,
        diff_lines: preview.diff_lines,
        revisions,
    };
    render_template(StatusCode::OK, &tpl)
}

pub(super) async fn rollback_server(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Form(form): Form<RollbackForm>,
) -> Result<Response, WebError> {
    let admin_email = require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;

    let created = state
        .rollout
        .rollback_to_revision(server_id, form.target_revision, now_unix_secs())
        .await
        .map_err(|_| WebError::Unprocessable("rollback failed".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "rollback_revision".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({
                "target_revision": form.target_revision,
                "new_revision": created.revision,
            })
            .to_string(),
        })
        .await;

    Ok(Redirect::to(&format!("/servers/{server_id}/preview")).into_response())
}
