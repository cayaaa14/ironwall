use askama::Template;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;

use crate::db::ServerRecord;

use super::WebError;

pub(super) fn render_template<T: Template>(
    status: StatusCode,
    tpl: &T,
) -> Result<Response, WebError> {
    let html = tpl
        .render()
        .map_err(|_| WebError::Internal("template render error".to_string()))?;
    Ok((status, Html(html)).into_response())
}

pub(super) fn status_label(server: &ServerRecord) -> &'static str {
    match server.sync_status.as_str() {
        "applied" => "In Sync",
        "pending" => "Pending",
        "drift" => "Drift",
        "rolled_back" => "Rolled Back",
        "unreachable" => "Unreachable",
        "failed" => "Failed",
        _ => "Pending",
    }
}

// ---- Templates ----

#[derive(Template)]
#[template(path = "login.html")]
pub(super) struct LoginTemplate {
    pub(super) google_sso_enabled: bool,
    pub(super) password_auth_enabled: bool,
    pub(super) error_message: Option<String>,
}

pub(super) struct DashboardServerRow {
    pub(super) id: i64,
    pub(super) name: String,
    pub(super) hostname: String,
    pub(super) status_label: &'static str,
    pub(super) active_revision: i64,
    pub(super) desired_revision: i64,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
pub(super) struct DashboardTemplate {
    pub(super) admin_email: String,
    pub(super) csrf_token: String,
    pub(super) servers: Vec<DashboardServerRow>,
}

#[derive(Template)]
#[template(path = "node_registered.html")]
pub(super) struct NodeRegisteredTemplate {
    pub(super) server_id: i64,
    pub(super) server_name: String,
    pub(super) agent_token: String,
    pub(super) verifying_key_hex: String,
}

pub(super) struct SetEntryView {
    pub(super) id: i64,
    pub(super) scope: String,
    pub(super) set_name: String,
    pub(super) value: String,
    pub(super) action: String,
    pub(super) label: String,
}

#[derive(Template)]
#[template(path = "sets.html")]
pub(super) struct SetsTemplate {
    pub(super) csrf_token: String,
    pub(super) error_message: Option<String>,
    pub(super) entries: Vec<SetEntryView>,
}

pub(super) struct RevisionRow {
    pub(super) revision: i64,
    pub(super) apply_mode: String,
    pub(super) config_sha256: String,
}

#[derive(Template)]
#[template(path = "preview.html")]
pub(super) struct PreviewTemplate {
    pub(super) server_id: i64,
    pub(super) server_name: String,
    pub(super) csrf_token: String,
    pub(super) rendered_conf: String,
    pub(super) diff_lines: Vec<String>,
    pub(super) revisions: Vec<RevisionRow>,
}

pub(super) struct SecurityEventView {
    pub(super) kind: String,
    pub(super) source_ip: String,
    pub(super) dest_port_display: String,
    pub(super) is_internal_deny: bool,
}

#[derive(Template)]
#[template(path = "runtime.html")]
pub(super) struct RuntimeTemplate {
    pub(super) server_id: i64,
    pub(super) server_name: String,
    pub(super) csrf_token: String,
    pub(super) banned_ips: Vec<String>,
    pub(super) banned_ipv6: Vec<String>,
    pub(super) knock_allowed_ips: Vec<String>,
    pub(super) events: Vec<SecurityEventView>,
}

// ---- Form & Query Payloads ----

#[derive(Deserialize)]
pub(super) struct OidcCallbackQuery {
    pub(super) code: String,
    pub(super) state: String,
}

#[derive(Deserialize)]
pub(super) struct PasswordLoginForm {
    pub(super) email: String,
    pub(super) password: String,
}

#[derive(Deserialize)]
pub(super) struct CsrfOnlyForm {
    pub(super) _csrf: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RegisterServerForm {
    pub(super) _csrf: Option<String>,
    pub(super) name: String,
    pub(super) hostname: String,
}

#[derive(Deserialize)]
pub(super) struct CanaryRolloutForm {
    pub(super) _csrf: Option<String>,
    pub(super) server_id: i64,
}

#[derive(Deserialize)]
pub(super) struct CreateSetEntryForm {
    pub(super) _csrf: Option<String>,
    pub(super) scope: String,
    pub(super) scope_id: Option<String>,
    pub(super) set_name: String,
    pub(super) value: String,
    pub(super) action: String,
    pub(super) label: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RollbackForm {
    pub(super) _csrf: Option<String>,
    pub(super) target_revision: u64,
}

#[derive(Deserialize)]
pub(super) struct UnbanForm {
    pub(super) _csrf: Option<String>,
    pub(super) set_name: String,
    pub(super) ip: String,
}

#[derive(Deserialize)]
pub(super) struct PromoteForm {
    pub(super) _csrf: Option<String>,
    pub(super) ip: String,
    pub(super) label: Option<String>,
}
