use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::session_store::SqliteSessionStore;
use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ironwall_shared::models::{SetDelta, SetName};
use ironwall_shared::validation::validate_ip_or_cidr;
use serde::Deserialize;
use tower_sessions::cookie::SameSite;
use tower_sessions::{Session, SessionManagerLayer};

use crate::auth::{
    constant_time_eq, generate_random_hex, verify_password, AuthConfig, OidcProvider,
};
use crate::db::{NewAuditLog, NewServer, NewSetEntry, Repository, ServerRecord};
use crate::keys::{hash_agent_token, KeyManager};
use crate::resolver::LogicalSet;
use crate::rollout::RolloutService;

const SESSION_ADMIN_EMAIL: &str = "admin_email";
const SESSION_CSRF_TOKEN: &str = "csrf_token";
const SESSION_OIDC_STATE: &str = "oidc_state";
const SESSION_OIDC_NONCE: &str = "oidc_nonce";
const SESSION_OIDC_PKCE: &str = "oidc_pkce_verifier";

const LOGIN_RATE_LIMIT_MAX: usize = 10;
const LOGIN_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct LoginRateLimiter {
    buckets: Mutex<HashMap<String, Vec<Instant>>>,
}

impl LoginRateLimiter {
    fn check_and_record(&self, key: &str) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        let entry = map.entry(key.to_string()).or_default();
        entry.retain(|ts| now.duration_since(*ts) < LOGIN_RATE_LIMIT_WINDOW);
        if entry.len() >= LOGIN_RATE_LIMIT_MAX {
            return false;
        }
        entry.push(now);
        true
    }
}

fn client_ip_key(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return first.to_string();
        }
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = real_ip.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}

/// Shared application state for the Ironwall Admin Web UI.
#[derive(Clone)]
pub struct WebState {
    pub repo: Repository,
    pub keys: Arc<KeyManager>,
    pub rollout: RolloutService,
    pub auth_config: AuthConfig,
    pub oidc: Option<Arc<dyn OidcProvider>>,
    login_limiter: Arc<LoginRateLimiter>,
}

impl WebState {
    pub fn new(
        repo: Repository,
        keys: Arc<KeyManager>,
        rollout: RolloutService,
        auth_config: AuthConfig,
        oidc: Option<Arc<dyn OidcProvider>>,
    ) -> Self {
        Self {
            repo,
            keys,
            rollout,
            auth_config,
            oidc,
            login_limiter: Arc::new(LoginRateLimiter::default()),
        }
    }
}

/// Builds the Axum router for the Admin Web UI and Hybrid Auth endpoints.
pub fn build_web_router(state: WebState) -> Router {
    let store = SqliteSessionStore::new(state.repo.pool().clone());
    let session_layer = SessionManagerLayer::new(store)
        .with_http_only(true)
        .with_same_site(SameSite::Lax)
        .with_secure(state.auth_config.cookie_secure);

    Router::new()
        .route("/healthz", get(healthz))
        .route("/login", get(login_page))
        .route("/auth/google/start", get(oidc_start))
        .route("/auth/google/callback", get(oidc_callback))
        .route("/auth/password", post(password_login))
        .route("/logout", post(logout))
        .route("/", get(dashboard_page))
        .route("/servers", post(register_server))
        .route("/servers/{id}/rotate-token", post(rotate_server_token))
        .route("/rollout/canary", post(rollout_canary))
        .route("/rollout/deploy-all", post(rollout_deploy_all))
        .route("/sets", get(sets_page))
        .route("/sets/entries", post(create_set_entry))
        .route("/sets/entries/{id}/delete", post(delete_set_entry))
        .route("/servers/{id}/preview", get(preview_page))
        .route("/servers/{id}/rollback", post(rollback_server))
        .route("/servers/{id}/runtime", get(runtime_page))
        .route("/servers/{id}/runtime/unban", post(runtime_unban))
        .route("/servers/{id}/runtime/promote", post(runtime_promote))
        .with_state(state)
        .layer(session_layer)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("application/json"))
        .unwrap_or(false)
}

async fn require_admin(session: &Session, headers: &HeaderMap) -> Result<String, Response> {
    let email = session
        .get::<String>(SESSION_ADMIN_EMAIL)
        .await
        .ok()
        .flatten();
    match email {
        Some(addr) if !addr.is_empty() => Ok(addr),
        _ => {
            if wants_json(headers) {
                Err((StatusCode::UNAUTHORIZED, "unauthorized").into_response())
            } else {
                Err(Redirect::to("/login").into_response())
            }
        }
    }
}

async fn ensure_csrf_token(session: &Session) -> Result<String, Response> {
    if let Ok(Some(existing)) = session.get::<String>(SESSION_CSRF_TOKEN).await {
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let token = generate_random_hex(32).map_err(|_| {
        (StatusCode::INTERNAL_SERVER_ERROR, "csrf generation error").into_response()
    })?;
    session
        .insert(SESSION_CSRF_TOKEN, token.clone())
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "session error").into_response())?;
    Ok(token)
}

async fn verify_csrf(session: &Session, provided: Option<&str>) -> Result<(), Response> {
    let expected = session
        .get::<String>(SESSION_CSRF_TOKEN)
        .await
        .ok()
        .flatten();
    match (expected, provided) {
        (Some(exp), Some(got)) if !exp.is_empty() && constant_time_eq(&exp, got) => Ok(()),
        _ => Err((StatusCode::FORBIDDEN, "invalid or missing CSRF token").into_response()),
    }
}

fn render_template<T: Template>(status: StatusCode, tpl: &T) -> Response {
    match tpl.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "template render error").into_response(),
    }
}

fn status_label(server: &ServerRecord) -> &'static str {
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
struct LoginTemplate {
    google_sso_enabled: bool,
    password_auth_enabled: bool,
    error_message: Option<String>,
}

struct DashboardServerRow {
    id: i64,
    name: String,
    hostname: String,
    status_label: &'static str,
    active_revision: i64,
    desired_revision: i64,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    admin_email: String,
    csrf_token: String,
    servers: Vec<DashboardServerRow>,
}

#[derive(Template)]
#[template(path = "node_registered.html")]
struct NodeRegisteredTemplate {
    server_id: i64,
    server_name: String,
    agent_token: String,
    verifying_key_hex: String,
}

struct SetEntryView {
    id: i64,
    scope: String,
    set_name: String,
    value: String,
    action: String,
    label: String,
}

#[derive(Template)]
#[template(path = "sets.html")]
struct SetsTemplate {
    csrf_token: String,
    error_message: Option<String>,
    entries: Vec<SetEntryView>,
}

struct RevisionRow {
    revision: i64,
    apply_mode: String,
    config_sha256: String,
}

#[derive(Template)]
#[template(path = "preview.html")]
struct PreviewTemplate {
    server_id: i64,
    server_name: String,
    csrf_token: String,
    rendered_conf: String,
    diff_lines: Vec<String>,
    revisions: Vec<RevisionRow>,
}

struct SecurityEventView {
    kind: String,
    source_ip: String,
    dest_port_display: String,
    is_internal_deny: bool,
}

#[derive(Template)]
#[template(path = "runtime.html")]
struct RuntimeTemplate {
    server_id: i64,
    server_name: String,
    csrf_token: String,
    banned_ips: Vec<String>,
    banned_ipv6: Vec<String>,
    knock_allowed_ips: Vec<String>,
    events: Vec<SecurityEventView>,
}

// ---- Form & Query Payloads ----

#[derive(Deserialize)]
struct OidcCallbackQuery {
    code: String,
    state: String,
}

#[derive(Deserialize)]
struct PasswordLoginForm {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct CsrfOnlyForm {
    _csrf: Option<String>,
}

#[derive(Deserialize)]
struct RegisterServerForm {
    _csrf: Option<String>,
    name: String,
    hostname: String,
}

#[derive(Deserialize)]
struct CanaryRolloutForm {
    _csrf: Option<String>,
    server_id: i64,
}

#[derive(Deserialize)]
struct CreateSetEntryForm {
    _csrf: Option<String>,
    scope: String,
    scope_id: Option<String>,
    set_name: String,
    value: String,
    action: String,
    label: Option<String>,
}

#[derive(Deserialize)]
struct RollbackForm {
    _csrf: Option<String>,
    target_revision: u64,
}

#[derive(Deserialize)]
struct UnbanForm {
    _csrf: Option<String>,
    set_name: String,
    ip: String,
}

#[derive(Deserialize)]
struct PromoteForm {
    _csrf: Option<String>,
    ip: String,
    label: Option<String>,
}

// ---- Auth Handlers ----

async fn healthz(State(state): State<WebState>) -> Response {
    match state.repo.health_check().await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"status": "ok"}))).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status": "error"})),
        )
            .into_response(),
    }
}

async fn login_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let ip = client_ip_key(&headers);
    if !state.login_limiter.check_and_record(&format!("get:{ip}")) {
        return (StatusCode::TOO_MANY_REQUESTS, "too many login requests").into_response();
    }
    let tpl = LoginTemplate {
        google_sso_enabled: state.oidc.is_some(),
        password_auth_enabled: state.auth_config.password_auth_enabled,
        error_message: None,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn oidc_start(State(state): State<WebState>, session: Session) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return (StatusCode::NOT_FOUND, "Google SSO is not configured").into_response();
    };
    let auth_req = match oidc.start_login() {
        Ok(req) => req,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "OIDC start failed").into_response(),
    };
    if session
        .insert(SESSION_OIDC_STATE, auth_req.state)
        .await
        .is_err()
        || session
            .insert(SESSION_OIDC_NONCE, auth_req.nonce)
            .await
            .is_err()
        || session
            .insert(SESSION_OIDC_PKCE, auth_req.pkce_verifier)
            .await
            .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "session error").into_response();
    }
    Redirect::to(&auth_req.auth_url).into_response()
}

async fn oidc_callback(
    State(state): State<WebState>,
    session: Session,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return (StatusCode::NOT_FOUND, "Google SSO is not configured").into_response();
    };

    let expected_state = session
        .get::<String>(SESSION_OIDC_STATE)
        .await
        .ok()
        .flatten();
    let expected_nonce = session
        .get::<String>(SESSION_OIDC_NONCE)
        .await
        .ok()
        .flatten();
    let pkce_verifier = session
        .get::<String>(SESSION_OIDC_PKCE)
        .await
        .ok()
        .flatten();

    let (Some(exp_state), Some(exp_nonce), Some(pkce)) =
        (expected_state, expected_nonce, pkce_verifier)
    else {
        return (StatusCode::BAD_REQUEST, "missing OIDC session state").into_response();
    };

    if !constant_time_eq(&exp_state, &query.state) {
        return (StatusCode::BAD_REQUEST, "invalid OIDC state").into_response();
    }

    let claims = match oidc.exchange_code(&query.code, &pkce).await {
        Ok(c) => c,
        Err(_) => return (StatusCode::BAD_REQUEST, "OIDC code exchange failed").into_response(),
    };

    if !constant_time_eq(&exp_nonce, &claims.nonce) {
        return (StatusCode::BAD_REQUEST, "invalid OIDC nonce").into_response();
    }

    let db_admin = state
        .repo
        .get_admin_user_by_email(&claims.email)
        .await
        .ok()
        .flatten()
        .is_some();

    if !state.auth_config.is_oidc_allowed(&claims, db_admin) {
        let _ = state
            .repo
            .append_audit_log(NewAuditLog {
                actor: claims.email.clone(),
                action: "oidc_login_denied".to_string(),
                target_type: "auth".to_string(),
                target_id: claims.email.clone(),
                detail_json: serde_json::json!({
                    "email_verified": claims.email_verified,
                    "hosted_domain": claims.hosted_domain,
                })
                .to_string(),
            })
            .await;
        return (
            StatusCode::FORBIDDEN,
            "email not verified or not allowlisted",
        )
            .into_response();
    }

    let _ = session.remove::<String>(SESSION_OIDC_STATE).await;
    let _ = session.remove::<String>(SESSION_OIDC_NONCE).await;
    let _ = session.remove::<String>(SESSION_OIDC_PKCE).await;

    if session
        .insert(SESSION_ADMIN_EMAIL, claims.email.clone())
        .await
        .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "session error").into_response();
    }
    if ensure_csrf_token(&session).await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "session error").into_response();
    }

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: claims.email.clone(),
            action: "oidc_login".to_string(),
            target_type: "auth".to_string(),
            target_id: claims.email,
            detail_json: "{}".to_string(),
        })
        .await;

    Redirect::to("/").into_response()
}

async fn password_login(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<PasswordLoginForm>,
) -> Response {
    let ip = client_ip_key(&headers);
    if !state.login_limiter.check_and_record(&format!("post:{ip}")) {
        return (StatusCode::TOO_MANY_REQUESTS, "too many login attempts").into_response();
    }
    if !state.auth_config.password_auth_enabled {
        return (StatusCode::FORBIDDEN, "password authentication is disabled").into_response();
    }

    let email = form.email.trim().to_ascii_lowercase();
    let user = match state.repo.get_admin_user_by_email(&email).await {
        Ok(u) => u,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "database error").into_response(),
    };

    let valid = user
        .as_ref()
        .map(|u| verify_password(&form.password, &u.password_hash))
        .unwrap_or(false);

    if !valid {
        let _ = state
            .repo
            .append_audit_log(NewAuditLog {
                actor: email.clone(),
                action: "password_login_failed".to_string(),
                target_type: "auth".to_string(),
                target_id: email,
                detail_json: "{}".to_string(),
            })
            .await;
        let tpl = LoginTemplate {
            google_sso_enabled: state.oidc.is_some(),
            password_auth_enabled: state.auth_config.password_auth_enabled,
            error_message: Some("Invalid email or password.".to_string()),
        };
        return render_template(StatusCode::UNAUTHORIZED, &tpl);
    }

    if session
        .insert(SESSION_ADMIN_EMAIL, email.clone())
        .await
        .is_err()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "session error").into_response();
    }
    if ensure_csrf_token(&session).await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "session error").into_response();
    }

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: email.clone(),
            action: "password_login".to_string(),
            target_type: "auth".to_string(),
            target_id: email,
            detail_json: "{}".to_string(),
        })
        .await;

    Redirect::to("/").into_response()
}

async fn logout(session: Session, headers: HeaderMap, Form(form): Form<CsrfOnlyForm>) -> Response {
    if let Err(resp) = require_admin(&session, &headers).await {
        return resp;
    }
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }
    let _ = session.flush().await;
    Redirect::to("/login").into_response()
}

// ---- Dashboard & Rollout Handlers ----

async fn dashboard_page(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    let csrf_token = match ensure_csrf_token(&session).await {
        Ok(tok) => tok,
        Err(resp) => return resp,
    };

    let servers = match state.repo.list_servers().await {
        Ok(list) => list,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "database error").into_response(),
    };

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

async fn register_server(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<RegisterServerForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }

    let name = form.name.trim();
    let hostname = form.hostname.trim();
    if name.is_empty() || hostname.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "name and hostname are required",
        )
            .into_response();
    }

    let token_suffix = match generate_random_hex(24) {
        Ok(h) => h,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "token generation failed").into_response()
        }
    };
    let raw_token = format!("iw_{token_suffix}");
    let token_hash = hash_agent_token(&raw_token);

    let created = match state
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
    {
        Ok(srv) => srv,
        Err(_) => {
            return (StatusCode::UNPROCESSABLE_ENTITY, "failed to create server").into_response()
        }
    };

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

async fn rotate_server_token(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }

    let Some(server) = state.repo.get_server(server_id).await.ok().flatten() else {
        return (StatusCode::NOT_FOUND, "server not found").into_response();
    };

    let token_suffix = match generate_random_hex(24) {
        Ok(h) => h,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "token generation failed").into_response();
        }
    };
    let raw_token = format!("iw_{token_suffix}");
    let token_hash = hash_agent_token(&raw_token);

    match state
        .repo
        .update_server_agent_token_hash(server_id, &token_hash)
        .await
    {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, "server not found").into_response(),
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "database error").into_response(),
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

async fn rollout_canary(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<CanaryRolloutForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }

    if state
        .rollout
        .rollout_to_servers(&[form.server_id], now_unix())
        .await
        .is_err()
    {
        return (StatusCode::UNPROCESSABLE_ENTITY, "canary rollout failed").into_response();
    }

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

    Redirect::to("/").into_response()
}

async fn rollout_deploy_all(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }

    let servers = match state.repo.list_servers().await {
        Ok(list) => list,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "database error").into_response(),
    };
    let ids: Vec<i64> = servers.iter().map(|s| s.id).collect();
    if state
        .rollout
        .rollout_to_servers(&ids, now_unix())
        .await
        .is_err()
    {
        return (StatusCode::UNPROCESSABLE_ENTITY, "deploy all failed").into_response();
    }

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

    Redirect::to("/").into_response()
}

// ---- Set & Variable Management Handlers ----

async fn load_set_views(repo: &Repository) -> Result<Vec<SetEntryView>, Response> {
    let rows = repo
        .list_all_set_entries()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error").into_response())?;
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

async fn sets_page(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_admin(&session, &headers).await {
        return resp;
    }
    let csrf_token = match ensure_csrf_token(&session).await {
        Ok(tok) => tok,
        Err(resp) => return resp,
    };
    let entries = match load_set_views(&state.repo).await {
        Ok(e) => e,
        Err(resp) => return resp,
    };
    let tpl = SetsTemplate {
        csrf_token,
        error_message: None,
        entries,
    };
    render_template(StatusCode::OK, &tpl)
}

async fn create_set_entry(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<CreateSetEntryForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }
    let csrf_token = match ensure_csrf_token(&session).await {
        Ok(tok) => tok,
        Err(resp) => return resp,
    };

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

    Redirect::to("/sets").into_response()
}

async fn delete_set_entry(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(entry_id): Path<i64>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }

    if state.repo.delete_set_entry(entry_id).await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "database error").into_response();
    }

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

    Redirect::to("/sets").into_response()
}

// ---- Preview, Diff & Rollback Handlers ----

async fn preview_page(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
) -> Response {
    if let Err(resp) = require_admin(&session, &headers).await {
        return resp;
    }
    let csrf_token = match ensure_csrf_token(&session).await {
        Ok(tok) => tok,
        Err(resp) => return resp,
    };

    let Some(server) = state.repo.get_server(server_id).await.ok().flatten() else {
        return (StatusCode::NOT_FOUND, "server not found").into_response();
    };

    let preview = match state.rollout.preview_server_config(server_id).await {
        Ok(p) => p,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "preview failed").into_response(),
    };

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

async fn rollback_server(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Form(form): Form<RollbackForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }

    let created = match state
        .rollout
        .rollback_to_revision(server_id, form.target_revision, now_unix())
        .await
    {
        Ok(rec) => rec,
        Err(_) => return (StatusCode::UNPROCESSABLE_ENTITY, "rollback failed").into_response(),
    };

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

    Redirect::to(&format!("/servers/{server_id}/preview")).into_response()
}

// ---- Runtime Telemetry, Unban & 1-Click Promote Handlers ----

async fn runtime_page(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
) -> Response {
    if let Err(resp) = require_admin(&session, &headers).await {
        return resp;
    }
    let csrf_token = match ensure_csrf_token(&session).await {
        Ok(tok) => tok,
        Err(resp) => return resp,
    };

    let Some(server) = state.repo.get_server(server_id).await.ok().flatten() else {
        return (StatusCode::NOT_FOUND, "server not found").into_response();
    };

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

async fn runtime_unban(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Form(form): Form<UnbanForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }

    let set_name = match SetName::from_str(form.set_name.trim()) {
        Ok(sn) => sn,
        Err(_) => return (StatusCode::UNPROCESSABLE_ENTITY, "invalid set_name").into_response(),
    };
    let parsed_ip = match validate_ip_or_cidr(&form.ip) {
        Ok(ip) => ip,
        Err(_) => return (StatusCode::UNPROCESSABLE_ENTITY, "invalid IP").into_response(),
    };

    let delta = SetDelta {
        set_name,
        add: Vec::new(),
        remove: vec![parsed_ip.canonical.clone()],
    };
    if state
        .rollout
        .stage_set_delta(server_id, vec![delta], now_unix())
        .await
        .is_err()
    {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "failed to stage unban delta",
        )
            .into_response();
    }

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

    Redirect::to(&format!("/servers/{server_id}/runtime")).into_response()
}

async fn runtime_promote(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Form(form): Form<PromoteForm>,
) -> Response {
    let admin_email = match require_admin(&session, &headers).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    if let Err(resp) = verify_csrf(&session, form._csrf.as_deref()).await {
        return resp;
    }

    let parsed_ip = match validate_ip_or_cidr(&form.ip) {
        Ok(ip) => ip,
        Err(_) => return (StatusCode::UNPROCESSABLE_ENTITY, "invalid IP").into_response(),
    };

    let label = form
        .label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some("Promoted from nft-internal-deny".to_string()));

    if state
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
        .is_err()
    {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "failed to add internal_client entry",
        )
            .into_response();
    }

    if state
        .rollout
        .rollout_to_servers(&[server_id], now_unix())
        .await
        .is_err()
    {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "failed to stage promoted revision",
        )
            .into_response();
    }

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

    Redirect::to(&format!("/servers/{server_id}/runtime")).into_response()
}
