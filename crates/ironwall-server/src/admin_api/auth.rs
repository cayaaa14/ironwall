use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};
use tower_sessions::Session;

use crate::auth::verify_password;
use crate::db::NewAuditLog;
use crate::web::rate_limit::client_ip_key;
use crate::web::WebState;

use super::{
    ensure_csrf_token_json, is_admin_email_authorized, require_admin_json, verify_csrf_header,
    ApiError, SESSION_ADMIN_EMAIL,
};

#[derive(Serialize)]
pub(super) struct MeResponse {
    authenticated: bool,
    email: Option<String>,
    csrf_token: Option<String>,
    google_sso_enabled: bool,
    password_auth_enabled: bool,
}

#[derive(Deserialize)]
pub(super) struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Serialize)]
pub(super) struct LoginResponse {
    authenticated: bool,
    email: String,
    csrf_token: String,
}

#[derive(Serialize)]
pub(super) struct LogoutResponse {
    ok: bool,
}

pub(super) async fn me(
    State(state): State<WebState>,
    session: Session,
) -> Result<Json<MeResponse>, ApiError> {
    let session_email = session
        .get::<String>(SESSION_ADMIN_EMAIL)
        .await
        .ok()
        .flatten()
        .filter(|e| !e.is_empty());

    let email = match session_email {
        Some(addr) if is_admin_email_authorized(&state, &addr).await? => Some(addr),
        _ => None,
    };

    let (authenticated, csrf_token) = if email.is_some() {
        let token = ensure_csrf_token_json(&session).await?;
        (true, Some(token))
    } else {
        (false, None)
    };

    Ok(Json(MeResponse {
        authenticated,
        email,
        csrf_token,
        google_sso_enabled: state.oidc.is_some(),
        password_auth_enabled: state.auth_config.password_auth_enabled,
    }))
}

pub(super) async fn login(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let ip = client_ip_key(&headers);
    if !state.check_login_rate_limit(&format!("post:{ip}")) {
        return Err(ApiError::TooManyRequests(
            "too many login attempts".to_string(),
        ));
    }
    if !state.auth_config.password_auth_enabled {
        return Err(ApiError::Forbidden(
            "password authentication is disabled".to_string(),
        ));
    }

    let email = req.email.trim().to_ascii_lowercase();
    let user = state.repo.get_admin_user_by_email(&email).await?;
    let valid = user
        .as_ref()
        .map(|u| verify_password(&req.password, &u.password_hash))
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
        return Err(ApiError::Unauthorized(
            "Invalid email or password.".to_string(),
        ));
    }

    session
        .insert(SESSION_ADMIN_EMAIL, email.clone())
        .await
        .map_err(|_| ApiError::Internal("session error".to_string()))?;
    let csrf_token = ensure_csrf_token_json(&session).await?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: email.clone(),
            action: "password_login".to_string(),
            target_type: "auth".to_string(),
            target_id: email.clone(),
            detail_json: "{}".to_string(),
        })
        .await;

    Ok(Json(LoginResponse {
        authenticated: true,
        email,
        csrf_token,
    }))
}

pub(super) async fn logout(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
) -> Result<Json<LogoutResponse>, ApiError> {
    require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;
    let _ = session.flush().await;
    Ok(Json(LogoutResponse { ok: true }))
}
