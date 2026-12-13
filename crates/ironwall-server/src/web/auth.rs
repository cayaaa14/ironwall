use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use tower_sessions::Session;

use crate::auth::{constant_time_eq, generate_random_hex, verify_password};
use crate::db::NewAuditLog;

use super::rate_limit::client_ip_key;
use super::templates::{
    render_template, CsrfOnlyForm, LoginTemplate, OidcCallbackQuery, PasswordLoginForm,
};
use super::{WebError, WebState};

const SESSION_ADMIN_EMAIL: &str = "admin_email";
const SESSION_CSRF_TOKEN: &str = "csrf_token";
const SESSION_OIDC_STATE: &str = "oidc_state";
const SESSION_OIDC_NONCE: &str = "oidc_nonce";
const SESSION_OIDC_PKCE: &str = "oidc_pkce_verifier";

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("application/json"))
        .unwrap_or(false)
}

pub(super) async fn require_admin(
    session: &Session,
    headers: &HeaderMap,
) -> Result<String, WebError> {
    let email = session
        .get::<String>(SESSION_ADMIN_EMAIL)
        .await
        .ok()
        .flatten();
    match email {
        Some(addr) if !addr.is_empty() => Ok(addr),
        _ => {
            if wants_json(headers) {
                Err(WebError::Unauthorized("unauthorized".to_string()))
            } else {
                Err(WebError::Redirect("/login".to_string()))
            }
        }
    }
}

pub(super) async fn ensure_csrf_token(session: &Session) -> Result<String, WebError> {
    if let Ok(Some(existing)) = session.get::<String>(SESSION_CSRF_TOKEN).await {
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let token = generate_random_hex(32)
        .map_err(|_| WebError::Internal("csrf generation error".to_string()))?;
    session
        .insert(SESSION_CSRF_TOKEN, token.clone())
        .await
        .map_err(|_| WebError::Internal("session error".to_string()))?;
    Ok(token)
}

pub(super) async fn verify_csrf(session: &Session, provided: Option<&str>) -> Result<(), WebError> {
    let expected = session
        .get::<String>(SESSION_CSRF_TOKEN)
        .await
        .ok()
        .flatten();
    match (expected, provided) {
        (Some(exp), Some(got)) if !exp.is_empty() && constant_time_eq(&exp, got) => Ok(()),
        _ => Err(WebError::Forbidden(
            "invalid or missing CSRF token".to_string(),
        )),
    }
}

pub(super) async fn login_page(
    State(state): State<WebState>,
    headers: HeaderMap,
) -> Result<Response, WebError> {
    let ip = client_ip_key(&headers);
    if !state.login_limiter.check_and_record(&format!("get:{ip}")) {
        return Err(WebError::TooManyRequests(
            "too many login requests".to_string(),
        ));
    }
    let tpl = LoginTemplate {
        google_sso_enabled: state.oidc.is_some(),
        password_auth_enabled: state.auth_config.password_auth_enabled,
        error_message: None,
    };
    render_template(StatusCode::OK, &tpl)
}

pub(super) async fn oidc_start(
    State(state): State<WebState>,
    session: Session,
) -> Result<Response, WebError> {
    let oidc = state
        .oidc
        .as_ref()
        .ok_or_else(|| WebError::NotFound("Google SSO is not configured".to_string()))?;
    let auth_req = oidc
        .start_login()
        .map_err(|_| WebError::Internal("OIDC start failed".to_string()))?;
    session
        .insert(SESSION_OIDC_STATE, auth_req.state)
        .await
        .map_err(|_| WebError::Internal("session error".to_string()))?;
    session
        .insert(SESSION_OIDC_NONCE, auth_req.nonce)
        .await
        .map_err(|_| WebError::Internal("session error".to_string()))?;
    session
        .insert(SESSION_OIDC_PKCE, auth_req.pkce_verifier)
        .await
        .map_err(|_| WebError::Internal("session error".to_string()))?;
    Ok(Redirect::to(&auth_req.auth_url).into_response())
}

pub(super) async fn oidc_callback(
    State(state): State<WebState>,
    session: Session,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Response, WebError> {
    let oidc = state
        .oidc
        .as_ref()
        .ok_or_else(|| WebError::NotFound("Google SSO is not configured".to_string()))?;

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
        return Err(WebError::BadRequest(
            "missing OIDC session state".to_string(),
        ));
    };

    if !constant_time_eq(&exp_state, &query.state) {
        return Err(WebError::BadRequest("invalid OIDC state".to_string()));
    }

    let claims = oidc
        .exchange_code(&query.code, &pkce)
        .await
        .map_err(|_| WebError::BadRequest("OIDC code exchange failed".to_string()))?;

    if !constant_time_eq(&exp_nonce, &claims.nonce) {
        return Err(WebError::BadRequest("invalid OIDC nonce".to_string()));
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
        return Err(WebError::Forbidden(
            "email not verified or not allowlisted".to_string(),
        ));
    }

    let _ = session.remove::<String>(SESSION_OIDC_STATE).await;
    let _ = session.remove::<String>(SESSION_OIDC_NONCE).await;
    let _ = session.remove::<String>(SESSION_OIDC_PKCE).await;

    session
        .insert(SESSION_ADMIN_EMAIL, claims.email.clone())
        .await
        .map_err(|_| WebError::Internal("session error".to_string()))?;
    ensure_csrf_token(&session).await?;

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

    Ok(Redirect::to("/").into_response())
}

pub(super) async fn password_login(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<PasswordLoginForm>,
) -> Result<Response, WebError> {
    let ip = client_ip_key(&headers);
    if !state.login_limiter.check_and_record(&format!("post:{ip}")) {
        return Err(WebError::TooManyRequests(
            "too many login attempts".to_string(),
        ));
    }
    if !state.auth_config.password_auth_enabled {
        return Err(WebError::Forbidden(
            "password authentication is disabled".to_string(),
        ));
    }

    let email = form.email.trim().to_ascii_lowercase();
    let user = state.repo.get_admin_user_by_email(&email).await?;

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

    session
        .insert(SESSION_ADMIN_EMAIL, email.clone())
        .await
        .map_err(|_| WebError::Internal("session error".to_string()))?;
    ensure_csrf_token(&session).await?;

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

    Ok(Redirect::to("/").into_response())
}

pub(super) async fn logout(
    session: Session,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, WebError> {
    require_admin(&session, &headers).await?;
    verify_csrf(&session, form._csrf.as_deref()).await?;
    let _ = session.flush().await;
    Ok(Redirect::to("/login").into_response())
}
