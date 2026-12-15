use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use tower_sessions::Session;

use crate::auth::{constant_time_eq, generate_random_hex};
use crate::db::NewAuditLog;

use super::{WebError, WebState};

const SESSION_ADMIN_EMAIL: &str = "admin_email";
const SESSION_CSRF_TOKEN: &str = "csrf_token";
const SESSION_OIDC_STATE: &str = "oidc_state";
const SESSION_OIDC_NONCE: &str = "oidc_nonce";
const SESSION_OIDC_PKCE: &str = "oidc_pkce_verifier";

#[derive(Deserialize)]
pub(super) struct OidcCallbackQuery {
    code: String,
    state: String,
}

async fn ensure_csrf_token(session: &Session) -> Result<String, WebError> {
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
