use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use tower_sessions::Session;

use crate::auth::hash_password;
use crate::db::{AdminUserRecord, DbError, NewAdminUser, NewAuditLog};
use crate::web::WebState;

use super::{require_admin_json, verify_csrf_header, ApiError};

#[derive(Serialize)]
pub(super) struct AdminUserItem {
    id: i64,
    email: String,
    has_password: bool,
    is_active: bool,
    created_at: i64,
}

impl From<AdminUserRecord> for AdminUserItem {
    fn from(u: AdminUserRecord) -> Self {
        Self {
            id: u.id,
            email: u.email,
            has_password: !u.password_hash.trim().is_empty(),
            is_active: u.is_active,
            created_at: u.created_at,
        }
    }
}

#[derive(Serialize)]
pub(super) struct AdminUsersResponse {
    users: Vec<AdminUserItem>,
}

#[derive(Deserialize)]
pub(super) struct CreateAdminUserRequest {
    email: String,
    password: Option<String>,
}

#[derive(Serialize)]
pub(super) struct AdminUserResponse {
    user: AdminUserItem,
}

#[derive(Deserialize)]
pub(super) struct UpdateAdminUserRequest {
    is_active: Option<bool>,
    password: Option<String>,
}

#[derive(Serialize)]
pub(super) struct DeleteAdminUserResponse {
    deleted: bool,
    id: i64,
}

fn is_valid_email(email: &str) -> bool {
    if email.is_empty() || email.len() > 254 || email.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

fn is_unique_violation(err: &DbError) -> bool {
    matches!(
        err,
        DbError::Sqlx(sqlx::Error::Database(db_err)) if db_err.is_unique_violation()
    )
}

pub(super) async fn list_users(
    State(state): State<WebState>,
    session: Session,
) -> Result<Json<AdminUsersResponse>, ApiError> {
    require_admin_json(&state, &session).await?;
    let rows = state.repo.list_admin_users().await?;
    Ok(Json(AdminUsersResponse {
        users: rows.into_iter().map(AdminUserItem::from).collect(),
    }))
}

pub(super) async fn create_user(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Json(req): Json<CreateAdminUserRequest>,
) -> Result<(StatusCode, Json<AdminUserResponse>), ApiError> {
    let actor = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let email = req.email.trim().to_ascii_lowercase();
    if !is_valid_email(&email) {
        return Err(ApiError::Unprocessable(
            "valid email address is required".to_string(),
        ));
    }

    let password_hash = match req.password {
        Some(ref pw) if !pw.is_empty() => {
            if pw.trim().is_empty() {
                return Err(ApiError::Unprocessable(
                    "password cannot be whitespace only".to_string(),
                ));
            }
            hash_password(pw)
                .map_err(|_| ApiError::Internal("password hashing failed".to_string()))?
        }
        _ => String::new(),
    };

    let has_password = !password_hash.is_empty();
    let created = state
        .repo
        .create_admin_user(NewAdminUser {
            email,
            password_hash,
        })
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                ApiError::Conflict("admin email already exists".to_string())
            } else {
                ApiError::from(err)
            }
        })?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor,
            action: "create_admin_user".to_string(),
            target_type: "admin_user".to_string(),
            target_id: created.id.to_string(),
            detail_json: serde_json::json!({
                "email": created.email,
                "has_password": has_password,
            })
            .to_string(),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(AdminUserResponse {
            user: AdminUserItem::from(created),
        }),
    ))
}

pub(super) async fn update_user(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    Json(req): Json<UpdateAdminUserRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let actor = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let target = state
        .repo
        .get_admin_user_by_id(user_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("admin user not found".to_string()))?;

    if req.is_active == Some(false) {
        if target.email.eq_ignore_ascii_case(&actor) {
            return Err(ApiError::Unprocessable(
                "cannot disable your own admin account".to_string(),
            ));
        }
        if target.is_active && state.repo.count_active_admin_users().await? <= 1 {
            return Err(ApiError::Unprocessable(
                "cannot disable the last active admin user".to_string(),
            ));
        }
    }

    let next_hash = match req.password {
        Some(ref pw) => {
            if pw.trim().is_empty() {
                return Err(ApiError::Unprocessable(
                    "password cannot be empty".to_string(),
                ));
            }
            Some(
                hash_password(pw)
                    .map_err(|_| ApiError::Internal("password hashing failed".to_string()))?,
            )
        }
        None => None,
    };

    let updated = state
        .repo
        .update_admin_user(user_id, req.is_active, next_hash.as_deref())
        .await?
        .ok_or_else(|| ApiError::NotFound("admin user not found".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor,
            action: "update_admin_user".to_string(),
            target_type: "admin_user".to_string(),
            target_id: user_id.to_string(),
            detail_json: serde_json::json!({
                "email": updated.email,
                "is_active": updated.is_active,
                "password_updated": next_hash.is_some(),
            })
            .to_string(),
        })
        .await;

    Ok(Json(AdminUserResponse {
        user: AdminUserItem::from(updated),
    }))
}

pub(super) async fn delete_user(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
) -> Result<Json<DeleteAdminUserResponse>, ApiError> {
    let actor = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let target = state
        .repo
        .get_admin_user_by_id(user_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("admin user not found".to_string()))?;

    if target.email.eq_ignore_ascii_case(&actor) {
        return Err(ApiError::Unprocessable(
            "cannot delete your own admin account".to_string(),
        ));
    }
    if target.is_active && state.repo.count_active_admin_users().await? <= 1 {
        return Err(ApiError::Unprocessable(
            "cannot delete the last active admin user".to_string(),
        ));
    }

    state.repo.delete_admin_user(user_id).await?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor,
            action: "delete_admin_user".to_string(),
            target_type: "admin_user".to_string(),
            target_id: user_id.to_string(),
            detail_json: serde_json::json!({ "email": target.email }).to_string(),
        })
        .await;

    Ok(Json(DeleteAdminUserResponse {
        deleted: true,
        id: user_id,
    }))
}
