#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::StatusCode;
use axum::response::IntoResponse;
use ironwall_server::db::Repository;
use ironwall_server::web::WebError;
use ironwall_shared::now_unix_secs;

#[test]
fn shared_now_unix_secs_returns_reasonable_positive_timestamp() {
    let ts = now_unix_secs();
    assert!(
        ts > 1_700_000_000,
        "expected unix timestamp > 2023, got {ts}"
    );
}

#[test]
fn web_error_maps_variants_to_expected_http_status_codes() {
    assert_eq!(
        WebError::BadRequest("bad".into()).into_response().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        WebError::Unauthorized("unauth".into())
            .into_response()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        WebError::Forbidden("forbid".into())
            .into_response()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        WebError::NotFound("missing".into())
            .into_response()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        WebError::Unprocessable("invalid".into())
            .into_response()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        WebError::TooManyRequests("slow down".into())
            .into_response()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        WebError::Internal("boom".into()).into_response().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[tokio::test]
async fn repository_prunes_expired_web_sessions_only() {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();

    let now = 1_765_800_000i64;
    sqlx::query("INSERT INTO web_sessions (id, data, expiry_date) VALUES (?, ?, ?)")
        .bind("expired-sess")
        .bind(b"{}".as_slice())
        .bind(now - 60)
        .execute(repo.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO web_sessions (id, data, expiry_date) VALUES (?, ?, ?)")
        .bind("active-sess")
        .bind(b"{}".as_slice())
        .bind(now + 3600)
        .execute(repo.pool())
        .await
        .unwrap();

    let deleted = repo.prune_expired_sessions(now).await.unwrap();
    assert_eq!(deleted, 1);

    let remaining: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM web_sessions")
        .fetch_one(repo.pool())
        .await
        .unwrap();
    assert_eq!(remaining.0, 1);
}
