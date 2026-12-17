use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use thiserror::Error;

use crate::auth::{AuthConfig, GoogleOidcConfig, OidcProvider, GOOGLE_ISSUER_URL};
use crate::db::Repository;
use crate::pull_api::{build_pull_router, PullState};
use crate::rollout::RolloutService;
use crate::web::{build_web_router, WebState};

/// Errors produced when parsing `ironwall-server` environment configuration.
#[derive(Debug, Error)]
pub enum ServerConfigError {
    #[error("invalid IRONWALL_BIND_ADDR '{value}': {source}")]
    InvalidBindAddr {
        value: String,
        source: std::net::AddrParseError,
    },
    #[error("invalid boolean value for {key}: '{value}'")]
    InvalidBool { key: &'static str, value: String },
    #[error("incomplete Google OIDC configuration: set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and GOOGLE_REDIRECT_URI together")]
    IncompleteGoogleOidc,
}

/// Runtime configuration for the `ironwall-server` Control Plane daemon.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub database_url: String,
    pub auth: AuthConfig,
    pub google_oidc: Option<GoogleOidcConfig>,
    pub public_url: Option<String>,
}

fn parse_csv(raw: Option<&String>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(ToString::to_string)
            .collect()
    })
    .unwrap_or_default()
}

fn parse_bool(
    map: &HashMap<String, String>,
    key: &'static str,
    default: bool,
) -> Result<bool, ServerConfigError> {
    match map.get(key).map(|s| s.trim().to_ascii_lowercase()) {
        None => Ok(default),
        Some(ref s) if s.is_empty() => Ok(default),
        Some(ref s) if matches!(s.as_str(), "1" | "true" | "yes" | "on") => Ok(true),
        Some(ref s) if matches!(s.as_str(), "0" | "false" | "no" | "off") => Ok(false),
        Some(other) => Err(ServerConfigError::InvalidBool { key, value: other }),
    }
}

impl ServerConfig {
    /// Reads daemon configuration from the process environment.
    pub fn from_env() -> Result<Self, ServerConfigError> {
        let map: HashMap<String, String> = env::vars().collect();
        Self::from_env_map(&map)
    }

    /// Parses daemon configuration from an arbitrary key-value map (deterministic for tests).
    pub fn from_env_map(map: &HashMap<String, String>) -> Result<Self, ServerConfigError> {
        let bind_raw = map
            .get("IRONWALL_BIND_ADDR")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1:8080");
        let bind_addr: SocketAddr =
            bind_raw
                .parse()
                .map_err(|source| ServerConfigError::InvalidBindAddr {
                    value: bind_raw.to_string(),
                    source,
                })?;

        let database_url = map
            .get("IRONWALL_DATABASE_URL")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("sqlite://ironwall.db")
            .to_string();

        let allowed_admin_emails = parse_csv(map.get("IRONWALL_ALLOWED_ADMIN_EMAILS"));
        let allowed_hosted_domains = parse_csv(map.get("IRONWALL_ALLOWED_HOSTED_DOMAINS"));
        let password_auth_enabled = parse_bool(map, "IRONWALL_PASSWORD_AUTH_ENABLED", true)?;
        let cookie_secure = parse_bool(map, "IRONWALL_COOKIE_SECURE", true)?;

        let client_id = map
            .get("GOOGLE_CLIENT_ID")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let client_secret = map
            .get("GOOGLE_CLIENT_SECRET")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let redirect_uri = map
            .get("GOOGLE_REDIRECT_URI")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let google_oidc = match (client_id, client_secret, redirect_uri) {
            (None, None, None) => None,
            (Some(cid), Some(csec), Some(ruri)) => {
                let issuer_url = map
                    .get("GOOGLE_ISSUER_URL")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(GOOGLE_ISSUER_URL)
                    .to_string();
                Some(GoogleOidcConfig {
                    client_id: cid,
                    client_secret: csec,
                    redirect_uri: ruri,
                    issuer_url,
                })
            }
            _ => return Err(ServerConfigError::IncompleteGoogleOidc),
        };

        let public_url = map
            .get("IRONWALL_PUBLIC_URL")
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());

        Ok(Self {
            bind_addr,
            database_url,
            auth: AuthConfig {
                allowed_admin_emails,
                allowed_hosted_domains,
                password_auth_enabled,
                cookie_secure,
            },
            google_oidc,
            public_url,
        })
    }
}

/// Combines the Manual Pull API (`/api/v1/pull/nftables.conf`), health/OIDC routes,
/// and Admin JSON API (`/api/v1/admin/*`) into a single Axum app.
pub fn build_combined_router(
    repo: Repository,
    rollout: RolloutService,
    auth_config: AuthConfig,
    oidc: Option<Arc<dyn OidcProvider>>,
) -> Router {
    build_combined_router_with_public_url(repo, rollout, auth_config, oidc, None)
}

/// Same as [`build_combined_router`], with an optional configured public origin URL
/// (`IRONWALL_PUBLIC_URL`) used when generating agent pull commands.
pub fn build_combined_router_with_public_url(
    repo: Repository,
    rollout: RolloutService,
    auth_config: AuthConfig,
    oidc: Option<Arc<dyn OidcProvider>>,
    public_url: Option<String>,
) -> Router {
    let pull_router = build_pull_router(PullState::new(repo.clone()));
    let web_router = build_web_router(
        WebState::new(repo, rollout, auth_config, oidc).with_public_url(public_url),
    );
    pull_router.merge(web_router)
}
