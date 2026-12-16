pub mod oidc;
pub mod password;

use thiserror::Error;

use crate::db::DbError;

pub use oidc::{
    GoogleOidcConfig, GoogleOidcProvider, OidcAuthRequest, OidcProvider, OidcUserClaims,
    GOOGLE_ISSUER_URL,
};
pub use password::{
    constant_time_eq, create_admin_user, create_sso_admin_user, generate_random_hex, hash_password,
    verify_password,
};

/// Errors returned by authentication, OIDC verification, or password hashing.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("password hashing failed: {0}")]
    PasswordHash(String),
    #[error("OIDC configuration error: {0}")]
    OidcConfig(String),
    #[error("OIDC code exchange or token verification failed: {0}")]
    OidcExchange(String),
    #[error("random bytes generation failed: {0}")]
    Random(String),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("forbidden: {0}")]
    Forbidden(String),
}

/// Configuration for Hybrid Admin Authentication (Google SSO + Password Fallback).
#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub allowed_admin_emails: Vec<String>,
    pub allowed_hosted_domains: Vec<String>,
    pub password_auth_enabled: bool,
    pub cookie_secure: bool,
}

impl AuthConfig {
    /// Returns a test-friendly configuration with non-secure cookies and password login enabled.
    pub fn default_for_tests() -> Self {
        Self {
            allowed_admin_emails: Vec::new(),
            allowed_hosted_domains: Vec::new(),
            password_auth_enabled: true,
            cookie_secure: false,
        }
    }

    /// Evaluates whether an OIDC user is permitted to access the Control Plane admin UI.
    pub fn is_oidc_allowed(&self, claims: &OidcUserClaims, exists_in_admin_table: bool) -> bool {
        if !claims.email_verified {
            return false;
        }
        if exists_in_admin_table {
            return true;
        }
        let email_lower = claims.email.trim().to_ascii_lowercase();
        if self
            .allowed_admin_emails
            .iter()
            .any(|allowed| allowed.trim().to_ascii_lowercase() == email_lower)
        {
            return true;
        }
        if let Some(hd) = claims.hosted_domain.as_deref() {
            let hd_lower = hd.trim().to_ascii_lowercase();
            if self
                .allowed_hosted_domains
                .iter()
                .any(|allowed| allowed.trim().to_ascii_lowercase() == hd_lower)
            {
                return true;
            }
        }
        false
    }

    /// Returns true if the email matches `allowed_admin_emails` or `allowed_hosted_domains`.
    pub fn is_bootstrap_admin_email(&self, email: &str) -> bool {
        let email_lower = email.trim().to_ascii_lowercase();
        if self
            .allowed_admin_emails
            .iter()
            .any(|allowed| allowed.trim().to_ascii_lowercase() == email_lower)
        {
            return true;
        }
        if let Some((_, domain)) = email_lower.split_once('@') {
            return self
                .allowed_hosted_domains
                .iter()
                .any(|allowed| allowed.trim().to_ascii_lowercase() == domain);
        }
        false
    }
}
