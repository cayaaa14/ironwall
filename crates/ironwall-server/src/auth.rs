use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use async_trait::async_trait;
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::db::{AdminUserRecord, DbError, NewAdminUser, Repository};

/// Errors returned by authentication, OIDC verification, or password hashing.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("password hashing failed: {0}")]
    PasswordHash(String),
    #[error("OIDC code exchange failed: {0}")]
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
}

/// Authorization request parameters generated when starting an OIDC + PKCE login flow.
#[derive(Debug, Clone)]
pub struct OidcAuthRequest {
    pub auth_url: String,
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

/// Verified identity claims returned by an [`OidcProvider`] after exchanging an authorization code.
#[derive(Debug, Clone)]
pub struct OidcUserClaims {
    pub email: String,
    pub email_verified: bool,
    pub hosted_domain: Option<String>,
    pub nonce: String,
}

/// Abstraction over Google OIDC + PKCE so tests run 100% offline with mock providers.
#[async_trait]
pub trait OidcProvider: Send + Sync {
    fn start_login(&self) -> Result<OidcAuthRequest, AuthError>;
    async fn exchange_code(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<OidcUserClaims, AuthError>;
}

/// Generates a cryptographically random hex-encoded token of `byte_len` bytes.
pub fn generate_random_hex(byte_len: usize) -> Result<String, AuthError> {
    let mut buf = vec![0u8; byte_len];
    getrandom::getrandom(&mut buf).map_err(|err| AuthError::Random(err.to_string()))?;
    Ok(hex::encode(buf))
}

/// Performs constant-time equality comparison on two UTF-8 strings.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Hashes a plaintext password using Argon2id with a random 16-byte salt.
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    let mut salt_bytes = [0u8; 16];
    getrandom::getrandom(&mut salt_bytes).map_err(|err| AuthError::Random(err.to_string()))?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|err| AuthError::PasswordHash(err.to_string()))?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| AuthError::PasswordHash(err.to_string()))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored PHC Argon2 hash string.
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Creates a new local admin user with an Argon2-hashed password in SQLite.
pub async fn create_admin_user(
    repo: &Repository,
    email: &str,
    password: &str,
) -> Result<AdminUserRecord, AuthError> {
    let normalized_email = email.trim().to_ascii_lowercase();
    let password_hash = hash_password(password)?;
    let record = repo
        .create_admin_user(NewAdminUser {
            email: normalized_email,
            password_hash,
        })
        .await?;
    Ok(record)
}
