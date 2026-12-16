use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use subtle::ConstantTimeEq;

use crate::auth::AuthError;
use crate::db::{AdminUserRecord, NewAdminUser, Repository};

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
    if stored_hash.trim().is_empty() {
        return false;
    }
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

/// Creates a new SSO-only admin user (empty password hash) in SQLite.
pub async fn create_sso_admin_user(
    repo: &Repository,
    email: &str,
) -> Result<AdminUserRecord, AuthError> {
    let normalized_email = email.trim().to_ascii_lowercase();
    let record = repo.create_sso_admin_user(&normalized_email).await?;
    Ok(record)
}
