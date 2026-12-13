use std::fs;
use std::io::Write;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use ironwall_shared::crypto::{
    sha256_hex, signing_key_from_hex, verifying_key_to_hex, CryptoError,
};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Errors returned while loading, generating, or persisting Ed25519 signing keys.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("I/O error accessing key file: {0}")]
    Io(#[from] std::io::Error),
    #[error("random seed generation failed: {0}")]
    Random(String),
    #[error("invalid Ed25519 key material: {0}")]
    Crypto(#[from] CryptoError),
}

/// Manages the Control Plane Ed25519 signing keypair.
#[derive(Debug, Clone)]
pub struct KeyManager {
    signing_key: SigningKey,
}

impl KeyManager {
    /// Wraps an already-constructed [`SigningKey`] (useful for deterministic tests).
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        Self { signing_key }
    }

    /// Loads an existing hex-encoded Ed25519 signing key from `path`, or generates
    /// a new keypair and writes it with `0600` permissions on Unix.
    pub fn load_or_generate(path: &Path) -> Result<Self, KeyError> {
        if path.exists() {
            let content = fs::read_to_string(path)?;
            let signing_key = signing_key_from_hex(content.trim())?;
            return Ok(Self { signing_key });
        }

        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|err| KeyError::Random(err.to_string()))?;
        let signing_key = SigningKey::from_bytes(&seed);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let hex_seed = hex::encode(signing_key.to_bytes());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(format!("{hex_seed}\n").as_bytes())?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }

        #[cfg(not(unix))]
        {
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)?;
            file.write_all(format!("{hex_seed}\n").as_bytes())?;
        }

        Ok(Self { signing_key })
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn verifying_key_hex(&self) -> String {
        verifying_key_to_hex(&self.verifying_key())
    }
}

/// Computes a prefixed SHA-256 digest of a raw agent Bearer token for storage.
pub fn hash_agent_token(raw_token: &str) -> String {
    format!("sha256:{}", sha256_hex(raw_token.as_bytes()))
}

/// Verifies a raw agent Bearer token against a stored hash in constant time.
pub fn verify_agent_token(raw_token: &str, stored_hash: &str) -> bool {
    let candidate = hash_agent_token(raw_token);
    candidate.as_bytes().ct_eq(stored_hash.as_bytes()).into()
}
