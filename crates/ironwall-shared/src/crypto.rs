use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::models::{ApplyMode, SetDelta, SignedConfigBundle};

const BUNDLE_SIGNING_DOMAIN: &[u8] = b"ironwall-bundle-v1:";
const CONTENT_HASH_DOMAIN: &[u8] = b"ironwall-content-v1:";

/// Cryptographic and integrity errors for signed configuration bundles.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("invalid hex encoding for Ed25519 key")]
    InvalidKeyEncoding,
    #[error("invalid Ed25519 key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("invalid Ed25519 verifying key bytes")]
    InvalidVerifyingKey,
    #[error("invalid hex encoding for Ed25519 signature")]
    InvalidSignatureEncoding,
    #[error("invalid Ed25519 signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("bundle config_sha256 mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("Ed25519 signature verification failed")]
    SignatureVerificationFailed,
    #[error("failed to serialize canonical signing payload: {0}")]
    SerializationFailed(String),
}

/// Unsigned bundle input prior to computing `config_sha256` and signing with Ed25519.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedConfigBundle {
    pub revision: u64,
    pub apply_mode: ApplyMode,
    pub nftables_conf: Option<String>,
    pub deltas: Vec<SetDelta>,
    pub issued_at: i64,
}

#[derive(Serialize)]
struct CanonicalContent<'a> {
    nftables_conf: Option<&'a str>,
    deltas: &'a [SetDelta],
}

#[derive(Serialize)]
struct CanonicalSigningEnvelope<'a> {
    revision: u64,
    config_sha256: &'a str,
    apply_mode: ApplyMode,
    nftables_conf: Option<&'a str>,
    deltas: &'a [SetDelta],
    issued_at: i64,
}

/// Computes a lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Computes a deterministic SHA-256 digest covering the bundle's `nftables_conf` and `deltas`.
pub fn compute_bundle_sha256(
    nftables_conf: Option<&str>,
    deltas: &[SetDelta],
) -> Result<String, CryptoError> {
    let canonical = CanonicalContent {
        nftables_conf,
        deltas,
    };
    let encoded = serde_json::to_vec(&canonical)
        .map_err(|err| CryptoError::SerializationFailed(err.to_string()))?;

    let mut hasher = Sha256::new();
    hasher.update(CONTENT_HASH_DOMAIN);
    hasher.update(&encoded);
    Ok(hex::encode(hasher.finalize()))
}

fn canonical_signing_bytes(
    revision: u64,
    config_sha256: &str,
    apply_mode: ApplyMode,
    nftables_conf: Option<&str>,
    deltas: &[SetDelta],
    issued_at: i64,
) -> Result<Vec<u8>, CryptoError> {
    let envelope = CanonicalSigningEnvelope {
        revision,
        config_sha256,
        apply_mode,
        nftables_conf,
        deltas,
        issued_at,
    };
    let encoded = serde_json::to_vec(&envelope)
        .map_err(|err| CryptoError::SerializationFailed(err.to_string()))?;

    let mut message = Vec::with_capacity(BUNDLE_SIGNING_DOMAIN.len() + encoded.len());
    message.extend_from_slice(BUNDLE_SIGNING_DOMAIN);
    message.extend_from_slice(&encoded);
    Ok(message)
}

/// Computes `config_sha256` and signs an [`UnsignedConfigBundle`] with Ed25519.
pub fn sign_bundle(
    bundle: UnsignedConfigBundle,
    signing_key: &SigningKey,
) -> Result<SignedConfigBundle, CryptoError> {
    let config_sha256 = compute_bundle_sha256(bundle.nftables_conf.as_deref(), &bundle.deltas)?;
    let message = canonical_signing_bytes(
        bundle.revision,
        &config_sha256,
        bundle.apply_mode,
        bundle.nftables_conf.as_deref(),
        &bundle.deltas,
        bundle.issued_at,
    )?;

    let signature = signing_key.sign(&message);
    Ok(SignedConfigBundle {
        revision: bundle.revision,
        config_sha256,
        apply_mode: bundle.apply_mode,
        nftables_conf: bundle.nftables_conf,
        deltas: bundle.deltas,
        issued_at: bundle.issued_at,
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

/// Verifies both the `config_sha256` integrity checksum and the strict Ed25519 signature
/// of a [`SignedConfigBundle`].
pub fn verify_bundle(
    bundle: &SignedConfigBundle,
    verifying_key: &VerifyingKey,
) -> Result<(), CryptoError> {
    let computed_sha256 = compute_bundle_sha256(bundle.nftables_conf.as_deref(), &bundle.deltas)?;
    if computed_sha256 != bundle.config_sha256 {
        return Err(CryptoError::ChecksumMismatch {
            expected: computed_sha256,
            actual: bundle.config_sha256.clone(),
        });
    }

    let sig_bytes =
        hex::decode(&bundle.signature_hex).map_err(|_| CryptoError::InvalidSignatureEncoding)?;
    let sig_array: [u8; 64] =
        sig_bytes
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidSignatureLength {
                expected: 64,
                actual: v.len(),
            })?;
    let signature = Signature::from_bytes(&sig_array);

    let message = canonical_signing_bytes(
        bundle.revision,
        &bundle.config_sha256,
        bundle.apply_mode,
        bundle.nftables_conf.as_deref(),
        &bundle.deltas,
        bundle.issued_at,
    )?;

    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed)
}

/// Decodes a 32-byte hex-encoded Ed25519 signing key seed.
pub fn signing_key_from_hex(hex_str: &str) -> Result<SigningKey, CryptoError> {
    let bytes = hex::decode(hex_str).map_err(|_| CryptoError::InvalidKeyEncoding)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
            expected: 32,
            actual: v.len(),
        })?;
    Ok(SigningKey::from_bytes(&array))
}

/// Decodes a 32-byte hex-encoded Ed25519 public verifying key.
pub fn verifying_key_from_hex(hex_str: &str) -> Result<VerifyingKey, CryptoError> {
    let bytes = hex::decode(hex_str).map_err(|_| CryptoError::InvalidKeyEncoding)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
            expected: 32,
            actual: v.len(),
        })?;
    VerifyingKey::from_bytes(&array).map_err(|_| CryptoError::InvalidVerifyingKey)
}

/// Encodes an Ed25519 public verifying key as lowercase hex.
pub fn verifying_key_to_hex(key: &VerifyingKey) -> String {
    hex::encode(key.to_bytes())
}
