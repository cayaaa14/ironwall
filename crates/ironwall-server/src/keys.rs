use ironwall_shared::crypto::sha256_hex;
use subtle::ConstantTimeEq;

/// Computes a prefixed SHA-256 digest of a raw server pull Bearer token for storage.
pub fn hash_server_token(raw_token: &str) -> String {
    format!("sha256:{}", sha256_hex(raw_token.as_bytes()))
}

/// Verifies a raw server pull Bearer token against a stored hash in constant time.
pub fn verify_server_token(raw_token: &str, stored_hash: &str) -> bool {
    let candidate = hash_server_token(raw_token);
    candidate.as_bytes().ct_eq(stored_hash.as_bytes()).into()
}
