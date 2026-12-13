#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwall_server::keys::{hash_agent_token, verify_agent_token, KeyManager};
use tempfile::tempdir;

#[test]
fn generates_keypair_with_0600_permissions_and_reloads_identically() {
    let dir = tempdir().unwrap();
    let key_path = dir.path().join("control-plane.key");

    let km1 = KeyManager::load_or_generate(&key_path).unwrap();
    assert!(key_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private key file must have 0600 permissions");
    }

    let km2 = KeyManager::load_or_generate(&key_path).unwrap();
    assert_eq!(km1.verifying_key_hex(), km2.verifying_key_hex());
}

#[test]
fn hashes_and_verifies_agent_bearer_tokens() {
    let token = "iw_agent_secret_token_12345";
    let hashed = hash_agent_token(token);

    assert!(hashed.starts_with("sha256:"));
    assert_ne!(hashed, token);
    assert!(verify_agent_token(token, &hashed));
    assert!(!verify_agent_token("wrong-token", &hashed));
}
