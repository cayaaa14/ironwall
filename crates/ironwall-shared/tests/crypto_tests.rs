#![allow(clippy::unwrap_used, clippy::expect_used)]

use ed25519_dalek::SigningKey;
use ironwall_shared::crypto::{
    sha256_hex, sign_bundle, signing_key_from_hex, verify_bundle, verifying_key_from_hex,
    verifying_key_to_hex, CryptoError, UnsignedConfigBundle,
};
use ironwall_shared::models::{ApplyMode, SetDelta, SetName};

fn test_signing_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn sample_full_reload_bundle() -> UnsignedConfigBundle {
    UnsignedConfigBundle {
        revision: 12,
        apply_mode: ApplyMode::FullReload,
        nftables_conf: Some("flush ruleset\ntable inet filter {}\n".to_string()),
        deltas: vec![],
        issued_at: 1_765_620_500,
    }
}

#[test]
fn sha256_hex_matches_known_vectors() {
    // NIST FIPS 180-4 test vectors for "" and "abc"
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sign_and_verify_full_reload_bundle_succeeds() {
    let signing_key = test_signing_key(7);
    let verifying_key = signing_key.verifying_key();

    let signed = sign_bundle(sample_full_reload_bundle(), &signing_key).unwrap();
    assert_eq!(signed.revision, 12);
    assert_eq!(signed.config_sha256.len(), 64);
    assert_eq!(signed.signature_hex.len(), 128);

    verify_bundle(&signed, &verifying_key).unwrap();
}

#[test]
fn sign_and_verify_set_delta_bundle_succeeds() {
    let signing_key = test_signing_key(9);
    let verifying_key = signing_key.verifying_key();

    let unsigned = UnsignedConfigBundle {
        revision: 13,
        apply_mode: ApplyMode::SetDelta,
        nftables_conf: None,
        deltas: vec![SetDelta {
            set_name: SetName::StaffIps,
            add: vec!["203.0.113.10".to_string()],
            remove: vec![],
        }],
        issued_at: 1_765_620_600,
    };

    let signed = sign_bundle(unsigned, &signing_key).unwrap();
    verify_bundle(&signed, &verifying_key).unwrap();
}

#[test]
fn rejects_corrupted_or_forged_signature() {
    let signing_key = test_signing_key(1);
    let verifying_key = signing_key.verifying_key();
    let other_verifying_key = test_signing_key(2).verifying_key();

    let mut signed = sign_bundle(sample_full_reload_bundle(), &signing_key).unwrap();

    // Wrong verifying key
    assert_eq!(
        verify_bundle(&signed, &other_verifying_key),
        Err(CryptoError::SignatureVerificationFailed)
    );

    // Non-hex signature
    let mut bad_hex = signed.clone();
    bad_hex.signature_hex = "zzzz-not-hex".to_string();
    assert_eq!(
        verify_bundle(&bad_hex, &verifying_key),
        Err(CryptoError::InvalidSignatureEncoding)
    );

    // Truncated signature
    let mut short_sig = signed.clone();
    short_sig.signature_hex = "deadbeef".to_string();
    assert_eq!(
        verify_bundle(&short_sig, &verifying_key),
        Err(CryptoError::InvalidSignatureLength {
            expected: 64,
            actual: 4
        })
    );

    // Flipped byte in valid-length signature
    let mut sig_bytes = hex::decode(&signed.signature_hex).unwrap();
    sig_bytes[0] ^= 0xff;
    signed.signature_hex = hex::encode(sig_bytes);
    assert_eq!(
        verify_bundle(&signed, &verifying_key),
        Err(CryptoError::SignatureVerificationFailed)
    );
}

#[test]
fn rejects_tampered_bundle_payload_or_metadata() {
    let signing_key = test_signing_key(3);
    let verifying_key = signing_key.verifying_key();
    let signed = sign_bundle(sample_full_reload_bundle(), &signing_key).unwrap();

    // Tampered nftables_conf content
    let mut tampered_conf = signed.clone();
    tampered_conf.nftables_conf = Some("flush ruleset\n# injected\n".to_string());
    assert!(matches!(
        verify_bundle(&tampered_conf, &verifying_key),
        Err(CryptoError::ChecksumMismatch { .. })
    ));

    // Tampered revision (metadata covered by signature)
    let mut tampered_rev = signed.clone();
    tampered_rev.revision = 999;
    assert_eq!(
        verify_bundle(&tampered_rev, &verifying_key),
        Err(CryptoError::SignatureVerificationFailed)
    );

    // Tampered issued_at timestamp
    let mut tampered_ts = signed.clone();
    tampered_ts.issued_at += 1;
    assert_eq!(
        verify_bundle(&tampered_ts, &verifying_key),
        Err(CryptoError::SignatureVerificationFailed)
    );

    // Tampered deltas
    let mut tampered_deltas = signed;
    tampered_deltas.deltas.push(SetDelta {
        set_name: SetName::PublicTcpPorts,
        add: vec!["22".to_string()],
        remove: vec![],
    });
    assert!(matches!(
        verify_bundle(&tampered_deltas, &verifying_key),
        Err(CryptoError::ChecksumMismatch { .. })
    ));
}

#[test]
fn key_hex_encoding_roundtrip_and_errors() {
    let seed_hex = hex::encode([42u8; 32]);
    let sk = signing_key_from_hex(&seed_hex).unwrap();
    let vk = sk.verifying_key();

    let vk_hex = verifying_key_to_hex(&vk);
    let vk_decoded = verifying_key_from_hex(&vk_hex).unwrap();
    assert_eq!(vk, vk_decoded);

    assert_eq!(
        signing_key_from_hex("not-hex"),
        Err(CryptoError::InvalidKeyEncoding)
    );
    assert_eq!(
        verifying_key_from_hex("abcd"),
        Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: 2
        })
    );
}
