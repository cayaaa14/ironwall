use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ironwall_server::auth::{GoogleOidcConfig, GoogleOidcProvider, OidcProvider};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::Serialize;
use serde_json::json;
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockGoogleState {
    issuer: String,
    n_b64: String,
    e_b64: String,
    id_token: String,
}

#[derive(Serialize)]
struct MockIdClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    email: String,
    email_verified: bool,
    hd: Option<String>,
    nonce: String,
}

async fn start_mock_google(
    aud: &str,
    nonce: &str,
    email: &str,
    email_verified: bool,
    hd: Option<&str>,
) -> String {
    let mut rng = rand_core_compat::OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
    let n_b64 = URL_SAFE_NO_PAD.encode(priv_key.n().to_bytes_be());
    let e_b64 = URL_SAFE_NO_PAD.encode(priv_key.e().to_bytes_be());
    let pem = priv_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .expect("pkcs8 pem");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");

    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let claims = MockIdClaims {
        iss: issuer.clone(),
        sub: "google-sub-123".to_string(),
        aud: aud.to_string(),
        exp,
        email: email.to_string(),
        email_verified,
        hd: hd.map(ToString::to_string),
        nonce: nonce.to_string(),
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-kid-1".to_string());
    let enc_key = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key");
    let id_token = encode(&header, &claims, &enc_key).expect("jwt encode");

    let state = MockGoogleState {
        issuer: issuer.clone(),
        n_b64,
        e_b64,
        id_token,
    };

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(s): State<MockGoogleState>| async move {
                Json(json!({
                    "issuer": s.issuer,
                    "authorization_endpoint": format!("{}/auth", s.issuer),
                    "token_endpoint": format!("{}/token", s.issuer),
                    "jwks_uri": format!("{}/jwks", s.issuer),
                }))
            }),
        )
        .route(
            "/jwks",
            get(|State(s): State<MockGoogleState>| async move {
                Json(json!({
                    "keys": [{
                        "kty": "RSA",
                        "alg": "RS256",
                        "use": "sig",
                        "kid": "test-kid-1",
                        "n": s.n_b64,
                        "e": s.e_b64,
                    }]
                }))
            }),
        )
        .route(
            "/token",
            post(|State(s): State<MockGoogleState>| async move {
                Json(json!({
                    "access_token": "mock-access-token",
                    "token_type": "Bearer",
                    "id_token": s.id_token,
                }))
            }),
        )
        .with_state(state);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    issuer
}

mod rand_core_compat {
    use rsa::rand_core::{CryptoRng, Error, RngCore};

    pub struct OsRng;

    impl RngCore for OsRng {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            getrandom::getrandom(dest).expect("getrandom");
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            getrandom::getrandom(dest)
                .map_err(|_| Error::from(core::num::NonZeroU32::new(1).unwrap()))
        }
    }

    impl CryptoRng for OsRng {}
}

#[tokio::test]
async fn google_oidc_provider_starts_pkce_login_and_verifies_rs256_id_token() {
    let issuer = start_mock_google(
        "ironwall-client-id",
        "expected-nonce-xyz",
        "ops@example.com",
        true,
        Some("example.com"),
    )
    .await;

    let provider = GoogleOidcProvider::new(GoogleOidcConfig {
        client_id: "ironwall-client-id".to_string(),
        client_secret: "ironwall-client-secret".to_string(),
        redirect_uri: "https://ironwall.example.internal/auth/google/callback".to_string(),
        issuer_url: issuer,
    })
    .unwrap();

    let req = provider.start_login().unwrap();
    assert!(!req.state.is_empty());
    assert!(!req.nonce.is_empty());
    assert!(!req.pkce_verifier.is_empty());
    assert!(req.auth_url.contains("code_challenge_method=S256"));
    assert!(req.auth_url.contains("client_id=ironwall-client-id"));

    let claims = provider
        .exchange_code("mock-auth-code", &req.pkce_verifier)
        .await
        .unwrap();
    assert_eq!(claims.email, "ops@example.com");
    assert!(claims.email_verified);
    assert_eq!(claims.hosted_domain.as_deref(), Some("example.com"));
    assert_eq!(claims.nonce, "expected-nonce-xyz");
}

#[tokio::test]
async fn google_oidc_provider_rejects_mismatched_audience() {
    let issuer = start_mock_google(
        "wrong-client-id",
        "expected-nonce-xyz",
        "ops@example.com",
        true,
        Some("example.com"),
    )
    .await;

    let provider = GoogleOidcProvider::new(GoogleOidcConfig {
        client_id: "ironwall-client-id".to_string(),
        client_secret: "ironwall-client-secret".to_string(),
        redirect_uri: "https://ironwall.example.internal/auth/google/callback".to_string(),
        issuer_url: issuer,
    })
    .unwrap();

    let res = provider
        .exchange_code("mock-auth-code", "mock-verifier")
        .await;
    assert!(res.is_err(), "ID token with wrong aud must be rejected");
}
