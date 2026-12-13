use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::auth::{generate_random_hex, AuthError};

/// Default Google OIDC issuer URL.
pub const GOOGLE_ISSUER_URL: &str = "https://accounts.google.com";

const OIDC_CACHE_TTL: Duration = Duration::from_secs(300);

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

/// Configuration for [`GoogleOidcProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleOidcConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub issuer_url: String,
}

#[derive(Debug, Clone, Deserialize)]
struct OidcDiscoveryDoc {
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Debug, Deserialize)]
struct OidcTokenResponse {
    id_token: String,
}

#[derive(Debug, Clone, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkKey {
    kty: String,
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedOidcMetadata {
    discovery: OidcDiscoveryDoc,
    jwks: JwksDocument,
    fetched_at: Instant,
}

#[derive(Debug, Deserialize)]
struct GoogleIdTokenClaims {
    email: String,
    #[serde(default)]
    email_verified: bool,
    #[serde(default)]
    hd: Option<String>,
    #[serde(default)]
    nonce: String,
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", byte));
            }
        }
    }
    out
}

/// Real Google OIDC + PKCE (S256) provider backed by `reqwest` (`rustls-tls`),
/// explicit timeouts, TTL discovery/JWKS cache with automatic key-rotation refresh,
/// and `jsonwebtoken` RS256 JWKS verification (zero OpenSSL).
#[derive(Debug, Clone)]
pub struct GoogleOidcProvider {
    config: GoogleOidcConfig,
    http: reqwest::Client,
    cache: Arc<RwLock<Option<CachedOidcMetadata>>>,
}

impl GoogleOidcProvider {
    pub fn new(config: GoogleOidcConfig) -> Result<Self, AuthError> {
        if config.client_id.trim().is_empty()
            || config.client_secret.trim().is_empty()
            || config.redirect_uri.trim().is_empty()
            || config.issuer_url.trim().is_empty()
        {
            return Err(AuthError::OidcConfig(
                "client_id, client_secret, redirect_uri, and issuer_url must be non-empty"
                    .to_string(),
            ));
        }

        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| AuthError::OidcConfig(err.to_string()))?;

        Ok(Self {
            config,
            http,
            cache: Arc::new(RwLock::new(None)),
        })
    }

    fn authorization_endpoint(&self) -> String {
        let base = self.config.issuer_url.trim_end_matches('/');
        if base == GOOGLE_ISSUER_URL {
            format!("{base}/o/oauth2/v2/auth")
        } else {
            format!("{base}/auth")
        }
    }

    async fn fetch_metadata(&self) -> Result<CachedOidcMetadata, AuthError> {
        let issuer = self.config.issuer_url.trim_end_matches('/');
        let discovery_url = format!("{issuer}/.well-known/openid-configuration");
        let discovery: OidcDiscoveryDoc = self
            .http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|err| AuthError::OidcExchange(format!("discovery request failed: {err}")))?
            .error_for_status()
            .map_err(|err| AuthError::OidcExchange(format!("discovery HTTP error: {err}")))?
            .json()
            .await
            .map_err(|err| AuthError::OidcExchange(format!("invalid discovery JSON: {err}")))?;

        let jwks = self.fetch_jwks(&discovery.jwks_uri).await?;
        Ok(CachedOidcMetadata {
            discovery,
            jwks,
            fetched_at: Instant::now(),
        })
    }

    async fn fetch_jwks(&self, jwks_uri: &str) -> Result<JwksDocument, AuthError> {
        self.http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|err| AuthError::OidcExchange(format!("JWKS request failed: {err}")))?
            .error_for_status()
            .map_err(|err| AuthError::OidcExchange(format!("JWKS HTTP error: {err}")))?
            .json()
            .await
            .map_err(|err| AuthError::OidcExchange(format!("invalid JWKS JSON: {err}")))
    }

    async fn get_or_load_metadata(&self) -> Result<CachedOidcMetadata, AuthError> {
        {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.fetched_at.elapsed() < OIDC_CACHE_TTL {
                    return Ok(cached.clone());
                }
            }
        }
        let fresh = self.fetch_metadata().await?;
        let mut guard = self.cache.write().await;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn refresh_jwks(&self, jwks_uri: &str) -> Result<JwksDocument, AuthError> {
        let fresh_jwks = self.fetch_jwks(jwks_uri).await?;
        let mut guard = self.cache.write().await;
        if let Some(cached) = guard.as_mut() {
            cached.jwks = fresh_jwks.clone();
            cached.fetched_at = Instant::now();
        }
        Ok(fresh_jwks)
    }

    fn find_rsa_jwk<'a>(jwks: &'a JwksDocument, kid: Option<&str>) -> Option<&'a JwkKey> {
        jwks.keys.iter().find(|k| {
            k.kty == "RSA"
                && match (kid, k.kid.as_deref()) {
                    (Some(expected), Some(actual)) => expected == actual,
                    (None, _) => true,
                    _ => false,
                }
        })
    }
}

#[async_trait]
impl OidcProvider for GoogleOidcProvider {
    fn start_login(&self) -> Result<OidcAuthRequest, AuthError> {
        let state = generate_random_hex(32)?;
        let nonce = generate_random_hex(32)?;

        let mut verifier_bytes = [0u8; 32];
        getrandom::getrandom(&mut verifier_bytes)
            .map_err(|err| AuthError::Random(err.to_string()))?;
        let pkce_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
        let challenge_digest = Sha256::digest(pkce_verifier.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(challenge_digest);

        let auth_endpoint = self.authorization_endpoint();
        let auth_url = format!(
            "{auth_endpoint}?response_type=code&scope=openid%20email&client_id={}&redirect_uri={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            percent_encode(&self.config.client_id),
            percent_encode(&self.config.redirect_uri),
            percent_encode(&state),
            percent_encode(&nonce),
            percent_encode(&code_challenge),
        );

        Ok(OidcAuthRequest {
            auth_url,
            state,
            nonce,
            pkce_verifier,
        })
    }

    async fn exchange_code(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<OidcUserClaims, AuthError> {
        let issuer = self.config.issuer_url.trim_end_matches('/');
        let metadata = self.get_or_load_metadata().await?;

        let mut form = HashMap::new();
        form.insert("grant_type", "authorization_code");
        form.insert("code", code);
        form.insert("client_id", self.config.client_id.as_str());
        form.insert("client_secret", self.config.client_secret.as_str());
        form.insert("redirect_uri", self.config.redirect_uri.as_str());
        form.insert("code_verifier", pkce_verifier);

        let token_resp: OidcTokenResponse = self
            .http
            .post(&metadata.discovery.token_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|err| AuthError::OidcExchange(format!("token request failed: {err}")))?
            .error_for_status()
            .map_err(|err| AuthError::OidcExchange(format!("token HTTP error: {err}")))?
            .json()
            .await
            .map_err(|err| AuthError::OidcExchange(format!("invalid token JSON: {err}")))?;

        let header = decode_header(&token_resp.id_token)
            .map_err(|err| AuthError::OidcExchange(format!("invalid JWT header: {err}")))?;

        let mut jwks = metadata.jwks;
        if Self::find_rsa_jwk(&jwks, header.kid.as_deref()).is_none() {
            jwks = self.refresh_jwks(&metadata.discovery.jwks_uri).await?;
        }

        let jwk = Self::find_rsa_jwk(&jwks, header.kid.as_deref())
            .ok_or_else(|| AuthError::OidcExchange("matching RSA JWK not found".to_string()))?;

        let (Some(n), Some(e)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
            return Err(AuthError::OidcExchange(
                "RSA JWK missing n or e components".to_string(),
            ));
        };

        let decoding_key = DecodingKey::from_rsa_components(n, e)
            .map_err(|err| AuthError::OidcExchange(format!("invalid RSA key: {err}")))?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[self.config.client_id.as_str()]);
        validation.set_issuer(&[issuer]);

        let token_data =
            decode::<GoogleIdTokenClaims>(&token_resp.id_token, &decoding_key, &validation)
                .map_err(|err| {
                    AuthError::OidcExchange(format!("ID token verification failed: {err}"))
                })?;

        Ok(OidcUserClaims {
            email: token_data.claims.email,
            email_verified: token_data.claims.email_verified,
            hosted_domain: token_data.claims.hd,
            nonce: token_data.claims.nonce,
        })
    }
}
