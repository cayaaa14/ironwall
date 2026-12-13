#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::header;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;

pub fn extract_cookie(res: &axum::http::Response<Body>) -> String {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").to_string())
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn extract_csrf_from_html(html: &str) -> String {
    let marker = "name=\"_csrf\" value=\"";
    let start = html.find(marker).expect("csrf hidden input missing") + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    html[start..end].to_string()
}

pub fn extract_agent_token(html: &str) -> String {
    let marker = "agent_token = \"";
    let start = html.find(marker).expect("agent_token missing") + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    html[start..end].to_string()
}

pub mod rand_core_compat {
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

/// Generates a 2048-bit RSA keypair and returns `(n_b64url, e_b64url, pkcs8_pem)`.
pub fn generate_rsa_jwk_and_pem() -> (String, String, String) {
    let mut rng = rand_core_compat::OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
    let n_b64 = URL_SAFE_NO_PAD.encode(priv_key.n().to_bytes_be());
    let e_b64 = URL_SAFE_NO_PAD.encode(priv_key.e().to_bytes_be());
    let pem = priv_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .expect("pkcs8 pem")
        .to_string();
    (n_b64, e_b64, pem)
}
