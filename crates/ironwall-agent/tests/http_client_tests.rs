#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;

use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use ironwall_agent::config::AgentConfig;
use ironwall_agent::http_client::HttpControlPlaneClient;
use ironwall_agent::traits::ControlPlaneClient;
use ironwall_shared::crypto::{sign_bundle, verifying_key_to_hex, UnsignedConfigBundle};
use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, ApplyMode, ConfirmStatus,
};
use tokio::net::TcpListener;

#[test]
fn parses_valid_toml_config_and_rejects_invalid_verifying_key() {
    let vk_hex = verifying_key_to_hex(&SigningKey::from_bytes(&[5u8; 32]).verifying_key());
    let toml_str = format!(
        r#"
control_plane_url = "https://fw.example.internal"
agent_token = "iw_secret_123"
verifying_key_hex = "{vk_hex}"
conf_path = "/etc/nftables.conf"
poll_interval_secs = 15
confirm_timeout_secs = 25
"#
    );

    let cfg = AgentConfig::from_toml_str(&toml_str).unwrap();
    assert_eq!(cfg.control_plane_url, "https://fw.example.internal");
    assert_eq!(cfg.poll_interval_secs, 15);
    assert_eq!(cfg.confirm_timeout_secs, 25);
    assert!(cfg.verifying_key().is_ok());

    let bad_toml = r#"
control_plane_url = "https://fw.example.internal"
agent_token = "iw_secret_123"
verifying_key_hex = "not-a-valid-hex-key"
"#;
    assert!(AgentConfig::from_toml_str(bad_toml).is_err());
}

#[tokio::test]
async fn http_client_communicates_with_local_mock_axum_server() {
    let sk = SigningKey::from_bytes(&[6u8; 32]);
    let signed_bundle = sign_bundle(
        UnsignedConfigBundle {
            revision: 4,
            apply_mode: ApplyMode::FullReload,
            nftables_conf: Some("flush ruleset\n".to_string()),
            deltas: vec![],
            issued_at: 1_765_640_500,
        },
        &sk,
    )
    .unwrap();

    let manifest = AgentManifest {
        revision: 4,
        config_sha256: signed_bundle.config_sha256.clone(),
        apply_mode: ApplyMode::FullReload,
        issued_at: 1_765_640_500,
    };

    let manifest_clone = manifest.clone();
    let bundle_clone = signed_bundle.clone();

    let app = Router::new()
        .route(
            "/api/v1/agent/manifest",
            get(move || {
                let m = manifest_clone.clone();
                async move { Json(m) }
            }),
        )
        .route(
            "/api/v1/agent/bundle",
            get(move || {
                let b = bundle_clone.clone();
                async move { Json(b) }
            }),
        )
        .route("/api/v1/agent/confirm", post(|| async { "ok" }))
        .route("/api/v1/agent/telemetry", post(|| async { "ok" }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client =
        HttpControlPlaneClient::new(format!("http://{addr}"), "test-token".to_string()).unwrap();

    let got_manifest = client.fetch_manifest(None).await.unwrap();
    assert_eq!(got_manifest, manifest);

    let got_bundle = client.fetch_bundle().await.unwrap();
    assert_eq!(got_bundle, signed_bundle);

    client
        .confirm(&AgentConfirmRequest {
            revision: 4,
            config_sha256: signed_bundle.config_sha256,
            status: ConfirmStatus::Applied,
            error_message: None,
        })
        .await
        .unwrap();

    client
        .send_telemetry(&AgentTelemetryReport {
            active_revision: 4,
            banned_ips: vec![],
            banned_ipv6: vec![],
            knock_allowed_ips: vec![],
            knock_allowed_ipv6: vec![],
            kernel_events: vec![],
            reported_at: 1_765_640_510,
        })
        .await
        .unwrap();

    handle.abort();
}
