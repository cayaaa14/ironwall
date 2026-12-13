//! Pull Agent library for Ironwall: rootless trait abstractions, Ed25519 bundle
//! verification, dead-man's switch rollback, non-shell `nft`/`journalctl` runners,
//! TOML config loader, `rustls-tls` Control Plane HTTP client, and daemon runner.

pub mod config;
pub mod http_client;
pub mod logs;
pub mod nft;
pub mod runner;
pub mod sync;
pub mod traits;
