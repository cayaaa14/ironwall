//! Pull Agent library for Ironwall: rootless trait abstractions, Ed25519 bundle
//! verification, dead-man's switch rollback, non-shell `nft`/`journalctl` runners,
//! TOML config loader, and `rustls-tls` Control Plane HTTP client.

pub mod config;
pub mod http_client;
pub mod logs;
pub mod nft;
pub mod sync;
pub mod traits;
