//! Control Plane library for Ironwall: SQLite state repository, 3-layer set
//! inheritance resolver, MiniJinja `nftables.conf` generator, `SetDelta` diffing,
//! Ed25519 key management, rollout service, and Axum Control Plane API.

pub mod api;
pub mod db;
pub mod diff;
pub mod generator;
pub mod keys;
pub mod resolver;
pub mod rollout;
