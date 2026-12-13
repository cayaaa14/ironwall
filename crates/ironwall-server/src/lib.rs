//! Control Plane library for Ironwall: SQLite state repository, 3-layer set
//! inheritance resolver, MiniJinja `nftables.conf` generator, `SetDelta` diffing,
//! Ed25519 key management, rollout service, hybrid admin auth, Axum Agent API,
//! and Askama/HTMX Admin Web UI.

pub mod api;
pub mod auth;
pub mod db;
pub mod diff;
pub mod generator;
pub mod keys;
pub mod resolver;
pub mod rollout;
pub mod web;
