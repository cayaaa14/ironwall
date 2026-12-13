//! Control Plane library for Ironwall: SQLite state repository, 3-layer set
//! inheritance resolver, MiniJinja `nftables.conf` generator, `SetDelta` diffing,
//! Ed25519 key management, rollout service, hybrid admin auth, persistent SQLite
//! session store, Axum Agent API, Askama/HTMX Admin Web UI, and daemon app builder.

pub mod api;
pub mod app;
pub mod auth;
pub mod db;
pub mod diff;
pub mod generator;
pub mod keys;
pub mod resolver;
pub mod rollout;
pub mod session_store;
pub mod web;
