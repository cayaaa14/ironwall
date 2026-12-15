//! Control Plane library for Ironwall: SQLite state repository, 3-layer set
//! inheritance resolver, MiniJinja `nftables.conf` generator, `SetDelta` diffing,
//! Bearer token hashing, revision publishing service, hybrid admin auth, persistent
//! SQLite session store, Manual Pull API, Admin JSON API, and daemon app builder.

pub mod admin_api;
pub mod app;
pub mod auth;
pub mod db;
pub mod diff;
pub mod generator;
pub mod keys;
pub mod pull_api;
pub mod resolver;
pub mod rollout;
pub mod session_store;
pub mod web;
