//! Shared domain types, input validators, and Ed25519 bundle signing/verification
//! used by both `ironwall-server` and `ironwall-agent`.

use std::time::{SystemTime, UNIX_EPOCH};

pub mod crypto;
pub mod models;
pub mod validation;

/// Wire protocol version shared by `ironwall-server` and `ironwall-agent`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Returns the current UNIX timestamp in seconds (clamped to `0` if system clock precedes epoch).
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}
