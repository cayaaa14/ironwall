//! Shared domain types, input validators, and Ed25519 bundle signing/verification
//! used by both `ironwall-server` and `ironwall-agent`.

pub mod crypto;
pub mod models;
pub mod validation;

/// Wire protocol version shared by `ironwall-server` and `ironwall-agent`.
pub const PROTOCOL_VERSION: u32 = 1;
