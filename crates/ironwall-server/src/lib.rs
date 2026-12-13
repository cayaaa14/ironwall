//! Control Plane library for Ironwall: SQLite state repository, 3-layer set
//! inheritance resolver, MiniJinja `nftables.conf` generator, and `SetDelta` diffing.

pub mod db;
pub mod diff;
pub mod generator;
pub mod resolver;
