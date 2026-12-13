use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use ironwall_shared::crypto::verifying_key_from_hex;
use serde::Deserialize;

use crate::traits::AgentError;

fn default_conf_path() -> PathBuf {
    PathBuf::from("/var/lib/ironwall-agent/nftables.conf")
}

fn default_state_path() -> PathBuf {
    PathBuf::from("/var/lib/ironwall-agent/state.json")
}

fn default_cursor_path() -> PathBuf {
    PathBuf::from("/var/lib/ironwall-agent/journal.cursor")
}

fn default_poll_interval_secs() -> u64 {
    30
}

fn default_confirm_timeout_secs() -> u64 {
    30
}

/// Configuration loaded from `config.toml` for `ironwall-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentConfig {
    pub control_plane_url: String,
    pub agent_token: String,
    pub verifying_key_hex: String,
    #[serde(default = "default_conf_path")]
    pub conf_path: PathBuf,
    #[serde(default = "default_state_path")]
    pub state_path: PathBuf,
    #[serde(default = "default_cursor_path")]
    pub cursor_path: PathBuf,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_confirm_timeout_secs")]
    pub confirm_timeout_secs: u64,
}

impl AgentConfig {
    /// Parses and validates an [`AgentConfig`] from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, AgentError> {
        let cfg: Self = toml::from_str(input)
            .map_err(|err| AgentError::Config(format!("invalid TOML config: {err}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads and validates an [`AgentConfig`] from disk.
    pub fn from_file(path: &Path) -> Result<Self, AgentError> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Validates required fields and Ed25519 verifying key encoding.
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.control_plane_url.trim().is_empty() {
            return Err(AgentError::Config(
                "control_plane_url must not be empty".to_string(),
            ));
        }
        if self.agent_token.trim().is_empty() {
            return Err(AgentError::Config(
                "agent_token must not be empty".to_string(),
            ));
        }
        if self.poll_interval_secs == 0 {
            return Err(AgentError::Config(
                "poll_interval_secs must be greater than 0".to_string(),
            ));
        }
        if self.confirm_timeout_secs == 0 {
            return Err(AgentError::Config(
                "confirm_timeout_secs must be greater than 0".to_string(),
            ));
        }
        let _ = self.verifying_key()?;
        Ok(())
    }

    /// Decodes the configured Ed25519 public verifying key.
    pub fn verifying_key(&self) -> Result<VerifyingKey, AgentError> {
        verifying_key_from_hex(self.verifying_key_hex.trim())
            .map_err(|err| AgentError::Config(format!("invalid verifying_key_hex: {err}")))
    }
}
