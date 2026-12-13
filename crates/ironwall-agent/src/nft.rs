use std::path::PathBuf;
use std::process::Stdio;

use async_trait::async_trait;
use ironwall_shared::models::{SetDelta, SetName};
use ironwall_shared::validation::validate_set_entry;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::traits::{AgentError, NftExecutor};

/// Wraps raw `nft list ruleset` output with a leading `flush ruleset` line so
/// applying the snapshot during dead-man's switch rollback atomically replaces
/// (rather than merges on top of) the broken ruleset.
pub fn build_rollback_snapshot(raw_ruleset: &str) -> String {
    let trimmed = raw_ruleset.trim();
    if trimmed.is_empty() {
        return "flush ruleset\n".to_string();
    }
    if trimmed.starts_with("flush ruleset") {
        return raw_ruleset.to_string();
    }
    format!("flush ruleset\n{raw_ruleset}")
}

/// Parses elements from `nft -j list set inet filter <set_name>` JSON output.
pub fn parse_nft_set_elements(
    json_output: &str,
    set_name: SetName,
) -> Result<Vec<String>, AgentError> {
    let root: Value = serde_json::from_str(json_output)?;
    let Some(items) = root.get("nftables").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };

    let target_name = set_name.as_nft_name();
    let mut elements = Vec::new();

    for item in items {
        let Some(set_obj) = item.get("set") else {
            continue;
        };
        if set_obj.get("name").and_then(Value::as_str) != Some(target_name) {
            continue;
        }
        let Some(elem_arr) = set_obj.get("elem").and_then(Value::as_array) else {
            continue;
        };
        for elem in elem_arr {
            if let Some(s) = elem.as_str() {
                elements.push(s.to_string());
            } else if let Some(val) = elem
                .get("elem")
                .and_then(|inner| inner.get("val"))
                .and_then(Value::as_str)
            {
                elements.push(val.to_string());
            }
        }
    }

    Ok(elements)
}

/// Real non-shell `nftables` executor invoking `/usr/sbin/nft` directly with argument arrays.
#[derive(Debug, Clone)]
pub struct SystemNftExecutor {
    nft_bin: PathBuf,
}

impl Default for SystemNftExecutor {
    fn default() -> Self {
        Self {
            nft_bin: PathBuf::from("/usr/sbin/nft"),
        }
    }
}

impl SystemNftExecutor {
    pub fn new(nft_bin: PathBuf) -> Self {
        Self { nft_bin }
    }

    async fn run_with_stdin(&self, args: &[&str], stdin_data: &str) -> Result<String, AgentError> {
        let mut child = Command::new(&self.nft_bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| AgentError::NftCommand(format!("failed to spawn nft: {err}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_data.as_bytes())
                .await
                .map_err(|err| {
                    AgentError::NftCommand(format!("failed to write nft stdin: {err}"))
                })?;
        }

        let output = child
            .wait_with_output()
            .await
            .map_err(|err| AgentError::NftCommand(format!("failed to wait on nft: {err}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AgentError::NftCommand(stderr.trim().to_string()));
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

#[async_trait]
impl NftExecutor for SystemNftExecutor {
    async fn check(&self, conf_content: &str) -> Result<(), AgentError> {
        self.run_with_stdin(&["-c", "-f", "-"], conf_content)
            .await?;
        Ok(())
    }

    async fn apply(&self, conf_content: &str) -> Result<(), AgentError> {
        self.run_with_stdin(&["-f", "-"], conf_content).await?;
        Ok(())
    }

    async fn snapshot(&self) -> Result<String, AgentError> {
        let output = Command::new(&self.nft_bin)
            .args(["list", "ruleset"])
            .output()
            .await
            .map_err(|err| AgentError::NftCommand(format!("failed to run nft snapshot: {err}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AgentError::NftCommand(stderr.trim().to_string()));
        }

        let raw = String::from_utf8_lossy(&output.stdout);
        Ok(build_rollback_snapshot(&raw))
    }

    async fn apply_delta(&self, deltas: &[SetDelta]) -> Result<(), AgentError> {
        let mut batch = String::new();
        for delta in deltas {
            let set_name = delta.set_name.as_nft_name();
            if !delta.add.is_empty() {
                let mut safe_vals = Vec::with_capacity(delta.add.len());
                for raw in &delta.add {
                    let validated = validate_set_entry(delta.set_name, raw)
                        .map_err(|e| AgentError::NftCommand(e.to_string()))?;
                    safe_vals.push(validated);
                }
                batch.push_str(&format!(
                    "add element inet filter {set_name} {{ {} }}\n",
                    safe_vals.join(", ")
                ));
            }
            if !delta.remove.is_empty() {
                let mut safe_vals = Vec::with_capacity(delta.remove.len());
                for raw in &delta.remove {
                    let validated = validate_set_entry(delta.set_name, raw)
                        .map_err(|e| AgentError::NftCommand(e.to_string()))?;
                    safe_vals.push(validated);
                }
                batch.push_str(&format!(
                    "delete element inet filter {set_name} {{ {} }}\n",
                    safe_vals.join(", ")
                ));
            }
        }

        if !batch.is_empty() {
            self.run_with_stdin(&["-f", "-"], &batch).await?;
        }
        Ok(())
    }

    async fn list_set_json(&self, set_name: SetName) -> Result<String, AgentError> {
        let output = Command::new(&self.nft_bin)
            .args([
                "-j",
                "list",
                "set",
                "inet",
                "filter",
                set_name.as_nft_name(),
            ])
            .output()
            .await
            .map_err(|err| AgentError::NftCommand(format!("failed to list nft set: {err}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AgentError::NftCommand(stderr.trim().to_string()));
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}
