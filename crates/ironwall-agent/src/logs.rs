use std::path::PathBuf;

use async_trait::async_trait;
use ironwall_shared::models::{KernelEvent, KernelEventKind};
use serde_json::Value;
use tokio::process::Command;

use crate::traits::{AgentError, LogCollector};

/// Parses newline-delimited `journalctl -k -o json` output into structured Ironwall [`KernelEvent`]s.
pub fn parse_journalctl_json_lines(jsonl: &str) -> Vec<KernelEvent> {
    let mut events = Vec::new();

    for line in jsonl.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(message) = entry.get("MESSAGE").and_then(Value::as_str) else {
            continue;
        };

        let kind = if message.contains("nft-internal-deny:") {
            KernelEventKind::InternalDeny
        } else if message.contains("nft-trap-ban:") {
            KernelEventKind::TrapBan
        } else if message.contains("nft-knock-ok:") {
            KernelEventKind::KnockOk
        } else {
            continue;
        };

        let Some(source_ip) = extract_kv(message, "SRC=") else {
            continue;
        };
        let dest_port = extract_kv(message, "DPT=").and_then(|v| v.parse::<u16>().ok());

        let observed_at = entry
            .get("__REALTIME_TIMESTAMP")
            .and_then(Value::as_str)
            .and_then(|ts| ts.parse::<i64>().ok())
            .map(|micros| micros / 1_000_000)
            .unwrap_or(0);

        events.push(KernelEvent {
            kind,
            source_ip: source_ip.to_string(),
            dest_port,
            observed_at,
            raw_line: Some(message.to_string()),
        });
    }

    events
}

fn extract_kv<'a>(message: &'a str, key: &str) -> Option<&'a str> {
    message
        .split_whitespace()
        .find_map(|token| token.strip_prefix(key))
}

/// Real non-shell kernel log collector invoking `/usr/bin/journalctl` directly with argument arrays.
#[derive(Debug, Clone)]
pub struct SystemLogCollector {
    journalctl_bin: PathBuf,
    since_window: String,
    cursor_file: Option<PathBuf>,
}

impl Default for SystemLogCollector {
    fn default() -> Self {
        Self {
            journalctl_bin: PathBuf::from("/usr/bin/journalctl"),
            since_window: "-5min".to_string(),
            cursor_file: None,
        }
    }
}

impl SystemLogCollector {
    pub fn new(journalctl_bin: PathBuf, since_window: String) -> Self {
        Self {
            journalctl_bin,
            since_window,
            cursor_file: None,
        }
    }

    /// Configures a persistent `--cursor-file` path so `journalctl` deduplicates events across poll cycles.
    pub fn with_cursor_file(mut self, path: PathBuf) -> Self {
        self.cursor_file = Some(path);
        self
    }

    /// Builds the exact non-shell argument list passed to `journalctl`.
    pub fn build_journalctl_args(&self) -> Vec<String> {
        let mut args = vec![
            "-k".to_string(),
            "-o".to_string(),
            "json".to_string(),
            "--no-pager".to_string(),
        ];
        if let Some(cursor) = &self.cursor_file {
            args.push("--cursor-file".to_string());
            args.push(cursor.display().to_string());
        } else {
            args.push("--since".to_string());
            args.push(self.since_window.clone());
        }
        args
    }
}

#[async_trait]
impl LogCollector for SystemLogCollector {
    async fn read_kernel_events(&self) -> Result<Vec<KernelEvent>, AgentError> {
        let args = self.build_journalctl_args();
        let output = Command::new(&self.journalctl_bin)
            .args(&args)
            .output()
            .await
            .map_err(|err| {
                AgentError::LogCollection(format!("failed to invoke journalctl: {err}"))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AgentError::LogCollection(stderr.trim().to_string()));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_journalctl_json_lines(&stdout))
    }
}
