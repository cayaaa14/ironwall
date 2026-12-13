use std::future::Future;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ironwall_shared::models::{AgentTelemetryReport, SetName};

use crate::nft::parse_nft_set_elements;
use crate::sync::{SyncEngine, SyncOutcome};
use crate::traits::{AgentError, ControlPlaneClient, LogCollector, NftExecutor};

/// Default configuration file path matching `deploy/systemd/ironwall-agent.service`.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/ironwall-agent/config.toml";

/// Parsed command-line arguments for `ironwall-agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCliArgs {
    pub config_path: PathBuf,
}

/// Parses CLI flags for `ironwall-agent` (`--config <path>`, `-c <path>`, `--config=<path>`).
pub fn parse_cli_args<I, S>(args: I) -> Result<AgentCliArgs, AgentError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let _bin = iter.next();
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);

    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        match s {
            "--config" | "-c" => {
                let value = iter.next().ok_or_else(|| {
                    AgentError::Config("missing value after --config / -c".to_string())
                })?;
                let val_str = value.as_ref().trim();
                if val_str.is_empty() {
                    return Err(AgentError::Config(
                        "config path must not be empty".to_string(),
                    ));
                }
                config_path = PathBuf::from(val_str);
            }
            other => {
                if let Some(val) = other.strip_prefix("--config=") {
                    let val_str = val.trim();
                    if val_str.is_empty() {
                        return Err(AgentError::Config(
                            "config path must not be empty".to_string(),
                        ));
                    }
                    config_path = PathBuf::from(val_str);
                } else {
                    return Err(AgentError::Config(format!(
                        "unrecognized CLI argument: {other}"
                    )));
                }
            }
        }
    }

    Ok(AgentCliArgs { config_path })
}

/// Summary of a single Pull Agent poll + telemetry cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleReport {
    pub sync_outcome: SyncOutcome,
    pub telemetry_sent: bool,
    pub events_sent: usize,
}

/// Coordinates periodic configuration sync and telemetry reporting for `ironwall-agent`.
pub struct AgentRunner<N, C, L> {
    engine: SyncEngine<N, C>,
    logs: L,
}

impl<N, C, L> AgentRunner<N, C, L>
where
    N: NftExecutor,
    C: ControlPlaneClient,
    L: LogCollector,
{
    pub fn new(engine: SyncEngine<N, C>, logs: L) -> Self {
        Self { engine, logs }
    }

    pub fn engine(&self) -> &SyncEngine<N, C> {
        &self.engine
    }

    async fn read_dynamic_set(&self, set_name: SetName) -> Vec<String> {
        match self.engine.nft().list_set_json(set_name).await {
            Ok(json) => parse_nft_set_elements(&json, set_name).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    /// Runs one complete sync + telemetry collection & reporting cycle.
    pub async fn run_cycle(&mut self) -> Result<CycleReport, AgentError> {
        let sync_outcome = self.engine.sync_once().await?;

        let banned_ips = self.read_dynamic_set(SetName::BannedIps).await;
        let banned_ipv6 = self.read_dynamic_set(SetName::BannedIpv6).await;
        let knock_allowed_ips = self.read_dynamic_set(SetName::KnockAllowedIps).await;
        let knock_allowed_ipv6 = self.read_dynamic_set(SetName::KnockAllowedIpv6).await;

        let kernel_events = self.logs.read_kernel_events().await.unwrap_or_default();
        let events_sent = kernel_events.len();

        let reported_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
            .unwrap_or(0);

        let report = AgentTelemetryReport {
            active_revision: self.engine.state().active_revision,
            banned_ips,
            banned_ipv6,
            knock_allowed_ips,
            knock_allowed_ipv6,
            kernel_events,
            reported_at,
        };

        self.engine.client().send_telemetry(&report).await?;

        Ok(CycleReport {
            sync_outcome,
            telemetry_sent: true,
            events_sent,
        })
    }

    /// Runs periodic sync + telemetry cycles until `shutdown` completes.
    pub async fn run_until_shutdown<F>(&mut self, poll_interval: Duration, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        let mut interval = tokio::time::interval(poll_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                () = &mut shutdown => {
                    break;
                }
                _ = interval.tick() => {
                    if let Err(err) = self.run_cycle().await {
                        tracing::warn!(error = %err, "ironwall-agent cycle failed");
                    }
                }
            }
        }
    }
}
