use serde::Deserialize;
use std::{path::PathBuf, time::Duration};

use crate::work::{DEFAULT_WORKER_TIMEOUT, MAX_WORKER_TIMEOUT, WorkPool};

const MAX_WORKER_SLOTS: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to read config file: {0}")]
    Io(std::io::Error),
    #[error("failed to parse config file; check TOML syntax and required service fields")]
    Toml(toml::de::Error),
}

#[derive(Deserialize)]
pub struct Config {
    pub service: ServiceConfig,
}

#[derive(Deserialize)]
pub struct ServiceConfig {
    pub port: u16,
    pub private_key: String,
    pub bitcoin_network: String,
    #[serde(default = "default_liquid_network")]
    pub liquid_network: String,
    /// Concurrent worker processes. Defaults to the number of available CPUs.
    pub worker_slots: Option<usize>,
    pub worker_timeout_ms: Option<u64>,
    /// Native plugin with custom jets. It runs in workers, which have the rights of the
    /// service's user, so the operator must trust it.
    pub jet_plugin: Option<PathBuf>,
}

impl ServiceConfig {
    pub fn work_pool(&self) -> Result<WorkPool, String> {
        let slots = self.worker_slots.unwrap_or_else(WorkPool::default_size);
        if !(1..=MAX_WORKER_SLOTS).contains(&slots) {
            return Err(format!("worker_slots must be 1 to {MAX_WORKER_SLOTS}"));
        }
        let timeout = self
            .worker_timeout_ms
            .map_or(DEFAULT_WORKER_TIMEOUT, Duration::from_millis);
        if timeout.is_zero() || timeout > MAX_WORKER_TIMEOUT {
            return Err(format!(
                "worker_timeout_ms must be 1 to {}",
                MAX_WORKER_TIMEOUT.as_millis()
            ));
        }
        Ok(WorkPool::new(slots, timeout))
    }
}

fn default_liquid_network() -> String {
    "liquidtestnet".into()
}

impl Config {
    pub fn from_file(path: PathBuf) -> Result<Self, Error> {
        let contents = std::fs::read_to_string(path).map_err(Error::Io)?;
        let config: Config = toml::from_str(&contents).map_err(Error::Toml)?;

        Ok(config)
    }
}
