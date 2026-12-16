//! Stable, defaulted configuration for the reusable telemetry agent.

use std::{collections::BTreeMap, fs, path::Path};

use serde::{Deserialize, Serialize};

/// Linux metric groups enabled by the sampler.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent metric groups are intentionally simple TOML feature switches"
)]
pub struct LinuxMetricSet {
    /// Host memory and swap gauges from procfs.
    pub memory: bool,
    /// Host load averages from procfs.
    pub load: bool,
    /// Host interface byte and packet counters from procfs.
    pub network: bool,
    /// Host block-device byte and operation counters from procfs.
    pub disk: bool,
    /// Host CPU, memory, and I/O pressure stall counters.
    pub pressure: bool,
    /// Configured cgroup CPU counters.
    pub cgroup_cpu: bool,
    /// Configured cgroup memory gauges.
    pub cgroup_memory: bool,
    /// Configured cgroup task gauges.
    pub cgroup_tasks: bool,
}

impl Default for LinuxMetricSet {
    fn default() -> Self {
        Self {
            memory: true,
            load: true,
            network: true,
            disk: true,
            pressure: true,
            cgroup_cpu: true,
            cgroup_memory: true,
            cgroup_tasks: true,
        }
    }
}

/// One configured cgroup v2 target.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupConfig {
    /// Stable bounded target name.
    pub name: String,
    /// Absolute cgroup v2 path.
    pub path: String,
}

/// One bounded atomic metrics snapshot produced by a work process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExternalMetricSettings {
    /// Stable producer identity required inside the snapshot.
    pub producer: String,
    /// Absolute JSON snapshot path.
    pub path: String,
    /// Maximum points accepted per sample.
    pub maximum_points: usize,
    /// Maximum observation age before the snapshot fails stale.
    pub maximum_age_seconds: u64,
}

impl Default for ExternalMetricSettings {
    fn default() -> Self {
        Self {
            producer: String::new(),
            path: String::new(),
            maximum_points: 128,
            maximum_age_seconds: 30,
        }
    }
}

/// Scoped journald collection settings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct JournalSettings {
    /// Exact systemd unit allowlist. Empty disables log collection.
    pub units: Vec<String>,
    /// Maximum UTF-8 bytes retained from one message.
    pub maximum_message_bytes: usize,
}

/// Optional low-priority S3-compatible object relay.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelaySettings {
    /// Relay sealed files when true.
    pub enabled: bool,
    /// S3-compatible endpoint, for example an R2 account endpoint.
    pub endpoint: String,
    /// Dedicated telemetry bucket.
    pub bucket: String,
    /// Immutable object prefix.
    pub prefix: String,
    /// Application-level upload ceiling.
    pub bytes_per_second: u64,
    /// Streaming chunk size.
    pub chunk_bytes: usize,
    /// Delay between attempts and idle scans.
    pub poll_seconds: u64,
    /// Registered regional telemetry pool ID.
    pub telemetry_pool_id: String,
    /// Maximum durable metadata receipts awaiting control-plane delivery.
    pub maximum_receipt_files: usize,
    /// Deliver signed receipt metadata to the control plane.
    pub report_receipts: bool,
    /// Carrack control-plane base URL.
    pub control_endpoint: String,
    /// Registered executor ID used in signed requests.
    pub executor_id: String,
    /// Active executor generation used in signed requests.
    pub executor_generation: u64,
    /// systemd credential file name containing a PKCS#8 P-256 PEM private key.
    pub executor_key_credential: String,
    /// Delay between receipt delivery attempts and idle scans.
    pub receipt_poll_seconds: u64,
}

impl Default for RelaySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            bucket: String::new(),
            prefix: "otlp/v1".to_owned(),
            bytes_per_second: 64 * 1024,
            chunk_bytes: 16 * 1024,
            poll_seconds: 30,
            telemetry_pool_id: String::new(),
            maximum_receipt_files: 4096,
            report_receipts: false,
            control_endpoint: String::new(),
            executor_id: String::new(),
            executor_generation: 0,
            executor_key_credential: "carrack-executor-p256-key.pem".to_owned(),
            receipt_poll_seconds: 30,
        }
    }
}

impl Default for JournalSettings {
    fn default() -> Self {
        Self {
            units: Vec::new(),
            maximum_message_bytes: 16 * 1024,
        }
    }
}

/// Complete agent configuration with low-cost defaults.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// Optional host identity. `/etc/machine-id` is used when absent.
    pub host_id: Option<String>,
    /// Local bounded spool directory.
    pub spool_directory: String,
    /// Procfs root.
    pub procfs: String,
    /// Sampling interval.
    pub sample_seconds: u64,
    /// Maximum batch wall time.
    pub batch_seconds: u64,
    /// Maximum total sealed bytes retained locally.
    pub maximum_spool_bytes: u64,
    /// Maximum local batch age.
    pub maximum_spool_days: u64,
    /// Maximum uncompressed OTLP request bytes.
    pub maximum_batch_bytes: usize,
    /// Enabled Linux metric groups.
    pub metrics: LinuxMetricSet,
    /// Fixed OTLP resource attributes.
    pub resources: BTreeMap<String, String>,
    /// Explicit cgroup v2 targets.
    pub cgroups: Vec<CgroupConfig>,
    /// Atomic work-process metric snapshots to ingest.
    pub external_metrics: Vec<ExternalMetricSettings>,
    /// Scoped journald settings.
    pub journal: JournalSettings,
    /// Optional low-priority durable relay.
    pub relay: RelaySettings,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            host_id: None,
            spool_directory: "/var/lib/carrack-telemetry-spool".to_owned(),
            procfs: "/proc".to_owned(),
            sample_seconds: 3,
            batch_seconds: 300,
            maximum_spool_bytes: 256 * 1024 * 1024,
            maximum_spool_days: 7,
            maximum_batch_bytes: 256 * 1024,
            metrics: LinuxMetricSet::default(),
            resources: BTreeMap::new(),
            cgroups: Vec::new(),
            external_metrics: Vec::new(),
            journal: JournalSettings::default(),
            relay: RelaySettings::default(),
        }
    }
}

impl AgentConfig {
    /// Loads TOML configuration, applying defaults to omitted fields.
    ///
    /// # Errors
    ///
    /// Returns an error for inaccessible, malformed, unknown, or invalid input.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(&fs::read_to_string(path)?)?;
        config.validate()?;
        Ok(config)
    }

    /// Validates resource and capacity bounds before sampling begins.
    ///
    /// # Errors
    ///
    /// Returns an error when a required bound is zero or identity is unsafe.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.sample_seconds == 0
            || self.batch_seconds == 0
            || self.maximum_spool_bytes == 0
            || self.maximum_spool_days == 0
            || self.maximum_batch_bytes == 0
            || self.maximum_batch_bytes > 1024 * 1024
        {
            return Err(ConfigError::InvalidBound);
        }
        if self
            .resources
            .iter()
            .any(|(key, value)| !safe_text(key, 128) || !safe_text(value, 1024))
        {
            return Err(ConfigError::InvalidResource);
        }
        if self.external_metrics.len() > 32
            || self.external_metrics.iter().any(|target| {
                target.producer.is_empty()
                    || target.path.is_empty()
                    || !Path::new(&target.path).is_absolute()
                    || target.maximum_points == 0
                    || target.maximum_points > 1024
                    || target.maximum_age_seconds == 0
            })
        {
            return Err(ConfigError::InvalidExternalMetrics);
        }
        if self.relay.enabled
            && (self.relay.endpoint.is_empty()
                || self.relay.bucket.is_empty()
                || self.relay.prefix.trim_matches('/').is_empty()
                || self.relay.bytes_per_second == 0
                || self.relay.chunk_bytes == 0
                || self.relay.chunk_bytes > 64 * 1024
                || self.relay.poll_seconds == 0
                || self.relay.telemetry_pool_id.is_empty()
                || self.relay.maximum_receipt_files == 0)
        {
            return Err(ConfigError::InvalidRelay);
        }
        if self.relay.report_receipts
            && (!self.relay.enabled
                || self.relay.control_endpoint.is_empty()
                || self.relay.executor_id.is_empty()
                || self.relay.executor_generation == 0
                || self.relay.executor_key_credential.is_empty()
                || self.relay.receipt_poll_seconds == 0)
        {
            return Err(ConfigError::InvalidReceiptReporter);
        }
        Ok(())
    }

    /// Resolves configured identity or the machine ID.
    ///
    /// # Errors
    ///
    /// Returns an error when neither identity is valid and readable.
    pub fn resolved_host_id(&self) -> Result<String, ConfigError> {
        let value = match &self.host_id {
            Some(value) => value.clone(),
            None => fs::read_to_string("/etc/machine-id")?.trim().to_owned(),
        };
        if !safe_text(&value, 128) {
            return Err(ConfigError::InvalidHost);
        }
        Ok(value)
    }
}

fn safe_text(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}

/// Configuration failure.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A numeric bound is zero or unreasonably large.
    #[error("invalid agent capacity or interval bound")]
    InvalidBound,
    /// Host identity is empty, too long, or contains control characters.
    #[error("invalid host identity")]
    InvalidHost,
    /// Resource attribute is unsafe or unbounded.
    #[error("invalid resource attribute")]
    InvalidResource,
    /// An external metrics target is unsafe or unbounded.
    #[error("invalid external metrics target")]
    InvalidExternalMetrics,
    /// Enabled relay configuration is missing or unsafe.
    #[error("invalid relay configuration")]
    InvalidRelay,
    /// Enabled receipt reporting is missing identity, endpoint, key, or bounds.
    #[error("invalid receipt reporter configuration")]
    InvalidReceiptReporter,
    /// Configuration file cannot be read.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Configuration TOML is malformed or contains unknown fields.
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn empty_toml_uses_documented_defaults() {
        let config: AgentConfig = toml::from_str("").unwrap();
        assert_eq!(config.sample_seconds, 3);
        assert_eq!(config.batch_seconds, 300);
        assert_eq!(config.maximum_spool_bytes, 256 * 1024 * 1024);
        assert!(config.metrics.memory);
    }

    #[test]
    fn unknown_fields_fail_closed() {
        assert!(toml::from_str::<AgentConfig>("surprise = true").is_err());
    }

    #[test]
    fn checked_in_deployment_configs_remain_valid() {
        let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        AgentConfig::load(&repository.join("config/telemetry-spool/default.toml"))
            .expect("the public telemetry configuration must remain valid");
    }
}
