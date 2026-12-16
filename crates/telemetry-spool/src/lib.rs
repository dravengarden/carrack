//! Low-cost, bounded OTLP telemetry collection and object-storage relay.

pub mod config;
pub mod credential;
pub mod external_metrics;
pub mod fetch;
pub mod journal;
pub mod linux;
pub mod logs;
pub mod metrics;
pub mod receipt;
pub mod relay;
pub mod spool;
pub mod transport;

pub use config::{AgentConfig, ConfigError, JournalSettings, LinuxMetricSet, RelaySettings};
pub use credential::{CredentialLease, CredentialProvider, CredentialProviderConfig};
pub use external_metrics::{ExternalMetricSampler, ExternalMetricTarget};
pub use journal::{JournalBatch, JournalCollector, JournalConfig};
pub use linux::{CgroupTarget, LinuxSampler, LinuxSamplerConfig};
pub use logs::{LogPoint, OtlpLogsBatch, Severity};
pub use metrics::{MetricKind, MetricPoint, MetricValue, OtlpMetricsBatch, ResourceAttribute};
pub use receipt::{ReceiptReporter, ReceiptReporterConfig};
pub use relay::{Credentials, ObjectRelay, RelayConfig, RelayResult};
pub use spool::{BatchIdentity, BatchSpool, EvictionReport, SealedBatch, SpoolPolicy};
pub use transport::r2_driver_descriptor;
