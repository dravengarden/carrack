//! Collect Linux metrics into bounded, immutable OTLP batches.

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::{
    path::PathBuf,
    time::{Duration, Instant, SystemTime},
};

use anyhow::Context as _;
use clap::Parser;
use telemetry_spool::{
    AgentConfig, BatchIdentity, BatchSpool, CgroupTarget, ExternalMetricSampler,
    ExternalMetricTarget, JournalCollector, JournalConfig, LinuxSampler, LinuxSamplerConfig,
    ObjectRelay, OtlpLogsBatch, OtlpMetricsBatch, ReceiptReporter, ReceiptReporterConfig,
    RelayConfig, ResourceAttribute, SpoolPolicy,
};
use tokio::time::MissedTickBehavior;

#[derive(Debug, Parser)]
#[command(about = "Collect low-cost Linux metrics into bounded OTLP batches")]
struct Arguments {
    /// Optional TOML file; documented low-cost defaults apply when omitted.
    #[arg(long)]
    config: Option<PathBuf>,
}

#[tokio::main(worker_threads = 1)]
#[allow(
    clippy::too_many_lines,
    reason = "the single agent loop keeps collection, sealing, and cursor commit ordering visible"
)]
async fn main() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    let config = match arguments.config {
        Some(path) => AgentConfig::load(&path)
            .with_context(|| format!("load telemetry configuration {}", path.display()))?,
        None => AgentConfig::default(),
    };
    config
        .validate()
        .context("validate telemetry configuration")?;
    let host = config
        .resolved_host_id()
        .context("resolve telemetry host identity")?;
    let sampler = LinuxSampler::new(LinuxSamplerConfig {
        procfs: PathBuf::from(&config.procfs),
        cgroups: config
            .cgroups
            .iter()
            .map(|target| CgroupTarget {
                name: target.name.clone(),
                path: PathBuf::from(&target.path),
            })
            .collect(),
        metrics: config.metrics.clone(),
    })?;
    let spool_directory = PathBuf::from(&config.spool_directory);
    let external_sampler = ExternalMetricSampler::new(
        config
            .external_metrics
            .iter()
            .map(|target| ExternalMetricTarget {
                producer: target.producer.clone(),
                path: PathBuf::from(&target.path),
                maximum_points: target.maximum_points,
                maximum_age_seconds: target.maximum_age_seconds,
            })
            .collect(),
    )?;
    let spool_policy = SpoolPolicy {
        maximum_bytes: config.maximum_spool_bytes,
        maximum_age: Duration::from_secs(config.maximum_spool_days.saturating_mul(86_400)),
        maximum_batch_bytes: config.maximum_batch_bytes,
    };
    let spool = BatchSpool::open(spool_directory.clone(), spool_policy)
        .context("open bounded telemetry spool")?;
    if config.relay.enabled {
        let relay_spool = BatchSpool::open(spool_directory, spool_policy)?;
        let relay = ObjectRelay::new(RelayConfig {
            endpoint: config.relay.endpoint.parse()?,
            bucket: config.relay.bucket.clone(),
            prefix: config.relay.prefix.clone(),
            bytes_per_second: config.relay.bytes_per_second,
            chunk_bytes: config.relay.chunk_bytes,
            receipt_directory: PathBuf::from(&config.spool_directory).join("receipt-outbox"),
            telemetry_pool_id: config.relay.telemetry_pool_id.clone(),
            maximum_receipt_files: config.relay.maximum_receipt_files,
        })?;
        let credential_provider = telemetry_spool::CredentialProvider::from_systemd_credential(
            telemetry_spool::CredentialProviderConfig {
                control_endpoint: config.relay.control_endpoint.parse()?,
                executor_id: config.relay.executor_id.clone(),
                executor_generation: config.relay.executor_generation,
                key_credential: config.relay.executor_key_credential.clone(),
                telemetry_pool_id: config.relay.telemetry_pool_id.clone(),
                bucket: config.relay.bucket.clone(),
            },
        )?;
        let poll = Duration::from_secs(config.relay.poll_seconds);
        tokio::spawn(async move {
            let mut credential_lease = None;
            if let Err(error) = relay_spool.recover_uploads() {
                eprintln!("telemetry upload recovery failed: {error}");
            }
            loop {
                match relay_spool.claim_oldest() {
                    Ok(Some(path)) => {
                        let started = Instant::now();
                        let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis())
                            .unwrap_or(u64::MAX);
                        let refresh = credential_lease.as_ref().is_none_or(
                            |lease: &telemetry_spool::CredentialLease| {
                                lease.expires_at_ms <= now_ms.saturating_add(5 * 60 * 1_000)
                            },
                        );
                        if refresh {
                            let Ok(lease) = credential_provider.fetch().await else {
                                eprintln!(
                                    "{}",
                                    serde_json::json!({"event":"telemetry_upload","outcome":"failed","code":"credential_refresh","elapsed_ms":started.elapsed().as_millis()})
                                );
                                if let Err(release_error) = relay_spool.release_upload(&path) {
                                    eprintln!("telemetry upload release failed: {release_error}");
                                }
                                tokio::time::sleep(poll).await;
                                continue;
                            };
                            credential_lease = Some(lease);
                        }
                        let credentials = &credential_lease
                            .as_ref()
                            .expect("credential lease refreshed")
                            .credentials;
                        let result = relay.relay(&path, credentials).await;
                        eprintln!("{}", upload_event(&result, started.elapsed()));
                        if result.is_err() {
                            // A session may have been revoked or minted from a
                            // parent that does not cover this pool. Discard it
                            // after every failed attempt so recovery does not
                            // wait for the credential expiry horizon. The
                            // sealed local batch remains durable and bounded.
                            credential_lease = None;
                            if let Err(release_error) = relay_spool.release_upload(&path) {
                                eprintln!("telemetry upload release failed: {release_error}");
                            }
                            tokio::time::sleep(poll).await;
                        }
                    }
                    Ok(None) => tokio::time::sleep(poll).await,
                    Err(error) => {
                        eprintln!("telemetry upload queue failed: {error}");
                        tokio::time::sleep(poll).await;
                    }
                }
                tokio::task::yield_now().await;
            }
        });
        if config.relay.report_receipts {
            let reporter = ReceiptReporter::from_systemd_credential(ReceiptReporterConfig {
                control_endpoint: config.relay.control_endpoint.parse()?,
                executor_id: config.relay.executor_id.clone(),
                executor_generation: config.relay.executor_generation,
                receipt_directory: PathBuf::from(&config.spool_directory).join("receipt-outbox"),
                key_credential: config.relay.executor_key_credential.clone(),
            })?;
            let receipt_poll = Duration::from_secs(config.relay.receipt_poll_seconds);
            tokio::spawn(async move {
                loop {
                    match reporter.report_oldest().await {
                        Ok(true) => {}
                        Ok(false) => tokio::time::sleep(receipt_poll).await,
                        Err(error) => {
                            eprintln!("telemetry receipt report failed: {error}");
                            tokio::time::sleep(receipt_poll).await;
                        }
                    }
                    tokio::task::yield_now().await;
                }
            });
        }
    }
    let journal = JournalCollector::new(JournalConfig {
        units: config.journal.units.clone(),
        cursor_path: PathBuf::from(&config.spool_directory).join("journal.cursor"),
        maximum_message_bytes: config.journal.maximum_message_bytes,
        maximum_batch_bytes: config.maximum_batch_bytes.saturating_mul(7) / 8,
    })?;
    let mut resources = config
        .resources
        .iter()
        .map(|(key, value)| ResourceAttribute {
            key: key.clone(),
            value: value.clone(),
        })
        .collect::<Vec<_>>();
    resources.push(ResourceAttribute {
        key: "host.id".to_owned(),
        value: host.clone(),
    });
    resources.push(ResourceAttribute {
        key: "service.name".to_owned(),
        value: "telemetry-spool".to_owned(),
    });

    let mut batch = OtlpMetricsBatch::new(resources.clone());
    let mut batch_start = SystemTime::now();
    let mut batch_started = Instant::now();
    let mut interval = tokio::time::interval(Duration::from_secs(config.sample_seconds));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    eprintln!(
        "telemetry agent ready host={} sample_seconds={} batch_seconds={}",
        host, config.sample_seconds, config.batch_seconds
    );

    loop {
        interval.tick().await;
        let now = SystemTime::now();
        match sampler.sample(now) {
            Ok(points) => {
                for point in points {
                    batch.push(point);
                }
            }
            Err(error) => eprintln!("telemetry sample failed: {error}"),
        }
        match external_sampler.sample(now) {
            Ok(points) => {
                for point in points {
                    batch.push(point);
                }
            }
            Err(error) => eprintln!("external telemetry sample failed: {error}"),
        }
        let encoded = batch.encode();
        if batch_started.elapsed() >= Duration::from_secs(config.batch_seconds)
            || encoded.len() >= config.maximum_batch_bytes.saturating_mul(7) / 8
        {
            if !batch.is_empty() {
                let end = unix_nanos(now)?;
                let start = unix_nanos(batch_start)?;
                spool.seal(
                    &BatchIdentity {
                        host: host.clone(),
                        signal: "metrics".to_owned(),
                        start_unix_nano: start,
                        end_unix_nano: end,
                    },
                    &encoded,
                )?;
                let evicted = spool.enforce_bounds(now)?;
                if evicted.files != 0 {
                    eprintln!(
                        "telemetry spool evicted {} files and {} bytes",
                        evicted.files, evicted.bytes
                    );
                }
                let journal_batch = journal.collect(now)?;
                if !journal_batch.records.is_empty() {
                    let mut logs = OtlpLogsBatch::new(resources.clone());
                    for record in journal_batch.records {
                        logs.push(record);
                    }
                    spool.seal(
                        &BatchIdentity {
                            host: host.clone(),
                            signal: "logs".to_owned(),
                            start_unix_nano: start,
                            end_unix_nano: end,
                        },
                        &logs.encode(),
                    )?;
                    if let Some(cursor) = journal_batch.cursor {
                        journal.commit_cursor(&cursor)?;
                    }
                }
            }
            batch = OtlpMetricsBatch::new(resources.clone());
            batch_start = now;
            batch_started = Instant::now();
        }
    }
}

fn unix_nanos(time: SystemTime) -> anyhow::Result<u64> {
    Ok(time
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_nanos()
        .try_into()?)
}

fn upload_event(
    result: &Result<telemetry_spool::RelayResult, telemetry_spool::relay::Error>,
    elapsed: Duration,
) -> serde_json::Value {
    use telemetry_spool::relay::Error;
    let mut event =
        serde_json::json!({"event":"telemetry_upload","elapsed_ms":elapsed.as_millis()});
    match result {
        Ok(upload) => {
            event["outcome"] = serde_json::json!("succeeded");
            event["code"] = serde_json::json!("none");
            event["bytes"] = serde_json::json!(upload.bytes);
            event["sha256"] = serde_json::json!(upload.sha256);
        }
        Err(error) => {
            event["outcome"] = serde_json::json!("failed");
            let code = match error {
                Error::InvalidConfig | Error::InvalidEndpoint => "configuration",
                Error::MissingCredential(_) => "missing_credential",
                Error::InvalidFileName => "invalid_file_name",
                Error::LocalIntegrity => "local_integrity",
                Error::LocalReceiptConflict => "receipt_conflict",
                Error::ReceiptOutboxFull => "outbox_full",
                Error::LengthOverflow | Error::ObjectTooLarge => "size_limit",
                Error::RemoteStatus(status) => {
                    event["status"] = serde_json::json!(status.as_u16());
                    "remote_status"
                }
                Error::RemoteIntegrity { status, .. } => {
                    event["status"] = serde_json::json!(status.as_u16());
                    "remote_integrity"
                }
                Error::Io(_) => "io",
                Error::Http(e) if e.is_timeout() => "timeout",
                Error::Http(_) => "http",
                Error::Json(_) => "json",
            };
            event["code"] = serde_json::json!(code);
        }
    }
    event
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upload_preserves_remote_status_and_elapsed_time() {
        let event = upload_event(
            &Err(telemetry_spool::relay::Error::RemoteStatus(
                reqwest::StatusCode::FORBIDDEN,
            )),
            Duration::from_millis(42),
        );
        assert_eq!(event["status"], 403);
        assert_eq!(event["code"], "remote_status");
        assert_eq!(event["elapsed_ms"], 42);
    }
}
