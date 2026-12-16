//! Bounded ingestion of atomic metric snapshots written by work processes.

use std::{collections::BTreeMap, fs, path::PathBuf, time::SystemTime};

use serde::Deserialize;

use crate::metrics::{MetricKind, MetricPoint, MetricValue, ResourceAttribute};

const SCHEMA: &str = "carrack-executor-metrics/v1";
const MAXIMUM_SNAPSHOT_BYTES: u64 = 256 * 1024;

/// One allowlisted atomic snapshot produced by an executor work process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalMetricTarget {
    /// Stable bounded producer name attached to every point.
    pub producer: String,
    /// Absolute JSON snapshot path.
    pub path: PathBuf,
    /// Maximum accepted points in one snapshot.
    pub maximum_points: usize,
    /// Maximum accepted observation age.
    pub maximum_age_seconds: u64,
}

/// Stateless reader for externally produced cumulative counters and gauges.
pub struct ExternalMetricSampler {
    targets: Vec<ExternalMetricTarget>,
}

impl ExternalMetricSampler {
    /// Validates all configured paths, identities, and capacity bounds.
    ///
    /// # Errors
    ///
    /// Returns an error when a target is unsafe or exceeds a fixed bound.
    pub fn new(targets: Vec<ExternalMetricTarget>) -> Result<Self, Error> {
        if targets.len() > 32
            || targets.iter().any(|target| {
                !target.path.is_absolute()
                    || !safe_token(&target.producer, 128)
                    || target.maximum_points == 0
                    || target.maximum_points > 1024
                    || target.maximum_age_seconds == 0
            })
        {
            return Err(Error::InvalidTarget);
        }
        Ok(Self { targets })
    }

    /// Reads every current snapshot. A missing or stale file means the producer
    /// is inactive and is not a sampling failure.
    ///
    /// # Errors
    ///
    /// Returns an error when a present snapshot cannot be read or fails its
    /// schema, identity, future-clock, point-count, or attribute bounds.
    pub fn sample(&self, now: SystemTime) -> Result<Vec<MetricPoint>, Error> {
        let now_nanos = unix_nanos(now)?;
        let mut result = Vec::new();
        for target in &self.targets {
            let metadata = match fs::metadata(&target.path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if metadata.len() > MAXIMUM_SNAPSHOT_BYTES {
                return Err(Error::SnapshotTooLarge(metadata.len()));
            }
            let body = fs::read(&target.path)?;
            let snapshot: Snapshot = serde_json::from_slice(&body)?;
            match validate_snapshot(target, &snapshot, now_nanos) {
                Ok(()) => {}
                Err(Error::StaleSnapshot) => continue,
                Err(error) => return Err(error),
            }
            for point in snapshot.points {
                let mut attributes = point
                    .attributes
                    .into_iter()
                    .map(|(key, value)| ResourceAttribute { key, value })
                    .collect::<Vec<_>>();
                attributes.push(ResourceAttribute {
                    key: "carrack.telemetry.producer".to_owned(),
                    value: target.producer.clone(),
                });
                result.push(MetricPoint {
                    name: point.name,
                    unit: point.unit,
                    kind: match point.kind {
                        SnapshotKind::Gauge => MetricKind::Gauge,
                        SnapshotKind::MonotonicSum => MetricKind::MonotonicSum,
                    },
                    value: MetricValue::Integer(point.value),
                    time_unix_nano: snapshot.observed_at_unix_nano,
                    attributes,
                });
            }
        }
        Ok(result)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: String,
    producer: String,
    observed_at_unix_nano: u64,
    points: Vec<SnapshotPoint>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotPoint {
    name: String,
    unit: String,
    kind: SnapshotKind,
    value: i64,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SnapshotKind {
    Gauge,
    MonotonicSum,
}

fn validate_snapshot(
    target: &ExternalMetricTarget,
    snapshot: &Snapshot,
    now_nanos: u64,
) -> Result<(), Error> {
    if snapshot.schema != SCHEMA || snapshot.producer != target.producer {
        return Err(Error::IdentityMismatch);
    }
    if snapshot.points.len() > target.maximum_points {
        return Err(Error::TooManyPoints(snapshot.points.len()));
    }
    let maximum_age = target.maximum_age_seconds.saturating_mul(1_000_000_000);
    if snapshot.observed_at_unix_nano > now_nanos {
        return Err(Error::FutureSnapshot);
    }
    if now_nanos.saturating_sub(snapshot.observed_at_unix_nano) > maximum_age {
        return Err(Error::StaleSnapshot);
    }
    for point in &snapshot.points {
        if !valid_metric_name(&point.name)
            || !valid_unit(&point.unit)
            || point.attributes.len() > 16
            || point
                .attributes
                .iter()
                .any(|(key, value)| !safe_token(key, 128) || !safe_text(value, 256))
        {
            return Err(Error::InvalidPoint);
        }
    }
    Ok(())
}

fn valid_metric_name(value: &str) -> bool {
    value.starts_with("carrack.executor.")
        && value.len() <= 192
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
}

fn valid_unit(value: &str) -> bool {
    if safe_token(value, 32) {
        return true;
    }
    let Some(annotation) = value
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
    else {
        return false;
    };
    safe_token(annotation, 30)
}

fn safe_token(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
}

fn safe_text(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}

fn unix_nanos(time: SystemTime) -> Result<u64, Error> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| Error::ClockBeforeEpoch)?
        .as_nanos()
        .try_into()
        .map_err(|_| Error::TimestampOverflow)
}

/// External snapshot validation or read failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Target configuration is unsafe or unbounded.
    #[error("invalid external metric target")]
    InvalidTarget,
    /// Snapshot exceeds the fixed read ceiling.
    #[error("external metric snapshot is too large: {0} bytes")]
    SnapshotTooLarge(u64),
    /// Snapshot schema or producer does not match the configured target.
    #[error("external metric snapshot identity mismatch")]
    IdentityMismatch,
    /// Snapshot contains too many points.
    #[error("external metric snapshot contains too many points: {0}")]
    TooManyPoints(usize),
    /// Snapshot is stale and therefore represents an inactive producer.
    #[error("external metric snapshot is stale")]
    StaleSnapshot,
    /// Snapshot timestamp is later than the sampler clock.
    #[error("external metric snapshot is dated in the future")]
    FutureSnapshot,
    /// A point name, unit, or attribute is unsafe.
    #[error("external metric snapshot contains an invalid point")]
    InvalidPoint,
    /// Host clock predates the Unix epoch.
    #[error("clock predates the Unix epoch")]
    ClockBeforeEpoch,
    /// Nanosecond timestamp cannot fit in OTLP's integer field.
    #[error("timestamp overflows OTLP representation")]
    TimestampOverflow,
    /// Snapshot file access failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Snapshot JSON is malformed or has unknown fields.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use std::{fs, time::Duration};

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn reads_bounded_cumulative_work_metrics() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("transfer.json");
        fs::write(
            &path,
            r#"{"schema":"carrack-executor-metrics/v1","producer":"transfer","observed_at_unix_nano":10000000000,"points":[{"name":"carrack.executor.source.bytes","unit":"By","kind":"monotonic_sum","value":42,"attributes":{"operation":"download"}}]}"#,
        )
        .unwrap();
        let sampler = ExternalMetricSampler::new(vec![ExternalMetricTarget {
            producer: "transfer".to_owned(),
            path,
            maximum_points: 32,
            maximum_age_seconds: 10,
        }])
        .unwrap();
        let points = sampler
            .sample(SystemTime::UNIX_EPOCH + Duration::from_secs(12))
            .unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].value, MetricValue::Integer(42));
        assert_eq!(points[0].kind, MetricKind::MonotonicSum);
    }

    #[test]
    fn accepts_bounded_ucum_annotation_units() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("transfer.json");
        fs::write(
            &path,
            r#"{"schema":"carrack-executor-metrics/v1","producer":"transfer","observed_at_unix_nano":10000000000,"points":[{"name":"carrack.executor.transfer.completed_objects","unit":"{object}","kind":"monotonic_sum","value":1}]}"#,
        )
        .unwrap();
        let sampler = ExternalMetricSampler::new(vec![ExternalMetricTarget {
            producer: "transfer".to_owned(),
            path,
            maximum_points: 32,
            maximum_age_seconds: 10,
        }])
        .unwrap();
        assert_eq!(
            sampler
                .sample(SystemTime::UNIX_EPOCH + Duration::from_secs(12))
                .unwrap()
                .len(),
            1
        );
        assert!(!valid_unit("{object}{request}"));
    }

    #[test]
    fn ignores_stale_snapshots_from_inactive_producers() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("transfer.json");
        fs::write(
            &path,
            r#"{"schema":"carrack-executor-metrics/v1","producer":"transfer","observed_at_unix_nano":1,"points":[]}"#,
        )
        .unwrap();
        let sampler = ExternalMetricSampler::new(vec![ExternalMetricTarget {
            producer: "transfer".to_owned(),
            path,
            maximum_points: 1,
            maximum_age_seconds: 1,
        }])
        .unwrap();
        assert!(
            sampler
                .sample(SystemTime::UNIX_EPOCH + Duration::from_secs(3))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_snapshots_from_the_future() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("transfer.json");
        fs::write(
            &path,
            r#"{"schema":"carrack-executor-metrics/v1","producer":"transfer","observed_at_unix_nano":4000000000,"points":[]}"#,
        )
        .unwrap();
        let sampler = ExternalMetricSampler::new(vec![ExternalMetricTarget {
            producer: "transfer".to_owned(),
            path,
            maximum_points: 1,
            maximum_age_seconds: 1,
        }])
        .unwrap();
        assert!(matches!(
            sampler.sample(SystemTime::UNIX_EPOCH + Duration::from_secs(3)),
            Err(Error::FutureSnapshot)
        ));
    }
}
