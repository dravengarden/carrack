//! Low-overhead atomic progress snapshots for an independent telemetry sidecar.

use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

const SCHEMA: &str = "carrack-executor-metrics/v1";
const PRODUCER: &str = "carrack-transfer-worker";

/// Thread-safe cumulative transfer progress with at-most-once-per-second disk
/// publication during active byte streams.
pub struct WorkerMetrics {
    path: PathBuf,
    selected_objects: u64,
    completed_objects: AtomicU64,
    source_bytes: AtomicU64,
    destination_bytes: AtomicU64,
    source_requests: AtomicU64,
    destination_requests: AtomicU64,
    source_failures: AtomicU64,
    destination_failures: AtomicU64,
    active_source_requests: AtomicU64,
    active_destination_requests: AtomicU64,
    last_progress_unix_nano: AtomicU64,
    flush: Mutex<Option<Instant>>,
}

impl WorkerMetrics {
    /// Creates progress state seeded from accepted resume evidence.
    #[must_use]
    pub fn new(
        path: PathBuf,
        selected_objects: u64,
        completed_objects: u64,
        source_bytes: u64,
        destination_bytes: u64,
    ) -> Self {
        Self {
            path,
            selected_objects,
            completed_objects: AtomicU64::new(completed_objects),
            source_bytes: AtomicU64::new(source_bytes),
            destination_bytes: AtomicU64::new(destination_bytes),
            source_requests: AtomicU64::new(0),
            destination_requests: AtomicU64::new(0),
            source_failures: AtomicU64::new(0),
            destination_failures: AtomicU64::new(0),
            active_source_requests: AtomicU64::new(0),
            active_destination_requests: AtomicU64::new(0),
            last_progress_unix_nano: AtomicU64::new(0),
            flush: Mutex::new(None),
        }
    }

    /// Records the start of one application-level source request.
    pub fn source_started(&self) {
        self.source_requests.fetch_add(1, Ordering::Relaxed);
        self.active_source_requests.fetch_add(1, Ordering::Relaxed);
        self.publish(false);
    }

    /// Adds exact source body bytes as they are received.
    pub fn source_bytes(&self, bytes: u64) {
        self.source_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.record_progress_time();
        self.publish(false);
    }

    /// Closes one source request and optionally records failure.
    pub fn source_finished(&self, failed: bool) {
        decrement(&self.active_source_requests);
        if failed {
            self.source_failures.fetch_add(1, Ordering::Relaxed);
        }
        self.publish(true);
    }

    /// Records the start of one application-level destination publication.
    pub fn destination_started(&self) {
        self.destination_requests.fetch_add(1, Ordering::Relaxed);
        self.active_destination_requests
            .fetch_add(1, Ordering::Relaxed);
        self.publish(false);
    }

    /// Closes a destination request and records attempted body bytes on success.
    pub fn destination_finished(&self, bytes: u64, failed: bool) {
        decrement(&self.active_destination_requests);
        if failed {
            self.destination_failures.fetch_add(1, Ordering::Relaxed);
        } else {
            self.destination_bytes.fetch_add(bytes, Ordering::Relaxed);
            self.record_progress_time();
        }
        self.publish(true);
    }

    /// Records one durably appended object ledger entry.
    pub fn object_completed(&self) {
        self.completed_objects.fetch_add(1, Ordering::Relaxed);
        self.record_progress_time();
        self.publish(true);
    }

    /// Forces a snapshot at a terminal boundary.
    pub fn finish(&self) {
        self.publish(true);
    }

    fn record_progress_time(&self) {
        if let Ok(duration) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)
            && let Ok(nanos) = u64::try_from(duration.as_nanos())
        {
            self.last_progress_unix_nano.store(nanos, Ordering::Relaxed);
        }
    }

    fn publish(&self, force: bool) {
        let Ok(mut last) = self.flush.lock() else {
            return;
        };
        let now = Instant::now();
        if !force
            && last
                .is_some_and(|last_write| now.duration_since(last_write) < Duration::from_secs(1))
        {
            return;
        }
        *last = Some(now);
        let _ = store(&self.path, &self.snapshot());
    }

    fn snapshot(&self) -> Snapshot {
        let observed_at_unix_nano = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
            .unwrap_or(0);
        Snapshot {
            schema: SCHEMA,
            producer: PRODUCER,
            observed_at_unix_nano,
            points: vec![
                point(
                    "selected_objects",
                    "{object}",
                    "gauge",
                    self.selected_objects,
                ),
                point(
                    "completed_objects",
                    "{object}",
                    "monotonic_sum",
                    self.completed_objects.load(Ordering::Relaxed),
                ),
                point(
                    "source.bytes",
                    "By",
                    "monotonic_sum",
                    self.source_bytes.load(Ordering::Relaxed),
                ),
                point(
                    "destination.bytes",
                    "By",
                    "monotonic_sum",
                    self.destination_bytes.load(Ordering::Relaxed),
                ),
                point(
                    "source.requests",
                    "{request}",
                    "monotonic_sum",
                    self.source_requests.load(Ordering::Relaxed),
                ),
                point(
                    "destination.requests",
                    "{request}",
                    "monotonic_sum",
                    self.destination_requests.load(Ordering::Relaxed),
                ),
                point(
                    "source.failures",
                    "{error}",
                    "monotonic_sum",
                    self.source_failures.load(Ordering::Relaxed),
                ),
                point(
                    "destination.failures",
                    "{error}",
                    "monotonic_sum",
                    self.destination_failures.load(Ordering::Relaxed),
                ),
                point(
                    "source.active_requests",
                    "{request}",
                    "gauge",
                    self.active_source_requests.load(Ordering::Relaxed),
                ),
                point(
                    "destination.active_requests",
                    "{request}",
                    "gauge",
                    self.active_destination_requests.load(Ordering::Relaxed),
                ),
                point(
                    "progress.last_unix_nano",
                    "ns",
                    "gauge",
                    self.last_progress_unix_nano.load(Ordering::Relaxed),
                ),
            ],
        }
    }
}

impl Drop for WorkerMetrics {
    fn drop(&mut self) {
        self.publish(true);
    }
}

fn decrement(value: &AtomicU64) {
    let _ = value.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_sub(1))
    });
}

#[derive(Serialize)]
struct Snapshot {
    schema: &'static str,
    producer: &'static str,
    observed_at_unix_nano: u64,
    points: Vec<Point>,
}

#[derive(Serialize)]
struct Point {
    name: String,
    unit: &'static str,
    kind: &'static str,
    value: i64,
    attributes: Attributes,
}

#[derive(Serialize)]
struct Attributes {
    service: &'static str,
}

fn point(suffix: &str, unit: &'static str, kind: &'static str, value: u64) -> Point {
    Point {
        name: format!("carrack.executor.transfer.{suffix}"),
        unit,
        kind,
        value: i64::try_from(value).unwrap_or(i64::MAX),
        attributes: Attributes {
            service: "historical_transfer",
        },
    }
}

fn store(path: &Path, snapshot: &Snapshot) -> Result<(), std::io::Error> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".metrics-{}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true).mode(0o644);
    let mut file = options.open(&temporary)?;
    serde_json::to_writer(&mut file, snapshot)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(temporary, path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    std::fs::File::open(parent)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_atomic_bounded_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("metrics.json");
        let metrics = WorkerMetrics::new(path.clone(), 3, 1, 10, 8);
        metrics.source_started();
        metrics.source_bytes(32);
        metrics.source_finished(false);
        metrics.destination_started();
        metrics.destination_finished(32, false);
        metrics.object_completed();
        metrics.finish();
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["schema"], SCHEMA);
        assert_eq!(value["producer"], PRODUCER);
        assert_eq!(value["points"].as_array().unwrap().len(), 11);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
}
