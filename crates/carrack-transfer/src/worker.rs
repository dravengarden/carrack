//! Finite, resumable orchestration for the Rust Lightsail transfer candidate.

use crate::job::TransferJob;
use crate::ledger::{NewRecord, ObjectRecord, source_identity};
use crate::resume::{ResumeConfig, ResumeLimits, selected_objects, verify_resume};
use crate::s3::Credentials;
use crate::sharding::WorkerSourceObject;
use crate::worker_io::{
    DestinationConfig, StageConfig, publish_ledger_checkpoint, publish_worker_events_checkpoint,
    stage_source_with_progress, upload_staged,
};
use crate::worker_metrics::WorkerMetrics;
use chrono::Utc;
use futures_util::future::join_all;
use reqwest::{Client, Url};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

const MAXIMUM_CONCURRENT_OBJECTS: usize = 32;
const MAXIMUM_CONCURRENT_SOURCE_BYTES: u64 = 256 * 1024 * 1024;

/// Finite worker completion and conservative attempted-byte counters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Summary {
    /// Stable summary schema retained across finite-worker generations.
    pub schema: &'static str,
    /// Immutable finite job identity.
    pub run_id: String,
    /// SHA-256 of the exact worker manifest.
    pub manifest_sha256: String,
    /// Zero-based shard index. Exact job manifests always use zero.
    pub shard_index: usize,
    /// Exact job manifests always use one precomputed shard.
    pub shard_count: usize,
    /// Objects assigned to this worker.
    pub selected_objects: usize,
    /// Objects durably represented in the worker ledger.
    pub completed_objects: usize,
    /// Attempted source bytes including accepted prior records.
    pub source_bytes_read: u64,
    /// Attempted destination body bytes including accepted prior records.
    pub destination_bytes_sent: u64,
}

/// Executes one already validated immutable finite assignment.
///
/// The job must come from [`crate::job::load_transfer_job`], which verifies
/// paths, deadlines, manifest identity, exact totals, and circuit breakers
/// before credentials are loaded. This function never performs discovery.
///
/// # Errors
///
/// Returns an error for resume-state disagreement, deadline or circuit-breaker
/// exhaustion, source/destination I/O failure, or durable ledger failure.
pub async fn run_finite_job(
    job: &TransferJob,
    source_credentials: &Credentials,
    destination_credentials: &Credentials,
) -> Result<Summary, Error> {
    let source_endpoint = Url::parse(&format!("https://s3.{}.amazonaws.com", job.source_region))?;
    run_finite_job_with_source_endpoint(
        job,
        source_credentials,
        destination_credentials,
        source_endpoint,
    )
    .await
}

async fn run_finite_job_with_source_endpoint(
    job: &TransferJob,
    source_credentials: &Credentials,
    destination_credentials: &Credentials,
    source_endpoint: Url,
) -> Result<Summary, Error> {
    let events_path = event_path(job)?;
    let attempt = next_attempt(&events_path, &job.job_id)?;
    let started_at = Utc::now();
    let monotonic = Instant::now();
    append_event(
        &events_path,
        &WorkerEvent::started(job, attempt, started_at),
    )?;
    let result = run_finite_job_inner(
        job,
        source_credentials,
        destination_credentials,
        source_endpoint,
        attempt,
        started_at,
        |event| append_event(&events_path, event),
    )
    .await;
    match result {
        Ok(summary) => {
            append_event(
                &events_path,
                &WorkerEvent::completed(job, attempt, started_at, monotonic.elapsed(), &summary),
            )?;
            publish_events_checkpoint(job, &events_path, destination_credentials).await?;
            Ok(summary)
        }
        Err(error) => {
            let terminal =
                WorkerEvent::failed(job, attempt, started_at, monotonic.elapsed(), &error);
            append_event(&events_path, &terminal).map_err(|event_error| {
                Error::Event(format!(
                    "terminal checkpoint failed after {}: {event_error}",
                    error.code()
                ))
            })?;
            // The local terminal event is durable evidence of the primary
            // transfer failure. A secondary R2 checkpoint failure must not
            // replace its bounded error classification.
            let _ = publish_events_checkpoint(job, &events_path, destination_credentials).await;
            Err(error)
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_finite_job_inner(
    job: &TransferJob,
    source_credentials: &Credentials,
    destination_credentials: &Credentials,
    source_endpoint: Url,
    attempt: u64,
    invocation_started_at: chrono::DateTime<Utc>,
    mut record_event: impl FnMut(&WorkerEvent) -> Result<(), Error>,
) -> Result<Summary, Error> {
    if job.checkpoint_every == 0 || job.checkpoint_key.is_empty() {
        return Err(Error::InvalidJob);
    }
    let resume_config = resume_config(job);
    let verification = verify_resume(&resume_config)?;
    let (manifest_sha256, objects) = selected_objects(&resume_config)?;
    let records = crate::ledger::read(Path::new(&job.ledger_path))
        .map_err(|error| Error::Ledger(error.to_string()))?;
    let completed = records
        .iter()
        .map(|record| source_identity(&record.source))
        .collect::<HashSet<_>>();
    let destination_endpoint = Url::parse(&job.destination_endpoint)?;
    let stage_config = StageConfig {
        source_endpoint,
        source_region: job.source_region.clone(),
        requester_pays: job.requester_pays,
        work_directory: job.work_directory.clone().into(),
    };
    let destination_config = DestinationConfig {
        endpoint: destination_endpoint,
        bucket: job.destination_bucket.clone(),
        prefix: job.destination_prefix.clone(),
    };
    let client = build_client()?;
    let mut summary = Summary {
        schema: "carrack-raw-mirror-summary/v1",
        run_id: job.job_id.clone(),
        manifest_sha256,
        shard_index: 0,
        shard_count: 1,
        selected_objects: objects.len(),
        completed_objects: verification.completed_objects,
        source_bytes_read: verification.prior_source_bytes,
        destination_bytes_sent: verification.prior_destination_bytes,
    };
    let metrics = Arc::new(WorkerMetrics::new(
        PathBuf::from("/run/carrack-transfer/metrics.json"),
        u64::try_from(summary.selected_objects).map_err(|_| Error::CounterOverflow)?,
        u64::try_from(summary.completed_objects).map_err(|_| Error::CounterOverflow)?,
        summary.source_bytes_read,
        summary.destination_bytes_sent,
    ));
    metrics.finish();
    let remaining = objects
        .into_iter()
        .filter(|object| !completed.contains(&source_identity(object)))
        .collect::<Vec<_>>();
    let mut reserved = summary.clone();
    let mut cursor = 0_usize;
    while cursor < remaining.len() {
        let batch_end = concurrent_batch_end(&remaining, cursor)?;
        let chunk = &remaining[cursor..batch_end];
        if Utc::now() >= job.deadline {
            return Err(Error::Deadline(chunk[0].key.clone()));
        }
        for object in chunk {
            reserve_before_io(job, &reserved, object.size)?;
            reserved.source_bytes_read = checked_add(reserved.source_bytes_read, object.size)?;
            reserved.destination_bytes_sent =
                checked_add(reserved.destination_bytes_sent, object.size)?;
            record_event(&WorkerEvent::object_started(
                job,
                &summary,
                attempt,
                invocation_started_at,
                object,
            ))?;
        }
        let outcomes = join_all(chunk.iter().cloned().map(|object| {
            let metrics = Arc::clone(&metrics);
            transfer_object(
                &client,
                source_credentials,
                destination_credentials,
                &stage_config,
                &destination_config,
                &summary.manifest_sha256,
                object,
                metrics,
            )
        }))
        .await;
        let mut first_error = None;
        for outcome in outcomes {
            match outcome {
                Ok(transferred) => {
                    let staged_path = transferred.staged.path.clone();
                    summary.source_bytes_read =
                        checked_add(summary.source_bytes_read, transferred.staged.bytes)?;
                    summary.destination_bytes_sent = checked_add(
                        summary.destination_bytes_sent,
                        transferred.destination.bytes_sent,
                    )?;
                    let record = ObjectRecord::new(NewRecord {
                        run_id: &job.job_id,
                        manifest_sha256: &summary.manifest_sha256,
                        source: transferred.object,
                        destination_bucket: &job.destination_bucket,
                        destination_key: transferred.destination.key,
                        destination_etag: transferred.destination.etag,
                        destination_action: transferred.destination.action,
                        md5: transferred.staged.md5,
                        sha256: transferred.staged.sha256,
                        source_bytes_read: transferred.staged.bytes,
                        destination_bytes_sent: transferred.destination.bytes_sent,
                        started_at: transferred.started_at,
                        completed_at: transferred.completed_at,
                    });
                    let append_result = crate::ledger::append(Path::new(&job.ledger_path), &record)
                        .map_err(|error| Error::Ledger(error.to_string()));
                    let _ = std::fs::remove_file(staged_path);
                    append_result?;
                    summary.completed_objects += 1;
                    metrics.object_completed();
                    record_event(&WorkerEvent::object_completed(
                        job,
                        &summary,
                        attempt,
                        invocation_started_at,
                        &record,
                    ))?;
                    if u64::try_from(summary.completed_objects)
                        .map_err(|_| Error::CounterOverflow)?
                        % job.checkpoint_every
                        == 0
                    {
                        checkpoint(&client, destination_credentials, &destination_config, job)
                            .await?;
                    }
                }
                Err(error) => {
                    summary.source_bytes_read =
                        checked_add(summary.source_bytes_read, error.source_bytes_read)?;
                    first_error.get_or_insert(error.error);
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        cursor = batch_end;
    }
    checkpoint(&client, destination_credentials, &destination_config, job).await?;
    metrics.finish();
    Ok(summary)
}

fn concurrent_batch_end(objects: &[WorkerSourceObject], start: usize) -> Result<usize, Error> {
    let mut end = start;
    let mut bytes = 0_u64;
    while let Some(object) = objects.get(end) {
        let next_bytes = checked_add(bytes, object.size)?;
        if end > start
            && (end - start >= MAXIMUM_CONCURRENT_OBJECTS
                || next_bytes > MAXIMUM_CONCURRENT_SOURCE_BYTES)
        {
            break;
        }
        bytes = next_bytes;
        end += 1;
    }
    Ok(end)
}

struct TransferredObject {
    object: WorkerSourceObject,
    staged: crate::worker_io::StagedObject,
    destination: crate::worker_io::DestinationResult,
    started_at: chrono::DateTime<Utc>,
    completed_at: chrono::DateTime<Utc>,
}

struct ObjectAttemptError {
    error: Error,
    source_bytes_read: u64,
}

#[allow(
    clippy::too_many_arguments,
    reason = "the finite object boundary keeps source, destination, identity, and telemetry explicit"
)]
async fn transfer_object(
    client: &Client,
    source_credentials: &Credentials,
    destination_credentials: &Credentials,
    stage_config: &StageConfig,
    destination_config: &DestinationConfig,
    manifest_sha256: &str,
    object: WorkerSourceObject,
    metrics: Arc<WorkerMetrics>,
) -> Result<TransferredObject, ObjectAttemptError> {
    let started_at = Utc::now();
    metrics.source_started();
    let staged_result = stage_source_with_progress(
        client,
        source_credentials,
        stage_config,
        &object,
        &|bytes| metrics.source_bytes(bytes),
    )
    .await;
    metrics.source_finished(staged_result.is_err());
    let staged = staged_result.map_err(|error| ObjectAttemptError {
        error: Error::SourceIo(error),
        source_bytes_read: 0,
    })?;
    metrics.destination_started();
    let destination_result = upload_staged(
        client,
        destination_credentials,
        destination_config,
        &object,
        &staged,
        manifest_sha256,
    )
    .await;
    metrics.destination_finished(
        destination_result
            .as_ref()
            .map_or(0, |destination| destination.bytes_sent),
        destination_result.is_err(),
    );
    let destination = destination_result.map_err(|error| {
        let source_bytes_read = staged.bytes;
        let _ = std::fs::remove_file(&staged.path);
        ObjectAttemptError {
            error: Error::DestinationIo(error),
            source_bytes_read,
        }
    })?;
    Ok(TransferredObject {
        object,
        staged,
        destination,
        started_at,
        completed_at: Utc::now(),
    })
}

const EVENT_SCHEMA: &str = "carrack-transfer-worker-event/v1";
const MAX_EVENT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize)]
struct WorkerEvent {
    schema: &'static str,
    job_id: String,
    campaign_id: String,
    event: &'static str,
    attempt: u64,
    observed_at: chrono::DateTime<Utc>,
    invocation_started_at: chrono::DateTime<Utc>,
    monotonic_duration_ms: u64,
    completed_objects: usize,
    source_bytes_read: u64,
    destination_bytes_sent: u64,
    object_identity_sha256: Option<String>,
    object_size: Option<u64>,
    error_code: Option<&'static str>,
    error_message: Option<String>,
}

impl WorkerEvent {
    fn base(
        job: &TransferJob,
        event: &'static str,
        attempt: u64,
        invocation_started_at: chrono::DateTime<Utc>,
    ) -> Self {
        Self {
            schema: EVENT_SCHEMA,
            job_id: job.job_id.clone(),
            campaign_id: job.campaign_id.clone(),
            event,
            attempt,
            observed_at: Utc::now(),
            invocation_started_at,
            monotonic_duration_ms: 0,
            completed_objects: 0,
            source_bytes_read: 0,
            destination_bytes_sent: 0,
            object_identity_sha256: None,
            object_size: None,
            error_code: None,
            error_message: None,
        }
    }

    fn started(
        job: &TransferJob,
        attempt: u64,
        invocation_started_at: chrono::DateTime<Utc>,
    ) -> Self {
        Self::base(job, "run_started", attempt, invocation_started_at)
    }

    fn completed(
        job: &TransferJob,
        attempt: u64,
        invocation_started_at: chrono::DateTime<Utc>,
        duration: Duration,
        summary: &Summary,
    ) -> Self {
        let mut event = Self::base(job, "run_completed", attempt, invocation_started_at);
        event.monotonic_duration_ms = duration.as_millis().try_into().unwrap_or(u64::MAX);
        event.apply_summary(summary);
        event
    }

    fn failed(
        job: &TransferJob,
        attempt: u64,
        invocation_started_at: chrono::DateTime<Utc>,
        duration: Duration,
        error: &Error,
    ) -> Self {
        let mut event = Self::base(job, "run_failed", attempt, invocation_started_at);
        event.monotonic_duration_ms = duration.as_millis().try_into().unwrap_or(u64::MAX);
        event.error_code = Some(error.code());
        event.error_message = Some(bounded_message(error));
        event
    }

    fn object_started(
        job: &TransferJob,
        summary: &Summary,
        attempt: u64,
        invocation_started_at: chrono::DateTime<Utc>,
        object: &WorkerSourceObject,
    ) -> Self {
        let mut event = Self::base(job, "object_started", attempt, invocation_started_at);
        event.apply_summary(summary);
        event.object_identity_sha256 = Some(object_digest(
            &object.bucket,
            &object.key,
            object.version_id.as_deref(),
        ));
        event.object_size = Some(object.size);
        event
    }

    fn object_completed(
        job: &TransferJob,
        summary: &Summary,
        attempt: u64,
        invocation_started_at: chrono::DateTime<Utc>,
        record: &ObjectRecord,
    ) -> Self {
        let mut event = Self::base(job, "object_completed", attempt, invocation_started_at);
        event.apply_summary(summary);
        event.object_identity_sha256 = Some(object_digest(
            &record.source.bucket,
            &record.source.key,
            record.source.version_id.as_deref(),
        ));
        event.object_size = Some(record.size);
        event
    }

    fn apply_summary(&mut self, summary: &Summary) {
        self.completed_objects = summary.completed_objects;
        self.source_bytes_read = summary.source_bytes_read;
        self.destination_bytes_sent = summary.destination_bytes_sent;
    }
}

fn event_path(job: &TransferJob) -> Result<PathBuf, Error> {
    Path::new(&job.ledger_path)
        .parent()
        .map(|parent| parent.join("events.jsonl"))
        .ok_or(Error::InvalidJob)
}

fn next_attempt(path: &Path, job_id: &str) -> Result<u64, Error> {
    if !path.exists() {
        return Ok(1);
    }
    let content = std::fs::read(path).map_err(|error| Error::Event(error.to_string()))?;
    if content.len() as u64 > MAX_EVENT_BYTES {
        return Err(Error::Event(
            "worker event stream exceeds 16 MiB".to_owned(),
        ));
    }
    let starts = content
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .try_fold(0_u64, |count, line| {
            let value: serde_json::Value =
                serde_json::from_slice(line).map_err(|error| Error::Event(error.to_string()))?;
            if value["schema"] != EVENT_SCHEMA {
                return Err(Error::Event("worker event schema mismatch".to_owned()));
            }
            if value["job_id"] != job_id {
                return Err(Error::Event(
                    "worker event job identity mismatch".to_owned(),
                ));
            }
            Ok(count + u64::from(value["event"] == "run_started"))
        })?;
    starts.checked_add(1).ok_or(Error::CounterOverflow)
}

fn append_event(path: &Path, event: &WorkerEvent) -> Result<(), Error> {
    let current = path.metadata().map_or(0, |metadata| metadata.len());
    if current >= MAX_EVENT_BYTES {
        return Err(Error::Event(
            "worker event stream exceeds 16 MiB".to_owned(),
        ));
    }
    let mut encoded = serde_json::to_vec(event).map_err(|error| Error::Event(error.to_string()))?;
    encoded.push(b'\n');
    let encoded_len = u64::try_from(encoded.len()).map_err(|_| Error::CounterOverflow)?;
    if current.saturating_add(encoded_len) > MAX_EVENT_BYTES {
        return Err(Error::Event(
            "worker event stream exceeds 16 MiB".to_owned(),
        ));
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| Error::Event(error.to_string()))?;
    file.write_all(&encoded)
        .and_then(|()| file.sync_data())
        .map_err(|error| Error::Event(error.to_string()))
}

fn object_digest(bucket: &str, key: &str, version_id: Option<&str>) -> String {
    let mut digest = Sha256::new();
    digest.update(bucket.as_bytes());
    digest.update([0]);
    digest.update(key.as_bytes());
    digest.update([0]);
    digest.update(version_id.unwrap_or_default().as_bytes());
    hex::encode(digest.finalize())
}

fn bounded_message(error: &Error) -> String {
    error.safe_message().to_owned()
}

fn build_client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_mins(5))
        .tcp_keepalive(Duration::from_secs(30))
        .tcp_nodelay(true)
        // Finite R2 uploads bind a pre-hashed file to one exact
        // Content-Length. Keep that framing end-to-end instead of allowing an
        // HTTP/2 edge hop to translate the streaming body into chunked HTTP/1.
        .http1_only()
        .build()
}

async fn checkpoint(
    client: &Client,
    credentials: &Credentials,
    config: &DestinationConfig,
    job: &TransferJob,
) -> Result<(), Error> {
    publish_ledger_checkpoint(
        client,
        credentials,
        config,
        Path::new(&job.ledger_path),
        &job.checkpoint_key,
        &job.job_id,
    )
    .await
    .map_err(Error::CheckpointIo)?;
    publish_worker_events_checkpoint(
        client,
        credentials,
        config,
        &event_path(job)?,
        &job.checkpoint_key,
        &job.job_id,
    )
    .await
    .map_err(Error::CheckpointIo)?;
    Ok(())
}

async fn publish_events_checkpoint(
    job: &TransferJob,
    events_path: &Path,
    credentials: &Credentials,
) -> Result<(), Error> {
    let client = build_client()?;
    let endpoint = Url::parse(&job.destination_endpoint)?;
    let config = DestinationConfig {
        endpoint,
        bucket: job.destination_bucket.clone(),
        prefix: job.destination_prefix.clone(),
    };
    publish_worker_events_checkpoint(
        &client,
        credentials,
        &config,
        events_path,
        &job.checkpoint_key,
        &job.job_id,
    )
    .await
    .map_err(Error::CheckpointIo)?;
    Ok(())
}

fn resume_config(job: &TransferJob) -> ResumeConfig {
    ResumeConfig {
        run_id: job.job_id.clone(),
        manifest_path: job.manifest_path.clone().into(),
        expected_manifest_sha256: Some(job.manifest_sha256.clone()),
        ledger_path: job.ledger_path.clone().into(),
        destination_bucket: job.destination_bucket.clone(),
        destination_prefix: job.destination_prefix.clone(),
        newest: 0,
        shard_index: 0,
        shard_count: 1,
        limits: ResumeLimits {
            maximum_source_bytes: job.maximum_source_bytes,
            maximum_destination_bytes: job.maximum_destination_bytes,
            maximum_objects: job.maximum_objects,
            maximum_object_bytes: job.maximum_object_bytes,
        },
    }
}

fn reserve_before_io(job: &TransferJob, summary: &Summary, bytes: u64) -> Result<(), Error> {
    if bytes > job.maximum_object_bytes
        || u64::try_from(summary.completed_objects).map_err(|_| Error::CounterOverflow)?
            >= job.maximum_objects
        || checked_add(summary.source_bytes_read, bytes)? > job.maximum_source_bytes
        || checked_add(summary.destination_bytes_sent, bytes)? > job.maximum_destination_bytes
    {
        return Err(Error::CircuitBreaker);
    }
    Ok(())
}

fn checked_add(total: u64, value: u64) -> Result<u64, Error> {
    total.checked_add(value).ok_or(Error::CounterOverflow)
}

/// Finite worker execution failure.
#[derive(Debug, Error)]
pub enum Error {
    /// Resume verification rejected local state.
    #[error(transparent)]
    Resume(#[from] crate::resume::Error),
    /// Source staging failed.
    #[error(transparent)]
    SourceIo(crate::worker_io::Error),
    /// Destination object publication failed.
    #[error(transparent)]
    DestinationIo(crate::worker_io::Error),
    /// Destination checkpoint publication failed.
    #[error(transparent)]
    CheckpointIo(crate::worker_io::Error),
    /// Ledger parsing or persistence failed.
    #[error("worker ledger: {0}")]
    Ledger(String),
    /// HTTP client construction failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// An endpoint URL was invalid.
    #[error(transparent)]
    Url(#[from] url::ParseError),
    /// Deadline was reached before starting the named source key.
    #[error("job deadline reached before {0}")]
    Deadline(String),
    /// A pre-I/O object or byte circuit breaker would be exceeded.
    #[error("finite worker circuit breaker reached")]
    CircuitBreaker,
    /// The caller bypassed strict job loading with an incomplete checkpoint contract.
    #[error("finite worker job checkpoint contract is invalid")]
    InvalidJob,
    /// Attempted byte accounting overflowed.
    #[error("finite worker byte counter overflow")]
    CounterOverflow,
    /// The bounded, credential-free worker event stream could not be persisted.
    #[error("worker event stream: {0}")]
    Event(String),
}

impl Error {
    /// Stable credential-free classification suitable for control-plane reports.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Resume(_) => "resume_rejected",
            Self::SourceIo(crate::worker_io::Error::SourceCredentialExpired) => {
                "credential_expired"
            }
            Self::SourceIo(crate::worker_io::Error::SourceStatus(status)) => {
                source_status_code(*status)
            }
            Self::SourceIo(crate::worker_io::Error::SourceCredentialRejected) => {
                "source_credentials_rejected"
            }
            Self::SourceIo(crate::worker_io::Error::SourceSignatureRejected) => {
                "source_signature_rejected"
            }
            Self::DestinationIo(crate::worker_io::Error::DestinationStatus {
                operation,
                status,
                service_code,
            })
            | Self::CheckpointIo(crate::worker_io::Error::DestinationStatus {
                operation,
                status,
                service_code,
            }) => destination_status_code(operation, *status, *service_code),
            Self::SourceIo(_) => "source_io_failed",
            Self::DestinationIo(crate::worker_io::Error::DestinationIntegrity) => {
                "destination_integrity_failed"
            }
            Self::DestinationIo(crate::worker_io::Error::DestinationMetadata) => {
                "destination_metadata_failed"
            }
            Self::DestinationIo(_) => "destination_io_failed",
            Self::CheckpointIo(_) => "destination_checkpoint_failed",
            Self::Ledger(_) => "ledger_failed",
            Self::Http(_) => "http_client_failed",
            Self::Url(_) => "endpoint_invalid",
            Self::Deadline(_) => "deadline_reached",
            Self::CircuitBreaker => "circuit_breaker_reached",
            Self::InvalidJob => "invalid_job",
            Self::CounterOverflow => "counter_overflow",
            Self::Event(_) => "event_stream_failed",
        }
    }

    /// Bounded credential-free explanation suitable for control-plane reports.
    #[must_use]
    pub fn safe_message(&self) -> &'static str {
        match self {
            Self::Resume(_) => "local resume evidence was rejected",
            Self::SourceIo(crate::worker_io::Error::SourceCredentialExpired) => {
                "the finite source credential session expired"
            }
            Self::SourceIo(crate::worker_io::Error::SourceStatus(_)) => {
                "the source returned a non-success status"
            }
            Self::SourceIo(crate::worker_io::Error::SourceCredentialRejected) => {
                "the source rejected the protected credential identity"
            }
            Self::SourceIo(crate::worker_io::Error::SourceSignatureRejected) => {
                "the source rejected the signed request"
            }
            Self::DestinationIo(crate::worker_io::Error::DestinationStatus { .. }) => {
                "the destination returned a non-success status"
            }
            Self::CheckpointIo(crate::worker_io::Error::DestinationStatus { .. }) => {
                "the destination rejected a checkpoint publication"
            }
            Self::SourceIo(_) => "source staging failed",
            Self::DestinationIo(crate::worker_io::Error::DestinationIntegrity) => {
                "destination size or ETag verification failed"
            }
            Self::DestinationIo(crate::worker_io::Error::DestinationMetadata) => {
                "destination checksum metadata verification failed"
            }
            Self::DestinationIo(_) => "destination object publication failed",
            Self::CheckpointIo(_) => "destination checkpoint publication failed",
            Self::Ledger(_) => "worker ledger persistence failed",
            Self::Http(_) => "HTTP client construction failed",
            Self::Url(_) => "configured endpoint URL was invalid",
            Self::Deadline(_) => "job deadline was reached before the next object",
            Self::CircuitBreaker => "a finite worker circuit breaker was reached",
            Self::InvalidJob => "the finite worker job contract was invalid",
            Self::CounterOverflow => "a finite worker counter overflowed",
            Self::Event(_) => "worker event persistence failed",
        }
    }
}

fn source_status_code(status: reqwest::StatusCode) -> &'static str {
    match status.as_u16() {
        301 | 307 => "source_region_redirect",
        400 => "source_bad_request",
        401 | 403 => "source_access_denied",
        404 => "source_object_missing",
        412 => "source_precondition_failed",
        429 => "source_rate_limited",
        500..=599 => "source_server_error",
        _ => "source_status_rejected",
    }
}

fn destination_status_code(
    operation: &str,
    status: reqwest::StatusCode,
    service_code: Option<crate::worker_io::DestinationServiceCode>,
) -> &'static str {
    use crate::worker_io::DestinationServiceCode;
    match service_code {
        Some(DestinationServiceCode::AccessDenied) => return "destination_access_denied",
        Some(DestinationServiceCode::InvalidAccessKeyId) => {
            return "destination_invalid_access_key_id";
        }
        Some(DestinationServiceCode::InvalidToken) => return "destination_invalid_token",
        Some(DestinationServiceCode::ExpiredToken) => return "destination_credential_expired",
        Some(DestinationServiceCode::RequestExpired) => return "destination_request_expired",
        Some(DestinationServiceCode::AuthorizationHeaderMalformed) => {
            return "destination_authorization_header_malformed";
        }
        Some(DestinationServiceCode::InvalidObjectName) => {
            return "destination_invalid_object_name";
        }
        Some(DestinationServiceCode::MetadataTooLarge) => {
            return "destination_metadata_too_large";
        }
        Some(DestinationServiceCode::EntityTooLarge) => return "destination_entity_too_large",
        Some(DestinationServiceCode::ClientDisconnect) => return "destination_client_disconnect",
        Some(
            DestinationServiceCode::BadDigest
            | DestinationServiceCode::InvalidDigest
            | DestinationServiceCode::IncompleteBody
            | DestinationServiceCode::MissingContentLength
            | DestinationServiceCode::InvalidRequest
            | DestinationServiceCode::SignatureDoesNotMatch,
        )
        | None => {}
    }
    if operation == "PUT" && status == reqwest::StatusCode::BAD_REQUEST {
        return match service_code {
            Some(DestinationServiceCode::BadDigest) => "destination_put_bad_digest",
            Some(DestinationServiceCode::InvalidDigest) => "destination_put_invalid_digest",
            Some(DestinationServiceCode::IncompleteBody) => "destination_put_incomplete_body",
            Some(DestinationServiceCode::MissingContentLength) => {
                "destination_put_missing_content_length"
            }
            Some(DestinationServiceCode::InvalidRequest) => "destination_put_invalid_request",
            Some(DestinationServiceCode::SignatureDoesNotMatch) => {
                "destination_put_signature_mismatch"
            }
            _ => "destination_put_bad_request",
        };
    }
    match (operation, status.as_u16()) {
        ("GET probe before PUT", 400) => "destination_probe_before_put_bad_request",
        ("GET probe before PUT", 401) => "destination_probe_before_put_unauthorized",
        ("GET probe before PUT", 403) => "destination_probe_before_put_forbidden",
        ("GET probe before PUT", 404) => "destination_probe_before_put_missing",
        ("GET probe before PUT", 429) => "destination_probe_before_put_throttled",
        ("GET probe before PUT", 500..=599) => "destination_probe_before_put_server_error",
        ("GET probe before PUT", _) => "destination_probe_before_put_rejected",
        ("credential probe", 400) => "destination_temporary_credentials_bad_request",
        ("credential probe", 401) => "destination_temporary_credentials_unauthorized",
        ("credential probe", 403) => "destination_temporary_credentials_forbidden",
        ("credential probe", 404) => "destination_temporary_credentials_valid",
        ("credential probe", 429) => "destination_credential_probe_throttled",
        ("credential probe", 500..=599) => "destination_credential_probe_server_error",
        ("credential probe", _) => "destination_credential_probe_unexpected",
        ("target object GET probe", 400) => "destination_target_key_bad_request",
        ("target object GET probe", _) => "destination_target_key_rejected",
        ("PUT", 401) => "destination_put_unauthorized",
        ("PUT", 403) => "destination_put_forbidden",
        ("PUT", 412) => "destination_put_precondition_failed",
        ("PUT", 429) => "destination_put_throttled",
        ("PUT", 500..=599) => "destination_put_server_error",
        ("PUT", _) => "destination_put_rejected",
        ("PUT worker checkpoint", 400) => "destination_checkpoint_bad_request",
        ("PUT worker checkpoint", 401) => "destination_checkpoint_unauthorized",
        ("PUT worker checkpoint", 403) => "destination_checkpoint_forbidden",
        ("PUT worker checkpoint", 429) => "destination_checkpoint_throttled",
        ("PUT worker checkpoint", 500..=599) => "destination_checkpoint_server_error",
        ("PUT worker checkpoint", _) => "destination_checkpoint_rejected",
        ("GET probe after conditional race", 400) => "destination_race_probe_bad_request",
        ("GET probe after conditional race", 401) => "destination_race_probe_unauthorized",
        ("GET probe after conditional race", 403) => "destination_race_probe_forbidden",
        ("GET probe after conditional race", 404) => "destination_race_probe_missing",
        ("GET probe after conditional race", 429) => "destination_race_probe_throttled",
        ("GET probe after conditional race", 500..=599) => "destination_race_probe_server_error",
        ("GET probe after conditional race", _) => "destination_race_probe_rejected",
        ("GET probe after PUT", 400) => "destination_post_put_probe_bad_request",
        ("GET probe after PUT", 401) => "destination_post_put_probe_unauthorized",
        ("GET probe after PUT", 403) => "destination_post_put_probe_forbidden",
        ("GET probe after PUT", 404) => "destination_post_put_probe_missing",
        ("GET probe after PUT", 429) => "destination_post_put_probe_throttled",
        ("GET probe after PUT", 500..=599) => "destination_post_put_probe_server_error",
        ("GET probe after PUT", _) => "destination_post_put_probe_rejected",
        _ => "destination_status_rejected",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;
    use sha2::Sha256;
    use std::io::Read as _;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::PermissionsExt as _;
    use std::thread::JoinHandle;

    fn source_object(key: impl Into<String>, size: u64) -> WorkerSourceObject {
        WorkerSourceObject {
            bucket: "source-bucket".to_owned(),
            key: key.into(),
            size,
            etag: None,
            last_modified: None,
            version_id: None,
            observed_at: "2026-07-26T00:00:01Z".to_owned(),
        }
    }

    #[test]
    fn concurrent_batches_bound_object_count_and_staged_bytes() {
        let small = (0..40)
            .map(|index| source_object(format!("small-{index}"), 1))
            .collect::<Vec<_>>();
        assert_eq!(concurrent_batch_end(&small, 0).unwrap(), 32);
        assert_eq!(concurrent_batch_end(&small, 32).unwrap(), 40);

        let large = vec![
            source_object("a", 200 * 1024 * 1024),
            source_object("b", 100 * 1024 * 1024),
            source_object("c", 1),
        ];
        assert_eq!(concurrent_batch_end(&large, 0).unwrap(), 1);
        assert_eq!(concurrent_batch_end(&large, 1).unwrap(), 3);

        let oversized = vec![source_object("oversized", 512 * 1024 * 1024)];
        assert_eq!(concurrent_batch_end(&oversized, 0).unwrap(), 1);
    }

    #[test]
    fn destination_status_codes_are_bounded_and_operation_specific() {
        assert_eq!(
            destination_status_code("GET probe before PUT", reqwest::StatusCode::FORBIDDEN, None),
            "destination_probe_before_put_forbidden"
        );
        assert_eq!(
            destination_status_code(
                "GET probe before PUT",
                reqwest::StatusCode::BAD_REQUEST,
                None
            ),
            "destination_probe_before_put_bad_request"
        );
        assert_eq!(
            destination_status_code(
                "GET probe before PUT",
                reqwest::StatusCode::BAD_GATEWAY,
                None
            ),
            "destination_probe_before_put_server_error"
        );
        assert_eq!(
            destination_status_code("credential probe", reqwest::StatusCode::BAD_REQUEST, None),
            "destination_temporary_credentials_bad_request"
        );
        assert_eq!(
            destination_status_code(
                "target object GET probe",
                reqwest::StatusCode::BAD_REQUEST,
                None
            ),
            "destination_target_key_bad_request"
        );
        assert_eq!(
            destination_status_code("PUT", reqwest::StatusCode::BAD_REQUEST, None),
            "destination_put_bad_request"
        );
        assert_eq!(
            destination_status_code(
                "PUT",
                reqwest::StatusCode::BAD_REQUEST,
                Some(crate::worker_io::DestinationServiceCode::BadDigest),
            ),
            "destination_put_bad_digest"
        );
        assert_eq!(
            destination_status_code(
                "PUT",
                reqwest::StatusCode::BAD_REQUEST,
                Some(crate::worker_io::DestinationServiceCode::IncompleteBody),
            ),
            "destination_put_incomplete_body"
        );
        assert_eq!(
            destination_status_code("GET probe after PUT", reqwest::StatusCode::NOT_FOUND, None),
            "destination_post_put_probe_missing"
        );
        assert_eq!(
            destination_status_code(
                "PUT worker checkpoint",
                reqwest::StatusCode::FORBIDDEN,
                None
            ),
            "destination_checkpoint_forbidden"
        );
        assert_eq!(
            destination_status_code("future operation", reqwest::StatusCode::IM_A_TEAPOT, None,),
            "destination_status_rejected"
        );
    }

    fn expired_source_server() -> (Url, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let request = read_request(&mut stream);
                let request_line = request.lines().next().unwrap().to_owned();
                let (status, body) = if request_line.starts_with("GET ") {
                    (
                        "403 Forbidden",
                        "<Error><Code>ExpiredToken</Code><Message>sensitive provider text</Message></Error>",
                    )
                } else {
                    assert!(request_line.starts_with("PUT "));
                    ("200 OK", "")
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                stream.flush().unwrap();
                requests.push(request_line);
            }
            requests
        });
        (Url::parse(&format!("http://{address}")).unwrap(), handle)
    }

    fn read_request(stream: &mut TcpStream) -> String {
        let mut request = Vec::new();
        let mut buffer = [0_u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
            if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break index + 4;
            }
        };
        let headers = String::from_utf8(request[..header_end].to_vec()).unwrap();
        let content_length = headers
            .lines()
            .find_map(|line| {
                line.split_once(':').and_then(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
        }
        headers
    }

    fn job(root: &Path) -> TransferJob {
        TransferJob {
            schema: crate::job::TRANSFER_JOB_SCHEMA.to_owned(),
            job_id: "worker-event-test".to_owned(),
            campaign_id: "campaign-event-test".to_owned(),
            created_at: Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
            not_before: Utc.timestamp_opt(1_700_000_001, 0).unwrap(),
            deadline: Utc.timestamp_opt(1_800_000_000, 0).unwrap(),
            manifest_path: root.join("manifest.jsonl").display().to_string(),
            manifest_sha256: "a".repeat(64),
            ledger_path: root.join("ledger.jsonl").display().to_string(),
            work_directory: root.join("work").display().to_string(),
            source_region: "ap-northeast-1".to_owned(),
            requester_pays: false,
            destination_endpoint: "https://example.invalid".to_owned(),
            destination_bucket: "raw".to_owned(),
            destination_prefix: "sources".to_owned(),
            checkpoint_key: "_control/checkpoint.jsonl".to_owned(),
            checkpoint_every: 1,
            expected_objects: 1,
            expected_bytes: 1,
            maximum_source_bytes: 1,
            maximum_destination_bytes: 1,
            maximum_objects: 1,
            maximum_object_bytes: 1,
        }
    }

    #[test]
    fn event_stream_is_private_bounded_and_attempt_adjacent() {
        let directory = tempfile::tempdir().unwrap();
        let job = job(directory.path());
        let path = event_path(&job).unwrap();
        let started_at = Utc.timestamp_opt(1_700_000_002, 0).unwrap();
        append_event(&path, &WorkerEvent::started(&job, 1, started_at)).unwrap();
        let summary = Summary {
            schema: "carrack-raw-mirror-summary/v1",
            run_id: job.job_id.clone(),
            manifest_sha256: job.manifest_sha256.clone(),
            shard_index: 0,
            shard_count: 1,
            selected_objects: 1,
            completed_objects: 0,
            source_bytes_read: 0,
            destination_bytes_sent: 0,
        };
        append_event(
            &path,
            &WorkerEvent::object_started(
                &job,
                &summary,
                1,
                started_at,
                &WorkerSourceObject {
                    bucket: "private-source-bucket".to_owned(),
                    key: "private/source/key".to_owned(),
                    size: 1,
                    version_id: Some("private-version".to_owned()),
                    etag: None,
                    last_modified: None,
                    observed_at: String::new(),
                },
            ),
        )
        .unwrap();
        assert_eq!(next_attempt(&path, &job.job_id).unwrap(), 2);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let content = std::fs::read_to_string(path).unwrap();
        assert!(!content.contains("private-source-bucket"));
        assert!(!content.contains("private/source/key"));
        assert!(!content.contains("private-version"));
        for line in content.lines() {
            let event: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(event["schema"], EVENT_SCHEMA);
            assert_eq!(event["attempt"], 1);
        }
    }

    #[test]
    fn terminal_error_is_classified_and_sanitized() {
        let directory = tempfile::tempdir().unwrap();
        let job = job(directory.path());
        let event = WorkerEvent::failed(
            &job,
            3,
            Utc.timestamp_opt(1_700_000_002, 0).unwrap(),
            Duration::from_millis(9),
            &Error::Deadline("secret\nkey".to_owned()),
        );
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["event"], "run_failed");
        assert_eq!(value["attempt"], 3);
        assert_eq!(value["error_code"], "deadline_reached");
        assert_eq!(value["monotonic_duration_ms"], 9);
        assert_eq!(
            value["error_message"],
            "job deadline was reached before the next object"
        );
        assert!(!value.to_string().contains("secret"));
    }

    #[tokio::test]
    async fn expired_source_session_stops_without_false_progress_or_secret_leakage() {
        let directory = tempfile::tempdir().unwrap();
        let object = WorkerSourceObject {
            bucket: "source-bucket".to_owned(),
            key: "source/private-object".to_owned(),
            size: 3,
            etag: Some("\"abc\"".to_owned()),
            last_modified: Some("2026-07-26T00:00:00Z".to_owned()),
            version_id: None,
            observed_at: "2026-07-26T00:00:01Z".to_owned(),
        };
        let manifest = format!("{}\n", serde_json::to_string(&object).unwrap());
        let manifest_path = directory.path().join("manifest.jsonl");
        std::fs::write(&manifest_path, &manifest).unwrap();
        let (endpoint, server) = expired_source_server();
        let mut job = job(directory.path());
        job.job_id = "expired-session-test".to_owned();
        job.campaign_id = "expired-session-campaign".to_owned();
        job.manifest_path = manifest_path.display().to_string();
        job.manifest_sha256 = hex::encode(Sha256::digest(manifest.as_bytes()));
        job.destination_endpoint = endpoint.to_string();
        job.expected_objects = 1;
        job.expected_bytes = 3;
        job.maximum_source_bytes = 3;
        job.maximum_destination_bytes = 3;
        job.maximum_objects = 1;
        job.maximum_object_bytes = 3;
        let credentials = Credentials::test(
            "sensitive-access-key",
            "sensitive-secret-key",
            Some("sensitive-session-token"),
        );

        let error = run_finite_job_with_source_endpoint(&job, &credentials, &credentials, endpoint)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            Error::SourceIo(crate::worker_io::Error::SourceCredentialExpired)
        ));
        assert!(
            crate::ledger::read(Path::new(&job.ledger_path))
                .unwrap()
                .is_empty()
        );
        let events = std::fs::read_to_string(event_path(&job).unwrap()).unwrap();
        let values = events
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 3);
        assert_eq!(values[2]["event"], "run_failed");
        assert_eq!(values[2]["error_code"], "credential_expired");
        assert_eq!(
            values[2]["error_message"],
            "the finite source credential session expired"
        );
        for secret in [
            "sensitive-access-key",
            "sensitive-secret-key",
            "sensitive-session-token",
            "sensitive provider text",
            "source/private-object",
        ] {
            assert!(!events.contains(secret));
        }
        assert_eq!(
            server.join().unwrap(),
            [
                "GET /source-bucket/source/private-object HTTP/1.1",
                "PUT /raw/_control/events.jsonl HTTP/1.1"
            ]
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback MinIO prepared by ops/test-rust-transfer-worker-minio"]
    async fn minio_transfer_and_resume_are_exact() {
        let source_endpoint =
            Url::parse(&std::env::var("CARRACK_TEST_SOURCE_ENDPOINT").unwrap()).unwrap();
        let destination_endpoint = std::env::var("CARRACK_TEST_DESTINATION_ENDPOINT").unwrap();
        let manifest_path = PathBuf::from(std::env::var("CARRACK_TEST_MANIFEST").unwrap());
        let state = PathBuf::from(std::env::var("CARRACK_TEST_STATE").unwrap());
        std::fs::create_dir_all(&state).unwrap();
        let manifest = std::fs::read(&manifest_path).unwrap();
        let manifest_sha256 = hex::encode(Sha256::digest(&manifest));
        let objects = String::from_utf8(manifest.clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<WorkerSourceObject>(line).unwrap())
            .collect::<Vec<_>>();
        let expected_bytes = objects.iter().map(|object| object.size).sum::<u64>();
        let expected_objects = u64::try_from(objects.len()).unwrap();
        let job = TransferJob {
            schema: crate::job::TRANSFER_JOB_SCHEMA.to_owned(),
            job_id: "minio-worker-test".to_owned(),
            campaign_id: "minio-campaign-test".to_owned(),
            created_at: Utc::now() - chrono::Duration::minutes(1),
            not_before: Utc::now() - chrono::Duration::seconds(30),
            deadline: Utc::now() + chrono::Duration::minutes(10),
            manifest_path: manifest_path.display().to_string(),
            manifest_sha256: manifest_sha256.clone(),
            ledger_path: state.join("ledger.jsonl").display().to_string(),
            work_directory: state.join("work").display().to_string(),
            source_region: "us-east-1".to_owned(),
            requester_pays: false,
            destination_endpoint,
            destination_bucket: "worker-destination".to_owned(),
            destination_prefix: "sources".to_owned(),
            checkpoint_key: "_control/minio-worker-test/ledger.jsonl".to_owned(),
            checkpoint_every: 1,
            expected_objects,
            expected_bytes,
            maximum_source_bytes: expected_bytes.saturating_mul(2),
            maximum_destination_bytes: expected_bytes.saturating_mul(2),
            maximum_objects: expected_objects,
            maximum_object_bytes: objects.iter().map(|object| object.size).max().unwrap(),
        };
        let credentials =
            Credentials::test("minio-test-access", "minio-test-secret-key-change-me", None);

        let first = run_finite_job_with_source_endpoint(
            &job,
            &credentials,
            &credentials,
            source_endpoint.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            u64::try_from(first.completed_objects).unwrap(),
            expected_objects
        );
        assert_eq!(first.source_bytes_read, expected_bytes);
        assert_eq!(first.destination_bytes_sent, expected_bytes);

        let second =
            run_finite_job_with_source_endpoint(&job, &credentials, &credentials, source_endpoint)
                .await
                .unwrap();
        assert_eq!(second, first);
        let ledger = crate::ledger::read(Path::new(&job.ledger_path)).unwrap();
        assert_eq!(u64::try_from(ledger.len()).unwrap(), expected_objects);
        let events = std::fs::read_to_string(event_path(&job).unwrap()).unwrap();
        let values = events
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            values
                .iter()
                .filter(|event| event["event"] == "run_started")
                .count(),
            2
        );
        assert_eq!(
            values
                .iter()
                .filter(|event| event["event"] == "object_completed")
                .count(),
            usize::try_from(expected_objects).unwrap()
        );
        assert_eq!(
            values
                .iter()
                .filter(|event| event["event"] == "run_completed")
                .count(),
            2
        );
        assert!(!events.contains("source/a.txt"));
        assert!(!events.contains("source/数据.bin"));
    }
}
