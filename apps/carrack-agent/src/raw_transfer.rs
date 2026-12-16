//! Resumable execution of exact control-plane raw-transfer assignments.

use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail};
use base64::{Engine as _, engine::general_purpose};
use carrack_agent::{
    ExecutorPrivateKey, LeasePersister, LeaseRenewalMetadata, LeaseWindow, SignedHttpClient,
    attempt_lease_renewal_path, compute_monotonic_hard_stop, parse_server_time_header,
    publish_monotonic_hard_stop_extension, wait_for_monotonic_hard_stop,
};
use carrack_transfer::{
    job::{TRANSFER_JOB_SCHEMA, TransferJob, load_transfer_job},
    s3::Credentials,
    segment_upload::{
        Config as UploadSetConfig, UploadReceipt, UploadSetReceipt, seal_receipt_set,
    },
    sharding::WorkerSourceObject,
    worker::{Summary, run_finite_job},
};
use chrono::{DateTime, Utc};
use clap::Args;
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

const MAXIMUM_LEASE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAXIMUM_CREDENTIAL_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAXIMUM_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAXIMUM_UPLOAD_SET_SOURCE_MANIFEST_BYTES: u64 = 256 * 1024;
const MAXIMUM_UPLOAD_SET_MEMBERS: u64 = 256;
const RESULT_SAFETY_MARGIN_MS: u64 = 15_000;

#[derive(Debug, Error)]
enum RawTransferError {
    #[error("raw-transfer batch cannot fit the bounded exact upload-set contract")]
    UploadSetBudgetExceeded,
    #[error("raw-transfer lease validation failed")]
    LeaseValidation {
        #[source]
        source: anyhow::Error,
    },
    #[error("raw-transfer credential acquisition failed")]
    CredentialAcquisition {
        #[source]
        source: anyhow::Error,
    },
    #[error("raw-transfer credential gates rejected the lease")]
    CredentialGatesRejected,
    #[error("raw-transfer credential issuer is unavailable")]
    CredentialIssuerUnavailable,
    #[error("raw-transfer manifest is unavailable")]
    ManifestUnavailable,
    #[error("raw-transfer manifest disagrees with the lease")]
    ManifestDisagrees,
    #[error("raw-transfer assignment preparation failed")]
    AssignmentPreparation {
        #[source]
        source: anyhow::Error,
    },
    #[error("raw-transfer source credentials are unavailable")]
    SourceCredentials {
        #[source]
        source: anyhow::Error,
    },
    #[error("raw-transfer destination credentials are invalid")]
    DestinationCredentials {
        #[source]
        source: anyhow::Error,
    },
    #[error("raw-transfer assignment validation failed")]
    AssignmentValidation {
        #[source]
        source: anyhow::Error,
    },
    #[error("raw-transfer lease hard stop was reached before safe completion")]
    LeaseHardStopReached,
}

impl RawTransferError {
    fn code(&self) -> &'static str {
        match self {
            Self::UploadSetBudgetExceeded => "upload_set_budget_exceeded",
            Self::LeaseValidation { .. } => "raw_transfer_lease_invalid",
            Self::CredentialAcquisition { .. } => "raw_transfer_credentials_unavailable",
            Self::CredentialGatesRejected => "raw_transfer_credentials_rejected",
            Self::CredentialIssuerUnavailable => "raw_transfer_credential_issuer_unavailable",
            Self::ManifestUnavailable => "raw_transfer_manifest_unavailable",
            Self::ManifestDisagrees => "raw_transfer_manifest_disagrees",
            Self::AssignmentPreparation { .. } => "raw_transfer_assignment_prepare_failed",
            Self::SourceCredentials { .. } => "source_credentials_unavailable",
            Self::DestinationCredentials { .. } => "destination_credentials_invalid",
            Self::AssignmentValidation { .. } => "raw_transfer_assignment_invalid",
            Self::LeaseHardStopReached => "raw_transfer_lease_hard_stop",
        }
    }

    fn safe_message(&self) -> &'static str {
        match self {
            Self::UploadSetBudgetExceeded => {
                "the assigned batch cannot fit the bounded exact upload-set contract"
            }
            Self::LeaseValidation { .. } => "the exact raw-transfer lease is invalid or expired",
            Self::CredentialAcquisition { .. } => {
                "the agent could not acquire exact task-scoped staging credentials"
            }
            Self::CredentialGatesRejected => {
                "the control plane rejected the exact task credential gates"
            }
            Self::CredentialIssuerUnavailable => {
                "the control plane could not issue task-scoped staging credentials"
            }
            Self::ManifestUnavailable => "the exact raw-transfer manifest is unavailable",
            Self::ManifestDisagrees => "the raw-transfer manifest disagrees with the exact lease",
            Self::AssignmentPreparation { .. } => {
                "the agent could not prepare the exact raw-transfer assignment"
            }
            Self::SourceCredentials { .. } => {
                "the protected source credentials are unavailable or invalid"
            }
            Self::DestinationCredentials { .. } => {
                "the task-scoped destination credentials are invalid"
            }
            Self::AssignmentValidation { .. } => {
                "the prepared raw-transfer assignment did not pass local validation"
            }
            Self::LeaseHardStopReached => {
                "the agent stopped before the raw-transfer lease could expire"
            }
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct RunRawTransferArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long, env = "CARRACK_PROVIDER_RESOURCE_IDENTITY")]
    provider_resource_identity: String,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long, env = "CARRACK_R2_ENDPOINT")]
    r2_endpoint: Url,
    #[arg(long, default_value = "/var/lib/carrack-agent/raw-transfer")]
    state_root: PathBuf,
    #[arg(long, default_value_t = 600_000)]
    lease_duration_ms: u64,
    #[arg(long, default_value_t = 30)]
    poll_seconds: u64,
    #[arg(long)]
    once: bool,
    /// Optional durable V2 replay-bitmap state file enabling clock-independent
    /// `(boot_epoch, seq)` authentication.
    #[arg(long, env = "CARRACK_REPLAY_STATE_FILE")]
    replay_state_file: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TaskLease {
    task_id: String,
    attempt: u64,
    lease_token: String,
    lease_expires_at_ms: u64,
    #[serde(default)]
    server_now_ms: Option<u64>,
    task: RawTransferTask,
}

struct AnchoredLease {
    lease: TaskLease,
    anchored_at: tokio::time::Instant,
    server_now_ms: Option<u64>,
}

enum ResumeRenewal {
    Renewed {
        lease_expires_at_ms: u64,
        anchored_at: tokio::time::Instant,
        server_now_ms: Option<u64>,
    },
    Rejected,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawTransferTask {
    task_kind: String,
    task_schema: u64,
    source: String,
    dataset: String,
    source_region: String,
    observation_id: String,
    member_set_root_hex: String,
    member_count: u64,
    source_bytes: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
    runtime_limit_ms: u64,
    deadline_ms: u64,
    members: Vec<Value>,
    spec: Option<TaskSpecEnvelope>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TaskSpecEnvelope {
    spec_kind: String,
    spec_schema: u64,
    spec: RawTransferSpec,
    spec_sha256_hex: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawTransferSpec {
    schema: String,
    plan_id: String,
    batch_sequence: u64,
    catalog_id: String,
    policy_generation: u64,
    executor_pool_id: String,
    maximum_observation_age_ms: u64,
    placement_ttl_ms: u64,
    source_region: String,
    source_bucket: String,
    requester_pays: bool,
    manifest_storage_pool_id: String,
    manifest_bucket: String,
    manifest_object_key: String,
    manifest_bytes: u64,
    manifest_sha256_hex: String,
    object_count: u64,
    source_bytes: u64,
    destination_storage_pool_id: String,
    destination_bucket: String,
    destination_prefix: String,
}

#[derive(Deserialize)]
struct LeaseRenewalResponse {
    task_id: String,
    lease_expires_at_ms: u64,
    #[serde(default)]
    server_now_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemporaryCredentialsResponse {
    task_id: String,
    attempt: u64,
    manifest_bucket: String,
    destination_bucket: String,
    lease_expires_at_ms: u64,
    manifest_base64: String,
    manifest_r2_credentials: TemporaryCredentials,
    destination_r2_credentials: TemporaryCredentials,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemporaryCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct RawLedgerRecord {
    destination_bucket: String,
    destination_key: String,
    destination_etag: String,
    size: u64,
    sha256: String,
    completed_at: DateTime<Utc>,
}

pub(crate) async fn run(arguments: RunRawTransferArguments) -> Result<()> {
    validate_arguments(&arguments)?;
    fs::create_dir_all(&arguments.state_root)?;
    let private_key = ExecutorPrivateKey::load(&arguments.private_key_file)?;
    let signer =
        private_key.signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let control = crate::build_signed_client(
        arguments.control_endpoint.clone(),
        signer,
        arguments.replay_state_file.as_deref(),
    )?;
    let lease_path = arguments.state_root.join("active-lease.json");
    println!(
        "{}",
        json!({
            "event":"raw_transfer_runner_ready",
            "executor_id":arguments.executor_id,
            "executor_generation":arguments.executor_generation,
            "lease_duration_ms":arguments.lease_duration_ms,
            "poll_seconds":arguments.poll_seconds,
        })
    );
    loop {
        let outcome = run_once(&arguments, &control, &lease_path).await;
        match outcome {
            Ok(true) if arguments.once => return Ok(()),
            Ok(false) if arguments.once => {
                println!("{}", json!({"disposition":"no_work"}));
                return Ok(());
            }
            Err(error) if arguments.once => return Err(error),
            Err(error) => eprintln!(
                "{}",
                json!({
                    "event":"raw_transfer_cycle_failed",
                    "error":bounded_message(&error),
                })
            ),
            Ok(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(arguments.poll_seconds)).await;
    }
}

fn validate_arguments(arguments: &RunRawTransferArguments) -> Result<()> {
    if arguments.control_endpoint.scheme() != "https"
        || arguments.r2_endpoint.scheme() != "https"
        || arguments.executor_generation == 0
        || lightsail_region(&arguments.provider_resource_identity).is_none()
        || !(10_000..=600_000).contains(&arguments.lease_duration_ms)
        || arguments.poll_seconds == 0
        || !arguments.state_root.is_absolute()
    {
        bail!("raw-transfer runner arguments are invalid");
    }
    Ok(())
}

async fn acquire_or_resume_lease(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
    lease_path: &Path,
) -> Result<Option<AnchoredLease>> {
    if lease_path.exists() {
        let mut persisted: TaskLease = read_private_json(lease_path)?;
        match renew_lease_once(arguments, control, &persisted).await? {
            ResumeRenewal::Renewed {
                lease_expires_at_ms,
                anchored_at,
                server_now_ms,
            } => {
                persisted.lease_expires_at_ms = lease_expires_at_ms;
                persisted.server_now_ms = server_now_ms;
                let meta_path = attempt_lease_renewal_path(
                    &arguments.state_root,
                    &persisted.task_id,
                    persisted.attempt,
                );
                if let Some(parent) = meta_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = write_replace_private_json(
                    &meta_path,
                    &LeaseRenewalMetadata {
                        task_id: persisted.task_id.clone(),
                        attempt: persisted.attempt,
                        lease_expires_at_ms,
                        server_now_ms,
                    },
                );
                return Ok(Some(AnchoredLease {
                    lease: persisted,
                    anchored_at,
                    server_now_ms,
                }));
            }
            ResumeRenewal::Rejected => {
                let _ = fs::remove_file(attempt_lease_renewal_path(
                    &arguments.state_root,
                    &persisted.task_id,
                    persisted.attempt,
                ));
                fs::remove_file(lease_path)?;
                sync_parent(lease_path)?;
            }
        }
    }
    let Some(claimed) = claim(arguments, control).await? else {
        return Ok(None);
    };
    write_new_private_json(lease_path, &claimed.lease)?;
    Ok(Some(claimed))
}

async fn run_once(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
    lease_path: &Path,
) -> Result<bool> {
    let Some(anchored) = acquire_or_resume_lease(arguments, control, lease_path).await? else {
        return Ok(false);
    };
    let lease = anchored.lease;
    let effective_now_ms = anchored.server_now_ms.unwrap_or(unix_millis()?);
    let execution = async {
        validate_lease(&lease, effective_now_ms)
            .map_err(|source| RawTransferError::LeaseValidation { source })?;
        let credentials = credentials(arguments, control, &lease)
            .await
            .map_err(|source| {
                if source.downcast_ref::<RawTransferError>().is_some() {
                    source
                } else {
                    RawTransferError::CredentialAcquisition { source }.into()
                }
            })?;
        let prepared = prepare(arguments, &lease, &credentials).map_err(|source| {
            if source.downcast_ref::<RawTransferError>().is_some() {
                source
            } else {
                RawTransferError::AssignmentPreparation { source }.into()
            }
        })?;
        let source_credentials = Credentials::from_source_env()
            .context("load protected source credentials")
            .map_err(|source| RawTransferError::SourceCredentials { source })?;
        let destination_credentials = transfer_credentials(credentials.destination_r2_credentials)
            .map_err(|source| RawTransferError::DestinationCredentials { source })?;
        let job = load_transfer_job(&prepared.job_path, Utc::now())
            .context("validate exact raw-transfer assignment before source I/O")
            .map_err(|source| RawTransferError::AssignmentValidation { source })?;
        let (summary, upload_set) = execute_with_monotonic_lease_guard(
            arguments,
            control,
            &lease,
            anchored.anchored_at,
            anchored.server_now_ms,
            &prepared,
            &job,
            &source_credentials,
            &destination_credentials,
        )
        .await?;
        Result::<_>::Ok((prepared, summary, upload_set))
    }
    .await;
    let (prepared, summary, upload_set) = match execution {
        Ok(result) => result,
        Err(error) => {
            report_failure(arguments, control, &lease, &error).await?;
            let _ = fs::remove_file(attempt_lease_renewal_path(
                &arguments.state_root,
                &lease.task_id,
                lease.attempt,
            ));
            fs::remove_file(lease_path)?;
            sync_parent(lease_path)?;
            let (error_code, error_message) = failure_facts(&error);
            eprintln!(
                "{}",
                json!({
                    "event":"raw_transfer_task_failed",
                    "task_id":lease.task_id,
                    "attempt":lease.attempt,
                    "error_code":error_code,
                    "error_message":error_message,
                })
            );
            return Ok(true);
        }
    };
    report_success(arguments, control, &lease, &prepared, &summary, &upload_set).await?;
    let _ = fs::remove_file(attempt_lease_renewal_path(
        &arguments.state_root,
        &lease.task_id,
        lease.attempt,
    ));
    fs::remove_file(lease_path)?;
    sync_parent(lease_path)?;
    println!(
        "{}",
        json!({
            "event":"raw_transfer_task_succeeded",
            "task_id":lease.task_id,
            "attempt":lease.attempt,
            "completed_objects":summary.completed_objects,
            "source_bytes_read":summary.source_bytes_read,
            "destination_bytes_sent":summary.destination_bytes_sent,
        })
    );
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn execute_with_monotonic_lease_guard(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    anchored_at: tokio::time::Instant,
    server_now_ms: Option<u64>,
    prepared: &PreparedJob,
    job: &TransferJob,
    source_credentials: &Credentials,
    destination_credentials: &Credentials,
) -> Result<(Summary, UploadSetReceipt)> {
    let initial_window = compute_local_hard_stop_deadline(
        anchored_at,
        server_now_ms,
        unix_millis()?,
        lease.lease_expires_at_ms,
        lease.task.deadline_ms,
        arguments.lease_duration_ms,
    )?;
    if tokio::time::Instant::now() >= initial_window.hard_stop {
        return Err(RawTransferError::LeaseHardStopReached.into());
    }
    let (deadline_tx, deadline_rx) = tokio::sync::watch::channel(initial_window.hard_stop);
    let work = async {
        let summary = run_finite_job(job, source_credentials, destination_credentials).await?;
        let upload_set =
            seal_raw_upload_set(arguments, lease, prepared, destination_credentials).await?;
        Result::<_>::Ok((summary, upload_set))
    };
    let renewal = maintain_lease(
        arguments,
        control,
        lease,
        initial_window.next_renewal_at,
        deadline_tx,
    );
    let hard_stop = wait_for_raw_transfer_hard_stop(deadline_rx);
    tokio::pin!(work);
    tokio::pin!(renewal);
    tokio::pin!(hard_stop);
    tokio::select! {
        biased;
        result = &mut hard_stop => {
            result?;
            bail!("raw-transfer lease hard stop ended unexpectedly");
        }
        result = &mut renewal => {
            result?;
            bail!("raw-transfer lease renewal ended unexpectedly");
        }
        result = &mut work => result,
    }
}

fn compute_local_hard_stop_deadline(
    request_started_at: tokio::time::Instant,
    server_now_ms: Option<u64>,
    wall_now_ms: u64,
    lease_expires_at_ms: u64,
    task_deadline_ms: u64,
    requested_lease_duration_ms: u64,
) -> Result<LeaseWindow> {
    compute_monotonic_hard_stop(
        request_started_at,
        server_now_ms,
        wall_now_ms,
        lease_expires_at_ms,
        task_deadline_ms,
        requested_lease_duration_ms,
    )
    .ok_or_else(|| RawTransferError::LeaseHardStopReached.into())
}

async fn wait_for_raw_transfer_hard_stop(
    deadline_rx: tokio::sync::watch::Receiver<tokio::time::Instant>,
) -> Result<()> {
    wait_for_monotonic_hard_stop(deadline_rx).await;
    Err(RawTransferError::LeaseHardStopReached.into())
}

async fn renew_lease_once(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
) -> Result<ResumeRenewal> {
    let body = serde_json::to_vec(&json!({
        "lease_token":lease.lease_token,
        "lease_duration_ms":arguments.lease_duration_ms,
    }))?;
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:renew",
        arguments.executor_id, lease.task_id
    );
    let request_started_at = tokio::time::Instant::now();
    let response = control
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let header_server_now_ms = parse_server_time_header(response.headers());
    let bytes = response.bytes().await?;
    if matches!(status, StatusCode::CONFLICT | StatusCode::NOT_FOUND) {
        return Ok(ResumeRenewal::Rejected);
    }
    if !status.is_success() {
        bail!(
            "control plane rejected raw-transfer lease renewal with HTTP {status}: {}",
            bounded_body(&bytes)
        );
    }
    let renewed: LeaseRenewalResponse =
        serde_json::from_slice(&bytes).context("decode raw-transfer lease renewal response")?;
    if renewed.task_id != lease.task_id {
        bail!("control plane lease renewal response mismatched task identity");
    }
    Ok(ResumeRenewal::Renewed {
        lease_expires_at_ms: renewed.lease_expires_at_ms,
        anchored_at: request_started_at,
        server_now_ms: renewed.server_now_ms.or(header_server_now_ms),
    })
}

async fn maintain_lease(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    initial_next_renewal_at: tokio::time::Instant,
    deadline_tx: tokio::sync::watch::Sender<tokio::time::Instant>,
) -> Result<()> {
    let persist_path =
        attempt_lease_renewal_path(&arguments.state_root, &lease.task_id, lease.attempt);
    if let Some(parent) = persist_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let persister = LeasePersister::spawn(move |snapshot: LeaseRenewalMetadata| {
        write_replace_private_json(&persist_path, &snapshot)
    });
    let mut next_renewal_at = initial_next_renewal_at;
    loop {
        tokio::time::sleep_until(next_renewal_at).await;
        match renew_lease_once(arguments, control, lease).await? {
            ResumeRenewal::Rejected => {
                bail!("control plane rejected raw-transfer lease renewal");
            }
            ResumeRenewal::Renewed {
                lease_expires_at_ms,
                anchored_at,
                server_now_ms,
            } => {
                let next_window = compute_local_hard_stop_deadline(
                    anchored_at,
                    server_now_ms,
                    unix_millis()?,
                    lease_expires_at_ms,
                    lease.task.deadline_ms,
                    arguments.lease_duration_ms,
                )?;
                if !publish_monotonic_hard_stop_extension(&deadline_tx, next_window.hard_stop) {
                    bail!("raw-transfer lease monotonic hard stop already elapsed before renewal");
                }
                next_renewal_at = next_window.next_renewal_at;
                persister.enqueue(LeaseRenewalMetadata {
                    task_id: lease.task_id.clone(),
                    attempt: lease.attempt,
                    lease_expires_at_ms,
                    server_now_ms,
                });
            }
        }
    }
}

async fn report_failure(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    error: &anyhow::Error,
) -> Result<()> {
    let envelope = lease.task.spec.as_ref().context("missing task spec")?;
    let (error_code, error_message) = failure_facts(error);
    let body = serde_json::to_vec(&json!({
        "attempt":lease.attempt,
        "lease_token":lease.lease_token,
        "outcome":"failed",
        "receipt_digest_hex":null,
        "report_schema":"carrack-catalog-raw-transfer-failure/v1",
        "report":{
            "schema":"carrack-catalog-raw-transfer-failure/v1",
            "task_spec_sha256_hex":envelope.spec_sha256_hex,
            "error_code":error_code,
            "error_message":error_message,
        },
    }))?;
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:result",
        arguments.executor_id, lease.task_id
    );
    let response = control
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!(
            "control plane rejected raw-transfer failure with HTTP {status}: {}",
            bounded_body(&bytes)
        );
    }
    Ok(())
}

fn failure_facts(error: &anyhow::Error) -> (&'static str, &'static str) {
    if let Some(error) = error.downcast_ref::<carrack_transfer::worker::Error>() {
        return (error.code(), error.safe_message());
    }
    if let Some(error) = error.downcast_ref::<carrack_transfer::segment_upload::Error>() {
        return (error.code(), error.safe_message());
    }
    if let Some(error) = error.downcast_ref::<RawTransferError>() {
        return (error.code(), error.safe_message());
    }
    (
        "raw_transfer_agent_failed",
        "the agent could not execute the exact raw-transfer assignment",
    )
}

fn checkpoint_every(object_count: u64) -> u64 {
    object_count.div_ceil(8).clamp(25, 512)
}

async fn claim(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
) -> Result<Option<AnchoredLease>> {
    let body = serde_json::to_vec(&json!({
        "lease_duration_ms": arguments.lease_duration_ms
    }))?;
    let path = format!("/api/v1/executors/{}/tasks:claim", arguments.executor_id);
    let request_started_at = tokio::time::Instant::now();
    let response = control
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let header_server_now_ms = parse_server_time_header(response.headers());
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!(
            "control plane rejected raw-transfer claim with HTTP {status}: {}",
            bounded_body(&bytes)
        );
    }
    if bytes.len() > MAXIMUM_LEASE_RESPONSE_BYTES {
        bail!("raw-transfer claim response exceeds 2 MiB");
    }
    let value: Value = serde_json::from_slice(&bytes).context("decode raw-transfer claim")?;
    if value.get("disposition").and_then(Value::as_str) == Some("no_work") {
        return Ok(None);
    }
    let mut lease: TaskLease =
        serde_json::from_value(value).context("decode strict raw-transfer lease")?;
    let server_now_ms = lease.server_now_ms.or(header_server_now_ms);
    lease.server_now_ms = server_now_ms;
    Ok(Some(AnchoredLease {
        lease,
        anchored_at: request_started_at,
        server_now_ms,
    }))
}

async fn credentials(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
) -> Result<TemporaryCredentialsResponse> {
    let body = serde_json::to_vec(&json!({
        "attempt":lease.attempt,
        "lease_token":lease.lease_token,
    }))?;
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:credentials",
        arguments.executor_id, lease.task_id
    );
    let response = control
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        if let Some(error) = credential_response_error(&bytes) {
            return Err(error.into());
        }
        bail!(
            "control plane rejected raw-transfer credentials with HTTP {status}: {}",
            bounded_body(&bytes)
        );
    }
    if bytes.len() > MAXIMUM_CREDENTIAL_RESPONSE_BYTES {
        bail!("raw-transfer credential response exceeds 2 MiB");
    }
    let response: TemporaryCredentialsResponse =
        serde_json::from_slice(&bytes).context("decode raw-transfer credentials")?;
    let spec = lease
        .task
        .spec
        .as_ref()
        .context("raw-transfer lease omitted its exact spec")?;
    if response.task_id != lease.task_id
        || response.attempt != lease.attempt
        || response.manifest_bucket != spec.spec.manifest_bucket
        || response.destination_bucket != spec.spec.destination_bucket
        || response.lease_expires_at_ms != lease.lease_expires_at_ms
        || !valid_temporary_credentials(&response.manifest_r2_credentials, lease.task.deadline_ms)?
        || !valid_temporary_credentials(
            &response.destination_r2_credentials,
            lease.task.deadline_ms,
        )?
    {
        bail!("raw-transfer credentials disagree with the exact lease");
    }
    Ok(response)
}

fn credential_response_error(bytes: &[u8]) -> Option<RawTransferError> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    match value.pointer("/error/code").and_then(Value::as_str)? {
        "task_credentials_rejected" | "invalid_task_credentials_request" => {
            Some(RawTransferError::CredentialGatesRejected)
        }
        "task_credentials_unavailable" => Some(RawTransferError::CredentialIssuerUnavailable),
        "task_manifest_unavailable" => Some(RawTransferError::ManifestUnavailable),
        "task_manifest_disagrees" => Some(RawTransferError::ManifestDisagrees),
        _ => None,
    }
}

fn valid_temporary_credentials(
    credentials: &TemporaryCredentials,
    task_deadline_ms: u64,
) -> Result<bool> {
    Ok(credentials.expires_at_ms <= task_deadline_ms
        && credentials.expires_at_ms > unix_millis()?
        && !credentials.access_key_id.is_empty()
        && lower_sha256(&credentials.secret_access_key)
        && !credentials.session_token.is_empty())
}

fn transfer_credentials(credentials: TemporaryCredentials) -> Result<Credentials> {
    Credentials::from_values(
        credentials.access_key_id,
        credentials.secret_access_key,
        Some(credentials.session_token),
    )
    .map_err(Into::into)
}

struct PreparedJob {
    job_path: PathBuf,
    ledger_path: PathBuf,
    checkpoint_key: String,
}

fn prepare(
    arguments: &RunRawTransferArguments,
    lease: &TaskLease,
    credentials: &TemporaryCredentialsResponse,
) -> Result<PreparedJob> {
    let envelope = lease
        .task
        .spec
        .as_ref()
        .context("raw-transfer lease omitted its exact spec")?;
    let spec = &envelope.spec;
    let executor_region = lightsail_region(&arguments.provider_resource_identity)
        .context("raw-transfer provider resource identity is invalid")?;
    let source_region = spec
        .source_region
        .strip_prefix("aws:")
        .context("raw-transfer source region is invalid")?;
    if executor_region != source_region {
        bail!("raw-transfer source and executor regions must match");
    }
    if spec.object_count > MAXIMUM_UPLOAD_SET_MEMBERS
        || spec.manifest_bytes > MAXIMUM_UPLOAD_SET_SOURCE_MANIFEST_BYTES
    {
        return Err(RawTransferError::UploadSetBudgetExceeded.into());
    }
    let manifest = decode_exact_manifest(&credentials.manifest_base64, spec)?;
    let maximum_object_bytes = validate_manifest(&manifest, spec)?;
    let job_id = format!(
        "raw-{}-a{}",
        lease
            .task_id
            .strip_prefix("task_")
            .context("raw-transfer task ID is invalid")?,
        lease.attempt
    );
    let config_directory = PathBuf::from(format!("/etc/carrack/jobs/{job_id}"));
    let state_directory = PathBuf::from(format!("/var/lib/carrack/jobs/{job_id}"));
    fs::create_dir_all(&config_directory)?;
    fs::create_dir_all(&state_directory)?;
    let manifest_path = config_directory.join("manifest.jsonl");
    atomic_replace(&manifest_path, &manifest, 0o600)?;
    let now_ms = unix_millis()?;
    let runtime_deadline_ms = now_ms
        .checked_add(lease.task.runtime_limit_ms)
        .context("raw-transfer runtime deadline overflow")?;
    let deadline_ms = lease
        .task
        .deadline_ms
        .min(runtime_deadline_ms)
        .checked_sub(RESULT_SAFETY_MARGIN_MS)
        .context("raw-transfer task is too short for result safety margin")?;
    if deadline_ms <= now_ms {
        bail!("raw-transfer lease has insufficient time remaining");
    }
    let checkpoint_key = format!(
        "_control/raw-mirror/{}/attempt-{}/ledger.jsonl",
        lease.task_id, lease.attempt
    );
    let ledger_path = state_directory.join("ledger.jsonl");
    let job = TransferJob {
        schema: TRANSFER_JOB_SCHEMA.to_owned(),
        job_id,
        campaign_id: safe_campaign_id(&spec.catalog_id),
        created_at: millis_datetime(now_ms)?,
        not_before: millis_datetime(now_ms)?,
        deadline: millis_datetime(deadline_ms)?,
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        manifest_sha256: spec.manifest_sha256_hex.clone(),
        ledger_path: ledger_path.to_string_lossy().into_owned(),
        work_directory: state_directory.join("work").to_string_lossy().into_owned(),
        source_region: source_region.to_owned(),
        requester_pays: spec.requester_pays,
        destination_endpoint: arguments.r2_endpoint.to_string(),
        destination_bucket: spec.destination_bucket.clone(),
        destination_prefix: spec.destination_prefix.clone(),
        checkpoint_key: checkpoint_key.clone(),
        checkpoint_every: checkpoint_every(spec.object_count),
        expected_objects: spec.object_count,
        expected_bytes: spec.source_bytes,
        maximum_source_bytes: lease.task.source_bytes,
        maximum_destination_bytes: lease.task.destination_bytes_limit,
        maximum_objects: lease.task.member_count,
        maximum_object_bytes,
    };
    let job_path = config_directory.join("job.json");
    atomic_replace(&job_path, &serde_json::to_vec(&job)?, 0o600)?;
    Ok(PreparedJob {
        job_path,
        ledger_path,
        checkpoint_key,
    })
}

fn lightsail_region(resource_identity: &str) -> Option<&str> {
    let mut parts = resource_identity.split(':');
    let provider = parts.next()?;
    let service = parts.next()?;
    let account = parts.next()?;
    let region = parts.next()?;
    let resource = parts.next()?;
    if parts.next().is_some()
        || provider != "aws"
        || service != "lightsail"
        || account.len() != 12
        || !account.bytes().all(|byte| byte.is_ascii_digit())
        || !valid_aws_region(region)
        || !resource.starts_with("instance/")
        || resource.len() <= "instance/".len()
    {
        return None;
    }
    Some(region)
}

fn valid_aws_region(region: &str) -> bool {
    (8..=32).contains(&region.len())
        && !region.starts_with('-')
        && !region.ends_with('-')
        && region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && region.bytes().filter(|byte| *byte == b'-').count() >= 2
}

fn decode_exact_manifest(encoded: &str, spec: &RawTransferSpec) -> Result<Vec<u8>> {
    let manifest = general_purpose::STANDARD
        .decode(encoded)
        .context("decode exact raw-transfer manifest")?;
    if u64::try_from(manifest.len()).ok() != Some(spec.manifest_bytes)
        || spec.manifest_bytes > MAXIMUM_MANIFEST_BYTES
    {
        bail!("raw-transfer manifest length disagrees with the exact spec");
    }
    let manifest_digest = hex::encode(Sha256::digest(&manifest));
    if manifest_digest != spec.manifest_sha256_hex {
        bail!("raw-transfer manifest digest disagrees with the exact spec");
    }
    Ok(manifest)
}

fn validate_manifest(manifest: &[u8], spec: &RawTransferSpec) -> Result<u64> {
    let mut objects = 0_u64;
    let mut bytes = 0_u64;
    let mut maximum = 0_u64;
    for line in manifest.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let object: WorkerSourceObject =
            serde_json::from_slice(line).context("decode raw-transfer manifest member")?;
        if object.bucket != spec.source_bucket {
            bail!("raw-transfer manifest escapes its exact source bucket");
        }
        objects = objects.checked_add(1).context("manifest object overflow")?;
        bytes = bytes
            .checked_add(object.size)
            .context("manifest byte overflow")?;
        maximum = maximum.max(object.size);
    }
    if objects != spec.object_count || bytes != spec.source_bytes || maximum == 0 {
        bail!("raw-transfer manifest totals disagree with the exact spec");
    }
    Ok(maximum)
}

async fn seal_raw_upload_set(
    arguments: &RunRawTransferArguments,
    lease: &TaskLease,
    prepared: &PreparedJob,
    credentials: &Credentials,
) -> Result<UploadSetReceipt> {
    let spec = &lease.task.spec.as_ref().context("missing task spec")?.spec;
    let prefix = format!("{}/", spec.destination_prefix.trim_matches('/'));
    let ledger = fs::read(&prepared.ledger_path).context("read completed transfer ledger")?;
    let mut receipts = Vec::new();
    for line in ledger.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let record: RawLedgerRecord =
            serde_json::from_slice(line).context("decode completed raw-transfer ledger")?;
        let local_path = record
            .destination_key
            .strip_prefix(&prefix)
            .filter(|value| !value.is_empty())
            .context("raw-transfer destination escapes its dataset prefix")?;
        receipts.push(UploadReceipt {
            schema: "carrack-segment-upload-receipt/v1".to_owned(),
            segment: local_path.to_owned(),
            encoding: "identity".to_owned(),
            uncompressed_sha256: record.sha256.clone(),
            uncompressed_bytes: record.size,
            compressed_sha256: record.sha256,
            compressed_bytes: record.size,
            records: 0,
            opened_at_ns: 0,
            sealed_at_ns: 0,
            bucket: record.destination_bucket,
            object_key: record.destination_key,
            // The ledger is a task-level checkpoint shared by every exact
            // byte-faithful member. Retention removes it only after every
            // referenced body has been verified and deleted.
            receipt_key: prepared.checkpoint_key.clone(),
            destination_etag: Some(record.destination_etag),
            completed_at: record.completed_at.to_rfc3339(),
        });
    }
    let state_directory = prepared
        .ledger_path
        .parent()
        .context("raw-transfer ledger has no state directory")?
        .to_owned();
    let config = UploadSetConfig {
        input_directory: state_directory.clone(),
        state_directory,
        endpoint: arguments.r2_endpoint.clone(),
        bucket: spec.destination_bucket.clone(),
        prefix: format!(
            "_control/raw-mirror/{}/attempt-{}",
            lease.task_id, lease.attempt
        ),
        compression_level: 1,
    };
    seal_receipt_set(&config, credentials, receipts)
        .await
        .context("seal exact raw-transfer upload set")
}

async fn report_success(
    arguments: &RunRawTransferArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    prepared: &PreparedJob,
    summary: &Summary,
    upload_set: &UploadSetReceipt,
) -> Result<()> {
    let ledger = fs::read(&prepared.ledger_path).context("read completed transfer ledger")?;
    let ledger_sha256_hex = hex::encode(Sha256::digest(&ledger));
    let envelope = lease.task.spec.as_ref().context("missing task spec")?;
    let report = json!({
        "schema":"carrack-catalog-raw-transfer-result/v1",
        "task_spec_sha256_hex":envelope.spec_sha256_hex,
        "manifest_sha256_hex":summary.manifest_sha256,
        "checkpoint_key":prepared.checkpoint_key,
        "ledger_sha256_hex":ledger_sha256_hex,
        "upload_set_bucket":upload_set.bucket,
        "upload_set_object_key":upload_set.object_key,
        "upload_set_bytes":upload_set.bytes,
        "upload_set_sha256_hex":upload_set.sha256,
        "upload_receipts":upload_set.segments,
        "upload_set_uncompressed_bytes":upload_set.uncompressed_bytes,
        "selected_objects":summary.selected_objects,
        "completed_objects":summary.completed_objects,
        "source_bytes_read":summary.source_bytes_read,
        "destination_bytes_sent":summary.destination_bytes_sent,
    });
    let body = serde_json::to_vec(&json!({
        "attempt":lease.attempt,
        "lease_token":lease.lease_token,
        "outcome":"succeeded",
        "receipt_digest_hex":upload_set.sha256,
        "report_schema":"carrack-catalog-raw-transfer-result/v1",
        "report":report,
    }))?;
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:result",
        arguments.executor_id, lease.task_id
    );
    let response = control
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!(
            "control plane rejected raw-transfer result with HTTP {status}: {}",
            bounded_body(&bytes)
        );
    }
    Ok(())
}

fn validate_lease(lease: &TaskLease, now_ms: u64) -> Result<()> {
    let envelope = lease
        .task
        .spec
        .as_ref()
        .context("raw-transfer lease omitted its exact spec")?;
    if !lease.task_id.starts_with("task_")
        || lease.task_id.len() != 45
        || !lease.task_id[5..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || lease.attempt == 0
        || lease.lease_token.len() != 64
        || lease.lease_expires_at_ms <= now_ms
        || lease.task.task_kind != "catalog.raw_transfer"
        || lease.task.task_schema != 1
        || !lease.task.members.is_empty()
        || envelope.spec_kind != "catalog.raw_transfer"
        || envelope.spec_schema != 1
        || envelope.spec.schema != "carrack-catalog-raw-transfer-task/v1"
        || envelope.spec.source_region != lease.task.source_region
        || envelope.spec.object_count != lease.task.member_count
        || envelope.spec.source_bytes != lease.task.source_bytes
        || envelope.spec.manifest_bucket != envelope.spec.destination_bucket
        || envelope.spec.manifest_storage_pool_id != envelope.spec.destination_storage_pool_id
        || lease.task.destination_bytes_limit < lease.task.source_bytes
        || lease.task.network_bytes_limit < lease.task.destination_bytes_limit
        || lease.task.deadline_ms <= now_ms
        || !lower_sha256(&lease.lease_token)
        || !lower_sha256(&envelope.spec_sha256_hex)
        || !lower_sha256(&envelope.spec.manifest_sha256_hex)
    {
        bail!("control plane returned an invalid raw-transfer lease");
    }
    Ok(())
}

fn safe_campaign_id(catalog_id: &str) -> String {
    let sanitized = catalog_id
        .bytes()
        .map(|byte| {
            if byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' {
                char::from(byte)
            } else {
                '-'
            }
        })
        .collect::<String>();
    format!("catalog-{}", sanitized.trim_matches('-'))
}

fn lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn write_replace_private_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    atomic_replace(path, &bytes, 0o600)
}

fn read_private_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        bail!("raw-transfer state file is not root-only");
    }
    serde_json::from_slice(&fs::read(path)?).context("decode raw-transfer state")
}

fn write_new_private_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    let parent = path.parent().context("state file has no parent")?;
    fs::create_dir_all(parent)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    sync_parent(path)
}

fn atomic_replace(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("output file has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".{}.partial", Uuid::new_v4().simple()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    sync_parent(path)
}

fn sync_parent(path: &Path) -> Result<()> {
    fs::File::open(path.parent().context("path has no parent")?)?
        .sync_all()
        .context("sync parent directory")
}

fn unix_millis() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

fn millis_datetime(value: u64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_millis(i64::try_from(value)?)
        .context("timestamp is outside chrono range")
}

fn bounded_body(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).into_owned()
}

fn bounded_message(error: &anyhow::Error) -> String {
    error
        .chain()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
        .chars()
        .take(1024)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn campaign_identity_is_filesystem_safe() {
        assert_eq!(
            safe_campaign_id("Hydromancer_candles:canary"),
            "catalog-ydromancer-candles-canary"
        );
    }

    #[test]
    fn lightsail_identity_pins_one_exact_executor_region() {
        assert_eq!(
            lightsail_region("aws:lightsail:123456789012:us-east-1:instance/carrack-example"),
            Some("us-east-1")
        );
        for invalid in [
            "aws:lightsail:123456789012:us-west-2",
            "aws:ec2:123456789012:us-east-1:instance/example",
            "aws:lightsail:not-an-account:us-east-1:instance/example",
            "aws:lightsail:123456789012:us-east-1:disk/example",
        ] {
            assert_eq!(lightsail_region(invalid), None);
        }
    }

    #[test]
    fn exact_manifest_totals_and_bucket_are_required() {
        let body = br#"{"bucket":"source","key":"a","size":7,"etag":"e","last_modified":"2026-01-01T00:00:00Z","version_id":null}"#;
        let spec = RawTransferSpec {
            schema: "carrack-catalog-raw-transfer-task/v1".to_owned(),
            plan_id: "plan".to_owned(),
            batch_sequence: 0,
            catalog_id: "catalog".to_owned(),
            policy_generation: 1,
            executor_pool_id: "pool".to_owned(),
            maximum_observation_age_ms: 1,
            placement_ttl_ms: 1,
            source_region: "aws:ap-northeast-1".to_owned(),
            source_bucket: "source".to_owned(),
            requester_pays: false,
            manifest_storage_pool_id: "storage".to_owned(),
            manifest_bucket: "manifest".to_owned(),
            manifest_object_key: "batch.jsonl".to_owned(),
            manifest_bytes: u64::try_from(body.len()).unwrap(),
            manifest_sha256_hex: "a".repeat(64),
            object_count: 1,
            source_bytes: 7,
            destination_storage_pool_id: "storage".to_owned(),
            destination_bucket: "destination".to_owned(),
            destination_prefix: "sources".to_owned(),
        };
        assert_eq!(validate_manifest(body, &spec).unwrap(), 7);
        let mut changed = spec.clone();
        changed.source_bucket = "other".to_owned();
        assert!(validate_manifest(body, &changed).is_err());
        let encoded = general_purpose::STANDARD.encode(body);
        let mut exact = spec;
        exact.manifest_sha256_hex = hex::encode(Sha256::digest(body));
        assert_eq!(decode_exact_manifest(&encoded, &exact).unwrap(), body);
        exact.manifest_bytes += 1;
        assert!(decode_exact_manifest(&encoded, &exact).is_err());
    }

    #[test]
    fn failure_reports_use_stable_safe_worker_facts() {
        for (status, code) in [
            (reqwest::StatusCode::FORBIDDEN, "source_access_denied"),
            (reqwest::StatusCode::NOT_FOUND, "source_object_missing"),
            (
                reqwest::StatusCode::PRECONDITION_FAILED,
                "source_precondition_failed",
            ),
        ] {
            let error = anyhow::Error::new(carrack_transfer::worker::Error::SourceIo(
                carrack_transfer::worker_io::Error::SourceStatus(status),
            ));
            assert_eq!(
                failure_facts(&error),
                (code, "the source returned a non-success status")
            );
        }
        let worker_error = anyhow::Error::new(carrack_transfer::worker::Error::Deadline(
            "private-key".to_owned(),
        ));
        assert_eq!(
            failure_facts(&worker_error),
            (
                "deadline_reached",
                "job deadline was reached before the next object"
            )
        );
        assert_eq!(
            failure_facts(&anyhow::Error::new(
                carrack_transfer::segment_upload::Error::UploadSetTooLarge(1_048_577),
            )),
            (
                "upload_set_too_large",
                "the exact upload-set membership exceeded its bounded manifest size"
            )
        );
        assert_eq!(
            failure_facts(&anyhow::Error::new(
                RawTransferError::UploadSetBudgetExceeded,
            )),
            (
                "upload_set_budget_exceeded",
                "the assigned batch cannot fit the bounded exact upload-set contract"
            )
        );
        assert_eq!(
            failure_facts(&anyhow::Error::new(RawTransferError::SourceCredentials {
                source: anyhow::anyhow!("sensitive source detail"),
            },)),
            (
                "source_credentials_unavailable",
                "the protected source credentials are unavailable or invalid"
            )
        );
        assert_eq!(
            failure_facts(&anyhow::anyhow!("sensitive local detail")),
            (
                "raw_transfer_agent_failed",
                "the agent could not execute the exact raw-transfer assignment"
            )
        );
    }

    #[test]
    fn credential_rejections_retain_only_stable_control_codes() {
        let unavailable =
            br#"{"error":{"code":"task_manifest_unavailable","message":"private detail"}}"#;
        assert!(matches!(
            credential_response_error(unavailable),
            Some(RawTransferError::ManifestUnavailable)
        ));
        let unknown = br#"{"error":{"code":"future_private_code","message":"private detail"}}"#;
        assert!(credential_response_error(unknown).is_none());
    }

    #[test]
    fn checkpoint_frequency_bounds_full_ledger_rewrites() {
        assert_eq!(checkpoint_every(1), 25);
        assert_eq!(checkpoint_every(200), 25);
        assert_eq!(checkpoint_every(512), 64);
        assert_eq!(checkpoint_every(4096), 512);
        assert_eq!(checkpoint_every(100_000), 512);
    }

    #[test]
    fn local_hard_stop_deadline_caps_remaining_time_and_rejects_expired_leases() {
        let now = tokio::time::Instant::now();
        let window =
            compute_local_hard_stop_deadline(now, Some(100_000), 100_000, 160_000, 200_000, 60_000)
                .unwrap();
        assert_eq!(window.granted_ms, 60_000);
        assert_eq!(
            window.hard_stop.duration_since(now),
            Duration::from_secs(45)
        );
        assert_eq!(
            window.next_renewal_at.duration_since(now),
            Duration::from_secs(20)
        );
        // Server-capped 10s lease with a slow local wall clock (lagging by 100s) MUST
        // anchor to server_now_ms (10s grant -> 7.5s hard stop), never expanding to 60s.
        let skewed =
            compute_local_hard_stop_deadline(now, Some(100_000), 1_000, 110_000, 110_000, 600_000)
                .unwrap();
        assert_eq!(skewed.granted_ms, 10_000);
        assert_eq!(
            skewed.hard_stop.duration_since(now),
            Duration::from_millis(7_500)
        );
        // Without server_now_ms, remaining time is still capped by requested duration.
        let fallback =
            compute_local_hard_stop_deadline(now, None, 10_000, 500_000, 900_000, 60_000).unwrap();
        assert_eq!(
            fallback.hard_stop.duration_since(now),
            Duration::from_secs(45)
        );
        // If remaining time is within the safety margin, execution must stop immediately.
        let err =
            compute_local_hard_stop_deadline(now, Some(100_000), 100_000, 102_000, 200_000, 60_000)
                .unwrap_err();
        assert_eq!(
            failure_facts(&err),
            (
                "raw_transfer_lease_hard_stop",
                "the agent stopped before the raw-transfer lease could expire"
            )
        );
    }

    #[tokio::test]
    async fn monotonic_hard_stop_aborts_when_renewal_stalls_and_extends_on_renewal() {
        let start = tokio::time::Instant::now();
        let (tx, rx) = tokio::sync::watch::channel(start + Duration::from_millis(40));
        let handle = tokio::spawn(wait_for_raw_transfer_hard_stop(rx));
        tokio::time::sleep(Duration::from_millis(15)).await;
        // Simulate a successful renewal advancing the monotonic deadline.
        tx.send_replace(tokio::time::Instant::now() + Duration::from_millis(80));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !handle.is_finished(),
            "hard stop must not fire before the renewed monotonic deadline"
        );
        // Now simulate a stalled renewal: no further updates arrive, so the hard stop
        // must fire strictly on the monotonic clock.
        let err = handle.await.unwrap().unwrap_err();
        assert_eq!(failure_facts(&err).0, "raw_transfer_lease_hard_stop");
        drop(tx);
    }
}
