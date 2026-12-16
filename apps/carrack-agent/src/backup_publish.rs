//! Crash-recoverable execution of bounded synthetic cloud-drive canaries.
//!
//! The default executor performs a deterministic local mock transfer: it
//! produces the exact report shape the control plane accepts (frozen plan
//! roots, object totals, verification evidence) without contacting any
//! provider. This keeps the claim -> execute -> report -> observation pipeline
//! exercisable end to end. Nothing in this module is a backup replica or may
//! contribute retention evidence.
//!
//! With `--transfer-mode cloud-drive-real` and a generic driver config the
//! executor performs a real bounded cloud-drive transfer instead (see
//! `backup_transfer`); the report shape is identical.

use crate::backup_driver::production_driver_registry;
use crate::backup_transfer::{
    AttemptCoordinationError, AttemptExecutionGuard, AttemptLockHolder, CanaryTransferDeadlines,
    TransferExecutionOutcome, TransferWatchdogExpired, acquire_external_attempt_lock_blocking,
    active_lease_matches_exact, bounded, classify_transfer_error, is_retryable_transfer_error,
    read_persisted_runtime_timeout, read_persisted_terminal_failure,
    run_cloud_drive_transfer_resumable_holding_lock,
};

use std::{
    fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use carrack_agent::{
    ExecutorPrivateKey, LeasePersister, LeaseRenewalMetadata, LeaseWindow, SignedHttpClient,
    attempt_lease_renewal_path, compute_monotonic_hard_stop, parse_server_time_header,
    publish_monotonic_hard_stop_extension, sync_parent_dir, sync_parent_dir_strict,
    wait_for_monotonic_hard_stop,
};
use carrack_backup_contract::{
    CANARY_TASK_KIND, MAXIMUM_CANARY_BYTES, MAXIMUM_CANARY_OBJECT_BYTES, MAXIMUM_CANARY_OBJECTS,
};
use clap::Args;
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MOCK_PART_SIZE_BYTES: u64 = 20 * 1024 * 1024;
const REPORT_SCHEMA: &str = "carrack-backup-canary-result/v1";

#[derive(Debug, Args)]
pub(crate) struct RunBackupCanaryArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long, default_value = "/var/lib/carrack-cloud-drive/agent")]
    state_root: PathBuf,
    #[arg(long, default_value_t = 600_000)]
    lease_duration_ms: u64,
    #[arg(long, default_value_t = 30)]
    poll_seconds: u64,
    #[arg(long)]
    once: bool,
    #[arg(long, default_value = "mock", value_parser = ["mock", "cloud-drive-real"])]
    transfer_mode: String,
    /// Strict generic cloud-drive destination configuration.
    #[arg(long)]
    cloud_drive_config: Option<PathBuf>,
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
    task: LeasedTask,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LeasedTask {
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
    spec: Option<SpecEnvelope>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SpecEnvelope {
    spec_kind: String,
    spec_schema: u64,
    spec: Value,
    spec_sha256_hex: String,
}

pub(crate) async fn run(arguments: RunBackupCanaryArguments) -> Result<()> {
    validate_arguments(&arguments)?;
    fs::create_dir_all(&arguments.state_root)?;
    let signer = ExecutorPrivateKey::load(&arguments.private_key_file)?
        .signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let control = crate::build_signed_client(
        arguments.control_endpoint.clone(),
        signer,
        arguments.replay_state_file.as_deref(),
    )?;
    println!(
        "{}",
        json!({"event":"backup_canary_runner_ready","executor_id":arguments.executor_id})
    );
    loop {
        match run_once(&arguments, &control).await {
            Ok(true) if arguments.once => return Ok(()),
            Ok(false) if arguments.once => {
                println!("{}", json!({"disposition":"no_work"}));
                return Ok(());
            }
            Err(error) if arguments.once => return Err(error),
            Err(error) => eprintln!(
                "{}",
                json!({"event":"backup_canary_cycle_failed","error":bounded(&error)})
            ),
            Ok(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(arguments.poll_seconds)).await;
    }
}

fn validate_arguments(arguments: &RunBackupCanaryArguments) -> Result<()> {
    let loopback_http = arguments.control_endpoint.scheme() == "http"
        && arguments
            .control_endpoint
            .host_str()
            .is_some_and(|host| matches!(host, "127.0.0.1" | "::1" | "localhost"));
    if (arguments.control_endpoint.scheme() != "https" && !loopback_http)
        || arguments.executor_generation == 0
        || !(10_000..=600_000).contains(&arguments.lease_duration_ms)
        || arguments.poll_seconds == 0
        || !arguments.state_root.is_absolute()
    {
        bail!("backup canary runner arguments are invalid");
    }
    if arguments.replay_state_file.is_some() {
        bail!(
            "backup canary runner targets legacy V1 canary routes (:backup-canary-result)              which require V1 nonce signing and do not support --replay-state-file /              CARRACK_REPLAY_STATE_FILE"
        );
    }
    if arguments.transfer_mode == "cloud-drive-real"
        && arguments
            .cloud_drive_config
            .as_ref()
            .is_none_or(|path| !path.is_absolute())
    {
        bail!("cloud-drive-real transfer requires an absolute --cloud-drive-config");
    }
    Ok(())
}

struct AnchoredLease {
    lease: TaskLease,
    anchored_at: tokio::time::Instant,
    server_now_ms: u64,
    recovered_leased_at_ms: Option<u64>,
}

enum ResumeRenewal {
    Renewed {
        lease_expires_at_ms: u64,
        anchored_at: tokio::time::Instant,
        server_now_ms: u64,
        leased_at_ms: Option<u64>,
    },
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct AttemptRuntimeBudget {
    task_id: String,
    attempt: u64,
    started_server_now_ms: u64,
    runtime_deadline_ms: u64,
    #[serde(default)]
    timed_out: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReportDisposition {
    Accepted,
    TerminalRejected,
    InvalidResultRejected,
}

#[derive(Clone, Deserialize, Serialize)]
struct AttemptTerminalFailure {
    task_id: String,
    attempt: u64,
    failure_class: String,
}

enum GuardedTransferOutcome {
    Completed(Value, Option<Arc<fs::File>>),
    TransferFailed(anyhow::Error, Option<Arc<fs::File>>),
    RuntimeLimitExceeded(anyhow::Error, Option<Arc<fs::File>>),
    LeaseInterrupted(anyhow::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FailureHandlingAction {
    PreserveForRetry,
    ReportRuntimeExceeded,
    ReportTerminalFailure,
}

fn require_authoritative_canary_window(
    anchored_at: tokio::time::Instant,
    server_now_ms: Option<u64>,
    lease_expires_at_ms: u64,
    deadline_ms: u64,
    lease_duration_ms: u64,
) -> Result<(u64, LeaseWindow)> {
    let authoritative_now_ms = server_now_ms
        .context("backup canary lease response omitted authoritative server_now_ms")?;
    let window = compute_monotonic_hard_stop(
        anchored_at,
        Some(authoritative_now_ms),
        authoritative_now_ms,
        lease_expires_at_ms,
        deadline_ms,
        lease_duration_ms,
    )
    .context("backup canary lease monotonic hard stop reached")?;
    Ok((authoritative_now_ms, window))
}

async fn race_transfer_with_lease_guard<W, R>(
    work: W,
    renewal: R,
    deadline_rx: tokio::sync::watch::Receiver<tokio::time::Instant>,
    runtime_hard_stop: tokio::time::Instant,
) -> GuardedTransferOutcome
where
    W: std::future::Future<Output = TransferExecutionOutcome>,
    R: std::future::Future<Output = Result<()>>,
{
    let hard_stop = wait_for_monotonic_hard_stop(deadline_rx);
    let runtime_stop = tokio::time::sleep_until(runtime_hard_stop);
    tokio::pin!(work);
    tokio::pin!(renewal);
    tokio::pin!(hard_stop);
    tokio::pin!(runtime_stop);
    tokio::select! {
        biased;
        () = &mut runtime_stop => {
            GuardedTransferOutcome::RuntimeLimitExceeded(
                anyhow::anyhow!("backup canary monotonic runtime_limit_ms exceeded"),
                None,
            )
        }
        () = &mut hard_stop => {
            GuardedTransferOutcome::LeaseInterrupted(anyhow::anyhow!(
                "backup canary lease monotonic hard stop reached before renewal"
            ))
        }
        outcome = &mut work => match outcome.result {
            Ok(report) => GuardedTransferOutcome::Completed(report, outcome.held_lock),
            Err(error) => {
                if let Some(expired) = error.chain().find_map(|c| c.downcast_ref::<TransferWatchdogExpired>()) {
                    match expired {
                        TransferWatchdogExpired::RuntimeLimitExceeded => {
                            GuardedTransferOutcome::RuntimeLimitExceeded(error, outcome.held_lock)
                        }
                        TransferWatchdogExpired::LeaseHardStopReached => {
                            drop(outcome.held_lock);
                            GuardedTransferOutcome::LeaseInterrupted(error)
                        }
                    }
                } else {
                    GuardedTransferOutcome::TransferFailed(error, outcome.held_lock)
                }
            }
        },
        result = &mut renewal => {
            let error = result
                .err()
                .unwrap_or_else(|| anyhow::anyhow!("backup canary lease renewal ended unexpectedly"));
            GuardedTransferOutcome::LeaseInterrupted(error)
        }
    }
}

async fn renew_lease_once(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
) -> Result<ResumeRenewal> {
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:renew",
        arguments.executor_id, lease.task_id
    );
    let request_started_at = tokio::time::Instant::now();
    let response = control
        .send(
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&json!({
                "lease_token":lease.lease_token,
                "lease_duration_ms":arguments.lease_duration_ms,
            }))?,
        )
        .await?;
    let status = response.status();
    let header_server_now_ms = parse_server_time_header(response.headers());
    let bytes = response.bytes().await?;
    if matches!(status, StatusCode::CONFLICT | StatusCode::NOT_FOUND) {
        return Ok(ResumeRenewal::Rejected);
    }
    if !status.is_success() {
        bail!("control plane rejected backup canary lease renewal with HTTP {status}");
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    let lease_expires_at_ms = value
        .get("lease_expires_at_ms")
        .and_then(Value::as_u64)
        .context("backup canary lease renewal omitted expiry")?;
    let server_now_ms = value
        .get("server_now_ms")
        .and_then(Value::as_u64)
        .or(header_server_now_ms)
        .context("backup canary lease renewal omitted authoritative server_now_ms")?;
    let leased_at_ms = value.get("leased_at_ms").and_then(Value::as_u64);
    Ok(ResumeRenewal::Renewed {
        lease_expires_at_ms,
        anchored_at: request_started_at,
        server_now_ms,
        leased_at_ms,
    })
}

/// R3-4: Restore or initialize `spec.json` and `runtime-budget.json` without
/// ever wiping `attempt_root` or `progress.json`. If `progress.json` exists,
/// verify its binding to `expected_spec_sha256_hex` and fail closed on corrupt
/// or mismatched checkpoint state rather than erasing durable byte charges.
fn prepare_attempt_spec_preserving_ledger(
    attempt_root: &Path,
    spec_bytes: &[u8],
    expected_spec_sha256_hex: &str,
    budget: &AttemptRuntimeBudget,
) -> Result<()> {
    fs::create_dir_all(attempt_root)?;
    let budget_path = attempt_runtime_budget_path(attempt_root);
    if !budget_path.exists() {
        write_replace(&budget_path, budget)?;
    }
    let checkpoint_path = attempt_root.join("progress.json");
    crate::backup_transfer::verify_checkpoint_binding(&checkpoint_path, expected_spec_sha256_hex)?;
    let spec_path = attempt_root.join("spec.json");
    let matching_spec = fs::read(&spec_path)
        .ok()
        .is_some_and(|existing| hex::encode(Sha256::digest(&existing)) == expected_spec_sha256_hex);
    if !matching_spec {
        write_replace_bytes(&spec_path, spec_bytes)?;
    }
    Ok(())
}

fn attempt_runtime_budget_path(attempt_root: &Path) -> PathBuf {
    attempt_root.join("runtime-budget.json")
}

fn load_or_init_runtime_budget(
    attempt_root: &Path,
    lease: &TaskLease,
    recovered_leased_at_ms: Option<u64>,
) -> Result<AttemptRuntimeBudget> {
    let path = attempt_runtime_budget_path(attempt_root);
    if path.exists()
        && let Ok(existing) = read_json::<AttemptRuntimeBudget>(&path)
        && existing.task_id == lease.task_id
        && existing.attempt == lease.attempt
        && existing.runtime_deadline_ms >= existing.started_server_now_ms
    {
        let mut clamped = existing;
        clamped.runtime_deadline_ms = clamped.runtime_deadline_ms.min(lease.task.deadline_ms);
        return Ok(clamped);
    }
    // F18: Never fabricate a fresh runtime budget from a later renewal
    // timestamp when upgrading an older active lease lacking server_now_ms.
    // Recover original leased_at_ms from control-plane authority or fail closed.
    let started_server_now_ms = lease.server_now_ms.or(recovered_leased_at_ms).context(
        "cannot establish original attempt start timestamp for legacy canary lease without server_now_ms or control-plane leased_at_ms",
    )?;
    let runtime_deadline_ms = started_server_now_ms
        .saturating_add(lease.task.runtime_limit_ms)
        .min(lease.task.deadline_ms);
    let budget = AttemptRuntimeBudget {
        task_id: lease.task_id.clone(),
        attempt: lease.attempt,
        started_server_now_ms,
        runtime_deadline_ms,
        timed_out: false,
    };
    create_dir_all_durable(attempt_root)?;
    write_replace(&path, &budget)?;
    Ok(budget)
}

fn persist_runtime_budget_timed_out(
    attempt_root: &Path,
    budget: &mut AttemptRuntimeBudget,
) -> Result<()> {
    budget.timed_out = true;
    create_dir_all_durable(attempt_root)?;
    write_replace(&attempt_runtime_budget_path(attempt_root), budget)
}

fn attempt_execution_lock_path(state_root: &Path) -> PathBuf {
    state_root.join(".canary-attempt.lock")
}

fn claim_slot_lock_path(state_root: &Path) -> PathBuf {
    state_root.join(".canary-claim.lock")
}

fn attempt_terminal_failure_path(attempt_root: &Path) -> PathBuf {
    attempt_root.join("terminal-failure.json")
}

fn active_lease_matches_task_and_attempt(
    lease_path: &Path,
    expected_task_id: &str,
    expected_attempt: u64,
) -> bool {
    let Ok(bytes) = fs::read(lease_path) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    value.get("task_id").and_then(Value::as_str) == Some(expected_task_id)
        && value.get("attempt").and_then(Value::as_u64) == Some(expected_attempt)
}

fn cleanup_attempt_state_locked(
    state_root: &Path,
    lease_path: &Path,
    attempt_root: &Path,
    lease: &TaskLease,
) {
    let matches_exact = active_lease_matches_exact(
        lease_path,
        &lease.task_id,
        lease.attempt,
        &lease.lease_token,
    );
    if matches_exact {
        let _ = fs::remove_file(attempt_lease_renewal_path(
            state_root,
            &lease.task_id,
            lease.attempt,
        ));
        let _ = fs::remove_file(lease_path);
        let _ = fs::remove_dir_all(attempt_root);
        sync_parent_dir(lease_path);
    } else if !lease_path.exists()
        || !active_lease_matches_task_and_attempt(lease_path, &lease.task_id, lease.attempt)
    {
        let _ = fs::remove_file(attempt_lease_renewal_path(
            state_root,
            &lease.task_id,
            lease.attempt,
        ));
        let _ = fs::remove_dir_all(attempt_root);
    }
}

fn cleanup_attempt_state(
    state_root: &Path,
    lease_path: &Path,
    attempt_root: &Path,
    lease: &TaskLease,
) {
    // G6 & H7: Coordinate terminal cleanup on the external lock outside
    // attempt_root and bind active-lease.json removal to the exact
    // (task_id, attempt, lease_token) so a superseded runner can never delete a
    // successor lease or recreate/corrupt an active attempt directory.
    let Ok(_lock) =
        acquire_external_attempt_lock_blocking(&attempt_execution_lock_path(state_root))
    else {
        return;
    };
    cleanup_attempt_state_locked(state_root, lease_path, attempt_root, lease);
}

/// K6: Ensure the terminal marker's directory (`attempt_root`) AND its parent
/// (`state_root`) are durably synced BEFORE any runner replays an existing
/// marker (in case an earlier runner failed directory sync right after rename).
fn sync_terminal_marker_durable(attempt_root: &Path) -> Result<()> {
    let dir = fs::File::open(attempt_root).with_context(|| {
        format!(
            "failed to open canary attempt directory {} for durability sync before replay",
            attempt_root.display()
        )
    })?;
    dir.sync_all().with_context(|| {
        format!(
            "failed to sync canary attempt directory {} before replay",
            attempt_root.display()
        )
    })?;
    sync_parent_dir_strict(attempt_root).with_context(|| {
        format!(
            "failed to sync canary state root for {} before replay",
            attempt_root.display()
        )
    })?;
    Ok(())
}

/// K6: Load any persisted terminal marker under the already-held external
/// attempt lock AND require a successful directory sync before returning it
/// for control-plane replay.
fn load_durable_terminal_outcome_locked(
    attempt_root: &Path,
    result_path: &Path,
    lease: &TaskLease,
    frozen_spec: Option<&Value>,
) -> Result<Option<DurableTerminalOutcome>> {
    let outcome =
        if let Some(report_value) = load_or_quarantine_invalid_result(result_path, frozen_spec)? {
            Some(DurableTerminalOutcome::Succeeded(report_value))
        } else if read_persisted_runtime_timeout(attempt_root, &lease.task_id, lease.attempt) {
            Some(DurableTerminalOutcome::TimedOut)
        } else {
            read_persisted_terminal_failure(attempt_root, &lease.task_id, lease.attempt)
                .map(DurableTerminalOutcome::Failed)
        };
    if outcome.is_some() {
        sync_terminal_marker_durable(attempt_root)?;
    }
    Ok(outcome)
}

/// J5 & K6: On a rejected renewal, acquire `.canary-attempt.lock` and recheck
/// all durable terminal markers (ensuring directory sync succeeds before
/// replay) BEFORE cleaning up. If another runner selected a durable outcome
/// after our startup snapshot, preserve the attempt and return `Some(outcome)`
/// so the caller replays it to the control plane first.
fn cleanup_or_recover_selected_outcome_on_renewal_reject(
    state_root: &Path,
    lease_path: &Path,
    attempt_root: &Path,
    lease: &TaskLease,
) -> Result<Option<DurableTerminalOutcome>> {
    let _lock = acquire_external_attempt_lock_blocking(&attempt_execution_lock_path(state_root))?;
    if active_lease_matches_exact(
        lease_path,
        &lease.task_id,
        lease.attempt,
        &lease.lease_token,
    ) {
        let result_path = attempt_root.join("result.json");
        let frozen_spec = lease.task.spec.as_ref().map(|env| &env.spec);
        if let Some(outcome) =
            load_durable_terminal_outcome_locked(attempt_root, &result_path, lease, frozen_spec)?
        {
            return Ok(Some(outcome));
        }
    }
    cleanup_attempt_state_locked(state_root, lease_path, attempt_root, lease);
    Ok(None)
}

enum LockedAttemptInit {
    Superseded,
    AlreadyCompleted(Value),
    AlreadyTimedOut,
    AlreadyFailed(String),
    Ready { budget: AttemptRuntimeBudget },
}

fn initialize_locked_attempt_state(
    state_root: &Path,
    lease_path: &Path,
    attempt_root: &Path,
    result_path: &Path,
    lease: &TaskLease,
    envelope: &SpecEnvelope,
    recovered_leased_at_ms: Option<u64>,
) -> Result<LockedAttemptInit> {
    let _lock = acquire_external_attempt_lock_blocking(&attempt_execution_lock_path(state_root))?;
    if !active_lease_matches_exact(
        lease_path,
        &lease.task_id,
        lease.attempt,
        &lease.lease_token,
    ) {
        return Ok(LockedAttemptInit::Superseded);
    }
    if let Some(existing) = load_durable_terminal_outcome_locked(
        attempt_root,
        result_path,
        lease,
        Some(&envelope.spec),
    )? {
        return Ok(match existing {
            DurableTerminalOutcome::Superseded => LockedAttemptInit::Superseded,
            DurableTerminalOutcome::Succeeded(report) => {
                LockedAttemptInit::AlreadyCompleted(report)
            }
            DurableTerminalOutcome::TimedOut => LockedAttemptInit::AlreadyTimedOut,
            DurableTerminalOutcome::Failed(class) => LockedAttemptInit::AlreadyFailed(class),
        });
    }
    let budget = load_or_init_runtime_budget(attempt_root, lease, recovered_leased_at_ms)?;
    if budget.timed_out {
        sync_terminal_marker_durable(attempt_root)?;
        return Ok(LockedAttemptInit::AlreadyTimedOut);
    }
    let spec_bytes = serde_json::to_vec(&envelope.spec)?;
    prepare_attempt_spec_preserving_ledger(
        attempt_root,
        &spec_bytes,
        &envelope.spec_sha256_hex,
        &budget,
    )?;
    Ok(LockedAttemptInit::Ready { budget })
}

#[derive(Debug)]
enum DurableTerminalOutcome {
    Superseded,
    Succeeded(Value),
    TimedOut,
    Failed(String),
}

enum CandidateTerminalOutcome {
    ReadOnly,
    Succeeded(Value),
    TimedOut,
    Failed(String),
}

/// I6: Select or durably commit AT MOST ONE terminal outcome (`result.json`,
/// `runtime-budget.json { timed_out: true }`, or `terminal-failure.json`) while
/// continuously holding the external execution lock (zero lock gap after
/// transfer completion or failure). Every runner then replays whichever durable
/// outcome won.
#[expect(
    clippy::too_many_arguments,
    reason = "single atomic terminal-outcome selector keeps lock ownership, lease identity, budget, and spec checks together"
)]
fn select_or_commit_terminal_outcome_with_lock(
    state_root: &Path,
    lease_path: &Path,
    attempt_root: &Path,
    result_path: &Path,
    lease: &TaskLease,
    spec: &Value,
    budget: &mut AttemptRuntimeBudget,
    held_lock: Option<Arc<fs::File>>,
    candidate: CandidateTerminalOutcome,
) -> Result<DurableTerminalOutcome> {
    let _lock = match held_lock {
        Some(lock) => lock,
        None => Arc::new(acquire_external_attempt_lock_blocking(
            &attempt_execution_lock_path(state_root),
        )?),
    };
    if !attempt_root.is_dir()
        || !active_lease_matches_exact(
            lease_path,
            &lease.task_id,
            lease.attempt,
            &lease.lease_token,
        )
    {
        return Ok(DurableTerminalOutcome::Superseded);
    }
    if let Some(existing) =
        load_durable_terminal_outcome_locked(attempt_root, result_path, lease, Some(spec))?
    {
        return Ok(existing);
    }
    match candidate {
        CandidateTerminalOutcome::ReadOnly => {
            bail!("persisted canary terminal outcome was quarantined or disappeared before replay")
        }
        CandidateTerminalOutcome::Succeeded(report) => {
            write_replace_bytes(result_path, &serde_json::to_vec(&report)?)?;
            Ok(DurableTerminalOutcome::Succeeded(report))
        }
        CandidateTerminalOutcome::TimedOut => {
            persist_runtime_budget_timed_out(attempt_root, budget)?;
            Ok(DurableTerminalOutcome::TimedOut)
        }
        CandidateTerminalOutcome::Failed(class) => {
            write_replace(
                &attempt_terminal_failure_path(attempt_root),
                &AttemptTerminalFailure {
                    task_id: lease.task_id.clone(),
                    attempt: lease.attempt,
                    failure_class: class.clone(),
                },
            )?;
            Ok(DurableTerminalOutcome::Failed(class))
        }
    }
}

fn classify_transfer_failure_action(
    error: &anyhow::Error,
    budget_timed_out: bool,
    runtime_hard_stop: tokio::time::Instant,
) -> FailureHandlingAction {
    if budget_timed_out || tokio::time::Instant::now() >= runtime_hard_stop {
        return FailureHandlingAction::ReportRuntimeExceeded;
    }
    if is_retryable_transfer_error(error) {
        FailureHandlingAction::PreserveForRetry
    } else {
        FailureHandlingAction::ReportTerminalFailure
    }
}

/// I7: Publish a newly claimed lease into `active-lease.json` ONLY if the slot
/// is still empty under the external attempt lock; never overwrite another
/// runner's active lease.
fn publish_claimed_lease_if_slot_empty(
    state_root: &Path,
    lease_path: &Path,
    attempt_root: &Path,
    claimed: &AnchoredLease,
) -> Result<bool> {
    let _lock = acquire_external_attempt_lock_blocking(&attempt_execution_lock_path(state_root))?;
    if lease_path.exists() {
        return Ok(false);
    }
    let _ =
        load_or_init_runtime_budget(attempt_root, &claimed.lease, claimed.recovered_leased_at_ms)?;
    write_replace(lease_path, &claimed.lease)?;
    Ok(true)
}

enum ResumeLeaseOutcome {
    NoLease,
    Resumed(AnchoredLease),
    AlreadySelected {
        lease: TaskLease,
        attempt_root: PathBuf,
        outcome: DurableTerminalOutcome,
    },
}

async fn resume_existing_lease(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
    lease_path: &Path,
) -> Result<ResumeLeaseOutcome> {
    let mut persisted: TaskLease = match read_json(lease_path) {
        Ok(lease) => lease,
        Err(_) if !lease_path.exists() => return Ok(ResumeLeaseOutcome::NoLease),
        Err(err) => return Err(err),
    };
    match renew_lease_once(arguments, control, &persisted).await? {
        ResumeRenewal::Renewed {
            lease_expires_at_ms,
            anchored_at,
            server_now_ms,
            leased_at_ms,
        } => {
            {
                let _lock = acquire_external_attempt_lock_blocking(&attempt_execution_lock_path(
                    &arguments.state_root,
                ))?;
                if !active_lease_matches_exact(
                    lease_path,
                    &persisted.task_id,
                    persisted.attempt,
                    &persisted.lease_token,
                ) {
                    return Ok(ResumeLeaseOutcome::NoLease);
                }
                let meta_path = attempt_lease_renewal_path(
                    &arguments.state_root,
                    &persisted.task_id,
                    persisted.attempt,
                );
                if let Some(parent) = meta_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = write_replace(
                    &meta_path,
                    &LeaseRenewalMetadata {
                        task_id: persisted.task_id.clone(),
                        attempt: persisted.attempt,
                        lease_expires_at_ms,
                        server_now_ms: Some(server_now_ms),
                    },
                );
            }
            persisted.lease_expires_at_ms = lease_expires_at_ms;
            Ok(ResumeLeaseOutcome::Resumed(AnchoredLease {
                lease: persisted,
                anchored_at,
                server_now_ms,
                recovered_leased_at_ms: leased_at_ms,
            }))
        }
        ResumeRenewal::Rejected => {
            let attempt_root = arguments
                .state_root
                .join(format!("{}-{}", persisted.task_id, persisted.attempt));
            if let Some(outcome) = cleanup_or_recover_selected_outcome_on_renewal_reject(
                &arguments.state_root,
                lease_path,
                &attempt_root,
                &persisted,
            )? {
                return Ok(ResumeLeaseOutcome::AlreadySelected {
                    lease: persisted,
                    attempt_root,
                    outcome,
                });
            }
            Ok(ResumeLeaseOutcome::NoLease)
        }
    }
}

async fn acquire_or_resume_lease(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
    lease_path: &Path,
) -> Result<ResumeLeaseOutcome> {
    if lease_path.exists() {
        match resume_existing_lease(arguments, control, lease_path).await? {
            ResumeLeaseOutcome::NoLease => {}
            other => return Ok(other),
        }
    }
    // I7: Serialize empty-slot detection, control-plane claim(), and durable
    // active-lease.json publication under `.canary-claim.lock` (acquired on the
    // blocking pool so Tokio is never stalled) so a delayed claim can NEVER
    // overwrite another runner's active lease.
    let claim_lock_path = claim_slot_lock_path(&arguments.state_root);
    let claim_lock = tokio::task::spawn_blocking(move || {
        acquire_external_attempt_lock_blocking(&claim_lock_path)
    })
    .await
    .context("canary claim lock task cancelled")??;
    if lease_path.exists() {
        drop(claim_lock);
        return resume_existing_lease(arguments, control, lease_path).await;
    }
    let Some(claimed) = claim(arguments, control).await? else {
        drop(claim_lock);
        return Ok(ResumeLeaseOutcome::NoLease);
    };
    let attempt_root = arguments.state_root.join(format!(
        "{}-{}",
        claimed.lease.task_id, claimed.lease.attempt
    ));
    let published = publish_claimed_lease_if_slot_empty(
        &arguments.state_root,
        lease_path,
        &attempt_root,
        &claimed,
    )?;
    drop(claim_lock);
    if !published {
        return resume_existing_lease(arguments, control, lease_path).await;
    }
    Ok(ResumeLeaseOutcome::Resumed(claimed))
}

async fn maintain_lease(
    arguments: &RunBackupCanaryArguments,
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
        write_replace(&persist_path, &snapshot)
    });
    let mut next_renewal_at = initial_next_renewal_at;
    loop {
        tokio::time::sleep_until(next_renewal_at).await;
        match renew_lease_once(arguments, control, lease).await? {
            ResumeRenewal::Rejected => {
                bail!("control plane rejected backup canary lease renewal");
            }
            ResumeRenewal::Renewed {
                lease_expires_at_ms,
                anchored_at,
                server_now_ms,
                leased_at_ms: _,
            } => {
                let (_, next_window) = require_authoritative_canary_window(
                    anchored_at,
                    Some(server_now_ms),
                    lease_expires_at_ms,
                    lease.task.deadline_ms,
                    arguments.lease_duration_ms,
                )?;
                if !publish_monotonic_hard_stop_extension(&deadline_tx, next_window.hard_stop) {
                    bail!("backup canary lease monotonic hard stop already elapsed before renewal");
                }
                next_renewal_at = next_window.next_renewal_at;
                persister.enqueue(LeaseRenewalMetadata {
                    task_id: lease.task_id.clone(),
                    attempt: lease.attempt,
                    lease_expires_at_ms,
                    server_now_ms: Some(server_now_ms),
                });
            }
        }
    }
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Validates a persisted canary `result.json` against the complete
/// `carrack-backup-canary-result/v1` contract AND the frozen task spec so
/// parseable-but-corrupt files are quarantined instead of wedging startup replay
/// on repeated HTTP 400/422 rejections.
// R2-15: Mirror apps/control-worker/src/executor-auth.ts MAX_BODY_BYTES (64 KiB)
// against the complete serialized legacy canary result envelope so oversized
// corrupt result.json files are quarantined instead of looping on HTTP 401.
const MAX_LEGACY_CANARY_REQUEST_BYTES: usize = 64 * 1024;

#[expect(
    clippy::too_many_lines,
    reason = "mirrors the complete carrack-backup-canary-result/v1 schema and frozen plan checks in one validator"
)]
fn validate_canary_result_against_spec(report: &Value, spec: &Value) -> Result<()> {
    let obj = report
        .as_object()
        .context("canary report must be a JSON object")?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "content_objects"
                | "location_root_hex"
                | "logical_index_root_hex"
                | "physical_plan_root_hex"
                | "replica_plan_root_hex"
                | "verification"
        ) {
            bail!("canary report contains unexpected field {key}");
        }
    }
    for root_field in [
        "logical_index_root_hex",
        "replica_plan_root_hex",
        "physical_plan_root_hex",
        "location_root_hex",
    ] {
        let got = obj
            .get(root_field)
            .and_then(Value::as_str)
            .with_context(|| format!("canary report omitted {root_field}"))?;
        let expected = spec
            .get(root_field)
            .and_then(Value::as_str)
            .with_context(|| format!("frozen canary spec omitted {root_field}"))?;
        if !valid_sha256_hex(got) || got != expected {
            bail!("canary report {root_field} does not match frozen spec");
        }
    }
    let verification = obj
        .get("verification")
        .and_then(Value::as_object)
        .context("canary report omitted verification object")?;
    for key in verification.keys() {
        if !matches!(key.as_str(), "level" | "evidence_root_hex" | "verifier") {
            bail!("canary report verification contains unexpected field {key}");
        }
    }
    let expected_level = spec
        .get("verification_level")
        .and_then(Value::as_str)
        .context("frozen canary spec omitted verification_level")?;
    let level = verification
        .get("level")
        .and_then(Value::as_str)
        .context("canary verification omitted level")?;
    let evidence_root = verification
        .get("evidence_root_hex")
        .and_then(Value::as_str)
        .context("canary verification omitted evidence_root_hex")?;
    let verifier = verification
        .get("verifier")
        .and_then(Value::as_str)
        .context("canary verification omitted verifier")?;
    if !matches!(
        level,
        "provider_stat" | "deterministic_ranges" | "full_readback"
    ) || level != expected_level
        || !valid_sha256_hex(evidence_root)
        || !matches!(verifier, "hawk" | "control")
    {
        bail!("canary report verification metadata is invalid or mismatches spec");
    }

    let expected_objects = spec
        .get("expected_content_objects")
        .and_then(Value::as_u64)
        .context("frozen canary spec omitted expected_content_objects")?;
    let expected_bytes = spec
        .get("expected_bytes")
        .and_then(Value::as_u64)
        .context("frozen canary spec omitted expected_bytes")?;
    let content_objects = obj
        .get("content_objects")
        .and_then(Value::as_array)
        .context("canary report omitted content_objects array")?;
    if content_objects.is_empty()
        || u64::try_from(content_objects.len()).ok() != Some(expected_objects)
    {
        bail!("canary report content_objects count mismatches frozen spec");
    }
    let envelope_sample = json!({
        "attempt": u64::MAX,
        "lease_token": "f".repeat(128),
        "outcome": "succeeded",
        "failure_class": Value::Null,
        "report_schema": "carrack-backup-canary-result/v1",
        "report": report,
    });
    if !serde_json::to_vec(&envelope_sample)
        .is_ok_and(|bytes| bytes.len() <= MAX_LEGACY_CANARY_REQUEST_BYTES)
    {
        bail!("canary result envelope exceeds legacy executor-auth 64 KiB body limit");
    }
    let mut seen_remote_keys = std::collections::HashSet::with_capacity(content_objects.len());
    let mut total_bytes: u64 = 0;
    for item in content_objects {
        let entry = item
            .as_object()
            .context("canary content_object entry must be a JSON object")?;
        for key in entry.keys() {
            if !matches!(
                key.as_str(),
                "storage_kind"
                    | "content_object_digest_hex"
                    | "remote_key"
                    | "remote_object_id"
                    | "remote_upload_id"
                    | "object_bytes"
                    | "part_size_bytes"
                    | "parts_uploaded"
                    | "ordered_part_receipts_digest_hex"
            ) {
                bail!("canary content_object entry contains unexpected field {key}");
            }
        }
        let storage_kind = entry
            .get("storage_kind")
            .and_then(Value::as_str)
            .context("content_object omitted storage_kind")?;
        let digest = entry
            .get("content_object_digest_hex")
            .and_then(Value::as_str)
            .context("content_object omitted content_object_digest_hex")?;
        let remote_key = entry
            .get("remote_key")
            .and_then(Value::as_str)
            .context("content_object omitted remote_key")?;
        let remote_object_id = entry
            .get("remote_object_id")
            .and_then(Value::as_str)
            .context("content_object omitted remote_object_id")?;
        let remote_upload_id_ok = match entry.get("remote_upload_id") {
            Some(Value::Null) => true,
            Some(Value::String(s)) => (1..=256).contains(&s.len()),
            _ => false,
        };
        let object_bytes = entry
            .get("object_bytes")
            .and_then(Value::as_u64)
            .filter(|v| *v > 0)
            .context("content_object omitted positive object_bytes")?;
        let part_size_bytes = entry
            .get("part_size_bytes")
            .and_then(Value::as_u64)
            .filter(|v| *v > 0)
            .context("content_object omitted positive part_size_bytes")?;
        let parts_uploaded = entry
            .get("parts_uploaded")
            .and_then(Value::as_u64)
            .filter(|v| *v > 0)
            .context("content_object omitted positive parts_uploaded")?;
        let part_receipts_digest = entry
            .get("ordered_part_receipts_digest_hex")
            .and_then(Value::as_str)
            .context("content_object omitted ordered_part_receipts_digest_hex")?;
        if !matches!(storage_kind, "standalone" | "packed_segment")
            || !valid_sha256_hex(digest)
            || !(1..=512).contains(&remote_key.len())
            || !seen_remote_keys.insert(remote_key)
            || !(1..=256).contains(&remote_object_id.len())
            || !remote_upload_id_ok
            || !valid_sha256_hex(part_receipts_digest)
            || part_size_bytes == 0
            || parts_uploaded == 0
        {
            bail!("canary content_object entry failed schema validation or duplicated remote_key");
        }
        total_bytes = total_bytes
            .checked_add(object_bytes)
            .context("canary report total bytes overflow")?;
    }
    if total_bytes != expected_bytes {
        bail!("canary report total object_bytes mismatches frozen spec");
    }
    Ok(())
}

fn quarantine_invalid_result(result_path: &Path, reason: &str) {
    let quarantine_name = format!("result.corrupt-{}.json", uuid::Uuid::new_v4().simple());
    let quarantine_path = result_path.parent().map_or_else(
        || PathBuf::from(&quarantine_name),
        |p| p.join(&quarantine_name),
    );
    let moved = fs::rename(result_path, &quarantine_path).is_ok();
    if moved {
        sync_parent_dir(&quarantine_path);
    } else {
        let _ = fs::remove_file(result_path);
    }
    eprintln!(
        "{}",
        json!({
            "event":"backup_canary_invalid_result_quarantined",
            "path":result_path.display().to_string(),
            "quarantined_path": if moved { Some(quarantine_path.display().to_string()) } else { None },
            "reason":reason,
        })
    );
}

fn load_or_quarantine_invalid_result(
    result_path: &Path,
    spec: Option<&Value>,
) -> Result<Option<Value>> {
    if !result_path.exists() {
        return Ok(None);
    }
    let raw = fs::read(result_path)?;
    match serde_json::from_slice::<Value>(&raw) {
        Ok(value) => {
            if let Some(frozen_spec) = spec {
                match validate_canary_result_against_spec(&value, frozen_spec) {
                    Ok(()) => return Ok(Some(value)),
                    Err(err) => {
                        quarantine_invalid_result(result_path, &err.to_string());
                        return Ok(None);
                    }
                }
            }
            quarantine_invalid_result(
                result_path,
                "missing frozen spec for persisted canary result",
            );
            Ok(None)
        }
        Err(err) => {
            quarantine_invalid_result(result_path, &err.to_string());
            Ok(None)
        }
    }
}

async fn submit_persisted_terminal_failure(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
    lease_path: &Path,
    attempt_root: &Path,
    lease: &TaskLease,
    failure_class: &str,
) -> Result<()> {
    match report_outcome_disposition(
        arguments,
        control,
        lease,
        "failed",
        Some(failure_class),
        json!({}),
    )
    .await?
    {
        ReportDisposition::Accepted
        | ReportDisposition::TerminalRejected
        | ReportDisposition::InvalidResultRejected => {
            cleanup_attempt_state(&arguments.state_root, lease_path, attempt_root, lease);
            println!(
                "{}",
                json!({
                    "event":"backup_canary_transfer_failed",
                    "task_id":lease.task_id,
                    "attempt":lease.attempt,
                    "failure_class":failure_class
                })
            );
            Ok(())
        }
    }
}

async fn submit_persisted_runtime_timeout(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
    lease_path: &Path,
    attempt_root: &Path,
    lease: &TaskLease,
) -> Result<()> {
    submit_persisted_terminal_failure(
        arguments,
        control,
        lease_path,
        attempt_root,
        lease,
        "resource_budget_exceeded",
    )
    .await
}

async fn submit_durable_outcome(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
    lease_path: &Path,
    attempt_root: &Path,
    lease: &TaskLease,
    outcome: DurableTerminalOutcome,
    local_error: Option<anyhow::Error>,
) -> Result<bool> {
    let result_path = attempt_root.join("result.json");
    match outcome {
        DurableTerminalOutcome::Superseded => Ok(false),
        DurableTerminalOutcome::Succeeded(report_value) => {
            match report_outcome_disposition(
                arguments,
                control,
                lease,
                "succeeded",
                None,
                report_value,
            )
            .await?
            {
                ReportDisposition::Accepted => {
                    cleanup_attempt_state(&arguments.state_root, lease_path, attempt_root, lease);
                    println!(
                        "{}",
                        json!({"event":"backup_canary_task_succeeded","task_id":lease.task_id,"attempt":lease.attempt})
                    );
                    Ok(true)
                }
                ReportDisposition::TerminalRejected => {
                    cleanup_attempt_state(&arguments.state_root, lease_path, attempt_root, lease);
                    Ok(false)
                }
                ReportDisposition::InvalidResultRejected => {
                    quarantine_invalid_result(
                        &result_path,
                        "control plane rejected canary result with HTTP 400/422",
                    );
                    bail!("control plane rejected invalid backup canary result (400/422)")
                }
            }
        }
        DurableTerminalOutcome::TimedOut => {
            submit_persisted_runtime_timeout(arguments, control, lease_path, attempt_root, lease)
                .await?;
            match local_error {
                Some(err) => Err(err),
                None => Ok(true),
            }
        }
        DurableTerminalOutcome::Failed(class) => {
            submit_persisted_terminal_failure(
                arguments,
                control,
                lease_path,
                attempt_root,
                lease,
                &class,
            )
            .await?;
            match local_error {
                Some(err) => Err(err),
                None => Ok(true),
            }
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "keeps startup durable replay, lease resume, locked transfer, and single terminal outcome commit cohesive"
)]
async fn run_once(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
) -> Result<bool> {
    let lease_path = arguments.state_root.join("active-lease.json");
    let startup_snapshot = {
        let _lock = acquire_external_attempt_lock_blocking(&attempt_execution_lock_path(
            &arguments.state_root,
        ))?;
        if lease_path.exists() {
            let persisted: TaskLease = read_json(&lease_path)?;
            let attempt_root = arguments
                .state_root
                .join(format!("{}-{}", persisted.task_id, persisted.attempt));
            let result_path = attempt_root.join("result.json");
            let frozen_spec = persisted.task.spec.as_ref().map(|env| &env.spec);
            let outcome = load_durable_terminal_outcome_locked(
                &attempt_root,
                &result_path,
                &persisted,
                frozen_spec,
            )?;
            outcome.map(|o| (persisted, attempt_root, o))
        } else {
            None
        }
    };
    if let Some((persisted, attempt_root, outcome)) = startup_snapshot {
        return submit_durable_outcome(
            arguments,
            control,
            &lease_path,
            &attempt_root,
            &persisted,
            outcome,
            None,
        )
        .await;
    }

    let anchored = match acquire_or_resume_lease(arguments, control, &lease_path).await? {
        ResumeLeaseOutcome::NoLease => return Ok(false),
        ResumeLeaseOutcome::AlreadySelected {
            lease: persisted,
            attempt_root,
            outcome,
        } => {
            return submit_durable_outcome(
                arguments,
                control,
                &lease_path,
                &attempt_root,
                &persisted,
                outcome,
                None,
            )
            .await;
        }
        ResumeLeaseOutcome::Resumed(anchored) => anchored,
    };
    let lease = anchored.lease;
    validate_lease(&lease, anchored.server_now_ms)?;
    let attempt_root = arguments
        .state_root
        .join(format!("{}-{}", lease.task_id, lease.attempt));
    let result_path = attempt_root.join("result.json");
    let envelope = lease
        .task
        .spec
        .as_ref()
        .context("backup lease omitted spec")?;
    let mut budget = match initialize_locked_attempt_state(
        &arguments.state_root,
        &lease_path,
        &attempt_root,
        &result_path,
        &lease,
        envelope,
        anchored.recovered_leased_at_ms,
    )? {
        LockedAttemptInit::Superseded => return Ok(false),
        LockedAttemptInit::AlreadyCompleted(report) => {
            return submit_durable_outcome(
                arguments,
                control,
                &lease_path,
                &attempt_root,
                &lease,
                DurableTerminalOutcome::Succeeded(report),
                None,
            )
            .await;
        }
        LockedAttemptInit::AlreadyTimedOut => {
            return submit_durable_outcome(
                arguments,
                control,
                &lease_path,
                &attempt_root,
                &lease,
                DurableTerminalOutcome::TimedOut,
                Some(anyhow::anyhow!(
                    "backup canary runtime_limit_ms or deadline already elapsed"
                )),
            )
            .await;
        }
        LockedAttemptInit::AlreadyFailed(class) => {
            return submit_durable_outcome(
                arguments,
                control,
                &lease_path,
                &attempt_root,
                &lease,
                DurableTerminalOutcome::Failed(class),
                None,
            )
            .await;
        }
        LockedAttemptInit::Ready { budget } => budget,
    };

    let (authoritative_now_ms, initial_window) = require_authoritative_canary_window(
        anchored.anchored_at,
        Some(anchored.server_now_ms),
        lease.lease_expires_at_ms,
        lease.task.deadline_ms,
        arguments.lease_duration_ms,
    )?;
    let remaining_runtime_ms = budget
        .runtime_deadline_ms
        .saturating_sub(authoritative_now_ms);
    if budget.timed_out || remaining_runtime_ms == 0 {
        let durable = select_or_commit_terminal_outcome_with_lock(
            &arguments.state_root,
            &lease_path,
            &attempt_root,
            &result_path,
            &lease,
            &envelope.spec,
            &mut budget,
            None,
            CandidateTerminalOutcome::TimedOut,
        )?;
        return submit_durable_outcome(
            arguments,
            control,
            &lease_path,
            &attempt_root,
            &lease,
            durable,
            Some(anyhow::anyhow!(
                "backup canary runtime_limit_ms or deadline already elapsed"
            )),
        )
        .await;
    }
    let runtime_hard_stop = anchored.anchored_at + Duration::from_millis(remaining_runtime_ms);
    let now_instant = tokio::time::Instant::now();
    if now_instant >= runtime_hard_stop {
        let durable = select_or_commit_terminal_outcome_with_lock(
            &arguments.state_root,
            &lease_path,
            &attempt_root,
            &result_path,
            &lease,
            &envelope.spec,
            &mut budget,
            None,
            CandidateTerminalOutcome::TimedOut,
        )?;
        return submit_durable_outcome(
            arguments,
            control,
            &lease_path,
            &attempt_root,
            &lease,
            durable,
            Some(anyhow::anyhow!(
                "backup canary runtime monotonic hard stop elapsed before transfer"
            )),
        )
        .await;
    }
    if now_instant >= initial_window.hard_stop {
        bail!("backup canary lease monotonic hard stop elapsed before transfer");
    }

    let checkpoint_path = attempt_root.join("progress.json");
    let (durable_outcome, local_error) = match arguments.transfer_mode.as_str() {
        "mock" => {
            let report = build_mock_report(&envelope.spec, &envelope.spec_sha256_hex)?;
            println!(
                "{}",
                json!({
                    "event":"backup_canary_transfer",
                    "task_id":lease.task_id,
                    "attempt":lease.attempt,
                    "mode":arguments.transfer_mode,
                    "content_objects":report.get("content_objects").and_then(Value::as_array).map_or(0, Vec::len)
                })
            );
            let durable = select_or_commit_terminal_outcome_with_lock(
                &arguments.state_root,
                &lease_path,
                &attempt_root,
                &result_path,
                &lease,
                &envelope.spec,
                &mut budget,
                None,
                CandidateTerminalOutcome::Succeeded(report),
            )?;
            (durable, None)
        }
        "cloud-drive-real" => {
            let config = arguments
                .cloud_drive_config
                .as_deref()
                .context("missing cloud-drive transfer config")?;
            let drivers = production_driver_registry(config)?;
            let (deadline_tx, deadline_rx) = tokio::sync::watch::channel(initial_window.hard_stop);
            let transfer_deadlines = CanaryTransferDeadlines {
                lease_hard_stop_rx: deadline_rx.clone(),
                runtime_hard_stop,
            };
            let external_lock_path = attempt_execution_lock_path(&arguments.state_root);
            // J6: Hold execution-lock ownership OUTSIDE the cancellable transfer
            // future so dropping `work` on runtime timeout never releases
            // `.canary-attempt.lock` before timeout selection commits.
            let lock_holder = AttemptLockHolder::new();
            let attempt_guard = AttemptExecutionGuard {
                lock_path: &external_lock_path,
                attempt_root: &attempt_root,
                lease_path: &lease_path,
                expected_task_id: &lease.task_id,
                expected_attempt: lease.attempt,
                expected_lease_token: &lease.lease_token,
                result_path: &result_path,
                lock_holder: Some(&lock_holder),
            };
            let work = async {
                let mut outcome = run_cloud_drive_transfer_resumable_holding_lock(
                    &envelope.spec,
                    &envelope.spec_sha256_hex,
                    &drivers,
                    Some(&checkpoint_path),
                    Some(attempt_guard),
                    Some(transfer_deadlines),
                    Some(lease.task.network_bytes_limit),
                )
                .await;
                outcome.result = outcome.result.context("cloud-drive real transfer failed");
                outcome
            };
            let renewal = maintain_lease(
                arguments,
                control,
                &lease,
                initial_window.next_renewal_at,
                deadline_tx,
            );
            match race_transfer_with_lease_guard(work, renewal, deadline_rx, runtime_hard_stop)
                .await
            {
                GuardedTransferOutcome::Completed(report, held_lock) => {
                    let held_lock = lock_holder.drain_and_take().await.or(held_lock);
                    println!(
                        "{}",
                        json!({
                            "event":"backup_canary_transfer",
                            "task_id":lease.task_id,
                            "attempt":lease.attempt,
                            "mode":arguments.transfer_mode,
                            "content_objects":report.get("content_objects").and_then(Value::as_array).map_or(0, Vec::len)
                        })
                    );
                    // I6 & J6: Commit result.json STILL HOLDING `held_lock` with zero gap!
                    let durable = select_or_commit_terminal_outcome_with_lock(
                        &arguments.state_root,
                        &lease_path,
                        &attempt_root,
                        &result_path,
                        &lease,
                        &envelope.spec,
                        &mut budget,
                        held_lock,
                        CandidateTerminalOutcome::Succeeded(report),
                    )?;
                    (durable, None)
                }
                GuardedTransferOutcome::LeaseInterrupted(error) => {
                    let held_lock = lock_holder.drain_and_take().await;
                    drop(held_lock);
                    return Err(error);
                }
                GuardedTransferOutcome::RuntimeLimitExceeded(error, held_lock) => {
                    // J6: Drain any in-flight blocking checkpoint job while
                    // `lock_holder` STILL holds the OS exclusive lock, then
                    // commit the timeout marker with ZERO lock release gap!
                    let held_lock = lock_holder.drain_and_take().await.or(held_lock);
                    let durable = select_or_commit_terminal_outcome_with_lock(
                        &arguments.state_root,
                        &lease_path,
                        &attempt_root,
                        &result_path,
                        &lease,
                        &envelope.spec,
                        &mut budget,
                        held_lock,
                        CandidateTerminalOutcome::TimedOut,
                    )?;
                    (durable, Some(error))
                }
                GuardedTransferOutcome::TransferFailed(error, held_lock) => {
                    let held_lock = lock_holder.drain_and_take().await.or(held_lock);
                    if let Some(coord) = error.downcast_ref::<AttemptCoordinationError>() {
                        match coord {
                            AttemptCoordinationError::AttemptSuperseded => {
                                drop(held_lock);
                                return Ok(false);
                            }
                            AttemptCoordinationError::AlreadyCompleted(_)
                            | AttemptCoordinationError::AlreadyTimedOut
                            | AttemptCoordinationError::AlreadyFailed(_) => {
                                let durable = select_or_commit_terminal_outcome_with_lock(
                                    &arguments.state_root,
                                    &lease_path,
                                    &attempt_root,
                                    &result_path,
                                    &lease,
                                    &envelope.spec,
                                    &mut budget,
                                    held_lock,
                                    CandidateTerminalOutcome::ReadOnly,
                                )?;
                                (durable, None)
                            }
                        }
                    } else {
                        match classify_transfer_failure_action(
                            &error,
                            budget.timed_out,
                            runtime_hard_stop,
                        ) {
                            FailureHandlingAction::PreserveForRetry => {
                                drop(held_lock);
                                let class = classify_transfer_error(&error);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "event":"backup_canary_transfer_retry_deferred",
                                        "task_id":lease.task_id,
                                        "attempt":lease.attempt,
                                        "failure_class":class,
                                        "error":bounded(&error),
                                    })
                                );
                                return Err(error);
                            }
                            FailureHandlingAction::ReportRuntimeExceeded => {
                                let durable = select_or_commit_terminal_outcome_with_lock(
                                    &arguments.state_root,
                                    &lease_path,
                                    &attempt_root,
                                    &result_path,
                                    &lease,
                                    &envelope.spec,
                                    &mut budget,
                                    held_lock,
                                    CandidateTerminalOutcome::TimedOut,
                                )?;
                                (durable, Some(error))
                            }
                            FailureHandlingAction::ReportTerminalFailure => {
                                let class = classify_transfer_error(&error);
                                let durable = select_or_commit_terminal_outcome_with_lock(
                                    &arguments.state_root,
                                    &lease_path,
                                    &attempt_root,
                                    &result_path,
                                    &lease,
                                    &envelope.spec,
                                    &mut budget,
                                    held_lock,
                                    CandidateTerminalOutcome::Failed(class),
                                )?;
                                (durable, Some(error))
                            }
                        }
                    }
                }
            }
        }
        other => bail!("unknown transfer mode: {other}"),
    };

    submit_durable_outcome(
        arguments,
        control,
        &lease_path,
        &attempt_root,
        &lease,
        durable_outcome,
        local_error,
    )
    .await
}

async fn claim(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
) -> Result<Option<AnchoredLease>> {
    let path = format!("/api/v1/executors/{}/tasks:claim", arguments.executor_id);
    let request_started_at = tokio::time::Instant::now();
    let response = control
        .send(
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&json!({"lease_duration_ms":arguments.lease_duration_ms}))?,
        )
        .await?;
    let status = response.status();
    let header_server_now_ms = parse_server_time_header(response.headers());
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!("control plane rejected backup canary claim with HTTP {status}")
    }
    if bytes.len() > MAX_RESPONSE_BYTES {
        bail!("backup canary claim response is too large")
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    if value.get("disposition").and_then(Value::as_str) == Some("no_work") {
        return Ok(None);
    }
    let mut lease: TaskLease = serde_json::from_value(value)?;
    let server_now_ms = lease
        .server_now_ms
        .or(header_server_now_ms)
        .context("backup canary claim response omitted authoritative server_now_ms")?;
    lease.server_now_ms = Some(server_now_ms);
    Ok(Some(AnchoredLease {
        lease,
        anchored_at: request_started_at,
        server_now_ms,
        recovered_leased_at_ms: Some(server_now_ms),
    }))
}

/// Deterministic local mock of the provider transfer. Object digests, keys,
/// and evidence are derived only from the frozen spec digest and index, so
/// the same plan always produces the same report and the totals match the
/// frozen expectations byte for byte.
fn build_mock_report(spec: &Value, spec_digest: &str) -> Result<Value> {
    let expected_objects = spec
        .get("expected_content_objects")
        .and_then(Value::as_u64)
        .context("backup spec omitted expected_content_objects")?;
    let expected_bytes = spec
        .get("expected_bytes")
        .and_then(Value::as_u64)
        .context("backup spec omitted expected_bytes")?;
    let destination = spec
        .get("backup_destination_id")
        .and_then(Value::as_str)
        .context("backup spec omitted backup_destination_id")?;
    let verification_level = spec
        .get("verification_level")
        .and_then(Value::as_str)
        .context("backup spec omitted verification_level")?;
    if expected_objects == 0
        || expected_objects > MAXIMUM_CANARY_OBJECTS
        || expected_bytes < expected_objects
        || expected_bytes > MAXIMUM_CANARY_BYTES
    {
        bail!("backup canary requires at least one byte per expected object");
    }
    let base = expected_bytes / expected_objects;
    let remainder = expected_bytes % expected_objects;
    let capacity =
        usize::try_from(expected_objects).context("expected content objects overflow usize")?;
    let mut objects = Vec::with_capacity(capacity);
    for index in 0..expected_objects {
        let bytes = if index == expected_objects - 1 {
            base + remainder
        } else {
            base
        };
        if bytes > MAXIMUM_CANARY_OBJECT_BYTES {
            bail!("backup canary object exceeds the hard memory bound");
        }
        let digest = hex::encode(Sha256::digest(format!("{spec_digest}:{index}")));
        objects.push(json!({
            "content_object_digest_hex": digest,
            "object_bytes": bytes,
            "ordered_part_receipts_digest_hex": hex::encode(Sha256::digest(format!("{spec_digest}:{index}:parts"))),
            "part_size_bytes": MOCK_PART_SIZE_BYTES,
            "parts_uploaded": 1,
            "remote_key": format!("Carrack/destinations/{destination}/objects/standalone/{digest}"),
            "remote_object_id": format!("mock-file-{index}"),
            "remote_upload_id": null,
            "storage_kind": "standalone",
        }));
    }
    Ok(json!({
        "content_objects": objects,
        "location_root_hex": spec.get("location_root_hex").and_then(Value::as_str).context("backup spec omitted location_root_hex")?,
        "logical_index_root_hex": spec.get("logical_index_root_hex").and_then(Value::as_str).context("backup spec omitted logical_index_root_hex")?,
        "physical_plan_root_hex": spec.get("physical_plan_root_hex").and_then(Value::as_str).context("backup spec omitted physical_plan_root_hex")?,
        "replica_plan_root_hex": spec.get("replica_plan_root_hex").and_then(Value::as_str).context("backup spec omitted replica_plan_root_hex")?,
        "verification": {
            "evidence_root_hex": hex::encode(Sha256::digest(format!("{spec_digest}:verify"))),
            "level": verification_level,
            "verifier": "hawk",
        },
    }))
}

/// Reports one canary outcome through the canary-only observation endpoint.
async fn report_outcome_disposition(
    arguments: &RunBackupCanaryArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    outcome: &str,
    failure_class: Option<&str>,
    report: Value,
) -> Result<ReportDisposition> {
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:backup-canary-result",
        arguments.executor_id, lease.task_id
    );
    let body = json!({
        "attempt": lease.attempt,
        "lease_token": lease.lease_token,
        "outcome": outcome,
        "failure_class": failure_class,
        "report_schema": REPORT_SCHEMA,
        "report": report,
    });
    let response = control
        .send(
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&body)?,
        )
        .await?;
    let status = response.status();
    if status.is_success() {
        return Ok(ReportDisposition::Accepted);
    }
    if matches!(status, StatusCode::CONFLICT | StatusCode::NOT_FOUND) {
        return Ok(ReportDisposition::TerminalRejected);
    }
    if matches!(
        status,
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
    ) {
        return Ok(ReportDisposition::InvalidResultRejected);
    }
    bail!("control plane rejected backup canary result with HTTP {status}")
}

fn validate_lease(lease: &TaskLease, now: u64) -> Result<()> {
    let envelope = lease
        .task
        .spec
        .as_ref()
        .context("backup lease omitted spec")?;
    let spec_bytes = serde_json::to_vec(&envelope.spec)?;
    let backup_set_id = envelope.spec.get("backup_set_id").and_then(Value::as_str);
    let destination = envelope
        .spec
        .get("backup_destination_id")
        .and_then(Value::as_str);
    let membership_root = envelope
        .spec
        .get("artifact_membership_root_hex")
        .and_then(Value::as_str);
    let expected_objects = envelope
        .spec
        .get("expected_content_objects")
        .and_then(Value::as_u64);
    let expected_bytes = envelope.spec.get("expected_bytes").and_then(Value::as_u64);
    let expectations_are_nonempty = matches!(
        (expected_objects, expected_bytes),
        (Some(objects), Some(bytes))
            if objects > 0
                && objects <= MAXIMUM_CANARY_OBJECTS
                && bytes >= objects
                && bytes <= MAXIMUM_CANARY_BYTES
                && bytes / objects + bytes % objects <= MAXIMUM_CANARY_OBJECT_BYTES
    );
    if lease.task.task_kind != CANARY_TASK_KIND
        || lease.task.task_schema != 1
        || envelope.spec_kind != CANARY_TASK_KIND
        || envelope.spec_schema != 1
        || hex::encode(Sha256::digest(&spec_bytes)) != envelope.spec_sha256_hex
        || lease.lease_expires_at_ms <= now
        || lease.task.member_set_root_hex != membership_root.unwrap_or_default()
        || backup_set_id.is_none()
        || destination.is_none()
        || !expectations_are_nonempty
    {
        bail!("backup canary lease is invalid");
    }
    Ok(())
}

fn write_replace(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    write_replace_bytes(path, &bytes)
}

fn create_dir_all_durable(dir: &Path) -> Result<()> {
    let existed = dir.is_dir();
    fs::create_dir_all(dir)?;
    if !existed {
        let handle = fs::File::open(dir)
            .with_context(|| format!("failed to open created directory {}", dir.display()))?;
        handle
            .sync_all()
            .with_context(|| format!("failed to sync created directory {}", dir.display()))?;
        sync_parent_dir_strict(dir)
            .with_context(|| format!("failed to sync parent directory for {}", dir.display()))?;
    }
    Ok(())
}

fn write_replace_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = path.with_extension("tmp");
    let write_res = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        sync_parent_dir_strict(path)
            .with_context(|| format!("failed to sync parent directory for {}", path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_res
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_JSON: &str = r#"{"adapter_version":"aliyun-open/v1","artifact_membership_root_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","backup_destination_id":"aliyun-primary","backup_set_id":"set-0001","destination_generation":"canary-v1","expected_bytes":10000,"expected_content_objects":3,"location_root_hex":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","logical_index_root_hex":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","physical_plan_root_hex":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","replica_plan_root_hex":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","verification_level":"full_readback"}"#;

    fn lease() -> TaskLease {
        let spec: Value = serde_json::from_str(SPEC_JSON).expect("parse spec");
        let spec_sha256_hex = hex::encode(Sha256::digest(SPEC_JSON.as_bytes()));
        TaskLease {
            task_id: "task_backup".to_owned(),
            attempt: 1,
            lease_token: "secret".to_owned(),
            lease_expires_at_ms: 2_000,
            server_now_ms: None,
            task: LeasedTask {
                task_kind: CANARY_TASK_KIND.to_owned(),
                task_schema: 1,
                source: "set-0001".to_owned(),
                dataset: "aliyun-primary".to_owned(),
                source_region: "canary-v1".to_owned(),
                observation_id: "plan".to_owned(),
                member_set_root_hex:
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                member_count: 0,
                source_bytes: 10_000,
                destination_bytes_limit: 10_000,
                network_bytes_limit: 10_000,
                runtime_limit_ms: 3_600_000,
                deadline_ms: 3_000,
                members: Vec::new(),
                spec: Some(SpecEnvelope {
                    spec_kind: CANARY_TASK_KIND.to_owned(),
                    spec_schema: 1,
                    spec,
                    spec_sha256_hex,
                }),
            },
        }
    }

    #[test]
    fn backup_lease_accepts_only_the_frozen_plan_identity() {
        let lease = lease();
        validate_lease(&lease, 1_000).expect("valid lease");

        let mut wrong_kind = lease.clone();
        wrong_kind.task.task_kind = "catalog.scan".to_owned();
        assert!(validate_lease(&wrong_kind, 1_000).is_err());

        let mut wrong_root = lease.clone();
        wrong_root.task.member_set_root_hex = "bb".repeat(32);
        assert!(validate_lease(&wrong_root, 1_000).is_err());

        let mut missing_spec = lease.clone();
        missing_spec.task.spec = None;
        assert!(validate_lease(&missing_spec, 1_000).is_err());

        let mut expired = lease;
        expired.lease_expires_at_ms = 500;
        assert!(validate_lease(&expired, 1_000).is_err());
    }

    #[test]
    fn mock_report_is_deterministic_and_matches_frozen_totals() {
        let lease = lease();
        let envelope = lease.task.spec.expect("spec");
        let first = build_mock_report(&envelope.spec, &envelope.spec_sha256_hex).expect("report");
        let second = build_mock_report(&envelope.spec, &envelope.spec_sha256_hex).expect("report");
        assert_eq!(first, second, "mock report must be deterministic");

        let objects = first
            .get("content_objects")
            .and_then(Value::as_array)
            .expect("objects");
        assert_eq!(objects.len(), 3);
        let bytes: u64 = objects
            .iter()
            .map(|object| {
                object
                    .get("object_bytes")
                    .and_then(Value::as_u64)
                    .expect("bytes")
            })
            .sum();
        assert_eq!(bytes, 10_000);
        assert_eq!(
            first.get("logical_index_root_hex").and_then(Value::as_str),
            Some("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
        );
        assert_eq!(
            first
                .get("verification")
                .and_then(|v| v.get("level"))
                .and_then(Value::as_str),
            Some("full_readback")
        );
        assert_eq!(
            first
                .get("verification")
                .and_then(|v| v.get("verifier"))
                .and_then(Value::as_str),
            Some("hawk")
        );
    }

    #[test]
    fn mock_report_absorbs_the_remainder_in_the_last_object() {
        let mut spec: Value = serde_json::from_str(SPEC_JSON).expect("parse spec");
        spec["expected_bytes"] = json!(10_001);
        let envelope_digest = hex::encode(Sha256::digest(spec.to_string().as_bytes()));
        let report = build_mock_report(&spec, &envelope_digest).expect("report");
        let objects = report
            .get("content_objects")
            .and_then(Value::as_array)
            .expect("objects");
        let first_bytes = objects[0]
            .get("object_bytes")
            .and_then(Value::as_u64)
            .expect("bytes");
        let last_bytes = objects[2]
            .get("object_bytes")
            .and_then(Value::as_u64)
            .expect("bytes");
        assert_eq!(first_bytes, 3_333);
        assert_eq!(last_bytes, 3_335);
    }

    #[test]
    fn mock_report_rejects_zero_length_objects() {
        let mut spec: Value = serde_json::from_str(SPEC_JSON).expect("parse spec");
        spec["expected_bytes"] = json!(2);
        let envelope_digest = hex::encode(Sha256::digest(spec.to_string().as_bytes()));

        assert!(build_mock_report(&spec, &envelope_digest).is_err());
    }

    #[test]
    fn spec_handoff_preserves_the_exact_digested_bytes() {
        let spec: Value = serde_json::from_str(SPEC_JSON).expect("parse spec");
        let bytes = serde_json::to_vec(&spec).expect("serialize spec");
        // serde_json re-serializes with lexicographic keys, so the digested
        // bytes equal the original control-plane JSON.
        assert_eq!(bytes, SPEC_JSON.as_bytes());
        let digest = hex::encode(Sha256::digest(&bytes));
        assert_eq!(digest, lease().task.spec.expect("spec").spec_sha256_hex);
    }

    #[test]
    fn legacy_canary_rejects_v2_replay_state_file_before_claiming_work() {
        let args = RunBackupCanaryArguments {
            control_endpoint: Url::parse("https://control.example").expect("url"),
            executor_id: "hawk".to_owned(),
            executor_generation: 1,
            private_key_file: PathBuf::from("/tmp/key"),
            state_root: PathBuf::from("/tmp/state"),
            lease_duration_ms: 60_000,
            poll_seconds: 30,
            once: true,
            transfer_mode: "mock".to_owned(),
            cloud_drive_config: None,
            replay_state_file: Some(PathBuf::from("/tmp/replay-v2.json")),
        };
        let err = validate_arguments(&args)
            .expect_err("V2 replay mode must be rejected for legacy canary");
        assert!(err.to_string().contains("legacy V1 canary routes"));
    }

    #[test]
    fn canary_lease_window_requires_authoritative_server_time() {
        let err = require_authoritative_canary_window(
            tokio::time::Instant::now(),
            None,
            2_000_000,
            3_000_000,
            60_000,
        )
        .expect_err("missing server_now_ms must fail closed");
        assert!(err.to_string().contains("authoritative server_now_ms"));
    }

    #[test]
    fn torn_and_parseably_corrupt_canary_results_are_quarantined_while_valid_result_loads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec: Value = serde_json::from_str(SPEC_JSON).expect("spec");
        let result_path = dir.path().join("result.json");

        // 1) Truncated unparseable JSON is quarantined.
        fs::write(&result_path, br#"{"content_objects":["#).expect("write truncated json");
        assert!(
            load_or_quarantine_invalid_result(&result_path, Some(&spec))
                .expect("torn cleanup")
                .is_none()
        );
        assert!(
            !result_path.exists(),
            "torn result.json must be quarantined so it cannot brick future claims"
        );

        // 2) R5-M8: Parseable JSON missing plan roots or with malformed objects is quarantined!
        let corrupt_parseable = json!({
            "content_objects": [{"bad": true}],
            "verification": {"evidence_root_hex": "not-a-sha256"}
        });
        write_replace_bytes(
            &result_path,
            &serde_json::to_vec(&corrupt_parseable).expect("json"),
        )
        .expect("write corrupt");
        assert!(
            load_or_quarantine_invalid_result(&result_path, Some(&spec))
                .expect("corrupt quarantine")
                .is_none(),
            "parseable-but-corrupt result.json must be quarantined instead of wedging startup replay"
        );
        assert!(!result_path.exists());
        let quarantined_count = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("result.corrupt-")
            })
            .count();
        assert_eq!(quarantined_count, 2);

        // 3) Complete valid report matching the frozen spec loads cleanly!
        let valid = build_mock_report(&spec, &hex::encode(Sha256::digest(SPEC_JSON.as_bytes())))
            .expect("mock report");
        write_replace_bytes(&result_path, &serde_json::to_vec(&valid).expect("json"))
            .expect("atomic write");
        assert_eq!(
            load_or_quarantine_invalid_result(&result_path, Some(&spec)).expect("load valid"),
            Some(valid.clone())
        );

        // F20: Duplicate remote_key with valid roots/counts/bytes MUST be rejected and quarantined.
        let mut dup_spec = spec.clone();
        dup_spec["expected_content_objects"] = json!(2);
        dup_spec["expected_bytes"] = json!(20_000);
        let mut dup_report = valid;
        let first_item = dup_report["content_objects"][0].clone();
        dup_report["content_objects"] = json!([first_item.clone(), first_item]);
        write_replace_bytes(
            &result_path,
            &serde_json::to_vec(&dup_report).expect("json"),
        )
        .expect("atomic write");
        assert!(
            load_or_quarantine_invalid_result(&result_path, Some(&dup_spec))
                .expect("quarantine duplicate remote_key")
                .is_none(),
            "duplicate remote_key must be quarantined locally"
        );
        assert!(!result_path.exists());
    }

    #[test]
    fn canary_result_validation_rejects_unknown_nested_fields_and_oversized_envelopes() {
        let spec: Value = serde_json::from_str(SPEC_JSON).expect("spec json");
        // R2-15: Unknown nested field in verification or content_objects MUST be quarantined.
        let valid_again =
            build_mock_report(&spec, &hex::encode(Sha256::digest(SPEC_JSON.as_bytes())))
                .expect("mock report");
        let mut unknown_ver = valid_again.clone();
        unknown_ver["verification"]["extra_nested"] = json!("nope");
        assert!(validate_canary_result_against_spec(&unknown_ver, &spec).is_err());
        let mut unknown_obj = valid_again;
        unknown_obj["content_objects"][0]["extra_item_field"] = json!("nope");
        assert!(validate_canary_result_against_spec(&unknown_obj, &spec).is_err());

        // R2-15: Report whose serialized legacy request envelope exceeds 64 KiB MUST be rejected.
        let mut big_spec = spec.clone();
        big_spec["expected_content_objects"] = json!(200);
        big_spec["expected_bytes"] = json!(200_000);
        let big_items: Vec<Value> = (0..200_u64)
            .map(|idx| {
                json!({
                    "storage_kind": "standalone",
                    "content_object_digest_hex": "a".repeat(64),
                    "remote_key": format!("Carrack/destinations/aliyun-primary/objects/standalone/{idx:04}-{}", "k".repeat(250)),
                    "remote_object_id": format!("obj-{idx:04}"),
                    "remote_upload_id": Value::Null,
                    "object_bytes": 1000,
                    "part_size_bytes": 1000,
                    "parts_uploaded": 1,
                    "ordered_part_receipts_digest_hex": "b".repeat(64),
                })
            })
            .collect();
        let big_report = json!({
            "logical_index_root_hex": spec["logical_index_root_hex"],
            "replica_plan_root_hex": spec["replica_plan_root_hex"],
            "physical_plan_root_hex": spec["physical_plan_root_hex"],
            "location_root_hex": spec["location_root_hex"],
            "verification": {
                "level": "full_readback",
                "evidence_root_hex": "c".repeat(64),
                "verifier": "hawk",
            },
            "content_objects": big_items,
        });
        assert!(
            validate_canary_result_against_spec(&big_report, &big_spec).is_err(),
            "R2-15: canary envelope exceeding 64 KiB executor-auth limit must be rejected"
        );
    }

    #[test]
    fn damaged_or_missing_spec_restores_independently_without_erasing_progress_ledger() {
        let dir = tempfile::tempdir().expect("tempdir");
        let attempt_root = dir.path().join("attempt-1");
        fs::create_dir_all(&attempt_root).expect("mkdir");
        let spec_digest = hex::encode(Sha256::digest(SPEC_JSON.as_bytes()));
        let progress_path = attempt_root.join("progress.json");
        let progress_payload = json!({
            "spec_digest_hex": spec_digest,
            "revision": 4,
            "network_bytes_spent": 7500,
            "completed_objects": {}
        });
        fs::write(
            &progress_path,
            serde_json::to_vec(&progress_payload).expect("json"),
        )
        .expect("write progress");
        let spec_path = attempt_root.join("spec.json");
        fs::write(&spec_path, b"{damaged spec").expect("write damaged spec");
        let budget = AttemptRuntimeBudget {
            task_id: "tsk-1".to_owned(),
            attempt: 1,
            started_server_now_ms: 1000,
            runtime_deadline_ms: 61_000,
            timed_out: false,
        };

        prepare_attempt_spec_preserving_ledger(
            &attempt_root,
            SPEC_JSON.as_bytes(),
            &spec_digest,
            &budget,
        )
        .expect("R3-4: restoring damaged spec.json must succeed while preserving progress.json");
        assert_eq!(
            fs::read(&spec_path).expect("read spec"),
            SPEC_JSON.as_bytes()
        );
        let preserved: Value =
            serde_json::from_slice(&fs::read(&progress_path).expect("read progress"))
                .expect("valid progress");
        assert_eq!(
            preserved["network_bytes_spent"].as_u64(),
            Some(7500),
            "R3-4: durable byte charges in progress.json must survive spec.json repair"
        );

        fs::write(&progress_path, b"{corrupt progress").expect("corrupt progress");
        assert!(
            prepare_attempt_spec_preserving_ledger(
                &attempt_root,
                SPEC_JSON.as_bytes(),
                &spec_digest,
                &budget,
            )
            .is_err(),
            "corrupt progress.json must fail closed"
        );
        assert!(
            progress_path.exists(),
            "corrupt progress.json must not be silently deleted"
        );
    }

    #[test]
    fn canary_runtime_budget_persists_across_resumes_and_pins_timeout_disposition() {
        let dir = tempfile::tempdir().expect("tempdir");
        let attempt_root = dir.path().join("attempt-1");
        let mut lease = lease();
        lease.server_now_ms = Some(10_000);
        lease.task.runtime_limit_ms = 60_000;
        lease.task.deadline_ms = 500_000;

        // First claim freezes runtime_deadline_ms at 10_000 + 60_000 = 70_000.
        let initial = load_or_init_runtime_budget(&attempt_root, &lease, Some(10_000)).unwrap();
        assert_eq!(initial.runtime_deadline_ms, 70_000);
        assert!(!initial.timed_out);

        // Resume 45s later MUST NOT reset runtime_deadline_ms.
        let resumed = load_or_init_runtime_budget(&attempt_root, &lease, Some(55_000)).unwrap();
        assert_eq!(resumed.runtime_deadline_ms, 70_000);
        assert_eq!(resumed.runtime_deadline_ms.saturating_sub(55_000), 15_000);

        // Persisting timeout disposition survives restarts so startup replays only failure.
        let mut timed = resumed;
        persist_runtime_budget_timed_out(&attempt_root, &mut timed).unwrap();
        let reloaded = load_or_init_runtime_budget(&attempt_root, &lease, Some(60_000)).unwrap();
        assert!(reloaded.timed_out);

        // F18: Pre-upgrade legacy lease lacking server_now_ms AND runtime-budget.json
        // MUST recover original leased_at_ms from control-plane renewal or fail closed.
        let legacy_dir = dir.path().join("legacy-attempt");
        let mut legacy_lease = self::lease();
        legacy_lease.server_now_ms = None;
        legacy_lease.task.runtime_limit_ms = 60_000;
        legacy_lease.task.deadline_ms = 500_000;
        assert!(
            load_or_init_runtime_budget(&legacy_dir, &legacy_lease, None).is_err(),
            "legacy lease without original start authority must fail closed"
        );
        let recovered = load_or_init_runtime_budget(&legacy_dir, &legacy_lease, Some(12_000))
            .expect("control-plane leased_at_ms recovers original budget");
        assert_eq!(recovered.started_server_now_ms, 12_000);
        assert_eq!(recovered.runtime_deadline_ms, 72_000);
    }

    #[test]
    fn transient_provider_failure_preserves_attempt_while_rejected_failure_reports_terminal() {
        use carrack_cloud_drive::{AdapterError, FailureClass};

        let future_stop = tokio::time::Instant::now() + Duration::from_mins(1);
        let transient_err =
            anyhow::Error::new(AdapterError::Rejected(FailureClass::ProviderUnavailable))
                .context("cloud-drive real transfer failed");
        assert_eq!(
            classify_transfer_failure_action(&transient_err, false, future_stop),
            FailureHandlingAction::PreserveForRetry,
            "ProviderUnavailable with remaining budget must preserve lease and progress.json"
        );
        // Once runtime budget expires, even a transient error maps to runtime exceeded.
        let elapsed_stop = tokio::time::Instant::now();
        assert_eq!(
            classify_transfer_failure_action(&transient_err, false, elapsed_stop),
            FailureHandlingAction::ReportRuntimeExceeded
        );
        // Deterministic rejected errors still report terminal failure immediately.
        let rejected_err =
            anyhow::Error::new(AdapterError::Rejected(FailureClass::LocalSourceChanged))
                .context("cloud-drive real transfer failed");
        assert_eq!(
            classify_transfer_failure_action(&rejected_err, false, future_stop),
            FailureHandlingAction::ReportTerminalFailure
        );
    }

    #[tokio::test]
    async fn monotonic_hard_stop_interrupts_stalled_canary_transfer_without_reporting_failure() {
        let now = tokio::time::Instant::now();
        let (tx, rx) = tokio::sync::watch::channel(now + Duration::from_millis(40));
        let outcome = race_transfer_with_lease_guard(
            async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                TransferExecutionOutcome {
                    result: Ok(json!({})),
                    held_lock: None,
                }
            },
            std::future::pending::<Result<()>>(),
            rx,
            now + Duration::from_mins(1),
        )
        .await;
        match outcome {
            GuardedTransferOutcome::LeaseInterrupted(err) => {
                assert!(
                    err.to_string().contains("monotonic hard stop"),
                    "unexpected error: {err:#}"
                );
            }
            GuardedTransferOutcome::Completed(_, _)
            | GuardedTransferOutcome::TransferFailed(_, _)
            | GuardedTransferOutcome::RuntimeLimitExceeded(_, _) => {
                panic!("stalled transfer must interrupt via LeaseInterrupted on hard stop");
            }
        }
        drop(tx);
    }

    #[tokio::test]
    async fn monotonic_runtime_limit_interrupts_canary_even_when_renewals_extend_lease() {
        let now = tokio::time::Instant::now();
        let (tx, rx) = tokio::sync::watch::channel(now + Duration::from_mins(1));
        let outcome = race_transfer_with_lease_guard(
            async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                TransferExecutionOutcome {
                    result: Ok(json!({})),
                    held_lock: None,
                }
            },
            async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    tx.send_replace(tokio::time::Instant::now() + Duration::from_mins(1));
                }
            },
            rx,
            now + Duration::from_millis(50),
        )
        .await;
        match outcome {
            GuardedTransferOutcome::RuntimeLimitExceeded(err, _) => {
                assert!(
                    err.to_string().contains("runtime_limit_ms"),
                    "unexpected error: {err:#}"
                );
            }
            GuardedTransferOutcome::Completed(_, _)
            | GuardedTransferOutcome::TransferFailed(_, _)
            | GuardedTransferOutcome::LeaseInterrupted(_) => {
                panic!("runtime_limit_ms must stop transfer even while renewals extend lease");
            }
        }
    }

    #[test]
    fn h1_i6_single_durable_terminal_outcome_prevents_competing_success_timeout_or_failure() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path();
        let lease_path = state_root.join("active-lease.json");
        let current = lease();
        let envelope = current.task.spec.as_ref().unwrap();
        let attempt_root = state_root.join(format!("{}-{}", current.task_id, current.attempt));
        let result_path = attempt_root.join("result.json");
        fs::create_dir_all(&attempt_root).unwrap();
        write_replace(&lease_path, &current).unwrap();
        let mut budget =
            load_or_init_runtime_budget(&attempt_root, &current, Some(10_000)).unwrap();
        let persisted_report =
            build_mock_report(&envelope.spec, &envelope.spec_sha256_hex).unwrap();

        // Runner A commits result.json while continuously holding the external lock.
        let held = Arc::new(
            acquire_external_attempt_lock_blocking(&attempt_execution_lock_path(state_root))
                .unwrap(),
        );
        let committed = select_or_commit_terminal_outcome_with_lock(
            state_root,
            &lease_path,
            &attempt_root,
            &result_path,
            &current,
            &envelope.spec,
            &mut budget,
            Some(held),
            CandidateTerminalOutcome::Succeeded(persisted_report.clone()),
        )
        .unwrap();
        assert!(
            matches!(committed, DurableTerminalOutcome::Succeeded(ref r) if r == &persisted_report)
        );

        // Runner B trying to commit TimedOut or Failed AFTER result.json won MUST
        // observe Succeeded(persisted_report) instead of writing a competing failure!
        let waiter_timeout = select_or_commit_terminal_outcome_with_lock(
            state_root,
            &lease_path,
            &attempt_root,
            &result_path,
            &current,
            &envelope.spec,
            &mut budget,
            None,
            CandidateTerminalOutcome::TimedOut,
        )
        .unwrap();
        assert!(
            matches!(waiter_timeout, DurableTerminalOutcome::Succeeded(ref r) if r == &persisted_report)
        );
        assert!(!read_persisted_runtime_timeout(
            &attempt_root,
            &current.task_id,
            current.attempt
        ));

        // Conversely, if TimedOut won first, a later Succeeded candidate MUST replay
        // TimedOut and MUST NOT write result.json!
        fs::remove_file(&result_path).unwrap();
        let committed_to = select_or_commit_terminal_outcome_with_lock(
            state_root,
            &lease_path,
            &attempt_root,
            &result_path,
            &current,
            &envelope.spec,
            &mut budget,
            None,
            CandidateTerminalOutcome::TimedOut,
        )
        .unwrap();
        assert!(matches!(committed_to, DurableTerminalOutcome::TimedOut));
        let late_success = select_or_commit_terminal_outcome_with_lock(
            state_root,
            &lease_path,
            &attempt_root,
            &result_path,
            &current,
            &envelope.spec,
            &mut budget,
            None,
            CandidateTerminalOutcome::Succeeded(persisted_report),
        )
        .unwrap();
        assert!(matches!(late_success, DurableTerminalOutcome::TimedOut));
        assert!(!result_path.exists());
    }

    #[test]
    fn h7_i7_superseded_cleanup_and_delayed_claim_never_overwrite_active_lease() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path();
        let lease_path = state_root.join("active-lease.json");
        let old_lease = lease();
        let old_envelope = old_lease.task.spec.as_ref().unwrap();
        let old_attempt_root =
            state_root.join(format!("{}-{}", old_lease.task_id, old_lease.attempt));
        let old_result_path = old_attempt_root.join("result.json");

        let mut successor = lease();
        successor.task_id = "task-successor".to_owned();
        successor.attempt = 2;
        successor.lease_token = "successor-token".to_owned();
        let successor_root =
            state_root.join(format!("{}-{}", successor.task_id, successor.attempt));
        let anchored_successor = AnchoredLease {
            lease: successor.clone(),
            anchored_at: tokio::time::Instant::now(),
            server_now_ms: 10_000,
            recovered_leased_at_ms: Some(10_000),
        };
        assert!(
            publish_claimed_lease_if_slot_empty(
                state_root,
                &lease_path,
                &successor_root,
                &anchored_successor,
            )
            .unwrap()
        );

        // I7: A delayed second claim MUST NOT overwrite active-lease.json or create
        // its attempt directory when the slot is already occupied!
        let mut delayed = lease();
        delayed.task_id = "task-delayed".to_owned();
        delayed.attempt = 1;
        delayed.lease_token = "delayed-token".to_owned();
        let delayed_root = state_root.join(format!("{}-{}", delayed.task_id, delayed.attempt));
        let anchored_delayed = AnchoredLease {
            lease: delayed,
            anchored_at: tokio::time::Instant::now(),
            server_now_ms: 10_000,
            recovered_leased_at_ms: Some(10_000),
        };
        assert!(
            !publish_claimed_lease_if_slot_empty(
                state_root,
                &lease_path,
                &delayed_root,
                &anchored_delayed,
            )
            .unwrap(),
            "I7: delayed claim must refuse overwriting an existing active-lease.json"
        );
        assert!(!delayed_root.exists());
        assert!(active_lease_matches_exact(
            &lease_path,
            &successor.task_id,
            successor.attempt,
            &successor.lease_token,
        ));

        // H7: Stale runner initialization sees Superseded and never recreates old_attempt_root.
        assert!(matches!(
            initialize_locked_attempt_state(
                state_root,
                &lease_path,
                &old_attempt_root,
                &old_result_path,
                &old_lease,
                old_envelope,
                Some(10_000),
            )
            .unwrap(),
            LockedAttemptInit::Superseded
        ));
        assert!(!old_attempt_root.exists());

        // H7: Stale cleanup preserves successor active-lease.json and successor_root.
        fs::create_dir_all(&old_attempt_root).unwrap();
        cleanup_attempt_state(state_root, &lease_path, &old_attempt_root, &old_lease);
        assert!(active_lease_matches_exact(
            &lease_path,
            &successor.task_id,
            successor.attempt,
            &successor.lease_token,
        ));
        assert!(successor_root.is_dir());
        assert!(!old_attempt_root.exists());
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises J5 renewal-reject marker recovery, J6 continuous watchdog lock ownership, and J7 strict parent sync propagation together"
    )]
    async fn j5_j6_j7_renewal_reject_preserves_selected_outcome_watchdog_keeps_lock_and_sync_errors_propagate()
     {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path();
        let lease_path = state_root.join("active-lease.json");
        let current = lease();
        let envelope = current.task.spec.as_ref().unwrap();
        let attempt_root = state_root.join(format!("{}-{}", current.task_id, current.attempt));
        let result_path = attempt_root.join("result.json");
        fs::create_dir_all(&attempt_root).unwrap();
        write_replace(&lease_path, &current).unwrap();
        let persisted_report =
            build_mock_report(&envelope.spec, &envelope.spec_sha256_hex).unwrap();
        write_replace_bytes(
            &result_path,
            &serde_json::to_vec(&persisted_report).unwrap(),
        )
        .unwrap();

        // J5: A rejected renewal MUST NOT delete active-lease.json or attempt_root
        // once another runner has persisted a valid durable terminal outcome!
        let recovered = cleanup_or_recover_selected_outcome_on_renewal_reject(
            state_root,
            &lease_path,
            &attempt_root,
            &current,
        )
        .unwrap();
        assert!(
            matches!(recovered, Some(DurableTerminalOutcome::Succeeded(_))),
            "J5: renewal rejection must recover and replay already-persisted result instead of erasing it"
        );
        assert!(lease_path.exists());
        assert!(result_path.exists());

        // Without any durable terminal marker, rejected renewal cleanly removes the attempt.
        fs::remove_file(&result_path).unwrap();
        let cleaned = cleanup_or_recover_selected_outcome_on_renewal_reject(
            state_root,
            &lease_path,
            &attempt_root,
            &current,
        )
        .unwrap();
        assert!(cleaned.is_none());
        assert!(!lease_path.exists());
        assert!(!attempt_root.exists());

        // J6: When runtime_hard_stop cancels a transfer future, AttemptLockHolder
        // held outside `work` MUST keep the OS exclusive lock continuously held
        // with zero release gap until timeout selection completes!
        let lock_path = attempt_execution_lock_path(state_root);
        let holder = AttemptLockHolder::new();
        let holder_for_work = Arc::clone(&holder);
        let lock_path_for_work = lock_path.clone();
        let now = tokio::time::Instant::now();
        let (_tx, rx) = tokio::sync::watch::channel(now + Duration::from_mins(1));
        let outcome = race_transfer_with_lease_guard(
            async move {
                let lock =
                    Arc::new(acquire_external_attempt_lock_blocking(&lock_path_for_work).unwrap());
                holder_for_work.install(Arc::clone(&lock));
                tokio::time::sleep(Duration::from_secs(30)).await;
                TransferExecutionOutcome {
                    result: Ok(json!({})),
                    held_lock: Some(lock),
                }
            },
            std::future::pending::<Result<()>>(),
            rx,
            now + Duration::from_millis(50),
        )
        .await;
        assert!(matches!(
            outcome,
            GuardedTransferOutcome::RuntimeLimitExceeded(_, _)
        ));
        // Even AFTER `work` has been dropped by `select!`, a peer opening the
        // lock file MUST get WouldBlock because `holder` still owns the lock!
        let probe = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(
            matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)),
            "J6: OS exclusive lock must remain continuously held across runtime watchdog cancellation"
        );
        let held_lock = holder
            .drain_and_take()
            .await
            .expect("J6: holder must return continuously held lock for timeout commit");
        assert!(matches!(
            probe.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        drop(held_lock);
        probe
            .try_lock()
            .expect("lock releases cleanly once timeout commit finishes");

        // J7: write_replace_bytes MUST propagate parent-directory fsync failures
        // so callers never report a terminal outcome before the marker is durable!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let unreadable_dir = state_root.join("unreadable-parent");
            fs::create_dir_all(&unreadable_dir).unwrap();
            // 0o300 allows creating+renaming files inside the directory, but
            // opening the directory fd to fsync it fails with PermissionDenied.
            fs::set_permissions(&unreadable_dir, fs::Permissions::from_mode(0o300)).unwrap();
            let marker = unreadable_dir.join("result.json");
            let write_res = write_replace_bytes(&marker, br#"{"ok":true}"#);
            fs::set_permissions(&unreadable_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                write_res.is_err(),
                "J7: terminal marker writer must propagate parent directory sync failure"
            );

            // K6: Even when a previously renamed marker is readable through a
            // search-only (0o100) attempt directory, replay recovery MUST fail
            // closed until the attempt directory fsync succeeds, and MUST NOT
            // delete active-lease.json or result.json on failure!
            let k6_root = state_root.join("k6-replay-sync");
            let k6_lease_path = k6_root.join("active-lease.json");
            let k6_attempt_root = k6_root.join(format!("{}-{}", current.task_id, current.attempt));
            let k6_result_path = k6_attempt_root.join("result.json");
            fs::create_dir_all(&k6_attempt_root).unwrap();
            write_replace(&k6_lease_path, &current).unwrap();
            write_replace_bytes(
                &k6_result_path,
                &serde_json::to_vec(&persisted_report).unwrap(),
            )
            .unwrap();
            fs::set_permissions(&k6_attempt_root, fs::Permissions::from_mode(0o100)).unwrap();
            let replay_blocked = load_durable_terminal_outcome_locked(
                &k6_attempt_root,
                &k6_result_path,
                &current,
                Some(&envelope.spec),
            );
            let reject_blocked = cleanup_or_recover_selected_outcome_on_renewal_reject(
                &k6_root,
                &k6_lease_path,
                &k6_attempt_root,
                &current,
            );
            fs::set_permissions(&k6_attempt_root, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                replay_blocked.is_err(),
                "K6: replay must fail closed when attempt directory fsync fails"
            );
            assert!(
                reject_blocked.is_err(),
                "K6: renewal-rejection recovery must fail closed when attempt directory fsync fails"
            );
            assert!(
                k6_lease_path.exists() && k6_result_path.exists(),
                "K6: failed directory sync during recovery must never erase lease or marker"
            );
            let replay_ok = load_durable_terminal_outcome_locked(
                &k6_attempt_root,
                &k6_result_path,
                &current,
                Some(&envelope.spec),
            )
            .unwrap();
            assert!(matches!(
                replay_ok,
                Some(DurableTerminalOutcome::Succeeded(_))
            ));
        }
    }
}
